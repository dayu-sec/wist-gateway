//! Agent 面安全基线端点（B3）：`poll` / `content` / `report`。
//!
//! 设计：`wist-agentd/docs/design/endpoint-security-baseline-design.md` §4.2
//! 实施：`wist-agentd/docs/design/endpoint-security-baseline-development-plan.md` B3 / §10
//!
//! - `POST /api/v1/agent/baselines:poll`：按平台返回当前生效基线元数据；artifacts 只包含
//!   content store 中已有内容的项；网关始终以生效指针为准（agent 不上报版本来影响下发）。
//! - `POST /api/v1/agent/baselines:content`：按内容寻址返回原始字节（不要求是当前指针，
//!   避免激活切换与轮询之间的竞态）。
//! - `POST /api/v1/agent/baselines:report`：校验分步结果/状态/原因码闭集后落库；
//!   仅状态或摘要变化时追加一条事件历史。
//!
//! 旧 agentd 从不调用这三个端点；新 agentd 遇旧网关 404 保持本机现状（fail-safe）。

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Extension, State},
    http::{HeaderName, HeaderValue, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wist_contracts::API_VERSION_V1;

use crate::api::agent_ops::authenticate_agent;
use crate::api::error::ApiError;
use crate::api::{ApiState, codes};
use crate::app::baseline::{
    BaselineArtifact, BaselineRequires, content_available, parse_stored_manifest,
};
use crate::infra::{StoredBaselineEvent, StoredBaselineStatus, VerifiedAgentIdentity};

const POLL_KIND: &str = "baseline_poll";
const CONTENT_KIND: &str = "baseline_content";
const REPORT_KIND: &str = "baseline_report";
/// 响应契约版本（golden 夹具：`tests/fixtures/baseline_poll_response_v1.json`）。
const SCHEMA_V1: &str = "wist.agent_baselines/v1";
/// 单次 poll 返回的 baseline 条目上限（B0 冻结）。
const MAX_POLL_BASELINES: usize = 16;

/// Report 校验的闭集（B0 冻结；集中在这里，不散落字符串字面量）。
const REPORT_BASELINE_IDS: &[&str] = &["windows.sysmon", "linux.audit"];
const REPORT_STATES: &[&str] = &[
    "in_sync",
    "drifted",
    "not_managed",
    "not_installed",
    "install_failed",
    "install_partial",
    "apply_failed",
    "rollback_failed",
    "pending_reboot",
    "permission_denied",
    "dependency_unsatisfied",
    "unsupported_install",
    "not_applicable",
    "unavailable",
];
const REPORT_REASONS: &[&str] = &[
    "xml_invalid",
    "digest_mismatch",
    "too_large",
    "audit_rules_invalid",
    "audit_immutable_reboot_required",
    "audit_log_path_mismatch",
    "authenticode_invalid",
    "package_manager_missing",
    "package_repo_unreachable",
    "package_manager_busy",
    "apply_exit_nonzero",
    "apply_timeout",
    "rollback_apply_failed",
    "reparse_point",
    "not_elevated",
    "tool_too_old",
    "service_start_failed",
    "rules_load_failed",
    "interrupted",
];
const REPORT_STEP_NAMES: &[&str] = &["install", "configure", "enable", "rollback"];
const REPORT_STEP_RESULTS: &[&str] = &["ok", "skipped", "failed"];

// ── poll ────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollBaselines {
    pub api_version: String,
    pub kind: String,
    pub agent_id: String,
    pub instance_id: String,
    pub platform: String,
    /// 只是回声：与其他 `:poll` 端点保持一致。
    #[serde(default)]
    #[allow(dead_code)]
    pub requested_at: String,
}

#[derive(Debug, Serialize)]
struct BaselinePollReturned {
    schema: String,
    api_version: String,
    kind: String,
    /// 与契约一致：无生效包 / 无该平台条目时也是 `true` + `baselines: []`。
    available: bool,
    baselines: Vec<BaselinePollEntry>,
    returned_at: String,
}

#[derive(Debug, Serialize)]
struct BaselinePollEntry {
    id: String,
    platform: String,
    version: String,
    recipe: String,
    artifacts: Vec<BaselinePollArtifact>,
    requires: Option<BaselineRequires>,
}

#[derive(Debug, Serialize)]
struct BaselinePollArtifact {
    role: String,
    source: String,
    sha256: String,
    size: u64,
}

fn poll_artifact(artifact: &BaselineArtifact) -> BaselinePollArtifact {
    BaselinePollArtifact {
        role: artifact.role.clone(),
        source: artifact.source.clone(),
        sha256: artifact.sha256.clone(),
        size: artifact.size,
    }
}

pub async fn poll_baselines(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<PollBaselines>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != POLL_KIND {
        return ApiError::bad_request(codes::INVALID_BASELINE_POLL, "invalid baseline poll")
            .into_response();
    }
    let platform = input.platform.trim();
    if platform.is_empty() {
        return ApiError::bad_request(
            codes::INVALID_BASELINE_POLL,
            "baseline poll requires a non-empty platform",
        )
        .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }

    let active = match state.store.baseline_active().await {
        Ok(active) => active,
        Err(err) => {
            return ApiError::internal(
                codes::BASELINE_STORE_FAILED,
                "failed to read active baseline",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let mut baselines = Vec::new();
    if let Some(active) = active {
        match state.store.baseline_package(&active.package_id).await {
            Ok(Some(package)) => {
                if let Some(manifest) = parse_stored_manifest(&package) {
                    for entry in manifest.entries_for_platform(platform) {
                        if baselines.len() >= MAX_POLL_BASELINES {
                            break;
                        }
                        let artifacts: Vec<BaselinePollArtifact> = entry
                            .artifacts
                            .iter()
                            .filter(|artifact| content_available(&state.config, &artifact.sha256))
                            .map(poll_artifact)
                            .collect();
                        baselines.push(BaselinePollEntry {
                            id: entry.id.clone(),
                            platform: entry.platform.clone(),
                            version: entry.version.clone(),
                            recipe: entry.recipe.clone(),
                            artifacts,
                            requires: entry.requires.clone(),
                        });
                    }
                } else {
                    log::warn!(
                        "event=BaselinePollManifestInvalid package_id={}",
                        active.package_id
                    );
                }
            }
            Ok(None) => {
                log::warn!(
                    "event=BaselinePollActivePackageMissing package_id={}",
                    active.package_id
                );
            }
            Err(err) => {
                return ApiError::internal(
                    codes::BASELINE_STORE_FAILED,
                    "failed to read active baseline package",
                    err.display_chain(),
                )
                .into_response();
            }
        }
    }

    Json(BaselinePollReturned {
        schema: SCHEMA_V1.to_string(),
        api_version: API_VERSION_V1.to_string(),
        kind: POLL_KIND.to_string(),
        available: true,
        baselines,
        returned_at: chrono::Utc::now().to_rfc3339(),
    })
    .into_response()
}

// ── content ─────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchBaselineContent {
    pub api_version: String,
    pub kind: String,
    pub agent_id: String,
    pub instance_id: String,
    pub sha256: String,
    /// 可选路由信息（仅校验存在时忽略；内容按 sha256 寻址，不要求是当前指针）。
    #[serde(default)]
    #[allow(dead_code)]
    pub baseline_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub role: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub requested_at: String,
}

fn normalize_content_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if hex.len() != 64 || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.to_ascii_lowercase())
}

pub async fn fetch_baseline_content(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<FetchBaselineContent>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != CONTENT_KIND {
        return ApiError::bad_request(
            codes::INVALID_BASELINE_CONTENT,
            "invalid baseline content request",
        )
        .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }
    let Some(sha256) = normalize_content_sha256(&input.sha256) else {
        return ApiError::bad_request(
            codes::INVALID_BASELINE_CONTENT,
            "sha256 must be 64 hex characters (optionally prefixed with sha256:)",
        )
        .into_response();
    };
    let path = state.config.baseline_content_path(&sha256);
    if !path.is_file() {
        return ApiError::not_found(
            codes::BASELINE_CONTENT_NOT_FOUND,
            "baseline content not found",
        )
        .into_response();
    }
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return ApiError::internal(
                codes::BASELINE_CONTENT_READ_FAILED,
                "failed to read baseline content",
                err,
            )
            .into_response();
        }
    };
    let content_length = bytes.len().to_string();
    let mut response = (
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("x-baseline-sha256"),
        HeaderValue::from_str(&sha256).expect("sha256 hex is a valid header value"),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&content_length).expect("content length is a valid header value"),
    );
    response
}

// ── report ──────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportBaselines {
    pub api_version: String,
    pub kind: String,
    pub agent_id: String,
    pub instance_id: String,
    #[serde(default)]
    pub reports: Vec<BaselineReportItem>,
    #[serde(default)]
    #[allow(dead_code)]
    pub requested_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineReportItem {
    pub baseline_id: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub steps: Value,
    #[serde(default)]
    pub observed: Value,
    pub state: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub tool_version: Option<String>,
    #[serde(default)]
    pub applied_at: Option<String>,
    #[serde(default)]
    pub observed_at: Option<String>,
    #[serde(default)]
    pub backup_ref: Option<String>,
}

#[derive(Debug, Serialize)]
struct BaselineReportAck {
    schema: String,
    api_version: String,
    kind: String,
    accepted: bool,
    received_at: String,
}

struct ValidatedBaselineReport {
    baseline_id: String,
    version: String,
    state: String,
    reason: Option<String>,
    steps_json: String,
    observed_json: String,
    tool_version: Option<String>,
    applied_at: Option<String>,
    observed_at: Option<String>,
    backup_ref: Option<String>,
}

fn normalize_optional_reason(reason: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = reason.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if !REPORT_REASONS.contains(&raw) {
        return Err(format!("unknown reason token: {raw}"));
    }
    Ok(Some(raw.to_string()))
}

fn validate_steps(steps: &Value) -> Result<BTreeMap<String, Value>, String> {
    let Some(map) = steps.as_object() else {
        return Err("steps must be an object".to_string());
    };
    let mut normalized = BTreeMap::new();
    for (name, step) in map {
        if !REPORT_STEP_NAMES.contains(&name.as_str()) {
            return Err(format!("unknown step: {name}"));
        }
        let Some(step_obj) = step.as_object() else {
            return Err(format!("step {name} must be an object"));
        };
        let Some(result) = step_obj.get("result").and_then(Value::as_str) else {
            return Err(format!("step {name} is missing string `result`"));
        };
        if !REPORT_STEP_RESULTS.contains(&result) {
            return Err(format!("step {name} has unknown result: {result}"));
        }
        if let Some(reason) = step_obj.get("reason") {
            if !reason.is_null() && !reason.is_string() {
                return Err(format!("step {name} `reason` must be a string or null"));
            }
            normalize_optional_reason(reason.as_str())?;
        }
        for field in ["detail", "sha256"] {
            if let Some(value) = step_obj.get(field)
                && !value.is_null()
                && !value.is_string()
            {
                return Err(format!("step {name} `{field}` must be a string or null"));
            }
        }
        normalized.insert(name.clone(), step.clone());
    }
    Ok(normalized)
}

fn validate_report_item(item: &BaselineReportItem) -> Result<ValidatedBaselineReport, String> {
    let baseline_id = item.baseline_id.trim();
    if !REPORT_BASELINE_IDS.contains(&baseline_id) {
        return Err(format!("unknown baseline_id: {baseline_id}"));
    }
    let state = item.state.trim();
    if !REPORT_STATES.contains(&state) {
        return Err(format!("unknown state: {state}"));
    }
    let reason = normalize_optional_reason(item.reason.as_deref())?;
    let steps = validate_steps(&item.steps)?;
    if !item.observed.is_object() {
        return Err("observed must be an object".to_string());
    }
    Ok(ValidatedBaselineReport {
        baseline_id: baseline_id.to_string(),
        version: item.version.trim().to_string(),
        state: state.to_string(),
        reason,
        steps_json: serde_json::to_string(&steps).map_err(|err| err.to_string())?,
        observed_json: serde_json::to_string(&item.observed).map_err(|err| err.to_string())?,
        tool_version: item.tool_version.clone(),
        applied_at: item.applied_at.clone(),
        observed_at: item.observed_at.clone(),
        backup_ref: item.backup_ref.clone(),
    })
}

pub async fn report_baselines(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<ReportBaselines>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != REPORT_KIND {
        return ApiError::bad_request(codes::INVALID_BASELINE_REPORT, "invalid baseline report")
            .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }
    let received_at = chrono::Utc::now().to_rfc3339();
    // 先全量校验再落库：一份载荷里任一条不合法 → 整份拒绝（不留半截状态）。
    let mut validated = Vec::with_capacity(input.reports.len());
    for item in &input.reports {
        match validate_report_item(item) {
            Ok(report) => validated.push(report),
            Err(message) => {
                return ApiError::bad_request(codes::INVALID_BASELINE_REPORT, message)
                    .into_response();
            }
        }
    }
    for report in validated {
        let previous = match state
            .store
            .list_baseline_statuses(Some(&report.baseline_id))
            .await
        {
            Ok(statuses) => statuses
                .into_iter()
                .find(|status| status.agent_id == input.agent_id),
            Err(err) => {
                return ApiError::internal(
                    codes::BASELINE_STORE_FAILED,
                    "failed to read previous baseline status",
                    err.display_chain(),
                )
                .into_response();
            }
        };
        let changed = previous.as_ref().is_none_or(|old| {
            old.version != report.version
                || old.state != report.state
                || old.reason != report.reason
                || old.steps_json != report.steps_json
                || old.observed_json != report.observed_json
        });
        let status = StoredBaselineStatus {
            agent_id: input.agent_id.clone(),
            baseline_id: report.baseline_id.clone(),
            version: report.version.clone(),
            state: report.state.clone(),
            reason: report.reason.clone(),
            steps_json: report.steps_json.clone(),
            observed_json: report.observed_json.clone(),
            tool_version: report.tool_version.clone(),
            applied_at: report.applied_at.clone(),
            observed_at: report.observed_at.clone(),
            backup_ref: report.backup_ref.clone(),
            updated_at: received_at.clone(),
        };
        if let Err(err) = state.store.upsert_baseline_status(&status).await {
            return ApiError::internal(
                codes::BASELINE_STORE_FAILED,
                "failed to store baseline status",
                err.display_chain(),
            )
            .into_response();
        }
        if changed {
            let event = StoredBaselineEvent {
                id: 0,
                agent_id: input.agent_id.clone(),
                baseline_id: report.baseline_id.clone(),
                version: report.version.clone(),
                state: report.state.clone(),
                reason: report.reason.clone(),
                steps_json: report.steps_json.clone(),
                observed_json: report.observed_json.clone(),
                observed_at: report.observed_at.clone(),
                received_at: received_at.clone(),
            };
            if let Err(err) = state.store.append_baseline_event(&event).await {
                return ApiError::internal(
                    codes::BASELINE_STORE_FAILED,
                    "failed to append baseline event",
                    err.display_chain(),
                )
                .into_response();
            }
        }
    }
    Json(BaselineReportAck {
        schema: SCHEMA_V1.to_string(),
        api_version: API_VERSION_V1.to_string(),
        kind: REPORT_KIND.to_string(),
        accepted: true,
        received_at,
    })
    .into_response()
}
