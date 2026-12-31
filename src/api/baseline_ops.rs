//! 端点安全基线包的管理面（B2）：录入 / 历史 / 详情 / 激活回滚 / 生效视图。
//!
//! 设计：`wist-agentd/docs/design/endpoint-security-baseline-design.md` §4
//! 实施：`wist-agentd/docs/design/endpoint-security-baseline-development-plan.md` B2
//!
//! 与 `api/knowledge_ops.rs` 同一姿态：录入 ≠ 生效；baseline 更严 —— 强制验签。

use super::admin_auth::{admin_actor, require_admin_bearer};
use super::error::ApiError;
use super::knowledge_ops::DEFAULT_ACTOR;
use super::{ApiState, codes, rate_limit};
use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::app::baseline::{
    BaselineArtifact, BaselineEntry, BaselineRecordError, BaselineRequires,
    record_package_with_hub, verify_package_copy,
};
use crate::infra::{BaselineActivation, StoredBaselinePackage, StoredBaselineTrustAnchor};

const ACTIVATION_LOG_LIMIT: u64 = 20;
/// 管理面状态视图的「陈旧」阈值：agentd 轮询 5 分钟、稳定心跳约 10 分钟，
/// 超过 15 分钟没有更新就标 stale（可能离线或卡住）。
const BASELINE_STATUS_STALE_AFTER_SECONDS: i64 = 15 * 60;

// ── 请求体 ──────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct RecordBaselineRequest {
    /// `https://…` 链接，或容器内绝对路径。
    pub source: String,
    /// 期望摘要（发布侧 `.sha256` 里的那串）。
    pub sha256: String,
    /// 录入后是否立即激活（缺省 false：录入 ≠ 生效）。
    #[serde(default)]
    pub activate: bool,
    #[serde(default)]
    pub requested_by: Option<String>,
    /// wist-hub 访问令牌（可选，不入库）：页面按请求输入，只在本次取件时使用；
    /// 缺省 = 用 `[hub] token`。
    #[serde(default)]
    pub hub_token: Option<String>,
    /// wist-hub 基地址（可选覆盖，不入库）：页面按请求输入；缺省 = `[hub] base_url`。
    #[serde(default)]
    pub hub_base_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ActivateBaselineRequest {
    /// `activate` | `rollback`；缺省 `activate`。
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub requested_by: Option<String>,
}

/// 管理面录入基线验签公钥。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordBaselineTrustAnchorRequest {
    /// Ed25519 SPKI PEM（wist-baseline `keys/baseline-signing.pub.pem`）。
    pub public_key: String,
}

// ── 响应体 ──────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct BaselinesView {
    configured: bool,
    package_id: Option<String>,
    package_version: Option<String>,
    generation: i64,
    active: Option<ActiveBaselineView>,
    baselines: Vec<BaselineEntryView>,
    activations: Vec<BaselineActivationView>,
    hint: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct ActiveBaselineView {
    package_id: String,
    package_version: Option<String>,
    generation: i64,
    activated_by: String,
    activated_at: String,
}

#[derive(Debug, Serialize)]
struct BaselineActivationView {
    from_package: Option<String>,
    to_package: String,
    generation: i64,
    reason: String,
    requested_by: String,
    created_at: String,
}

#[derive(Debug, Serialize)]
struct BaselineTrustAnchorView {
    configured: bool,
    fingerprint: Option<String>,
    public_key: Option<String>,
    source: Option<String>,
    source_ref: Option<String>,
    added_by: Option<String>,
    added_at: Option<String>,
}

fn trust_anchor_view(anchor: Option<&StoredBaselineTrustAnchor>) -> BaselineTrustAnchorView {
    match anchor {
        Some(anchor) => BaselineTrustAnchorView {
            configured: true,
            fingerprint: Some(anchor.fingerprint.clone()),
            public_key: Some(anchor.public_key.clone()),
            source: (!anchor.source.is_empty()).then(|| anchor.source.clone()),
            source_ref: (!anchor.source_ref.is_empty()).then(|| anchor.source_ref.clone()),
            added_by: (!anchor.added_by.is_empty()).then(|| anchor.added_by.clone()),
            added_at: (!anchor.added_at.is_empty()).then(|| anchor.added_at.clone()),
        },
        None => BaselineTrustAnchorView {
            configured: false,
            fingerprint: None,
            public_key: None,
            source: None,
            source_ref: None,
            added_by: None,
            added_at: None,
        },
    }
}

/// 校验并保存基线验签公钥（管理面录入与中心环回共用同一个内核）。
#[allow(clippy::result_large_err)]
pub(super) async fn store_trust_anchor(
    state: &ApiState,
    public_key: &str,
    expected_fingerprint: Option<&str>,
    source: &str,
    source_ref: &str,
    actor: &str,
) -> Result<StoredBaselineTrustAnchor, Response> {
    let public_key = public_key.trim();
    if public_key.is_empty() {
        return Err(baseline_error(
            StatusCode::BAD_REQUEST,
            codes::BASELINE_TRUST_ANCHOR_INVALID,
            "public_key 必填：贴 Ed25519 SPKI PEM（wist-baseline keys/baseline-signing.pub.pem）"
                .to_string(),
        ));
    }
    let raw = crate::infra::parse_ed25519_public_key_pem(public_key).map_err(|reason| {
        baseline_error(
            StatusCode::BAD_REQUEST,
            codes::BASELINE_TRUST_ANCHOR_INVALID,
            format!("public_key 不是 Ed25519 SPKI PEM：{reason}"),
        )
    })?;
    let fingerprint = crate::infra::public_key_fingerprint(&raw);
    if let Some(expected) = expected_fingerprint
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let expected = expected
            .strip_prefix("sha256:")
            .unwrap_or(expected)
            .to_ascii_lowercase();
        if !fingerprint.starts_with(&expected) {
            return Err(baseline_error(
                StatusCode::BAD_REQUEST,
                codes::BASELINE_TRUST_ANCHOR_INVALID,
                format!("公钥指纹不一致：期望 {expected}，实际 {fingerprint}"),
            ));
        }
    }
    let anchor = StoredBaselineTrustAnchor {
        public_key: public_key.to_string(),
        fingerprint,
        source: source.to_string(),
        source_ref: source_ref.trim().to_string(),
        added_by: actor.to_string(),
        added_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    };
    state
        .store
        .upsert_baseline_trust_anchor(&anchor)
        .await
        .map_err(|err| store_failure("保存基线验签公钥失败", err.display_chain()))?;
    log::info!(
        "event=BaselineTrustAnchorRecorded fingerprint={} source={} source_ref={} added_by={}",
        anchor.fingerprint,
        anchor.source,
        anchor.source_ref,
        anchor.added_by
    );
    Ok(anchor)
}

#[derive(Debug, Serialize)]
struct BaselinePackageView {
    package_id: String,
    source: String,
    package_sha256: String,
    package_version: String,
    signed_by: String,
    cached_path: String,
    created_by: String,
    created_at: String,
    active: bool,
    available: bool,
    baselines: Vec<BaselineEntryView>,
}

#[derive(Debug, Serialize)]
struct BaselineEntryView {
    id: String,
    platform: String,
    version: String,
    recipe: String,
    requires: Option<BaselineRequires>,
    artifacts: Vec<BaselineArtifactView>,
}

#[derive(Debug, Serialize)]
struct BaselineArtifactView {
    role: String,
    source: String,
    sha256: String,
    size: u64,
    available: bool,
    path: Option<String>,
    url: Option<String>,
    version: Option<String>,
    executable: Option<String>,
    executable_sha256: Option<String>,
}

// ── 错误投影 ─────────────────────────────────────────────────────────────────

pub(super) fn baseline_error(status: StatusCode, code: &'static str, message: String) -> Response {
    ApiError::new(status, code, message).into_response()
}

pub(super) fn store_failure(message: &'static str, cause: impl std::fmt::Display) -> Response {
    ApiError::internal(codes::BASELINE_STORE_FAILED, message, cause).into_response()
}

pub(super) fn record_error_response(err: BaselineRecordError) -> Response {
    let status = match &err {
        BaselineRecordError::SourceInvalid(_) | BaselineRecordError::DigestMismatch(_) => {
            StatusCode::BAD_REQUEST
        }
        BaselineRecordError::ManifestInvalid(_)
        | BaselineRecordError::ContentInvalid(_)
        | BaselineRecordError::SignatureInvalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
        BaselineRecordError::SigningKeyMissing(_) => StatusCode::SERVICE_UNAVAILABLE,
        BaselineRecordError::SourceUnavailable(_) => StatusCode::BAD_GATEWAY,
        BaselineRecordError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    match err {
        BaselineRecordError::Store(detail) => store_failure("录入基线包失败（落库）", detail),
        other => baseline_error(status, other.code(), other.to_string()),
    }
}

// ── 视图组装 ─────────────────────────────────────────────────────────────────

fn artifact_view(
    config: &crate::infra::AdminConfig,
    artifact: &BaselineArtifact,
) -> BaselineArtifactView {
    BaselineArtifactView {
        role: artifact.role.clone(),
        source: artifact.source.clone(),
        sha256: artifact.sha256.clone(),
        size: artifact.size,
        available: crate::app::baseline::content_available(config, &artifact.sha256),
        path: artifact.path.clone(),
        url: artifact.url.clone(),
        version: artifact.version.clone(),
        executable: artifact.executable.clone(),
        executable_sha256: artifact.executable_sha256.clone(),
    }
}

fn entry_view(config: &crate::infra::AdminConfig, entry: &BaselineEntry) -> BaselineEntryView {
    BaselineEntryView {
        id: entry.id.clone(),
        platform: entry.platform.clone(),
        version: entry.version.clone(),
        recipe: entry.recipe.clone(),
        requires: entry.requires.clone(),
        artifacts: entry
            .artifacts
            .iter()
            .map(|artifact| artifact_view(config, artifact))
            .collect(),
    }
}

fn package_view(
    config: &crate::infra::AdminConfig,
    package: &StoredBaselinePackage,
    active_package_id: Option<&str>,
) -> Result<BaselinePackageView, Response> {
    let manifest = crate::app::baseline::parse_stored_manifest(package).ok_or_else(|| {
        baseline_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::BASELINE_MANIFEST_INVALID,
            format!("库内包的 manifest_json 无法解析：{}", package.package_id),
        )
    })?;
    let available = verify_package_copy(config, &package.package_id).is_ok();
    Ok(BaselinePackageView {
        package_id: package.package_id.clone(),
        source: package.source.clone(),
        package_sha256: package.package_sha256.clone(),
        package_version: package.package_version.clone(),
        signed_by: package.signed_by.clone(),
        cached_path: package.cached_path.clone(),
        created_by: package.created_by.clone(),
        created_at: package.created_at.clone(),
        active: active_package_id == Some(package.package_id.as_str()),
        available,
        baselines: manifest
            .baselines
            .iter()
            .map(|entry| entry_view(config, entry))
            .collect(),
    })
}

fn activation_views(
    activations: Vec<crate::infra::StoredBaselineActivation>,
) -> Vec<BaselineActivationView> {
    activations
        .into_iter()
        .map(|entry| BaselineActivationView {
            from_package: entry.from_package,
            to_package: entry.to_package,
            generation: entry.generation,
            reason: entry.reason,
            requested_by: entry.requested_by,
            created_at: entry.created_at,
        })
        .collect()
}

// ── 处理器 ──────────────────────────────────────────────────────────────────

/// 录入一个基线包（**不激活**，除非 body 里 `activate: true`）。
pub async fn record_baseline_package(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<RecordBaselineRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let actor = input
        .requested_by
        .clone()
        .unwrap_or_else(|| DEFAULT_ACTOR.to_string());
    let expected_sha256 = input.sha256.trim();
    if expected_sha256.is_empty() {
        return baseline_error(
            StatusCode::BAD_REQUEST,
            codes::SHA256_REQUIRED,
            "期望摘要 sha256 必填（填发布侧 *.sha256 里那串）".to_string(),
        );
    }
    let hub = match super::request_hub_config(
        &state,
        input.hub_base_url.as_deref(),
        input.hub_token.as_deref(),
        &input.source,
    ) {
        Ok(hub) => hub,
        Err(error) => return error.into_response(),
    };
    let recorded_at = chrono::Utc::now().to_rfc3339();
    let recorded = match record_package_with_hub(
        &state.config,
        &state.store,
        &input.source,
        Some(expected_sha256),
        &actor,
        &recorded_at,
        hub.as_ref(),
    )
    .await
    {
        Ok(recorded) => recorded,
        Err(err) => return record_error_response(err),
    };
    if input.activate
        && let Err(response) =
            activate_recorded(&state, &recorded.package_id, "activate", &actor).await
    {
        return response;
    }
    let package = match state.store.baseline_package(&recorded.package_id).await {
        Ok(Some(package)) => package,
        Ok(None) => {
            return baseline_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::BASELINE_STORE_FAILED,
                "录入成功但读不回该包".to_string(),
            );
        }
        Err(err) => return store_failure("读回该包失败", err.display_chain()),
    };
    let active = state
        .store
        .baseline_active()
        .await
        .ok()
        .flatten()
        .map(|row| row.package_id);
    match package_view(&state.config, &package, active.as_deref()) {
        Ok(view) => Json(view).into_response(),
        Err(response) => response,
    }
}

/// 录入过的基线包（最近优先）。
pub async fn list_baseline_packages(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let active = state
        .store
        .baseline_active()
        .await
        .ok()
        .flatten()
        .map(|row| row.package_id);
    match state.store.list_baseline_packages().await {
        Ok(packages) => {
            let mut views = Vec::with_capacity(packages.len());
            for package in &packages {
                match package_view(&state.config, package, active.as_deref()) {
                    Ok(view) => views.push(view),
                    Err(response) => return response,
                }
            }
            Json(views).into_response()
        }
        Err(err) => store_failure("列出基线包历史失败", err.display_chain()),
    }
}

/// 单个基线包详情。
pub async fn view_baseline_package(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    axum::extract::Path(package_id): axum::extract::Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let active = state
        .store
        .baseline_active()
        .await
        .ok()
        .flatten()
        .map(|row| row.package_id);
    match state.store.baseline_package(&package_id).await {
        Ok(Some(package)) => match package_view(&state.config, &package, active.as_deref()) {
            Ok(view) => Json(view).into_response(),
            Err(response) => response,
        },
        Ok(None) => baseline_error(
            StatusCode::NOT_FOUND,
            codes::BASELINE_PACKAGE_NOT_FOUND,
            format!("没有录入过这个基线包：{package_id}"),
        ),
        Err(err) => store_failure("读该基线包失败", err.display_chain()),
    }
}

/// 切基线生效指针（激活 / 回滚）。
pub async fn activate_baseline_package(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    axum::extract::Path(package_id): axum::extract::Path<String>,
    Json(input): Json<ActivateBaselineRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let reason = input.reason.as_deref().unwrap_or("activate").to_string();
    if reason != "activate" && reason != "rollback" {
        return baseline_error(
            StatusCode::BAD_REQUEST,
            codes::BASELINE_SOURCE_INVALID,
            format!("reason 只能是 activate / rollback（当前：{reason}）"),
        );
    }
    let actor = input
        .requested_by
        .clone()
        .unwrap_or_else(|| DEFAULT_ACTOR.to_string());
    match state.store.baseline_package(&package_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return baseline_error(
                StatusCode::NOT_FOUND,
                codes::BASELINE_PACKAGE_NOT_FOUND,
                format!("没有录入过这个基线包：{package_id}"),
            );
        }
        Err(err) => return store_failure("读该基线包失败", err.display_chain()),
    }
    if let Err(response) = activate_recorded(&state, &package_id, &reason, &actor).await {
        return response;
    }
    let active = state
        .store
        .baseline_active()
        .await
        .ok()
        .flatten()
        .map(|row| row.package_id);
    match state.store.baseline_package(&package_id).await {
        Ok(Some(package)) => match package_view(&state.config, &package, active.as_deref()) {
            Ok(view) => Json(view).into_response(),
            Err(response) => response,
        },
        Ok(None) => baseline_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::BASELINE_STORE_FAILED,
            "切换成功但读不回该包".to_string(),
        ),
        Err(err) => store_failure("读回该包失败", err.display_chain()),
    }
}

/// 当前生效基线视图（管理面总览）。
pub async fn view_baselines(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let active = state.store.baseline_active().await.ok().flatten();
    let activations = state
        .store
        .list_baseline_activations(ACTIVATION_LOG_LIMIT)
        .await
        .unwrap_or_default();
    let mut package_version = None;
    let mut baselines = Vec::new();
    let mut configured = false;
    let mut hint = None;
    if let Some(active_row) = &active {
        match state.store.baseline_package(&active_row.package_id).await {
            Ok(Some(package)) => {
                package_version = Some(package.package_version.clone());
                match crate::app::baseline::parse_stored_manifest(&package) {
                    Some(manifest) => {
                        configured = true;
                        baselines = manifest
                            .baselines
                            .iter()
                            .map(|entry| entry_view(&state.config, entry))
                            .collect();
                    }
                    None => {
                        hint = Some("生效基线包的 manifest 无法解析，请重新录入或切回上一版。");
                    }
                }
            }
            Ok(None) => {
                hint = Some("生效基线指针指向的包已不存在，请重新录入/激活。");
            }
            Err(_) => {
                hint = Some("读取生效基线包失败，请查看网关日志。");
            }
        }
    } else {
        hint = Some(
            "尚未激活安全基线：可录入 wist-baseline 签名包并激活；未激活时 agentd 不会修改系统。",
        );
    }
    let view = BaselinesView {
        configured,
        package_id: active.as_ref().map(|row| row.package_id.clone()),
        package_version: package_version.clone(),
        generation: active.as_ref().map(|row| row.generation).unwrap_or(0),
        active: active.map(|row| ActiveBaselineView {
            package_id: row.package_id,
            package_version,
            generation: row.generation,
            activated_by: row.activated_by,
            activated_at: row.activated_at,
        }),
        baselines,
        activations: activation_views(activations),
        hint,
    };
    Json(view).into_response()
}

/// 验证副本后写指针 + 留痕（单事务在 store 内）。
#[allow(clippy::result_large_err)]
pub(super) async fn activate_recorded(
    state: &ApiState,
    package_id: &str,
    reason: &str,
    actor: &str,
) -> Result<(), Response> {
    if let Err(err) = verify_package_copy(&state.config, package_id) {
        return Err(record_error_response(err));
    }
    let activated_at = chrono::Utc::now().to_rfc3339();
    state
        .store
        .activate_baseline(&BaselineActivation {
            package_id,
            reason,
            requested_by: actor,
            created_at: &activated_at,
        })
        .await
        .map_err(|err| store_failure("切基线生效指针失败", err.display_chain()))?;
    Ok(())
}

/// `GET /api/v1/admin/baselines/status` 的过滤参数。
#[derive(Debug, Deserialize)]
pub struct BaselineStatusQuery {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub baseline_id: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
}

#[derive(Debug, Serialize)]
struct BaselineStatusView {
    agent_id: String,
    baseline_id: String,
    version: String,
    state: String,
    reason: Option<String>,
    steps: serde_json::Value,
    observed: serde_json::Value,
    tool_version: Option<String>,
    applied_at: Option<String>,
    observed_at: Option<String>,
    backup_ref: Option<String>,
    updated_at: String,
    stale: bool,
}

#[derive(Debug, Serialize)]
struct BaselineStatusesView {
    statuses: Vec<BaselineStatusView>,
    stale_after_seconds: i64,
    returned_at: String,
}

fn status_json(raw: &str) -> serde_json::Value {
    serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({}))
}

/// `GET /api/v1/admin/baselines/status`：每 agent × baseline 的最新状态（可按 baseline_id / state 过滤）。
pub async fn view_baseline_statuses(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Query(query): Query<BaselineStatusQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let agent_filter = query
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let baseline_id = query
        .baseline_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let state_filter = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let rows = match state.store.list_baseline_statuses(baseline_id).await {
        Ok(rows) => rows,
        Err(err) => return store_failure("读取基线状态失败", err.display_chain()),
    };
    let now = chrono::Utc::now();
    let statuses = rows
        .into_iter()
        .filter(|row| agent_filter.is_none_or(|wanted| row.agent_id == wanted))
        .filter(|row| state_filter.is_none_or(|wanted| row.state == wanted))
        .map(|row| {
            let stale = chrono::DateTime::parse_from_rfc3339(&row.updated_at)
                .map(|at| {
                    now.signed_duration_since(at.with_timezone(&chrono::Utc))
                        .num_seconds()
                        > BASELINE_STATUS_STALE_AFTER_SECONDS
                })
                .unwrap_or(true);
            BaselineStatusView {
                agent_id: row.agent_id,
                baseline_id: row.baseline_id,
                version: row.version,
                state: row.state,
                reason: row.reason,
                steps: status_json(&row.steps_json),
                observed: status_json(&row.observed_json),
                tool_version: row.tool_version,
                applied_at: row.applied_at,
                observed_at: row.observed_at,
                backup_ref: row.backup_ref,
                updated_at: row.updated_at,
                stale,
            }
        })
        .collect();
    Json(BaselineStatusesView {
        statuses,
        stale_after_seconds: BASELINE_STATUS_STALE_AFTER_SECONDS,
        returned_at: now.to_rfc3339(),
    })
    .into_response()
}

/// `GET /api/v1/admin/baselines/trust-anchor`：当前基线验签公钥（信任锚）。
pub async fn view_baseline_trust_anchor(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.baseline_trust_anchor().await {
        Ok(anchor) => Json(trust_anchor_view(anchor.as_ref())).into_response(),
        Err(err) => store_failure("读取基线验签公钥失败", err.display_chain()),
    }
}

/// `POST /api/v1/admin/baselines/trust-anchor`：录入 / 轮换基线验签公钥。
pub async fn record_baseline_trust_anchor(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<RecordBaselineTrustAnchorRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let actor = admin_actor(&state.config);
    match store_trust_anchor(&state, &input.public_key, None, "admin", "", &actor).await {
        Ok(anchor) => Json(trust_anchor_view(Some(&anchor))).into_response(),
        Err(response) => response,
    }
}
