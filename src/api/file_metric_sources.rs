//! 通用文件指标来源的管理面 API（`ApplicationMetrics` 面的按主机配置来源）。
//!
//! 把来源配置物化成一份标准 `StandingWork`（`family = ApplicationMetrics`，来源
//! kind = `FileMetrics`），复用现有 work poll 通道下发给 agentd。agentd 不读本机配置，
//! 也不认识 wparse。
//!
//! 配置即授权：写入/删除来源即同步物化/刷新/撤销该面的常驻工作；旧版本使用过的
//! `CustomMetrics` 工作会在下一次写入时迁移到新面名。
//!
//! 约束：
//! - 路径必须在 `[collection] allowed_source_roots` 内；
//! - 指标名、值、时间戳、label 都由来源记录和配置决定，网关不解释语义。

use std::collections::BTreeMap;
use std::path::Path as StdPath;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use wist_contracts::work::{
    FileMetricsSource, WORK_SPEC_SCHEMA_VERSION_V2, WorkSpec, WorkSpecSourceV2, WorkSpecUnitV2,
    WorkSpecV2,
};

use crate::api::ApiState;
use crate::api::admin_auth::require_admin_bearer;
use crate::api::admin_ops::agent_not_found_response;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::app::log_source::{is_under_roots, normalize_dir, sensitive_dir_reason};
use crate::infra::StandingWork;

pub(crate) const FILE_METRICS_FAMILY: &str = crate::app::work::APPLICATION_METRICS_FAMILY;
/// 旧版本写过的 family（仅做迁移兼容）。
pub(crate) const LEGACY_FILE_METRICS_FAMILY: &str = "CustomMetrics";

pub(crate) fn is_file_metrics_family(family: &str) -> bool {
    family == FILE_METRICS_FAMILY || family == LEGACY_FILE_METRICS_FAMILY
}

fn validate_source_id(source_id: &str) -> Result<String, String> {
    let value = source_id.trim();
    if value.is_empty() || value.len() > 64 {
        return Err("source_id 不能为空且长度 ≤ 64".to_string());
    }
    let mut chars = value.chars();
    let first = chars.next().expect("non-empty");
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(format!("source_id 必须以小写字母或数字开头，got {value:?}"));
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    {
        return Err(format!(
            "source_id 只允许小写字母、数字与 `-`，got {value:?}"
        ));
    }
    Ok(value.to_string())
}

fn normalize_file_path(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("path 不能为空".to_string());
    }
    if value.contains('\0') || value.chars().any(char::is_control) {
        return Err("path 不能含控制字符".to_string());
    }
    if !value.starts_with('/') {
        return Err(format!("path 必须是绝对路径，got {value:?}"));
    }
    if value.contains('\\') {
        return Err(format!("path 不支持 Windows 分隔符，got {value:?}"));
    }
    if value.split('/').any(|segment| segment == "..") {
        return Err(format!("path 不能含 `..`，got {value:?}"));
    }
    let path = StdPath::new(value);
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(format!("path 缺少文件名，got {value:?}"));
    };
    if name.contains(['*', '?', '[', ']']) {
        return Err(format!("path 不支持通配符，got {value:?}"));
    }
    let Some(parent) = path.parent().and_then(|parent| parent.to_str()) else {
        return Err(format!("path 缺少父目录，got {value:?}"));
    };
    let parent = normalize_dir(parent)?;
    Ok(format!("{parent}/{name}"))
}

fn validate_source(
    input: &FileMetricsSource,
    roots: &[String],
) -> Result<FileMetricsSource, String> {
    let path = normalize_file_path(&input.path)?;
    if !is_under_roots(&path, roots) {
        return Err(format!(
            "path {path} 不在 allowed_source_roots {roots:?} 内"
        ));
    }
    if let Some(parent) = StdPath::new(&path).parent().and_then(|p| p.to_str())
        && let Some(reason) = sensitive_dir_reason(parent)
    {
        return Err(format!("path {path} 命中硬黑名单（{reason}）"));
    }
    let mut source = input.clone();
    source.path = path;
    source.validate()?;
    Ok(source)
}

pub(crate) fn parse_sources(spec: &str) -> BTreeMap<String, FileMetricsSource> {
    let mut sources = BTreeMap::new();
    let Ok(parsed) = WorkSpec::parse_any(spec) else {
        return sources;
    };
    for unit in parsed.units {
        if unit.capability != "collect_metrics" {
            continue;
        }
        let Some(source_id) = unit
            .unit_id
            .strip_prefix(crate::app::work::APPLICATION_METRICS_UNIT_PREFIX)
        else {
            continue;
        };
        for source in unit.sources {
            if source.kind != "FileMetrics" {
                continue;
            }
            if let Some(config) = source.file_metrics {
                sources.insert(source_id.to_string(), config);
            }
        }
    }
    sources
}

pub(crate) fn build_spec(sources: &BTreeMap<String, FileMetricsSource>) -> Result<String, String> {
    let mut units = Vec::with_capacity(sources.len());
    for (source_id, source) in sources {
        units.push(WorkSpecUnitV2 {
            unit_id: crate::app::work::application_metrics_unit_id(source_id),
            capability: "collect_metrics".to_string(),
            rule_ref: String::new(),
            requires_privilege: "none".to_string(),
            sources: vec![WorkSpecSourceV2::FileMetrics {
                path: source.path.clone(),
                interval: source.interval.clone(),
                format: source.format.clone(),
                name_field: source.name_field.clone(),
                value_field: source.value_field.clone(),
                timestamp_field: source.timestamp_field.clone(),
                label_fields: source.label_fields.clone(),
                startup_position: source.startup_position.clone(),
            }],
        });
    }
    WorkSpecV2 {
        schema_version: WORK_SPEC_SCHEMA_VERSION_V2.to_string(),
        units,
    }
    .encode()
    .map_err(|err| err.to_string())
}

#[derive(Debug, Serialize)]
pub struct FileMetricSourceView {
    pub source_id: String,
    pub path: String,
    pub interval: String,
    pub format: String,
    pub name_field: String,
    pub value_field: String,
    pub timestamp_field: Option<String>,
    pub label_fields: Vec<String>,
    pub startup_position: String,
}

#[derive(Debug, Serialize)]
pub struct FileMetricSourceList {
    pub agent_id: String,
    pub allowed_source_roots: Vec<String>,
    pub work_status: String,
    pub sources: Vec<FileMetricSourceView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertFileMetricSourceRequest {
    pub path: String,
    #[serde(default = "default_interval")]
    pub interval: String,
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default = "default_name_field")]
    pub name_field: String,
    #[serde(default = "default_value_field")]
    pub value_field: String,
    #[serde(default = "default_timestamp_field")]
    pub timestamp_field: Option<String>,
    #[serde(default)]
    pub label_fields: Vec<String>,
    #[serde(default = "default_startup_position")]
    pub startup_position: String,
}

fn default_interval() -> String {
    "15s".to_string()
}
fn default_format() -> String {
    "jsonl".to_string()
}
fn default_name_field() -> String {
    "__name__".to_string()
}
fn default_value_field() -> String {
    "values".to_string()
}
fn default_timestamp_field() -> Option<String> {
    Some("ts".to_string())
}
fn default_startup_position() -> String {
    "tail".to_string()
}

impl From<(String, FileMetricsSource)> for FileMetricSourceView {
    fn from((source_id, source): (String, FileMetricsSource)) -> Self {
        Self {
            source_id,
            path: source.path,
            interval: source.interval,
            format: source.format,
            name_field: source.name_field,
            value_field: source.value_field,
            timestamp_field: source.timestamp_field,
            label_fields: source.label_fields,
            startup_position: source.startup_position,
        }
    }
}

pub(crate) async fn load_work(
    state: &ApiState,
    agent_id: &str,
) -> Result<Option<StandingWork>, crate::infra::StoreError> {
    let works = state.store.list_standing_work(agent_id).await?;
    if let Some(work) = works.iter().find(|work| work.family == FILE_METRICS_FAMILY) {
        return Ok(Some(work.clone()));
    }
    Ok(works
        .into_iter()
        .find(|work| work.family == LEGACY_FILE_METRICS_FAMILY))
}

async fn save_work(
    state: &ApiState,
    agent_id: &str,
    existing: Option<&StandingWork>,
    sources: &BTreeMap<String, FileMetricsSource>,
    revoked: bool,
) -> Result<StandingWork, Response> {
    let now = chrono::Utc::now().to_rfc3339();
    let spec = build_spec(sources).map_err(|detail| {
        ApiError::internal(
            codes::FILE_METRIC_SOURCE_STORE_FAILED,
            "failed to build file metrics spec",
            detail,
        )
        .into_response()
    })?;
    let work = StandingWork {
        work_id: existing
            .map(|work| work.work_id.clone())
            .unwrap_or_else(|| format!("work-{agent_id}-{FILE_METRICS_FAMILY}")),
        agent_id: agent_id.to_string(),
        family: FILE_METRICS_FAMILY.to_string(),
        spec,
        catalog_version: state
            .knowledge()
            .content
            .as_deref()
            .map(|content| content.catalog_version)
            .unwrap_or_else(|| existing.map(|work| work.catalog_version).unwrap_or(0)),
        plan_version: existing.map(|work| work.plan_version + 1).unwrap_or(1),
        effective_from: existing
            .map(|work| work.effective_from.clone())
            .unwrap_or_else(|| now.clone()),
        status: if revoked { "revoked" } else { "active" }.to_string(),
        grant_origin: "admin".to_string(),
        spec_origin: wist_contracts::work::spec_origin::HOST_CONFIG.to_string(),
        updated_by: "admin".to_string(),
        updated_at: now.clone(),
    };
    state.store.save_standing_work(&work).await.map_err(|err| {
        ApiError::internal(
            codes::FILE_METRIC_SOURCE_STORE_FAILED,
            "failed to store file metrics work",
            err,
        )
        .into_response()
    })?;
    // 迁移兼容：若同机还存在另一条旧 family 的常驻工作，避免它继续以旧 spec 下发
    // （与刚保存的这条形成重复采集），在这里一并撤回。
    if let Ok(works) = state.store.list_standing_work(agent_id).await {
        for mut other in works {
            if other.work_id == work.work_id
                || !is_file_metrics_family(&other.family)
                || other.status == "revoked"
            {
                continue;
            }
            other.status = "revoked".to_string();
            other.updated_at = now.clone();
            if let Err(err) = state.store.save_standing_work(&other).await {
                log::warn!(
                    "warn failed to retire duplicate file metrics work agent_id={agent_id} work_id={} err={err}",
                    other.work_id
                );
            }
        }
    }
    state
        .store
        .next_work_sequence(agent_id, &work.updated_at)
        .await
        .map_err(|err| {
            ApiError::internal(
                codes::WORK_SEQUENCE_BUMP_FAILED,
                "failed to bump work sequence",
                err,
            )
            .into_response()
        })?;
    Ok(work)
}

pub async fn list_file_metric_sources(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(agent_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let work = match load_work(&state, &agent_id).await {
        Ok(work) => work,
        Err(err) => {
            return ApiError::internal(
                codes::FILE_METRIC_SOURCE_UNAVAILABLE,
                "failed to load file metrics work",
                err,
            )
            .into_response();
        }
    };
    let sources = work
        .as_ref()
        .map(|work| parse_sources(&work.spec))
        .unwrap_or_default();
    Json(FileMetricSourceList {
        agent_id,
        allowed_source_roots: state.config.allowed_source_roots.clone(),
        work_status: work
            .as_ref()
            .map(|work| work.status.clone())
            .unwrap_or_else(|| "none".to_string()),
        sources: sources
            .into_iter()
            .map(FileMetricSourceView::from)
            .collect(),
    })
    .into_response()
}

pub async fn put_file_metric_source(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path((agent_id, source_id)): Path<(String, String)>,
    Json(input): Json<UpsertFileMetricSourceRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let source_id = match validate_source_id(&source_id) {
        Ok(source_id) => source_id,
        Err(message) => {
            return ApiError::bad_request(codes::FILE_METRIC_SOURCE_INVALID, message)
                .into_response();
        }
    };
    let config = FileMetricsSource {
        path: input.path,
        interval: input.interval,
        format: input.format,
        name_field: input.name_field,
        value_field: input.value_field,
        timestamp_field: input.timestamp_field,
        label_fields: input.label_fields,
        startup_position: input.startup_position,
    };
    let config = match validate_source(&config, &state.config.allowed_source_roots) {
        Ok(config) => config,
        Err(message) => {
            return ApiError::bad_request(codes::FILE_METRIC_SOURCE_INVALID, message)
                .into_response();
        }
    };
    let existing = match load_work(&state, &agent_id).await {
        Ok(work) => work,
        Err(err) => {
            return ApiError::internal(
                codes::FILE_METRIC_SOURCE_UNAVAILABLE,
                "failed to load file metrics work",
                err,
            )
            .into_response();
        }
    };
    let mut sources = existing
        .as_ref()
        .map(|work| parse_sources(&work.spec))
        .unwrap_or_default();
    sources.insert(source_id, config);
    match save_work(&state, &agent_id, existing.as_ref(), &sources, false).await {
        Ok(_) => Json(FileMetricSourceList {
            agent_id,
            allowed_source_roots: state.config.allowed_source_roots.clone(),
            work_status: "active".to_string(),
            sources: sources
                .into_iter()
                .map(FileMetricSourceView::from)
                .collect(),
        })
        .into_response(),
        Err(response) => response,
    }
}

pub async fn delete_file_metric_source(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path((agent_id, source_id)): Path<(String, String)>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let source_id = match validate_source_id(&source_id) {
        Ok(source_id) => source_id,
        Err(message) => {
            return ApiError::bad_request(codes::FILE_METRIC_SOURCE_INVALID, message)
                .into_response();
        }
    };
    let existing = match load_work(&state, &agent_id).await {
        Ok(Some(work)) => work,
        Ok(None) => {
            return ApiError::not_found(
                codes::FILE_METRIC_SOURCE_NOT_FOUND,
                format!("file metric source {source_id:?} not found"),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal(
                codes::FILE_METRIC_SOURCE_UNAVAILABLE,
                "failed to load file metrics work",
                err,
            )
            .into_response();
        }
    };
    let mut sources = parse_sources(&existing.spec);
    if sources.remove(&source_id).is_none() {
        return ApiError::not_found(
            codes::FILE_METRIC_SOURCE_NOT_FOUND,
            format!("file metric source {source_id:?} not found"),
        )
        .into_response();
    }
    let revoked = sources.is_empty();
    match save_work(&state, &agent_id, Some(&existing), &sources, revoked).await {
        Ok(_) => Json(FileMetricSourceList {
            agent_id,
            allowed_source_roots: state.config.allowed_source_roots.clone(),
            work_status: if revoked { "revoked" } else { "active" }.to_string(),
            sources: sources
                .into_iter()
                .map(FileMetricSourceView::from)
                .collect(),
        })
        .into_response(),
        Err(response) => response,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> FileMetricsSource {
        FileMetricsSource {
            path: "/var/lib/wparse/data/out_dat/monitor.jsonl".to_string(),
            interval: "15s".to_string(),
            format: "jsonl".to_string(),
            name_field: "__name__".to_string(),
            value_field: "values".to_string(),
            timestamp_field: Some("ts".to_string()),
            label_fields: vec!["sink_group".to_string(), "sink_name".to_string()],
            startup_position: "tail".to_string(),
        }
    }

    #[test]
    fn file_metric_spec_round_trips_through_standing_work_spec() {
        let mut sources = BTreeMap::new();
        sources.insert("wparse-monitor".to_string(), sample());
        let spec = build_spec(&sources).expect("build spec");
        let parsed = parse_sources(&spec);
        assert_eq!(parsed.get("wparse-monitor"), sources.get("wparse-monitor"));
    }

    #[test]
    fn source_path_must_be_absolute_plain_and_under_roots() {
        assert!(normalize_file_path("relative.jsonl").is_err());
        assert!(normalize_file_path("/var/lib/../etc/monitor.jsonl").is_err());
        assert!(normalize_file_path("/var/lib/*/monitor.jsonl").is_err());
        assert_eq!(
            normalize_file_path(" /var/lib/wparse/monitor.jsonl ").unwrap(),
            "/var/lib/wparse/monitor.jsonl"
        );
        let roots = vec!["/var/lib/wparse".to_string()];
        assert!(validate_source(&sample(), &roots).is_ok());
        let mut outside = sample();
        outside.path = "/etc/monitor.jsonl".to_string();
        assert!(validate_source(&outside, &roots).is_err());
    }
}
