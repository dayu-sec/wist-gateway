//! Atlas 快照：环回接收（gwlinkd 投递）与第三方只读开放接口。
//!
//! 数据流：
//!
//! ```text
//! Atlas 推送服务 → Center 落文件
//! gwlinkd（mTLS）→ GET Center 网关面快照
//! gwlinkd → POST 本机环回 /api/v1/gateway/atlas-snapshot?kind=<kind>
//! 第三方服务 → GET /api/v1/open/atlas/snapshots/{kind}（Bearer `[open_data].api_token`）
//! ```
//!
//! - 写入口（loopback-only）：`POST /api/v1/gateway/atlas-snapshot?kind=<kind>`，body 原样字节；
//! - 读出口（第三方）：`GET /api/v1/open/atlas/snapshots/{kind}`，返回原样字节 + `ETag`。
//!
//! 落盘：`<state>/atlas-snapshots/<kind>.snapshot` 与 `<kind>.meta.json`（与 Center 同口径）。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as AxumPath, Query, State, rejection::BytesRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    ApiState, codes,
    error::ApiError,
    rate_limit::{self, OptionalConnectInfo},
};
use crate::infra::bytes_sha256_hex;

/// 单个快照的大小上限（与 Center / Atlas 写入口同档）。
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SEGMENT_LEN: usize = 64;
const MAX_CONTENT_TYPE_LEN: usize = 200;
const OPEN_DATA_AUTH_SCOPE: &str = "open_data";

#[derive(Debug, Deserialize)]
pub struct AtlasSnapshotQuery {
    kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotMeta {
    kind: String,
    sha256: String,
    bytes: u64,
    content_type: String,
    received_at: String,
}

/// gwlinkd 环回投递快照：`POST /api/v1/gateway/atlas-snapshot?kind=<kind>`。
pub async fn receive_atlas_snapshot(
    State(state): State<ApiState>,
    OptionalConnectInfo(client): OptionalConnectInfo,
    headers: HeaderMap,
    Query(query): Query<AtlasSnapshotQuery>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if !state.is_local_host_peer(client) {
        return ApiError::forbidden(
            codes::ATLAS_SNAPSHOT_LOOPBACK_ONLY,
            "atlas-snapshot is loopback-only",
        )
        .into_response();
    }
    let kind = match require_safe_segment(query.kind.as_deref()) {
        Ok(kind) => kind,
        Err(message) => {
            return ApiError::bad_request(codes::ATLAS_SNAPSHOT_KIND_INVALID, message)
                .into_response();
        }
    };
    let body = match body {
        Ok(body) => body,
        Err(rejection) => {
            let status = rejection.into_response().status();
            let code = if status == StatusCode::PAYLOAD_TOO_LARGE {
                codes::ATLAS_SNAPSHOT_TOO_LARGE
            } else {
                codes::INVALID_REQUEST_BODY
            };
            let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
                "snapshot body exceeds the size limit"
            } else {
                "invalid request body"
            };
            return ApiError::handled(status, code, message).into_response();
        }
    };
    if body.is_empty() {
        return ApiError::bad_request(codes::ATLAS_SNAPSHOT_EMPTY, "snapshot body is empty")
            .into_response();
    }

    let sha256 = bytes_sha256_hex(&body);
    if let Some(expected) = headers
        .get("x-snapshot-sha256")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .map(|value| value.strip_prefix("sha256:").unwrap_or(value))
        .map(str::to_ascii_lowercase)
        .filter(|value| !value.is_empty())
        && expected != sha256
    {
        return ApiError::bad_request(
            codes::ATLAS_SNAPSHOT_DIGEST_MISMATCH,
            "x-snapshot-sha256 does not match the body",
        )
        .into_response();
    }

    let bytes_len = body.len() as u64;
    let content_type = content_type_from_headers(&headers);
    let (data_path, meta_path) = snapshot_paths(&state.config.atlas_snapshot_dir(), &kind);

    if let Ok(existing) = read_meta(&meta_path)
        && existing.sha256 == sha256
        && existing.bytes == bytes_len
        && data_path.is_file()
    {
        log::info!("event=AtlasSnapshotUnchanged kind={kind} sha256={sha256} bytes={bytes_len}");
        return Json(json!({
            "kind": kind,
            "sha256": sha256,
            "bytes": bytes_len,
            "content_type": existing.content_type,
            "received_at": existing.received_at,
            "changed": false,
        }))
        .into_response();
    }

    if let Err(err) = write_atomic(&data_path, &body) {
        return ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::ATLAS_SNAPSHOT_STORE_FAILED,
            "failed to store atlas snapshot",
            format!("write {}: {err}", data_path.display()),
        )
        .into_response();
    }

    let received_at = chrono::Utc::now().to_rfc3339();
    let meta = SnapshotMeta {
        kind: kind.clone(),
        sha256: sha256.clone(),
        bytes: bytes_len,
        content_type: content_type.clone(),
        received_at: received_at.clone(),
    };
    let meta_bytes = match serde_json::to_vec_pretty(&meta) {
        Ok(bytes) => bytes,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::ATLAS_SNAPSHOT_STORE_FAILED,
                "failed to encode atlas snapshot metadata",
                err,
            )
            .into_response();
        }
    };
    if let Err(err) = write_atomic(&meta_path, &meta_bytes) {
        return ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::ATLAS_SNAPSHOT_STORE_FAILED,
            "failed to store atlas snapshot metadata",
            format!("write {}: {err}", meta_path.display()),
        )
        .into_response();
    }

    log::info!("event=AtlasSnapshotStored kind={kind} sha256={sha256} bytes={bytes_len}");
    Json(json!({
        "kind": kind,
        "sha256": sha256,
        "bytes": bytes_len,
        "content_type": content_type,
        "received_at": received_at,
        "changed": true,
    }))
    .into_response()
}

/// 第三方读取快照：`GET /api/v1/open/atlas/snapshots/{kind}`。
pub async fn get_open_atlas_snapshot(
    State(state): State<ApiState>,
    OptionalConnectInfo(client): OptionalConnectInfo,
    headers: HeaderMap,
    AxumPath(kind): AxumPath<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_open_data_bearer(&state, &headers, &client_key) {
        return response;
    }
    let kind = match require_safe_segment(Some(&kind)) {
        Ok(kind) => kind,
        Err(message) => {
            return ApiError::bad_request(codes::ATLAS_SNAPSHOT_KIND_INVALID, message)
                .into_response();
        }
    };

    let (data_path, meta_path) = snapshot_paths(&state.config.atlas_snapshot_dir(), &kind);
    let bytes = match fs::read(&data_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return ApiError::not_found(
                codes::ATLAS_SNAPSHOT_NOT_FOUND,
                "no atlas snapshot stored for this kind",
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::ATLAS_SNAPSHOT_STORE_FAILED,
                "failed to read atlas snapshot",
                format!("read {}: {err}", data_path.display()),
            )
            .into_response();
        }
    };

    let meta = read_meta(&meta_path).ok();
    let sha256 = bytes_sha256_hex(&bytes);
    let etag = format!("\"{sha256}\"");
    if if_none_match(&headers, &sha256) {
        let mut response = Response::new(axum::body::Body::empty());
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        if let Ok(value) = HeaderValue::from_str(&etag) {
            response.headers_mut().insert(header::ETAG, value);
        }
        return response;
    }

    let content_type = meta
        .as_ref()
        .map(|meta| meta.content_type.as_str())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("application/json");
    let mut response = Response::new(axum::body::Body::from(bytes));
    let out_headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(content_type) {
        out_headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = HeaderValue::from_str(&etag) {
        out_headers.insert(header::ETAG, value);
    }
    if let Some(received_at) = meta.as_ref().map(|meta| meta.received_at.as_str())
        && let Ok(value) = HeaderValue::from_str(received_at)
    {
        out_headers.insert("x-received-at", value);
    }
    response
}

/// `[open_data].api_token` 的 Bearer 鉴权；未配置 → 503（fail-closed）。
#[allow(clippy::result_large_err)]
fn require_open_data_bearer(
    state: &ApiState,
    headers: &HeaderMap,
    client_key: &str,
) -> Result<(), Response> {
    if let Some(response) = rate_limit::check_rate_limit(state, client_key, OPEN_DATA_AUTH_SCOPE) {
        return Err(response);
    }
    let Some(expected_hash) = state.config.open_data_api_token_hash.as_deref() else {
        return Err(ApiError::unavailable(
            codes::OPEN_DATA_API_DISABLED,
            "open data API is not configured",
        )
        .into_response());
    };
    let Some(token) = wist_auth::bearer_token(headers) else {
        return Err(ApiError::unauthorized(
            codes::MISSING_OPEN_DATA_BEARER_TOKEN,
            "missing open data bearer token",
        )
        .into_response());
    };
    if !wist_auth::token_matches(token, expected_hash) {
        rate_limit::record_auth_failure(state, client_key, OPEN_DATA_AUTH_SCOPE);
        return Err(ApiError::unauthorized(
            codes::INVALID_OPEN_DATA_BEARER_TOKEN,
            "invalid open data bearer token",
        )
        .into_response());
    }
    rate_limit::clear_auth_failures(state, client_key, OPEN_DATA_AUTH_SCOPE);
    Ok(())
}

fn snapshot_paths(snapshot_dir: &Path, kind: &str) -> (PathBuf, PathBuf) {
    (
        snapshot_dir.join(format!("{kind}.snapshot")),
        snapshot_dir.join(format!("{kind}.meta.json")),
    )
}

fn require_safe_segment(value: Option<&str>) -> Result<String, String> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Err("kind is required".to_string());
    };
    if !is_safe_segment(value) {
        return Err(format!(
            "kind must be 1..={MAX_SEGMENT_LEN} ascii letters/digits/./_/- and must not start with a dot"
        ));
    }
    Ok(value.to_string())
}

fn is_safe_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SEGMENT_LEN
        && !value.starts_with('.')
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn content_type_from_headers(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(MAX_CONTENT_TYPE_LEN).collect())
        .unwrap_or_else(|| "application/json".to_string())
}

fn read_meta(path: &Path) -> std::io::Result<SnapshotMeta> {
    let text = fs::read_to_string(path)?;
    serde_json::from_str(&text)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

/// 同目录临时文件 → fsync → rename：读方永远看不到半文件。
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("snapshot");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{name}.tmp.{}.{nanos}", std::process::id()));
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn if_none_match(headers: &HeaderMap, sha256: &str) -> bool {
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    raw.split(',').any(|part| {
        let candidate = part.trim().trim_start_matches("W/").trim();
        candidate == "*" || candidate.trim_matches('"') == sha256
    })
}

pub fn snapshot_body_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_SNAPSHOT_BYTES)
}
