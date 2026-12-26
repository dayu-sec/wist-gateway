//! 弱口令字典（独立字典库 `wist-weak-passwords`）的两个网关端点：
//!
//! 1. `POST /api/v1/gateway/weak-password-dictionary`（**环回**，gwlinkd 交付）：
//!    中心 `push-weak-password-dictionary` 计划 → gwlinkd 取包（它持中心信任）→ 落到投放目录 →
//!    环回到本端点。网关校验摘要、从 tar.gz 取 `weak-passwords.txt`、解析后落到
//!    `<state>/weak-password-dictionary/<sha256>.txt` + `current.json`，成为当前生效字典。
//! 2. `POST /api/v1/agent/weak-password-dictionary:poll`（agent mTLS 认证）：
//!    agentd 的 `weak-passwords` 调查启动时来问最新版本；带 `known_sha256` 且与当前一致时
//!    返回 `unchanged=true` 不下发正文。
//!
//! 字典不随 `wist-knowledge` 发布（独立组件 `wist-weak-passwords`，见新仓库 `wist-weak-passwords`）。
//! 安全边界：环回端点只给同机 gwlinkd；agent 端点只给通过身份认证的 agent；
//! 字典正文只走这两条通道，调查报告永不回传正文 / 命中口令 / `/etc/shadow` 哈希。

use axum::{
    Json,
    extract::{Extension, State},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use wist_contracts::API_VERSION_V1;

use crate::api::ApiState;
use crate::api::agent_ops::authenticate_agent;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::app::weak_password_dictionary::{
    WeakPasswordDictionaryMeta, load_active, normalize_version, parse_package_bytes, store_active,
};
use crate::infra::VerifiedAgentIdentity;

/// 与 agentd 约定的 `kind`（agentd 侧同名常量在 `control/weak_password_dictionary.rs`）。
const POLL_KIND: &str = "weak_password_dictionary";

/// 响应契约版本。规则同其它 `:poll`：同版本内只追加可忽略字段；
/// 改变判定语义（例如摘要算法）必须升 v2。golden 夹具：`tests/fixtures/weak_password_dictionary_response_v1.json`
///（agentd 侧同名）。
const SCHEMA_V1: &str = "wist.weak_password_dictionary/v1";

// ── agent 拉取 `:poll` ─────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollWeakPasswordDictionary {
    pub api_version: String,
    pub kind: String,
    pub agent_id: String,
    pub instance_id: String,
    /// agentd 本地缓存那份字典的 sha256；与当前一致时响应不带正文。
    #[serde(default)]
    pub known_sha256: Option<String>,
    /// 只是回声：与其它 `:poll` 端点保持一致（client 时间在这条路径上没有语义）。
    #[serde(default)]
    #[allow(dead_code)]
    pub requested_at: String,
}

#[derive(Debug, Serialize)]
pub struct WeakPasswordDictionaryReturned {
    /// 响应契约版本（见 [`SCHEMA_V1`]）。
    pub schema: String,
    pub api_version: String,
    pub kind: String,
    /// 网关当前是否存有弱口令字典。`false` 时其余可选字段缺省。
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<usize>,
    /// 字典制品版本（`wist-weak-passwords-<版本>` 或包内 manifest）；旧数据缺失时省略。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `known_sha256` 与当前摘要一致：`content` 不带，agentd 继续用本地缓存。
    pub unchanged: bool,
    /// 字典原文（`#` 注释保留；sha256 按它算）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    pub returned_at: String,
}

pub async fn poll_weak_password_dictionary(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<PollWeakPasswordDictionary>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != POLL_KIND {
        return ApiError::bad_request(
            codes::INVALID_WEAK_PASSWORD_DICTIONARY_POLL,
            "invalid weak password dictionary poll",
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

    let dir = state.config.weak_password_dictionary_dir();
    let Some((dictionary, meta)) = load_active(&dir) else {
        // 还没收到过字典：合法答案，不是错误（与 source-search-policy 同）。
        return Json(WeakPasswordDictionaryReturned {
            schema: SCHEMA_V1.to_string(),
            api_version: API_VERSION_V1.to_string(),
            kind: POLL_KIND.to_string(),
            available: false,
            sha256: None,
            entries: None,
            size: None,
            version: None,
            unchanged: false,
            content: None,
            returned_at: chrono::Utc::now().to_rfc3339(),
        })
        .into_response();
    };
    let known = input
        .known_sha256
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let unchanged = known == Some(dictionary.sha256.as_str());
    Json(WeakPasswordDictionaryReturned {
        schema: SCHEMA_V1.to_string(),
        api_version: API_VERSION_V1.to_string(),
        kind: POLL_KIND.to_string(),
        available: true,
        sha256: Some(dictionary.sha256.clone()),
        entries: Some(dictionary.entries.len()),
        size: Some(dictionary.size),
        version: meta.version,
        unchanged,
        content: if unchanged {
            None
        } else {
            Some(dictionary.content.clone())
        },
        returned_at: chrono::Utc::now().to_rfc3339(),
    })
    .into_response()
}

// ── 中心下发（环回交付）───────────────────────────────────────────────────

/// 中心交付载荷（与 gwlinkd `WeakPasswordDictionaryClient` 同一形状）。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiveWeakPasswordDictionaryRequest {
    /// 网关能取的来源：gwlinkd 落到容器内的绝对路径（如 `/packages/wist-weak-passwords-0.1.0.tar.gz`）。
    pub source: String,
    /// 中心给的期望摘要（裸 hex / `sha256:` 前缀）。
    pub sha256: String,
    /// 制品版本（中心从包名解析；缺省从包内 manifest 取）。
    #[serde(default)]
    pub version: Option<String>,
    /// 中心镜像地址（**provenance / 留痕**；网关不据此取包）。
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub requested_by: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ReceivedWeakPasswordDictionary {
    pub sha256: String,
    pub entries: usize,
    pub size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// 环回接收：校验摘要 → 解包取 `weak-passwords.txt` → 解析并设为当前生效字典。
///
/// 非环回请求一律 403（只给同机 gwlinkd 用，不对外暴露写通路）。
pub async fn receive_weak_password_dictionary(
    State(state): State<ApiState>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<ReceiveWeakPasswordDictionaryRequest>,
) -> Response {
    if !state.is_local_host_peer(client) {
        return ApiError::forbidden(
            codes::WEAK_PASSWORD_DICTIONARY_LOOPBACK_ONLY,
            "weak-password-dictionary is loopback-only",
        )
        .into_response();
    }
    match record_weak_password_dictionary_from_source(
        &state.config,
        &input.source,
        &input.sha256,
        input.version.as_deref(),
        input.origin.as_deref(),
        input.requested_by.as_deref(),
    ) {
        Ok(received) => Json(received).into_response(),
        Err(message) => {
            ApiError::bad_request(codes::WEAK_PASSWORD_DICTIONARY_INVALID, message).into_response()
        }
    }
}

/// 从网关可见的本地路径落一份字典（环回端点与测试共用）。
pub(crate) fn record_weak_password_dictionary_from_source(
    config: &crate::infra::AdminConfig,
    source: &str,
    expected_sha256: &str,
    version: Option<&str>,
    origin: Option<&str>,
    requested_by: Option<&str>,
) -> Result<ReceivedWeakPasswordDictionary, String> {
    let source = source.trim();
    if !source.starts_with('/') {
        return Err(format!(
            "source 必须是网关容器内的绝对路径（当前：{source:?}）"
        ));
    }
    let expected = expected_sha256
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(expected_sha256.trim())
        .to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("期望摘要 sha256 必填（64 位十六进制）".to_string());
    }
    let metadata =
        std::fs::metadata(source).map_err(|err| format!("读取来源失败 {source}：{err}"))?;
    if metadata.len() as usize > crate::app::weak_password_dictionary::MAX_PACKAGE_BYTES {
        return Err(format!(
            "制品过大：{} 字节（上限 {}）",
            metadata.len(),
            crate::app::weak_password_dictionary::MAX_PACKAGE_BYTES
        ));
    }
    let bytes = std::fs::read(source).map_err(|err| format!("读取来源失败 {source}：{err}"))?;
    let actual = crate::infra::bytes_sha256_hex(&bytes);
    if actual != expected {
        return Err(format!(
            "弱口令字典制品摘要不符：期望 {expected}，实际 {actual}"
        ));
    }
    let (dictionary, manifest_version) = parse_package_bytes(&bytes)?;
    let dir = config.weak_password_dictionary_dir();
    let meta = WeakPasswordDictionaryMeta {
        sha256: dictionary.sha256.clone(),
        entries: dictionary.entries.len(),
        size: dictionary.size,
        version: manifest_version.or_else(|| normalize_version(version)),
        origin: origin
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        source: Some(source.to_string()),
        requested_by: requested_by
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        received_at: chrono::Utc::now().to_rfc3339(),
    };
    store_active(&dir, &dictionary, &meta)?;
    log::info!(
        "event=WeakPasswordDictionaryReceived sha256={} entries={} size={} version={:?}",
        dictionary.sha256,
        dictionary.entries.len(),
        dictionary.size,
        meta.version
    );
    Ok(ReceivedWeakPasswordDictionary {
        sha256: dictionary.sha256,
        entries: dictionary.entries.len(),
        size: dictionary.size,
        version: meta.version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_response_shape_is_pinned_by_the_golden_fixture() {
        let golden = include_str!("../../tests/fixtures/weak_password_dictionary_response_v1.json");
        let expected: serde_json::Value = serde_json::from_str(golden).expect("golden fixture");
        let returned = WeakPasswordDictionaryReturned {
            schema: SCHEMA_V1.to_string(),
            api_version: API_VERSION_V1.to_string(),
            kind: POLL_KIND.to_string(),
            available: true,
            sha256: Some(crate::infra::bytes_sha256_hex(b"123456\npassword\n")),
            entries: Some(2),
            size: Some(16),
            version: Some("0.1.0".to_string()),
            unchanged: false,
            content: Some("123456\npassword\n".to_string()),
            returned_at: "2026-12-26T00:00:00Z".to_string(),
        };
        let actual = serde_json::to_value(&returned).expect("serialize");
        assert_eq!(actual, expected);
    }

    #[test]
    fn unchanged_response_omits_content() {
        let returned = WeakPasswordDictionaryReturned {
            schema: SCHEMA_V1.to_string(),
            api_version: API_VERSION_V1.to_string(),
            kind: POLL_KIND.to_string(),
            available: true,
            sha256: Some("abc".to_string()),
            entries: Some(2),
            size: Some(16),
            version: None,
            unchanged: true,
            content: None,
            returned_at: "t".to_string(),
        };
        let value = serde_json::to_value(&returned).expect("serialize");
        assert!(value.get("content").is_none());
        assert_eq!(value["unchanged"], true);
    }

    #[test]
    fn delivery_payload_shape_is_pinned() {
        let fixture = r#"{
            "source": "/packages/wist-weak-passwords-0.1.0.tar.gz",
            "sha256": "43eeddbd3868936e9412c9e30543225e79433538cfb4599e60670ed3ee569c43",
            "version": "0.1.0",
            "origin": "https://center.example/api/v1/releases/artifact/wist-weak-passwords/0.1.0/wist-weak-passwords-0.1.0.tar.gz",
            "requested_by": "wist-gwlinkd"
        }"#;
        let parsed: ReceiveWeakPasswordDictionaryRequest =
            serde_json::from_str(fixture).expect("parse delivery payload");
        assert_eq!(parsed.version.as_deref(), Some("0.1.0"));
        assert!(parsed.source.starts_with("/packages/"));
    }
}
