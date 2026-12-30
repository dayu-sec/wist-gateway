//! 网关侧「安全基线包下发」通道（环回写入，B2）。
//!
//! 中心把 `wist-baseline` 包交给网关基线管理的意图，由宿主侧常驻 `wist-gwlinkd` 拉取后
//! **环回 POST** 到本端点。与 admin 端点 `POST /api/v1/admin/baselines/packages` 同内核
//! （`app::baseline::record_package` + `baseline_ops::activate_recorded`）。
//!
//! 环回（gwlinkd）：`POST /api/v1/gateway/baseline-package`（loopback-only）。

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use super::baseline_ops::{
    activate_recorded, baseline_error, record_error_response, store_failure, store_trust_anchor,
};
use super::knowledge_ops::DEFAULT_ACTOR;
use super::{ApiState, codes, rate_limit};
use crate::api::error::ApiError;

/// 中心交付基线包：`POST /api/v1/gateway/baseline-package`（loopback-only）。
pub async fn receive_baseline_package(
    State(state): State<ApiState>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<ReceiveBaselinePackageRequest>,
) -> Response {
    if !state.is_local_host_peer(client) {
        return ApiError::forbidden(
            codes::BASELINE_PACKAGE_LOOPBACK_ONLY,
            "baseline-package is loopback-only",
        )
        .into_response();
    }
    let actor = input
        .requested_by
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_ACTOR)
        .to_string();
    let expected_sha256 = input.sha256.trim();
    if expected_sha256.is_empty() {
        return baseline_error(
            StatusCode::BAD_REQUEST,
            codes::SHA256_REQUIRED,
            "期望摘要 sha256 必填（中心下发的载荷里应带 artifact_sha256）".to_string(),
        );
    }
    if let Some(origin) = input
        .origin
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        log::info!(
            "event=BaselinePackageReceivedByPush source={} origin={origin} activate={}",
            input.source,
            input.activate
        );
    }
    let recorded_at = chrono::Utc::now().to_rfc3339();
    let recorded = match crate::app::baseline::record_package(
        &state.config,
        &state.store,
        &input.source,
        Some(expected_sha256),
        &actor,
        &recorded_at,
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
    Json(ReceivedBaselinePackage {
        package_id: package.package_id.clone(),
        package_version: package.package_version.clone(),
        active: active.as_deref() == Some(package.package_id.as_str()),
    })
    .into_response()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReceiveBaselinePackageRequest {
    /// 网关能取的来源：gwlinkd 落地的容器内绝对路径。
    pub source: String,
    /// 期望摘要（裸 hex / `sha256:` 前缀）。
    pub sha256: String,
    /// 中心镜像地址（只留痕，网关不据此取包）。
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub activate: bool,
    #[serde(default)]
    pub requested_by: Option<String>,
}

#[derive(Debug, Serialize)]
struct ReceivedBaselinePackage {
    package_id: String,
    package_version: String,
    active: bool,
}

/// 中心交付基线验签公钥：`POST /api/v1/gateway/baseline-trust-anchor`（loopback-only）。
///
/// 公钥属于发布侧（wist-baseline 仓），不是现场配置项。中心可将其随制品登记，
/// 由 gwlinkd 环回同步到网关；网关校验 PEM 与可选指纹后存入单例信任锚。
pub async fn receive_baseline_trust_anchor(
    State(state): State<ApiState>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<ReceiveBaselineTrustAnchorRequest>,
) -> Response {
    if !state.is_local_host_peer(client) {
        return ApiError::forbidden(
            codes::BASELINE_TRUST_ANCHOR_LOOPBACK_ONLY,
            "baseline-trust-anchor is loopback-only",
        )
        .into_response();
    }
    let actor = input
        .requested_by
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_ACTOR)
        .to_string();
    let origin = input.origin.as_deref().unwrap_or("");
    let anchor = match store_trust_anchor(
        &state,
        &input.public_key,
        input.fingerprint.as_deref(),
        "center",
        origin,
        &actor,
    )
    .await
    {
        Ok(anchor) => anchor,
        Err(response) => return response,
    };
    Json(serde_json::json!({
        "configured": true,
        "fingerprint": anchor.fingerprint,
        "source": anchor.source,
        "source_ref": anchor.source_ref,
        "added_by": anchor.added_by,
        "added_at": anchor.added_at,
    }))
    .into_response()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReceiveBaselineTrustAnchorRequest {
    /// Ed25519 SPKI PEM（与 wist-baseline `keys/baseline-signing.pub.pem` 同一把）。
    pub public_key: String,
    /// 可选：中心给出的指纹（前 16 位或完整 sha256），不匹配即拒。
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// 中心镜像地址（只留痕）。
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub requested_by: Option<String>,
}
