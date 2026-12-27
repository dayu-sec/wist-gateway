//! 暴露面网络暴露等级（管理面单例设置）。
//!
//! 运维在管理面（`wist-gateway-web`「节点配置」页或本端点）设置网络暴露等级；
//! 网关在发起 `exposure` 调查时把它注入参数 `network_exposure_level`，agentd
//! 据此在报告 `exposure.reachability` 上写 `network_exposure_level` 与映射后的
//! `threat_level`（0 internet/high、1 office/medium、2 dev/low、
//! 3 prod/low、4 classified/none）。未设置 = `unknown`。
//!
//! `PUT` 写入等级；`DELETE` 清除设置（回到未配置）。不落部署配置、不依赖重启。

use axum::{
    Json,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::api::ApiState;
use crate::api::admin_auth::{admin_actor, require_admin_bearer};
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::infra::{
    DEFAULT_EXPOSURE_SETTINGS_ID, MAX_EXPOSURE_NETWORK_LEVEL, StoredExposureSettings,
};

#[derive(Debug, Serialize)]
pub struct ExposureSettingsView {
    /// 当前生效的网络暴露等级；`None` = 未设置（报告 `threat_level = unknown`）。
    pub network_level: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetExposureSettingsRequest {
    /// 0 互联网暴露 / 1 办公网暴露 / 2 开发网 / 3 生产网 / 4 机密网。
    pub network_level: u8,
}

fn view_of(stored: Option<StoredExposureSettings>) -> ExposureSettingsView {
    match stored {
        Some(settings) => ExposureSettingsView {
            network_level: Some(settings.network_level),
            updated_by: Some(settings.updated_by),
            updated_at: Some(settings.updated_at),
        },
        None => ExposureSettingsView {
            network_level: None,
            updated_by: None,
            updated_at: None,
        },
    }
}

/// 生效的网络暴露等级：读管理面设置；读失败只告警并按未配置（`None`）继续。
///
/// 等级是报告里的声明字段，不能因为一次设置读失败把调查下发打成 5xx。
pub(crate) async fn effective_network_exposure_level(state: &ApiState) -> Option<u8> {
    match state.store.get_exposure_settings().await {
        Ok(Some(settings)) => Some(settings.network_level),
        Ok(None) => None,
        Err(err) => {
            log::warn!(
                "event=ExposureSettingsReadFailed detail=\"failed to read exposure settings: {err}\""
            );
            None
        }
    }
}

/// `GET /api/v1/admin/exposure/settings`
pub async fn view_exposure_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.get_exposure_settings().await {
        Ok(stored) => Json(view_of(stored)).into_response(),
        Err(err) => ApiError::internal(
            codes::EXPOSURE_SETTINGS_UNAVAILABLE,
            "failed to load exposure settings",
            err,
        )
        .into_response(),
    }
}

/// `PUT /api/v1/admin/exposure/settings`
pub async fn update_exposure_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<SetExposureSettingsRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if input.network_level > MAX_EXPOSURE_NETWORK_LEVEL {
        return ApiError::bad_request(
            codes::EXPOSURE_SETTINGS_INVALID,
            format!(
                "network_level must be 0 (internet) / 1 (office) / 2 (dev) / 3 (prod) / 4 (classified), got {}",
                input.network_level
            ),
        )
        .into_response();
    }
    let settings = StoredExposureSettings {
        setting_id: DEFAULT_EXPOSURE_SETTINGS_ID.to_string(),
        network_level: input.network_level,
        updated_by: admin_actor(&state.config),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    if let Err(err) = state.store.save_exposure_settings(&settings).await {
        return ApiError::internal(
            codes::EXPOSURE_SETTINGS_UNAVAILABLE,
            "failed to save exposure settings",
            err,
        )
        .into_response();
    }
    Json(view_of(Some(settings))).into_response()
}

/// `DELETE /api/v1/admin/exposure/settings`
///
/// 清除设置：之后发起的 `exposure` 调查报告里 `threat_level = unknown`。
pub async fn clear_exposure_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Err(err) = state.store.clear_exposure_settings().await {
        return ApiError::internal(
            codes::EXPOSURE_SETTINGS_UNAVAILABLE,
            "failed to clear exposure settings",
            err,
        )
        .into_response();
    }
    Json(view_of(None)).into_response()
}
