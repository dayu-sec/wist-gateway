//! 办公灯塔运行态开关（管理面单例设置）。
//!
//! 运维在管理面（`wist-gateway-web`「节点配置」页）开启/关闭本网关集成的办公灯塔：
//! `enabled = false` 时网关自述面带出 `light_enabled = false`，gwlinkd 上报中心后，
//! 中心不再向本网关的办公灯塔入队许可，并拒绝其拉取。切换只改运行态、不重启任何服务。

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
use crate::infra::{DEFAULT_LIGHT_SETTINGS_ID, StoredLightSettings};

#[derive(Debug, Serialize)]
pub struct LightSettingsView {
    /// 当前是否启用办公灯塔（未设置时默认开启）。
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetLightSettingsRequest {
    pub enabled: bool,
}

fn view_of(stored: Option<StoredLightSettings>) -> LightSettingsView {
    match stored {
        Some(settings) => LightSettingsView {
            enabled: settings.enabled,
            updated_by: Some(settings.updated_by),
            updated_at: Some(settings.updated_at),
        },
        None => LightSettingsView {
            enabled: true,
            updated_by: None,
            updated_at: None,
        },
    }
}

/// 生效的办公灯塔开关：读管理面设置；未设置或读失败默认开启。
pub(crate) async fn effective_light_enabled(state: &ApiState) -> bool {
    match state.store.get_light_settings().await {
        Ok(Some(settings)) => settings.enabled,
        Ok(None) => true,
        Err(err) => {
            log::warn!(
                "event=LightSettingsReadFailed detail=\"failed to read light settings: {err}\""
            );
            true
        }
    }
}

/// `GET /api/v1/admin/light/settings`
pub async fn view_light_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.get_light_settings().await {
        Ok(stored) => Json(view_of(stored)).into_response(),
        Err(err) => ApiError::internal(
            codes::LIGHT_SETTINGS_UNAVAILABLE,
            "failed to load light settings",
            err,
        )
        .into_response(),
    }
}

/// `PUT /api/v1/admin/light/settings`
pub async fn update_light_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<SetLightSettingsRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let settings = StoredLightSettings {
        setting_id: DEFAULT_LIGHT_SETTINGS_ID.to_string(),
        enabled: input.enabled,
        updated_by: admin_actor(&state.config),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    if let Err(err) = state.store.save_light_settings(&settings).await {
        return ApiError::internal(
            codes::LIGHT_SETTINGS_UNAVAILABLE,
            "failed to save light settings",
            err,
        )
        .into_response();
    }
    Json(view_of(Some(settings))).into_response()
}
