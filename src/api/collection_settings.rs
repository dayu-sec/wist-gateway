//! 采集运行时设置（D6）：`auto_baseline_enabled` 的管理面读取与切换。
//!
//! 启动配置 `[collection] auto_baseline_enabled` 是默认值；本端点在库里落一份
//! 单例覆盖，让运维**不重启网关**就能开关自动基线。语义与配置一致：
//! 关闭只停新建自动授权与自动重算 spec，不撤回已有 `auto_baseline` 工作，也不影响
//! 人工 / 关键服务授权。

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
use crate::infra::{DEFAULT_COLLECTION_SETTINGS_ID, StoredCollectionSettings};

#[derive(Debug, Serialize)]
pub struct CollectionSettingsView {
    pub auto_baseline_enabled: bool,
    /// 生效值来源：`store`（管理面覆盖）| `config`（启动配置默认值）。
    pub source: &'static str,
    /// 启动配置里的默认值（页面提示「未覆盖时回落到此」）。
    pub config_default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCollectionSettingsRequest {
    pub auto_baseline_enabled: bool,
}

fn view_of(state: &ApiState, stored: Option<StoredCollectionSettings>) -> CollectionSettingsView {
    match stored {
        Some(settings) => CollectionSettingsView {
            auto_baseline_enabled: settings.auto_baseline_enabled,
            source: "store",
            config_default: state.config.auto_baseline_enabled,
            updated_by: Some(settings.updated_by),
            updated_at: Some(settings.updated_at),
        },
        None => CollectionSettingsView {
            auto_baseline_enabled: state.config.auto_baseline_enabled,
            source: "config",
            config_default: state.config.auto_baseline_enabled,
            updated_by: None,
            updated_at: None,
        },
    }
}

/// 生效的 `auto_baseline_enabled`：管理面覆盖优先，读不到时回落到启动配置。
///
/// 失败只告警不拒服务：自动基线是“开箱更顺”，不能因为一次设置读失败把上报打成 5xx。
pub(crate) async fn auto_baseline_enabled(state: &ApiState) -> bool {
    match state.store.get_collection_settings().await {
        Ok(Some(settings)) => settings.auto_baseline_enabled,
        Ok(None) => state.config.auto_baseline_enabled,
        Err(err) => {
            log::warn!("warn collection settings read failed: {err}");
            state.config.auto_baseline_enabled
        }
    }
}

/// `GET /api/v1/admin/collection/settings`
pub async fn view_collection_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.get_collection_settings().await {
        Ok(stored) => Json(view_of(&state, stored)).into_response(),
        Err(err) => ApiError::internal(
            codes::COLLECTION_SETTINGS_UNAVAILABLE,
            "failed to load collection settings",
            err,
        )
        .into_response(),
    }
}

/// `PUT /api/v1/admin/collection/settings`
pub async fn update_collection_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<UpdateCollectionSettingsRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let settings = StoredCollectionSettings {
        setting_id: DEFAULT_COLLECTION_SETTINGS_ID.to_string(),
        auto_baseline_enabled: input.auto_baseline_enabled,
        updated_by: admin_actor(&state.config),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    if let Err(err) = state.store.save_collection_settings(&settings).await {
        return ApiError::internal(
            codes::COLLECTION_SETTINGS_UNAVAILABLE,
            "failed to save collection settings",
            err,
        )
        .into_response();
    }
    Json(view_of(&state, Some(settings))).into_response()
}
