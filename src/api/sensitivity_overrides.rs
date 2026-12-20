//! 租户运行时敏感度策略覆盖（D9）：按内容形态的策略档下限（只收紧）。
//!
//! 知识库 `sensitivity-policy.toml` 给的是全局基线；租户运行时只能在其上**收紧**。
//! 生效值 = `tighter(面/单元派生档, min_tier)`，所以无论这里写什么，都不会让数据
//! 比面声明更宽。每次写入保留操作人与时间作审计。

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::api::ApiState;
use crate::api::admin_auth::{admin_actor, require_admin_bearer};
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::infra::StoredSensitivityTenantOverride;
use wist_contracts::sensitivity::policy_tier;
use wist_contracts::work::content_kind;

#[derive(Debug, Serialize)]
pub struct SensitivityOverrideView {
    pub content_kind: String,
    pub min_tier: String,
    pub updated_by: String,
    pub updated_at: String,
}

impl From<StoredSensitivityTenantOverride> for SensitivityOverrideView {
    fn from(row: StoredSensitivityTenantOverride) -> Self {
        Self {
            content_kind: row.content_kind,
            min_tier: row.min_tier,
            updated_by: row.updated_by,
            updated_at: row.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SensitivityOverrideList {
    pub tenant_id: String,
    pub overrides: Vec<SensitivityOverrideView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSensitivityOverrideRequest {
    pub min_tier: String,
}

/// `GET /api/v1/admin/collection/sensitivity-overrides`
pub async fn view_sensitivity_overrides(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.list_sensitivity_tenant_overrides().await {
        Ok(rows) => Json(SensitivityOverrideList {
            tenant_id: state.config.tenant_id.clone(),
            overrides: rows.into_iter().map(Into::into).collect(),
        })
        .into_response(),
        Err(err) => ApiError::internal(
            codes::COLLECTION_SENSITIVITY_OVERRIDE_UNAVAILABLE,
            "failed to load sensitivity tenant overrides",
            err,
        )
        .into_response(),
    }
}

/// `PUT /api/v1/admin/collection/sensitivity-overrides/{content_kind}`
pub async fn update_sensitivity_override(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(content_kind_value): Path<String>,
    Json(input): Json<UpdateSensitivityOverrideRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let invalid = |message: String| {
        ApiError::bad_request(codes::COLLECTION_SENSITIVITY_OVERRIDE_INVALID, message)
            .into_response()
    };
    const CONTENT_KINDS: &[&str] = content_kind::ALL;
    const POLICY_TIERS: &[&str] = &policy_tier::ALL;
    if !CONTENT_KINDS.contains(&content_kind_value.as_str()) {
        return invalid(format!(
            "content_kind {content_kind_value:?} 不在闭集 {CONTENT_KINDS:?}"
        ));
    }
    if !policy_tier::is_valid(&input.min_tier) {
        return invalid(format!(
            "min_tier {:?} 不在策略档闭集 {POLICY_TIERS:?}",
            input.min_tier
        ));
    }
    let row = StoredSensitivityTenantOverride {
        content_kind: content_kind_value,
        min_tier: input.min_tier,
        updated_by: admin_actor(&state.config),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    if let Err(err) = state.store.save_sensitivity_tenant_override(&row).await {
        return ApiError::internal(
            codes::COLLECTION_SENSITIVITY_OVERRIDE_UNAVAILABLE,
            "failed to save sensitivity tenant override",
            err,
        )
        .into_response();
    }
    // 策略档收紧后立刻重算受影响工作：否则已有 StandingWork 的 `WorkSpec v3` 还会
    // 携带旧策略，直到下一次授权/重算才生效。
    crate::api::agent_ops::reconcile_sensitivity_works(&state, &row.content_kind).await;
    Json(SensitivityOverrideView::from(row)).into_response()
}
