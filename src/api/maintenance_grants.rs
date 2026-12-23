//! 维护授权码（客户签发给中心，作为访问 gateway-api 的临时 Bearer 凭据）。
//!
//! - 签发 / 列表 / 撤销：只认 admin token（维护码不能给自己续期或提权）；
//! - 使用：管理面鉴权（`admin_auth::require_admin_bearer`）同时接受未过期、未撤销的 `wmg_…` 码。

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use super::error::ApiError;
use super::{ApiState, admin_auth, codes, rate_limit};

const DEFAULT_SUBJECT: &str = "center-maintenance";

/// 维护授权响应（含签发的一次性明文 code）不得被浏览器 / 代理缓存。
fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueMaintenanceGrantRequest {
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
    #[serde(default)]
    pub subject: Option<String>,
}

/// `POST /api/v1/admin/maintenance-grants`（admin token）：签发一把临时 gateway-api 凭据。
pub async fn issue_maintenance_grant(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<IssueMaintenanceGrantRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = admin_auth::require_primary_admin_bearer(&state, &headers, &client_key) {
        return no_store(response);
    }
    let subject = input
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_SUBJECT);
    let response = match state.maintenance.issue(subject, input.ttl_seconds) {
        Ok(grant) => {
            log::info!(
                "event=MaintenanceGrantIssued grant_id={} subject={:?} expires_at={} actor={}",
                grant.id,
                grant.subject,
                grant.expires_at,
                admin_auth::admin_actor(&state.config)
            );
            (StatusCode::CREATED, Json(grant)).into_response()
        }
        Err(err) => ApiError::bad_request(codes::MAINTENANCE_GRANT_INVALID, err).into_response(),
    };
    no_store(response)
}

/// `GET /api/v1/admin/maintenance-grants`（admin token）：列已签发的维护授权。
pub async fn list_maintenance_grants(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = admin_auth::require_primary_admin_bearer(&state, &headers, &client_key) {
        return no_store(response);
    }
    no_store(Json(state.maintenance.list()).into_response())
}

/// `POST /api/v1/admin/maintenance-grants/{grant_id}/revoke`（admin token）。
pub async fn revoke_maintenance_grant(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(grant_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = admin_auth::require_primary_admin_bearer(&state, &headers, &client_key) {
        return no_store(response);
    }
    let response = match state.maintenance.revoke(&grant_id) {
        Ok(true) => {
            log::info!(
                "event=MaintenanceGrantRevoked grant_id={} actor={}",
                grant_id,
                admin_auth::admin_actor(&state.config)
            );
            Json(serde_json::json!({ "id": grant_id, "revoked": true })).into_response()
        }
        Ok(false) => ApiError::not_found(
            codes::MAINTENANCE_GRANT_NOT_FOUND,
            format!("unknown maintenance grant `{grant_id}`"),
        )
        .into_response(),
        Err(err) => ApiError::internal(
            codes::MAINTENANCE_GRANT_STORE_FAILED,
            "failed to revoke maintenance grant",
            err,
        )
        .into_response(),
    };
    no_store(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_rejects_unknown_fields() {
        let _: IssueMaintenanceGrantRequest =
            serde_json::from_str("{}").expect("empty request is valid");
        assert!(
            serde_json::from_str::<IssueMaintenanceGrantRequest>(
                r#"{"ttl_seconds":60,"boost":true}"#
            )
            .is_err()
        );
    }
}
