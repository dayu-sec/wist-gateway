// NOTE(hand-added): 办公灯塔（`wist-light-ctrl`）只读探测记录的管理面代理。
//
// 灯塔控制面在 gateway-stack 里是独立容器，只读 API 走容器内明文监听 19501（不发布宿主端口）——
// 浏览器够不到它，只能经网关的 `/api/...` 进来。这里把它的只读接口代理到网关管理面：
//   · 鉴权先在网关这一层做（`require_admin_bearer`：管理员 / 维护员只读）；
//   · 出站到灯塔时带上网关自己的 admin token（与灯塔配置的 `admin_token` 同源，同一份
//     `SEC_ADMIN_TOKEN`）；令牌不回给调用方；
//   · 上游错误只记日志、不把细节透传给前端；响应加 `Cache-Control: no-store`。
// 不在 jumo 静态模型 binding.mju 的声明里，重新生成控制面代码时需回补本模块与下方路由。

use std::sync::OnceLock;
use std::time::Duration;

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use super::{ApiError, ApiState, codes, rate_limit};

const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 200;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize)]
pub struct ProbeRecordsQuery {
    #[serde(default)]
    limit: Option<usize>,
}

fn http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(UPSTREAM_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// 办公灯塔最近探测记录（管理面只读）：
/// `GET /api/v1/admin/light/probe-records?limit=`（admin bearer）。
///
/// 代理到 `[light].probe_records_url` 的 `GET /api/v1/admin/probe-records`；
/// 该配置缺省 = 未集成办公灯塔，回 503 `light_probe_records_unavailable`。
pub async fn admin_list_light_probe_records(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Query(params): Query<ProbeRecordsQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = super::admin_auth::require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let Some(base_url) = state.config.light.probe_records_url.as_deref() else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            codes::LIGHT_PROBE_RECORDS_UNAVAILABLE,
            "lighthouse probe records are not configured on this gateway",
        )
        .into_response();
    };
    let Some(token) = state.config.light.probe_records_token.as_ref() else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            codes::LIGHT_PROBE_RECORDS_UNAVAILABLE,
            "lighthouse probe records are not configured on this gateway",
        )
        .into_response();
    };
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let url = format!("{base_url}/api/v1/admin/probe-records?limit={limit}");
    let upstream = match http_client()
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", token.expose()),
        )
        .send()
        .await
    {
        Ok(response) => response,
        Err(err) => {
            log::warn!("event=LightProbeRecordsUpstreamUnreachable error={err}");
            return ApiError::new(
                StatusCode::BAD_GATEWAY,
                codes::LIGHT_PROBE_RECORDS_UPSTREAM_FAILED,
                "lighthouse control plane is unreachable",
            )
            .into_response();
        }
    };
    let status = upstream.status();
    if !status.is_success() {
        // 不把上游状态 / 错误体透给调用方：上游 401 意味着两边 admin token 不一致，
        // 那是部署配置问题，不该伪装成「页面的 token 不对」触发前端清 token。
        log::warn!(
            "event=LightProbeRecordsUpstreamError status={}",
            status.as_u16()
        );
        return ApiError::new(
            StatusCode::BAD_GATEWAY,
            codes::LIGHT_PROBE_RECORDS_UPSTREAM_FAILED,
            "lighthouse control plane returned an error",
        )
        .into_response();
    }
    let payload: serde_json::Value = match upstream.json().await {
        Ok(payload) => payload,
        Err(err) => {
            log::warn!("event=LightProbeRecordsUpstreamInvalidBody error={err}");
            return ApiError::new(
                StatusCode::BAD_GATEWAY,
                codes::LIGHT_PROBE_RECORDS_UPSTREAM_FAILED,
                "lighthouse control plane returned an invalid response",
            )
            .into_response();
        }
    };
    let mut response = Json(payload).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
