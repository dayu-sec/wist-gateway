//! 发现快照立即重采（`command_kind=refresh_facts`）的 gateway-plane 环回入口。
//!
//! 网关本地页面与管理面走 `POST /api/v1/admin/agents/{agent_id}/fact-refresh`
//! （见 `api::admin_ops::request_agent_fact_refresh`）；本模块只补「中心 → gwlinkd → 网关」
//! 这一段：`command_id` 由中心铸并一路透传，审计来源为 `center:<actor>`。
//!
//! 命令本身复用既有的 `refresh_facts`（agentd 早就认识），不新增 agentd kind；
//! 老 agentd 收到后会整轮重采，效果即「强制发下一帧发现快照（DSNAP）」。

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::agent_channel::{enqueue_agent_command, gateway_plane_meta, load_agent};
use super::{ApiState, codes, rate_limit};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayLaunchFactRefreshRequest {
    /// 中心铸的号（`cmd_…`）。缺省 = 网关自己铸。
    #[serde(default)]
    pub command_id: Option<String>,
    /// 审计用来源（`center:<actor>`）；缺省 `center`。
    #[serde(default)]
    pub requested_by: Option<String>,
}

/// `POST /api/v1/gateway/agents/{agent_id}/fact-refresh`（环回；中心 → gwlinkd → 网关）。
pub async fn gateway_launch_agent_fact_refresh(
    State(state): State<ApiState>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    AxumPath(agent_id): AxumPath<String>,
    body: Option<Json<GatewayLaunchFactRefreshRequest>>,
) -> Response {
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let (command_id, requested_by) = match gateway_plane_meta(
        &state,
        client,
        request.command_id,
        request.requested_by,
        codes::FACT_REFRESH_BAD_PARAMS,
    ) {
        Ok(meta) => meta,
        Err(response) => return response,
    };
    if let Err(response) = load_agent(&state, &agent_id).await {
        return response;
    }
    let command = match enqueue_agent_command(
        &state,
        &agent_id,
        wist_api::status::command_kind::REFRESH_FACTS,
        String::new(),
        command_id,
        requested_by,
        "fact_refresh",
        "failed to enqueue refresh_facts command",
    )
    .await
    {
        Ok(command) => command,
        Err(response) => return response,
    };
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "agent_id": command.agent_id,
            "command_id": command.command_id,
            "kind": command.kind,
            "requested_by": command.requested_by,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_plane_request_accepts_ids_and_rejects_extras() {
        let request: GatewayLaunchFactRefreshRequest =
            serde_json::from_str(r#"{"command_id":"cmd-1","requested_by":"center:op"}"#)
                .expect("ids");
        assert_eq!(request.command_id.as_deref(), Some("cmd-1"));
        assert_eq!(request.requested_by.as_deref(), Some("center:op"));
        let empty: GatewayLaunchFactRefreshRequest =
            serde_json::from_str("{}").expect("empty body");
        assert!(empty.command_id.is_none());
        assert!(
            serde_json::from_str::<GatewayLaunchFactRefreshRequest>(r#"{"agent_id":"a"}"#).is_err(),
            "agent_id 进 URL，body 不接受额外字段"
        );
    }
}
