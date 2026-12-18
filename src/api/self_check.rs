//! 自检通道（`command_kind=diagnose`）：管理面下发与最近一次自检状态。
//!
//! 迁出自 `investigate topic=diagnose`：检查 agent 自身（配置 / 身份 / 服务 / 连通），
//! 报告 schema `wist.selfcheck.agent/v1` → 证据 `agent_diagnose_report`；不占用调查 grant。

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;

use wist_contracts::agent_channel::SELF_CHECK_COMMAND_KIND;
use wist_contracts::capability_report::SelfCheckCapabilities;

use super::admin_auth::{admin_actor, require_admin_bearer};
use super::agent_channel::{
    AgentChannelLaunchResponse, AgentChannelStatusResponse, command_view, enqueue_agent_command,
    gateway_plane_meta, latest_agent_command, launch_request_pair, load_agent,
};
use super::{ApiError, ApiState, codes, rate_limit};

launch_request_pair! {
    attrs: #[derive(Debug, Default, Deserialize)] #[serde(deny_unknown_fields)],
    launch:
        /// v1 请求体只接受空对象（保留未来 `profile` 字段位；未知字段显形拒绝）。
        LaunchSelfCheckRequest,
    gateway:
        /// gateway-plane 请求体：与 `LaunchSelfCheckRequest` 同形 + 中心元信息。
        GatewayLaunchSelfCheckRequest,
    common: {},
    extra: {},
}

#[derive(Debug, Serialize)]
struct SelfCheckCapabilitiesView {
    supported: bool,
}

fn capabilities_view(
    capabilities: Option<&SelfCheckCapabilities>,
) -> Option<SelfCheckCapabilitiesView> {
    capabilities.map(|capabilities| SelfCheckCapabilitiesView {
        supported: capabilities.supported,
    })
}

/// 校验能力并入队一条自检命令（admin 与 gateway-plane 共用）。
pub(crate) async fn enqueue_self_check_command(
    state: &ApiState,
    agent_id: &str,
    command_id: Option<String>,
    requested_by: String,
) -> Result<
    (
        crate::infra::StoredAgentCommand,
        Option<SelfCheckCapabilities>,
    ),
    Response,
> {
    let agent = load_agent(state, agent_id).await?;
    let capabilities = agent.self_check_capabilities;
    let Some(supported) = capabilities.as_ref() else {
        return Err(ApiError::conflict(
            codes::SELF_CHECK_UNSUPPORTED,
            format!(
                "agent {agent_id} has not reported self_check_capabilities yet \
                 (agentd upgrade / status report pending)"
            ),
        )
        .into_response());
    };
    if !supported.supported {
        return Err(ApiError::conflict(
            codes::SELF_CHECK_UNSUPPORTED,
            format!("agent {agent_id} reports self-check unsupported"),
        )
        .into_response());
    }
    let command = enqueue_agent_command(
        state,
        agent_id,
        SELF_CHECK_COMMAND_KIND,
        "{}".to_string(),
        command_id,
        requested_by,
        "diagnose",
        "failed to enqueue diagnostic command",
    )
    .await?;
    Ok((command, capabilities))
}

/// `POST /api/v1/admin/agents/{agent_id}/self-check`：下发一次自检。
pub async fn launch_agent_self_check(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    body: Option<Json<LaunchSelfCheckRequest>>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let _ = body;
    let (command, capabilities) =
        match enqueue_self_check_command(&state, &agent_id, None, admin_actor(&state.config)).await
        {
            Ok(result) => result,
            Err(response) => return response,
        };
    Json(AgentChannelLaunchResponse {
        agent_id,
        capabilities: capabilities_view(capabilities.as_ref()),
        command: command_view(&command),
    })
    .into_response()
}

/// `POST /api/v1/gateway/agents/{agent_id}/self-check`（环回；中心 → gwlinkd → 网关）。
pub async fn gateway_launch_agent_self_check(
    State(state): State<ApiState>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    AxumPath(agent_id): AxumPath<String>,
    body: Option<Json<GatewayLaunchSelfCheckRequest>>,
) -> Response {
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let (_, command_id, requested_by) = request.into_parts();
    let (command_id, requested_by) = match gateway_plane_meta(
        &state,
        client,
        command_id,
        requested_by,
        codes::SELF_CHECK_BAD_PARAMS,
    ) {
        Ok(meta) => meta,
        Err(response) => return response,
    };
    let (command, _) =
        match enqueue_self_check_command(&state, &agent_id, command_id, requested_by).await {
            Ok(result) => result,
            Err(response) => return response,
        };
    (
        axum::http::StatusCode::ACCEPTED,
        Json(json!({
            "agent_id": command.agent_id,
            "command_id": command.command_id,
            "kind": command.kind,
            "requested_by": command.requested_by,
        })),
    )
        .into_response()
}

/// `GET /api/v1/admin/agents/{agent_id}/self-check`：最近一次自检命令与能力。
pub async fn get_agent_self_check(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let agent = match load_agent(&state, &agent_id).await {
        Ok(agent) => agent,
        Err(response) => return response,
    };
    let latest_command = match latest_agent_command(
        &state,
        &agent_id,
        SELF_CHECK_COMMAND_KIND,
        "failed to load self-check command",
    )
    .await
    {
        Ok(command) => command,
        Err(response) => return response,
    };
    Json(AgentChannelStatusResponse {
        agent_id,
        capabilities: capabilities_view(agent.self_check_capabilities.as_ref()),
        latest_command: latest_command.as_ref().map(command_view),
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_accepts_only_an_empty_object_and_view_round_trips() {
        let _: LaunchSelfCheckRequest = serde_json::from_str("{}").expect("empty object");
        assert!(serde_json::from_str::<LaunchSelfCheckRequest>(r#"{"profile":"x"}"#).is_err());
        let _: GatewayLaunchSelfCheckRequest =
            serde_json::from_str(r#"{"command_id":"cmd-1","requested_by":"center:admin"}"#)
                .expect("gateway plane body");
        assert!(
            serde_json::from_str::<GatewayLaunchSelfCheckRequest>(r#"{"agent_id":"x"}"#).is_err()
        );
        let view =
            capabilities_view(Some(&SelfCheckCapabilities { supported: true })).expect("view");
        assert!(view.supported);
        assert!(capabilities_view(None).is_none());
    }
}
