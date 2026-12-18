//! 限时观测通道（`command_kind=watch_flow`）：管理面下发与最近一次观测状态。
//!
//! 迁出自 `investigate topic=flow-watch`：按规则在一段时间内采内网会话，到期自动停止；
//! 窗口结束摘要 schema `wist.watchflow.report/v1` → 证据 `watch_flow_report`；流量记录
//! 继续走既有流通道，不进证据服务。网关只负责入队、参数/能力校验与命令状态回显。

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;

use wist_contracts::agent_channel::{WATCH_FLOW_COMMAND_KIND, WatchFlowParams};
use wist_contracts::capability_report::WatchFlowCapabilities;

use super::admin_auth::{admin_actor, require_admin_bearer};
use super::agent_channel::{
    AgentChannelLaunchResponse, AgentChannelStatusResponse, command_view, enqueue_agent_command,
    gateway_plane_meta, latest_agent_command, launch_request_pair, load_agent,
};
use super::{ApiError, ApiState, codes, rate_limit};

launch_request_pair! {
    attrs: #[derive(Debug, Default, Deserialize)] #[serde(deny_unknown_fields)],
    launch:
        /// 创建一次限时观测的请求体（缺省 = 观测默认内网范围 600s）。
        LaunchWatchFlowRequest,
    gateway:
        /// gateway-plane 请求体：与 `LaunchWatchFlowRequest` 同形 + 中心元信息。
        GatewayLaunchWatchFlowRequest,
    common: {
        #[serde(default)]
        pub duration_seconds: Option<u64>,
        /// 关注网段（缺省 RFC1918 + IPv6 ULA）。
        #[serde(default)]
        pub cidrs: Option<Vec<String>>,
        /// 关注端口（缺省常见横向移动端口）。
        #[serde(default)]
        pub ports: Option<Vec<u16>>,
        /// 限定网卡名（缺省全部物理网卡）。
        #[serde(default)]
        pub ifname: Option<String>,
    },
    extra: {},
}

#[derive(Debug, Serialize)]
struct WatchFlowCapabilitiesView {
    supported: bool,
    platforms: Vec<String>,
}

fn capabilities_view(
    capabilities: Option<&WatchFlowCapabilities>,
) -> Option<WatchFlowCapabilitiesView> {
    capabilities.map(|capabilities| WatchFlowCapabilitiesView {
        supported: capabilities.supported,
        platforms: capabilities.platforms.clone(),
    })
}

/// 校验并规整请求参数（校验规则唯一真源：`wist_contracts::agent_channel`）。
///
/// 与旧 `investigate flow-watch` 不同：越界值不夹紧，直接 400，避免调用方以为改过的时长生效了。
fn validate_request(request: &LaunchWatchFlowRequest) -> Result<WatchFlowParams, String> {
    WatchFlowParams::from_parts(
        request.duration_seconds,
        request.cidrs.clone(),
        request.ports.clone(),
        request.ifname.clone(),
    )
}

/// 校验能力、规整参数并入队一条限时观测（admin 与 gateway-plane 共用）。
pub(crate) async fn enqueue_watch_flow_command(
    state: &ApiState,
    agent_id: &str,
    request: &LaunchWatchFlowRequest,
    command_id: Option<String>,
    requested_by: String,
) -> Result<
    (
        crate::infra::StoredAgentCommand,
        Option<WatchFlowCapabilities>,
    ),
    Response,
> {
    let params = match validate_request(request) {
        Ok(parsed) => parsed,
        Err(detail) => {
            return Err(ApiError::bad_request(codes::WATCH_FLOW_BAD_PARAMS, detail).into_response());
        }
    };
    let agent = load_agent(state, agent_id).await?;
    let capabilities = agent.watch_flow_capabilities;
    let Some(supported) = capabilities.as_ref() else {
        return Err(ApiError::conflict(
            codes::WATCH_FLOW_UNSUPPORTED,
            format!(
                "agent {agent_id} has not reported watch_flow_capabilities yet \
                 (agentd upgrade / status report pending)"
            ),
        )
        .into_response());
    };
    if !supported.supported {
        return Err(ApiError::conflict(
            codes::WATCH_FLOW_UNSUPPORTED,
            format!("agent {agent_id} reports watch_flow unsupported"),
        )
        .into_response());
    }
    let command = enqueue_agent_command(
        state,
        agent_id,
        WATCH_FLOW_COMMAND_KIND,
        params.to_json_string(),
        command_id,
        requested_by,
        "watch_flow",
        "failed to enqueue watch_flow command",
    )
    .await?;
    Ok((command, capabilities))
}

/// `POST /api/v1/admin/agents/{agent_id}/watch-flows`：创建一次限时观测。
pub async fn launch_agent_watch_flow(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    body: Option<Json<LaunchWatchFlowRequest>>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let (command, capabilities) = match enqueue_watch_flow_command(
        &state,
        &agent_id,
        &request,
        None,
        admin_actor(&state.config),
    )
    .await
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

/// `POST /api/v1/gateway/agents/{agent_id}/watch-flows`（环回；中心 → gwlinkd → 网关）。
pub async fn gateway_launch_agent_watch_flow(
    State(state): State<ApiState>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    AxumPath(agent_id): AxumPath<String>,
    body: Option<Json<GatewayLaunchWatchFlowRequest>>,
) -> Response {
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let (launch, command_id, requested_by) = request.into_parts();
    let (command_id, requested_by) = match gateway_plane_meta(
        &state,
        client,
        command_id,
        requested_by,
        codes::WATCH_FLOW_BAD_PARAMS,
    ) {
        Ok(meta) => meta,
        Err(response) => return response,
    };
    let (command, _) = match enqueue_watch_flow_command(
        &state,
        &agent_id,
        &launch,
        command_id,
        requested_by,
    )
    .await
    {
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

/// `GET /api/v1/admin/agents/{agent_id}/watch-flows`：最近一次观测命令与能力。
pub async fn get_agent_watch_flow(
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
        WATCH_FLOW_COMMAND_KIND,
        "failed to load watch_flow command",
    )
    .await
    {
        Ok(command) => command,
        Err(response) => return response,
    };
    Json(AgentChannelStatusResponse {
        agent_id,
        capabilities: capabilities_view(agent.watch_flow_capabilities.as_ref()),
        latest_command: latest_command.as_ref().map(command_view),
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_plane_request_shapes_match_the_launch_request() {
        let request: GatewayLaunchWatchFlowRequest = serde_json::from_str(
            r#"{"command_id":"cmd-1","requested_by":"center:admin","duration_seconds":30,"cidrs":["10.0.0.0/8"],"ports":[22],"ifname":"eth0"}"#,
        )
        .expect("gateway plane request");
        assert_eq!(request.command_id.as_deref(), Some("cmd-1"));
        assert_eq!(request.duration_seconds, Some(30));
        assert!(
            serde_json::from_str::<GatewayLaunchWatchFlowRequest>(r#"{"topic":"flow-watch"}"#)
                .is_err()
        );
    }

    #[test]
    fn validation_matches_the_agentd_contract() {
        let defaults = validate_request(&LaunchWatchFlowRequest::default()).expect("defaults");
        assert_eq!(
            defaults.duration_seconds,
            wist_contracts::agent_channel::WATCH_FLOW_DEFAULT_DURATION_SECONDS
        );
        assert!(defaults.cidrs.is_empty());
        assert!(defaults.ports.is_empty());
        assert!(defaults.ifname.is_none());

        let parsed = validate_request(&LaunchWatchFlowRequest {
            duration_seconds: Some(30),
            cidrs: Some(vec!["10.0.0.0/8".to_string()]),
            ports: Some(vec![22, 3389]),
            ifname: Some("eth0".to_string()),
        })
        .expect("explicit");
        assert_eq!(parsed.duration_seconds, 30);
        assert_eq!(parsed.cidrs, vec!["10.0.0.0/8"]);
        assert_eq!(parsed.ports, vec![22, 3389]);
        assert_eq!(parsed.ifname.as_deref(), Some("eth0"));
        assert_eq!(
            parsed.to_json_string(),
            r#"{"cidrs":["10.0.0.0/8"],"duration_seconds":30,"ifname":"eth0","ports":[22,3389]}"#
        );

        for bad in [
            LaunchWatchFlowRequest {
                duration_seconds: Some(0),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                duration_seconds: Some(1801),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                cidrs: Some(vec!["10.0.0.1/8".to_string()]),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                cidrs: Some(vec!["".to_string()]),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                ports: Some(vec![0]),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                ifname: Some("auto".to_string()),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                ifname: Some(" ".to_string()),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                cidrs: Some(vec!["10.0.0.0/8".to_string(), "10.0.0.0/8".to_string()]),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                cidrs: Some((0..65).map(|index| format!("10.{index}.0.0/16")).collect()),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                ports: Some(vec![22, 22]),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                ports: Some((1..=65).collect()),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                ifname: Some("eth0/1".to_string()),
                ..Default::default()
            },
            LaunchWatchFlowRequest {
                ifname: Some("abcdefghijklmnop".to_string()),
                ..Default::default()
            },
        ] {
            assert!(
                validate_request(&bad).is_err(),
                "非法 watch_flow 参数应被拒"
            );
        }
        // 空 body / 空对象 = 默认观测（600s，默认网段/端口/全部网卡）。
        assert_eq!(
            validate_request(&LaunchWatchFlowRequest::default())
                .unwrap()
                .duration_seconds,
            600
        );
        let _: LaunchWatchFlowRequest = serde_json::from_str("{}").expect("empty object");
        assert!(
            serde_json::from_str::<LaunchWatchFlowRequest>(r#"{"topic":"flow-watch"}"#).is_err()
        );
        assert!(
            serde_json::from_str::<LaunchWatchFlowRequest>(r#"{"duration_seconds":"600"}"#)
                .is_err()
        );
    }

    #[test]
    fn params_json_omits_defaulted_optional_fields() {
        assert_eq!(
            WatchFlowParams::default().to_json_string(),
            r#"{"duration_seconds":600}"#
        );
        assert_eq!(
            WatchFlowParams {
                duration_seconds: 30,
                cidrs: vec!["10.0.0.0/8".to_string()],
                ports: vec![22],
                ifname: Some("eth0".to_string()),
            }
            .to_json_string(),
            r#"{"cidrs":["10.0.0.0/8"],"duration_seconds":30,"ifname":"eth0","ports":[22]}"#
        );
    }

    #[test]
    fn capability_view_round_trips() {
        let caps = WatchFlowCapabilities {
            supported: true,
            platforms: vec!["linux".to_string()],
        };
        let view = capabilities_view(Some(&caps)).expect("view");
        assert!(view.supported);
        assert_eq!(view.platforms, vec!["linux"]);
        assert!(capabilities_view(None).is_none());
    }
}
