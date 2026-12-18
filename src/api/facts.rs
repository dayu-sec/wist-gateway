//! 事实抽取通道（`command_kind=extract_fact`）：管理面下发与最近一次结果查询。
//!
//! 与调查（`api::investigations`）分开：本通道产出结构化资产事实（首期 `fact_kind=process`
//! → `wist.extfact.process/v1`），没有 `IVSREP` 报告、没有按面 grant；授权轴是管理面
//! bearer + 机器能力（`fact_extraction_capabilities`）。入队前后续由数据面 `DSNAP`
//! （`atlas.in.extfact.v1`）回传给 Atlas，网关只负责下发与回显命令状态。

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;

use wist_contracts::agent_channel::{FACT_EXTRACT_COMMAND_KIND, FactExtractParams};
use wist_contracts::capability_report::FactExtractionCapabilities;

use super::admin_auth::{admin_actor, require_admin_bearer};
use super::agent_channel::{
    AgentChannelStatusResponse, command_view, enqueue_agent_command, gateway_plane_meta,
    latest_agent_command, launch_request_pair, load_agent,
};
use super::{ApiError, ApiState, codes, rate_limit};

launch_request_pair! {
    attrs: #[derive(Debug, Deserialize)] #[serde(deny_unknown_fields)],
    launch:
        /// 发起一次事实抽取的请求体。
        LaunchExtractFactRequest,
    gateway:
        /// gateway-plane 请求体：与 `LaunchExtractFactRequest` 同形 + 中心元信息。
        GatewayLaunchExtractFactRequest,
    common: {
        /// 事实种类（必填；首期只有 `process`）。
        pub fact_kind: String,
        /// 可选上限：超过时 agentd 截断事实条目并在 ack 标 `truncated`。
        #[serde(default)]
        pub max_entries: Option<u32>,
    },
    extra: {},
}

#[derive(Debug, Serialize)]
struct ExtractFactCapabilitiesView {
    fact_kinds: Vec<String>,
    privileged: bool,
}

fn capabilities_view(
    capabilities: Option<&FactExtractionCapabilities>,
) -> Option<ExtractFactCapabilitiesView> {
    capabilities.map(|capabilities| ExtractFactCapabilitiesView {
        fact_kinds: capabilities.fact_kinds.clone(),
        privileged: capabilities.privileged,
    })
}

#[derive(Debug, Serialize)]
struct ExtractFactLaunchResponse {
    agent_id: String,
    fact_kind: String,
    capabilities: Option<ExtractFactCapabilitiesView>,
    command: super::agent_channel::AgentCommandView,
}

/// 校验能力、规整参数并入队一条事实抽取（admin 与 gateway-plane 共用）。
pub(crate) async fn enqueue_extract_fact_command(
    state: &ApiState,
    agent_id: &str,
    request: &LaunchExtractFactRequest,
    command_id: Option<String>,
    requested_by: String,
) -> Result<
    (
        crate::infra::StoredAgentCommand,
        Option<FactExtractionCapabilities>,
        String,
    ),
    Response,
> {
    let parsed = match FactExtractParams::new(&request.fact_kind, request.max_entries) {
        Ok(parsed) => parsed,
        Err(detail) => {
            return Err(
                ApiError::bad_request(codes::FACT_EXTRACTION_BAD_PARAMS, detail).into_response(),
            );
        }
    };
    let fact_kind = parsed.fact_kind.as_str();
    let agent = load_agent(state, agent_id).await?;
    let capabilities = agent.fact_extraction_capabilities;
    let Some(supported) = capabilities.as_ref() else {
        return Err(ApiError::conflict(
            codes::FACT_EXTRACTION_UNSUPPORTED,
            format!(
                "agent {agent_id} has not reported fact_extraction_capabilities yet \
                 (agentd upgrade / status report pending)"
            ),
        )
        .into_response());
    };
    if !supported.fact_kinds.iter().any(|kind| kind == fact_kind) {
        let reported = if supported.fact_kinds.is_empty() {
            "none".to_string()
        } else {
            supported.fact_kinds.join(", ")
        };
        return Err(ApiError::conflict(
            codes::FACT_EXTRACTION_UNSUPPORTED,
            format!(
                "agent {agent_id} does not support fact_kind {fact_kind:?} (reported: {reported})"
            ),
        )
        .into_response());
    }
    let command = enqueue_agent_command(
        state,
        agent_id,
        FACT_EXTRACT_COMMAND_KIND,
        parsed.to_json_string(),
        command_id,
        requested_by,
        "extract_fact",
        "failed to enqueue extract_fact command",
    )
    .await?;
    Ok((command, capabilities, fact_kind.to_string()))
}

/// `POST /api/v1/admin/agents/{agent_id}/facts/extract`：下发一次事实抽取。
pub async fn launch_agent_fact_extraction(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(request): Json<LaunchExtractFactRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let (command, capabilities, fact_kind) = match enqueue_extract_fact_command(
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
    Json(ExtractFactLaunchResponse {
        agent_id,
        fact_kind,
        capabilities: capabilities_view(capabilities.as_ref()),
        command: command_view(&command),
    })
    .into_response()
}

/// `POST /api/v1/gateway/agents/{agent_id}/facts/extract`（环回；中心 → gwlinkd → 网关）。
pub async fn gateway_launch_agent_fact_extraction(
    State(state): State<ApiState>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    AxumPath(agent_id): AxumPath<String>,
    Json(request): Json<GatewayLaunchExtractFactRequest>,
) -> Response {
    let (launch, command_id, requested_by) = request.into_parts();
    let (command_id, requested_by) = match gateway_plane_meta(
        &state,
        client,
        command_id,
        requested_by,
        codes::FACT_EXTRACTION_BAD_PARAMS,
    ) {
        Ok(meta) => meta,
        Err(response) => return response,
    };
    let (command, _, fact_kind) =
        match enqueue_extract_fact_command(&state, &agent_id, &launch, command_id, requested_by)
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
            "fact_kind": fact_kind,
            "requested_by": command.requested_by,
        })),
    )
        .into_response()
}

/// `GET /api/v1/admin/agents/{agent_id}/facts/extract`：最近一次事实抽取命令与能力。
pub async fn get_agent_fact_extraction(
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
        FACT_EXTRACT_COMMAND_KIND,
        "failed to load extract_fact command",
    )
    .await
    {
        Ok(command) => command,
        Err(response) => return response,
    };
    Json(AgentChannelStatusResponse {
        agent_id,
        capabilities: capabilities_view(agent.fact_extraction_capabilities.as_ref()),
        latest_command: latest_command.as_ref().map(command_view),
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_plane_request_accepts_ids_and_rejects_extras() {
        let request: GatewayLaunchExtractFactRequest = serde_json::from_str(
            r#"{"command_id":"cmd-1","requested_by":"center:admin","fact_kind":"process"}"#,
        )
        .expect("gateway plane request");
        assert_eq!(request.command_id.as_deref(), Some("cmd-1"));
        assert!(
            serde_json::from_str::<GatewayLaunchExtractFactRequest>(
                r#"{"fact_kind":"process","nope":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn request_rejects_unknown_fields_and_capability_view_round_trips() {
        let request: LaunchExtractFactRequest =
            serde_json::from_str(r#"{"fact_kind":"process","max_entries":7}"#).expect("decode");
        assert_eq!(request.fact_kind, "process");
        assert_eq!(request.max_entries, Some(7));
        assert!(
            serde_json::from_str::<LaunchExtractFactRequest>(r#"{"fact_kind":"process","nope":1}"#)
                .is_err()
        );

        let caps = FactExtractionCapabilities {
            fact_kinds: vec!["process".to_string()],
            privileged: true,
        };
        let view = capabilities_view(Some(&caps)).expect("view");
        assert_eq!(view.fact_kinds, vec!["process".to_string()]);
        assert!(view.privileged);
        assert!(capabilities_view(None).is_none());
    }
}
