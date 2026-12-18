//! 迁出通道的公共装配：命令视图、入队、最近一次命令读取与 gateway-plane 入口元信息。
//!
//! 自检 / 限时观测 / 事实抽取三个通道的差异只有「能力桶 + 参数校验 + 通道专属字段」；
//! 命令视图、agent 查询、入队与失败码映射都在这里，避免每个通道各抄一份。

use std::net::SocketAddr;

use axum::response::{IntoResponse, Response};
use serde::Serialize;

use super::{ApiError, ApiState, codes};
use crate::infra::{StoredAgentCommand, StoredAgentRegistration};

/// 从一份公共字段表生成“admin 请求体 + gateway-plane 请求体”成对结构。
///
/// gateway-plane 版本额外带 `command_id` / `requested_by`（以及可选的 `extra` 字段），
/// 并用 `into_parts` 拆回 `(launch, command_id, requested_by)`，避免两个结构体手抄字段表。
macro_rules! launch_request_pair {
    (
        attrs: $(#[$attrs:meta])*,
        launch: $(#[$launch_doc:meta])* $launch:ident,
        gateway: $(#[$gateway_doc:meta])* $gateway:ident,
        common: {
            $($(#[$fmeta:meta])* pub $field:ident : $ty:ty),* $(,)?
        },
        extra: {
            $($(#[$gmeta:meta])* pub $extra:ident : $extra_ty:ty),* $(,)?
        }
        $(,)?
    ) => {
        $(#[$attrs])*
        $(#[$launch_doc])*
        pub struct $launch {
            $($(#[$fmeta])* pub $field: $ty,)*
        }

        $(#[$attrs])*
        $(#[$gateway_doc])*
        pub struct $gateway {
            /// 中心铸的号（`cmd_…`）。缺省 = 网关自己铸。
            #[serde(default)]
            pub command_id: Option<String>,
            /// 审计用来源（`center:<actor>`）；缺省 `center`。
            #[serde(default)]
            pub requested_by: Option<String>,
            $($(#[$gmeta])* pub $extra: $extra_ty,)*
            $($(#[$fmeta])* pub $field: $ty,)*
        }

        impl $gateway {
            pub(crate) fn into_parts(
                self,
            ) -> ($launch, Option<String>, Option<String>) {
                let Self {
                    command_id,
                    requested_by,
                    $($field,)*
                    ..
                } = self;
                ($launch { $($field,)* }, command_id, requested_by)
            }
        }
    };
}

pub(crate) use launch_request_pair;

/// 迁出通道命令的统一视图（与 `StoredAgentCommand` 同字段，时间转 RFC3339）。
#[derive(Debug, Serialize)]
pub(crate) struct AgentCommandView {
    command_id: String,
    kind: String,
    requested_by: String,
    requested_at: Option<String>,
    claimed_at: Option<String>,
    acknowledged_at: Option<String>,
    outcome: Option<String>,
    detail: Option<String>,
}

pub(crate) fn command_view(command: &StoredAgentCommand) -> AgentCommandView {
    AgentCommandView {
        command_id: command.command_id.clone(),
        kind: command.kind.clone(),
        requested_by: command.requested_by.clone(),
        requested_at: chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
            command.requested_at_ms,
        )
        .map(|at| at.to_rfc3339()),
        claimed_at: command.claimed_at.clone(),
        acknowledged_at: command.acked_at.clone(),
        outcome: command.outcome.clone(),
        detail: command.detail.clone(),
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct AgentChannelLaunchResponse<C: Serialize> {
    pub(crate) agent_id: String,
    pub(crate) capabilities: Option<C>,
    pub(crate) command: AgentCommandView,
}

#[derive(Debug, Serialize)]
pub(crate) struct AgentChannelStatusResponse<C: Serialize> {
    pub(crate) agent_id: String,
    pub(crate) capabilities: Option<C>,
    pub(crate) latest_command: Option<AgentCommandView>,
}

/// 读 agent：一次查询同时给出「不存在 / 存储失败」的稳定响应。
pub(crate) async fn load_agent(
    state: &ApiState,
    agent_id: &str,
) -> Result<StoredAgentRegistration, Response> {
    match state.store.get_agent(agent_id).await {
        Ok(Some(agent)) => Ok(agent),
        Ok(None) => Err(ApiError::not_found(
            codes::AGENT_NOT_FOUND,
            format!("unknown agent {agent_id}"),
        )
        .into_response()),
        Err(err) => {
            Err(
                ApiError::internal(codes::AGENT_STORE_UNAVAILABLE, "failed to load agent", err)
                    .into_response(),
            )
        }
    }
}

/// 通用入队：能力校验由调用方先做，这里只负责铸号 / 建命令 / 落库与统一错误码。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn enqueue_agent_command(
    state: &ApiState,
    agent_id: &str,
    kind: &str,
    params: String,
    command_id: Option<String>,
    requested_by: String,
    id_suffix: &str,
    store_error: &str,
) -> Result<StoredAgentCommand, Response> {
    let now = chrono::Utc::now();
    let command = StoredAgentCommand {
        command_id: command_id
            .unwrap_or_else(|| format!("cmd_{agent_id}_{id_suffix}_{}", now.timestamp_micros())),
        agent_id: agent_id.to_string(),
        kind: kind.to_string(),
        params,
        requested_at_ms: now.timestamp_millis(),
        acked_at: None,
        claimed_at: None,
        outcome: None,
        detail: None,
        requested_by,
    };
    if let Err(err) = state.store.enqueue_agent_command(&command, true).await {
        return Err(
            ApiError::internal(codes::AGENT_COMMAND_STORE_FAILED, store_error, err).into_response(),
        );
    }
    Ok(command)
}

/// 读最近一次某通道命令。
pub(crate) async fn latest_agent_command(
    state: &ApiState,
    agent_id: &str,
    kind: &str,
    load_error: &str,
) -> Result<Option<StoredAgentCommand>, Response> {
    state
        .store
        .get_latest_agent_command(agent_id, kind)
        .await
        .map_err(|err| {
            ApiError::internal(codes::AGENT_COMMAND_LOAD_FAILED, load_error, err).into_response()
        })
}

/// gateway-plane 入口的公共校验：只允许环回、`command_id` 合法、审计来源默认 `center`。
pub(crate) fn gateway_plane_meta(
    state: &ApiState,
    client: Option<SocketAddr>,
    command_id: Option<String>,
    requested_by: Option<String>,
    bad_params_code: &str,
) -> Result<(Option<String>, String), Response> {
    if !state.is_local_host_peer(client) {
        return Err(ApiError::forbidden(
            codes::GATEWAY_AGENT_CHANNEL_LOOPBACK_ONLY,
            "gateway agent channel is loopback-only",
        )
        .into_response());
    }
    let command_id = match command_id.as_deref().map(str::trim) {
        None => None,
        Some(id) if wist_contracts::command_id::valid_command_id(id) => Some(id.to_string()),
        Some(id) => {
            return Err(ApiError::bad_request(
                bad_params_code,
                wist_contracts::command_id::command_id_error(id),
            )
            .into_response());
        }
    };
    let requested_by = requested_by
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "center".to_string());
    Ok((command_id, requested_by))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_view_maps_timestamps_and_status_fields() {
        let command = StoredAgentCommand {
            command_id: "cmd-1".to_string(),
            agent_id: "agent-1".to_string(),
            kind: "watch_flow".to_string(),
            params: "{}".to_string(),
            requested_at_ms: 0,
            acked_at: Some("2026-01-01T00:00:01Z".to_string()),
            claimed_at: Some("2026-01-01T00:00:00Z".to_string()),
            outcome: Some("succeeded".to_string()),
            detail: Some("ok".to_string()),
            requested_by: "admin".to_string(),
        };
        let view = command_view(&command);
        let value = serde_json::to_value(view).expect("json");
        assert_eq!(value["command_id"], "cmd-1");
        assert_eq!(value["requested_at"], "1970-01-01T00:00:00+00:00");
        assert_eq!(value["acknowledged_at"], "2026-01-01T00:00:01Z");
        assert_eq!(value["outcome"], "succeeded");
    }
}
