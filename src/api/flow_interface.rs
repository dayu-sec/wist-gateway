//! 「平台为这台主机指定哪张网卡」（全流量面 `InterfaceFlow:platform` 的落实值）的管理面。
//!
//! ## 为什么新开端点
//!
//! `WorkSpecSource` 是 `deny_unknown_fields`：往工作参数里加字段会让**旧 agentd** 整份
//! 拒收。所以配置走独立端点 + 独立表，只在派活时物化成 `target = "iface:<name>"`
//! （与 `agent_custom_log_source` 同一条理由）。
//!
//! ## 语义
//!
//! - `PUT`：指定网卡（裸名字或 `iface:<name>`；空串 = 等于 `DELETE`）；
//! - `DELETE`：撤掉 —— 下一个拍起那个单元就不派（不是“采一张默认卡”）；
//! - `GET`：当前值 + 谁在什么时候写的（`ifname: null` = 没配）。
//!
//! 非法名字直接 400，**什么都不写**：半套配置会让「页面说有、派下去没有」难以排查。
//!
//! 写入/删除成功后：先**直接重算**该 agent 的 `NetworkFlow` 工作参数（网卡是平台输入，
//! 不等事实上报），再排一条 `refresh(facts)`。只排刷新是不够的 —— 事实内容没变时
//! `refresh_baseline_specs` 会走判重路径，而它只碰 `auto:baseline` 的行。

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::api::ApiState;
use crate::api::admin_auth::{admin_actor, require_admin_bearer};
use crate::api::admin_ops::agent_not_found_response;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use wist_api::status::{RefreshParams, command_kind, refresh_what};

use crate::app::flow_interface;
use crate::infra::StoredAgentCommand;
use crate::infra::store::StoredAgentFlowInterface;

/// `GET /api/v1/admin/agents/{agent_id}/flow-interface`
#[derive(Debug, Clone, Serialize)]
pub struct AgentFlowInterfaceView {
    pub agent_id: String,
    /// `null` = 这台主机没指定网卡：全流量面那个单元今天不派。
    pub ifname: Option<String>,
    pub updated_at: Option<String>,
    pub updated_by: Option<String>,
}

/// `PUT` 的请求体。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetAgentFlowInterfaceRequest {
    /// 网卡名（裸名字或 `iface:<name>`）；空串 = 撤掉（与 `DELETE` 等价）。
    pub ifname: String,
}

async fn view(state: &ApiState, agent_id: &str) -> Response {
    match state.store.get_agent_flow_interface(agent_id).await {
        Ok(row) => Json(AgentFlowInterfaceView {
            agent_id: agent_id.to_string(),
            ifname: row.as_ref().map(|row| row.ifname.clone()),
            updated_at: row.as_ref().map(|row| row.updated_at.clone()),
            updated_by: row.as_ref().map(|row| row.updated_by.clone()),
        })
        .into_response(),
        Err(err) => ApiError::internal(
            codes::FLOW_INTERFACE_UNAVAILABLE,
            "failed to load agent flow interface",
            err,
        )
        .into_response(),
    }
}

pub async fn view_agent_flow_interface(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(agent_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    view(&state, &agent_id).await
}

pub async fn put_agent_flow_interface(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(agent_id): Path<String>,
    Json(input): Json<SetAgentFlowInterfaceRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    if input.ifname.trim().is_empty() {
        return delete_impl(&state, &agent_id).await;
    }
    let ifname = match flow_interface::normalize_ifname(&input.ifname) {
        Ok(ifname) => ifname,
        Err(err) => {
            return ApiError::bad_request(codes::FLOW_INTERFACE_INVALID, err.as_message())
                .into_response();
        }
    };
    let record = StoredAgentFlowInterface {
        agent_id: agent_id.clone(),
        ifname,
        updated_at: chrono::Utc::now().to_rfc3339(),
        updated_by: admin_actor(&state.config),
    };
    if let Err(err) = state.store.upsert_agent_flow_interface(&record).await {
        return ApiError::internal(
            codes::FLOW_INTERFACE_STORE_FAILED,
            "failed to store agent flow interface",
            err,
        )
        .into_response();
    }
    // 先让工作参数跟上（否则页面显示当前 wt0、agent 却还在采上一张卡 / 根本没这个面）。
    crate::api::agent_ops::reconcile_family_specs(&state, &agent_id, "NetworkFlow").await;
    enqueue_facts_refresh(&state, &agent_id).await;
    view(&state, &agent_id).await
}

pub async fn delete_agent_flow_interface(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(agent_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    delete_impl(&state, &agent_id).await
}

/// 给该 agent 排一条 `refresh`（只刷 `facts`）。
///
/// 工作参数已经在写库之后**当场重算**过了（见 [`SetAgentFlowInterfaceRequest`] 上的说明）。
/// 这条刷新只保证下一拍的状态上报带上新配置（页面与预检同一份事实），
/// **不要**指望它去重算工作参数：事实上报路径上的重算只覆盖 `auto:baseline` 的行。
///
/// 排不进队列**不是**请求失败：值已经落库，下一轮上报照样会重建 spec；但要留日志。
async fn enqueue_facts_refresh(state: &ApiState, agent_id: &str) {
    let now = chrono::Utc::now();
    let params = RefreshParams {
        what: vec![refresh_what::FACTS.to_string()],
    };
    let params = match serde_json::to_string(&params) {
        Ok(params) => params,
        Err(err) => {
            log::warn!("event=FlowInterfaceRefreshNotQueued agent_id={agent_id} detail={err}");
            return;
        }
    };
    let command = StoredAgentCommand {
        command_id: format!("cmd_{agent_id}_flow_iface_{}", now.timestamp_micros()),
        agent_id: agent_id.to_string(),
        kind: command_kind::REFRESH.to_string(),
        params,
        requested_at_ms: now.timestamp_millis(),
        acked_at: None,
        claimed_at: None,
        outcome: None,
        detail: None,
        requested_by: admin_actor(&state.config),
    };
    if let Err(err) = state.store.enqueue_agent_command(&command, true).await {
        log::warn!(
            "event=FlowInterfaceRefreshNotQueued agent_id={agent_id} detail=\"{err}\" \
             （值已落库；下一轮事实上报会自动重建工作参数）"
        );
    }
}

async fn delete_impl(state: &ApiState, agent_id: &str) -> Response {
    if let Err(err) = state.store.delete_agent_flow_interface(agent_id).await {
        return ApiError::internal(
            codes::FLOW_INTERFACE_STORE_FAILED,
            "failed to delete agent flow interface",
            err,
        )
        .into_response();
    }
    // 撤掉之后那个单元要从 spec 里消失（不是“采一张默认卡”）。
    crate::api::agent_ops::reconcile_family_specs(state, agent_id, "NetworkFlow").await;
    enqueue_facts_refresh(state, agent_id).await;
    view(state, agent_id).await
}
