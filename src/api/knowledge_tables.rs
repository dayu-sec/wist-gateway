//! `POST /api/v1/agent/knowledge-tables:poll`：一次下发**全部 agent 面向的知识库模式表**
//! （`server-software.toml`、`security-libraries.toml`、`governed-software.toml`）。
//!
//! ## 为什么合并成一个端点
//!
//! 每张表都是同一种「版本 + 分类 + 条目」形态，分开端点会让 agentd 每拍发 N 次请求、
//! 网关重复 N 套鉴权/校验/序列化代码。统一端点一次返回 `tables.<name>`；
//! 旧 agentd 从不调它，新 agentd 遇旧网关 404 后回落内置最小集。
//!
//! ## 空载不是错误
//!
//! 网关没装知识库 / 旧包没有这些文件 → 回 200 + `tables: {}`，agentd 用内置值。
//! 单张表缺失也只是不出现在 `tables` 里，不影响其它表。

use axum::{
    Json,
    extract::{Extension, State},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use wist_contracts::API_VERSION_V1;

use crate::api::ApiState;
use crate::api::agent_ops::authenticate_agent;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::app::pattern_tables::{AGENT_TABLES, to_json};
use crate::infra::VerifiedAgentIdentity;

/// 与 agentd 约定的 `kind`（agentd 侧同名常量在 `control/pattern_table.rs`）。
const POLL_KIND: &str = "knowledge_tables";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollKnowledgeTables {
    pub api_version: String,
    pub kind: String,
    pub agent_id: String,
    pub instance_id: String,
    /// 只是回声：与其它 `:poll` 端点保持一致（client 时间在这条路径上没有语义）。
    #[serde(default)]
    #[allow(dead_code)]
    pub requested_at: String,
}

#[derive(Debug, Serialize)]
pub struct KnowledgeTablesReturned {
    pub api_version: String,
    pub kind: String,
    /// `表名 → {version, categories, [exclude]}`；只包含知识库实际装载到的表。
    pub tables: Map<String, Value>,
    pub returned_at: String,
}

pub async fn poll_knowledge_tables(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<PollKnowledgeTables>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != POLL_KIND {
        return ApiError::bad_request(
            codes::INVALID_KNOWLEDGE_TABLES_POLL,
            "invalid knowledge tables poll",
        )
        .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }

    let knowledge = state.knowledge();
    let mut tables = Map::new();
    for spec in AGENT_TABLES {
        if let Some(table) = knowledge.pattern_tables.get(spec.name) {
            tables.insert(spec.name.to_string(), to_json(&spec, table));
        }
    }
    Json(KnowledgeTablesReturned {
        api_version: API_VERSION_V1.to_string(),
        kind: POLL_KIND.to_string(),
        tables,
        returned_at: chrono::Utc::now().to_rfc3339(),
    })
    .into_response()
}
