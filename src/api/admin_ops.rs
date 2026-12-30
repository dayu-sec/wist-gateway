use super::codes;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use wist_contracts::discovery_policy::DiscoveryAspectPolicySet;
use wist_control::types::DateTime;

use crate::app::content::{MACHINE_CLASSES, platform_for_machine_class};
use crate::app::work as work_rules;
use crate::app::work::WorkRejection;
use crate::infra::{
    AgentQuery, DEFAULT_AGENT_ADVERTISE_URL_SETTING_ID, DEFAULT_AGENT_INSTALL_POLICY_SETTING_ID,
    DEFAULT_AGENT_UPLINK_PORT, DEFAULT_AGENT_UPLINK_SETTING_ID,
    DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECONDS, DISCOVERY_SNAPSHOT_SCOPE_AGENT,
    DISCOVERY_SNAPSHOT_SCOPE_APPLIED, DISCOVERY_SNAPSHOT_SCOPE_GLOBAL,
    MAX_BATCH_BOOTSTRAP_MAX_USES, MAX_BATCH_BOOTSTRAP_TOKEN_TTL_SECONDS, StoredAgentAdvertiseUrl,
    StoredAgentClassification, StoredAgentCommand, StoredAgentFactSummary,
    StoredAgentInstallPackage, StoredAgentInstallPackageAddress, StoredAgentInstallPolicy,
    StoredAgentRevocation, StoredAgentUplinkAddress, StoredDiscoverySnapshotSetting,
    StoredOneShotWork, StoredPurposeSuggestion, StoredWorkAck, StoredWorkResult,
    contains_shell_metacharacters, effective_standing, outstanding_one_shot,
};
use wist_contracts::work::{OneShotWork, StandingWork, WorkKind, WorkReceipt};

use super::install::{EffectiveBatchInstallPolicy, batch_install_policy_is_valid};
use super::install_package::{
    PackageFetchError, cache_verified_package, fetch_verified_package_with_hub,
};
use super::{ApiState, admin_auth::require_admin_bearer, error::ApiError, rate_limit};

/// 列表默认/最大分页大小（防止一次拉全表）。
const DEFAULT_AGENT_PAGE_LIMIT: u64 = 100;
const MAX_AGENT_PAGE_LIMIT: u64 = 500;
/// 安装包地址长度上限（只防意外超长输入）。
const MAX_PACKAGE_URL_LEN: usize = 2048;

#[derive(Debug, Clone, Deserialize)]
pub struct AgentListQuery {
    pub tenant_id: Option<String>,
    pub environment_id: Option<String>,
    pub status: Option<String>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

/// Agent 列表响应。
///
/// 模型里该端点声明为 `Projection<List<AgentRuntimeStatus>>`：运行态字段是投影主体，
/// 管理面额外需要的租户/环境/节点/凭据字段按「读投影形状由实现层派生」的约定在这里给出。
#[derive(Debug, Serialize)]
pub struct AgentListResponse {
    pub agents: Vec<AgentListEntry>,
    pub total: u64,
    pub limit: u64,
    pub offset: u64,
}

#[derive(Debug, Serialize)]
pub struct AgentListEntry {
    pub agent_id: String,
    pub instance_id: String,
    pub tenant_id: String,
    pub environment_id: String,
    pub node_id: String,
    pub hostname: String,
    /// 机器级「最近一次已知网卡地址」（形如 `en0 192.168.1.5/24`）；空表 = 还没报过。
    pub ip_addresses: Vec<String>,
    pub version: String,
    pub status: String,
    pub health: String,
    pub credential_id: String,
    pub credential_status: String,
    pub credential_expires_at: String,
    pub registered_at: String,
    pub last_seen_at: DateTime,
    pub memory_bytes: Option<i64>,
    /// 单核口径的进程 CPU 占比（100% = 占满一个核，可能 >100），只统计 agent 进程自身。
    pub cpu_percent: Option<f64>,
    /// agent 所在机器的逻辑核数；null = 老版本 agentd 没报（与 0 区分）。
    pub cpu_cores: Option<u32>,
    /// 整机口径的 CPU 占比（0..100），由 `cpu_percent / cpu_cores` 派生；算不出时为 null。
    pub cpu_percent_of_machine: Option<f64>,
    pub admin_latency_ms: Option<i64>,
    /// 这台机器自报的日志能力清单（D7）；`null` = 还没报过（旧版本 agentd）。
    ///
    /// 列表页暂不渲染，但接口先把事实带出来：运维查「为什么这个面没派给这台机器」时，
    /// 第一步就是看它到底声明了什么。
    pub logs_capabilities: Option<wist_contracts::capability_report::LogsCapabilities>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RevokeCredentialRequest {
    pub credential_id: String,
}

/// 凭据吊销结果（对应模型 `AgentCredentialRevocationResult`）。
#[derive(Debug, Serialize)]
pub struct AgentCredentialRevocationResponse {
    pub agent_id: String,
    pub credential_id: String,
    pub status: String,
    pub revoked_at: DateTime,
}

/// 吊销一台 Agent 的请求体（按 `agent_id` 加入拒绝名单，见 §5.6）。
#[derive(Debug, Clone, Deserialize)]
pub struct RevokeAgentRequest {
    /// 人工填写的吊销原因；不填就是空串。
    #[serde(default)]
    pub reason_code: String,
    /// 谁吊销的（管理面录入）；不填就是空串。
    #[serde(default)]
    pub requested_by: String,
}

/// 拒绝名单视图（管理面列表）。
#[derive(Debug, Serialize)]
pub struct AgentRevocationsView {
    /// 仍在生效（未到 GC 水位）的条目，新的在前。
    pub revocations: Vec<StoredAgentRevocation>,
    pub generated_at: DateTime,
}

/// 解除吊销的结果（管理面）。
#[derive(Debug, Serialize)]
pub struct AgentRevocationLiftedResponse {
    pub agent_id: String,
    pub status: String,
}

/// 设置安装包地址的请求体：**按平台**一次一套（多平台 agentd，缺任一整体拒绝）。
#[derive(Debug, Clone, Deserialize)]
pub struct SetAgentInstallPackageRequest {
    pub artifacts: Vec<SetAgentInstallPackageArtifact>,
    pub requested_by: Option<String>,
    /// wist-hub 访问令牌（可选，不入库）：页面按请求输入，只在本次取包时使用；
    /// 缺省 = 用 `[hub] token`。
    #[serde(default)]
    pub hub_token: Option<String>,
    /// wist-hub 基地址（可选覆盖，不入库）：页面按请求输入；缺省 = `[hub] base_url`。
    #[serde(default)]
    pub hub_base_url: Option<String>,
}

/// 请求体里的一个平台制品。
#[derive(Debug, Clone, Deserialize)]
pub struct SetAgentInstallPackageArtifact {
    /// 目标平台（target-triple），如 `aarch64-apple-darwin` / `x86_64-unknown-linux-musl`。
    pub platform: String,
    pub package_url: String,
    /// 期望摘要（sha256，可带 `sha256:` 前缀）。
    ///
    /// **必填**：包的 sha256 是内容身份，网关拿块字节核对、不符即拒；缺了就没有可校验的事实来源。
    pub package_sha256: String,
    /// 中心镜像地址（**provenance/留痕**）：发布 ② 由 gwlinkd 交付时带上；网关**不**据此取包
    /// （它取 `package_url`），只记进历史当作「这个包从哪来」。人填来源（admin 端点）不填。
    #[serde(default)]
    pub origin: Option<String>,
}

/// 安装包来源响应：**按平台**列出已录入的一份。
#[derive(Debug, Serialize)]
pub struct AgentInstallPackageResponse {
    pub packages: Vec<AgentInstallPackagePlatform>,
    /// 录入时算出的兼容性报告；老客户端忽略即可。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compatibility: Vec<AgentInstallPackageCompat>,
}

/// 一个平台包的兼容性报告。
#[derive(Debug, Serialize)]
pub struct AgentInstallPackageCompat {
    pub platform: String,
    pub package_id: String,
    pub version: String,
    pub compatibility: wist_release::compat::CompatReport,
}

/// 一个平台的当前安装包来源（对应模型 `AgentInstallPackageAddress`，`address_id` = 平台）。
#[derive(Debug, Serialize)]
pub struct AgentInstallPackagePlatform {
    /// 目标平台（target-triple）。
    pub platform: String,
    pub package_url: String,
    pub package_sha256: Option<String>,
    pub updated_by: String,
    /// 未设置过时为 null。
    pub updated_at: Option<DateTime>,
}

/// 安装包录入历史里的一条（列表用）。
///
/// 模型 `Control.Agent.Enrollment.AgentInstallPackageHistoryEntry`（升级计划从这里选包）。
/// **不加 `serde(rename_all)`**：对外协议是 snake_case，前端按它解析。
#[derive(Debug, Serialize, ::jumo_derive::Jumo)]
#[jumo(
    kind = "struct",
    domain = "Control",
    module = "Control.Agent.Enrollment"
)]
pub struct AgentInstallPackageHistoryEntry {
    pub package_id: String,
    pub source: String,
    pub package_sha256: String,
    pub version: String,
    pub arch: String,
    /// 由网关派生的下载地址（可直接给 agent 用）：
    /// `<生效对外基址>/api/v1/agent/packages/<package_id>`。
    pub agent_package_url: String,
    pub created_by: String,
    pub created_at: String,
    /// 按**当前网关版本**重算的兼容性报告（包内没有 `compat.json` → `unknown`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compatibility: Option<wist_release::compat::CompatReport>,
}

/// 安装包录入历史列表响应。
#[derive(Debug, Serialize)]
pub struct AgentInstallPackageHistoryResponse {
    pub packages: Vec<AgentInstallPackageHistoryEntry>,
}

/// 设置 Agent 数据面上送地址的请求体。
#[derive(Debug, Clone, Deserialize)]
pub struct SetAgentUplinkRequest {
    pub host: String,
    /// 用 `i64` 收下再校验：用 `u16` 的话越界值会被 axum 的 JSON 提取器判成 422，
    /// 而这里约定一律用 400 + 纯文本原因回给管理面。
    pub port: i64,
    /// 部署级启用开关：`true` = 本网关授权的所有 agent 都启用主机内容上送（日志 / 指标），
    /// 不必先派工。
    ///
    /// **缺省（不带这个键）= 保持已存的值**，而不是「关掉」：
    ///   * 已存值没有（从未录入过）→ `false`，所以老客户端**永远不可能顺手把全队打开**；
    ///   * 已存值是 `true` → 保持 `true`，所以老客户端改一下地址也不会**静默掉全队的上送**。
    ///
    /// 只有显式 `false` 才关。两个方向都是安全的那一侧。
    #[serde(default)]
    pub enabled: Option<bool>,
    pub requested_by: Option<String>,
}

/// 数据面上送地址响应（对应模型 `AgentUplinkAddress`）。
#[derive(Debug, Serialize)]
pub struct AgentUplinkResponse {
    pub setting_id: String,
    pub host: String,
    pub port: u16,
    /// 部署级启用开关的生效值（见 [`SetAgentUplinkRequest::enabled`]）。
    pub enabled: bool,
    pub updated_by: String,
    /// 未设置过时为 null。
    pub updated_at: Option<DateTime>,
    /// 这个 `enabled` 是不是管理面**录入**的（而不是部署派生的默认 `false`）。
    ///
    /// 为什么需要它：地址与开关共用一个响应，页面要能区分「没录入过」与「录入过一次不开」。
    /// 与 `updated_at` 同口径（它是同一行设置的更新时刻，派生值里为空）。
    pub enabled_configured: bool,
}

/// 设置网关对外地址的请求体。
#[derive(Debug, Clone, Deserialize)]
pub struct SetAgentAdvertiseUrlRequest {
    /// 对外基址，形如 `https://gateway.example.com`；允许带尾斜杠，保存时裁掉。
    pub url: String,
    pub requested_by: Option<String>,
}

/// 网关对外地址响应。
///
/// `url` 为空 = 管理面没设置过，此时网关实际用的是配置文件里的
/// `server.public_base_url`，也就是 `fallback_url`。管理面要能回答「不设置的话
/// agent 会连到哪里」，所以两个都给，而不是只回一个空值。
#[derive(Debug, Serialize)]
pub struct AgentAdvertiseUrlResponse {
    pub setting_id: String,
    /// 管理面设置值；未设置时为空串。
    pub url: String,
    /// 未设置时网关实际使用的基址（配置文件值，无尾斜杠）。
    pub fallback_url: String,
    pub updated_by: String,
    /// 未设置过时为 null。
    pub updated_at: Option<DateTime>,
}

/// 设置批量安装码策略的请求体。
///
/// 两个字段都**必填**：它们是一组策略，只改一个会让“我看到的值”和“实际生效的值”分家。
#[derive(Debug, Clone, Deserialize)]
pub struct SetAgentInstallPolicyRequest {
    /// 批量码有效期（秒）。
    pub batch_ttl_seconds: i64,
    /// 批量码最多可注册台数。
    pub batch_max_uses: u32,
    pub requested_by: Option<String>,
}

/// 批量安装码策略的生效值视图。
///
/// `source=config` = 管理面没设置过，用的是部署配置的 `[agent] batch_bootstrap_*`。
/// `limits` 把允许上限一并下发，页面做输入约束时不用再硬编码一份。
#[derive(Debug, Serialize)]
pub struct AgentInstallPolicyResponse {
    pub batch_ttl_seconds: i64,
    pub batch_max_uses: u32,
    /// `setting` / `config`。
    pub source: String,
    pub updated_by: String,
    /// 未设置过时为 null。
    pub updated_at: Option<DateTime>,
    pub limits: AgentInstallPolicyLimits,
}

#[derive(Debug, Serialize)]
pub struct AgentInstallPolicyLimits {
    pub batch_ttl_seconds: i64,
    pub batch_max_uses: u32,
}

/// 当前生效的发现方向策略表视图（管理面）。
///
/// `configured=false` 表示这台网关没配策略表（agent 回落内建默认值），与「配了一张空表」
/// 区分开：后者在装载期就被拒了，不可能出现在这里。
#[derive(Debug, Serialize)]
pub struct DiscoveryPoliciesView {
    pub configured: bool,
    /// 未配置时为 null（不编一份空表来冒充“已配置”）。
    pub policy: Option<DiscoveryAspectPolicySet>,
    /// 每台已注册 Agent 实际生效的策略版本。
    ///
    /// 为什么**包含从未上报过的 Agent**：运维的问题是「谁还没生效」，那些从没打过状态
    /// 上报的机器必须**看得见**（`applied_policy_version=null`），而不是从列表里静默消失 ——
    /// 看不见的机器正是最可能漏掉的那一批。
    pub agents: Vec<AgentAppliedDiscoveryPolicy>,
    /// 与其它管理面视图一致：带上“这份视图是什么时候生成的”。
    pub generated_at: DateTime,
}

/// 单台 Agent 实际生效的发现方向策略版本（对应模型侧的并行类型）。
#[derive(Debug, Serialize)]
pub struct AgentAppliedDiscoveryPolicy {
    pub agent_id: String,
    /// null = 这台机器还没拉到策略表（在用内建默认周期）；0 是一个真实版本，不可混同。
    pub applied_policy_version: Option<i64>,
    pub instance_id: String,
    /// null = 从未上报过状态（只有注册记录）。
    ///
    /// 为什么不用空串：这套 API 里「没有」一律用 null（同 `applied_policy_version`、
    /// 同相邻视图的 `updated_at`），空串是另一种需要调用方另记的约定。
    pub last_seen_at: Option<String>,
}

/// Agent 用途视图（对应模型 `AgentPurposeView`）。
///
/// 三分**并列**：事实（agentd 报）/ 推断（网关算，可变可过期）/ 判定（人定，留痕）。
/// 冲突时以判定为准，但推断仍然并列展示 —— 不是谁盖掉谁。
/// 尚未上报事实的新 Agent：事实与建议都为 null，不伪造结论。
#[derive(Debug, Serialize)]
pub struct AgentPurposeResponse {
    pub agent_id: String,
    pub fact_summary: Option<StoredAgentFactSummary>,
    pub suggestion: Option<StoredPurposeSuggestion>,
    /// 人工判定：采纳建议或改判后落库（采集范围变更的前置）。
    pub classification: Option<StoredAgentClassification>,
    pub generated_at: DateTime,
}

pub async fn get_agent_runtime_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let agent = match state.store.get_agent(&agent_id).await {
        Ok(Some(agent)) => agent,
        Ok(None) => {
            return ApiError::not_found(
                codes::AGENT_NOT_FOUND,
                format!("unknown agent {agent_id}"),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response();
        }
    };
    let certificate_status = match state.store.get_agent_certificate_status(&agent_id).await {
        Ok(status) => status.map(|status| wist_api::status::AgentCertificateStatus {
            not_after: status.not_after,
            remaining_seconds: status.remaining_seconds,
            state: status.state,
            last_renewal: status.last_renewal,
        }),
        Err(err) => {
            // 这是 agent 自报的**可观测性**字段（§5.5），非安全关键：读不出来就降级成
            // 「未上报」并记一行，不要把整个运行态接口（它还有 revoked 等关键信息）打成 500。
            log::warn!(
                "event=AgentCertificateStatusReadFailed agent_id={agent_id} detail=\"{err}\""
            );
            None
        }
    };
    let revoked = match state.store.is_agent_revoked(&agent_id).await {
        Ok(revoked) => revoked,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_REVOCATION_UNAVAILABLE,
                "failed to load agent revocation",
                err,
            )
            .into_response();
        }
    };
    Json(runtime_status(
        &agent.agent_id,
        &agent.instance_id,
        &agent.version,
        // 与列表页共用同一在线口径：不写死 "online"，否则同一台机器两处答案会相反。
        agent_status_label(&agent.last_seen_at),
        "healthy",
        &agent.node_id,
        &agent.hostname,
        &agent.ip_addresses,
        &agent.last_seen_at,
        agent.last_memory_bytes,
        agent.last_cpu_percent,
        agent.last_cpu_cores,
        agent.last_admin_latency_ms,
        agent.uplink_state,
        certificate_status,
        revoked,
    ))
    .into_response()
}

/// 删除一台**离线** Agent（连同它的实例、凭据与所有派生态数据）—— **不可恢复**。
///
/// 只允许离线：在线机器还在上报，删了它下一刻会用旧凭据重连、可能又注册回来，运维看到的
/// 「删了又回来」比不删更困惑；而且它可能正写库。离线才删得干净。
///
/// 判据与列表 / 运行态**同一处**（`overview::agent_is_online`，300s 窗口）—— 不然会出现
/// 「列表说离线、却删不掉」这种自相矛盾。
///
/// 前端要两次确认：删除不可恢复，一次点击不够。
pub async fn delete_agent(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let agent = match state.store.get_agent(&agent_id).await {
        Ok(Some(agent)) => agent,
        Ok(None) => {
            return ApiError::not_found(
                codes::AGENT_NOT_FOUND,
                format!("unknown agent {agent_id}"),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response();
        }
    };
    if super::overview::agent_is_online(&agent.last_seen_at, &DateTime::now()) {
        return ApiError::conflict(
            codes::AGENT_ONLINE,
            format!("agent {agent_id} is online; only offline agents can be deleted"),
        )
        .into_response();
    }
    match state.store.delete_agent(&agent_id).await {
        Ok(true) => {
            // 运行时态也要一起消失：否则同名 agent 重新注册时，页面会先显示上一段生命的
            // 版本 / CPU / 最后在线时间（库里的行已经是新的，内存里还是旧的）。
            state.runtime_plane.forget(&agent_id);
            Json(AgentDeletionResult {
                agent_id,
                deleted_at: DateTime::now(),
            })
            .into_response()
        }
        Ok(false) => {
            ApiError::not_found(codes::AGENT_NOT_FOUND, format!("unknown agent {agent_id}"))
                .into_response()
        }
        Err(err) => ApiError::internal(codes::AGENT_DELETE_FAILED, "failed to delete agent", err)
            .into_response(),
    }
}

/// 删除一台 Agent 的结果回执（模型 `Control.Agent.Identity.AgentDeletionResult`）。
///
/// 为什么回一个体而不回 204：模型里每个 bind entry 都要一个具名 `status` 类型，
/// 没有“无体”这个概念；顺带前端也能拿 `agent_id` 做提示。
/// **不加 `serde(rename_all)`**：对外协议是 snake_case，前端按它解析。
#[derive(Debug, Serialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Identity")]
pub struct AgentDeletionResult {
    pub agent_id: String,
    pub deleted_at: DateTime,
}

/// 查看某台 Agent 的用途（对应模型 `ViewAgentPurpose`）。
///
/// 未知 agent 回 404：与 `runtime-status` 一致 —— "这台机器不存在"与"它还没报过事实"
/// 是两回事，不能都当空视图返回。
pub async fn view_agent_purpose(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.get_agent(&agent_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return ApiError::not_found(
                codes::AGENT_NOT_FOUND,
                format!("unknown agent {agent_id}"),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response();
        }
    };
    let fact_summary = match state.store.get_agent_fact_summary(&agent_id).await {
        Ok(summary) => summary,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_FACT_SUMMARY_UNAVAILABLE,
                "failed to load agent fact summary",
                err,
            )
            .into_response();
        }
    };
    let suggestion = match state.store.get_purpose_suggestion(&agent_id).await {
        Ok(suggestion) => suggestion,
        Err(err) => {
            return ApiError::internal(
                codes::PURPOSE_SUGGESTION_UNAVAILABLE,
                "failed to load purpose suggestion",
                err,
            )
            .into_response();
        }
    };
    let suggestion = refresh_suggestion_for_read(&state, fact_summary.as_ref(), suggestion).await;
    let classification = match state.store.get_agent_classification(&agent_id).await {
        Ok(classification) => classification,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_CLASSIFICATION_UNAVAILABLE,
                "failed to load agent classification",
                err,
            )
            .into_response();
        }
    };
    Json(AgentPurposeResponse {
        agent_id,
        fact_summary,
        suggestion,
        classification,
        generated_at: DateTime::now(),
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ClassifyAgentRequest {
    pub machine_class: String,
    #[serde(default)]
    pub suggestion_id: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// 归档某台 Agent 的用途判定（人工判定）。
///
/// 采集范围是合规边界：判定是授权工作模板的前置，必须由人落这一笔。
/// 分类必须与该机器**已观测到的平台**一致（MacDaily/MacDev → macos，Linux* → linux）。
/// 平台只能从事实摘要的 `os` 判定：**没上报过事实就不放行**，而不是默认通过。
pub async fn classify_agent(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<ClassifyAgentRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let machine_class = input.machine_class.trim();
    if !MACHINE_CLASSES.contains(&machine_class) {
        return ApiError::bad_request(
            codes::UNKNOWN_MACHINE_CLASS,
            format!("unknown machine_class {machine_class:?}"),
        )
        .into_response();
    }
    let expected_platform =
        platform_for_machine_class(machine_class).expect("validated machine class has a platform");
    let summary = match state.store.get_agent_fact_summary(&agent_id).await {
        Ok(summary) => summary,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_FACT_SUMMARY_UNAVAILABLE,
                "failed to load agent fact summary",
                err,
            )
            .into_response();
        }
    };
    let Some(summary) = summary else {
        return ApiError::bad_request(
            codes::CLASSIFICATION_REQUIRES_FACT_SUMMARY,
            format!("cannot classify {agent_id}: no observed platform yet (no fact summary)"),
        )
        .into_response();
    };
    if summary.os != expected_platform {
        return ApiError::bad_request(
            codes::MACHINE_CLASS_PLATFORM_MISMATCH,
            format!(
                "machine_class {machine_class} belongs to {expected_platform}, but the agent platform is {}",
                summary.os
            ),
        )
        .into_response();
    }
    let classification = StoredAgentClassification {
        agent_id: agent_id.clone(),
        machine_class: machine_class.to_string(),
        suggestion_id: input.suggestion_id.filter(|value| !value.trim().is_empty()),
        note: input.note.filter(|value| !value.trim().is_empty()),
        // 网关只校验共享 admin token，暂无主体身份；先记 "admin"（模型里是 actor_identity）。
        decided_by: "admin".to_string(),
        decided_at: chrono::Utc::now().to_rfc3339(),
    };
    if let Err(err) = state
        .store
        .upsert_agent_classification(&classification)
        .await
    {
        return ApiError::internal(
            codes::AGENT_CLASSIFICATION_STORE_FAILED,
            "failed to store agent classification",
            err,
        )
        .into_response();
    }
    Json(classification).into_response()
}

/// 管理面视图：某台 Agent 的最近一条命令（当前用于 `refresh_facts`）。
#[derive(Debug, Serialize)]
pub struct AgentCommandResponse {
    agent_id: String,
    command_id: Option<String>,
    kind: Option<String>,
    /// RFC3339（展示用）：由 `requested_at_ms` 渲染。
    requested_at: Option<String>,
    /// agent 回传结果的时刻；`None` = 还没被认领。
    acknowledged_at: Option<String>,
    /// 见 `wist_api::status::command_outcome`（网关侧含 `superseded`）。
    outcome: Option<String>,
    detail: Option<String>,
}

pub(super) fn agent_command_response(
    agent_id: &str,
    command: Option<StoredAgentCommand>,
) -> AgentCommandResponse {
    match command {
        Some(command) => AgentCommandResponse {
            agent_id: agent_id.to_string(),
            command_id: Some(command.command_id),
            kind: Some(command.kind),
            requested_at: chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
                command.requested_at_ms,
            )
            .map(|at| at.to_rfc3339()),
            acknowledged_at: command.acked_at,
            outcome: command.outcome,
            detail: command.detail,
        },
        None => AgentCommandResponse {
            agent_id: agent_id.to_string(),
            command_id: None,
            kind: None,
            requested_at: None,
            acknowledged_at: None,
            outcome: None,
            detail: None,
        },
    }
}

/// 查看某台 Agent 最近一次「重采 + 重报」命令（管理面按钮的轮询）。
///
/// 读之前先扫一遍过期：状态上报里也有同样的收口，但那只发生在「这台机器还在上报」时。
/// 一台长期离线 / 旧 agent 的命令不在这里收口，就会在页面上永远显示「等待认领」——
/// 运维看到的是一个停不下来的状态，而不是「下不去了」。
pub async fn view_agent_fact_refresh(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let now = chrono::Utc::now();
    if let Err(err) = state
        .store
        .expire_pending_agent_commands(
            &agent_id,
            now.timestamp_millis() - super::agent_ops::PENDING_COMMAND_TTL_MS,
            &now.to_rfc3339(),
        )
        .await
    {
        // 收口失败不能把「查看」变成 500：页面还能显示已确认的结果。
        log::warn!(
            "event=AgentCommandExpireFailed agent_id={} detail=\"{err}\"",
            agent_id
        );
    }
    match state
        .store
        .get_latest_agent_command(&agent_id, wist_api::status::command_kind::REFRESH_FACTS)
        .await
    {
        Ok(command) => Json(agent_command_response(&agent_id, command)).into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_COMMAND_LOAD_FAILED,
            "failed to load agent command",
            err,
        )
        .into_response(),
    }
}

/// 发起一次「重采 + 重报」。
///
/// 命令不直接推下去：agent 没有入站监听面，它在**下一个状态上报的回执**里认领
/// （`AgentStatusAck.commands`，上报间隔 3s）；认领后在本地全量重采并立即上报事实。
/// 重复发起会覆盖上一条未执行的同 kind 命令（`superseded`）。
pub async fn request_agent_fact_refresh(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let now = chrono::Utc::now();
    let requested_at_ms = now.timestamp_millis();
    // 用微秒做 id：同一毫秒内的两次提交也不能撞成一个 id（撞了会被 `DO NOTHING` 吞掉）。
    let command = StoredAgentCommand {
        command_id: format!("cmd_{}_refresh_{}", agent_id, now.timestamp_micros()),
        agent_id: agent_id.clone(),
        kind: wist_api::status::command_kind::REFRESH_FACTS.to_string(),
        params: String::new(),
        requested_at_ms,
        acked_at: None,
        claimed_at: None,
        outcome: None,
        detail: None,
        // G1：审计——重采虽不读客户文件内容，但它是“谁让这台机器动了”的一环；
        // 与调查共用一列，口径统一（`admin:<token 指纹>`）。
        requested_by: super::admin_auth::admin_actor(&state.config),
    };
    match state.store.enqueue_agent_command(&command, true).await {
        Ok(()) => Json(agent_command_response(&agent_id, Some(command))).into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_COMMAND_STORE_FAILED,
            "failed to enqueue agent command",
            err,
        )
        .into_response(),
    }
}

#[derive(Debug, Serialize)]
struct MachineClassCountResponse {
    machine_class: String,
    agent_count: i64,
}

#[derive(Debug, Serialize)]
struct PurposeCoverageResponse {
    total_agents: i64,
    classified_agents: i64,
    unclassified_agents: i64,
    by_class: Vec<MachineClassCountResponse>,
    generated_at: String,
}

/// 把授权/撤回被拒的原因映射成 HTTP 状态。
///
/// 三档分开是有意的：
///   * `BadRequest` —— 请求本身不成立（写错了面名、把 macOS 专有面派给 Linux 机器）；
///   * `Conflict` —— 请求成立但与当前状态冲突（采集未就绪、版本回退、不可中断却要暂停）：
///     它是「现在不行」，人该做的是等采集就绪或换个动作，而不是改请求；
///   * `NotFound` —— 目标不存在。
fn rejection_response(rejection: WorkRejection) -> Response {
    let message = rejection.message().to_string();
    match &rejection {
        WorkRejection::NotFound(_) => ApiError::not_found(codes::WORK_NOT_FOUND, message),
        WorkRejection::BadRequest(_) => ApiError::bad_request(codes::WORK_BAD_REQUEST, message),
        WorkRejection::Conflict(_) => ApiError::conflict(codes::WORK_CONFLICT, message),
    }
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct GrantWorkRequest {
    /// `Standing` | `OneShot`（与模型 `WorkKind` 同形）。
    pub work_kind: String,
    /// 常驻工作按**面**授权（`Standing` 时必填）。
    #[serde(default)]
    pub family: Option<String>,
    /// 一次性工作按**动作**授权（`OneShot` 时必填）。
    #[serde(default)]
    pub action: Option<String>,
    /// 常驻：留空 = 由网关按事实从采集目录展开；写了 = 必须是该面上的目录单元。
    #[serde(default)]
    pub spec: String,
    #[serde(default)]
    pub plan_version: Option<i64>,
    #[serde(default)]
    pub scheduled_at: Option<String>,
    #[serde(default)]
    pub deadline_at: Option<String>,
    #[serde(default)]
    pub timeout_seconds: Option<i64>,
}

/// 授权或更新某 Agent 的工作（`AdminGrantWork`）。
///
/// `work_kind` 决定哪些字段必填 —— 这层校验必须在实现里，且要报得清楚：
/// 「派一份常驻工作」与「派一件升级」需要的东西不一样，共用一个模糊的接口只会
/// 让人对着 400 猜自己漏了什么。
#[allow(clippy::result_large_err)]
pub async fn grant_work(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<GrantWorkRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    match input.work_kind.trim() {
        "Standing" => {
            let response = grant_standing_work(&state, &agent_id, &input).await;
            auto_probe_on_conflict(&state, &agent_id, response.status()).await;
            response
        }
        "OneShot" => {
            let response = grant_one_shot_work(&state, &agent_id, &input).await;
            auto_probe_on_conflict(&state, &agent_id, response.status()).await;
            response
        }
        other => ApiError::bad_request(
            codes::UNKNOWN_WORK_KIND,
            format!("unknown work_kind {other:?} (Standing | OneShot)"),
        )
        .into_response(),
    }
}

/// 授权被拒（409）时顺手让机器再探一次 —— **只在证据缺失时**。
///
/// 为什么放在 409 上：这是现场唯一的入口（人点了授权、被拒了）。让他再去点一次「预检」
/// 是多余的一步；探针是只读、毫秒级的，代价可以忽略。页面下一次重试（≥3s）就拿到实测了。
async fn auto_probe_on_conflict(state: &ApiState, agent_id: &str, status: StatusCode) {
    if status != StatusCode::CONFLICT {
        return;
    }
    if crate::api::preflight::enqueue_if_evidence_missing(state, agent_id).await {
        log::info!("event=CollectionPreflightAutoEnqueued agent_id={agent_id}");
    }
}

/// 派一份常驻工作：面就绪度闸门 → 用途判定 → 按事实展开或校验 spec → 落库。
///
/// 顺序不是随意排的：先要判定（否则不知道是哪类机器、取不到模板），再要采集就绪
/// （否则展开出来的单元落不了数据面），最后才谈内容。
#[allow(clippy::result_large_err)]
async fn grant_standing_work(
    state: &ApiState,
    agent_id: &str,
    input: &GrantWorkRequest,
) -> Response {
    grant_standing_work_as(state, agent_id, input, "admin").await
}

/// 同 [`grant_standing_work`]，但记录是**谁**下的授权（审计）：
/// 人工点击是 `admin`，关键服务自动开面是 `key-service`。
pub(crate) async fn grant_standing_work_as(
    state: &ApiState,
    agent_id: &str,
    input: &GrantWorkRequest,
    updated_by: &str,
) -> Response {
    let knowledge = state.knowledge();
    let Some(content) = knowledge.content.as_deref() else {
        return ApiError::unavailable(
            codes::COLLECTION_CONTENT_UNAVAILABLE,
            "collection content is not loaded: 配置 [content] 三件套后重启网关",
        )
        .into_response();
    };
    let family = match input.family.as_deref().map(str::trim) {
        Some(family) if !family.is_empty() => family,
        _ => {
            return ApiError::bad_request(
                codes::WORK_FAMILY_REQUIRED,
                "family is required for work_kind = Standing",
            )
            .into_response();
        }
    };
    // `ApplicationLog` 的特殊之处不在入口，而在**物化方式**：它没有知识库单元，
    // 单元来自「这台机器的自定义采集目录」。授权入口与其它面**完全一样**（标准受权流），
    // 只是目录/后缀仍然是网关侧配置（`/custom-log-sources`）—— 配置 ≠ 授权。
    // 具体分支在 `spec_result` 处（不进模板展开）。
    let classification = match state.store.get_agent_classification(agent_id).await {
        Ok(classification) => classification,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_CLASSIFICATION_UNAVAILABLE,
                "failed to load agent classification",
                err,
            )
            .into_response();
        }
    };
    // **平台取自已观测事实**（`fact_summary.os`），不取自“人判的用途”：
    // 事实是真的，用途是猜的；而且 Linux 已经不需要用途判定（模板按平台一份，面由事实门裁剪）。
    // 没有事实 = 不知道是哪类机器，也就无从裁剪 —— 如实说清楚要先去探一次。
    let facts = match crate::api::preflight::evaluation_facts(state, agent_id).await {
        Ok(facts) => facts,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_FACT_SUMMARY_UNAVAILABLE,
                "failed to load agent fact summary",
                err,
            )
            .into_response();
        }
    };
    let Some(facts) = facts else {
        return ApiError::bad_request(
            codes::WORK_SPEC_UNDERIVABLE,
            format!("cannot grant work to {agent_id}: 还没有事实摘要（无事实就无从裁剪）"),
        )
        .into_response();
    };
    // 平台取自事实（`fact_summary.os`）；异常 / 老上报里没有 os 时退回判定里的平台
    // （兼容路径，不改变正常链路：正常 agentd 一定带 os）。
    let platform = match facts.os.as_str() {
        "" => classification
            .as_ref()
            .and_then(|item| platform_for_machine_class(&item.machine_class))
            .map(str::to_string),
        os => Some(os.to_string()),
    };
    let Some(platform) = platform else {
        return ApiError::bad_request(
            codes::WORK_SPEC_UNDERIVABLE,
            format!(
                "cannot grant work to {agent_id}: 事实摘要里没有操作系统，平台未知就取不到模板"
            ),
        )
        .into_response();
    };
    let platform = platform.as_str();
    let Some(machine_class) = content.effective_machine_class(
        platform,
        classification
            .as_ref()
            .map(|item| item.machine_class.as_str()),
    ) else {
        return ApiError::bad_request(
            codes::MACHINE_CLASS_NO_PLATFORM,
            format!("平台 {platform} 没有基线模板（内容缺配）"),
        )
        .into_response();
    };
    if let Err(rejection) = work_rules::check_family_grantable(content, family, platform) {
        return rejection_response(rejection);
    }
    let existing = match state.store.list_standing_work(agent_id).await {
        Ok(works) => works.into_iter().find(|work| work.family == family),
        Err(err) => {
            return ApiError::internal(
                codes::STANDING_WORK_UNAVAILABLE,
                "failed to load standing work",
                err,
            )
            .into_response();
        }
    };
    let requested_spec = input.spec.trim();
    // D7：这台机器自报的日志能力。`None`（旧 agentd 没报）时**能力裁剪**仍走保守路径
    // （见 `materialize_spec` 里 `drop_if_contains` 的降级）。
    // 同一行把 agentd 版本带出来：知识库可能声明「本单元要求 ≥ X」（包级与单元级取高者）。
    let (capabilities, agent_version) = match state.store.get_agent(agent_id).await {
        Ok(Some(agent)) => (agent.logs_capabilities, agent.version),
        Ok(None) => (None, String::new()),
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_FACT_SUMMARY_UNAVAILABLE,
                "failed to load agent capabilities",
                err,
            )
            .into_response();
        }
    };
    // 日志源候选：与预检**同一份**输入（否则会出现「预检说可以、授权却拒绝」）。
    let log_sources = match state.store.list_agent_log_sources(agent_id).await {
        Ok(sources) => sources,
        Err(err) => {
            return ApiError::internal(
                codes::STANDING_WORK_UNAVAILABLE,
                "failed to load agent log sources",
                err,
            )
            .into_response();
        }
    };
    // 平台为这台主机指定的网卡（`InterfaceFlow:platform` 的落实值）。
    // 与预检同源：读不到就让授权失败，而不是派一个「平台说能授、派下去没网卡」的单元。
    let flow_interface =
        match crate::app::flow_interface::effective_ifname(state.store.as_ref(), agent_id).await {
            Ok(ifname) => ifname,
            Err(err) => {
                return ApiError::internal(
                    codes::STANDING_WORK_UNAVAILABLE,
                    "failed to load agent flow interface",
                    err,
                )
                .into_response();
            }
        };
    let sensitivity_snapshot = match state.sensitivity_snapshot().await {
        Ok(snapshot) => snapshot,
        Err(err) => {
            return ApiError::internal(
                codes::COLLECTION_SENSITIVITY_OVERRIDE_UNAVAILABLE,
                "failed to load sensitivity tenant overrides",
                err,
            )
            .into_response();
        }
    };
    let sensitivity = sensitivity_snapshot.resolver_for(content);
    let source_context = crate::app::log_source::SourceContext {
        log_sources: &log_sources,
        roots: &state.config.allowed_source_roots,
        agent_version: Some(agent_version.as_str()).filter(|value| !value.is_empty()),
        flow_interface: flow_interface.as_deref(),
        sensitivity,
    };
    // D8：来源统一按面的 origins 管线处理（curated + host_config 合并选中）。
    let custom_log_sources =
        if content.family_supports_origin(family, wist_contracts::work::unit_origin::HOST_CONFIG) {
            match state.store.list_agent_custom_log_sources(agent_id).await {
                Ok(sources) => sources,
                Err(err) => {
                    return ApiError::internal(
                        codes::CUSTOM_LOG_SOURCE_UNAVAILABLE,
                        "failed to load custom log sources",
                        err,
                    )
                    .into_response();
                }
            }
        } else {
            Vec::new()
        };
    let spec_result = if requested_spec.is_empty() {
        // 与预检**同一份**事实（已在上面取好）：摘要 + 路径维度被本机实测覆盖。
        work_rules::derive_spec_with_origins(
            content,
            &machine_class,
            platform,
            family,
            &facts,
            capabilities.as_ref(),
            source_context,
            &custom_log_sources,
        )
    } else if content.family_supports_origin(family, wist_contracts::work::unit_origin::HOST_CONFIG)
    {
        return ApiError::bad_request(
            codes::WORK_SPEC_UNDERIVABLE,
            format!("{family} 不支持手写 spec：目录/后缀由采集目录配置驱动"),
        )
        .into_response();
    } else {
        work_rules::validate_spec(
            content,
            platform,
            family,
            requested_spec,
            capabilities.as_ref(),
            source_context,
        )
    };
    let (spec, catalog_version) = match spec_result {
        Ok(pair) => pair,
        Err(rejection) => return rejection_response(rejection),
    };
    let plan_version = match work_rules::next_plan_version(
        existing.as_ref().map(|work| work.plan_version),
        input.plan_version,
    ) {
        Ok(version) => version,
        Err(rejection) => return rejection_response(rejection),
    };
    let now = chrono::Utc::now().to_rfc3339();
    // D6：受控授权来源。暂停/恢复/撤回不改写原始来源；重复授权不降级更高优先级来源
    // （人工/模板 > 关键服务 > 自动基线）；已撤回后的重新授权记新来源。
    let incoming_origin = wist_contracts::work::grant_origin::from_actor(updated_by);
    let grant_origin = match existing.as_ref() {
        Some(existing) if existing.status != "revoked" => {
            let current = if existing.grant_origin.trim().is_empty() {
                wist_contracts::work::grant_origin::from_actor(&existing.updated_by)
            } else {
                existing.grant_origin.as_str()
            };
            if wist_contracts::work::grant_origin::priority(current)
                > wist_contracts::work::grant_origin::priority(incoming_origin)
            {
                current.to_string()
            } else {
                incoming_origin.to_string()
            }
        }
        _ => incoming_origin.to_string(),
    };
    let spec_origin = if !requested_spec.is_empty() {
        wist_contracts::work::spec_origin::MANUAL
    } else if content.family_supports_origin(family, wist_contracts::work::unit_origin::HOST_CONFIG)
        && !custom_log_sources.is_empty()
    {
        wist_contracts::work::spec_origin::HOST_CONFIG
    } else {
        wist_contracts::work::spec_origin::CURATED
    }
    .to_string();
    let mode = if !requested_spec.is_empty() {
        "manual"
    } else if content.family_supports_origin(family, wist_contracts::work::unit_origin::HOST_CONFIG)
        && !custom_log_sources.is_empty()
    {
        "derived"
    } else {
        "template"
    };
    // G1 授权/重新授权时落选中依据（与展开同源；D6/D4）。
    let selection_basis = work_rules::build_selection_basis(
        content,
        &machine_class,
        platform,
        family,
        &facts,
        source_context,
        &custom_log_sources,
        &spec,
        catalog_version,
        mode,
        updated_by,
        &now,
    );
    if let Err(detail) = selection_basis.validate() {
        return ApiError::internal(
            codes::WORK_GRANT_BUILD_FAILED,
            "failed to build selection basis",
            detail,
        )
        .into_response();
    }
    let work = StandingWork {
        work_id: existing
            .as_ref()
            .map(|work| work.work_id.clone())
            .unwrap_or_else(|| standing_work_id(agent_id, family)),
        agent_id: agent_id.to_string(),
        family: family.to_string(),
        spec,
        catalog_version,
        plan_version,
        effective_from: now.clone(),
        status: "active".to_string(),
        grant_origin,
        spec_origin,
        updated_by: updated_by.to_string(),
        updated_at: now.clone(),
    };
    if let Err(detail) = work.validate_origins() {
        return ApiError::internal(
            codes::WORK_GRANT_BUILD_FAILED,
            "failed to build standing work",
            detail,
        )
        .into_response();
    }
    if let Err(err) = state.store.save_standing_work(&work).await {
        return ApiError::internal(
            codes::STANDING_WORK_STORE_FAILED,
            "failed to store standing work",
            err,
        )
        .into_response();
    }
    if let Err(err) = state
        .store
        .save_standing_work_basis(&work.work_id, &selection_basis, &now)
        .await
    {
        return ApiError::internal(
            codes::STANDING_WORK_STORE_FAILED,
            "failed to store selection basis",
            err,
        )
        .into_response();
    }
    finish_work_mutation(
        state,
        agent_id,
        WorkReceipt {
            work_id: work.work_id.clone(),
            agent_id: agent_id.to_string(),
            work_kind: WorkKind::Standing,
            status: "accepted".to_string(),
            plan_version: work.plan_version,
            created_at: now,
        },
    )
    .await
}

/// 派一件一次性工作：动作 + 期限 + 预算，落库为 `dispatched` 等 Agent 确认。
async fn grant_one_shot_work(
    state: &ApiState,
    agent_id: &str,
    input: &GrantWorkRequest,
) -> Response {
    let action = match input.action.as_deref().map(str::trim) {
        Some(action) if !action.is_empty() => action,
        _ => {
            return ApiError::bad_request(
                codes::WORK_ACTION_REQUIRED,
                "action is required for work_kind = OneShot",
            )
            .into_response();
        }
    };
    if input.spec.trim().is_empty() {
        return ApiError::bad_request(
            codes::WORK_SPEC_REQUIRED,
            "spec is required for work_kind = OneShot",
        )
        .into_response();
    }
    // 绝对截止是必填：没有截止的「一次性工作」与常驻工作无从分辨，
    // 而两者的暂停、恢复、结算语义完全不同。
    let Some(deadline_at) = input
        .deadline_at
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return ApiError::bad_request(
            codes::WORK_DEADLINE_REQUIRED,
            "deadline_at is required for work_kind = OneShot",
        )
        .into_response();
    };
    if chrono::DateTime::parse_from_rfc3339(deadline_at).is_err() {
        return ApiError::bad_request(
            codes::WORK_DEADLINE_INVALID,
            format!("deadline_at must be RFC3339, got {deadline_at:?}"),
        )
        .into_response();
    }
    let timeout_seconds = match input.timeout_seconds {
        Some(value) if value > 0 => value,
        _ => {
            return ApiError::bad_request(
                codes::WORK_TIMEOUT_INVALID,
                "timeout_seconds must be a positive number of seconds",
            )
            .into_response();
        }
    };
    let now = chrono::Utc::now().to_rfc3339();
    let scheduled_at = input
        .scheduled_at
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&now)
        .to_string();
    if chrono::DateTime::parse_from_rfc3339(&scheduled_at).is_err() {
        return ApiError::bad_request(
            codes::WORK_SCHEDULED_AT_INVALID,
            format!("scheduled_at must be RFC3339, got {scheduled_at:?}"),
        )
        .into_response();
    }
    // `interruptible` 不在请求体里（模型消息也没这个字段）：一件活能不能中途暂停是
    // **动作目录的属性**，不该由每次派发的人各自声明 —— 否则同一种动作会因为两次派发
    // 的口径不同而行为不一。动作目录就位前，一律按不可中断收（宁可拒绝暂停，
    // 也不给人一个「以为暂停了、其实半个进程挂着」的假象）。
    let work = OneShotWork {
        work_id: one_shot_work_id(agent_id, action, &now),
        agent_id: agent_id.to_string(),
        action: action.to_string(),
        spec: input.spec.trim().to_string(),
        scheduled_at,
        deadline_at: deadline_at.to_string(),
        timeout_seconds,
        interruptible: false,
        status: "dispatched".to_string(),
        paused_at: None,
        paused_total_seconds: 0,
        current_step: None,
        completed_steps: Vec::new(),
        attempt: 0,
        issued_by: "admin".to_string(),
        issued_at: now.clone(),
    };
    let plan_version = 1;
    if let Err(err) = state
        .store
        .save_one_shot_work(&StoredOneShotWork {
            work: work.clone(),
            pre_pause_status: None,
        })
        .await
    {
        return ApiError::internal(
            codes::ONE_SHOT_WORK_STORE_FAILED,
            "failed to store one-shot work",
            err,
        )
        .into_response();
    }
    finish_work_mutation(
        state,
        agent_id,
        WorkReceipt {
            work_id: work.work_id.clone(),
            agent_id: agent_id.to_string(),
            work_kind: WorkKind::OneShot,
            status: "accepted".to_string(),
            plan_version,
            created_at: now,
        },
    )
    .await
}

/// 撤回一份工作：常驻 → `revoked`（撤销授权），一次性 → `canceled`（取消未了结的活）。
///
/// 为什么两种工作共用一条路由：对运维而言「別再做了」是一个动作；分两条路只是因为
/// 落地状态不同。参数里带 `reason_code` 是为了留痕 —— 「谁撤的」好查，「为什么撤」
/// 只能靠当时记的那一句。
#[derive(Debug, Deserialize)]
pub struct RevokeWorkRequest {
    #[serde(default)]
    pub reason_code: String,
}

pub async fn revoke_work(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path((agent_id, work_id)): Path<(String, String)>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<RevokeWorkRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let now = chrono::Utc::now().to_rfc3339();
    let reason = input.reason_code.trim();
    match load_work(&state, &agent_id, &work_id).await {
        Err(response) => *response,
        Ok(LoadedWork::Standing(work)) => {
            if work.status == "revoked" {
                return ApiError::conflict(
                    codes::WORK_ALREADY_REVOKED,
                    format!("standing work {work_id} is already revoked"),
                )
                .into_response();
            }
            let revoked = StandingWork {
                status: "revoked".to_string(),
                updated_at: now.clone(),
                ..work
            };
            if let Err(err) = state.store.save_standing_work(&revoked).await {
                return ApiError::internal(
                    codes::STANDING_WORK_STORE_FAILED,
                    "failed to store standing work",
                    err,
                )
                .into_response();
            }
            // `reason_code` 收下但暂不落库：审计事件（WorkRevoked）还没建。
            // 宁可在回执里如实回报，也不凭一个没人读的列假装留了痕。
            let _ = reason;
            finish_work_mutation(
                &state,
                &agent_id,
                WorkReceipt {
                    work_id: revoked.work_id.clone(),
                    agent_id: agent_id.clone(),
                    work_kind: WorkKind::Standing,
                    status: "revoked".to_string(),
                    plan_version: revoked.plan_version,
                    created_at: now,
                },
            )
            .await
        }
        Ok(LoadedWork::OneShot(stored)) => {
            if !stored.work.is_outstanding() {
                return ApiError::conflict(
                    codes::WORK_ALREADY_TERMINAL,
                    format!(
                        "one-shot work {work_id} is already {} (terminal)",
                        stored.work.status
                    ),
                )
                .into_response();
            }
            let mut canceled = stored;
            canceled.work.status = "canceled".to_string();
            canceled.work.paused_at = None;
            canceled.pre_pause_status = None;
            if let Err(err) = state.store.save_one_shot_work(&canceled).await {
                return ApiError::internal(
                    codes::ONE_SHOT_WORK_STORE_FAILED,
                    "failed to store one-shot work",
                    err,
                )
                .into_response();
            }
            finish_work_mutation(
                &state,
                &agent_id,
                WorkReceipt {
                    work_id: canceled.work.work_id.clone(),
                    agent_id: agent_id.clone(),
                    work_kind: WorkKind::OneShot,
                    status: "revoked".to_string(),
                    plan_version: 1,
                    created_at: now,
                },
            )
            .await
        }
    }
}

pub async fn pause_work(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path((agent_id, work_id)): Path<(String, String)>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let now = chrono::Utc::now().to_rfc3339();
    match load_work(&state, &agent_id, &work_id).await {
        Err(response) => *response,
        Ok(LoadedWork::Standing(work)) => {
            if work.status != "active" {
                return ApiError::conflict(
                    codes::WORK_NOT_ACTIVE,
                    format!(
                        "standing work {work_id} is {}; only active work can be paused",
                        work.status
                    ),
                )
                .into_response();
            }
            let paused = StandingWork {
                status: "paused".to_string(),
                updated_by: "admin".to_string(),
                updated_at: now.clone(),
                ..work
            };
            if let Err(err) = state.store.save_standing_work(&paused).await {
                return ApiError::internal(
                    codes::STANDING_WORK_STORE_FAILED,
                    "failed to store standing work",
                    err,
                )
                .into_response();
            }
            finish_work_mutation(
                &state,
                &agent_id,
                WorkReceipt {
                    work_id: paused.work_id.clone(),
                    agent_id: agent_id.clone(),
                    work_kind: WorkKind::Standing,
                    status: "paused".to_string(),
                    plan_version: paused.plan_version,
                    created_at: now,
                },
            )
            .await
        }
        Ok(LoadedWork::OneShot(stored)) => {
            let paused = match work_rules::pause_one_shot(&stored, &now) {
                Ok(paused) => paused,
                Err(rejection) => return rejection_response(rejection),
            };
            if let Err(err) = state.store.save_one_shot_work(&paused).await {
                return ApiError::internal(
                    codes::ONE_SHOT_WORK_STORE_FAILED,
                    "failed to store one-shot work",
                    err,
                )
                .into_response();
            }
            finish_work_mutation(
                &state,
                &agent_id,
                WorkReceipt {
                    work_id: paused.work.work_id.clone(),
                    agent_id: agent_id.clone(),
                    work_kind: WorkKind::OneShot,
                    status: "paused".to_string(),
                    plan_version: 1,
                    created_at: now,
                },
            )
            .await
        }
    }
}

pub async fn resume_work(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path((agent_id, work_id)): Path<(String, String)>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let now = chrono::Utc::now();
    let now_text = now.to_rfc3339();
    match load_work(&state, &agent_id, &work_id).await {
        Err(response) => *response,
        Ok(LoadedWork::Standing(work)) => {
            if work.status != "paused" {
                return ApiError::conflict(
                    codes::WORK_NOT_PAUSED,
                    format!(
                        "standing work {work_id} is {}; only paused work can be resumed",
                        work.status
                    ),
                )
                .into_response();
            }
            // 恢复**不重新审定**：仍用暂停前的同一版本（`plan_version` 不动）。
            let resumed = StandingWork {
                status: "active".to_string(),
                updated_by: "admin".to_string(),
                updated_at: now_text.clone(),
                ..work
            };
            if let Err(err) = state.store.save_standing_work(&resumed).await {
                return ApiError::internal(
                    codes::STANDING_WORK_STORE_FAILED,
                    "failed to store standing work",
                    err,
                )
                .into_response();
            }
            finish_work_mutation(
                &state,
                &agent_id,
                WorkReceipt {
                    work_id: resumed.work_id.clone(),
                    agent_id: agent_id.clone(),
                    work_kind: WorkKind::Standing,
                    status: "resumed".to_string(),
                    plan_version: resumed.plan_version,
                    created_at: now_text,
                },
            )
            .await
        }
        Ok(LoadedWork::OneShot(stored)) => {
            let resumed = match work_rules::resume_one_shot(&stored, now.timestamp_millis()) {
                Ok(resumed) => resumed,
                Err(rejection) => return rejection_response(rejection),
            };
            if let Err(err) = state.store.save_one_shot_work(&resumed).await {
                return ApiError::internal(
                    codes::ONE_SHOT_WORK_STORE_FAILED,
                    "failed to store one-shot work",
                    err,
                )
                .into_response();
            }
            let receipt = WorkReceipt {
                work_id: resumed.work.work_id.clone(),
                agent_id: agent_id.clone(),
                work_kind: WorkKind::OneShot,
                status: "resumed".to_string(),
                plan_version: 1,
                created_at: now_text,
            };
            finish_work_mutation(&state, &agent_id, receipt).await
        }
    }
}

enum LoadedWork {
    Standing(StandingWork),
    OneShot(StoredOneShotWork),
}

/// 按 `work_id` 找一份工作（两种都找）。找不到或不属于该 agent 都回 404。
///
/// 为什么要检查归属：路由里既有 agent 又有 work，只按 work_id 找就会让
/// 「用 A 机器的路径去改 B 机器的工作」这种错操作合法化。
///
/// 错误类型用 `Box<Response>`：`Response` 很大，直接当 `Err` 会让整条
/// `Result` 变胖（clippy 的 `result_large_err`），而这个返回值每次都在热路径上。
async fn load_work(
    state: &ApiState,
    agent_id: &str,
    work_id: &str,
) -> Result<LoadedWork, Box<Response>> {
    let standing = state
        .store
        .get_standing_work(work_id)
        .await
        .map_err(|err| {
            Box::new(
                ApiError::internal(
                    codes::STANDING_WORK_UNAVAILABLE,
                    "failed to load standing work",
                    err,
                )
                .into_response(),
            )
        })?;
    if let Some(work) = standing {
        if work.agent_id != agent_id {
            return Err(Box::new(not_found_work(agent_id, work_id)));
        }
        return Ok(LoadedWork::Standing(work));
    }
    let one_shot = state
        .store
        .get_one_shot_work(work_id)
        .await
        .map_err(|err| {
            Box::new(
                ApiError::internal(
                    codes::ONE_SHOT_WORK_UNAVAILABLE,
                    "failed to load one-shot work",
                    err,
                )
                .into_response(),
            )
        })?;
    match one_shot {
        Some(work) if work.work.agent_id == agent_id => Ok(LoadedWork::OneShot(work)),
        _ => Err(Box::new(not_found_work(agent_id, work_id))),
    }
}

fn not_found_work(agent_id: &str, work_id: &str) -> Response {
    ApiError::not_found(
        codes::WORK_NOT_FOUND,
        format!("unknown work {work_id} on agent {agent_id}"),
    )
    .into_response()
}

/// 改完工作后统一收尾：推进授权序号并把回执交给调用方。
///
/// 序号在这里推（而不是各 handler 自己推）是为了不漏：漏推一次的后果是
/// Agent 认为快照没变，于是期望与实际安静地不一致。
async fn finish_work_mutation(state: &ApiState, agent_id: &str, receipt: WorkReceipt) -> Response {
    if let Err(err) = state
        .store
        .next_work_sequence(agent_id, &receipt.created_at)
        .await
    {
        return ApiError::internal(
            codes::WORK_SEQUENCE_BUMP_FAILED,
            "failed to bump work sequence",
            err,
        )
        .into_response();
    }
    Json(receipt).into_response()
}

/// 常驻工作的 id 是**确定性**的：一台机器的一个面就一份工作。
///
/// 用确定性 id 而不是随机 id，是为了让「改一份已有的授权」天然幂等 ——
/// 否则每次改动都会多出一份「同一面的历史版本」，而它们都还停在 active 上。
fn standing_work_id(agent_id: &str, family: &str) -> String {
    format!("work-{agent_id}-{family}")
}

/// 一次性工作的 id 带时间戳与内容摘要：同一动作可以派多次，各自独立结算。
fn one_shot_work_id(agent_id: &str, action: &str, issued_at: &str) -> String {
    let digest = crate::infra::sha256_hex(&format!("{agent_id}|{action}|{issued_at}"));
    format!("work-{agent_id}-{action}-{}", &digest[..12])
}

#[derive(Debug, Serialize)]
struct StandingWorkView {
    #[serde(flatten)]
    work: StandingWork,
    /// 授权来源（D6）：`admin` / `template` / `key_service` / `auto_baseline`。
    grant_origin: String,
    /// 内容规格来源（D6/D8）：`curated` / `host_config` / `manual`。
    spec_origin: String,
    /// 选中依据（D6/D4）：G1 授权/重新授权时的展开快照。
    #[serde(skip_serializing_if = "Option::is_none")]
    selection_basis: Option<wist_contracts::work::SelectionBasis>,
    /// Agent 最近一次确认；从未确认过是 `None`（那就是漂移）。
    ack: Option<StoredWorkAck>,
}

#[derive(Debug, Serialize)]
struct OneShotWorkView {
    #[serde(flatten)]
    work: OneShotWork,
    ack: Option<StoredWorkAck>,
    /// agentd 上报的执行结果（进度/终态）；从未上报过就是 `None`。
    ///
    /// 与 `ack` 并列而不合并：两个都是「最新一次」，但回答的是不同的问题 ——
    /// 一个是「我收到了」，一个是「我做得怎么样了」。
    result: Option<StoredWorkResult>,
}

#[derive(Debug, Serialize)]
struct AgentWorkView {
    agent_id: String,
    /// 授权序号：与 Agent 手上那份比对即知是否变化。
    sequence: i64,
    /// **只看当前生效的**（active/paused）。历史版本靠下面两个列表看。
    standing: Vec<StandingWorkView>,
    one_shot: Vec<OneShotWorkView>,
    /// 已撤回/被取代的常驻工作（审计用，不下发）。
    retired_standing: Vec<StandingWork>,
    /// 已了结的一次性工作（审计用，不下发）。
    ///
    /// 仍用 `OneShotWorkView`（而非裸 `OneShotWork`）是为了带上 `result`：
    /// 「失败原因 / 回滚到哪一版」正是这活在**了结之后**才最需要看的东西，
    /// 只留在未了结清单里等于做完就看不见了。
    settled_one_shot: Vec<OneShotWorkView>,
    /// agent 上报的**本机工作视图**（它实际在采哪些文件、一次性工作做到哪一步）。
    /// `None` = 这台 agent 还没报过（旧版本 agentd 不发这个字段）。
    ///
    /// 与 `standing`（网关**授权**了什么）并列而不合并：一个是「我发了什么」，
    /// 一个是「它真的在干什么」—— 本机手工加的输入、暂停、来源接不接得了，只有后者能回答。
    local: Option<wist_contracts::local_work::AgentLocalWork>,
    generated_at: String,
}

/// 查看某 Agent 的工作（**手加端点**：模型里只有授权/撤回，没有查看）。
///
/// 为什么必须有：授权是个「声明」，运维看不到声明就等于没有控制。页面上的
/// 「暂停一下」「撤掉」都得先看到手上有什么；`ack` 一并给出，是为了让漂移
/// （期望版本 vs 确认版本）当场可见，不用去别处对时间戳。
pub async fn view_agent_work(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let standing = match state.store.list_standing_work(&agent_id).await {
        Ok(works) => works,
        Err(err) => {
            return ApiError::internal(
                codes::STANDING_WORK_UNAVAILABLE,
                "failed to load standing work",
                err,
            )
            .into_response();
        }
    };
    let one_shot = match state.store.list_one_shot_work(&agent_id).await {
        Ok(works) => works,
        Err(err) => {
            return ApiError::internal(
                codes::ONE_SHOT_WORK_UNAVAILABLE,
                "failed to load one-shot work",
                err,
            )
            .into_response();
        }
    };
    let mut standing_views = Vec::new();
    for work in effective_standing(&standing) {
        let ack = match load_ack(&state, &work.work_id).await {
            Ok(ack) => ack,
            Err(response) => return *response,
        };
        let selection_basis = match state.store.get_standing_work_basis(&work.work_id).await {
            Ok(basis) => basis,
            Err(err) => {
                return ApiError::internal(
                    codes::STANDING_WORK_UNAVAILABLE,
                    "failed to load selection basis",
                    err,
                )
                .into_response();
            }
        };
        standing_views.push(StandingWorkView {
            grant_origin: if work.grant_origin.trim().is_empty() {
                wist_contracts::work::grant_origin::from_actor(&work.updated_by).to_string()
            } else {
                work.grant_origin.clone()
            },
            spec_origin: if work.spec_origin.trim().is_empty() {
                wist_contracts::work::spec_origin::CURATED.to_string()
            } else {
                work.spec_origin.clone()
            },
            selection_basis,
            work,
            ack,
        });
    }
    let mut one_shot_views = Vec::new();
    for work in outstanding_one_shot(&one_shot) {
        let ack = match load_ack(&state, &work.work_id).await {
            Ok(ack) => ack,
            Err(response) => return *response,
        };
        let result = match load_work_result(&state, &work.work_id).await {
            Ok(result) => result,
            Err(response) => return *response,
        };
        one_shot_views.push(OneShotWorkView { work, ack, result });
    }
    let retired_standing = standing
        .into_iter()
        .filter(|work| !matches!(work.status.as_str(), "active" | "paused"))
        .collect();
    let mut settled_one_shot = Vec::new();
    for work in one_shot
        .into_iter()
        .filter(|work| !work.work.is_outstanding())
    {
        let ack = match load_ack(&state, &work.work.work_id).await {
            Ok(ack) => ack,
            Err(response) => return *response,
        };
        let result = match load_work_result(&state, &work.work.work_id).await {
            Ok(result) => result,
            Err(response) => return *response,
        };
        settled_one_shot.push(OneShotWorkView {
            work: work.work,
            ack,
            result,
        });
    }
    let sequence = match state.store.work_sequence(&agent_id).await {
        Ok(sequence) => sequence,
        Err(err) => {
            return ApiError::internal(
                codes::WORK_SEQUENCE_UNAVAILABLE,
                "failed to load work sequence",
                err,
            )
            .into_response();
        }
    };
    // 本机工作视图：agent 上报的「我真的在干什么」。读不到就是没报过（`None`），
    // 但**读失败必须报错** —— 拿它冒充「没报过」会让页面静默显示空。
    let local = match state.store.get_agent(&agent_id).await {
        Ok(agent) => agent.and_then(|agent| agent.local_work),
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response();
        }
    };
    Json(AgentWorkView {
        agent_id,
        sequence,
        standing: standing_views,
        one_shot: one_shot_views,
        retired_standing,
        settled_one_shot,
        local,
        generated_at: chrono::Utc::now().to_rfc3339(),
    })
    .into_response()
}

async fn load_ack(state: &ApiState, work_id: &str) -> Result<Option<StoredWorkAck>, Box<Response>> {
    state.store.get_work_ack(work_id).await.map_err(|err| {
        Box::new(
            ApiError::internal(codes::WORK_ACK_UNAVAILABLE, "failed to load work ack", err)
                .into_response(),
        )
    })
}

/// 读某件一次性工作的执行结果；读不动就如实报错，**不降级成 `None`** ——
/// `None` 的语义是「从没报过」，拿它冒充读失败会把「页面看不到结果」变成静默。
async fn load_work_result(
    state: &ApiState,
    work_id: &str,
) -> Result<Option<StoredWorkResult>, Box<Response>> {
    state.store.get_work_result(work_id).await.map_err(|err| {
        Box::new(
            ApiError::internal(
                codes::WORK_RESULT_UNAVAILABLE,
                "failed to load work result",
                err,
            )
            .into_response(),
        )
    })
}

/// 机队用途覆盖度：各类别台数 + 未归类台数。
///
/// 存在的意义就是把“4 类覆盖约 80%”从**断言**变成**可度量的数**：要挑下一个 MachineClass，
/// 看 `by_class` 分布与 `unclassified_agents`，而不是拍一个比例。
pub async fn view_purpose_coverage(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let counts = match state.store.purpose_coverage().await {
        Ok(counts) => counts,
        Err(err) => {
            return ApiError::internal(
                codes::PURPOSE_COVERAGE_UNAVAILABLE,
                "failed to load purpose coverage",
                err,
            )
            .into_response();
        }
    };
    // 未归类 = 总数 − 已判定；用 max(0) 防脏数据把负数漏到页面上。
    let unclassified_agents = (counts.total_agents - counts.classified_agents).max(0);
    Json(PurposeCoverageResponse {
        total_agents: counts.total_agents,
        classified_agents: counts.classified_agents,
        unclassified_agents,
        by_class: counts
            .by_class
            .into_iter()
            .map(|(machine_class, agent_count)| MachineClassCountResponse {
                machine_class,
                agent_count,
            })
            .collect(),
        generated_at: chrono::Utc::now().to_rfc3339(),
    })
    .into_response()
}

/// 读取路径上的建议自愈：过期就重算。
///
/// 什么时候算过期：还没有建议（上次推断失败、或当时没配规则表），或建议的 `rule_set_id`
/// 与当前装载的规则册不一致（规则表改过并重启）。
///
/// 为什么放在读取路径：规则表只在启动时装载（不热加载），而 agentd 在事实内容没变时
/// 不会重发 —— 只靠「等下次上报」会让旧建议无限期留在库里。读取是天然的重算触发点，
/// 重算幂等且代价有界（一台机器一次）。
///
/// 自愈失败不该让整个页面挂掉：保留原值、问题进日志。
async fn refresh_suggestion_for_read(
    state: &ApiState,
    fact_summary: Option<&StoredAgentFactSummary>,
    suggestion: Option<StoredPurposeSuggestion>,
) -> Option<StoredPurposeSuggestion> {
    let Some(summary) = fact_summary else {
        return suggestion;
    };
    let fallback = suggestion.clone();
    match super::agent_ops::ensure_fresh_suggestion(
        state,
        summary,
        suggestion,
        &chrono::Utc::now().to_rfc3339(),
    )
    .await
    {
        Ok(suggestion) => suggestion,
        Err(detail) => {
            log::warn!(
                "warn purpose suggestion refresh failed agent_id={}: {detail}",
                summary.agent_id
            );
            fallback
        }
    }
}

/// 分页列出已注册 Agent（管理面）。
///
/// 过滤与分页下推到存储层（SQL + 索引），不再把全表拉进内存。
pub async fn list_agents(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<AgentListQuery>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let limit = query
        .limit
        .unwrap_or(DEFAULT_AGENT_PAGE_LIMIT)
        .clamp(1, MAX_AGENT_PAGE_LIMIT);
    let offset = query.offset.unwrap_or(0);
    let store_query = AgentQuery {
        tenant_id: query.tenant_id,
        environment_id: query.environment_id,
        status: query.status,
        offset,
        limit: Some(limit),
    };

    let agents = match state.store.list_agents(&store_query).await {
        Ok(agents) => agents,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response();
        }
    };
    let total = match state.store.count_agents(&store_query).await {
        Ok(total) => total,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response();
        }
    };

    Json(AgentListResponse {
        agents: agents.iter().map(agent_list_entry).collect(),
        total,
        limit,
        offset,
    })
    .into_response()
}

/// 吊销指定 Agent 的指定凭据（管理面）。
///
/// **注意（mTLS 收口后）**：agent 的凭据只是**客户端证书**，而认证只看证书，不再查凭据行的
/// 状态 —— 所以「吊销一份凭据」**不再能切断**这个 agent（它拿同一张证书、或自续一张新证书
/// 都还能进来）。想要真正切断，用拒绝名单（`revoke_agent`，按 `agent_id`，且可解除）。
/// 本端点保留为**记录/审计**用途（把某一版凭据标成已吊销，管理视图可见），不当作安全闸门。
///
/// 重复吊销同一凭据返回 404：不把「已经不存在的可解除对象」当成成功。
pub async fn revoke_agent_credential(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<RevokeCredentialRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    match state
        .store
        .revoke_agent_credential(&agent_id, &input.credential_id)
        .await
    {
        Ok(true) => Json(AgentCredentialRevocationResponse {
            agent_id,
            credential_id: input.credential_id,
            status: "revoked".to_string(),
            revoked_at: DateTime::now(),
        })
        .into_response(),
        Ok(false) => ApiError::not_found(
            codes::AGENT_CREDENTIAL_NOT_FOUND,
            format!(
                "unknown or already revoked credential {} for agent {agent_id}",
                input.credential_id
            ),
        )
        .into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_CREDENTIAL_REVOKE_FAILED,
            "failed to revoke agent credential",
            err,
        )
        .into_response(),
    }
}

/// 把一个 `agent_id` 加入**拒绝名单**（吊销，§5.6）。
///
/// 与 `revoke_agent_credential` 的区别：那个吊销的是**一份凭据**，agent 换个凭据 / 拿证书
/// 自续就能回来；这个拒的是 **agent_id 本身** —— 攻击者续签、重签都还是同一个 `agent_id`，
/// 所以是真正「立即生效且跳续签持续」的切断点。
///
/// 条目不是永久的：`retain_until` = 该 agent 当前证书的自然过期时间（拿不到时回落配置的
/// 客户端证书有效期 `agent.client_cert_ttl_seconds`，即证书的上限寿命），到点由 GC 清掉 ——
/// 那时它只能带 token 重装。要提前恢复就调解除接口。
pub async fn revoke_agent(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<RevokeAgentRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    // 一步拿 agent：既校验存在（否则 404），又要它的当前证书到期时间做 GC 水位。
    let agent = match state.store.get_agent(&agent_id).await {
        Ok(Some(agent)) => agent,
        Ok(None) => {
            return ApiError::not_found(
                codes::AGENT_NOT_FOUND,
                format!("unknown agent {agent_id}"),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response();
        }
    };
    let now = chrono::Utc::now();
    let entry = StoredAgentRevocation {
        entry_id: format!("denylist-{agent_id}"),
        agent_id: agent_id.clone(),
        reason_code: input.reason_code.trim().to_string(),
        denied_by: input.requested_by.trim().to_string(),
        denied_at: now.to_rfc3339(),
        retain_until: certificate_retention_until(
            &agent.credential_expires_at,
            state.config.credential_ttl_seconds,
            state.config.client_cert_ttl_seconds,
            now,
        )
        .to_rfc3339(),
    };
    if let Err(err) = state.store.revoke_agent(&entry).await {
        return ApiError::internal(codes::AGENT_REVOKE_FAILED, "failed to revoke agent", err)
            .into_response();
    }
    log::info!(
        "audit agent_revoked agent_id={} retain_until={} reason_code={}",
        entry.agent_id,
        entry.retain_until,
        entry.reason_code
    );
    Json(entry).into_response()
}

/// 从拒绝名单移除一个 `agent_id`（解除吊销）；不在名单里返回 404。
pub async fn lift_agent_revocation(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.lift_agent_revocation(&agent_id).await {
        Ok(true) => {
            log::info!("audit agent_revocation_lifted agent_id={agent_id}");
            Json(AgentRevocationLiftedResponse {
                agent_id,
                status: "lifted".to_string(),
            })
            .into_response()
        }
        Ok(false) => ApiError::not_found(
            codes::AGENT_REVOCATION_NOT_FOUND,
            format!("agent {agent_id} is not in the revocation list"),
        )
        .into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_REVOCATION_LIFT_FAILED,
            "failed to lift agent revocation",
            err,
        )
        .into_response(),
    }
}

/// 列出拒绝名单（管理面）。条目很多时也只给「仍在生效」的那批（见 `list_agent_revocations`）。
pub async fn list_agent_revocations(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.list_agent_revocations().await {
        Ok(revocations) => Json(AgentRevocationsView {
            revocations,
            generated_at: DateTime::now(),
        })
        .into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_REVOCATION_LIST_FAILED,
            "failed to list agent revocations",
            err,
        )
        .into_response(),
    }
}

/// 拒绝名单条目的 GC 水位：留到**被吊销的 agent 手上所有凭据都失效**之后（§5.6）。
///
/// 为什么不能只看一个时间源：agent 手上可能**同时**有 bearer 凭据（到期 = 库里的
/// `credential_expires_at`，即 bearer TTL）与客户端证书（寿命上限 = `client_cert_ttl_seconds`，
/// 两者可独立配置）。只按 bearer 的到期算，会在证书还没过期时就把条目清掉 —— 被吊销的
/// agent 于是重新获得访问权，正是 §5.6 要防的。所以取两者**较晚者**：
///   * 库里那条 bearer 凭据的实际到期（可解析且在将来时用实际值，否则用 TTL 兜底）；
///   * 「现在 + 客户端证书有效期」—— 只要证书有效期没被**历史性下调**（当前配置小于当初
///     签发时的值，极少见），任何在世证书的到期都不会晚于它。
fn certificate_retention_until(
    credential_expires_at: &str,
    credential_ttl_seconds: i64,
    client_cert_ttl_seconds: i64,
    now: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    let bearer_until = chrono::DateTime::parse_from_rfc3339(credential_expires_at)
        .ok()
        .map(|until| until.with_timezone(&chrono::Utc))
        .filter(|until| *until > now)
        .unwrap_or_else(|| now + chrono::Duration::seconds(credential_ttl_seconds));
    let certificate_until = now + chrono::Duration::seconds(client_cert_ttl_seconds);
    bearer_until.max(certificate_until)
}

/// 在线口径（**列表与单台运行态共用**）：从 `last_seen_at` 现算 `"online"` / `"offline"`。
///
/// 派生只此一处。曾经两处各写一遍就漂过：列表按 `last_seen_at` 现算、单台运行态接口把
/// `"online"` 写死 —— 同一台几天没上报的机器，列表说离线、点进详情说在线，运维会误判
/// （据此给一台已经死掉的机器派活，那件工作会一直挂到过期）。
fn agent_status_label(last_seen_at: &str) -> &'static str {
    if super::overview::agent_is_online(last_seen_at, &DateTime::now()) {
        "online"
    } else {
        "offline"
    }
}

fn agent_list_entry(agent: &crate::infra::StoredAgentRegistration) -> AgentListEntry {
    // `status` 从 `last_seen_at` **现算**（不写死 "online"）：机队索引页（升级计划）要据此把
    // **离线**机器排除掉 —— 一台几天没上报的机器还报 "online"，页面就会把升级派给它，
    // 然后那件工作一直挂着到过期。与单台运行态共用同一判据（`agent_status_label`）。
    AgentListEntry {
        agent_id: agent.agent_id.clone(),
        instance_id: agent.instance_id.clone(),
        tenant_id: agent.tenant_id.clone(),
        environment_id: agent.environment_id.clone(),
        node_id: agent.node_id.clone(),
        hostname: agent.hostname.clone(),
        ip_addresses: agent.ip_addresses.clone(),
        version: agent.version.clone(),
        status: agent_status_label(&agent.last_seen_at).to_string(),
        health: "healthy".to_string(),
        credential_id: agent.credential_id.clone(),
        credential_status: agent.credential_status.as_str().to_string(),
        credential_expires_at: agent.credential_expires_at.clone(),
        registered_at: agent.registered_at.clone(),
        last_seen_at: DateTime::from_rfc3339(&agent.last_seen_at).unwrap_or_else(DateTime::now),
        memory_bytes: agent.last_memory_bytes.map(|value| value as i64),
        cpu_percent: agent.last_cpu_percent,
        cpu_cores: agent.last_cpu_cores,
        cpu_percent_of_machine: cpu_percent_of_machine(
            agent.last_cpu_percent,
            agent.last_cpu_cores,
        ),
        admin_latency_ms: agent.last_admin_latency_ms.map(|value| value as i64),
        logs_capabilities: agent.logs_capabilities.clone(),
    }
}

/// 查看当前的安装包**来源地址**。
///
/// 未设置过时返回空地址（`updated_by` 为空、`updated_at` 为 null）标记「未设置」，
/// 而不是 404，也不是回填分发端点：安装端始终从网关取包，这里报的是网关自己的取包来源。
pub async fn view_agent_install_package(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.list_agent_install_package_addresses().await {
        Ok(settings) => Json(install_package_response(&settings, Vec::new())).into_response(),
        Err(err) => ApiError::internal(
            codes::INSTALL_PACKAGE_ADDRESS_UNAVAILABLE,
            "failed to load agent install package address",
            err,
        )
        .into_response(),
    }
}

/// 设置 wist-agentd 安装包的**来源地址**（管理面，**按平台**）。
///
/// 网关会立即把每个平台的制品拉到本地缓存，后续安装从网关自身分发；
/// 任一平台的拉取/校验失败则整次操作失败，既不落库也不覆盖已有缓存。
/// 变更只影响之后新签发的安装代码与 install.sh，已签发的安装代码不变。
pub async fn set_agent_install_package(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<SetAgentInstallPackageRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    apply_agent_install_package(&state, input).await
}

/// 安装包来源设置的**内核**：admin 端点（人工录入，见上 `set_agent_install_package`）与环回端点
/// （中心下发，见 `super::agent_package::receive_agent_package`）**共用这一份**，防止两处漂移。
///
/// 鉴权口径由调用方负责（admin bearer / loopback-only）；语义来源不同（人工录入 / 中心推送），
/// 但「把来源落到网关包管理」这件事只有这一份实现：
/// 校验 → 逐平台拉取到本地（失败整次不生效）→ 落库每平台设置 + 内容寻址历史 → 回读。
pub(crate) async fn apply_agent_install_package(
    state: &ApiState,
    input: SetAgentInstallPackageRequest,
) -> Response {
    if input.artifacts.is_empty() {
        return ApiError::bad_request(
            codes::INSTALL_PACKAGE_ARTIFACTS_EMPTY,
            "artifacts must not be empty",
        )
        .into_response();
    }
    if let Some(raw) = input
        .hub_base_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && let Err(detail) = crate::infra::normalize_hub_base_url(raw)
    {
        return ApiError::bad_request(codes::HUB_BASE_URL_INVALID, detail).into_response();
    }
    // 第一阶段：平台去重 + 逐项校验来源地址；任一不合格整体拒绝（不写任何东西）。
    let mut seen = std::collections::BTreeSet::new();
    let mut prepared: Vec<(String, String, String, Option<String>)> =
        Vec::with_capacity(input.artifacts.len());
    for artifact in &input.artifacts {
        let platform = artifact.platform.trim();
        if platform.is_empty() {
            return ApiError::bad_request(
                codes::INSTALL_PACKAGE_PLATFORM_REQUIRED,
                "artifact.platform must not be empty",
            )
            .into_response();
        }
        if !seen.insert(platform.to_string()) {
            return ApiError::bad_request(
                codes::INSTALL_PACKAGE_PLATFORM_DUPLICATE,
                format!("duplicate platform `{platform}`"),
            )
            .into_response();
        }
        let (package_url, expected_sha256) =
            match validate_package_address(artifact.package_url.trim(), &artifact.package_sha256) {
                Ok(value) => value,
                Err(message) => {
                    return ApiError::bad_request(codes::INSTALL_PACKAGE_ADDRESS_INVALID, message)
                        .into_response();
                }
            };
        // provenance：中心地址（② 由 gwlinkd 带，仅留痕）；人填来源为 None。
        // 它**不是**取包指令，但仍做长度/控制字符校验 —— 不应无界膨胀或把控制字符落进历史。
        let origin = match artifact
            .origin
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(value) => {
                if value.len() > MAX_PACKAGE_URL_LEN || value.chars().any(char::is_control) {
                    return ApiError::bad_request(
                        codes::INSTALL_PACKAGE_ORIGIN_INVALID,
                        "artifact.origin must be at most 2048 bytes and free of control characters",
                    )
                    .into_response();
                }
                Some(value.to_string())
            }
            None => None,
        };
        prepared.push((
            platform.to_string(),
            package_url.to_string(),
            expected_sha256,
            origin,
        ));
    }
    // 第二阶段：全部拉到网关本地（拉取/校验失败整次不生效，不覆盖已有缓存）。
    // 同时核「声明的平台」与「包内读出的 triple」：不符即拒，免得把错平台的包挂到某槽。
    let current = gateway_compat_current();
    // Hub 访问令牌/基地址可由页面请求带上（不落库）；未带则用 `[hub]` 配置。
    let request_hub_base = input
        .hub_base_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            crate::infra::normalize_hub_base_url(value).unwrap_or_else(|_| value.to_string())
        })
        .or_else(|| state.config.hub.as_ref().map(|hub| hub.base_url.clone()));
    let request_hub_token = input
        .hub_token
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            state
                .config
                .hub
                .as_ref()
                .filter(|hub| !hub.token.is_empty())
                .map(|hub| hub.token.clone())
        });
    let hub_for_fetch = request_hub_base.map(|base_url| crate::infra::HubConfig {
        base_url,
        token: request_hub_token.unwrap_or_default(),
        ca_file: state
            .config
            .hub
            .as_ref()
            .and_then(|hub| hub.ca_file.clone()),
        insecure_skip_tls_verify: state
            .config
            .hub
            .as_ref()
            .is_some_and(|hub| hub.insecure_skip_tls_verify),
    });
    let mut compatibility = Vec::new();
    let mut fetched = Vec::with_capacity(prepared.len());
    for (platform, package_url, expected_sha256, origin) in &prepared {
        let verified = match fetch_verified_package_with_hub(
            package_url,
            Some(expected_sha256.as_str()),
            hub_for_fetch.as_ref(),
        )
        .await
        {
            Ok(verified) => verified,
            Err(err) => {
                // 失败正文必须带**哪个平台、哪个来源、为什么**。
                // 这条消息会被 gwlinkd 原样摆进中心的任务日志（`configs/gwlinkd/state/tasks/…`），
                // 以前只写一句 `failed to fetch agent install package from source` ——
                // 现场看到它既不知道是哪个 URL，也分不出是拒连、证书、还是 404。
                let (status, code, message) = match &err {
                    PackageFetchError::DigestMismatch(_) => (
                        StatusCode::BAD_REQUEST,
                        codes::INSTALL_PACKAGE_DIGEST_MISMATCH,
                        format!("agent install package for {platform}: {err}"),
                    ),
                    // 超限归「来源侧的问题」这一档（与「拿不到」同一回执，不改既有状态码）。
                    PackageFetchError::SourceUnavailable(_) | PackageFetchError::TooLarge(_) => (
                        StatusCode::BAD_GATEWAY,
                        codes::INSTALL_PACKAGE_SOURCE_UNAVAILABLE,
                        format!("agent install package for {platform} ({package_url}): {err}"),
                    ),
                };
                return ApiError::internal_with(status, code, message, err).into_response();
            }
        };
        if !verified.arch.is_empty() && verified.arch != *platform {
            return ApiError::bad_request(
                codes::INSTALL_PACKAGE_PLATFORM_MISMATCH,
                format!(
                    "artifact platform `{platform}` does not match the package triple `{}`",
                    verified.arch
                ),
            )
            .into_response();
        }
        // 兼容性：包声明 `requires` 里的上游（例如 `wist-gateway`）不满足当前节点时，
        // 默认阻止录入，并明确提示“先升级当前节点”。没有 `compat.json` → unknown（不阻止）。
        let report = wist_release::compat::check(
            verified.compat.as_ref(),
            "wist-agentd",
            &verified.version,
            &current,
            &chrono::Utc::now().to_rfc3339(),
        );
        if report.is_blocking() {
            return incompatible_package_response(codes::INSTALL_PACKAGE_INCOMPATIBLE, report);
        }
        compatibility.push(AgentInstallPackageCompat {
            platform: platform.clone(),
            package_id: verified.package_id.clone(),
            version: verified.version.clone(),
            compatibility: report,
        });
        // **兼容性通过之后**才写缓存：不兼容的包不能先覆盖 `/agent/packages/current`。
        // 这里先只收集，全部平台都通过检查后再统一落缓存。
        fetched.push((
            platform.clone(),
            package_url.clone(),
            verified,
            origin.clone(),
        ));
    }
    // 全部平台都通过兼容性检查后，才真正写缓存（避免其中一台不兼容时留下半套新缓存）。
    let mut cached_fetched = Vec::with_capacity(fetched.len());
    for (platform, package_url, verified, origin) in fetched {
        // 兼容声明在 `fetch_verified_package_with_hub` 里已经读过：趁 `verified` 还没被消费，序列化下来
        // 随历史行落库 —— 管理面列表就不必每次把每个包的归档重读一遍。
        let compat_manifest = encode_compat_manifest(verified.compat.as_ref());
        let cached = match cache_verified_package(&state.config, &platform, verified) {
            Ok(cached) => cached,
            Err(err) => {
                return ApiError::internal_with(
                    StatusCode::BAD_GATEWAY,
                    codes::INSTALL_PACKAGE_SOURCE_UNAVAILABLE,
                    format!("cache agent install package for {platform}: {err}"),
                    err,
                )
                .into_response();
            }
        };
        cached_fetched.push((platform, package_url, cached, origin, compat_manifest));
    }
    let requested_by = input
        .requested_by
        .unwrap_or_else(|| "platform-maintenance-engineer".to_string());
    let recorded_at = chrono::Utc::now().to_rfc3339();
    // 第三阶段：落库（每平台一份设置 + 一条内容寻址历史）。
    for (platform, package_url, cached, origin, compat_manifest) in cached_fetched {
        let package_sha256 = format!("sha256:{}", cached.sha256);
        // 「历史里的 source」= **provenance**：② 记中心地址（origin）；人填来源同 `package_url`。
        let source = origin.unwrap_or_else(|| package_url.clone());
        let setting = StoredAgentInstallPackageAddress {
            address_id: platform.clone(),
            package_url: package_url.clone(),
            // 摘要由网关拉取后计算/校验再落库：保证它与本地缓存内容永远一致
            // （手填摘要与本地的包对不上，正是安装端 sha256 mismatch 的成因）。
            package_sha256: Some(package_sha256.clone()),
            updated_by: requested_by.clone(),
            updated_at: recorded_at.clone(),
        };
        if let Err(err) = state.store.upsert_agent_install_package(&setting).await {
            return ApiError::internal(
                codes::INSTALL_PACKAGE_ADDRESS_STORE_FAILED,
                "failed to store agent install package address",
                err,
            )
            .into_response();
        }
        // 追加录入历史：内容寻址（package_id）幂等，同一个包重复录入覆盖同一行。
        let history = StoredAgentInstallPackage {
            package_id: cached.package_id.clone(),
            source,
            package_sha256,
            version: cached.version.clone(),
            arch: cached.arch.clone(),
            cached_path: cached.cached_path.to_string_lossy().to_string(),
            compat_manifest: Some(compat_manifest),
            created_by: requested_by.clone(),
            created_at: recorded_at.clone(),
        };
        if let Err(err) = state
            .store
            .upsert_agent_install_package_by_id(&history)
            .await
        {
            return ApiError::internal(
                codes::INSTALL_PACKAGE_HISTORY_STORE_FAILED,
                "failed to store agent install package history",
                err,
            )
            .into_response();
        }
    }
    // 回读一遍给回执（已按平台列出）。
    match state.store.list_agent_install_package_addresses().await {
        Ok(settings) => Json(install_package_response(&settings, compatibility)).into_response(),
        Err(err) => ApiError::internal(
            codes::INSTALL_PACKAGE_ADDRESS_UNAVAILABLE,
            "failed to load agent install package address",
            err,
        )
        .into_response(),
    }
}

/// 解析 GitHub Release 的请求体（安装包页「一键填充」用）。
#[derive(Debug, Clone, Deserialize)]
pub struct ResolveGitHubReleaseRequest {
    pub release_url: String,
}

/// 解析 GitHub Release：拉 tag 与各平台制品地址/摘要（管理面，供安装包页按平台一键填充）。
///
/// 输入 `https://github.com/<owner>/<repo>/releases/tag/<tag>`；返回各资产的文件名、
/// 下载地址、sha256（有则给）与从文件名读出的 target-triple。公开仓匿名即可；私有仓
/// 可设 `WIST_GATEWAY_GITHUB_TOKEN` / `GITHUB_TOKEN`。
pub async fn admin_resolve_github_release(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(request): Json<ResolveGitHubReleaseRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let release_url = request.release_url.trim();
    if release_url.is_empty() {
        return ApiError::bad_request(codes::RELEASE_URL_REQUIRED, "release_url must not be empty")
            .into_response();
    }
    // 可选 token：私有仓 / 提高匿名限流。优先专用名，其次通用名。
    let token = std::env::var("WIST_GATEWAY_GITHUB_TOKEN")
        .ok()
        .or_else(|| std::env::var("GITHUB_TOKEN").ok());
    match crate::error::logged_op(
        module_path!(),
        "resolve github release",
        &[("release_url", release_url.to_string())],
        crate::infra::resolve_github_release(release_url, token.as_deref()).await,
    ) {
        Ok(resolved) => Json(resolved).into_response(),
        // 失败已由 logged_op 记（含链路）；这里只投影，不重复记。
        Err(_) => ApiError::handled(
            StatusCode::BAD_GATEWAY,
            codes::GITHUB_RELEASE_RESOLVE_FAILED,
            "failed to resolve GitHub release",
        )
        .into_response(),
    }
}

/// 解析腾讯 COS 路径的请求体（安装包页「一键填充」用）。
#[derive(Debug, Clone, Deserialize)]
pub struct ResolveCosPathRequest {
    pub cos_path: String,
}

/// COS 解析的**总**超时：region 不固定时要逐个试，最坏情况是「16 个 region × 4 个候选」。
/// 每个 HEAD 已有 15s 单请求超时，但没有总量上限时，网络卡住会让管理面请求挂很久 —— 页面
/// 上就是一个永远转圈的「解析中…」。60s 足够覆盖正常的跨区探测。
const COS_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// 解析腾讯 COS 路径：按 `bucket/component/version` 前缀展开各平台制品（管理面，供安装包页一键填充）。
///
/// 制品桶公有读、sha256 在对象自定义元数据里，所以不需要对象存储凭据；网关按发布命名约定
/// 拼候选对象地址并逐个匿名 `HEAD`（见 `infra::cos`）。返回形状与 GitHub resolver **同形**。
pub async fn admin_resolve_cos_path(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(request): Json<ResolveCosPathRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let cos_path = request.cos_path.trim();
    if cos_path.is_empty() {
        return ApiError::bad_request(codes::COS_PATH_REQUIRED, "cos_path must not be empty")
            .into_response();
    }
    match tokio::time::timeout(COS_RESOLVE_TIMEOUT, async {
        crate::error::logged_op(
            module_path!(),
            "resolve cos path",
            &[("cos_path", cos_path.to_string())],
            crate::infra::resolve_cos_path(cos_path).await,
        )
    })
    .await
    {
        Ok(Ok(resolved)) => Json(resolved).into_response(),
        // 失败已由 logged_op 记（含链路）；这里只投影，不重复记。
        Ok(Err(_)) => ApiError::handled(
            StatusCode::BAD_GATEWAY,
            codes::COS_RESOLVE_FAILED,
            "failed to resolve cos path",
        )
        .into_response(),
        Err(_) => ApiError::handled(
            StatusCode::GATEWAY_TIMEOUT,
            codes::COS_RESOLVE_FAILED,
            "cos resolve timed out",
        )
        .into_response(),
    }
}

/// wist-hub 安装包解析请求体。
#[derive(Debug, Clone, Deserialize)]
pub struct ResolveHubRequest {
    /// Hub 组件名（单段路径，如 `wist-agentd`）。
    pub component: String,
    /// 指定版本；缺省查 Hub 上的最新版本。
    #[serde(default)]
    pub version: Option<String>,
    /// 目标云/地域（`txc-cn` / `txc-hk` / …）；缺省返回全部 target。
    #[serde(default)]
    pub target: Option<String>,
    /// Hub 访问令牌（`download` 角色令牌）；缺省用 `[hub] token`。
    #[serde(default)]
    pub token: Option<String>,
    /// Hub 基地址（可选；缺省用 `[hub] base_url`）。
    #[serde(default)]
    pub base_url: Option<String>,
}

/// 解析 wist-hub 上的组件/版本：`POST /api/v1/admin/hub/resolve`。
/// 返回与 GitHub / COS 解析同形的 `{version, assets}`（下载地址、sha256、平台）。
///
/// 口径与 `wist-center/src/api/admin_ops.rs::admin_resolve_hub` 一致：
/// 鉴权为 admin bearer；未配置 `[hub]` 返回 400（不是 502，避免伪装成网络问题）。
pub async fn admin_resolve_hub(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(request): Json<ResolveHubRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let component = request.component.trim();
    if component.is_empty() || component.contains('/') {
        return ApiError::bad_request(
            codes::HUB_COMPONENT_INVALID,
            "component must be a single non-empty path segment",
        )
        .into_response();
    }
    let base_url = request
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| state.config.hub.as_ref().map(|hub| hub.base_url.clone()));
    let Some(base_url) = base_url else {
        return ApiError::bad_request(
            codes::HUB_NOT_CONFIGURED,
            "hub source is not configured (missing [hub] base_url)",
        )
        .into_response();
    };
    let base_url = match crate::infra::normalize_hub_base_url(&base_url) {
        Ok(url) => url,
        Err(detail) => {
            return ApiError::bad_request(codes::HUB_BASE_URL_INVALID, detail).into_response();
        }
    };
    let token = request
        .token
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            state
                .config
                .hub
                .as_ref()
                .filter(|hub| !hub.token.is_empty())
                .map(|hub| hub.token.clone())
        });
    let Some(token) = token else {
        return ApiError::bad_request(
            codes::HUB_TOKEN_REQUIRED,
            "hub access token is required: pass `token` in the request or configure [hub] token",
        )
        .into_response();
    };
    let hub = crate::infra::HubConfig {
        base_url,
        token,
        ca_file: state
            .config
            .hub
            .as_ref()
            .and_then(|hub| hub.ca_file.clone()),
        insecure_skip_tls_verify: state
            .config
            .hub
            .as_ref()
            .is_some_and(|hub| hub.insecure_skip_tls_verify),
    };
    let version = request
        .version
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let target = request
        .target
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    match crate::error::logged_op(
        module_path!(),
        "resolve hub component",
        &[
            ("component", component.to_string()),
            ("version", version.unwrap_or("").to_string()),
            ("target", target.unwrap_or("").to_string()),
        ],
        crate::infra::resolve_hub_component(&hub, component, version, target).await,
    ) {
        Ok(resolved) => Json(resolved).into_response(),
        // 失败已由 logged_op 记（含链路）；这里只投影，不重复记。
        Err(_) => ApiError::handled(
            StatusCode::BAD_GATEWAY,
            codes::HUB_RESOLVE_FAILED,
            "failed to resolve hub component",
        )
        .into_response(),
    }
}

/// 安装包清单缓存：`路径 → (文件长度, mtime, 清单)`。
///
/// 只用于**升级前的旧历史行**（`compat_manifest IS NULL`）：新录入的包在落库时就记下了
/// 兼容声明（见 [`StoredAgentInstallPackage::compat_manifest`]），列表不再读包。旧行首次
/// 列出时仍要读一次（`read_manifest_from_path` 是 `std::fs::read` 整个文件，现场 100+ 个
/// ~15 MB 的包就是 GB 级 I/O），结果会回填进库，之后（含进程重启后）就只剩查库。
/// 清单只可能在文件本身变化时变，所以按 (len, mtime) 失效就够了。
static PACKAGE_MANIFEST_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, CachedPackageManifest>>,
> = std::sync::OnceLock::new();

struct CachedPackageManifest {
    len: u64,
    modified: Option<std::time::SystemTime>,
    manifest: Option<wist_release::compat::CompatManifest>,
}

/// 读清单（带缓存）。文件不存在 / 读不到时返回 `None`，与原先行为一致。
pub(crate) fn cached_package_manifest(
    path: &std::path::Path,
) -> Option<wist_release::compat::CompatManifest> {
    let Ok(meta) = std::fs::metadata(path) else {
        return None;
    };
    // 目录形式的包（本地联调）：改**里面的文件**不会改目录的 len/mtime，按元数据缓存会
    // 读到旧清单；而目录只是几个小文件，直接现读即可。
    if meta.is_dir() {
        return wist_release::compat::read_manifest_from_path(path);
    }
    let len = meta.len();
    let modified = meta.modified().ok();
    let cache = PACKAGE_MANIFEST_CACHE.get_or_init(Default::default);

    // 锁只盖住查表：真正读文件的几百毫秒不能拿着锁，否则并发请求会排成队。
    {
        let guard = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let hit = guard
            .get(path)
            .filter(|entry| entry.len == len && entry.modified == modified);
        if let Some(entry) = hit {
            return entry.manifest.clone();
        }
    }

    let manifest = wist_release::compat::read_manifest_from_path(path);
    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.insert(
        path.to_path_buf(),
        CachedPackageManifest {
            len,
            modified,
            manifest: manifest.clone(),
        },
    );
    manifest
}

/// 兼容声明 → 入库文本：`None` → 空串（已确认包里没有声明）。
fn encode_compat_manifest(manifest: Option<&wist_release::compat::CompatManifest>) -> String {
    manifest
        .and_then(|manifest| serde_json::to_string(manifest).ok())
        .unwrap_or_default()
}

/// 列出 wist-agentd 安装包的**录入历史**（管理面）。
///
/// 按录入时间倒序返回；每条带内容寻址 id（可用于 `GET /api/v1/agent/packages/{package_id}`
/// 按条目取包，备份升级用）。`source` 只是留痕，取包走网关自己的副本。
pub async fn list_agent_install_packages(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.list_agent_install_packages().await {
        Ok(entries) => {
            // 基址只取一次（`effective_advertise_base` 会读库设置），循环里复用。
            let base = super::install::effective_advertise_base(&state.config, &state.store).await;
            let current = gateway_compat_current();
            let checked_at = chrono::Utc::now().to_rfc3339();

            // 兼容声明优先取**录入时**落库的那份 —— 列表不再逐包读归档（100+ 个包是
            // GB 级 I/O，建升级计划页一打开就卡住）。只有升级前的旧行（`compat_manifest`
            // 为空值 NULL）没记录：退回读包（带缓存），读到后回填进库，下一次就只剩查库。
            let mut manifests: Vec<Option<wist_release::compat::CompatManifest>> =
                Vec::with_capacity(entries.len());
            let mut legacy: Vec<(usize, String, String)> = Vec::new();
            for (index, entry) in entries.iter().enumerate() {
                match entry.compat_manifest.as_deref() {
                    // `Some("")`：已确认包里没有声明。
                    Some(raw) if raw.trim().is_empty() => manifests.push(None),
                    Some(raw) => match serde_json::from_str(raw.trim()) {
                        Ok(manifest) => manifests.push(Some(manifest)),
                        // 库里的文本读不懂（不该发生）：按旧行处理，退回读包并回填覆盖。
                        Err(_) => {
                            manifests.push(None);
                            legacy.push((
                                index,
                                entry.package_id.clone(),
                                entry.cached_path.trim().to_string(),
                            ));
                        }
                    },
                    None => {
                        manifests.push(None);
                        legacy.push((
                            index,
                            entry.package_id.clone(),
                            entry.cached_path.trim().to_string(),
                        ));
                    }
                }
            }

            // 旧行读包是**重活**（每个包整个读一遍）：串行读 109 个 ~15 MB 的包要 6 秒。
            // 丢到阻塞线程池并行读，结果按下标放回 —— 顺序不变，契约也不变。
            //
            // **并发度必须限住**：阻塞线程池默认几百条，109 个包全上就是 1.6 GB 常驻内存；
            // 按小批量分批，峰值只有 CONCURRENCY × 单个包大小。
            const MANIFEST_READ_CONCURRENCY: usize = 8;
            let mut start = 0usize;
            while start < legacy.len() {
                let end = (start + MANIFEST_READ_CONCURRENCY).min(legacy.len());
                let mut set = tokio::task::JoinSet::new();
                for (index, package_id, path) in legacy[start..end].iter().cloned() {
                    set.spawn_blocking(move || {
                        // 包副本在盘上才算「读过了」：文件缺失不能当成「确认没有声明」回填，
                        // 否则副本补回来以后就永远读不到声明了。
                        let readable = !path.is_empty() && std::path::Path::new(&path).exists();
                        let manifest = if readable {
                            cached_package_manifest(std::path::Path::new(&path))
                        } else {
                            None
                        };
                        (index, package_id, readable, manifest)
                    });
                }
                while let Some(joined) = set.join_next().await {
                    let Ok((index, package_id, readable, manifest)) = joined else {
                        continue;
                    };
                    manifests[index] = manifest.clone();
                    if !readable {
                        continue;
                    }
                    // 回填失败不影响本次响应：下次列表再读一次包即可。
                    if let Err(err) = state
                        .store
                        .set_agent_install_package_compat_manifest(
                            &package_id,
                            &encode_compat_manifest(manifest.as_ref()),
                        )
                        .await
                    {
                        log::warn!(
                            "event=InstallPackageCompatBackfillFailed package_id={package_id} error={err}"
                        );
                    }
                }
                start = end;
            }

            let packages = entries
                .into_iter()
                .zip(manifests)
                .map(|(entry, manifest)| {
                    let compatibility = wist_release::compat::check(
                        manifest.as_ref(),
                        "wist-agentd",
                        &entry.version,
                        &current,
                        &checked_at,
                    );
                    AgentInstallPackageHistoryEntry {
                        agent_package_url: state
                            .config
                            .agent_package_url_by_id_at(&base, &entry.package_id),
                        package_id: entry.package_id,
                        source: entry.source,
                        package_sha256: entry.package_sha256,
                        version: entry.version,
                        arch: entry.arch,
                        created_by: entry.created_by,
                        created_at: entry.created_at,
                        compatibility: Some(compatibility),
                    }
                })
                .collect();
            Json(AgentInstallPackageHistoryResponse { packages }).into_response()
        }
        Err(err) => ApiError::internal(
            codes::INSTALL_PACKAGE_HISTORY_UNAVAILABLE,
            "failed to load agent install package history",
            err,
        )
        .into_response(),
    }
}

/// 启动时后台回填旧历史行的 compat 清单。
///
/// 升级上来的旧行没有记录 `compat_manifest`，第一次列表要逐个读包（GB 级 I/O）。
/// 启动后就先在后台把它回填掉，避免第一个打开建升级计划页的人等几秒；
/// 已回填的行（含所有新录入的包）直接跳过，不阻塞服务启动。
///
/// 串行读：背后是磁盘 / 解压的活，不需要为了快几个秒去抢启动期的 IO。
pub fn spawn_install_package_compat_backfill(state: ApiState) {
    tokio::spawn(async move {
        backfill_install_package_compat_manifests(&state).await;
    });
}

/// [`spawn_install_package_compat_backfill`] 的实际内核（抽出来便于直接测试）。
pub(crate) async fn backfill_install_package_compat_manifests(state: &ApiState) {
    let entries = match state.store.list_agent_install_packages().await {
        Ok(entries) => entries,
        Err(err) => {
            log::warn!("event=InstallPackageCompatBackfillSkipped error={err}");
            return;
        }
    };
    for entry in entries {
        if entry.compat_manifest.is_some() {
            continue;
        }
        let path = entry.cached_path.trim().to_string();
        if path.is_empty() || !std::path::Path::new(&path).exists() {
            continue;
        }
        let read = tokio::task::spawn_blocking(move || {
            cached_package_manifest(std::path::Path::new(&path))
        })
        .await;
        let Ok(manifest) = read else {
            continue;
        };
        if let Err(err) = state
            .store
            .set_agent_install_package_compat_manifest(
                &entry.package_id,
                &encode_compat_manifest(manifest.as_ref()),
            )
            .await
        {
            log::warn!(
                "event=InstallPackageCompatBackfillFailed package_id={} error={err}",
                entry.package_id
            );
        }
    }
}

fn install_package_response(
    settings: &[StoredAgentInstallPackageAddress],
    compatibility: Vec<AgentInstallPackageCompat>,
) -> AgentInstallPackageResponse {
    AgentInstallPackageResponse {
        packages: settings
            .iter()
            .map(|setting| AgentInstallPackagePlatform {
                platform: setting.address_id.clone(),
                package_url: setting.package_url.clone(),
                package_sha256: setting.package_sha256.clone(),
                updated_by: setting.updated_by.clone(),
                updated_at: DateTime::from_rfc3339(&setting.updated_at),
            })
            .collect(),
        compatibility,
    }
}

/// 当前网关节点（兼容性检查的“当前节点”一侧）。
fn gateway_compat_current() -> std::collections::BTreeMap<String, String> {
    std::collections::BTreeMap::from([(
        "wist-gateway".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    )])
}

/// 兼容性不通过时的统一回执：带结构化报告，消息里点名“先升级当前节点”。
fn incompatible_package_response(
    code: &'static str,
    report: wist_release::compat::CompatReport,
) -> Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": {
                "code": code,
                "message": report.summary(),
            },
            "compatibility": report,
        })),
    )
        .into_response()
}

/// 查看当前生效的发现方向策略表（管理面）。
///
/// 未配置时回 `configured: false` 而不是 404：
/// “未配置”是一种合法状态（agent 回落内建默认值），管理页要能区分它和“网关挂了”。
pub async fn view_discovery_policies(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    // 一次拉全表（不分页）：运维要看的是「谁还没生效」，漏掉一页就是漏掉一批机器。
    // `list_agents` 在 SQL 里已按 agent_id 排序，这里再显式排一次，不把契约挂在存储层实现细节上。
    let agents = match state.store.list_agents(&AgentQuery::default()).await {
        Ok(agents) => agents,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response();
        }
    };
    let mut agents: Vec<AgentAppliedDiscoveryPolicy> = agents
        .into_iter()
        .map(|agent| AgentAppliedDiscoveryPolicy {
            agent_id: agent.agent_id,
            applied_policy_version: agent.last_discovery_policy_version,
            instance_id: agent.instance_id,
            // 注册时会先建一行实例记录（`last_seen_at` 初值等于 `started_at`），但那不是一次
            // 状态上报。两者相等 = 注册过但一次状态都没报过，此时回 null，而不是把注册时刻
            // 冒充成“最后一次上报”。（心跳只推进 `last_seen_at`，不动 `started_at`。）
            last_seen_at: if agent.last_seen_at == agent.started_at {
                None
            } else {
                Some(agent.last_seen_at)
            },
        })
        .collect();
    agents.sort_by(|left, right| left.agent_id.cmp(&right.agent_id));
    let knowledge = state.knowledge();
    match knowledge.discovery_policies.as_deref() {
        Some(set) => {
            // 回**网关实际会下发的那一份**：`probe_paths` 不属于策略表本身，是装载采集
            // 目录后从 `path_exists:` 条件推导出来、随表拼上去的（agent 的 poll 接口同源）。
            // 以前这里回原表 —— 运维看到空列表，会以为“网关什么都没让探”，而真机上
            // 恰恰可能是另一回事。
            let mut effective = set.clone();
            effective.probe_paths = knowledge
                .content
                .as_deref()
                .map(|content| content.probe_paths())
                .unwrap_or_default();
            Json(DiscoveryPoliciesView {
                configured: true,
                policy: Some(effective),
                agents,
                generated_at: DateTime::now(),
            })
            .into_response()
        }
        None => Json(DiscoveryPoliciesView {
            configured: false,
            policy: None,
            agents,
            generated_at: DateTime::now(),
        })
        .into_response(),
    }
}

/// 查看原文快照（DSNAP）上送的设置：全局默认 + 各 Agent 的单机覆盖 + 实际生效值。
///
/// 一次拉全表、不分页：这一屏要看的是「哪些机器与全局不一致」，漏一页就是漏一批机器
/// （与 [`view_discovery_policies`] 同一取舍）。
pub async fn view_discovery_snapshot(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let settings = match state.store.list_discovery_snapshot_settings().await {
        Ok(rows) => rows,
        Err(err) => {
            return ApiError::internal(
                codes::DISCOVERY_SNAPSHOT_STORE_FAILED,
                "failed to load discovery snapshot settings",
                err,
            )
            .into_response();
        }
    };
    // 机器列表从 `agents` 取（注册过就有一行），不依赖设置表 —— 一台都没设置过时
    // 页面仍然要能把「所有机器都在用本机配置」这件事列出来。
    let registered = match state.store.list_agents(&AgentQuery::default()).await {
        Ok(agents) => agents,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response();
        }
    };

    let global = settings
        .iter()
        .find(|row| row.scope == DISCOVERY_SNAPSHOT_SCOPE_GLOBAL)
        .map(setting_view);

    let mut agent_ids: Vec<String> = registered
        .iter()
        .map(|agent| agent.agent_id.clone())
        .collect();
    // Agent 可能已从 `agents` 里消失（吊销/清理）但设置行/生效行还在：一并列出，否则
    // 「删不掉的旧覆盖」在页面上根本看不见。
    for row in &settings {
        if row.scope != DISCOVERY_SNAPSHOT_SCOPE_GLOBAL && !agent_ids.contains(&row.agent_id) {
            agent_ids.push(row.agent_id.clone());
        }
    }
    agent_ids.sort();
    agent_ids.dedup();

    let agents = agent_ids
        .into_iter()
        .map(|agent_id| {
            let override_setting = settings
                .iter()
                .find(|row| row.scope == DISCOVERY_SNAPSHOT_SCOPE_AGENT && row.agent_id == agent_id)
                .map(setting_view);
            let applied = settings
                .iter()
                .find(|row| {
                    row.scope == DISCOVERY_SNAPSHOT_SCOPE_APPLIED && row.agent_id == agent_id
                })
                .map(|row| DiscoverySnapshotAppliedView {
                    enabled: row.enabled,
                    interval_seconds: row.interval_seconds,
                    source: row.source.clone(),
                    // `updated_at` 是「这个生效值自何时起就是它」（值未变不写库）。
                    since: row.updated_at.clone(),
                });
            DiscoverySnapshotAgentView {
                agent_id,
                override_setting,
                applied,
            }
        })
        .collect();

    Json(DiscoverySnapshotView {
        global,
        agents,
        min_interval_seconds: DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECONDS,
        generated_at: DateTime::now(),
    })
    .into_response()
}

/// 设置**全局**的原文快照上送（本网关所有 Agent 的默认）。
///
/// 对已在网的 Agent **立即生效**（下一个 poll ≤ 30s）—— 与上送地址同一个运行期语义，
/// 不需要重装或重启。
pub async fn set_discovery_snapshot_global(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<SetDiscoverySnapshotRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let row = match discovery_snapshot_setting_row(DISCOVERY_SNAPSHOT_SCOPE_GLOBAL, "", &input) {
        Ok(row) => row,
        Err(message) => {
            return ApiError::bad_request(codes::DISCOVERY_SNAPSHOT_INVALID, message)
                .into_response();
        }
    };
    match state.store.upsert_discovery_snapshot_setting(&row).await {
        Ok(()) => Json(setting_view(&row)).into_response(),
        Err(err) => ApiError::internal(
            codes::DISCOVERY_SNAPSHOT_STORE_FAILED,
            "failed to store discovery snapshot setting",
            err,
        )
        .into_response(),
    }
}

/// 清除全局设置：之后网关对该项**不再下发**（Agent 回落本机 `[discovery]`）。
pub async fn clear_discovery_snapshot_global(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state
        .store
        .delete_discovery_snapshot_setting(DISCOVERY_SNAPSHOT_SCOPE_GLOBAL, "")
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => ApiError::internal(
            codes::DISCOVERY_SNAPSHOT_STORE_FAILED,
            "failed to clear discovery snapshot setting",
            err,
        )
        .into_response(),
    }
}

/// 设置**单台** Agent 的覆盖值（优先于全局）。
pub async fn set_agent_discovery_snapshot(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(agent_id): Path<String>,
    Json(input): Json<SetDiscoverySnapshotRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if agent_id.trim().is_empty() {
        return ApiError::bad_request(
            codes::DISCOVERY_SNAPSHOT_INVALID,
            "agent_id must not be empty",
        )
        .into_response();
    }
    let row =
        match discovery_snapshot_setting_row(DISCOVERY_SNAPSHOT_SCOPE_AGENT, &agent_id, &input) {
            Ok(row) => row,
            Err(message) => {
                return ApiError::bad_request(codes::DISCOVERY_SNAPSHOT_INVALID, message)
                    .into_response();
            }
        };
    match state.store.upsert_discovery_snapshot_setting(&row).await {
        Ok(()) => Json(setting_view(&row)).into_response(),
        Err(err) => ApiError::internal(
            codes::DISCOVERY_SNAPSHOT_STORE_FAILED,
            "failed to store discovery snapshot setting",
            err,
        )
        .into_response(),
    }
}

/// 清除单台 Agent 的覆盖：回落到全局设置（没有全局则回落本机配置）。
pub async fn clear_agent_discovery_snapshot(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(agent_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state
        .store
        .delete_discovery_snapshot_setting(DISCOVERY_SNAPSHOT_SCOPE_AGENT, &agent_id)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => ApiError::internal(
            codes::DISCOVERY_SNAPSHOT_STORE_FAILED,
            "failed to clear discovery snapshot override",
            err,
        )
        .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct SetDiscoverySnapshotRequest {
    pub enabled: bool,
    pub interval_seconds: u64,
    #[serde(default)]
    pub requested_by: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DiscoverySnapshotSettingView {
    pub enabled: bool,
    pub interval_seconds: u64,
    pub updated_by: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
pub struct DiscoverySnapshotAppliedView {
    pub enabled: bool,
    pub interval_seconds: u64,
    /// `control_plane` / `local_config`
    pub source: String,
    /// 这个生效值自何时起就是它（值未变不刷库，所以不是「最近一次上报」。）
    pub since: String,
}

#[derive(Debug, Serialize)]
pub struct DiscoverySnapshotAgentView {
    pub agent_id: String,
    /// `null` = 没有单机覆盖，继承全局（全局也没有则用本机配置）。
    pub override_setting: Option<DiscoverySnapshotSettingView>,
    /// `null` = 这台 Agent 还没回传过生效值（旧 agentd / 未入网 / 还没 poll）。
    pub applied: Option<DiscoverySnapshotAppliedView>,
}

#[derive(Debug, Serialize)]
pub struct DiscoverySnapshotView {
    pub global: Option<DiscoverySnapshotSettingView>,
    pub agents: Vec<DiscoverySnapshotAgentView>,
    /// 下限（秒）：页面用它校验输入，与 agentd 侧的夹取同值。
    pub min_interval_seconds: u64,
    pub generated_at: DateTime,
}

fn setting_view(row: &StoredDiscoverySnapshotSetting) -> DiscoverySnapshotSettingView {
    DiscoverySnapshotSettingView {
        enabled: row.enabled,
        interval_seconds: row
            .interval_seconds
            .max(DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECONDS),
        updated_by: row.updated_by.clone(),
        updated_at: row.updated_at.clone(),
    }
}

/// 校验并组装一行设置（两侧共用：输入不合规一律 400，不做「猜一个值」）。
fn discovery_snapshot_setting_row(
    scope: &str,
    agent_id: &str,
    input: &SetDiscoverySnapshotRequest,
) -> Result<StoredDiscoverySnapshotSetting, String> {
    if input.interval_seconds < DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECONDS {
        return Err(format!(
            "interval_seconds must be >= {DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECONDS}"
        ));
    }
    Ok(StoredDiscoverySnapshotSetting {
        scope: scope.to_string(),
        agent_id: agent_id.to_string(),
        enabled: input.enabled,
        interval_seconds: input.interval_seconds,
        source: String::new(),
        updated_by: input
            .requested_by
            .clone()
            .unwrap_or_else(|| "platform-maintenance-engineer".to_string()),
        updated_at: chrono::Utc::now().to_rfc3339(),
    })
}

/// 查看当前生效的 Agent 数据面上送地址。
///
/// 生效值取「管理面设置 → 部署配置派生 → 都没有」（见
/// [`super::install::effective_agent_uplink`]）：没在管理面设过时，它就是**同一个域名 + 数据面端口**
/// （即「这台网关的数据面在哪」），`updated_at` 为 null，管理面据此显示「来自部署配置」。
///
/// 都没有（连对外基址都取不出主机名）才真是「未设置」：`host` 空、`updated_by` 空、`updated_at` 为 null，
/// 此时网关给 Agent 算出的上送授权只能是待命（没有目标），Agent 只上报自身状态，不采集日志也不上送数据面。
///
/// 这个地址是**运行期**生效的：它是 `uplink:poll` 现算 `AgentUplinkGrant` 时的目标来源，
/// 管理面改一次，已在网的 Agent 下一个 poll（30s 内）就换目标 —— 不需要重装。
pub async fn view_agent_uplink(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match super::install::effective_agent_uplink(&state.config, &state.store).await {
        Ok(Some(setting)) => Json(uplink_response(&setting)).into_response(),
        Ok(None) => Json(AgentUplinkResponse {
            setting_id: DEFAULT_AGENT_UPLINK_SETTING_ID.to_string(),
            host: String::new(),
            port: DEFAULT_AGENT_UPLINK_PORT,
            enabled: false,
            updated_by: String::new(),
            updated_at: None,
            enabled_configured: false,
        })
        .into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_UPLINK_UNAVAILABLE,
            "failed to load agent uplink address",
            err,
        )
        .into_response(),
    }
}

/// 设置 Agent 数据面上送地址与**部署级启用开关**（管理面）。
///
/// 记录的是「数据面（warp-parse）在哪」这个控制面事实：它既是新签发初始配置里
/// `[telemetry.logs.output.tcp]` 的取值，也是运行期 `uplink:poll` 现算上送授权时的
/// 目标来源 —— 所以改这里对所有已签发的 Agent **立即**生效（下一个 poll 就拿到新目标），
/// 不需要重跑安装脚本。
///
/// 只在「要指到别处」时才需要用它：没设过时生效的是**部署配置派生**的目标（同一域名 + 数据面端口，
/// 见 [`super::install::effective_agent_uplink`]），所以「一台机器、一个域名」的部署不必录入。
///
/// 但只有地址不等于启用：网关现算的判据是「**该 Agent 有生效工作** 或 **开关打开**」且「有目标」。
/// 开关回答的是另一半问题 —— 「这套网关现在收不收数据」—— 所以新装机不必先派工也能开始上送；
/// 代价是开关打开时，**撤回工作不再能把某一台单独关掉**（要单独停就关开关或吊销那台 agent，
/// 见 `docs/design/agent-uplink-enablement.md` §4.1）。
pub async fn set_agent_uplink(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<SetAgentUplinkRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let (host, port) = match validate_uplink_address(&input.host, input.port) {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::AGENT_UPLINK_INVALID, message).into_response();
        }
    };
    // 缺省 = 保持已存值（见 `SetAgentUplinkRequest::enabled`）。读不到已存值就 500，
    // 不把「读库失败」伪装成「关掉」——那会静默掐掉全队的上送。
    let enabled = match input.enabled {
        Some(value) => value,
        None => match state.store.get_agent_uplink().await {
            Ok(stored) => stored.map(|setting| setting.enabled).unwrap_or(false),
            Err(err) => {
                return ApiError::internal(
                    codes::AGENT_UPLINK_UNAVAILABLE,
                    "failed to load agent uplink address",
                    err,
                )
                .into_response();
            }
        },
    };
    let setting = StoredAgentUplinkAddress {
        setting_id: DEFAULT_AGENT_UPLINK_SETTING_ID.to_string(),
        host: host.to_string(),
        port,
        enabled,
        updated_by: input
            .requested_by
            .unwrap_or_else(|| "platform-maintenance-engineer".to_string()),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    match state.store.upsert_agent_uplink(&setting).await {
        Ok(()) => Json(uplink_response(&setting)).into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_UPLINK_STORE_FAILED,
            "failed to store agent uplink address",
            err,
        )
        .into_response(),
    }
}

fn uplink_response(setting: &StoredAgentUplinkAddress) -> AgentUplinkResponse {
    AgentUplinkResponse {
        setting_id: setting.setting_id.clone(),
        host: setting.host.clone(),
        port: setting.port,
        enabled: setting.enabled,
        updated_by: setting.updated_by.clone(),
        updated_at: DateTime::from_rfc3339(&setting.updated_at),
        // 派生值没有 updated_at（构造时留空），它就是「不是管理面录入的」。
        enabled_configured: !setting.updated_at.is_empty(),
    }
}

/// 校验数据面上送地址。
///
/// 只接受裸主机/IP + 端口：agentd 构造连接时就是 `format!("{addr}:{port}")`，
/// 所以带 scheme、路径、端口或 IPv6 字面量（含 `:`）的写法都不能接受。
fn validate_uplink_address(host: &str, port: i64) -> Result<(&str, u16), String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("host must not be empty".to_string());
    }
    if host.len() > MAX_PACKAGE_URL_LEN {
        return Err(format!("host must be at most {MAX_PACKAGE_URL_LEN} bytes"));
    }
    if host.chars().any(char::is_control) {
        return Err("host must not contain control characters".to_string());
    }
    if host.contains("://") || host.contains('/') || host.contains(':') {
        return Err(
            "host must be a bare host or IP; put the port in the separate `port` field".to_string(),
        );
    }
    if !(1..=65535).contains(&port) {
        return Err("port must be between 1 and 65535".to_string());
    }
    let port = u16::try_from(port).map_err(|_| "port must be between 1 and 65535".to_string())?;
    Ok((host, port))
}

/// 查看网关对外地址。
///
/// 未设置过时 `url` 为空、`updated_at` 为 null，但 `fallback_url` 仍给出网关当前
/// **实际**使用的基址（配置文件里的 `server.public_base_url`）—— 管理面据此能回答
/// 「不设置会怎样」，否则界面上只剩一个空值。
pub async fn view_agent_advertise_url(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.get_agent_advertise_url().await {
        Ok(setting) => Json(advertise_url_response(
            setting.as_ref(),
            &state.config.public_base_url,
        ))
        .into_response(),
        Err(err) => ApiError::internal(
            codes::ADVERTISE_URL_UNAVAILABLE,
            "failed to load gateway advertise url",
            err,
        )
        .into_response(),
    }
}

/// 设置网关对外地址（管理面）。
///
/// 变更只影响**之后**签发的安装代码：安装命令 / install.sh / 安装包的分发地址、
/// 以及新装 Agent 初始配置里的 `[control_plane] endpoint` 都由它派生。已安装的
/// agent 要重跑安装脚本才会拿到新值（初始配置只在安装时拉一次）。
pub async fn set_agent_advertise_url(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<SetAgentAdvertiseUrlRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let url = match validate_advertise_url(&input.url) {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::ADVERTISE_URL_INVALID, message).into_response();
        }
    };
    let setting = StoredAgentAdvertiseUrl {
        setting_id: DEFAULT_AGENT_ADVERTISE_URL_SETTING_ID.to_string(),
        url: url.to_string(),
        updated_by: input
            .requested_by
            .unwrap_or_else(|| "platform-maintenance-engineer".to_string()),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    match state.store.upsert_agent_advertise_url(&setting).await {
        Ok(()) => Json(advertise_url_response(
            Some(&setting),
            &state.config.public_base_url,
        ))
        .into_response(),
        Err(err) => ApiError::internal(
            codes::ADVERTISE_URL_STORE_FAILED,
            "failed to store gateway advertise url",
            err,
        )
        .into_response(),
    }
}

fn advertise_url_response(
    setting: Option<&StoredAgentAdvertiseUrl>,
    fallback: &str,
) -> AgentAdvertiseUrlResponse {
    AgentAdvertiseUrlResponse {
        setting_id: DEFAULT_AGENT_ADVERTISE_URL_SETTING_ID.to_string(),
        url: setting.map(|value| value.url.clone()).unwrap_or_default(),
        fallback_url: fallback.trim_end_matches('/').to_string(),
        updated_by: setting
            .map(|value| value.updated_by.clone())
            .unwrap_or_default(),
        updated_at: setting.and_then(|value| DateTime::from_rfc3339(&value.updated_at)),
    }
}

/// 校验网关对外地址。
///
/// 与 `server.public_base_url` 同口径：它会被拼进安装命令与 install.sh 里的 URL，
/// 所以必须 https，且不含空白或 shell 元字符（复用配置层同一个判据，不另写一份 ——
/// 两处各写一份迟早会漂移）。尾斜杠允许，保存时裁掉。
fn validate_advertise_url(value: &str) -> Result<&str, String> {
    let url = value.trim().trim_end_matches('/');
    if url.is_empty() {
        return Err("url must not be empty".to_string());
    }
    if url.len() > MAX_PACKAGE_URL_LEN {
        return Err(format!("url must be at most {MAX_PACKAGE_URL_LEN} bytes"));
    }
    if url.chars().any(char::is_control) {
        return Err("url must not contain control characters".to_string());
    }
    if !url.starts_with("https://") {
        return Err("url must be an https:// URL".to_string());
    }
    if url.len() == "https://".len() {
        return Err("url must include a host".to_string());
    }
    if contains_shell_metacharacters(url) {
        return Err("url must not contain whitespace or shell metacharacters".to_string());
    }
    Ok(url)
}

/// 批量安装码策略的生效值（管理面读）。
///
/// 与签发**同一套解析规则**（设置值优先、越界/未设置回落部署配置），但读库失败时
/// 报 500 而不是静默回落 —— 页面要能分辨「没设置」和「设置读不出来」；
/// 签发路径仍选择回落（见 `install::effective_batch_install_policy`）。
pub async fn view_agent_install_policy(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let from_config = || EffectiveBatchInstallPolicy {
        ttl_seconds: state.config.batch_bootstrap_token_ttl_seconds,
        max_uses: state.config.batch_bootstrap_max_uses,
        from_setting: false,
        updated_by: String::new(),
        updated_at: None,
    };
    match state.store.get_agent_install_policy().await {
        Ok(Some(policy))
            if batch_install_policy_is_valid(policy.batch_ttl_seconds, policy.batch_max_uses) =>
        {
            Json(install_policy_response(&EffectiveBatchInstallPolicy {
                ttl_seconds: policy.batch_ttl_seconds,
                max_uses: policy.batch_max_uses,
                from_setting: true,
                updated_by: policy.updated_by,
                updated_at: Some(policy.updated_at),
            }))
            .into_response()
        }
        Ok(Some(policy)) => {
            log::warn!(
                "warning: stored agent install policy out of bounds (ttl_seconds={} max_uses={}), \
                 reporting deployment config",
                policy.batch_ttl_seconds,
                policy.batch_max_uses,
            );
            Json(install_policy_response(&from_config())).into_response()
        }
        Ok(None) => Json(install_policy_response(&from_config())).into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_INSTALL_POLICY_UNAVAILABLE,
            "failed to load agent install policy",
            err,
        )
        .into_response(),
    }
}

/// 设置批量安装码策略（管理面写）。
///
/// 只影响**之后签发**的批量码：已经发出去的那张按签发时的窗口 / 台数走，不会被改设置
/// 提前作废，也不会被放宽。已安装的 agent 与本设置无关。
pub async fn set_agent_install_policy(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<SetAgentInstallPolicyRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Err(message) = validate_install_policy(input.batch_ttl_seconds, input.batch_max_uses) {
        return ApiError::bad_request(codes::AGENT_INSTALL_POLICY_INVALID, message).into_response();
    }
    let stored = StoredAgentInstallPolicy {
        setting_id: DEFAULT_AGENT_INSTALL_POLICY_SETTING_ID.to_string(),
        batch_ttl_seconds: input.batch_ttl_seconds,
        batch_max_uses: input.batch_max_uses,
        updated_by: input
            .requested_by
            .unwrap_or_else(|| "platform-maintenance-engineer".to_string()),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    match state.store.upsert_agent_install_policy(&stored).await {
        Ok(()) => {
            log::info!(
                "audit agent_install_policy_updated by={} ttl_seconds={} max_uses={}",
                stored.updated_by,
                stored.batch_ttl_seconds,
                stored.batch_max_uses,
            );
            Json(install_policy_response(&EffectiveBatchInstallPolicy {
                ttl_seconds: stored.batch_ttl_seconds,
                max_uses: stored.batch_max_uses,
                from_setting: true,
                updated_by: stored.updated_by,
                updated_at: Some(stored.updated_at),
            }))
            .into_response()
        }
        Err(err) => ApiError::internal(
            codes::AGENT_INSTALL_POLICY_STORE_FAILED,
            "failed to store agent install policy",
            err,
        )
        .into_response(),
    }
}

/// 两个旋钮的范围校验（与配置层同一组上限，不在页面里另写一份）。
fn validate_install_policy(ttl_seconds: i64, max_uses: u32) -> Result<(), String> {
    if ttl_seconds <= 0 || ttl_seconds > MAX_BATCH_BOOTSTRAP_TOKEN_TTL_SECONDS {
        return Err(format!(
            "batch_ttl_seconds must be between 1 and {MAX_BATCH_BOOTSTRAP_TOKEN_TTL_SECONDS}"
        ));
    }
    if max_uses == 0 || max_uses > MAX_BATCH_BOOTSTRAP_MAX_USES {
        return Err(format!(
            "batch_max_uses must be between 1 and {MAX_BATCH_BOOTSTRAP_MAX_USES}"
        ));
    }
    Ok(())
}

fn install_policy_response(policy: &EffectiveBatchInstallPolicy) -> AgentInstallPolicyResponse {
    AgentInstallPolicyResponse {
        batch_ttl_seconds: policy.ttl_seconds,
        batch_max_uses: policy.max_uses,
        source: if policy.from_setting {
            "setting".to_string()
        } else {
            "config".to_string()
        },
        updated_by: policy.updated_by.clone(),
        updated_at: policy
            .updated_at
            .as_deref()
            .and_then(DateTime::from_rfc3339),
        limits: AgentInstallPolicyLimits {
            batch_ttl_seconds: MAX_BATCH_BOOTSTRAP_TOKEN_TTL_SECONDS,
            batch_max_uses: MAX_BATCH_BOOTSTRAP_MAX_USES,
        },
    }
}

/// 校验安装包地址与摘要。
///
/// 安装包是 Agent 的启动来源，因此地址只接受 https URL 或本机绝对路径：
/// 不允许明文 http 分发（与 `server.public_base_url` 必须 https 的口径一致）。
/// 摘要**必填**（64 hex，可带 `sha256:` 前缀）；空 / 形态不对一律 400。
pub(crate) fn validate_package_address<'a>(
    package_url: &'a str,
    package_sha256: &str,
) -> Result<(&'a str, String), String> {
    Ok((
        validate_package_url(package_url)?,
        normalize_sha256(package_sha256.trim())?,
    ))
}

/// 只校验**来源地址**（不含摘要）：审批终端安装包的摘要是可选的，
/// 所以把这个分支单独抽出来 —— 地址的校验规则仍只有这一份。
pub(crate) fn validate_package_url(package_url: &str) -> Result<&str, String> {
    if package_url.is_empty() {
        return Err("package_url must not be empty".to_string());
    }
    if package_url.len() > MAX_PACKAGE_URL_LEN {
        return Err(format!(
            "package_url must be at most {MAX_PACKAGE_URL_LEN} bytes"
        ));
    }
    if package_url.chars().any(char::is_control) {
        return Err("package_url must not contain control characters".to_string());
    }
    if !package_url.starts_with("https://") && !package_url.starts_with('/') {
        return Err("package_url must be an https:// URL or an absolute path".to_string());
    }
    Ok(package_url)
}

pub(crate) fn normalize_sha256(value: &str) -> Result<String, String> {
    let hex = value.strip_prefix("sha256:").unwrap_or(value);
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            "package_sha256 must be 64 hex characters (optionally prefixed with \"sha256:\")"
                .to_string(),
        );
    }
    Ok(format!("sha256:{}", hex.to_ascii_lowercase()))
}

pub(super) async fn agent_not_found_response(state: &ApiState, agent_id: &str) -> Option<Response> {
    match state.store.agent_exists(agent_id).await {
        Ok(true) => None,
        Ok(false) => Some(
            ApiError::not_found(codes::AGENT_NOT_FOUND, format!("unknown agent {agent_id}"))
                .into_response(),
        ),
        Err(err) => Some(
            ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load agent store",
                err,
            )
            .into_response(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn runtime_status(
    agent_id: &str,
    instance_id: &str,
    version: &str,
    status: &str,
    health: &str,
    node_id: &str,
    hostname: &str,
    ip_addresses: &[String],
    last_seen_at: &str,
    memory_bytes: Option<u64>,
    cpu_percent: Option<f64>,
    cpu_cores: Option<u32>,
    admin_latency_ms: Option<u64>,
    uplink_state: Option<wist_contracts::agent_uplink::AgentUplinkState>,
    certificate_status: Option<wist_api::status::AgentCertificateStatus>,
    revoked: bool,
) -> AgentRuntimeStatusView {
    AgentRuntimeStatusView {
        agent_id: agent_id.to_string(),
        instance_id: instance_id.to_string(),
        version: version.to_string(),
        status: status.to_string(),
        health: health.to_string(),
        node_id: node_id.to_string(),
        hostname: hostname.to_string(),
        ip_addresses: ip_addresses.to_vec(),
        memory_bytes: memory_bytes.map(|value| value as i64),
        cpu_percent,
        cpu_cores,
        cpu_percent_of_machine: cpu_percent_of_machine(cpu_percent, cpu_cores),
        admin_latency_ms: admin_latency_ms.map(|value| value as i64),
        last_seen_at: DateTime::from_rfc3339(last_seen_at).unwrap_or_else(DateTime::now),
        uplink_state,
        certificate_status,
        revoked,
    }
}

/// 把单核口径的进程 CPU 占比换算成整机口径（0..100）。
///
/// **派生只此一处**：`cpu_percent` 是单核口径（100% = 占满一个核，多线程进程可 >100），
/// 整机占比 = `cpu_percent / cpu_cores`。`cpu_cores` 为 `None`（老版本 agentd 没报）或
/// `0`（上报了非法核数）时返回 `None`：既不除零，也不默认成 0 —— 把「测不到」写成 0
/// 会在页面上伪造出一段「整机空闲」的假读数。`cpu_percent` 缺失时同样返回 `None`。
pub(super) fn cpu_percent_of_machine(
    cpu_percent: Option<f64>,
    cpu_cores: Option<u32>,
) -> Option<f64> {
    let cores = cpu_cores.filter(|cores| *cores > 0)?;
    Some(cpu_percent? / f64::from(cores))
}

/// 单台 Agent 运行态视图（对应模型 `AgentRuntimeStatus` 的读投影形状）。
///
/// 为什么在实现层派生：管理面还要呈现网关**派生**的整机 CPU 占比（`cpu_percent_of_machine`）
/// 与派生所需的口径字段（`cpu_cores`），模型 `AgentRuntimeStatus` 里没有这两个字段。
/// 与 `AgentListEntry` 同一约定：运行态字段取自模型，管理面额外需要的字段由实现层补出。
#[derive(Debug, Serialize)]
pub struct AgentRuntimeStatusView {
    pub agent_id: String,
    pub instance_id: String,
    pub version: String,
    pub status: String,
    pub health: String,
    /// 机器名 / `node_id` / 网卡地址：注册表里「这是哪台机器」的展示依据。
    /// 凭证书首触重建登记的机器靠状态上报补齐（见迁移 0023）。
    pub node_id: String,
    pub hostname: String,
    pub ip_addresses: Vec<String>,
    pub last_seen_at: DateTime,
    pub memory_bytes: Option<i64>,
    /// 单核口径的进程 CPU 占比（100% = 占满一个核，可能 >100），只统计 agent 进程自身。
    pub cpu_percent: Option<f64>,
    /// agent 所在机器的逻辑核数；null = 老版本 agentd 没报（与 0 区分）。
    pub cpu_cores: Option<u32>,
    /// 整机口径的 CPU 占比（0..100），由 `cpu_percent / cpu_cores` 派生；算不出时为 null。
    pub cpu_percent_of_machine: Option<f64>,
    pub admin_latency_ms: Option<i64>,
    /// agent 上报的**实际生效**采集输出状态（它与网关下发的 `agent_uplink` 是一对：
    /// 一个说「要它怎样」，一个说「它实际成了怎样」）。null = 这台 agent 还没报过
    /// （旧版本 agentd 不发这个字段）。
    ///
    /// 为什么放在运行状态这里：运维问「这台为什么不上送」时查的就是这个响应，
    /// 待命 / 本机 file 出口 / 目标是谁 / 控制面下发还是本机 / 出口是否在失败，一屏给全。
    pub uplink_state: Option<wist_contracts::agent_uplink::AgentUplinkState>,
    /// agent 上报的**客户端证书状态**（mTLS）；null = 还没报过 / 没证书。
    ///
    /// 为什么要有它：证书快到期 / 已过期需重装这件事，只有本机能判（服务端在握手期就验完了，
    /// 而过期证书根本进不来）。见 `docs/design/agent-identity-mtls.md` §5.5。
    pub certificate_status: Option<wist_api::status::AgentCertificateStatus>,
    /// 这台 agent 是否在**拒绝名单**内（被吊销，§5.6）。true 时它的任何凭据路径都会被 401
    /// `certificate_revoked`，页面应据此把「被吊销」与「离线」区分开 —— 离线会自己回来，
    /// 被吊销不会。原因 / GC 水位见拒绝名单列表接口。
    pub revoked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(value: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("rfc3339")
            .with_timezone(&chrono::Utc)
    }

    /// bearer 凭据的实际到期在将来、且**晚于**证书窗：取它（真正的失效点）。
    #[test]
    fn retention_uses_the_bearer_expiry_when_it_is_the_later_one() {
        let now = at("2026-09-29T00:00:00Z");
        // bearer 到期 60 天，证书窗 37 天 → 取 bearer。
        let until =
            certificate_retention_until("2026-11-28T00:00:00+00:00", 60 * 86_400, 37 * 86_400, now);
        assert_eq!(until, at("2026-11-28T00:00:00Z"));
    }

    /// **关键**：bearer 到期早于证书窗时，必须取证书窗 —— 否则会在被吊销的证书还没过期时
    /// 就把条目 GC 掉，被吊销的 agent 重新获得访问权（§5.6）。
    #[test]
    fn retention_never_ends_before_the_certificate_can_no_longer_exist() {
        let now = at("2026-09-29T00:00:00Z");
        // bearer 只剩 30 天，但证书能活到 37 天：取「now + 37 天」。
        let until =
            certificate_retention_until("2026-10-29T00:00:00+00:00", 30 * 86_400, 37 * 86_400, now);
        assert_eq!(until, now + chrono::Duration::days(37));
    }

    /// 拿不到 / 不可解析 / 已过去：bearer 侧用 TTL 兜底；再与证书窗取较晚者。
    #[test]
    fn retention_falls_back_to_the_ttls_when_bearer_expiry_cannot_be_used() {
        let now = at("2026-09-29T00:00:00Z");
        for unusable in ["", "not-a-time", "2026-01-01T00:00:00+00:00"] {
            assert_eq!(
                certificate_retention_until(unusable, 30 * 86_400, 37 * 86_400, now),
                now + chrono::Duration::days(37),
                "unusable bearer expiry {unusable:?} must fall back to the ttl windows"
            );
            // bearer TTL 比证书窗长时，取 bearer。
            assert_eq!(
                certificate_retention_until(unusable, 60 * 86_400, 37 * 86_400, now),
                now + chrono::Duration::days(60),
            );
        }
    }
}
