// @jumo generated
// @jumo hash=2ff63c2da808b5ca

use std::sync::{Arc, Mutex, RwLock};

use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{delete, get, post, put},
};

use crate::app::knowledge::LoadedKnowledge;
use crate::app::metrics_registry::RegistrySource;
use crate::infra::{AdminConfig, AgentCa, LocalPeers, Store};
use wist_contracts::agent_channel::{FACT_EXTRACT_SEGMENT, SELF_CHECK_SEGMENT, WATCH_FLOW_SEGMENT};

mod admin_auth;
mod admin_ops;
mod agent_ops;
mod harvest_work;
// NOTE(hand-added): 管理面错误码的稳定词表（`code` 的唯一来源）。重新生成控制面代码时需回补本模块。
pub mod codes;
mod enrollment;
pub mod error;
pub use error::{ApiError, ProtocolError, ProtocolErrorEnvelope, Severity};
mod host_metrics;
mod ingest;
// NOTE(hand-added): 一次性调查（`investigate`）的下发与报告读取。报告本体由数据面
// （wparse）写入 `<data-plane>/data/ivsrep/`，网关只读 —— 与 data_plane 同一模型。
// 不在 jumo 静态模型 binding.mju 的声明里，重新生成控制面代码时需回补本模块与下方路由。
mod action_approvals;
mod action_plans;
mod atlas_snapshots;
// NOTE(hand-added): 审批公钥登记（**外部签发**模式：私钥在审批人手上，网关只收签名）。
// 只有「挡垃圾 + 展示指纹」两个作用；真正的授权在执行侧 agentd 的锚。
mod approver_keys;
// NOTE(hand-added): `wist-approve` 的分发面（公开、无鉴权）：安装脚本 + 安装包 + 摘要。
mod approver_install;
// NOTE(hand-added): 审批终端安装包的来源管理（录入 → 网关拉取并缓存 → 分发只读缓存），
// 与 agent 安装包同一套逻辑。
mod approver_package;
// NOTE(hand-added): 执行结果的管理面读取（agentd 上报的 `ReportActionResult` 落库后从这里取）。
mod action_results;
// NOTE(hand-added): 迁出通道（自检 / 限时观测 / 事实抽取）的公共装配。
mod agent_channel;
// NOTE(hand-added): 响应授权单（时间窗授权）。与 `action_approval` 并列的第二条授权来源：
// 窗口内满足风险上限的动作可免逐次审批。见 api/response_grants.rs。
mod facts;
mod install;
mod investigations;
/// 录入接口的 Hub 覆盖项：请求优先、`[hub]` 配置兜底；错误一律 400。
///
/// 是否需要 Hub 看两件事：`source` 形如 Hub 稳定下载链接，或请求显式带了 `hub_base_url`。
/// 需要但拼不出配置时区分 `hub_not_configured` 与 `hub_token_required`，避免落到普通读取通道
/// 后只看到误导性的 404 / 502。
pub(crate) fn request_hub_config(
    state: &ApiState,
    hub_base_url: Option<&str>,
    hub_token: Option<&str>,
    source: &str,
) -> Result<Option<crate::infra::HubConfig>, ApiError> {
    let configured = state.config.hub.as_ref();
    let base_input = hub_base_url
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let token_input = hub_token.map(str::trim).filter(|value| !value.is_empty());
    if let Some(raw) = base_input
        && let Err(detail) = crate::infra::normalize_hub_base_url(raw)
    {
        return Err(ApiError::bad_request(codes::HUB_BASE_URL_INVALID, detail));
    }
    let needs_hub = crate::infra::looks_like_hub_download_url(source) || base_input.is_some();
    if !needs_hub {
        return Ok(None);
    }
    match crate::infra::hub_config_for_request(configured, base_input, token_input) {
        Ok(Some(hub)) => Ok(Some(hub)),
        Ok(None) => {
            let has_base = base_input.is_some() || configured.is_some();
            if !has_base {
                Err(ApiError::bad_request(
                    codes::HUB_NOT_CONFIGURED,
                    "hub source is not configured (missing [hub] base_url)",
                ))
            } else {
                Err(ApiError::bad_request(
                    codes::HUB_TOKEN_REQUIRED,
                    "hub access token is required: pass `hub_token` in the request or configure [hub] token",
                ))
            }
        }
        Err(detail) => Err(ApiError::bad_request(codes::HUB_BASE_URL_INVALID, detail)),
    }
}

/// 命令队列（只读）：agentd 待执行 / 执行中 / 已回执，含来源（中心下发 / 页面发起）。
mod queue;
mod response_grants;
mod self_check;
mod watch_flow;
// NOTE(hand-added): 安装包的拉取/本地缓存（管理面设置来源地址后网关先拉到本地，
// 之后统一从网关分发）。对应 jumo 模型 WistGatewayManagementInterface 的
// AdminSetAgentInstallPackageAddress 与 AgentInstallPackageAddress；新路由未变，
// 只是 POST 的语义落实到本模块。重新生成控制面代码时需回补本模块。
mod install_package;
// NOTE(hand-added): 采集日志的本地落盘与查看（数据面转发 + 管理面读文件）。
// 不在 jumo 静态模型 binding.mju 的声明里，与 host_metrics / pipeline 同一模式。
// 重新生成控制面代码时需回补本模块与下方路由。
mod logs;
mod overview;
// NOTE(hand-added): pipeline 不在 jumo 静态模型 binding.mju 的声明里，与 host_metrics
// 同一模式（模型里也没有 host-metrics 路由）。重新生成控制面代码时需回补本模块与下方路由。
mod pipeline;
mod rate_limit;
// NOTE(hand-added): 采集内容目录的只读视图（模板组成 + 面就绪度）。不在 jumo 静态模型
// binding.mju 的声明里，与 host_metrics / pipeline 同一模式。重新生成控制面代码时需回补本模块与路由。
mod content_ops;
// NOTE(hand-added): 采集面视图（D4）：主机采集视图 + 面总览。与 content_ops 同一模式，
// 不在 jumo 静态模型 binding.mju 里，重新生成控制面代码时需回补本模块与下方路由。
mod faces;
// NOTE(hand-added): 采集运行时设置（D6）：auto_baseline_enabled 的管理面覆盖。
// 不在 jumo 静态模型 binding.mju 里，重新生成控制面代码时需回补本模块与下方路由。
mod collection_settings;
// NOTE(hand-added): 暴露面网络暴露等级的管理面覆盖（GET/PUT/DELETE /api/v1/admin/exposure/settings）。
mod exposure_settings;
// NOTE(hand-added): 办公灯塔运行态开关（GET/PUT /api/v1/admin/light/settings）。
mod light_settings;
// NOTE(hand-added): 租户运行时敏感度策略下限（D9，只收紧）。同样需在重新生成控制面代码时回补。
mod sensitivity_overrides;
// NOTE(hand-added): 数据面（wparse）配置与规则的只读浏览（页面「配置与规则」tab）。
// 数据面工作根由 compose 只读挂载；白名单 / 逃逸检查见模块头。不在 jumo 静态模型
// binding.mju 的声明里，重新生成控制面代码时需回补本模块与下方路由。
mod data_plane;
// NOTE(hand-added): 知识库内容包的管理面（录入 / 历史 / 激活回滚 / 生效视图 / 锁在旧版的工作）。
// 与安装包那套的关键差别是**录入 ≠ 生效**。不在 jumo 静态模型 binding.mju 的声明里，
// 重新生成控制面代码时需回补本模块与下方路由。设计见
// docs/design/knowledge-content-management.md §7。
mod knowledge_ops;
// NOTE(hand-added): 端点安全基线包的管理面（录入 / 历史 / 详情 / 激活回滚 / 生效视图）。
// 设计见 wist-agentd docs/design/endpoint-security-baseline-design.md；
// 重新生成控制面代码时需回补本模块与下方路由。
mod baseline_ops;
// NOTE(hand-added): 「安全基线包下发」通道（环回写入）。见 api/baseline_package.rs 说明。
mod baseline_package;
// NOTE(hand-added): agent 面安全基线端点（B3）：`baselines:poll` / `:content` / `:report`。
// 旧 agentd 从不调；新 agentd 遇旧网关 404 保持本机现状。见 api/agent_baselines.rs。
mod agent_baselines;
// NOTE(hand-added): 灰度发布计划（模型 Control.Rollout）：创建/列表/批准/推进/查看。
// 计划是编排层，批准/推进时才物化成 OneShotWork；与 agent_ops 的 submit_work_result
// 通过 reconcile_rollout_entry 回填条目。重新生成控制面代码时需回补本模块与下方路由。
mod rollout_ops;
// NOTE(hand-added): 采集预检（collection preflight）——「这台机器现在能不能授权某个采集面，
// 为什么不能」。复用授权同一条求值链（`ContentSet::expand`），Agent（mTLS）/ 管理面
// （admin bearer）两个入口。不在 jumo 静态模型 binding.mju 的声明里，重新生成控制面代码时
// 需回补本模块与下方路由。见 api/preflight.rs 顶部说明。
mod preflight;
// NOTE(hand-added): 日志源候选的管理面 API（人工覆盖，**仅 API、不做界面**）。
// 「服务在、但找不到日志」时的应急锚点：写入时校验 roots，删除即回落到解析值。
// 见 api/log_sources.rs 与设计 `doc/design/edge/log-source-resolution.md` §6.2。
mod log_sources;
// NOTE(hand-added): agentd 上报**本机解析出来的**日志源候选（`POST /api/v1/agent/log-sources`）。
// 独立端点而不是给已有报文加字段：两侧契约都是 `deny_unknown_fields`。
// 见 api/agent_log_sources.rs 与设计 `doc/design/edge/log-source-resolution.md` §6.1。
mod agent_log_sources;
// NOTE(hand-added): 自定义采集目录（`ApplicationLog` 面）。**配置 ≠ 授权**：配置只落库；
// 授权走标准入口（`family = ApplicationLog`）时按配置物化常驻工作
// （`unit_id = application-log-<source_id>`），来源带 `dir` + 可选 `suffixes`。
// 见 api/custom_log_sources.rs。
mod custom_log_sources;
// NOTE(hand-added): 通用文件指标来源的最小下发入口（M0，admin-only）。
// 配置物化成 `StandingWork`（family = CustomMetrics，kind = FileMetrics），复用现有 poll 链路。
mod file_metric_sources;
// NOTE(hand-added): 选择类 label（`env` / `cluster` / `app` / `role` …）的下发与管理面。
// 独立端点而不是给已有报文加字段：`AgentStatusReport` / `WorkGrant` 等两侧都是
// `deny_unknown_fields`，加字段会让旧 agentd 整份拒收。见 api/metrics_labels.rs 与
// `wist-agentd/docs/design/metrics-selection-labels.md`。重新生成控制面代码时需回补本模块与下方路由。
mod flow_interface;
mod metrics_labels;
// NOTE(hand-added): 手工刷新入口（`POST /api/v1/admin/agents/{id}/refresh`）。复用通用 `refresh`
// 命令面（`command_kind::REFRESH` + `RefreshParams`），不新增第二套刷新语义；见 api/refresh.rs 与
// `wist-agentd/docs/design/metrics-selection-labels.md` §3.2 / §10。重新生成控制面代码时需回补本模块与下方路由。
mod refresh;
// NOTE(hand-added): L3 搜索根的下发（`POST /api/v1/agent/source-search-policy:poll`）。
// 生效值 = 知识库 `[[units]] search_roots` ∩ `[collection] allowed_source_roots`；
// agentd 侧不留配置，拿不到策略就不搜索。见 api/source_search_policy.rs 与设计 §6.1.1。
mod source_search_policy;
// NOTE(hand-added): 导出器运行参数的下发（`POST /api/v1/agent/exporter-policy:poll`）。
// 数据在知识库 `exporters.toml`（二进制搜索目录 + 周期/超时），网关只做结构校验与下发；
// 旧网关 404 → agentd 回落内置表。见 api/exporter_policy.rs 与
// `wist-agentd/docs/design/log-source-exporters.md`。
mod exporter_policy;
// NOTE(hand-added): agent 面向知识库模式表的统一拉取（`POST /api/v1/agent/knowledge-tables:poll`）。
// 一次下发 server-software / security-libraries / governed-software 三张表；
// 旧网关 404 → agentd 回落内置最小集。见 api/knowledge_tables.rs。
mod knowledge_tables;
// NOTE(hand-added): 审批人签发公钥（计划验签的信任锚）的自动下发。
// `POST /api/v1/agent/attestation-keys:poll`；只下发未吊销的公开锚，agentd 落本地目录，
// 验签仍只读本地文件。旧网关 404 → agentd 继续用本地已有锚。见 api/attestation_keys.rs。
mod attestation_keys;
// `POST /api/v1/agent/weak-password-dictionary:poll`：弱口令字典（独立字典库 `wist-weak-passwords`）
// 按摘要判新旧下发；旧网关 404 → agentd 用本地缓存。见 api/weak_password_dictionary.rs。
mod weak_password_dictionary;
// NOTE(hand-added): 网关自述面（环回；CR-003）。对应 jumo 模型 Control.GatewayApp.SelfInterface
// 的 QuerySelfState（模型 bind 未定、环回鉴权未决），故路由手加。供 host 侧 wist-gwlinkd 消费。
mod self_state;
// NOTE(hand-added): 网关环回「Agent 明细」面（供 host 侧 wist-gwlinkd 拉取后转报中心）。
// 与 self_state 同一形态（环回 + 手加路由）。模型留档：`Control.GatewayApp.AgentReportInterface`
// （刻意未 bind）。见 api/gateway_agents.rs 与设计 `wist-design/doc/design/edge/gateway-agent-report.md`。
mod gateway_agents;
// NOTE(hand-added): 网关（容器）自述状态的**周期自采**（页面「网关（容器）」tab 的趋势）。
// 与 `work_expiry` / `revocation_gc` 同一模式（自身 tick，不搭在任何请求路径上）。
// 重新生成控制面代码时需回补本模块与 `main` 里那一行 spawn。
mod self_state_history;
// NOTE(hand-added): 关键服务 → 采集面执行器（阶段 4）。把状态机的采集意愿落到常驻工作，
// 复用 `admin_ops::grant_standing_work_as`（与人工授权同一实现），不另造采集配置。
// 见 `app/key_service/collection.rs` 与设计 `key-service-collection.md` §11。
mod key_collection;
// NOTE(hand-added): 关键服务的只读管理面（实例 / 候选 / 实例级授权）。
// 读订阅端发布的快照；写实例级例外走 `grants.json`。见 api/key_services.rs。
mod key_services;
// NOTE(hand-added): 办公灯塔（`wist-light-ctrl`）只读探测记录的管理面代理。
// 见 api/light_probes.rs。
mod light_probes;

pub use key_collection::KeyCollectionExecutor;
// NOTE(hand-added): 网关侧「接入请求」通道（页面发起接入；CR-003）。对应 jumo 模型
// Control.GatewayApp.LinkRequestInterface（环回），故路由手加。见 api/link_request.rs 与设计
// `wist-design/doc/design/edge/gateway-onboard-request.md`。重新生成控制面代码时需回补本模块与下方路由。
pub mod link_request;
// NOTE(hand-added): 维护授权码（客户签发给中心，临时访问 gateway-api）。见 api/maintenance_grants.rs。
mod maintenance_grants;
// NOTE(hand-added): gwlinkd 状态心跳（环回；CR-003）。gwlinkd 纯出站、页面拉不到它，故它每拍
// 把自身状态推到网关。见 api/linkd_status.rs 与设计 `wist-design/doc/design/edge/gateway-linkd-status.md`。
mod linkd_status;
// NOTE(hand-added): 「Agent 包下发」通道（环回写入；发布 ②）。中心把 agentd 包推进网关包管理的
// 意图由 host 侧 wist-gwlinkd 拉取后环回 POST 到本端点；与 admin 端点 install-package 同内核
// （`admin_ops::apply_agent_install_package`）。见 api/agent_package.rs 与设计
// `wist-design/doc/design/edge/agent-package-push-to-gateways.md`。重新生成控制面代码时需回补本模块与下方路由。
mod agent_package;
// NOTE(hand-added): 「知识库包下发」通道（环回写入）。中心把 wist-knowledge 包交给网关知识库
// 管理的意图由 gwlinkd 拉取后环回 POST 到本端点；与 admin 录入同内核。见 api/knowledge_package.rs。
mod knowledge_package;
// NOTE(hand-added): agent 面（edge seam B：gateway ↔ agentd）的路由按 API 版本集中到
// `api/agent_api/`（版本并存约定见 design/foundation/api-seam-inventory.md §7）。
// 加 v2 = 新增版本子模块 + 往 `VERSIONS` 加一行。重新生成控制面代码时需回补本模块。
mod agent_api;
// NOTE(hand-added): 网关版本端点（公开、无鉴权）—— 页面左下角显示后端版本用，未登录也要可见，
// 故独立于管理面。不在 jumo 静态模型 binding.mju 声明里，重新生成控制面代码时需回补本模块与下方路由。
mod version;

pub mod wist_gateway_management_interface;
pub mod wist_gateway_public_install_interface;
pub use wist_gateway_management_interface::WarpGatewayManagementInterface;
pub mod wist_agentd_online_registration_interface;
pub use wist_agentd_online_registration_interface::WistAgentdOnlineRegistrationInterface;

use admin_ops::{
    admin_resolve_cos_path, admin_resolve_github_release, admin_resolve_hub, classify_agent,
    clear_agent_discovery_snapshot, clear_discovery_snapshot_global, delete_agent,
    get_agent_runtime_status, grant_work, lift_agent_revocation, list_agent_install_packages,
    list_agent_revocations, list_agents, pause_work, request_agent_fact_refresh, resume_work,
    revoke_agent, revoke_agent_credential, revoke_work, set_agent_advertise_url,
    set_agent_discovery_snapshot, set_agent_install_package, set_agent_install_policy,
    set_agent_uplink, set_discovery_snapshot_global, view_agent_advertise_url,
    view_agent_fact_refresh, view_agent_install_package, view_agent_install_policy,
    view_agent_purpose, view_agent_uplink, view_agent_work, view_discovery_policies,
    view_discovery_snapshot, view_purpose_coverage,
};
use baseline_ops::{
    activate_baseline_package, list_baseline_packages, record_baseline_package,
    record_baseline_trust_anchor, view_baseline_package, view_baseline_statuses,
    view_baseline_trust_anchor, view_baselines,
};
use collection_settings::{update_collection_settings, view_collection_settings};
use content_ops::view_content;
use custom_log_sources::{
    delete_custom_log_source, list_custom_log_sources, post_custom_log_source,
    put_custom_log_source,
};
use data_plane::{
    list_data_plane_files, list_data_plane_outputs, read_data_plane_file, tail_data_plane_output,
};
use exposure_settings::{
    clear_exposure_settings, update_exposure_settings, view_exposure_settings,
};
use faces::{view_faces_overview, view_host_faces};
use facts::{
    gateway_launch_agent_fact_extraction, get_agent_fact_extraction, launch_agent_fact_extraction,
};
use file_metric_sources::{
    delete_file_metric_source, list_file_metric_sources, put_file_metric_source,
};
use flow_interface::{
    delete_agent_flow_interface, put_agent_flow_interface, view_agent_flow_interface,
};
use host_metrics::{get_agent_host_metrics, get_all_agents_host_metrics};
use ingest::{MAX_INGEST_BODY_BYTES, ingest_agent_facts};
use install::{
    download_agent_package, download_agent_package_by_id, get_agent_batch_install_code,
    get_agent_initial_config_with_token, get_agent_install_code, get_agent_install_script,
    get_agent_windows_install_script, revoke_batch_install_code,
};
use investigations::{
    gateway_launch_agent_investigation, launch_agent_investigation, list_agent_investigations,
    reset_agent_investigation_grant, set_agent_investigation_grant,
    view_agent_investigation_report,
};
use knowledge_ops::{
    activate_knowledge_package, list_knowledge_packages, reconcile_knowledge_locks,
    record_knowledge_package, view_knowledge, view_knowledge_locks, view_knowledge_package,
};
use light_settings::{update_light_settings, view_light_settings};
use log_sources::{
    delete_agent_log_source, delete_agent_log_sources, list_agent_log_sources, put_agent_log_source,
};
use logs::{MAX_LOG_INGEST_BODY_BYTES, ingest_agent_logs, view_agent_logs};
use metrics_labels::{
    delete_agent_metrics_labels, put_agent_metrics_labels, view_agent_metrics_labels,
};
use overview::{RecentOnlineRegisteredAgent, get_agent_overview};
use pipeline::get_pipeline_topology;
use preflight::{run_agent_preflight, view_agent_preflight};
use queue::{admin_agent_command_queue, admin_command_queue};
use refresh::dispatch_agent_refresh;
use rollout_ops::{
    advance_rollout_plan, approve_rollout_plan, cancel_rollout_plan, create_rollout_plan,
    list_rollout_plans, retry_rollout_plan, view_rollout_plan,
};
use self_check::{gateway_launch_agent_self_check, get_agent_self_check, launch_agent_self_check};
use sensitivity_overrides::{update_sensitivity_override, view_sensitivity_overrides};
use version::gateway_version;
use watch_flow::{gateway_launch_agent_watch_flow, get_agent_watch_flow, launch_agent_watch_flow};

pub mod work_expiry;
pub use work_expiry::{
    ONE_SHOT_EXPIRY_TICK, expire_overdue_one_shot_works, spawn_one_shot_expiry_tick,
};

// NOTE(hand-added): 拒绝名单的周期 GC（§5.6）。与 `work_expiry` 同一模式（自身 tick，
// 不搭在任何请求路径上）。重新生成控制面代码时需回补本模块与 `main` 里那一行 spawn。
pub mod revocation_gc;
pub use revocation_gc::{REVOCATION_GC_TICK, spawn_revocation_gc_tick};

// NOTE(hand-added): 网关（容器）自述状态的周期自采（趋势用）。同上，需回补本模块与 `main` 的 spawn。
pub use self_state_history::{SELF_STATE_SAMPLE_TICK, spawn_self_state_sample_tick};

// NOTE(hand-added): 升级前的安装包历史行后台回填 compat 清单（见 admin_ops）。
pub use admin_ops::spawn_install_package_compat_backfill;

// NOTE(hand-added): 采集日志历史分卷的周期清理（空闲时也要清）。同上，需回补本模块与 `main`
// 的 spawn。
pub mod log_prune;
pub use log_prune::{AGENT_LOG_PRUNE_TICK, spawn_agent_log_prune_tick};

#[derive(Debug, Clone)]
pub struct ApiState {
    pub config: AdminConfig,
    pub store: Arc<dyn Store>,
    /// 本进程的启动时刻（Unix 秒）。
    ///
    /// 总览页用它划「维护窗口」：网关 / 数据面重启期间，agentd 的指标帧必然上送失败，
    /// 那是我们自己的重启而不是机器出问题，不能算到「需要关注」头上（见 `api::overview`）。
    pub boot_unix_seconds: i64,
    pub runtime: Arc<Mutex<AdminRuntimeState>>,
    pub rate_limits: Arc<Mutex<rate_limit::RateLimitState>>,
    /// 当前装载着的**知识库内容**（采集目录三件套 + 用途规则 + 发现策略）。
    ///
    /// 三个块放在**同一个 `Arc` 里整体换**，而不是三个各自可换的字段：切版时"模板已是新的、
    /// 规则还是旧的"这种半新半旧视图，会让"这条建议按哪版算的"又变得说不清。
    ///
    /// 为什么是 `RwLock<Arc<…>>` 而不是一个普通字段：管理面激活/回滚要在**不重启**的前提下
    /// 换掉它（设计 §8.1 选 B）。读多写极少，所以用读写锁；读路径必须先 `clone` 出 `Arc`
    /// 再放开锁（`RwLockReadGuard` 不能跨 `.await` 持有）。
    knowledge: Arc<RwLock<Arc<LoadedKnowledge>>>,
    /// agent 客户端证书的签发 CA。`None` = 未配置（不开 mTLS 签发，注册只发 bearer）。
    ///
    /// 启动时装载一次（配置错了 `AdminConfig::validate` 就已经拒绝启动）。它的根**只留服务端**
    /// 当 client 验证信任锚，**不下发**给 agent（见 `docs/design/agent-identity-mtls.md` §4.1）。
    pub agent_ca: Option<Arc<AgentCa>>,
    /// 页面提交、等 gwlinkd 环回拉取的**接入待办**（单例）。`None` = 无待办。
    ///
    /// **只挂进程内存、不落 DB**：待办是**一次性**的过路（gwlinkd 拉到即消费，并把它写进自己的
    /// `gwlinkd.toml` 作为持久记录），网关重启即丢 —— 丢了重提即可，无需持久化。
    pub link_request: Arc<Mutex<Option<link_request::LinkRequest>>>,
    /// **运行时态**（纯内存）：agent 心跳/画像/证书、网关自观测采样、gwlinkd 心跳。
    ///
    /// 这些数据每 30 秒改写一次且可重建，落库会让 SQLite 的单写者成为瓶颈（曾把正常心跳
    /// 撞成 500，见 `infra::runtime_plane` 的模块文档）。决定与身份仍在 `store`。
    pub runtime_plane: Arc<crate::infra::runtime_plane::RuntimePlane>,
    /// 环回面的「本机对端」判据（环回 ∪ 容器默认网关 ∪ `[server] self_face_allow`）。
    /// 启动时解析一次（见 [`crate::infra::LocalPeers`]）。
    pub local_peers: LocalPeers,
    /// `app` / `role` 的推断注册表。按文件 mtime 缓存 —— 补登记不必重启网关。
    pub metrics_registry: Arc<RegistrySource>,
    /// 关键服务链路的**只读快照**（订阅端每轮刷新；管理面读）。
    ///
    /// 写侧只有订阅端；管理面改实例级例外走 `grants.json`，由订阅端重载 ——
    /// 两把锁不交叉，避免“页面改了一半、状态机跑了一半”。
    pub key_services: Arc<std::sync::RwLock<crate::app::key_service::KeyServiceSnapshot>>,
    /// 维护授权码（网关本地签发/校验，复用 wist-auth 的 token 模型）。
    pub maintenance: Arc<crate::infra::MaintenanceGrants>,
}

/// 物化 `WorkSpec v3` 用的敏感度快照（知识库策略表 + 租户覆盖）。
pub(crate) struct SensitivitySnapshot {
    knowledge: Arc<LoadedKnowledge>,
    tenant_floor: std::collections::BTreeMap<String, String>,
}

impl SensitivitySnapshot {
    pub(crate) fn resolver(&self) -> crate::app::sensitivity::SensitivityResolver<'_> {
        crate::app::sensitivity::SensitivityResolver {
            content: self.knowledge.content.as_deref(),
            policy: self.knowledge.sensitivity_policy.as_deref(),
            tenant_floor: Some(&self.tenant_floor),
        }
    }

    pub(crate) fn resolver_for<'a>(
        &'a self,
        content: &'a crate::app::content::ContentSet,
    ) -> crate::app::sensitivity::SensitivityResolver<'a> {
        crate::app::sensitivity::SensitivityResolver {
            content: Some(content),
            policy: self.knowledge.sensitivity_policy.as_deref(),
            tenant_floor: Some(&self.tenant_floor),
        }
    }
}

impl ApiState {
    /// 敏感度物化快照（D9/P6）：同一时刻的知识库策略表 + 租户收紧下限。
    pub(crate) async fn sensitivity_snapshot(
        &self,
    ) -> Result<SensitivitySnapshot, crate::infra::StoreError> {
        let knowledge = self.knowledge();
        let tenant_floor = self
            .store
            .list_sensitivity_tenant_overrides()
            .await?
            .into_iter()
            .map(|row| (row.content_kind, row.min_tier))
            .collect();
        Ok(SensitivitySnapshot {
            knowledge,
            tenant_floor,
        })
    }

    /// 当前装载着的知识库内容（采集目录 / 用途规则 / 发现策略三块的整体快照）。
    ///
    /// 返回 `Arc` 快照而不是 guard：读写锁的 guard 不是 `Send`，持着它跨 `.await`
    /// 会让 handler 编不过；而且拿到快照后即使中途有人激活了新版，本次请求看到的
    /// 仍是**一致的一份**（不会一半新一半旧）。
    pub fn knowledge(&self) -> Arc<LoadedKnowledge> {
        // 写侧只在“激活/回滚”这一条管理动作上持锁，且持锁期间不做 I/O（先验后切），
        // 所以中毒（写侧 panic）按“取回最后一版”处理，比把整个控制面带崩合理。
        Arc::clone(&self.knowledge.read().unwrap_or_else(|err| err.into_inner()))
    }

    /// 整体换掉知识库内容（管理面激活/回滚时调用）。
    ///
    /// 换的是 `Arc`，读侧下一次取到的就是新的一份。**调用方必须“先验后切”**：
    /// 新版内容已经装载成功才允许换（设计 §8.6），否则等于把网关推到半可用。
    pub fn replace_knowledge(&self, knowledge: Arc<LoadedKnowledge>) {
        let mut guard = self
            .knowledge
            .write()
            .unwrap_or_else(|err| err.into_inner());
        *guard = knowledge;
    }

    /// 环回面准入：对端是不是**本机**。
    ///
    /// 这几个面（`self-state` / `link-request` / `linkd-status` / `agent-package` /
    /// `knowledge-package` / `approver-package` / `weak-password-dictionary`）**无鉴权**，
    /// 只面向宿主侧常驻 gwlinkd，靠**网络来源**把关。判据不是单纯的 `is_loopback()` —— 容器里宿主的
    /// 连接看起来来自 docker 网络网关，详见 [`crate::infra::LocalPeers`]。取不到 peer（fail-closed）
    /// 也拒。
    pub fn is_local_host_peer(&self, client: Option<std::net::SocketAddr>) -> bool {
        client
            .map(|addr| self.local_peers.is_local(addr.ip()))
            .unwrap_or(false)
    }
}

/// 会话运行态（最近上线过的 agent 等），进程内一份。
///
/// 知识库三个块（采集目录 / 用途规则 / 发现策略）的装载不在这里：
/// 它们已收到 [`crate::app::knowledge`] —— 那里还要管"按优先级解析来源（生效包 / 启动期
/// `source_dir` / 配置文件）"与"运行时整体换版"两件本模块管不了的事。
#[derive(Debug, Default)]
pub struct AdminRuntimeState {
    pub recent_online_agents: Vec<RecentOnlineRegisteredAgent>,
    /// 累计接收的数据面事实条数（自进程启动）—— 数据面吞吐的一个信号。
    pub ingest_accepted_total: u64,
    /// 累计被拒的事实条数（自进程启动）。
    pub ingest_rejected_total: u64,
    /// 最近一次接收事实的时刻（未接收过为 `None`）。
    pub last_ingest_at: Option<wist_control::types::DateTime>,
}

pub fn router(config: AdminConfig, store: Arc<dyn Store>) -> Router {
    router_with_state(build_state(config, store))
}

/// 装配共享状态（**过渡期**入口：知识库从配置文件装载）。
///
/// 保留它是因为它被大量测试当夹具用（测试确实是通过 `[content]` 等文件路径喂内容的）。
/// 生产路径走 [`build_state_with_knowledge`]。
pub fn build_state(config: AdminConfig, store: Arc<dyn Store>) -> ApiState {
    let knowledge = LoadedKnowledge::from_config(&config);
    build_state_with_knowledge(config, store, knowledge)
}

/// 装配共享状态，知识库内容由调用方给定（启动期：`LoadedKnowledge::resolve`）。
///
/// 两个监听（对外 HTTPS / 数据面内部 HTTP）**共用同一份**：知识库三个块、会话运行态与
/// 限流器都只能有一份，否则两条路径的行为会不一致。
pub fn build_state_with_knowledge(
    config: AdminConfig,
    store: Arc<dyn Store>,
    knowledge: LoadedKnowledge,
) -> ApiState {
    // 运行时态从 store 取：它必须与“读写运行态的那一份”是同一份（`Store::runtime_plane`）。
    let plane = store.runtime_plane().unwrap_or_default();
    build_state_with_knowledge_and_plane(config, store, knowledge, plane)
}

/// 同 [`build_state_with_knowledge`]，但由调用方给定**运行时态**。
///
/// 生产只有一个 `ApiState`，用不着这个入口；它存在是为了测试：测试里每条请求都新建一次
/// `ApiState`，不共享运行态的话，“上报写进 A、读却看 B”会让所有状态类断言假红。
pub fn build_state_with_knowledge_and_plane(
    config: AdminConfig,
    store: Arc<dyn Store>,
    knowledge: LoadedKnowledge,
    plane: Arc<crate::infra::runtime_plane::RuntimePlane>,
) -> ApiState {
    let agent_ca = load_agent_ca(&config);
    let local_peers = LocalPeers::resolve(&config);
    let maintenance = Arc::new(crate::infra::MaintenanceGrants::for_config(&config));
    ApiState {
        config,
        store,
        boot_unix_seconds: chrono::Utc::now().timestamp(),
        runtime: Arc::new(Mutex::new(AdminRuntimeState::default())),
        rate_limits: Arc::new(Mutex::new(rate_limit::RateLimitState::default())),
        knowledge: Arc::new(RwLock::new(Arc::new(knowledge))),
        agent_ca,
        link_request: Arc::new(Mutex::new(None)),
        runtime_plane: plane,
        local_peers,
        metrics_registry: Arc::new(RegistrySource::default()),
        key_services: Arc::new(std::sync::RwLock::new(
            crate::app::key_service::KeyServiceSnapshot::default(),
        )),
        maintenance,
    }
}

/// 装载 agent 客户端证书的签发 CA（未配置 = 不开 mTLS 签发）。
///
/// `AdminConfig::validate` 已经解析过一次（配置错就起不来）；走到这里再失败只可能是启动后
/// 文件被改坏 —— 记一条警告并当作「未配置」，注册回落成只发 bearer，而不是把网关整个拒了。
fn load_agent_ca(config: &AdminConfig) -> Option<Arc<AgentCa>> {
    let (cert_file, key_file) = config.agent_ca_files()?;
    match AgentCa::load(cert_file, key_file) {
        Ok(ca) => Some(Arc::new(ca)),
        Err(err) => {
            log::warn!(
                "warning: agent CA is configured but unusable; mTLS issuance disabled: {err}"
            );
            None
        }
    }
}

/// 数据面订阅端的**内部**路由：只含内部接入端点，不挂任何管理面/agent 面路由。
///
/// 为什么要单独一个 router：它要挂到**明文**监听上（见 `main.rs` 与 `infra::config` 的 `[ingest]` 段）。
/// 对外那张监听是 HTTPS（自签证书），而 warp-parse 的 sink 连接器没有 TLS 参数，接不上。
pub fn ingest_router(state: ApiState) -> Router {
    Router::new()
        .route(
            "/api/v1/ingest/agent-facts",
            post(ingest_agent_facts).layer(DefaultBodyLimit::max(MAX_INGEST_BODY_BYTES)),
        )
        // NOTE(hand-added): 采集日志的落盘（同一张内部监听，见 api/logs.rs）。
        .route(
            "/api/v1/ingest/agent-logs",
            post(ingest_agent_logs).layer(DefaultBodyLimit::max(MAX_LOG_INGEST_BODY_BYTES)),
        )
        .with_state(state)
}

pub fn router_with_state(state: ApiState) -> Router {
    let router: Router<ApiState> = Router::new()
        // NOTE(hand-added): 网关版本（公开、无鉴权）—— 页面左下角常驻显示，未登录也要答。见 api/version.rs。
        .route("/api/v1/version", get(gateway_version))
        .route("/api/v1/agent/install-code", get(get_agent_install_code))
        // NOTE(hand-added): 批量安装码（短时、窗口内可多机）—— 与上一条同一套命令，见 api/install.rs。
        .route(
            "/api/v1/agent/install-code/batch",
            post(get_agent_batch_install_code),
        )
        // NOTE(hand-added): 作废当前仍可用的批量码（泄露时立即切断；只动 `batch-` 码）。
        .route(
            "/api/v1/agent/install-code/batch/revoke",
            post(revoke_batch_install_code),
        )
        // NOTE(hand-added): 网关自述面（环回；CR-003）。见上方 `mod self_state` 说明。
        .route(
            "/api/v1/gateway/self-state",
            get(self_state::query_self_state),
        )
        // NOTE(hand-added): 网关环回「Agent 明细」面。见上方 `mod gateway_agents` 说明。
        .route(
            "/api/v1/gateway/agents",
            get(gateway_agents::query_gateway_agents),
        )
        // NOTE(hand-added): 中心下发调查（环回；gwlinkd → 网关）。与 admin 端点共用内核，
        // 差别是 `command_id` 由中心铸、不取代在飞命令（G4 闸）。
        .route(
            "/api/v1/gateway/agents/{agent_id}/investigations",
            post(gateway_launch_agent_investigation),
        )
        // NOTE(hand-added): 中心下发三条迁出通道（环回；gwlinkd → 网关）。与 admin 端点共用内核，
        // 差别是 `command_id` 由中心铸、审计来源为 `center`。
        .route(
            &format!("/api/v1/gateway/agents/{{agent_id}}/{SELF_CHECK_SEGMENT}"),
            post(gateway_launch_agent_self_check),
        )
        .route(
            &format!("/api/v1/gateway/agents/{{agent_id}}/{WATCH_FLOW_SEGMENT}"),
            post(gateway_launch_agent_watch_flow),
        )
        .route(
            &format!("/api/v1/gateway/agents/{{agent_id}}/{FACT_EXTRACT_SEGMENT}"),
            post(gateway_launch_agent_fact_extraction),
        )
        // NOTE(hand-added): 接入请求通道（环回；CR-003）。见上方 `mod link_request` 说明。
        .route(
            "/api/v1/gateway/link-request",
            get(link_request::query_gateway_link_request),
        )
        .route(
            "/api/v1/gateway/link-result",
            post(link_request::report_gateway_link_result),
        )
        // NOTE(hand-added): gwlinkd 状态心跳（环回；CR-003）。见 api/linkd_status.rs 说明。
        .route(
            "/api/v1/gateway/linkd-status",
            post(linkd_status::report_gateway_linkd_status),
        )
        // NOTE(hand-added): 中心下发 agentd 包（环回写入；发布 ②）。见 api/agent_package.rs 说明。
        .route(
            "/api/v1/gateway/agent-package",
            post(agent_package::receive_agent_package),
        )
        // NOTE(hand-added): 中心下发知识库包（环回写入）。见 api/knowledge_package.rs 说明。
        .route(
            "/api/v1/gateway/knowledge-package",
            post(knowledge_package::receive_knowledge_package),
        )
        // NOTE(hand-added): 中心下发安全基线包（环回写入）。见 api/baseline_package.rs 说明。
        .route(
            "/api/v1/gateway/baseline-package",
            post(baseline_package::receive_baseline_package),
        )
        // NOTE(hand-added): 中心同步安全基线验签公钥（环回写入）。
        .route(
            "/api/v1/gateway/baseline-trust-anchor",
            post(baseline_package::receive_baseline_trust_anchor),
        )
        // NOTE(hand-added): 中心下发弱口令字典（独立字典库 `wist-weak-passwords`，环回写入）。
        // 见 api/weak_password_dictionary.rs 说明。
        .route(
            "/api/v1/gateway/weak-password-dictionary",
            post(weak_password_dictionary::receive_weak_password_dictionary),
        )
        // NOTE(hand-added): 中心下发审批终端包（环回写入）。见 api/approver_package.rs 说明。
        .route(
            "/api/v1/gateway/approver-package",
            post(approver_package::receive_approver_package),
        )
        // NOTE(hand-added): Atlas 快照环回接收（gwlinkd 投递；raw bytes）。见 api/atlas_snapshots.rs。
        .route(
            "/api/v1/gateway/atlas-snapshot",
            post(atlas_snapshots::receive_atlas_snapshot)
                .layer(atlas_snapshots::snapshot_body_limit()),
        )
        // 第三方只读开放面：获取 Atlas 快照（Bearer `[open_data].api_token`）。
        .route(
            "/api/v1/open/atlas/snapshots/{kind}",
            get(atlas_snapshots::get_open_atlas_snapshot),
        )
        .route(
            "/api/v1/agent/install/{platform}/install.sh",
            get(get_agent_install_script),
        )
        .route(
            "/api/v1/agent/install/{platform}/install.ps1",
            get(get_agent_windows_install_script),
        )
        .route(
            "/api/v1/agent/initial-config",
            get(get_agent_initial_config_with_token),
        )
        .route(
            "/api/v1/agent/packages/current",
            get(download_agent_package),
        )
        // NOTE(hand-added): 按内容寻址 id 取某个录入过的安装包（升级路径）。
        // 与 `packages/current` 共存：matchit 静态段优先，`current` 仍走上面那条。
        // 鉴权与 current 一致（bootstrap token 或 agent 凭据）。
        .route(
            "/api/v1/agent/packages/{package_id}",
            get(download_agent_package_by_id),
        )
        // agent 面（edge seam B：gateway ↔ agentd）路由集中在 `api/agent_api/`：按 API 版本分表，
        // 由 `agent_api::mount` 统一挂上（版本并存约定见 api-seam-inventory.md §7）。
        // 云资产采集（harvest）的工作授权：worker 面走 mTLS（TLS 监听），管理面走 admin token。
        // 见 api/harvest_work.rs 与 docs/design/harvest-work-grant.md。
        .route("/api/v1/harvest/enroll", post(harvest_work::enroll))
        .route(
            "/api/v1/harvest/credentials:renew",
            post(harvest_work::renew),
        )
        .route("/api/v1/harvest/work:poll", post(harvest_work::poll_work))
        .route("/api/v1/harvest/work:ack", post(harvest_work::ack_work))
        .route(
            "/api/v1/harvest/work:result",
            post(harvest_work::report_result),
        )
        .route(
            "/api/v1/harvest/schedule:report",
            post(harvest_work::report_schedule),
        )
        .route(
            "/api/v1/admin/harvest/enroll-ticket",
            post(harvest_work::create_ticket),
        )
        .route(
            "/api/v1/admin/harvest/workers",
            get(harvest_work::list_workers),
        )
        .route(
            "/api/v1/admin/harvest/workers/{worker_id}/revoke",
            post(harvest_work::revoke_worker),
        )
        .route(
            "/api/v1/admin/harvest/standing",
            put(harvest_work::put_standing),
        )
        .route(
            "/api/v1/admin/harvest/standing/{work_id}/{action}",
            post(harvest_work::set_standing_status),
        )
        .route("/api/v1/admin/harvest/works", get(harvest_work::list_works))
        .route(
            "/api/v1/admin/harvest/one-shot",
            post(harvest_work::dispatch_one_shot),
        )
        .route(
            "/api/v1/admin/harvest/one-shot/{work_id}/cancel",
            post(harvest_work::cancel_one_shot),
        )
        .route("/api/v1/admin/agents/overview", get(get_agent_overview))
        .route(
            "/api/v1/admin/agents/host-metrics",
            get(get_all_agents_host_metrics),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/runtime-status",
            get(get_agent_runtime_status),
        )
        // NOTE(hand-added): 删除**离线** Agent（jumo 模型 WistGatewayManagementInterface
        // 的 AdminDeleteAgent）。在线机器会被 409 拒（判据与列表/运行态同一处）。
        .route("/api/v1/admin/agents/{agent_id}", delete(delete_agent))
        // NOTE(hand-added): Agent 用途视图（事实/推断/判定并列）。已在 jumo 模型
        // WistGatewayManagementInterface.AdminViewAgentPurpose 声明。
        .route(
            "/api/v1/admin/agents/{agent_id}/purpose",
            get(view_agent_purpose),
        )
        // NOTE(hand-added): 用途判定的写入（人工判定）与机队覆盖度。已在 jumo 模型
        // WistGatewayManagementInterface（AdminClassifyAgent / AdminViewPurposeCoverage）声明。
        .route(
            "/api/v1/admin/agents/{agent_id}/classification",
            post(classify_agent),
        )
        .route(
            "/api/v1/admin/agents/purpose-coverage",
            get(view_purpose_coverage),
        )
        // NOTE(hand-added): 工作授权／撤回／暂停／继续 + 查看（jumo 模型
        // WistGatewayManagementInterface 的 AdminGrantWork / AdminRevokeWork /
        // AdminPauseWork / AdminResumeWork）。查看了模型里没有，是为了“看得到才能控制”。
        // NOTE(hand-added): 手动「重采 + 重报」命令。POST 写一条待执行命令，agent 在
        // 下一个状态上报回执里认领（≤3s）；GET 供页面轮询“认领了没有”。
        .route(
            "/api/v1/admin/agents/{agent_id}/fact-refresh",
            get(view_agent_fact_refresh).post(request_agent_fact_refresh),
        )
        // NOTE(hand-added): 手工刷新一组“知识/期望状态”（`what` 闭集见
        // `wist_api::status::refresh_what`）。只排命令、不等 ack；台账页已能看结果。
        // 与 metrics-labels 写入路径的关系：写入已自动排刷新，这里只是“再发一次”。
        .route(
            "/api/v1/admin/agents/{agent_id}/refresh",
            post(dispatch_agent_refresh),
        )
        // 管理面：命令队列（只读）——「这台机器现在要执行什么 / 哪些是中心下发的」。
        // 队列本身在 `agent_commands` 里（下发时写入），这里只读不改。
        .route(
            "/api/v1/admin/agents/{agent_id}/commands",
            get(admin_agent_command_queue),
        )
        .route("/api/v1/admin/agent-commands", get(admin_command_queue))
        // NOTE(hand-added): 一次性调查。POST 下发（`kind = investigate`），GET 拿「最近一次
        // 下发 + 本机报告列表」；`/{command_id}` 读完整报告（数据面落盘，网关只读）。
        .route(
            "/api/v1/admin/agents/{agent_id}/investigations",
            get(list_agent_investigations).post(launch_agent_investigation),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/investigations/{command_id}",
            get(view_agent_investigation_report),
        )
        // NOTE(hand-added): 按 agent 的调查授权（G1 的第二层）：PUT 设集合、DELETE 清空（默认全关）。
        // 只影响下发，不影响已落盘报告的读取。
        .route(
            "/api/v1/admin/agents/{agent_id}/investigations/grant",
            put(set_agent_investigation_grant).delete(reset_agent_investigation_grant),
        )
        // NOTE(hand-added): 事实抽取通道（`kind = extract_fact`）：下发 / 查最近一次。
        // 产出 `ProcessExtendedFact` 走数据面 DSNAP，不进调查报告与证据服务。
        .route(
            &format!("/api/v1/admin/agents/{{agent_id}}/{FACT_EXTRACT_SEGMENT}"),
            get(get_agent_fact_extraction).post(launch_agent_fact_extraction),
        )
        // NOTE(hand-added): 自检通道（`kind = diagnose`）：agent 自身配置/身份/服务/连通。
        // 报告 schema `wist.selfcheck.agent/v1`，证据 kind `agent_diagnose_report`。
        .route(
            &format!("/api/v1/admin/agents/{{agent_id}}/{SELF_CHECK_SEGMENT}"),
            get(get_agent_self_check).post(launch_agent_self_check),
        )
        // NOTE(hand-added): 限时观测通道（`kind = watch_flow`）：临时 WatchFlow 会话。
        // 结束摘要 schema `wist.watchflow.report/v1`，证据 kind `watch_flow_report`。
        .route(
            &format!("/api/v1/admin/agents/{{agent_id}}/{WATCH_FLOW_SEGMENT}"),
            get(get_agent_watch_flow).post(launch_agent_watch_flow),
        )
        // NOTE(hand-added): 下发一条 ActionPlan（`kind = action_plan`）。只投递不审批；
        // 本地终审在 agentd（结构 / 过期 / 目标 / 能力 / 审批）——见 api/action_plans.rs。
        .route(
            "/api/v1/admin/agents/{agent_id}/plans",
            post(action_plans::dispatch_agent_plan),
        )
        // NOTE(hand-added): 发起页用的目标画像（platform / arch 来自事实摘要）。
        .route(
            "/api/v1/admin/agents/{agent_id}/plan-target",
            get(action_plans::get_plan_target),
        )
        // NOTE(hand-added): 执行计划的审批 → 签发（B 线）。投票人来自 token 指纹，
        // 签发后默认直接下发。见 api/action_approvals.rs。
        .route(
            "/api/v1/admin/agents/{agent_id}/approvals",
            post(action_approvals::create_approval),
        )
        .route(
            "/api/v1/admin/approvals",
            get(action_approvals::list_approvals),
        )
        .route(
            "/api/v1/admin/approvals/{approval_id}",
            get(action_approvals::get_approval),
        )
        .route(
            "/api/v1/admin/approvals/{approval_id}/votes",
            post(action_approvals::vote_approval),
        )
        .route(
            "/api/v1/admin/approvals/{approval_id}/issue",
            post(action_approvals::issue_approval),
        )
        // 重投一份**已签发**的计划（签名不变，只重新入队）：
        // 签发成功但 agentd 拒收/离线/执行失败时，`issue` 会返回
        // `approval_already_issued`，以前只能重开单 + 重签一次。
        .route(
            "/api/v1/admin/approvals/{approval_id}/redispatch",
            post(action_approvals::redispatch_approval),
        )
        // NOTE(hand-added): 外部签发：给审批机（`wist-approve`）取待签包。
        .route(
            "/api/v1/admin/approvals/{approval_id}/signing-payload",
            get(action_approvals::signing_payload),
        )
        // NOTE(hand-added): 审批公钥登记（外部签发）。`key_id` 与 agentd 锚、attestation 同名。
        .route(
            "/api/v1/admin/approver-keys",
            get(approver_keys::list_approver_keys).post(approver_keys::register_approver_key),
        )
        .route(
            "/api/v1/admin/approver-keys/{key_id}",
            delete(approver_keys::revoke_approver_key),
        )
        // NOTE(hand-added): `wist-approve` 分发面（公开：二进制与脚本不含任何凭据）。
        .route(
            "/api/v1/approver/packages/{platform}",
            get(approver_install::download_approver_package),
        )
        .route(
            "/api/v1/approver/install/{platform}/install.sh",
            get(approver_install::get_approver_install_script),
        )
        .route(
            "/api/v1/approver/install/{platform}/digests",
            get(approver_install::get_approver_digests),
        )
        // NOTE(hand-added): 管理面——审批终端安装包来源（录入 / 查看 / 撤销）。
        // 与 agent 安装包同一条链：录入来源→网关拉取并缓存→分发只读缓存，
        // 因此 install.sh 内嵌的摘要与真正发出去的字节同源。
        .route(
            "/api/v1/admin/approver/install-package",
            get(approver_package::view_approver_install_package)
                .post(approver_package::set_approver_install_package),
        )
        .route(
            "/api/v1/admin/approver/install-package/{platform}",
            delete(approver_package::delete_approver_install_package),
        )
        // NOTE(hand-added): 响应授权单（时间窗授权）：签发 / 查 / 撤销。
        // 一台机器同时只有一张生效单；重新 PUT = 覆盖并换新的 grant_id。
        .route(
            "/api/v1/admin/agents/{agent_id}/response-grant",
            get(response_grants::get_response_grant)
                .put(response_grants::put_response_grant)
                .delete(response_grants::delete_response_grant),
        )
        // NOTE(hand-added): 执行结果读取（发起页的预览 / 执行结果都靠它）。
        .route(
            "/api/v1/admin/agents/{agent_id}/action-results/{action_id}",
            get(action_results::get_action_result),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/action-results",
            get(action_results::list_action_results),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/work",
            get(view_agent_work).post(grant_work),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/work/{work_id}/revoke",
            post(revoke_work),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/work/{work_id}/pause",
            post(pause_work),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/work/{work_id}/resume",
            post(resume_work),
        )
        // NOTE(hand-added): 采集预检（见 api/preflight.rs）。回答「为什么这个面授权不了」：
        //   * GET  读结论（不需要任何人登录）；
        //   * POST 让**机器自己**再探一次（入队一条带路径白名单的命令，agentd 在下一个
        //     状态上报里认领 → 回传 `/api/v1/agent/collection-preflight`）。
        // 求值复用授权同一条链，因此不会出现「预检说可以、授权却拒绝」。
        .route(
            "/api/v1/admin/agents/{agent_id}/collection-preflight",
            get(view_agent_preflight).post(run_agent_preflight),
        )
        // NOTE(hand-added): 日志源候选（见 api/log_sources.rs）。**仅 API、不做界面**：
        //   * GET    列出全部候选（含覆盖，覆盖在前）；
        //   * PUT    写一条人工覆盖（`dir` 必须在 allowed_source_roots 内，否则 400）；
        //   * DELETE 删一条（回落到解析值）或删该服务全部。
        .route(
            "/api/v1/admin/agents/{agent_id}/log-sources",
            get(list_agent_log_sources),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/log-sources/{service}",
            put(put_agent_log_source).delete(delete_agent_log_sources),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/log-sources/{service}/{source_ref}",
            delete(delete_agent_log_source),
        )
        // NOTE(hand-added): 自定义采集目录（见 api/custom_log_sources.rs）。
        //   * GET    列出配置 + `allowed_source_roots` + 该面工作状态；
        //   * PUT    写一条（幂等）；目录必须在 roots 内、能力不齐时 409；
        //   * DELETE 删一条（最后一条删完把该面工作转为 revoked）。
        .route(
            "/api/v1/admin/agents/{agent_id}/custom-log-sources",
            get(list_custom_log_sources).post(post_custom_log_source),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/custom-log-sources/{source_id}",
            put(put_custom_log_source).delete(delete_custom_log_source),
        )
        // NOTE(hand-added): 通用文件指标来源（M0 最小下发入口，见 api/file_metric_sources.rs）。
        .route(
            "/api/v1/admin/agents/{agent_id}/file-metric-sources",
            get(list_file_metric_sources),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/file-metric-sources/{source_id}",
            put(put_file_metric_source).delete(delete_file_metric_source),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/host-metrics",
            get(get_agent_host_metrics),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/flow-interface",
            get(view_agent_flow_interface)
                .put(put_agent_flow_interface)
                .delete(delete_agent_flow_interface),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/metrics-labels",
            get(view_agent_metrics_labels)
                .put(put_agent_metrics_labels)
                .delete(delete_agent_metrics_labels),
        )
        // NOTE(hand-added): 关键服务（实例 / 候选 / 实例级授权）管理面。见 api/key_services.rs 与设计
        // `wist-design/doc/design/edge/key-service-collection.md` §9.2。
        // 预授权策略（`/key-collection-policies`）0.64 删除：默认不采，授权只落到实例。
        .route(
            "/api/v1/admin/key-services",
            get(key_services::list_key_services),
        )
        .route(
            "/api/v1/admin/key-services/candidates",
            get(key_services::list_key_service_candidates),
        )
        // 实例级人工授权（允许 / 禁止 / 恢复默认）。见 api/key_services.rs 与设计稿 §6.5.2。
        .route(
            "/api/v1/admin/key-services/grants",
            post(key_services::set_key_service_grants),
        )
        // NOTE(hand-added): 采集审批。授权不再直接写 grants.json，而是编一份
        // `db.provision.apply` 计划走审批；签发成功入队后才置 granted。
        .route(
            "/api/v1/admin/key-services/collection-requests",
            post(key_services::create_collection_request),
        )
        // NOTE(hand-added): 数据采集吞吐视图（见 api/pipeline.rs 顶部说明）
        .route(
            "/api/v1/admin/pipeline/topology",
            get(get_pipeline_topology),
        )
        // NOTE(hand-added): 数据面（wparse）配置与规则的只读浏览（页面「配置与规则」tab）。
        // 走白名单 + 符号链接逃逸检查，全部只读 —— 见 api/data_plane.rs 顶部说明。
        .route("/api/v1/admin/data-plane/files", get(list_data_plane_files))
        .route("/api/v1/admin/data-plane/file", get(read_data_plane_file))
        // NOTE(hand-added): 数据面**输出文件**的 tail（页面「采集日志」）。
        // 输出目录不在配置树白名单里：这是“看 wparse 写出了什么”，不是“看它吃了什么配置”。
        .route(
            "/api/v1/admin/data-plane/output/files",
            get(list_data_plane_outputs),
        )
        .route(
            "/api/v1/admin/data-plane/output/tail",
            get(tail_data_plane_output),
        )
        // NOTE(hand-added): 采集内容目录的只读视图（模板组成 + 面就绪度）。见
        // api/content_ops.rs 顶部说明。
        .route("/api/v1/admin/content", get(view_content))
        // NOTE(hand-added): 采集面视图（D4）：主机采集视图 + 面总览。见 api/faces.rs。
        .route("/api/v1/admin/faces/overview", get(view_faces_overview))
        .route("/api/v1/admin/hosts/{host_id}/faces", get(view_host_faces))
        // NOTE(hand-added): 采集运行时设置（D6）。见 api/collection_settings.rs。
        .route(
            "/api/v1/admin/collection/settings",
            get(view_collection_settings).put(update_collection_settings),
        )
        // NOTE(hand-added): 暴露面网络暴露等级（管理面单例设置）。见 api/exposure_settings.rs。
        .route(
            "/api/v1/admin/exposure/settings",
            get(view_exposure_settings)
                .put(update_exposure_settings)
                .delete(clear_exposure_settings),
        )
        // NOTE(hand-added): 办公灯塔运行态开关（管理面单例设置）。见 api/light_settings.rs。
        .route(
            "/api/v1/admin/light/settings",
            get(view_light_settings).put(update_light_settings),
        )
        // NOTE(hand-added): 租户运行时敏感度策略下限（D9，只收紧）。
        .route(
            "/api/v1/admin/collection/sensitivity-overrides",
            get(view_sensitivity_overrides),
        )
        .route(
            "/api/v1/admin/collection/sensitivity-overrides/{content_kind}",
            put(update_sensitivity_override),
        )
        // NOTE(hand-added): 知识库内容包的管理面（设计 §7）。与安装包那套的差别是
        // **录入 ≠ 生效**：`POST …/packages` 只落盘登记，切指针要另外调 `…/{id}/activate`。
        // 重新生成控制面代码时这几条路由与 `api/knowledge_ops.rs` 都要保住。
        .route("/api/v1/admin/knowledge", get(view_knowledge))
        .route(
            "/api/v1/admin/knowledge/packages",
            get(list_knowledge_packages).post(record_knowledge_package),
        )
        .route(
            "/api/v1/admin/knowledge/packages/{package_id}",
            get(view_knowledge_package),
        )
        // 切生效指针（激活 / 回滚）。为什么是**独立动作**而不是录入的副作用：见设计 I2。
        .route(
            "/api/v1/admin/knowledge/packages/{package_id}/activate",
            post(activate_knowledge_package),
        )
        // 谁还锁在旧版目录（换版不追改在跑的工作，所以要看得见）。
        .route("/api/v1/admin/knowledge/locks", get(view_knowledge_locks))
        // 目录版本对齐（dry-run 先看报告；等价/收缩自动应用，扩张需 allow_expand）。
        .route(
            "/api/v1/admin/knowledge/locks:reconcile",
            post(reconcile_knowledge_locks),
        )
        // NOTE(hand-added): 端点安全基线包的管理面（B2）。与知识库同一姿态：录入 ≠ 生效。
        // 重新生成控制面代码时这几条路由与 `api/baseline_ops.rs` 都要保住。
        .route("/api/v1/admin/baselines", get(view_baselines))
        .route(
            "/api/v1/admin/baselines/status",
            get(view_baseline_statuses),
        )
        .route(
            "/api/v1/admin/baselines/trust-anchor",
            get(view_baseline_trust_anchor).post(record_baseline_trust_anchor),
        )
        .route(
            "/api/v1/admin/baselines/packages",
            get(list_baseline_packages).post(record_baseline_package),
        )
        .route(
            "/api/v1/admin/baselines/packages/{package_id}",
            get(view_baseline_package),
        )
        .route(
            "/api/v1/admin/baselines/packages/{package_id}/activate",
            post(activate_baseline_package),
        )
        // NOTE(hand-added): 采集日志的查看（读本地落盘文件）。见 api/logs.rs 顶部说明。
        .route("/api/v1/admin/logs", get(view_agent_logs))
        // NOTE(hand-added): wist-agentd 安装包地址的读取/设置。已在 jumo 模型
        // WistGatewayManagementInterface（AdminViewAgentInstallPackageAddress /
        // AdminSetAgentInstallPackageAddress）中声明。
        .route(
            "/api/v1/admin/agent/install-package",
            get(view_agent_install_package).post(set_agent_install_package),
        )
        // NOTE(hand-added): 安装包录入历史列表（管理面）。与安装包地址成对：
        // 地址记当前生效来源，这条记历史录入过的包（每条带内容寻址 id）。
        .route(
            "/api/v1/admin/agent/install-packages",
            get(list_agent_install_packages),
        )
        // 管理面：解析 GitHub Release（拉 tag + 多平台制品地址，供安装包页一键填充）
        .route(
            "/api/v1/admin/github-release/resolve",
            post(admin_resolve_github_release),
        )
        // 管理面：解析腾讯 COS 路径（按 bucket/组件/版本 展开三平台制品；与上面同形）。
        .route("/api/v1/admin/cos/resolve", post(admin_resolve_cos_path))
        // 管理面：解析 wist-hub 组件/版本（下载地址 / sha256 / 平台，供录入页一键填充）
        .route("/api/v1/admin/hub/resolve", post(admin_resolve_hub))
        // NOTE(hand-added): Agent 数据面上送地址的读取/设置。它是 `uplink:poll` 现算上送
        // 授权时的目标来源；未设置时授权只能是待命（没有目标，Agent 不采集日志也不上送数据面）。
        .route(
            "/api/v1/admin/agent/uplink",
            get(view_agent_uplink).post(set_agent_uplink),
        )
        // NOTE(hand-added): 原文快照（DSNAP）上送的控制面设置。周期必须能**按机器不同**
        // （资产变化快的主机更密），所以是「全局 + 单机覆盖」两层；Agent 通过
        // `agent/discovery-snapshot:poll` 拉取，没有设置时回落本机 `[discovery]`。
        .route(
            "/api/v1/admin/discovery/snapshot",
            get(view_discovery_snapshot)
                .post(set_discovery_snapshot_global)
                .delete(clear_discovery_snapshot_global),
        )
        .route(
            "/api/v1/admin/agents/{agent_id}/discovery/snapshot",
            post(set_agent_discovery_snapshot).delete(clear_agent_discovery_snapshot),
        )
        // NOTE(hand-added): 网关对外地址的读取/设置。它是控制平台对 agent 宣告的地址：
        // 新签发 Agent 初始配置里的 [control_plane] endpoint，以及安装命令 / install.sh /
        // 安装包的分发基址都由它派生；未设置时回落配置文件里的 server.public_base_url。
        // 重新生成控制面代码时这条路由与上面两条设置路由都要保住。
        .route(
            "/api/v1/admin/agent/advertise-url",
            get(view_agent_advertise_url).post(set_agent_advertise_url),
        )
        // NOTE(hand-added): 批量安装码策略（有效期 + 台数上限）。管理面可改，
        // 只影响之后签发的批量码，见 api/admin_ops.rs。
        .route(
            "/api/v1/admin/agent/install-policy",
            get(view_agent_install_policy).post(set_agent_install_policy),
        )
        // NOTE(hand-added): 页面发起接入（网关侧命令源，供 host gwlinkd 环回拉取）。见
        // api/link_request.rs 与设计 edge/gateway-onboard-request.md。
        .route(
            "/api/v1/admin/gateway/link-request",
            get(link_request::admin_view_gateway_link_request)
                .post(link_request::admin_set_gateway_link_request),
        )
        // NOTE(hand-added): 维护授权码（客户签发给中心，临时访问 gateway-api）。
        .route(
            "/api/v1/admin/maintenance-grants",
            get(maintenance_grants::list_maintenance_grants)
                .post(maintenance_grants::issue_maintenance_grant),
        )
        .route(
            "/api/v1/admin/maintenance-grants/{grant_id}/revoke",
            post(maintenance_grants::revoke_maintenance_grant),
        )
        // NOTE(hand-added): gwlinkd 状态读侧（页面）。见 api/linkd_status.rs。
        .route(
            "/api/v1/admin/gateway/linkd-status",
            get(linkd_status::admin_view_gateway_linkd_status),
        )
        // NOTE(hand-added): gwlinkd 心跳轨迹（页面「最近 1 小时稳不稳」）。见 api/linkd_status.rs。
        .route(
            "/api/v1/admin/gateway/linkd-status/history",
            get(linkd_status::admin_view_gateway_linkd_history),
        )
        // NOTE(hand-added): 网关**自身**状态读侧（页面）—— 环回自述面只服务本机 gwlinkd，
        // 浏览器够不到；这是同一份计算的 admin 读口。见 api/self_state.rs。
        .route(
            "/api/v1/admin/gateway/self-state",
            get(self_state::admin_view_gateway_self_state),
        )
        // NOTE(hand-added): 网关自身状态的**轨迹**（页面「网关（容器）」tab 趋势）。
        // 见 api/self_state_history.rs。
        .route(
            "/api/v1/admin/gateway/self-state/history",
            get(self_state_history::admin_view_gateway_self_state_history),
        )
        // NOTE(hand-added): 办公灯塔（`wist-light-ctrl`）只读探测记录的代理读口。
        // 见 api/light_probes.rs。
        .route(
            "/api/v1/admin/light/probe-records",
            get(light_probes::admin_list_light_probe_records),
        )
        // NOTE(hand-added): Agent 管理面列表与凭据吊销。已在 jumo 模型
        // WistGatewayManagementInterface（AdminListAgents / AdminRevokeAgentCredential）中声明，
        // 重新生成控制面代码时需保证这两条路由不丢失。
        // NOTE(hand-added): 发现方向策略表视图（管理面）。
        .route(
            "/api/v1/admin/discovery-policies",
            get(view_discovery_policies),
        )
        .route("/api/v1/admin/agents", get(list_agents))
        .route(
            "/api/v1/admin/agents/{agent_id}/credentials:revoke",
            post(revoke_agent_credential),
        )
        // NOTE(hand-added): 拒绝名单（吊销状态表，设计文档 agent-identity-mtls.md §5.6）。
        // 与 `credentials:revoke` 不同：那个吊销一份凭据（可换凭据 / 证书自续绕开），
        // 这个拒的是 agent_id 本身 —— 续签、重签同 id 仍被拒。
        // 静态段（`agent-revocations`）与本段不冲突：前缀不同（`agents/` vs `agent-revocations`）。
        .route(
            "/api/v1/admin/agents/{agent_id}/revocation",
            post(revoke_agent).delete(lift_agent_revocation),
        )
        .route(
            "/api/v1/admin/agent-revocations",
            get(list_agent_revocations),
        )
        // NOTE(hand-added): 灰度发布计划（模型 Control.Rollout）：创建/列表/批准/推进/查看。
        // 已在模型 WistGatewayManagementInterface 声明；重新生成控制面代码时需回补这些路由。
        .route(
            "/api/v1/admin/rollout-plans",
            get(list_rollout_plans).post(create_rollout_plan),
        )
        .route(
            "/api/v1/admin/rollout-plans/approve",
            post(approve_rollout_plan),
        )
        .route(
            "/api/v1/admin/rollout-plans/advance",
            post(advance_rollout_plan),
        )
        .route(
            "/api/v1/admin/rollout-plans/retry",
            post(retry_rollout_plan),
        )
        .route(
            "/api/v1/admin/rollout-plans/cancel",
            post(cancel_rollout_plan),
        )
        .route(
            "/api/v1/admin/rollout-plans/{plan_id}",
            get(view_rollout_plan),
        );
    let gate_state = state.clone();
    agent_api::mount(router)
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            gate_state,
            admin_auth::maintenance_role_gate,
        ))
        .layer(axum::middleware::from_fn(admin_auth::actor_scope))
}

#[cfg(test)]
mod tests;
