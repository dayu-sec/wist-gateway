//! 控制面持久化契约。
//!
//! 这里只定义 [`Store`] trait 与领域记录类型；具体后端在
//! [`crate::infra::sqlite_store`]（SQLite，默认）等模块实现。
//!
//! 设计要点：
//! * trait 是 `async` 的，因为 SQL 后端是异步的。用 `#[async_trait]` 而不是原生
//!   `async fn in trait`：原生形式在 trait object 下不可 dyn（E0038），而
//!   `Arc<dyn Store>` 正是上层（`ApiState`）持有存储的方式。
//! * 记录类型沿用早期单文件存储的名字（`StoredEnrollmentToken` /
//!   `StoredAgentRegistration`），但 `StoredAgentRegistration` 现在是
//!   `agents ⋈ 当前 instance ⋈ 当前 credential` 的读投影，DB 里是三张表。
//! * 注册 token 的「预留 → 落库 / 回滚」协议保持原样（`reserved_at` + TTL），
//!   只是从「整体重写 JSON」换成单事务，因此并发下不再依赖文件锁。

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use wist_api::status::AgentWorkStateChange;
use wist_contracts::capability_report::LogsCapabilities;
// `pub use`：SQLite 后端用 `use super::store::*` 取领域类型（与 `StoreError` 同理）。
pub use wist_contracts::work::{OneShotWork, StandingWork};
pub use wist_error::{StoreError, StoreReason};

pub type StoreResult<T> = Result<T, StoreError>;

// ─────────────────────────────────────────────────────────────────────────────
// 记录类型
// ─────────────────────────────────────────────────────────────────────────────

/// 注册 token 状态。序列化为小写 snake_case。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredEnrollmentTokenStatus {
    Active,
    Reserved,
    Used,
    Expired,
    Revoked,
}

impl StoredEnrollmentTokenStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Reserved => "reserved",
            Self::Used => "used",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    /// 未知取值按「已吊销」处理（fail closed）：这些值由本服务写入，
    /// 出现未知值意味着数据被外部改动或版本不匹配，不应据此放行注册。
    pub fn parse(value: &str) -> Self {
        match value {
            "active" => Self::Active,
            "reserved" => Self::Reserved,
            "used" => Self::Used,
            "expired" => Self::Expired,
            "revoked" => Self::Revoked,
            _ => Self::Revoked,
        }
    }
}

/// 注册 token 的服务端记录（对应模型 `AgentEnrollmentToken`）。
///
/// 只存 hash；`token_id` 用于审计与吊销，`allowed_node_selector` / `issued_by`
/// 记录签发来源与宿主机约束。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEnrollmentToken {
    #[serde(default)]
    pub token_id: String,
    pub token_hash: String,
    pub tenant_id: String,
    pub environment_id: String,
    #[serde(default)]
    pub issued_by: String,
    #[serde(default)]
    pub allowed_node_selector: Option<String>,
    pub max_uses: u32,
    pub used_count: u32,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub reserved_at: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    pub status: StoredEnrollmentTokenStatus,
}

/// Agent 凭据状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StoredCredentialStatus {
    #[default]
    Active,
    Expired,
    Revoked,
}

impl StoredCredentialStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "active" => Self::Active,
            "expired" => Self::Expired,
            "revoked" => Self::Revoked,
            _ => Self::Revoked,
        }
    }
}

/// Agent 的读投影：身份 + 当前实例 + 当前凭据 + 最近一次上报。
///
/// 字段与早期单文件存储保持一致，因此上层 handler 无需改动读路径。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredAgentRegistration {
    pub agent_id: String,
    pub instance_id: String,
    pub tenant_id: String,
    pub environment_id: String,
    pub node_id: String,
    pub hostname: String,
    pub machine_id: String,
    /// 机器级「最近一次已知网卡地址」（形如 `en0 192.168.1.5/24`，来自状态上报的机器画像）；
    /// 空表 = 还没报过 / 确实没有地址。
    pub ip_addresses: Vec<String>,
    pub version: String,
    pub credential_id: String,
    pub credential_token_hash: String,
    pub credential_issued_at: String,
    pub credential_expires_at: String,
    pub credential_status: StoredCredentialStatus,
    pub registered_at: String,
    pub last_seen_at: String,
    /// 当前实例的开始时刻（历史起点）。
    ///
    /// 注册时 `agent_instances` 行就把 `last_seen_at` 初始化成 `started_at`，只有真正的心跳
    /// （状态上报）才会推进 `last_seen_at`。因此 `last_seen_at == started_at` 是“注册过但
    /// 一次状态都没报过”的判据 —— 管理面用它把 `last_seen_at` 显示成空串。
    pub started_at: String,
    pub last_memory_bytes: Option<u64>,
    /// 最近一次上报的 CPU 占用，**单核口径**（100% = 占满一个核；多线程进程可 >100）。
    ///
    /// 只统计 agent 进程**自己**的 CPU 时间，不代表整机负载。整机占比由
    /// `cpu_percent / cpu_cores` 派生（管理面读投影）。
    pub last_cpu_percent: Option<f64>,
    /// 最近一次上报的**逻辑核数**（agent 所在机器）；`None` = 老版本 agentd 没报。
    ///
    /// `None` 与 `Some(0)` 不同：前者是「不知道核数」，后者是「报了非法值」，两者都不能
    /// 拿来做整机占比的除数（`cpu_percent_of_machine` 由此返回 `None`）。
    pub last_cpu_cores: Option<u32>,
    pub last_admin_latency_ms: Option<u64>,
    /// 本机**实际生效**的发现方向策略版本；`None` = 还没拿到策略表（在用内建默认周期）。
    pub last_discovery_policy_version: Option<i64>,
    /// 最近一次状态上报携带的工作状态变化（paused/resumed），非告警/失败。
    pub work_state_changes: Option<Vec<AgentWorkStateChange>>,
    /// 最近一次上报的**本机工作内容视图**（agentd 的 `state/work.json` 子集）。
    /// `None` = 这台 agent 还没报过（旧版本 agentd 不发这个字段）。
    pub local_work: Option<wist_contracts::local_work::AgentLocalWork>,
    /// 最近一次上报的**实际生效**采集输出状态（它与网关的 `agent_uplink` 下发值是一对：
    /// 一个说「要它怎样」，一个说「它实际成了怎样」）。
    /// `None` = 这台 agent 还没报过（旧版本 agentd 不发这个字段）。
    pub uplink_state: Option<wist_contracts::agent_uplink::AgentUplinkState>,
    /// 最近一次上报的**日志能力清单**（D7）。`None` = 还没报过 / 旧版本 agentd 不发。
    ///
    /// 派活时用它判「这台机器真能不能采」（见 `work_rules::derive_spec`）：
    /// `None` 不等于「什么都不会采」，而是「**不知道**」—— 那时不做能力裁剪，
    /// 退回契约判据（与 D7 之前的行为一致）。
    pub logs_capabilities: Option<wist_contracts::capability_report::LogsCapabilities>,
    /// 最近一次上报的**调查能力**（能跑哪些调查面、是否 root）。
    ///
    /// `None` = 旧版本 agentd 没报 —— 与 `logs_capabilities` 不同，这里的「不知道」要按
    /// **不可用**处理：调查是一次性只读操作，发一条注定被回 `unsupported` 的命令没有价值。
    pub investigation_capabilities:
        Option<wist_contracts::capability_report::InvestigationCapabilities>,
    /// 最近一次上报的**事实抽取能力**（迁出通道：`extract_fact` → `fact_kind=process`）。
    ///
    /// `None` = 旧版本 agentd 没报 / 重启后还没新上报（运行态在内存，与其它能力同口径）。
    pub fact_extraction_capabilities:
        Option<wist_contracts::capability_report::FactExtractionCapabilities>,
    /// 最近一次上报的**自检能力**（迁出通道：`diagnose` → `command_kind=diagnose`）。
    pub self_check_capabilities: Option<wist_contracts::capability_report::SelfCheckCapabilities>,
    /// 最近一次上报的**限时观测能力**（迁出通道：`flow-watch` → `command_kind=watch_flow`）。
    pub watch_flow_capabilities: Option<wist_contracts::capability_report::WatchFlowCapabilities>,
    /// 最近一次上报的**执行能力**（能跑哪些 opcode、支持哪些执行 profile）。
    ///
    /// 与 `investigation_capabilities` 同口径：`None` = 还没报过（E2 之前的 agentd），
    /// **入队前**按「不可用」处理 —— 发一份注定被回 `capability_missing` 的计划没有价值。
    pub exec_capabilities: Option<wist_contracts::capability_report::ExecCapabilities>,
}

/// Agent 的**机器身份**读投影：只含「这是哪台机器」需要的列，不读 `local_work` / `uplink_state`
/// 等重字段。指标端点这类只要身份、不要完整注册的读路径用它，避免把整个注册行拉进来。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredAgentIdentity {
    pub agent_id: String,
    pub node_id: String,
    pub hostname: String,
    /// 机器级「最近一次已知网卡地址」（形如 `en0 192.168.1.5/24`）；空表 = 还没报过。
    pub ip_addresses: Vec<String>,
}

/// 历史实例记录（一个 Agent 可有多个）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredAgentInstance {
    pub instance_id: String,
    pub agent_id: String,
    pub boot_id: String,
    pub version: String,
    pub started_at: String,
    pub last_seen_at: String,
    pub memory_bytes: Option<u64>,
    pub cpu_percent: Option<f64>,
    pub admin_latency_ms: Option<u64>,
}

/// 单例设置行 id：安装包地址只有一个生效值（与模型的 `address_id` 对应）。
pub const DEFAULT_INSTALL_PACKAGE_SETTING_ID: &str = "default";

/// 单例设置行 id：数据面上送地址只有一个生效值。
pub const DEFAULT_AGENT_UPLINK_SETTING_ID: &str = "default";

/// 单例设置行 id：网关对外地址只有一个生效值。
pub const DEFAULT_AGENT_ADVERTISE_URL_SETTING_ID: &str = "default";

/// 单例设置行 id：批量安装码策略只有一个生效值。
pub const DEFAULT_AGENT_INSTALL_POLICY_SETTING_ID: &str = "default";

/// 知识库生效指针的单例 id（`knowledge_active.setting_id`）。
pub const DEFAULT_KNOWLEDGE_SETTING_ID: &str = "default";

/// 基线生效指针的单例 id（`baseline_active.setting_id`）。
pub const DEFAULT_BASELINE_SETTING_ID: &str = "default";

/// 基线验签公钥的单例 id（`baseline_trust_anchor.anchor_id`）。
pub const DEFAULT_BASELINE_TRUST_ANCHOR_ID: &str = "default";

/// 单例设置行 id：gwlinkd 状态（心跳）只有一个生效值。
pub const DEFAULT_GATEWAY_LINKD_STATUS_SETTING_ID: &str = "default";

/// 数据面 TCP 入口的约定默认端口（与 wparse `topology/sources/tcp_1` 一致）。
pub const DEFAULT_AGENT_UPLINK_PORT: u16 = 9000;

/// Agent 数据面上送地址设置（网关据此渲染 Agent 初始配置里的 tcp 上送段）。
///
/// `enabled` 是本设置上的**部署级启用开关**（`0022_agent_uplink_enabled.sql`）：它说的是
/// 「这套网关现在收不收数据面数据」，与「这台机器有没有活」是**并集**关系
/// （见 `agent_ops::build_agent_uplink_grant`）。默认 `false` = 只按派工启用，即升级前的行为。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredAgentUplinkAddress {
    pub setting_id: String,
    pub host: String,
    pub port: u16,
    /// 部署级启用开关（见类型文档）。派生值恒为 `false` —— 派生只说明「能连到哪」，
    /// 不说明「该不该连」。
    #[serde(default)]
    pub enabled: bool,
    pub updated_by: String,
    pub updated_at: String,
}

/// 原文发现快照（DSNAP）上送的设置行 / Agent 自报的生效值（`0032_agent_discovery_snapshot.sql`）。
///
/// 同一张表三种 `scope`：`global`（本网关默认）、`agent`（单机覆盖）、`applied`（Agent 自报）。
/// 优先级：`agent` > `global` > Agent 本机 `[discovery]` 配置（网关没有设置时不下发）。
pub const DISCOVERY_SNAPSHOT_SCOPE_GLOBAL: &str = "global";
pub const DISCOVERY_SNAPSHOT_SCOPE_AGENT: &str = "agent";
pub const DISCOVERY_SNAPSHOT_SCOPE_APPLIED: &str = "applied";

/// 上送周期下限（秒）。与 agentd 侧的 `DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECS` 同值：
/// 一块全量快照（百 KB 级）不能因手滑配置打到秒级。两边都夹，是因为任一侧都可能被单独改。
pub const DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECONDS: u64 = 60;

/// 云资产采集（harvest）的 worker 登记。
///
/// 身份是**客户端证书**（mTLS，与 agentd 同一套 CA 与接入流程）；这张表只存登记与
/// 状态，链已经在 TLS 层验过。设计见 `docs/design/harvest-work-grant.md` §3。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HarvestWorker {
    /// `harvest:<source_code>`
    pub worker_id: String,
    pub source_code: String,
    pub instance_id: String,
    /// `pending` | `active` | `revoked`
    pub status: String,
    pub enrolled_at: String,
    pub last_seen_at: Option<String>,
    pub revoked_at: Option<String>,
    pub revoked_by: String,
    // ── 客户端上报的常驻调度状态（`/api/v1/harvest/schedule:report`） ──
    // 旧客户端 / 旧库没有这些字段时为 None；`last_auto_run_*` 是一次自动轮次
    // （定时 / 重试，不含手动）的结果摘要，`next_auto_run_at` 含抖动。
    #[serde(default)]
    pub last_auto_run_started_at: Option<String>,
    #[serde(default)]
    pub last_auto_run_finished_at: Option<String>,
    #[serde(default)]
    pub last_auto_run_status: Option<String>,
    #[serde(default)]
    pub last_auto_run_detail: Option<String>,
    #[serde(default)]
    pub next_auto_run_at: Option<String>,
    #[serde(default)]
    pub schedule_reported_at: Option<String>,
}

/// 一张签出去的客户端证书（吊销与审计用）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HarvestCertificateRecord {
    pub credential_id: String,
    pub worker_id: String,
    /// 小写 hex 序列号（吊销依据）。
    pub cert_serial: String,
    /// 证书 DER 的 SHA-256（小写 hex）。
    pub cert_sha256: String,
    pub issued_at: String,
    pub not_after: String,
    pub revoked_at: Option<String>,
}

/// 常驻工作：一个 worker 一条（`family = inventory`）。
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredHarvestStanding {
    pub work_id: String,
    pub worker_id: String,
    pub family: String,
    /// 结构化 spec（落库是 JSON，读出后是强类型）。
    pub spec: wist_api::harvest_work::HarvestSpec,
    pub catalog_version: i64,
    /// 期望版本：每次改动 +1。
    pub plan_version: i64,
    pub effective_from: String,
    /// `active` | `paused`
    pub status: String,
    pub updated_by: String,
    pub updated_at: String,
}

impl StoredHarvestStanding {
    pub fn is_active(&self) -> bool {
        self.status == wist_api::harvest_work::STATUS_ACTIVE
    }
}

/// harvest 的确认回执（一份工作一条，回答「期望的版本真到了吗」）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredHarvestAck {
    pub work_id: String,
    pub worker_id: String,
    /// `standing` | `one_shot`
    pub work_kind: String,
    pub plan_version: i64,
    pub acknowledged_at: String,
}

/// 一次性工作的落库形状：契约 [`OneShotHarvestWork`] + **归属 worker**。
///
/// 为什么不在契约里加 `worker_id`：快照本身是按 worker 取的，客户端不需要这个字段；
/// 而表与页面需要。跟 agent 侧 `StoredOneShotWork` 同一个处理：网关侧的信息不进契约。
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredHarvestOneShot {
    pub worker_id: String,
    pub work: wist_api::harvest_work::OneShotHarvestWork,
}

/// 一次 poll 的快照：standing / one_shot 与 sequence **同一读快照**。
///
/// 为什么不能分两次读：`plan_version` 变了但 `sequence` 还是旧值时，采集器会按
/// 「seq 未变→短路」跳过新 spec，且永远不再重试（静默漂移）。
#[derive(Debug, Clone, Default)]
pub struct HarvestGrantSnapshot {
    pub standing: Option<StoredHarvestStanding>,
    /// 只带**未了结**的一次性工作（终态的不再下发）。
    pub one_shot: Vec<StoredHarvestOneShot>,
    pub sequence: i64,
}

/// 一次性工作的**执行结果**（覆盖式；终态不被后到的结果覆盖）。
///
/// 与 [`StoredHarvestAck`] 分开：确认回答「我收到了」，结果回答「我做得怎么样了」。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHarvestResult {
    pub work_id: String,
    pub worker_id: String,
    /// `running` | `succeeded` | `failed`。
    pub status: String,
    /// 人看的说明（失败原因原样带上）。
    pub detail: String,
    pub reported_at: String,
}

/// 结果上报的处理结果：网关据此回 `accepted` / `stale` / `unknown`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarvestResultOutcome {
    /// 已落库（同时把一次性工作推进到对应状态）。
    Recorded,
    /// 工作已是终态：结果**不覆盖**（默认调用方回 `stale`）。
    Stale,
    /// 这个 worker 名下没有这件活（默认回 `unknown`）。
    Unknown,
}

/// 一次性接入券（只存 sha256 摘要；明文只在创建响应里出现一次）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredHarvestTicket {
    pub ticket_hash: String,
    pub worker_id: String,
    pub source_code: String,
    pub created_at: String,
    pub expires_at: String,
    pub consumed_at: Option<String>,
    pub created_by: String,
}

/// 原文快照上送的设置 / 生效值。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredDiscoverySnapshotSetting {
    /// `global` / `agent` / `applied`。
    pub scope: String,
    /// `global` 行为空串；`agent` / `applied` 行为 agent_id。
    pub agent_id: String,
    pub enabled: bool,
    pub interval_seconds: u64,
    /// `applied` 行专用：`control_plane` / `local_config`。设置行为空串。
    pub source: String,
    pub updated_by: String,
    pub updated_at: String,
}

/// 网关侧「gwlinkd 状态」：host 侧 gwlinkd **周期心跳**推来、网关 Web 读展示。
///
/// gwlinkd 纯出站（无入站面），页面拉不到它，所以状态只能由它推。载荷**无密钥**（admin 可原样回显）。
/// 设计 `wist-design/doc/design/edge/gateway-linkd-status.md`。可选字段用空串（不用 NULL）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredGatewayLinkdStatus {
    pub setting_id: String,
    pub gateway_id: String,
    pub instance_id: String,
    /// gwlinkd 版本。
    pub version: String,
    /// 宿主依赖工具 `gops` 的版本（空串 = 未安装 / 探测失败）。
    pub gops_version: String,
    /// 宿主依赖工具 `gx` 的版本（空串 = 未安装 / 探测失败）。
    pub gx_version: String,
    /// 当前接入的中心（未接入时空串）。
    pub center_endpoint: String,
    /// `WaitingLinkRequest` / `Linking` / `Linked` / `Degraded`。
    pub state: String,
    /// 客户端证书到期（RFC3339；空串 = 无）。
    pub credential_expires_at: String,
    /// 最近一次成功向中心 status 上报的时刻（RFC3339；空串 = 未成功过）。
    pub last_center_report_at: String,
    /// 最近失败摘要（空串 = 无）。
    pub last_error: String,
    /// gwlinkd 打的心跳时刻（RFC3339，原样存，供对齐排障）。
    pub reported_at: String,
    /// 网关收到本心跳的时刻（RFC3339，**网关时钟**）——失联判定用它，不受时钟偏移影响。
    pub received_at: String,
}

/// gwlinkd 心跳轨迹的**一行**（最近窗口内，供页面画「掉线没有、心跳断没断」）。
///
/// 与 [`StoredGatewayLinkdStatus`] 的分工：那条是**当前态**（最近一拍），本行是**历史**（每拍一行）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StoredGatewayLinkdHeartbeat {
    /// 网关收到该心跳的时刻（unix 秒，**网关时钟**，与失联判定同源）。
    pub at_seconds: i64,
    /// 那一刻 gwlinkd 自报的状态（空串 = 未报）。
    pub state: String,
}

/// 网关（容器）自述状态轨迹的一行（周期自采；供页面「网关（容器）」tab 画趋势）。
///
/// 各量都是**那一刻的快照**；量不出的列是 `None`（趋势里显断线，不假装 0）。
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct StoredGatewaySelfStateSample {
    /// 采样时刻（unix 秒，**网关时钟**）。
    pub at_seconds: i64,
    /// 网关进程 CPU 占比（单核口径）。
    pub cpu_percent: Option<f64>,
    /// 网关进程常驻内存（字节，RSS）。
    pub memory_bytes: Option<u64>,
    /// 主机 1 分钟负载。
    pub load_1m: Option<f64>,
    /// 已登记 Agent 中在线的台数。
    pub online_agents: i64,
    /// 主盘使用率（0..100）。
    pub disk_usage_percent: Option<f64>,
}

/// agent 上报的**客户端证书状态**（最近一次）。
///
/// 为什么要存：证书与到期时间只有本机知道（服务端在握手期就验完了，而过期证书进不来），
/// 而「哪些机器快到期 / 已过期需重装」要在页面上提前看到。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAgentCertificateStatus {
    pub agent_id: String,
    pub not_after: String,
    pub remaining_seconds: i64,
    /// `valid` / `renew_due` / `expired`（agent 本地判定，网关不重算）。
    pub state: String,
    /// agent 本机**最近一次续签判定**（§5.5）；`None` = 老版本 agentd 没报过（落库时保留上一次）。
    pub last_renewal: Option<wist_api::status::AgentCredentialRenewal>,
    pub reported_at: String,
}

/// 拒绝名单（吊销状态表）里的一条，按 `agent_id` 分行。
///
/// 对应模型 `Agent.Certificate.AgentCertificateDenylistEntry`（字段与模型一致）。
/// 见 `docs/design/agent-identity-mtls.md` §5.6：这是「立即生效且跳续签持续」的拒绝点。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAgentRevocation {
    /// 代理主键（`denylist-<agent_id>`）；语义键是 `agent_id`，一台 agent 一条。
    pub entry_id: String,
    pub agent_id: String,
    /// 吊销原因（人工填写，可空串）。
    pub reason_code: String,
    /// 谁吊销的（管理面录入，可空串）。
    pub denied_by: String,
    /// 加入名单的时刻（RFC3339）。
    pub denied_at: String,
    /// GC 水位（RFC3339）：条目保留到被吊销证书的自然过期时间为止。
    pub retain_until: String,
}

/// 网关对外地址设置（管理面设置；未设置时回落到 `server.public_base_url`）。
///
/// 它是「控制平台对 agent 宣告的地址」的唯一来源：渲染 Agent 初始配置的
/// `[control_plane] endpoint`，也是安装命令 / install.sh / 安装包分发 URL 的基址。
/// 之所以要能从管理面改：`server.public_base_url` 是启动期配置，而对外入口
/// （域名、端口、反代）常由部署侧决定并会随后调整，拿内部地址当 agent 的默认
/// 控制面地址会让装出来的 agent 连不上。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredAgentAdvertiseUrl {
    pub setting_id: String,
    /// 对外基址，形如 `https://gateway.example.com`（无尾斜杠）。
    pub url: String,
    pub updated_by: String,
    pub updated_at: String,
}

/// 批量安装码策略（管理面设置；单例行）。
///
/// 两个**独立**旋钮：`batch_ttl_seconds` 是时间窗口，`batch_max_uses` 是泄露时的
/// 爆炸半径。未设置过时生效值回落到部署配置（`[agent] batch_bootstrap_*`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredAgentInstallPolicy {
    pub setting_id: String,
    pub batch_ttl_seconds: i64,
    pub batch_max_uses: u32,
    pub updated_by: String,
    pub updated_at: String,
}

/// 采集运行时设置（D6 单例行）：`auto_baseline_enabled` 的管理面覆盖。
///
/// 没有行 = 回落到启动配置 `[collection] auto_baseline_enabled`。
pub const DEFAULT_COLLECTION_SETTINGS_ID: &str = "default";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredCollectionSettings {
    pub setting_id: String,
    pub auto_baseline_enabled: bool,
    pub updated_by: String,
    pub updated_at: String,
}

/// 暴露面网络暴露等级设置（单例行；管理面录入，不落部署配置）。
///
/// 没有行 = 未配置（报告 `threat_level = unknown`）。
pub const DEFAULT_EXPOSURE_SETTINGS_ID: &str = "default";

/// 办公灯塔运行态开关的单例 id。
pub const DEFAULT_LIGHT_SETTINGS_ID: &str = "default";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredLightSettings {
    pub setting_id: String,
    /// 是否启用本网关集成的办公灯塔；缺省（无行）= 开启。
    pub enabled: bool,
    pub updated_by: String,
    pub updated_at: String,
}

impl Default for StoredLightSettings {
    fn default() -> Self {
        Self {
            setting_id: DEFAULT_LIGHT_SETTINGS_ID.to_string(),
            enabled: true,
            updated_by: String::new(),
            updated_at: String::new(),
        }
    }
}

/// 网络暴露等级的最大合法值（对应 `classified`）。
pub const MAX_EXPOSURE_NETWORK_LEVEL: u8 = 4;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredExposureSettings {
    pub setting_id: String,
    /// 0 互联网暴露 / 1 办公网暴露 / 2 开发网 / 3 生产网 / 4 机密网。
    pub network_level: u8,
    pub updated_by: String,
    pub updated_at: String,
}

/// 租户运行时敏感度策略下限（D9 单表，按内容形态；只收紧）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredSensitivityTenantOverride {
    pub content_kind: String,
    pub min_tier: String,
    pub updated_by: String,
    pub updated_at: String,
}

/// wist-agentd 安装包地址设置（对应模型 `AgentInstallPackageAddress`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredAgentInstallPackageAddress {
    pub address_id: String,
    pub package_url: String,
    /// 可选校验摘要，统一形如 `sha256:<64 hex>`。
    pub package_sha256: Option<String>,
    pub updated_by: String,
    pub updated_at: String,
}

/// 一条安装包**录入历史**（对应 `agent_install_package_history` 表，每个包一行）。
///
/// 与单例行 [`StoredAgentInstallPackageAddress`] 的区别：那张表只记「当前生效来源」，
/// 这张表按内容寻址（`package_id`）保留每个录入过的包自带的那份副本，供升级按条目取包。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredAgentInstallPackage {
    /// 内容寻址键：`pkg-<sha256 前 16 位>`；同一个包重复录入落在同一行（幂等）。
    pub package_id: String,
    /// 原始录入地址（`/abs/path` 或 `https://…`），只作留痕。
    pub source: String,
    /// 网关据自己缓存的字节算出的摘要，统一 `sha256:<64 hex>`。
    pub package_sha256: String,
    /// 包内目录名读到的版本；读不到为空串。
    pub version: String,
    /// 包内目录名读到的目标三元组；读不到为空串。
    pub arch: String,
    /// 网关自己存的那份副本路径。
    pub cached_path: String,
    /// 录入时从包内读到的兼容声明（`compat.json`）的 JSON 文本。
    ///
    /// - `None`：升级前的旧行没有记录 → 管理面列表退回读包并懒回填一次；
    /// - `Some("")`：已确认包里没有声明；
    /// - `Some(json)`：声明本身。
    ///
    /// 落库是为了让「列出安装包历史」不用把每个包的归档重读一遍（现场 100+ 个
    /// ~15 MB 的包是 GB 级 I/O）；包按 sha256 内容寻址，字节不会变，清单可以长期复用。
    pub compat_manifest: Option<String>,
    pub created_by: String,
    pub created_at: String,
}

/// wist-approve（审批终端）安装包来源：一行一个平台。
///
/// 与 [`StoredAgentInstallPackageAddress`] 同一套语义（录入来源 → 网关拉取并缓存 → 分发只读缓存），
/// 但**没有历史表**：审批终端不需要按条目回滚，换版本 = 重新录入（按 platform 幂等覆盖）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredApproverInstallPackage {
    /// 目标三元组（与分发白名单同一组）。
    pub platform: String,
    /// 原始录入（`/abs/path` 或 `https://…`），只留痕。
    pub source: String,
    /// 网关据自己缓存的那份字节算出的摘要，统一 `sha256:<64 hex>`。
    pub package_sha256: String,
    /// 网关自己存的那份副本（分发端点读它）。
    pub cached_path: String,
    /// 从包名 / 包内目录名读到的版本；读不到为空串。
    pub version: String,
    pub updated_by: String,
    pub updated_at: String,
}

/// 知识库**内容包**：管理面录入的策展数据，内容寻址，一行一个包。
///
/// 设计见 `docs/design/knowledge-content-management.md` §6.1。与安装包历史表
/// ([`StoredAgentInstallPackage`]) 同构（`package_id` 幂等、`source` 只留痕、
/// 网关自己存副本），差别是 `cached_path` 指向**目录**而不是单个文件 ——
/// 网关解析的是解开的五份数据，不是归档。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredKnowledgePackage {
    /// 内容寻址键：`kbp-<sha256 前 16 位>`；同一个包重复录入落在同一行。
    pub package_id: String,
    /// 原始录入（`/abs/path` 或 `https://…`），只作留痕。
    pub source: String,
    /// 网关据自己缓存的那份字节算出的摘要，统一 `sha256:<64 hex>`。
    pub package_sha256: String,
    /// 制品版本（包内目录名 / `manifest.json` 的 `version`）。
    pub version: String,
    /// 五份数据各自声明的版本（读不到就留 `None`）。
    pub catalog_version: Option<i64>,
    pub template_version: Option<i64>,
    pub policy_version: Option<i64>,
    pub purpose_version: Option<i64>,
    /// 内容所依赖的解析器契约版本（设计 §10）。
    pub parser_abi: i64,
    /// 签发者公钥指纹；未签名时为空串。
    pub signed_by: String,
    /// 网关自己存的那份**目录**路径（每版一份，旧版留着）。
    pub cached_path: String,
    pub created_by: String,
    pub created_at: String,
}

/// 知识库**生效指针**（单例）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredKnowledgeActive {
    pub package_id: String,
    /// 单调递增的世代号：每次激活 +1。派生结果"算自哪一版"的表级锚（设计 §8.2）。
    pub generation: i64,
    pub activated_by: String,
    pub activated_at: String,
}

/// 切生效指针的参数。
#[derive(Debug, Clone)]
pub struct KnowledgeActivation<'a> {
    pub package_id: &'a str,
    /// `activate` | `rollback` | `repair`。
    pub reason: &'a str,
    pub requested_by: &'a str,
    pub created_at: &'a str,
}

/// 一条知识库**切换留痕**（`knowledge_activation_log`）。
///
/// 回滚也是切换，所以同一条流：`reason` 区分意图，`from_package` 为空表示首次激活。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredKnowledgeActivation {
    pub from_package: Option<String>,
    pub to_package: String,
    pub generation: i64,
    pub reason: String,
    pub requested_by: String,
    pub created_at: String,
}

/// 端点安全基线内容包（B2：设计与实施计划见 wist-agentd docs/design/endpoint-security-baseline-*）。
///
/// 与 [`StoredKnowledgePackage`] 同构，差别是 `manifest_json` 直接保存 baseline.json 全文，
/// 后续 agent poll 直接从它取条目 / artifact。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredBaselinePackage {
    /// 内容寻址键：`blp-<sha256 前 16 位>`；同一份包重复录入落同一行。
    pub package_id: String,
    /// 原始录入（`/abs/path` 或 `https://…`），只作留痕。
    pub source: String,
    /// 网关据自己缓存的那份字节算出的摘要，统一 `sha256:<64 hex>`。
    pub package_sha256: String,
    /// 包内 `baseline.json` 的 `package_version`（跟 wist-baseline `version.txt`）。
    pub package_version: String,
    /// `baseline.json` 完整 JSON 文本。
    pub manifest_json: String,
    /// 验签公钥指纹（baseline 强制验签）。
    pub signed_by: String,
    /// 网关自己存的那份**解包目录**路径。
    pub cached_path: String,
    pub created_by: String,
    pub created_at: String,
}

/// 基线**生效指针**（单例）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredBaselineActive {
    pub package_id: String,
    /// 单调递增的世代号：每次激活 +1。
    pub generation: i64,
    pub activated_by: String,
    pub activated_at: String,
}

/// 切基线生效指针的参数。
#[derive(Debug, Clone)]
pub struct BaselineActivation<'a> {
    pub package_id: &'a str,
    /// `activate` | `rollback`。
    pub reason: &'a str,
    pub requested_by: &'a str,
    pub created_at: &'a str,
}

/// 一条基线**切换留痕**（`baseline_activation_log`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredBaselineActivation {
    pub from_package: Option<String>,
    pub to_package: String,
    pub generation: i64,
    pub reason: String,
    pub requested_by: String,
    pub created_at: String,
}

/// 基线验签公钥（信任锚，单例）。
///
/// **不来自网关配置文件**：由管理面录入，或由中心经 gwlinkd 环回同步。
/// 导入基线包时强制验签；没有这一行 → 拒绝导入（`baseline_signing_key_missing`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredBaselineTrustAnchor {
    /// Ed25519 SPKI PEM（公开信息）。
    pub public_key: String,
    /// 裸公钥 sha256 前 16 位 hex。
    pub fingerprint: String,
    /// `admin` | `center`。
    pub source: String,
    /// 中心 origin（留痕）或人工备注。
    pub source_ref: String,
    pub added_by: String,
    pub added_at: String,
}

/// Agent 上报的基线最新状态（`agent_baseline_status`，每个 agent × baseline 一行）。
///
/// B2 只建表与存储接口；agent 面 `:report` 在 B3 接入。`steps_json` / `observed_json`
/// 保存上报的原始 JSON，不做二次解释（与 B3 契约同口径）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredBaselineStatus {
    pub agent_id: String,
    pub baseline_id: String,
    pub version: String,
    /// `applied` / `failed` / `skipped` / `unsupported` 等（B3 闭集）。
    pub state: String,
    pub reason: Option<String>,
    pub steps_json: String,
    pub observed_json: String,
    pub tool_version: Option<String>,
    pub applied_at: Option<String>,
    pub observed_at: Option<String>,
    pub backup_ref: Option<String>,
    pub updated_at: String,
}

/// 基线状态变化 / 漂移 / 失败历史（`agent_baseline_event`，只增不改）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredBaselineEvent {
    pub id: i64,
    pub agent_id: String,
    pub baseline_id: String,
    pub version: String,
    pub state: String,
    pub reason: Option<String>,
    pub steps_json: String,
    pub observed_json: String,
    pub observed_at: Option<String>,
    pub received_at: String,
}
/// 时序指标样本 DTO（历史在 VictoriaMetrics，库里只留最近值）。
///
/// 带 `#[jumo]` 注解是因为它作为 `RecentOnlineRegisteredAgent.metrics_history` 的
/// 元素类型出现在模型里（`Control.Agent.Status`）—— 不注它，模型侧就是一个「只在代码里存在」
/// 的黑盒子，字段对不上没人会发现。
#[derive(Debug, Clone, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Status")]
pub struct AgentStatusMetricSample {
    pub at: String,
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    /// 单核口径的进程 CPU 占比（100% = 占满一个核，可能 >100），只统计 agent 进程自身。
    #[serde(default)]
    pub cpu_percent: Option<f64>,
    /// 整机口径的 CPU 占比（0..100），由 `cpu_percent / cpu_cores` 派生；算不出时为 `None`。
    #[serde(default)]
    pub cpu_percent_of_machine: Option<f64>,
    /// agent 所在机器的逻辑核数；`None` = 该采样点没有核数（老版本 agentd 没报）。
    #[serde(default)]
    pub cpu_cores: Option<u32>,
    #[serde(default)]
    pub admin_latency_ms: Option<u64>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Agent 事实摘要与用途推断
// ─────────────────────────────────────────────────────────────────────────────

/// Agent 事实摘要（对应模型 `AgentFactSummary`）：覆盖式，一台一条。
///
/// 幂等键是 `content_digest`（不是 `revision`：后者每轮无条件 +1）。
/// **它是网关自己算的**（`wist_contracts::fact_summary`），不是照抄 agent 的声明 ——
/// 用 agent 声明判重的话，agent 侧算法一退化就会把所有上报当重复、静默停在旧内容上。
/// 去重前的**用户态**进程条数单独留一个 `process_count`，因为去重会毁掉基数。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredAgentFactSummary {
    pub agent_id: String,
    pub content_digest: String,
    pub revision: i64,
    pub observed_at: String,
    pub os: String,
    pub arch: String,
    pub process_count: i64,
    /// 去重后的进程可执行标识（两侧都是**绝对路径**，Linux 取自 `/proc/<pid>/exe`）。
    pub process_executables: Vec<String>,
    pub packages: Vec<String>,
    /// 稳定的服务端口，形如 `tcp:5432`（已滤掉内核临时端口区间 `>= 32768`）。
    pub listen_ports: Vec<String>,
    /// 网关下发、agent **实际探测过**的路径白名单（来自发现策略）。
    pub probed_paths: Vec<String>,
    /// 其中存在的路径（`probed_paths` 的子集）。
    pub present_paths: Vec<String>,
    /// 发现方向 `host` 的 `host.id`。**留痕/展示**：不进内容摘要、不参与判重。
    ///
    /// 与它下面两项一样，值会在内容不变的情况下变（改名、换网），所以 `duplicate`
    /// 路径也要一起刷 —— 见 [`AgentFactSummaryMarks`]。
    pub host_id: String,
    /// `host.name`。
    pub host_name: String,
    /// 网卡地址，每块网卡一条，形如 `en0 192.168.1.5/24`。
    pub network_addresses: Vec<String>,
    /// 服务管理器单元（已归一）。**推断输入**：进内容摘要。
    pub service_units: Vec<String>,
    /// 容器名（小写）。**推断输入**：进内容摘要。
    pub container_names: Vec<String>,
    pub received_at: String,
}

/// 采集预检的**本机路径实测**结果（一台一条，覆盖式）。
///
/// 与 [`StoredAgentFactSummary`] 分开存（见 `migrations/sqlite/0034_agent_path_probe.sql`）：
/// 这份只覆盖路径维度，而且有自己的观测时刻 —— 它可能比摘要新几分钟，
/// 预检的全部意义就是把这 [几分钟] 拿出来。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredAgentPathProbe {
    pub agent_id: String,
    /// agent 侧探完的时刻（RFC3339）。
    pub observed_at: String,
    /// 本次实际探过的绝对路径。
    pub probed_paths: Vec<String>,
    /// 其中存在的路径（`probed_paths` 的子集）。
    pub present_paths: Vec<String>,
    /// 探不了（权限 / IO）。**不在** `probed_paths` 里 —— 否则「不知道」会伪装成「确认没有」。
    pub unreadable_paths: Vec<UnreadablePath>,
    pub received_at: String,
}

/// 一次性调查的**按 agent 授权**（一台一条；**没有行 = 一个面都没开**，与采集面一致）。
///
/// 三层的分工见 `migrations/sqlite/0037_investigation_grant.sql`：
/// 网关配置是**上界**（环境策略，改了要重启），本表是**下界**（页面可改，即时生效），
/// agent 自报的能力是**存在性**（这台机器到底会不会）；有效集 = 三者取交。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredInvestigationGrant {
    pub agent_id: String,
    /// 这台机器开启的调查面。空数组 = **显式全关**（与“没有行”不同）。
    pub topics: Vec<String>,
    /// 最近一次修改的时刻（RFC3339，网关墙钟）。
    pub updated_at: String,
    /// 谁改的（`admin:<token 指纹>`）。
    pub updated_by: String,
}

/// 执行计划的**响应授权单**（时间窗授权）：一台一条，重新签发即覆盖。
///
/// 它是与 `action_approval` **并列**的授权来源：审批是「批了这一份」，授权单是
/// 「这段窗口里、这个风险上限以内都可以发」。两者都没有就不允许下发（见
/// `migrations/sqlite/0045_response_grant.sql`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredResponseGrant {
    pub agent_id: String,
    /// 每张授权单实例的号（`grn_<agent>_<micros>_<rand4>`），进 `approval_ref` 与签名。
    pub grant_id: String,
    /// 风险上限（wire 名 `R0`..`R3`）。
    pub max_risk: String,
    /// 可选 opcode 白名单；`None` = 不按 op 收窄。
    pub opcodes: Option<Vec<String>>,
    pub not_before: String,
    /// **必有**：不允许无限期授权。
    pub not_after: String,
    pub reason: Option<String>,
    pub granted_by: String,
    pub granted_at: String,
    /// 非空 = 已撤销（软删，保留审计）。
    pub revoked_at: Option<String>,
}

/// 执行结果（agentd 上报的 `ReportActionResult`）落库行。
///
/// **整份报文原样存**（`report_json`）：结果形状由 `wist-api` 契约演进，网关不镜像它的结构 ——
/// 镜像一份就会在加字段时静默丢数据。读端直接把这串 JSON 给前端。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredActionResult {
    pub agent_id: String,
    pub action_id: String,
    pub execution_id: String,
    pub plan_digest: String,
    /// `FinalStatus` 的 wire 值（`succeeded` / `failed` …）。
    pub final_status: String,
    /// 整份 `ReportActionResult` 的 JSON 原文。
    pub report_json: String,
    /// agentd 声称的上报时刻。
    pub reported_at: String,
    /// 网关收到的时刻（网关墙钟）。
    pub received_at: String,
}

/// 一条探不了的路径 + 原始错误（`permission denied` 之类）。
///
/// 原始错误必须带上来：预检要回答「该去改权限还是该换机器」，只有错误文本能区分。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadablePath {
    pub path: String,
    pub error: String,
}

/// 一台机器上「某个服务的日志目录在哪」的一条候选（一台多行）。
///
/// 为什么与 [`StoredAgentFactSummary`] / [`StoredAgentPathProbe`] 分表：节奏、失败面、
/// 写入方都不同（见 `migrations/sqlite/0035_agent_log_source.sql`）。摘要报文是全舰队
/// `deny_unknown_fields` 的线格式，加字段会让旧网关/旧 agent 整份拒收 —— 所以走独立端点。
///
/// 关键语义：
///   * **一行 = 一个实例的一条候选**，`(agent_id, service, source_ref, origin)` 唯一；
///     解析值与覆盖**并存**（同一实例两行），删覆盖即回落、不必重采；
///   * `source_ref` 优先 `port:<n>`（pid 重启就换，同一实例不该多出一条），无监听端口才退到
///     `pid:<n>`；
///   * `origin = override` 的行由人显式指定（**优先级最高**），但**同样受 roots 约束**：
///     写入时就校验，不从这一行反推「人可以越权」；
///   * 覆盖与解析值**并存**：删覆盖即回落，不必等下一次发现 tick。

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredLogSource {
    pub agent_id: String,
    /// v1 封闭词表：`postgresql` / `mysql` / `redis` / `mongodb`。
    pub service: String,
    /// 本机实例引用：`port:<n>` / `pid:<n>` / `override`。
    pub source_ref: String,
    /// 日志**目录**（绝对路径）。
    pub dir: String,
    /// `human` / `cmdline_datadir` / `env_datadir` / `open_fd` / `config_file` / `cwd` / `search_hit`。
    pub evidence: String,
    /// 原始依据片段（≤ 512 字符）。
    pub detail: String,
    /// 0..100；只在同一 `evidence` 档内排序，不参与判定。
    pub confidence: i64,
    /// `agent` | `override`
    pub origin: String,
    /// 观测时刻（agent 的墙钟；覆盖取网关写入时刻）。
    pub observed_at: String,
    /// 网关收到 / 改写的时刻。
    pub updated_at: String,
}

impl StoredLogSource {
    /// 是不是人工覆盖。覆盖永远排在最前面（§6.2）。
    pub fn is_override(&self) -> bool {
        self.origin == "override"
    }
}

/// 一台机器的一条**自定义采集目录**。
///
/// 与 [`StoredLogSource`] 的分工：那个回答「某个已知服务的日志目录在哪」（目录随解析变化）；
/// 这个是「额外要采哪个目录」—— 目录本身就是配置对象，没有 service 概念。
///
/// 派活时物化成一条 `FileGlob` 来源（`target = dir` + `suffixes`），挂在
/// `ApplicationLog` 面的 `/application-log` 单元下。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredCustomLogSource {
    pub agent_id: String,
    /// 人给的稳定标识，同一台机器内唯一（再写即覆盖）。
    pub source_id: String,
    /// 采集**目录**（绝对路径，落在 `allowed_source_roots` 内）。
    pub dir: String,
    /// 只采文件名命中这些后缀的文件（空 = 不按后缀筛）。
    pub suffixes: Vec<String>,
    /// 读法（`none` / `indented` / …）。
    pub multiline: String,
    /// 从匹配集里剔掉的绝对路径 glob。
    pub exclude_globs: Vec<String>,
    /// 噪音行子串。
    pub drop_if_contains: Vec<String>,
    /// 人给的备注。
    pub detail: String,
    /// 最后写入的操作者。
    pub updated_by: String,
    /// 网关写入时刻。
    pub updated_at: String,
}

impl StoredCustomLogSource {
    /// 与这台已上报能力的 agent 的**原始**差距（含 `drop_if_contains:*`）。
    ///
    /// 用与目录装载期**同一份**能力判据（`missing_log_capabilities`）—— 两边各写一套
    /// 就会「网关说可以、agent 报 unsupported」。减法维度是否降级由调用方决定：
    /// 物化时去掉字段（见 `materialize_custom_log_spec`），校验/展示时不算缺。
    pub fn missing_capabilities(&self, declared: &LogsCapabilities) -> Vec<String> {
        wist_contracts::work::missing_log_capabilities(&self.work_spec_source(), declared)
            .unwrap_or_default()
    }

    /// 这条配置依赖的**加法**能力（未上报能力时按缺失处理）。
    ///
    /// 为什么未知要算缺：`WorkSpecSource.suffixes` / 新读法都是 `deny_unknown_fields` 的
    /// 新字段，旧 agentd 收到会**整份拒收**（不是少采一条）。而 `drop_if_contains` 是减法，
    /// 网关会去掉字段降级，不算缺。
    pub fn additive_capabilities(&self) -> Vec<String> {
        let mut needed = Vec::new();
        if !self.suffixes.is_empty() {
            needed.push(format!(
                "suffixes:{}",
                wist_contracts::work::SUFFIX_MODE_LITERAL
            ));
        }
        if self.multiline != "none" {
            needed.push(format!("multiline_modes:{}", self.multiline));
        }
        needed
    }

    /// 与这台 agent 的能力差距（空 = 能承接）；用于**物化**（含可降级的减法维度）。
    ///
    /// `declared = None`（从未上报）时只看加法能力：减法维度不需要它。
    pub fn capability_gaps(&self, declared: Option<&LogsCapabilities>) -> Vec<String> {
        match declared {
            Some(declared) => self.missing_capabilities(declared),
            None => self.additive_capabilities(),
        }
    }

    /// 校验 / 展示用的差距：**减法维度不算缺**（网关会去掉字段降级，来源照采）。
    pub fn dispatch_gaps(&self, declared: Option<&LogsCapabilities>) -> Vec<String> {
        self.capability_gaps(declared)
            .into_iter()
            .filter(|gap| !gap.starts_with("drop_if_contains:"))
            .collect()
    }

    /// 物化成 wire 形态的一条来源（能力判定与派活看的是**同一份**，字段一字不差）。
    pub fn work_spec_source(&self) -> wist_contracts::work::WorkSpecSource {
        wist_contracts::work::WorkSpecSource {
            file_metrics: None,
            kind: "FileGlob".to_string(),
            target: self.dir.clone(),
            multiline: self.multiline.clone(),
            exclude_globs: self.exclude_globs.clone(),
            suffixes: self.suffixes.clone(),
            filters: Default::default(),
            drop_if_contains: self.drop_if_contains.clone(),
            event_filter: None,
        }
    }
}

// ── 选择类 label 的手工覆盖 ──

/// 一台机器的选择类 label **手工覆盖**（三层取值里的最后一层）。
///
/// 只存「人写了什么」：生效值 = 部署默认 ∪ 推断 ∪ 本表，合并留在读路径做
/// （见 `app::metrics_labels`）。落库合并结果会让「改了部署默认」与「库里的旧值」分不开。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredAgentMetricsLabels {
    pub agent_id: String,
    /// 扁平覆盖表（键 ⊆ 选择类闭集，值为字符串）。空表 = 没覆盖任何一个键。
    pub overrides: BTreeMap<String, String>,
    /// 这台机器覆盖值的版本；没有行时视为 0。每次写入 +1。
    pub revision: i64,
    pub updated_at: String,
    /// 写的人（`admin:<token 指纹>`），审计用。
    pub updated_by: String,
}

/// 平台为**一台主机**指定的网卡（采集目录里 `InterfaceFlow:platform` 的落实值）。
///
/// 现场为什么是“每台机器一张”：见 `migrations/sqlite/0052_agent_flow_interface.sql` 的头注。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAgentFlowInterface {
    pub agent_id: String,
    /// 网卡名（写入时已按契约校验；读出来仍要再解一次，防手改库）。
    pub ifname: String,
    pub updated_at: String,
    /// 写的人（`admin:<token 指纹>`），审计用。
    pub updated_by: String,
}

/// 一条命中依据（对应模型 `PurposeSignal`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPurposeSignal {
    pub rule_id: String,
    pub kind: String,
    /// 实际命中规则的那个信号值（回答"命中了什么"）。
    pub value: String,
    pub weight: i64,
}

/// 用途建议（对应模型 `PurposeSuggestion`）：可变可过期，改规则或来新事实即重算。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPurposeSuggestion {
    pub agent_id: String,
    pub suggestion_id: String,
    /// `MachineClass` 裸名（MacDaily / MacDev / LinuxHost / LinuxCompute / LinuxData）。
    pub suggested_class: String,
    /// 0..100。
    pub confidence: i64,
    /// `rule` | `model`（模型线在中心）。
    pub method: String,
    pub rule_set_id: Option<String>,
    /// 算这条建议时规则表的 `purpose_version`；老行（迁移前）为 `None`。
    ///
    /// 与 `rule_set_id` 一起构成**过期判据**：两者任一变了就要重算（§8.2）。
    pub purpose_version: Option<i64>,
    /// 逐条命中依据；没有依据的建议不给人工看。
    pub signals: Vec<StoredPurposeSignal>,
    /// 依据哪一版事实算的，与 `computed_at` 区分开。
    pub observed_at: String,
    pub computed_at: String,
}

/// 人工判定（对应模型 `AgentClassification`）：一台一条，改判即更新并留痕。
///
/// 与 `StoredPurposeSuggestion` 分表：建议是**机器算的、可变可过期**；判定是**人定的、要留痕**的。
/// 两者会并存且不一致（冲突以判定为准，但并列展示）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAgentClassification {
    pub agent_id: String,
    /// `MachineClass` 裸名（MacDaily / MacDev / LinuxHost / LinuxCompute / LinuxData）。
    pub machine_class: String,
    /// 采纳了哪次建议；人工直判/推翻建议时为空。
    pub suggestion_id: Option<String>,
    pub note: Option<String>,
    pub decided_by: String,
    pub decided_at: String,
}

/// 机队用途覆盖度（派生统计）：让“4 类覆盖多少”从断言变成一个可度量的数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurposeCoverageCounts {
    pub total_agents: i64,
    /// 已有人工判定的台数。
    pub classified_agents: i64,
    /// `(machine_class, agent_count)`，按类别名排序。
    pub by_class: Vec<(String, i64)>,
}

/// 网关主动发起的「重采 + 重报」命令（一台一条，覆盖式）。
///
/// 与工作授权分开：它不改采集范围，只让 agent **执行一次动作**；也不进工作快照
/// （那会让每台机器的期望状态多出一条与采集无关的记录）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAgentCommand {
    pub command_id: String,
    pub agent_id: String,
    /// 命令词表（`wist_api::status::command_kind`）。
    pub kind: String,
    /// 命令参数（JSON 文本；空 = 无参数）。
    pub params: String,
    /// 墙钟毫秒（与 [`wist_api::status::AgentCommand`] 同口径）。
    pub requested_at_ms: i64,
    /// agent 回传结果的时刻；`None` = 还没被认领。
    pub acked_at: Option<String>,
    /// agent **取走**命令的时刻（阶段回报 `outcome = accepted`）；`None` = 还没取走。
    ///
    /// 与 `acked_at` 分开：一条 `disk` 调查默认要扫 120s，页面需要知道「正在跑」
    /// 而不是「还没认领」。
    pub claimed_at: Option<String>,
    /// 见 `wist_api::status::command_outcome`（网关侧另有 `superseded`）。
    pub outcome: Option<String>,
    pub detail: Option<String>,
    /// 谁发起的（审计）：`admin:<token 指纹>`；空 = 本机命令或迁移前的历史记录。
    #[serde(default)]
    pub requested_by: String,
}

/// 一张执行计划的**审批单**（见 `migrations/sqlite/0044_action_approval.sql`）。
///
/// 与 [`StoredAgentCommand`] 分开：命令回答「送给这台机器的一条东西」，审批回答
/// 「人同意了这个变更」。后者必须在投递**之前**完成，且绑的是**内容摘要**而不是 action_id。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredActionApproval {
    pub approval_id: String,
    pub agent_id: String,
    /// 提交审批时算出的内容摘要（`plan-v1:sha256:<hex>`）。
    pub plan_digest: String,
    /// 契约的 wire 名：`R0` / `R1` / `R2` / `R3`。
    pub risk_level: String,
    pub requested_by: String,
    pub reason: Option<String>,
    pub requested_at: String,
    /// 提交审批时的计划原文（防「审批后改内容再签发」）。
    pub plan_json: String,
    /// 这张单需要几个人批；提交时按风险等级定下，之后不可改。
    pub required_approvers: i64,
    /// `pending` | `approved` | `rejected` | `expired`。
    pub status: String,
    pub approved_at: Option<String>,
    /// 审批单自身的过期时刻；过了不能再投票 / 签发。
    pub expires_at: String,
    /// 签发后的完整计划（含 attestation）。`None` = 还没签发。
    pub issued_plan_json: Option<String>,
}

/// 一次审批投票。`(approval_id, approver)` 唯一：同一个人改主意是**覆盖**，不是加一票。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredActionApprovalVote {
    pub approval_id: String,
    pub approver: String,
    /// `approve` | `reject`
    pub decision: String,
    pub comment: Option<String>,
    pub voted_at: String,
}

impl StoredActionApprovalVote {
    pub fn is_approve(&self) -> bool {
        self.decision == "approve"
    }
}

/// 一把**审批公钥**（外部签发模式：私钥在审批人手上，网关只收签名）。
///
/// 语义上它只是「挡垃圾 + 展示指纹」：真正的授权在执行侧（agentd 的锚）。
/// 所以吊销它不会让已签发的计划失效，只会让后续用这把钥匙签的单进不来。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredApproverKey {
    /// 与 `attestation.key_id` 对应，也是 agentd 锚里的文件名。
    pub key_id: String,
    /// 属主（`user:<id>` / `role:approver` …），用于审计与页面展示。
    pub owner: String,
    /// Ed25519 **SPKI PEM**（公开信息）。
    pub public_key: String,
    /// DER 的 sha256 前 16 位（页面与 CLI 核对用）。
    pub fingerprint: String,
    pub added_by: String,
    pub added_at: String,
    /// `None` = 生效中。
    pub revoked_at: Option<String>,
}

impl StoredApproverKey {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

/// Agent 的工作确认回执（网关侧留痕，模型里没有对应元素）。
///
/// 为什么单独一张表：确认是 **Agent 侧的事实**（我手上是这个版本），与工作自身的
/// **期望状态**是两回事。两者比对即得漂移 —— 一直没确认的就是漂移。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredWorkAck {
    pub work_id: String,
    pub agent_id: String,
    /// `Standing` | `OneShot`。
    pub work_kind: String,
    pub plan_version: i64,
    pub acknowledged_at: String,
}

/// 一次性工作的**执行结果**（agentd 上报的进度/终态）。一份工作一条，覆盖式。
///
/// 与 [`StoredWorkAck`] 分开两份记录：确认回答「我收到了」，结果回答「我做得怎么样了」。
/// 混成一条会让「一次执行结果的上报」改写「确认」的含义，而两者的失效代价完全不同。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredWorkResult {
    pub work_id: String,
    pub agent_id: String,
    /// 见 `wist_contracts::work::AGENT_REPORTABLE_WORK_STATUSES`。
    pub status: String,
    /// 人看的说明（失败原因原样带上）。
    pub detail: String,
    pub reported_at: String,
}

/// 一次性工作的落库形状：契约 [`OneShotWork`] + **网关侧**的状态机器字段。
///
/// 为什么要包一层而不是把 `pre_pause_status` 加进契约：恢复要回到暂停前的状态，
/// 而「暂停前是什么」是**网关自己的状态机**的事，agentd 不需要知道（它只看到 `paused`）。
/// 加进契约就等于把一个纯网关概念泄露给了两侧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredOneShotWork {
    pub work: OneShotWork,
    /// 暂停前的状态（如 `running` / `accepted`）；非暂停态为 `None`。
    pub pre_pause_status: Option<String>,
}

/// 灰度发布计划的一个阶段（对应模型 `RolloutPhase`）。
///
/// 目标范围与推进闸门创建后不变，只有 `status` 在走（`pending` → `rolling` → `completed` / `canceled`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRolloutPhase {
    pub phase_index: i64,
    pub target_ids: Vec<String>,
    /// `manual` | `all_succeeded` | `success_rate:<NN>`（自动推进见 `app/rollout.rs` 的缺口说明）。
    pub advance_rule: String,
    pub status: String,
}

/// 灰度发布计划（对应模型 `RolloutPlan`）。
///
/// 阶段以 JSON 数组随计划一行落库（见 `0012_rollout_plan.sql` 的注释）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRolloutPlan {
    pub plan_id: String,
    pub action: String,
    pub spec: String,
    pub deadline_at: String,
    pub timeout_seconds: i64,
    pub phases: Vec<StoredRolloutPhase>,
    /// 每个阶段内同时执行的目标数（节流；首版只存不控）。
    pub batch_size: i64,
    pub current_phase: i64,
    pub status: String,
    pub created_by: String,
    pub created_at: String,
    pub approved_by: Option<String>,
    pub approved_at: Option<String>,
}

/// 灰度发布计划里某个目标的执行进度（对应模型 `RolloutPlanEntry`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRolloutPlanEntry {
    pub plan_id: String,
    pub target_id: String,
    /// 物化出的那件一次性工作的 `work_id`；尚未派发时为 `None`。
    pub work_id: Option<String>,
    /// `pending` | `dispatched` | `succeeded` | `failed` | `canceled`。
    pub status: String,
    pub detail: String,
    pub updated_at: String,
}

pub use wist_contracts::work::{
    ONE_SHOT_TERMINAL_STATUSES, ONE_SHOT_WORK_STATUSES, STANDING_WORK_STATUSES, WorkKind,
    WorkReceipt,
};

/// 未了结的一次性工作（终态的不再出现在快照里）。
pub fn outstanding_one_shot(works: &[StoredOneShotWork]) -> Vec<OneShotWork> {
    works
        .iter()
        .filter(|stored| stored.work.is_outstanding())
        .map(|stored| stored.work.clone())
        .collect()
}

/// 当前生效的常驻工作：`active` 与 `paused` 都要下发。
///
/// 为什么 `paused` 也在快照里：暂停是**期望状态的一部分** —— Agent 处于暂停时「没在做」
/// 不算漂移，期望就是不做。不下发 paused，Agent 就分不清「暂停」与「授权被撤」。
pub fn effective_standing(works: &[StandingWork]) -> Vec<StandingWork> {
    works
        .iter()
        .filter(|work| matches!(work.status.as_str(), "active" | "paused"))
        .cloned()
        .collect()
}

/// 事实上报的**留痕**：内容没变时只刷这几项，用来回答「什么时候又见到同一份内容」。
///
/// 故意不含三个内容列（`process_executables` / `packages` / `listen_ports`）与
/// `content_digest`：`duplicate` 的前提就是内容没变，重写它们既浪费，
/// 又会把「损坏列自愈」混进判重路径。
///
/// 三个展示字段（`host_id` / `host_name` / `network_addresses`）**要在这里**刷，虽然它们
/// 同样不进内容摘要：内容（可执行标识集合）没变而机器名、IP 变了是常态 —— DHCP 换地址、
/// 改机器名，进程集合不会动，于是每轮上报都走 `duplicate`。不在这里一起刷，页面上的网卡
/// 地址就会停在几天前那一轮，而旁边「入库时间」写着刚刚：两个数字自相矛盾，运维会以为
/// 采集坏了。它们与 `content_digest` 无关，刷它们不破坏判重语义。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentFactSummaryMarks {
    /// 快照 revision（每轮 refresh 无条件 +1）。
    pub revision: i64,
    pub observed_at: String,
    /// 去重前的进程条数。
    pub process_count: i64,
    /// 展示字段：仅留痕，可随内容不变而变化。
    pub host_id: String,
    pub host_name: String,
    pub network_addresses: Vec<String>,
    pub received_at: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// 操作入参 / 拒绝原因
// ─────────────────────────────────────────────────────────────────────────────

/// 校验一次性引导 token（未认证安装路径）。
#[derive(Debug, Clone)]
pub struct BootstrapTokenCheck<'a> {
    pub token_hash: &'a str,
    pub tenant_id: &'a str,
    pub environment_id: &'a str,
    /// 预留超时回收阈值（秒）。
    pub reservation_ttl_seconds: i64,
}

/// 注册 token 被拒绝的原因。同一组原因在安装路径与注册路径下的对外文案不同，
/// 因此这里只表达语义，文案由调用方决定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentTokenRejection {
    Unknown,
    /// 租户或环境绑定不匹配。两者在既有实现中复用同一句对外文案，
    /// 因此这里也归为一个变体。
    EnvironmentMismatch,
    HashMismatch,
    InvalidExpiration,
    Expired,
    NotActive,
    Exhausted,
}

impl EnrollmentTokenRejection {
    /// 注册（enroll）路径使用的对外错误码。
    pub fn rejection_code(self) -> &'static str {
        "invalid_enrollment_token"
    }
}

impl fmt::Display for EnrollmentTokenRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 仅作**服务端审计/日志**用的具体原因：这些串不再作为 401 响应体返回
        // （对外统一为不可区分口径，见 install.rs），以免泄露「存在但过期/已消费」。
        let message = match self {
            Self::Unknown => "unknown enrollment token",
            Self::EnvironmentMismatch => "enrollment token environment mismatch",
            Self::HashMismatch => "enrollment token hash mismatch",
            Self::InvalidExpiration => "enrollment token has invalid expiration",
            Self::Expired => "enrollment token is expired",
            Self::NotActive => "enrollment token is not active",
            Self::Exhausted => "enrollment token is exhausted",
        };
        f.write_str(message)
    }
}

/// 预留一次性注册 token。
#[derive(Debug, Clone)]
pub struct ReserveEnrollmentToken<'a> {
    pub token_hash: &'a str,
    pub tenant_id: &'a str,
    pub environment_id: &'a str,
    /// 本次注册将要使用的 agent_id（用于重复注册判定）。
    pub agent_id: &'a str,
    pub reservation_ttl_seconds: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationRejection {
    InvalidToken,
    DuplicateAgent,
}

impl ReservationRejection {
    pub fn rejection_code(self) -> &'static str {
        match self {
            Self::InvalidToken => "invalid_enrollment_token",
            Self::DuplicateAgent => "duplicate_agent_registration",
        }
    }
}

impl fmt::Display for ReservationRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.rejection_code())
    }
}

/// 落库一次注册：更新 token 状态 + 建 Agent 身份/实例/凭据（单事务）。
#[derive(Debug, Clone)]
pub struct CommitRegistration<'a> {
    pub token_hash: &'a str,
    pub agent_id: &'a str,
    pub instance_id: &'a str,
    pub boot_id: &'a str,
    pub tenant_id: &'a str,
    pub environment_id: &'a str,
    pub node_id: &'a str,
    pub hostname: &'a str,
    pub machine_id: &'a str,
    pub version: &'a str,
    pub credential_id: &'a str,
    pub credential_token_hash: &'a str,
    pub credential_issued_at: &'a str,
    pub credential_expires_at: &'a str,
    pub registered_at: &'a str,
    pub now: &'a str,
}

/// 凭客户端证书重建一条 agent 登记所需的最小字段。
///
/// 机器画像（node_id / hostname / machine_id / instance_id）在**首触时未知**：证书只承载
/// 稳定身份（agent_id / tenant / environment）与证书自身的指纹/有效期。这些画像字段留空，
/// 等 agent 后续的状态上报补齐。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRegistration<'a> {
    pub agent_id: &'a str,
    pub tenant_id: &'a str,
    pub environment_id: &'a str,
    pub credential_id: &'a str,
    /// 证书指纹（sha256 lowercase hex）→ 落在 `agent_credentials.token_hash`，`auth_scheme = 'certificate'`。
    pub credential_fingerprint: &'a str,
    pub credential_issued_at: &'a str,
    pub credential_expires_at: &'a str,
    pub registered_at: &'a str,
    pub now: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitRejection {
    InvalidToken,
    DuplicateAgent,
}

impl CommitRejection {
    pub fn rejection_code(self) -> &'static str {
        match self {
            Self::InvalidToken => "invalid_enrollment_token",
            Self::DuplicateAgent => "duplicate_agent_registration",
        }
    }
}

impl fmt::Display for CommitRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.rejection_code())
    }
}

/// 状态上报写入（幂等更新当前实例；Agent 不存在时返回 `false`，不静默丢弃）。
#[derive(Debug, Clone)]
pub struct AgentStatusUpdate<'a> {
    pub agent_id: &'a str,
    pub instance_id: &'a str,
    pub boot_id: &'a str,
    pub version: &'a str,
    pub last_seen_at: &'a str,
    pub memory_bytes: Option<u64>,
    /// CPU 占用，**单核口径**（100% = 占满一个核；多线程进程可 >100），只统计 agent 进程自身。
    pub cpu_percent: Option<f64>,
    /// agent 所在机器的**逻辑核数**；`None` = 老版本 agentd 没报（与 `Some(0)` 区分）。
    pub cpu_cores: Option<u32>,
    pub admin_latency_ms: Option<u64>,
    /// 本机**实际生效**的发现方向策略版本；`None` = 还没拿到策略表（区别于「生效了第 0 版」）。
    pub discovery_policy_version: Option<i64>,
    pub work_state_changes: Option<Vec<AgentWorkStateChange>>,
    /// 本机**工作内容视图**（agentd 的 `state/work.json` 子集）：我手里有哪些工作、各自在采哪些
    /// 文件。`None` = 这次没带（旧版本 agentd）—— 落库后保持上一次的值。
    pub local_work: Option<wist_contracts::local_work::AgentLocalWork>,
    /// 本机**实际生效**的采集输出状态（控制面要它怎样 ≠ 它实际成了怎样）：`None` = 这次没带
    /// （旧版本 agentd）—— 落库后**保持上一次的值**，不清空。运维问的是「这台为什么不上送」，
    /// 一次没带就把最后一次可信的生效状态擦掉，反而会让原因从页面上消失。
    pub uplink_state: Option<wist_contracts::agent_uplink::AgentUplinkState>,
    /// 本机**能承接的日志能力**（D7）：`None` = 这次没带（D7 之前的 agentd）——
    /// 落库后保持上一次的值（与 `local_work` / `uplink_state` 同口径：一次老报文
    /// 不该把最后一次可信的能力清单擦掉）。
    pub logs_capabilities: Option<wist_contracts::capability_report::LogsCapabilities>,
    /// 本机**调查能力**（能跑哪些面、是否 root）：`None` = 这次没带（旧版本 agentd）——
    /// 落库后保持上一次的值（与 `logs_capabilities` / `uplink_state` 同口径）。
    pub investigation_capabilities:
        Option<wist_contracts::capability_report::InvestigationCapabilities>,
    /// 本机**执行能力**（能跑哪些 opcode、支持哪些执行 profile）：`None` = 这次没带
    /// （E2 之前的 agentd）—— 落库后保持上一次的值。
    pub exec_capabilities: Option<wist_contracts::capability_report::ExecCapabilities>,
}

/// 机器画像回填（agentd 状态上报携带的 `HostProfile`）。
///
/// 为什么单独一条写路径（而不是塞进 `AgentStatusUpdate`）：机器画像只在注册方式为**证书首触重建**
/// 时为空、需要补齐，且变化极少 —— 单列一条 `UPDATE` 既不动状态写入那条热路径，也避免把每个
/// `AgentStatusUpdate` 构造点都拖着改。
#[derive(Debug, Clone)]
pub struct AgentMachineProfileUpdate<'a> {
    pub agent_id: &'a str,
    pub node_id: &'a str,
    pub hostname: &'a str,
    pub machine_id: &'a str,
    /// 网卡地址的 JSON 数组文本；`None` = 本次没带（保持上一次的值）。
    pub ip_addresses: Option<&'a str>,
    pub updated_at: &'a str,
}

/// 轮换 Agent 凭据（校验当前凭据后写入新凭据）。
///
/// `current_token_hash` 为 `None` = 凭据已由**证书**验明（mTLS 是唯一凭据路径），不再要求
/// 客户端同时出示旧 token —— 那正是「自愈一次就死」的病根。`new_token_hash` 在证书路径下
/// 存的是**新证书指纹**（`auth_scheme = 'certificate'`）。
#[derive(Debug, Clone)]
pub struct RenewCredential<'a> {
    pub agent_id: &'a str,
    pub instance_id: &'a str,
    pub current_token_hash: Option<&'a str>,
    pub new_credential_id: &'a str,
    pub new_token_hash: &'a str,
    pub auth_scheme: &'a str,
    pub issued_at: &'a str,
    pub expires_at: &'a str,
}

/// Agent 列表查询条件（分页 + 过滤）。
#[derive(Debug, Clone, Default)]
pub struct AgentQuery {
    pub tenant_id: Option<String>,
    pub environment_id: Option<String>,
    pub status: Option<String>,
    pub offset: u64,
    pub limit: Option<u64>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Store trait
// ─────────────────────────────────────────────────────────────────────────────

#[async_trait]
pub trait Store: Send + Sync + fmt::Debug {
    /// 这个实现背后的**运行时态**（纯内存）。
    ///
    /// 默认 `None` = 不提供（调用方自建一份）。SQLite 实现提供它：高频、可重建的
    /// 运行数据（心跳/画像/证书/自观测/心跳轨迹）走内存，而不是每次上报都占一次写锁
    /// （背景见 [`crate::infra::runtime_plane`]）。
    ///
    /// 放在 trait 上而不是由装配层各自传：测试里每条请求都会重建 `ApiState`，
    /// 只有从 store 取才能保证“写进去的那一份”和“读出来的那一份”是同一份。
    fn runtime_plane(&self) -> Option<Arc<crate::infra::runtime_plane::RuntimePlane>> {
        None
    }

    // ── 注册 token ──

    async fn insert_enrollment_token(&self, token: &StoredEnrollmentToken) -> StoreResult<()>;

    /// 校验引导 token；**失败时已发生的状态变更（过期标记、预留回收）必须落库**。
    async fn validate_bootstrap_token(
        &self,
        check: &BootstrapTokenCheck<'_>,
    ) -> StoreResult<Result<(), EnrollmentTokenRejection>>;

    /// 原子预留一次使用：used_count += 1（每台一次），并保证 agent 未注册。
    ///
    /// **一次性 token（`max_uses == 1`）同时置 `Reserved`**：它整张只能被一台机器占用。
    /// **多用途 token（批量安装码）保持 `Active`**：置 `Reserved` 会挡住同窗口内其它机器的
    /// 配置/取包校验（它们看的是这张 token 的状态），批量安装就变成串行且互相撞车。
    /// 容量仍然靠 `used_count`/`max_uses` 计数（与预留同事务），不会超发。
    async fn reserve_enrollment_token(
        &self,
        request: &ReserveEnrollmentToken<'_>,
    ) -> StoreResult<Result<(), ReservationRejection>>;

    /// 落库注册：token 状态收尾 + 写 agents/agent_instances/agent_credentials（单事务）。
    ///
    /// 一次性 token 认 `Reserved`；多用途 token（批量安装码）认 `Active` + `used_count > 0`
    /// （它预留期间不离开 `Active`，见 [`Store::reserve_enrollment_token`]）。
    async fn commit_reserved_registration(
        &self,
        request: &CommitRegistration<'_>,
    ) -> StoreResult<Result<(), CommitRejection>>;

    /// 首触重建登记：mTLS 证书验证通过、但库里没有这条记录时，凭证书身份补一条。
    ///
    /// 只在 mTLS 生效时调用（见 `docs/design/agent-identity-mtls.md` §5.3）。**幂等**：
    /// 该 agent 已存在时不改动任何东西，返回 `Ok(false)`；真正新建返回 `Ok(true)`。
    async fn register_agent_from_certificate(
        &self,
        registration: &CertificateRegistration<'_>,
    ) -> StoreResult<bool>;

    /// 归还预留（凭据签发或落库失败时）。
    ///
    /// 一次性 token 只归还处于 `Reserved` 的预留；多用途 token 在有效窗口内可以有多笔预留，
    /// 那么只要 `used_count > 0` 就回收一笔（每笔失败都对应一次成功的预留）。
    ///
    /// 已 `expired` / `revoked` 的 token **不会**被回滚改回 `active`：回滚可能迟到于
    /// 窗口到期或管理员吊销，那两种终态不能被一次失败注册“复活”。
    async fn rollback_enrollment_token_reservation(&self, token_hash: &str) -> StoreResult<()>;

    /// 吊销注册 token（存在则置 revoked，返回是否命中）。
    async fn revoke_enrollment_token(&self, token_id: &str) -> StoreResult<bool>;

    /// 吊销**仍可用**的批量码（同租户/环境内；`Reserved` 视为在途一并吊销）。
    ///
    /// 用途：① 批量码泄露时立即切断（不必等窗口到期）；② 签发新批量码时替换旧的。
    /// 只认 `token_id` 的 `batch-` 前缀：一次性安装码（`install-`）不受影响。
    /// 返回被吊销的张数。
    async fn revoke_active_batch_enrollment_tokens(
        &self,
        tenant_id: &str,
        environment_id: &str,
        now: &str,
    ) -> StoreResult<u64>;

    /// **原子替换**：吊销同租户/环境下仍可用的旧批量码，并插入新码（单事务）。
    ///
    /// 为什么必须原子：两次并发签发若各自“先吊销、再插入”，交错执行会留下两张可用码。
    /// 返回被吊销的张数。
    async fn insert_batch_enrollment_token_replacing_active(
        &self,
        token: &StoredEnrollmentToken,
        tenant_id: &str,
        environment_id: &str,
        now: &str,
    ) -> StoreResult<u64>;

    /// 按明文 hash 读回 token 记录（审计/排查与测试断言用）。
    async fn get_enrollment_token(
        &self,
        token_hash: &str,
    ) -> StoreResult<Option<StoredEnrollmentToken>>;

    // ── Agent ──

    async fn get_agent(&self, agent_id: &str) -> StoreResult<Option<StoredAgentRegistration>>;

    async fn agent_exists(&self, agent_id: &str) -> StoreResult<bool>;

    async fn list_agents(&self, query: &AgentQuery) -> StoreResult<Vec<StoredAgentRegistration>>;

    /// 轻量机器身份投影：只取 `agent_id` / `node_id` / `hostname` / `ip_addresses` 四列，
    /// 全表读、无过滤。供「只要身份、不要完整注册」的读路径用（如主机指标端点 join）。
    async fn list_agent_identities(&self) -> StoreResult<Vec<StoredAgentIdentity>>;

    /// 删除一台 Agent：注册、实例、凭据，以及**所有**以它为主键的派生态行（一个事务）。
    ///
    /// 为什么要连派生表一起删：只有 `agent_instances` / `agent_credentials` 建了
    /// `ON DELETE CASCADE`，其余 per-agent 表（事实摘要 / 用途 / 软件清单 / 分类 / 工作…）
    /// 没有外键 —— 只删 `agents` 会留下一堆无主的「幽灵」行，之后按 `agent_id` 查还会命中陈旧数据。
    ///
    /// 返回是否确实删掉了一台（`false` = 本来就不存在）。
    async fn delete_agent(&self, agent_id: &str) -> StoreResult<bool>;

    /// 读取某**平台**（target-triple）的 wist-agentd 安装包地址设置；未设置过返回 `None`。
    async fn get_agent_install_package(
        &self,
        platform: &str,
    ) -> StoreResult<Option<StoredAgentInstallPackageAddress>>;

    /// 列出**已录入**的全部平台安装包设置（每平台一行）。
    async fn list_agent_install_package_addresses(
        &self,
    ) -> StoreResult<Vec<StoredAgentInstallPackageAddress>>;

    /// 写入/覆盖某平台的 wist-agentd 安装包地址设置（按 `address_id` = 平台幂等）。
    async fn upsert_agent_install_package(
        &self,
        setting: &StoredAgentInstallPackageAddress,
    ) -> StoreResult<()>;

    /// 读取某平台的 **wist-approve 安装包**来源；未录入返回 `None`。
    async fn get_approver_install_package(
        &self,
        platform: &str,
    ) -> StoreResult<Option<StoredApproverInstallPackage>>;

    /// 列出已录入的全部平台（审批终端安装包）。
    async fn list_approver_install_packages(
        &self,
    ) -> StoreResult<Vec<StoredApproverInstallPackage>>;

    /// 写入/覆盖某平台的审批终端安装包来源（按 `platform` 幂等）。
    async fn upsert_approver_install_package(
        &self,
        package: &StoredApproverInstallPackage,
    ) -> StoreResult<()>;

    /// 删掉某平台的审批终端安装包来源（`true` = 确实删掉了一行）。
    ///
    /// 只删记录，**不删缓存副本** —— 与 agent 包同一取舍：删记录就不再生效，
    /// 但盘上那份还留着，现场回滚时不必重新拉取。
    async fn delete_approver_install_package(&self, platform: &str) -> StoreResult<bool>;

    /// 列出安装包录入历史，按 `created_at` 倒序（最近录入的在前）。
    async fn list_agent_install_packages(&self) -> StoreResult<Vec<StoredAgentInstallPackage>>;

    /// 按内容寻址 id 读一条安装包录入历史；不存在返回 `None`。
    async fn get_agent_install_package_by_id(
        &self,
        package_id: &str,
    ) -> StoreResult<Option<StoredAgentInstallPackage>>;

    /// 写入/覆盖一条安装包录入历史（按 `package_id` 幂等）。
    async fn upsert_agent_install_package_by_id(
        &self,
        package: &StoredAgentInstallPackage,
    ) -> StoreResult<()>;

    /// 给一条旧历史行回填兼容声明（值由包内容决定，重复写幂等）。
    async fn set_agent_install_package_compat_manifest(
        &self,
        package_id: &str,
        compat_manifest: &str,
    ) -> StoreResult<()>;

    /// 读取 Agent 数据面上送地址设置；未设置过返回 `None`（调用方不下发上送段）。
    async fn get_agent_uplink(&self) -> StoreResult<Option<StoredAgentUplinkAddress>>;

    /// 写入/覆盖 Agent 数据面上送地址设置。
    async fn upsert_agent_uplink(&self, setting: &StoredAgentUplinkAddress) -> StoreResult<()>;

    /// 读一个 harvest worker 的登记；没登记过返回 `None`。
    async fn get_harvest_worker(&self, worker_id: &str) -> StoreResult<Option<HarvestWorker>>;

    /// 列出全部 harvest worker（页面一张表；量级 = 云账号数，不分页）。
    async fn list_harvest_workers(&self) -> StoreResult<Vec<HarvestWorker>>;

    /// 写入/覆盖 worker 登记（接入与「首触重建」共用）。
    async fn upsert_harvest_worker(&self, worker: &HarvestWorker) -> StoreResult<()>;

    /// 写一条签出的证书记录。
    async fn insert_harvest_certificate(
        &self,
        record: &HarvestCertificateRecord,
    ) -> StoreResult<()>;

    /// 吊销一个 worker（状态转 `revoked`，证书记录同步标吊销）。
    async fn revoke_harvest_worker(
        &self,
        worker_id: &str,
        revoked_by: &str,
        revoked_at: &str,
    ) -> StoreResult<()>;

    /// 读写 worker 的心跳（`work:poll` 即心跳）。已撤销的 worker 不会被更新。
    async fn touch_harvest_worker(&self, worker_id: &str, at: &str) -> StoreResult<()>;

    /// `pending → active`：只改状态与心跳，**不整行覆盖**（否则会把并发写入的吊销擦掉）。
    async fn promote_harvest_worker(&self, worker_id: &str, at: &str) -> StoreResult<()>;

    /// 写入采集器上报的调度状态（上次自动轮次 / 下次定点 / 上报时间）。
    ///
    /// `last_auto_run` 为 `None` 时**保留**已记录的上次轮次（进程重启后的首份上报
    /// 只刷新 `next_run_at`，不能把历史擦掉）。已吊销的 worker 不会被更新。
    async fn record_harvest_schedule(
        &self,
        worker_id: &str,
        last_auto_run: Option<&wist_api::harvest_work::HarvestAutoRun>,
        next_run_at: Option<&str>,
        reported_at: &str,
    ) -> StoreResult<()>;

    /// 读一个 worker 的常驻工作；没有授权过返回 `None`。
    async fn harvest_standing(&self, worker_id: &str)
    -> StoreResult<Option<StoredHarvestStanding>>;

    /// 按 `work_id` 读一条常驻工作（管理面按 id 操作时用，避免全表扫）。
    async fn harvest_standing_by_work_id(
        &self,
        work_id: &str,
    ) -> StoreResult<Option<StoredHarvestStanding>>;

    /// 一次 poll 的快照：standing + sequence 同一读事务（见 [`HarvestGrantSnapshot`]）。
    async fn harvest_grant(&self, worker_id: &str) -> StoreResult<HarvestGrantSnapshot>;

    /// 写入/覆盖常驻工作。调用方负责先 `plan_version += 1`。
    /// 只用于测试/迁移种子；管理面改授权请用 [`Self::save_harvest_standing_bump`]。
    async fn upsert_harvest_standing(&self, standing: &StoredHarvestStanding) -> StoreResult<()>;

    /// 授权 / 改 spec：在同一事务里 `plan_version + 1` 并推进 sequence，返回新版本。
    ///
    /// 原子性要求：不能「先读版本再 +1 写回去」（两个管理员并发会丢一次改动，且版本号不变）。
    async fn save_harvest_standing_bump(
        &self,
        standing: &StoredHarvestStanding,
    ) -> StoreResult<i64>;

    /// 改 standing 状态（暂停 / 继续 / 撤销）：目标行更新 + 版本 +1 + sequence，同一事务。
    ///
    /// `revoked` 是终态：已撤销的行**不会被**这个方法再改（返回 `None`）。
    /// 返回新版本号；行不存在或已撤销返回 `None`。
    async fn set_harvest_standing_status(
        &self,
        work_id: &str,
        status: &str,
        updated_by: &str,
        at: &str,
    ) -> StoreResult<Option<i64>>;

    /// 列出全部常驻工作（页面只读视图）。
    async fn list_harvest_standings(&self) -> StoreResult<Vec<StoredHarvestStanding>>;

    /// 读授权序号；从未授权过返回 `0`。
    async fn harvest_sequence(&self, worker_id: &str) -> StoreResult<i64>;

    /// 授权序号 +1，返回新值（授权 / 改 spec / 暂停 / 继续 / 撤销都调它）。
    async fn bump_harvest_sequence(&self, worker_id: &str, at: &str) -> StoreResult<i64>;

    /// 写一批确认回执。
    async fn upsert_harvest_ack(&self, ack: &StoredHarvestAck) -> StoreResult<()>;

    /// 读一份工作的确认回执；没确认过返回 `None`。
    async fn get_harvest_ack(&self, work_id: &str) -> StoreResult<Option<StoredHarvestAck>>;

    /// 列出全部确认回执（页面判漂移用）。
    async fn list_harvest_acks(&self) -> StoreResult<Vec<StoredHarvestAck>>;

    // ── 一次性工作（P2）：派发 / 列表 / 到期 / 结果 ──

    /// 派发一件一次性工作（页面按钮 → 落库；同一 work_id 幂等）。
    async fn save_harvest_one_shot(&self, work: &StoredHarvestOneShot) -> StoreResult<()>;

    /// 某个 worker 名下的一次性工作（页面按 worker 看）。
    async fn list_harvest_one_shot(
        &self,
        worker_id: &str,
    ) -> StoreResult<Vec<StoredHarvestOneShot>>;

    /// 全部 worker 的一次性工作（页面一张表；量级 = 手工动作数）。
    async fn list_harvest_one_shot_all(&self) -> StoreResult<Vec<StoredHarvestOneShot>>;

    /// 把**已过 `deadline_at` 且未了结**的工作标成 `expired`，返回条数。
    ///
    /// 在 poll 路径上调（惰性回收）：页面不能永远显示一个早就过期的 `dispatched`。
    async fn expire_harvest_one_shot(&self, now: &str) -> StoreResult<u64>;

    /// 终止一件未了结的工作（取消）；已到终态时不动，返回是否真的改了。
    async fn finish_harvest_one_shot(&self, work_id: &str, status: &str) -> StoreResult<bool>;

    /// 写入结果：**一个事务**里同步推进工作状态。
    ///
    /// 「先查再写」会漏掉并发：两个终态上报同时通过检查就都写进去了。
    async fn record_harvest_result(
        &self,
        result: &StoredHarvestResult,
    ) -> StoreResult<HarvestResultOutcome>;

    /// 列出全部结果（页面把结果拼到一次性工作上）。
    async fn list_harvest_results(&self) -> StoreResult<Vec<StoredHarvestResult>>;

    /// 建一张一次性接入券（只存摘要）。
    async fn create_harvest_ticket(&self, ticket: &StoredHarvestTicket) -> StoreResult<()>;

    /// 消费一张接入券：未过期、未消费、**且归属匹配**才成功（原子），返回被消费的那张。
    ///
    /// 归属条件放进 `WHERE`：拿错 worker/source 的请求不能把券烧掉（否则一次误填就要重签）。
    async fn consume_harvest_ticket(
        &self,
        ticket_hash: &str,
        now: &str,
        worker_id: &str,
        source_code: &str,
    ) -> StoreResult<Option<StoredHarvestTicket>>;

    /// 列出原文快照上送的全部行（global / 单机覆盖 / applied 各一份来源）。
    ///
    /// 不分页：这一屏要看的是「哪些机器与全局不一致」，漏一页就是漏一批机器
    /// （与 `view_discovery_policies` 同一取舍）。行数 = 机器数 × 2，量级可控。
    async fn list_discovery_snapshot_settings(
        &self,
    ) -> StoreResult<Vec<StoredDiscoverySnapshotSetting>>;

    /// 写入/覆盖一条**设置**行（`global` 或 `agent`）。
    async fn upsert_discovery_snapshot_setting(
        &self,
        setting: &StoredDiscoverySnapshotSetting,
    ) -> StoreResult<()>;

    /// 删除一条**设置**行（清掉单机覆盖后回落到全局 / 本机配置）。
    async fn delete_discovery_snapshot_setting(
        &self,
        scope: &str,
        agent_id: &str,
    ) -> StoreResult<()>;

    /// 写入 Agent 自报的生效值；**值未变化时不写库**（每轮 poll 都会调，30s 一次）。
    async fn upsert_discovery_snapshot_applied(
        &self,
        setting: &StoredDiscoverySnapshotSetting,
    ) -> StoreResult<()>;

    /// 读取 gwlinkd 状态（最近一次心跳）；从未上报过返回 `None`。
    async fn get_gateway_linkd_status(&self) -> StoreResult<Option<StoredGatewayLinkdStatus>>;

    /// 写入/覆盖 gwlinkd 状态（单例；幂等心跳）。
    async fn upsert_gateway_linkd_status(
        &self,
        status: &StoredGatewayLinkdStatus,
    ) -> StoreResult<()>;

    /// 追加一条 gwlinkd 心跳轨迹，并裁掉 `keep_after`（unix 秒）之前的旧行。
    ///
    /// `at_seconds` 同秒重复 → 落在同一行（主键去重），不翻倍。
    async fn append_gateway_linkd_heartbeat(
        &self,
        at_seconds: i64,
        state: &str,
        keep_after: i64,
    ) -> StoreResult<()>;

    /// 读取 `since_seconds`（unix 秒）之后的 gwlinkd 心跳轨迹（按时刻升序）。
    async fn list_gateway_linkd_heartbeats(
        &self,
        since_seconds: i64,
    ) -> StoreResult<Vec<StoredGatewayLinkdHeartbeat>>;

    /// 追加一条网关（容器）自述状态采样，并裁掉 `keep_after`（unix 秒）之前的旧行。
    async fn append_gateway_self_state_sample(
        &self,
        sample: &StoredGatewaySelfStateSample,
        keep_after: i64,
    ) -> StoreResult<()>;

    /// 读取 `since_seconds`（unix 秒）之后的网关自述状态采样（按时刻升序）。
    async fn list_gateway_self_state_samples(
        &self,
        since_seconds: i64,
    ) -> StoreResult<Vec<StoredGatewaySelfStateSample>>;

    /// 落 agent 上报的客户端证书状态（最近一次为准）。
    async fn upsert_agent_certificate_status(
        &self,
        status: &StoredAgentCertificateStatus,
    ) -> StoreResult<()>;

    /// 读某台 agent 最近一次上报的证书状态；没报过返回 `None`。
    async fn get_agent_certificate_status(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentCertificateStatus>>;

    // ── 拒绝名单（吊销状态表，§5.6）──

    /// 把一台 agent 加入拒绝名单（按 `agent_id` upsert：重复吊销只刷新原因与水位）。
    async fn revoke_agent(&self, entry: &StoredAgentRevocation) -> StoreResult<()>;

    /// 从拒绝名单移除；返回是否确实移除了（`false` = 本来就不在名单里）。
    async fn lift_agent_revocation(&self, agent_id: &str) -> StoreResult<bool>;

    /// 是否在拒绝名单内，且**尚未到 GC 水位**（`retain_until > 现在`）。
    ///
    /// 用「当前时刻」而非只看行是否存在：条目按证书生命周期保留，过了水位即使还没被
    /// 物理删除，也不应再拦 —— 那时被吊销的那张证书早已过期，agent 只能带 token 重装。
    async fn is_agent_revoked(&self, agent_id: &str) -> StoreResult<bool>;

    /// 列出拒绝名单里**尚未到 GC 水位**的全部条目（按 `denied_at` 倒序，页面用）。
    async fn list_agent_revocations(&self) -> StoreResult<Vec<StoredAgentRevocation>>;

    /// 删除已到 GC 水位的条目，返回删除数（后台 tick 定期调用，防止列表无限增长）。
    async fn purge_expired_agent_revocations(&self) -> StoreResult<u64>;

    /// 读取网关对外地址设置；未设置过返回 `None`（调用方回落 `server.public_base_url`）。
    async fn get_agent_advertise_url(&self) -> StoreResult<Option<StoredAgentAdvertiseUrl>>;

    /// 写入/覆盖网关对外地址设置。
    async fn upsert_agent_advertise_url(
        &self,
        setting: &StoredAgentAdvertiseUrl,
    ) -> StoreResult<()>;

    /// 读取批量安装码策略；未设置过返回 `None`（生效值回落到部署配置）。
    async fn get_agent_install_policy(&self) -> StoreResult<Option<StoredAgentInstallPolicy>>;

    /// 写入/覆盖批量安装码策略。
    async fn upsert_agent_install_policy(
        &self,
        policy: &StoredAgentInstallPolicy,
    ) -> StoreResult<()>;

    // ── Agent 事实摘要与用途推断 ──

    /// 读取事实摘要；未上报过返回 `None`。
    async fn get_agent_fact_summary(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentFactSummary>>;

    /// 只读事实摘要的幂等键（`content_digest`）；未上报过返回 `None`。
    ///
    /// 为什么单独开一个：`get_agent_fact_summary` 会反序列化三个 JSON 列，而这些列
    /// 一旦损坏就返回 Err。判重路径只要摘要，不该被它卡死 —— 否则新摘要永远写不进去，
    /// 坏行也就无法被覆盖自愈。
    async fn get_agent_fact_summary_digest(&self, agent_id: &str) -> StoreResult<Option<String>>;

    /// 写入/覆盖事实摘要（一台一条）。
    ///
    /// 是否重复上报由调用方先查再决，本方法本身是**无条件覆盖**。
    async fn upsert_agent_fact_summary(&self, summary: &StoredAgentFactSummary) -> StoreResult<()>;

    /// 只刷留痕字段（`revision` / `observed_at` / `process_count` / `received_at` 与三个
    /// 展示字段），**不动**内容列与 `content_digest`。返回是否真的命中了行。
    ///
    /// 为什么单独开一个：`duplicate` 路径已经判定内容没变，此时重写整行（含三个 JSON 列）
    /// 纯属浪费；更重要的是，那会把「读坏列 → 拒绝写入」的自愈路径混进判重路径 ——
    /// 判重只该看一个 id，坏列不该把刷留痕也堵死。
    ///
    /// 返回 `false`（行不存在）说明行在判重与刷新之间被删了，调用方需要知晓。
    async fn touch_agent_fact_summary_marks(
        &self,
        agent_id: &str,
        marks: &AgentFactSummaryMarks,
    ) -> StoreResult<bool>;

    /// 读取最近一次采集预检的本机路径实测；没预检过返回 `None`。
    async fn get_agent_path_probe(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentPathProbe>>;

    /// 写入/覆盖一次预检的路径实测（一台一条）。无条件覆盖：新的实测就是权威。
    async fn upsert_agent_path_probe(&self, probe: &StoredAgentPathProbe) -> StoreResult<()>;

    /// 读取一次性调查的按 agent 授权；**`None` = 没有行（默认全关）**。
    async fn get_investigation_grant(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredInvestigationGrant>>;

    /// 写入/覆盖某台机器的允许集（页面上的“保存”）。
    async fn upsert_investigation_grant(&self, grant: &StoredInvestigationGrant)
    -> StoreResult<()>;

    /// 删掉某台机器的允许集 = **回到默认（全关）**（页面上的“恢复默认”）。
    async fn delete_investigation_grant(&self, agent_id: &str) -> StoreResult<()>;

    /// 读取某台机器的响应授权单；`None` = 从未签发过。
    ///
    /// 撤销是软删（`revoked_at` 非空），所以调用方必须自己判：只有
    /// `revoked_at.is_none()` 且时间在窗口内才算生效。
    async fn get_response_grant(&self, agent_id: &str) -> StoreResult<Option<StoredResponseGrant>>;

    /// 写入/覆盖某台机器的授权单（重新签发 = 覆盖并把 `revoked_at` 清空）。
    async fn upsert_response_grant(&self, grant: &StoredResponseGrant) -> StoreResult<()>;

    /// 撤销：打上 `revoked_at`，不删行（审计要能回答“谁什么时候撤的”）。
    /// 返回是否真的改到了行。
    async fn revoke_response_grant(&self, agent_id: &str, revoked_at: &str) -> StoreResult<bool>;

    /// 读一份执行结果；`None` = 还没收到（或这台机器没跑过这份计划）。
    async fn get_action_result(
        &self,
        agent_id: &str,
        action_id: &str,
    ) -> StoreResult<Option<StoredActionResult>>;

    /// 写入/覆盖一份执行结果（按 `(agent_id, action_id)` 幂等：重试不产生第二行）。
    async fn upsert_action_result(&self, result: &StoredActionResult) -> StoreResult<()>;

    /// 最近的执行结果（时间倒序）。
    ///
    /// 为什么需要列表：结果只在「发起页当次会话」里可见的话，刷新一次就再也找不回来了 ——
    /// 而结果恰恰是审计与复核要反复看的东西。上限由调用方夹紧，避免一次拉几百条大报文。
    async fn list_action_results(
        &self,
        agent_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<StoredActionResult>>;

    /// 把某条 `action_plan` 命令按执行结果**结单**，返回改了几行。
    ///
    /// 为什么要有：agent 只在「取走」时回报 `accepted`，执行完**不会**再有终态 ack
    /// （本地队列条目里没有 `command_id`）。结果上报到达时必须由网关把命令结单，
    /// 否则命令队列会永远显示「执行中」。
    ///
    /// 只改「属于该 agent、kind = action_plan、尚未终态、且 `params.meta.action_id` 匹配」
    /// 的那一条；已结单的不会被改写（迟到 / 重复的上报幂等）。
    async fn settle_action_plan_command(
        &self,
        agent_id: &str,
        action_id: &str,
        outcome: &str,
        detail: &str,
        acked_at: &str,
    ) -> StoreResult<u64>;

    /// 读这台机器全部日志源候选（**含**人工覆盖）。
    ///
    /// 不按 origin 分两次查：求值要的就是「覆盖在前、解析在后」的**一份**有序视图，
    /// 分两次只会让调用方自己拼排序，两处拼法迟早不一致。
    async fn list_agent_log_sources(&self, agent_id: &str) -> StoreResult<Vec<StoredLogSource>>;

    /// 写入/覆盖一条候选（`(agent_id, service, source_ref)` 唯一）。
    ///
    /// 覆盖与解析值用同一条路径写：差别只在 `origin` / `evidence`，不在存储形态 ——
    /// 否则「删掉覆盖回落到解析值」还得跨两张表做合并。
    async fn upsert_agent_log_source(&self, source: &StoredLogSource) -> StoreResult<()>;

    /// 删一条**人工覆盖**；返回是否真的删掉了。
    ///
    /// 只删 `origin = override`：解析值要留着（删覆盖即回落，不必重采）。
    async fn delete_agent_log_source(
        &self,
        agent_id: &str,
        service: &str,
        source_ref: &str,
    ) -> StoreResult<bool>;

    /// 删某服务的全部候选，返回删除行数（`DELETE …/{service}` 不带 `source_ref` 时用）。
    async fn delete_agent_log_sources(&self, agent_id: &str, service: &str) -> StoreResult<u64>;

    /// 用这次上报的候选**替换**该 agent 的全部自动解析行（`origin = agent`），返回写入行数。
    ///
    /// 为什么是替换而不是 upsert：上报是**覆盖式全集** ——
    /// 上次有、这次没有的实例就是「进程已经没了」，留着会让网关一直按一个不存在的目录派活。
    /// **人工覆盖（`origin = override`）不动**：它是人的显式意图，不该被一轮解析抹掉。
    async fn replace_agent_log_sources(
        &self,
        agent_id: &str,
        sources: &[StoredLogSource],
    ) -> StoreResult<usize>;

    /// 读这台机器的全部**自定义采集目录**（按 `source_id` 稳定排序）。
    async fn list_agent_custom_log_sources(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<StoredCustomLogSource>>;

    /// 写入/覆盖一条自定义采集目录（`(agent_id, source_id)` 唯一）。
    async fn upsert_agent_custom_log_source(
        &self,
        source: &StoredCustomLogSource,
    ) -> StoreResult<()>;

    /// 删一条自定义采集目录；返回是否真的删掉了。
    async fn delete_agent_custom_log_source(
        &self,
        agent_id: &str,
        source_id: &str,
    ) -> StoreResult<bool>;

    /// 读取用途建议；未算过返回 `None`。
    async fn get_purpose_suggestion(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredPurposeSuggestion>>;

    /// 写入/覆盖用途建议（一台一条）。
    async fn upsert_purpose_suggestion(
        &self,
        suggestion: &StoredPurposeSuggestion,
    ) -> StoreResult<()>;

    /// 删除用途建议，返回是否删掉了东西。
    ///
    /// 新事实确实不该产出建议时（无规则册命中且无基线）用它：留着照旧事实算出的
    /// 旧结论比没有结论更误导。
    async fn clear_purpose_suggestion(&self, agent_id: &str) -> StoreResult<bool>;

    /// 读取人工判定；未判定返回 `None`。
    async fn get_agent_classification(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentClassification>>;

    /// 写入/覆盖人工判定（一台一条）。
    async fn upsert_agent_classification(
        &self,
        classification: &StoredAgentClassification,
    ) -> StoreResult<()>;

    /// 机队用途覆盖度：总台数 / 已判定台数 / 各类别台数。
    async fn purpose_coverage(&self) -> StoreResult<PurposeCoverageCounts>;

    /// 写入/覆盖一份常驻工作（`work_id` 为主键）。
    ///
    /// 落库形状直接就是契约类型 `StandingWork`：库里的列与它一一对应，
    /// 再造一层 `Stored*` 只会多一个会漂移的映射。「更新」也走这里（同一 `work_id`）。
    async fn save_standing_work(&self, work: &StandingWork) -> StoreResult<()>;

    /// 按 `work_id` 读一份常驻工作。
    async fn get_standing_work(&self, work_id: &str) -> StoreResult<Option<StandingWork>>;

    /// 某台 Agent 的**全部**常驻工作（含暂停/被取代/已撤回 —— 留痕要看得到）。
    async fn list_standing_work(&self, agent_id: &str) -> StoreResult<Vec<StandingWork>>;
    /// 落库 / 读取选中依据（D6）：G1 授权/重新授权时写，审计与页面查询读。
    async fn save_standing_work_basis(
        &self,
        work_id: &str,
        basis: &wist_contracts::work::SelectionBasis,
        updated_at: &str,
    ) -> StoreResult<()>;
    async fn get_standing_work_basis(
        &self,
        work_id: &str,
    ) -> StoreResult<Option<wist_contracts::work::SelectionBasis>>;

    /// **所有在跑**的常驻工作（`active` / `paused`）：目录版本对齐要跨 Agent 扫。
    /// 已撤回 / 已取代是审计历史，不参与对齐。
    async fn list_effective_standing_work(&self) -> StoreResult<Vec<StandingWork>>;

    /// 读取采集运行时设置（D6）；`None` = 还没在管理面设置过（回落到启动配置）。
    async fn get_collection_settings(&self) -> StoreResult<Option<StoredCollectionSettings>>;

    /// 写入/覆盖采集运行时设置（D6 单例行）。
    async fn save_collection_settings(
        &self,
        settings: &StoredCollectionSettings,
    ) -> StoreResult<()>;

    /// 读取暴露面网络暴露等级设置；`None` = 未配置（报告 `threat_level = unknown`）。
    async fn get_exposure_settings(&self) -> StoreResult<Option<StoredExposureSettings>>;

    /// 写入/覆盖暴露面网络暴露等级设置（单例行）。
    async fn save_exposure_settings(&self, settings: &StoredExposureSettings) -> StoreResult<()>;

    /// 清除暴露面网络暴露等级设置（回到未配置）。
    async fn clear_exposure_settings(&self) -> StoreResult<()>;

    /// 读取办公灯塔运行态开关；`None` = 尚未设置（默认开启）。
    async fn get_light_settings(&self) -> StoreResult<Option<StoredLightSettings>>;

    /// 写入/覆盖办公灯塔运行态开关（单例行）。
    async fn save_light_settings(&self, settings: &StoredLightSettings) -> StoreResult<()>;

    /// 读取全部租户敏感度策略下限（D9，按内容形态）。
    async fn list_sensitivity_tenant_overrides(
        &self,
    ) -> StoreResult<Vec<StoredSensitivityTenantOverride>>;

    /// 写入/覆盖一个内容形态的策略档下限（D9，只收紧）。
    async fn save_sensitivity_tenant_override(
        &self,
        row: &StoredSensitivityTenantOverride,
    ) -> StoreResult<()>;

    /// 写入/覆盖一份一次性工作（`work_id` 为主键）。
    async fn save_one_shot_work(&self, work: &StoredOneShotWork) -> StoreResult<()>;

    /// 按 `work_id` 读一份一次性工作。
    async fn get_one_shot_work(&self, work_id: &str) -> StoreResult<Option<StoredOneShotWork>>;

    /// 某 Agent 的**全部**一次性工作（含终态 —— 快照要筛，审计要全）。
    async fn list_one_shot_work(&self, agent_id: &str) -> StoreResult<Vec<StoredOneShotWork>>;

    /// **所有**未了结的一次性工作（跨 Agent）：到期判定要一次扫全机队。
    ///
    /// 为什么不按 agent 逐个扫：到期是工作自己的属性，不是「agent 来问了」的属性 ——
    /// agent 掉线时恰恰是这活最可能卡住的时候，那时没有 poll 可搭。
    async fn list_outstanding_one_shot_work(&self) -> StoreResult<Vec<StoredOneShotWork>>;

    /// 把一件**仍未了结**的一次性工作推入终态，返回是否真的推了。
    ///
    /// 为什么是条件更新（`WHERE status NOT IN 终态`）而不是「先读后写」：到期扫描与
    /// agent 的结果上报是两条会交错的路径 —— 列表读出来到现在，agent 可能刚把 `succeeded`
    /// 报进来。一条原子 UPDATE 就不会把 agent 报的终态覆盖成 `expired`：
    /// 「它成了」比「它超时了」更可信，抹掉它只会让页面与结果记录互相打脸。
    async fn terminate_outstanding_one_shot_work(
        &self,
        work_id: &str,
        status: &str,
    ) -> StoreResult<bool>;

    /// 写工作确认回执（一份工作一条，覆盖旧的）。
    async fn upsert_work_ack(&self, ack: &StoredWorkAck) -> StoreResult<()>;

    /// 读某份工作的确认回执；从未确认过返回 `None`（那就是漂移）。
    async fn get_work_ack(&self, work_id: &str) -> StoreResult<Option<StoredWorkAck>>;

    /// 写一次性工作的执行结果（一份工作一条，覆盖旧的）。
    async fn upsert_work_result(&self, result: &StoredWorkResult) -> StoreResult<()>;

    /// 读某份工作的执行结果；从未上报过返回 `None`。
    async fn get_work_result(&self, work_id: &str) -> StoreResult<Option<StoredWorkResult>>;

    /// 授权序号自增并返回新值（首次从 1 开始）。
    async fn next_work_sequence(&self, agent_id: &str, updated_at: &str) -> StoreResult<i64>;

    /// 读授权序号；从未授权过任何工作时返回 0。
    async fn work_sequence(&self, agent_id: &str) -> StoreResult<i64>;

    // ── 选择类 label 的手工覆盖 ──

    /// 某台 agent 的选择类 label 手工覆盖；没有行返回 `None`（= 没有覆盖）。
    async fn get_agent_metrics_labels(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentMetricsLabels>>;

    // ── 平台为这台主机指定的网卡（全流量面）──

    /// 这台主机要采全流量的那张网卡；没配返回 `None`（那个单元今天不派）。
    async fn get_agent_flow_interface(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentFlowInterface>>;

    /// 写入/覆盖一台主机的网卡（幂等：同一 agent 再写即覆盖）。
    async fn upsert_agent_flow_interface(
        &self,
        record: &StoredAgentFlowInterface,
    ) -> StoreResult<()>;

    /// 删除一台主机的网卡配置；返回是否真删了行。
    async fn delete_agent_flow_interface(&self, agent_id: &str) -> StoreResult<bool>;

    /// 写入/覆盖一台 agent 的覆盖值（整表替换：调用方先把上一版的键合并好）。
    async fn upsert_agent_metrics_labels(
        &self,
        labels: &StoredAgentMetricsLabels,
    ) -> StoreResult<()>;

    // ── 灰度发布计划 ──

    /// 写入/覆盖一份灰度发布计划（`plan_id` 为主键）。
    async fn save_rollout_plan(&self, plan: &StoredRolloutPlan) -> StoreResult<()>;

    /// 按 `plan_id` 读一份灰度发布计划。
    async fn get_rollout_plan(&self, plan_id: &str) -> StoreResult<Option<StoredRolloutPlan>>;

    /// 全部灰度发布计划（按创建时间倒序，供管理面列表）。
    async fn list_rollout_plans(&self) -> StoreResult<Vec<StoredRolloutPlan>>;

    /// 写/覆盖一条计划条目（`plan_id` + `target_id` 为主键）。
    async fn upsert_rollout_plan_entry(&self, entry: &StoredRolloutPlanEntry) -> StoreResult<()>;

    /// 某计划的全部条目。
    async fn list_rollout_plan_entries(
        &self,
        plan_id: &str,
    ) -> StoreResult<Vec<StoredRolloutPlanEntry>>;

    /// 按 `work_id` 找计划条目（结果上报回填用）；不是计划物化出来的工作返回 `None`。
    async fn find_rollout_plan_entry_by_work(
        &self,
        work_id: &str,
    ) -> StoreResult<Option<StoredRolloutPlanEntry>>;

    /// 满足同一过滤条件的 Agent 总数（分页用）。
    async fn count_agents(&self, query: &AgentQuery) -> StoreResult<u64>;

    async fn list_agent_ids(&self) -> StoreResult<Vec<String>>;

    async fn list_agent_instances(&self, agent_id: &str) -> StoreResult<Vec<StoredAgentInstance>>;

    /// 入队一条命令；返回后它就在待下发集里（除非立刻被覆盖）。
    ///
    /// `replace_pending_same_kind = true` 时，同 `(agent, kind)` 的未确认命令会被标成
    /// `superseded` —— 用于「重复点击只保留最后一次」的幂等命令（如重采）。
    async fn enqueue_agent_command(
        &self,
        command: &StoredAgentCommand,
        replace_pending_same_kind: bool,
    ) -> StoreResult<()>;

    /// 待下发（未确认）的命令，按 `requested_at_ms` 升序。
    async fn list_pending_agent_commands(
        &self,
        agent_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<StoredAgentCommand>>;

    /// 某台 agent 某种 kind 在待执行窗口内的未确认命令（按 `requested_at_ms` 升序）。
    ///
    /// 调查用它在两个地方：G4 在飞闸（第一条 = 在飞，其余 = 排队等待），
    /// 以及投递时的串行化（同一时刻只把最早一条调查交给 agentd）。
    async fn list_pending_agent_commands_of_kind(
        &self,
        agent_id: &str,
        kind: &str,
        requested_after_ms: i64,
    ) -> StoreResult<Vec<StoredAgentCommand>>;

    /// 把超过待执行窗口、仍未确认的命令标成 `expired`（不再下发）。
    ///
    /// 只靠 agent 侧 stale 不够：旧 agent 根本不解析回执，命令会每 3s 被重发一次、永不结束。
    async fn expire_pending_agent_commands(
        &self,
        agent_id: &str,
        requested_before_ms: i64,
        expired_at: &str,
    ) -> StoreResult<u64>;

    /// 记录 agent 回传的执行结果；只在该 `command_id` 仍属于该 Agent 时生效。
    ///
    /// `outcome = accepted` 是**阶段回报**（已取走、正在执行）：只写 `claimed_at`，
    /// 不写 `acked_at` —— 命令仍在待下发集合里，终态（succeeded / failed / …）到达时
    /// 才收口。其余 `outcome` 都是终态。
    ///
    /// 返回 `false` = 命令已被覆盖 / 已确认过（正常竞态，不报错）。
    async fn ack_agent_command(
        &self,
        agent_id: &str,
        command_id: &str,
        acked_at: &str,
        outcome: &str,
        detail: &str,
    ) -> StoreResult<bool>;

    /// 某类命令最近一条（管理面回显：执行结果 / 是否已确认）。
    async fn get_latest_agent_command(
        &self,
        agent_id: &str,
        kind: &str,
    ) -> StoreResult<Option<StoredAgentCommand>>;

    /// 按 `command_id` 读一条命令（跨 agent 唯一）。
    ///
    /// 中心下发的幂等判断用它：同一个 id 二次到达时要先比「是不是同一条命令」——
    /// 一致就幂等返回，不一致就 409，而不是又入一行。
    async fn get_agent_command(&self, command_id: &str) -> StoreResult<Option<StoredAgentCommand>>;

    /// 某台 agent 是否还有该 kind 的**未确认**命令（`exclude_command_id` 用于自查重试）。
    ///
    /// 中心铸号的调用**不取代**同 kind 的未确认命令，所以需要一个显式的在飞闸（设计 §5.1 G4）。
    ///
    /// `requested_after_ms` 是**待执行窗口**的下界：比它更早的行已经过了网关的下发窗口
    /// （`PENDING_COMMAND_TTL_MS`），只是还没被 `expire_pending_agent_commands` 扫到 ——
    /// 那些行不能再当作「在飞」。不把这条写进查询的话，一台离线机器上一条老命令会
    /// 永久堵住后续下发（回收只跑在状态上报 / 管理面读取这两个入口上）。
    async fn has_pending_agent_command(
        &self,
        agent_id: &str,
        kind: &str,
        requested_after_ms: i64,
        exclude_command_id: Option<&str>,
    ) -> StoreResult<bool>;

    /// 某台 agent 在 `since_ms` 之后请求的某种 kind 命令（新 → 旧，最多 `limit` 条）。
    ///
    /// 机队视图里的「最近几条调查任务状态」用它 —— 状态本来就在网关上，
    /// 不为它新开一条拉取通道。
    async fn list_recent_agent_commands(
        &self,
        agent_id: &str,
        kind: &str,
        since_ms: i64,
        limit: usize,
    ) -> StoreResult<Vec<StoredAgentCommand>>;

    /// 命令队列（只读）：`agent_id = None` = 全机队；`state = None` = 全部。
    ///
    /// 队列态（`queued` / `claimed`）按**先到先执行**升序（页面上一眼看出谁是下一条），
    /// 终态（`acked` / `expired` / `superseded`）按新 → 旧。
    async fn list_agent_commands(
        &self,
        agent_id: Option<&str>,
        state: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<StoredAgentCommand>>;

    /// 队列计数（过滤口径同 [`Store::list_agent_commands`]）。
    async fn count_agent_commands(
        &self,
        agent_id: Option<&str>,
        state: Option<&str>,
    ) -> StoreResult<u64>;

    // ── 执行计划的审批与签发（E3 / 响应能力 B 线）──

    /// 新建一张审批单（`approval_id` 唯一），已存在时**报错**。
    ///
    /// 业务路径不要用它判重 —— 用 [`Self::try_insert_action_approval`]，
    /// 否则「id 撞了」会变成 500。本方法只给“必须插入”的场合（测试种子）用。
    async fn insert_action_approval(&self, approval: &StoredActionApproval) -> StoreResult<()>;

    /// 新建一张审批单；`approval_id` 已存在时返回 `Ok(false)` 而不是报错。
    ///
    /// 为什么要这个方法：审批单 id 带时间戳，极端情况下（同一微秒内两次提交）
    /// 会撞主键。撞了应当**换一个 id 重试**，而不是给调用方一个 500。
    async fn try_insert_action_approval(
        &self,
        approval: &StoredActionApproval,
    ) -> StoreResult<bool>;

    /// 按 id 读审批单；不存在返回 `None`。
    async fn get_action_approval(
        &self,
        approval_id: &str,
    ) -> StoreResult<Option<StoredActionApproval>>;

    /// 审批单列表：`agent_id = None` = 全机队，按新 → 旧。
    async fn list_action_approvals(
        &self,
        agent_id: Option<&str>,
    ) -> StoreResult<Vec<StoredActionApproval>>;

    /// 写/改一票（`(approval_id, approver)` 冲突时覆盖：改主意不是多一票）。
    async fn upsert_action_approval_vote(&self, vote: &StoredActionApprovalVote)
    -> StoreResult<()>;

    /// 某张审批单的全部投票（按人排序）。
    async fn list_action_approval_votes(
        &self,
        approval_id: &str,
    ) -> StoreResult<Vec<StoredActionApprovalVote>>;

    /// 推进审批单状态；只写 `status` / `approved_at`。返回是否命中。
    async fn set_action_approval_status(
        &self,
        approval_id: &str,
        status: &str,
        approved_at: Option<&str>,
    ) -> StoreResult<bool>;

    /// 写入签发后的完整计划（含 attestation）。返回是否命中（且此前未签发）。
    async fn set_action_approval_issued(
        &self,
        approval_id: &str,
        issued_plan_json: &str,
    ) -> StoreResult<bool>;

    /// 撤回「已签发」标记（把 `issued_plan_json` 置回 NULL）。
    ///
    /// 只给**入队失败的回滚**用：签发与下发是两步，中间失败时必须把标记退回去 ——
    /// 否则审批单永久显示「已签发」而机器什么都没收到，重签又会被 `approval_already_issued` 拒。
    async fn clear_action_approval_issued(&self, approval_id: &str) -> StoreResult<bool>;

    /// 登记一把审批公钥（外部签发）。同 `key_id` 重复导入 = 覆盖公钥（轮换）。
    ///
    /// `reactivate` 语义：**只有它为 true 才会把已吊销的行清回生效**。不用「裸 upsert」是因为
    /// 吊销往往是一次安全事件 —— 不能因为一次重试/一张旧页面的提交就把撤销掉。
    /// 它在 SQL 里判定（而不是先读后写），所以「读到的还没吊销、写的瞬间被吊销」
    /// 这种竞态也不会把吊销撤回去。
    async fn upsert_approver_key(
        &self,
        key: &StoredApproverKey,
        reactivate: bool,
    ) -> StoreResult<()>;

    /// 全部审批公钥（含已吊销的，审计要看）。按 `added_at` 排序。
    async fn list_approver_keys(&self) -> StoreResult<Vec<StoredApproverKey>>;

    /// 按 `key_id` 取一把；`None` = 没登记过。
    async fn get_approver_key(&self, key_id: &str) -> StoreResult<Option<StoredApproverKey>>;

    /// 吊销：打上 `revoked_at`，不删行（审计要能回答「什么时候被谁撤的」）。
    /// 返回是否真的改到了行。
    async fn revoke_approver_key(&self, key_id: &str, revoked_at: &str) -> StoreResult<bool>;

    /// 某台 agent 在 `since_ms` 之后**入门过**多少条某种 kind 的命令（含已被覆盖/已确认）。
    ///
    /// 为什么数“入门”而不是“执行完成”：额度要拦的是**发起动作**（连点、脚本误触），
    /// 而不是成果；已确认的也不回退名额。
    async fn count_agent_commands_since(
        &self,
        agent_id: &str,
        kind: &str,
        since_ms: i64,
    ) -> StoreResult<u64>;

    /// 某台 agent 在 `since_ms` 之后最早一条某种 kind 命令的 `requested_at_ms`。
    ///
    /// 配额响应里的 `reset_at`（最早一条滑出 1 小时窗口的时刻）靠它算出来；
    /// 没有记录返回 `None`（此时配额本来就没有消耗，也没有可重置的时间点）。
    async fn oldest_agent_command_since(
        &self,
        agent_id: &str,
        kind: &str,
        since_ms: i64,
    ) -> StoreResult<Option<i64>>;

    /// 写入最近一次状态上报；返回 `false` 表示该 Agent 不存在（不再静默丢弃）。
    async fn record_agent_status(&self, update: &AgentStatusUpdate<'_>) -> StoreResult<bool>;

    /// 回填机器画像（机器名 / `node_id` / `machine_id` / 网卡地址）。
    ///
    /// 只在字段非空时覆盖 —— 老版本 agentd / 本次没带，都不该把已知的画像擦掉。
    /// 返回 `false` 表示该 Agent 不存在。
    async fn record_agent_machine_profile(
        &self,
        update: &AgentMachineProfileUpdate<'_>,
    ) -> StoreResult<bool>;

    /// 轮换凭据；返回 `false` 表示校验未通过（Agent/实例/当前凭据不匹配或已非 active）。
    async fn renew_agent_credential(&self, request: &RenewCredential<'_>) -> StoreResult<bool>;

    /// 吊销凭据（按 agent_id + credential_id 精确定位）。
    async fn revoke_agent_credential(
        &self,
        agent_id: &str,
        credential_id: &str,
    ) -> StoreResult<bool>;

    // ── 知识库内容包（设计 §6.1）──

    /// 录入一个包（幂等 upsert）：同一个 `package_id` 重复录入落同一行。
    async fn upsert_knowledge_package(&self, package: &StoredKnowledgePackage) -> StoreResult<()>;

    async fn knowledge_package(
        &self,
        package_id: &str,
    ) -> StoreResult<Option<StoredKnowledgePackage>>;

    /// 录入过的包，最近优先（管理面历史列表）。
    async fn list_knowledge_packages(&self) -> StoreResult<Vec<StoredKnowledgePackage>>;

    /// 当前生效指针。从未激活过返回 `None` —— 那是「空载」，不是错误（设计 §8.5）。
    async fn knowledge_active(&self) -> StoreResult<Option<StoredKnowledgeActive>>;

    /// 切生效指针：`generation` 在上一次基础上 +1，并写一条审计，**单事务**。
    /// 返回切换后的指针（调用方据此换内存里的那一份）。
    async fn activate_knowledge(
        &self,
        activation: &KnowledgeActivation<'_>,
    ) -> StoreResult<StoredKnowledgeActive>;

    /// 切换留痕，最近优先（管理面展示“谁什么时候把内容切到了哪一版”）。
    async fn list_knowledge_activations(
        &self,
        limit: u64,
    ) -> StoreResult<Vec<StoredKnowledgeActivation>>;

    // ── 端点安全基线内容包（B2）──

    async fn upsert_baseline_package(&self, package: &StoredBaselinePackage) -> StoreResult<()>;

    async fn baseline_package(
        &self,
        package_id: &str,
    ) -> StoreResult<Option<StoredBaselinePackage>>;

    async fn list_baseline_packages(&self) -> StoreResult<Vec<StoredBaselinePackage>>;

    async fn baseline_active(&self) -> StoreResult<Option<StoredBaselineActive>>;

    /// 切基线生效指针：`generation` 在上一次基础上 +1，并写一条审计，**单事务**。
    async fn activate_baseline(
        &self,
        activation: &BaselineActivation<'_>,
    ) -> StoreResult<StoredBaselineActive>;

    async fn list_baseline_activations(
        &self,
        limit: u64,
    ) -> StoreResult<Vec<StoredBaselineActivation>>;

    /// 基线验签公钥（单例；`None` = 还没录入/同步过，导入会被拒绝）。
    async fn baseline_trust_anchor(&self) -> StoreResult<Option<StoredBaselineTrustAnchor>>;

    /// 录入 / 轮换基线验签公钥（覆盖单例行）。
    async fn upsert_baseline_trust_anchor(
        &self,
        anchor: &StoredBaselineTrustAnchor,
    ) -> StoreResult<()>;

    /// 写入 / 覆盖某 agent × baseline 的最新状态（`(agent_id, baseline_id)` 主键）。
    async fn upsert_baseline_status(&self, status: &StoredBaselineStatus) -> StoreResult<()>;

    /// 最新状态列表：可选按 `baseline_id` 过滤（空 = 全部）。
    async fn list_baseline_statuses(
        &self,
        baseline_id: Option<&str>,
    ) -> StoreResult<Vec<StoredBaselineStatus>>;

    /// 追加一条状态变化 / 漂移 / 失败事件，返回新行 id。
    async fn append_baseline_event(&self, event: &StoredBaselineEvent) -> StoreResult<i64>;

    /// 事件历史：可按 `agent_id` / `baseline_id` 过滤，时间倒序，`limit` 生效。
    async fn list_baseline_events(
        &self,
        agent_id: Option<&str>,
        baseline_id: Option<&str>,
        limit: u64,
    ) -> StoreResult<Vec<StoredBaselineEvent>>;

    /// **谁还锁在旧版目录**：按 `catalog_version` 分组统计常驻工作数（设计 §8.3）。
    ///
    /// 换版**不追改**在跑的工作，它们继续按自己那一版展开 —— 所以“换完了还有多少在跑老目录”
    /// 必须看得见，否则清理旧包时就是盲删。
    async fn standing_work_catalog_versions(&self) -> StoreResult<Vec<(i64, u64)>>;
}

// ─────────────────────────────────────────────────────────────────────────────
// 旧版单文件 JSON 存储（仅用于一次性导入）
// ─────────────────────────────────────────────────────────────────────────────

/// 旧版 `state/wist-gateway-store.json` 的形状。
///
/// 只用于把已有部署的注册表导入 SQLite；导入后文件会被改名，不再被读取。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LegacyStoreSnapshot {
    pub enrollment_tokens: HashMap<String, StoredEnrollmentToken>,
    pub agents: HashMap<String, StoredAgentRegistration>,
}

/// 旧数据里缺 `token_id`（该字段是引入 SQLite 时才加的），按 hash 前缀补一个可审计 id。
pub fn legacy_token_id(token_hash: &str) -> String {
    let prefix: String = token_hash.chars().take(12).collect();
    format!("legacy-{prefix}")
}
