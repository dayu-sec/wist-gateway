//! **运行时态**（纯内存）：每 30 秒改写一次、且丢了下一次上报就能重建的数据。
//!
//! ## 为什么要有这一层
//!
//! 控制面里有两类数据，混在同一张 SQLite 里，会让写压力全压在一个**单写者**上：
//!
//! * **运行态**（本模块）：agent 心跳/画像/证书、网关自观测采样、gwlinkd 心跳。特点是
//!   「高频、可重建、丢几十秒就自动回来」。它们每 30 秒写一次库，把写锁占满：
//!   现场 7 台机器就是 ~65 个写事务/分钟，其中 ~56 个来自这里；而「先读后写」的延迟
//!   事务在 WAL 下会撞 `SQLITE_BUSY_SNAPSHOT`（错误码 517），把正常心跳变成 500。
//! * **决定与身份**（仍在 `Store`）：注册身份、凭据、吊销名单、常驻/一次性工作、工作
//!   序号、命令队列、知识库、审批与调查授权、事实摘要。这些「丢了就是丢了」，必须落库。
//!
//! 所以本模块只接管第一类。**重启即空是刻意的**：最多 30 秒（心跳周期）页面就恢复；
//! 而老库里的那份「最后已知值」仍会被 [`RuntimePlane::overlay`] 用上 —— 重启后页面不会
//! 先闪成空白，会先显示上一次已知值，直到新心跳把它盖掉。
//!
//! ## 边界（刻意的取舍）
//!
//! * **命令队列不在这里**：重启丢未执行命令是不可接受的（用户明确要求），它继续落库。
//! * **事实摘要不在这里**：单条上报可达 MB 级（进程/包清单上限 1 万条），1000 台就是 GB
//!   级内存；它留在库里。
//! * **单副本**：内存态按进程。控制面本来就假定单实例（docker-compose 一个 gateway）。
//!
//! ## 合并规则与库里的 SQL 语义**一一对应**
//!
//! 落库时那段 `ON CONFLICT ... DO UPDATE` 做的取舍，这里必须一模一样，否则「页面显示
//! 什么」会因为“搬进内存”而变化：
//!
//! * `local_work` / `uplink_state` / 三类能力：`None` **不清**上一次的值（旧版 agentd
//!   不带这个字段，不该把已知值擦掉）；
//! * `boot_id`：不存（它只服务实例历史，历史已随本次迁移下线）；
//! * 版本 / 内存 / CPU / 核数 / 延迟 / 策略版本 / 工作状态变化：**无条件覆盖**（包括
//!   `None`）—— 那是这一拍的实测，没有值就是没有；
//! * 机器画像（hostname / node_id / machine_id / ip_addresses）：空值不清；
//! * `started_at`：心跳**不动**它（它表示「这个实例从什么时候开始」，由注册那一行说了算）。
//!   于是 `last_seen_at == started_at` 仍然等价于「注册过但一次都没报过」，页面靠它区分。
//!
//! ## 容量
//!
//! * `agents` 只随机队规模增长，并在 `delete_agent` 时收缩（见 [`RuntimePlane::forget`]）；
//! * 两个轨迹环形都由保留窗口封顶（2 小时 / 30 秒一拍 ≈ 240 条）。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};

use crate::infra::{
    AgentMachineProfileUpdate, AgentStatusUpdate, StoredAgentCertificateStatus,
    StoredAgentRegistration, StoredGatewayLinkdHeartbeat, StoredGatewayLinkdStatus,
    StoredGatewaySelfStateSample,
};

/// 一台 agent 的运行时态。
///
/// 直接复用 [`StoredAgentRegistration`] 当容器：字段集合与读投影完全一致，就不用维护第二份
/// 类型（也不会出现“内存里加了字段、投影里忘了加”这种漂移）。`Default` = 还没上报过。
#[derive(Debug, Clone, Default)]
struct AgentRuntime {
    reported: StoredAgentRegistration,
    certificate: Option<StoredAgentCertificateStatus>,
    /// 机器画像**到过**（哪怕里面是空数组）：用来区分「这次报了 []」与「从来没报过」。
    profile_reported: bool,
    /// 上一次「清理过期命令」的时刻（ms）。见 [`RuntimePlane::claim_command_expiry`]。
    last_command_expiry_ms: i64,
}

/// 进程内的运行时态（单一实例，`Arc` 共享给两个监听与后台任务）。
#[derive(Debug, Default)]
pub struct RuntimePlane {
    agents: RwLock<HashMap<String, AgentRuntime>>,
    /// 网关自观测采样（环形，按 `at_seconds` 升序）。
    self_state: Mutex<VecDeque<StoredGatewaySelfStateSample>>,
    /// gwlinkd 当前态 + 心跳环形。
    linkd: Mutex<LinkdRuntime>,
}

#[derive(Debug, Default)]
struct LinkdRuntime {
    status: Option<StoredGatewayLinkdStatus>,
    history: VecDeque<StoredGatewayLinkdHeartbeat>,
}

impl RuntimePlane {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    // ── agent 运行态 ────────────────────────────────────────────────────────

    /// 记录一次状态上报（对应旧实现里 `record_agent_status` 的那段 SQL）。
    ///
    /// **不检查 agent 是否存在**：调用方已经过 `authenticate_agent`（证书身份验明 + 库里
    /// 有这行），再查一次只是把写路径变回读路径。
    pub fn record_status(&self, agent_id: &str, update: &AgentStatusUpdate<'_>) {
        let mut agents = self.agents.write().unwrap_or_else(|err| err.into_inner());
        let runtime = agents.entry(agent_id.to_string()).or_default();
        let reported = &mut runtime.reported;

        if reported.agent_id.is_empty() {
            reported.agent_id = agent_id.to_string();
        }
        if !update.instance_id.is_empty() {
            reported.instance_id = update.instance_id.to_string();
        }
        // `boot_id` 刻意不存：它只用于「实例历史」（`agent_instances` 多行），而运行态
        // 只保留**当前实例**；历史随本次迁移下线（没有 API 在读它）。
        // `started_at` 刻意不在这里改：它是「这个实例从什么时候开始」（注册/当前实例那一行），
        // 心跳只推进 `last_seen_at`。两者相等 = 注册过但一次都没报过（页面的判据）。
        if !update.version.is_empty() {
            reported.version = update.version.to_string();
        }
        if !update.last_seen_at.is_empty() {
            reported.last_seen_at = update.last_seen_at.to_string();
        }
        // 这一拍的实测：无条件覆盖（含 `None`）。
        reported.last_memory_bytes = update.memory_bytes;
        reported.last_cpu_percent = update.cpu_percent;
        reported.last_cpu_cores = update.cpu_cores;
        reported.last_admin_latency_ms = update.admin_latency_ms;
        reported.last_discovery_policy_version = update.discovery_policy_version;
        reported.work_state_changes = update.work_state_changes.clone();
        // 「没带就不清」的那几项（旧 agentd 不发这些字段）。
        if update.local_work.is_some() {
            reported.local_work = update.local_work.clone();
        }
        if update.uplink_state.is_some() {
            reported.uplink_state = update.uplink_state.clone();
        }
        if update.logs_capabilities.is_some() {
            reported.logs_capabilities = update.logs_capabilities.clone();
        }
        if update.investigation_capabilities.is_some() {
            reported.investigation_capabilities = update.investigation_capabilities.clone();
        }
        if update.exec_capabilities.is_some() {
            reported.exec_capabilities = update.exec_capabilities.clone();
        }
    }

    /// 记录自检能力（迁出通道）；`None` 不清上一次的值（与其它能力同口径）。
    pub fn record_self_check_capabilities(
        &self,
        agent_id: &str,
        capabilities: Option<&wist_contracts::capability_report::SelfCheckCapabilities>,
    ) {
        let Some(capabilities) = capabilities else {
            return;
        };
        let mut agents = self.agents.write().unwrap_or_else(|err| err.into_inner());
        let runtime = agents.entry(agent_id.to_string()).or_default();
        runtime.reported.self_check_capabilities = Some(capabilities.clone());
    }

    /// 记录事实抽取能力（迁出通道）；`None` 不清上一次的值（与其它能力同口径）。
    pub fn record_fact_extraction_capabilities(
        &self,
        agent_id: &str,
        capabilities: Option<&wist_contracts::capability_report::FactExtractionCapabilities>,
    ) {
        let Some(capabilities) = capabilities else {
            return;
        };
        let mut agents = self.agents.write().unwrap_or_else(|err| err.into_inner());
        let runtime = agents.entry(agent_id.to_string()).or_default();
        runtime.reported.fact_extraction_capabilities = Some(capabilities.clone());
    }

    /// 记录限时观测能力（迁出通道）；`None` 不清上一次的值（与其它能力同口径）。
    pub fn record_watch_flow_capabilities(
        &self,
        agent_id: &str,
        capabilities: Option<&wist_contracts::capability_report::WatchFlowCapabilities>,
    ) {
        let Some(capabilities) = capabilities else {
            return;
        };
        let mut agents = self.agents.write().unwrap_or_else(|err| err.into_inner());
        let runtime = agents.entry(agent_id.to_string()).or_default();
        runtime.reported.watch_flow_capabilities = Some(capabilities.clone());
    }

    /// 记录机器画像（旧实现里 `record_agent_machine_profile` 的那段 SQL：空值不清）。
    pub fn record_machine_profile(&self, update: &AgentMachineProfileUpdate<'_>) {
        let mut agents = self.agents.write().unwrap_or_else(|err| err.into_inner());
        let runtime = agents.entry(update.agent_id.to_string()).or_default();
        runtime.profile_reported = true;
        let reported = &mut runtime.reported;
        if reported.agent_id.is_empty() {
            reported.agent_id = update.agent_id.to_string();
        }
        if !update.node_id.is_empty() {
            reported.node_id = update.node_id.to_string();
        }
        if !update.hostname.is_empty() {
            reported.hostname = update.hostname.to_string();
        }
        if !update.machine_id.is_empty() {
            reported.machine_id = update.machine_id.to_string();
        }
        if let Some(ip_addresses) = update.ip_addresses
            && let Ok(parsed) = serde_json::from_str::<Vec<String>>(ip_addresses)
        {
            reported.ip_addresses = parsed;
        }
    }

    /// 记录客户端证书状态（旧实现里的 `agent_certificate_status` 行）。
    ///
    /// `last_renewal` 为 `None` 时**保留上一次**：旧 agentd / 本机台账一时读不到时，
    /// 不该把已经看到的续签记录丢掉（与之前的 `CASE WHEN excluded... IS NULL` 同义）。
    pub fn record_certificate(&self, status: &StoredAgentCertificateStatus) {
        let mut agents = self.agents.write().unwrap_or_else(|err| err.into_inner());
        let runtime = agents.entry(status.agent_id.clone()).or_default();
        let mut merged = status.clone();
        if merged.last_renewal.is_none() {
            merged.last_renewal = runtime
                .certificate
                .as_ref()
                .and_then(|previous| previous.last_renewal.clone());
        }
        runtime.certificate = Some(merged);
    }

    /// 把运行时态**叠加**到库里的那一行上（就地修改）。
    ///
    /// 库里的行是「**上一次落库时的最后已知值**」，此后不再因心跳而更新；内存里有更新值时
    /// 覆盖它。两者都没有的字段保持库里的值（重启后到第一次心跳之间那就是“上次已知”）。
    pub fn overlay(&self, agent: &mut StoredAgentRegistration) {
        let agents = self.agents.read().unwrap_or_else(|err| err.into_inner());
        let Some(runtime) = agents.get(&agent.agent_id) else {
            return;
        };
        let reported = &runtime.reported;
        if !reported.instance_id.is_empty() {
            agent.instance_id = reported.instance_id.clone();
        }
        if !reported.version.is_empty() {
            agent.version = reported.version.clone();
        }
        if !reported.last_seen_at.is_empty() {
            agent.last_seen_at = reported.last_seen_at.clone();
        }
        if reported.last_memory_bytes.is_some() {
            agent.last_memory_bytes = reported.last_memory_bytes;
        }
        if reported.last_cpu_percent.is_some() {
            agent.last_cpu_percent = reported.last_cpu_percent;
        }
        if reported.last_cpu_cores.is_some() {
            agent.last_cpu_cores = reported.last_cpu_cores;
        }
        if reported.last_admin_latency_ms.is_some() {
            agent.last_admin_latency_ms = reported.last_admin_latency_ms;
        }
        // 策略版本 / 工作状态变化是无条件覆盖的实测值：内存里出现过（哪怕已是 None 的
        // 语义）就以内存为准 —— 用 `Some` 判断会把「这一拍没有变化」误当成「没有上报」。
        if reported.last_seen_at.is_empty() {
            // 还没心跳过：整份运行态都不可信，别拿半份去盖。
        } else {
            agent.last_discovery_policy_version = reported.last_discovery_policy_version;
            agent.work_state_changes = reported.work_state_changes.clone();
        }
        if reported.local_work.is_some() {
            agent.local_work = reported.local_work.clone();
        }
        if reported.uplink_state.is_some() {
            agent.uplink_state = reported.uplink_state.clone();
        }
        if reported.logs_capabilities.is_some() {
            agent.logs_capabilities = reported.logs_capabilities.clone();
        }
        if reported.investigation_capabilities.is_some() {
            agent.investigation_capabilities = reported.investigation_capabilities.clone();
        }
        if reported.fact_extraction_capabilities.is_some() {
            agent.fact_extraction_capabilities = reported.fact_extraction_capabilities.clone();
        }
        if reported.self_check_capabilities.is_some() {
            agent.self_check_capabilities = reported.self_check_capabilities.clone();
        }
        if reported.watch_flow_capabilities.is_some() {
            agent.watch_flow_capabilities = reported.watch_flow_capabilities.clone();
        }
        if reported.exec_capabilities.is_some() {
            agent.exec_capabilities = reported.exec_capabilities.clone();
        }
        if !reported.hostname.is_empty() {
            agent.hostname = reported.hostname.clone();
        }
        if !reported.node_id.is_empty() {
            agent.node_id = reported.node_id.clone();
        }
        if !reported.machine_id.is_empty() {
            agent.machine_id = reported.machine_id.clone();
        }
        // 地址是**集合**：报过就可以是空的（网卡拔了）。用“报过没有”判断，而不是 `is_empty`。
        if runtime.profile_reported {
            agent.ip_addresses = reported.ip_addresses.clone();
        }
    }

    /// 把机器画像叠到**身份投影**上（指标端点等只要身份、不要整行注册的路径）。
    ///
    /// 与 [`Self::overlay`] 同口径：空值不盖，内存里没有就保留库里的“上次已知”。
    pub fn overlay_identity(&self, identity: &mut crate::infra::StoredAgentIdentity) {
        let agents = self.agents.read().unwrap_or_else(|err| err.into_inner());
        let Some(runtime) = agents.get(&identity.agent_id) else {
            return;
        };
        let reported = &runtime.reported;
        if !reported.hostname.is_empty() {
            identity.hostname = reported.hostname.clone();
        }
        if !reported.node_id.is_empty() {
            identity.node_id = reported.node_id.clone();
        }
        // 地址是集合：报过就可以是空的（网卡拔了）。与 `overlay` 同一判据。
        if runtime.profile_reported {
            identity.ip_addresses = reported.ip_addresses.clone();
        }
    }

    /// 最近一次上报的**实例 id**（`None` = 还没报过）。
    ///
    /// 凭据续期要用它做「实例必须匹配」的判断：`agents.current_instance_id` 已不再随心跳
    /// 落库（那是每个 30 秒一次的白写），所以库里那份可能停在旧值上 —— agentd 重启换
    /// 实例后，只看库会把正常续期拒成 401。
    pub fn instance_id(&self, agent_id: &str) -> Option<String> {
        let agents = self.agents.read().unwrap_or_else(|err| err.into_inner());
        agents
            .get(agent_id)
            .map(|runtime| runtime.reported.instance_id.clone())
            .filter(|value| !value.is_empty())
    }

    /// 证书状态（页面用）：内存里有就用内存的，否则 `None`（调用方可回落库里那份）。
    pub fn certificate(&self, agent_id: &str) -> Option<StoredAgentCertificateStatus> {
        let agents = self.agents.read().unwrap_or_else(|err| err.into_inner());
        agents.get(agent_id).and_then(|rt| rt.certificate.clone())
    }

    /// 上一次为这台机器清理过期命令的时刻（ms）。
    pub fn last_command_expiry_ms(&self, agent_id: &str) -> i64 {
        let agents = self.agents.read().unwrap_or_else(|err| err.into_inner());
        agents
            .get(agent_id)
            .map(|rt| rt.last_command_expiry_ms)
            .unwrap_or(0)
    }

    /// 记下「这次清理过了」并返回 `true`；距上次不足 `min_interval_ms` 时返回 `false`。
    ///
    /// 过期命令的 TTL 是 **60 分钟**，而心跳是 30 秒 —— 每拍都扫一遍纯属浪费写事务。
    pub fn claim_command_expiry(&self, agent_id: &str, now_ms: i64, min_interval_ms: i64) -> bool {
        let mut agents = self.agents.write().unwrap_or_else(|err| err.into_inner());
        let runtime = agents.entry(agent_id.to_string()).or_default();
        if now_ms.saturating_sub(runtime.last_command_expiry_ms) < min_interval_ms {
            return false;
        }
        runtime.last_command_expiry_ms = now_ms;
        true
    }

    /// 当前跟踪着的 agent 数（内存泄漏守卫：应当 ≈ 机队规模）。
    pub fn tracked_agents(&self) -> usize {
        let agents = self.agents.read().unwrap_or_else(|err| err.into_inner());
        agents.len()
    }

    /// 删掉一台 agent 的运行时态（删除 agent / 吊销后调用）。
    ///
    /// 不删的后果：同名 agent 重新注册时，页面会先显示上一段生命的版本/CPU/最后在线时间。
    pub fn forget(&self, agent_id: &str) {
        let mut agents = self.agents.write().unwrap_or_else(|err| err.into_inner());
        agents.remove(agent_id);
    }

    // ── 网关自观测轨迹（环形）──────────────────────────────────────────────

    /// 追加一条采样，并裁掉 `keep_after` 之前的旧样本（与旧实现的 INSERT + DELETE 同义）。
    pub fn append_self_state(&self, sample: &StoredGatewaySelfStateSample, keep_after: i64) {
        let mut ring = self
            .self_state
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        // 同一秒重复采样只留一条（旧实现靠主键 `ON CONFLICT DO NOTHING`）。
        // 不能只看队尾：时钟小幅回拨时同一秒可能不是紧邻的队尾。
        if ring.iter().any(|old| old.at_seconds == sample.at_seconds) {
            return;
        }
        ring.push_back(sample.clone());
        while ring.front().is_some_and(|old| old.at_seconds < keep_after) {
            ring.pop_front();
        }
    }

    /// 窗口内的采样（按时刻升序）。
    pub fn self_state_since(&self, since_seconds: i64) -> Vec<StoredGatewaySelfStateSample> {
        let ring = self
            .self_state
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        ring.iter()
            .filter(|sample| sample.at_seconds >= since_seconds)
            .cloned()
            .collect()
    }

    // ── gwlinkd 状态与心跳 ────────────────────────────────────────────────

    pub fn set_linkd_status(&self, status: &StoredGatewayLinkdStatus) {
        let mut linkd = self.linkd.lock().unwrap_or_else(|err| err.into_inner());
        linkd.status = Some(status.clone());
    }

    pub fn linkd_status(&self) -> Option<StoredGatewayLinkdStatus> {
        let linkd = self.linkd.lock().unwrap_or_else(|err| err.into_inner());
        linkd.status.clone()
    }

    /// 追加一条 gwlinkd 心跳并裁窗口（同一秒只留一条，与旧实现的主键去重同义）。
    pub fn append_linkd_heartbeat(&self, at_seconds: i64, state: &str, keep_after: i64) {
        let mut linkd = self.linkd.lock().unwrap_or_else(|err| err.into_inner());
        if !linkd.history.iter().any(|old| old.at_seconds == at_seconds) {
            linkd.history.push_back(StoredGatewayLinkdHeartbeat {
                at_seconds,
                state: state.to_string(),
            });
        }
        while linkd
            .history
            .front()
            .is_some_and(|old| old.at_seconds < keep_after)
        {
            linkd.history.pop_front();
        }
    }

    pub fn linkd_heartbeats_since(&self, since_seconds: i64) -> Vec<StoredGatewayLinkdHeartbeat> {
        let linkd = self.linkd.lock().unwrap_or_else(|err| err.into_inner());
        linkd
            .history
            .iter()
            .filter(|beat| beat.at_seconds >= since_seconds)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status<'a>(last_seen: &'a str) -> AgentStatusUpdate<'a> {
        AgentStatusUpdate {
            agent_id: "agent-1",
            instance_id: "inst-1",
            boot_id: "",
            version: "0.1.0",
            last_seen_at: last_seen,
            memory_bytes: Some(1024),
            cpu_percent: Some(1.0),
            cpu_cores: Some(4),
            admin_latency_ms: Some(5),
            discovery_policy_version: Some(7),
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            exec_capabilities: None,
        }
    }

    fn local_work() -> wist_contracts::local_work::AgentLocalWork {
        wist_contracts::local_work::AgentLocalWork {
            recorded_at: "2026-01-02T00:00:00Z".to_string(),
            gateway_sequence: 1,
            standing: Vec::new(),
            one_shot: Vec::new(),
            local_inputs: Vec::new(),
            metrics_interval_seconds: None,
        }
    }

    /// 心跳里**没带**的项不能把已知值擦掉（与落库那段 SQL 同口径）。
    #[tokio::test]
    async fn a_report_without_optional_fields_keeps_the_known_values() {
        let plane = RuntimePlane::new();
        let mut first = status("2026-01-02T00:00:00+00:00");
        first.local_work = Some(local_work());
        plane.record_status("agent-1", &first);

        // 第二拍不带 local_work（旧版 agentd 的形状），也不带 CPU 值。
        let mut second = status("2026-01-02T00:00:30+00:00");
        second.memory_bytes = None;
        plane.record_status("agent-1", &second);

        let mut agent = StoredAgentRegistration {
            agent_id: "agent-1".to_string(),
            ..Default::default()
        };
        plane.overlay(&mut agent);
        assert!(agent.local_work.is_some(), "没带 local_work 不该清掉已知值");
        assert_eq!(agent.last_seen_at, "2026-01-02T00:00:30+00:00");
        assert_eq!(
            agent.last_memory_bytes, None,
            "这一拍没报内存就不该留着旧值"
        );
        assert_eq!(agent.version, "0.1.0");
    }

    /// 心跳只推进 `last_seen_at`，不动 `started_at`（实例起点由注册那一行说了算）。
    #[tokio::test]
    async fn a_heartbeat_advances_last_seen_but_not_started_at() {
        let plane = RuntimePlane::new();
        plane.record_status("agent-1", &status("2026-01-02T00:00:00+00:00"));
        plane.record_status("agent-1", &status("2026-01-02T01:00:00+00:00"));
        let mut agent = StoredAgentRegistration {
            agent_id: "agent-1".to_string(),
            started_at: "2026-01-01T00:00:00+00:00".to_string(),
            ..Default::default()
        };
        plane.overlay(&mut agent);
        assert_eq!(agent.started_at, "2026-01-01T00:00:00+00:00");
        assert_eq!(agent.last_seen_at, "2026-01-02T01:00:00+00:00");
    }

    /// 重启后（内存空）页面显示库里的「上次已知值」，而不是空白。
    #[tokio::test]
    async fn an_empty_runtime_keeps_the_last_known_row() {
        let plane = RuntimePlane::new();
        let mut agent = StoredAgentRegistration {
            agent_id: "agent-1".to_string(),
            version: "0.0.9".to_string(),
            last_seen_at: "2026-01-01T00:00:00+00:00".to_string(),
            ..Default::default()
        };
        plane.overlay(&mut agent);
        assert_eq!(agent.version, "0.0.9");
        assert_eq!(agent.last_seen_at, "2026-01-01T00:00:00+00:00");
    }

    /// 删除 agent 后运行时态必须一起消失（否则重注册会看到上一段生命的数字）。
    #[tokio::test]
    async fn forget_drops_the_runtime_state() {
        let plane = RuntimePlane::new();
        plane.record_status("agent-1", &status("2026-01-02T00:00:00+00:00"));
        plane.forget("agent-1");
        let mut agent = StoredAgentRegistration {
            agent_id: "agent-1".to_string(),
            version: "0.0.9".to_string(),
            ..Default::default()
        };
        plane.overlay(&mut agent);
        assert_eq!(agent.version, "0.0.9");
        assert!(plane.certificate("agent-1").is_none());
    }

    /// 同一台机器反复上报只占一份运行态；删除后要收缩（内存泄漏守卫）。
    #[test]
    fn repeated_reports_track_one_entry_per_agent() {
        let plane = RuntimePlane::new();
        for _ in 0..50 {
            plane.record_status("agent-1", &status("2026-01-02T00:00:00+00:00"));
        }
        plane.record_status("agent-2", &status("2026-01-02T00:00:00+00:00"));
        assert_eq!(plane.tracked_agents(), 2);
        plane.forget("agent-1");
        assert_eq!(plane.tracked_agents(), 1);
    }

    /// 自观测轨迹是环形的：裁窗口 + 同秒去重（同类不要求紧邻 —— 时钟回拨）。
    #[tokio::test]
    async fn self_state_ring_prunes_and_dedupes() {
        let plane = RuntimePlane::new();
        for at in [100, 101, 100, 400] {
            plane.append_self_state(
                &StoredGatewaySelfStateSample {
                    at_seconds: at,
                    cpu_percent: None,
                    memory_bytes: None,
                    load_1m: None,
                    online_agents: 0,
                    disk_usage_percent: None,
                },
                300,
            );
        }
        let samples = plane.self_state_since(0);
        assert_eq!(
            samples.iter().map(|s| s.at_seconds).collect::<Vec<_>>(),
            vec![400],
            "300 之前的要被裁掉；非紧邻的同一秒也只留一条"
        );
    }

    /// gwlinkd 心跳同样环形 + 同秒去重。
    #[test]
    fn linkd_heartbeats_ring_prunes_and_dedupes() {
        let plane = RuntimePlane::new();
        for at in [100, 200, 200, 900] {
            plane.append_linkd_heartbeat(at, "Linked", 500);
        }
        let beats = plane.linkd_heartbeats_since(0);
        assert_eq!(
            beats.iter().map(|b| b.at_seconds).collect::<Vec<_>>(),
            vec![900]
        );
    }

    /// 三类能力 / `uplink_state` 同样是「没带不清」（旧版 agentd 不发这些字段）。
    #[tokio::test]
    async fn optional_reports_are_kept_when_a_later_report_omits_them() {
        use wist_contracts::capability_report::LogsCapabilities;

        let plane = RuntimePlane::new();
        let mut first = status("2026-01-02T00:00:00+00:00");
        first.logs_capabilities = Some(LogsCapabilities::default());
        plane.record_status("agent-1", &first);
        // 第二拍什么都没带。
        plane.record_status("agent-1", &status("2026-01-02T00:00:30+00:00"));

        let mut agent = StoredAgentRegistration {
            agent_id: "agent-1".to_string(),
            ..Default::default()
        };
        plane.overlay(&mut agent);
        assert!(
            agent.logs_capabilities.is_some(),
            "没带能力清单不该把已知值擦掉"
        );
    }

    /// 续期判据读的实例号来自内存（库里那份已不再随心跳更新）。
    #[test]
    fn instance_id_prefers_the_reported_instance() {
        let plane = RuntimePlane::new();
        assert_eq!(plane.instance_id("agent-1"), None);
        plane.record_status("agent-1", &status("2026-01-02T00:00:00+00:00"));
        assert_eq!(plane.instance_id("agent-1").as_deref(), Some("inst-1"));
        plane.forget("agent-1");
        assert_eq!(plane.instance_id("agent-1"), None);
    }

    /// 过期命令清理按最小间隔节流：TTL 60 分钟，没必要每 30 秒扫一次。
    #[test]
    fn command_expiry_is_throttled() {
        let plane = RuntimePlane::new();
        // 第一拍（距上次 0 很远）就要扫一次。
        assert!(plane.claim_command_expiry("agent-1", 60_000, 60_000));
        assert!(!plane.claim_command_expiry("agent-1", 90_000, 60_000));
        assert!(plane.claim_command_expiry("agent-1", 120_000, 60_000));
    }
}
