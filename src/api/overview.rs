use std::collections::{BTreeMap, HashMap, HashSet};

use axum::{
    Json,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::Serialize;

use crate::infra::victoria_metrics::query_json;
use crate::infra::{AgentQuery, AgentStatusMetricSample, StoredAgentRegistration};
use wist_control::types::{AgentRuntimeStatus, DateTime};
// 规范指标名 / label 键 / 单位换算的**唯一来源**：与 agentd（写入）和 center 共用。
// 曾经这两侧各写字符串，0.21 改名后读侧失联，页面曲线全空而两侧单测都能过。
use wist_metrics::names::{
    agent as agent_metric, label as metric_label, ratio_to_percent, seconds_to_millis,
};

use super::admin_auth::require_admin_bearer;
use super::admin_ops::cpu_percent_of_machine;
use super::{AdminRuntimeState, ApiState, rate_limit};

#[derive(Debug, Clone, Serialize, ::jumo_derive::Jumo)]
#[serde(rename_all = "camelCase")]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Status")]
pub struct AgentOverviewMetrics {
    pub total_agents: i64,
    pub online_agents: i64,
    pub unhealthy_agents: i64,
    pub last_seen_lag_seconds: i64,
}

#[derive(Debug, Clone, Serialize, ::jumo_derive::Jumo)]
#[serde(rename_all = "camelCase")]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Status")]
pub struct RecentOnlineRegisteredAgent {
    pub agent_id: String,
    pub instance_id: String,
    /// 机器名：页面主标题用它；agent_id 只作为排障/日志关联的次级标识。
    pub hostname: String,
    /// 机器级最近一次已知网卡地址（可能为空；新 agentd 才会报）。
    pub ip_addresses: Vec<String>,
    pub version: String,
    pub registered_at: DateTime,
    pub online_since: DateTime,
    pub online_duration_seconds: i64,
    pub source: RecentOnlineRegisteredAgentSource,
    pub memory_bytes: Option<u64>,
    /// 单核口径的进程 CPU 占比（100% = 占满一个核，可能 >100），只统计 agent 进程自身。
    pub cpu_percent: Option<f64>,
    /// 整机口径的 CPU 占比（0..100），由 `cpu_percent / cpu_cores` 派生；算不出时为 null。
    ///
    /// 缺省表示后端没测到，页面显示「—」而不是 0。
    pub cpu_percent_of_machine: Option<f64>,
    /// agent 所在机器的逻辑核数；缺省表示老版本 agentd 没报。
    pub cpu_cores: Option<u32>,
    pub admin_latency_ms: Option<u64>,
    pub metrics_history: Vec<AgentStatusMetricSample>,
    /// agentd 自观测里**不进趋势图**的三项补充读数（见 [`AgentSelfObservation`]）。
    #[serde(default)]
    pub self_observation: AgentSelfObservation,
}

/// agentd 自观测补充读数：与四个趋势指标（内存 / CPU / 核数 / Admin 延时）同源，
/// 但它们只需要「现在是多少」，所以**不**塞进 `metrics_history`。
///
/// 三个字段的来源各不相同，缺省含义也不同，页面不能一律当成 0：
/// - `uplink_metrics_failed_*` / `collect_targets` 来自 VictoriaMetrics（唯一写入者是
///   agentd 的指标帧），`None` / 空 = VM 里没有这条序列（老版本 agentd，或没配 VM）；
/// - `discovery_policy_version` 来自注册表上报（与「发现」页的 `applied_policy_version`
///   **同一个字段**），`None` = 这台 agent 还没拿到策略表（在用内建默认周期）。
#[derive(Debug, Clone, Default, Serialize, ::jumo_derive::Jumo)]
#[serde(rename_all = "camelCase")]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Status")]
pub struct AgentSelfObservation {
    /// 进程生命周期内「指标帧上送失败」累计次数（counter，agentd 重启归零）。
    pub uplink_metrics_failed_total: Option<u64>,
    /// 上面那个计数器在最近 1 小时内的增量。
    ///
    /// 为什么要有它：累计值单独看分不清「很久以前失败过 3 次」和「刚刚又失败了 3 次」，
    /// 而只有后者该进「需要关注」。计数器回退（agentd 重启）时，重启后的全部计数都算增量。
    pub uplink_metrics_failed_increase: Option<u64>,
    /// 最近一批采集记账：按 `target_kind × outcome` 的目标数。
    ///
    /// 空 = VM 里没有（老版本 agentd / 没配 VM）；某一项为 0 是 agentd **不发**该序列
    /// （见 `wist-agentd` 的 `build_collect_target_samples`：0 不上送），所以「没有 dropped
    /// 这一项」就是「最近没有丢弃」，不是丢数。
    #[serde(default)]
    pub collect_targets: Vec<AgentCollectTargetCount>,
    /// 本机**实际生效**的发现方向策略版本。
    pub discovery_policy_version: Option<i64>,
    /// FLOW（主机流记录）投递账。`None` = 这台 agent 没在采流（没授权 / 不是 tcp 输出 /
    /// 老版本 agentd），也可能是网关连不上 VM —— 两者都只能显示「不知道」。
    #[serde(default)]
    pub flow_delivery: Option<AgentFlowDelivery>,
}

/// FLOW 记录的投递账：采集 / 送达 / 在途 / 最终丢弃。
///
/// 为什么四个数缺一不可：只有「丢了多少」没有分母时，没人能判断这算不算事故。
/// 不变量（同一时刻）：`collected = sent + pending + dropped`；重发只在 `pending → sent`
/// 移动，**不进** `collected` —— 所以 `sent` 可能大于「本窗口写入下游的条数」，
/// 但绝不会把「丢了多少」算成负值。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ::jumo_derive::Jumo)]
#[serde(rename_all = "camelCase")]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Status")]
pub struct AgentFlowDelivery {
    /// 最近 1 小时采集到的记录条数（增量）。
    pub collected_increase: u64,
    /// 最近 1 小时真正送出去的条数（含重发成功）。
    pub sent_increase: u64,
    /// 其中有多少是靠**重发**救回来的。
    pub retried_increase: u64,
    /// 最近 1 小时**最终丢弃**的条数（溢出 + 过期 + 写了一半）。
    pub dropped_increase: u64,
    /// 此刻待发队列里还积了多少条（`Some(0)` = 已排空，`None` = 没有这条序列）。
    pub pending_records: Option<u64>,
    /// 此刻待发队列占用的字节数。
    pub pending_bytes: Option<u64>,
    /// 待发队列里最老一条的年龄（`s`）：它逼近下游回看窗口时，重发已经没有意义。
    pub pending_oldest_age_seconds: Option<u64>,
}

impl AgentFlowDelivery {
    /// 有没有一条**有意义**的读数。
    ///
    /// 为什么不能只看「序列存在没有」：新 agentd 对四个计数器与三个 gauge 都是**0 也发**
    /// （0 本身就是有意义的历史值 / 「队列空了」），所以一个根本没采过流的 agent 也会
    /// 报一堆 0。全 0 且在队也是空的，就不该在页面上冒出一个「采集 0、丢弃 0」的空块。
    pub fn is_empty(&self) -> bool {
        self.collected_increase == 0
            && self.sent_increase == 0
            && self.retried_increase == 0
            && self.dropped_increase == 0
            && self.pending_records.unwrap_or(0) == 0
    }
}

/// 采集记账的一项：`target_kind`（host / process / container / kafka / mysql / pg / doris）× `outcome`
/// （succeeded / failed / dropped）× 目标数。
#[derive(Debug, Clone, Serialize, ::jumo_derive::Jumo)]
#[serde(rename_all = "camelCase")]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Status")]
pub struct AgentCollectTargetCount {
    pub target_kind: String,
    pub outcome: String,
    pub count: u64,
}

/// 这条「最近上线 Agent」是真实注册的，还是没有真 Agent 时的空态演示数据。
///
/// 必须能区分（而不是靠 id 命名习惯去猜）：演示数据被读成真实资产，后果是运维去查一台不存在的机器。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ::jumo_derive::Jumo)]
#[serde(rename_all = "snake_case")]
#[jumo(kind = "state", domain = "Control", module = "Control.Agent.Status")]
pub enum RecentOnlineRegisteredAgentSource {
    Real,
    Example,
}

#[derive(Debug, Clone, Serialize, ::jumo_derive::Jumo)]
#[serde(rename_all = "camelCase")]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Status")]
pub struct AgentOverview {
    pub metrics: AgentOverviewMetrics,
    pub recent_online_agents: Vec<RecentOnlineRegisteredAgent>,
    pub abnormal_agents: Vec<AgentRuntimeStatus>,
}

pub async fn get_agent_overview(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    Json(agent_overview(&state).await).into_response()
}

/// 总览页「最近上线注册 Agent」一次最多给多少台。
///
/// 这里以前是 **6**：卡片列表被截断到 6 张，而左上角「已接入 Agent」的指标是对**全部** Agent 算的 ——
/// 于是 7 台的网关会出现「总数 7、下面只列 6」的矛盾，多出来的那台在总览页**根本看不到**（也没有
/// 任何提示说被截断了）。现在按「一页」给（与 Agent 列表的 `DEFAULT_AGENT_PAGE_LIMIT` 同量级），
/// 真正的截断由前端明说（少于总数时给出「去 Agent 机队看全部」）。
///
/// 保留上限的理由是这个端点喂的是一屏卡片网格（每张卡还带指标迷你趋势），不设界的话上千台机队
/// 会把一屏拖垮；100 台是「看得见全部常见机队」与「一屏放得下」的折中。
pub(crate) const OVERVIEW_RECENT_AGENT_LIMIT: usize = 100;

const ONLINE_WINDOW_SECONDS: i64 = 300;
const HISTORY_WINDOW_SECONDS: i64 = 3600;
const HISTORY_STEP_SECONDS: i64 = 30;

/// 网关自身重启前后的「维护窗口」。
///
/// 栈升级 / 重启时，网关先关再开，数据面（wparse）还要几十秒到两分钟才重新监听
/// 9000 —— 这段时间里**每台** agentd 都必然上送失败。它不是机器出问题，是我们自己
/// 重启，不能顶到「需要关注」的第一个位置上（现场看到的是「近 1 小时失败 14 次」）。
///
/// 窗口 = [启动前 60s（关机 / 升级），启动后 180s（数据面就绪）]。窗口内的
/// 样本既不计增量，也不做基线（见 [`merge_uplink_failure_range`]）。
const MAINTENANCE_QUIET_BEFORE_SECONDS: i64 = 60;
const MAINTENANCE_QUIET_AFTER_SECONDS: i64 = 180;

/// 本进程的维护窗口（Unix 秒区间，闭区间）。
pub(super) fn maintenance_quiet_window(boot_unix_seconds: i64) -> (i64, i64) {
    (
        boot_unix_seconds - MAINTENANCE_QUIET_BEFORE_SECONDS,
        boot_unix_seconds + MAINTENANCE_QUIET_AFTER_SECONDS,
    )
}

pub async fn agent_overview(state: &ApiState) -> AgentOverview {
    // 有意吞掉存储错误：总览页在存储不可用时降级为空列表，而不是整页 500。
    let agents = state
        .store
        .list_agents(&AgentQuery::default())
        .await
        .unwrap_or_default();
    let now = DateTime::now();

    // 总览指标对「全部 agent」计算，卡片列表另行截断到 `OVERVIEW_RECENT_AGENT_LIMIT`。
    let total_agents = agents.len() as i64;
    let online_agents = agents
        .iter()
        .filter(|agent| agent_is_online(&agent.last_seen_at, &now))
        .count() as i64;
    let last_seen_lag_seconds = agents
        .iter()
        .filter_map(|agent| DateTime::from_rfc3339(&agent.last_seen_at))
        .map(|last_seen| last_seen.seconds_until(&now))
        .max()
        .unwrap_or(0);

    let stored_agents = agents;
    let memory_agents = state
        .runtime
        .lock()
        .expect("runtime state poisoned")
        .recent_online_agents
        .clone();
    let mut recent_online_agents = recent_online_agents_from_store(stored_agents);
    for agent in memory_agents {
        if !recent_online_agents
            .iter()
            .any(|existing| existing.agent_id == agent.agent_id)
        {
            recent_online_agents.push(agent);
        }
    }
    recent_online_agents.sort_by(|left, right| right.registered_at.cmp(&left.registered_at));
    recent_online_agents.truncate(OVERVIEW_RECENT_AGENT_LIMIT);

    let agent_ids: Vec<String> = recent_online_agents
        .iter()
        .map(|agent| agent.agent_id.clone())
        .collect();
    let histories = agent_metrics_histories(
        &state.config.victoria_metrics_url,
        &agent_ids,
        // 自己的重启不该算到机器头上（见 `maintenance_quiet_window`）。
        Some(maintenance_quiet_window(state.boot_unix_seconds)),
    )
    .await;
    // 采集记账只取最新一点：每台最多 3 kind × 3 outcome = 9 条序列，塞进 1h × 30s 的
    // range 查询会把 100 台机队的响应放大到十万级样本点，而它只需要「现在是多少」。
    let collect_targets =
        agent_collect_targets(&state.config.victoria_metrics_url, &agent_ids).await;
    // 待发队列是**状态量**：只要「此刻」，走 instant query（与采集记账同一个理由）。
    let flow_pending = agent_flow_pending(&state.config.victoria_metrics_url, &agent_ids).await;
    for agent in &mut recent_online_agents {
        if let Some(history) = histories.samples.get(&agent.agent_id) {
            agent.metrics_history = history.clone();
        }
        if let Some(failure) = histories.uplink_failures.get(&agent.agent_id) {
            agent.self_observation.uplink_metrics_failed_total = Some(failure.total);
            agent.self_observation.uplink_metrics_failed_increase = Some(failure.increase);
        }
        if let Some(targets) = collect_targets.get(&agent.agent_id) {
            agent.self_observation.collect_targets = targets.clone();
        }
        let increase = histories.flow_delivery.get(&agent.agent_id);
        let pending = flow_pending.get(&agent.agent_id);
        let delivery = AgentFlowDelivery {
            collected_increase: increase.map_or(0, |value| value.collected),
            sent_increase: increase.map_or(0, |value| value.sent),
            retried_increase: increase.map_or(0, |value| value.retried),
            dropped_increase: increase.map_or(0, |value| value.dropped),
            pending_records: pending.and_then(|value| value.records),
            pending_bytes: pending.and_then(|value| value.bytes),
            pending_oldest_age_seconds: pending.and_then(|value| value.oldest_age_seconds),
        };
        if !delivery.is_empty() {
            agent.self_observation.flow_delivery = Some(delivery);
        }
    }

    AgentOverview {
        metrics: AgentOverviewMetrics {
            total_agents,
            online_agents,
            unhealthy_agents: 0,
            last_seen_lag_seconds,
        },
        recent_online_agents,
        abnormal_agents: Vec::new(),
    }
}

fn recent_online_agents_from_store(
    mut agents: Vec<StoredAgentRegistration>,
) -> Vec<RecentOnlineRegisteredAgent> {
    agents.sort_by(|left, right| right.last_seen_at.cmp(&left.last_seen_at));
    agents
        .into_iter()
        .map(|agent| {
            let registered_at =
                DateTime::from_rfc3339(&agent.registered_at).unwrap_or_else(DateTime::now);
            let online_since =
                DateTime::from_rfc3339(&agent.last_seen_at).unwrap_or_else(DateTime::now);
            let online_duration_seconds = registered_at.seconds_until(&online_since);
            let mut view = recent_online_registered_agent_at(
                &agent.agent_id,
                &agent.instance_id,
                &agent.hostname,
                agent.ip_addresses.clone(),
                &agent.version,
                registered_at,
                online_since,
                online_duration_seconds,
                RecentOnlineRegisteredAgentSource::Real,
                agent.last_memory_bytes,
                agent.last_cpu_percent,
                agent.last_cpu_cores,
                agent.last_admin_latency_ms,
            );
            // 策略版本走注册表而不是 VM：agentd 的指标帧与状态上报写的是**同一个**本机值
            // （`self_obs::discovery_policy_version` ↔ 状态上报的 `discovery_policy_version`），
            // 走注册表能与「发现」页的 `applied_policy_version` 保持同一来源，不会出现两页不一致。
            view.self_observation.discovery_policy_version = agent.last_discovery_policy_version;
            view
        })
        .collect()
}

pub fn record_recent_online_agent(
    runtime: &std::sync::Arc<std::sync::Mutex<AdminRuntimeState>>,
    agent_id: &str,
    instance_id: &str,
    version: &str,
    requested_at: &str,
) {
    let now = DateTime::now();
    let registered_at = DateTime::from_rfc3339(requested_at).unwrap_or_else(DateTime::now);
    let online_duration_seconds = registered_at.seconds_until(&now);
    let agent = recent_online_registered_agent_at(
        agent_id,
        instance_id,
        "",
        Vec::new(),
        version,
        registered_at,
        now,
        online_duration_seconds,
        RecentOnlineRegisteredAgentSource::Real,
        None,
        None,
        None,
        None,
    );
    let mut state = runtime.lock().expect("runtime state poisoned");
    state
        .recent_online_agents
        .retain(|existing| existing.agent_id != agent_id);
    state.recent_online_agents.insert(0, agent);
    state
        .recent_online_agents
        .truncate(OVERVIEW_RECENT_AGENT_LIMIT);
}

#[allow(clippy::too_many_arguments)]
fn recent_online_registered_agent_at(
    agent_id: &str,
    instance_id: &str,
    hostname: &str,
    ip_addresses: Vec<String>,
    version: &str,
    registered_at: DateTime,
    online_since: DateTime,
    online_duration_seconds: i64,
    source: RecentOnlineRegisteredAgentSource,
    memory_bytes: Option<u64>,
    cpu_percent: Option<f64>,
    cpu_cores: Option<u32>,
    admin_latency_ms: Option<u64>,
) -> RecentOnlineRegisteredAgent {
    RecentOnlineRegisteredAgent {
        agent_id: agent_id.to_string(),
        instance_id: instance_id.to_string(),
        hostname: hostname.to_string(),
        ip_addresses,
        version: version.to_string(),
        registered_at,
        online_since,
        online_duration_seconds,
        source,
        memory_bytes,
        cpu_percent,
        cpu_percent_of_machine: cpu_percent_of_machine(cpu_percent, cpu_cores),
        cpu_cores,
        admin_latency_ms,
        metrics_history: Vec::new(),
        self_observation: AgentSelfObservation::default(),
    }
}

/// 在线判据：`last_seen_at` 落在 `ONLINE_WINDOW_SECONDS` 内。
///
/// `pub(super)`：Agent 列表要用**同一份判据**标 `status`（不能一处算在线、一处写死 online）。
pub(super) fn agent_is_online(last_seen_at: &str, now: &DateTime) -> bool {
    let Some(last_seen) = DateTime::from_rfc3339(last_seen_at) else {
        return false;
    };
    (0..=ONLINE_WINDOW_SECONDS).contains(&last_seen.seconds_until(now))
}

/// 一次 range 查询的产物：四个趋势指标的样本 + 上送失败计数器的两个读数。
///
/// 两者共用同一次 HTTP 往返 —— 失败计数器每台只有 1 条序列，搭车比另起一次查询省一个
/// 往返；它**不**进 `AgentStatusMetricSample`（页面不画它的曲线，进样本只会让响应胖一圈）。
#[derive(Debug, Default)]
struct AgentMetricHistories {
    samples: HashMap<String, Vec<AgentStatusMetricSample>>,
    uplink_failures: HashMap<String, CounterReading>,
    flow_delivery: HashMap<String, FlowDeliveryIncreases>,
}

async fn agent_metrics_histories(
    vm_url: &str,
    agent_ids: &[String],
    quiet: Option<(i64, i64)>,
) -> AgentMetricHistories {
    let empty = AgentMetricHistories::default();
    if agent_ids.is_empty() {
        return empty;
    }

    // 一次拉取四个 agent 自身上报指标 + 上送失败计数器，再按 (agent, 时间戳) 对齐合并成历史样本。
    // 名字跟写入侧共用同一份常量（`wist-metrics`），不在这里手写字符串。
    //
    // `HISTORY` 是 wist-metrics 里被断言「恰好四项」的清单，不能往里加；额外要拉的名字在
    // 这里拼，漏了就是又一次「写侧有、读侧没有」的静默空白。
    let mut names: Vec<&str> = agent_metric::HISTORY.to_vec();
    names.push(agent_metric::UPLINK_METRICS_FAILED_TOTAL);
    // FLOW 投递账：四个计数器一起拉，页面才能同时给出「采了多少 / 发出去多少 / 丢了多少」。
    names.extend([
        agent_metric::FLOW_RECORDS_COLLECTED_TOTAL,
        agent_metric::FLOW_RECORDS_SENT_TOTAL,
        agent_metric::FLOW_UPLINK_RETRIED_RECORDS_TOTAL,
        agent_metric::FLOW_UPLINK_DROPPED_RECORDS_TOTAL,
    ]);
    let query = format!("{{__name__=~\"{}\"}}", names.join("|"));
    let now = chrono::Utc::now().timestamp();
    let start = (now - HISTORY_WINDOW_SECONDS).to_string();
    let end = now.to_string();
    let step = HISTORY_STEP_SECONDS.to_string();
    let range = match query_json(
        vm_url,
        "/api/v1/query_range",
        &[
            ("query", query.as_str()),
            ("start", start.as_str()),
            ("end", end.as_str()),
            ("step", step.as_str()),
        ],
    )
    .await
    {
        Ok(range) => range,
        Err(_) => return empty,
    };

    let wanted: HashSet<&str> = agent_ids.iter().map(String::as_str).collect();
    AgentMetricHistories {
        samples: merge_agent_metric_range(&range, &wanted),
        uplink_failures: merge_uplink_failure_range(&range, &wanted, quiet),
        flow_delivery: merge_flow_delivery_range(&range, &wanted, quiet),
    }
}

/// 一个计数器在查询窗口内的两个读数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct CounterReading {
    /// 窗口内最后一个采样点的累计值。
    pub total: u64,
    /// 窗口内的增量（计数器回退 = agentd 重启，重启后的全部计数都算增量）。
    pub increase: u64,
}

/// 从同一份 range 响应里抽出上送失败计数器，派生「累计 + 窗口内增量」。
///
/// 增量才是能进「需要关注」的信号：累计值在 agentd 重启后归零，单独看分不清
/// 「很久以前失败过 3 次」和「刚刚又失败了 3 次」。
///
/// `quiet` 是网关**自己的**维护窗口（`[start, end]`，Unix 秒）：窗口内的样本不计增量，
/// 也不当作基线 —— 重启前后的跳变全部落在窗口里，不把我们自己重启造成的失败报成机器故障。
pub(super) fn merge_uplink_failure_range(
    range: &serde_json::Value,
    wanted: &HashSet<&str>,
    quiet: Option<(i64, i64)>,
) -> HashMap<String, CounterReading> {
    merge_counter_range(
        range,
        agent_metric::UPLINK_METRICS_FAILED_TOTAL,
        wanted,
        quiet,
    )
}

/// 从 range 响应里抽出**某一个**计数器的序列，派生「累计 + 窗口内增量」。
///
/// 「回退算新增」的规则见 [`merge_uplink_failure_range`]：agentd 重启后计数器归零，
/// 如果按「归零后从头算」处理，重启前的失败会永远消失；按「全部算新增」则宁可多报。
fn merge_counter_range(
    range: &serde_json::Value,
    name: &str,
    wanted: &HashSet<&str>,
    quiet: Option<(i64, i64)>,
) -> HashMap<String, CounterReading> {
    let mut per_agent: HashMap<String, BTreeMap<i64, u64>> = HashMap::new();

    for item in range["data"]["result"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        if item["metric"]["__name__"].as_str().unwrap_or("") != name {
            continue;
        }
        let agent = item["metric"][metric_label::AGENT].as_str().unwrap_or("");
        if agent.is_empty() || !wanted.contains(agent) {
            continue;
        }
        let series = per_agent.entry(agent.to_string()).or_default();
        for pair in item["values"].as_array().cloned().unwrap_or_default() {
            let Some(pair) = pair.as_array() else {
                continue;
            };
            let Some(timestamp_ms) = pair
                .first()
                .and_then(|value| value.as_f64())
                .map(|value| (value * 1000.0) as i64)
            else {
                continue;
            };
            let Some(value) = pair.get(1).and_then(|value| value.as_str()) else {
                continue;
            };
            // 计数器是整数，VM 可能给 "3" 也可能给 "3.0"；负数不是合法计数，按 0 收。
            let Ok(parsed) = value.parse::<f64>() else {
                continue;
            };
            series.insert(timestamp_ms, parsed.max(0.0).round() as u64);
        }
    }

    per_agent
        .into_iter()
        .map(|(agent, series)| {
            let mut increase = 0u64;
            let mut previous: Option<u64> = None;
            let mut total = 0u64;
            let mut in_quiet = false;
            for (at, value) in &series {
                // 样本键是**毫秒**（上面按 `×1000` 归一过），窗口是秒。
                let in_window = quiet.is_some_and(|(start, end)| {
                    *at >= start.saturating_mul(1000) && *at <= end.saturating_mul(1000)
                });
                if in_window {
                    // 维护窗口：不计增量，也不留基线（重启前后的跳变全在这里）。
                    in_quiet = true;
                    previous = None;
                    total = *value;
                    continue;
                }
                if in_quiet {
                    // 窗口后的第一个样本只做新基线：它与窗口前的差值都发生在窗口里。
                    in_quiet = false;
                    previous = Some(*value);
                    total = *value;
                    continue;
                }
                if let Some(prev) = previous {
                    increase += if *value >= prev {
                        value - prev
                    } else {
                        // 回退 = 进程重启过：重启后的全部计数都是窗口内新增。
                        *value
                    };
                }
                previous = Some(*value);
                total = *value;
            }
            (agent, CounterReading { total, increase })
        })
        .collect()
}

/// FLOW 投递的四个计数器在窗口内的增量。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct FlowDeliveryIncreases {
    pub collected: u64,
    pub sent: u64,
    pub retried: u64,
    pub dropped: u64,
}

/// 从同一份 range 响应里抽出 FLOW 投递的四个计数器。
///
/// 四个数分开计才能回答「到底缺了多少」：`collected - sent - dropped` 就是还在队列里的那部分，
/// 单看任何一个都分不清「没采到」与「采到了没发出去」。
pub(super) fn merge_flow_delivery_range(
    range: &serde_json::Value,
    wanted: &HashSet<&str>,
    quiet: Option<(i64, i64)>,
) -> HashMap<String, FlowDeliveryIncreases> {
    let collected = merge_counter_range(
        range,
        agent_metric::FLOW_RECORDS_COLLECTED_TOTAL,
        wanted,
        quiet,
    );
    let sent = merge_counter_range(range, agent_metric::FLOW_RECORDS_SENT_TOTAL, wanted, quiet);
    let retried = merge_counter_range(
        range,
        agent_metric::FLOW_UPLINK_RETRIED_RECORDS_TOTAL,
        wanted,
        quiet,
    );
    let dropped = merge_counter_range(
        range,
        agent_metric::FLOW_UPLINK_DROPPED_RECORDS_TOTAL,
        wanted,
        quiet,
    );

    let mut out: HashMap<String, FlowDeliveryIncreases> = HashMap::new();
    for (agent, reading) in &collected {
        out.entry(agent.clone()).or_default().collected = reading.increase;
    }
    for (agent, reading) in &sent {
        out.entry(agent.clone()).or_default().sent = reading.increase;
    }
    for (agent, reading) in &retried {
        out.entry(agent.clone()).or_default().retried = reading.increase;
    }
    for (agent, reading) in &dropped {
        out.entry(agent.clone()).or_default().dropped = reading.increase;
    }
    out
}

/// 采集记账（`agent_collect_targets`）的最新一批读数，按 agent 分组。
///
/// 走 instant query 而不是 range：每台最多 3 kind × 3 outcome = 9 条序列，
/// 搭 range 会把 100 台机队的响应放大到十万级样本点，而这里只要「现在是多少」。
///
/// 关于「最近」：instant query 只返回 VM 默认回溯窗（5 分钟）内的样本，所以某一项
/// 停写超过 5 分钟就不会出现 —— 这正好与页面的在线判据（300 秒）同口径。
async fn agent_collect_targets(
    vm_url: &str,
    agent_ids: &[String],
) -> HashMap<String, Vec<AgentCollectTargetCount>> {
    let targets: HashMap<String, Vec<AgentCollectTargetCount>> = HashMap::new();
    if agent_ids.is_empty() {
        return targets;
    }

    let query = format!("{{__name__=\"{}\"}}", agent_metric::COLLECT_TARGETS);
    let Ok(response) = query_json(vm_url, "/api/v1/query", &[("query", query.as_str())]).await
    else {
        return targets;
    };

    let wanted: HashSet<&str> = agent_ids.iter().map(String::as_str).collect();
    merge_collect_targets(&response, &wanted)
}

/// 把 VM instant 响应合并成「每 agent 一组 `target_kind × outcome` 计数」。
pub(super) fn merge_collect_targets(
    response: &serde_json::Value,
    wanted: &HashSet<&str>,
) -> HashMap<String, Vec<AgentCollectTargetCount>> {
    let mut per_agent: HashMap<String, Vec<AgentCollectTargetCount>> = HashMap::new();

    for item in response["data"]["result"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let agent = item["metric"][metric_label::AGENT].as_str().unwrap_or("");
        if agent.is_empty() || !wanted.contains(agent) {
            continue;
        }
        let target_kind = item["metric"][metric_label::TARGET_KIND]
            .as_str()
            .unwrap_or("");
        let outcome = item["metric"][metric_label::OUTCOME].as_str().unwrap_or("");
        if target_kind.is_empty() || outcome.is_empty() {
            continue;
        }
        let Some(value) = item["value"]
            .as_array()
            .and_then(|pair| pair.get(1))
            .and_then(|value| value.as_str())
        else {
            continue;
        };
        let Ok(parsed) = value.parse::<f64>() else {
            continue;
        };
        per_agent
            .entry(agent.to_string())
            .or_default()
            .push(AgentCollectTargetCount {
                target_kind: target_kind.to_string(),
                outcome: outcome.to_string(),
                count: parsed.max(0.0).round() as u64,
            });
    }

    // 顺序固定，页面才不会因为 VM 返回顺序抖动而重排。
    for targets in per_agent.values_mut() {
        targets.sort_by(|left, right| {
            (&left.target_kind, &left.outcome).cmp(&(&right.target_kind, &right.outcome))
        });
    }
    per_agent
}

/// FLOW 待发队列的三个状态量。
///
/// 三个都是 `Option`：`None` = VM 里没有这条序列（老版本 agentd / 没配 VM），
/// `Some(0)` = 队列真的空了 —— 两者在页面上必须区分（「—」 vs 「0」）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct FlowPending {
    pub records: Option<u64>,
    pub bytes: Option<u64>,
    pub oldest_age_seconds: Option<u64>,
}

/// 待发队列是**状态量**：只要「此刻」。
///
/// 为什么不用 range：一条记录可以在队列里待很多拍，把 gauge 当真值累加会把 1 条读成 N 条；
/// 而 instant query 只取最后一个点，正好是它要表达的东西。
async fn agent_flow_pending(vm_url: &str, agent_ids: &[String]) -> HashMap<String, FlowPending> {
    if agent_ids.is_empty() {
        return HashMap::new();
    }
    let query = format!(
        "{{__name__=~\"{}\"}}",
        [
            agent_metric::FLOW_PENDING_RECORDS,
            agent_metric::FLOW_PENDING_BYTES,
            agent_metric::FLOW_PENDING_OLDEST_AGE_SECONDS,
        ]
        .join("|")
    );
    let Ok(response) = query_json(vm_url, "/api/v1/query", &[("query", query.as_str())]).await
    else {
        return HashMap::new();
    };

    let wanted: HashSet<&str> = agent_ids.iter().map(String::as_str).collect();
    merge_flow_pending(&response, &wanted)
}

/// 把 VM instant 响应合并成「每 agent 的三个队列状态量」。
pub(super) fn merge_flow_pending(
    response: &serde_json::Value,
    wanted: &HashSet<&str>,
) -> HashMap<String, FlowPending> {
    let mut per_agent: HashMap<String, FlowPending> = HashMap::new();

    for item in response["data"]["result"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let agent = item["metric"][metric_label::AGENT].as_str().unwrap_or("");
        if agent.is_empty() || !wanted.contains(agent) {
            continue;
        }
        let name = item["metric"]["__name__"].as_str().unwrap_or("");
        let Some(value) = item["value"]
            .as_array()
            .and_then(|pair| pair.get(1))
            .and_then(|value| value.as_str())
        else {
            continue;
        };
        let Ok(parsed) = value.parse::<f64>() else {
            continue;
        };
        let value = parsed.max(0.0).round() as u64;
        let entry = per_agent.entry(agent.to_string()).or_default();
        match name {
            agent_metric::FLOW_PENDING_RECORDS => entry.records = Some(value),
            agent_metric::FLOW_PENDING_BYTES => entry.bytes = Some(value),
            agent_metric::FLOW_PENDING_OLDEST_AGE_SECONDS => entry.oldest_age_seconds = Some(value),
            _ => {}
        }
    }

    per_agent
}

/// 把 VM `query_range` 的响应合并成「每 agent 一串按时间排序的样本」。
///
/// 名字口径见 [`agent_metric::HISTORY`]：唯一写入者是 agentd（数据面指标帧），网关只读。
/// 单位在这里换算回**对外口径**（`percent` / `ms`），页面字段语义不变。
pub(super) fn merge_agent_metric_range(
    range: &serde_json::Value,
    wanted: &HashSet<&str>,
) -> HashMap<String, Vec<AgentStatusMetricSample>> {
    let mut histories: HashMap<String, Vec<AgentStatusMetricSample>> = HashMap::new();
    let mut per_agent: HashMap<String, BTreeMap<i64, AgentStatusMetricSample>> = HashMap::new();

    for item in range["data"]["result"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let agent = item["metric"]["agent"].as_str().unwrap_or("").to_string();
        if agent.is_empty() || !wanted.contains(agent.as_str()) {
            continue;
        }
        let name = item["metric"]["__name__"].as_str().unwrap_or("");
        for pair in item["values"].as_array().cloned().unwrap_or_default() {
            let Some(pair) = pair.as_array() else {
                continue;
            };
            let Some(timestamp_ms) = pair
                .first()
                .and_then(|value| value.as_f64())
                .map(|value| (value * 1000.0) as i64)
            else {
                continue;
            };
            let Some(value) = pair.get(1).and_then(|value| value.as_str()) else {
                continue;
            };
            let entry = per_agent
                .entry(agent.clone())
                .or_default()
                .entry(timestamp_ms)
                .or_insert_with(|| AgentStatusMetricSample {
                    at: timestamp_rfc3339(timestamp_ms),
                    memory_bytes: None,
                    cpu_percent: None,
                    cpu_percent_of_machine: None,
                    cpu_cores: None,
                    admin_latency_ms: None,
                });
            let Ok(parsed) = value.parse::<f64>() else {
                continue;
            };
            match name {
                agent_metric::MEMORY_BYTES => {
                    entry.memory_bytes = Some(parsed as u64);
                }
                // 写入侧存的是**单核比例**（1.0 = 占满一个核），对外历史字段仍然是 percent。
                agent_metric::CPU_RATIO => {
                    entry.cpu_percent = Some(ratio_to_percent(parsed));
                }
                agent_metric::CPU_CORES => {
                    entry.cpu_cores = Some(parsed as u32);
                }
                // 同理：写入侧是秒，历史字段是毫秒。
                agent_metric::ADMIN_LATENCY_SECONDS => {
                    entry.admin_latency_ms = Some(seconds_to_millis(parsed));
                }
                _ => {}
            }
        }
    }

    for (agent, by_timestamp) in per_agent {
        let mut samples: Vec<AgentStatusMetricSample> = by_timestamp.into_values().collect();
        // 整机占比同样在读取路径派生（与当前值同一个 helper）：历史序列也要能给出这个值。
        for sample in &mut samples {
            sample.cpu_percent_of_machine =
                cpu_percent_of_machine(sample.cpu_percent, sample.cpu_cores);
        }
        histories.insert(agent, samples);
    }
    histories
}

fn timestamp_rfc3339(timestamp_ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(timestamp_ms)
        .map(|value| value.to_rfc3339())
        .unwrap_or_default()
}
