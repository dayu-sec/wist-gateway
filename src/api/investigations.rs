//! 一次性调查（`investigate`）：下发命令 + 读回数据面落盘的完整报告。
//!
//! ## 两条腿，两个通道
//!
//! | 产物 | 通道 | 落点 |
//! | --- | --- | --- |
//! | 结论摘要 | **控制面**（agent 的下一次状态上报回执 `command_acks`） | 网关 `agent_commands` 表 |
//! | 完整报告 | **数据面**（agentd 发 ` IVSREP: ` 帧 → wparse） | 网关本机报告目录（缺省 `<data-plane>/data/ivsrep/*.jsonl`） |
//!
//! 为什么报告不塞进 ack：ack 是每 3s 一条的控制报文，一份 `disk` 报告几十 KB —— 塞进去等于
//! 让所有机器的心跳为一次调查让路。报告走数据面与 `LOGREC`/`OBSFACT`/`DSNAP` 同一条通道，
//! 两边靠 `command_id` join（agentd 已把它写进正文）。
//!
//! ## 为什么这里只读目录、不做「收件箱」
//!
//! 报告的**写入者是 wparse**（栈里由 `business.d/agent_ivsrep.toml` 的 file sink 决定），
//! 网关只按既有布局读：缺省 `<data_plane work_dir>/data/ivsrep/`（与「采集日志」tail
//! `data/out_dat` 同一个模型，compose 已把整个 `data/` 只读挂进来）；
//! 布局不同时用 `[investigations] report_dir` 覆盖（相对 = 相对 `work_dir`，绝对 = 直接用）。
//! 这样网关不需要新的入站端点、不需要缓存层，也不与 wparse 争「谁是唯一写者」。
//!
//! 安全边界（这些端点能读文件，边界必须写在代码里）：
//!   - 目录是**推导**出来的固定路径，不接受调用方传路径；
//!   - 只认 `.json` / `.jsonl` / `.ndjson`，不跟随符号链接，`canonicalize` 后必须仍在根内；
//!   - 文件数 / 总字节 / 报告条数三重上限；单条报告超过上限就跳过（不截断 JSON）。
//!
//! ## 为什么报告按 `(agent, command_id)` 过滤与去重
//!
//! wparse 的 file sink 是**追加写**，且数据面在重试时会重复投递（at-least-once）。
//! 所以同一份报告可能出现多次：按 `command_id` 去重、保留 `seq` 最大的那条；
//! 归属只看**帧信封里的 `agent`**（与网关内部接入端点同一条纪律：身份不从记录字段来），
//! 信封缺 `agent` 的记录直接跳过 —— 宁可少显示一条，也不把别人的报告挂到这台机器上。
//!
//! ## 两道闸（与采集/上送授权完全无关）
//!
//! | 闸 | 回答 | 落点 |
//! | --- | --- | --- |
//! | **G1 授权** | 谁对哪台机器发起了这次调查 | `requested_by`（`admin:<token 指纹>`）随命令入库、由视图回显 |
//! | **G2 能力** | 这台机器认不认识这道题 | agent 上报的 `investigation_capabilities`；**入队前**校验，不认识回 409 |
//!
//! 调查**不**受采集面就绪度、也不受数据面上送开关约束（那两道的意义是“持续外发内容”，
//! 而调查是一次性只读证据 —— 详见 `doc/design/center/investigation-surfaces.md`）。

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wist_contracts::capability_report::InvestigationCapabilities;
use wist_control::AgentInvestigationEntry;
use wist_control::AgentInvestigationTask;
use wist_control::types::DateTime;

use super::admin_auth::{admin_actor, require_admin_bearer};
use super::admin_ops::agent_not_found_response;
use super::agent_ops::PENDING_COMMAND_TTL_MS;
use super::{ApiError, ApiState, codes, rate_limit};
use crate::infra::{StoredAgentCommand, StoredInvestigationGrant};

/// 调查命令的 kind —— 直接用词表**唯一来源**（`wist_api::status::command_kind`）。
///
/// 不在这里再写一份字面量：agentd 侧也是同一个常量（`investigate::COMMAND_KIND`），
/// 两处字面量迟早会漂（漂了以后只会在回执侧表现为一条没人认的 kind）。
const INVESTIGATE_KIND: &str = wist_api::status::command_kind::INVESTIGATE;

/// 调查题目词表（与 agentd `investigate::TOPICS` 同源口径：只增不改名）。
///
/// 新增题目=两侧一起加：这里加 id，agentd 加实现；**不要在网关猜一个题目下发**
/// （agentd 对不认识的题目回 `failed`，页面会看到一条没法解释的失败）。
const TOPICS: &[&str] = &[
    "disk",
    "load",
    "accounts",
    "persistence",
    // 会话面（Windows）：此刻有谁在这台机器上、从哪进来的。
    "sessions",
    // 软件清单（Windows：Win32 注册表 + Appx + Get-HotFix）。
    "packages",
    "exposure",
    "telemetry-health",
    // 全量本机诊断（`wist-agentd diagnose` 的检查搬成调查）：本机文件才看得见的东西
    // （服务定义 / spool 积压 / 流采集计数）在这里一次性看全。
    "diagnose",
    // 登录历史（wtmp / btmp / lastlog / utmp）：成功/失败登录、最后登录、当前会话。
    "logins",
    // 进程面：agentd 产出进程扩展事实（`wist.extfact.process/v1`）合并进 Atlas 进程视图。
    "process",
    // 限时流量观测（WatchFlow）：按规则在一段时间内采内网会话，到期自动停止。
    "flow-watch",
];

/// 报告目录的**缺省**位置（与 `business.d/agent_ivsrep.toml` 的 `base` 对齐）。
///
/// 可被 `[investigations] report_dir` 覆盖 —— 数据面 sink 的 `base` 改了，这里要一起改
/// （分隔的两份配置，网关不猜）。
const DEFAULT_REPORT_DIR: &str = "data/ivsrep";

/// 一次最多看多少个报告文件。
const MAX_REPORT_FILES: usize = 32;
/// 所有报告文件合计最多读多少字节（报告是小文件；这挡住「目录被别的产物塞满」）。
const MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024;
/// 单个文件最多读**尾部**多少字节（sink 只追加、不轮转，所以文件一定会长过账；读尾而不是跳过）。
///
/// 2 MiB 已经是「列表最多 50 条」的十几倍：再大多读的全是页面根本不会显示的旧报告。
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// 一次最多返回多少条报告。
const MAX_REPORTS: usize = 50;

/// 每台 agent 在飞调查之外最多还能排几条等待（固定值，不做配置开关）。
///
/// 队列是 FIFO、不取代：中心一次调查要连发几题，上一题未回执时后面的按序等待。
/// 深度只兜住“脚本无限排队”，不是配额；队满仍回 `409 investigation_in_flight`。
const MAX_QUEUED_INVESTIGATIONS: usize = 3;

// ── 下发 ─────────────────────────────────────────────────────────────────

/// 一次调查请求（`topic` 缺省 = `disk`；其余字段缺省由题目自己定）。
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchInvestigationRequest {
    #[serde(default)]
    pub topic: Option<String>,
    /// 扫描根（绝对路径）。`None` = 由题目挑（磁盘题：最紧张的文件系统挂载点）。
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub top: Option<u32>,
    #[serde(default)]
    pub min_size: Option<u64>,
    #[serde(default)]
    pub depth: Option<u32>,
    #[serde(default)]
    pub max_seconds: Option<u64>,
    /// `logins`：只看该 unix 秒（含）之后的事件。
    #[serde(default)]
    pub since: Option<u64>,
    /// `logins`：每节最多返回多少条（1..=200，与 agentd 的 MAX_LIMIT 同值）。
    #[serde(default)]
    pub limit: Option<u32>,
    /// `logins`：只看命中的来源（IP 或 CIDR）。
    #[serde(default)]
    pub source: Option<String>,
    /// `flow-watch`：观测时长（秒，1..=1800；缺省 600）。
    #[serde(default)]
    pub duration_seconds: Option<u64>,
    /// `flow-watch`：关注网段（缺省 RFC1918 + IPv6 ULA）。
    #[serde(default)]
    pub cidrs: Option<Vec<String>>,
    /// `flow-watch`：关注端口（缺省常见横向移动端口）。
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
    /// `flow-watch`：限定网卡名（缺省全部物理网卡）。
    #[serde(default)]
    pub ifname: Option<String>,
}

/// 中心下发（gateway-plane）的一次调查：admin 请求体 + 中心铸的 `command_id`。
///
/// 单独一个类型而不是给 [`LaunchInvestigationRequest`] 加字段：admin 端点**不允许**
/// 调用方指定 id（它自己铸号），同一个结构体“既收又不理”会让「这条 id 是谁的」说不清。
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayLaunchInvestigationRequest {
    /// 中心铸的号（`cmd_…`）。缺省 = 网关自己铸（与 admin 同口径）。
    #[serde(default)]
    pub command_id: Option<String>,
    /// 审计用来源（`center:<actor>`）；缺省 `center`。
    #[serde(default)]
    pub requested_by: Option<String>,
    #[serde(default)]
    pub topic: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub top: Option<u32>,
    #[serde(default)]
    pub min_size: Option<u64>,
    #[serde(default)]
    pub depth: Option<u32>,
    #[serde(default)]
    pub max_seconds: Option<u64>,
    #[serde(default)]
    pub since: Option<u64>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub duration_seconds: Option<u64>,
    #[serde(default)]
    pub cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
    #[serde(default)]
    pub ifname: Option<String>,
    /// 在飞时怎么办：缺省 `reject`；`queue` = 排进 FIFO 等待队列（不取代在飞那条）。
    #[serde(default)]
    pub on_busy: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnBusy {
    Reject,
    Queue,
}

fn parse_on_busy(raw: Option<&str>) -> Result<OnBusy, Box<ApiError>> {
    match raw.map(str::trim) {
        None | Some("reject") => Ok(OnBusy::Reject),
        Some("queue") => Ok(OnBusy::Queue),
        Some(other) => Err(Box::new(ApiError::bad_request(
            codes::INVESTIGATION_BAD_PARAMS,
            format!("unknown on_busy {other:?} (known: reject, queue)"),
        ))),
    }
}

impl GatewayLaunchInvestigationRequest {
    fn into_launch(self) -> LaunchInvestigationRequest {
        LaunchInvestigationRequest {
            topic: self.topic,
            path: self.path,
            top: self.top,
            min_size: self.min_size,
            depth: self.depth,
            max_seconds: self.max_seconds,
            since: self.since,
            limit: self.limit,
            source: self.source,
            duration_seconds: self.duration_seconds,
            cidrs: self.cidrs,
            ports: self.ports,
            ifname: self.ifname,
        }
    }
}

/// 中心铸号的长度上限（与中心侧校验同一个数）。
const MAX_COMMAND_ID_BYTES: usize = 80;

/// `command_id` 合法性：非空、≤ 80 字节、`[A-Za-z0-9_.:-]`。
///
/// 它会被当作证据库的索引键与对象路径的一段：可以宽，但不能带 `/`、空白或控制字符。
fn valid_command_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_COMMAND_ID_BYTES
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'))
}

/// 同一个 id 二次到达时比参数：解析失败就退回字面比较（不因脏数据把它当成“不一致”）。
fn same_params(left: &str, right: &str) -> bool {
    match (
        serde_json::from_str::<Value>(left),
        serde_json::from_str::<Value>(right),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

/// 把请求收敛成**窄参数**（与 agentd 的夹紧规则同值：网关不放宽，也不替 agent 猜）。
///
/// 返回 `(params JSON, topic)`：`topic` 还要拿去与这台 agent 自报的能力、以及本网关的
/// 允许集（`[investigations] allowed_topics`）对一遍。
fn build_params(request: &LaunchInvestigationRequest) -> Result<(String, String), Box<ApiError>> {
    let topic = request.topic.as_deref().unwrap_or("disk").trim();
    if !TOPICS.contains(&topic) {
        return Err(Box::new(ApiError::bad_request(
            codes::INVESTIGATION_UNKNOWN_TOPIC,
            format!(
                "unknown investigation topic {topic:?} (known: {})",
                TOPICS.join(", ")
            ),
        )));
    }
    let mut params = serde_json::Map::new();
    params.insert("topic".to_string(), Value::String(topic.to_string()));
    if let Some(path) = request.path.as_deref() {
        let path = path.trim();
        if path.is_empty() {
            return Err(Box::new(ApiError::bad_request(
                codes::INVESTIGATION_BAD_PARAMS,
                "path must not be blank",
            )));
        }
        if !is_safe_absolute_path(path) {
            // 相对路径取决于进程 cwd：同一台机器换一种启动方式就扫到别的目录。
            return Err(Box::new(ApiError::bad_request(
                codes::INVESTIGATION_BAD_PARAMS,
                format!("path must be an absolute path without `..`: {path:?}"),
            )));
        }
        params.insert("path".to_string(), Value::String(path.to_string()));
    }
    if let Some(top) = request.top {
        params.insert("top".to_string(), Value::from(top.clamp(1, 50)));
    }
    if let Some(depth) = request.depth {
        params.insert("depth".to_string(), Value::from(depth.clamp(1, 64)));
    }
    if let Some(max_seconds) = request.max_seconds {
        // 与 agentd 的 `MAX_SCAN_SECONDS` 同值：磁盘调查在真实机器上（几百万条）
        // 需要几分钟才能扫完，夹到 30s 等于“永远给不出完整答案”。
        params.insert(
            "max_seconds".to_string(),
            Value::from(max_seconds.clamp(1, 300)),
        );
    }
    if let Some(min_size) = request.min_size {
        params.insert("min_size".to_string(), Value::from(min_size));
    }
    if let Some(since) = request.since {
        params.insert("since".to_string(), Value::from(since));
    }
    if let Some(limit) = request.limit {
        params.insert("limit".to_string(), Value::from(limit.clamp(1, 200)));
    }
    if let Some(source) = request.source.as_deref() {
        let source = source.trim();
        if source.is_empty() || !is_source_ip_or_cidr(source) {
            return Err(Box::new(ApiError::bad_request(
                codes::INVESTIGATION_BAD_PARAMS,
                format!("source must be an IP address or CIDR (e.g. 10.0.0.0/24): {source:?}"),
            )));
        }
        params.insert("source".to_string(), Value::String(source.to_string()));
    }
    if topic == "flow-watch" {
        let cidrs: Vec<String> = request
            .cidrs
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect();
        let ports = request.ports.clone().unwrap_or_default();
        let ifname = request
            .ifname
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        if request
            .cidrs
            .as_ref()
            .is_some_and(|values| values.iter().any(|v| v.trim().is_empty()))
        {
            return Err(Box::new(ApiError::bad_request(
                codes::INVESTIGATION_BAD_PARAMS,
                "cidrs must not contain blank items",
            )));
        }
        if let Some(ifname) = request.ifname.as_deref()
            && ifname.trim().is_empty()
        {
            return Err(Box::new(ApiError::bad_request(
                codes::INVESTIGATION_BAD_PARAMS,
                "ifname must not be blank",
            )));
        }
        // 以占位 rule id 拼成 WatchFlow target，复用契约解析器做 CIDR/端口/网卡校验。
        let mut target = vec!["rule:flow-watch".to_string()];
        for cidr in &cidrs {
            target.push(format!("cidr:{cidr}"));
        }
        if cidrs.is_empty() {
            // 缺省网段由 agentd 补；这里只为校验 ports/ifname 格式。
            target.push("cidr:10.0.0.0/8".to_string());
        }
        for port in &ports {
            target.push(format!("port:{port}"));
        }
        if let Some(ifname) = ifname.as_deref() {
            target.push(format!("iface:{ifname}"));
        }
        wist_contracts::watch_flow_rule::parse_watch_flow_target(&target.join("|")).map_err(
            |err| {
                Box::new(ApiError::bad_request(
                    codes::INVESTIGATION_BAD_PARAMS,
                    format!("invalid flow-watch rule: {}", err.as_message()),
                ))
            },
        )?;
        if let Some(duration) = request.duration_seconds {
            params.insert(
                "duration_seconds".to_string(),
                Value::from(duration.clamp(1, 1800)),
            );
        }
        if !cidrs.is_empty() {
            params.insert("cidrs".to_string(), serde_json::json!(cidrs));
        }
        if !ports.is_empty() {
            params.insert("ports".to_string(), serde_json::json!(ports));
        }
        if let Some(ifname) = ifname {
            params.insert("ifname".to_string(), Value::String(ifname));
        }
    }
    Ok((Value::Object(params).to_string(), topic.to_string()))
}

/// `logins` 的 `source` 参数：IP 或 CIDR（与 agentd 同口径）。
fn is_source_ip_or_cidr(text: &str) -> bool {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let Ok(address) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Some(prefix) = prefix else {
        return true;
    };
    if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = prefix.parse::<u16>() else {
        return false;
    };
    match address {
        std::net::IpAddr::V4(_) => prefix <= 32,
        std::net::IpAddr::V6(_) => prefix <= 128,
    }
}

/// 本网关**允许**触发的工作面（配置 ∩ 词表）。
///
/// `None` = 全部已知面；空表 = 一个都不许。配置里写错的 id 会被静默滤掉（不会变成 500），
/// 但会从「允许集」里消失 —— 页面看得到的就是真正生效的那几个。
///
/// 参数是 `Option<&[String]>` 而不是 `&ApiState`：这条规则应该能**不搭台也能测**。
pub(crate) fn effective_allowed_topics(configured: Option<&[String]>) -> Vec<&'static str> {
    match configured {
        None => TOPICS.to_vec(),
        Some(allowed) => TOPICS
            .iter()
            .copied()
            .filter(|topic| allowed.iter().any(|value| value == topic))
            .collect(),
    }
}

/// 这个面在本网关是否被允许（`[investigations] allowed_topics`）。
fn ensure_allowed(state: &ApiState, topic: &str) -> Result<Vec<&'static str>, Box<ApiError>> {
    let allowed = effective_allowed_topics(state.config.investigation_allowed_topics.as_deref());
    if allowed.contains(&topic) {
        return Ok(allowed);
    }
    let listed = if allowed.is_empty() {
        "none".to_string()
    } else {
        allowed.join(", ")
    };
    Err(Box::new(ApiError::forbidden(
        codes::INVESTIGATION_NOT_ALLOWED,
        format!("investigation topic {topic:?} is disabled on this gateway (allowed: {listed})"),
    )))
}

/// 每台机器实际**被允许**的面 = 上界（`[investigations] allowed_topics`）∩ 本机授权。
///
/// **没有授权行 = 这台机器一个面都没开**（与采集面同一逻辑：没派过活就不采）。
/// 要放开必须显式写（页面勾选 / `PUT …/investigations/grant`）；
/// 下界永远不可能超过上界（上界是环境策略，改它要重启）。
pub(crate) fn granted_topics(
    ceiling: &[&'static str],
    grant: Option<&StoredInvestigationGrant>,
) -> Vec<&'static str> {
    let Some(grant) = grant else {
        return Vec::new();
    };
    ceiling
        .iter()
        .copied()
        .filter(|topic| grant.topics.iter().any(|value| value == topic))
        .collect()
}

/// 真正**跑得起来**的面 = 被允许 ∩ agent 自报能力（`None` = 还没上报 → 一个都跑不了）。
///
/// 这是菜单该亮的集合：被允许但机器不支持的题不该让人去点（点了只会换一个 409）。
fn usable_topics(
    granted: &[&'static str],
    capabilities: Option<&InvestigationCapabilities>,
) -> Vec<String> {
    let Some(capabilities) = capabilities else {
        return Vec::new();
    };
    granted
        .iter()
        .filter(|topic| {
            capabilities
                .surfaces
                .iter()
                .any(|surface| surface == *topic)
        })
        .map(|topic| (*topic).to_string())
        .collect()
}

/// 这台机器有没有被授权跑这个面（G1 的第二层：按 agent 的下界）。
fn ensure_granted(
    granted: &[&'static str],
    topic: &str,
    agent_id: &str,
) -> Result<(), Box<ApiError>> {
    if granted.contains(&topic) {
        return Ok(());
    }
    let listed = if granted.is_empty() {
        "none".to_string()
    } else {
        granted.join(", ")
    };
    Err(Box::new(ApiError::forbidden(
        codes::INVESTIGATION_NOT_GRANTED,
        format!(
            "investigation topic {topic:?} is not granted to agent {agent_id} (granted: {listed}); \
             enable it on the agent's investigation page"
        ),
    )))
}

/// 读这台机器的允许集；`None` = 没有本机行（默认全关，一个面都没开）。
#[allow(clippy::result_large_err)]
async fn load_grant(
    state: &ApiState,
    agent_id: &str,
) -> Result<Option<StoredInvestigationGrant>, Response> {
    state
        .store
        .get_investigation_grant(agent_id)
        .await
        .map_err(|err| {
            ApiError::internal(
                codes::AGENT_STORE_UNAVAILABLE,
                "failed to load investigation grant",
                err,
            )
            .into_response()
        })
}

/// 配额快照：`202` / `409` / `429` 统一用这一组字段，调用方不必从文案里猜。
#[derive(Debug, Clone, Serialize)]
struct InvestigationQuotaSnapshot {
    /// 每小时上限（`[investigations] max_per_agent_per_hour`；`0` = 不限）。
    limit: u32,
    /// 剩余可受理次数；`limit = 0`（不限）时为 `null`。
    remaining: Option<u64>,
    /// 最早一条滑出 1 小时窗口的时刻（RFC 3339）；窗口内没有受理过调查时为 `null`。
    reset_at: Option<String>,
}

struct QuotaState {
    snapshot: InvestigationQuotaSnapshot,
    used: u64,
}

fn quota_value(quota: &InvestigationQuotaSnapshot) -> Value {
    serde_json::to_value(quota).unwrap_or(Value::Null)
}

/// 每台 agent 每小时的额度（`[investigations] max_per_agent_per_hour`；`0` = 不限）。
///
/// 数的是**已受理（202/200）的行**：被 G1/G2/G4 拒绝的调用从未入队，自然不消耗配额；
/// 幂等重放也不新增行。额度拦的是“连点 / 脚本误触”，不是成果。
#[allow(clippy::result_large_err)]
async fn evaluate_quota(
    state: &ApiState,
    agent_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<QuotaState, Response> {
    let limit = state.config.investigation_max_per_agent_per_hour;
    if limit == 0 {
        return Ok(QuotaState {
            snapshot: InvestigationQuotaSnapshot {
                limit,
                remaining: None,
                reset_at: None,
            },
            used: 0,
        });
    }
    let since = now.timestamp_millis() - 60 * 60 * 1000;
    let used = match state
        .store
        .count_agent_commands_since(agent_id, INVESTIGATE_KIND, since)
        .await
    {
        Ok(count) => count,
        Err(err) => {
            return Err(ApiError::internal(
                codes::AGENT_COMMAND_LOAD_FAILED,
                "failed to count recent investigations",
                err,
            )
            .into_response());
        }
    };
    let oldest = if used > 0 {
        match state
            .store
            .oldest_agent_command_since(agent_id, INVESTIGATE_KIND, since)
            .await
        {
            Ok(oldest) => oldest,
            Err(err) => {
                return Err(ApiError::internal(
                    codes::AGENT_COMMAND_LOAD_FAILED,
                    "failed to read quota window",
                    err,
                )
                .into_response());
            }
        }
    } else {
        None
    };
    let reset_at = oldest
        .and_then(|ms| chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms + 60 * 60 * 1000))
        .map(|at| at.to_rfc3339());
    Ok(QuotaState {
        snapshot: InvestigationQuotaSnapshot {
            limit,
            remaining: Some(u64::from(limit).saturating_sub(used)),
            reset_at,
        },
        used,
    })
}

/// 报告是否还在**可见保留期**内（`[investigations] report_retention_days`；`0` = 不限）。
///
/// 只影响“能不能看到”，**不删文件**：报告目录由数据面写入，网关是只读方。
/// 时间读报告自带的 `observed_at`（缺/解析不了就当仍在期，不因为脏数据把人挡在外面）。
fn within_retention(
    observed_at: &str,
    retention_days: u32,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    if retention_days == 0 {
        return true;
    }
    let Ok(observed) = chrono::DateTime::parse_from_rfc3339(observed_at) else {
        return true;
    };
    now.signed_duration_since(observed.with_timezone(&chrono::Utc))
        <= chrono::Duration::days(i64::from(retention_days))
}

/// 这台 agent 自报的调查能力；`None` = 还没报过（旧 agentd / 升级后还没上报过状态）。
#[allow(clippy::result_large_err)]
async fn load_investigation_capabilities(
    state: &ApiState,
    agent_id: &str,
) -> Result<Option<InvestigationCapabilities>, Response> {
    match state.store.get_agent(agent_id).await {
        Ok(Some(agent)) => Ok(agent.investigation_capabilities),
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

/// **G2（能力闸）**：这台机器认不认识这道题。
///
/// 为什么拦在**入队前**而不是把命令发下去：agentd 对不认识的题目只能回 `failed`，
/// 而管理面上“命令失败”与“这台机器不会 / 没升级 / 没权限”是完全不同的处置。
/// 尤其是 `None`（从没报过）：**当作不可用**，宁可让菜单置灰，也不发一条注定失败的调查。
fn ensure_supported(
    capabilities: Option<&InvestigationCapabilities>,
    topic: &str,
) -> Result<(), Box<ApiError>> {
    let Some(capabilities) = capabilities else {
        return Err(Box::new(ApiError::conflict(
            codes::INVESTIGATION_UNSUPPORTED,
            "agent has not reported investigation capabilities yet \
             (agentd < 0.11.0, or no status report since the upgrade)",
        )));
    };
    if capabilities.surfaces.iter().any(|surface| surface == topic) {
        return Ok(());
    }
    let reported = if capabilities.surfaces.is_empty() {
        "none".to_string()
    } else {
        capabilities.surfaces.join(", ")
    };
    Err(Box::new(ApiError::conflict(
        codes::INVESTIGATION_UNSUPPORTED,
        format!("agent does not support investigation topic {topic:?} (reported: {reported})"),
    )))
}

/// 绝对路径且不含 `..`：题目自己还会再判一次，这里只挡住明显写错。
fn is_safe_absolute_path(path: &str) -> bool {
    let path = Path::new(path);
    path.is_absolute()
        && path
            .components()
            .all(|component| !matches!(component, Component::ParentDir))
}

/// 审计字段的长度上限（字符）。
const MAX_ACTOR_CHARS: usize = 120;

/// 审计字段压成**一行、有界**。
///
/// 它来自中心 / gwlinkd 的报文，会入库并在页面回显：换行与控制字符会把一条审计记录
/// 看成两条，而过长的值会把日志与页面挤形。空值回落成 `center`（不冒充谁）。
fn normalize_actor(raw: &str) -> String {
    let flat: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let flat = flat.trim();
    if flat.is_empty() {
        return "center".to_string();
    }
    flat.chars().take(MAX_ACTOR_CHARS).collect()
}

/// 一次下发的白口：决定审计前缀与「同 kind 未确认命令怎么处理」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchSource {
    /// 人类在网关页面点：网关自己铸号，同 kind 未确认命令被取代（连点只留最后一次）。
    Admin,
    /// 中心经 gwlinkd 环回下发：`command_id` 由中心铸，**不取代** ——
    /// 静默取代会让先发的那条永不执行，而中心那条指令的回执却是「已受理」。
    GatewayPlane,
}

/// 一次下发的内部结果：admin 端点拼完整的下发视图，gateway-plane 只取回执需要的几项。
struct LaunchOutcome {
    command: StoredAgentCommand,
    topic: String,
    capabilities: Option<InvestigationCapabilities>,
    allowed: Vec<&'static str>,
    granted: Vec<&'static str>,
    /// 同 `command_id` 同参数二次到达：没有入第二行。
    replayed: bool,
    /// 受理后的配额快照（已受理的新命令余量已减 1；重放不变）。
    quota: InvestigationQuotaSnapshot,
}

/// 两道平面共用的「闸门 + 入队」内核。
///
/// 顺序是刻意的：先按 `command_id` 幂等（重试不该被重算的闸或额度拦住），
/// 再问「这个网关让不让」（策略）→「这台机器会不会」（能力）→「这台机器开没开」（授权）
/// →「现在还能不能再发」（额度）→「上一次跑完没有」（在飞）。
#[allow(clippy::result_large_err)]
async fn launch_investigation(
    state: &ApiState,
    agent_id: &str,
    request: &LaunchInvestigationRequest,
    command_id: Option<String>,
    requested_by: Option<String>,
    source: LaunchSource,
    on_busy: OnBusy,
) -> Result<LaunchOutcome, Response> {
    let (params, topic) = build_params(request).map_err(|err| (*err).into_response())?;
    let now = chrono::Utc::now();

    // 幂等先行：gwlinkd 的租约 / 回执都会重试，同一个 id 二次到达时不能又入一行。
    // 也刻意放在三道闸之前 —— 授权后来被收紧，不该把一个“已经受理过”的重试变成 403。
    if let Some(id) = command_id.as_deref() {
        match state.store.get_agent_command(id).await {
            Ok(Some(existing)) => {
                if existing.agent_id == agent_id
                    && existing.kind == INVESTIGATE_KIND
                    && same_params(&existing.params, &params)
                {
                    let quota = evaluate_quota(state, agent_id, now).await?;
                    return Ok(LaunchOutcome {
                        command: existing,
                        topic,
                        capabilities: None,
                        allowed: Vec::new(),
                        granted: Vec::new(),
                        replayed: true,
                        quota: quota.snapshot,
                    });
                }
                // 同一个 id 意味着同一次下发意图：参数不同 / 换了机器只能是调用方出错，
                // 不能静默接受（那会让「这条 id 到底跑了什么」变成两个答案）。
                return Err(ApiError::conflict(
                    codes::INVESTIGATION_COMMAND_CONFLICT,
                    format!("command_id {id:?} already exists with different target or params"),
                )
                .into_response());
            }
            Ok(None) => {}
            Err(err) => {
                return Err(ApiError::internal(
                    codes::AGENT_COMMAND_LOAD_FAILED,
                    "failed to load investigation command",
                    err,
                )
                .into_response());
            }
        }
    }

    // 三道闸，顺序是刻意的：先问「这个网关让不让」（策略），再问「这台机器会不会」（能力），
    // 最后问「现在还能不能再发」（额度）。三道失败的原因不同，页面能给出不同处置。
    let allowed = ensure_allowed(state, &topic).map_err(|err| (*err).into_response())?;
    let capabilities = load_investigation_capabilities(state, agent_id).await?;
    ensure_supported(capabilities.as_ref(), &topic).map_err(|err| (*err).into_response())?;
    // G1 的第二层：**这台机器**开没开这个面（上界之上再收一层；页面可改，即时生效）。
    let grant = load_grant(state, agent_id).await?;
    let granted = granted_topics(&allowed, grant.as_ref());
    ensure_granted(&granted, &topic, agent_id).map_err(|err| (*err).into_response())?;
    let quota = evaluate_quota(state, agent_id, now).await?;
    if quota.snapshot.limit != 0 && quota.used >= u64::from(quota.snapshot.limit) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            codes::INVESTIGATION_QUOTA_EXCEEDED,
            format!(
                "agent {agent_id} already has {} investigations in the last hour \
                 (limit {}); check the existing reports before retrying",
                quota.used, quota.snapshot.limit
            ),
        )
        .with_extra_field("quota", quota_value(&quota.snapshot))
        .into_response());
    }

    // G4（在飞闸）：中心铸号的调用不取代同 kind 的未确认命令，就必须有人显式拦住并发 ——
    // 否则两条调查同时下发，报告只能靠 id 区分，页面上的「最近一条」也会错位。
    // 幂等重试在前一步已经返回（同 id 不会走到这里），所以不会把自己闸住。
    let mut next_requested_at_ms = now.timestamp_millis();
    if source == LaunchSource::GatewayPlane {
        // 只把**还在下发窗口内**的行算作在飞：离线机器上一条过窗的 `queued` 行（回收只跑在
        // 状态上报与管理面读取两个入口）本来就不会再下发，拿它拦新下发就是死锁。
        let requested_after_ms = now.timestamp_millis() - PENDING_COMMAND_TTL_MS;
        let pending = match state
            .store
            .list_pending_agent_commands_of_kind(agent_id, INVESTIGATE_KIND, requested_after_ms)
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                return Err(ApiError::internal(
                    codes::AGENT_COMMAND_LOAD_FAILED,
                    "failed to check in-flight investigations",
                    err,
                )
                .into_response());
            }
        };
        if let Some(head) = pending.first() {
            let waiting = pending.len().saturating_sub(1);
            let queue_full = on_busy == OnBusy::Queue && waiting >= MAX_QUEUED_INVESTIGATIONS;
            if on_busy == OnBusy::Reject || queue_full {
                return Err(in_flight_response(
                    agent_id,
                    head,
                    &quota.snapshot,
                    now.timestamp_millis(),
                ));
            }
            // FIFO 次序靠 `requested_at_ms` 升序：同一毫秒内连续入队时把时间戳排开后一位，
            // 避免同毫秒靠 command_id 字典序把后发的那条排到前面。
            if let Some(last) = pending.last() {
                next_requested_at_ms =
                    next_requested_at_ms.max(last.requested_at_ms.saturating_add(1));
            }
        }
    }

    let requested_by = match (source, requested_by) {
        (LaunchSource::Admin, _) => admin_actor(&state.config),
        (LaunchSource::GatewayPlane, Some(actor)) => normalize_actor(&actor),
        (LaunchSource::GatewayPlane, None) => "center".to_string(),
    };
    let command = StoredAgentCommand {
        // 微秒做 id：同一毫秒内连点两次也不能撞成一个（撞了会被 `DO NOTHING` 吞掉）。
        // 中心铸号时用它给的：那一条 id 要一路贯通到报告正文与证据库索引。
        command_id: command_id
            .unwrap_or_else(|| format!("cmd_{}_investigate_{}", agent_id, now.timestamp_micros())),
        agent_id: agent_id.to_string(),
        kind: INVESTIGATE_KIND.to_string(),
        params,
        requested_at_ms: next_requested_at_ms,
        acked_at: None,
        claimed_at: None,
        outcome: None,
        detail: None,
        // G1：审计——调查读的是客户机上的路径/文件名，必须能回答“这是谁点的”。
        requested_by,
    };
    // admin 端点：同 kind 的未确认命令被覆盖（连点只保留最后一次）—— 调查是只读的，
    // 跑两遍没有意义，而两份报告只会让「哪份是这次的」说不清。
    let replace_pending = source == LaunchSource::Admin;
    if let Err(err) = state
        .store
        .enqueue_agent_command(&command, replace_pending)
        .await
    {
        return Err(ApiError::internal(
            codes::AGENT_COMMAND_STORE_FAILED,
            "failed to enqueue investigation command",
            err,
        )
        .into_response());
    }
    let mut quota = quota.snapshot;
    if let Some(remaining) = quota.remaining {
        quota.remaining = Some(remaining.saturating_sub(1));
        if quota.reset_at.is_none() {
            // 首条受理前窗口内没有记录，受理后就有一条了：它的 1 小时期满即 reset_at。
            quota.reset_at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
                command.requested_at_ms + 60 * 60 * 1000,
            )
            .map(|at| at.to_rfc3339());
        }
    }
    Ok(LaunchOutcome {
        command,
        topic,
        capabilities,
        allowed,
        granted,
        replayed: false,
        quota,
    })
}

/// 在飞拒绝（`409 investigation_in_flight`）：带上重试建议、在飞那条是谁、以及当前配额。
fn in_flight_response(
    agent_id: &str,
    head: &StoredAgentCommand,
    quota: &InvestigationQuotaSnapshot,
    now_ms: i64,
) -> Response {
    let topic = command_topic(&head.params);
    let retry_after_seconds = estimate_retry_after_seconds(head, now_ms);
    let requested_at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(head.requested_at_ms)
        .map(|at| at.to_rfc3339());
    ApiError::conflict(
        codes::INVESTIGATION_IN_FLIGHT,
        format!(
            "agent {agent_id} still has an unacknowledged investigation {topic:?} \
             (command_id {})",
            head.command_id
        ),
    )
    .with_extra_field("retry_after_seconds", Value::from(retry_after_seconds))
    .with_extra_field(
        "in_flight",
        serde_json::json!({
            "command_id": head.command_id.clone(),
            "topic": topic,
            "requested_at": requested_at,
            "claimed_at": head.claimed_at.clone(),
        }),
    )
    .with_extra_field("quota", quota_value(quota))
    .into_response()
}

/// 在飞命令的预计剩余时间：`claimed_at`（未认领则 `requested_at_ms`）+ 题目预算（缺省 120s）。
fn estimate_retry_after_seconds(command: &StoredAgentCommand, now_ms: i64) -> u64 {
    const DEFAULT_BUDGET_SECONDS: u64 = 120;
    let budget_seconds = serde_json::from_str::<Value>(&command.params)
        .ok()
        .and_then(|value| value.get("max_seconds").and_then(Value::as_u64))
        .unwrap_or(DEFAULT_BUDGET_SECONDS);
    let started_ms = command
        .claimed_at
        .as_deref()
        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
        .map(|at| at.timestamp_millis())
        .unwrap_or(command.requested_at_ms);
    let budget_ms = (budget_seconds as i64).saturating_mul(1000);
    let remaining_ms = started_ms.saturating_add(budget_ms).saturating_sub(now_ms);
    if remaining_ms <= 0 {
        1
    } else {
        ((remaining_ms + 999) / 1000) as u64
    }
}

/// `POST /api/v1/admin/agents/{agent_id}/investigations`：下发一次调查。
///
/// body 可省（不带 body = 默认的 `disk` 调查）：`curl -X POST` 也能用，
/// 而页面总是显式 `{}`。
pub async fn launch_agent_investigation(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    body: Option<Json<LaunchInvestigationRequest>>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let request = body.map(|Json(request)| request).unwrap_or_default();
    match launch_investigation(
        &state,
        &agent_id,
        &request,
        None,
        None,
        LaunchSource::Admin,
        OnBusy::Reject,
    )
    .await
    {
        Ok(outcome) => Json(InvestigationLaunchResponse {
            agent_id,
            capabilities: capabilities_view(outcome.capabilities.as_ref()),
            allowed_topics: outcome.allowed.into_iter().map(str::to_string).collect(),
            granted_topics: outcome.granted.into_iter().map(str::to_string).collect(),
            command: command_view(Some(&outcome.command)),
        })
        .into_response(),
        Err(response) => response,
    }
}

/// `POST /api/v1/gateway/agents/{agent_id}/investigations`（环回；中心 → gwlinkd → 网关）。
///
/// 与 admin 端点的差别：调用方是 gwlinkd（环回而非 bearer）、`command_id` 可传入、
/// 不取代在飞命令（改成 G4 闸，可用 `on_busy=queue` 排 FIFO 等待）。
pub async fn gateway_launch_agent_investigation(
    State(state): State<ApiState>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    AxumPath(agent_id): AxumPath<String>,
    body: Option<Json<GatewayLaunchInvestigationRequest>>,
) -> Response {
    if !state.is_local_host_peer(client) {
        return ApiError::forbidden(
            codes::GATEWAY_INVESTIGATION_LOOPBACK_ONLY,
            "gateway investigation is loopback-only",
        )
        .into_response();
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let command_id = match request.command_id.as_deref().map(str::trim) {
        None => None,
        Some(id) if valid_command_id(id) => Some(id.to_string()),
        Some(id) => {
            return ApiError::bad_request(
                codes::INVESTIGATION_BAD_PARAMS,
                format!(
                    "invalid command_id {id:?}: 1..={MAX_COMMAND_ID_BYTES} bytes of [A-Za-z0-9_.:-]"
                ),
            )
            .into_response();
        }
    };
    let on_busy = match parse_on_busy(request.on_busy.as_deref()) {
        Ok(on_busy) => on_busy,
        Err(err) => return (*err).into_response(),
    };
    let requested_by = request.requested_by.clone();
    let launch = request.into_launch();
    match launch_investigation(
        &state,
        &agent_id,
        &launch,
        command_id,
        requested_by,
        LaunchSource::GatewayPlane,
        on_busy,
    )
    .await
    {
        Ok(outcome) => {
            let receipt = GatewayInvestigationReceipt {
                agent_id,
                command_id: outcome.command.command_id.clone(),
                topic: outcome.topic,
                requested_by: outcome.command.requested_by.clone(),
                quota: outcome.quota,
            };
            let status = if outcome.replayed {
                StatusCode::OK
            } else {
                StatusCode::ACCEPTED
            };
            (status, Json(receipt)).into_response()
        }
        Err(response) => response,
    }
}

// ── 查看 ─────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct ReportDirView {
    configured: bool,
    path: Option<String>,
}

#[derive(Debug, Serialize)]
struct InvestigationCommandView {
    command_id: Option<String>,
    kind: Option<String>,
    /// 谁发起的（审计）：`admin:<token 指纹>`；空 = 本机命令 / 历史记录。
    requested_by: Option<String>,
    requested_at: Option<String>,
    /// agent 取走命令的时刻（阶段回报）；`null` = 还没被取走。
    claimed_at: Option<String>,
    acknowledged_at: Option<String>,
    outcome: Option<String>,
    detail: Option<String>,
}

fn command_view(command: Option<&StoredAgentCommand>) -> InvestigationCommandView {
    match command {
        Some(command) => InvestigationCommandView {
            command_id: Some(command.command_id.clone()),
            kind: Some(command.kind.clone()),
            requested_by: Some(command.requested_by.clone()),
            requested_at: chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
                command.requested_at_ms,
            )
            .map(|at| at.to_rfc3339()),
            claimed_at: command.claimed_at.clone(),
            acknowledged_at: command.acked_at.clone(),
            outcome: command.outcome.clone(),
            detail: command.detail.clone(),
        },
        None => InvestigationCommandView {
            command_id: None,
            kind: None,
            requested_by: None,
            requested_at: None,
            claimed_at: None,
            acknowledged_at: None,
            outcome: None,
            detail: None,
        },
    }
}

#[derive(Debug, Serialize)]
struct InvestigationCapabilitiesView {
    pub surfaces: Vec<String>,
    pub privileged: bool,
}

fn capabilities_view(
    capabilities: Option<&InvestigationCapabilities>,
) -> Option<InvestigationCapabilitiesView> {
    capabilities.map(|capabilities| InvestigationCapabilitiesView {
        surfaces: capabilities.surfaces.clone(),
        privileged: capabilities.privileged,
    })
}

#[derive(Debug, Serialize)]
struct InvestigationLaunchResponse {
    agent_id: String,
    /// 这台 agent 自报的调查能力（`None` = 还没报过）—— 页面据此置灰菜单。
    capabilities: Option<InvestigationCapabilitiesView>,
    /// 本网关允许的面（配置 ∩ 词表）：与 `capabilities` 的**交集**才是可点的。
    allowed_topics: Vec<String>,
    /// 这台机器实际被授权的面（上界 ∩ 按 agent 授权）—— 下发时的闸用的就是它。
    granted_topics: Vec<String>,
    command: InvestigationCommandView,
}

/// gateway-plane 的回执：中心只需要能对上的那几项（不重复下发视图）。
#[derive(Debug, Serialize)]
struct GatewayInvestigationReceipt {
    agent_id: String,
    command_id: String,
    topic: String,
    requested_by: String,
    /// 受理后的配额快照（与 409 / 429 的 `quota` 同一组字段）。
    quota: InvestigationQuotaSnapshot,
}

/// 一条报告的**列表视图**（不带正文：列表不该为几十 KB 的报告付费）。
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
struct InvestigationReportView {
    pub command_id: String,
    pub topic: String,
    pub observed_at: String,
    /// 结论档：`ok` / `warn` / `fail`；报告里没写就是 `unknown`。
    pub overall: String,
    pub verdict: String,
    pub findings_ok: u64,
    pub findings_warn: u64,
    pub findings_fail: u64,
    /// 无法判定（读不到 / 平台不支持 / 源不存在）。**不能省**：
    /// 少了这一个计数，页面就会把“没读到”当成“正常”。
    pub findings_unknown: u64,
    /// 这一题做不做安全判定。`false`（如 `exposure`）时 verdict 只说“N 项证据”，
    /// 页面不得渲染成“全部正常”；老报告没有这个字段 → 当作 `true`。
    pub judged: bool,
    /// 帧里的 `seq`：同 `command_id` 重复投递时按它保留最新的一条。
    pub seq: u64,
}

/// 本 agent 的**调查额度**：页面要能回答「为什么点了没反应（429）」而不必去翻配置。
#[derive(Debug, Serialize)]
struct InvestigationQuotaView {
    /// 每小时上限（`[investigations] max_per_agent_per_hour`；`0` = 不限）。
    limit_per_hour: u32,
    /// 最近一小时**已发起**次数（数的是尝试，含被覆盖/未确认的）。`None` = 库读不出来。
    used_last_hour: Option<u64>,
}

/// 按 agent 的允许集（页面据此画“已开启 / 未开启”与保存按钮）。
#[derive(Debug, Serialize)]
struct InvestigationGrantView {
    /// 历史字段：旧构建用它表示“没有本机行、跟随上界”。
    ///
    /// **现在恒为 `false`**（缺行就是全关）。保留它只是为了让旧前端能继续解析回包。
    inherited: bool,
    /// 本机存下来的面；`[]` = 一个面都没开（默认状态也是这个值）。
    topics: Vec<String>,
    updated_at: Option<String>,
    /// 谁改的（`admin:<token 指纹>`）。
    updated_by: Option<String>,
}

fn grant_view(grant: Option<&StoredInvestigationGrant>) -> InvestigationGrantView {
    match grant {
        Some(grant) => InvestigationGrantView {
            inherited: false,
            topics: grant.topics.clone(),
            updated_at: Some(grant.updated_at.clone()),
            updated_by: Some(grant.updated_by.clone()),
        },
        None => InvestigationGrantView {
            inherited: false,
            topics: Vec::new(),
            updated_at: None,
            updated_by: None,
        },
    }
}

#[derive(Debug, Serialize)]
struct InvestigationListResponse {
    pub agent_id: String,
    /// 这台 agent 自报的调查能力（`None` = 还没报过）—— 与下发时的闸同一口径。
    pub capabilities: Option<InvestigationCapabilitiesView>,
    /// 本网关允许的面（配置 ∩ 词表）——**上界**。
    pub allowed_topics: Vec<String>,
    /// 按 agent 的允许集（**缺行 = 全关**，与采集面一致）。
    pub grant: InvestigationGrantView,
    /// 真正能跑的面 = 上界 ∩ 按 agent 授权 ∩ agent 自报能力（菜单该亮的集合）。
    pub effective_topics: Vec<String>,
    /// 本 agent 的额度使用情况。
    pub quota: InvestigationQuotaView,
    /// 报告的**可见**保留天数（`0` = 不限）；超期的报告不会出现在 `reports` 里。
    pub retention_days: u32,
    pub report_dir: ReportDirView,
    pub latest_command: InvestigationCommandView,
    pub reports: Vec<InvestigationReportView>,
}

#[derive(Debug, Serialize)]
struct InvestigationReportResponse {
    pub agent_id: String,
    pub command_id: String,
    /// 报告正文（agentd `Report::to_json` 的原样对象，已含 `command_id`）。
    pub report: Value,
}

/// 报告目录 = 配置值 ∪ `[data_plane] work_dir`。
///
/// 三种情况：
///   · `report_dir` 是**绝对路径** → 直接用（不要求挂 `work_dir`：单独挂一个卷也能读）；
///   · `report_dir` 是相对路径 → `<work_dir>/<report_dir>`；
///   · 没配 → `<work_dir>/data/ivsrep`（与数据面默认 sink 对齐）。
/// 没有 `work_dir` 且没配绝对路径时 `None`：页面会说明“报告目录没挂进来”，而不是假装没有报告。
fn resolve_report_dir(work_dir: Option<&Path>, configured: Option<&Path>) -> Option<PathBuf> {
    let relative = configured.unwrap_or(Path::new(DEFAULT_REPORT_DIR));
    if relative.is_absolute() {
        return Some(relative.to_path_buf());
    }
    work_dir.map(|root| root.join(relative))
}

fn report_dir(state: &ApiState) -> Option<PathBuf> {
    resolve_report_dir(
        state.config.data_plane_work_dir.as_deref(),
        state.config.investigation_report_dir.as_deref(),
    )
}

/// `GET /api/v1/admin/agents/{agent_id}/investigations`。
///
/// 一次拿全「最近一次下发 + 这个 Agent 的报告列表」：页面只轮询这一个端点。
pub async fn list_agent_investigations(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    expire_stale_commands(&state, &agent_id).await;
    let capabilities = match load_investigation_capabilities(&state, &agent_id).await {
        Ok(capabilities) => capabilities,
        Err(response) => return response,
    };
    let grant = match load_grant(&state, &agent_id).await {
        Ok(grant) => grant,
        Err(response) => return response,
    };
    let ceiling = effective_allowed_topics(state.config.investigation_allowed_topics.as_deref());
    let granted = granted_topics(&ceiling, grant.as_ref());
    let command = match state
        .store
        .get_latest_agent_command(&agent_id, INVESTIGATE_KIND)
        .await
    {
        Ok(command) => command,
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_COMMAND_LOAD_FAILED,
                "failed to load agent command",
                err,
            )
            .into_response();
        }
    };
    let dir = report_dir(&state);
    let retention_days = state.config.investigation_report_retention_days;
    let now = chrono::Utc::now();
    // 额度使用数：读不出来不影响整页（`None` = 页面显示 `—`，但授权/报告照常展示）。
    let used_last_hour = match state
        .store
        .count_agent_commands_since(
            &agent_id,
            INVESTIGATE_KIND,
            now.timestamp_millis() - 60 * 60 * 1000,
        )
        .await
    {
        Ok(count) => Some(count),
        Err(err) => {
            log::warn!(
                "event=InvestigationQuotaUnreadable agent_id={} detail=\"{err}\"",
                agent_id
            );
            None
        }
    };
    let reports = match dir.as_deref() {
        Some(dir) => match load_agent_reports(dir, &agent_id, retention_days, now) {
            Ok(reports) => reports,
            Err(err) => {
                // 目录不可读 ≠ 「没有报告」：说清楚，别让页面显示一片空白。
                log::warn!(
                    "event=InvestigationReportsUnreadable agent_id={} dir={} detail=\"{err}\"",
                    agent_id,
                    dir.display()
                );
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    Json(InvestigationListResponse {
        agent_id,
        capabilities: capabilities_view(capabilities.as_ref()),
        allowed_topics: ceiling.into_iter().map(str::to_string).collect(),
        grant: grant_view(grant.as_ref()),
        effective_topics: usable_topics(&granted, capabilities.as_ref()),
        quota: InvestigationQuotaView {
            limit_per_hour: state.config.investigation_max_per_agent_per_hour,
            used_last_hour,
        },
        retention_days,
        report_dir: ReportDirView {
            configured: dir.is_some(),
            path: dir.map(|dir| dir.display().to_string()),
        },
        latest_command: command_view(command.as_ref()),
        reports,
    })
    .into_response()
}

/// `GET /api/v1/admin/agents/{agent_id}/investigations/{command_id}`：读回完整报告。
pub async fn view_agent_investigation_report(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((agent_id, command_id)): AxumPath<(String, String)>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let Some(dir) = report_dir(&state) else {
        return ApiError::not_found(
            codes::INVESTIGATION_REPORT_NOT_FOUND,
            "investigation report directory is not mounted ([data_plane] work_dir unset)",
        )
        .into_response();
    };
    match find_agent_report(
        &dir,
        &agent_id,
        &command_id,
        state.config.investigation_report_retention_days,
        chrono::Utc::now(),
    ) {
        Ok(Some(report)) => Json(InvestigationReportResponse {
            agent_id,
            command_id,
            report,
        })
        .into_response(),
        Ok(None) => ApiError::not_found(
            codes::INVESTIGATION_REPORT_NOT_FOUND,
            format!("no investigation report for command {command_id}"),
        )
        .into_response(),
        Err(err) => ApiError::internal(
            codes::INVESTIGATION_REPORT_NOT_FOUND,
            "failed to read investigation reports",
            err,
        )
        .into_response(),
    }
}

// ── 按 agent 授权（页面可改，即时生效）────────────────────────────────

/// 写这台机器的允许集（**下界**）。`[]` = 一个面都不开（与默认状态同义）。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetInvestigationGrantRequest {
    pub topics: Vec<String>,
}

#[derive(Debug, Serialize)]
struct InvestigationGrantResponse {
    agent_id: String,
    grant: InvestigationGrantView,
    /// 真正能跑的面（上界 ∩ 下界 ∩ 能力）—— 保存后页面直接拿它刷新菜单。
    effective_topics: Vec<String>,
}

/// 把请求里的面收敛成**词表顺序**的集合：去重、拒未知、拒越界。
///
/// 越界（不在 `[investigations] allowed_topics` 里）直接 403，而不是静默夹住：
/// 下界能悄无声息地被“夹小”的话，运维看到的结果会与配置对不上。
fn normalize_grant_topics(
    ceiling: &[&'static str],
    requested: &[String],
) -> Result<Vec<String>, Box<ApiError>> {
    for raw in requested {
        let topic = raw.trim();
        if !TOPICS.contains(&topic) {
            return Err(Box::new(ApiError::bad_request(
                codes::INVESTIGATION_UNKNOWN_TOPIC,
                format!(
                    "unknown investigation topic {topic:?} (known: {})",
                    TOPICS.join(", ")
                ),
            )));
        }
        if !ceiling.contains(&topic) {
            let listed = if ceiling.is_empty() {
                "none".to_string()
            } else {
                ceiling.join(", ")
            };
            return Err(Box::new(ApiError::forbidden(
                codes::INVESTIGATION_NOT_ALLOWED,
                format!(
                    "investigation topic {topic:?} is disabled on this gateway (allowed: {listed}); \
                     a per-agent grant can only narrow that list"
                ),
            )));
        }
    }
    Ok(TOPICS
        .iter()
        .filter(|topic| requested.iter().any(|raw| raw.trim() == **topic))
        .map(|topic| (*topic).to_string())
        .collect())
}

/// 保存后的统一回包：允许集 + 生效集（页面一次就能把菜单刷对）。
#[allow(clippy::result_large_err)]
async fn grant_response(state: &ApiState, agent_id: String) -> Result<Response, Response> {
    let capabilities = load_investigation_capabilities(state, &agent_id).await?;
    let grant = load_grant(state, &agent_id).await?;
    let ceiling = effective_allowed_topics(state.config.investigation_allowed_topics.as_deref());
    let granted = granted_topics(&ceiling, grant.as_ref());
    Ok(Json(InvestigationGrantResponse {
        agent_id,
        grant: grant_view(grant.as_ref()),
        effective_topics: usable_topics(&granted, capabilities.as_ref()),
    })
    .into_response())
}

/// `PUT /api/v1/admin/agents/{agent_id}/investigations/grant`：设置这台机器开哪几个面。
///
/// 只影响**下发**（能不能发命令），不影响已落盘报告的读取 —— 取证记录不该因为事后收权就看不到。
pub async fn set_agent_investigation_grant(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(request): Json<SetInvestigationGrantRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let ceiling = effective_allowed_topics(state.config.investigation_allowed_topics.as_deref());
    let topics = match normalize_grant_topics(&ceiling, &request.topics) {
        Ok(topics) => topics,
        Err(err) => return (*err).into_response(),
    };
    let grant = StoredInvestigationGrant {
        agent_id: agent_id.clone(),
        topics,
        updated_at: chrono::Utc::now().to_rfc3339(),
        // G1/审计：授权变更也要能回答“谁点的”（与命令台账同一口径）。
        updated_by: admin_actor(&state.config),
    };
    if let Err(err) = state.store.upsert_investigation_grant(&grant).await {
        return ApiError::internal(
            codes::INVESTIGATION_GRANT_STORE_FAILED,
            "failed to save investigation grant",
            err,
        )
        .into_response();
    }
    match grant_response(&state, agent_id).await {
        Ok(response) => response,
        Err(response) => response,
    }
}

/// `DELETE /api/v1/admin/agents/{agent_id}/investigations/grant`：清空这台机器的授权。
///
/// 删行 = 回到**默认全关**（与采集面一致：没派过活就不采）。旧构建里这里叫“恢复继承”，
/// 因为它的默认是上界；现在默认是空集，所以删行不再等于“全开”。
pub async fn reset_agent_investigation_grant(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    if let Err(err) = state.store.delete_investigation_grant(&agent_id).await {
        return ApiError::internal(
            codes::INVESTIGATION_GRANT_STORE_FAILED,
            "failed to reset investigation grant",
            err,
        )
        .into_response();
    }
    match grant_response(&state, agent_id).await {
        Ok(response) => response,
        Err(response) => response,
    }
}

/// 与 `view_agent_fact_refresh` 同一套收口：长期离线 / 旧 agent 的命令不该永远显示「等待认领」。
async fn expire_stale_commands(state: &ApiState, agent_id: &str) {
    let now = chrono::Utc::now();
    if let Err(err) = state
        .store
        .expire_pending_agent_commands(
            agent_id,
            now.timestamp_millis() - PENDING_COMMAND_TTL_MS,
            &now.to_rfc3339(),
        )
        .await
    {
        log::warn!(
            "event=AgentCommandExpireFailed agent_id={} detail=\"{err}\"",
            agent_id
        );
    }
}

// ── 读报告 ───────────────────────────────────────────────────────────────

/// 目录里的一条记录（已按 `command_id` 去重、按 `seq` 取最新）。
#[derive(Debug)]
struct StoredReport {
    view: InvestigationReportView,
    report: Value,
}

/// 读这个 Agent 的报告（新 → 旧，最多 [`MAX_REPORTS`] 条）。
///
/// `retention_days` = 可见保留期（`0` = 不限）：超期的报告不返回。
fn load_agent_reports(
    dir: &Path,
    agent_id: &str,
    retention_days: u32,
    now: chrono::DateTime<chrono::Utc>,
) -> io::Result<Vec<InvestigationReportView>> {
    Ok(collect_reports(dir, agent_id)?
        .into_iter()
        .filter(|report| within_retention(&report.view.observed_at, retention_days, now))
        .map(|report| report.view)
        .collect())
}

/// 数据清单里的**调查数据**段：最近 `limit` 份报告的摘要（新 → 旧）。
///
/// 与 `GET /api/v1/admin/agents/{id}/investigations` 的 `reports` **同一读法**（同一目录、
/// 同一保留期、同一 `command_id` 去重），只是裁剪成上报契约（不带正文）。
/// 目录没配 / 读不出来 → 空表 + 日志：**不把「读不到」伪装成「没有」**。
pub(super) fn manifest_entries(
    state: &ApiState,
    agent_id: &str,
    limit: usize,
) -> Vec<AgentInvestigationEntry> {
    let Some(dir) = report_dir(state) else {
        return Vec::new();
    };
    let retention_days = state.config.investigation_report_retention_days;
    match load_agent_reports(&dir, agent_id, retention_days, chrono::Utc::now()) {
        Ok(reports) => reports
            .into_iter()
            .take(limit)
            .map(|report| AgentInvestigationEntry {
                command_id: report.command_id,
                topic: report.topic,
                observed_at: DateTime::from_rfc3339(&report.observed_at)
                    .unwrap_or_else(DateTime::now),
                overall: report.overall,
                verdict: report.verdict,
                findings_ok: report.findings_ok as i64,
                findings_warn: report.findings_warn as i64,
                findings_fail: report.findings_fail as i64,
                findings_unknown: report.findings_unknown as i64,
                judged: report.judged,
            })
            .collect(),
        Err(err) => {
            log::warn!(
                "event=AgentManifestReportsUnreadable agent_id={} dir={} detail=\"{err}\"",
                agent_id,
                dir.display()
            );
            Vec::new()
        }
    }
}

/// 调查运行态（中心事前就知道在飞、容量、配额）：与队列表/配额响应同口径。
///
/// `in_flight` = 当前队列头（已认领则在执行，未认领则等待 agentd 取走）；
/// `queued` = 等待条数（不含队列头）；`queue_depth` = 固定等待上限。
pub(super) async fn investigation_runtime(
    state: &ApiState,
    agent_id: &str,
    now_ms: i64,
) -> Result<wist_control::AgentInvestigationRuntime, crate::infra::StoreError> {
    let pending = state
        .store
        .list_pending_agent_commands_of_kind(
            agent_id,
            INVESTIGATE_KIND,
            now_ms - PENDING_COMMAND_TTL_MS,
        )
        .await?;
    let in_flight = pending.first().map(investigation_task);
    let queued = pending.len().saturating_sub(1) as i64;
    let limit = state.config.investigation_max_per_agent_per_hour;
    let quota = if limit == 0 {
        wist_control::AgentInvestigationQuota {
            limit: 0,
            remaining: None,
            reset_at: None,
        }
    } else {
        let since = now_ms - 60 * 60 * 1000;
        let used = state
            .store
            .count_agent_commands_since(agent_id, INVESTIGATE_KIND, since)
            .await?;
        let oldest = if used > 0 {
            state
                .store
                .oldest_agent_command_since(agent_id, INVESTIGATE_KIND, since)
                .await?
        } else {
            None
        };
        let remaining = u64::from(limit).saturating_sub(used);
        let reset_at = oldest
            .and_then(|ms| {
                chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms + 60 * 60 * 1000)
            })
            .and_then(|at| DateTime::from_rfc3339(&at.to_rfc3339()));
        wist_control::AgentInvestigationQuota {
            limit: i64::from(limit),
            remaining: Some(remaining.min(i64::MAX as u64) as i64),
            reset_at,
        }
    };
    Ok(wist_control::AgentInvestigationRuntime {
        in_flight,
        queue_depth: MAX_QUEUED_INVESTIGATIONS as i64,
        queued,
        quota,
    })
}

/// 机队视图里的「最近几条调查任务」：网关 `agent_commands` 里本来就有。
///
/// `topic` 从建行时的 `params` 里取（与下发同一份），不靠报告文件名或时间窗猜；
/// `outcome` 未回执时为 `None` —— 「还在跑」不得写成 `succeeded`。
pub(super) async fn recent_investigation_tasks(
    state: &ApiState,
    agent_id: &str,
    since_ms: i64,
    limit: usize,
) -> Result<Vec<AgentInvestigationTask>, crate::infra::StoreError> {
    let commands = state
        .store
        .list_recent_agent_commands(agent_id, INVESTIGATE_KIND, since_ms, limit)
        .await?;
    Ok(commands.iter().map(investigation_task).collect())
}

fn investigation_task(command: &StoredAgentCommand) -> AgentInvestigationTask {
    AgentInvestigationTask {
        command_id: command.command_id.clone(),
        topic: command_topic(&command.params),
        requested_at: datetime_from_ms(command.requested_at_ms),
        claimed_at: command
            .claimed_at
            .as_deref()
            .and_then(DateTime::from_rfc3339),
        acked_at: command.acked_at.as_deref().and_then(DateTime::from_rfc3339),
        outcome: command.outcome.clone(),
        detail: command.detail.clone(),
    }
}

/// 从命令 `params` 里取题面：解析不了就是空串（页面显示“未知面”，不冒充一种调查）。
fn command_topic(params: &str) -> String {
    serde_json::from_str::<Value>(params)
        .ok()
        .and_then(|value| {
            value
                .get("topic")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default()
}

fn datetime_from_ms(ms: i64) -> DateTime {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .and_then(|at| DateTime::from_rfc3339(&at.to_rfc3339()))
        .unwrap_or_else(DateTime::now)
}

/// 找一份指定 `command_id` 的报告正文。
///
/// 同样受可见保留期约束：过期后**按 id 也读不回来**（否则“过期”只是列表看不见）。
fn find_agent_report(
    dir: &Path,
    agent_id: &str,
    command_id: &str,
    retention_days: u32,
    now: chrono::DateTime<chrono::Utc>,
) -> io::Result<Option<Value>> {
    Ok(collect_reports(dir, agent_id)?
        .into_iter()
        .find(|report| {
            report.view.command_id == command_id
                && within_retention(&report.view.observed_at, retention_days, now)
        })
        .map(|report| report.report))
}

fn collect_reports(dir: &Path, agent_id: &str) -> io::Result<Vec<StoredReport>> {
    let canonical_root = match fs::canonicalize(dir) {
        Ok(root) => root,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut files: Vec<PathBuf> = fs::read_dir(&canonical_root)?
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_type()
                .map(|kind| kind.is_file())
                .unwrap_or(false)
        })
        .map(|entry| entry.path())
        .filter(|path| is_report_file(path))
        .collect();
    // 先排序再截断：`read_dir` 的顺序本来就不保证，先 `take` 就变成「每次看的文件集可能不同」，
    // 大到目录被塞满时会出现「同一份报告一会儿在一会儿没了」。
    //
    // 排序**先看是不是报告文件**，再看路径倒序：
    //   `report_dir` 可以指到 `data/out_dat`（那里还有 raw / parsed / ignore 这类日志 JSON）。
    //   纯路径字典序会把 `agent-ivsrep.jsonl` 排到最后，而文件数 / 字节预算有限 ——
    //   一旦被日志 JSON 吃满，报告文件根本不会被读到（页面永远「报告未到」）。
    files.sort_by(|left, right| {
        report_like(right)
            .cmp(&report_like(left))
            .then_with(|| right.cmp(left))
    });
    files.truncate(MAX_REPORT_FILES);

    let mut by_command: BTreeMap<String, StoredReport> = BTreeMap::new();
    let mut total = 0u64;
    for file in files {
        // 符号链接逃逸：`read_dir` 出来的路径也要 `canonicalize` 后再判是否仍在根内。
        let Ok(real) = fs::canonicalize(&file) else {
            continue;
        };
        if !real.starts_with(&canonical_root) {
            continue;
        }
        let Ok(metadata) = fs::metadata(&real) else {
            continue;
        };
        // 预算 = 单文件上限 ∩ 剩余总量。预算花完就不再往下读：按倒序遍历，后面的文件更旧。
        let remaining = MAX_TOTAL_BYTES.saturating_sub(total);
        if remaining == 0 {
            break;
        }
        let budget = metadata.len().min(MAX_FILE_BYTES).min(remaining);
        if budget == 0 {
            // **空文件不是预算花完**：`out_dat` 里 `ignore.json` / `error.json` 这类 0 字节
            // 占位按路径倒序可能排在报告文件前面 —— 一刀切 `break` 会把后面的报告全跳过，
            // 页面就一直说「报告目录里还没有这台主机的报告」（文件明明就在那儿）。
            // 跳过它，继续看下一个。
            continue;
        }
        let Ok(bytes) = read_tail(&real, budget) else {
            continue;
        };
        total += bytes.len() as u64;
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(record) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let Some(report) = parse_report_line(&record, agent_id) else {
                continue;
            };
            // at-least-once：同一 `command_id` 保留 `seq` 最大的那条。
            match by_command.get(&report.view.command_id) {
                Some(existing) if existing.view.seq >= report.view.seq => {}
                _ => {
                    by_command.insert(report.view.command_id.clone(), report);
                }
            }
        }
    }

    let mut reports: Vec<StoredReport> = by_command.into_values().collect();
    reports.sort_by(|left, right| {
        right
            .view
            .seq
            .cmp(&left.view.seq)
            .then_with(|| right.view.observed_at.cmp(&left.view.observed_at))
    });
    reports.truncate(MAX_REPORTS);
    Ok(reports)
}

/// 读文件**尾部**至多 `budget` 字节（不足则全读），并丢掉被截断的第一行。
///
/// 为什么读尾不读头：sink 是**追加**写的，新报告在末尾；而且 wparse 不轮转报告文件
/// （`agent-ivsrep.jsonl` 会一直长），最先撞上的是“文件比上限还大”—— 那时把整个文件跳掉，
/// 页面就会从「有报告」突变成「没报告」，而这正是出事时最不能出现的假象。
fn read_tail(path: &Path, budget: u64) -> io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len <= budget {
        let mut bytes = Vec::with_capacity(len as usize);
        file.read_to_end(&mut bytes)?;
        return Ok(bytes);
    }
    file.seek(SeekFrom::Start(len - budget))?;
    let mut bytes = Vec::with_capacity(budget as usize);
    file.read_to_end(&mut bytes)?;
    // 第一行几乎肯定被切了一半：从第一个换行之后开始（整段没有换行就什么都不要）。
    match bytes.iter().position(|byte| *byte == b'\n') {
        Some(index) => {
            bytes.drain(..=index);
        }
        None => bytes.clear(),
    }
    Ok(bytes)
}

fn is_report_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".json") || lower.ends_with(".jsonl") || lower.ends_with(".ndjson")
}

/// 文件名像不像「调查报告」：`report_dir` 指向 `data/out_dat` 这类混放目录时，
/// 读取预算要先给报告，不能先被日志 JSON 吃掉。
///
/// 只是**排序提示**，不是筛选条件 —— 不匹配的文件仍然会被扫（预算还有时），
/// 所以自定义 sink 文件名（不含 `ivsrep`）也不会丢报告，只是退回路径倒序。
fn report_like(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.to_ascii_lowercase().contains("ivsrep"))
        .unwrap_or(false)
}

/// 把一行数据面记录解析成报告。
///
/// 记录形状（`business.d/agent_ivsrep.toml` 的 file sink 输出）：
/// ```text
/// {"schema":"v1","agent":"<id>","ts":"…","seq":12,…,"body":"<Report JSON 字符串>"}
/// ```
/// `body` 是字符串（OML 把帧正文当 `chars` 读），所以要再解一层；也接受已经是对象的情况
/// （将来 OML 改成结构化字段时不用改网关）。
fn parse_report_line(record: &Value, agent_id: &str) -> Option<StoredReport> {
    // 归属只看信封：与网关内部接入端点同一条纪律（身份不从正文自称来）。
    let envelope_agent = record.get("agent").and_then(Value::as_str)?;
    if envelope_agent != agent_id {
        return None;
    }
    let body = match record.get("body") {
        Some(Value::String(text)) => serde_json::from_str::<Value>(text).ok()?,
        Some(value @ Value::Object(_)) => value.clone(),
        _ => return None,
    };
    let command_id = body.get("command_id").and_then(Value::as_str)?.to_string();
    let topic = body
        .get("topic")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let observed_at = body
        .get("observed_at")
        .and_then(Value::as_str)
        .or_else(|| record.get("ts").and_then(Value::as_str))
        .unwrap_or_default()
        .to_string();
    let summary = body.get("summary");
    let count = |key: &str| {
        summary
            .and_then(|summary| summary.get(key))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let overall = summary
        .and_then(|summary| summary.get("overall"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let verdict = body
        .get("verdict")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let seq = record.get("seq").and_then(Value::as_u64).unwrap_or(0);
    Some(StoredReport {
        view: InvestigationReportView {
            command_id,
            topic,
            observed_at,
            overall,
            verdict,
            findings_ok: count("ok"),
            findings_warn: count("warn"),
            findings_fail: count("fail"),
            findings_unknown: count("unknown"),
            // 0.17 之前的报告没有这个字段；那些题都是做安全判定的，所以默认 true。
            judged: body.get("judged").and_then(Value::as_bool).unwrap_or(true),
            seq,
        },
        report: body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wist-gateway-investigations-{name}-{suffix}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn report_line(agent: &str, seq: u64, command_id: &str) -> String {
        let body = serde_json::json!({
            "command": "investigate",
            "topic": "disk",
            "report_schema": "wist.investigation.disk/v1",
            "observed_at": "2026-10-30T10:00:00Z",
            "command_id": command_id,
            "findings": [],
            "summary": { "ok": 3, "warn": 1, "fail": 0, "unknown": 0, "overall": "warn" },
            "judged": true,
            "verdict": "3 项正常 / 1 项警告 / 0 项失败"
        })
        .to_string();
        serde_json::json!({
            "schema": "v1",
            "agent": agent,
            "ts": "2026-10-30T10:00:00Z",
            "seq": seq,
            "body": body,
        })
        .to_string()
    }

    /// 审计字段：一行、有界；空值回落成 `center`。
    #[test]
    fn actors_are_one_line_and_bounded() {
        assert_eq!(normalize_actor("center:alice"), "center:alice");
        assert_eq!(normalize_actor("  center:alice  "), "center:alice");
        assert_eq!(normalize_actor("a\nb\tc"), "a b c");
        assert_eq!(normalize_actor("   "), "center");
        assert_eq!(
            normalize_actor(&"x".repeat(MAX_ACTOR_CHARS + 20))
                .chars()
                .count(),
            MAX_ACTOR_CHARS
        );
    }

    #[test]
    fn params_are_narrowed_to_the_agentd_vocabulary() {
        let (params, topic) = build_params(&LaunchInvestigationRequest {
            topic: None,
            path: Some("/var".to_string()),
            top: Some(500),
            min_size: None,
            depth: Some(0),
            max_seconds: Some(10_000),
            ..Default::default()
        })
        .expect("params");
        assert_eq!(topic, "disk");
        let value: Value = serde_json::from_str(&params).expect("json");
        assert_eq!(value["topic"], "disk");
        assert_eq!(value["path"], "/var");
        assert_eq!(value["top"], 50, "top 由网关夹紧，不放宽");
        assert_eq!(value["depth"], 1);
        assert_eq!(
            value["max_seconds"], 300,
            "与 agentd 的 MAX_SCAN_SECONDS 同值"
        );
        assert!(value.get("min_size").is_none(), "没给就不发");
    }

    #[test]
    fn logins_params_are_forwarded_and_source_is_validated() {
        let (params, topic) = build_params(&LaunchInvestigationRequest {
            topic: Some("logins".to_string()),
            since: Some(1_800_000_000),
            limit: Some(9999),
            source: Some("10.0.0.0/24".to_string()),
            ..Default::default()
        })
        .expect("params");
        assert_eq!(topic, "logins");
        let value: Value = serde_json::from_str(&params).expect("json");
        assert_eq!(value["since"], 1_800_000_000);
        assert_eq!(value["limit"], 200, "limit 与 agentd 的 MAX_LIMIT 同值夹紧");
        assert_eq!(value["source"], "10.0.0.0/24");

        let (params, _) = build_params(&LaunchInvestigationRequest {
            topic: Some("logins".to_string()),
            source: Some(" 2001:db8::/32 ".to_string()),
            ..Default::default()
        })
        .expect("trimmed ipv6 source");
        let value: Value = serde_json::from_str(&params).expect("json");
        assert_eq!(value["source"], "2001:db8::/32");

        for bad in ["", "bad", "10.0.0.0/33", "2001:db8::/129"] {
            let err = build_params(&LaunchInvestigationRequest {
                topic: Some("logins".to_string()),
                source: Some(bad.to_string()),
                ..Default::default()
            });
            assert!(err.is_err(), "非法 source {bad:?} 必须被拒绝");
        }
    }

    #[test]
    fn gateway_launch_forwards_logins_params() {
        let request: GatewayLaunchInvestigationRequest = serde_json::from_str(
            r#"{"topic":"logins","since":1800000000,"limit":20,"source":"10.0.0.0/24"}"#,
        )
        .expect("request");
        let launch = request.into_launch();
        assert_eq!(launch.since, Some(1_800_000_000));
        assert_eq!(launch.limit, Some(20));
        assert_eq!(launch.source.as_deref(), Some("10.0.0.0/24"));
        let (params, topic) = build_params(&launch).expect("params");
        assert_eq!(topic, "logins");
        let value: Value = serde_json::from_str(&params).expect("json");
        assert_eq!(value["since"], 1_800_000_000);
        assert_eq!(value["limit"], 20);
        assert_eq!(value["source"], "10.0.0.0/24");
    }

    #[test]
    fn flow_watch_params_are_validated_and_clamped() {
        let (params, topic) = build_params(&LaunchInvestigationRequest {
            topic: Some("flow-watch".to_string()),
            duration_seconds: Some(9999),
            cidrs: Some(vec![
                "10.0.0.0/8".to_string(),
                " 192.168.0.0/16 ".to_string(),
            ]),
            ports: Some(vec![22, 3389]),
            ifname: Some("eth0".to_string()),
            ..Default::default()
        })
        .expect("flow-watch params");
        assert_eq!(topic, "flow-watch");
        let value: Value = serde_json::from_str(&params).expect("json");
        assert_eq!(value["duration_seconds"], 1800);
        assert_eq!(
            value["cidrs"],
            serde_json::json!(["10.0.0.0/8", "192.168.0.0/16"])
        );
        assert_eq!(value["ports"], serde_json::json!([22, 3389]));
        assert_eq!(value["ifname"], "eth0");

        // 缺省参数（全部省略）也要能下发：默认网段/端口由 agentd 补。
        let (params, _) = build_params(&LaunchInvestigationRequest {
            topic: Some("flow-watch".to_string()),
            ..Default::default()
        })
        .expect("flow-watch defaults");
        let value: Value = serde_json::from_str(&params).expect("json");
        assert_eq!(value["topic"], "flow-watch");
        assert!(value.get("cidrs").is_none());

        for bad in [
            LaunchInvestigationRequest {
                topic: Some("flow-watch".to_string()),
                cidrs: Some(vec!["10.0.0.1/8".to_string()]),
                ..Default::default()
            },
            LaunchInvestigationRequest {
                topic: Some("flow-watch".to_string()),
                ports: Some(vec![0]),
                ..Default::default()
            },
            LaunchInvestigationRequest {
                topic: Some("flow-watch".to_string()),
                ifname: Some("auto".to_string()),
                ..Default::default()
            },
        ] {
            assert!(build_params(&bad).is_err(), "非法 flow-watch 参数应被拒绝");
        }
    }

    #[test]
    fn unknown_topics_and_unsafe_paths_are_rejected() {
        let unknown = build_params(&LaunchInvestigationRequest {
            topic: Some("memory".to_string()),
            ..Default::default()
        });
        assert!(unknown.is_err(), "不认识的题目必须拒绝，不能猜一个");

        for path in ["var/log", "/var/../etc", ""] {
            let err = build_params(&LaunchInvestigationRequest {
                path: Some(path.to_string()),
                ..Default::default()
            });
            assert!(err.is_err(), "path {path:?} 应被拒绝");
        }
    }

    /// 词表里的每个题目都要能下发、能授权：光登记进 `TOPICS` 但被参数校验挡下
    /// （或上界/授权收敛漏掉）同样是“页面点不了”。
    #[test]
    fn every_vocabulary_topic_is_dispatchable_and_grantable() {
        for topic in TOPICS {
            let (params, parsed_topic) = build_params(&LaunchInvestigationRequest {
                topic: Some((*topic).to_string()),
                ..Default::default()
            })
            .unwrap_or_else(|err| panic!("题目 {topic} 应能下发: {err:?}"));
            assert_eq!(parsed_topic, *topic);
            let value: Value = serde_json::from_str(&params).expect("json");
            assert_eq!(value["topic"], *topic);

            let ceiling = effective_allowed_topics(None);
            assert!(ceiling.contains(topic), "默认上界缺 {topic}");
            let normalized = normalize_grant_topics(&ceiling, &[(*topic).to_string()])
                .unwrap_or_else(|err| panic!("题目 {topic} 应能授权: {err:?}"));
            assert_eq!(normalized, vec![(*topic).to_string()]);
        }
    }

    /// 配置里的 `allowed_topics` 对新增面逐个收窄时按词表顺序输出。
    #[test]
    fn new_topics_can_be_narrowed_by_gateway_config() {
        let configured = vec![
            "process".to_string(),
            "sessions".to_string(),
            "packages".to_string(),
        ];
        assert_eq!(
            effective_allowed_topics(Some(&configured)),
            vec!["sessions", "packages", "process"]
        );
    }

    /// 题目词表：加题目是**跨仓**动作，这里钉住本网关认识的那几个。
    ///
    /// 漏改这里、只改了 agentd 的表现是：页面能选到题目但一下发就 400
    /// （`unknown investigation topic`）—— 所以让测试比人先发现。
    #[test]
    fn the_vocabulary_covers_the_topics_the_agents_implement() {
        let expected = [
            "disk",
            "load",
            "accounts",
            "persistence",
            "sessions",
            "packages",
            "exposure",
            "telemetry-health",
            "diagnose",
            "logins",
            "process",
            "flow-watch",
        ];
        for topic in expected {
            assert!(TOPICS.contains(&topic), "缺 {topic}: {TOPICS:?}");
        }
        assert_eq!(
            TOPICS.len(),
            expected.len(),
            "词表多出未登记的题目: {TOPICS:?}"
        );
    }

    /// 新契约的两个字段必须被保留：`unknown` 计数与 `judged`。
    /// 漏了前者，页面会把“读不到”当“正常”；漏了后者，会把证据型题目渲染成结论。
    #[test]
    fn the_report_view_keeps_unknown_and_judged() {
        let dir = temp_dir("unknown-judged");
        let file = dir.join("agent-ivsrep.jsonl");
        let body = serde_json::json!({
            "command": "investigate",
            "topic": "exposure",
            "report_schema": "wist.investigation.exposure/v1",
            "observed_at": "2026-10-31T10:00:00Z",
            "command_id": "cmd-x",
            "judged": false,
            "findings": [],
            "limits": ["仅快照"],
            "summary": { "ok": 1, "warn": 0, "fail": 0, "unknown": 1, "overall": "ok" },
            "verdict": "2 项证据（本调查不做安全判定）"
        })
        .to_string();
        let line = serde_json::json!({
            "schema": "v1",
            "agent": "agent-a",
            "ts": "2026-10-31T10:00:00Z",
            "seq": 1,
            "body": body,
        })
        .to_string();
        fs::write(&file, format!("{line}\n")).expect("write report");

        let reports = load_agent_reports(&dir, "agent-a", 0, chrono::Utc::now()).expect("load");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].findings_unknown, 1);
        assert!(!reports[0].judged, "证据型题目必须保留 judged=false");
        let _ = fs::remove_dir_all(dir);
    }

    /// 下界默认全关（与采集面一致）：没写过行 = 一个面都不给，写了才在上界内收窄。
    #[test]
    fn per_agent_grants_default_to_nothing() {
        let grant = |topics: &[&str]| StoredInvestigationGrant {
            agent_id: "agent-a".to_string(),
            topics: topics.iter().map(|topic| (*topic).to_string()).collect(),
            updated_at: "2026-11-01T00:00:00Z".to_string(),
            updated_by: "admin:test".to_string(),
        };

        assert!(
            granted_topics(TOPICS, None).is_empty(),
            "缺行 = 全关：上界开着也不等于这台机器开了"
        );
        assert!(granted_topics(TOPICS, Some(&grant(&[]))).is_empty());
        assert_eq!(
            granted_topics(TOPICS, Some(&grant(&["disk"]))),
            vec!["disk"]
        );
        // 下界不能超过上界：上界没有的面，行里写了也不生效。
        assert_eq!(
            granted_topics(&["load"], Some(&grant(&["disk", "load"]))),
            vec!["load"]
        );
        // 词表里不存在的值被滤掉（不 panic、不变成“放行”）。
        assert!(granted_topics(TOPICS, Some(&grant(&["nope"]))).is_empty());
    }

    /// 报告目录：缺省跟数据面布局；相对路径跟 `work_dir`；绝对路径不依赖挂载。
    #[test]
    fn the_report_directory_is_configurable_and_defaults_to_the_data_plane_layout() {
        let work = Path::new("/data-plane");
        assert_eq!(
            resolve_report_dir(Some(work), None),
            Some(PathBuf::from("/data-plane/data/ivsrep")),
            "缺省 = 数据面 sink 的 base（旧部署不用改配置）"
        );
        assert_eq!(
            resolve_report_dir(Some(work), Some(Path::new("reports"))),
            Some(PathBuf::from("/data-plane/reports")),
            "相对路径跟 work_dir"
        );
        assert_eq!(
            resolve_report_dir(None, Some(Path::new("/var/lib/wist/ivsrep"))),
            Some(PathBuf::from("/var/lib/wist/ivsrep")),
            "绝对路径不要求挂 work_dir（报告可以单独一个卷）"
        );
        assert_eq!(
            resolve_report_dir(None, None),
            None,
            "都没有 → 页面说“没挂进来”，而不是假装没报告"
        );
    }

    /// `[investigations] allowed_topics`：`None` = 上界全开；空表 = 全关；写错的 id 被滤掉。
    #[test]
    fn the_allowed_topic_set_is_config_intersected_with_the_vocabulary() {
        assert_eq!(effective_allowed_topics(None), TOPICS.to_vec());
        assert!(
            effective_allowed_topics(Some(&[])).is_empty(),
            "空表 = 一个都不许"
        );
        assert_eq!(
            effective_allowed_topics(Some(&["disk".to_string()])),
            vec!["disk"]
        );
        // 配置里写错/写了不存在的面：静默滤掉（不能变成 500，也不能“默认放行”）。
        let configured = vec!["nope".to_string(), "disk".to_string()];
        assert_eq!(effective_allowed_topics(Some(&configured)), vec!["disk"]);
        assert!(effective_allowed_topics(Some(&["nope".to_string()])).is_empty());
    }

    /// 可见保留期：只在窗口内返回；`0` = 不限；坏时间戳留着（不因脏数据把人挡在外面）。
    #[test]
    fn reports_are_only_visible_inside_the_retention_window() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-10-30T12:00:00Z")
            .expect("ts")
            .with_timezone(&chrono::Utc);

        assert!(within_retention("2026-10-30T11:00:00Z", 7, now));
        assert!(!within_retention("2026-10-01T11:00:00Z", 7, now));
        // 0 = 不限。
        assert!(within_retention("2020-01-01T00:00:00Z", 0, now));
        // 缺 / 坏值：保留（宁可多显示一条，也不把“时间格式不对”变成“看不到报告”）。
        assert!(within_retention("", 7, now));
        assert!(within_retention("not-a-time", 7, now));
    }

    #[test]
    fn reports_are_filtered_by_envelope_agent_and_deduped_by_command_id() {
        let dir = temp_dir("dedupe");
        let file = dir.join("agent-ivsrep.jsonl");
        let mut text = String::new();
        text.push_str(&report_line("agent-a", 5, "cmd-1"));
        text.push('\n');
        // 同一 command_id 的重复投递（数据面 at-least-once）：保留 seq 更大的那条。
        text.push_str(&report_line("agent-a", 9, "cmd-1"));
        text.push('\n');
        text.push_str(&report_line("agent-a", 6, "cmd-2"));
        text.push('\n');
        text.push_str(&report_line("agent-b", 99, "cmd-3"));
        text.push('\n');
        // 坏行：跳过，不影响其它报告。
        text.push_str("not json\n");
        fs::write(&file, text).expect("write reports");

        let reports = load_agent_reports(&dir, "agent-a", 0, chrono::Utc::now()).expect("load");
        assert_eq!(reports.len(), 2, "只留本机的两条，且 cmd-1 去重");
        assert_eq!(reports[0].command_id, "cmd-1", "按 seq 倒序");
        assert_eq!(reports[0].seq, 9, "保留 seq 更大的那条");
        assert_eq!(reports[1].command_id, "cmd-2");
        assert_eq!(reports[0].overall, "warn");
        assert_eq!(reports[0].findings_warn, 1);

        let body = find_agent_report(&dir, "agent-a", "cmd-2", 0, chrono::Utc::now())
            .expect("find")
            .expect("report");
        assert_eq!(body["command_id"], "cmd-2");
        assert!(
            find_agent_report(&dir, "agent-a", "cmd-3", 0, chrono::Utc::now())
                .expect("find")
                .is_none(),
            "别人的报告不能挂到这台机器上"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// `report_dir` 指到 `data/out_dat` 这类混放目录时，报告文件不能因为路径排序被挤出。
    ///
    /// 典型现场：`out_dat` 里还有 `raw.json` / `gateway.json` / `ignore.json` 等日志 JSON，
    /// 而读取预算（文件数 / 总字节）有限 —— 纯路径倒序会把 `agent-ivsrep.jsonl` 排到最后，
    /// 报告就被截掉，页面永远停在「报告未到」。
    #[test]
    fn reports_are_found_even_when_the_directory_has_many_other_json_files() {
        let dir = temp_dir("mixed-out-dat");
        // 35 个名字排在 `agent-ivsrep.jsonl` 之后的日志 JSON。
        for index in 0..35 {
            fs::write(
                dir.join(format!("z{index}.json")),
                "{\"raw\":\"log line\"}\n",
            )
            .expect("write log file");
        }
        fs::write(
            dir.join("agent-ivsrep.jsonl"),
            format!("{}\n", report_line("agent-a", 1, "cmd-mixed")),
        )
        .expect("write report");

        let reports = load_agent_reports(&dir, "agent-a", 0, chrono::Utc::now()).expect("load");
        assert_eq!(reports.len(), 1, "混放目录里也要能找到报告");
        assert_eq!(reports[0].command_id, "cmd-mixed");
        let _ = fs::remove_dir_all(dir);
    }

    /// **0 字节的 JSON 不能把后面的报告档掉。**
    ///
    /// 典型现场：`data/out_dat` 里 `ignore.json` / `error.json` 是 0 字节，路径倒序时它们
    /// 可能排在报告文件前面。旧实现把「读预算为 0」一刀切当「预算花完了」直接 `break`，
    /// 于是报告文件一个都没读到 —— 页面就一直说「报告目录里还没有这台主机的报告」，
    /// 而文件明明就在那里。
    ///
    /// 用**不含 `ivsrep`** 的文件名跑：走的是「路径倒序兜底」那条排序，"zzz-empty.json"
    /// （0 字节）会排在报告前面，正好复现现场。
    #[test]
    fn an_empty_json_file_does_not_hide_a_later_report() {
        let dir = temp_dir("empty-json");
        fs::write(dir.join("zzz-empty.json"), b"").expect("write empty json");
        fs::write(
            dir.join("custom-report.jsonl"),
            format!("{}\n", report_line("agent-a", 3, "cmd-after-empty")),
        )
        .expect("write report");

        let reports = load_agent_reports(&dir, "agent-a", 0, chrono::Utc::now()).expect("load");
        assert_eq!(reports.len(), 1, "空文件之后的报告也要被读到");
        assert_eq!(reports[0].command_id, "cmd-after-empty");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_missing_report_dir_is_an_empty_list_not_an_error() {
        let dir = temp_dir("missing-child").join("nope");
        assert!(
            load_agent_reports(&dir, "agent-a", 0, chrono::Utc::now())
                .expect("load")
                .is_empty()
        );
    }

    /// `body` 不是 JSON（数据面只搬字符串，不验证）：跳过，不影响相邻的好报告。
    #[test]
    fn a_record_with_an_unparsable_body_is_skipped() {
        let dir = temp_dir("bad-body");
        let mut text = String::new();
        text.push_str(&report_line("agent-a", 1, "cmd-good"));
        text.push('\n');
        text.push_str(
            &serde_json::json!({
                "schema": "v1",
                "agent": "agent-a",
                "ts": "2026-10-30T10:00:00Z",
                "seq": 2,
                "body": "not-json",
            })
            .to_string(),
        );
        text.push('\n');
        // 信封都对、但正文里没有 command_id（无法关联到命令）：同样跳过。
        text.push_str(
            &serde_json::json!({
                "schema": "v1",
                "agent": "agent-a",
                "ts": "2026-10-30T10:00:00Z",
                "seq": 3,
                "body": "{\"topic\":\"disk\"}",
            })
            .to_string(),
        );
        text.push('\n');
        fs::write(dir.join("agent-ivsrep.jsonl"), text).expect("write");

        let reports = load_agent_reports(&dir, "agent-a", 0, chrono::Utc::now()).expect("load");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].command_id, "cmd-good");
        let _ = fs::remove_dir_all(dir);
    }

    /// 目录里文件多于 [`MAX_REPORT_FILES`] 时，取哪几个必须**确定**（先排序再截断）。
    ///
    /// 以前的写法是先 `take` 再 `sort`，而 `read_dir` 的顺序本来就不保证 ——
    /// 同一份报告会出现“一会儿在一会儿没了”。取的是**新的那一批**：轮转文件名按时间排列，
    /// 留老的不如留新的。
    #[test]
    fn more_report_files_than_the_cap_keeps_the_newest_files() {
        let dir = temp_dir("many-files");
        for index in 0..(MAX_REPORT_FILES + 8) {
            fs::write(
                dir.join(format!("f{index:03}.jsonl")),
                format!(
                    "{}\n",
                    report_line("agent-a", index as u64, &format!("cmd-{index:03}"))
                ),
            )
            .expect("write");
        }

        let reports = load_agent_reports(&dir, "agent-a", 0, chrono::Utc::now()).expect("load");
        assert_eq!(reports.len(), MAX_REPORT_FILES);
        let newest = MAX_REPORT_FILES + 7;
        assert!(
            reports
                .iter()
                .any(|report| report.command_id == format!("cmd-{newest:03}")),
            "最新的文件必须在（预算要先花在新证据上）"
        );
        assert!(
            !reports.iter().any(|report| report.command_id == "cmd-000"),
            "超出上限的文件不该时而出现时而消失"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// 文件长于读取预算时，要能读到**尾部**（新报告）—— 否则 sink 不轮转，
    /// 文件一超上限页面就会从「有报告」变成「没报告」。
    #[test]
    fn an_oversized_file_still_yields_its_newest_lines() {
        let dir = temp_dir("tail");
        let mut text = String::new();
        for index in 0..20 {
            text.push_str(&report_line("agent-a", index, &format!("cmd-{index:02}")));
            text.push('\n');
        }
        let file = dir.join("agent-ivsrep.jsonl");
        fs::write(&file, &text).expect("write");

        // 预算小于文件：能且只能读到最后几行，且首行（被切了一半）不能造出假报告。
        //
        // 不要写死字节数：报告行会随契约长（比如新增 `judged` / `unknown`），
        // 写死会让“预算刚好落在一行中间”变成“切完什么都不剩”。按文件长度取比例。
        let budget = (text.len() as u64 / 4).max(1);
        assert!(budget < text.len() as u64, "必须是“读尾”而不是“全读”");
        let bytes = read_tail(&file, budget).expect("read tail");
        assert!((bytes.len() as u64) <= budget, "不能超预算");
        let tail = String::from_utf8(bytes).expect("tail is utf-8");
        assert!(tail.starts_with('{'), "首行必须是被切掉后的完整行：{tail}");
        let last = tail.lines().last().expect("at least one line");
        let record: Value = serde_json::from_str(last).expect("last line parses");
        assert_eq!(record["seq"], 19, "读到的最后一行就是文件最后一行");

        // 预算 >= 文件：全读。
        let all = read_tail(&file, text.len() as u64 + 1).expect("read all");
        assert_eq!(all.len(), text.len());
        let _ = fs::remove_dir_all(dir);
    }

    /// 只认报告扩展名：同目录里别的文本产物不能被当成报告读进来。
    #[test]
    fn files_with_other_extensions_are_ignored() {
        let dir = temp_dir("extensions");
        fs::write(dir.join("notes.txt"), report_line("agent-a", 1, "cmd-txt")).expect("write txt");
        fs::write(
            dir.join("agent-ivsrep.jsonl"),
            report_line("agent-a", 2, "cmd-jsonl"),
        )
        .expect("write jsonl");

        let reports = load_agent_reports(&dir, "agent-a", 0, chrono::Utc::now()).expect("load");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].command_id, "cmd-jsonl");
        let _ = fs::remove_dir_all(dir);
    }

    /// 目录里的符号链接不能把读取带出报告目录（即使它叫 `.jsonl`）。
    #[cfg(unix)]
    #[test]
    fn symbolic_links_never_escape_the_report_directory() {
        let outside = temp_dir("outside");
        fs::write(
            outside.join("real.jsonl"),
            report_line("agent-a", 7, "cmd-evil"),
        )
        .expect("write outside");

        let dir = temp_dir("symlink");
        std::os::unix::fs::symlink(outside.join("real.jsonl"), dir.join("evil.jsonl"))
            .expect("symlink");

        assert!(
            load_agent_reports(&dir, "agent-a", 0, chrono::Utc::now())
                .expect("load")
                .is_empty(),
            "符号链接不能被当成本目录里的报告"
        );
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(outside);
    }
}
