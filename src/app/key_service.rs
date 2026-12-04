//! DSNAP 文件订阅（关键服务链路的第一段）。
//!
//! 数据面（wparse）把 agent 的原文发现快照落到 `data/out_dat/agent-dsnap.jsonl`；
//! 网关只读这个文件，按 agent 归并最新一版。
//!
//! **只读最新文件，不读轮转历史**：轮转瞬间最多丢一个文件的尾巴。关键服务是
//! 「最近状态」，不要求完整性；换来的是 checkpoint 简单、不会被历史份拖慢。
//!
//! 这一段只负责「把最新快照读进来」，不做关键服务判定（判定在 `wist-contracts`
//! 与后续状态机里）。见 `docs/design/key-service-collection.md`。
//!
//! **为什么不用 HTTP**：DSNAP 单机几百 KB ~ 数 MB，走内部 HTTP 会多一次序列化、
//! 要放宽 body 上限，失败即丢；文件可回放、按大小滚动，且网关已经只读挂载了输出目录。

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wist_contracts::discovery::DiscoverySnapshot;
use wist_contracts::key_service::{self, KeyService};

pub mod collection;
pub mod lifecycle;
pub mod manual;
pub mod policy;

use collection::{AppliedFamilies, CollectionAction, CollectionCommand, CollectionExecutor};
use lifecycle::{HostObservation, KeyServiceRegistry, ReconcileOutcome, Thresholds};
use manual::ManualGrants;
use policy::{PolicyContext, PolicySet};

/// 默认轮询间隔。数据面是 5 分钟一轮，10 秒足够及时且不会空转太频繁。
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// 订阅端配置。
#[derive(Debug, Clone)]
pub struct SubscriberConfig {
    pub enabled: bool,
    /// `agent-dsnap.jsonl` 的路径（容器内 `/data-plane/data/out_dat/agent-dsnap.jsonl`）。
    pub dsnap_file: PathBuf,
    /// checkpoint、归并结果与状态机的落盘目录（`/config/state/key-services`）。
    pub state_dir: PathBuf,
    pub poll_interval: Duration,
    /// 人工维护的策略种子文件；运行态 `policies.json` 不存在时用它。
    pub policies_seed_file: Option<PathBuf>,
    /// 没有运行态策略、也没种子时，是否装内置默认集（设计稿 §6.3）。
    pub seed_builtin_policies: bool,
    /// 状态机阈值（快增慢减）。
    pub thresholds: Thresholds,
    /// 部署归属（策略作用域判定用）。
    pub tenant_id: String,
    pub environment_id: String,
    /// 是否把状态机的采集意愿真的下成采集面工作（阶段 4）。
    /// 关掉时只记状态、不派活，回滚用。
    pub auto_collection: bool,
}

/// 订阅端对外发布的快照（管理面读）。
///
/// 只读副本：注册表与策略由订阅端持有，管理面只能读；写策略走 `policies.json`
/// 并由订阅端下一轮重载（避免两把锁同时改同一个状态）。
#[derive(Debug, Clone, Default)]
pub struct KeyServiceSnapshot {
    pub registry: KeyServiceRegistry,
    pub policies: PolicySet,
    /// 人工授权的例外（key → granted/denied）：视图用它区分「手动」与「默认」。
    pub manual: ManualGrants,
    pub applied: AppliedFamilies,
    /// 最近一帧 DSNAP 的接收时间；空 = 还没收到任何快照。
    pub generated_at: String,
}

/// 一次归并后的 agent 快照摘要。
///
/// 只留摘要（revision / 时间 / 资源数）+ 关键服务清单，不把全量 `resources` 留在内存或
/// 落盘：全量快照几百 KB ~ 数 MB，长期保存没有意义，关键服务提取在同一轮里做完即可。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentSnapshot {
    pub revision: i64,
    pub reported_at: String,
    pub resources: usize,
    pub updated_at: String,
    /// 从这份快照判出的关键服务（判定在 `wist-contracts::key_service`，atlas 共用）。
    /// `serde(default)`：旧 `agents.json` 没有这个字段。
    #[serde(default)]
    pub key_services: Vec<KeyService>,
}

/// 文件读取位置。
///
/// `inode` 用于识别轮转：wparse 轮转时把 `agent-dsnap.jsonl` 改名成 `.1.gz` 并新建同名文件，
/// inode 会变；此时必须从 0 重读，否则会一直读旧偏移。
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Checkpoint {
    pub inode: u64,
    pub offset: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedState {
    #[serde(default)]
    checkpoint: Checkpoint,
    #[serde(default)]
    agents: BTreeMap<String, AgentSnapshot>,
}

/// 只读 tailer：**checkpoint 只推进到最后一个完整行**。
///
/// 半行不推进 offset（不带缓冲区）：下一轮从同一位置重读，凑齐后自然成为完整行。
/// 这样 checkpoint 是自洽的 —— 只记 `(inode, offset)` 就能在重启后正确续读，
/// 不会出现「offset 越过了半行、重启后它变成一条残缺记录」。
#[derive(Debug)]
pub struct DsnapTailer {
    path: PathBuf,
    checkpoint: Checkpoint,
}

impl DsnapTailer {
    pub fn new(path: impl Into<PathBuf>, checkpoint: Checkpoint) -> Self {
        Self {
            path: path.into(),
            checkpoint,
        }
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    /// 读增量，返回完整行（不含换行符）。
    ///
    /// 文件不存在不是错误：数据面可能还没写出第一帧，等下一轮即可。
    pub fn poll(&mut self) -> io::Result<Vec<String>> {
        let meta = match fs::metadata(&self.path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let inode = inode_of(&meta);
        // 轮转（inode 变）或 truncate（size 比 offset 小）都要从头读。
        if self.checkpoint.inode != inode || meta.len() < self.checkpoint.offset {
            self.checkpoint = Checkpoint { inode, offset: 0 };
        }
        if meta.len() == self.checkpoint.offset {
            return Ok(Vec::new());
        }

        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.checkpoint.offset))?;
        let mut chunk = Vec::new();
        file.read_to_end(&mut chunk)?;

        let mut lines = Vec::new();
        let mut consumed = 0usize;
        let mut start = 0usize;
        for (index, byte) in chunk.iter().enumerate() {
            if *byte == b'\n' {
                let text = String::from_utf8_lossy(&chunk[start..index])
                    .trim()
                    .to_string();
                if !text.is_empty() {
                    lines.push(text);
                }
                start = index + 1;
                consumed = start;
            }
        }
        self.checkpoint.offset += consumed as u64;
        Ok(lines)
    }
}

#[cfg(unix)]
fn inode_of(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn inode_of(_meta: &fs::Metadata) -> u64 {
    0
}

/// 解析一行 OML 输出：`{cust_id, content:{body:"<DSNAP 原文>"}}`。
///
/// 用 `serde_json::Value` 而不是严格结构体：数据面与 agentd 都可能比网关新，
/// 快照里多出字段时不能整行失败（与 atlas 适配器的容错姿态一致）。
fn parse_line(line: &str) -> Option<(String, AgentSnapshot)> {
    let outer: serde_json::Value = serde_json::from_str(line).ok()?;
    let body = outer
        .get("content")
        .and_then(|content| content.get("body"))
        .and_then(|body| body.as_str())?;
    let report: serde_json::Value = serde_json::from_str(body).ok()?;

    let agent = report
        .get("agent_id")
        .and_then(|value| value.as_str())
        .or_else(|| report.get("instance_id").and_then(|value| value.as_str()))?
        .to_string();
    if agent.is_empty() {
        return None;
    }

    let revision = report
        .get("revision")
        .and_then(|value| value.as_i64())
        .or_else(|| {
            report
                .get("snapshot")
                .and_then(|snapshot| snapshot.get("revision"))
                .and_then(|value| value.as_i64())
        })
        .unwrap_or(0);
    let reported_at = report
        .get("reported_at")
        .and_then(|value| value.as_str())
        .or_else(|| report.get("generated_at").and_then(|value| value.as_str()))
        .unwrap_or_default()
        .to_string();
    let resources = report
        .get("snapshot")
        .and_then(|snapshot| snapshot.get("resources"))
        .and_then(|resources| resources.as_array())
        .map(Vec::len)
        .unwrap_or(0);

    // 关键服务判定：快照结构与本版契约不完全一致时（agentd 比网关新）只丢判定，
    // 不能让整行失败 —— 摘要仍然有用，升级 agentd 后下一帧自然恢复。
    //
    // `host_id` 这里直接用 `agent_id`：网关的设备注册表以 agent 为主键，
    // 这个部署里 agent 与主机一对一；要拆独立 host 主键时只改这一处。
    let key_services = report
        .get("snapshot")
        .and_then(|snapshot| serde_json::from_value::<DiscoverySnapshot>(snapshot.clone()).ok())
        .map(|snapshot| key_service::extract(&agent, &snapshot))
        .unwrap_or_default();

    Some((
        agent,
        AgentSnapshot {
            revision,
            reported_at,
            resources,
            updated_at: chrono::Utc::now().to_rfc3339(),
            key_services,
        },
    ))
}

/// 只接受「更新的一版」：revision 更大，或同 revision 但 reported_at 更晚。
fn should_replace(existing: &AgentSnapshot, incoming: &AgentSnapshot) -> bool {
    incoming.revision > existing.revision
        || (incoming.revision == existing.revision && incoming.reported_at > existing.reported_at)
}

/// 一次 poll 的归并结果。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PollOutcome {
    pub lines: usize,
    pub parsed: usize,
    pub updated: usize,
    /// 本轮要下发的采集面命令（未执行；执行成功后调 [`DsnapSubscriber::record_applied`]）。
    pub commands: Vec<CollectionCommand>,
}

/// 订阅端本体：把 tailer、归并状态、策略与状态机串起来。
pub struct DsnapSubscriber {
    config: SubscriberConfig,
    tailer: DsnapTailer,
    agents: BTreeMap<String, AgentSnapshot>,
    policies: PolicySet,
    /// 实例级人工授权例外（管理面写 `grants.json`，本端每轮重载）。
    manual: ManualGrants,
    registry: KeyServiceRegistry,
    /// 已成功下发的采集面（只在内存；重启后重发一次 Ensure 是幂等的）。
    applied: AppliedFamilies,
    /// 管理面读的只读快照；`None` = 没接（单测）。
    snapshot: Option<std::sync::Arc<std::sync::RwLock<KeyServiceSnapshot>>>,
}

impl DsnapSubscriber {
    /// 从状态目录恢复 checkpoint、归并结果与状态机；坏文件按空状态启动，不阻断网关。
    pub fn load(config: SubscriberConfig) -> Self {
        let state = read_state(&config.state_dir).unwrap_or_default();
        let tailer = DsnapTailer::new(config.dsnap_file.clone(), state.checkpoint);
        let policies = match PolicySet::load_or_seed(
            &config.state_dir,
            config.policies_seed_file.as_deref(),
            config.seed_builtin_policies,
        ) {
            Ok(policies) => policies,
            Err(err) => {
                // 策略文件坏了不能直接放开授权；退成「没有策略」（全候选）并留错误日志。
                log::error!("key-service policies unreadable, falling back to pending: {err}");
                PolicySet::default()
            }
        };
        let registry = KeyServiceRegistry::load(&config.state_dir);
        let manual = ManualGrants::load(&config.state_dir);
        Self {
            config,
            tailer,
            agents: state.agents,
            policies,
            manual,
            registry,
            applied: AppliedFamilies::new(),
            snapshot: None,
        }
    }

    /// 接上管理面快照（共享同一把锁）。
    pub fn with_snapshot(
        mut self,
        snapshot: std::sync::Arc<std::sync::RwLock<KeyServiceSnapshot>>,
    ) -> Self {
        self.snapshot = Some(snapshot);
        self
    }

    /// 把当前状态发布给管理面。
    pub fn publish(&self) {
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        // “快照时间”要回答“数据多新”，不是“循环还在跑”：取已归并快照里
        // 最晚的接收时间；一帧都没有时留空，页面就能区分“没数据”与“刚更新”。
        let generated_at = self
            .agents
            .values()
            .map(|snapshot| snapshot.updated_at.as_str())
            .max()
            .unwrap_or_default()
            .to_string();
        let view = KeyServiceSnapshot {
            registry: self.registry.clone(),
            policies: self.policies.clone(),
            manual: self.manual.clone(),
            applied: self.applied.clone(),
            generated_at,
        };
        match snapshot.write() {
            Ok(mut target) => *target = view,
            Err(err) => log::warn!("key-service snapshot lock poisoned: {err}"),
        }
    }

    pub fn poll_once(&mut self) -> io::Result<PollOutcome> {
        let before = self.tailer.checkpoint();
        // 管理面改策略只写 `policies.json`；订阅端每轮重载（文件很小）。
        // 变了就立即调和一轮，不用等下一次 DSNAP 更新。
        let policies_changed = match PolicySet::load_or_seed(
            &self.config.state_dir,
            self.config.policies_seed_file.as_deref(),
            self.config.seed_builtin_policies,
        ) {
            Ok(loaded) if loaded != self.policies => {
                self.policies = loaded;
                true
            }
            Ok(_) => false,
            Err(err) => {
                log::warn!("key-service policies reload failed (keep current): {err}");
                false
            }
        };
        let lines = self.tailer.poll()?;
        // 人工例外同样每轮重载（文件很小）：变了就立即调和一轮。
        let manual = ManualGrants::load(&self.config.state_dir);
        let manual_changed = manual != self.manual;
        if manual_changed {
            self.manual = manual;
        }
        let mut outcome = PollOutcome {
            lines: lines.len(),
            ..PollOutcome::default()
        };
        let mut updated_hosts: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for line in lines {
            let Some((agent, snapshot)) = parse_line(&line) else {
                continue;
            };
            outcome.parsed += 1;
            match self.agents.get(&agent) {
                Some(existing) if !should_replace(existing, &snapshot) => {}
                _ => {
                    updated_hosts.insert(agent.clone());
                    self.agents.insert(agent, snapshot);
                    outcome.updated += 1;
                }
            }
        }

        // 状态机每轮都跑（不只更新时）：已授权实例的 `max_instances` 占位要按全量算；
        // 是否累计「未见」由每台主机的 `updated` 决定。
        if outcome.updated > 0
            || policies_changed
            || manual_changed
            || self.registry.records().is_empty()
        {
            let reconcile = self.reconcile(&updated_hosts);
            // 实例被慢减淘汰后，它的人工例外不该永存。
            // **注册表为空时不动**：那是「还没收到快照 / 状态文件丢了」，不是「实例都没了」——
            // 启动瞬间拿空集去 retain 会把用户已经做过的决定一次性删掉。
            if !self.registry.records().is_empty() {
                let alive = self.registry.keys();
                if self.manual.retain(&alive) > 0
                    && let Err(err) = self.manual.save(&self.config.state_dir)
                {
                    log::error!("key-service grants save failed (kept in memory): {err}");
                }
            }
            if reconcile.new_instances > 0
                || reconcile.grant_changed > 0
                || reconcile.stage_changed > 0
                || reconcile.missed_advanced > 0
                || reconcile.pruned > 0
            {
                // 落盘失败不能让整轮失效：状态已经在内存里，命令还得下发；
                // 下一轮会再试。用 `?` 直接退出会丢掉待下发的采集面命令。
                if let Err(err) = self.registry.save(&self.config.state_dir) {
                    log::error!("key-service registry save failed (kept in memory): {err}");
                }
            }
            if reconcile.new_instances > 0 || reconcile.revoked > 0 {
                log::info!(
                    "key-service registry: new={} grant_changed={} stage_changed={} revoked={}",
                    reconcile.new_instances,
                    reconcile.grant_changed,
                    reconcile.stage_changed,
                    reconcile.revoked
                );
            }
            // 采集面只在快照更新后规划（≈5 分钟一轮）：意愿只会在那一轮变；
            // 失败的命令下一轮自动重试，不会每 10 秒重试一次刷日志。
            if self.config.auto_collection {
                outcome.commands = collection::plan(self.registry.records(), &self.applied);
            }
        }

        // checkpoint 前进也要落盘：否则只读到半行（还没凑成完整行）时 offset 白走，
        // 重启后从旧位置重读。重读本身不会出错（归并按 revision），但没必要。
        if outcome.updated > 0 || self.tailer.checkpoint() != before {
            let state = PersistedState {
                checkpoint: self.tailer.checkpoint(),
                agents: self.agents.clone(),
            };
            write_state(&self.config.state_dir, &state).unwrap_or_else(|err| {
                // checkpoint 写不下去时宁可下轮重读（幂等），也不要让整个订阅循环退出。
                log::error!("key-service agents.json save failed (will re-read next time): {err}");
            });
        }
        self.publish();
        Ok(outcome)
    }

    fn reconcile(
        &mut self,
        updated_hosts: &std::collections::BTreeSet<String>,
    ) -> ReconcileOutcome {
        let observations: Vec<HostObservation<'_>> = self
            .agents
            .iter()
            .map(|(host, snapshot)| HostObservation {
                host_id: host.as_str(),
                reported_at: snapshot.reported_at.as_str(),
                updated: updated_hosts.contains(host),
                services: &snapshot.key_services,
            })
            .collect();
        let context = PolicyContext {
            tenant_id: self.config.tenant_id.clone(),
            environment_id: self.config.environment_id.clone(),
        };
        self.registry.reconcile(
            &observations,
            &self.policies,
            &self.manual,
            &self.config.thresholds,
            &context,
            &chrono::Utc::now().to_rfc3339(),
        )
    }

    pub fn agents(&self) -> &BTreeMap<String, AgentSnapshot> {
        &self.agents
    }

    /// 记录一条已经**成功执行**的采集面命令。失败的命令不记，下一轮会重试。
    pub fn record_applied(&mut self, command: &CollectionCommand) {
        let key = (command.agent_id.clone(), command.family.clone());
        match command.action {
            CollectionAction::Revoke => {
                self.applied.remove(&key);
            }
            action => {
                self.applied.insert(key, action);
            }
        }
    }

    pub fn registry(&self) -> &KeyServiceRegistry {
        &self.registry
    }

    pub fn policies(&self) -> &PolicySet {
        &self.policies
    }
}

fn state_file(state_dir: &Path) -> PathBuf {
    state_dir.join("agents.json")
}

fn read_state(state_dir: &Path) -> Option<PersistedState> {
    let path = state_file(state_dir);
    let text = fs::read_to_string(&path).ok()?;
    match serde_json::from_str(&text) {
        Ok(state) => Some(state),
        Err(err) => {
            // 坏文件按空状态启动：checkpoint 归零会重读 DSNAP（幂等），比带着半份状态跑好。
            log::warn!(
                "key-service state {} is unreadable ({err}); re-reading the dsnap file",
                path.display()
            );
            None
        }
    }
}

/// 原子写：先写临时文件再 rename，避免网关重启时读到半个 JSON。
fn write_state(state_dir: &Path, state: &PersistedState) -> io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let target = state_file(state_dir);
    let temp = state_dir.join("agents.json.tmp");
    let text = serde_json::to_vec_pretty(state)
        .map_err(|err| io::Error::other(format!("serialize dsnap state: {err}")))?;
    fs::write(&temp, text)?;
    fs::rename(&temp, &target)
}

/// 后台任务入口：配置未启用时直接返回。
pub fn spawn_subscriber(
    config: SubscriberConfig,
    executor: Option<std::sync::Arc<dyn CollectionExecutor>>,
    snapshot: Option<std::sync::Arc<std::sync::RwLock<KeyServiceSnapshot>>>,
) {
    if !config.enabled {
        log::info!("key-service dsnap subscriber disabled");
        return;
    }
    let interval = config.poll_interval;
    let file = config.dsnap_file.clone();
    log::info!(
        "key-service dsnap subscriber watching {} (poll {}s, auto_collection={})",
        file.display(),
        interval.as_secs(),
        config.auto_collection
    );
    if !file.exists() {
        // 常见误配：`[data_plane] work_dir` 写了，但输出目录没挂进来。
        // 后续每轮都是空读，只能靠这条启动日志提示。
        log::warn!(
            "key-service dsnap file {} does not exist yet; waiting for the data plane to write it",
            file.display()
        );
    }
    tokio::spawn(async move {
        let mut subscriber = DsnapSubscriber::load(config);
        if let Some(snapshot) = snapshot {
            subscriber = subscriber.with_snapshot(snapshot);
            // 先把恢复出来的状态发一次，页面不用等到第一次轮询。
            subscriber.publish();
        }
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let outcome = match subscriber.poll_once() {
                Ok(outcome) => outcome,
                Err(err) => {
                    log::warn!("key-service dsnap poll failed: {err}");
                    continue;
                }
            };
            if outcome.updated > 0 {
                log::info!(
                    "key-service dsnap: lines={} parsed={} updated={} key_services={}",
                    outcome.lines,
                    outcome.parsed,
                    outcome.updated,
                    subscriber
                        .agents()
                        .values()
                        .map(|snapshot| snapshot.key_services.len())
                        .sum::<usize>()
                );
            }
            for command in &outcome.commands {
                let Some(executor) = &executor else {
                    log::debug!(
                        "key-service collection {:?} {} on {} (no executor)",
                        command.action,
                        command.family,
                        command.agent_id
                    );
                    continue;
                };
                match executor.apply(command).await {
                    Ok(()) => subscriber.record_applied(command),
                    Err(err) => log::warn!(
                        "key-service collection {:?} {} on {} failed: {err}",
                        command.action,
                        command.family,
                        command.agent_id
                    ),
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wist-gateway-dsnap-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn oml_line(agent: &str, revision: i64, resources: usize) -> String {
        let report = serde_json::json!({
            "agent_id": agent,
            "revision": revision,
            "reported_at": "2026-12-04T00:00:00Z",
            "snapshot": { "resources": vec![serde_json::json!({}); resources] }
        })
        .to_string();
        serde_json::json!({
            "cust_id": "c-a",
            "content": { "body": report }
        })
        .to_string()
    }

    #[test]
    fn tailer_returns_only_complete_lines() {
        let dir = temp_dir("tail");
        let path = dir.join("agent-dsnap.jsonl");
        fs::write(&path, b"{\"a\":1}\n{\"b\":2}").expect("write");
        let mut tailer = DsnapTailer::new(&path, Checkpoint::default());
        assert_eq!(tailer.poll().unwrap(), vec!["{\"a\":1}".to_string()]);
        // 半行不推进 offset。
        let committed = tailer.checkpoint().offset;
        assert_eq!(committed, b"{\"a\":1}\n".len() as u64);

        // 补全第二行的换行后，才能读到它。
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        writeln!(file).expect("append");
        assert_eq!(tailer.poll().unwrap(), vec!["{\"b\":2}".to_string()]);
    }

    #[test]
    fn tailer_resumes_correctly_after_a_restart_mid_line() {
        let dir = temp_dir("restart");
        let path = dir.join("agent-dsnap.jsonl");
        fs::write(&path, b"{\"a\":1}\n{\"b\":2}").expect("write");

        let mut first = DsnapTailer::new(&path, Checkpoint::default());
        assert_eq!(first.poll().unwrap(), vec!["{\"a\":1}".to_string()]);

        // 模拟重启：只带 checkpoint 重建 tailer，半行没有被吞掉。
        let mut second = DsnapTailer::new(&path, first.checkpoint());
        assert!(second.poll().unwrap().is_empty(), "半行仍未完整");

        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        writeln!(file).expect("append");
        assert_eq!(second.poll().unwrap(), vec!["{\"b\":2}".to_string()]);
    }

    #[test]
    fn tailer_resets_when_the_file_is_rotated() {
        let dir = temp_dir("rotate");
        let path = dir.join("agent-dsnap.jsonl");
        fs::write(&path, b"{\"old\":1}\n").expect("write");
        let mut tailer = DsnapTailer::new(&path, Checkpoint::default());
        assert_eq!(tailer.poll().unwrap().len(), 1);

        // 模拟 wparse 轮转：旧文件改名，新建同名文件。
        fs::rename(&path, dir.join("agent-dsnap.jsonl.1.gz")).expect("rename");
        fs::write(&path, b"{\"new\":2}\n").expect("write new");
        assert_eq!(tailer.poll().unwrap(), vec!["{\"new\":2}".to_string()]);
    }

    #[test]
    fn parse_line_extracts_agent_and_resource_count() {
        let (agent, snapshot) = parse_line(&oml_line("agent-a", 7, 3)).expect("parse");
        assert_eq!(agent, "agent-a");
        assert_eq!(snapshot.revision, 7);
        assert_eq!(snapshot.resources, 3);
        // 快照体不完整（缺 `schema_version` 等）→ 只掉判定，不整行失败。
        assert!(snapshot.key_services.is_empty());
    }

    fn full_snapshot_line(agent: &str, revision: i64) -> String {
        snapshot_line(
            agent,
            revision,
            serde_json::json!([{
                "anchor_kind": "container",
                "anchor_value": "c1",
                "package_name": "postgres",
                "version": "16.16",
                "source": "image_tag",
                "listeners": [{ "protocol": "tcp", "bind_ip": "0.0.0.0", "port": 5432 }],
                "roles": ["middleware"]
            }]),
        )
    }

    fn snapshot_line(agent: &str, revision: i64, governed: serde_json::Value) -> String {
        let snapshot = serde_json::json!({
            "schema_version": "v1",
            "snapshot_id": "snap-1",
            "revision": revision,
            "generated_at": "2026-12-04T00:00:00Z",
            "resources": [],
            "targets": [],
            "governed_software": governed
        });
        let report = serde_json::json!({
            "agent_id": agent,
            "revision": revision,
            "reported_at": format!("2026-12-04T00:00:{revision:02}Z"),
            "snapshot": snapshot
        })
        .to_string();
        serde_json::json!({
            "cust_id": "c-a",
            "content": { "body": report }
        })
        .to_string()
    }

    fn subscriber_config(path: PathBuf, state_dir: PathBuf) -> SubscriberConfig {
        // 默认集已清空（授权以实例为单位，默认不采）：这些用例测的是状态机与落盘，
        // 用一份种子策略把 postgres 自动授权，保持原有断言。
        fs::create_dir_all(&state_dir).expect("state dir");
        let seed = state_dir.join("seed-policies.json");
        crate::app::key_service::policy::PolicySet::new(vec![
            crate::app::key_service::policy::KeyCollectionPolicy {
                policy_id: "seed-postgres".to_string(),
                scope: crate::app::key_service::policy::PolicyScope::default(),
                service_types: vec!["postgres".to_string()],
                action: crate::app::key_service::policy::PolicyAction::Grant,
                expires_at: None,
                max_instances: None,
                created_by: "test".to_string(),
                created_at: String::new(),
            },
        ])
        .save(&seed)
        .expect("seed policies");
        SubscriberConfig {
            enabled: true,
            dsnap_file: path,
            state_dir,
            poll_interval: DEFAULT_POLL_INTERVAL,
            policies_seed_file: Some(seed),
            seed_builtin_policies: false,
            thresholds: Thresholds::default(),
            tenant_id: "tenant-default".to_string(),
            environment_id: "env-default".to_string(),
            auto_collection: false,
        }
    }

    #[test]
    fn parse_line_extracts_key_services_from_a_full_snapshot() {
        let (agent, snapshot) = parse_line(&full_snapshot_line("agent-a", 7)).expect("parse");
        assert_eq!(agent, "agent-a");
        assert_eq!(snapshot.key_services.len(), 1);
        let service = &snapshot.key_services[0];
        assert_eq!(service.service_type, "postgres");
        assert_eq!(service.key, "agent-a::postgres::5432");
    }

    #[test]
    fn key_services_survive_the_state_file_round_trip() {
        let dir = temp_dir("state-roundtrip");
        let path = dir.join("agent-dsnap.jsonl");
        fs::write(&path, format!("{}\n", full_snapshot_line("agent-a", 3))).expect("write");

        let config = subscriber_config(path.clone(), dir.join("state"));
        let mut subscriber = DsnapSubscriber::load(config.clone());
        assert_eq!(subscriber.poll_once().unwrap().updated, 1);
        assert_eq!(subscriber.agents()["agent-a"].key_services.len(), 1);

        // 内置默认策略直接生效：postgres 已授权。
        let record = &subscriber.registry().records()["agent-a::postgres::5432"];
        assert_eq!(record.grant, lifecycle::Grant::Granted);
        assert_eq!(record.stage, lifecycle::LifecycleStage::Active);
        assert_eq!(record.intent, lifecycle::CollectionIntent::On);

        // 重启后从 agents.json / registry.json 恢复，不能丢。
        let reloaded = DsnapSubscriber::load(config);
        assert_eq!(reloaded.agents()["agent-a"].key_services.len(), 1);
        assert_eq!(
            reloaded.agents()["agent-a"].key_services[0].key,
            "agent-a::postgres::5432"
        );
        assert_eq!(
            reloaded.registry().records()["agent-a::postgres::5432"].grant,
            lifecycle::Grant::Granted
        );
    }

    #[test]
    fn manual_grants_survive_an_empty_registry() {
        // 注册表为空 = 还没收到快照（或状态文件丢了），不是「实例都没了」。
        // 这时拿空集去 retain 会把用户做过的决定一次性删掉。
        let dir = temp_dir("grants-empty-registry");
        let path = dir.join("agent-dsnap.jsonl");
        fs::write(&path, "").expect("write");
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).expect("state dir");
        let mut grants = crate::app::key_service::manual::ManualGrants::default();
        grants.apply(
            &["agent-a::postgres::5432".to_string()],
            crate::app::key_service::manual::GrantAction::Grant,
        );
        grants.save(&state_dir).expect("save grants");

        let mut subscriber = DsnapSubscriber::load(subscriber_config(path, state_dir.clone()));
        subscriber.poll_once().expect("poll");

        let reloaded = crate::app::key_service::manual::ManualGrants::load(&state_dir);
        assert_eq!(
            reloaded.get("agent-a::postgres::5432"),
            Some(lifecycle::Grant::Granted),
            "空注册表不能清掉已有人工决定"
        );
    }

    #[test]
    fn subscriber_walks_slow_decrement_only_on_updated_snapshots() {
        let dir = temp_dir("slow-decrement");
        let path = dir.join("agent-dsnap.jsonl");
        let mut config = subscriber_config(path.clone(), dir.join("state"));
        config.thresholds = Thresholds {
            suspect_after: 2,
            pending_revoke_after: 3,
            auto_revoke_after: 4,
        };
        let mut subscriber = DsnapSubscriber::load(config);

        // 第一帧：有 postgres → Active。
        fs::write(&path, format!("{}\n", full_snapshot_line("agent-a", 1))).expect("write");
        subscriber.poll_once().unwrap();
        assert_eq!(
            subscriber.registry().records()["agent-a::postgres::5432"].stage,
            lifecycle::LifecycleStage::Active
        );

        // 第二帧：服务消失（revision 前进）→ 第 1 次未见。
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        writeln!(
            file,
            "{}",
            snapshot_line("agent-a", 2, serde_json::json!([]))
        )
        .expect("append");
        subscriber.poll_once().unwrap();
        assert_eq!(
            subscriber.registry().records()["agent-a::postgres::5432"].missed_rounds,
            1
        );

        // 第三帧 → 第 2 次未见，进入 Suspect。
        writeln!(
            file,
            "{}",
            snapshot_line("agent-a", 3, serde_json::json!([]))
        )
        .expect("append");
        subscriber.poll_once().unwrap();
        let record = &subscriber.registry().records()["agent-a::postgres::5432"];
        assert_eq!(record.stage, lifecycle::LifecycleStage::Suspect);
        assert_eq!(record.intent, lifecycle::CollectionIntent::On);

        // 第四帧 → PendingRevoke，采集意图转 Paused。
        writeln!(
            file,
            "{}",
            snapshot_line("agent-a", 4, serde_json::json!([]))
        )
        .expect("append");
        subscriber.poll_once().unwrap();
        assert_eq!(
            subscriber.registry().records()["agent-a::postgres::5432"].intent,
            lifecycle::CollectionIntent::Paused
        );
    }

    #[test]
    fn old_state_files_without_key_services_still_load() {
        let dir = temp_dir("old-state");
        let path = dir.join("agent-dsnap.jsonl");
        fs::write(&path, b"").expect("write");
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).expect("state dir");
        fs::write(
            state_dir.join("agents.json"),
            r#"{"checkpoint":{"inode":0,"offset":0},"agents":{"agent-a":{"revision":1,"reported_at":"2026-12-03T00:00:00Z","resources":2,"updated_at":"2026-12-03T00:00:00Z"}}}"#,
        )
        .expect("write state");

        let subscriber = DsnapSubscriber::load(subscriber_config(path, state_dir));
        assert_eq!(subscriber.agents()["agent-a"].revision, 1);
        assert!(subscriber.agents()["agent-a"].key_services.is_empty());
    }

    #[test]
    fn newer_revision_wins_and_older_is_ignored() {
        let dir = temp_dir("merge");
        let path = dir.join("agent-dsnap.jsonl");
        let mut subscriber =
            DsnapSubscriber::load(subscriber_config(path.clone(), dir.join("state")));
        fs::write(&path, format!("{}\n", oml_line("agent-a", 2, 1))).expect("write");
        let outcome = subscriber.poll_once().unwrap();
        assert_eq!(outcome.updated, 1);
        assert_eq!(subscriber.agents()["agent-a"].revision, 2);

        // 旧 revision 不覆盖新值。
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        writeln!(file, "{}", oml_line("agent-a", 1, 9)).expect("append");
        let outcome = subscriber.poll_once().unwrap();
        assert_eq!(outcome.parsed, 1);
        assert_eq!(outcome.updated, 0);
        assert_eq!(subscriber.agents()["agent-a"].revision, 2);
    }

    #[test]
    fn subscriber_plans_and_settles_collection_commands() {
        let dir = temp_dir("collection-plan");
        let path = dir.join("agent-dsnap.jsonl");
        let mut config = subscriber_config(path.clone(), dir.join("state"));
        config.auto_collection = true;
        config.thresholds = Thresholds {
            suspect_after: 1,
            pending_revoke_after: 1,
            auto_revoke_after: 1,
        };
        let mut subscriber = DsnapSubscriber::load(config);

        fs::write(&path, format!("{}\n", full_snapshot_line("agent-a", 1))).expect("write");
        let outcome = subscriber.poll_once().unwrap();
        assert_eq!(outcome.commands.len(), 1);
        assert_eq!(
            outcome.commands[0].family,
            collection::FAMILY_DATABASE_METRICS
        );
        assert_eq!(
            outcome.commands[0].action,
            collection::CollectionAction::Ensure
        );

        // 执行成功 → 记入 applied → 下一轮（即使没有新数据）不再重复。
        subscriber.record_applied(&outcome.commands[0]);
        assert!(subscriber.poll_once().unwrap().commands.is_empty());

        // 服务消失且阈值设为 1 → 直接撤销 → 下发 Revoke。
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        writeln!(
            file,
            "{}",
            snapshot_line("agent-a", 2, serde_json::json!([]))
        )
        .expect("append");
        let outcome = subscriber.poll_once().unwrap();
        assert_eq!(outcome.commands.len(), 1);
        assert_eq!(
            outcome.commands[0].action,
            collection::CollectionAction::Revoke
        );

        subscriber.record_applied(&outcome.commands[0]);
        assert!(subscriber.poll_once().unwrap().commands.is_empty());
    }

    #[test]
    fn snapshot_reports_the_latest_snapshot_ingest_time() {
        use std::sync::{Arc, RwLock};

        let dir = temp_dir("snapshot-time");
        let path = dir.join("agent-dsnap.jsonl");
        let shared = Arc::new(RwLock::new(KeyServiceSnapshot::default()));
        let mut subscriber =
            DsnapSubscriber::load(subscriber_config(path.clone(), dir.join("state")))
                .with_snapshot(Arc::clone(&shared));

        subscriber.publish();
        assert_eq!(
            shared.read().unwrap().generated_at,
            "",
            "一帧都没有时不能假装有数据"
        );

        fs::write(&path, format!("{}\n", full_snapshot_line("agent-a", 1))).expect("write");
        subscriber.poll_once().unwrap();
        let generated = shared.read().unwrap().generated_at.clone();
        assert!(!generated.is_empty(), "收到快照后应有数据时间");
        assert!(
            chrono::DateTime::parse_from_rfc3339(&generated).is_ok(),
            "必须是 RFC3339：{generated}"
        );
    }

    #[test]
    fn corrupt_agents_state_falls_back_to_empty() {
        let dir = temp_dir("bad-agents-state");
        fs::write(dir.join("agents.json"), b"{not json").expect("write");
        assert!(read_state(&dir).is_none());
        let subscriber = DsnapSubscriber::load(subscriber_config(
            dir.join("agent-dsnap.jsonl"),
            dir.join("state"),
        ));
        assert!(subscriber.agents().is_empty());
    }

    #[test]
    fn missing_file_is_not_an_error() {
        let dir = temp_dir("missing");
        let mut tailer = DsnapTailer::new(dir.join("absent.jsonl"), Checkpoint::default());
        assert!(tailer.poll().unwrap().is_empty());
    }
}
