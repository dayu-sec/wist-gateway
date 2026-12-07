//! 关键服务的生命周期与授权状态机（**快增慢减**）。
//!
//! 两个维度分开记：
//!
//! - **Grant（授权）**：`none`（候选）/ `granted` / `denied`，**只由实例级人工决定而来**
//!   （`grants.json`）。产品口径是默认不采：没有「类型默认」或策略预授权这层，
//!   要采就必须有人对**这个实例**表过态（策略机制 0.64 删除）；
//! - **Collection（采集）**：
//!   - `collection` 是**实际**状态，阶段 3 还没有采集器，所以恒为 `off`（或外部置的 `failing`）；
//!   - `intent` 是状态机**希望**采什么，阶段 4 的采集器照着它启停。
//!
//! 分开的理由：授权到位不等于能采（缺凭据/缺探针是常态）。把两者混成一个字段，
//! 页面就分不清「已授权、等凭据」和「采集中」，也分不清「已恢复默认」和「采集失败」。
//!
//! ## 快增慢减
//!
//! 新增一轮就入列；消失要经过 3 / 12 / 288 轮（默认）才依次降级、暂停、撤销。
//! **只有该主机快照确实更新过才累计「未见」**：agent 掉线、网关重启、文件没动都不是
//! 「服务消失」，否则一次抖动会让全部服务进入 24 小时倒计时。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use wist_contracts::key_service::KeyService;

use super::manual::ManualGrants;

/// 授权维度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grant {
    /// 未表态（候选）。
    None,
    Granted,
    Denied,
}

/// 实际采集状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Collection {
    Off,
    On,
    Paused,
    Failing,
}

impl Collection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Paused => "paused",
            Self::Failing => "failing",
        }
    }
}

/// 状态机希望采集器做什么。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionIntent {
    Off,
    On,
    Paused,
}

impl CollectionIntent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Paused => "paused",
        }
    }
}

impl Grant {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Granted => "granted",
            Self::Denied => "denied",
        }
    }

    /// 合法组合：`none` / `denied` 只能配 `off`；`granted` 配什么都合法。
    pub fn allows(self, collection: Collection) -> bool {
        matches!(
            (self, collection),
            (Grant::None, Collection::Off) | (Grant::Denied, Collection::Off) | (Grant::Granted, _)
        )
    }
}

/// 生命周期阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleStage {
    Candidate,
    Active,
    Ignored,
    Suspect,
    PendingRevoke,
    Revoked,
}

impl LifecycleStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Active => "active",
            Self::Ignored => "ignored",
            Self::Suspect => "suspect",
            Self::PendingRevoke => "pending_revoke",
            Self::Revoked => "revoked",
        }
    }
}

/// 快增慢减的阈值（轮数）。**可配，不硬编码**。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Thresholds {
    pub suspect_after: u32,
    pub pending_revoke_after: u32,
    pub auto_revoke_after: u32,
}

impl Default for Thresholds {
    /// 设计稿 §5.3：3 轮（15 分钟）/ 12 轮（1 小时）/ 288 轮（24 小时）。
    fn default() -> Self {
        Self {
            suspect_after: 3,
            pending_revoke_after: 12,
            auto_revoke_after: 288,
        }
    }
}

impl Thresholds {
    /// 三个阈值必须单调递增且非零；写反了会让「疑似消失」永远到不了。
    pub fn validate(self) -> Result<(), String> {
        if self.suspect_after == 0 {
            return Err("suspect_after 必须 >= 1".to_string());
        }
        if self.pending_revoke_after < self.suspect_after {
            return Err("pending_revoke_after 必须 >= suspect_after".to_string());
        }
        if self.auto_revoke_after < self.pending_revoke_after {
            return Err("auto_revoke_after 必须 >= pending_revoke_after".to_string());
        }
        Ok(())
    }
}

/// 一个服务实例的完整状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceRecord {
    /// 最后一次观测到的服务（含 key / 端点 / 证据）。
    pub service: KeyService,
    pub stage: LifecycleStage,
    pub grant: Grant,
    /// 实际采集状态（阶段 3 恒为 `off`）。
    pub collection: Collection,
    /// 状态机希望采集器做什么。
    pub intent: CollectionIntent,
    /// 授权来自哪条策略（审计）。
    ///
    /// **已废弃（0.64 删策略机制）**：不再写入。保留字段只为读得懂旧 `registry.json` ——
    /// 结构体开了 `deny_unknown_fields`，直接删字段会让带这个键的旧文件整份作废，
    /// 把慢减倒计时清零。
    #[serde(default, skip_serializing)]
    pub policy_id: Option<String>,
    /// 连续多少轮没见到（只在快照更新过的轮次累计）。
    #[serde(default)]
    pub missed_rounds: u32,
    pub first_seen_at: String,
    pub updated_at: String,
}

/// 一次对某台主机的观测。
#[derive(Debug, Clone, Copy)]
pub struct HostObservation<'a> {
    pub host_id: &'a str,
    /// 快照的 `reported_at`，只用于记录，不参与判定。
    pub reported_at: &'a str,
    /// 订阅端是否真的换上了更新的一版（`should_replace`）。为 `false` 时**不**累计未见。
    pub updated: bool,
    pub services: &'a [KeyService],
}

/// 一次调和的统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileOutcome {
    pub seen: usize,
    pub new_instances: usize,
    pub grant_changed: usize,
    pub stage_changed: usize,
    /// 有实例的「未见」计数前进了（要落盘，否则重启会把慢减倒计时清零）。
    pub missed_advanced: usize,
    pub suspected: usize,
    pub pending_revoke: usize,
    pub revoked: usize,
    pub pruned: usize,
    /// 被「同一容器实体的新 key」顶掉的旧记录数（凭据目录口径升级时会发生）；
    /// 这部分也计入 `pruned`。
    pub superseded: usize,
}

/// 每台主机最后见过什么快照。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostScan {
    #[serde(default)]
    pub last_reported_at: String,
    #[serde(default)]
    pub last_reconciled_at: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRegistry {
    #[serde(default)]
    records: BTreeMap<String, InstanceRecord>,
    #[serde(default)]
    hosts: BTreeMap<String, HostScan>,
}

/// 状态文件。
pub const REGISTRY_FILE: &str = "registry.json";

/// 全部关键服务实例的状态。
#[derive(Debug, Clone, Default)]
pub struct KeyServiceRegistry {
    records: BTreeMap<String, InstanceRecord>,
    hosts: BTreeMap<String, HostScan>,
}

impl KeyServiceRegistry {
    /// 测试夹具：直接由记录构造（不经过订阅端）。
    #[cfg(test)]
    pub(crate) fn with_records(records: Vec<InstanceRecord>) -> Self {
        Self {
            records: records
                .into_iter()
                .map(|record| (record.service.key.clone(), record))
                .collect(),
            hosts: BTreeMap::new(),
        }
    }

    /// 从 `registry.json` 恢复；坏文件按空状态启动（不阻断网关）。
    pub fn load(state_dir: &Path) -> Self {
        let path = registry_path(state_dir);
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        match serde_json::from_str::<PersistedRegistry>(&text) {
            Ok(state) => Self {
                records: state.records,
                hosts: state.hosts,
            },
            Err(err) => {
                log::warn!(
                    "key-service registry unreadable ({}): {err}; starting empty",
                    path.display()
                );
                Self::default()
            }
        }
    }

    pub fn records(&self) -> &BTreeMap<String, InstanceRecord> {
        &self.records
    }

    /// 注册表里还存在的 key（用于清理过期的人工授权例外）。
    pub fn keys(&self) -> BTreeSet<String> {
        self.records.keys().cloned().collect()
    }

    pub fn hosts(&self) -> &BTreeMap<String, HostScan> {
        &self.hosts
    }

    /// 一次全量调和：观察集进、状态出。
    ///
    /// 传**全部**主机的观测（不只本轮更新的）：是否累计「未见」只看各自观测的 `updated`。
    pub fn reconcile(
        &mut self,
        observations: &[HostObservation<'_>],
        manual: &ManualGrants,
        thresholds: &Thresholds,
        now: &str,
    ) -> ReconcileOutcome {
        let mut outcome = ReconcileOutcome::default();

        // 每台主机本轮看到哪些 key（用于「未见」判定）。
        let mut observed_by_host: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for observation in observations {
            let seen = observed_by_host.entry(observation.host_id).or_default();
            for service in observation.services {
                seen.insert(service.key.as_str());
            }
        }

        // 按 key 排序处理，`max_instances` 的截断结果才是确定的。
        let mut ordered: BTreeMap<&str, &KeyService> = BTreeMap::new();
        for observation in observations {
            for service in observation.services {
                ordered.insert(service.key.as_str(), service);
            }
        }

        for service in ordered.into_values() {
            // 授权只有一个来源：人对**这个实例**的决定（`grants.json`）。
            // 没表过态就是候选 —— 默认不采，没有「类型默认」这层了。
            let grant = match manual.get(service.key.as_str()) {
                Some(Grant::Granted) => Grant::Granted,
                Some(Grant::Denied) => Grant::Denied,
                Some(Grant::None) | None => Grant::None,
            };
            let stage = stage_after_seen(grant);

            match self.records.get_mut(service.key.as_str()) {
                Some(record) => {
                    if record.grant != grant {
                        outcome.grant_changed += 1;
                    }
                    if record.stage != stage {
                        outcome.stage_changed += 1;
                    }
                    record.service = service.clone();
                    record.stage = stage;
                    record.grant = grant;
                    record.missed_rounds = 0;
                    record.updated_at = now.to_string();
                }
                None => {
                    self.records.insert(
                        service.key.clone(),
                        InstanceRecord {
                            service: service.clone(),
                            stage,
                            grant,
                            collection: Collection::Off,
                            intent: CollectionIntent::Off,
                            policy_id: None,
                            missed_rounds: 0,
                            first_seen_at: now.to_string(),
                            updated_at: now.to_string(),
                        },
                    );
                    outcome.new_instances += 1;
                }
            }
            outcome.seen += 1;
        }

        // 未见：只在该主机快照确实更新过时累计。
        for observation in observations
            .iter()
            .filter(|observation| observation.updated)
        {
            let seen = observed_by_host
                .get(observation.host_id)
                .cloned()
                .unwrap_or_default();
            // 本轮**活着**的容器实体（服务类型 + 容器 ID）。
            //
            // 凭据目录口径从「容器 ID」改成「容器名」后，同一个库会以两个 key 先后出现在
            // 注册表里：旧的 `…::postgres::<容器 ID>`、新的 `…::postgres::<端口>`。那不是
            // 「多了一个实例」，继续留着就是两条并存的同一个库（旧的还挂着「已授权」），
            // 而它要等 300 轮才会被自然淘汰 —— 按小时级的快照周期就是十来天。
            // 新 key 一旦在场，旧 key 立即淘汰（授权/审批历史留存在审批单里，重投时由
            // `migration_of` 认领）。
            let live_entities: BTreeSet<(String, String)> = seen
                .iter()
                .filter_map(|key| self.records.get(*key))
                .filter_map(|record| {
                    record.service.container_id.as_deref().map(|container_id| {
                        (
                            record.service.service_type.clone(),
                            container_id.to_string(),
                        )
                    })
                })
                .collect();
            let mut prune: Vec<String> = Vec::new();
            for (key, record) in self.records.iter_mut() {
                if record.service.host_id != observation.host_id || seen.contains(key.as_str()) {
                    continue;
                }
                if let Some(container_id) = record.service.container_id.as_deref()
                    && live_entities.contains(&(
                        record.service.service_type.clone(),
                        container_id.to_string(),
                    ))
                {
                    prune.push(key.clone());
                    outcome.superseded += 1;
                    continue;
                }
                record.missed_rounds = record.missed_rounds.saturating_add(1);
                outcome.missed_advanced += 1;
                let next = advance_stage(record.stage, record.missed_rounds, thresholds);
                if next != record.stage {
                    record.stage = next;
                    outcome.stage_changed += 1;
                    match next {
                        LifecycleStage::Suspect => outcome.suspected += 1,
                        LifecycleStage::PendingRevoke => outcome.pending_revoke += 1,
                        LifecycleStage::Revoked => {
                            // 自动撤销：采集意图归零、授权回到「未表态」（除非有人工例外，
                            // 人工决定要保留 —— 实例再出现时直接生效）。
                            if manual.get(&record.service.key).is_none() {
                                record.grant = Grant::None;
                            }
                            outcome.revoked += 1;
                        }
                        LifecycleStage::Candidate
                        | LifecycleStage::Active
                        | LifecycleStage::Ignored => {}
                    }
                }
                record.updated_at = now.to_string();
                if record.stage == LifecycleStage::Revoked
                    && record.missed_rounds
                        >= thresholds
                            .auto_revoke_after
                            .saturating_add(thresholds.pending_revoke_after)
                {
                    prune.push(key.clone());
                }
            }
            for key in prune {
                self.records.remove(&key);
                outcome.pruned += 1;
            }
        }

        // 派生字段跟着授权/阶段走；非法组合（如 granted 之外配 on）一律收回 off。
        for record in self.records.values_mut() {
            record.intent = intent_of(record.grant, record.stage);
            if !record.grant.allows(record.collection) {
                record.collection = Collection::Off;
            }
        }

        for observation in observations {
            let host = self
                .hosts
                .entry(observation.host_id.to_string())
                .or_default();
            host.last_reported_at = observation.reported_at.to_string();
            host.last_reconciled_at = now.to_string();
        }

        outcome
    }

    /// 原子落盘。
    pub fn save(&self, state_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(state_dir)?;
        let target = registry_path(state_dir);
        let temp = state_dir.join("registry.json.tmp");
        let state = PersistedRegistry {
            records: self.records.clone(),
            hosts: self.hosts.clone(),
        };
        let text = serde_json::to_vec_pretty(&state)
            .map_err(|err| io::Error::other(format!("serialize key-service registry: {err}")))?;
        fs::write(&temp, text)?;
        fs::rename(&temp, &target)
    }
}

/// 状态文件路径。
pub fn registry_path(state_dir: &Path) -> PathBuf {
    state_dir.join(REGISTRY_FILE)
}

fn stage_after_seen(grant: Grant) -> LifecycleStage {
    match grant {
        Grant::Granted => LifecycleStage::Active,
        Grant::Denied => LifecycleStage::Ignored,
        Grant::None => LifecycleStage::Candidate,
    }
}

/// 慢减：消失越久越往后走，一步可跨多个阈值。
fn advance_stage(stage: LifecycleStage, missed: u32, thresholds: &Thresholds) -> LifecycleStage {
    if missed >= thresholds.auto_revoke_after {
        return LifecycleStage::Revoked;
    }
    match stage {
        LifecycleStage::Candidate | LifecycleStage::Ignored | LifecycleStage::Revoked => stage,
        _ if missed >= thresholds.pending_revoke_after => LifecycleStage::PendingRevoke,
        _ if missed >= thresholds.suspect_after => LifecycleStage::Suspect,
        _ => stage,
    }
}

fn intent_of(grant: Grant, stage: LifecycleStage) -> CollectionIntent {
    match (grant, stage) {
        (Grant::Granted, LifecycleStage::Active | LifecycleStage::Suspect) => CollectionIntent::On,
        (Grant::Granted, LifecycleStage::PendingRevoke) => CollectionIntent::Paused,
        _ => CollectionIntent::Off,
    }
}

#[cfg(test)]
mod tests {
    use super::super::manual::{GrantAction, ManualGrants as Manual};
    use super::*;
    use wist_contracts::key_service::{KeyServiceEndpoint, KeyServiceIdentity};

    const NOW: &str = "2026-12-04T10:00:00Z";

    fn service(host: &str, service_type: &str, port: u16) -> KeyService {
        let key = format!("{host}::{service_type}::{port}");
        KeyService {
            key,
            host_id: host.to_string(),
            service_type: service_type.to_string(),
            version: Some("1.0".to_string()),
            identity: KeyServiceIdentity {
                kind: "package".to_string(),
                value: service_type.to_string(),
            },
            endpoints: vec![KeyServiceEndpoint {
                protocol: "tcp".to_string(),
                bind_ip: "0.0.0.0".to_string(),
                port,
            }],
            container_id: None,
            evidence: Vec::new(),
            last_seen: NOW.to_string(),
        }
    }

    /// 人工批准一组实例（策略机制删掉后，授权只剩这一个来源）。
    fn granted(keys: &[&str]) -> Manual {
        let mut manual = Manual::default();
        manual.apply(
            &keys.iter().map(|key| key.to_string()).collect::<Vec<_>>(),
            GrantAction::Grant,
        );
        manual
    }

    /// 人工拒绝一组实例。
    fn denied(keys: &[&str]) -> Manual {
        let mut manual = Manual::default();
        manual.apply(
            &keys.iter().map(|key| key.to_string()).collect::<Vec<_>>(),
            GrantAction::Deny,
        );
        manual
    }

    fn observe<'a>(
        registry: &mut KeyServiceRegistry,
        host: &'a str,
        services: &'a [KeyService],
        updated: bool,
        manual: &Manual,
    ) -> ReconcileOutcome {
        registry.reconcile(
            &[HostObservation {
                host_id: host,
                reported_at: NOW,
                updated,
                services,
            }],
            manual,
            &Thresholds::default(),
            NOW,
        )
    }

    #[test]
    fn new_granted_service_is_active_and_wants_collection() {
        let mut registry = KeyServiceRegistry::default();
        let services = vec![service("h1", "postgres", 5432)];
        let outcome = observe(
            &mut registry,
            "h1",
            &services,
            true,
            &granted(&["h1::postgres::5432"]),
        );

        assert_eq!(outcome.new_instances, 1);
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Active);
        assert_eq!(record.grant, Grant::Granted);
        assert_eq!(record.intent, CollectionIntent::On);
        assert_eq!(record.collection, Collection::Off, "阶段 3 没有采集器");
        assert_eq!(record.first_seen_at, NOW);
    }

    #[test]
    fn a_record_rekeyed_to_the_same_container_is_retired_immediately() {
        // 凭据目录口径从「容器 ID」改成「容器名」后，同一个库会先以旧 key、再以新 key
        // 出现在快照里。旧的那条不是「另一个实例」—— 留着就是两条并存的同一个库，
        // 而且旧的还挂着「已授权」，要等 300 轮才会自然淘汰。
        let mut registry = KeyServiceRegistry::default();
        let mut old = service("h1", "postgres", 5432);
        old.key = "h1::postgres::36fa4403".to_string();
        old.container_id = Some("36fa4403".to_string());
        observe(
            &mut registry,
            "h1",
            &[old],
            true,
            &granted(&["h1::postgres::36fa4403"]),
        );

        let mut new = service("h1", "postgres", 35432);
        new.container_id = Some("36fa4403".to_string());
        new.evidence = vec!["container=test-postgres-1".to_string()];
        let outcome = observe(&mut registry, "h1", &[new], true, &Manual::default());

        assert_eq!(outcome.superseded, 1);
        assert!(!registry.records().contains_key("h1::postgres::36fa4403"));
        assert!(registry.records().contains_key("h1::postgres::35432"));
    }

    #[test]
    fn a_different_container_or_service_type_is_never_superseded() {
        // 归并的唯一依据是「同一主机 + 同一服务类型 + 同一容器」。
        // 同一个容器里的 MySQL 和 PostgreSQL 是两个库，不能互相顶掉。
        let mut registry = KeyServiceRegistry::default();
        let mut old = service("h1", "postgres", 5432);
        old.key = "h1::postgres::36fa4403".to_string();
        old.container_id = Some("36fa4403".to_string());
        observe(&mut registry, "h1", &[old], true, &Manual::default());

        // 同一容器、不同服务类型
        let mut other_type = service("h1", "mysql", 3306);
        other_type.container_id = Some("36fa4403".to_string());
        // 同一类型、不同容器
        let mut other_container = service("h1", "postgres", 5433);
        other_container.container_id = Some("aaaa1111".to_string());
        let outcome = observe(
            &mut registry,
            "h1",
            &[other_type, other_container],
            true,
            &Manual::default(),
        );

        assert_eq!(outcome.superseded, 0);
        assert!(registry.records().contains_key("h1::postgres::36fa4403"));
        assert_eq!(
            registry.records()["h1::postgres::36fa4403"].missed_rounds,
            1,
            "没被顶掉的记录走原有的慢减计数"
        );
    }

    #[test]
    fn unmatched_service_stays_candidate_and_does_not_collect() {
        let mut registry = KeyServiceRegistry::default();
        let services = vec![service("h1", "business-app", 8080)];
        observe(&mut registry, "h1", &services, true, &Manual::default());

        let record = &registry.records()["h1::business-app::8080"];
        assert_eq!(record.stage, LifecycleStage::Candidate);
        assert_eq!(record.grant, Grant::None);
        assert_eq!(record.intent, CollectionIntent::Off);
    }

    #[test]
    fn denied_service_is_ignored() {
        let mut registry = KeyServiceRegistry::default();
        let services = vec![service("h1", "postgres", 5432)];
        observe(
            &mut registry,
            "h1",
            &services,
            true,
            &denied(&["h1::postgres::5432"]),
        );

        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Ignored);
        assert_eq!(record.grant, Grant::Denied);
        assert_eq!(record.intent, CollectionIntent::Off);
    }

    #[test]
    fn slow_decrement_walks_suspect_pending_revoke_revoked() {
        let mut registry = KeyServiceRegistry::default();
        let manual = granted(&["h1::postgres::5432"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &manual);
        let empty: Vec<KeyService> = Vec::new();

        // 前 2 轮仍然 Active。
        for _ in 0..2 {
            observe(&mut registry, "h1", &empty, true, &manual);
            assert_eq!(
                registry.records()["h1::postgres::5432"].stage,
                LifecycleStage::Active
            );
        }
        // 第 3 轮 → Suspect，采集意图仍是 On（抖动不立刻停采）。
        observe(&mut registry, "h1", &empty, true, &manual);
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Suspect);
        assert_eq!(record.intent, CollectionIntent::On);
        assert_eq!(record.grant, Grant::Granted);

        // 第 12 轮 → PendingRevoke，采集意图转 Paused。
        for _ in 3..12 {
            observe(&mut registry, "h1", &empty, true, &manual);
        }
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::PendingRevoke);
        assert_eq!(record.intent, CollectionIntent::Paused);

        // 第 288 轮 → Revoked：阶段到底，采集意图归零。
        // 人工决定**不随撤销丢失**（实例再出现时直接生效），所以 grant 仍是 granted。
        for _ in 12..288 {
            observe(&mut registry, "h1", &empty, true, &manual);
        }
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Revoked);
        assert_eq!(record.grant, Grant::Granted);
        assert_eq!(record.intent, CollectionIntent::Off);
    }

    #[test]
    fn missing_service_does_not_count_when_the_snapshot_did_not_update() {
        let mut registry = KeyServiceRegistry::default();
        let manual = granted(&["h1::postgres::5432"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &manual);
        let empty: Vec<KeyService> = Vec::new();

        for _ in 0..100 {
            observe(&mut registry, "h1", &empty, false, &manual);
        }
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.missed_rounds, 0);
        assert_eq!(record.stage, LifecycleStage::Active);
    }

    #[test]
    fn reappearing_service_resets_the_countdown() {
        let mut registry = KeyServiceRegistry::default();
        let manual = granted(&["h1::postgres::5432"]);
        let services = vec![service("h1", "postgres", 5432)];
        let empty: Vec<KeyService> = Vec::new();
        observe(&mut registry, "h1", &services, true, &manual);
        for _ in 0..5 {
            observe(&mut registry, "h1", &empty, true, &manual);
        }
        assert_eq!(
            registry.records()["h1::postgres::5432"].stage,
            LifecycleStage::Suspect
        );

        observe(&mut registry, "h1", &services, true, &manual);
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Active);
        assert_eq!(record.missed_rounds, 0);
        assert_eq!(record.intent, CollectionIntent::On);
    }

    #[test]
    fn inherit_moves_the_instance_back_to_candidate() {
        let mut registry = KeyServiceRegistry::default();
        let manual = granted(&["h1::postgres::5432"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &manual);

        // 「恢复默认」= 删掉这条人工决定；没有策略可回落，所以退回未表态（候选）。
        observe(&mut registry, "h1", &services, true, &Manual::default());
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Candidate);
        assert_eq!(record.grant, Grant::None);
        assert_eq!(record.intent, CollectionIntent::Off);
    }

    #[test]
    fn ungranted_instances_never_share_a_quota() {
        // 策略配额随机制一起去掉了：两个实例彼此独立，批一个不影响另一个。
        let mut registry = KeyServiceRegistry::default();
        let services = vec![
            service("h1", "postgres", 5432),
            service("h1", "postgres", 5433),
        ];
        observe(
            &mut registry,
            "h1",
            &services,
            true,
            &granted(&["h1::postgres::5432"]),
        );

        let granted_keys: Vec<&str> = registry
            .records()
            .values()
            .filter(|record| record.grant == Grant::Granted)
            .map(|record| record.service.key.as_str())
            .collect();
        assert_eq!(granted_keys, vec!["h1::postgres::5432"]);
        assert_eq!(registry.records()["h1::postgres::5433"].grant, Grant::None);
    }

    #[test]
    fn grant_collection_matrix_is_enforced() {
        assert!(Grant::None.allows(Collection::Off));
        assert!(!Grant::None.allows(Collection::On));
        assert!(!Grant::None.allows(Collection::Paused));
        assert!(!Grant::None.allows(Collection::Failing));

        assert!(Grant::Denied.allows(Collection::Off));
        assert!(!Grant::Denied.allows(Collection::On));

        assert!(Grant::Granted.allows(Collection::Off));
        assert!(Grant::Granted.allows(Collection::On));
        assert!(Grant::Granted.allows(Collection::Paused));
        assert!(Grant::Granted.allows(Collection::Failing));
    }

    #[test]
    fn illegal_collection_is_pulled_back_to_off() {
        let mut registry = KeyServiceRegistry::default();
        let manual = granted(&["h1::postgres::5432"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &manual);
        registry
            .records
            .get_mut("h1::postgres::5432")
            .unwrap()
            .collection = Collection::On;

        observe(&mut registry, "h1", &services, true, &Manual::default());
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.grant, Grant::None);
        assert_eq!(record.collection, Collection::Off, "未授权不能停在采集中");
    }

    #[test]
    fn revoked_records_are_pruned_after_a_second_long_window() {
        let mut registry = KeyServiceRegistry::default();
        let manual = granted(&["h1::postgres::5432"]);
        let services = vec![service("h1", "postgres", 5432)];
        let empty: Vec<KeyService> = Vec::new();
        observe(&mut registry, "h1", &services, true, &manual);

        // 到 Revoked 之后再走一个长窗口，记录被清掉（否则会无界增长）。
        let prune_at = 288 + 12;
        for _ in 0..prune_at {
            observe(&mut registry, "h1", &empty, true, &manual);
        }
        assert!(registry.records().is_empty());
    }

    #[test]
    fn registry_survives_a_save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "wist-gw-registry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut registry = KeyServiceRegistry::default();
        let manual = granted(&["h1::postgres::5432"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &manual);
        registry.save(&dir).unwrap();

        let reloaded = KeyServiceRegistry::load(&dir);
        let record = &reloaded.records()["h1::postgres::5432"];
        assert_eq!(record.grant, Grant::Granted);
        assert_eq!(record.stage, LifecycleStage::Active);
        assert_eq!(reloaded.hosts()["h1"].last_reported_at, NOW);
    }

    #[test]
    fn missed_rounds_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!(
            "wist-gw-registry-missed-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut registry = KeyServiceRegistry::default();
        let manual = granted(&["h1::postgres::5432"]);
        let services = vec![service("h1", "postgres", 5432)];
        let empty: Vec<KeyService> = Vec::new();
        observe(&mut registry, "h1", &services, true, &manual);
        observe(&mut registry, "h1", &empty, true, &manual);
        observe(&mut registry, "h1", &empty, true, &manual);
        registry.save(&dir).unwrap();

        let reloaded = KeyServiceRegistry::load(&dir);
        assert_eq!(
            reloaded.records()["h1::postgres::5432"].missed_rounds,
            2,
            "重启不能把慢减倒计时清零"
        );
    }

    #[test]
    fn corrupt_registry_starts_empty_instead_of_failing() {
        let dir = std::env::temp_dir().join(format!(
            "wist-gw-registry-bad-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(registry_path(&dir), b"{not json").unwrap();
        assert!(KeyServiceRegistry::load(&dir).records().is_empty());
    }

    #[test]
    fn manual_decision_drives_the_stage() {
        let services = vec![service("h1", "postgres", 5432)];
        let mut registry = KeyServiceRegistry::default();

        // 批准 → 生效；拒绝 → 忽略（同一份快照，只差人工决定）。
        observe(
            &mut registry,
            "h1",
            &services,
            true,
            &granted(&["h1::postgres::5432"]),
        );
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.grant, Grant::Granted);
        assert_eq!(record.stage, LifecycleStage::Active);

        observe(
            &mut registry,
            "h1",
            &services,
            true,
            &denied(&["h1::postgres::5432"]),
        );
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.grant, Grant::Denied);
        assert_eq!(record.stage, LifecycleStage::Ignored);
        assert_eq!(record.intent, CollectionIntent::Off);
    }

    #[test]
    fn inherit_from_deny_returns_to_candidate() {
        let services = vec![service("h1", "postgres", 5432)];
        let key = "h1::postgres::5432";
        let mut registry = KeyServiceRegistry::default();

        observe(&mut registry, "h1", &services, true, &denied(&[key]));
        assert_eq!(registry.records()[key].grant, Grant::Denied);

        // 恢复默认 = 删掉人工决定。没有策略可回落，所以回到候选。
        observe(&mut registry, "h1", &services, true, &Manual::default());
        let record = &registry.records()[key];
        assert_eq!(record.grant, Grant::None);
        assert_eq!(record.stage, LifecycleStage::Candidate);
    }

    #[test]
    fn thresholds_must_be_monotonic() {
        assert!(Thresholds::default().validate().is_ok());
        assert!(
            Thresholds {
                suspect_after: 0,
                pending_revoke_after: 12,
                auto_revoke_after: 288
            }
            .validate()
            .is_err()
        );
        assert!(
            Thresholds {
                suspect_after: 10,
                pending_revoke_after: 5,
                auto_revoke_after: 288
            }
            .validate()
            .is_err()
        );
        assert!(
            Thresholds {
                suspect_after: 3,
                pending_revoke_after: 12,
                auto_revoke_after: 10
            }
            .validate()
            .is_err()
        );
    }
}
