//! 关键服务的生命周期与授权状态机（**快增慢减**）。
//!
//! 两个维度分开记：
//!
//! - **Grant（授权）**：`none`（候选）/ `granted` / `denied`，由策略决定；
//! - **Collection（采集）**：
//!   - `collection` 是**实际**状态，阶段 3 还没有采集器，所以恒为 `off`（或外部置的 `failing`）；
//!   - `intent` 是状态机**希望**采什么，阶段 4 的采集器照着它启停。
//!
//! 分开的理由：授权到位不等于能采（缺凭据/缺探针是常态）。把两者混成一个字段，
//! 页面就分不清「已授权、等凭据」和「采集中」，也分不清「策略已撤」和「采集失败」。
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
use super::policy::{PolicyAction, PolicyContext, PolicySet};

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
    #[serde(default)]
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
    /// 传**全部**主机的观测（不只本轮更新的）：已授权实例的占位要按全量算，否则
    /// `max_instances` 会随轮询顺序抖动。是否累计「未见」只看各自观测的 `updated`。
    pub fn reconcile(
        &mut self,
        observations: &[HostObservation<'_>],
        policies: &PolicySet,
        manual: &ManualGrants,
        thresholds: &Thresholds,
        context: &PolicyContext,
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
        let all_observed: BTreeSet<&str> = observed_by_host.values().flatten().copied().collect();

        // 先给「已经授权且仍然在场」的实例占位：新实例不能把它们挤掉。
        let mut slots: BTreeMap<String, u32> = BTreeMap::new();
        for record in self.records.values() {
            if record.grant == Grant::Granted
                && let Some(policy_id) = record.policy_id.as_deref()
                && all_observed.contains(record.service.key.as_str())
            {
                *slots.entry(policy_id.to_string()).or_default() += 1;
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
            // 优先级：手动 > 策略默认 > 未表态。手动批准/拒绝绕过 `max_instances`：
            // 那是策略的配额，人工的显式决定不该被配额挤成候选。
            let manual_grant = manual.get(service.key.as_str());
            let (mut action, policy_id, max_instances) = match manual_grant {
                Some(Grant::Granted) => (PolicyAction::Grant, None, None),
                Some(Grant::Denied) => (PolicyAction::Deny, None, None),
                Some(Grant::None) | None => {
                    let matched = policies.evaluate(
                        &service.service_type,
                        &service.host_id,
                        &context.tenant_id,
                        &context.environment_id,
                        now,
                    );
                    match matched {
                        Some(hit) => (
                            hit.action,
                            Some(hit.policy.policy_id.clone()),
                            hit.policy.max_instances,
                        ),
                        None => (PolicyAction::Pending, None, None),
                    }
                }
            };

            // `max_instances`：已授权的仍占位，新实例按 key 顺序排队，超限转人工。
            if action == PolicyAction::Grant
                && let Some(policy_id) = policy_id.as_deref()
            {
                let already = self
                    .records
                    .get(service.key.as_str())
                    .is_some_and(|record| {
                        record.grant == Grant::Granted
                            && record.policy_id.as_deref() == Some(policy_id)
                    });
                if !already {
                    let used = slots.get(policy_id).copied().unwrap_or(0);
                    match max_instances {
                        Some(max) if used >= max => action = PolicyAction::Pending,
                        _ => *slots.entry(policy_id.to_string()).or_default() += 1,
                    }
                }
            }

            let grant = grant_of(action);
            let stage = stage_after_seen(action);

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
                    record.policy_id = policy_id;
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
                            policy_id,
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
            let mut prune: Vec<String> = Vec::new();
            for (key, record) in self.records.iter_mut() {
                if record.service.host_id != observation.host_id || seen.contains(key.as_str()) {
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
                            // 服务再出现时策略会重新命中，不需要人工重新批准。
                            if manual.get(&record.service.key).is_none() {
                                record.grant = Grant::None;
                                record.policy_id = None;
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

fn grant_of(action: PolicyAction) -> Grant {
    match action {
        PolicyAction::Grant => Grant::Granted,
        PolicyAction::Deny => Grant::Denied,
        PolicyAction::Pending => Grant::None,
    }
}

fn stage_after_seen(action: PolicyAction) -> LifecycleStage {
    match action {
        PolicyAction::Grant => LifecycleStage::Active,
        PolicyAction::Deny => LifecycleStage::Ignored,
        PolicyAction::Pending => LifecycleStage::Candidate,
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
    use super::*;
    use crate::app::key_service::policy::{KeyCollectionPolicy, PolicyScope};
    use wist_contracts::key_service::{KeyServiceEndpoint, KeyServiceIdentity, service_type};

    const NOW: &str = "2026-12-04T10:00:00Z";
    const TENANT: &str = "tenant-default";
    const ENV: &str = "env-default";

    fn context() -> PolicyContext {
        PolicyContext {
            tenant_id: TENANT.to_string(),
            environment_id: ENV.to_string(),
        }
    }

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

    fn grant_policy(types: &[&str]) -> PolicySet {
        PolicySet::new(vec![KeyCollectionPolicy {
            policy_id: "grant-test".to_string(),
            scope: PolicyScope::default(),
            service_types: types.iter().map(|item| item.to_string()).collect(),
            action: PolicyAction::Grant,
            expires_at: None,
            max_instances: None,
            created_by: "test".to_string(),
            created_at: String::new(),
        }])
    }

    fn observe<'a>(
        registry: &mut KeyServiceRegistry,
        host: &'a str,
        services: &'a [KeyService],
        updated: bool,
        policies: &PolicySet,
    ) -> ReconcileOutcome {
        registry.reconcile(
            &[HostObservation {
                host_id: host,
                reported_at: NOW,
                updated,
                services,
            }],
            policies,
            &ManualGrants::default(),
            &Thresholds::default(),
            &context(),
            NOW,
        )
    }

    fn observe_with_manual<'a>(
        registry: &mut KeyServiceRegistry,
        host: &'a str,
        services: &'a [KeyService],
        manual: &ManualGrants,
        policies: &PolicySet,
    ) -> ReconcileOutcome {
        registry.reconcile(
            &[HostObservation {
                host_id: host,
                reported_at: NOW,
                updated: true,
                services,
            }],
            policies,
            manual,
            &Thresholds::default(),
            &context(),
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
            &grant_policy(&["postgres"]),
        );

        assert_eq!(outcome.new_instances, 1);
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Active);
        assert_eq!(record.grant, Grant::Granted);
        assert_eq!(record.intent, CollectionIntent::On);
        assert_eq!(record.collection, Collection::Off, "阶段 3 没有采集器");
        assert_eq!(record.policy_id.as_deref(), Some("grant-test"));
        assert_eq!(record.first_seen_at, NOW);
    }

    #[test]
    fn unmatched_service_stays_candidate_and_does_not_collect() {
        let mut registry = KeyServiceRegistry::default();
        let services = vec![service("h1", "business-app", 8080)];
        observe(&mut registry, "h1", &services, true, &PolicySet::default());

        let record = &registry.records()["h1::business-app::8080"];
        assert_eq!(record.stage, LifecycleStage::Candidate);
        assert_eq!(record.grant, Grant::None);
        assert_eq!(record.intent, CollectionIntent::Off);
    }

    #[test]
    fn denied_service_is_ignored() {
        let mut registry = KeyServiceRegistry::default();
        let mut set = grant_policy(&["*"]);
        set.policies.push(KeyCollectionPolicy {
            policy_id: "deny".to_string(),
            scope: PolicyScope::default(),
            service_types: vec!["postgres".to_string()],
            action: PolicyAction::Deny,
            expires_at: None,
            max_instances: None,
            created_by: "test".to_string(),
            created_at: String::new(),
        });
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &set);

        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Ignored);
        assert_eq!(record.grant, Grant::Denied);
        assert_eq!(record.intent, CollectionIntent::Off);
    }

    #[test]
    fn slow_decrement_walks_suspect_pending_revoke_revoked() {
        let mut registry = KeyServiceRegistry::default();
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &policies);
        let empty: Vec<KeyService> = Vec::new();

        // 前 2 轮仍然 Active。
        for _ in 0..2 {
            observe(&mut registry, "h1", &empty, true, &policies);
            assert_eq!(
                registry.records()["h1::postgres::5432"].stage,
                LifecycleStage::Active
            );
        }
        // 第 3 轮 → Suspect，采集意图仍是 On（抖动不立刻停采）。
        observe(&mut registry, "h1", &empty, true, &policies);
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Suspect);
        assert_eq!(record.intent, CollectionIntent::On);
        assert_eq!(record.grant, Grant::Granted);

        // 第 12 轮 → PendingRevoke，采集意图转 Paused。
        for _ in 3..12 {
            observe(&mut registry, "h1", &empty, true, &policies);
        }
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::PendingRevoke);
        assert_eq!(record.intent, CollectionIntent::Paused);

        // 第 288 轮 → Revoked，授权回到未表态。
        for _ in 12..288 {
            observe(&mut registry, "h1", &empty, true, &policies);
        }
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Revoked);
        assert_eq!(record.grant, Grant::None);
        assert_eq!(record.intent, CollectionIntent::Off);
    }

    #[test]
    fn missing_service_does_not_count_when_the_snapshot_did_not_update() {
        let mut registry = KeyServiceRegistry::default();
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &policies);
        let empty: Vec<KeyService> = Vec::new();

        for _ in 0..100 {
            observe(&mut registry, "h1", &empty, false, &policies);
        }
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.missed_rounds, 0);
        assert_eq!(record.stage, LifecycleStage::Active);
    }

    #[test]
    fn reappearing_service_resets_the_countdown() {
        let mut registry = KeyServiceRegistry::default();
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];
        let empty: Vec<KeyService> = Vec::new();
        observe(&mut registry, "h1", &services, true, &policies);
        for _ in 0..5 {
            observe(&mut registry, "h1", &empty, true, &policies);
        }
        assert_eq!(
            registry.records()["h1::postgres::5432"].stage,
            LifecycleStage::Suspect
        );

        observe(&mut registry, "h1", &services, true, &policies);
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Active);
        assert_eq!(record.missed_rounds, 0);
        assert_eq!(record.intent, CollectionIntent::On);
    }

    #[test]
    fn policy_expiry_moves_the_instance_back_to_candidate() {
        let mut registry = KeyServiceRegistry::default();
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &policies);

        // 下一轮策略已过期（这里用空策略模拟「到期后不再命中」）。
        observe(&mut registry, "h1", &services, true, &PolicySet::default());
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.stage, LifecycleStage::Candidate);
        assert_eq!(record.grant, Grant::None);
        assert_eq!(record.intent, CollectionIntent::Off);
        assert_eq!(record.policy_id, None);
    }

    #[test]
    fn max_instances_grants_a_stable_prefix_and_leaves_the_rest_pending() {
        let mut registry = KeyServiceRegistry::default();
        let mut set = grant_policy(&["postgres"]);
        set.policies[0].max_instances = Some(1);
        let services = vec![
            service("h1", "postgres", 5432),
            service("h1", "postgres", 5433),
        ];
        observe(&mut registry, "h1", &services, true, &set);

        let granted: Vec<&str> = registry
            .records()
            .values()
            .filter(|record| record.grant == Grant::Granted)
            .map(|record| record.service.key.as_str())
            .collect();
        assert_eq!(granted, vec!["h1::postgres::5432"], "按 key 排序取前缀");
        assert_eq!(registry.records()["h1::postgres::5433"].grant, Grant::None);

        // 再跑一轮结果不变（不能因为轮询顺序抖动换人）。
        observe(&mut registry, "h1", &services, true, &set);
        let granted: Vec<&str> = registry
            .records()
            .values()
            .filter(|record| record.grant == Grant::Granted)
            .map(|record| record.service.key.as_str())
            .collect();
        assert_eq!(granted, vec!["h1::postgres::5432"]);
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
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &policies);
        registry
            .records
            .get_mut("h1::postgres::5432")
            .unwrap()
            .collection = Collection::On;

        observe(&mut registry, "h1", &services, true, &PolicySet::default());
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.grant, Grant::None);
        assert_eq!(record.collection, Collection::Off, "未授权不能停在采集中");
    }

    #[test]
    fn revoked_records_are_pruned_after_a_second_long_window() {
        let mut registry = KeyServiceRegistry::default();
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];
        let empty: Vec<KeyService> = Vec::new();
        observe(&mut registry, "h1", &services, true, &policies);

        // 到 Revoked 之后再走一个长窗口，记录被清掉（否则会无界增长）。
        let prune_at = 288 + 12;
        for _ in 0..prune_at {
            observe(&mut registry, "h1", &empty, true, &policies);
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
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];
        observe(&mut registry, "h1", &services, true, &policies);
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
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];
        let empty: Vec<KeyService> = Vec::new();
        observe(&mut registry, "h1", &services, true, &policies);
        observe(&mut registry, "h1", &empty, true, &policies);
        observe(&mut registry, "h1", &empty, true, &policies);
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
    fn manual_grant_overrides_policy_default() {
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];

        // 人工拒绝：实例级，绕过策略默认。
        let mut manual = ManualGrants::default();
        manual.apply(
            &["h1::postgres::5432".to_string()],
            super::super::manual::GrantAction::Deny,
        );
        let mut registry = KeyServiceRegistry::default();
        observe_with_manual(&mut registry, "h1", &services, &manual, &policies);
        let record = &registry.records()["h1::postgres::5432"];
        assert_eq!(record.grant, Grant::Denied);
        assert_eq!(record.stage, LifecycleStage::Ignored);
        assert_eq!(record.policy_id, None, "人工决定不挂策略 id");
    }

    #[test]
    fn manual_inherit_falls_back_to_policy_default() {
        let policies = grant_policy(&["postgres"]);
        let services = vec![service("h1", "postgres", 5432)];
        let key = "h1::postgres::5432".to_string();

        let mut manual = ManualGrants::default();
        manual.apply(&[key.clone()], super::super::manual::GrantAction::Deny);
        let mut registry = KeyServiceRegistry::default();
        observe_with_manual(&mut registry, "h1", &services, &manual, &policies);
        assert_eq!(registry.records()[&key].grant, Grant::Denied);

        // 恢复默认 → 回到策略默认（授权）。
        manual.apply(&[key.clone()], super::super::manual::GrantAction::Inherit);
        observe_with_manual(&mut registry, "h1", &services, &manual, &policies);
        let record = &registry.records()[&key];
        assert_eq!(record.grant, Grant::Granted);
        assert_eq!(record.policy_id.as_deref(), Some("grant-test"));
    }

    #[test]
    fn manual_decisions_do_not_consume_policy_quota() {
        // 策略配额只管策略自动授予；人工批准不该被 `max_instances` 挤成候选。
        let limited = PolicySet::new(vec![KeyCollectionPolicy {
            policy_id: "one-pg".to_string(),
            scope: PolicyScope::default(),
            service_types: vec![service_type::POSTGRES.to_string()],
            action: PolicyAction::Grant,
            expires_at: None,
            max_instances: Some(1),
            created_by: "test".to_string(),
            created_at: String::new(),
        }]);
        let services = vec![
            service("h1", "postgres", 5432),
            service("h1", "postgres", 5433),
        ];

        let mut manual = ManualGrants::default();
        manual.apply(
            &["h1::postgres::5433".to_string()],
            super::super::manual::GrantAction::Grant,
        );
        let mut registry = KeyServiceRegistry::default();
        observe_with_manual(&mut registry, "h1", &services, &manual, &limited);
        assert_eq!(
            registry.records()["h1::postgres::5433"].grant,
            Grant::Granted,
            "人工批准不受策略配额限制"
        );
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
