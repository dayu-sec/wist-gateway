//! 关键服务的采集策略（预授权）。
//!
//! 策略由人工批准**一次**，实例命中即自动 `granted`；未命中默认 `pending`。
//! 判定规则只有一份，网关的页面与授权执行都读这里。
//!
//! ## 为什么 deny 优先
//!
//! 一条 grant 与一条 deny 同时命中时，deny 必须赢：否则「显式拒绝」可以被后来加的
//! 宽策略悄悄覆盖，撤销就失效了。这是安全边界，不是排序偏好。
//!
//! ## 过期即回到 pending
//!
//! `expires_at` 过了就不再命中 —— 不是转成 deny。策略到期应当退化成「没表态」，
//! 让实例回到候选等待重新批准；转成 deny 会让到期变成一次静默的永久拒绝。

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use wist_contracts::key_service::service_type;

/// 策略动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Grant,
    Deny,
    Pending,
}

/// 策略作用域。空维度 = 不限；**全空** = 全局策略（内置默认集就是这样）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyScope {
    #[serde(default)]
    pub tenant_ids: Vec<String>,
    #[serde(default)]
    pub environment_ids: Vec<String>,
    #[serde(default)]
    pub host_ids: Vec<String>,
}

impl PolicyScope {
    pub fn is_global(&self) -> bool {
        self.tenant_ids.is_empty() && self.environment_ids.is_empty() && self.host_ids.is_empty()
    }

    fn matches(&self, host_id: &str, tenant_id: &str, environment_id: &str) -> bool {
        matches_dimension(&self.host_ids, host_id)
            && matches_dimension(&self.tenant_ids, tenant_id)
            && matches_dimension(&self.environment_ids, environment_id)
    }
}

fn matches_dimension(allowed: &[String], value: &str) -> bool {
    allowed.is_empty() || allowed.iter().any(|item| item == value)
}

/// 一条预授权策略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCollectionPolicy {
    pub policy_id: String,
    #[serde(default)]
    pub scope: PolicyScope,
    /// 命中的归一化服务类型；`*` = 任意。
    pub service_types: Vec<String>,
    pub action: PolicyAction,
    /// RFC3339 UTC；过了就不再命中（**不**转 deny）。
    #[serde(default)]
    pub expires_at: Option<String>,
    /// 这条策略最多给多少个实例授权，超限转人工（`pending`）。
    #[serde(default)]
    pub max_instances: Option<u32>,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub created_at: String,
}

impl KeyCollectionPolicy {
    /// 到期判定：**按时刻比**，不按字符串比。
    ///
    /// 字符串比较只在两边都是 UTC `Z` 且格式完全一致时オ成立；策略允许带时区偏移
    /// （`+08:00`），那样「10:00+08:00」会比「02:30Z」字面上更大、实际上更早。
    /// 解不开的串（手改文件写错）回退到字符串比较，至少保持旧行为。
    fn is_expired(&self, now: &str) -> bool {
        let Some(expires_at) = self.expires_at.as_deref() else {
            return false;
        };
        match (
            chrono::DateTime::parse_from_rfc3339(expires_at),
            chrono::DateTime::parse_from_rfc3339(now),
        ) {
            (Ok(expires_at), Ok(now)) => expires_at <= now,
            _ => expires_at <= now,
        }
    }

    fn matches_type(&self, service_type: &str) -> bool {
        self.service_types
            .iter()
            .any(|item| item == "*" || item == service_type)
    }
}

/// 命中的策略与动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyMatch<'a> {
    pub policy: &'a KeyCollectionPolicy,
    pub action: PolicyAction,
}

/// 部署级的判定上下文（一个网关部署只有一套租户 / 环境）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyContext {
    pub tenant_id: String,
    pub environment_id: String,
}

/// 一组策略。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySet {
    #[serde(default)]
    pub policies: Vec<KeyCollectionPolicy>,
}

/// 策略文件（运行态）。缺文件 = 没有策略（全部 pending），不报错。
pub const POLICIES_FILE: &str = "policies.json";

impl PolicySet {
    pub fn new(policies: Vec<KeyCollectionPolicy>) -> Self {
        Self { policies }
    }

    /// 读 `policies.json`；文件不存在 → 空集（fail-closed，不自动授权）。
    pub fn load_or_empty(path: &Path) -> io::Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|err| io::Error::other(format!("parse {}: {err}", path.display()))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err),
        }
    }

    /// 运行态文件不存在时，先看人工维护的种子文件；再不行按配置决定要不要装内置默认集。
    ///
    /// 优先级：`policies.json` > 种子文件 > 内置默认集（`seed_builtin`）。
    pub fn load_or_seed(
        state_dir: &Path,
        seed_file: Option<&Path>,
        seed_builtin: bool,
    ) -> io::Result<Self> {
        let runtime = state_dir.join(POLICIES_FILE);
        // 运行态文件**存在**就听它的，哪怕是空集：空文件是运维的「全部回候选」开关，
        // 不能再往下退到种子/内置集，否则这个开关就关不掉预授权。
        if runtime.exists() {
            return Self::load_or_empty(&runtime);
        }
        if let Some(seed_file) = seed_file {
            let seeded = Self::load_or_empty(seed_file)?;
            if !seeded.policies.is_empty() {
                return Ok(seeded);
            }
        }
        if seed_builtin {
            return Ok(Self::builtin_defaults());
        }
        Ok(Self::default())
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_vec_pretty(self)
            .map_err(|err| io::Error::other(format!("serialize policies: {err}")))?;
        let temp = path.with_extension("json.tmp");
        fs::write(&temp, text)?;
        fs::rename(temp, path)
    }

    /// 判定一个实例。deny 优先；其次 grant；最后 pending。
    ///
    /// 没有任何策略命中返回 `None` —— 调用方按「未表态」（`Grant::None`）处理。
    pub fn evaluate(
        &self,
        service_type: &str,
        host_id: &str,
        tenant_id: &str,
        environment_id: &str,
        now: &str,
    ) -> Option<PolicyMatch<'_>> {
        let mut grant: Option<PolicyMatch<'_>> = None;
        let mut pending: Option<PolicyMatch<'_>> = None;
        for policy in &self.policies {
            if policy.is_expired(now)
                || !policy.matches_type(service_type)
                || !policy.scope.matches(host_id, tenant_id, environment_id)
            {
                continue;
            }
            match policy.action {
                PolicyAction::Deny => {
                    return Some(PolicyMatch {
                        policy,
                        action: PolicyAction::Deny,
                    });
                }
                PolicyAction::Grant => {
                    grant.get_or_insert(PolicyMatch {
                        policy,
                        action: PolicyAction::Grant,
                    });
                }
                PolicyAction::Pending => {
                    pending.get_or_insert(PolicyMatch {
                        policy,
                        action: PolicyAction::Pending,
                    });
                }
            }
        }
        grant.or(pending)
    }

    pub fn find(&self, policy_id: &str) -> Option<&KeyCollectionPolicy> {
        self.policies
            .iter()
            .find(|policy| policy.policy_id == policy_id)
    }

    /// 内置默认集（设计稿 §6.3 已确认的那一版）。
    ///
    /// 覆盖中间件与 Web/代理；未知服务不在表里 → 自然落回 `pending`，不需要一条兜底策略。
    pub fn builtin_defaults() -> Self {
        let policies = vec![
            builtin_policy(
                "builtin-databases",
                &[
                    service_type::POSTGRES,
                    service_type::MYSQL,
                    service_type::MONGODB,
                    service_type::REDIS,
                ],
            ),
            builtin_policy(
                "builtin-middleware",
                &[
                    service_type::KAFKA,
                    service_type::RABBITMQ,
                    service_type::NATS,
                    service_type::PULSAR,
                    service_type::ROCKETMQ,
                ],
            ),
            builtin_policy(
                "builtin-olap",
                &[service_type::CLICKHOUSE, service_type::DORIS],
            ),
            builtin_policy(
                "builtin-web",
                &[
                    service_type::NGINX,
                    service_type::HTTPD,
                    service_type::CADDY,
                    service_type::HAPROXY,
                    service_type::TRAEFIK,
                    service_type::ENVOY,
                    service_type::VARNISH,
                ],
            ),
        ];
        Self { policies }
    }

    /// 默认集覆盖的服务类型（审计 / 页面用）。
    pub fn covered_service_types(&self) -> BTreeSet<&str> {
        self.policies
            .iter()
            .flat_map(|policy| policy.service_types.iter().map(String::as_str))
            .filter(|service_type| *service_type != "*")
            .collect()
    }
}

fn builtin_policy(policy_id: &str, service_types: &[&str]) -> KeyCollectionPolicy {
    KeyCollectionPolicy {
        policy_id: policy_id.to_string(),
        scope: PolicyScope::default(),
        service_types: service_types.iter().map(|item| item.to_string()).collect(),
        action: PolicyAction::Grant,
        expires_at: None,
        max_instances: None,
        created_by: "builtin-default".to_string(),
        created_at: String::new(),
    }
}

/// 运行态策略文件路径。
pub fn policies_path(state_dir: &Path) -> PathBuf {
    state_dir.join(POLICIES_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(id: &str, action: PolicyAction, types: &[&str]) -> KeyCollectionPolicy {
        KeyCollectionPolicy {
            policy_id: id.to_string(),
            scope: PolicyScope::default(),
            service_types: types.iter().map(|item| item.to_string()).collect(),
            action,
            expires_at: None,
            max_instances: None,
            created_by: "test".to_string(),
            created_at: String::new(),
        }
    }

    const NOW: &str = "2026-12-04T10:00:00Z";

    #[test]
    fn empty_set_matches_nothing() {
        let set = PolicySet::default();
        assert!(
            set.evaluate("postgres", "h1", "t1", "e1", NOW).is_none(),
            "没有策略 = 未表态，不能自动授权"
        );
    }

    #[test]
    fn builtin_defaults_cover_the_agreed_catalog() {
        let set = PolicySet::builtin_defaults();
        for service_type in [
            service_type::POSTGRES,
            service_type::KAFKA,
            service_type::NGINX,
            service_type::ENVOY,
            service_type::REDIS,
        ] {
            let hit = set
                .evaluate(service_type, "h1", "t1", "e1", NOW)
                .unwrap_or_else(|| panic!("{service_type} should be granted by default"));
            assert_eq!(hit.action, PolicyAction::Grant);
        }
        // 未知类型不在默认集里 → 候选。
        assert!(
            set.evaluate("some-business-app", "h1", "t1", "e1", NOW)
                .is_none()
        );
    }

    #[test]
    fn deny_wins_over_grant() {
        let set = PolicySet::new(vec![
            policy("allow-all", PolicyAction::Grant, &["*"]),
            policy("deny-pg", PolicyAction::Deny, &[service_type::POSTGRES]),
        ]);
        assert_eq!(
            set.evaluate(service_type::POSTGRES, "h1", "t1", "e1", NOW)
                .unwrap()
                .action,
            PolicyAction::Deny
        );
    }

    #[test]
    fn grant_wins_over_pending_regardless_of_order() {
        let set = PolicySet::new(vec![
            policy("pending-all", PolicyAction::Pending, &["*"]),
            policy("grant-kafka", PolicyAction::Grant, &[service_type::KAFKA]),
        ]);
        assert_eq!(
            set.evaluate(service_type::KAFKA, "h1", "t1", "e1", NOW)
                .unwrap()
                .action,
            PolicyAction::Grant
        );
        assert_eq!(
            set.evaluate(service_type::NGINX, "h1", "t1", "e1", NOW)
                .unwrap()
                .action,
            PolicyAction::Pending
        );
    }

    #[test]
    fn expired_policy_falls_back_to_pending_not_deny() {
        let mut expired = policy("grant-pg", PolicyAction::Grant, &[service_type::POSTGRES]);
        expired.expires_at = Some("2026-12-04T09:59:59Z".to_string());
        let set = PolicySet::new(vec![
            expired,
            policy("pending-all", PolicyAction::Pending, &["*"]),
        ]);
        let hit = set
            .evaluate(service_type::POSTGRES, "h1", "t1", "e1", NOW)
            .unwrap();
        assert_eq!(hit.action, PolicyAction::Pending);
        assert_eq!(hit.policy.policy_id, "pending-all");
    }

    #[test]
    fn scope_limits_tenant_and_host() {
        let mut scoped = policy("grant-pg", PolicyAction::Grant, &[service_type::POSTGRES]);
        scoped.scope.tenant_ids = vec!["tenant-a".to_string()];
        scoped.scope.host_ids = vec!["host-1".to_string()];
        let set = PolicySet::new(vec![scoped]);

        assert!(
            set.evaluate(service_type::POSTGRES, "host-1", "tenant-a", "e1", NOW)
                .is_some()
        );
        assert!(
            set.evaluate(service_type::POSTGRES, "host-2", "tenant-a", "e1", NOW)
                .is_none()
        );
        assert!(
            set.evaluate(service_type::POSTGRES, "host-1", "tenant-b", "e1", NOW)
                .is_none()
        );
    }

    #[test]
    fn wildcard_type_matches_anything() {
        let set = PolicySet::new(vec![policy("deny-all", PolicyAction::Deny, &["*"])]);
        assert_eq!(
            set.evaluate("whatever", "h1", "t1", "e1", NOW)
                .unwrap()
                .action,
            PolicyAction::Deny
        );
    }

    #[test]
    fn expiry_compares_instants_not_strings() {
        // 10:00+08:00 = 02:00Z。字符串比较会把它当成「比 02:30Z 晚」，
        // 实际它已经过期。
        let mut expiring = policy("grant-pg", PolicyAction::Grant, &[service_type::POSTGRES]);
        expiring.expires_at = Some("2026-12-04T10:00:00+08:00".to_string());
        let set = PolicySet::new(vec![
            expiring,
            policy("pending-all", PolicyAction::Pending, &["*"]),
        ]);

        assert_eq!(
            set.evaluate(
                service_type::POSTGRES,
                "h1",
                "t1",
                "e1",
                "2026-12-04T01:30:00Z"
            )
            .unwrap()
            .action,
            PolicyAction::Grant,
            "02:00Z 之前仍应命中"
        );
        assert_eq!(
            set.evaluate(
                service_type::POSTGRES,
                "h1",
                "t1",
                "e1",
                "2026-12-04T02:30:00Z"
            )
            .unwrap()
            .action,
            PolicyAction::Pending,
            "02:00Z 之后必须过期（不能因为字符串更大而继续授权）"
        );
    }

    #[test]
    fn load_or_seed_prefers_runtime_then_seed_then_builtin() {
        let dir = std::env::temp_dir().join(format!(
            "wist-gw-policy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1) 什么都没有 + 不开内置 → 空集。
        let set = PolicySet::load_or_seed(&dir, None, false).unwrap();
        assert!(set.policies.is_empty());

        // 2) 开内置 → 默认集。
        let set = PolicySet::load_or_seed(&dir, None, true).unwrap();
        assert_eq!(set.policies.len(), 4);

        // 3) 种子文件优先于内置。
        let seed = dir.join("seed.json");
        PolicySet::new(vec![policy(
            "seed-only",
            PolicyAction::Grant,
            &[service_type::NATS],
        )])
        .save(&seed)
        .unwrap();
        let set = PolicySet::load_or_seed(&dir, Some(&seed), true).unwrap();
        assert_eq!(set.policies.len(), 1);
        assert_eq!(set.policies[0].policy_id, "seed-only");

        // 4) 运行态优先于种子。
        PolicySet::new(vec![policy("runtime-only", PolicyAction::Deny, &["*"])])
            .save(&policies_path(&dir))
            .unwrap();
        let set = PolicySet::load_or_seed(&dir, Some(&seed), true).unwrap();
        assert_eq!(set.policies[0].policy_id, "runtime-only");

        // 5) 运行态文件存在但为空 = 显式关掉全部预授权，不再退到种子/内置。
        PolicySet::default().save(&policies_path(&dir)).unwrap();
        let set = PolicySet::load_or_seed(&dir, Some(&seed), true).unwrap();
        assert!(set.policies.is_empty(), "空策略文件必须能关掉内置默认集");
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "wist-gw-policy-rt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = policies_path(&dir);
        let set = PolicySet::builtin_defaults();
        set.save(&path).unwrap();
        assert_eq!(PolicySet::load_or_empty(&path).unwrap(), set);
    }
}
