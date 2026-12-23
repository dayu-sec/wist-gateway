//! 网关「维护授权码」：客户签发给中心，作为访问 gateway-api 的临时 Bearer 凭据。
//!
//! 复用 `wist-auth::credential::CredentialStore`（与 `wist-cred` 的 token 模型同源）：
//! 只存 `sha256`、`audience` 必校、`expires_at` 强制、`revision` 单调。与 cred 的差别是
//! **签发/撤销都在网关本地**，不经 cred 服务、不需要入站推送。

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use wist_auth::credential::{
    CredentialEntry, CredentialError, CredentialStore, StoreParams, VerifiedCredential,
};

use crate::infra::config::AdminConfig;
use crate::infra::secret::new_secret_token;

pub const MAINTENANCE_ROLE: &str = "maintenance";
pub const DEFAULT_TTL_SECONDS: i64 = 3600;
/// 最长有效期（3 个月，按 90 天）。
pub const MAX_TTL_SECONDS: i64 = 90 * 24 * 3600;
pub const MIN_TTL_SECONDS: i64 = 60;

const TOKEN_PREFIX: &str = "wmg";
/// 网关本地受众：码只在签发它的网关有效（每个网关各有一份 store）。
const AUDIENCE: &str = "wist-gateway";
const STORE_FILE: &str = "maintenance-grants.json";
const USAGE_FILE: &str = "maintenance-grants-used.json";

/// 签发结果：`code` 明文只此一次，落盘只留 `sha256`。
#[derive(Debug, Clone, Serialize)]
pub struct IssuedMaintenanceGrant {
    pub id: String,
    pub code: String,
    pub subject: String,
    pub roles: Vec<String>,
    pub expires_at: i64,
}

/// 列表视图（不含明文与摘要）。
#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceGrantView {
    pub id: String,
    pub subject: String,
    pub roles: Vec<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

pub struct MaintenanceGrants {
    store: CredentialStore,
    /// 记录已首次使用过的 grant id（落盘与 grant 表同目录，幂等；用于审计“首次使用”日志）。
    usage_path: Option<PathBuf>,
    used: Mutex<HashSet<String>>,
}

impl std::fmt::Debug for MaintenanceGrants {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaintenanceGrants")
            .field("grants", &self.store.entries().len())
            .finish()
    }
}

impl MaintenanceGrants {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let mut params = StoreParams {
            known_roles: vec![MAINTENANCE_ROLE.to_string()],
            ..Default::default()
        };
        params
            .max_ttl_by_role
            .insert(MAINTENANCE_ROLE.to_string(), MAX_TTL_SECONDS);
        let store = CredentialStore::open(&path, params).map_err(|err| err.to_string())?;
        let usage_path = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(|parent| parent.join(USAGE_FILE));
        let used = usage_path
            .as_ref()
            .and_then(|usage| std::fs::read_to_string(usage).ok())
            .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok())
            .map(|ids| ids.into_iter().collect())
            .unwrap_or_default();
        Ok(Self {
            store,
            usage_path,
            used: Mutex::new(used),
        })
    }

    pub fn in_memory() -> Self {
        let mut params = StoreParams {
            known_roles: vec![MAINTENANCE_ROLE.to_string()],
            ..Default::default()
        };
        params
            .max_ttl_by_role
            .insert(MAINTENANCE_ROLE.to_string(), MAX_TTL_SECONDS);
        Self {
            store: CredentialStore::in_memory(params),
            usage_path: None,
            used: Mutex::new(HashSet::new()),
        }
    }

    /// 生产入口：落 `<state>/maintenance-grants.json`；打不开时降级为内存态（记日志）。
    pub fn for_config(config: &AdminConfig) -> Self {
        let path = config
            .sqlite_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(STORE_FILE);
        match Self::open(path) {
            Ok(grants) => grants,
            Err(err) => {
                log::error!("event=MaintenanceGrantStoreFallback error={err}");
                Self::in_memory()
            }
        }
    }

    pub fn issue(
        &self,
        subject: &str,
        ttl_seconds: Option<i64>,
    ) -> Result<IssuedMaintenanceGrant, String> {
        let subject = subject.trim();
        if subject.is_empty() {
            return Err("subject must not be empty".to_string());
        }
        let ttl = ttl_seconds
            .unwrap_or(DEFAULT_TTL_SECONDS)
            .clamp(MIN_TTL_SECONDS, MAX_TTL_SECONDS);
        let now = now_secs();
        let code = new_secret_token(TOKEN_PREFIX)?;
        let digest = wist_auth::sha256_hex(&code);
        let id = format!("mg_{}", &digest[..16]);
        let entry = CredentialEntry {
            credential_id: id.clone(),
            digest,
            subject: subject.to_string(),
            roles: vec![MAINTENANCE_ROLE.to_string()],
            resources: BTreeMap::new(),
            audience: AUDIENCE.to_string(),
            issued_at: now,
            expires_at: now + ttl,
            revision: 1,
            revoked_at: None,
            signature_algorithm: None,
            signature: None,
        };
        let effective = self.store.register(entry).map_err(|err| err.to_string())?;
        Ok(IssuedMaintenanceGrant {
            id,
            code,
            subject: subject.to_string(),
            roles: effective.roles,
            expires_at: effective.expires_at,
        })
    }

    pub fn list(&self) -> Vec<MaintenanceGrantView> {
        let mut items: Vec<_> = self
            .store
            .entries()
            .into_iter()
            .map(|entry| MaintenanceGrantView {
                id: entry.credential_id,
                subject: entry.subject,
                roles: entry.roles,
                issued_at: entry.issued_at,
                expires_at: entry.expires_at,
                revoked_at: entry.revoked_at,
            })
            .collect();
        items.sort_by_key(|item| std::cmp::Reverse(item.expires_at));
        items
    }

    /// 撤销；幂等。返回 `false` 表示没有这条授权。
    pub fn revoke(&self, grant_id: &str) -> Result<bool, String> {
        let Some(entry) = self
            .store
            .entries()
            .into_iter()
            .find(|entry| entry.credential_id == grant_id)
        else {
            return Ok(false);
        };
        if entry.revoked_at.is_some() {
            return Ok(true);
        }
        self.store
            .revoke(grant_id, entry.revision + 1, now_secs(), None)
            .map_err(|err| err.to_string())?;
        Ok(true)
    }

    pub fn verify(&self, token: &str) -> Result<VerifiedCredential, CredentialError> {
        self.store.verify(token, AUDIENCE)
    }

    /// 标记首次使用：第一次返回 `true`（用于打审计日志），后续返回 `false`。
    pub fn mark_used(&self, grant_id: &str) -> bool {
        let mut used = self.used.lock().unwrap_or_else(|err| err.into_inner());
        if !used.insert(grant_id.to_string()) {
            return false;
        }
        if let Some(path) = &self.usage_path {
            let mut ids: Vec<String> = used.iter().cloned().collect();
            ids.sort();
            if let Err(err) = persist_usage(path, &ids) {
                log::warn!(
                    "event=MaintenanceGrantUsagePersistFailed path={} error={err}",
                    path.display()
                );
            }
        }
        true
    }
}

fn persist_usage(path: &Path, ids: &[String]) -> Result<(), String> {
    let text = serde_json::to_string_pretty(ids).map_err(|err| err.to_string())?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(|err| err.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640));
    }
    std::fs::rename(&tmp, path).map_err(|err| err.to_string())
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wist_auth::credential::CredentialError;

    #[test]
    fn issue_verify_and_revoke() {
        let grants = MaintenanceGrants::in_memory();
        let issued = grants.issue("alice", Some(600)).expect("issue");
        assert!(issued.code.starts_with("wmg_"));
        assert_eq!(issued.expires_at - now_secs(), 600);

        let verified = grants.verify(&issued.code).expect("verify");
        assert_eq!(verified.subject, "alice");
        assert_eq!(verified.roles, vec![MAINTENANCE_ROLE.to_string()]);

        assert!(grants.revoke(&issued.id).expect("revoke"));
        assert!(matches!(
            grants.verify(&issued.code),
            Err(CredentialError::Revoked)
        ));
        // 幂等：再撤一次仍是成功。
        assert!(grants.revoke(&issued.id).expect("revoke again"));
    }

    #[test]
    fn mark_used_reports_only_first_use() {
        let grants = MaintenanceGrants::in_memory();
        let issued = grants.issue("carol", Some(600)).expect("issue");
        assert!(grants.mark_used(&issued.id));
        assert!(!grants.mark_used(&issued.id));
    }

    #[test]
    fn ttl_is_clamped_and_unknown_code_fails() {
        let grants = MaintenanceGrants::in_memory();
        let issued = grants.issue("bob", Some(999 * 24 * 3600)).expect("issue");
        let ttl = issued.expires_at - now_secs();
        assert!(ttl <= MAX_TTL_SECONDS && ttl > MAX_TTL_SECONDS - 5);
        assert!(grants.verify("wmg_not_a_real_code").is_err());
        assert!(!grants.revoke("mg_missing").expect("revoke missing"));
    }

    #[test]
    fn expired_grant_is_rejected() {
        let grants = MaintenanceGrants::in_memory();
        let now = now_secs();
        grants
            .store
            .register(CredentialEntry {
                credential_id: "mg_expired".to_string(),
                digest: wist_auth::sha256_hex("wmg_expired_code"),
                subject: "alice".to_string(),
                roles: vec![MAINTENANCE_ROLE.to_string()],
                resources: BTreeMap::new(),
                audience: AUDIENCE.to_string(),
                issued_at: now - 7200,
                expires_at: now - 3600,
                revision: 1,
                revoked_at: None,
                signature_algorithm: None,
                signature: None,
            })
            .expect("register expired");
        assert!(matches!(
            grants.verify("wmg_expired_code"),
            Err(CredentialError::Expired)
        ));
    }

    #[test]
    fn wrong_audience_and_empty_subject_are_rejected() {
        let grants = MaintenanceGrants::in_memory();
        assert!(grants.issue("   ", Some(600)).is_err());
        let now = now_secs();
        grants
            .store
            .register(CredentialEntry {
                credential_id: "mg_other_audience".to_string(),
                digest: wist_auth::sha256_hex("wmg_other_audience_code"),
                subject: "alice".to_string(),
                roles: vec![MAINTENANCE_ROLE.to_string()],
                resources: BTreeMap::new(),
                audience: "some-other-service".to_string(),
                issued_at: now,
                expires_at: now + 600,
                revision: 1,
                revoked_at: None,
                signature_algorithm: None,
                signature: None,
            })
            .expect("register other audience");
        assert!(grants.verify("wmg_other_audience_code").is_err());
    }

    #[test]
    fn list_returns_newest_first_and_records_revocation() {
        let grants = MaintenanceGrants::in_memory();
        let short = grants.issue("short", Some(60)).expect("short");
        let long = grants.issue("long", Some(600)).expect("long");
        let items = grants.list();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, long.id, "列表应按 expires_at 新→旧排序");
        assert!(items[1].revoked_at.is_none());
        assert!(grants.revoke(&short.id).expect("revoke"));
        let revoked = grants
            .list()
            .into_iter()
            .find(|item| item.id == short.id)
            .expect("revoked view");
        assert!(revoked.revoked_at.is_some());
    }

    #[test]
    fn open_persists_grants_and_usage_across_reopen() {
        let dir = std::env::temp_dir().join(format!("wist-gateway-maintenance-{}", now_secs()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join(STORE_FILE);
        let issued = {
            let grants = MaintenanceGrants::open(&path).expect("open");
            let issued = grants.issue("persisted", Some(600)).expect("issue");
            assert!(grants.mark_used(&issued.id), "首次使用应返回 true");
            assert!(!grants.mark_used(&issued.id), "重复使用应返回 false");
            assert!(grants.revoke(&issued.id).expect("revoke"));
            issued
        };

        // 重开后：授权（已撤销）仍在，且已使用 id 已落盘（mark_used 不再报首次）。
        let reopened = MaintenanceGrants::open(&path).expect("reopen");
        assert!(matches!(
            reopened.verify(&issued.code),
            Err(CredentialError::Revoked)
        ));
        assert!(!reopened.mark_used(&issued.id));
    }

    #[test]
    fn ttl_below_minimum_is_clamped_up() {
        let grants = MaintenanceGrants::in_memory();
        let issued = grants.issue("short", Some(1)).expect("issue");
        let ttl = issued.expires_at - now_secs();
        assert!(ttl >= MIN_TTL_SECONDS - 5, "ttl 应被抬到下限：{ttl}");
    }
}
