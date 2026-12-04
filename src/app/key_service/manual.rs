//! 实例级手动授权（例外层）。
//!
//! 授权的最小单位是**实例**：策略（类型默认）只提供默认值，人工的单行/批量操作记在这里，
//! 按稳定 key 存。单独一个文件，管理面写、订阅端每轮重载 —— 与 `policies.json` 同一条纪律：
//! 两把锁不交叉，避免「页面改了一半、状态机算了一半」。
//!
//! 优先级：**手动 > 策略默认 > 未表态**。
//!
//! 生命周期：实例被慢减淘汰（从注册表删除）后，它的例外也不该永存 —— 订阅端每轮
//! [`ManualGrants::retain`] 一次，只留下注册表里还存在的 key。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::lifecycle::Grant;

/// 运行态文件（与 `policies.json` / `registry.json` 同目录）。
pub const GRANTS_FILE: &str = "grants.json";

/// 人工授权动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantAction {
    Grant,
    Deny,
    /// 恢复默认：删掉例外，回到策略/未表态。
    Inherit,
}

impl GrantAction {
    /// 线上的 `action` 字符串 → 动作。未知值返回 `None`（调用方 400）。
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "grant" => Some(Self::Grant),
            "deny" => Some(Self::Deny),
            "inherit" => Some(Self::Inherit),
            _ => None,
        }
    }
}

/// 实例级例外：`key → granted / denied`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualGrants {
    #[serde(default)]
    overrides: BTreeMap<String, Grant>,
}

impl ManualGrants {
    /// 从 `grants.json` 恢复；缺失或坏文件都按空处理（不阻断网关）。
    pub fn load(state_dir: &Path) -> Self {
        let path = grants_path(state_dir);
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        match serde_json::from_str::<Self>(&text) {
            Ok(mut value) => {
                // 手改文件里可能出现 `"none"`：那不是例外，删掉
                // （否则视图会把它算成「手动」，与状态机的默认分支不一致）。
                value.overrides.retain(|_, grant| *grant != Grant::None);
                value
            }
            Err(err) => {
                log::warn!("key-service grants unreadable, falling back to empty: {err}");
                Self::default()
            }
        }
    }

    /// 原子写：先写 `.tmp` 再 rename，避免状态机读到半截文件。
    pub fn save(&self, state_dir: &Path) -> io::Result<()> {
        let path = grants_path(state_dir);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_vec_pretty(self)
            .map_err(|err| io::Error::other(format!("serialize manual grants: {err}")))?;
        let temp = path.with_extension("json.tmp");
        fs::write(&temp, text)?;
        fs::rename(temp, path)
    }

    /// 这个实例有没有人工覆盖。
    pub fn get(&self, key: &str) -> Option<Grant> {
        self.overrides.get(key).copied()
    }

    pub fn len(&self) -> usize {
        self.overrides.len()
    }

    pub fn is_empty(&self) -> bool {
        self.overrides.is_empty()
    }

    /// 应用一批动作，返回实际改动的条数（已经是目标状态的不计）。
    pub fn apply(&mut self, keys: &[String], action: GrantAction) -> usize {
        let mut changed = 0;
        for key in keys {
            let key = key.trim();
            if key.is_empty() {
                continue;
            }
            let current = self.overrides.get(key).copied();
            let next = match action {
                GrantAction::Grant => Some(Grant::Granted),
                GrantAction::Deny => Some(Grant::Denied),
                GrantAction::Inherit => None,
            };
            if current == next {
                continue;
            }
            match next {
                Some(grant) => {
                    self.overrides.insert(key.to_string(), grant);
                }
                None => {
                    self.overrides.remove(key);
                }
            }
            changed += 1;
        }
        changed
    }

    /// 丢掉注册表里已经不存在的 key；返回清掉的条数。
    pub fn retain(&mut self, alive: &BTreeSet<String>) -> usize {
        let before = self.overrides.len();
        self.overrides.retain(|key, _| alive.contains(key));
        before - self.overrides.len()
    }
}

/// 运行态文件路径。
pub fn grants_path(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join(GRANTS_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wist-gw-grants-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn action_parsing_is_closed() {
        assert_eq!(GrantAction::parse("grant"), Some(GrantAction::Grant));
        assert_eq!(GrantAction::parse(" deny "), Some(GrantAction::Deny));
        assert_eq!(GrantAction::parse("inherit"), Some(GrantAction::Inherit));
        assert_eq!(GrantAction::parse("granted"), None);
        assert_eq!(GrantAction::parse(""), None);
    }

    #[test]
    fn apply_grant_deny_and_inherit() {
        let mut grants = ManualGrants::default();
        let keys = vec!["h::postgres::5432".to_string(), "  ".to_string()];

        assert_eq!(grants.apply(&keys, GrantAction::Grant), 1);
        assert_eq!(grants.get("h::postgres::5432"), Some(Grant::Granted));
        // 已经是目标状态：不算改动。
        assert_eq!(grants.apply(&keys, GrantAction::Grant), 0);

        assert_eq!(grants.apply(&keys, GrantAction::Deny), 1);
        assert_eq!(grants.get("h::postgres::5432"), Some(Grant::Denied));

        assert_eq!(grants.apply(&keys, GrantAction::Inherit), 1);
        assert_eq!(grants.get("h::postgres::5432"), None);
        assert!(grants.is_empty());
        // 空例外上再 inherit：没有可删的，不算改动。
        assert_eq!(grants.apply(&keys, GrantAction::Inherit), 0);
    }

    #[test]
    fn retain_drops_overrides_of_evicted_instances() {
        let mut grants = ManualGrants::default();
        grants.apply(
            &["a::postgres::1".to_string(), "b::redis::2".to_string()],
            GrantAction::Deny,
        );
        let alive: BTreeSet<String> = ["a::postgres::1".to_string()].into_iter().collect();
        assert_eq!(grants.retain(&alive), 1);
        assert_eq!(grants.get("a::postgres::1"), Some(Grant::Denied));
        assert_eq!(grants.get("b::redis::2"), None);
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = temp_dir("rt");
        let mut grants = ManualGrants::default();
        grants.apply(&["h::postgres::5432".to_string()], GrantAction::Grant);
        grants.save(&dir).unwrap();
        assert_eq!(ManualGrants::load(&dir), grants);
    }

    #[test]
    fn load_drops_hand_written_none_entries() {
        let dir = temp_dir("none");
        fs::write(
            grants_path(&dir),
            br#"{"overrides":{"a::postgres::1":"none","b::redis::2":"granted"}}"#,
        )
        .unwrap();
        let grants = ManualGrants::load(&dir);
        assert_eq!(grants.get("a::postgres::1"), None, "none 不是例外");
        assert_eq!(grants.get("b::redis::2"), Some(Grant::Granted));
    }

    #[test]
    fn corrupt_file_falls_back_to_empty() {
        let dir = temp_dir("bad");
        fs::write(grants_path(&dir), b"{not json").unwrap();
        assert!(ManualGrants::load(&dir).is_empty());
    }
}
