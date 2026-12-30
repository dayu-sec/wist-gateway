//! 采集敏感度策略表（知识库 `sensitivity-policy.toml`，D9）。
//!
//! 为什么是数据而不是代码：保留期/读取角色/脱敏组/允许落点是**策略**，
//! 随知识库包按 `catalog_version` 生效；两维取值与 3×3 映射形状固定在
//! `wist-contracts::sensitivity`，本模块只装载并校验表值与契约一致。
//!
//! 校验不过 = 整份拒载：半份坏策略会让一部分数据按错档保留/脱敏，
//! 排查成本远高于拒绝装载。旧包没有这份文件时走可选路径（`None`），不影响装载。

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use wist_contracts::sensitivity::{
    derive_policy_tier, exploitability, impact_scope, legacy_6_to_two_dims,
    normalize_exploitability, normalize_impact_scope, policy_tier,
};
use wist_contracts::work::UnitSensitivity;
use wist_contracts::work::capability;
use wist_contracts::work::content_kind;

/// 允许的脱敏规则组（与契约闭集同源；规则正文由数据面执行，agentd 只硬编码密钥禁采）。
pub const REDACTION_GROUPS: [&str; 4] = wist_contracts::sensitivity::REDACTION_GROUPS;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    schema_version: i64,
    #[serde(default)]
    catalog_version: Option<i64>,
    severity: SeverityTable,
    params: BTreeMap<String, TierParams>,
    #[serde(default)]
    legacy_6: BTreeMap<String, LegacyRow>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeverityTable {
    shared: SeverityRow,
    organization: SeverityRow,
    individual: SeverityRow,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeverityRow {
    unusable: String,
    high_cost: String,
    low_cost: String,
}

impl SeverityRow {
    fn get(&self, exploitability: &str) -> Option<&str> {
        Some(match exploitability {
            exploitability::UNUSABLE => self.unusable.as_str(),
            exploitability::HIGH_COST => self.high_cost.as_str(),
            exploitability::LOW_COST => self.low_cost.as_str(),
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierParams {
    pub retention_days_logs: i64,
    pub retention_days_metrics: i64,
    pub retention_days_flow_records: i64,
    pub read_roles: Vec<String>,
    pub redaction_groups: Vec<String>,
    pub allowed_sinks: Vec<String>,
}

impl TierParams {
    pub fn retention_days(&self, content_kind: &str) -> Option<i64> {
        Some(match content_kind {
            content_kind::LOGS => self.retention_days_logs,
            content_kind::METRICS => self.retention_days_metrics,
            content_kind::FLOW_RECORDS => self.retention_days_flow_records,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRow {
    impact_scope: String,
    exploitability: String,
}

/// 已装载并校验的策略表。
#[derive(Debug, Clone)]
pub struct SensitivityPolicyTable {
    pub catalog_version: Option<i64>,
    severity: SeverityTable,
    params: BTreeMap<String, TierParams>,
    legacy_6: BTreeMap<String, (String, String)>,
}

impl SensitivityPolicyTable {
    /// 两维 → 策略档（按表；装载期已校验等于契约 3×3）。
    pub fn tier_for(&self, impact: &str, exploitability: &str) -> &'static str {
        let row = match impact {
            impact_scope::SHARED => Some(&self.severity.shared),
            impact_scope::ORGANIZATION => Some(&self.severity.organization),
            impact_scope::INDIVIDUAL => Some(&self.severity.individual),
            _ => None,
        };
        if let Some(row) = row
            && let Some(tier) = row.get(exploitability)
            && let Some(static_tier) = static_tier(tier)
        {
            return static_tier;
        }
        derive_policy_tier(impact, exploitability)
    }

    /// 按 (内容形态, 两维) 取策略参数；策略档由两维派生。
    pub fn resolve(
        &self,
        content_kind: &str,
        impact: &str,
        exploitability: &str,
    ) -> Option<(&'static str, &TierParams)> {
        if !content_kind::ALL.contains(&content_kind) {
            return None;
        }
        let tier = self.tier_for(impact, exploitability);
        let params = self.params.get(tier)?;
        Some((tier, params))
    }

    /// 租户覆盖只允许收紧：给定基线档与租户请求档，返回更严者。
    pub fn tighten(&self, base: &str, requested: &str) -> &'static str {
        policy_tier::tighter(base, requested)
    }

    pub fn params(&self, tier: &str) -> Option<&TierParams> {
        self.params.get(tier)
    }

    /// 旧 6 档 → 两维（单向、仅展示/检索）。
    pub fn legacy_mapping(&self, legacy: &str) -> Option<(&str, &str)> {
        self.legacy_6
            .get(legacy)
            .map(|(impact, exploitability)| (impact.as_str(), exploitability.as_str()))
            .or_else(|| legacy_6_to_two_dims(legacy))
    }
}

/// 物化 `WorkSpec v3` 时按「面两维 + 策略表 + 租户只收紧」算出每单元有效敏感度（D9/P6）。
///
/// 缺知识库/策略表/面元数据时按保守默认 `(organization, high_cost)`（`restricted`）解释：
/// 宁可让数据按更严档流转，也不因配置缺件放宽策略。
#[derive(Debug, Clone, Copy, Default)]
pub struct SensitivityResolver<'a> {
    pub content: Option<&'a crate::app::content::ContentSet>,
    pub policy: Option<&'a SensitivityPolicyTable>,
    /// `content_kind -> min_tier`（租户运行时覆盖，只收紧）。
    pub tenant_floor: Option<&'a BTreeMap<String, String>>,
}

impl<'a> SensitivityResolver<'a> {
    pub fn resolve_unit(&self, unit: &crate::app::content::Unit) -> UnitSensitivity {
        let meta = self
            .content
            .and_then(|content| content.family(&unit.family));
        self.resolve(meta, &unit.capability)
    }

    pub fn resolve_family(&self, family: &str, capability: &str) -> UnitSensitivity {
        let meta = self.content.and_then(|content| content.family(family));
        self.resolve(meta, capability)
    }

    fn resolve(
        &self,
        meta: Option<&crate::app::content::FamilyMeta>,
        capability: &str,
    ) -> UnitSensitivity {
        let impact = match meta {
            Some(meta) => normalize_impact_scope(&meta.impact_scope),
            None => wist_contracts::sensitivity::CONSERVATIVE_IMPACT_SCOPE,
        };
        let exploitability = match meta {
            Some(meta) => normalize_exploitability(&meta.exploitability),
            None => wist_contracts::sensitivity::CONSERVATIVE_EXPLOITABILITY,
        };
        let kind = meta
            .map(|meta| meta.content_kind.trim())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| match capability {
                capability::COLLECT_METRICS => content_kind::METRICS,
                capability::COLLECT_FLOWS => content_kind::FLOW_RECORDS,
                _ => content_kind::LOGS,
            });
        let base = derive_policy_tier(impact, exploitability);
        let tier = self
            .tenant_floor
            .and_then(|floors| floors.get(kind))
            .map(|floor| policy_tier::tighter(base, floor))
            .unwrap_or(base);
        let redaction_groups = self
            .policy
            .and_then(|policy| policy.params(tier))
            .map(|params| params.redaction_groups.clone())
            .unwrap_or_default();
        UnitSensitivity {
            impact_scope: impact.to_string(),
            exploitability: exploitability.to_string(),
            policy_tier: tier.to_string(),
            redaction_groups,
        }
    }
}

fn static_tier(tier: &str) -> Option<&'static str> {
    match tier {
        policy_tier::OPEN => Some(policy_tier::OPEN),
        policy_tier::INTERNAL => Some(policy_tier::INTERNAL),
        policy_tier::RESTRICTED => Some(policy_tier::RESTRICTED),
        policy_tier::STRICT => Some(policy_tier::STRICT),
        _ => None,
    }
}

/// 装载 + 校验。`None` = 文件不在（旧包 / 未配置），不是错误。
pub fn load_optional(path: &Path) -> Result<Option<SensitivityPolicyTable>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("读 {} 失败：{err}", path.display())),
    };
    let file: PolicyFile =
        toml::from_str(&text).map_err(|err| format!("解析 {} 失败：{err}", path.display()))?;
    validate(&file).map(Some)
}

fn validate(file: &PolicyFile) -> Result<SensitivityPolicyTable, String> {
    if file.schema_version != 0 && file.schema_version != 1 {
        return Err(format!(
            "不支持的 schema_version {}（只认 1）",
            file.schema_version
        ));
    }
    // 3×3 每格都必须是合法策略档、等于契约映射，且沿两轴单调不降。
    let rows = [
        (impact_scope::SHARED, &file.severity.shared),
        (impact_scope::ORGANIZATION, &file.severity.organization),
        (impact_scope::INDIVIDUAL, &file.severity.individual),
    ];
    let mut previous: Vec<u8> = Vec::new();
    for (impact, row) in rows {
        let mut current = Vec::new();
        for exploit in exploitability::ALL {
            let tier = row
                .get(exploit)
                .ok_or_else(|| format!("[severity.{impact}] 缺 {exploit}"))?;
            if !policy_tier::is_valid(tier) {
                return Err(format!(
                    "severity {impact}/{exploit} = {tier:?} 不在策略档闭集"
                ));
            }
            let expected = derive_policy_tier(impact, exploit);
            if tier != expected {
                return Err(format!(
                    "severity {impact}/{exploit} = {tier:?} 与契约 3×3 映射 {expected:?} 不一致"
                ));
            }
            current.push(policy_tier::rank(tier));
        }
        for pair in current.windows(2) {
            if pair[0] > pair[1] {
                return Err(format!(
                    "severity.{impact} 不单调：exploitability 递增时不得变宽"
                ));
            }
        }
        if !previous.is_empty() && previous.iter().zip(current.iter()).any(|(a, b)| a > b) {
            return Err("severity 不单调：impact_scope 递增时不得变宽".to_string());
        }
        previous = current;
    }

    for &tier in policy_tier::ALL {
        let params = file
            .params
            .get(tier)
            .ok_or_else(|| format!("[params.{tier}] 缺失"))?;
        for (name, days) in [
            ("retention_days_logs", params.retention_days_logs),
            ("retention_days_metrics", params.retention_days_metrics),
            (
                "retention_days_flow_records",
                params.retention_days_flow_records,
            ),
        ] {
            if days <= 0 {
                return Err(format!("params.{tier}.{name} 必须 > 0"));
            }
        }
        if params.read_roles.is_empty() {
            return Err(format!("params.{tier}.read_roles 不能为空"));
        }
        if params.redaction_groups.is_empty() {
            return Err(format!("params.{tier}.redaction_groups 不能为空"));
        }
        for group in &params.redaction_groups {
            if !REDACTION_GROUPS.contains(&group.as_str()) {
                return Err(format!(
                    "params.{tier}.redaction_groups 含未知规则组 {group:?}（允许：{REDACTION_GROUPS:?}）"
                ));
            }
        }
        if params.allowed_sinks.is_empty() {
            return Err(format!("params.{tier}.allowed_sinks 不能为空"));
        }
    }
    for tier in file.params.keys() {
        if !policy_tier::is_valid(tier) {
            return Err(format!("params.{tier} 不是已知策略档"));
        }
    }
    // 保留期随策略档收紧不得变长。
    for pair in policy_tier::ALL.windows(2) {
        let looser = &file.params[pair[0]];
        let stricter = &file.params[pair[1]];
        if stricter.retention_days_logs > looser.retention_days_logs
            || stricter.retention_days_metrics > looser.retention_days_metrics
            || stricter.retention_days_flow_records > looser.retention_days_flow_records
        {
            return Err(format!(
                "params.{} 保留期比 {} 更长：更严档不得放宽保留",
                pair[1], pair[0]
            ));
        }
    }

    for legacy in [
        "metrics",
        "paths",
        "commandlines",
        "identities",
        "secret_metadata",
        "security_posture",
    ] {
        let row = file
            .legacy_6
            .get(legacy)
            .ok_or_else(|| format!("legacy_6.{legacy} 缺失"))?;
        if !impact_scope::is_valid(&row.impact_scope)
            || !exploitability::is_valid(&row.exploitability)
        {
            return Err(format!("legacy_6.{legacy} 两维取值不在闭集"));
        }
        let expected = legacy_6_to_two_dims(legacy)
            .ok_or_else(|| format!("legacy_6.{legacy} 不在契约旧 6 档闭集"))?;
        if (row.impact_scope.as_str(), row.exploitability.as_str()) != expected {
            return Err(format!("legacy_6.{legacy} 映射与契约单向映射不一致"));
        }
    }

    Ok(SensitivityPolicyTable {
        catalog_version: file.catalog_version,
        severity: file.severity.clone(),
        params: file.params.clone(),
        legacy_6: file
            .legacy_6
            .iter()
            .map(|(key, row)| {
                (
                    key.clone(),
                    (row.impact_scope.clone(), row.exploitability.clone()),
                )
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_text() -> String {
        std::fs::read_to_string(crate::test_support::knowledge_file(
            "sensitivity-policy.toml",
        ))
        .expect("read checked-in sensitivity policy")
    }

    #[test]
    fn the_checked_in_policy_table_loads_and_resolves_a_3x3_grid() {
        let path = crate::test_support::knowledge_file("sensitivity-policy.toml");
        let table = load_optional(&path).expect("load").expect("present");
        assert_eq!(
            table.catalog_version,
            Some(crate::test_support::real_catalog_version())
        );
        let (tier, params) = table
            .resolve(
                content_kind::LOGS,
                impact_scope::ORGANIZATION,
                exploitability::HIGH_COST,
            )
            .expect("resolve");
        assert_eq!(tier, policy_tier::RESTRICTED);
        assert_eq!(params.retention_days(content_kind::LOGS), Some(7));
        assert_eq!(
            table.tier_for(impact_scope::SHARED, exploitability::UNUSABLE),
            policy_tier::OPEN
        );
        assert_eq!(
            table.tighten(policy_tier::OPEN, policy_tier::RESTRICTED),
            policy_tier::RESTRICTED
        );
        assert_eq!(
            table.legacy_mapping("secret_metadata"),
            Some((impact_scope::INDIVIDUAL, exploitability::LOW_COST))
        );
    }

    #[test]
    fn a_missing_table_is_optional_not_an_error() {
        let table = load_optional(Path::new("/definitely/not/here/sensitivity-policy.toml"))
            .expect("missing is fine");
        assert!(table.is_none());
    }

    #[test]
    fn a_non_monotonic_or_wrong_mapping_table_is_rejected() {
        let broken = table_text().replace(
            "high_cost = \"restricted\"\nlow_cost = \"strict\"",
            "high_cost = \"open\"\nlow_cost = \"strict\"",
        );
        let file: PolicyFile = toml::from_str(&broken).expect("parse");
        assert!(validate(&file).is_err());

        let leaky = table_text().replace("retention_days_logs = 3", "retention_days_logs = 20");
        let file: PolicyFile = toml::from_str(&leaky).expect("parse");
        assert!(validate(&file).is_err());
    }
}
