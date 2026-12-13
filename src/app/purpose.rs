//! 用途推断：按规则表从事实摘要算出「建议 + 逐条依据 + 置信度」。
//!
//! 规则线在网关（可解释、可测、离线自足），规则表本身是**策展数据**
//! （知识库仓 `wist-knowledge/purpose-rules.toml`），改它要走审定。
//!
//! 所以这里只**读**表，不在代码里内嵌默认副本 —— 内嵌就会有两份真相，
//! 改规则时必然漂移（这也是把发现方向策略值拿进平台策展的同一条理由）。
//! 未配置规则表时：摘要照常入库，但不产出建议（宁可不猜）。

use std::collections::BTreeMap;
use std::path::Path;

use orion_error::conversion::ToStructError;
use orion_error::prelude::*;
use serde::Deserialize;
use wist_contracts::fact_summary::EPHEMERAL_PORT_START;
use wist_error::{ConfigError, ConfigReason, ConfigResult};

use crate::infra::{StoredAgentFactSummary, StoredPurposeSignal, StoredPurposeSuggestion};

/// 规则表里 `kind` 的闭合取值（与模型 `PurposeRule.kind` 一致）。
const RULE_KINDS: &[&str] = &["process", "process_path", "listen_port", "package", "unit"];
/// 规则册的平台取值：**直接复用内容层的平台闭集**（它又取自契约 `DISCOVERY_PLATFORMS`）。
///
/// 以前这里手抄了一份 `["macos", "linux"]`：一旦知识库补一册 `platform = "windows"`，
/// 网关会当场拒载，而且**用途表错误会升级成整包装载失败**（所有平台一起失去内容）。
const RULE_PLATFORMS: &[&str] = crate::app::content::PLATFORMS;
/// `MachineClass` 的闭合取值：同样复用内容层那份，不另抄一份。
const MACHINE_CLASSES: &[&str] = crate::app::content::MACHINE_CLASSES;

/// 规则表：按平台分册的集合。
///
/// TOML 形状是 `purpose_version = <n>` + `[[rule_set]]` + `[[rule_set.rules]]`，
/// 因此字段名就是 `rule_set`。
///
/// **`deny_unknown_fields`**：与 `content.rs` / 发现策略表同一口径 —— 策展侧写了一个本版网关
/// 不认识的键，要**当场报错**，不能静默忽略。忽略的后果是“内容看着生效了，行为却没变”，
/// 而且新内容配旧网关时最难查（这也是不另造 `parser_abi` 字段的理由）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurposeRuleTable {
    /// 规则表版本（**必填**，且 >= 1）。
    ///
    /// 为什么必须有：建议里记的 `rule_set_id` 只说"哪一册"，不说"哪一版" ——
    /// 只改值不改版本，就再也说不清"这条建议是哪版规则算的"。它是建议的**归因锚**
    /// （见 `docs/design/knowledge-content-management.md` §8.2），也是内容包
    /// `manifest.json` 里的 `content_versions.purpose_version`（打包时从这里读）。
    ///
    /// 刻意**不给** `#[serde(default)]`：缺字段要在**解析期就报错**（与 `policy_version`
    /// 同口径），而不是默认成某一版去冒充"有版本"。
    pub purpose_version: u32,
    #[serde(default)]
    rule_set: Vec<PurposeRuleSet>,
}

/// 某一平台的规则全集（对应模型 `PurposeRuleSet`）。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurposeRuleSet {
    pub rule_set_id: String,
    /// `macos` / `linux`（与 agentd 上报的 `os` 同源：`std::env::consts::OS`）。
    pub platform: String,
    /// **无任何规则命中**时的基线类别；留空 = 不产出建议（宁可不猜）。
    #[serde(default)]
    pub baseline_class: Option<String>,
    /// 低于此总分视为「信号太弱」，置信度打折。
    #[serde(default)]
    pub weak_score: i64,
    /// 某类别至少命中几条规则才算「有把握」（`1` = 不启用）。
    ///
    /// 为什么需要它：进程集合里会混进**偶发进程**。一台 `MacDaily` 机器上碰巧跑一次
    /// `xcodebuild` 就能命中高权重规则、而次高分为 0 → 置信度 100，而 `weak_score` 拦不住
    /// （40 ≥ 20）。阈值按类别判据丰度定（`MacDev` 有 14 条、`MacDaily` 只有 4 条），
    /// 所以放在规则册上由策展侧调。
    ///
    /// 不足时的处置是**打折**（不回落基线）：保留「有倾向但不确信」给人看。
    #[serde(default = "default_min_support")]
    pub min_support: i64,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub rules: Vec<PurposeRule>,
}

fn default_min_support() -> i64 {
    1
}

/// 一条规则（对应模型 `PurposeRule`）。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurposeRule {
    pub rule_id: String,
    /// `process` / `process_path` / `listen_port` / `package` / `unit`。
    pub kind: String,
    pub pattern: String,
    /// 命中 `pattern` 但同时也命中这里的，不算命中。
    #[serde(default)]
    pub exclude_pattern: Option<String>,
    /// 空 = 只留依据不加分。
    #[serde(default)]
    pub machine_class: Option<String>,
    /// 强特征 ~40、中 ~30、弱 ~10~20；可为负，表示反向证据。
    #[serde(default)]
    pub weight: i64,
}

impl PurposeRuleTable {
    /// 取该平台的规则册。两个平台判据完全不同，一台机器只用自己那册。
    pub fn for_platform(&self, platform: &str) -> Option<&PurposeRuleSet> {
        self.rule_set.iter().find(|set| set.platform == platform)
    }

    pub fn is_empty(&self) -> bool {
        self.rule_set.is_empty()
    }
}

/// 从文件装载规则表。
pub fn load_rule_table(path: &Path) -> ConfigResult<PurposeRuleTable> {
    let text =
        std::fs::read_to_string(path).source_err(ConfigReason::Io, "read purpose rule table")?;
    parse_rule_table(&text)
}

/// 解析规则表文本（测试与热加载都用它，避免只能通过文件系统验证）。
pub fn parse_rule_table(text: &str) -> ConfigResult<PurposeRuleTable> {
    // 注意：与 `config.rs` 的 `source_raw_err` 不同，这里把 toml 的原话**放进 detail**。
    // 因为 `deny_unknown_fields` 的价值就在那一句里（“unknown field `future_knob`”）——
    // 而 `source_raw_err` 的 Display 只给一句固定文案，字段名会丢。
    let mut table: PurposeRuleTable = toml::from_str(text).map_err(|err| {
        ConfigReason::Parse
            .to_err()
            .with_detail(format!("parse purpose rule table: {err}"))
    })?;
    validate_rule_table(&mut table)?;
    Ok(table)
}

fn invalid(detail: impl Into<String>) -> ConfigError {
    ConfigReason::Validation.to_err().with_detail(detail)
}

/// 装载期校教 + 归一化。
///
/// 为什么必须在装载期拦：这些都是**策展数据里手写的**东西，写错一个字母的后果是静默的 ——
///   - `pattern = ""` 会让 `contains("")` 恒真，那条规则对**每个值**都命中，
///     一条笔误就能给所有机器加满权重；
///   - `kind` 写错会被 [`signals_for`] 静默跳过，等于一条死规则；
///   - `machine_class` / `baseline_class` 写错会把不在 `MachineClass` 里的裸名存进库，
///     再让页面因闭合枚举校验而整页失败；
///   - `platform` 写错（如 `macOS`）会让整册规则永不匹配，也不报错。
///
/// 宁可在启动时失败并指出是哪一册/哪条规则，也不要静默地不推断。
fn validate_rule_table(table: &mut PurposeRuleTable) -> ConfigResult<()> {
    if table.purpose_version < 1 {
        // 版本是建议的归因锚：缺了它，"这条建议是哪版规则算的"就无从回答（§8.2）。
        return Err(invalid(format!(
            "purpose_version {} must be >= 1",
            table.purpose_version
        )));
    }
    for rule_set in &mut table.rule_set {
        let rule_set_id = rule_set.rule_set_id.clone();
        if rule_set_id.trim().is_empty() {
            return Err(invalid("rule_set with empty rule_set_id"));
        }
        if !RULE_PLATFORMS.contains(&rule_set.platform.as_str()) {
            return Err(invalid(format!(
                "rule_set {rule_set_id}: unknown platform {:?} (expected one of {RULE_PLATFORMS:?})",
                rule_set.platform
            )));
        }
        if rule_set.min_support < 1 {
            return Err(invalid(format!(
                "rule_set {rule_set_id}: min_support {} must be >= 1 (1 = disabled)",
                rule_set.min_support
            )));
        }
        let baseline = rule_set.baseline_class.take();
        rule_set.baseline_class =
            normalize_machine_class(baseline, &rule_set_id, "baseline_class")?;
        for rule in &mut rule_set.rules {
            validate_rule(&rule_set_id, rule)?;
        }
    }
    Ok(())
}

fn validate_rule(rule_set_id: &str, rule: &mut PurposeRule) -> ConfigResult<()> {
    if rule.rule_id.trim().is_empty() {
        return Err(invalid(format!(
            "rule_set {rule_set_id}: rule with empty rule_id"
        )));
    }
    if !RULE_KINDS.contains(&rule.kind.as_str()) {
        return Err(invalid(format!(
            "rule {}: unknown kind {:?} (expected one of {RULE_KINDS:?})",
            rule.rule_id, rule.kind
        )));
    }
    if rule.pattern.is_empty() {
        return Err(invalid(format!(
            "rule {}: empty pattern (an empty pattern matches every value)",
            rule.rule_id
        )));
    }
    // 端口规则只能指**稳定服务端口**：临时区间不进摘要（见 `FactContent::listen_ports`），
    // 写成那里就是一条永远不命中的死规则。同时也要求纯数字：端口匹配已经是精确比对。
    if rule.kind == "listen_port" {
        match rule.pattern.trim().parse::<u16>() {
            Ok(port) if port < EPHEMERAL_PORT_START => {}
            Ok(port) => {
                return Err(invalid(format!(
                    "rule {}: listen_port pattern {port} is in the ephemeral range \
                     (>= {EPHEMERAL_PORT_START}), which is deliberately not collected",
                    rule.rule_id
                )));
            }
            Err(_) => {
                return Err(invalid(format!(
                    "rule {}: listen_port pattern {:?} is not a port number",
                    rule.rule_id, rule.pattern
                )));
            }
        }
    }
    let class = rule.machine_class.take();
    rule.machine_class = normalize_machine_class(
        class,
        rule_set_id,
        &format!("rule {} machine_class", rule.rule_id),
    )?;
    // 空串的 exclude 等于没写（`Some("")` 会让下面的 contains 把一切都排除掉）。
    if rule
        .exclude_pattern
        .as_deref()
        .is_some_and(|value| value.trim().is_empty())
    {
        rule.exclude_pattern = None;
    }
    Ok(())
}

/// 空串按「没写」归一化为 `None`（模型里「留空 = 只留依据不加分 / 不产出建议」）；
/// 非空必须是 `MachineClass` 的闭合取值。
fn normalize_machine_class(
    value: Option<String>,
    rule_set_id: &str,
    field: &str,
) -> ConfigResult<Option<String>> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(class) if MACHINE_CLASSES.contains(&class) => Ok(Some(class.to_string())),
        Some(class) => Err(invalid(format!(
            "rule_set {rule_set_id}: {field} {class:?} is not a MachineClass \
             (expected one of {MACHINE_CLASSES:?})"
        ))),
    }
}

/// 命中判定：文本类信号（进程 / 路径 / 包）走**大小写不敏感子串**，端口走**精确相等**。
///
/// 端口是数值集合：子串匹配会让 `35432` 命中 `5432` —— 一台机器上随机临时端口
/// 几十上百个时这是必然事件，不是小概率。事实里的端口形如 `tcp:5432`，
/// 规则册里写的是裸端口，所以比较前先剥掉协议前缀（旧 agent 的裸端口也认得）。
///
/// 排除是按**值**判的，不是按机器：`/Applications/WorkBuddy.app/…/node_modules`
/// 这条路径既含 `node_modules` 也含 `/Applications/`，于是不算开发特征 ——
/// 它是「装了应用」，不是「在开发」。
fn value_matches(kind: &str, value: &str, pattern: &str, exclude_pattern: Option<&str>) -> bool {
    if kind == "listen_port" {
        // 按**数值**比，不按字符串：`05432` 与 `5432` 是同一个端口，而字符串比对会把它判成
        // 一条永不命中的死规则（装载期已要求 pattern 是数字，这里再守一层）。
        return match (
            listen_port_of(value).parse::<u16>(),
            pattern.trim().parse::<u16>(),
        ) {
            (Ok(fact), Ok(expected)) => fact == expected,
            _ => listen_port_of(value).eq_ignore_ascii_case(pattern.trim()),
        };
    }
    let haystack = value.to_lowercase();
    if !haystack.contains(&pattern.to_lowercase()) {
        return false;
    }
    match exclude_pattern {
        Some(exclude) if !exclude.is_empty() => !haystack.contains(&exclude.to_lowercase()),
        _ => true,
    }
}

/// 剥掉 `tcp:` / `udp:` 前缀，只留端口号（没有前缀就原样返回）。
fn listen_port_of(value: &str) -> &str {
    value.split_once(':').map_or(value, |(_, port)| port).trim()
}

/// 某类规则在哪个信号集合上匹配。
///
/// `unit`（采集单元）不在摘要里：摘要只带「机械可压缩」的事实，单元是否有规则
/// 属于内容就绪度，不该由 agentd 报。
fn signals_for<'a>(
    rule: &PurposeRule,
    summary: &'a StoredAgentFactSummary,
) -> Option<&'a [String]> {
    match rule.kind.as_str() {
        "process" | "process_path" => Some(&summary.process_executables),
        "package" => Some(&summary.packages),
        "listen_port" => Some(&summary.listen_ports),
        _ => None,
    }
}

/// 取最高分与次高分。同分时按类别名定序（`BTreeMap` 已按 key 有序），保证可复现。
fn top_two(scores: &BTreeMap<String, i64>) -> Option<(String, i64, i64)> {
    let mut ranked: Vec<(&String, i64)> = scores.iter().map(|(key, value)| (key, *value)).collect();
    ranked.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    let (first, highest) = ranked.first().copied()?;
    let second = ranked.get(1).map(|(_, value)| *value).unwrap_or(0);
    Some((first.clone(), highest, second))
}

/// 按规则表推断用途。
///
/// 计分与规则表头部注释一致：命中即给该类加一次 `weight`（**与命中次数无关**，
/// 所以去重后的摘要正好够用），再取 `s1`/`s2` 算
/// `confidence = 100 × (s1 − s2) / s1`，总分低于 `weak_score` 再打对折。
///
/// 返回 `None` 只表示「不该给出建议」：平台无规则册，或既无规则命中又无基线类别。
pub fn infer(
    summary: &StoredAgentFactSummary,
    table: &PurposeRuleTable,
    suggestion_id: &str,
    computed_at: &str,
) -> Option<StoredPurposeSuggestion> {
    let rule_set = table.for_platform(&summary.os)?;

    let mut scores: BTreeMap<String, i64> = BTreeMap::new();
    // 每个类别命中的规则**条数**（给 `min_support` 用）：量与质是两件事。
    let mut support: BTreeMap<String, i64> = BTreeMap::new();
    let mut signals: Vec<StoredPurposeSignal> = Vec::new();
    for rule in &rule_set.rules {
        let Some(values) = signals_for(rule, summary) else {
            continue;
        };
        let Some(matched) = values.iter().find(|value| {
            value_matches(
                &rule.kind,
                value,
                &rule.pattern,
                rule.exclude_pattern.as_deref(),
            )
        }) else {
            continue;
        };
        // 只留依据不加分的规则（machine_class 为空）也要进依据列表。
        if let Some(class) = rule.machine_class.as_deref() {
            *scores.entry(class.to_string()).or_insert(0) += rule.weight;
            *support.entry(class.to_string()).or_insert(0) += 1;
        }
        signals.push(StoredPurposeSignal {
            rule_id: rule.rule_id.clone(),
            kind: rule.kind.clone(),
            value: matched.clone(),
            weight: rule.weight,
        });
    }

    let (suggested_class, confidence) = match top_two(&scores) {
        Some((class, highest, second)) if highest > 0 => {
            // 先夹取再打折，顺序不能反：负权重会把 `second` 拉成负数，公式可能算出 >100，
            // 若先打折再夹取，「弱信号不冒充有把握」会被夹取抹掉 —— 弱点信号反而拿到 100。
            // 整数除法向下取整（40 对 10 → 75，30 对 20 → 33）。
            let mut confidence = (100 * (highest - second) / highest).clamp(0, 100);
            if highest < rule_set.weak_score {
                confidence /= 2;
            }
            // 单条判据不足以成案：偶发进程只命中一条高权重规则也能拿满分，这里把它压回去。
            // （阈值按类别的判据丰度定，所以是策展数据 —— 见 PurposeRuleSet.min_support。）
            let support_count = support.get(&class).copied().unwrap_or(0);
            if support_count < rule_set.min_support {
                confidence /= 2;
            }
            (class, confidence)
        }
        // 无规则命中、总分不为正：有基线就用基线（置信度 0），没有就不给建议。
        _ => (rule_set.baseline_class.clone()?, 0),
    };

    Some(StoredPurposeSuggestion {
        agent_id: summary.agent_id.clone(),
        suggestion_id: suggestion_id.to_string(),
        suggested_class,
        confidence,
        method: "rule".to_string(),
        rule_set_id: Some(rule_set.rule_set_id.clone()),
        // 归因锚：记下整表版本，与 `rule_set_id` 一起构成过期判据（见 `ensure_fresh_suggestion`）。
        purpose_version: Some(i64::from(table.purpose_version)),
        signals,
        observed_at: summary.observed_at.clone(),
        computed_at: computed_at.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE_TABLE: &str = r#"
purpose_version = 1
[[rule_set]]
rule_set_id = "macos-v1"
platform = "macos"
baseline_class = "MacDaily"
weak_score = 20

[[rule_set.rules]]
rule_id = "mac-dev-xcodebuild"
kind = "process"
pattern = "xcodebuild"
machine_class = "MacDev"
weight = 40

[[rule_set.rules]]
rule_id = "mac-dev-homebrew-arm"
kind = "process_path"
pattern = "/opt/homebrew"
machine_class = "MacDev"
weight = 30

[[rule_set.rules]]
rule_id = "mac-dev-node-modules"
kind = "process_path"
pattern = "node_modules"
exclude_pattern = "/Applications/"
machine_class = "MacDev"
weight = 20

[[rule_set.rules]]
rule_id = "mac-daily-safari"
kind = "process_path"
pattern = "/Safari.app"
machine_class = "MacDaily"
weight = 10

[[rule_set.rules]]
rule_id = "evidence-only"
kind = "process"
pattern = "launchd"
weight = 0

[[rule_set]]
rule_set_id = "linux-v1"
platform = "linux"
weak_score = 20

[[rule_set.rules]]
rule_id = "linux-data-postgres"
kind = "process"
pattern = "postgres"
machine_class = "LinuxData"
weight = 40
"#;

    fn summary(os: &str, processes: &[&str]) -> StoredAgentFactSummary {
        StoredAgentFactSummary {
            agent_id: "agent-001".to_string(),
            content_digest: "sha256:digest".to_string(),
            revision: 1,
            observed_at: "2026-09-22T00:00:00Z".to_string(),
            os: os.to_string(),
            arch: "arm64".to_string(),
            process_count: processes.len() as i64,
            process_executables: processes.iter().map(|value| value.to_string()).collect(),
            packages: Vec::new(),
            listen_ports: Vec::new(),
            probed_paths: Vec::new(),
            present_paths: Vec::new(),
            host_id: String::new(),
            host_name: String::new(),
            network_addresses: Vec::new(),
            service_units: Vec::new(),
            container_names: Vec::new(),
            received_at: "2026-09-22T00:00:01Z".to_string(),
        }
    }

    fn table() -> PurposeRuleTable {
        parse_rule_table(RULE_TABLE).expect("parse rule table")
    }

    #[test]
    fn scores_matched_rules_and_lists_evidence() {
        let suggestion = infer(
            &summary("macos", &["/Applications/Xcode.app/xcodebuild", "launchd"]),
            &table(),
            "sug-1",
            "2026-09-22T00:00:02Z",
        )
        .expect("suggestion");

        assert_eq!(suggestion.suggested_class, "MacDev");
        // 40 分、无次高分 → 100；40 >= weak_score(20) 不打折。
        assert_eq!(suggestion.confidence, 100);
        assert_eq!(suggestion.rule_set_id.as_deref(), Some("macos-v1"));
        assert_eq!(suggestion.method, "rule");
        assert_eq!(suggestion.observed_at, "2026-09-22T00:00:00Z");
        assert_eq!(suggestion.computed_at, "2026-09-22T00:00:02Z");
        // 只留依据不加分的规则也要在依据里。
        let rule_ids: Vec<&str> = suggestion
            .signals
            .iter()
            .map(|signal| signal.rule_id.as_str())
            .collect();
        assert_eq!(rule_ids, vec!["mac-dev-xcodebuild", "evidence-only"]);
        assert_eq!(
            suggestion.signals[0].value,
            "/Applications/Xcode.app/xcodebuild"
        );
        assert_eq!(suggestion.signals[0].kind, "process");
        assert_eq!(suggestion.signals[0].weight, 40);
    }

    #[test]
    fn exclude_pattern_disqualifies_the_value_not_the_rule() {
        // WorkBuddy 自带的 node_modules 与真正开发目录共存：被排除的那条路径不算命中，
        // 但 /opt/homebrew 仍然算。
        let suggestion = infer(
            &summary(
                "macos",
                &[
                    "/Applications/WorkBuddy.app/Contents/Resources/node_modules/x",
                    "/opt/homebrew/bin/mise",
                ],
            ),
            &table(),
            "sug-1",
            "2026-09-22T00:00:02Z",
        )
        .expect("suggestion");

        assert_eq!(suggestion.suggested_class, "MacDev");
        let rule_ids: Vec<&str> = suggestion
            .signals
            .iter()
            .map(|signal| signal.rule_id.as_str())
            .collect();
        assert_eq!(rule_ids, vec!["mac-dev-homebrew-arm"]);
    }

    #[test]
    fn a_rule_scores_once_however_many_values_match() {
        // 去重后的摘要 + 「命中即加一次分」：多条 homebrew 路径不会把分数堆高。
        let one = infer(
            &summary("macos", &["/opt/homebrew/bin/mise"]),
            &table(),
            "s",
            "t",
        )
        .expect("suggestion");
        let many = infer(
            &summary(
                "macos",
                &[
                    "/opt/homebrew/bin/mise",
                    "/opt/homebrew/bin/rg",
                    "/opt/homebrew/Cellar/foo",
                ],
            ),
            &table(),
            "s",
            "t",
        )
        .expect("suggestion");
        assert_eq!(one.confidence, many.confidence);
        assert_eq!(one.signals.len(), many.signals.len());
    }

    #[test]
    fn confidence_is_the_margin_over_the_runner_up() {
        // MacDev 40 对 MacDaily 10 → 100 × 30 / 40 = 75。
        let suggestion = infer(
            &summary(
                "macos",
                &[
                    "/Applications/Xcode.app/xcodebuild",
                    "/Applications/Safari.app/x",
                ],
            ),
            &table(),
            "s",
            "t",
        )
        .expect("suggestion");
        assert_eq!(suggestion.suggested_class, "MacDev");
        assert_eq!(suggestion.confidence, 75);
    }

    #[test]
    fn weak_signal_halves_the_confidence() {
        // Safari 10 分：命中 MacDaily，但 10 < weak_score(20) → 100 打对折。
        let suggestion = infer(
            &summary("macos", &["/Applications/Safari.app/Contents/MacOS/Safari"]),
            &table(),
            "s",
            "t",
        )
        .expect("suggestion");
        assert_eq!(suggestion.suggested_class, "MacDaily");
        assert_eq!(suggestion.confidence, 50);
    }

    #[test]
    fn falls_back_to_baseline_with_zero_confidence() {
        let suggestion = infer(
            &summary("macos", &["/usr/bin/some-unknown-tool"]),
            &table(),
            "s",
            "t",
        )
        .expect("baseline suggestion");
        assert_eq!(suggestion.suggested_class, "MacDaily");
        assert_eq!(suggestion.confidence, 0);
        assert!(suggestion.signals.is_empty());
    }

    #[test]
    fn no_rule_set_for_the_platform_means_no_suggestion() {
        // 这份精简规则表的 linux 那册**没配** baseline_class：无命中就不猜（`None` 不是空建议）。
        // 真实策展数据给 linux 配了 `LinuxHost` 基线，见下面那条。
        assert!(infer(&summary("linux", &["/usr/bin/nothing"]), &table(), "s", "t").is_none());
        // 完全认不出的平台更是如此。
        assert!(infer(&summary("windows", &[]), &table(), "s", "t").is_none());
    }

    #[test]
    fn linux_without_a_matching_rule_falls_back_to_the_linux_host_baseline() {
        // 普通服务器（dockerd/nginx/… 这类）一条 compute/data 规则都不命中：
        // 有基线就给 `LinuxHost`、置信度 0 —— 下游「归档判定」因此有建议可采纳，采集链不会断在第一步。
        let table = parse_rule_table(
            r#"
purpose_version = 1
[[rule_set]]
rule_set_id = "linux-v1"
platform = "linux"
baseline_class = "LinuxHost"
weak_score = 20

[[rule_set.rules]]
rule_id = "linux-data-postgres"
kind = "process"
pattern = "postgres"
machine_class = "LinuxData"
weight = 40
"#,
        )
        .expect("parse rule table");

        let suggestion = infer(&summary("linux", &["dockerd", "nginx"]), &table, "s", "t")
            .expect("baseline suggestion");
        assert_eq!(suggestion.suggested_class, "LinuxHost");
        assert_eq!(suggestion.confidence, 0);
        assert!(suggestion.signals.is_empty());
    }

    #[test]
    fn linux_rules_match_on_process_names() {
        let suggestion = infer(&summary("linux", &["postgres", "sshd"]), &table(), "s", "t")
            .expect("suggestion");
        assert_eq!(suggestion.suggested_class, "LinuxData");
        assert_eq!(suggestion.confidence, 100);
        assert_eq!(suggestion.rule_set_id.as_deref(), Some("linux-v1"));
    }

    #[test]
    fn package_and_port_rules_read_their_own_signal_sets() {
        let mut facts = summary("linux", &[]);
        facts.packages = vec!["postgresql-16".to_string()];
        facts.listen_ports = vec!["5432".to_string()];
        let suggestion = infer(&facts, &table(), "s", "t");
        // 这份精简规则表里没有 package/port 规则，但换用真的规则表时走的是同一条路径；
        // 这里断言 signals_for 不会把包名当进程名看。
        assert!(suggestion.is_none() || suggestion.unwrap().signals.is_empty());
    }

    #[test]
    fn port_rules_match_exactly_not_by_substring() {
        // 端口是数值：`tcp:35432` 不该命中 `5432`。一台机器上几十上百个随机临时端口时，
        // 4 位 pattern 被撞中是必然事件（实测就撞上了）。
        let table = parse_rule_table(
            r#"
purpose_version = 1

[[rule_set]]
rule_set_id = "linux-v1"
platform = "linux"
weak_score = 20
min_support = 2

[[rule_set.rules]]
rule_id = "linux-data-port-postgres"
kind = "listen_port"
pattern = "5432"
machine_class = "LinuxData"
weight = 20
"#,
        )
        .expect("parse rule table");

        let mut facts = summary("linux", &[]);
        facts.listen_ports = vec!["tcp:35432".to_string()];
        assert!(
            infer(&facts, &table, "s", "t").is_none(),
            "35432 is not 5432"
        );

        facts.listen_ports = vec!["tcp:5432".to_string()];
        let suggestion = infer(&facts, &table, "s", "t").expect("hit");
        assert_eq!(suggestion.suggested_class, "LinuxData");
        assert_eq!(suggestion.signals[0].value, "tcp:5432");

        // 旧 agent 报的裸端口形状也要能命中（升级过渡期两边共存）。
        facts.listen_ports = vec!["5432".to_string()];
        assert_eq!(
            infer(&facts, &table, "s", "t")
                .expect("hit")
                .suggested_class,
            "LinuxData"
        );
    }

    #[test]
    fn parses_the_checked_in_rule_table() {
        // 真实策展数据必须能解析（防止手改 TOML 后网关静默不推断）。
        let path = crate::test_support::knowledge_file("purpose-rules.toml");
        let table = load_rule_table(&path).expect("load checked-in rule table");
        assert!(!table.is_empty());
        let macos = table.for_platform("macos").expect("macos rule set");
        assert_eq!(macos.rule_set_id, "macos-v1");
        assert_eq!(macos.baseline_class.as_deref(), Some("MacDaily"));
        let linux = table.for_platform("linux").expect("linux rule set");
        assert_eq!(linux.rule_set_id, "linux-v1");
        // linux 也必须有基线（普通服务器无命中时兜底到 LinuxHost），否则它永远不产建议。
        assert_eq!(linux.baseline_class.as_deref(), Some("LinuxHost"));
        // 两个平台判据完全不同，所以必须各有一册。
        assert!(!macos.rules.is_empty());
        assert!(!linux.rules.is_empty());
    }

    // ── 装载期校验（手写策展数据的笔误必须在这里被拦住）────────────────

    /// 生成一份带单条规则的最小规则表。
    fn table_with_rule(rule_body: &str) -> String {
        format!(
            r#"
purpose_version = 1
[[rule_set]]
rule_set_id = "macos-v1"
platform = "macos"
baseline_class = "MacDaily"
weak_score = 20

[[rule_set.rules]]
{rule_body}
"#
        )
    }

    #[test]
    fn rejects_an_empty_pattern() {
        // 空 pattern 的 contains("") 恒真：一条笔误就能让规则对每个值命中。
        let err = parse_rule_table(&table_with_rule(
            "rule_id = \"r1\"\nkind = \"process\"\npattern = \"\"\nmachine_class = \"MacDev\"\nweight = 40",
        ))
        .expect_err("empty pattern must be rejected");
        assert!(err.to_string().contains("empty pattern"), "{err}");
    }

    #[test]
    fn rejects_a_port_rule_outside_the_collected_range() {
        // 临时端口区间不进摘要 → 写在那里的端口规则是死规则，必须在装载期报错。
        let err = parse_rule_table(&table_with_rule(
            "rule_id = \"r1\"\nkind = \"listen_port\"\npattern = \"40000\"\nmachine_class = \"LinuxData\"\nweight = 20",
        ))
        .expect_err("ephemeral port pattern must be rejected");
        assert!(err.to_string().contains("ephemeral range"), "{err}");

        // 端口匹配早已是精确比对，`5432x` 这类写法只会让人以为能命中。
        let err = parse_rule_table(&table_with_rule(
            "rule_id = \"r1\"\nkind = \"listen_port\"\npattern = \"5432x\"\nmachine_class = \"LinuxData\"\nweight = 20",
        ))
        .expect_err("non-numeric port pattern must be rejected");
        assert!(err.to_string().contains("not a port number"), "{err}");
    }

    #[test]
    fn rejects_an_unknown_kind() {
        // kind 写错会被 signals_for 静默跳过，等于一条死规则。
        let err = parse_rule_table(&table_with_rule(
            "rule_id = \"r1\"\nkind = \"proces\"\npattern = \"x\"\nweight = 40",
        ))
        .expect_err("unknown kind must be rejected");
        assert!(err.to_string().contains("unknown kind"), "{err}");
    }

    #[test]
    fn rejects_an_unknown_machine_class() {
        // 写错会把不在 MachineClass 里的裸名存进库，再让页面整页报错。
        let err = parse_rule_table(&table_with_rule(
            "rule_id = \"r1\"\nkind = \"process\"\npattern = \"x\"\nmachine_class = \"MacDevv\"\nweight = 40",
        ))
        .expect_err("unknown machine class must be rejected");
        assert!(err.to_string().contains("not a MachineClass"), "{err}");
    }

    #[test]
    fn rejects_an_unknown_platform() {
        // platform 大小写写错会让整册规则永不匹配，而且不报错。
        let text = "purpose_version = 1\n[[rule_set]]\nrule_set_id = \"x\"\nplatform = \"macOS\"\n";
        let err = parse_rule_table(text).expect_err("unknown platform must be rejected");
        assert!(err.to_string().contains("unknown platform"), "{err}");
    }

    #[test]
    fn treats_a_blank_machine_class_as_evidence_only() {
        // 空串按「留空」处理：只留依据不加分，而不是把空串当类别名去计分。
        let table = parse_rule_table(&table_with_rule(
            "rule_id = \"r1\"\nkind = \"process\"\npattern = \"xcodebuild\"\nmachine_class = \"\"\nweight = 40",
        ))
        .expect("blank class loads");
        assert!(
            table
                .for_platform("macos")
                .and_then(|set| set.rules.first())
                .expect("rule")
                .machine_class
                .is_none()
        );

        let suggestion = infer(&summary("macos", &["xcodebuild"]), &table, "s", "t")
            .expect("baseline suggestion");
        // 不加分 → 落到基线；但那一条命中仍然出现在依据里。
        assert_eq!(suggestion.suggested_class, "MacDaily");
        assert_eq!(suggestion.confidence, 0);
        assert_eq!(suggestion.signals.len(), 1);
        assert_eq!(suggestion.signals[0].rule_id, "r1");
    }

    #[test]
    fn clamps_before_halving_so_a_weak_signal_cannot_reach_full_confidence() {
        // s1=25（弱）对 s2=-40（反向证据）→ 公式得 260；先夹取到 100，再因 s1 < weak_score
        // 打对折 → 50。若先打折再夹取，会得 130 → 100，把「弱信号不冒充有把握」抹掉。
        let table = parse_rule_table(
            r#"
purpose_version = 1
[[rule_set]]
rule_set_id = "macos-v1"
platform = "macos"
baseline_class = "MacDaily"
weak_score = 30

[[rule_set.rules]]
rule_id = "weak-dev"
kind = "process"
pattern = "dev"
machine_class = "MacDev"
weight = 25

[[rule_set.rules]]
rule_id = "anti-daily"
kind = "process"
pattern = "daily-marker"
machine_class = "MacDaily"
weight = -40
"#,
        )
        .expect("rule table");

        let suggestion = infer(
            &summary("macos", &["dev", "daily-marker"]),
            &table,
            "s",
            "t",
        )
        .expect("suggestion");
        assert_eq!(suggestion.suggested_class, "MacDev");
        assert_eq!(suggestion.confidence, 50);
    }

    #[test]
    fn min_support_discounts_a_lone_high_weight_hit() {
        // 偶发进程场景：一台 MacDaily 机器上碰巧跑一次 xcodebuild，只命中一条高权重规则、
        // 而次高分为 0 → 公式给 100，`weak_score` 也拦不住（40 ≥ 20）。
        // `min_support = 2` 要求至少两条判据才算成案，所以这里打折成 50。
        let table = parse_rule_table(
            r#"
purpose_version = 1
[[rule_set]]
rule_set_id = "macos-v1"
platform = "macos"
baseline_class = "MacDaily"
weak_score = 20
min_support = 2

[[rule_set.rules]]
rule_id = "mac-dev-xcodebuild"
kind = "process"
pattern = "xcodebuild"
machine_class = "MacDev"
weight = 40

[[rule_set.rules]]
rule_id = "mac-dev-homebrew-arm"
kind = "process_path"
pattern = "/opt/homebrew"
machine_class = "MacDev"
weight = 30
"#,
        )
        .expect("rule table");

        let lone = infer(&summary("macos", &["xcodebuild"]), &table, "s", "t").expect("suggestion");
        assert_eq!(lone.suggested_class, "MacDev");
        assert_eq!(lone.confidence, 50);

        // 两条判据同向 → 达到 min_support，不打折。
        let supported = infer(
            &summary("macos", &["xcodebuild", "/opt/homebrew/bin/mise"]),
            &table,
            "s",
            "t",
        )
        .expect("suggestion");
        assert_eq!(supported.suggested_class, "MacDev");
        assert_eq!(supported.confidence, 100);
    }

    #[test]
    fn rejects_an_unknown_key_instead_of_ignoring_it() {
        // deny_unknown_fields：策展侧写了一个本版网关不认识的键，必须**当场报错**。
        // 静默忽略的后果是“内容看着生效了，行为却没变”，而且新内容配旧网关时最难查。
        let text = "purpose_version = 1\n[[rule_set]]\nrule_set_id = \"x\"\nplatform = \"macos\"\nmin_support = 1\nfuture_knob = 1\n";
        let err = parse_rule_table(text).expect_err("unknown key must be rejected");
        let message = err.to_string();
        assert!(message.contains("future_knob"), "{message}");
    }

    #[test]
    fn rejects_a_min_support_below_one() {
        let text = "purpose_version = 1\n[[rule_set]]\nrule_set_id = \"x\"\nplatform = \"macos\"\nmin_support = 0\n";
        let err = parse_rule_table(text).expect_err("min_support = 0 must be rejected");
        assert!(err.to_string().contains("min_support"), "{err}");
    }

    #[test]
    fn a_tie_between_classes_yields_zero_confidence_with_evidence() {
        // 并列是真实的可能：置信度 0 但依据非空 —— 页面必须能把它与「基线兜底」区分开。
        let table = parse_rule_table(
            r#"
purpose_version = 1
[[rule_set]]
rule_set_id = "macos-v1"
platform = "macos"
baseline_class = "MacDaily"
weak_score = 20

[[rule_set.rules]]
rule_id = "dev"
kind = "process"
pattern = "node_modules"
machine_class = "MacDev"
weight = 20

[[rule_set.rules]]
rule_id = "daily"
kind = "process"
pattern = "/Safari.app"
machine_class = "MacDaily"
weight = 20
"#,
        )
        .expect("rule table");

        let suggestion = infer(
            &summary("macos", &["node_modules", "/Safari.app/x"]),
            &table,
            "s",
            "t",
        )
        .expect("suggestion");
        assert_eq!(suggestion.confidence, 0);
        assert_eq!(suggestion.signals.len(), 2);
    }
}
