//! 工作授权（对应模型 `Control.Agent.Work`）的**校验与状态机**。
//!
//! 只管「能不能授权 / 能不能暂停 / 撤回到哪个状态」，不碰 HTTP 也不碰数据库：
//! 处理器负责取数、落库与状态码，判断集中在这里，才测得到（api 层的测试只能打整条路由）。
//!
//! 这里落实几条模型里的硬规矩：
//!   * 授权闸门是**面就绪度**：面在采集未就绪时不展开、也不许授权（渐进启用）；
//!   * 工作内容**不是自由文本**：`spec` 要么由采集目录按事实展开得来，要么逐条校验是
//!     该面在该平台上的单元；
//!   * 判定是授权的前置：没有用途判定就没有机器类别，也就取不到模板；
//!   * 一次性工作只有「可中断 + 正在跑」才允许暂停 —— 不可中断的**拒绝**，
//!     而不是「尽力暂停」（挂起半个升级进程比不暂停更危险）。

use std::collections::{BTreeMap, BTreeSet};

use crate::app::content::ContentSet;
use crate::infra::{StoredAgentFactSummary, StoredCustomLogSource, StoredOneShotWork};
use wist_contracts::capability_report::LogsCapabilities;
use wist_contracts::work::{
    ContainerFilters, DROP_IF_CONTAINS_SUBSTRING, OneShotWork, SelectionTargetExclusion,
    SelectionUnitOrigin, WorkSpec, WorkSpecSource, WorkSpecUnit,
};

/// 自定义文件指标采集面（与 `wist_contracts::work::CUSTOM_LOG_FAMILY` 对称）。
pub const APPLICATION_METRICS_FAMILY: &str = "ApplicationMetrics";
/// 自定义文件指标单元 id 前缀（`file-metrics-<source_id>`）。
pub const APPLICATION_METRICS_UNIT_ID: &str = "file-metrics";
/// 含分隔符的前缀，供判定单元来源时使用。
pub const APPLICATION_METRICS_UNIT_PREFIX: &str = "file-metrics-";

/// 一条自定义文件指标来源对应的工作单元 id。
pub fn application_metrics_unit_id(source_id: &str) -> String {
    format!("{APPLICATION_METRICS_UNIT_ID}-{source_id}")
}

/// 授权/撤回被拒的原因。映射成 HTTP 状态码是 api 层的事。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkRejection {
    /// 目标不存在（未知 agent / 未知工作）。
    NotFound(String),
    /// 请求本身不成立（未知面、面不适用、spec 不是目录里的单元……）。
    BadRequest(String),
    /// 请求成立但与当前状态冲突（采集未就绪、版本回退、不可中断却要暂停……）。
    Conflict(String),
}

impl WorkRejection {
    pub fn message(&self) -> &str {
        match self {
            WorkRejection::NotFound(message)
            | WorkRejection::BadRequest(message)
            | WorkRejection::Conflict(message) => message,
        }
    }
}

/// `family` 是否是采集面词表里的名字（笔误要响，不能当自由字符串收下）。
///
/// 词表来自已装载的知识库（`catalog.toml` 的 `[[families]]`），不是代码里的常量 ——
/// 加面只改数据，网关不发版。
pub fn check_family(content: &ContentSet, family: &str) -> Result<(), WorkRejection> {
    if content.has_family(family) {
        return Ok(());
    }
    Err(WorkRejection::BadRequest(format!(
        "unknown collection family {family:?}"
    )))
}

/// 面在该平台上是否**可授权**：先看适不适用，再看**采集就绪度**。
///
/// 两步分开报，是因为它们是两件事：不适用是**配置错误**（人该换个面），
/// 采集未就绪是**进度问题**（人该等采集要素齐）—— 混成一句话就会把人引向错误的下一步。
///
/// 注意这里**不**看 `rule_ref`（解析就绪）：采原文不需要解析规则。
///
/// 面在平台上是否**可授权**：先看适不适用，再看**采集就绪度**。
///
/// 声明支持 `host_config` 来源的面（D8：`ApplicationLog`）即使没有 curated active 单元，
/// 也可由每主机配置物化单元进入授权（具体有没有配置由授权 handler 检查）。
pub fn check_family_grantable(
    content: &ContentSet,
    family: &str,
    platform: &str,
) -> Result<(), WorkRejection> {
    check_family(content, family)?;
    if !content.family_applies_to(family, platform) {
        return Err(WorkRejection::BadRequest(format!(
            "collection family {family} does not apply to platform {platform}"
        )));
    }
    let supports_host_config =
        content.family_supports_origin(family, wist_contracts::work::unit_origin::HOST_CONFIG);
    if !supports_host_config && !content.is_family_ready(platform, family) {
        return Err(WorkRejection::Conflict(format!(
            "collection family {family} is not ready on {platform} (collect_not_ready): \
             该面还没有 status = active 的采集单元"
        )));
    }
    Ok(())
}

/// 按事实裁剪定出 `spec`：用该机器类别的模板展开，取这个面的选中单元。
///
/// 这是设计的正路（内容 = 目录条目组合，不是自由文本）：先把机器类别变成模板，
/// 再用**事实**过滤单元，得到的就是「这台机器真的该采的东西」。
pub fn derive_spec(
    content: &ContentSet,
    machine_class: &str,
    platform: &str,
    family: &str,
    facts: &StoredAgentFactSummary,
    capabilities: Option<&wist_contracts::capability_report::LogsCapabilities>,
    log_sources: crate::app::log_source::SourceContext<'_>,
) -> Result<(String, i64), WorkRejection> {
    let Some(template) = content.template_for(platform, Some(machine_class)) else {
        return Err(WorkRejection::Conflict(format!(
            "no work template for machine class {machine_class}"
        )));
    };
    if template.platform != platform {
        return Err(WorkRejection::Conflict(format!(
            "template {} is for {}, but the agent is {platform}",
            template.template_id, template.platform
        )));
    }
    let expansion = content
        .expand(&template.template_id, facts, log_sources)
        .map_err(WorkRejection::Conflict)?;
    let Some(work) = expansion.works.iter().find(|work| work.family == family) else {
        // 展开里没有这个面：要么它没进模板，要么选中集为空（事实不满足 / 事实没采到）。
        // 如实说清是哪种，别让人对着「没展开」猜。
        let reasons: Vec<String> = expansion
            .excluded_units
            .iter()
            .filter(|excluded| {
                content
                    .units()
                    .any(|unit| unit.unit_id == excluded.unit_id && unit.family == family)
            })
            .map(|excluded| {
                // 带上**卡在哪条条件**上：只有 `fact_not_collected` 时，运维看得出
                // “事实没采到”，却不知道是哪一条（`path_exists:` 的还是 `installed:` 的）——
                // 前者要等探测白名单下来，后者要装包或等包清单探针，处置完全不同。
                match &excluded.condition {
                    Some(condition) => {
                        format!("{}={}({condition})", excluded.unit_id, excluded.reason_code)
                    }
                    None => format!("{}={}", excluded.unit_id, excluded.reason_code),
                }
            })
            .collect();
        let detail = if reasons.is_empty() {
            format!(
                "template {} does not include family {family}",
                template.template_id
            )
        } else {
            format!("no unit selected for {family}: {}", reasons.join(", "))
        };
        return Err(WorkRejection::Conflict(detail));
    };
    materialize_spec(
        content,
        &work.selected_units,
        Some(facts),
        capabilities,
        log_sources,
    )
    .map(|spec| (spec, work.catalog_version))
}

/// 按面的**来源并集**派生 spec：curated（目录单元）+ host_config（每主机配置物化单元，D8）。
///
/// 同一平台两类并存时合并选中（例：Windows 的 `ApplicationLog` curated EvtApi 单元 +
/// 每主机自定义目录单元）；只能有一类时走对应分支。
pub fn derive_spec_with_origins(
    content: &ContentSet,
    machine_class: &str,
    platform: &str,
    family: &str,
    facts: &StoredAgentFactSummary,
    capabilities: Option<&LogsCapabilities>,
    log_sources: crate::app::log_source::SourceContext<'_>,
    custom_log_sources: &[StoredCustomLogSource],
) -> Result<(String, i64), WorkRejection> {
    let supports_host =
        content.family_supports_origin(family, wist_contracts::work::unit_origin::HOST_CONFIG);
    let curated = derive_spec(
        content,
        machine_class,
        platform,
        family,
        facts,
        capabilities,
        log_sources,
    );
    // host_config 单元目前只由自定义日志目录提供（`ApplicationLog`）。
    // `ApplicationMetrics` 的 FileMetrics 单元由指标配置入口自行物化，不走这里。
    let host_units = if family == wist_contracts::work::CUSTOM_LOG_FAMILY
        && supports_host
        && !custom_log_sources.is_empty()
    {
        materialize_custom_log_units(custom_log_sources, capabilities, log_sources.sensitivity)?
    } else {
        Vec::new()
    };
    let mut units: Vec<WorkSpecUnit> = Vec::new();
    let mut catalog_version = content.catalog_version;
    match curated {
        Ok((encoded, curated_version)) => {
            let parsed = WorkSpec::parse_any(&encoded).map_err(|err| {
                WorkRejection::Conflict(format!("failed to parse curated spec: {err}"))
            })?;
            units.extend(parsed.units);
            catalog_version = curated_version;
        }
        Err(rejection) => {
            if family == wist_contracts::work::CUSTOM_LOG_FAMILY
                && supports_host
                && custom_log_sources.is_empty()
            {
                return Err(WorkRejection::Conflict(format!(
                    "{family} 还没有采集目录：先在「日志采集」页配置至少一条 \
                     （PUT /api/v1/admin/agents/{{agent_id}}/custom-log-sources/{{source_id}}）再授权"
                )));
            }
            if host_units.is_empty() {
                return Err(rejection);
            }
            log::warn!(
                "event=CuratedFamilyDerivationFailed family={family} reason={} fallback=host_config units={}",
                rejection.message(),
                host_units.len()
            );
        }
    }
    for unit in host_units {
        if units
            .iter()
            .any(|existing| existing.unit_id == unit.unit_id)
        {
            return Err(WorkRejection::Conflict(format!(
                "duplicate unit_id {:?} across curated and host_config sources",
                unit.unit_id
            )));
        }
        units.push(unit);
    }
    if units.is_empty() {
        return Err(WorkRejection::Conflict(format!(
            "no collectable source for family {family}"
        )));
    }
    let encoded =
        encode_work_spec(&WorkSpec { units }, capabilities).map_err(WorkRejection::Conflict)?;
    Ok((encoded, catalog_version))
}

/// 用主机事实里的容器名展开容器选择器的名字维度（D4 审计）。
///
/// 只评估 `name_in` / `name_not_in`：`namespace_in` / `pod_not_in` 需要文件名里的
/// pod / namespace 身份，摘要事实里没有，仍由 agentd 在发现阶段执行；带这类维度时
/// **不展开**，避免把「未知」写成「选中/排除」。事实里没有容器名（没装 Docker /
/// 旧 agentd）时同样不展开。
///
/// 名字匹配与 agentd 的 `ContainerFilters` 同口径：**整名、大小写敏感**，排除优先。
/// 结果只作 `SelectionBasis` 审计，不保存执行参数（过滤器本身在 `WorkSpec` 里）。
pub fn expand_container_selection(
    filters: &ContainerFilters,
    container_names: &[String],
) -> Option<(Vec<String>, Vec<SelectionTargetExclusion>)> {
    use wist_contracts::local_work::collection_reason_kind::MATCH_UNSATISFIED;

    if filters.is_empty()
        || container_names.is_empty()
        || !filters.namespace_in.is_empty()
        || !filters.pod_not_in.is_empty()
        || (filters.name_in.is_empty() && filters.name_not_in.is_empty())
    {
        return None;
    }
    let mut selected = Vec::new();
    let mut excluded = Vec::new();
    for name in container_names {
        let exclude = |condition: &str| SelectionTargetExclusion {
            target: name.clone(),
            reason_code: MATCH_UNSATISFIED.to_string(),
            condition: Some(condition.to_string()),
        };
        if filters.name_not_in.iter().any(|value| value == name) {
            excluded.push(exclude("filters:name_not_in"));
        } else if !filters.name_in.is_empty() && !filters.name_in.iter().any(|value| value == name)
        {
            excluded.push(exclude("filters:name_in"));
        } else {
            selected.push(name.clone());
        }
    }
    Some((selected, excluded))
}

/// 组装选中依据（D6/D4）：与 [`derive_spec_with_origins`] / `ContentSet::expand` 同源。
///
/// 只读求值，不写库；决定权（决定人/时间）由调用方传入。
#[allow(clippy::too_many_arguments)]
pub fn build_selection_basis(
    content: &ContentSet,
    machine_class: &str,
    platform: &str,
    family: &str,
    facts: &StoredAgentFactSummary,
    log_sources: crate::app::log_source::SourceContext<'_>,
    custom_log_sources: &[StoredCustomLogSource],
    spec_encoded: &str,
    catalog_version: i64,
    mode: &str,
    decided_by: &str,
    decided_at: &str,
) -> wist_contracts::work::SelectionBasis {
    use wist_contracts::work::{SelectionBasis, SelectionExclusion, SelectionFact};

    let parsed = WorkSpec::parse_any(spec_encoded).ok();
    let selected_units: Vec<String> = parsed
        .as_ref()
        .map(|spec| spec.units.iter().map(|unit| unit.unit_id.clone()).collect())
        .unwrap_or_default();
    // D8：逐个选中单元标出来源。host_config 单元不在目录里，只能从按主机配置识别；
    // （自定义日志用 source 集；应用指标的 `file-metrics-*` 单元由指标配置物化）
    // 其余按目录单元 origin 归一（旧包缺字段按 curated）。
    let host_unit_ids: BTreeSet<String> = if family == crate::app::work::APPLICATION_METRICS_FAMILY
    {
        parsed
            .as_ref()
            .map(|spec| {
                spec.units
                    .iter()
                    .filter(|unit| {
                        unit.unit_id
                            .starts_with(crate::app::work::APPLICATION_METRICS_UNIT_PREFIX)
                    })
                    .map(|unit| unit.unit_id.clone())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        custom_log_sources
            .iter()
            .map(|source| wist_contracts::work::custom_log_unit_id(&source.source_id))
            .collect()
    };
    let selected_unit_origins: Vec<SelectionUnitOrigin> = parsed
        .as_ref()
        .map(|spec| {
            spec.units
                .iter()
                .map(|unit| {
                    let origin = if host_unit_ids.contains(&unit.unit_id) {
                        wist_contracts::work::unit_origin::HOST_CONFIG
                    } else {
                        content
                            .units()
                            .find(|candidate| candidate.unit_id == unit.unit_id)
                            .map(|candidate| {
                                if candidate.origin.trim().is_empty() {
                                    wist_contracts::work::unit_origin::CURATED
                                } else {
                                    candidate.origin.as_str()
                                }
                            })
                            .unwrap_or(wist_contracts::work::unit_origin::CURATED)
                    };
                    SelectionUnitOrigin {
                        unit_id: unit.unit_id.clone(),
                        origin: origin.to_string(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let mut required: BTreeSet<String> = parsed
        .as_ref()
        .map(|spec| {
            spec.units
                .iter()
                .map(|unit| unit.requires_privilege.clone())
                .filter(|privilege| !privilege.is_empty() && privilege != "none")
                .collect()
        })
        .unwrap_or_default();
    if required.is_empty() && !selected_units.is_empty() {
        required.insert("none".to_string());
    }

    let template = content.template_for(platform, Some(machine_class));
    let mut excluded_units = Vec::new();
    if let Some(template) = template
        && let Ok(expansion) = content.expand(&template.template_id, facts, log_sources)
    {
        let family_units: BTreeSet<&str> = content
            .units()
            .filter(|unit| unit.family == family && unit.platform == platform)
            .map(|unit| unit.unit_id.as_str())
            .collect();
        for excluded in expansion.excluded_units {
            if family_units.contains(excluded.unit_id.as_str()) {
                excluded_units.push(SelectionExclusion {
                    unit_id: excluded.unit_id,
                    reason_code: excluded.reason_code,
                    condition: excluded.condition,
                });
            }
        }
    }
    // 宿主配置来源未进 spec（能力不足被拒）也要留痕：它们不在 `expand` 的策展单元里。
    for source in custom_log_sources {
        let unit_id = wist_contracts::work::custom_log_unit_id(&source.source_id);
        if !selected_units.contains(&unit_id)
            && !excluded_units.iter().any(|item| item.unit_id == unit_id)
        {
            excluded_units.push(SelectionExclusion {
                unit_id,
                reason_code: wist_contracts::local_work::collection_reason_kind::COLLECT_NOT_READY
                    .to_string(),
                condition: None,
            });
        }
    }

    // D4：容器选择器的展开结果（选中/排除的容器标识与原因）。
    let mut selected_targets: BTreeSet<String> = BTreeSet::new();
    let mut excluded_targets: BTreeMap<String, SelectionTargetExclusion> = BTreeMap::new();
    if let Some(spec) = parsed.as_ref() {
        for unit in &spec.units {
            for source in &unit.sources {
                let Some((selected, excluded)) =
                    expand_container_selection(&source.filters, &facts.container_names)
                else {
                    continue;
                };
                for target in selected {
                    excluded_targets.remove(&target);
                    selected_targets.insert(target);
                }
                for item in excluded {
                    if !selected_targets.contains(&item.target) {
                        excluded_targets.entry(item.target.clone()).or_insert(item);
                    }
                }
            }
        }
    }

    let mut facts_used = Vec::new();
    let mut push_fact = |source: &str, key: &str, value: &str| {
        facts_used.push(SelectionFact {
            source: source.to_string(),
            key: key.to_string(),
            value: value.to_string(),
        });
    };
    for value in &facts.process_executables {
        push_fact("process", "executable", value);
    }
    for value in &facts.packages {
        push_fact("package", "name", value);
    }
    for value in &facts.listen_ports {
        push_fact("listen_port", "port", value);
    }
    for value in &facts.present_paths {
        push_fact("resource", "path", value);
    }
    for value in &facts.service_units {
        push_fact("resource", "service_unit", value);
    }
    for value in &facts.container_names {
        push_fact("resource", "container", value);
    }

    SelectionBasis {
        mode: mode.to_string(),
        catalog_version,
        catalog_origin: content.catalog_origin.clone(),
        template_id: template.map(|template| template.template_id.clone()),
        template_version: template.map(|template| template.template_version),
        facts_used,
        selected_units,
        selected_unit_origins,
        excluded_units,
        selected_targets: selected_targets.into_iter().collect(),
        excluded_targets: excluded_targets.into_values().collect(),
        required_privileges: required.into_iter().collect(),
        decided_by: decided_by.to_string(),
        decided_at: decided_at.to_string(),
    }
}

/// 批量重算的结果：`(面 -> (spec, catalog_version), 面 -> 裁不出来的原因)`。
///
/// 单独起名是为了让 [`derive_family_specs`] 的签名能读（也不再触发 `type_complexity`）。
pub(crate) type FamilySpecs = (BTreeMap<String, (String, i64)>, BTreeMap<String, String>);

/// 一次展开，算出**指定几个面**的 spec（给「自动开的面跟着事实改」用）。
///
/// 为什么必须成批：[`derive_spec`] 每次都要把整份模板展开一遍。一台机器十几个基线面，
/// 逐个调用就是十几次展开 + 十几套取数 —— 而展开结果本来就按面分好了组。
///
/// 返回 `(specs, skipped)`：
///   * `specs`：`面 -> (spec, catalog_version)`，只有**选中集非空**的面在里面；
///   * `skipped`：`面 -> 原因`，给排障看（这台机器的事实现在裁不出这个面 / 单元不存在）。
///
/// 只有「取不到模板」或「展开失败」才整体 `Err`：单个面裁不出来不该连坐其它面 ——
/// 一个面的日志目录没了，不该让别的面也停止跟着事实改。
pub(crate) fn derive_family_specs(
    content: &ContentSet,
    machine_class: &str,
    platform: &str,
    families: &BTreeSet<String>,
    facts: &StoredAgentFactSummary,
    capabilities: Option<&LogsCapabilities>,
    log_sources: crate::app::log_source::SourceContext<'_>,
    custom_log_sources: &[StoredCustomLogSource],
) -> Result<FamilySpecs, WorkRejection> {
    let Some(template) = content.template_for(platform, Some(machine_class)) else {
        return Err(WorkRejection::Conflict(format!(
            "no work template for machine class {machine_class}"
        )));
    };
    if template.platform != platform {
        return Err(WorkRejection::Conflict(format!(
            "template {} is for {}, but the agent is {platform}",
            template.template_id, template.platform
        )));
    }
    let expansion = content
        .expand(&template.template_id, facts, log_sources)
        .map_err(WorkRejection::Conflict)?;

    let mut specs = BTreeMap::new();
    let mut skipped = BTreeMap::new();
    for family in families {
        let supports_host =
            content.family_supports_origin(family, wist_contracts::work::unit_origin::HOST_CONFIG);
        let mut units: Vec<WorkSpecUnit> = Vec::new();
        let mut catalog_version = content.catalog_version;
        let mut curated_reason: Option<String> = None;
        match expansion.works.iter().find(|work| &work.family == family) {
            Some(work) => match materialize_spec(
                content,
                &work.selected_units,
                Some(facts),
                capabilities,
                log_sources,
            ) {
                Ok(encoded) => match WorkSpec::parse_any(&encoded) {
                    Ok(parsed) => {
                        units.extend(parsed.units);
                        catalog_version = work.catalog_version;
                    }
                    Err(err) => {
                        curated_reason = Some(format!("failed to parse curated spec: {err}"));
                    }
                },
                Err(rejection) => curated_reason = Some(rejection.message().to_string()),
            },
            None => curated_reason = Some("no unit selected".to_string()),
        }
        let host_units = if family == wist_contracts::work::CUSTOM_LOG_FAMILY
            && supports_host
            && !custom_log_sources.is_empty()
        {
            match materialize_custom_log_units(
                custom_log_sources,
                capabilities,
                log_sources.sensitivity,
            ) {
                Ok(units) => units,
                Err(rejection) => {
                    skipped.insert(family.clone(), rejection.message().to_string());
                    continue;
                }
            }
        } else {
            Vec::new()
        };
        let mut duplicate_unit: Option<String> = None;
        for unit in host_units {
            if units
                .iter()
                .any(|existing| existing.unit_id == unit.unit_id)
            {
                duplicate_unit = Some(unit.unit_id);
                break;
            }
            units.push(unit);
        }
        if let Some(unit_id) = duplicate_unit {
            skipped.insert(
                family.clone(),
                format!("duplicate unit_id {unit_id:?} across curated and host_config sources"),
            );
            continue;
        }
        if units.is_empty() {
            let reason = if family == wist_contracts::work::CUSTOM_LOG_FAMILY
                && supports_host
                && custom_log_sources.is_empty()
            {
                format!("{family} 还没有采集目录：先在「日志采集」页配置至少一条再授权")
            } else {
                curated_reason.unwrap_or_else(|| "no unit selected".to_string())
            };
            skipped.insert(family.clone(), reason);
            continue;
        }
        if let Some(reason) = curated_reason.as_deref() {
            log::warn!(
                "event=CuratedFamilyDerivationFailed family={family} reason={reason} fallback=host_config units={}",
                units.len()
            );
        }
        match encode_work_spec(&WorkSpec { units }, capabilities) {
            Ok(spec) => {
                specs.insert(family.clone(), (spec, catalog_version));
            }
            Err(reason) => {
                skipped.insert(family.clone(), reason);
            }
        }
    }
    Ok((specs, skipped))
}

/// 目录版本对齐（`POST /api/v1/admin/knowledge/locks:reconcile`）看到的**范围关系**。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeRelation {
    /// spec 语义一致，只是锁在旧目录版本号上。
    Same,
    /// 新范围是旧范围的严格子集（少采 / 降权），可自动应用。
    Narrowed,
    /// 范围有任何新增或改写（新增单元/来源、权限升级、规则/能力变化等）：
    /// 采集范围是合规边界，必须人确认，不能自动扩大。
    Expanded,
}

/// 旧/新 `WorkSpec` 的对比结果（dry-run 展示与落地判定共用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeDiff {
    pub relation: ScopeRelation,
    pub added_units: Vec<String>,
    pub removed_units: Vec<String>,
    pub changed_units: Vec<String>,
}

/// 比较两份 `WorkSpec`：等价 / 收窄 / 扩张。
///
/// 口径刻意保守：只有「新单元是旧单元的子集，且共享单元的权限不升、规则与能力不变、
/// 来源集合不增」才算收窄；其它任何变化（新增单元、新增或改写来源、权限升级、
/// 规则/能力变化）都算扩张 —— 采集范围是合规边界，自动对齐不能悄悄放大。
///
/// 返回 `Err` 仅当旧/新 spec 解析失败：旧 spec 损坏的工作应保留原样并报给人，
/// 而不是被当成空工作或直接覆盖。
pub fn classify_scope(old_spec: &str, new_spec: &str) -> Result<ScopeDiff, String> {
    let mut old =
        WorkSpec::parse_any(old_spec).map_err(|err| format!("旧 spec 解析失败：{err}"))?;
    let mut new =
        WorkSpec::parse_any(new_spec).map_err(|err| format!("新 spec 解析失败：{err}"))?;
    // 敏感度元数据（v3）不是采集范围：只看策略变化不能判成 `expanded`。
    for unit in &mut old.units {
        unit.sensitivity = None;
    }
    for unit in &mut new.units {
        unit.sensitivity = None;
    }
    if old == new {
        return Ok(ScopeDiff {
            relation: ScopeRelation::Same,
            added_units: Vec::new(),
            removed_units: Vec::new(),
            changed_units: Vec::new(),
        });
    }

    let old_units: BTreeMap<&str, &WorkSpecUnit> = old
        .units
        .iter()
        .map(|unit| (unit.unit_id.as_str(), unit))
        .collect();
    let new_units: BTreeMap<&str, &WorkSpecUnit> = new
        .units
        .iter()
        .map(|unit| (unit.unit_id.as_str(), unit))
        .collect();

    let mut added_units: Vec<String> = new_units
        .keys()
        .filter(|id| !old_units.contains_key(*id))
        .map(|id| (*id).to_string())
        .collect();
    added_units.sort();
    let mut removed_units: Vec<String> = old_units
        .keys()
        .filter(|id| !new_units.contains_key(*id))
        .map(|id| (*id).to_string())
        .collect();
    removed_units.sort();

    let mut changed_units = Vec::new();
    let mut narrowed = false;
    let mut expanded = !added_units.is_empty();
    for (unit_id, new_unit) in &new_units {
        let Some(old_unit) = old_units.get(unit_id) else {
            continue;
        };
        let mut changed = false;
        if old_unit.capability != new_unit.capability || old_unit.rule_ref != new_unit.rule_ref {
            changed = true;
        }
        match (
            privilege_rank(&old_unit.requires_privilege),
            privilege_rank(&new_unit.requires_privilege),
        ) {
            (Some(old_rank), Some(new_rank)) if new_rank > old_rank => changed = true,
            (Some(old_rank), Some(new_rank)) if new_rank < old_rank => narrowed = true,
            (Some(_), Some(_)) => {}
            _ if old_unit.requires_privilege != new_unit.requires_privilege => changed = true,
            _ => {}
        }

        // 来源按**多重集合**比较：新来源必须在旧来源里出现过，缺一个就是扩源/改写；
        // 旧来源多出来的部分才是收窄。
        let mut remaining: Vec<&WorkSpecSource> = old_unit.sources.iter().collect();
        let mut added_source = false;
        for source in &new_unit.sources {
            if let Some(position) = remaining
                .iter()
                .position(|old_source| *old_source == source)
            {
                remaining.remove(position);
            } else {
                added_source = true;
            }
        }
        if added_source {
            changed = true;
        } else if !remaining.is_empty() {
            narrowed = true;
        }
        if changed {
            changed_units.push((*unit_id).to_string());
            expanded = true;
        }
    }
    changed_units.sort();
    let relation = if expanded {
        ScopeRelation::Expanded
    } else if narrowed || !removed_units.is_empty() {
        ScopeRelation::Narrowed
    } else {
        // 仅顺序等序列化差异，语义上仍是同一份工作。
        ScopeRelation::Same
    };
    Ok(ScopeDiff {
        relation,
        added_units,
        removed_units,
        changed_units,
    })
}

/// 权限等级：`none < root < fda`；未知取值不猜，交给调用方按「变了 = 需确认」处理。
fn privilege_rank(value: &str) -> Option<u8> {
    match value.trim() {
        "none" => Some(0),
        "root" => Some(1),
        "fda" => Some(2),
        _ => None,
    }
}

/// 容器过滤器的**减法维度**：缺能力时去掉该维度是安全的（只会多采，不会少采）。
///
/// 入参是 `missing_log_capabilities` 的形状（`filters:<维度名>`）。
/// 与包含式维度相对：去掉 `*_in` 等于全收，与策展意图相反，所以仍然裁源。
fn is_subtractive_filter_dimension(missing: &str) -> bool {
    let Some(dimension) = missing.strip_prefix("filters:") else {
        return false;
    };
    dimension == wist_contracts::work::FILTER_POD_NOT_IN
        || dimension == wist_contracts::work::FILTER_NAME_NOT_IN
}

/// 自定义采集目录（`ApplicationLog` 面）的常驻工作 id。
///
/// 与其它常驻工作同一口径：一台机器的一个面就一份工作，用确定性 id 让「改一份已有的配置」
/// 天然幂等（与 `admin_ops::standing_work_id` 同一个拼法）。
pub fn custom_log_work_id(agent_id: &str) -> String {
    format!(
        "work-{agent_id}-{}",
        wist_contracts::work::CUSTOM_LOG_FAMILY
    )
}

/// 把一台主机的**自定义采集目录**物化成工作参数。
///
/// 与知识库单元不同：这里没有目录条目，来源全部来自 per-agent 配置（管理 API）。
/// 能力裁剪与 `materialize_spec` 同一条口径：
///   * `suffixes` / 新读法缺失 → **裁源**（去掉后缀等于整个目录都采，是放大采集面）；
///   * `drop_if_contains` 是减法维度，缺了就去掉字段降级（少采不如多采）。
///
/// `capabilities = None`（从未上报）按「加法能力缺失」算 —— 否则带 `suffixes` 的 spec
/// 落到旧 agentd 会被 `deny_unknown_fields` 整份拒收，而页面还显示“已下发”。
///
/// 返回值永远是 `Some(spec)` 或 `Err`：没有可用来源时返回 `Err`，调用方据此**撤销**工作，
/// 而不是发一份空 spec（`Ok(None)` 只是历史形状，本函数不会返回）。
/// 把自定义采集目录物化成 `host_config` 单元（不编码、不决定来源合并）。
pub fn materialize_custom_log_units(
    sources: &[StoredCustomLogSource],
    capabilities: Option<&LogsCapabilities>,
    sensitivity: crate::app::sensitivity::SensitivityResolver<'_>,
) -> Result<Vec<WorkSpecUnit>, WorkRejection> {
    // 一个来源一个单元：`input_id = work-{family}-{unit}` 才会稳定 —— 同一单元里增删
    // 一条来源会让其它来源的 `input_id` 变（后缀序号/无后缀），checkpoint 就接不回原位置。
    let mut kept: Vec<(String, WorkSpecSource)> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    for source in sources {
        let mut candidate = source.work_spec_source();
        // `None`（从未上报能力）也按「加法能力缺失」算：`.suffixes` 等新字段落到旧 agentd
        // 会被 `deny_unknown_fields` 整份拒收，不能靠“不知道”蒙过去。
        let gaps = source.capability_gaps(capabilities);
        // 减法维度先降级：去掉字段继续采，而不是把这条来源砍掉（与 `materialize_spec` 一致）。
        if gaps
            .iter()
            .any(|item| item.starts_with("drop_if_contains:"))
        {
            candidate.drop_if_contains.clear();
        }
        let remaining: Vec<String> = gaps
            .into_iter()
            .filter(|item| !item.starts_with("drop_if_contains:"))
            .collect();
        if !remaining.is_empty() {
            rejected.push(format!("{}: {}", source.source_id, remaining.join(", ")));
            continue;
        }
        kept.push((source.source_id.clone(), candidate));
    }
    if kept.is_empty() {
        let detail = if rejected.is_empty() {
            "no custom log source configured".to_string()
        } else {
            format!(
                "this agent does not declare capabilities for [{}]",
                rejected.join("; ")
            )
        };
        return Err(WorkRejection::Conflict(format!(
            "no collectable custom log source: {detail}"
        )));
    }
    let unit_sensitivity = sensitivity.resolve_family(
        wist_contracts::work::CUSTOM_LOG_FAMILY,
        wist_contracts::work::capability::COLLECT_LOGS,
    );
    Ok(kept
        .into_iter()
        .map(|(source_id, candidate)| WorkSpecUnit {
            unit_id: wist_contracts::work::custom_log_unit_id(&source_id),
            capability: wist_contracts::work::capability::COLLECT_LOGS.to_string(),
            // 采原文不需要解析规则：数据面今天没有本面规则时走通用 `raw_log` 旁路
            // （D8 配套：raw_log 规则保留 family/unit）。
            rule_ref: "agent_uplink".to_string(),
            // 读不读得到是文件系统事实，由 agentd 报读失败；这里不写死 root。
            requires_privilege: "none".to_string(),
            sources: vec![candidate],
            sensitivity: Some(unit_sensitivity.clone()),
        })
        .collect())
}

pub fn materialize_custom_log_spec(
    sources: &[StoredCustomLogSource],
    capabilities: Option<&LogsCapabilities>,
    sensitivity: crate::app::sensitivity::SensitivityResolver<'_>,
) -> Result<Option<String>, WorkRejection> {
    let units = materialize_custom_log_units(sources, capabilities, sensitivity)?;
    encode_work_spec(&WorkSpec { units }, capabilities)
        .map(Some)
        .map_err(WorkRejection::Conflict)
}

/// 把选中的单元**物化**成工作参数（`spec` 的内容）。
///
/// 为什么要物化而不是只存一串 `unit_id`：agentd 拿到工作要能直接照做，
/// 而「采什么（来源）」与「用什么规则解析（`rule_ref`）」只存在网关的采集目录里。
/// 详见 `wist_contracts::work::WorkSpec` 的注释。
///
/// `facts` 有值时按「已探测且不存在」裁剪显式路径来源；`None` 用于人工手写 spec
/// （运维显式点名，应当看得见失败，而不是被网关静默删掉）。
///
/// `capabilities` 有值时（agent 报过能力清单，D7）再按「这台机器真能不能采」裁剪：
/// 没声明的形态/导出器会被剔掉，并在拒绝文案里点名缺了什么 —— 否则就是「派下去 → agent 报
/// unsupported → 这个面静默没数据」。`None`（旧 agentd 没报）**不做能力裁剪**：
/// 那时“不知道”不等于“不会”，退回契约判据（与 D7 之前一致）。
///
/// 两类**减法**不裁源（去掉只会多采，不会少采）：
///   * `drop_if_contains` 不支持/未上报 → 去掉字段继续采（上送量变大，而不是面消失）；
///   * 容器过滤器的 `pod_not_in` / `name_not_in` 维度缺失 → 去掉该维度继续采
///     （见 [`is_subtractive_filter_dimension`]）。
///
/// 其余新增**字段/维度**仍裁源：旧 agentd 收到未知字段会 `deny_unknown_fields` 拒收整份 spec；
/// 包含式维度（`namespace_in` / `name_in`）去掉等于全采 —— 两种都不能替策展做决定。
fn materialize_spec(
    content: &ContentSet,
    unit_ids: &[String],
    facts: Option<&StoredAgentFactSummary>,
    capabilities: Option<&wist_contracts::capability_report::LogsCapabilities>,
    log_sources: crate::app::log_source::SourceContext<'_>,
) -> Result<String, WorkRejection> {
    let mut units = Vec::with_capacity(unit_ids.len());
    let mut absent: BTreeSet<String> = BTreeSet::new();
    let mut unresolved: BTreeSet<String> = BTreeSet::new();
    let mut unsupported: BTreeSet<String> = BTreeSet::new();
    let mut degraded: BTreeSet<String> = BTreeSet::new();
    for unit_id in unit_ids {
        let Some(unit) = content.units().find(|unit| unit.unit_id == *unit_id) else {
            // 展开出来的单元不在目录里 —— 这是网关自己的不变式被破坏，
            // 不能当无事发生发出去（工作参数里的单元必须是能落地的真单元）。
            return Err(WorkRejection::Conflict(format!(
                "selected unit {unit_id:?} is not in the collection catalog"
            )));
        };
        // 知识库声明的最低 agentd：**在这里也拦一道**。
        //
        // 为什么不能只靠 `expand`：手写 spec（`validate_spec`）**不走 expand** ——
        // 少了这一步，运维显式点名一个单元就能绕过版本闸门，把旧 agent 接不了的来源派下去。
        // `materialize_spec` 是两条路的**唯一汇合点**，所以闸门放在这里。
        if let Some(required) = unit.min_agentd_version.as_deref()
            && !crate::app::agent_version::meets_minimum(log_sources.agent_version, required)
        {
            // 只有“手写 spec 点名了一个过旧的单元”才会走到这里（展开路径已经先筛掉了），
            // 所以这行不吵；但排障时它就是那个答案。
            log::warn!(
                "event=GrantAgentdTooOld unit={unit_id} required={required} current={}",
                log_sources.agent_version.unwrap_or("unknown")
            );
            return Err(WorkRejection::Conflict(format!(
                "unit {unit_id}: agent_too_old (需要 agentd ≥ {required}，当前 {})",
                log_sources.agent_version.unwrap_or("未上报")
            )));
        }
        if let Some(maximum) = unit.max_agentd_version.as_deref()
            && !crate::app::agent_version::meets_maximum(log_sources.agent_version, maximum)
        {
            log::warn!(
                "event=GrantAgentdTooNew unit={unit_id} maximum={maximum} current={}",
                log_sources.agent_version.unwrap_or("unknown")
            );
            return Err(WorkRejection::Conflict(format!(
                "unit {unit_id}: agent_too_new (旧单元只支持 agentd ≤ {maximum}，当前 {})",
                log_sources.agent_version.unwrap_or("未上报")
            )));
        }
        // 与预检**同一份**判据（`expand` 里也是它）：字面值按实测裁掉不存在的，
        // `from_dir` 按实例展开。两处各写一套，就会「预检说可以、授权却拒绝」。
        let resolved = crate::app::log_source::resolve_unit_sources(unit, facts, log_sources);
        absent.extend(resolved.absent.iter().cloned());
        unresolved.extend(resolved.unresolved.iter().cloned());
        let mut sources = Vec::with_capacity(resolved.sources.len());
        for source in &resolved.sources {
            // 先拼成 wire 形态：能力判据看的就是**将要发出去的那条来源**
            // （字段一字不差，避免“按目录字段判、发出去却多带一个字段”）。
            let mut candidate = WorkSpecSource {
                file_metrics: None,
                event_filter: source.event_filter.clone(),
                kind: source.kind.clone(),
                target: source.target.clone(),
                // 「怎么读这条来源」跟工作内容一起发出去：agentd 不该自己去猜文件格式，
                // 策展在目录里已经知道并声明了。
                multiline: source.multiline.clone(),
                // 选源排除项同样属于「这份采集面不该采什么」，跟着单元走。
                exclude_globs: source.exclude_globs.clone(),
                // 文件名后缀也是选源结论（目录里哪些算日志），且是**加法**：
                // 旧 agent 不认识时不能去掉字段降级（那等于整个目录都采），只能裁源。
                suffixes: source.suffixes.clone(),
                // W2 的结构化选源同理：namespace / pod 的选择是策展结论，不是 agent 本地偏好。
                filters: source.filters.clone(),
                // W4 的噪音行子串：同属“这份采集面不该采什么”，跟单元一起走。
                drop_if_contains: source.drop_if_contains.clone(),
            };
            // `drop_if_contains` 是**减法**（只减少上送量）：agent 不认识时**去掉这个字段**
            // 继续采，而不是把整条来源裁掉 —— 后者会让 `linux-auth-session` 这种
            // “两条来源都带过滤器”的面在老 agent 上直接不可授权（少采变成不采）。
            if !candidate.drop_if_contains.is_empty()
                && !declares_noise_filter(capabilities, DROP_IF_CONTAINS_SUBSTRING)
            {
                candidate.drop_if_contains.clear();
                degraded.insert(source.target.clone());
            }
            // D7：agent 报了能力清单就按它裁剪；没报（None）就退回契约判据。
            if let Some(capabilities) = capabilities
                && let Some(missing) =
                    wist_contracts::work::missing_log_capabilities(&candidate, capabilities)
                && !missing.is_empty()
            {
                // 缺的**全是减法维度**（`pod_not_in` / `name_not_in`）→ 去掉这些维度继续采。
                // 有任一包含式维度缺失 → 仍然裁源（去掉等于全收，不能替策展做这个决定）。
                if missing
                    .iter()
                    .any(|dimension| !is_subtractive_filter_dimension(dimension))
                {
                    // 文案形状：`<来源>: <缺的能力>`。外层统一加“这台 agent 没声明能力”的帽子，
                    // 避免“agent 未声明 …”这种中英混排套在英文句子里的双层括号。
                    unsupported.insert(format!("{}: {}", source.target, missing.join(", ")));
                    continue;
                }
                for dimension in &missing {
                    match dimension.strip_prefix("filters:") {
                        Some(wist_contracts::work::FILTER_POD_NOT_IN) => {
                            candidate.filters.pod_not_in.clear();
                        }
                        Some(wist_contracts::work::FILTER_NAME_NOT_IN) => {
                            candidate.filters.name_not_in.clear();
                        }
                        _ => {}
                    }
                }
                degraded.insert(source.target.clone());
            }
            sources.push(candidate);
        }
        if sources.is_empty() {
            // 整条单元都被裁掉：不把「零来源的单元」发下去
            // （agentd 会建一个永远空转、每轮报路径不存在的 input）。
            continue;
        }
        units.push(WorkSpecUnit {
            unit_id: unit.unit_id.clone(),
            capability: unit.capability.clone(),
            rule_ref: unit.rule_ref.clone(),
            requires_privilege: unit.requires_privilege.clone(),
            sources,
            sensitivity: Some(log_sources.sensitivity.resolve_unit(unit)),
        });
    }
    if units.is_empty() {
        // 两种“没来源”的原因分开写：一个是“这台机器上确实没有”（探测过且不存在），
        // 另一个是“这台机器的 agent 不会采”（能力清单里没声明）。合并成一句话
        // 会让人把后者当成前者去查文件。
        let mut reasons = Vec::new();
        if !absent.is_empty() {
            reasons.push(format!(
                "explicit paths absent on this agent ({})",
                absent.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        if !unsupported.is_empty() {
            reasons.push(format!(
                "agent does not declare capabilities for [{}]",
                unsupported.into_iter().collect::<Vec<_>>().join("; ")
            ));
        }
        // 两类「没解析出来」的原因**必须分开说**：日志目录没找到（去查日志源）
        // 与全流量面没指定网卡（去 Agent 详情里配）是两种完全不同的下一步操作。
        let (flow_unset, log_unresolved): (Vec<_>, Vec<_>) = unresolved
            .into_iter()
            .partition(|item| item.starts_with("InterfaceFlow:"));
        if !flow_unset.is_empty() {
            reasons.push(format!(
                "full-traffic plane has no interface configured on this agent [{}]\
                 （在 Agent 详情里指定网卡；目录里的 `platform` 由平台按主机落实）",
                flow_unset.join(", ")
            ));
        }
        if !log_unresolved.is_empty() {
            reasons.push(format!(
                "log source not resolved for [{}]（服务在，但找不到它的日志目录 —— \
                 先配人工覆盖，或开受限搜索）",
                log_unresolved.join(", ")
            ));
        }
        if reasons.is_empty() {
            reasons.push("no source".to_string());
        }
        return Err(WorkRejection::Conflict(format!(
            "no collectable source for units {unit_ids:?}: {}",
            reasons.join("; ")
        )));
    }
    // 部分裁剪不能静默：单元还在，但其中某条来源被剔了 —— 不记一行，
    // 运维只会看到“这个面怎么少了一半数据”。探测裁剪（absent）是既有行为，这里只补 D7 这条。
    if !unsupported.is_empty() {
        log::info!(
            "event=WorkSourceDropped reason=capability units={:?} sources={:?}",
            unit_ids,
            unsupported
        );
    }
    // 降级也不能静默：来源还在、但噪音过滤被去掉了 —— 上送量会变大，运维要能对账。
    if !degraded.is_empty() {
        log::info!(
            "event=WorkSourceDegraded reason=drop_if_contains units={:?} sources={:?}",
            unit_ids,
            degraded
        );
    }
    encode_work_spec(&WorkSpec { units }, capabilities).map_err(WorkRejection::Conflict)
}

/// 按 agent 能力协商出的 WorkSpec schema 版本编码（D5）：
/// 上报了 v2 的 agent 收强类型；其余（含旧 agent 未上报）一律发 v1 平铺。
///
/// v1 服务窗口见 `wist_contracts::work` 的下线窗口注释（计划 contracts 0.24 /
/// gateway 0.90 / agentd 0.73 删除）。
fn encode_work_spec(
    spec: &WorkSpec,
    capabilities: Option<&LogsCapabilities>,
) -> Result<String, String> {
    let schema = if capabilities.is_some_and(|caps| {
        caps.supports_work_spec_schema(wist_contracts::work::WORK_SPEC_SCHEMA_VERSION_V3)
    }) {
        wist_contracts::work::WORK_SPEC_SCHEMA_VERSION_V3
    } else if capabilities.is_some_and(|caps| {
        caps.supports_work_spec_schema(wist_contracts::work::WORK_SPEC_SCHEMA_VERSION_V2)
    }) {
        wist_contracts::work::WORK_SPEC_SCHEMA_VERSION_V2
    } else {
        wist_contracts::work::WORK_SPEC_SCHEMA_VERSION_V1
    };
    spec.encode_for_schema(schema)
        .map_err(|err| format!("failed to encode work spec ({schema}): {err}"))
}

/// 这台 agent 是否声明了某项噪音行丢弃能力。
///
/// `None`（没报能力清单）时按**不支持**处理：这个字段是减法、忽略它只会多采，
/// 而发过去会让 pre-D7 的 agentd 因 `deny_unknown_fields` **整份拒收**（连别的面一起停）。
fn declares_noise_filter(capabilities: Option<&LogsCapabilities>, mode: &str) -> bool {
    capabilities.is_some_and(|caps| caps.drop_if_contains.iter().any(|value| value == mode))
}

/// 校验人工给定的 `spec`：**逐条**必须是该面在该平台上的目录单元。
///
/// 允许手写是为了微调，但微调不等于可以凭空写 —— 不在目录里的单元落不了数据面规则，
/// 收下来只会在几小时后变成一条无人能解释的「采集不到数据」。
pub fn validate_spec(
    content: &ContentSet,
    platform: &str,
    family: &str,
    requested_spec: &str,
    capabilities: Option<&LogsCapabilities>,
    log_sources: crate::app::log_source::SourceContext<'_>,
) -> Result<(String, i64), WorkRejection> {
    let mut selected = Vec::new();
    for token in requested_spec
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        let Some(unit) = content.units().find(|unit| unit.unit_id == token) else {
            return Err(WorkRejection::BadRequest(format!(
                "spec unit {token:?} is not in the collection catalog"
            )));
        };
        if unit.family != family || unit.platform != platform {
            return Err(WorkRejection::BadRequest(format!(
                "spec unit {token:?} belongs to {} on {}, not to {family} on {platform}",
                unit.family, unit.platform
            )));
        }
        selected.push(token.to_string());
    }
    if selected.is_empty() {
        return Err(WorkRejection::BadRequest(
            "spec must name at least one collection unit (或留空，由网关按事实展开)".to_string(),
        ));
    }
    // 人工手写的 spec **不按事实裁剪**（运维显式点名的路径要“看得见失败”，`facts` 传 None）；
    // 但**能力裁剪照做**：能力不匹配的后果不是“这个文件采不到”，而是 agentd
    // `deny_unknown_fields` **整份拒收**（连没点名的那几个面一起停）。
    materialize_spec(content, &selected, None, capabilities, log_sources)
        .map(|spec| (spec, content.catalog_version))
}

/// 定出这次授权的期望版本。
///
/// 不给 `plan_version` 就由网关 +1（模型的口径：网关每次改动 +1）；
/// 给了就必须**往前**走 —— 允许指定是为了让调用方对齐外部记录，
/// 但回退版本号会让「Agent 手上是哪一版」这个问题失去意义。
pub fn next_plan_version(
    existing: Option<i64>,
    requested: Option<i64>,
) -> Result<i64, WorkRejection> {
    let current = existing.unwrap_or(0);
    match requested {
        None => Ok(current + 1),
        Some(version) if version <= current => Err(WorkRejection::Conflict(format!(
            "plan_version {version} does not advance the current version {current}"
        ))),
        Some(version) => Ok(version),
    }
}

/// 暂停一份一次性工作（返回改写后的落库形状）。
///
/// 只有「可中断 + 正在做」才允许：别的组合一律拒绝，并说清是哪一条不满足。
pub fn pause_one_shot(
    stored: &StoredOneShotWork,
    now: &str,
) -> Result<StoredOneShotWork, WorkRejection> {
    let work = &stored.work;
    if !work.interruptible {
        return Err(WorkRejection::Conflict(format!(
            "one-shot work {} is not interruptible; refusing to pause a running \
             uninterruptible action",
            work.work_id
        )));
    }
    if !matches!(work.status.as_str(), "accepted" | "running") {
        return Err(WorkRejection::Conflict(format!(
            "one-shot work {} is {}; only accepted/running work can be paused",
            work.work_id, work.status
        )));
    }
    let mut paused = stored.clone();
    paused.pre_pause_status = Some(work.status.clone());
    paused.work.status = "paused".to_string();
    paused.work.paused_at = Some(now.to_string());
    Ok(paused)
}

/// 恢复一份被暂停的一次性工作：回到暂停前的状态，并把本次暂停时长计入累计。
///
/// 「累计暂停秒数」不是装饰：它是「暂停期间不消耗执行预算」这条规矩的**唯一依据**，
/// 没有它就只能靠信任。
pub fn resume_one_shot(
    stored: &StoredOneShotWork,
    now_ms: i64,
) -> Result<StoredOneShotWork, WorkRejection> {
    let work = &stored.work;
    if work.status != "paused" {
        return Err(WorkRejection::Conflict(format!(
            "one-shot work {} is {}; only paused work can be resumed",
            work.work_id, work.status
        )));
    }
    let previous = stored
        .pre_pause_status
        .clone()
        .unwrap_or_else(|| "running".to_string());
    let paused_seconds = match work.paused_at.as_deref().and_then(parse_epoch_millis) {
        Some(paused_at_ms) => ((now_ms - paused_at_ms).max(0)) / 1000,
        // 没有暂停起点就记 0：宁可少记，也不猜一个时长写进审计。
        None => 0,
    };
    let mut resumed = stored.clone();
    resumed.work.status = previous;
    resumed.work.paused_at = None;
    resumed.work.paused_total_seconds += paused_seconds;
    resumed.pre_pause_status = None;
    Ok(resumed)
}

/// 解析 RFC3339 时间戳为毫秒；解析不了返回 `None`（调用方不猜）。
fn parse_epoch_millis(raw: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|value| value.timestamp_millis())
}

/// 一次性工作的落库清单里的 `completed_steps` 与 `current_step` 一致性：
/// 断点必须落在已完成步骤之后，不能在里头（否则恢复就是把做过的再做一遍）。
pub fn check_resume_breakpoint(work: &OneShotWork) -> Result<(), WorkRejection> {
    // 断点不能落在已完成步骤里：否则恢复就是把做过的再做一遍。
    if let (Some(current), false) = (
        work.current_step.as_deref(),
        work.completed_steps.is_empty(),
    ) && work.completed_steps.iter().any(|step| step == current)
    {
        return Err(WorkRejection::Conflict(format!(
            "current_step {current:?} is already in completed_steps"
        )));
    }
    Ok(())
}

/// 一次性工作的**到期判定**：到了该终结的时点就给出终态，否则 `None`。
///
/// 两条约束各自独立、任一先到即终结（照模型 `OneShotWork`）：
///
///   * `deadline_at` —— 绝对截止，**暂停也照走** → `expired`；
///   * `timeout_seconds` —— 执行预算，**暂停期间不计** → `timed_out`。
///
/// 两条都到点时记 `expired`：业务截止比执行预算更硬。
///
/// 为什么要有这一步：网关是**唯一**同时知道「现在」与这两条业务约束的地方。没有它，
/// 一件卡住的活（agent 掉线、升级器僵住）会在页面上永远显示「执行中」——
/// 而「它没成」这个结论只存在于终态里。
///
/// 预算的**起算点**取 `scheduled_at`（计划开始时间；授权时缺省即当下），并减掉暂停时长
/// （含仍在进行的那次）。这是现有字段里最接近「开始执行」的锚点 —— 要精确到「agent 真正
/// 开跑」得让它报开始时间，而它现在只报结果。代价是 `dispatched` → `accepted` 那段往返
/// 要吃掉预算；方向保守（宁可早判超时），且分钟级预算下可忽略。
///
/// 时间戳解析不了就不判（上游已校验格式，这里是防御）：截止与预算两条互不牵连。
pub fn overdue_terminal_status(work: &OneShotWork, now_ms: i64) -> Option<&'static str> {
    if !work.is_outstanding() {
        return None;
    }
    if let Some(deadline_ms) = parse_epoch_millis(&work.deadline_at)
        && now_ms >= deadline_ms
    {
        return Some("expired");
    }
    let start_ms = parse_epoch_millis(&work.scheduled_at)?;
    let mut paused_seconds = work.paused_total_seconds;
    if let Some(paused_at_ms) = work.paused_at.as_deref().and_then(parse_epoch_millis) {
        // 正暂停着：这一段还没计进 paused_total_seconds，得一并减掉，
        // 否则「暂停期间不消耗预算」在超时判定里就不成立。
        paused_seconds += (now_ms - paused_at_ms).max(0) / 1000;
    }
    let consumed_seconds = (now_ms - start_ms).max(0) / 1000 - paused_seconds;
    if consumed_seconds >= work.timeout_seconds {
        return Some("timed_out");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::{StoredCustomLogSource, StoredOneShotWork};
    use wist_contracts::capability_report::LogsCapabilities;
    use wist_contracts::work::{
        FILE_INPUT_ABSOLUTE_PATH, FILE_INPUT_GLOB, SUFFIX_MODE_LITERAL, custom_log_unit_id,
    };

    // 多数用例只关心「摘哪些单元 / spec 形状」，不涉及日志源定位（L1 之前没有候选数据）。
    // 本地同名包装给了空的 `SourceContext`，让用例的意图不被七个参数淹没。
    fn derive_spec(
        content: &ContentSet,
        machine_class: &str,
        platform: &str,
        family: &str,
        facts: &StoredAgentFactSummary,
        capabilities: Option<&LogsCapabilities>,
    ) -> Result<(String, i64), WorkRejection> {
        super::derive_spec(
            content,
            machine_class,
            platform,
            family,
            facts,
            capabilities,
            Default::default(),
        )
    }

    fn validate_spec(
        content: &ContentSet,
        platform: &str,
        family: &str,
        requested_spec: &str,
        capabilities: Option<&LogsCapabilities>,
    ) -> Result<(String, i64), WorkRejection> {
        super::validate_spec(
            content,
            platform,
            family,
            requested_spec,
            capabilities,
            Default::default(),
        )
    }

    fn one_shot(status: &str, interruptible: bool) -> StoredOneShotWork {
        StoredOneShotWork {
            work: OneShotWork {
                work_id: "work-1".to_string(),
                agent_id: "agent-1".to_string(),
                action: "upgrade".to_string(),
                spec: "0.1.4".to_string(),
                scheduled_at: "2026-09-23T00:00:00Z".to_string(),
                deadline_at: "2026-09-24T00:00:00Z".to_string(),
                timeout_seconds: 600,
                interruptible,
                status: status.to_string(),
                paused_at: None,
                paused_total_seconds: 0,
                current_step: Some("download".to_string()),
                completed_steps: vec![],
                attempt: 0,
                issued_by: "admin".to_string(),
                issued_at: "2026-09-23T00:00:00Z".to_string(),
            },
            pre_pause_status: None,
        }
    }

    #[test]
    fn deadline_breach_expires_and_budget_breach_times_out() {
        // 基准：scheduled 2026-09-23T00:00:00Z、deadline 次日 00:00、预算 600s。
        let work = one_shot("running", false);
        let scheduled = parse_epoch_millis("2026-09-23T00:00:00Z").unwrap();

        // 刚派下去：两条都没到。
        assert_eq!(overdue_terminal_status(&work.work, scheduled), None);
        // 预算尽（600s），截止还没到 → timed_out。
        assert_eq!(
            overdue_terminal_status(&work.work, scheduled + 600_000),
            Some("timed_out")
        );
        // 截止到点 → expired（即使预算也早尽了，业务截止优先）。
        assert_eq!(
            overdue_terminal_status(
                &work.work,
                parse_epoch_millis("2026-09-24T00:00:00Z").unwrap()
            ),
            Some("expired")
        );
    }

    #[test]
    fn pause_freezes_the_budget_but_not_the_deadline() {
        let mut work = one_shot("paused", true);
        let scheduled = parse_epoch_millis("2026-09-23T00:00:00Z").unwrap();
        // 暂停了 1 小时且仍在暂停中：预算只该消耗 0，超时不该判。
        work.work.paused_at = Some("2026-09-23T00:01:00Z".to_string());
        assert_eq!(
            overdue_terminal_status(&work.work, scheduled + 3_600_000),
            None
        );
        // 但截止照走：同一件活到点仍取 expired。
        assert_eq!(
            overdue_terminal_status(
                &work.work,
                parse_epoch_millis("2026-09-24T00:00:00Z").unwrap()
            ),
            Some("expired")
        );
    }

    #[test]
    fn terminal_work_is_never_re_judged() {
        let scheduled = parse_epoch_millis("2026-09-23T00:00:00Z").unwrap();
        let far_future = parse_epoch_millis("2027-01-01T00:00:00Z").unwrap();
        for status in ["succeeded", "failed", "timed_out", "canceled", "expired"] {
            assert_eq!(
                overdue_terminal_status(&one_shot(status, false).work, far_future),
                None
            );
        }
        // 未了结的才判。
        assert_eq!(
            overdue_terminal_status(&one_shot("dispatched", false).work, scheduled + 600_000),
            Some("timed_out")
        );
    }

    #[test]
    fn plan_version_advances_and_never_rewinds() {
        // 首次授权没有前置版本 → 1。
        assert_eq!(next_plan_version(None, None).unwrap(), 1);
        // 改一次 → +1。
        assert_eq!(next_plan_version(Some(1), None).unwrap(), 2);
        // 调用方指定同一版或更旧：拒绝（回退会让「Agent 手上是哪一版」失去意义）。
        assert!(next_plan_version(Some(3), Some(3)).is_err());
        assert!(next_plan_version(Some(3), Some(2)).is_err());
        assert_eq!(next_plan_version(Some(3), Some(4)).unwrap(), 4);
    }

    #[test]
    fn uninterruptible_work_refuses_to_pause() {
        let err = pause_one_shot(&one_shot("running", false), "2026-09-23T00:00:00Z").unwrap_err();
        assert!(matches!(err, WorkRejection::Conflict(_)));
        assert!(err.message().contains("not interruptible"));
    }

    #[test]
    fn only_running_interruptible_work_pauses() {
        assert!(pause_one_shot(&one_shot("dispatched", true), "t").is_err());
        assert!(pause_one_shot(&one_shot("succeeded", true), "t").is_err());

        let paused = pause_one_shot(&one_shot("running", true), "2026-09-23T00:10:00Z").unwrap();
        assert_eq!(paused.work.status, "paused");
        assert_eq!(
            paused.work.paused_at.as_deref(),
            Some("2026-09-23T00:10:00Z")
        );
        // 记下暂停前的状态：恢复要回到它，不能一律猜成 running。
        assert_eq!(paused.pre_pause_status.as_deref(), Some("running"));
    }

    #[test]
    fn resume_returns_to_the_status_we_paused_from_and_banks_the_pause() {
        let paused = pause_one_shot(&one_shot("accepted", true), "2026-09-23T00:00:00Z").unwrap();
        let now_ms = parse_epoch_millis("2026-09-23T00:05:00Z").unwrap();
        let resumed = resume_one_shot(&paused, now_ms).unwrap();
        assert_eq!(resumed.work.status, "accepted");
        assert_eq!(resumed.work.paused_at, None);
        assert_eq!(resumed.work.paused_total_seconds, 300);
        assert_eq!(resumed.pre_pause_status, None);
    }

    #[test]
    fn resume_without_a_pause_start_banks_zero_rather_than_guessing() {
        let mut paused = one_shot("paused", true);
        paused.pre_pause_status = Some("running".to_string());
        let resumed = resume_one_shot(&paused, 1_000_000).unwrap();
        assert_eq!(resumed.work.paused_total_seconds, 0);
        assert_eq!(resumed.work.status, "running");
    }

    #[test]
    fn resuming_work_that_is_not_paused_is_rejected() {
        let err = resume_one_shot(&one_shot("running", true), 0).unwrap_err();
        assert!(err.message().contains("only paused work can be resumed"));
    }

    #[test]
    fn breakpoint_must_not_repeat_a_completed_step() {
        let mut work = one_shot("running", true).work;
        work.completed_steps = vec!["download".to_string()];
        work.current_step = Some("download".to_string());
        assert!(check_resume_breakpoint(&work).is_err());

        work.current_step = Some("install".to_string());
        assert!(check_resume_breakpoint(&work).is_ok());
    }

    // ── 授权闸门与 spec 解析（用内联内容集，不依赖仓里的策展数据） ──

    const CATALOG: &str = r#"

catalog_version = 1
origin = "Gateway"
published_at = "2026-09-22T00:00:00Z"

[[units]]
unit_id = "mac-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "macos"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "none"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"

[[units]]
unit_id = "mac-software"
family = "SoftwareChange"
capability = "collect_logs"
platform = "macos"
match = ""
rule_ref = "macos/software"
requires_privilege = "fda"
status = "active"

# 混合来源：统一日志谓词（agentd 还没实现）+ 一份可直接 tail 的文件。
# 只要有一条来源 agentd 能执行，这个单元就算**采集就绪** —— 另一条接不了的
# 由 agentd 如实报成 unsupported，不影响这个面能被派下去。
[[units.sources]]
kind = "UnifiedLogPredicate"
target = "subsystem == softwareupdated"

[[units.sources]]
kind = "FileGlob"
target = "/var/log/software.log"

[[units]]
unit_id = "linux-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "linux"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "none"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"

[[units]]
unit_id = "linux-db"
family = "DatabaseService"
capability = "collect_logs"
platform = "linux"
match = "installed:postgresql"
rule_ref = "linux/db"
requires_privilege = "root"
status = "active"

[[units.sources]]
kind = "FileGlob"
target = "/var/log/postgresql.log"


"#;

    const PACKS: &str = r#"

[[pack]]
pack_id = "macos-base"
platform = "macos"
kind = "Baseline"
families = ["HostMetrics"]
unit_refs = ["mac-metrics"]
catalog_version = 1
status = "active"

[[pack]]
pack_id = "macos-software"
platform = "macos"
kind = "Feature"
families = ["SoftwareChange"]
unit_refs = ["mac-software"]
catalog_version = 1
status = "active"

[[pack]]
pack_id = "linux-base"
platform = "linux"
kind = "Baseline"
families = ["HostMetrics"]
unit_refs = ["linux-metrics"]
catalog_version = 1
status = "active"


[[pack]]
pack_id = "linux-datastore"
platform = "linux"
kind = "Feature"
families = ["DatabaseService"]
unit_refs = ["linux-db"]
catalog_version = 1
status = "active"
"#;

    const TEMPLATES: &str = r#"

[[template]]
template_id = "macos-daily"
machine_class = "MacDaily"
platform = "macos"
pack_refs = ["macos-base", "macos-software"]
catalog_version = 1
template_version = 1
status = "active"

[[template]]
template_id = "linux-data"
machine_class = "LinuxData"
platform = "linux"
pack_refs = ["linux-base"]
catalog_version = 1
template_version = 1
status = "active"

[[template]]
template_id = "linux-compute"
machine_class = "LinuxCompute"
platform = "linux"
pack_refs = ["linux-base", "linux-datastore"]
catalog_version = 1
template_version = 1
status = "active"
"#;

    fn content() -> ContentSet {
        crate::app::content::parse_content(CATALOG, PACKS, TEMPLATES).expect("fixture parses")
    }

    fn real_content() -> ContentSet {
        crate::app::content::load_content(
            &crate::test_support::knowledge_file("catalog.toml"),
            &crate::test_support::knowledge_file("packs.toml"),
            &crate::test_support::knowledge_file("templates.toml"),
        )
        .expect("load checked-in content")
    }

    fn facts(packages: &[&str]) -> StoredAgentFactSummary {
        StoredAgentFactSummary {
            os: "linux".to_string(),
            packages: packages.iter().map(|value| value.to_string()).collect(),
            ..Default::default()
        }
    }

    fn facts_with_paths(
        os: &str,
        packages: &[&str],
        probed: &[&str],
        present: &[&str],
    ) -> StoredAgentFactSummary {
        StoredAgentFactSummary {
            os: os.to_string(),
            packages: packages.iter().map(|value| value.to_string()).collect(),
            probed_paths: probed.iter().map(|value| value.to_string()).collect(),
            present_paths: present.iter().map(|value| value.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_platform_specific_family_is_not_grantable_on_the_other_platform() {
        // DatabaseService 仅 Linux 单元（旧包回落词表把 macOS 之外的平台判成不适用）。
        // 对一台 macOS 报「采集未就绪」是把「不适用」说成了「没准备好」。
        let content = content();
        let err = check_family_grantable(&content, "DatabaseService", "macos").unwrap_err();
        assert!(matches!(err, WorkRejection::BadRequest(_)));
        assert!(err.message().contains("does not apply to platform macos"));

        assert!(check_family_grantable(&content, "DatabaseService", "linux").is_ok());
    }

    #[test]
    fn a_family_without_active_units_is_blocked_as_collect_not_ready() {
        let content = content();
        let err = check_family_grantable(&content, "InternalFlow", "linux").unwrap_err();
        assert!(matches!(err, WorkRejection::Conflict(_)));
        assert!(err.message().contains("collect_not_ready"));
    }

    #[test]
    fn a_host_configured_family_is_grantable_without_units() {
        // `ApplicationLog` 声明支持 host_config 来源（D8）：没有 curated active 单元时
        // 仍可由每主机配置物化单元进入授权；其他面仍要求 curated active 单元。
        let content = content();
        assert!(content.family_supports_origin(
            "ApplicationLog",
            wist_contracts::work::unit_origin::HOST_CONFIG
        ));
        assert!(
            !content.is_family_ready("linux", "ApplicationLog"),
            "这一面本来就没有知识库单元"
        );
        assert!(check_family_grantable(&content, "ApplicationLog", "linux").is_ok());
        assert!(check_family_grantable(&content, "ApplicationLog", "macos").is_ok());

        assert!(!content.family_supports_origin(
            "HostMetrics",
            wist_contracts::work::unit_origin::HOST_CONFIG
        ));
        let err = check_family_grantable(&content, "ApplicationLogTypo", "linux").unwrap_err();
        assert!(matches!(err, WorkRejection::BadRequest(_)));
    }

    #[test]
    fn a_typo_in_the_family_name_is_a_bad_request_not_a_new_family() {
        let content = content();
        let err = check_family_grantable(&content, "HostMetric", "macos").unwrap_err();
        assert!(matches!(err, WorkRejection::BadRequest(_)));
        assert!(err.message().contains("unknown collection family"));
    }

    #[test]
    fn derives_the_spec_from_the_catalog_and_the_machines_own_facts() {
        let content = content();
        // 装了 postgresql → 这个面有得采，spec 就是该单元。
        let (spec, catalog_version) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            None,
        )
        .unwrap();
        // spec 是**物化**的工作参数：agentd 要能拿着它直接采（含来源与规则标识）。
        let spec = WorkSpec::parse(&spec).expect("spec 是可解析的工作参数");
        assert_eq!(spec.units.len(), 1);
        assert_eq!(spec.units[0].unit_id, "linux-db");
        assert_eq!(spec.units[0].capability, "collect_logs");
        assert_eq!(spec.units[0].rule_ref, "linux/db");
        assert_eq!(spec.units[0].requires_privilege, "root");
        assert_eq!(spec.units[0].sources.len(), 1);
        assert_eq!(spec.units[0].sources[0].kind, "FileGlob");
        assert_eq!(spec.units[0].sources[0].target, "/var/log/postgresql.log");
        // 目录没声明读法 → 一行一条。
        assert_eq!(spec.units[0].sources[0].multiline, "none");
        assert_eq!(catalog_version, 1);
    }

    #[test]
    fn a_sources_read_mode_travels_with_the_work_spec() {
        // 「怎么读这条来源」是工作内容的一部分：策展在目录里声明，agentd 不自己猜。
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"\nmultiline = \"indented\"",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            None,
        )
        .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("parse");
        assert_eq!(spec.units[0].sources[0].multiline, "indented");
    }

    #[test]
    fn derivation_says_which_kind_of_reason_it_was_that_nothing_got_selected() {
        let content = content();
        // 事实采到了、但里面没有 postgresql → 条件不满足。
        let err = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["nginx"]),
            None,
        )
        .unwrap_err();
        assert!(err.message().contains("match_unsatisfied"), "{err:?}");

        // 一份包都没采到 → 无法判定（不是「没装」）。
        let err = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&[]),
            None,
        )
        .unwrap_err();
        assert!(err.message().contains("fact_not_collected"), "{err:?}");
        // 文案要指出**卡在哪条条件**：只说 `fact_not_collected`，没人知道是 `installed:`
        // 还是 `path_exists:` —— 而这两者的处置完全不同。
        assert!(
            err.message().contains("installed:postgresql"),
            "缺少条件详情：{err:?}"
        );
    }

    #[test]
    fn a_family_the_template_does_not_cover_cannot_be_granted_by_itself() {
        let content = content();
        // LinuxData 的模板里只有 HostMetrics；DatabaseService 虽然在目录里，但不在该模板。
        let err = derive_spec(
            &content,
            "LinuxData",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            None,
        )
        .unwrap_err();
        assert!(err.message().contains("does not include family"), "{err:?}");
    }

    #[test]
    fn hand_written_spec_must_name_units_of_that_family_on_that_platform() {
        let content = content();
        let (spec, _) =
            validate_spec(&content, "macos", "HostMetrics", " mac-metrics ", None).unwrap();
        let spec = WorkSpec::parse(&spec).expect("spec 是可解析的工作参数");
        assert_eq!(spec.units.len(), 1);
        assert_eq!(spec.units[0].unit_id, "mac-metrics");
        assert_eq!(spec.metric_interval_seconds(), Some(15));

        let err = validate_spec(&content, "macos", "HostMetrics", "nope", None).unwrap_err();
        assert!(err.message().contains("not in the collection catalog"));

        // 单元存在但属于别的面：也得报错，不能默默收下。
        let err =
            validate_spec(&content, "macos", "HostMetrics", "mac-software", None).unwrap_err();
        assert!(err.message().contains("not to HostMetrics on macos"));

        // 空 spec：交给调用方去走「按事实展开」那条路。
        let err = validate_spec(&content, "macos", "HostMetrics", "  ", None).unwrap_err();
        assert!(matches!(err, WorkRejection::BadRequest(_)));
    }

    // ── W0：按事实裁剪不存在的显式路径 ─────────────────────────────

    #[test]
    fn an_absent_explicit_path_is_not_dispatched() {
        // mac-software 还有一条 UnifiedLogPredicate；文件被确认不存在时只裁掉文件来源。
        let content = content();
        let (spec, _) = derive_spec(
            &content,
            "MacDaily",
            "macos",
            "SoftwareChange",
            &facts_with_paths("macos", &[], &["/var/log/software.log"], &[]),
            None,
        )
        .unwrap();
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(spec.units.len(), 1);
        assert_eq!(spec.units[0].sources.len(), 1);
        assert_eq!(spec.units[0].sources[0].kind, "UnifiedLogPredicate");
    }

    #[test]
    fn an_unprobed_path_is_not_treated_as_absent() {
        // 没探测过 ≠ 不存在：宁可先派下去（失败了看得见），也不悄悄删掉一条来源。
        let content = content();
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts_with_paths("linux", &["postgresql"], &[], &[]),
            None,
        )
        .unwrap();
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(spec.units[0].sources.len(), 1);
        assert_eq!(spec.units[0].sources[0].target, "/var/log/postgresql.log");
    }

    #[test]
    fn a_unit_whose_only_source_is_absent_is_not_dispatched() {
        let content = content();
        let err = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts_with_paths("linux", &["postgresql"], &["/var/log/postgresql.log"], &[]),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, WorkRejection::Conflict(_)));
        // 从 L1 起，这个单元在展开阶段就报 `source_not_resolved`（带具体原因），
        // 不再走到物化阶段才报「explicit paths absent」—— 两种写法都对，
        // 但前者能告诉人“到底卡在哪一步”。
        assert!(err.message().contains("source_not_resolved"), "{err:?}");
        assert!(err.message().contains("/var/log/postgresql.log"), "{err:?}");
    }

    // ── D7：按 agent 自报的能力裁剪 ──

    fn logs_caps(file_inputs: &[&str], exporters: &[&str]) -> LogsCapabilities {
        LogsCapabilities {
            file_inputs: file_inputs.iter().map(|v| v.to_string()).collect(),
            exporters: exporters.iter().map(|v| v.to_string()).collect(),
            ..LogsCapabilities::default()
        }
    }

    #[test]
    fn a_source_the_agent_cannot_collect_is_not_dispatched() {
        let content = content();
        // 这台 agent 只声明了 glob（没声明“显式路径”）：目录里的 DB 单元是显式路径 → 不派。
        let caps = logs_caps(&[FILE_INPUT_GLOB], &[]);
        let err = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            Some(&caps),
        )
        .unwrap_err();
        assert!(matches!(err, WorkRejection::Conflict(_)));
        assert!(
            err.message().contains("does not declare capabilities"),
            "{err:?}"
        );
        // 形状钉住：`<来源>: <缺的能力>` —— 运维要能直接把这两段拿去对照目录与 agent 版本。
        assert!(
            err.message().contains(&format!(
                "/var/log/postgresql.log: file_inputs:{FILE_INPUT_ABSOLUTE_PATH}"
            )),
            "{err:?}"
        );
    }

    #[test]
    fn a_declared_capability_keeps_the_source_and_an_unknown_agent_keeps_legacy_behaviour() {
        let content = content();
        let facts = facts(&["postgresql"]);

        // 声明齐了 → 照常派生。
        let full = logs_caps(&[FILE_INPUT_ABSOLUTE_PATH, FILE_INPUT_GLOB], &[]);
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts,
            Some(&full),
        )
        .expect("declared capability derives");
        assert!(spec.contains("/var/log/postgresql.log"), "{spec}");

        // 旧 agentd（没报能力清单）→ **不做能力裁剪**，与 D7 之前一致。
        let (legacy, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts,
            None,
        )
        .expect("unknown capabilities still derive");
        assert!(legacy.contains("/var/log/postgresql.log"), "{legacy}");
    }

    #[test]
    fn an_exporter_the_agent_does_not_have_blocks_the_unit() {
        // 内核面唯一的来源是 `Exporter journalctl-kernel`；旧 agent 不认识它（词表里没有）。
        // 目录里把它改成 active 后，网关必须在**派活时**就拦住，而不是派下去等 unsupported。
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"Exporter\"\ntarget = \"journalctl-kernel\"",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        let caps = logs_caps(
            &[FILE_INPUT_ABSOLUTE_PATH, FILE_INPUT_GLOB],
            &["nft-ruleset"],
        );
        let err = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            Some(&caps),
        )
        .unwrap_err();
        assert!(
            err.message().contains("exporters:journalctl-kernel"),
            "{err:?}"
        );
    }

    #[test]
    fn a_partially_supported_unit_keeps_the_sources_it_can_collect() {
        // 同一单元里两条来源：一条 agent 会采、一条不会 → 只剔后者，不把整个单元丢掉。
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"\n\n\
             [[units.sources]]\nkind = \"Exporter\"\ntarget = \"journalctl-kernel\"",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        let caps = logs_caps(&[FILE_INPUT_ABSOLUTE_PATH], &[]);
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            Some(&caps),
        )
        .expect("the collectable source survives");
        assert!(spec.contains("/var/log/postgresql.log"), "{spec}");
        assert!(!spec.contains("journalctl-kernel"), "{spec}");
    }

    #[test]
    fn only_the_absent_sources_are_dropped_from_a_multi_source_unit() {
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"\n\n\
             [[units.sources]]\nkind = \"FileGlob\"\ntarget = \"/var/log/postgresql-extra.log\"",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts_with_paths(
                "linux",
                &["postgresql"],
                &["/var/log/postgresql.log", "/var/log/postgresql-extra.log"],
                &["/var/log/postgresql.log"],
            ),
            None,
        )
        .unwrap();
        let spec = WorkSpec::parse(&spec).expect("spec");
        let targets: Vec<&str> = spec.units[0]
            .sources
            .iter()
            .map(|source| source.target.as_str())
            .collect();
        assert_eq!(targets, vec!["/var/log/postgresql.log"]);
        // 裁剪不改变单元的解析规则与权限声明。
        assert_eq!(spec.units[0].rule_ref, "linux/db");
        assert_eq!(spec.units[0].requires_privilege, "root");
    }

    // ── W1：选源排除项跟着单元走 ───────────────────────────────

    #[test]
    fn source_exclude_globs_are_dispatched_with_the_unit() {
        // 排除项不在网关这一层求值：它是「这份采集面不该采什么」的声明，
        // 要在 agentd 端按实际展开结果匹配。不传下去，容器单元就只能退回成
        // 「把业务名写进 pattern」。
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql/*.log\"\n\
             exclude_globs = [\"/var/log/postgresql/archive-*.log\"]",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts_with_paths("linux", &["postgresql"], &[], &[]),
            None,
        )
        .unwrap();
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(spec.units[0].sources[0].target, "/var/log/postgresql/*.log");
        assert_eq!(
            spec.units[0].sources[0].exclude_globs,
            vec!["/var/log/postgresql/archive-*.log".to_string()]
        );
    }

    // ── W2：容器选源过滤器跟着单元走 ───────────────────────

    #[test]
    fn container_filters_are_dispatched_with_the_unit() {
        // 过滤器不在网关求值（网关没有文件系统事实），它只是把**策展结论**传到 agentd：
        // agentd 在发现阶段按文件名里的 pod / namespace 求值。
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"FileGlob\"\ntarget = \"/var/log/containers/*.log\"\n\
             filters = { namespace_in = [\"prod\"], pod_not_in = [\"debug-pod\"] }",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts_with_paths("linux", &["postgresql"], &[], &[]),
            None,
        )
        .unwrap();
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(spec.units[0].sources[0].target, "/var/log/containers/*.log");
        assert_eq!(
            spec.units[0].sources[0].filters.namespace_in,
            vec!["prod".to_string()]
        );
        assert_eq!(
            spec.units[0].sources[0].filters.pod_not_in,
            vec!["debug-pod".to_string()]
        );
    }

    #[test]
    fn container_selection_expands_name_filters_into_audit_targets() {
        let filters = ContainerFilters {
            name_in: vec!["postgres".to_string(), "redis".to_string()],
            name_not_in: vec!["redis".to_string()],
            ..Default::default()
        };
        let names = ["postgres", "redis", "nginx"].map(str::to_string);
        let (selected, excluded) = expand_container_selection(&filters, &names).expect("expanded");
        assert_eq!(selected, vec!["postgres".to_string()]);
        assert_eq!(excluded.len(), 2);
        assert_eq!(excluded[0].target, "redis");
        assert_eq!(
            excluded[0].condition.as_deref(),
            Some("filters:name_not_in")
        );
        assert_eq!(excluded[1].target, "nginx");
        assert_eq!(excluded[1].condition.as_deref(), Some("filters:name_in"));
        assert!(
            excluded
                .iter()
                .all(|item| item.reason_code == "match_unsatisfied")
        );
    }

    #[test]
    fn container_selection_stays_unexpanded_without_facts_or_name_dimensions() {
        let name_only = ContainerFilters {
            name_in: vec!["postgres".to_string()],
            ..Default::default()
        };
        assert!(expand_container_selection(&name_only, &[]).is_none());
        assert!(
            expand_container_selection(&ContainerFilters::default(), &["postgres".to_string()])
                .is_none()
        );
        // k8s 维度需要文件名里的 pod/namespace，摘要事实里没有 → 不展开（未知 ≠ 排除）。
        let k8s = ContainerFilters {
            namespace_in: vec!["prod".to_string()],
            name_in: vec!["postgres".to_string()],
            ..Default::default()
        };
        assert!(expand_container_selection(&k8s, &["postgres".to_string()]).is_none());
    }

    #[test]
    fn selection_basis_labels_curated_and_host_config_unit_origins() {
        let content = real_content();
        let facts = facts_with_paths("windows", &[], &[], &[]);
        let sources = vec![custom_source("myproj", &[])];
        let (encoded, version) = super::derive_spec_with_origins(
            &content,
            "WindowsServer",
            "windows",
            "ApplicationLog",
            &facts,
            None,
            crate::app::log_source::SourceContext {
                agent_version: Some("0.75.0"),
                ..Default::default()
            },
            &sources,
        )
        .expect("merged ApplicationLog spec");
        let basis = build_selection_basis(
            &content,
            "WindowsServer",
            "windows",
            "ApplicationLog",
            &facts,
            Default::default(),
            &sources,
            &encoded,
            version,
            "template",
            "admin",
            "2026-12-19T00:00:00Z",
        );
        assert!(basis.validate().is_ok(), "{basis:?}");
        let origin_of = |unit_id: &str| {
            basis
                .selected_unit_origins
                .iter()
                .find(|entry| entry.unit_id == unit_id)
                .map(|entry| entry.origin.as_str())
        };
        assert_eq!(origin_of("windows-evtlog-application"), Some("curated"));
        assert_eq!(
            origin_of(&custom_log_unit_id("myproj")),
            Some("host_config")
        );
    }

    #[test]
    fn selection_basis_records_expanded_container_targets() {
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"FileGlob\"\ntarget = \"/var/log/containers/*.log\"\n\
             filters = { name_in = [\"postgres\"], name_not_in = [\"debug\"] }",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        let mut facts = facts_with_paths("linux", &["postgresql"], &[], &[]);
        facts.container_names = vec![
            "postgres".to_string(),
            "debug".to_string(),
            "nginx".to_string(),
        ];
        let (spec, version) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts,
            None,
        )
        .unwrap();
        let basis = build_selection_basis(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts,
            Default::default(),
            &[],
            &spec,
            version,
            "template",
            "admin",
            "2026-12-19T00:00:00Z",
        );
        assert!(basis.validate().is_ok(), "{basis:?}");
        assert_eq!(basis.selected_targets, vec!["postgres".to_string()]);
        let excluded: Vec<(&str, Option<&str>)> = basis
            .excluded_targets
            .iter()
            .map(|item| (item.target.as_str(), item.condition.as_deref()))
            .collect();
        assert_eq!(
            excluded,
            vec![
                ("debug", Some("filters:name_not_in")),
                ("nginx", Some("filters:name_in")),
            ]
        );
    }

    #[test]
    fn container_filters_are_dropped_when_the_agent_does_not_declare_them() {
        // G1：带 `filters` 的 spec 落到不认识的 agentd 上会被 `deny_unknown_fields`
        // **整份拒收** —— 所以网关必须在派活时就按能力轴裁掉这条来源，而不是发下去等报错。
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"FileGlob\"\ntarget = \"/var/log/containers/*.log\"\n\
             filters = { namespace_in = [\"prod\"] }",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        let caps = logs_caps(&[FILE_INPUT_ABSOLUTE_PATH, FILE_INPUT_GLOB], &[]);
        let err = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts_with_paths("linux", &["postgresql"], &[], &[]),
            Some(&caps),
        )
        .unwrap_err();
        assert!(err.message().contains("filters:namespace_in"), "{err:?}");
    }

    #[test]
    fn noise_needles_travel_from_the_catalog_into_the_spec() {
        // W4：子串丢弃是**读法的一部分**，跟单元一起发下去；agentd 不自己猜该丢什么。
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"\n\
             drop_if_contains = [\"pam_unix(cron:session)\"]",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        // 只有**声明了这条能力**的 agent 才拿到子串；不声明/未报的走降级（见下一个用例）。
        let capable = LogsCapabilities {
            drop_if_contains: vec!["substring".to_string()],
            ..logs_caps(&[FILE_INPUT_ABSOLUTE_PATH, FILE_INPUT_GLOB], &[])
        };
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            Some(&capable),
        )
        .unwrap();
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(
            spec.units[0].sources[0].drop_if_contains,
            vec!["pam_unix(cron:session)".to_string()]
        );
    }

    #[test]
    fn a_source_with_noise_needles_is_degraded_when_the_agent_lacks_that_capability() {
        // `drop_if_contains` 是**减法**：旧 agentd 不认识时去掉这个字段继续采（上送量变大），
        // 而不是把整条来源裁掉 —— `linux-auth-session` 两条来源都带过滤器，
        // 裁源会让整个面不可授权（少采变成不采）。也不得发下去：会把整份 spec 拒收。
        let catalog = CATALOG.replacen(
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
            "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"\n\
             drop_if_contains = [\"noise\"]",
            1,
        );
        let content =
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses");
        let old = logs_caps(&[FILE_INPUT_ABSOLUTE_PATH, FILE_INPUT_GLOB], &[]);
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            Some(&old),
        )
        .expect("the source survives without the noise filter");
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(spec.units[0].sources.len(), 1);
        assert!(
            spec.units[0].sources[0].drop_if_contains.is_empty(),
            "{spec:?}"
        );

        // 没报能力清单（pre-D7）：同样去掉字段（发过去会整份拒收）。
        let (legacy, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            None,
        )
        .expect("legacy agents still get the source");
        let legacy = WorkSpec::parse(&legacy).expect("spec");
        assert!(legacy.units[0].sources[0].drop_if_contains.is_empty());
    }

    #[test]
    fn subtractive_filter_dimensions_are_dropped_instead_of_dropping_the_source() {
        // `pod_not_in` / `name_not_in` 是**减法**维度：旧 agent 不认识时去掉该维度继续采
        // （上送量变大），而不是把整条来源裁掉 —— 单来源单元裁掉就等于“少采变成不采”。
        let with_filters = |expr: &str| {
            let catalog = CATALOG.replacen(
                "kind = \"FileGlob\"\ntarget = \"/var/log/postgresql.log\"",
                &format!(
                    "kind = \"FileGlob\"\ntarget = \"/var/log/containers/*.log\"\nfilters = {{ {expr} }}"
                ),
                1,
            );
            crate::app::content::parse_content(&catalog, PACKS, TEMPLATES).expect("fixture parses")
        };
        // 只声明文件能力、一个 filters 维度都不声明（= 0.9.4 及以前）。
        let old = logs_caps(&[FILE_INPUT_ABSOLUTE_PATH, FILE_INPUT_GLOB], &[]);

        let content = with_filters("pod_not_in = [\"debug-pod\"], name_not_in = [\"fluent-bit\"]");
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            Some(&old),
        )
        .expect("the source survives without subtractive filters");
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(spec.units[0].sources.len(), 1);
        assert!(
            spec.units[0].sources[0].filters.is_empty(),
            "减法维度应当被去掉：{spec:?}"
        );

        // 包含式维度不能降级：去掉 `name_in` 就是全收，与策展意图相反 → 仍然裁源。
        let content = with_filters("name_in = [\"mysql\"]");
        let err = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts(&["postgresql"]),
            Some(&old),
        )
        .expect_err("inclusive dimension still crops the source");
        assert!(
            err.message().contains("does not declare capabilities"),
            "{err:?}"
        );
    }

    #[test]
    fn a_hand_written_spec_is_not_filtered_by_path_facts() {
        // 人工点名是运维的显式动作：不过滤，失败了也要看得见。
        let content = content();
        let (spec, _) =
            validate_spec(&content, "linux", "DatabaseService", "linux-db", None).unwrap();
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(spec.units[0].sources.len(), 1);
        assert_eq!(spec.units[0].sources[0].target, "/var/log/postgresql.log");
    }

    #[test]
    fn the_real_catalog_dispatches_only_the_auth_file_that_exists() {
        // 真实目录 + 真实事实：Debian 系（auth.log 在、secure 不在）只应派 auth.log。
        // 这是 W0 要修的那个具体问题：旧行为会把 secure 一起派下去，每轮报路径不存在。
        let content = real_content();
        let facts = facts_with_paths(
            "linux",
            &[],
            &["/var/log/auth.log", "/var/log/secure"],
            &["/var/log/auth.log"],
        );
        let (spec, _) = derive_spec(&content, "LinuxHost", "linux", "LoginSession", &facts, None)
            .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(spec.units.len(), 1);
        assert_eq!(spec.units[0].unit_id, "linux-auth-session");
        let targets: Vec<&str> = spec.units[0]
            .sources
            .iter()
            .map(|source| source.target.as_str())
            .collect();
        assert_eq!(targets, vec!["/var/log/auth.log"]);
    }

    #[test]
    fn the_real_catalog_dispatches_container_stdout_only_where_the_symlink_root_exists() {
        // G2 验收：容器单元靠 `path_exists:/var/log/containers` 做事实门。
        // 有目录 → 派 `/var/log/containers/*.log`；没目录 → 面在展开阶段就不展开。
        let content = real_content();
        let present = facts_with_paths(
            "linux",
            &["postgresql"],
            &["/var/log/containers"],
            &["/var/log/containers"],
        );
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "ContainerWorkload",
            &present,
            None,
        )
        .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert!(
            spec.units.iter().any(|unit| {
                unit.unit_id == "linux-container-stdout"
                    && unit
                        .sources
                        .iter()
                        .any(|source| source.target == "/var/log/containers/*.log")
            }),
            "{spec:?}"
        );

        let absent = facts_with_paths("linux", &["postgresql"], &["/var/log/containers"], &[]);
        let err = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "ContainerWorkload",
            &absent,
            None,
        )
        .expect_err("no container root and the slurm/nvidia unit is still draft");
        assert!(
            err.message()
                .contains("no unit selected for ContainerWorkload"),
            "{err:?}"
        );
    }

    #[test]
    fn the_real_catalog_dispatches_docker_stdout_only_where_the_docker_root_exists() {
        // M0 验收：纯 Docker 主机的容器单元靠 `path_exists:/var/lib/docker/containers` 做事实门。
        let content = real_content();
        // 白名单必须包含 docker 根目录 —— 否则 agent 根本不探测它，`path_exists` 永远是
        // 「无法判定」（`fact_not_collected`），这个面永远授不了权（就是 agentd 0.9.2 修的那类 bug）。
        assert!(
            content
                .probe_paths()
                .iter()
                .any(|path| path == "/var/lib/docker/containers"),
            "探测白名单缺 docker 根目录：{:?}",
            content.probe_paths()
        );
        // 否定条件同样要靠探测才能判定：不探 `/var/log/containers` 的话，纯 Docker 主机上
        // `not_path_exists` 永远 Unknown，单元反而展不开。
        //
        // 光断言“白名单里有这条路径”证明不了什么 —— k8s 单元的正条件也会把它带进来。
        // 所以先钉住“真实目录里的 docker 单元**确实带了**这条否定条件”，再验白名单
        // （否定条件的白名单推导本身由 content.rs 的 fixture 用例覆盖）。
        let docker = content
            .units()
            .find(|unit| unit.unit_id == "linux-docker-container-stdout")
            .expect("docker container unit");
        assert!(
            docker
                .match_expr
                .contains("not_path_exists:/var/log/containers"),
            "docker 单元缺去重条件：{}",
            docker.match_expr
        );
        assert!(
            content
                .probe_paths()
                .iter()
                .any(|path| path == "/var/log/containers"),
            "探测白名单缺 k8s 容器根目录：{:?}",
            content.probe_paths()
        );
        let present = facts_with_paths(
            "linux",
            &["postgresql"],
            &["/var/lib/docker/containers", "/var/log/containers"],
            &["/var/lib/docker/containers"],
        );
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "ContainerWorkload",
            &present,
            None,
        )
        .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert!(
            spec.units.iter().any(|unit| {
                unit.unit_id == "linux-docker-container-stdout"
                    && unit.sources.iter().any(|source| {
                        source.target == "/var/lib/docker/containers/*/*-json.log*"
                            && source.multiline == "none"
                    })
            }),
            "{spec:?}"
        );

        // k8s + cri-dockerd：两个根目录都在，容器面只交给 k8s 单元，不再重复采。
        let both = facts_with_paths(
            "linux",
            &["postgresql"],
            &["/var/lib/docker/containers", "/var/log/containers"],
            &["/var/lib/docker/containers", "/var/log/containers"],
        );
        let (spec, _) = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "ContainerWorkload",
            &both,
            None,
        )
        .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert!(
            spec.units
                .iter()
                .any(|unit| unit.unit_id == "linux-container-stdout"),
            "{spec:?}"
        );
        assert!(
            spec.units
                .iter()
                .all(|unit| unit.unit_id != "linux-docker-container-stdout"),
            "k8s 节点上 docker 单元不应该再命中：{spec:?}"
        );

        // 没有 docker 目录 → 该单元不派（match 不成立）。
        let absent = facts_with_paths(
            "linux",
            &["postgresql"],
            &["/var/lib/docker/containers", "/var/log/containers"],
            &[],
        );
        let err = derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "ContainerWorkload",
            &absent,
            None,
        )
        .expect_err("no docker root");
        assert!(
            err.message()
                .contains("linux-docker-container-stdout=match_unsatisfied"),
            "{err:?}"
        );
    }

    #[test]
    fn a_pure_docker_host_on_the_baseline_class_still_gets_the_container_face() {
        // B2 验收（面拆分后）：容器 stdout 是**主机普遍能力**，不按机器用途分发。
        // 只跑业务容器的机器落 `LinuxHost`（模板只有基线包）也必须能拿到这个面 ——
        // 以前容器单元挂在 `linux-workload`（只属于 compute/data 模板），这类机器根本没有面。
        let content = real_content();
        let facts = facts_with_paths(
            "linux",
            &[],
            // 否定条件也要“探测过”才能判定：只探 docker 根的话，
            // `not_path_exists:/var/log/containers` 会落 Unknown，单元反而不展开。
            &["/var/lib/docker/containers", "/var/log/containers"],
            &["/var/lib/docker/containers"],
        );
        let expansion = content
            .expand("linux-host", &facts, Default::default())
            .expect("expand");
        let containers = expansion
            .works
            .iter()
            .find(|work| work.family == "ContainerWorkload")
            .expect("LinuxHost 也应当有 ContainerWorkload 面");
        assert_eq!(
            containers.selected_units,
            vec!["linux-docker-container-stdout".to_string()]
        );
    }

    #[test]
    fn the_real_catalog_dispatches_the_db_unit_from_its_log_directories() {
        // G3 验收：DB 单元的事实门必须是 `path_exists` —— 包清单探针还没实现
        // （`packages` 恒空），用 `installed:` 做门会让这个面永远展不开。
        //
        // 从 L1 起多一条裁剪：字面 glob 的**父目录**实测不存在 → 这条来源不派。
        // 以前 mysql 目录不在时也会把 `/var/log/mysql/*slow*.log` 发下去，
        // 结果是「页面说已授权、实际 0 文件」—— 那种“成功”比失败更难查。
        let content = real_content();
        let present = facts_with_paths(
            "linux",
            &[],
            &["/var/log/postgresql", "/var/log/mysql"],
            &["/var/log/postgresql"],
        );
        let (spec, _) = derive_spec(
            &content,
            "LinuxData",
            "linux",
            "DatabaseService",
            &present,
            None,
        )
        .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("spec");
        assert_eq!(spec.units.len(), 1);
        let sources = &spec.units[0].sources;
        assert!(
            sources
                .iter()
                .any(|source| source.target == "/var/log/postgresql/*.csv"
                    && source.multiline == "postgres_csv"),
            "{sources:?}"
        );
        assert!(
            !sources
                .iter()
                .any(|source| source.target.starts_with("/var/log/mysql")),
            "父目录实测不存在就不该派：{sources:?}"
        );
    }

    #[test]
    fn a_secure_only_host_dispatches_only_secure() {
        // RHEL 系：secure 在、auth.log 不在 —— 反向也要成立。
        let content = real_content();
        let facts = facts_with_paths(
            "linux",
            &[],
            &["/var/log/auth.log", "/var/log/secure"],
            &["/var/log/secure"],
        );
        let (spec, _) = derive_spec(&content, "LinuxHost", "linux", "LoginSession", &facts, None)
            .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("spec");
        let targets: Vec<&str> = spec.units[0]
            .sources
            .iter()
            .map(|source| source.target.as_str())
            .collect();
        assert_eq!(targets, vec!["/var/log/secure"]);
    }

    #[test]
    fn a_host_with_neither_auth_file_does_not_get_a_login_work() {
        // 两条都不在：面在展开阶段就被 `path_exists` 门控排除，不是派一份空活。
        let content = real_content();
        let facts = facts_with_paths("linux", &[], &["/var/log/auth.log", "/var/log/secure"], &[]);
        let err =
            derive_spec(&content, "LinuxHost", "linux", "LoginSession", &facts, None).unwrap_err();
        assert!(
            err.message().contains("no unit selected for LoginSession"),
            "{err:?}"
        );
        assert!(err.message().contains("linux-auth-session"), "{err:?}");
    }

    #[test]
    fn ubuntu_package_logs_dispatch_only_the_existing_files() {
        // 顺带修掉的那个问题：Ubuntu 不再派 dnf.log / yum.log 两条永远失败的输入。
        let content = real_content();
        let facts = facts_with_paths(
            "linux",
            &[],
            &[
                "/var/log/dpkg.log",
                "/var/log/apt/history.log",
                "/var/log/alternatives.log",
                "/var/log/dnf.log",
                "/var/log/yum.log",
            ],
            &[
                "/var/log/dpkg.log",
                "/var/log/apt/history.log",
                "/var/log/alternatives.log",
            ],
        );
        let (spec, _) = derive_spec(
            &content,
            "LinuxHost",
            "linux",
            "SoftwareChange",
            &facts,
            None,
        )
        .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("spec");
        let targets: Vec<&str> = spec.units[0]
            .sources
            .iter()
            .map(|source| source.target.as_str())
            .collect();
        assert_eq!(
            targets,
            vec![
                "/var/log/dpkg.log",
                "/var/log/apt/history.log",
                "/var/log/alternatives.log"
            ]
        );
    }

    #[test]
    fn globs_and_exporters_are_never_filtered_by_target_facts() {
        // 「目标本身」的裁剪只针对**显式文件路径**：通配与导出器不参与（即使事实里出现同名串）。
        // glob 另有**父目录**判据，见下一个用例 —— 两件事分开测，免得改一个就以为动了另一个。
        let facts = facts_with_paths("linux", &[], &["/var/log/misc/*", "dmesg:panic"], &[]);
        let glob = crate::app::content::UnitSource {
            event_filter: None,
            filters: Default::default(),
            kind: "FileGlob".to_string(),
            target: "/var/log/misc/*".to_string(),
            from_dir: None,
            pattern: String::new(),
            multiline: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            drop_if_contains: Vec::new(),
        };
        let exporter = crate::app::content::UnitSource {
            event_filter: None,
            filters: Default::default(),
            kind: "Exporter".to_string(),
            target: "dmesg:panic".to_string(),
            from_dir: None,
            pattern: String::new(),
            multiline: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            drop_if_contains: Vec::new(),
        };
        assert!(!crate::app::log_source::catalog_source_is_absent(
            &glob,
            Some(&facts)
        ));
        assert!(!crate::app::log_source::catalog_source_is_absent(
            &exporter,
            Some(&facts)
        ));
    }

    #[test]
    fn a_glob_whose_parent_directory_was_probed_absent_is_dropped() {
        // 「数据库装在 `/data/pg`、`/var/log/mysql` 根本没有」的现场：
        // 派一个不存在的 glob 只会让页面显示「已授权」而实际 0 文件。
        let facts = facts_with_paths(
            "linux",
            &[],
            &["/var/log/mysql", "/var/log/postgresql"],
            &["/var/log/postgresql"],
        );
        let source = |target: &str| crate::app::content::UnitSource {
            event_filter: None,
            filters: Default::default(),
            kind: "FileGlob".to_string(),
            target: target.to_string(),
            from_dir: None,
            pattern: String::new(),
            multiline: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            drop_if_contains: Vec::new(),
        };
        assert!(crate::app::log_source::catalog_source_is_absent(
            &source("/var/log/mysql/*slow*.log"),
            Some(&facts)
        ));
        assert!(!crate::app::log_source::catalog_source_is_absent(
            &source("/var/log/postgresql/*.csv"),
            Some(&facts)
        ));
        // 没探过 ≠ 不存在：父目录不在实测集合里就不裁。
        assert!(!crate::app::log_source::catalog_source_is_absent(
            &source("/var/log/redis/*.log"),
            Some(&facts)
        ));
    }

    // ── L1：`from_dir` + 人工覆盖（带 roots 边界） ──

    const OVERRIDE_CATALOG: &str = r#"

catalog_version = 1

[[units]]
unit_id = "mac-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "macos"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "none"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"

[[units]]
unit_id = "linux-db"
family = "DatabaseService"
capability = "collect_logs"
platform = "linux"
match = "port:5432"
rule_ref = "linux/db"
requires_privilege = "root"
status = "active"

# 标准目录：解析不到时的兜底（实测不存在时会被裁掉）
[[units.sources]]
kind = "FileGlob"
target = "/var/log/postgresql/*.csv"
multiline = "postgres_csv"

# 非标准目录：目录由解析 / 覆盖得出
[[units.sources]]
kind = "FileGlob"
from_dir = "log_source:postgresql"
pattern = "*.csv"
multiline = "postgres_csv"
"#;

    const OVERRIDE_PACKS: &str = r#"

[[pack]]
pack_id = "macos-base"
platform = "macos"
kind = "Baseline"
families = ["HostMetrics"]
unit_refs = ["mac-metrics"]
catalog_version = 1
status = "active"

[[pack]]
pack_id = "linux-base"
platform = "linux"
kind = "Baseline"
families = ["DatabaseService"]
unit_refs = ["linux-db"]
catalog_version = 1
status = "active"
"#;

    const OVERRIDE_TEMPLATES: &str = r#"

[[template]]
template_id = "linux-data"
machine_class = "LinuxData"
platform = "linux"
pack_refs = ["linux-base"]
catalog_version = 1
template_version = 1
status = "active"
"#;

    fn override_content() -> ContentSet {
        crate::app::content::parse_content(OVERRIDE_CATALOG, OVERRIDE_PACKS, OVERRIDE_TEMPLATES)
            .expect("override fixture parses")
    }

    /// 端口在听、但 `/var/log/postgresql` 不存在 —— 正是“装到非标准目录”的现场。
    fn db_facts_without_standard_log_dir() -> StoredAgentFactSummary {
        let mut facts = facts_with_paths("linux", &[], &["/var/log/postgresql"], &[]);
        facts.listen_ports = vec!["tcp:5432".to_string()];
        facts
    }

    fn override_source(source_ref: &str, dir: &str) -> crate::infra::StoredLogSource {
        crate::infra::StoredLogSource {
            agent_id: "agent-1".to_string(),
            service: "postgresql".to_string(),
            source_ref: source_ref.to_string(),
            dir: dir.to_string(),
            evidence: "human".to_string(),
            detail: "manual override".to_string(),
            confidence: 100,
            origin: "override".to_string(),
            observed_at: "2026-10-26T00:00:00Z".to_string(),
            updated_at: "2026-10-26T00:00:00Z".to_string(),
        }
    }

    /// 目录里 `InterfaceFlow:platform` 由**平台按主机**落实：
    ///
    /// - 没配 → 这个单元今天不派（`unresolved`，页面是「待配置」不是「失败」）；
    /// - 配了 → 变成这台主机自己的网卡 `iface:<name>`（**不**回头用目录里的字面值）。
    #[test]
    fn a_platform_flow_target_is_materialized_per_host_only() {
        use crate::app::content::{Unit, UnitSource};
        use crate::app::log_source::{SourceContext, resolve_unit_sources};

        let unit = Unit {
            unit_id: "linux-overlay-flow".to_string(),
            family: "NetworkFlow".to_string(),
            capability: "collect_logs".to_string(),
            platform: "linux".to_string(),
            origin: "curated".to_string(),
            service: String::new(),
            match_expr: String::new(),
            rule_ref: "agent_uplink".to_string(),
            search_roots: Vec::new(),
            min_agentd_version: None,
            max_agentd_version: None,
            requires_privilege: "root".to_string(),
            status: "active".to_string(),
            sources: vec![UnitSource {
                event_filter: None,
                kind: "InterfaceFlow".to_string(),
                target: "platform".to_string(),
                from_dir: None,
                pattern: String::new(),
                multiline: "none".to_string(),
                exclude_globs: Vec::new(),
                suffixes: Vec::new(),
                filters: Default::default(),
                drop_if_contains: Vec::new(),
            }],
        };
        let context = |ifname: Option<&'static str>| SourceContext {
            log_sources: &[],
            roots: &[],
            agent_version: None,
            flow_interface: ifname,
            sensitivity: Default::default(),
        };

        let unset = resolve_unit_sources(&unit, None, context(None));
        assert!(unset.sources.is_empty(), "没配就不派下去");
        assert_eq!(unset.unresolved, vec!["InterfaceFlow:platform".to_string()]);

        let bound = resolve_unit_sources(&unit, None, context(Some("wt1")));
        assert_eq!(bound.sources.len(), 1);
        assert_eq!(bound.sources[0].kind, "InterfaceFlow");
        assert_eq!(bound.sources[0].target, "iface:wt1");
    }

    #[test]
    fn an_override_expands_from_dir_per_instance() {
        let content = override_content();
        let facts = db_facts_without_standard_log_dir();
        let roots = vec!["/data".to_string()];
        // 两个实例：多实例 = 多条源，各自一条（L1 验收的核心）。
        let overrides = vec![override_source("port:5432", "/data/pg1/log"), {
            let mut second = override_source("port:5433", "/data/pg2/log");
            second.observed_at = "2026-10-26T00:00:01Z".to_string();
            second
        }];
        let context = crate::app::log_source::SourceContext {
            log_sources: &overrides,
            roots: &roots,
            agent_version: None,
            flow_interface: None,
            sensitivity: Default::default(),
        };

        let (spec, _) = super::derive_spec(
            &content,
            "LinuxData",
            "linux",
            "DatabaseService",
            &facts,
            None,
            context,
        )
        .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("spec");
        let targets: Vec<&str> = spec.units[0]
            .sources
            .iter()
            .map(|source| source.target.as_str())
            .collect();
        assert_eq!(targets, vec!["/data/pg1/log/*.csv", "/data/pg2/log/*.csv"]);
        // 读法（multiline）跟着目录走，不被覆盖改掉 —— 那是策展结论。
        assert!(
            spec.units[0]
                .sources
                .iter()
                .all(|source| source.multiline == "postgres_csv")
        );
    }

    #[test]
    fn without_a_resolved_source_the_unit_is_source_not_resolved() {
        let content = override_content();
        let facts = db_facts_without_standard_log_dir();
        let roots = vec!["/data".to_string()];
        let context = crate::app::log_source::SourceContext {
            log_sources: &[],
            roots: &roots,
            agent_version: None,
            flow_interface: None,
            sensitivity: Default::default(),
        };
        let err = super::derive_spec(
            &content,
            "LinuxData",
            "linux",
            "DatabaseService",
            &facts,
            None,
            context,
        )
        .unwrap_err();
        // 不能静默退化成“采标准目录”：那句话会让页面显示已授权、实际 0 文件。
        assert!(err.message().contains("source_not_resolved"), "{err:?}");
        assert!(err.message().contains("log_source:postgresql"), "{err:?}");
    }

    #[test]
    fn an_override_outside_roots_is_ignored_and_does_not_fall_back() {
        let content = override_content();
        let facts = db_facts_without_standard_log_dir();
        let roots = vec!["/data".to_string()];
        // 覆盖写在 roots 外：**不能**借“人是好意”放行，也**不**回落到解析值。
        let overrides = vec![override_source("port:5432", "/etc/pg/log")];
        let context = crate::app::log_source::SourceContext {
            log_sources: &overrides,
            roots: &roots,
            agent_version: None,
            flow_interface: None,
            sensitivity: Default::default(),
        };
        let err = super::derive_spec(
            &content,
            "LinuxData",
            "linux",
            "DatabaseService",
            &facts,
            None,
            context,
        )
        .unwrap_err();
        assert!(err.message().contains("source_not_resolved"), "{err:?}");
    }

    /// 手写 spec 不走 `expand`：版本闸门必须在**物化**那一层再拦一道，
    /// 否则运维显式点名一个单元就能绕过它，把旧 agent 接不了的来源派下去。
    #[test]
    fn a_hand_written_spec_cannot_bypass_the_min_agentd_gate() {
        let catalog = OVERRIDE_CATALOG.replace(
            "match = \"port:5432\"",
            "match = \"port:5432\"\nmin_agentd_version = \"0.10.0\"",
        );
        let content =
            crate::app::content::parse_content(&catalog, OVERRIDE_PACKS, OVERRIDE_TEMPLATES)
                .expect("fixture parses");
        let roots = vec!["/data".to_string()];
        // 给一条覆盖，让 `from_dir` 能落地 —— 否则被拒的原因会是 source_not_resolved，
        // 就测不到版本闸门了。
        let overrides = vec![override_source("port:5432", "/data/pg1/log")];

        let with_version = |version: Option<&'static str>| crate::app::log_source::SourceContext {
            log_sources: &overrides,
            roots: &roots,
            agent_version: version,
            flow_interface: None,
            sensitivity: Default::default(),
        };

        let err = super::validate_spec(
            &content,
            "linux",
            "DatabaseService",
            "linux-db",
            None,
            with_version(Some("0.9.13")),
        )
        .expect_err("旧 agentd 必须拒绝");
        assert!(err.message().contains("agent_too_old"), "{err:?}");
        assert!(err.message().contains("0.10.0"), "{err:?}");

        // 没上报版本同样拒（拿不准就不派）。
        let err = super::validate_spec(
            &content,
            "linux",
            "DatabaseService",
            "linux-db",
            None,
            with_version(None),
        )
        .expect_err("未知版本必须拒绝");
        assert!(err.message().contains("agent_too_old"), "{err:?}");

        // 够版本 → 正常出 spec。
        assert!(
            super::validate_spec(
                &content,
                "linux",
                "DatabaseService",
                "linux-db",
                None,
                with_version(Some("0.10.0")),
            )
            .is_ok()
        );
    }

    #[test]
    fn a_hand_written_spec_cannot_bypass_the_max_agentd_gate() {
        let catalog = OVERRIDE_CATALOG.replace(
            "match = \"port:5432\"",
            "match = \"port:5432\"\nmax_agentd_version = \"0.10.0\"",
        );
        let content =
            crate::app::content::parse_content(&catalog, OVERRIDE_PACKS, OVERRIDE_TEMPLATES)
                .expect("fixture parses");
        let roots = vec!["/data".to_string()];
        let overrides = vec![override_source("port:5432", "/data/pg1/log")];
        let with_version = |version: Option<&'static str>| crate::app::log_source::SourceContext {
            log_sources: &overrides,
            roots: &roots,
            agent_version: version,
            flow_interface: None,
            sensitivity: Default::default(),
        };

        let err = super::validate_spec(
            &content,
            "linux",
            "DatabaseService",
            "linux-db",
            None,
            with_version(Some("0.11.0")),
        )
        .expect_err("new agentd must reject legacy unit");
        assert!(err.message().contains("agent_too_new"), "{err:?}");
        assert!(err.message().contains("0.10.0"), "{err:?}");

        let err = super::validate_spec(
            &content,
            "linux",
            "DatabaseService",
            "linux-db",
            None,
            with_version(None),
        )
        .expect_err("unknown version must reject legacy unit");
        assert!(err.message().contains("agent_too_new"), "{err:?}");

        assert!(
            super::validate_spec(
                &content,
                "linux",
                "DatabaseService",
                "linux-db",
                None,
                with_version(Some("0.10.0")),
            )
            .is_ok()
        );
    }

    #[test]
    fn a_standard_directory_still_wins_when_it_really_exists() {
        // 反向兼容：标准目录在、没有覆盖 → 照旧采标准目录（不要一刀切掉 path_exists 的世界）。
        let content = override_content();
        let mut facts = facts_with_paths(
            "linux",
            &[],
            &["/var/log/postgresql"],
            &["/var/log/postgresql"],
        );
        facts.listen_ports = vec!["tcp:5432".to_string()];
        let context = crate::app::log_source::SourceContext::default();
        let (spec, _) = super::derive_spec(
            &content,
            "LinuxData",
            "linux",
            "DatabaseService",
            &facts,
            None,
            context,
        )
        .expect("derives");
        let spec = WorkSpec::parse(&spec).expect("spec");
        let targets: Vec<&str> = spec.units[0]
            .sources
            .iter()
            .map(|source| source.target.as_str())
            .collect();
        assert_eq!(targets, vec!["/var/log/postgresql/*.csv"]);
    }

    // ── 自定义采集目录（`ApplicationLog` 面）──

    fn custom_source(source_id: &str, suffixes: &[&str]) -> StoredCustomLogSource {
        StoredCustomLogSource {
            agent_id: "agent-1".to_string(),
            source_id: source_id.to_string(),
            dir: "/data/logs/myproj".to_string(),
            suffixes: suffixes.iter().map(|v| v.to_string()).collect(),
            multiline: "none".to_string(),
            exclude_globs: Vec::new(),
            drop_if_contains: Vec::new(),
            detail: String::new(),
            updated_by: "admin".to_string(),
            updated_at: "2026-11-30T00:00:00Z".to_string(),
        }
    }

    fn custom_caps() -> LogsCapabilities {
        LogsCapabilities {
            file_inputs: vec![
                FILE_INPUT_ABSOLUTE_PATH.to_string(),
                FILE_INPUT_GLOB.to_string(),
            ],
            suffixes: vec![SUFFIX_MODE_LITERAL.to_string()],
            ..LogsCapabilities::default()
        }
    }

    #[test]
    fn application_log_merges_curated_and_host_config_units() {
        // D8：同平台两类并存时合并选中（Windows curated EvtApi + host_config 自定义目录）。
        let content = real_content();
        let facts = facts_with_paths("windows", &[], &[], &[]);
        let sources = vec![custom_source("myproj", &[])];
        let (encoded, _) = super::derive_spec_with_origins(
            &content,
            "WindowsServer",
            "windows",
            "ApplicationLog",
            &facts,
            None,
            crate::app::log_source::SourceContext {
                agent_version: Some("0.75.0"),
                ..Default::default()
            },
            &sources,
        )
        .expect("merged ApplicationLog spec");
        let spec = WorkSpec::parse_any(&encoded).expect("spec");
        let ids: Vec<&str> = spec
            .units
            .iter()
            .map(|unit| unit.unit_id.as_str())
            .collect();
        assert!(ids.contains(&"windows-evtlog-application"), "{ids:?}");
        let custom_id = custom_log_unit_id("myproj");
        assert!(ids.contains(&custom_id.as_str()), "{ids:?}");

        // Linux：没有 curated 单元，只有 host_config 来源也能派生。
        let linux_facts = facts_with_paths("linux", &[], &[], &[]);
        let (encoded, _) = super::derive_spec_with_origins(
            &content,
            "LinuxHost",
            "linux",
            "ApplicationLog",
            &linux_facts,
            None,
            Default::default(),
            &sources,
        )
        .expect("host_config-only ApplicationLog spec");
        let spec = WorkSpec::parse_any(&encoded).expect("spec");
        assert_eq!(spec.units.len(), 1);
        assert_eq!(spec.units[0].unit_id, custom_id);
    }

    #[test]
    fn windows_security_units_carry_typed_event_filters() {
        let content = real_content();
        // gateway 的跨仓 CI 在 feature 分支上检出的知识库是 alpha 通道；
        // “新单元 + 事件过滤”配套要靠知识库先合入该通道。没合入前跳过，
        // 避免 gateway 先合入时被另一仓尚未 promote 的数据拖红。
        if !content
            .units()
            .any(|unit| unit.unit_id == "windows-evtlog-logon")
        {
            eprintln!("skip: checked-in knowledge has no windows-evtlog-logon yet");
            return;
        }
        let facts = facts_with_paths("windows", &[], &[], &[]);
        let (encoded, _) = super::derive_spec_with_origins(
            &content,
            "WindowsServer",
            "windows",
            "LoginSession",
            &facts,
            None,
            crate::app::log_source::SourceContext {
                agent_version: Some("0.76.0"),
                ..Default::default()
            },
            &[],
        )
        .expect("LoginSession spec");
        let spec = WorkSpec::parse_any(&encoded).expect("spec");
        let logon = spec
            .units
            .iter()
            .find(|unit| unit.unit_id == "windows-evtlog-logon")
            .expect("windows-evtlog-logon selected");
        let source = logon
            .sources
            .iter()
            .find(|source| source.target.starts_with("win-evtx-channel:Security"))
            .expect("Security source");
        let filter = source
            .event_filter
            .as_ref()
            .expect("event filter preserved through gateway materialization");
        assert!(filter.include_event_ids.contains(&4624));
        assert!(filter.include_event_ids.contains(&4625));
        assert!(filter.include_event_ids.contains(&4776));
        assert!(
            spec.units
                .iter()
                .all(|unit| unit.unit_id != "windows-evtlog-security"),
            "new agent must not get the legacy full Security unit"
        );
        let object_access = spec
            .units
            .iter()
            .find(|unit| unit.unit_id == "windows-evtlog-object-access")
            .expect("object-access unit selected");
        assert_eq!(
            object_access.sources[0]
                .event_filter
                .as_ref()
                .expect("5140/5145 filter")
                .include_event_ids,
            vec![5140, 5145]
        );
        assert!(
            spec.units
                .iter()
                .any(|unit| unit.unit_id == "windows-evtlog-rdp"),
            "RDP is part of the default LoginSession baseline"
        );
        assert!(
            spec.units
                .iter()
                .any(|unit| unit.unit_id == "windows-evtlog-winrm"),
            "WinRM event 91 is part of the default LoginSession baseline"
        );
    }

    #[test]
    fn legacy_agent_keeps_the_full_windows_event_units() {
        let content = real_content();
        let facts = facts_with_paths("windows", &[], &[], &[]);
        let (encoded, _) = super::derive_spec_with_origins(
            &content,
            "WindowsServer",
            "windows",
            "LoginSession",
            &facts,
            None,
            crate::app::log_source::SourceContext {
                agent_version: Some("0.75.0"),
                ..Default::default()
            },
            &[],
        )
        .expect("LoginSession spec");
        let spec = WorkSpec::parse_any(&encoded).expect("spec");
        assert!(
            spec.units
                .iter()
                .any(|unit| unit.unit_id == "windows-evtlog-security"),
            "legacy agent should still get the full Security unit"
        );
        assert!(
            spec.units
                .iter()
                .all(|unit| unit.unit_id != "windows-evtlog-logon"),
            "legacy agent must not get the new min-version unit"
        );
    }

    #[test]
    fn windows_baseline_includes_4688_and_wmi() {
        let content = real_content();
        if !content
            .units()
            .any(|unit| unit.unit_id == "windows-evtlog-rdp")
        {
            eprintln!("skip: checked-in knowledge has no P1 Windows units yet");
            return;
        }
        let facts = facts_with_paths("windows", &[], &[], &[]);
        let source_context = || crate::app::log_source::SourceContext {
            agent_version: Some("0.76.0"),
            ..Default::default()
        };

        // 自动展开（省略 spec）：4688 是默认进程创建兜底，WMI 操作事件同步进入默认基线。
        let (encoded, _) = super::derive_spec_with_origins(
            &content,
            "WindowsServer",
            "windows",
            "PrivilegeExecution",
            &facts,
            None,
            source_context(),
            &[],
        )
        .expect("PrivilegeExecution baseline");
        let baseline = WorkSpec::parse_any(&encoded).expect("baseline spec");
        assert!(
            baseline
                .units
                .iter()
                .any(|unit| unit.unit_id == "windows-evtlog-process"),
            "4688 unit must be selected by the default PrivilegeExecution baseline"
        );
        assert!(
            baseline
                .units
                .iter()
                .any(|unit| unit.unit_id == "windows-evtlog-wmi"),
            "WMI unit must be selected by the default PrivilegeExecution baseline"
        );
        assert!(
            baseline
                .units
                .iter()
                .any(|unit| unit.unit_id == "windows-evtlog-identity-audit"),
            "baseline should still include the P0 identity-audit unit"
        );

        // 手写 spec 可以显式开启；即使单元是 draft，清单也必须正确带出过滤参数。
        let (encoded, _) = super::validate_spec(
            &content,
            "windows",
            "LoginSession",
            "windows-evtlog-rdp",
            None,
            source_context(),
        )
        .expect("manual RDP spec");
        let manual = WorkSpec::parse_any(&encoded).expect("manual spec");
        let rdp = manual
            .units
            .iter()
            .find(|unit| unit.unit_id == "windows-evtlog-rdp")
            .expect("explicit RDP unit");
        let source = rdp.sources.first().expect("RDP source");
        assert_eq!(
            source
                .event_filter
                .as_ref()
                .expect("filter")
                .include_event_ids,
            vec![21, 22, 24, 25]
        );
        let remote_connection = rdp
            .sources
            .iter()
            .find(|source| {
                source
                    .target
                    .contains("TerminalServices-RemoteConnectionManager")
            })
            .expect("RDP remote-connection source");
        assert_eq!(
            remote_connection
                .event_filter
                .as_ref()
                .expect("1149 filter")
                .include_event_ids,
            vec![1149]
        );

        let (encoded, _) = super::validate_spec(
            &content,
            "windows",
            "PrivilegeExecution",
            "windows-evtlog-process",
            None,
            source_context(),
        )
        .expect("manual 4688 spec");
        let manual = WorkSpec::parse_any(&encoded).expect("manual 4688 spec");
        let process = manual
            .units
            .iter()
            .find(|unit| unit.unit_id == "windows-evtlog-process")
            .expect("explicit 4688 unit");
        assert_eq!(
            process.sources[0]
                .event_filter
                .as_ref()
                .expect("4688 filter")
                .include_event_ids,
            vec![4688]
        );
    }

    #[test]
    fn custom_directories_materialize_one_unit_per_source() {
        let spec = super::materialize_custom_log_spec(
            &[
                custom_source("myproj", &["log"]),
                custom_source("other", &[]),
            ],
            Some(&custom_caps()),
            Default::default(),
        )
        .expect("materializes")
        .expect("has sources");
        let spec = WorkSpec::parse(&spec).expect("spec");
        // 一个来源一个单元：agentd 的 input_id 是 `work-{family}-{unit}`，
        // 合并成一个单元会让增删来源时 checkpoint 全部失配。
        assert_eq!(spec.units.len(), 2);
        let unit = &spec.units[0];
        assert_eq!(unit.unit_id, custom_log_unit_id("myproj"));
        assert_eq!(unit.capability, "collect_logs");
        assert_eq!(unit.sources.len(), 1);
        assert_eq!(unit.sources[0].kind, "FileGlob");
        assert_eq!(unit.sources[0].target, "/data/logs/myproj");
        assert_eq!(unit.sources[0].suffixes, vec!["log".to_string()]);
        assert_eq!(spec.units[1].unit_id, custom_log_unit_id("other"));
    }

    #[test]
    fn a_custom_directory_requiring_an_undeclared_suffix_capability_is_not_dispatched() {
        // 旧 agentd 不认识 `suffixes`，且去掉后缀等于“整个目录都采”—— 只能裁源，
        // 不能像 `drop_if_contains` 那样降级。
        let caps = LogsCapabilities {
            suffixes: Vec::new(),
            ..custom_caps()
        };
        let err = super::materialize_custom_log_spec(
            &[custom_source("myproj", &["log"])],
            Some(&caps),
            Default::default(),
        )
        .expect_err("must not dispatch");
        assert!(err.message().contains("suffixes:literal"), "{err:?}");

        // 不要后缀的那条仍然可派（后缀为空 = 不依赖这项能力）。
        let spec = super::materialize_custom_log_spec(
            &[custom_source("plain", &[])],
            Some(&caps),
            Default::default(),
        )
        .expect("materializes")
        .expect("has sources");
        assert!(spec.contains("/data/logs/myproj"));
    }

    #[test]
    fn a_custom_directory_degrades_drop_if_contains_instead_of_being_dropped() {
        let mut source = custom_source("myproj", &["log"]);
        source.drop_if_contains = vec!["noise".to_string()];
        let caps = custom_caps(); // 没有声明 drop_if_contains
        let spec = super::materialize_custom_log_spec(&[source], Some(&caps), Default::default())
            .expect("materializes")
            .expect("has sources");
        assert!(!spec.contains("drop_if_contains"), "{spec}");
        assert!(spec.contains("\"suffixes\":[\"log\"]"), "{spec}");
    }

    // ── 目录版本对齐：旧/新 spec 的范围关系 ──

    fn scope_source(target: &str) -> WorkSpecSource {
        WorkSpecSource {
            file_metrics: None,
            event_filter: None,
            kind: "FileGlob".to_string(),
            target: target.to_string(),
            multiline: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: Default::default(),
            drop_if_contains: Vec::new(),
        }
    }

    fn scope_unit(
        id: &str,
        requires_privilege: &str,
        sources: Vec<WorkSpecSource>,
    ) -> WorkSpecUnit {
        WorkSpecUnit {
            unit_id: id.to_string(),
            capability: "collect_logs".to_string(),
            rule_ref: "agent_uplink".to_string(),
            requires_privilege: requires_privilege.to_string(),
            sources,
            sensitivity: None,
        }
    }

    fn encode_units(units: Vec<WorkSpecUnit>) -> String {
        WorkSpec { units }.encode().expect("encode spec")
    }

    #[test]
    fn classify_scope_relabels_an_identical_spec() {
        let spec = encode_units(vec![scope_unit(
            "auth-log",
            "root",
            vec![scope_source("/var/log/auth.log")],
        )]);
        let diff = super::classify_scope(&spec, &spec).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Same);
        assert!(diff.added_units.is_empty());
        assert!(diff.removed_units.is_empty());
        assert!(diff.changed_units.is_empty());
    }

    #[test]
    fn classify_scope_accepts_a_strict_subset_as_narrowed() {
        let old_spec = encode_units(vec![
            scope_unit(
                "auth-log",
                "root",
                vec![
                    scope_source("/var/log/auth.log"),
                    scope_source("/var/log/secure"),
                ],
            ),
            scope_unit("kernel", "root", vec![scope_source("/var/log/kern.log")]),
        ]);
        let new_spec = encode_units(vec![scope_unit(
            "auth-log",
            "root",
            vec![scope_source("/var/log/auth.log")],
        )]);
        let diff = super::classify_scope(&old_spec, &new_spec).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Narrowed);
        assert_eq!(diff.removed_units, vec!["kernel".to_string()]);
        assert!(diff.added_units.is_empty());
        assert!(diff.changed_units.is_empty());

        // 权限降级也属于收窄。
        let old_spec = encode_units(vec![scope_unit(
            "auth-log",
            "root",
            vec![scope_source("/var/log/auth.log")],
        )]);
        let new_spec = encode_units(vec![scope_unit(
            "auth-log",
            "none",
            vec![scope_source("/var/log/auth.log")],
        )]);
        let diff = super::classify_scope(&old_spec, &new_spec).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Narrowed);
    }

    #[test]
    fn classify_scope_requires_confirmation_for_any_expansion() {
        let base = encode_units(vec![scope_unit(
            "auth-log",
            "none",
            vec![scope_source("/var/log/auth.log")],
        )]);
        // ① 新增单元
        let added_unit = encode_units(vec![
            scope_unit("auth-log", "none", vec![scope_source("/var/log/auth.log")]),
            scope_unit("kernel", "root", vec![scope_source("/var/log/kern.log")]),
        ]);
        let diff = super::classify_scope(&base, &added_unit).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Expanded);
        assert_eq!(diff.added_units, vec!["kernel".to_string()]);

        // ② 新增来源
        let added_source = encode_units(vec![scope_unit(
            "auth-log",
            "none",
            vec![
                scope_source("/var/log/auth.log"),
                scope_source("/var/log/secure"),
            ],
        )]);
        let diff = super::classify_scope(&base, &added_source).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Expanded);
        assert_eq!(diff.changed_units, vec!["auth-log".to_string()]);

        // ③ 权限升级
        let elevated = encode_units(vec![scope_unit(
            "auth-log",
            "root",
            vec![scope_source("/var/log/auth.log")],
        )]);
        let diff = super::classify_scope(&base, &elevated).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Expanded);
        assert_eq!(diff.changed_units, vec!["auth-log".to_string()]);

        // ④ 来源改写（不是子集也不是新增）
        let rewritten = encode_units(vec![scope_unit(
            "auth-log",
            "none",
            vec![scope_source("/var/log/audit.log")],
        )]);
        let diff = super::classify_scope(&base, &rewritten).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Expanded);
    }

    #[test]
    fn classify_scope_treats_order_only_differences_as_same() {
        let first = encode_units(vec![
            scope_unit(
                "auth-log",
                "root",
                vec![
                    scope_source("/var/log/auth.log"),
                    scope_source("/var/log/secure"),
                ],
            ),
            scope_unit("kernel", "root", vec![scope_source("/var/log/kern.log")]),
        ]);
        // 单元顺序、来源顺序都换一下，语义与 first 完全一致。
        let second = encode_units(vec![
            scope_unit("kernel", "root", vec![scope_source("/var/log/kern.log")]),
            scope_unit(
                "auth-log",
                "root",
                vec![
                    scope_source("/var/log/secure"),
                    scope_source("/var/log/auth.log"),
                ],
            ),
        ]);
        assert_ne!(first, second, "序列化字节不同，才能验证语义比较");
        let diff = super::classify_scope(&first, &second).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Same);
    }

    #[test]
    fn classify_scope_treats_rule_or_capability_change_as_expanded() {
        let base = encode_units(vec![scope_unit(
            "auth-log",
            "none",
            vec![scope_source("/var/log/auth.log")],
        )]);
        let mut changed_rule =
            scope_unit("auth-log", "none", vec![scope_source("/var/log/auth.log")]);
        changed_rule.rule_ref = "host_audit_v2".to_string();
        let diff =
            super::classify_scope(&base, &encode_units(vec![changed_rule])).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Expanded);
        assert_eq!(diff.changed_units, vec!["auth-log".to_string()]);

        let mut changed_capability =
            scope_unit("auth-log", "none", vec![scope_source("/var/log/auth.log")]);
        changed_capability.capability = "collect_metrics".to_string();
        let diff = super::classify_scope(&base, &encode_units(vec![changed_capability]))
            .expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Expanded);
        assert_eq!(diff.changed_units, vec!["auth-log".to_string()]);
    }

    #[test]
    fn classify_scope_reports_unparseable_specs_instead_of_guessing() {
        let good = encode_units(vec![scope_unit(
            "auth-log",
            "none",
            vec![scope_source("/var/log/auth.log")],
        )]);
        let err = super::classify_scope("not-json", &good).expect_err("old spec broken");
        assert!(err.contains("旧 spec"), "{err}");
        let err = super::classify_scope(&good, "{bad").expect_err("new spec broken");
        assert!(err.contains("新 spec"), "{err}");
    }

    #[test]
    fn classify_scope_ignores_sensitivity_metadata_changes() {
        let base = scope_unit("auth-log", "none", vec![scope_source("/var/log/auth.log")]);
        let old = encode_units(vec![base.clone()]);
        let mut aware = base;
        aware.sensitivity = Some(wist_contracts::work::UnitSensitivity {
            impact_scope: wist_contracts::sensitivity::impact_scope::INDIVIDUAL.to_string(),
            exploitability: wist_contracts::sensitivity::exploitability::HIGH_COST.to_string(),
            policy_tier: wist_contracts::sensitivity::policy_tier::STRICT.to_string(),
            redaction_groups: vec!["secrets_strict".to_string()],
        });
        let new = encode_units(vec![aware]);
        assert_ne!(old, new, "元数据变了，序列化字节应当不同");
        let diff = super::classify_scope(&old, &new).expect("classify");
        assert_eq!(diff.relation, super::ScopeRelation::Same);
        assert!(diff.changed_units.is_empty());
    }

    fn v3_logs_caps() -> LogsCapabilities {
        LogsCapabilities {
            file_inputs: vec![
                FILE_INPUT_ABSOLUTE_PATH.to_string(),
                FILE_INPUT_GLOB.to_string(),
            ],
            work_spec_schema_versions: vec!["v1".to_string(), "v2".to_string(), "v3".to_string()],
            ..LogsCapabilities::default()
        }
    }

    #[test]
    fn v3_spec_carries_gateway_computed_sensitivity_and_tenant_floor_only_tightens() {
        let content = real_content();
        let policy = crate::app::sensitivity::load_optional(&crate::test_support::knowledge_file(
            "sensitivity-policy.toml",
        ))
        .expect("load policy")
        .expect("present");
        let facts = facts_with_paths(
            "linux",
            &[],
            &["/var/log/auth.log", "/var/log/secure"],
            &["/var/log/auth.log"],
        );
        fn context<'a>(
            content: &'a ContentSet,
            policy: &'a crate::app::sensitivity::SensitivityPolicyTable,
            tenant_floor: Option<&'a BTreeMap<String, String>>,
        ) -> crate::app::log_source::SourceContext<'a> {
            crate::app::log_source::SourceContext {
                log_sources: &[],
                roots: &[],
                agent_version: None,
                flow_interface: None,
                sensitivity: crate::app::sensitivity::SensitivityResolver {
                    content: Some(content),
                    policy: Some(policy),
                    tenant_floor,
                },
            }
        }
        let (encoded, _) = super::derive_spec(
            &content,
            "LinuxHost",
            "linux",
            "LoginSession",
            &facts,
            Some(&v3_logs_caps()),
            context(&content, &policy, None),
        )
        .expect("derives v3");
        let v3 = wist_contracts::work::WorkSpecV3::parse(&encoded).expect("v3 spec");
        let sensitivity = &v3.units[0].sensitivity;
        assert_eq!(sensitivity.impact_scope, "individual");
        assert_eq!(sensitivity.exploitability, "low_cost");
        assert_eq!(sensitivity.policy_tier, "strict");
        assert_eq!(
            sensitivity.redaction_groups,
            vec!["secrets_strict".to_string(), "identity_hash".to_string()]
        );

        // 租户覆盖只能收紧：更宽的 `open` 不会把 strict 放宽。
        let looser_floor = BTreeMap::from([("Logs".to_string(), "open".to_string())]);
        let (encoded, _) = super::derive_spec(
            &content,
            "LinuxHost",
            "linux",
            "LoginSession",
            &facts,
            Some(&v3_logs_caps()),
            context(&content, &policy, Some(&looser_floor)),
        )
        .expect("derives v3");
        let v3 = wist_contracts::work::WorkSpecV3::parse(&encoded).expect("v3 spec");
        assert_eq!(v3.units[0].sensitivity.policy_tier, "strict");

        // 旧 agent 只报 v2/v1：仍然发 v2/v1，不带 sensitivity 字段。
        let v2_only = LogsCapabilities {
            work_spec_schema_versions: vec!["v1".to_string(), "v2".to_string()],
            ..v3_logs_caps()
        };
        let (encoded, _) = super::derive_spec(
            &content,
            "LinuxHost",
            "linux",
            "LoginSession",
            &facts,
            Some(&v2_only),
            context(&content, &policy, None),
        )
        .expect("derives v2");
        assert!(!encoded.contains("sensitivity"), "{encoded}");
        assert_eq!(
            wist_contracts::work::WorkSpecV2::parse(&encoded)
                .expect("v2")
                .schema_version,
            "v2"
        );
    }

    #[test]
    fn v3_spec_tenant_floor_tightens_a_less_strict_family() {
        let content = content();
        let policy = crate::app::sensitivity::load_optional(&crate::test_support::knowledge_file(
            "sensitivity-policy.toml",
        ))
        .expect("load policy")
        .expect("present");
        let facts = facts(&["postgresql"]);
        let floor = BTreeMap::from([("Logs".to_string(), "strict".to_string())]);
        let context = crate::app::log_source::SourceContext {
            log_sources: &[],
            roots: &[],
            agent_version: None,
            flow_interface: None,
            sensitivity: crate::app::sensitivity::SensitivityResolver {
                content: Some(&content),
                policy: Some(&policy),
                tenant_floor: Some(&floor),
            },
        };
        let (encoded, _) = super::derive_spec(
            &content,
            "LinuxCompute",
            "linux",
            "DatabaseService",
            &facts,
            Some(&v3_logs_caps()),
            context,
        )
        .expect("derives v3");
        let v3 = wist_contracts::work::WorkSpecV3::parse(&encoded).expect("v3 spec");
        let sensitivity = &v3.units[0].sensitivity;
        assert_eq!(sensitivity.policy_tier, "strict");
        assert_eq!(
            sensitivity.redaction_groups,
            vec!["secrets_strict".to_string(), "identity_hash".to_string()]
        );
    }
}
