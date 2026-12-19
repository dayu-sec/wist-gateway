use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use std::collections::BTreeMap;

use serde::Serialize;
use wist_contracts::sensitivity::{derive_policy_tier, policy_tier::tighter};
use wist_contracts::work::ContainerFilters;

use crate::api::codes;
use crate::api::error::ApiError;

use crate::app::content::PLATFORMS;
use crate::app::content::is_collectable_source;

use super::{ApiState, admin_auth::require_admin_bearer, rate_limit};

// ─────────────────────────────────────────────────────────────────────────────
// 采集内容目录的只读视图
//
// 为什么要有它：内容目录（catalog / packs / templates）装载与校验在启动时做，
// 但「网关到底装了什么、哪些面已经能采、哪些还只能落原文」需要一个能看的地方 ——
// 这也是「部分可用/渐进启用」的可见面（见 doc/design/center/agent-work-templates.md §6.1）。
//
// **两个轴分开报**：采集（能不能派下去把原文拿回来）与解析（拿回来的能不能归类、抽字段）。
// 只报一个就会让人把「采到了但认不出是谁」当成已就绪，或反过来拿规则去卡采集。
//
// 该端点不在 jumo 静态模型 binding.mju 的声明里，与 host_metrics / pipeline / software
// 同一模式（模型里没有这些内部视图路由）。重新生成控制面代码时需回补本模块与路由。
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct TemplateView {
    template_id: String,
    machine_class: String,
    platform: String,
    /// 策展成熟度（**不是**授权闸门）。
    status: String,
    /// 派生：展开后的面集。
    family_scope: Vec<String>,
    /// 派生：展开后单元能力的并集。
    capability_scope: Vec<String>,
}

#[derive(Debug, Serialize)]
struct FamilyReadinessView {
    family: String,
    /// 采集就绪（`status = active`）的单元数。
    active_units: usize,
    /// 采集就绪**且**解析就绪（`rule_ref` 非空）的单元数。
    parse_ready_units: usize,
    total_units: usize,
    /// 采集就绪：这个面能被派下去采。
    ready: bool,
    /// 解析就绪：采下来的记录能被归类、抽字段。**不参与授权闸门**。
    parse_ready: bool,
}

#[derive(Debug, Serialize)]
struct ReadinessView {
    platform: String,
    families: Vec<FamilyReadinessView>,
}

#[derive(Debug, Serialize)]
struct FamilyView {
    /// 协议值（大小写敏感，不翻译）。
    id: String,
    /// 允许出现的平台；空 = 全平台。
    platforms: Vec<String>,
    /// 类别级正交轴（D2/D4/D9）。
    content_kind: String,
    scope: String,
    impact_scope: String,
    exploitability: String,
    /// 派生策略档（D9）：由两维经 3×3 映射得出，不另存为真源。
    policy_tier: String,
    /// 支持的单元来源（D8）：`curated` | `host_config`。
    origins: Vec<String>,
    /// 兼容别名（保留一版）：由 `origins` 含 `host_config` 派生。
    /// 前端改读 `origins`。
    ///
    /// 这类面在知识库里没有单元：就绪/授权不能按单元数判，页面要显示「按主机配置」
    /// 而不是「未建单元」。前端按这个字段分支，**不要**按面 id 硬编码。
    host_configured: bool,
    semantics_version: i64,
    name_zh: String,
    name_en: String,
    summary_zh: String,
    summary_en: String,
}

#[derive(Debug, Serialize)]
struct UnitSourceView {
    kind: String,
    target: String,
    multiline: String,
    /// 选源排除项（空则不输出，保持旧响应的字节不变）。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude_globs: Vec<String>,
    /// 文件名后缀筛选（空则不输出，与 `exclude_globs` 同一纪律）。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    suffixes: Vec<String>,
    /// 容器选源过滤器（空则不输出，与 `exclude_globs` 同一纪律）。
    #[serde(skip_serializing_if = "ContainerFilters::is_empty")]
    filters: ContainerFilters,
    /// 噪音行丢弃子串（空则不输出）。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    drop_if_contains: Vec<String>,
    /// agentd 今天能不能执行这条来源（与网关派活闸门**同一判据**）。
    executable: bool,
}

#[derive(Debug, Serialize)]
struct UnitView {
    unit_id: String,
    family: String,
    platform: String,
    capability: String,
    /// 采集前提条件（空 = 无条件）。
    #[serde(rename = "match")]
    match_expr: String,
    rule_ref: String,
    requires_privilege: String,
    /// 单元来源（D8）：`curated` | `host_config`。
    origin: String,
    status: String,
    /// 采集就绪（`status = active`）。
    collect_ready: bool,
    /// 解析就绪（`rule_ref` 非空）。**不参与闸门**。
    parse_ready: bool,
    /// 至少一条来源 agentd 能执行（否则派下去也会报 `unsupported`）。
    executable: bool,
    /// L3 受限搜索的根（unit 级舰队上限；空 = 不搜）。
    ///
    /// 这里只展示**声明值**；真正生效的 roots 还要与网关 `[collection]
    /// allowed_source_roots` 取交集（见设计 §5.4 / §6.1.1）。
    search_roots: Vec<String>,
    /// 要求的最低 agentd 版本（包级与单元级取高者）；`None` = 无要求。
    #[serde(skip_serializing_if = "Option::is_none")]
    min_agentd_version: Option<String>,
    sources: Vec<UnitSourceView>,
}

#[derive(Debug, Serialize)]
struct ContentView {
    catalog_version: i64,
    superseded_by: Option<i64>,
    /// 面词表：ID、平台归属与展示文案（**值来自知识库**，不是前端硬编码）。
    families: Vec<FamilyView>,
    /// 采集单元明细：一个面具体采什么（来源 / 条件 / 规则 / 权限）。
    units: Vec<UnitView>,
    templates: Vec<TemplateView>,
    readiness: Vec<ReadinessView>,
}

/// 查看网关已装载的采集内容：面词表、单元明细、模板组成、各平台的面就绪度。
pub async fn view_content(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let knowledge = state.knowledge();
    let Some(content) = knowledge.content.as_deref() else {
        // 不是 404：端点存在，只是这台网关**没配**内容目录 —— 与「没发布」区分开，
        // 与 discovery-policies 未配置时回 503 同一约定。
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "content catalog is not configured",
        )
            .into_response();
    };

    let templates = content
        .templates()
        .map(|template| TemplateView {
            template_id: template.template_id.clone(),
            machine_class: template.machine_class.clone(),
            platform: template.platform.clone(),
            status: template.status.clone(),
            family_scope: template.family_scope.clone(),
            capability_scope: template.capability_scope.clone(),
        })
        .collect();

    let units = content
        .units()
        .map(|unit| {
            let sources: Vec<UnitSourceView> = unit
                .sources
                .iter()
                .map(|source| UnitSourceView {
                    kind: source.kind.clone(),
                    target: source.target.clone(),
                    multiline: source.multiline.clone(),
                    exclude_globs: source.exclude_globs.clone(),
                    suffixes: source.suffixes.clone(),
                    filters: source.filters.clone(),
                    drop_if_contains: source.drop_if_contains.clone(),
                    executable: is_collectable_source(
                        &unit.capability,
                        &source.kind,
                        &source.target,
                    ),
                })
                .collect();
            UnitView {
                unit_id: unit.unit_id.clone(),
                family: unit.family.clone(),
                platform: unit.platform.clone(),
                capability: unit.capability.clone(),
                match_expr: unit.match_expr.clone(),
                rule_ref: unit.rule_ref.clone(),
                requires_privilege: unit.requires_privilege.clone(),
                origin: unit.origin.clone(),
                status: unit.status.clone(),
                collect_ready: unit.collect_ready(),
                parse_ready: unit.parse_ready(),
                executable: sources.iter().any(|source| source.executable),
                search_roots: unit.search_roots.clone(),
                min_agentd_version: unit.min_agentd_version.clone(),
                sources,
            }
        })
        .collect();

    let readiness = PLATFORMS
        .iter()
        .copied()
        .map(|platform| ReadinessView {
            platform: platform.to_string(),
            families: content
                .family_readiness(platform)
                .into_iter()
                .map(|entry| FamilyReadinessView {
                    ready: entry.collect_ready(),
                    parse_ready: entry.parse_ready(),
                    family: entry.family,
                    active_units: entry.active_units,
                    parse_ready_units: entry.parse_ready_units,
                    total_units: entry.total_units,
                })
                .collect(),
        })
        .collect();

    // 租户运行时覆盖（D9）：按内容形态的策略档下限，只能收紧（`tighter`）。
    let tenant_floor: BTreeMap<String, String> =
        match state.store.list_sensitivity_tenant_overrides().await {
            Ok(rows) => rows
                .into_iter()
                .map(|row| (row.content_kind, row.min_tier))
                .collect(),
            Err(err) => {
                return ApiError::internal(
                    codes::COLLECTION_SENSITIVITY_OVERRIDE_UNAVAILABLE,
                    "failed to load sensitivity tenant overrides",
                    err,
                )
                .into_response();
            }
        };

    let families = content
        .families()
        .map(|meta| FamilyView {
            id: meta.id.clone(),
            platforms: meta.platforms.clone(),
            content_kind: meta.content_kind.clone(),
            scope: meta.scope.clone(),
            impact_scope: meta.impact_scope.clone(),
            exploitability: meta.exploitability.clone(),
            policy_tier: {
                let base = derive_policy_tier(&meta.impact_scope, &meta.exploitability);
                match tenant_floor.get(&meta.content_kind) {
                    Some(floor) => tighter(base, floor).to_string(),
                    None => base.to_string(),
                }
            },
            origins: meta.origins.clone(),
            host_configured: meta.supports_origin(wist_contracts::work::unit_origin::HOST_CONFIG),
            semantics_version: meta.semantics_version,
            name_zh: meta.name_zh.clone(),
            name_en: meta.name_en.clone(),
            summary_zh: meta.summary_zh.clone(),
            summary_en: meta.summary_en.clone(),
        })
        .collect();

    Json(ContentView {
        catalog_version: content.catalog_version,
        superseded_by: content.superseded_by,
        families,
        units,
        templates,
        readiness,
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit_view() -> UnitView {
        UnitView {
            unit_id: "linux-db-service".to_string(),
            family: "DatabaseService".to_string(),
            platform: "linux".to_string(),
            capability: "collect_logs".to_string(),
            match_expr: String::new(),
            rule_ref: String::new(),
            requires_privilege: "root".to_string(),
            origin: "curated".to_string(),
            status: "active".to_string(),
            collect_ready: true,
            parse_ready: false,
            executable: true,
            search_roots: Vec::new(),
            min_agentd_version: None,
            sources: Vec::new(),
        }
    }

    fn source(filters: ContainerFilters, exclude_globs: Vec<String>) -> UnitSourceView {
        UnitSourceView {
            kind: "FileGlob".to_string(),
            target: "/var/log/containers/*.log".to_string(),
            multiline: "none".to_string(),
            exclude_globs,
            suffixes: Vec::new(),
            filters,
            drop_if_contains: Vec::new(),
            executable: true,
        }
    }

    #[test]
    fn unit_source_view_keeps_old_response_bytes_when_nothing_is_selected() {
        // 老响应里没有这两个键；空的时候必须一个都不多出来（页面与旧客户端都按缺省处理）。
        let json = serde_json::to_value(source(ContainerFilters::default(), Vec::new()))
            .expect("serialize");
        assert!(json.get("filters").is_none(), "{json}");
        assert!(json.get("exclude_globs").is_none(), "{json}");
        assert!(json.get("drop_if_contains").is_none(), "{json}");
    }

    #[test]
    fn unit_source_view_serializes_drop_if_contains() {
        let mut view = source(ContainerFilters::default(), Vec::new());
        view.drop_if_contains = vec!["pam_unix(cron:session)".to_string()];
        let json = serde_json::to_value(view).expect("serialize");
        assert_eq!(json["drop_if_contains"][0], "pam_unix(cron:session)");
    }

    /// 采集面视图的两个新字段：字段名被**页面读取**（都是可选字段 —— 名字漂了只会静默不显示，
    /// 不会报错），所以必须钉在测试里。
    #[test]
    fn unit_view_serializes_search_roots_and_min_agentd_version() {
        let mut view = unit_view();
        view.search_roots = vec!["/data".to_string(), "/srv".to_string()];
        view.min_agentd_version = Some("0.10.0".to_string());
        let json = serde_json::to_value(view).expect("serialize");
        assert_eq!(json["search_roots"][0], "/data");
        assert_eq!(json["min_agentd_version"], "0.10.0");
    }

    /// 没有声明就不输出 `min_agentd_version`（旧目录/旧网关字节不变）。
    #[test]
    fn unit_view_omits_an_absent_min_agentd_version() {
        let json = serde_json::to_value(unit_view()).expect("serialize");
        assert!(json.get("min_agentd_version").is_none(), "{json}");
        assert_eq!(json["search_roots"], serde_json::json!([]));
    }

    #[test]
    fn unit_source_view_serializes_filters_and_omits_empty_lists() {
        let json = serde_json::to_value(source(
            ContainerFilters {
                namespace_in: vec!["prod".to_string()],
                pod_not_in: Vec::new(),
                name_in: Vec::new(),
                name_not_in: Vec::new(),
            },
            vec!["/var/log/containers/*_kube-system_*.log".to_string()],
        ))
        .expect("serialize");
        assert_eq!(json["filters"]["namespace_in"][0], "prod");
        assert!(
            json["filters"].get("pod_not_in").is_none(),
            "空列表不输出：{}",
            json["filters"]
        );
        assert_eq!(
            json["exclude_globs"][0],
            "/var/log/containers/*_kube-system_*.log"
        );
    }
}
