//! 采集面视图（D4）：主机采集视图 + 面总览。
//!
//! 对应设计 `wist-design/doc/design/edge/collection-faces-ia.md` §3.3：
//!
//! * `GET /api/v1/admin/hosts/{host_id}/faces` —— 这台机器上的载体面（host /
//!   container 作用域）与服务面（关键服务实例映射到的面），按面给出就绪度/可采/
//!   当前采集状态；
//! * `GET /api/v1/admin/faces/overview` —— 全部面的覆盖：适用范围的主机数、正在采的主机数。
//!
//! 两张视图都**只读派生**：不另存状态，输入是已装载的知识库内容、主机事实摘要、
//! 生效中的常驻工作与关键服务快照。面元数据（`content_kind` / `scope` / 平台）来自
//! 知识库，服务实例 → 面来自 `service-faces.toml`（D4/D11），代码里不再手写映射。

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::Serialize;

use crate::api::ApiState;
use crate::api::admin_auth::require_admin_bearer;
use crate::api::admin_ops::agent_not_found_response;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::app::content::ContentSet;
use crate::app::key_service::collection::probeable;
use crate::app::key_service::lifecycle::InstanceRecord;
use crate::app::service_faces::ServiceFacesTable;
use wist_contracts::key_service::identity_kind;
use wist_contracts::work::StandingWork;

/// 面在平台上的就绪度：`ready` | `draft`（与预检/内容目录同一判据）。
fn family_state(content: &ContentSet, platform: &str, family: &str) -> &'static str {
    if content.is_family_ready(platform, family) {
        "ready"
    } else {
        "draft"
    }
}

/// 某个面在这台主机上的采集状态：取生效中的常驻工作。
///
/// 优先级：`active` > `paused` > `off`（已撤回/已取代不算在采）。
fn collection_state<'a>(
    works: &'a [StandingWork],
    family: &str,
) -> (&'static str, Option<&'a StandingWork>) {
    let mut paused = None;
    for work in works.iter().filter(|work| work.family == family) {
        match work.status.as_str() {
            "active" => return ("active", Some(work)),
            "paused" => paused = Some(work),
            _ => {}
        }
    }
    match paused {
        Some(work) => ("paused", Some(work)),
        None => ("off", None),
    }
}

/// 一个载体面（主机面 / 容器面）在某台主机上的视图。
#[derive(Debug, Serialize)]
pub struct HostCarrierFaceView {
    pub family: String,
    pub content_kind: String,
    pub scope: String,
    /// `ready` | `draft`
    pub state: &'static str,
    /// 载体存在（主机在线 / 平台就绪）即可采。
    pub collectable: bool,
    /// `active` | `paused` | `off`
    pub collection: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_origin: Option<String>,
}

/// 服务实例的某个服务面视图。
#[derive(Debug, Serialize)]
pub struct HostServiceFaceView {
    pub family: String,
    pub content_kind: String,
    pub scope: String,
    /// `ready` | `draft`
    pub state: &'static str,
    pub collectable: bool,
}

#[derive(Debug, Serialize)]
pub struct HostServiceRuntime {
    /// `container` | `host`
    pub form: &'static str,
}

/// 这台主机上的一个关键服务实例及其服务面。
#[derive(Debug, Serialize)]
pub struct HostServiceFacesView {
    pub key: String,
    pub service_type: String,
    pub runtime: HostServiceRuntime,
    pub grant: String,
    pub collection: String,
    pub intent: String,
    pub faces: Vec<HostServiceFaceView>,
}

#[derive(Debug, Serialize)]
pub struct HostFacesView {
    pub host_id: String,
    /// 主机平台（来自事实摘要 `os`）；空 = 还没上报。
    pub platform: String,
    pub carrier: Vec<HostCarrierFaceView>,
    pub services: Vec<HostServiceFacesView>,
}

/// 一个服务实例的运行方式（D4）：容器身份 → `container`，其余 → `host`。
fn runtime_form(record: &InstanceRecord) -> &'static str {
    if record.service.identity.kind == identity_kind::IMAGE || record.service.container_id.is_some()
    {
        "container"
    } else {
        "host"
    }
}

fn service_faces_of(faces: &ServiceFacesTable, service_type: &str) -> Vec<String> {
    let entry = faces.faces_for(service_type);
    let mut out = Vec::new();
    for family in entry.log_faces.into_iter().chain(entry.metric_faces) {
        if !out.contains(&family) {
            out.push(family);
        }
    }
    out
}

/// 构造主机采集视图（纯函数，便于单测）。
pub fn build_host_faces(
    host_id: &str,
    platform: &str,
    content: &ContentSet,
    works: &[StandingWork],
    records: &[InstanceRecord],
    service_faces: &ServiceFacesTable,
) -> HostFacesView {
    let mut carrier = Vec::new();
    for meta in content
        .families()
        .filter(|meta| meta.scope != "service_instance")
        .filter(|meta| platform.is_empty() || meta.applies_to(platform))
    {
        let state = family_state(content, platform, &meta.id);
        let (collection, work) = collection_state(works, &meta.id);
        carrier.push(HostCarrierFaceView {
            family: meta.id.clone(),
            content_kind: meta.content_kind.clone(),
            scope: meta.scope.clone(),
            state,
            collectable: state == "ready",
            collection,
            work_id: work.map(|work| work.work_id.clone()),
            grant_origin: work.map(|work| {
                if work.grant_origin.trim().is_empty() {
                    wist_contracts::work::grant_origin::from_actor(&work.updated_by).to_string()
                } else {
                    work.grant_origin.clone()
                }
            }),
        });
    }

    let services = records
        .iter()
        .map(|record| {
            let faces = service_faces_of(service_faces, &record.service.service_type)
                .into_iter()
                .map(|family| {
                    let meta = content.family(&family);
                    let content_kind = meta
                        .map(|meta| meta.content_kind.clone())
                        .unwrap_or_default();
                    let scope = meta
                        .map(|meta| meta.scope.clone())
                        .unwrap_or_else(|| "service_instance".to_string());
                    let state = family_state(content, platform, &family);
                    HostServiceFaceView {
                        family,
                        content_kind,
                        scope,
                        state,
                        collectable: state == "ready" && probeable(&record.service),
                    }
                })
                .collect();
            HostServiceFacesView {
                key: record.service.key.clone(),
                service_type: record.service.service_type.clone(),
                runtime: HostServiceRuntime {
                    form: runtime_form(record),
                },
                grant: record.grant.as_str().to_string(),
                collection: record.collection.as_str().to_string(),
                intent: record.intent.as_str().to_string(),
                faces,
            }
        })
        .collect();

    HostFacesView {
        host_id: host_id.to_string(),
        platform: platform.to_string(),
        carrier,
        services,
    }
}

/// `GET /api/v1/admin/hosts/{host_id}/faces`
pub async fn view_host_faces(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(host_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &host_id).await {
        return response;
    }
    let knowledge = state.knowledge();
    let Some(content) = knowledge.content.as_deref() else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "content catalog is not configured",
        )
            .into_response();
    };
    let facts = match state.store.get_agent_fact_summary(&host_id).await {
        Ok(facts) => facts,
        Err(err) => {
            return ApiError::internal(
                codes::COLLECTION_FACES_UNAVAILABLE,
                "failed to load agent fact summary",
                err,
            )
            .into_response();
        }
    };
    let platform = facts.map(|facts| facts.os).unwrap_or_default();
    let works = match state.store.list_standing_work(&host_id).await {
        Ok(works) => works,
        Err(err) => {
            return ApiError::internal(
                codes::COLLECTION_FACES_UNAVAILABLE,
                "failed to load standing work",
                err,
            )
            .into_response();
        }
    };
    let records: Vec<InstanceRecord> = match state.key_services.read() {
        Ok(snapshot) => snapshot
            .registry
            .records()
            .values()
            .filter(|record| record.service.host_id == host_id)
            .cloned()
            .collect(),
        Err(err) => {
            return ApiError::internal(
                codes::COLLECTION_FACES_UNAVAILABLE,
                "failed to read key service snapshot",
                err.to_string(),
            )
            .into_response();
        }
    };
    let service_faces = knowledge
        .service_faces
        .clone()
        .unwrap_or_else(|| std::sync::Arc::new(ServiceFacesTable::default()));
    Json(build_host_faces(
        &host_id,
        &platform,
        content,
        &works,
        &records,
        &service_faces,
    ))
    .into_response()
}

/// 面总览的一行。
#[derive(Debug, Serialize)]
pub struct FaceOverviewRow {
    pub family: String,
    pub name_zh: String,
    pub name_en: String,
    pub content_kind: String,
    pub scope: String,
    /// `ready` | `draft`
    pub state: &'static str,
    /// 这个面适用的主机数（按主机事实里的平台判定；未知平台不计）。
    pub hosts_total: usize,
    /// 正在采这个面的主机数（`StandingWork.status = active`）。
    pub hosts_collecting: usize,
}

/// 构造面总览（纯函数，便于单测）。
pub fn build_faces_overview(
    content: &ContentSet,
    agent_platforms: &BTreeMap<String, String>,
    works: &[StandingWork],
) -> Vec<FaceOverviewRow> {
    let mut collecting: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for work in works.iter().filter(|work| work.status == "active") {
        collecting
            .entry(work.family.as_str())
            .or_default()
            .insert(work.agent_id.as_str());
    }
    content
        .families()
        .map(|meta| {
            // `platforms` 为空 = 全平台（与 `FamilyMeta::applies_to` 同口径）：
            // 不能窄化成 linux/macos，否则 Windows 主机计入 `hosts_total` 而 `state` 漏判。
            let state = if meta.platforms.is_empty() {
                if content.is_family_ready_any_platform(&meta.id) {
                    "ready"
                } else {
                    "draft"
                }
            } else if meta
                .platforms
                .iter()
                .any(|platform| content.is_family_ready(platform, &meta.id))
            {
                "ready"
            } else {
                "draft"
            };
            let applicable: BTreeSet<&str> = agent_platforms
                .iter()
                .filter(|(_, platform)| meta.applies_to(platform))
                .map(|(agent_id, _)| agent_id.as_str())
                .collect();
            let hosts_collecting = collecting
                .get(meta.id.as_str())
                .map(|agents| agents.iter().filter(|id| applicable.contains(*id)).count())
                .unwrap_or(0);
            FaceOverviewRow {
                family: meta.id.clone(),
                name_zh: meta.name_zh.clone(),
                name_en: meta.name_en.clone(),
                content_kind: meta.content_kind.clone(),
                scope: meta.scope.clone(),
                state,
                hosts_total: applicable.len(),
                hosts_collecting,
            }
        })
        .collect()
}

/// `GET /api/v1/admin/faces/overview`
pub async fn view_faces_overview(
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
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "content catalog is not configured",
        )
            .into_response();
    };
    let agent_ids = match state.store.list_agent_ids().await {
        Ok(agent_ids) => agent_ids,
        Err(err) => {
            return ApiError::internal(
                codes::COLLECTION_FACES_UNAVAILABLE,
                "failed to list agents",
                err,
            )
            .into_response();
        }
    };
    let works = match state.store.list_effective_standing_work().await {
        Ok(works) => works,
        Err(err) => {
            return ApiError::internal(
                codes::COLLECTION_FACES_UNAVAILABLE,
                "failed to load standing work",
                err,
            )
            .into_response();
        }
    };
    let mut agent_platforms = BTreeMap::new();
    for agent_id in agent_ids {
        let platform = match state.store.get_agent_fact_summary(&agent_id).await {
            Ok(Some(facts)) if !facts.os.trim().is_empty() => facts.os,
            Ok(_) => continue,
            Err(err) => {
                return ApiError::internal(
                    codes::COLLECTION_FACES_UNAVAILABLE,
                    "failed to load agent fact summary",
                    err,
                )
                .into_response();
            }
        };
        agent_platforms.insert(agent_id, platform);
    }
    Json(build_faces_overview(content, &agent_platforms, &works)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::key_service::lifecycle::{Collection, CollectionIntent, Grant, LifecycleStage};
    use wist_contracts::key_service::{KeyService, KeyServiceEndpoint, KeyServiceIdentity};

    fn content() -> ContentSet {
        crate::app::content::load_content(
            &crate::test_support::knowledge_file("catalog.toml"),
            &crate::test_support::knowledge_file("packs.toml"),
            &crate::test_support::knowledge_file("templates.toml"),
        )
        .expect("load checked-in content")
    }

    fn service_faces() -> ServiceFacesTable {
        crate::app::service_faces::load_optional(&crate::test_support::knowledge_file(
            "service-faces.toml",
        ))
        .expect("load service faces")
        .expect("service-faces.toml present")
    }

    fn work(agent_id: &str, family: &str, status: &str, updated_by: &str) -> StandingWork {
        StandingWork {
            work_id: format!("work-{agent_id}-{family}"),
            agent_id: agent_id.to_string(),
            family: family.to_string(),
            spec: "{}".to_string(),
            catalog_version: 39,
            proposal_id: None,
            plan_version: 1,
            effective_from: "2026-12-19T00:00:00Z".to_string(),
            status: status.to_string(),
            grant_origin: String::new(),
            spec_origin: String::new(),
            updated_by: updated_by.to_string(),
            updated_at: "2026-12-19T00:00:00Z".to_string(),
        }
    }

    fn postgres_record(container: bool) -> InstanceRecord {
        InstanceRecord {
            service: KeyService {
                key: "host-a::postgres::5432".to_string(),
                host_id: "host-a".to_string(),
                service_type: "postgres".to_string(),
                version: Some("16".to_string()),
                identity: KeyServiceIdentity {
                    kind: if container {
                        identity_kind::IMAGE.to_string()
                    } else {
                        identity_kind::PACKAGE.to_string()
                    },
                    value: "postgres".to_string(),
                },
                endpoints: vec![KeyServiceEndpoint {
                    protocol: "tcp".to_string(),
                    bind_ip: "127.0.0.1".to_string(),
                    port: 5432,
                }],
                container_id: container.then(|| "deadbeef".to_string()),
                evidence: Vec::new(),
                last_seen: "2026-12-19T00:00:00Z".to_string(),
            },
            stage: LifecycleStage::Active,
            grant: Grant::Granted,
            collection: Collection::Off,
            intent: CollectionIntent::On,
            policy_id: None,
            missed_rounds: 0,
            first_seen_at: "2026-12-19T00:00:00Z".to_string(),
            updated_at: "2026-12-19T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn host_faces_separates_carrier_and_service_faces() {
        let content = content();
        let works = vec![
            work("host-a", "InternalFlow", "active", "admin"),
            work("host-a", "HostMetrics", "paused", "auto:baseline"),
        ];
        let records = vec![postgres_record(true)];
        let view = build_host_faces(
            "host-a",
            "linux",
            &content,
            &works,
            &records,
            &service_faces(),
        );
        let internal = view
            .carrier
            .iter()
            .find(|row| row.family == "InternalFlow")
            .expect("InternalFlow carrier face");
        assert_eq!(internal.scope, "host");
        assert_eq!(internal.content_kind, "FlowRecords");
        assert_eq!(internal.state, "ready");
        assert_eq!(internal.collection, "active");
        assert_eq!(internal.grant_origin.as_deref(), Some("admin"));

        let host_metrics = view
            .carrier
            .iter()
            .find(|row| row.family == "HostMetrics")
            .expect("HostMetrics carrier face");
        assert_eq!(host_metrics.collection, "paused");
        assert_eq!(host_metrics.grant_origin.as_deref(), Some("auto_baseline"));

        assert!(
            view.carrier
                .iter()
                .all(|row| row.scope != "service_instance")
        );
        assert_eq!(view.services.len(), 1);
        let service = &view.services[0];
        assert_eq!(service.service_type, "postgres");
        assert_eq!(service.runtime.form, "container");
        let families: Vec<&str> = service
            .faces
            .iter()
            .map(|face| face.family.as_str())
            .collect();
        assert!(families.contains(&"DatabaseMetrics"), "{families:?}");
        assert!(families.contains(&"DatabaseService"), "{families:?}");
        let metrics = service
            .faces
            .iter()
            .find(|face| face.family == "DatabaseMetrics")
            .expect("DatabaseMetrics face");
        assert_eq!(metrics.scope, "service_instance");
        assert_eq!(metrics.state, "ready");
        assert!(metrics.collectable);
    }

    #[test]
    fn faces_overview_counts_applicable_hosts_and_active_collection() {
        let content = content();
        let mut agent_platforms = BTreeMap::new();
        agent_platforms.insert("host-a".to_string(), "linux".to_string());
        agent_platforms.insert("host-b".to_string(), "linux".to_string());
        agent_platforms.insert("mac-a".to_string(), "macos".to_string());
        let works = vec![
            work("host-a", "InternalFlow", "active", "admin"),
            work("host-b", "InternalFlow", "paused", "admin"),
            work("mac-a", "InternalFlow", "active", "admin"),
        ];
        let overview = build_faces_overview(&content, &agent_platforms, &works);
        let internal = overview
            .iter()
            .find(|row| row.family == "InternalFlow")
            .expect("InternalFlow row");
        assert_eq!(internal.scope, "host");
        assert_eq!(internal.content_kind, "FlowRecords");
        assert_eq!(internal.state, "ready");
        // InternalFlow 只适用 Linux：mac-a 不计入 hosts_total；只有 host-a 真正 active。
        assert_eq!(internal.hosts_total, 2);
        assert_eq!(internal.hosts_collecting, 1);

        let host_metrics = overview
            .iter()
            .find(|row| row.family == "HostMetrics")
            .expect("HostMetrics row");
        assert_eq!(host_metrics.hosts_total, 3);
    }
}
