//! 关键服务的管理面：实例清单 / 候选队列 / 实例级授权。
//!
//! ## 数据从哪来
//!
//! 订阅端（`app::key_service`）每轮把注册表与人工例外发布成一份只读快照
//! （`ApiState::key_services`）。这里**只读**快照，不改状态机。
//!
//! ## 为什么写入走文件
//!
//! 实例级例外的权威是 `grants.json`，状态机也读它。管理面写文件 + 同步快照；
//! 订阅端下一拍（≈10s）重载并立即调和一轮。**不给状态机加第二把可写锁**：
//! 两处都能改内存状态时，「页面看到的一版」和「状态机跑的一版」迟早会分叉。
//!
//! ## 候选列表
//!
//! 候选 = `grant = none` 且**还活着**（不是 `revoked`）的实例。撤销后的记录在清理窗口内
//! 仍是 `grant = none`，但它已经不在机器上了，列进候选只会让人以为又冒出来一个。
//!
//! ## 没有「预授权策略」
//!
//! 0.64 删掉了按类型/作用域的预授权策略：产品口径是**默认不采**，要采就必须有人对
//! **这个实例**表过态。`/key-collection-policies` 与 `policies.json` 都已移除。

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use wist_contracts::action_plan::ActionPlan;
use wist_contracts::key_service::{KeyService, KeyServiceEndpoint, KeyServiceIdentity};
use wist_contracts::local_work::AgentLocalWork;

use crate::api::ApiState;
use crate::api::admin_auth::require_admin_bearer;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::app::content::ContentSet;
use crate::app::key_service::collection::probeable;
use crate::app::key_service::collection_request;
use crate::app::key_service::lifecycle::{CollectionIntent, Grant, InstanceRecord};
use crate::app::key_service::manual::{GrantAction, ManualGrants};
use crate::app::service_faces::ServiceFacesTable;
use crate::infra::StoredActionApproval;

/// 列表过滤（全部可选，AND 语义）。
#[derive(Debug, Default, Deserialize)]
pub struct KeyServiceFilter {
    #[serde(default)]
    pub grant: Option<String>,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub service_type: Option<String>,
    #[serde(default)]
    pub host_id: Option<String>,
}

/// agentd 实测的**逐实例**采集结果（来自 `local_work.standing[].collection.targets`）。
///
/// 与 [`KeyServiceView::collection`] 分工：那是状态机口径（`InstanceRecord.collection`），
/// 只回答「该不该采」；这个回答「这台机器上这个库到底采没采上」。
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ObservedCollection<'a> {
    /// 采集器原样给的 `succeeded` / `failed` / `pending`。
    pub status: &'a str,
    /// 失败原因；成功时通常为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'a str>,
    /// 采集器最近一次观测的时刻（面级时间戳，同一次上报里所有目标共用）。
    pub observed_at: &'a str,
}

/// 「开通采集」的审批 / 签发进度（只对需要自动开通的服务类型有意义，如数据库）。
///
/// 为什么要暴露它：页面上「读不到密码文件（该实例未投放凭据）」与「库真的坏了」
/// 长得一模一样，而前者要做的是「去申请 / 去审批」，后者要做的是「去修库」。
/// 这一层只依据**审批单事实**判定，不去解析 agentd 的错误文本。
#[derive(Debug, Clone, Serialize)]
pub struct ProvisioningStatus {
    /// `pending` | `approved` | `issued` | `rejected` | `expired` | `unknown` | `not_required`。
    pub state: &'static str,
    /// 这张（最靠前的）单的 id。`state = not_required` 时为空（不序列化）。
    #[serde(skip_serializing_if = "String::is_empty")]
    pub approval_id: String,
    /// 单的到期时刻。`state = not_required` 时为空（不序列化）。
    #[serde(skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
}

impl ProvisioningStatus {
    /// 该类型**不需要**自动开通（无凭据投放流程，如 Kafka）。
    ///
    /// 显式给一个状态而不是 `null`：`null` 的语义是「没有绑在实例上的单」，
    /// 页面会据此说「未开通」—— 对 Kafka 是永远为真的假信息。
    fn not_required() -> Self {
        Self {
            state: "not_required",
            approval_id: String::new(),
            expires_at: String::new(),
        }
    }
}

/// 这个实例「迁移前的凭据身份」：历史上用**另一套 key 口径**签发过开通计划。
///
/// 今天只有一种情形：容器从 `container-<容器 ID>` 改成了 `container-<容器名>`
/// （contracts 0.17.4 / agentd 0.58）。旧单冻结的目录采集器已经不再读，而库里那个
/// `wist-probe` 账号仍在 —— 不认这段历史就会把重投判成「首次开通」并撞上「账号已存在」。
///
/// 暴露给页面的用途：把「申请采集」叫成「重新申请授权」，并说明会轮换旧账号。
#[derive(Debug, Clone, Serialize)]
pub struct CredentialMigration {
    /// 旧单下发过的凭据 key（当时 agentd 写盘的目录名）。
    pub from_credential_key: String,
    /// 那张旧单的单号（要追溯历史时用）。
    pub approval_id: String,
}

/// 一个实例的管理面视图（服务信息平铺 + 状态机字段）。
#[derive(Debug, Serialize)]
pub struct KeyServiceView<'a> {
    pub key: &'a str,
    pub host_id: &'a str,
    pub service_type: &'a str,
    pub version: Option<&'a str>,
    pub identity: &'a KeyServiceIdentity,
    pub endpoints: &'a [KeyServiceEndpoint],
    /// `published`（有宿主侧端点）/ `container`（没有宿主端口，但有容器身份：agentd 进
    /// 容器网络直采）/ `internal`（两者都没有，采不到）。
    ///
    /// 由 `endpoints` + `container_id` **派生**，不单独存储：它们是同一件事的两种表达，
    /// 存两份迟早不一致。
    pub exposure: &'static str,
    /// 现在是否真的能采：**有可采集面**（服务类型映射来自知识库/软件知识库 profile）
    /// 且 **agentd 能到达它**（有宿主端点，或能定位到容器）。
    pub collectable: bool,
    /// 服务自己的日志面（D4，来自 profile `log_faces`）。
    pub log_faces: Vec<String>,
    /// 服务自己的指标面（D4，来自 profile `metric_faces`）。
    pub metric_faces: Vec<String>,
    pub container_id: Option<&'a str>,
    pub evidence: &'a [String],
    pub last_seen: &'a str,
    pub stage: &'static str,
    pub grant: &'static str,
    pub collection: &'static str,
    /// agentd 实测的逐实例采集结果；`null` = 没报过 / 这一轮没匹配上。
    pub observed_collection: Option<ObservedCollection<'a>>,
    /// 这个实例的开通审批走到哪一步；`null` = 没有绑在它身上的单。
    pub provisioning: Option<ProvisioningStatus>,
    /// 这个实例的凭据目录换过口径时的迁移描述；`null` = 没有可继承的历史。
    pub migration: Option<CredentialMigration>,
    pub intent: &'static str,
    pub missed_rounds: u32,
    pub first_seen_at: &'a str,
    pub updated_at: &'a str,
}

/// 服务实例的宿主可达性。
pub mod exposure {
    /// 有宿主侧监听（含回环发布）：agentd 在本机能直接探到。
    pub const PUBLISHED: &str = "published";
    /// 没有宿主侧端点，但能定位到容器：agentd 读 `/proc/<pid>/net` 拿容器 netns 地址，
    /// **不需要**宿主发布端口。
    pub const CONTAINER: &str = "container";
    /// 既没有宿主端点也不是容器：授权仍可给，但采不到。
    pub const INTERNAL: &str = "internal";
}

/// 实例的可达性：有宿主端点 > 能定位到容器 > 采不到。
fn exposure_of(service: &KeyService) -> &'static str {
    if !service.endpoints.is_empty() {
        exposure::PUBLISHED
    } else if service.container_id.is_some() {
        exposure::CONTAINER
    } else {
        exposure::INTERNAL
    }
}

/// 服务实例的宿主可达性。
impl<'a> KeyServiceView<'a> {
    fn of(
        record: &'a InstanceRecord,
        observed: Option<ObservedCollection<'a>>,
        provisioning: Option<ProvisioningStatus>,
        migration: Option<CredentialMigration>,
        service_faces: &ServiceFacesTable,
        content: Option<&ContentSet>,
        platform: Option<&str>,
    ) -> Self {
        let faces = service_faces.faces_for(&record.service.service_type);
        let platform = platform.map(str::trim).filter(|value| !value.is_empty());
        let collectable = probeable(&record.service)
            && match content {
                Some(content) => service_faces.has_ready_collectable_face(
                    &record.service.service_type,
                    |family| match platform {
                        Some(platform) => content.is_family_ready(platform, family),
                        // 主机平台事实还没上报时退回「任一平台就绪」，避免把已就绪面一律算丢。
                        None => content.is_family_ready_any_platform(family),
                    },
                ),
                None => service_faces.has_collectable_face(&record.service.service_type),
            };
        Self {
            key: &record.service.key,
            host_id: &record.service.host_id,
            service_type: &record.service.service_type,
            version: record.service.version.as_deref(),
            identity: &record.service.identity,
            endpoints: &record.service.endpoints,
            exposure: exposure_of(&record.service),
            collectable,
            log_faces: faces.log_faces,
            metric_faces: faces.metric_faces,
            container_id: record.service.container_id.as_deref(),
            evidence: &record.service.evidence,
            last_seen: &record.service.last_seen,
            stage: record.stage.as_str(),
            grant: record.grant.as_str(),
            collection: record.collection.as_str(),
            observed_collection: observed,
            provisioning,
            migration,
            intent: record.intent.as_str(),
            missed_rounds: record.missed_rounds,
            first_seen_at: &record.first_seen_at,
            updated_at: &record.updated_at,
        }
    }
}

/// 计数（页面卡片用）。
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct KeyServiceCounts {
    pub total: usize,
    pub granted: usize,
    pub pending: usize,
    pub denied: usize,
}

#[derive(Debug, Serialize)]
pub struct KeyServiceList<'a> {
    /// 最近一帧 DSNAP 的接收时间（不是发布循环的心跳）；空 = 还没有数据。
    pub generated_at: &'a str,
    pub counts: KeyServiceCounts,
    pub services: Vec<KeyServiceView<'a>>,
}

impl<'a> KeyServiceList<'a> {
    fn build(
        generated_at: &'a str,
        records: impl Iterator<Item = &'a InstanceRecord>,
        service_faces: &ServiceFacesTable,
        content: Option<&ContentSet>,
        platforms: &BTreeMap<String, String>,
        observed: impl Fn(&InstanceRecord) -> Option<ObservedCollection<'a>>,
        provisioning: impl Fn(&InstanceRecord) -> Option<ProvisioningStatus>,
        migration: impl Fn(&InstanceRecord) -> Option<CredentialMigration>,
    ) -> Self {
        let mut counts = KeyServiceCounts::default();
        let services: Vec<KeyServiceView<'a>> = records
            .map(|record| {
                counts.total += 1;
                match record.grant {
                    Grant::Granted => counts.granted += 1,
                    Grant::Denied => counts.denied += 1,
                    Grant::None => counts.pending += 1,
                }
                KeyServiceView::of(
                    record,
                    observed(record),
                    provisioning(record),
                    migration(record),
                    service_faces,
                    content,
                    platforms.get(&record.service.host_id).map(String::as_str),
                )
            })
            .collect();
        Self {
            generated_at,
            counts,
            services,
        }
    }
}

/// 这个实例在 agentd 侧可能的采集目标身份（`target_ref`）。
///
/// 口径与 agentd 的 `PgInstanceEntry::instance()` / `MysqlInstanceEntry::instance()` 一致：
/// 宿主 `<type>:<host>:<port>`，容器 `<type>:pod-<ns>-<pod>` / `<type>:container-<名字>`。
/// 它俩都不是本模块另起的命名 —— 改那边就要同步这里。
fn target_refs_of(record: &InstanceRecord) -> Vec<String> {
    let service_type = record.service.service_type.as_str();
    let mut refs: Vec<String> = Vec::new();
    let mut push = |reference: String| {
        if !refs.contains(&reference) {
            refs.push(reference);
        }
    };
    // 容器：agentd 用容器名（sanitize 后）做身份；无名字时退回容器 ID。
    if let Some(key) = collection_request::container_credential_key(record) {
        push(format!("{service_type}:{key}"));
    }
    // 宿主：agentd 握手先试回环，再试实例自己绑定的地址（只绑了某张网卡时）。
    for endpoint in &record.service.endpoints {
        if !endpoint.protocol.eq_ignore_ascii_case("tcp") {
            continue;
        }
        let bind_ip = endpoint.bind_ip.trim();
        let mut hosts = vec!["127.0.0.1"];
        if !bind_ip.is_empty() && bind_ip != "0.0.0.0" && bind_ip != "::" && bind_ip != "127.0.0.1"
        {
            hosts.push(bind_ip);
        }
        for host in hosts {
            push(format!("{service_type}:{host}:{}", endpoint.port));
        }
    }
    refs
}

/// 在 agent 上报的本机工作视图里找到这个实例的逐目标结果。
///
/// 一台机上只有一个数据库指标面，它会带上所有库实例的结果；用 `target_ref` 精确对齐。
fn observed_collection_of<'a>(
    record: &InstanceRecord,
    agent: Option<&'a AgentLocalWork>,
) -> Option<ObservedCollection<'a>> {
    // 只有「本该在采」的实例才展示实测结果：agentd 的采集面是**按主机**开的，它会自探
    // 本机所有同类实例 —— 没授权 / 没开通凭据的实例必然采失败。把那种失败画到页面上，
    // 等于让用户去修一个从没批准过的采集。
    if !matches!(record.intent, CollectionIntent::On) {
        return None;
    }
    let work = agent?;
    let refs = target_refs_of(record);
    if refs.is_empty() {
        return None;
    }
    for standing in &work.standing {
        let Some(collection) = standing.collection.as_ref() else {
            continue;
        };
        for target in &collection.targets {
            if refs.iter().any(|want| want == &target.target_ref) {
                return Some(ObservedCollection {
                    status: target.status.as_str(),
                    error: target.last_error.as_deref(),
                    observed_at: collection.observed_at.as_str(),
                });
            }
        }
    }
    None
}

fn matches_filter(record: &InstanceRecord, filter: &KeyServiceFilter) -> bool {
    let eq = |expected: &Option<String>, actual: &str| {
        expected
            .as_deref()
            .map(|value| value.trim().is_empty() || value == actual)
            .unwrap_or(true)
    };
    eq(&filter.grant, record.grant.as_str())
        && eq(&filter.stage, record.stage.as_str())
        && eq(&filter.service_type, &record.service.service_type)
        && eq(&filter.host_id, &record.service.host_id)
}

/// `GET /api/v1/admin/key-services`
pub async fn list_key_services(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Query(filter): Query<KeyServiceFilter>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    // 快照只在锁内取一份**副本**：下面要按主机 awaited 存储读 agent，不能把读锁跨 await 拿着。
    let (generated_at, records) = {
        let snapshot = match state.key_services.read() {
            Ok(snapshot) => snapshot,
            Err(err) => return internal_lock_error(err.to_string()),
        };
        let records: Vec<InstanceRecord> = snapshot
            .registry
            .records()
            .values()
            .filter(|record| matches_filter(record, &filter))
            .cloned()
            .collect();
        (snapshot.generated_at.clone(), records)
    };
    // 逐主机取一次 `local_work`（同一台机上的多个实例共用一份上报）。读失败不静默降级成
    // 「没报过」—— 那样页面会把「采集中」退回「未采」，等于用一次存储故障伪造采集状态。
    let mut agents: BTreeMap<String, Option<AgentLocalWork>> = BTreeMap::new();
    // 逐主机取一次审批单（同一台机上的多个实例共用一份）。开通进度只看审批单事实，
    // 不去解析 agentd 的错误文本。
    let mut approvals: BTreeMap<String, Vec<StoredActionApproval>> = BTreeMap::new();
    let mut host_platforms: BTreeMap<String, String> = BTreeMap::new();
    for record in &records {
        let host_id = record.service.host_id.clone();
        if agents.contains_key(&host_id) {
            continue;
        }
        let agent = match state.store.get_agent(&host_id).await {
            Ok(agent) => agent.and_then(|agent| agent.local_work),
            Err(err) => {
                return ApiError::internal(
                    codes::AGENT_STORE_UNAVAILABLE,
                    "failed to load agent store",
                    err,
                )
                .into_response();
            }
        };
        agents.insert(host_id.clone(), agent);
        // 按主机平台判断服务面就绪度（与 `/hosts/{id}/faces` 同口径）；读不到事实摘要
        // 不能静默当成“全平台就绪”，保留空平台走兼容回落。
        let platform = match state.store.get_agent_fact_summary(&host_id).await {
            Ok(facts) => facts.map(|facts| facts.os).unwrap_or_default(),
            Err(err) => {
                return ApiError::internal(
                    codes::AGENT_STORE_UNAVAILABLE,
                    "failed to load agent fact summary",
                    err,
                )
                .into_response();
            }
        };
        host_platforms.insert(host_id.clone(), platform);
        // 同理：读不到审批单不当成「没有单」—— 宁可不显示进度，也不能谎称「未开通」。
        let host_approvals = match state.store.list_action_approvals(Some(&host_id)).await {
            Ok(approvals) => approvals,
            Err(err) => {
                return ApiError::internal(
                    codes::APPROVAL_LOAD_FAILED,
                    "failed to load action approvals",
                    err,
                )
                .into_response();
            }
        };
        approvals.insert(host_id, host_approvals);
    }
    let knowledge = state.knowledge();
    let service_faces = knowledge
        .service_faces
        .clone()
        .unwrap_or_else(|| std::sync::Arc::new(ServiceFacesTable::default()));
    let content = knowledge.content.clone();
    let list = KeyServiceList::build(
        &generated_at,
        records.iter(),
        &service_faces,
        content.as_deref(),
        &host_platforms,
        |record| {
            observed_collection_of(
                record,
                agents
                    .get(&record.service.host_id)
                    .and_then(|agent| agent.as_ref()),
            )
        },
        |record| {
            // 按主机取一次审批单（同一台机上的实例共用）。主机不在表里只会出现在
            // 存储读失败的上游分支（那里已经 500）；这里当作「没有单」处理，
            // 而 `provisioning_of` 仍会给无开通流程的类型（Kafka 等）一个 `not_required`。
            let host_approvals = approvals
                .get(&record.service.host_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            provisioning_of(record, host_approvals)
        },
        |record| {
            let host_approvals = approvals
                .get(&record.service.host_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            migration_of(record, host_approvals)
        },
    );
    Json(list).into_response()
}

/// `GET /api/v1/admin/key-services/candidates`
///
/// 候选 = 未表态且仍在场的实例（撤销后的记录不算）。
pub async fn list_key_service_candidates(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Query(filter): Query<KeyServiceFilter>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    // 快照只在锁内取一份**副本**：下面要逐主机 awaited 读审批单，不能把读锁跨 await 拿着。
    let (generated_at, records) = {
        let snapshot = match state.key_services.read() {
            Ok(snapshot) => snapshot,
            Err(err) => return internal_lock_error(err.to_string()),
        };
        let records: Vec<InstanceRecord> = snapshot
            .registry
            .records()
            .values()
            .filter(|record| record.grant == Grant::None)
            .filter(|record| {
                record.stage != crate::app::key_service::lifecycle::LifecycleStage::Revoked
            })
            .filter(|record| matches_filter(record, &filter))
            .cloned()
            .collect();
        (snapshot.generated_at.clone(), records)
    };
    // 候选还没被授权，不会有采集结果（不必读 local_work）；但「迁移过来的候选」要看审批历史。
    let mut approvals: BTreeMap<String, Vec<StoredActionApproval>> = BTreeMap::new();
    let mut host_platforms: BTreeMap<String, String> = BTreeMap::new();
    for record in &records {
        let host_id = record.service.host_id.clone();
        if approvals.contains_key(&host_id) {
            continue;
        }
        let platform = match state.store.get_agent_fact_summary(&host_id).await {
            Ok(facts) => facts.map(|facts| facts.os).unwrap_or_default(),
            Err(err) => {
                return ApiError::internal(
                    codes::AGENT_STORE_UNAVAILABLE,
                    "failed to load agent fact summary",
                    err,
                )
                .into_response();
            }
        };
        host_platforms.insert(host_id.clone(), platform);
        let host_approvals = match state.store.list_action_approvals(Some(&host_id)).await {
            Ok(approvals) => approvals,
            Err(err) => {
                return ApiError::internal(
                    codes::APPROVAL_LOAD_FAILED,
                    "failed to load action approvals",
                    err,
                )
                .into_response();
            }
        };
        approvals.insert(host_id, host_approvals);
    }
    let knowledge = state.knowledge();
    let service_faces = knowledge
        .service_faces
        .clone()
        .unwrap_or_else(|| std::sync::Arc::new(ServiceFacesTable::default()));
    let content = knowledge.content.clone();
    let list = KeyServiceList::build(
        &generated_at,
        records.iter(),
        &service_faces,
        content.as_deref(),
        &host_platforms,
        // 候选还没被授权：它不可能有采集结果，也没必要去读它的审批单。
        |_| None,
        |_| None,
        // 但候选正需要这条：迁移过来的实例要在候选里就能看出「这是重新申请授权」。
        |record| {
            let host_approvals = approvals
                .get(&record.service.host_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            migration_of(record, host_approvals)
        },
    );
    Json(list).into_response()
}

/// `POST /api/v1/admin/key-services/grants`
///
/// 实例级人工授权：允许 / 禁止 / 恢复默认。写 `grants.json`，订阅端下一拍重载并调和。
#[derive(Debug, Deserialize)]
pub struct KeyServiceGrantRequest {
    #[serde(default)]
    pub keys: Vec<String>,
    /// `grant` / `deny` / `inherit`。
    pub action: String,
}

#[derive(Debug, Serialize)]
pub struct KeyServiceGrantResponse {
    /// 实际发生变化的实例数（已经是目标状态的不计）。
    pub updated: usize,
    /// 写入后的例外总数。
    pub total_overrides: usize,
}

/// 一次批量最多多少个实例：页面全选也不会超过这个量级；防止误传全量库。
const MAX_GRANT_KEYS: usize = 1000;

/// 「加载-修改-保存」串行化：文件很小，竞争可忽略；不串行会丢并发写。
fn grants_write_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

pub async fn set_key_service_grants(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<KeyServiceGrantRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let Some(action) = GrantAction::parse(&input.action) else {
        return ApiError::bad_request(
            codes::KEY_SERVICE_GRANT_REQUEST_INVALID,
            format!(
                "action 必须是 grant / deny / inherit，收到 {:?}",
                input.action
            ),
        )
        .into_response();
    };
    let mut keys: Vec<String> = input
        .keys
        .into_iter()
        .map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty())
        .collect();
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        return ApiError::bad_request(
            codes::KEY_SERVICE_GRANT_REQUEST_INVALID,
            "keys 不能为空".to_string(),
        )
        .into_response();
    }
    if keys.len() > MAX_GRANT_KEYS {
        return ApiError::bad_request(
            codes::KEY_SERVICE_GRANT_REQUEST_INVALID,
            format!("一次最多 {MAX_GRANT_KEYS} 个实例"),
        )
        .into_response();
    }

    let state_dir = &state.config.key_service.state_dir;
    // 锁中毒也要继续：临界区只有文件读写，不能因为别的线程 panicked 就永久禁写。
    let _guard = grants_write_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut grants = ManualGrants::load(state_dir);
    let updated = grants.apply(&keys, action);
    if updated > 0
        && let Err(err) = grants.save(state_dir)
    {
        return ApiError::internal(
            codes::KEY_SERVICE_GRANT_STORE_FAILED,
            "failed to store manual grants",
            err,
        )
        .into_response();
    }
    // **不动快照**：授权值必须来自同一次调和，否则在订阅端下一拍（≤10s）之前，
    // 页面会把「旧的授权值」配上「新的决定」显示成假象。
    // 页面已经用「下一轮轮询后重新判定」说明了这段延迟。
    Json(KeyServiceGrantResponse {
        updated,
        total_overrides: grants.len(),
    })
    .into_response()
}

/// 审批通过并成功下发后，把实例授权置为 `granted`（只写文件，不改快照）。
///
/// 只给「采集审批」链路用：授权值必须在**计划真的下发了**之后才成立，
/// 否则会出现「页面已授权、队列里什么都没有」。
pub(crate) fn grant_key_service(state: &ApiState, key: &str) -> std::io::Result<usize> {
    let key = key.trim();
    if key.is_empty() {
        return Ok(0);
    }
    // 与 `set_key_service_grants` 共用同一把串行化锁：两条写路径不能互相丢更新。
    let _guard = grants_write_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let state_dir = &state.config.key_service.state_dir;
    let mut grants = ManualGrants::load(state_dir);
    // 人工「禁止」优先于任何开通回执：agent 重发一条旧的 `succeeded` 不能把 Denied
    // 覆盖回 granted（否则撤销采集会被一次重放绕过）。要重新允许，先把实例改回默认，
    // 再发起新的采集申请。
    if grants.get(key) == Some(Grant::Denied) {
        log::warn!(
            "event=KeyServiceGrantSkippedDenied key_service={key} \
             detail=\"provision callback cannot override an explicit deny\""
        );
        return Ok(0);
    }
    let updated = grants.apply(&[key.to_string()], GrantAction::Grant);
    if updated > 0 {
        grants.save(state_dir)?;
    }
    Ok(updated)
}

/// `POST /api/v1/admin/key-services/collection-requests`
///
/// 采集授权不再直接写 `grants.json`：先编一份 `db.provision.apply` 计划，走既有审批 /
/// 签发；**回执成功**（账号与密码已经真正落地）时由 `report_action_result`
/// 把实例置为 `granted`。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionRequest {
    pub key: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// 串行化「查重 + 建单」：两张待批单被同时签发时，两次 apply 会并发，
/// 最终密码文件与数据库里的密码可能对不上（各自写各自的）。
static COLLECTION_REQUEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Serialize)]
pub struct CollectionRequestResponse {
    pub approval_id: String,
    pub agent_id: String,
    pub key: String,
    pub engine: String,
    pub service_key: String,
    pub risk_level: String,
}

pub async fn create_collection_request(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<CollectionRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let key = input.key.trim().to_string();
    if key.is_empty() {
        return ApiError::bad_request(
            codes::KEY_SERVICE_GRANT_REQUEST_INVALID,
            "key 不能为空".to_string(),
        )
        .into_response();
    }
    let record = {
        let snapshot = match state.key_services.read() {
            Ok(snapshot) => snapshot,
            Err(err) => return internal_lock_error(err.to_string()),
        };
        snapshot.registry.records().get(&key).cloned()
    };
    let Some(record) = record else {
        return ApiError::not_found(
            codes::KEY_SERVICE_UNAVAILABLE,
            format!("unknown key service {key}"),
        )
        .into_response();
    };
    if record.stage == crate::app::key_service::lifecycle::LifecycleStage::Revoked {
        return ApiError::conflict(
            codes::KEY_SERVICE_UNAVAILABLE,
            format!("{key} is revoked; wait for it to reappear before requesting collection"),
        )
        .into_response();
    }
    if record.grant == Grant::Denied {
        return ApiError::conflict(
            codes::KEY_SERVICE_GRANT_REQUEST_INVALID,
            format!("{key} is explicitly denied; change the grant before requesting collection"),
        )
        .into_response();
    }
    // 先算凭据 key：下面的查重要用它判断「已有的那张单是不是陈旧占位」。
    let Some(engine) = collection_request::engine_for(&record.service.service_type) else {
        return ApiError::bad_request(
            codes::KEY_SERVICE_GRANT_REQUEST_INVALID,
            format!(
                "service type {} has no database probe",
                record.service.service_type
            ),
        )
        .into_response();
    };
    let Some(service_key) = collection_request::service_key_for(&record) else {
        return ApiError::conflict(
            codes::KEY_SERVICE_GRANT_REQUEST_INVALID,
            format!(
                "{key} has neither a container id nor a TCP endpoint; cannot derive credential key"
            ),
        )
        .into_response();
    };
    // 同一实例只允许一张未签发的审批单：重复点击不该堆出一串待批记录。
    // 锁把「查重 → 建单」变成一个临界区；否则并发请求会各建一张，
    // 两张都签发后两次 apply 会抢着改同一个账号。
    let _create_guard = COLLECTION_REQUEST_LOCK.lock().await;
    if let Some(pending) =
        pending_approval_for_key(&state, &record.service.host_id, &key, &service_key).await
    {
        return ApiError::conflict(
            codes::KEY_SERVICE_APPROVAL_PENDING,
            format!("{key} already has a pending approval {pending}"),
        )
        .into_response();
    }
    let target = match super::action_plans::plan_target_for(&state, &record.service.host_id).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    let requested_by = crate::api::admin_auth::admin_actor(&state.config);
    let reason = input.reason;
    // 这个实例以前签发过开通计划吗？有则说明 `wist-probe` 很可能是本链路建的，允许轮换
    // 密码；首次开通保持 false —— 库里若已有一个同名的（人类/其它工具的）账号，宁可让
    // apply 拒掉，也不静默接管它。
    let host_approvals = state
        .store
        .list_action_approvals(Some(&record.service.host_id))
        .await
        // 读不到审批历史就退回最严的一侧（当作首次开通），不静默放开轮换。
        .unwrap_or_default();
    // 同一实例换了凭据目录口径（容器 ID → 容器名）时，历史那张**已签发**的单说明
    // `wist-probe` 是本链路建的，且当时的目录已经没人读了。不认这段历史，重投会被判成
    // 「首次开通」→ `rotate_existing = false` → apply 撞「账号已存在」，用户点一次、签一次
    // 还是不通。所以这里把迁移也当成「可轮换」的依据。
    let migration = migration_of(&record, &host_approvals);
    let rotate_existing = has_issued_provisioning(&host_approvals, &key) || migration.is_some();
    if let Some(migration) = &migration {
        log::info!(
            "event=CollectionReauthorizeMigrated key={key} service_key={service_key} from_credential_key={} previous_approval={} rotate_existing=true detail=\"凭据目录口径升级（容器 ID → 容器名）：本次重投会轮换旧的 wist-probe 账号\"",
            migration.from_credential_key,
            migration.approval_id
        );
    }
    let Some(plan) = collection_request::build_plan(
        &record,
        target,
        &state.config.tenant_id,
        &state.config.environment_id,
        &requested_by,
        reason.clone(),
        rotate_existing,
        chrono::Utc::now(),
        // 计划比审批单多活 5 分钟：否则「最后一秒签发」会撞 plan_expired。
        state.config.plan_approval_ttl_seconds.saturating_add(300),
    ) else {
        return ApiError::bad_request(
            codes::KEY_SERVICE_GRANT_REQUEST_INVALID,
            "failed to compile a collection plan".to_string(),
        )
        .into_response();
    };
    // 快速失败：机器还没上报 `db.provision.apply` 时，现在就说清楚，
    // 不要让审批人批完、签发时才撞 `capability_missing`。
    if let Err(response) =
        super::action_plans::ensure_plan_capable(&state, &record.service.host_id, &plan).await
    {
        return response;
    }
    match super::action_approvals::store_pending_approval(
        &state,
        &record.service.host_id,
        plan,
        reason,
    )
    .await
    {
        Ok(approval) => Json(CollectionRequestResponse {
            approval_id: approval.approval_id,
            agent_id: record.service.host_id,
            key,
            engine: engine.as_str().to_string(),
            service_key,
            risk_level: "R2".to_string(),
        })
        .into_response(),
        Err(response) => response,
    }
}

/// 该实例以前有没有**签发过**开通计划（= `wist-probe` 很可能是本链路建的）。
///
/// 只看 `issued_plan_json`：未签发的申请不算（计划可能被驳回或过期）。
fn has_issued_provisioning(approvals: &[StoredActionApproval], key: &str) -> bool {
    use crate::app::key_service::collection_request::SELECTOR_KEY_SERVICE;
    approvals.iter().any(|approval| {
        approval
            .issued_plan_json
            .as_deref()
            .and_then(|issued| serde_json::from_str::<ActionPlan>(issued).ok())
            .is_some_and(|plan| {
                plan.target
                    .selectors
                    .get(SELECTOR_KEY_SERVICE)
                    .map(String::as_str)
                    == Some(key)
            })
    })
}

/// 迁移检测：这个实例的历史审批单用的是**另一套**凭据 key。
///
/// 三个条件全部满足才算（宁可漏判，也不能把一个人类建的账号误判成「可以接管」）：
/// 1. 当前口径推出来的 key 与历史 key 不同；
/// 2. 历史 key 正好是这套实例的旧形状（`container-<容器 ID>`）；
/// 3. 那张单**已签发**（`issued_plan_json`）—— 只有签发过才会在库里建账号、在机器上写目录。
fn migration_of(
    record: &InstanceRecord,
    approvals: &[StoredActionApproval],
) -> Option<CredentialMigration> {
    let current = collection_request::service_key_for(record)?;
    let legacy = collection_request::legacy_credential_keys(record);
    if legacy.is_empty() {
        return None;
    }
    let mut hit: Option<CredentialMigration> = None;
    for approval in approvals {
        let Some(plan) = approval
            .issued_plan_json
            .as_deref()
            .and_then(|issued| serde_json::from_str::<ActionPlan>(issued).ok())
        else {
            continue;
        };
        let Some(issued_key) = collection_request::credential_key_of_plan(&plan) else {
            continue;
        };
        // 已经按**新口径**投过就不算迁移了 —— 否则重投完页面会永远写着「重新申请授权」。
        if issued_key == current {
            return None;
        }
        if hit.is_none() && legacy.iter().any(|key| key == issued_key) {
            hit = Some(CredentialMigration {
                from_credential_key: issued_key.to_string(),
                approval_id: approval.approval_id.clone(),
            });
        }
    }
    hit
}

/// 同一实例是否已有一张**有效的**未签发审批单（`pending` / 已批未签发）。
///
/// 「有效」= 计划里冻结的 `credential_key` 与**现在**推导出来的一致。计划摘要在申请那一刻
/// 就冻住了，所以口径变过的旧单仍会挂在库里（0.67.0 之前容器用的是容器 ID）；它签下去只会
/// 写到一个采集器读不到的目录 —— 既不该占位（会把该实例永久卡在 409），也不该让人签。
/// 遇到就作废（`expired`）并记一条 warn 说明原因。
async fn pending_approval_for_key(
    state: &ApiState,
    agent_id: &str,
    key: &str,
    expected_credential_key: &str,
) -> Option<String> {
    let approvals = state
        .store
        .list_action_approvals(Some(agent_id))
        .await
        .ok()?;
    for approval in approvals {
        if approval.issued_plan_json.is_some() {
            continue;
        }
        if approval.status != "pending" && approval.status != "approved" {
            continue;
        }
        let Ok(plan) = serde_json::from_str::<ActionPlan>(&approval.plan_json) else {
            continue;
        };
        if !reserves_key_service(&plan, key) {
            continue;
        }
        if is_current_reservation(&plan, expected_credential_key) {
            return Some(approval.approval_id);
        }
        log::warn!(
            "event=StaleCollectionApprovalExpired approval_id={} key={} expected_credential_key={} detail=\"计划里冻结的 credential_key 与当前口径不一致（口径升级前建的单），作废后重新申请\"",
            approval.approval_id,
            key,
            expected_credential_key
        );
        let _ = state
            .store
            .set_action_approval_status(&approval.approval_id, "expired", None)
            .await;
    }
    None
}

/// 这张计划是不是绑在这条关键服务实例上。
fn reserves_key_service(plan: &ActionPlan, key: &str) -> bool {
    plan.target
        .selectors
        .get(collection_request::SELECTOR_KEY_SERVICE)
        .map(String::as_str)
        == Some(key)
}

/// 这张占位单**现在**还能不能代表该实例的凭据口径。
///
/// 推不出凭据 key 的计划（非开通类）保持原来的占位语义，不在这里放宽。
fn is_current_reservation(plan: &ActionPlan, expected_credential_key: &str) -> bool {
    match collection_request::credential_key_of_plan(plan) {
        Some(frozen) => frozen == expected_credential_key,
        None => true,
    }
}

/// 这个实例的开通进度。没有自动开通流程的类型（Kafka 等）返回 `not_required`：
/// 「没有单」不能被页面读成「未开通」。
fn provisioning_of(
    record: &InstanceRecord,
    approvals: &[StoredActionApproval],
) -> Option<ProvisioningStatus> {
    if collection_request::engine_for(&record.service.service_type).is_none() {
        return Some(ProvisioningStatus::not_required());
    }
    provisioning_status(approvals, &record.service.key)
}

/// 这个实例的开通走到哪一步。只看**绑在它身上**的单（`selectors.key_service`）。
///
/// 用优先级而不是「取最新一张」：轮换期可能同时存在「上一张已签发」与「新一张待审批」，
/// 前者回答「开通过没有」，后者回答「现在是不是有人在等」—— 两者都不能被对方盖掉。
fn provisioning_status(
    approvals: &[StoredActionApproval],
    key_service: &str,
) -> Option<ProvisioningStatus> {
    let mut best: Option<(&StoredActionApproval, u8)> = None;
    for approval in approvals {
        let Ok(plan) = serde_json::from_str::<ActionPlan>(&approval.plan_json) else {
            continue;
        };
        if !reserves_key_service(&plan, key_service) {
            continue;
        }
        let rank = provisioning_rank(approval);
        if best.is_none_or(|(_, known)| rank < known) {
            best = Some((approval, rank));
        }
    }
    best.map(|(approval, _)| ProvisioningStatus {
        state: provisioning_state(approval),
        approval_id: approval.approval_id.clone(),
        expires_at: approval.expires_at.clone(),
    })
}

/// 越小越靠前：已签发 > 已批未签发 > 待批 > 已驳回 > 已过期 > 未知。
fn provisioning_rank(approval: &StoredActionApproval) -> u8 {
    match provisioning_state(approval) {
        "issued" => 0,
        "approved" => 1,
        "pending" => 2,
        "rejected" => 3,
        "expired" => 4,
        _ => 5,
    }
}

fn provisioning_state(approval: &StoredActionApproval) -> &'static str {
    if approval.issued_plan_json.is_some() {
        return "issued";
    }
    match approval.status.as_str() {
        "pending" => "pending",
        "approved" => "approved",
        "rejected" => "rejected",
        "expired" => "expired",
        // 库被改坏 / 将来新增的状态：不谎称「待审批」，也不当成「没开通过」。
        _ => "unknown",
    }
}

fn internal_lock_error(err: String) -> Response {
    ApiError::internal(
        codes::KEY_SERVICE_UNAVAILABLE,
        "key-service snapshot is unavailable",
        err,
    )
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::key_service::lifecycle::{Collection, Grant, LifecycleStage};
    use wist_contracts::action_plan::{
        ActionPlanConstraints, ActionPlanMeta, ActionPlanProgram, ActionPlanStep, ActionPlanTarget,
        ApprovalMode, RiskLevel, STEP_KIND_INVOKE,
    };
    use wist_contracts::key_service::KeyService;
    use wist_contracts::local_work::{
        AgentLocalCollection, AgentLocalCollectionTarget, AgentLocalStandingWork,
    };

    fn test_faces() -> ServiceFacesTable {
        crate::app::service_faces::load_optional(&crate::test_support::knowledge_file(
            "service-faces.toml",
        ))
        .expect("load service faces")
        .expect("service-faces.toml present")
    }

    fn record(container: Option<&str>, bind_ip: &str, port: u16) -> InstanceRecord {
        InstanceRecord {
            service: KeyService {
                key: format!("host-a::postgres::{port}"),
                host_id: "host-a".to_string(),
                service_type: "postgres".to_string(),
                version: Some("16".to_string()),
                identity: KeyServiceIdentity {
                    kind: "image".to_string(),
                    value: "postgres".to_string(),
                },
                endpoints: vec![KeyServiceEndpoint {
                    protocol: "tcp".to_string(),
                    bind_ip: bind_ip.to_string(),
                    port,
                }],
                container_id: container.map(|_| "deadbeef".to_string()),
                evidence: container
                    .map(|name| vec![format!("container={name}")])
                    .unwrap_or_default(),
                last_seen: "2026-12-06T00:00:00Z".to_string(),
            },
            stage: LifecycleStage::Active,
            grant: Grant::Granted,
            collection: Collection::Off,
            intent: CollectionIntent::On,
            policy_id: None,
            missed_rounds: 0,
            first_seen_at: "2026-12-06T00:00:00Z".to_string(),
            updated_at: "2026-12-06T00:00:00Z".to_string(),
        }
    }

    fn target(target_ref: &str, status: &str, error: Option<&str>) -> AgentLocalCollectionTarget {
        AgentLocalCollectionTarget {
            target_ref: target_ref.to_string(),
            resource_ref: target_ref.to_string(),
            status: status.to_string(),
            last_error: error.map(str::to_string),
        }
    }

    fn agent_with(targets: Vec<AgentLocalCollectionTarget>) -> AgentLocalWork {
        AgentLocalWork {
            recorded_at: "2026-12-06T00:00:00Z".to_string(),
            gateway_sequence: 1,
            standing: vec![AgentLocalStandingWork {
                work_id: "work-host-a-DatabaseMetrics".to_string(),
                family: "DatabaseMetrics".to_string(),
                status: "active".to_string(),
                plan_version: 1,
                acknowledged_version: Some(1),
                effective_from: "2026-12-06T00:00:00Z".to_string(),
                tasks: Vec::new(),
                collection: Some(AgentLocalCollection {
                    prerequisites: "ready".to_string(),
                    result: "failure".to_string(),
                    reasons: Vec::new(),
                    observed_at: "2026-12-06T03:22:17Z".to_string(),
                    status: "failed".to_string(),
                    detail: String::new(),
                    targets,
                }),
            }],
            one_shot: Vec::new(),
            local_inputs: Vec::new(),
            metrics_interval_seconds: Some(15),
        }
    }

    /// 迁移前的实例记录：容器 ID 当凭据身份，证据里没有 `container=`（那时还没有）。
    fn pre_migration_record() -> InstanceRecord {
        let mut record = record(Some("test-postgres-1"), "127.0.0.1", 35432);
        record.service.key = "host-a::postgres::deadbeef".to_string();
        record.service.evidence.clear();
        record
    }

    fn plan_for(record: &InstanceRecord) -> ActionPlan {
        collection_request::build_plan(
            record,
            collection_request::target_for("host-a", None, "node-a", None, "linux", "x86_64"),
            "tenant-a",
            "env-a",
            "admin:test",
            None,
            false,
            chrono::Utc::now(),
            600,
        )
        .expect("plan")
    }

    fn issued(approval_id: &str, plan: &ActionPlan) -> StoredActionApproval {
        let json = serde_json::to_string(plan).expect("plan json");
        StoredActionApproval {
            approval_id: approval_id.to_string(),
            agent_id: "host-a".to_string(),
            plan_digest: String::new(),
            risk_level: "R2".to_string(),
            requested_by: "admin:test".to_string(),
            reason: None,
            requested_at: "2026-12-06T00:00:00Z".to_string(),
            plan_json: json.clone(),
            required_approvers: 1,
            status: "issued".to_string(),
            approved_at: Some("2026-12-06T00:00:00Z".to_string()),
            expires_at: "2026-12-07T00:00:00Z".to_string(),
            issued_plan_json: Some(json),
        }
    }

    /// 升级后重投要认历史：旧单冻结的是 `container-<容器 ID>`，现在采集器读 `container-<容器名>`。
    #[test]
    fn a_legacy_container_id_plan_is_detected_as_a_migration() {
        let current = record(Some("test-postgres-1"), "127.0.0.1", 35432);
        let approvals = vec![issued("apv-old", &plan_for(&pre_migration_record()))];

        let migration = migration_of(&current, &approvals).expect("应当认出旧口径");
        assert_eq!(migration.from_credential_key, "container-deadbeef");
        assert_eq!(migration.approval_id, "apv-old");
    }

    /// 已经是新口径的单不是迁移 —— 不能拿它当「可以接管既有账号」的依据。
    #[test]
    fn a_plan_that_already_used_the_current_key_is_not_a_migration() {
        let current = record(Some("test-postgres-1"), "127.0.0.1", 35432);
        let approvals = vec![issued("apv-new", &plan_for(&current))];
        assert!(migration_of(&current, &approvals).is_none());
    }

    /// 别的容器的历史不能算到这台库头上（宁可漏判，不可误判）。
    #[test]
    fn another_containers_history_does_not_count() {
        let current = record(Some("test-postgres-1"), "127.0.0.1", 35432);
        let mut other = pre_migration_record();
        other.service.container_id = Some("cafebabe".to_string());
        let approvals = vec![issued("apv-other", &plan_for(&other))];
        assert!(migration_of(&current, &approvals).is_none());
    }

    /// 只有**签发过**的单才算：没签发的申请没在库里建过账号、也没写过目录。
    #[test]
    fn a_pending_approval_is_not_a_migration() {
        let current = record(Some("test-postgres-1"), "127.0.0.1", 35432);
        let mut approval = issued("apv-pending", &plan_for(&pre_migration_record()));
        approval.issued_plan_json = None;
        approval.status = "pending".to_string();
        assert!(migration_of(&current, &[approval]).is_none());
    }

    /// 已经按新口径投过之后，就不再算迁移（否则重投完页面会永远写着「重新申请授权」）。
    #[test]
    fn a_completed_reprovisioning_ends_the_migration() {
        let current = record(Some("test-postgres-1"), "127.0.0.1", 35432);
        let approvals = vec![
            issued("apv-old", &plan_for(&pre_migration_record())),
            issued("apv-new", &plan_for(&current)),
        ];
        assert!(migration_of(&current, &approvals).is_none());
    }

    /// 现场症状：agentd 报了「哪个实例失败、为什么」，列表就不能只显示一句聚合错误。
    #[test]
    fn a_failed_target_is_reported_as_not_collecting() {
        let record = record(Some("warp-hub-dev-pg"), "127.0.0.1", 55439);
        let agent = agent_with(vec![target(
            "postgres:container-warp-hub-dev-pg",
            "failed",
            Some(
                "读不到密码文件 /etc/wist-agentd/secrets/postgres/container-warp-hub-dev-pg/password",
            ),
        )]);

        let observed = observed_collection_of(&record, Some(&agent)).expect("应当匹配到逐目标结果");

        assert_eq!(observed.status, "failed");
        assert!(
            observed.error.unwrap_or_default().contains("密码文件"),
            "失败原因要原样带到页面上"
        );
        assert_eq!(observed.observed_at, "2026-12-06T03:22:17Z");
    }

    /// 宿主实例（无容器）的回退口径：`postgres:127.0.0.1:<port>`。
    #[test]
    fn a_host_instance_matches_the_loopback_ref() {
        let record = record(None, "0.0.0.0", 5432);
        let agent = agent_with(vec![target("postgres:127.0.0.1:5432", "succeeded", None)]);

        let observed = observed_collection_of(&record, Some(&agent)).expect("应当匹配到逐目标结果");
        assert_eq!(observed.status, "succeeded");
        assert!(observed.error.is_none());
    }

    /// Kafka 与数据库共用一套 `target_ref` 口径：agentd 发 `kafka:127.0.0.1:<port>`，
    /// 网关按端点回环 ref join。此前 Kafka 发 `kafka:<cluster>:<broker>`，两边永不相等。
    #[test]
    fn a_kafka_instance_joins_the_loopback_collection_target() {
        let mut record = record(None, "0.0.0.0", 9092);
        record.service.service_type = "kafka".to_string();
        record.service.key = "host-a::kafka::9092".to_string();
        let agent = agent_with(vec![target("kafka:127.0.0.1:9092", "succeeded", None)]);

        let observed = observed_collection_of(&record, Some(&agent)).expect("Kafka 也要能 join");
        assert_eq!(observed.status, "succeeded");
    }

    /// k8s 里的 Kafka：网关按 **pod 身份**（`k8s=` 证据优先）算 ref，agentd 必须报同一个。
    ///
    /// 这条是跨仓契约的消费端：agentd 曾经只报 `kafka:container-<容器名>`，两边永不相等，
    /// 现场表现是「采集面采集正常、实例永远未采·待下发」（3 台 k8s 节点上的 kafka）。
    #[test]
    fn a_k8s_kafka_instance_joins_the_pod_identity() {
        let mut record = record(Some("kafka"), "0.0.0.0", 9092);
        record.service.service_type = "kafka".to_string();
        record.service.key = "host-a::kafka::kafka".to_string();
        // 容器只在集群网络里，没有宿主端点；身份只能从证据里的 `k8s=` 推。
        record.service.endpoints.clear();
        record.service.evidence = vec![
            "container=kafka".to_string(),
            "k8s=default/kafka-controller-0".to_string(),
            "identity=image:kafka".to_string(),
        ];
        let agent = agent_with(vec![
            target("kafka:pod-default-kafka-controller-0", "succeeded", None),
            // 集群级目标（离线分区等）不属于任何实例，不应被 join。
            target("kafka:YrPzqa2CUmWgQ71CjNnL8w", "succeeded", None),
        ]);

        let observed = observed_collection_of(&record, Some(&agent))
            .expect("k8s 上的 kafka 必须能 join 到 pod 身份");
        assert_eq!(observed.status, "succeeded");
    }

    /// 只报容器名**不应该**被当成同一个实例。
    ///
    /// 这一条同时也是「不要给 k8s 实例加 `container-<名字>` 兜底 ref」的理由：
    /// 同一台机上不同 namespace 的同名容器（如两个 `kafka`）会被贴成同一个实例。
    #[test]
    fn a_k8s_instance_is_not_joined_by_the_container_name_ref() {
        let mut record = record(Some("kafka"), "0.0.0.0", 9092);
        record.service.service_type = "kafka".to_string();
        record.service.endpoints.clear();
        record.service.evidence = vec![
            "container=kafka".to_string(),
            "k8s=default/kafka-controller-0".to_string(),
        ];
        let agent = agent_with(vec![target("kafka:container-kafka", "succeeded", None)]);

        assert!(
            observed_collection_of(&record, Some(&agent)).is_none(),
            "k8s 实例不能被容器名口径 join（同名容器会串实例）"
        );
    }

    #[test]
    fn collectable_uses_ready_service_faces_not_only_metric_faces() {
        let content = crate::app::content::load_content(
            &crate::test_support::knowledge_file("catalog.toml"),
            &crate::test_support::knowledge_file("packs.toml"),
            &crate::test_support::knowledge_file("templates.toml"),
        )
        .expect("load content");
        let face_table = test_faces();

        // redis 只有日志面（DatabaseService，就绪）→ 可采；
        // nginx 的 NetworkService 目前是 draft → 不可采（与 `/hosts/{id}/faces` 同口径）。
        let mut redis = record(Some("redis"), "127.0.0.1", 6379);
        redis.service.service_type = "redis".to_string();
        redis.service.key = "host-a::redis::6379".to_string();
        let view = KeyServiceView::of(&redis, None, None, None, &face_table, Some(&content), None);
        assert!(view.collectable, "就绪的日志面也应算可采：{view:?}");

        let mut nginx = record(Some("nginx"), "0.0.0.0", 80);
        nginx.service.service_type = "nginx".to_string();
        nginx.service.key = "host-a::nginx::80".to_string();
        let view = KeyServiceView::of(&nginx, None, None, None, &face_table, Some(&content), None);
        assert!(!view.collectable, "draft 面不应算可采：{view:?}");

        let mut kafka = record(Some("kafka"), "0.0.0.0", 9092);
        kafka.service.service_type = "kafka".to_string();
        kafka.service.key = "host-a::kafka::9092".to_string();
        let linux = KeyServiceView::of(
            &kafka,
            None,
            None,
            None,
            &face_table,
            Some(&content),
            Some("linux"),
        );
        assert!(linux.collectable, "linux 上 Kafka 指标面就绪：{linux:?}");
        let macos = KeyServiceView::of(
            &kafka,
            None,
            None,
            None,
            &face_table,
            Some(&content),
            Some("macos"),
        );
        assert!(!macos.collectable, "跨平台不能误判可采：{macos:?}");
    }

    /// 容器没有发布端口（只在 docker 网络里）也「可达」：agentd 读 `/proc/<pid>/net`
    /// 拿容器 IP 直采。页面必须与 `collection::probeable` 同口径，
    /// 否则会出现「页面说能采、采集面却不开」。
    #[test]
    fn a_container_without_a_host_port_is_reachable_through_the_container_network() {
        let mut container = record(Some("field-pg"), "0.0.0.0", 5432);
        container.service.endpoints.clear();
        container.service.key = "host-a::postgres::container-field-pg".to_string();

        let face_table = test_faces();
        let view = KeyServiceView::of(&container, None, None, None, &face_table, None, None);
        assert_eq!(view.exposure, exposure::CONTAINER);
        assert!(view.collectable, "容器网络可达 → 授权后应能开面");

        // 既没宿主端点也不是容器：仍然不可采。
        let mut bare = container.clone();
        bare.service.container_id = None;
        bare.service.key = "host-a::postgres::5432".to_string();
        let view = KeyServiceView::of(&bare, None, None, None, &face_table, None, None);
        assert_eq!(view.exposure, exposure::INTERNAL);
        assert!(!view.collectable);
    }

    /// 别把**别的实例**的结果贴到这个实例上：按 `target_ref` 精确 join，不做模糊匹配。
    #[test]
    fn a_target_for_another_instance_is_not_borrowed() {
        let record = record(Some("warp-hub-dev-pg"), "127.0.0.1", 55439);
        let agent = agent_with(vec![target(
            "postgres:container-wist-atlas-postgres",
            "succeeded",
            None,
        )]);

        assert!(observed_collection_of(&record, Some(&agent)).is_none());
    }

    /// 没开采集的实例不展示实测结果：agentd 的采集面是按主机开的，
    /// 把没批准过的实例的失败画到页面上，等于让人去修一个从没批准过的采集。
    #[test]
    fn an_instance_that_should_not_be_collecting_is_not_annotated() {
        let mut record = record(Some("warp-hub-dev-pg"), "127.0.0.1", 55439);
        record.intent = CollectionIntent::Off;
        let agent = agent_with(vec![target(
            "postgres:container-warp-hub-dev-pg",
            "failed",
            Some("读不到密码文件"),
        )]);

        assert!(observed_collection_of(&record, Some(&agent)).is_none());
    }

    #[test]
    fn no_uploaded_work_means_no_annotation() {
        let record = record(Some("warp-hub-dev-pg"), "127.0.0.1", 55439);
        assert!(observed_collection_of(&record, None).is_none());
    }

    // ── 陈旧占位单 ─────────────────────────────────────────────

    fn provision_plan(key_service: &str, credential_key: &str) -> ActionPlan {
        let mut selectors = std::collections::BTreeMap::new();
        selectors.insert(
            collection_request::SELECTOR_KEY_SERVICE.to_string(),
            key_service.to_string(),
        );
        selectors.insert(
            collection_request::SELECTOR_CREDENTIAL_KEY.to_string(),
            credential_key.to_string(),
        );
        ActionPlan::new(
            ActionPlanMeta {
                action_id: "act-1".to_string(),
                request_id: "act-1".to_string(),
                template_id: None,
                tenant_id: "tenant-a".to_string(),
                environment_id: "env-a".to_string(),
                plan_version: 1,
                compiled_at: "2026-12-06T00:00:00Z".to_string(),
                expires_at: "2026-12-07T00:00:00Z".to_string(),
            },
            ActionPlanTarget {
                agent_id: "host-a".to_string(),
                instance_id: None,
                node_id: "host-a".to_string(),
                host_name: None,
                platform: "macos".to_string(),
                arch: "aarch64".to_string(),
                selectors,
            },
            ActionPlanConstraints {
                risk_level: RiskLevel::R2,
                approval_ref: None,
                approval_mode: ApprovalMode::Required,
                requested_by: "admin:test".to_string(),
                reason: None,
                max_total_duration_ms: 60_000,
                step_timeout_default_ms: 30_000,
                execution_profile: "agent_exec_v1".to_string(),
                required_capabilities: Vec::new(),
                allow: None,
            },
            ActionPlanProgram {
                entry: "provision".to_string(),
                steps: vec![ActionPlanStep {
                    id: "provision".to_string(),
                    kind: STEP_KIND_INVOKE.to_string(),
                    op: Some("db.provision.apply".to_string()),
                    args: Some(serde_json::json!({ "service_key": credential_key })),
                }],
            },
        )
    }

    /// 同一实例 + 同一凭据口径 = 仍然有效占位（防重复建单）。
    #[test]
    fn a_matching_reservation_still_blocks_a_second_request() {
        let plan = provision_plan("host-a::postgres::55439", "container-warp-hub-dev-pg");
        assert!(is_current_reservation(&plan, "container-warp-hub-dev-pg"));
    }

    /// 现场踩到的坑：0.67.0 之前建的单把 `credential_key` 冻成了容器 ID。
    /// 它签下去只会写到一个采集器读不到的目录，所以不能再占住这个实例。
    #[test]
    fn a_stale_credential_key_does_not_block_a_new_request() {
        let plan = provision_plan(
            "host-a::postgres::55432",
            "container-e91400a2aaed22cea31bed253c75bd0c0b3b084366efc99343d247625a2200b1",
        );
        assert!(!is_current_reservation(
            &plan,
            "container-wist-center-stack-postgres"
        ));
    }

    #[test]
    fn a_reservation_for_another_key_service_is_not_matched() {
        let plan = provision_plan("host-a::postgres::55439", "container-warp-hub-dev-pg");
        assert!(!reserves_key_service(&plan, "host-a::postgres::55432"));
        assert!(reserves_key_service(&plan, "host-a::postgres::55439"));
    }

    // ── 开通审批进度 ──────────────────────────────────────

    fn approval(id: &str, key_service: &str, status: &str, issued: bool) -> StoredActionApproval {
        let plan = provision_plan(key_service, "container-warp-hub-dev-pg");
        let plan_json = serde_json::to_string(&plan).expect("encode plan");
        StoredActionApproval {
            approval_id: id.to_string(),
            agent_id: "host-a".to_string(),
            plan_digest: "plan-v1:sha256:test".to_string(),
            risk_level: "R2".to_string(),
            requested_by: "admin:test".to_string(),
            reason: None,
            requested_at: "2026-12-06T00:00:00Z".to_string(),
            plan_json: plan_json.clone(),
            required_approvers: 1,
            status: status.to_string(),
            approved_at: None,
            expires_at: "2026-12-07T00:00:00Z".to_string(),
            issued_plan_json: issued.then_some(plan_json),
        }
    }

    const KEY: &str = "host-a::postgres::55439";

    #[test]
    fn no_ticket_means_no_provisioning_status() {
        assert!(provisioning_status(&[], KEY).is_none());
        // 别的实例的单不能串过来。
        assert!(
            provisioning_status(
                &[approval(
                    "apv-1",
                    "host-a::postgres::55432",
                    "pending",
                    false
                )],
                KEY
            )
            .is_none()
        );
    }

    #[test]
    fn a_service_type_without_provisioning_says_so_instead_of_nothing() {
        // Kafka 没有凭据投放流程：没有单是**永远正常**的，不能交给页面去读成「未开通」。
        let mut kafka = record(None, "0.0.0.0", 9092);
        kafka.service.service_type = "kafka".to_string();
        kafka.service.key = "host-a::kafka::9092".to_string();
        let status = provisioning_of(&kafka, &[]).expect("没有开通流程也要给状态");
        assert_eq!(status.state, "not_required");
        assert!(status.approval_id.is_empty() && status.expires_at.is_empty());

        // 数据库仍按审批单事实：没有单才是「未开通」的依据。
        let postgres = record(None, "127.0.0.1", 5432);
        assert!(provisioning_of(&postgres, &[]).is_none());
    }

    #[test]
    fn a_pending_ticket_is_reported_as_pending() {
        let status =
            provisioning_status(&[approval("apv-1", KEY, "pending", false)], KEY).expect("有单");
        assert_eq!(status.state, "pending");
        assert_eq!(status.approval_id, "apv-1");
        assert_eq!(status.expires_at, "2026-12-07T00:00:00Z");
    }

    #[test]
    fn an_approved_but_unsigned_ticket_is_reported_as_approved() {
        let status =
            provisioning_status(&[approval("apv-1", KEY, "approved", false)], KEY).expect("有单");
        assert_eq!(status.state, "approved", "审批过了但还没签发：等审批人签名");
    }

    /// 轮换期：上一张已签发 + 新一张待审批。「开通过没有」与「现在是不是有人在等」
    /// 都要回答，用优先级而不是时间：已签发排在前（页面据此知道不用再说「未开通」）。
    #[test]
    fn an_issued_ticket_wins_over_a_newer_pending_one() {
        let status = provisioning_status(
            &[
                approval("apv-2", KEY, "pending", false),
                approval("apv-1", KEY, "approved", true),
            ],
            KEY,
        )
        .expect("有单");
        assert_eq!(status.state, "issued");
        assert_eq!(status.approval_id, "apv-1");
    }

    #[test]
    fn a_rejected_or_expired_ticket_is_reported_as_is() {
        let rejected =
            provisioning_status(&[approval("apv-1", KEY, "rejected", false)], KEY).expect("有单");
        assert_eq!(rejected.state, "rejected");
        let expired =
            provisioning_status(&[approval("apv-1", KEY, "expired", false)], KEY).expect("有单");
        assert_eq!(expired.state, "expired");
    }
}
