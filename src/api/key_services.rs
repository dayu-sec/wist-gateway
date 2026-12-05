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

use axum::{
    Json,
    extract::{Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use wist_contracts::key_service::{KeyServiceEndpoint, KeyServiceIdentity};

use crate::api::ApiState;
use crate::api::admin_auth::require_admin_bearer;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::app::key_service::collection::family_for_service_type;
use crate::app::key_service::collection_request;
use crate::app::key_service::lifecycle::{Grant, InstanceRecord};
use crate::app::key_service::manual::{GrantAction, ManualGrants};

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

/// 一个实例的管理面视图（服务信息平铺 + 状态机字段）。
#[derive(Debug, Serialize)]
pub struct KeyServiceView<'a> {
    pub key: &'a str,
    pub host_id: &'a str,
    pub service_type: &'a str,
    pub version: Option<&'a str>,
    pub identity: &'a KeyServiceIdentity,
    pub endpoints: &'a [KeyServiceEndpoint],
    /// `published`（有宿主侧端点，agentd 能自探）/ `internal`（只在容器内网，宿主碰不到）。
    ///
    /// 由 `endpoints` **派生**，不单独存储：两者是同一件事的两种表达，存两份迟早不一致。
    pub exposure: &'static str,
    /// 现在是否真的能采：**有采集面**（该类型有探针）且**宿主可达**（有端点）。
    ///
    /// 页面用它回答「授权之后能不能真采到」，不用把「有没有探针」的知识复制到前端 ——
    /// 探针清单只在 [`family_for_service_type`] 一处维护。
    pub collectable: bool,
    pub container_id: Option<&'a str>,
    pub evidence: &'a [String],
    pub last_seen: &'a str,
    pub stage: &'static str,
    pub grant: &'static str,
    pub collection: &'static str,
    pub intent: &'static str,
    pub missed_rounds: u32,
    pub first_seen_at: &'a str,
    pub updated_at: &'a str,
}

/// 服务实例的宿主可达性。
pub mod exposure {
    /// 有宿主侧监听（含回环发布）：agentd 在本机能探到。
    pub const PUBLISHED: &str = "published";
    /// 没有任何宿主侧端点（只在容器内网）：授权仍可给，但采不到。
    pub const INTERNAL: &str = "internal";
}

/// 服务实例的宿主可达性。
impl<'a> KeyServiceView<'a> {
    fn of(record: &'a InstanceRecord) -> Self {
        Self {
            key: &record.service.key,
            host_id: &record.service.host_id,
            service_type: &record.service.service_type,
            version: record.service.version.as_deref(),
            identity: &record.service.identity,
            endpoints: &record.service.endpoints,
            exposure: if record.service.endpoints.is_empty() {
                exposure::INTERNAL
            } else {
                exposure::PUBLISHED
            },
            collectable: family_for_service_type(&record.service.service_type).is_some()
                && !record.service.endpoints.is_empty(),
            container_id: record.service.container_id.as_deref(),
            evidence: &record.service.evidence,
            last_seen: &record.service.last_seen,
            stage: record.stage.as_str(),
            grant: record.grant.as_str(),
            collection: record.collection.as_str(),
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
    fn build(generated_at: &'a str, records: impl Iterator<Item = &'a InstanceRecord>) -> Self {
        let mut counts = KeyServiceCounts::default();
        let services: Vec<KeyServiceView<'a>> = records
            .map(|record| {
                counts.total += 1;
                match record.grant {
                    Grant::Granted => counts.granted += 1,
                    Grant::Denied => counts.denied += 1,
                    Grant::None => counts.pending += 1,
                }
                KeyServiceView::of(record)
            })
            .collect();
        Self {
            generated_at,
            counts,
            services,
        }
    }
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
    let snapshot = match state.key_services.read() {
        Ok(snapshot) => snapshot,
        Err(err) => return internal_lock_error(err.to_string()),
    };
    let list = KeyServiceList::build(
        &snapshot.generated_at,
        snapshot
            .registry
            .records()
            .values()
            .filter(|record| matches_filter(record, &filter)),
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
    let snapshot = match state.key_services.read() {
        Ok(snapshot) => snapshot,
        Err(err) => return internal_lock_error(err.to_string()),
    };
    let list = KeyServiceList::build(
        &snapshot.generated_at,
        snapshot
            .registry
            .records()
            .values()
            .filter(|record| record.grant == Grant::None)
            .filter(|record| {
                record.stage != crate::app::key_service::lifecycle::LifecycleStage::Revoked
            })
            .filter(|record| matches_filter(record, &filter)),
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
/// 采集授权不再直接写 `grants.json`：先编一份 `db.provision.apply` 计划，
/// 走既有审批 / 签发；计划成功入队后由 `issue_approval` 把实例置为 `granted`。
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
    // 同一实例只允许一张未签发的审批单：重复点击不该堆出一串待批记录。
    // 锁把「查重 → 建单」变成一个临界区；否则并发请求会各建一张，
    // 两张都签发后两次 apply 会抢着改同一个账号。
    let _create_guard = COLLECTION_REQUEST_LOCK.lock().await;
    if let Some(pending) = pending_approval_for_key(&state, &record.service.host_id, &key).await {
        return ApiError::conflict(
            codes::KEY_SERVICE_APPROVAL_PENDING,
            format!("{key} already has a pending approval {pending}"),
        )
        .into_response();
    }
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
    let target = match super::action_plans::plan_target_for(&state, &record.service.host_id).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    let requested_by = crate::api::admin_auth::admin_actor(&state.config);
    let reason = input.reason;
    // 这个实例以前签发过开通计划吗？有则说明 `wist-probe` 很可能是本链路建的，允许轮换
    // 密码；首次开通保持 false —— 库里若已有一个同名的（人类/其它工具的）账号，宁可让
    // apply 拒掉，也不静默接管它。
    let rotate_existing = has_issued_provisioning(&state, &record.service.host_id, &key).await;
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
async fn has_issued_provisioning(state: &ApiState, agent_id: &str, key: &str) -> bool {
    use crate::app::key_service::collection_request::SELECTOR_KEY_SERVICE;

    let Ok(approvals) = state.store.list_action_approvals(Some(agent_id)).await else {
        // 读不到就当没有：退回最严的一侧（要求 apply 侧确认账号不是既有的）。
        return false;
    };
    approvals.iter().any(|approval| {
        approval
            .issued_plan_json
            .as_deref()
            .and_then(|issued| {
                serde_json::from_str::<wist_contracts::action_plan::ActionPlan>(issued).ok()
            })
            .is_some_and(|plan| {
                plan.target
                    .selectors
                    .get(SELECTOR_KEY_SERVICE)
                    .map(String::as_str)
                    == Some(key)
            })
    })
}

/// 同一实例是否已有一张未签发的审批单（`pending` / 已批未签发）。
async fn pending_approval_for_key(state: &ApiState, agent_id: &str, key: &str) -> Option<String> {
    use crate::app::key_service::collection_request::SELECTOR_KEY_SERVICE;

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
        let Ok(plan) =
            serde_json::from_str::<wist_contracts::action_plan::ActionPlan>(&approval.plan_json)
        else {
            continue;
        };
        if plan
            .target
            .selectors
            .get(SELECTOR_KEY_SERVICE)
            .map(String::as_str)
            == Some(key)
        {
            return Some(approval.approval_id);
        }
    }
    None
}

fn internal_lock_error(err: String) -> Response {
    ApiError::internal(
        codes::KEY_SERVICE_UNAVAILABLE,
        "key-service snapshot is unavailable",
        err,
    )
    .into_response()
}
