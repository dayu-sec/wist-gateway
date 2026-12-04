//! 关键服务的管理面：实例清单 / 候选队列 / 预授权策略。
//!
//! ## 数据从哪来
//!
//! 订阅端（`app::key_service`）每轮把注册表与策略发布成一份只读快照
//! （`ApiState::key_services`）。这里**只读**快照，不改状态机。
//!
//! ## 为什么策略写入走文件
//!
//! 策略的权威是 `policies.json`，状态机也读它。管理面改策略时写文件 + 同步快照；
//! 订阅端下一拍（≈10s）重载并立即调和一轮。**不给状态机加第二把可写锁**：
//! 两处都能改内存状态时，「页面看到的一版」和「状态机跑的一版」迟早会分叉。
//!
//! ## 候选列表
//!
//! 候选 = `grant = none` 且**还活着**（不是 `revoked`）的实例。撤销后的记录在清理窗口内
//! 仍是 `grant = none`，但它已经不在机器上了，列进候选只会让人以为又冒出来一个。

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use wist_contracts::key_service::{KeyServiceEndpoint, KeyServiceIdentity};

use crate::api::ApiState;
use crate::api::admin_auth::{admin_actor, require_admin_bearer};
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::app::key_service::collection::family_for_service_type;
use crate::app::key_service::lifecycle::{Grant, InstanceRecord};
use crate::app::key_service::manual::{GrantAction, ManualGrants};
use crate::app::key_service::policy::{self, KeyCollectionPolicy, PolicySet};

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
    /// 授权来源：`manual`（人工单行/批量）/ `default`（策略默认或未表态）。
    pub grant_source: &'static str,
    pub collection: &'static str,
    pub intent: &'static str,
    pub policy_id: Option<&'a str>,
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

/// 授权来源。
pub mod grant_source {
    pub const MANUAL: &str = "manual";
    pub const DEFAULT: &str = "default";
}

impl<'a> KeyServiceView<'a> {
    fn of(record: &'a InstanceRecord, manual: &ManualGrants) -> Self {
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
            grant_source: if manual.get(&record.service.key).is_some() {
                grant_source::MANUAL
            } else {
                grant_source::DEFAULT
            },
            collection: record.collection.as_str(),
            intent: record.intent.as_str(),
            policy_id: record.policy_id.as_deref(),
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
        manual: &'a ManualGrants,
        records: impl Iterator<Item = &'a InstanceRecord>,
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
                KeyServiceView::of(record, manual)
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
        &snapshot.manual,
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
        &snapshot.manual,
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

/// 策略清单（生效集 + 内置默认集，页面用来展示「哪些类型默认授权」）。
#[derive(Debug, Serialize)]
pub struct KeyCollectionPolicyList {
    pub policies: Vec<KeyCollectionPolicy>,
    pub builtin_defaults: Vec<KeyCollectionPolicy>,
    pub covered_service_types: Vec<String>,
}

/// `GET /api/v1/admin/key-collection-policies`
pub async fn list_key_collection_policies(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let snapshot = match state.key_services.read() {
        Ok(snapshot) => snapshot,
        Err(err) => return internal_lock_error(err.to_string()),
    };
    let covered = snapshot
        .policies
        .covered_service_types()
        .into_iter()
        .map(str::to_string)
        .collect();
    Json(KeyCollectionPolicyList {
        policies: snapshot.policies.policies.clone(),
        builtin_defaults: PolicySet::builtin_defaults().policies,
        covered_service_types: covered,
    })
    .into_response()
}

/// `POST /api/v1/admin/key-collection-policies`
///
/// 新增或**按 `policy_id` 覆盖**。写入 `policies.json`，订阅端下一拍重载并立即调和。
pub async fn put_key_collection_policy(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(mut input): Json<KeyCollectionPolicy>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Err(message) = normalize_policy(&mut input) {
        return ApiError::bad_request(codes::KEY_COLLECTION_POLICY_INVALID, message)
            .into_response();
    }
    // 审计字段由网关写，不接受客户端自称。
    input.created_by = admin_actor(&state.config);
    input.created_at = chrono::Utc::now().to_rfc3339();

    let mut set = match state.key_services.read() {
        Ok(snapshot) => snapshot.policies.clone(),
        Err(err) => return internal_lock_error(err.to_string()),
    };
    match set
        .policies
        .iter_mut()
        .find(|policy| policy.policy_id == input.policy_id)
    {
        Some(slot) => *slot = input,
        None => set.policies.push(input),
    }
    persist_and_publish(&state, set)
}

/// `DELETE /api/v1/admin/key-collection-policies/{policy_id}`
///
/// 删到空集也是合法结果 —— 它同时是「关掉全部预授权」的开关（见 `PolicySet::load_or_seed`）。
pub async fn delete_key_collection_policy(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(policy_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let mut set = match state.key_services.read() {
        Ok(snapshot) => snapshot.policies.clone(),
        Err(err) => return internal_lock_error(err.to_string()),
    };
    let before = set.policies.len();
    set.policies.retain(|policy| policy.policy_id != policy_id);
    if set.policies.len() == before {
        return ApiError::not_found(
            codes::KEY_COLLECTION_POLICY_NOT_FOUND,
            format!("policy {policy_id:?} is not in the effective set"),
        )
        .into_response();
    }
    persist_and_publish(&state, set)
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
    // **不动快照**：`grant` 与 `grant_source` 必须来自同一次调和，否则在订阅端下一拍
    // （≤10s）之前，页面会把「旧的授权值」配上「新的来源」显示成「已拒绝（手动）」之类的假象。
    // 页面已经用「下一轮轮询后重新判定」说明了这段延迟。
    Json(KeyServiceGrantResponse {
        updated,
        total_overrides: grants.len(),
    })
    .into_response()
}

/// 作用域条目去空白、去空项（手工输入的 ID 常带尾随空格，留着只会永不命中）。
fn normalize_scope_entries(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| entry.trim().to_string())
        .filter(|entry| !entry.is_empty())
        .collect()
}

fn persist_and_publish(state: &ApiState, set: PolicySet) -> Response {
    let path = policy::policies_path(&state.config.key_service.state_dir);
    if let Err(err) = set.save(&path) {
        return ApiError::internal(
            codes::KEY_COLLECTION_POLICY_STORE_FAILED,
            "failed to store key-collection policies",
            err,
        )
        .into_response();
    }
    // 立即反映到快照，页面改完看到的就是新的一版；订阅端下一拍会读同一份文件。
    match state.key_services.write() {
        Ok(mut snapshot) => snapshot.policies = set.clone(),
        Err(err) => return internal_lock_error(err.to_string()),
    }
    Json(json_policy_list(&set)).into_response()
}

fn json_policy_list(set: &PolicySet) -> KeyCollectionPolicyList {
    KeyCollectionPolicyList {
        policies: set.policies.clone(),
        builtin_defaults: PolicySet::builtin_defaults().policies,
        covered_service_types: set
            .covered_service_types()
            .into_iter()
            .map(str::to_string)
            .collect(),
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

/// 形状校验：缺字段、空类型、`max_instances = 0`、过期时间不可解析都直接 400，
/// **不写入任何东西**。半套策略比彻底没写更难查（页面以为授权了）。
fn normalize_policy(policy: &mut KeyCollectionPolicy) -> Result<(), String> {
    policy.policy_id = policy.policy_id.trim().to_string();
    if policy.policy_id.is_empty() {
        return Err("policy_id 不能为空".to_string());
    }
    if policy.service_types.is_empty() {
        return Err("service_types 至少一项（`*` 表示任意）".to_string());
    }
    for service_type in &mut policy.service_types {
        *service_type = service_type.trim().to_string();
        if service_type.is_empty() {
            return Err("service_types 里不能有空项".to_string());
        }
        // 写错一个类型名不报错、只是永远不命中 —— 必须在写入时就拦住（闭集在 contracts）。
        if service_type != "*" && !wist_contracts::key_service::service_type::is_known(service_type)
        {
            return Err(format!(
                "未知服务类型 {service_type:?}（用 `*` 表示任意；已知类型见 wist-contracts 的 service_type 闭集）"
            ));
        }
    }
    if policy.max_instances == Some(0) {
        return Err("max_instances 必须 >= 1（不写 = 不限额）".to_string());
    }
    policy.scope.host_ids = normalize_scope_entries(&policy.scope.host_ids);
    policy.scope.tenant_ids = normalize_scope_entries(&policy.scope.tenant_ids);
    policy.scope.environment_ids = normalize_scope_entries(&policy.scope.environment_ids);
    match policy.expires_at.as_deref().map(str::trim) {
        Some("") => policy.expires_at = None,
        Some(raw) => {
            chrono::DateTime::parse_from_rfc3339(raw)
                .map_err(|err| format!("expires_at 不是 RFC3339 时间: {err}"))?;
            policy.expires_at = Some(raw.to_string());
        }
        None => {}
    }
    Ok(())
}
