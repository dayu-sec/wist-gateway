//! 知识库内容包的管理面：录入 / 历史 / 激活（回滚）/ 生效视图 / 锁在旧版的工作。
//!
//! 设计见 `docs/design/knowledge-content-management.md` §7。
//!
//! 与「Agent 安装包」那套的**关键差别**：录入与生效是两件事 —— 安装包"录入即生效"，
//! 这里 `POST …/packages` 只落盘与登记，**切指针要另外调** `POST …/{id}/activate`。
//! 这样才有"先录入、验过、再切"和"回滚"（设计 I2）。
//!
//! NOTE(hand-added): 本模块的端点不在 jumo 静态模型 `binding.mju` 里（与 content / host_metrics
//! / pipeline 同一模式）。重新生成控制面代码时需回补本模块与 `api/mod.rs` 里的路由。

use super::codes;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::app::knowledge::{
    KnowledgeRecordError, KnowledgeSource, PACKAGE_FILES, load_recorded_package,
    record_package_with_hub,
};
use crate::infra::{KnowledgeActivation, StoredKnowledgePackage, bytes_sha256_hex};

use super::{ApiState, admin_auth::require_admin_bearer, error::ApiError, rate_limit};

/// 激活留痕一次最多返这么多：管理面展示"最近换过什么"，不做分页。
const ACTIVATION_LOG_LIMIT: u64 = 20;
/// 没写 `requested_by` 时的缺省主体（与安装包录入同一口径）。
pub(super) const DEFAULT_ACTOR: &str = "platform-maintenance-engineer";

// ── 请求体 ──────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct RecordKnowledgeRequest {
    /// `https://…` 链接，或**容器内**绝对路径（宿主路径容器里看不见）。
    pub source: String,
    /// 期望摘要（发布侧 `*.sha256` 里那串），与来源字节核对。
    ///
    /// **必填**：包的 sha256 是内容身份，网关拿块字节核对、不符即拒；缺了就没有可校验的事实来源。
    pub sha256: String,
    /// 录入成功后是否立即激活。缺省 `false`：**录入 ≠ 生效**。
    #[serde(default)]
    pub activate: bool,
    #[serde(default)]
    pub requested_by: Option<String>,
    /// wist-hub 访问令牌（可选，不入库）：页面按请求输入，只在本次取件时使用；
    /// 缺省 = 用 `[hub] token`。
    #[serde(default)]
    pub hub_token: Option<String>,
    /// wist-hub 基地址（可选覆盖，不入库）：页面按请求输入；缺省 = `[hub] base_url`。
    #[serde(default)]
    pub hub_base_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ActivateKnowledgeRequest {
    /// `activate` | `rollback`；缺省 `activate`。回滚就是"把指针指回上一版"。
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub requested_by: Option<String>,
}

// ── 响应体 ──────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct KnowledgeView {
    /// `none`（空载）| `config-files`（过渡期：仍从配置文件装载）| `package`（管理面登记的包）。
    source: &'static str,
    configured: bool,
    package_id: Option<String>,
    /// 世代号：每次激活 +1。派生结果"算自哪一版"的表级锚。
    generation: i64,
    /// 五份数据各自声明的版本（取得到就报）。
    catalog_version: Option<i64>,
    template_version: Option<i64>,
    policy_version: Option<i64>,
    purpose_version: Option<i64>,
    /// 生效包的登记信息（谁、什么时候切的）；空载或过渡态为 null。
    active: Option<ActiveView>,
    /// 空载时给运维看的三句话（设计 §8.7）——"为什么没推系统类型/没派活"要在这里答得上。
    hint: Option<&'static str>,
    /// 最近几次切换（激活/回滚）。
    activations: Vec<ActivationView>,
}

#[derive(Debug, Serialize)]
struct ActiveView {
    package_id: String,
    activated_by: String,
    activated_at: String,
}

#[derive(Debug, Serialize)]
struct ActivationView {
    from_package: Option<String>,
    to_package: String,
    generation: i64,
    reason: String,
    requested_by: String,
    created_at: String,
}

#[derive(Debug, Serialize)]
struct KnowledgePackageView {
    package_id: String,
    /// 原始录入来源（只留痕）。
    source: String,
    package_sha256: String,
    version: String,
    catalog_version: Option<i64>,
    template_version: Option<i64>,
    policy_version: Option<i64>,
    purpose_version: Option<i64>,
    parser_abi: i64,
    signed_by: String,
    cached_path: String,
    created_by: String,
    created_at: String,
    /// 是不是当前生效的那一版。
    active: bool,
    /// 副本还在不在（被手工删过、或备份还原不完整时为 false）。
    available: bool,
    /// 副本里实际有哪些文件（逐条 sha256）。副本不在时为空。
    files: Vec<KnowledgeFileView>,
    /// 按**当前网关版本**算出的兼容性报告（没有 `compat.json` → `unknown`）。
    compatibility: wist_release::compat::CompatReport,
}

#[derive(Debug, Serialize)]
struct KnowledgeFileView {
    name: String,
    sha256: String,
    bytes: u64,
}

#[derive(Debug, Serialize)]
struct KnowledgeLocksView {
    /// 当前生效包声明的目录版本（切新版后，旧版工作仍锁在旧号上）。
    active_catalog_version: Option<i64>,
    /// 按 `catalog_version` 分组的**在跑**常驻工作数。
    locks: Vec<KnowledgeLockView>,
}

#[derive(Debug, Serialize)]
struct KnowledgeLockView {
    catalog_version: i64,
    works: u64,
}

pub(super) fn knowledge_error(status: StatusCode, code: &'static str, message: String) -> Response {
    // 统一投影 `{ "error": { code, message } }`（设计 §6，`ApiError`）。
    ApiError::new(status, code, message).into_response()
}

/// 落库 / 读库失败的**对外投影**：对外只出通用话术 + `package_store_failed`，原始错只进本地日志。
/// `cause` 传 `err.display_chain()`（完整因果链）—— 直接传 `err`（`Display`）只出一行、丢掉 source。
pub(super) fn store_failure(message: &'static str, cause: impl std::fmt::Display) -> Response {
    ApiError::internal(codes::PACKAGE_STORE_FAILED, message, cause).into_response()
}

pub(super) fn record_error_response(err: KnowledgeRecordError) -> Response {
    // 状态码按"谁能修"分：来源/摘要错是**填错了**（400）；内容/签名不合法是**包不对**（422）；
    // 来源拿不到是**环境问题**（502）；落库失败是服务端（500）。
    let status = match &err {
        KnowledgeRecordError::SourceInvalid(_) | KnowledgeRecordError::DigestMismatch(_) => {
            StatusCode::BAD_REQUEST
        }
        KnowledgeRecordError::ManifestInconsistent(_)
        | KnowledgeRecordError::ContentInvalid(_)
        | KnowledgeRecordError::SignatureInvalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
        KnowledgeRecordError::Compatibility(_) | KnowledgeRecordError::MaturityNotAllowed(_) => {
            StatusCode::CONFLICT
        }
        KnowledgeRecordError::SourceUnavailable(_) => StatusCode::BAD_GATEWAY,
        KnowledgeRecordError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    match err {
        // 落库失败：原始错只进日志，对外只出通用话术（原来把 err 直接透出去了）。
        KnowledgeRecordError::Store(detail) => store_failure("录入知识库包失败（落库）", detail),
        other => knowledge_error(status, other.code(), other.to_string()),
    }
}

fn package_view(
    package: &StoredKnowledgePackage,
    active_package_id: Option<&str>,
) -> KnowledgePackageView {
    let dir = std::path::Path::new(&package.cached_path);
    let mut files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            files.push(KnowledgeFileView {
                name: entry.file_name().to_string_lossy().to_string(),
                sha256: bytes_sha256_hex(&bytes),
                bytes: bytes.len() as u64,
            });
        }
    }
    files.sort_by(|left, right| left.name.cmp(&right.name));
    let available = PACKAGE_FILES.iter().all(|name| dir.join(name).is_file());
    let current = std::collections::BTreeMap::from([(
        "wist-gateway".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    )]);
    let manifest = if package.cached_path.trim().is_empty() {
        None
    } else {
        wist_release::compat::read_manifest_from_dir(dir)
    };
    let compatibility = wist_release::compat::check(
        manifest.as_ref(),
        "wist-knowledge",
        &package.version,
        &current,
        &chrono::Utc::now().to_rfc3339(),
    );
    KnowledgePackageView {
        package_id: package.package_id.clone(),
        source: package.source.clone(),
        package_sha256: package.package_sha256.clone(),
        version: package.version.clone(),
        catalog_version: package.catalog_version,
        template_version: package.template_version,
        policy_version: package.policy_version,
        purpose_version: package.purpose_version,
        parser_abi: package.parser_abi,
        signed_by: package.signed_by.clone(),
        cached_path: package.cached_path.clone(),
        created_by: package.created_by.clone(),
        created_at: package.created_at.clone(),
        active: active_package_id == Some(package.package_id.as_str()),
        available,
        files,
        compatibility,
    }
}

// ── 处理器 ──────────────────────────────────────────────────────────────────

/// 当前**生效**的知识库内容（设计 §7 / §8.7）。
///
/// 未配置时**不是 503**：回 `configured: false` 加一句"怎么办" —— 空载是要看得见的
/// 事实，而不是一个只能靠日志猜的哑谜。
pub async fn view_knowledge(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    // 以**内存里那一份**为准（它才是真正在用的），库里的行只补"谁什么时候切的"。
    let loaded = state.knowledge();
    let active_row = state.store.knowledge_active().await.ok().flatten();
    let activations = state
        .store
        .list_knowledge_activations(ACTIVATION_LOG_LIMIT)
        .await
        .unwrap_or_default();

    let source = loaded.source.label();
    let package_id = match &loaded.source {
        KnowledgeSource::Package { package_id } => Some(package_id.clone()),
        // 出厂初始包（`[knowledge] source_dir`）：来源是本地目录，没有 package_id。
        _ => None,
    };
    let content = loaded.content.as_deref();
    let template_version = content.and_then(|set| {
        let mut versions = set.templates().map(|template| template.template_version);
        let first = versions.next()?;
        versions.all(|version| version == first).then_some(first)
    });
    let view = KnowledgeView {
        source,
        configured: loaded.source != KnowledgeSource::None,
        package_id,
        generation: loaded.generation,
        catalog_version: content.map(|set| set.catalog_version),
        template_version,
        policy_version: loaded
            .discovery_policies
            .as_deref()
            .map(|set| set.policy_version),
        purpose_version: loaded
            .purpose_rules
            .as_deref()
            .map(|table| i64::from(table.purpose_version)),
        active: active_row.map(|row| ActiveView {
            package_id: row.package_id,
            activated_by: row.activated_by,
            activated_at: row.activated_at,
        }),
        hint: (loaded.source == KnowledgeSource::None).then_some(
            "知识库未配置：不产「系统类型」建议与用途建议；发现策略用 agentd 内建默认值。\
             录入一个包并激活即可 —— 包来自 wist-knowledge 的 Release 附件，\
             离线环境用 scripts/import-knowledge.sh 投放后再录。",
        ),
        activations: activations
            .into_iter()
            .map(|entry| ActivationView {
                from_package: entry.from_package,
                to_package: entry.to_package,
                generation: entry.generation,
                reason: entry.reason,
                requested_by: entry.requested_by,
                created_at: entry.created_at,
            })
            .collect(),
    };
    Json(view).into_response()
}

/// 录入一个知识库包（**不激活**，除非 body 里 `activate: true`）。
pub async fn record_knowledge_package(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<RecordKnowledgeRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let actor = input
        .requested_by
        .clone()
        .unwrap_or_else(|| DEFAULT_ACTOR.to_string());
    // 摘要是**必填**：空串也拒（否则会被当成「未给」而跳过校验）。
    let expected_sha256 = input.sha256.trim();
    if expected_sha256.is_empty() {
        return knowledge_error(
            StatusCode::BAD_REQUEST,
            codes::SHA256_REQUIRED,
            "期望摘要 sha256 必填（填发布侧 *.sha256 里那串）".to_string(),
        );
    }
    let hub = match super::request_hub_config(
        &state,
        input.hub_base_url.as_deref(),
        input.hub_token.as_deref(),
        &input.source,
    ) {
        Ok(hub) => hub,
        Err(error) => return error.into_response(),
    };
    let recorded_at = chrono::Utc::now().to_rfc3339();
    let recorded = match record_package_with_hub(
        &state.config,
        &state.store,
        &input.source,
        Some(expected_sha256),
        &actor,
        &recorded_at,
        hub.as_ref(),
    )
    .await
    {
        Ok(recorded) => recorded,
        Err(err) => return record_error_response(err),
    };
    if input.activate
        && let Err(response) = activate_loaded(&state, recorded.loaded, "activate", &actor).await
    {
        return response;
    }
    let package = match state.store.knowledge_package(&recorded.package_id).await {
        Ok(Some(package)) => package,
        Ok(None) => {
            return knowledge_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::PACKAGE_STORE_FAILED,
                "录入成功但读不回该包".to_string(),
            );
        }
        Err(err) => return store_failure("读回该包失败", err.display_chain()),
    };
    let active = state
        .store
        .knowledge_active()
        .await
        .ok()
        .flatten()
        .map(|row| row.package_id);
    Json(package_view(&package, active.as_deref())).into_response()
}

/// 录入过的包（最近优先）。
pub async fn list_knowledge_packages(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let active = state
        .store
        .knowledge_active()
        .await
        .ok()
        .flatten()
        .map(|row| row.package_id);
    match state.store.list_knowledge_packages().await {
        Ok(packages) => Json(
            packages
                .iter()
                .map(|package| package_view(package, active.as_deref()))
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(err) => store_failure("列出录入历史失败", err.display_chain()),
    }
}

/// 单个包的明细（含副本里实际有哪些文件、是否还在）。
pub async fn view_knowledge_package(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    axum::extract::Path(package_id): axum::extract::Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let active = state
        .store
        .knowledge_active()
        .await
        .ok()
        .flatten()
        .map(|row| row.package_id);
    match state.store.knowledge_package(&package_id).await {
        Ok(Some(package)) => Json(package_view(&package, active.as_deref())).into_response(),
        Ok(None) => knowledge_error(
            StatusCode::NOT_FOUND,
            codes::PACKAGE_NOT_FOUND,
            format!("没有录入过这个包：{package_id}"),
        ),
        Err(err) => store_failure("读该包失败", err.display_chain()),
    }
}

/// 切生效指针（激活 / 回滚到某一版）。
///
/// 顺序是**先验后切**：先把副本重新装载并校验，成功了才写指针、再换内存里那一份。
/// 任何一步失败都不动现状 —— 不能把网关推到"半可用"（设计 §8.6）。
pub async fn activate_knowledge_package(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    axum::extract::Path(package_id): axum::extract::Path<String>,
    Json(input): Json<ActivateKnowledgeRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let reason = input.reason.as_deref().unwrap_or("activate").to_string();
    if reason != "activate" && reason != "rollback" && reason != "repair" {
        return knowledge_error(
            StatusCode::BAD_REQUEST,
            codes::PACKAGE_SOURCE_INVALID,
            format!("reason 只能是 activate / rollback / repair（当前：{reason}）"),
        );
    }
    let actor = input
        .requested_by
        .clone()
        .unwrap_or_else(|| DEFAULT_ACTOR.to_string());
    // 副本不在（从未录入 / 被删）：明确回 not_found，而不是笼统的装载失败。
    let package = match state.store.knowledge_package(&package_id).await {
        Ok(Some(package)) => package,
        Ok(None) => {
            return knowledge_error(
                StatusCode::NOT_FOUND,
                codes::PACKAGE_NOT_FOUND,
                format!("没有录入过这个包：{package_id}"),
            );
        }
        Err(err) => return store_failure("读该包失败", err.display_chain()),
    };
    // 激活前按**当前网关版本**重算兼容性：录入时兼容，不代表升级/降级后仍兼容。
    let dir = state.config.knowledge_package_dir(&package_id);
    let manifest = wist_release::compat::read_manifest_from_dir(&dir);
    let current = std::collections::BTreeMap::from([(
        "wist-gateway".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    )]);
    let compatibility = wist_release::compat::check(
        manifest.as_ref(),
        "wist-knowledge",
        &package.version,
        &current,
        &chrono::Utc::now().to_rfc3339(),
    );
    if compatibility.is_blocking() {
        return knowledge_error(
            StatusCode::CONFLICT,
            codes::KNOWLEDGE_PACKAGE_INCOMPATIBLE,
            compatibility.summary(),
        );
    }
    let loaded = match load_recorded_package(&state.config, &package_id) {
        Ok(loaded) => loaded,
        Err(err) => return record_error_response(err),
    };
    // 词表只增：除「回滚」外的激活，不得删掉当前生效词表里的面。
    // 回滚是 operator 明确要把旧版落回来，允许它越过这条（否则永远回不去）。
    if reason != "rollback" {
        let current = state.knowledge();
        if let Some(new_content) = loaded.content.as_deref()
            && let Some(old_content) = current.content.as_deref()
            && let Err(removed) =
                crate::app::content::check_vocabulary_append_only(old_content, new_content)
        {
            return knowledge_error(
                StatusCode::CONFLICT,
                codes::VOCABULARY_NOT_APPEND_ONLY,
                format!(
                    "新包删掉了已生效的采集面 {removed:?}：面 ID 只增不改名\
                     （要改语义请新建面并保留旧面）"
                ),
            );
        }
    }
    if let Err(response) = activate_loaded(&state, loaded, &reason, &actor).await {
        return response;
    }
    let active = state
        .store
        .knowledge_active()
        .await
        .ok()
        .flatten()
        .map(|row| row.package_id);
    match state.store.knowledge_package(&package_id).await {
        Ok(Some(package)) => Json(package_view(&package, active.as_deref())).into_response(),
        Ok(None) => knowledge_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::PACKAGE_STORE_FAILED,
            "切换成功但读不回该包".to_string(),
        ),
        Err(err) => store_failure("读回该包失败", err.display_chain()),
    }
}

/// 写指针 + 换内存：**已装载成功**的那一份才会走到这里。
///
/// 返回 `Response` 当错误（而不是自定义错误类型）是为了让调用方直接转发给 axum；
/// `Response` 本身偏大，所以按仓里既有做法对这条 lint 明确豁免（同 `agent_ops` 的
/// `authenticate_agent`）。
#[allow(clippy::result_large_err)]
pub(super) async fn activate_loaded(
    state: &ApiState,
    loaded: crate::app::knowledge::LoadedKnowledge,
    reason: &str,
    actor: &str,
) -> Result<(), Response> {
    let activated_at = chrono::Utc::now().to_rfc3339();
    let package_id = match &loaded.source {
        KnowledgeSource::Package { package_id } => package_id.clone(),
        // 只有登记过的包才允许切换（`load_recorded_package` 一定会填上它）。
        _ => {
            return Err(knowledge_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::PACKAGE_STORE_FAILED,
                "内部错误：切的是未登记的包".to_string(),
            ));
        }
    };
    // ① 落库（世代 +1 + 审计，单事务）
    let active = match state
        .store
        .activate_knowledge(&KnowledgeActivation {
            package_id: &package_id,
            reason,
            requested_by: actor,
            created_at: &activated_at,
        })
        .await
    {
        Ok(active) => active,
        Err(err) => return Err(store_failure("落库失败", err.display_chain())),
    };
    // ② 换内存里那一份（带上新的世代号）
    let mut loaded = loaded;
    loaded.generation = active.generation;
    state.replace_knowledge(std::sync::Arc::new(loaded));
    Ok(())
}

/// **谁还锁在旧版目录**（设计 §8.3）：换版不追改在跑的工作，所以要看得见。
pub async fn view_knowledge_locks(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let active_catalog_version = state
        .knowledge()
        .content
        .as_deref()
        .map(|set| set.catalog_version);
    match state.store.standing_work_catalog_versions().await {
        Ok(entries) => Json(KnowledgeLocksView {
            active_catalog_version,
            locks: entries
                .into_iter()
                .map(|(catalog_version, works)| KnowledgeLockView {
                    catalog_version,
                    works,
                })
                .collect(),
        })
        .into_response(),
        Err(err) => store_failure("统计工作版本失败", err.display_chain()),
    }
}

// ── 目录版本对齐：把锁在旧版目录的常驻工作重算到当前生效目录 ─────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileKnowledgeLocksRequest {
    /// 只出报告不写库；**缺省 true**（确认后再显式传 `dry_run: false`）。
    #[serde(default = "reconcile_default_dry_run")]
    pub dry_run: bool,
    /// 是否应用「范围扩张」项（缺省 false：保留旧锁、等人确认）。
    #[serde(default)]
    pub allow_expand: bool,
    /// 只处理指定 Agent（缺省 = 全机队）。
    #[serde(default)]
    pub agent_id: Option<String>,
    /// 只处理指定采集面（缺省 = 全部面）。
    #[serde(default)]
    pub family: Option<String>,
    /// 审计主体（只用于日志留痕）。
    #[serde(default)]
    pub requested_by: Option<String>,
}

fn reconcile_default_dry_run() -> bool {
    true
}

#[derive(Debug, Serialize)]
struct KnowledgeLocksReconcileView {
    active_catalog_version: i64,
    dry_run: bool,
    allow_expand: bool,
    total: usize,
    applied: usize,
    same: usize,
    narrowed: usize,
    expanded: usize,
    failed: usize,
    /// 采集面已从当前生效目录删除、旧常驻工作退场的数量（预演只计数不写库）。
    retired: usize,
    items: Vec<KnowledgeLockReconcileItem>,
}

#[derive(Debug, Serialize)]
struct KnowledgeLockReconcileItem {
    work_id: String,
    agent_id: String,
    family: String,
    from_catalog_version: i64,
    to_catalog_version: i64,
    /// `same` | `narrowed` | `expanded` | `retired` | `failed`
    action: &'static str,
    applied: bool,
    added_units: Vec<String>,
    removed_units: Vec<String>,
    changed_units: Vec<String>,
    reason: Option<String>,
}

/// 把锁在旧版目录的常驻工作对齐到当前生效目录版本（`POST …/knowledge/locks:reconcile`）。
///
/// 语义（设计 I3 的受控落地）：
///   * **不静默扩大采集范围**：重算后的 spec 只有「等价」或「收缩」才自动应用；
///     新增单元/来源、权限升级、规则/来源改写都归为 `expanded`，默认保留旧锁并列出待确认；
///     确实要应用需显式传 `allow_expand: true`。
///   * **等价只重贴版本号**：spec 语义一致时只更新 `catalog_version`，不动 `plan_version`、
///     不 bump `work_sequence`，Agent 无需重新确认。
///   * **采集面已下线的旧工作自动退场**：当前生效目录里已经没有这个面（C1 删除）时，
///     旧工作不可能再派生新 spec，归类为 `retired`：预演只报告，apply 时把工作置为
///     `revoked` 并 bump 授权序号（Agent 下一次拉快照即停止），不再停留在失败项里。
///   * **派生失败保留原锁**：无事实、单元被事实裁空、能力不支持、自定义日志面无目录等
///     都列成 `failed` 并给出原因，不清空、不改写工作。
///   * 幂等可重入：第二次跑 `total` 只剩仍未对齐的（正常为 0）。
pub async fn reconcile_knowledge_locks(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Json(input): Json<ReconcileKnowledgeLocksRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let knowledge = state.knowledge();
    let Some(content) = knowledge.content.clone() else {
        return ApiError::unavailable(
            codes::COLLECTION_CONTENT_UNAVAILABLE,
            "collection content is not loaded: 配置 [content] 三件套后重启网关",
        )
        .into_response();
    };
    let active_catalog_version = content.catalog_version;
    let agent_filter = input
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let family_filter = input
        .family
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let works = match state.store.list_effective_standing_work().await {
        Ok(works) => works,
        Err(err) => return store_failure("读取常驻工作失败", err.display_chain()),
    };
    let mut targets_by_agent: std::collections::BTreeMap<
        String,
        Vec<wist_contracts::work::StandingWork>,
    > = std::collections::BTreeMap::new();
    for work in works {
        if work.catalog_version == active_catalog_version {
            continue;
        }
        if agent_filter.is_some_and(|agent_id| work.agent_id != agent_id) {
            continue;
        }
        if family_filter.is_some_and(|family| work.family != family) {
            continue;
        }
        // 自定义文件指标来源是管理面直写的本机来源，不在知识库采集目录里：
        // 目录重算不得把它当作“采集面已下线”自动撤回。
        if work.family == super::file_metric_sources::FILE_METRICS_FAMILY {
            continue;
        }
        targets_by_agent
            .entry(work.agent_id.clone())
            .or_default()
            .push(work);
    }
    let total: usize = targets_by_agent.values().map(Vec::len).sum();
    let now = chrono::Utc::now().to_rfc3339();
    let actor = input
        .requested_by
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("admin");
    let mut items = Vec::with_capacity(total);
    let mut applied = 0usize;
    let mut same = 0usize;
    let mut narrowed = 0usize;
    let mut expanded = 0usize;
    let mut failed = 0usize;
    let mut retired = 0usize;

    for (agent_id, agent_works) in targets_by_agent {
        // 采集面已从当前生效目录删除的旧工作不需要再派生：直接归类 `retired`。
        // 其余仍存在面才交给模板展开，避免已下线面的“no unit selected”混进 failed。
        let derivable_families: std::collections::BTreeSet<String> = agent_works
            .iter()
            .filter(|work| content.family(&work.family).is_some())
            .map(|work| work.family.clone())
            .collect();
        let (specs, skipped, derive_error) = if derivable_families.is_empty() {
            (Default::default(), Default::default(), None)
        } else {
            match super::agent_ops::derive_agent_family_specs(
                &state,
                content.as_ref(),
                &agent_id,
                None,
                &derivable_families,
            )
            .await
            {
                Ok((specs, skipped)) => (specs, skipped, None),
                Err(reason) => (Default::default(), Default::default(), Some(reason)),
            }
        };
        let mut sequence_dirty = false;
        for work in agent_works {
            let from_catalog_version = work.catalog_version;
            let item_base =
                |action: &'static str,
                 applied: bool,
                 added_units: Vec<String>,
                 removed_units: Vec<String>,
                 changed_units: Vec<String>,
                 reason: Option<String>| KnowledgeLockReconcileItem {
                    work_id: work.work_id.clone(),
                    agent_id: work.agent_id.clone(),
                    family: work.family.clone(),
                    from_catalog_version,
                    to_catalog_version: active_catalog_version,
                    action,
                    applied,
                    added_units,
                    removed_units,
                    changed_units,
                    reason,
                };
            // 面已从当前生效目录删除：旧工作不可能再派生出有效 spec，统一退场。
            if content.family(&work.family).is_none() {
                if input.dry_run {
                    retired += 1;
                    items.push(item_base(
                        "retired",
                        false,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Some(format!(
                            "采集面 {} 已从当前生效目录（v{}）删除；应用时会自动撤回旧常驻工作",
                            work.family, active_catalog_version
                        )),
                    ));
                    continue;
                }
                let revoked = wist_contracts::work::StandingWork {
                    status: "revoked".to_string(),
                    updated_at: now.clone(),
                    ..work.clone()
                };
                match state.store.save_standing_work(&revoked).await {
                    Ok(()) => {
                        applied += 1;
                        retired += 1;
                        sequence_dirty = true;
                        log::info!(
                            "event=StandingWorkRetired agent_id={} work_id={} family={} from_catalog_version={} active_catalog_version={} actor={actor}",
                            work.agent_id,
                            work.work_id,
                            work.family,
                            from_catalog_version,
                            active_catalog_version
                        );
                        items.push(item_base(
                            "retired",
                            true,
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            Some(format!(
                                "采集面 {} 已从当前生效目录（v{}）删除；旧常驻工作已撤回",
                                work.family, active_catalog_version
                            )),
                        ));
                    }
                    Err(err) => {
                        failed += 1;
                        items.push(item_base(
                            "failed",
                            false,
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            Some(format!("撤回旧工作写库失败：{err}")),
                        ));
                    }
                }
                continue;
            }
            if let Some(reason) = &derive_error {
                failed += 1;
                items.push(item_base(
                    "failed",
                    false,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Some(reason.clone()),
                ));
                continue;
            }
            let Some((new_spec, new_version)) = specs.get(&work.family) else {
                let reason = skipped
                    .get(&work.family)
                    .cloned()
                    .unwrap_or_else(|| "当前目录没有为该面派生出可用单元".to_string());
                failed += 1;
                items.push(item_base(
                    "failed",
                    false,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Some(reason),
                ));
                continue;
            };
            let diff = match crate::app::work::classify_scope(&work.spec, new_spec) {
                Ok(diff) => diff,
                Err(reason) => {
                    failed += 1;
                    items.push(item_base(
                        "failed",
                        false,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Some(reason),
                    ));
                    continue;
                }
            };
            let action = match diff.relation {
                crate::app::work::ScopeRelation::Same => "same",
                crate::app::work::ScopeRelation::Narrowed => "narrowed",
                crate::app::work::ScopeRelation::Expanded => "expanded",
            };
            let may_apply = !input.dry_run
                && match diff.relation {
                    crate::app::work::ScopeRelation::Same
                    | crate::app::work::ScopeRelation::Narrowed => true,
                    crate::app::work::ScopeRelation::Expanded => input.allow_expand,
                };
            let mut applied_now = false;
            let mut reason = None;
            if may_apply {
                let spec_changed = diff.relation != crate::app::work::ScopeRelation::Same;
                let updated = wist_contracts::work::StandingWork {
                    spec: if spec_changed {
                        new_spec.clone()
                    } else {
                        work.spec.clone()
                    },
                    catalog_version: *new_version,
                    plan_version: if spec_changed {
                        work.plan_version + 1
                    } else {
                        work.plan_version
                    },
                    updated_at: now.clone(),
                    ..work.clone()
                };
                match state.store.save_standing_work(&updated).await {
                    Ok(()) => {
                        applied_now = true;
                        if spec_changed {
                            sequence_dirty = true;
                        }
                    }
                    Err(err) => {
                        failed += 1;
                        items.push(item_base(
                            "failed",
                            false,
                            diff.added_units.clone(),
                            diff.removed_units.clone(),
                            diff.changed_units.clone(),
                            Some(format!("写库失败：{err}")),
                        ));
                        continue;
                    }
                }
            } else if diff.relation == crate::app::work::ScopeRelation::Expanded {
                reason = Some(if input.dry_run {
                    if input.allow_expand {
                        "范围有新增/变更：预演；apply 时会应用（已 allow_expand=true）".to_string()
                    } else {
                        "范围有新增/变更：需人工确认；apply 时未传 allow_expand 会跳过".to_string()
                    }
                } else {
                    "范围有新增/变更：需要 allow_expand=true（或人工重新授权确认）".to_string()
                });
            }
            match diff.relation {
                crate::app::work::ScopeRelation::Same => same += 1,
                crate::app::work::ScopeRelation::Narrowed => narrowed += 1,
                crate::app::work::ScopeRelation::Expanded => expanded += 1,
            }
            if applied_now {
                applied += 1;
            }
            items.push(item_base(
                action,
                applied_now,
                diff.added_units,
                diff.removed_units,
                diff.changed_units,
                reason,
            ));
        }
        if sequence_dirty && let Err(err) = state.store.next_work_sequence(&agent_id, &now).await {
            log::warn!(
                "warn knowledge locks reconcile sequence bump failed agent_id={agent_id}: {err}"
            );
        }
    }

    log::info!(
        "event=KnowledgeLocksReconciled actor={actor} active_catalog_version={active_catalog_version} dry_run={} allow_expand={} total={total} applied={applied} same={same} narrowed={narrowed} expanded={expanded} retired={retired} failed={failed}",
        input.dry_run,
        input.allow_expand
    );
    Json(KnowledgeLocksReconcileView {
        active_catalog_version,
        dry_run: input.dry_run,
        allow_expand: input.allow_expand,
        total,
        applied,
        same,
        narrowed,
        expanded,
        failed,
        retired,
        items,
    })
    .into_response()
}
