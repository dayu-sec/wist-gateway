//! 自定义采集目录的管理面 API（`ApplicationLog` 面，仅 API、不做界面）。
//!
//! ## 它回答什么问题
//!
//! 「这台机器上有一批**自己的应用日志**（`/data/logs/myproj` 那种），按后缀区分正文与归档，
//! 我要把它们采回来」——目录不是知识库里的已知服务，也没有进程证据可反推，只能由人显式指定。
//!
//! ## 为什么不复用 `log-sources`
//!
//! `log-sources` 是「某个**已知服务**的日志目录在哪」的候选（`service` 是封闭词表，
//! 目录随解析变化）。这里的对象是「额外要采哪个目录」：没有 service、一台机器可以有
//! 多条、目录本身就是配置。两者混在一张表里会让「删覆盖即回落解析值」的语义失效。
//!
//! ## 三条硬规矩
//!
//! 1. **不能越权**：`dir` 必须落在 `[collection] allowed_source_roots` 内 —— 写入时就拒（400）。
//!    要采 roots 外的东西是**策略级变更**（改网关配置），不是单机例外。
//! 2. **能力不齐就不落库**：旧 agentd 不认识 `suffixes` 会把整份 spec 当未知字段拒收；
//!    写入时先按这台 agent 自报的能力判一次，缺能力就 409 并点名，而不是存下来等派活失败。
//! 3. **配置即授权**：写入/删除配置会同步物化 `ApplicationLog` 面的常驻工作
//!    （`unit_id = application-log-<source_id>`），配置变更同步刷新下发内容；
//!    最后一条删掉且没有策展单元时工作转 `revoked`。
//!
//! 目录/后缀/读法的形状判据与知识库装载期、agentd 本机校验**共用契约里那一份**
//! （`wist_contracts::work`），避免出现「页面能填、agentd 不认」。

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::api::ApiState;
use crate::api::admin_auth::require_admin_bearer;
use crate::api::admin_ops::agent_not_found_response;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::rate_limit;
use crate::app::log_source::{is_under_roots, normalize_dir};
use crate::app::work as work_rules;
use crate::infra::{StandingWork, StoredCustomLogSource};
use wist_contracts::work::CUSTOM_LOG_FAMILY;

/// `source_id` 的形状：`[a-z0-9][a-z0-9-]{0,63}`；返回 **trim 后**的值（落库也用它）。
///
/// 它进工作单元的 id（`application-log-<source_id>`）与排障文案，写错一个字符就是
/// 「多出一条永不生效的配置」。
fn validate_source_id(source_id: &str) -> Result<String, String> {
    let value = source_id.trim();
    if value.is_empty() {
        return Err("source_id 不能为空（如 myproj）".to_string());
    }
    if value.len() > 64 {
        return Err("source_id 过长（≤ 64）".to_string());
    }
    let mut chars = value.chars();
    let first = chars.next().expect("non-empty");
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(format!("source_id 必须以小写字母或数字开头，got {value:?}"));
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    {
        return Err(format!(
            "source_id 只允许小写字母、数字与 `-`，got {value:?}"
        ));
    }
    Ok(value.to_string())
}

#[derive(Debug, Serialize)]
pub struct CustomLogSourceView {
    pub agent_id: String,
    pub source_id: String,
    pub dir: String,
    pub suffixes: Vec<String>,
    pub multiline: String,
    pub exclude_globs: Vec<String>,
    pub drop_if_contains: Vec<String>,
    pub detail: String,
    pub updated_by: String,
    pub updated_at: String,
    /// 这台 agent 现在能不能承接这条配置（缺的能力名；空 = 能）。
    ///
    /// 未上报能力的旧 agentd 会把**加法**能力（后缀 / 新读法）报成缺 ——
    /// 那正是它收到会被整份拒收的那部分，不能假装“不知道 = 没事”。
    pub missing_capabilities: Vec<String>,
}

impl CustomLogSourceView {
    fn new(
        source: &StoredCustomLogSource,
        capabilities: Option<&wist_contracts::capability_report::LogsCapabilities>,
    ) -> Self {
        Self {
            agent_id: source.agent_id.clone(),
            source_id: source.source_id.clone(),
            dir: source.dir.clone(),
            suffixes: source.suffixes.clone(),
            multiline: source.multiline.clone(),
            exclude_globs: source.exclude_globs.clone(),
            drop_if_contains: source.drop_if_contains.clone(),
            detail: source.detail.clone(),
            updated_by: source.updated_by.clone(),
            updated_at: source.updated_at.clone(),
            missing_capabilities: source.dispatch_gaps(capabilities),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CustomLogSourceList {
    pub agent_id: String,
    /// 当前策略下允许的目录 roots —— 一并返回，省得人填了才被 400 打回来。
    pub allowed_source_roots: Vec<String>,
    /// `ApplicationLog` 面的常驻工作状态：`none` / `active` / `revoked`。
    pub work_status: String,
    pub sources: Vec<CustomLogSourceView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertCustomLogSourceRequest {
    /// 采集目录（绝对路径，必须在 roots 内）。
    pub dir: String,
    /// 只采文件名命中这些后缀的文件（可带前导点；默认空 = 不按后缀筛）。
    #[serde(default)]
    pub suffixes: Vec<String>,
    /// 读法（默认 `none`）。
    #[serde(default = "default_multiline")]
    pub multiline: String,
    /// 从匹配集里剔掉的绝对路径 glob（默认空）。
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    /// 噪音行子串（默认空）。
    #[serde(default)]
    pub drop_if_contains: Vec<String>,
    /// 人给的备注（可选）。
    #[serde(default)]
    pub detail: String,
}

fn default_multiline() -> String {
    "none".to_string()
}

/// 排除项的条数 / 长度上限：它是 spec 的一部分，会随每次 poll 下发，
/// 不设上限等于让一份配置无限膨胀报文。
const MAX_EXCLUDE_GLOBS: usize = 32;
const MAX_EXCLUDE_GLOB_BYTES: usize = 1024;

/// `GET /api/v1/admin/agents/{agent_id}/custom-log-sources`
pub async fn list_custom_log_sources(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(agent_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let capabilities = match load_capabilities(&state, &agent_id).await {
        Ok(capabilities) => capabilities,
        Err(response) => return response,
    };
    let sources = match state.store.list_agent_custom_log_sources(&agent_id).await {
        Ok(sources) => sources,
        Err(err) => {
            return ApiError::internal(
                codes::CUSTOM_LOG_SOURCE_UNAVAILABLE,
                "failed to load custom log sources",
                err,
            )
            .into_response();
        }
    };
    let work_status = match custom_log_work(&state, &agent_id).await {
        Ok(work) => work
            .map(|work| work.status)
            .unwrap_or_else(|| "none".to_string()),
        Err(err) => {
            return ApiError::internal(
                codes::CUSTOM_LOG_SOURCE_UNAVAILABLE,
                "failed to load custom log work",
                err,
            )
            .into_response();
        }
    };
    Json(CustomLogSourceList {
        agent_id,
        allowed_source_roots: state.config.allowed_source_roots.clone(),
        work_status,
        sources: sources
            .iter()
            .map(|source| CustomLogSourceView::new(source, capabilities.as_ref()))
            .collect(),
    })
    .into_response()
}

/// `PUT /api/v1/admin/agents/{agent_id}/custom-log-sources/{source_id}`
///
/// 幂等：同一 `source_id` 再写即覆盖。写完立刻同步该面的常驻工作。
///
/// 顺序刻意是「**先把能失败的事做完，再落库**」：能力校验、目录校验、物化 spec
/// 全在写之前；写库之后只剩保存工作这一步，失败时回滚这条配置（见下）。
/// 反过来（先写库再物化）会留下「有配置、没工作」的幽灵态。
pub async fn put_custom_log_source(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path((agent_id, source_id)): Path<(String, String)>,
    Json(input): Json<UpsertCustomLogSourceRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let source_id = match validate_source_id(&source_id) {
        Ok(source_id) => source_id,
        Err(message) => {
            return ApiError::bad_request(codes::CUSTOM_LOG_SOURCE_INVALID, message)
                .into_response();
        }
    };
    let dir = match validate_upsert_input(&state, &input).await {
        Ok(dir) => dir,
        Err(response) => return response,
    };
    upsert_custom_log_source(&state, &agent_id, source_id, dir, input).await
}

/// `POST /api/v1/admin/agents/{agent_id}/custom-log-sources`
///
/// 新增一条：`source_id` **由网关派生**（目录 slug；同一目录再提交 = 幂等更新；
/// 不同目录撞到同一个 slug 时追加序号）。调用方（管理页面）不需要、也不该关心这个 id。
pub async fn post_custom_log_source(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path(agent_id): Path<String>,
    Json(input): Json<UpsertCustomLogSourceRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let dir = match validate_upsert_input(&state, &input).await {
        Ok(dir) => dir,
        Err(response) => return response,
    };
    let source_id = match derive_source_id(&state, &agent_id, &dir).await {
        Ok(source_id) => source_id,
        Err(response) => return response,
    };
    upsert_custom_log_source(&state, &agent_id, source_id, dir, input).await
}

/// 请求体的形状校验（roots / 后缀 / 读法 / 排除项 / 噪音 / 备注）。
///
/// 返回**归一后的目录**（落库与派生 id 共用）；失败时响应已包好，调用方直接 return。
async fn validate_upsert_input(
    state: &ApiState,
    input: &UpsertCustomLogSourceRequest,
) -> Result<String, Response> {
    let invalid = |message: String| {
        ApiError::bad_request(codes::CUSTOM_LOG_SOURCE_INVALID, message).into_response()
    };
    let dir = match normalize_dir(&input.dir) {
        Ok(dir) => dir,
        Err(message) => return Err(invalid(message)),
    };
    if !is_under_roots(&dir, &state.config.allowed_source_roots) {
        return Err(invalid(format!(
            "目录 {dir} 不在 allowed_source_roots {:?} 内（要采这里请改网关 [collection] 配置）",
            state.config.allowed_source_roots
        )));
    }
    // 目录本身是 symlink 时按**真实路径**再判一次 roots：`/data/logs/app -> /etc`
    // 只做词法判断会放行。目录还不存在（刚部署）时跳过，由 agentd 报读失败。
    if let Ok(resolved) = tokio::fs::canonicalize(&dir).await {
        let resolved = resolved.display().to_string();
        if !is_under_roots(&resolved, &state.config.allowed_source_roots) {
            return Err(invalid(format!(
                "目录 {dir} 实际指向 {resolved}，不在 allowed_source_roots {:?} 内",
                state.config.allowed_source_roots
            )));
        }
        // 硬黑名单按**真实路径**判：`/data/logs/app -> /root` 只做词法判定会漏。
        if let Some(reason) = crate::app::log_source::sensitive_dir_reason(&resolved) {
            return Err(invalid(format!(
                "目录 {dir} 实际指向 {resolved}，命中硬黑名单（{reason}）：这一类位置不对外提供日志采集"
            )));
        }
    } else if let Some(reason) = crate::app::log_source::sensitive_dir_reason(&dir) {
        return Err(invalid(format!(
            "目录 {dir} 命中硬黑名单（{reason}）：这一类位置不对外提供日志采集"
        )));
    }
    if let Err(reason) = wist_contracts::work::validate_suffixes(&input.suffixes) {
        return Err(invalid(reason));
    }
    if !wist_contracts::work::MULTILINE_MODES.contains(&input.multiline.as_str()) {
        return Err(invalid(format!(
            "multiline {:?} 不在词表 {:?} 里",
            input.multiline,
            wist_contracts::work::MULTILINE_MODES
        )));
    }
    if input.exclude_globs.len() > MAX_EXCLUDE_GLOBS {
        return Err(invalid(format!(
            "exclude_globs 条数过多（≤ {MAX_EXCLUDE_GLOBS}）"
        )));
    }
    for pattern in &input.exclude_globs {
        if !pattern.starts_with('/') {
            return Err(invalid(format!(
                "exclude_globs 必须是绝对路径，got {pattern:?}"
            )));
        }
        if pattern.chars().any(char::is_control) {
            return Err(invalid(format!(
                "exclude_globs 不能含控制字符，got {pattern:?}"
            )));
        }
        if pattern.len() > MAX_EXCLUDE_GLOB_BYTES {
            return Err(invalid(format!(
                "exclude_globs 过长（单条 ≤ {MAX_EXCLUDE_GLOB_BYTES} 字节）"
            )));
        }
    }
    if let Err(reason) = wist_contracts::work::validate_drop_if_contains(&input.drop_if_contains) {
        return Err(invalid(reason));
    }
    if input.detail.trim().chars().count() > 512 {
        return Err(invalid("detail 过长（≤ 512 字符）".to_string()));
    }
    Ok(dir)
}

/// 由目录派生 `source_id`：`/home/logs/myproj` → `home-logs-myproj`。
///
/// 1. **同一目录 → 复用已有 id**（幂等：同一个目录反复提交不会长出两条）；
/// 2. 不同目录撞到同一个 slug（非 ASCII 被剥掉后可能相同）→ 追加 `-2`、`-3`…；
/// 3. 形状与 `validate_source_id` 同口径（≤64、`[a-z0-9-]`、字母/数字开头）。
async fn derive_source_id(state: &ApiState, agent_id: &str, dir: &str) -> Result<String, Response> {
    let existing = state
        .store
        .list_agent_custom_log_sources(agent_id)
        .await
        .map_err(|err| {
            ApiError::internal(
                codes::CUSTOM_LOG_SOURCE_UNAVAILABLE,
                "failed to load custom log sources",
                err,
            )
            .into_response()
        })?;
    if let Some(found) = existing.iter().find(|source| source.dir == dir) {
        return Ok(found.source_id.clone());
    }
    let base = slug_from_dir(dir);
    let mut candidate = base.clone();
    let mut next = 2usize;
    while existing.iter().any(|source| source.source_id == candidate) {
        let suffix = format!("-{next}");
        let keep = 64usize.saturating_sub(suffix.len());
        candidate = format!(
            "{}{suffix}",
            base.chars()
                .take(keep)
                .collect::<String>()
                .trim_end_matches('-')
        );
        next += 1;
    }
    Ok(candidate)
}

/// 目录 → slug：ASCII 字母/数字小写保留，其余折叠成单个 `-`；剥首尾 `-`，最多 44 字符。
///
/// 非 ASCII（中文等）会被剥掉：`/home/logs/订单` 与 `/home/logs/账单` 都退化成
/// `home-logs`，由 `derive_source_id` 的撞名序号区分。id 是**实现细节**，
/// 人看的是目录本身。
fn slug_from_dir(dir: &str) -> String {
    let mut slug = String::new();
    for ch in dir.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug: String = slug.trim_matches('-').chars().take(44).collect();
    let slug = slug.trim_end_matches('-').to_string();
    if slug.is_empty() {
        "applog".to_string()
    } else {
        slug
    }
}

/// 写库 + （已授权时）刷新下发内容。`PUT` 与 `POST` 共用这一段。
async fn upsert_custom_log_source(
    state: &ApiState,
    agent_id: &str,
    source_id: String,
    dir: String,
    input: UpsertCustomLogSourceRequest,
) -> Response {
    let detail = input.detail.trim().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let source = StoredCustomLogSource {
        agent_id: agent_id.to_string(),
        source_id: source_id.clone(),
        dir,
        suffixes: input.suffixes,
        multiline: input.multiline,
        exclude_globs: input.exclude_globs,
        drop_if_contains: input.drop_if_contains,
        detail: if detail.is_empty() {
            "admin custom log source".to_string()
        } else {
            detail
        },
        updated_by: "admin".to_string(),
        updated_at: now,
    };

    let capabilities = match load_capabilities(state, agent_id).await {
        Ok(capabilities) => capabilities,
        Err(response) => return response,
    };
    // 能力不齐就不落库：旧 agentd 收到 `suffixes` 会整份拒收，存下来只会变成一条
    // 「页面显示已配置、机器一条都不采」的幽灵配置。未上报能力（None）时按缺算。
    let gaps = source.dispatch_gaps(capabilities.as_ref());
    if !gaps.is_empty() {
        return ApiError::conflict(
            codes::CUSTOM_LOG_SOURCE_UNSUPPORTED,
            format!(
                "this agent does not declare capabilities for [{}]（先升级 agentd，或去掉后缀/读法）",
                gaps.join(", ")
            ),
        )
        .into_response();
    }

    let existing_sources = match state.store.list_agent_custom_log_sources(agent_id).await {
        Ok(sources) => sources,
        Err(err) => {
            return ApiError::internal(
                codes::CUSTOM_LOG_SOURCE_UNAVAILABLE,
                "failed to load custom log sources",
                err,
            )
            .into_response();
        }
    };
    let previous = existing_sources
        .iter()
        .find(|existing| existing.source_id == source.source_id)
        .cloned();
    // 物化在写库**之前**：这一步会因能力/编码失败，放在后面就会留下幽灵配置。
    let prospective: Vec<StoredCustomLogSource> = existing_sources
        .into_iter()
        .filter(|existing| existing.source_id != source.source_id)
        .chain(std::iter::once(source.clone()))
        .collect();
    // 配置即授权：按 D8 合并 curated + host_config（Windows curated 单元不能被配置刷新丢掉）；
    // 无内容/事实时退化为按 host_config 物化。
    let plan = match derive_merged_application_log_spec(state, agent_id, &prospective).await {
        Ok(plan) => plan,
        Err(message) => {
            return ApiError::conflict(codes::CUSTOM_LOG_SOURCE_UNSUPPORTED, message)
                .into_response();
        }
    };
    let selection_basis = plan.selection_basis;
    let Some(spec) = plan.spec else {
        return ApiError::conflict(
            codes::CUSTOM_LOG_SOURCE_UNSUPPORTED,
            "no collectable custom log source after applying this change",
        )
        .into_response();
    };

    if let Err(err) = state.store.upsert_agent_custom_log_source(&source).await {
        return ApiError::internal(
            codes::CUSTOM_LOG_SOURCE_STORE_FAILED,
            "failed to store custom log source",
            err,
        )
        .into_response();
    }
    // 配置即授权：写入后立刻同步该面的常驻工作。
    // 写工作失败 → 回滚这条配置，别让“保存成功”与“其实没下发”并存。
    if let Err(response) =
        save_custom_log_work(state, agent_id, Some(spec), selection_basis.as_ref()).await
    {
        rollback_custom_log_source(state, agent_id, &source.source_id, previous.as_ref()).await;
        return response;
    }
    Json(serde_json::json!({
        "source": CustomLogSourceView::new(&source, capabilities.as_ref()),
        "work_status": "active",
    }))
    .into_response()
}

/// `DELETE /api/v1/admin/agents/{agent_id}/custom-log-sources/{source_id}`
///
/// 删完立刻同步该面的常驻工作：最后一条删掉时工作转 `revoked`。
pub async fn delete_custom_log_source(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Path((agent_id, source_id)): Path<(String, String)>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = agent_not_found_response(&state, &agent_id).await {
        return response;
    }
    let source_id = match validate_source_id(&source_id) {
        Ok(source_id) => source_id,
        Err(message) => {
            return ApiError::bad_request(codes::CUSTOM_LOG_SOURCE_INVALID, message)
                .into_response();
        }
    };
    let existing_sources = match state.store.list_agent_custom_log_sources(&agent_id).await {
        Ok(sources) => sources,
        Err(err) => {
            return ApiError::internal(
                codes::CUSTOM_LOG_SOURCE_UNAVAILABLE,
                "failed to load custom log sources",
                err,
            )
            .into_response();
        }
    };
    let Some(previous) = existing_sources
        .iter()
        .find(|existing| existing.source_id == source_id)
        .cloned()
    else {
        return ApiError::not_found(
            codes::CUSTOM_LOG_SOURCE_NOT_FOUND,
            format!("no custom log source {source_id} for {agent_id}"),
        )
        .into_response();
    };
    let prospective: Vec<StoredCustomLogSource> = existing_sources
        .into_iter()
        .filter(|existing| existing.source_id != source_id)
        .collect();
    // 同样先物化再删：剩余来源承接不了时返回 409，而不是删完才发现工作没法写。
    // 按 D8 合并 curated + host_config：删掉最后一条自定义目录时，Windows 的
    // curated 单元仍在，工作不该被撤销；合并后确实一个单元都没有才转 `revoked`。
    let plan = match derive_merged_application_log_spec(&state, &agent_id, &prospective).await {
        Ok(plan) => plan,
        Err(message) => {
            return ApiError::conflict(codes::CUSTOM_LOG_SOURCE_UNSUPPORTED, message)
                .into_response();
        }
    };

    match state
        .store
        .delete_agent_custom_log_source(&agent_id, &source_id)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return ApiError::not_found(
                codes::CUSTOM_LOG_SOURCE_NOT_FOUND,
                format!("no custom log source {source_id} for {agent_id}"),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal(
                codes::CUSTOM_LOG_SOURCE_STORE_FAILED,
                "failed to delete custom log source",
                err,
            )
            .into_response();
        }
    }
    let CustomLogWorkPlan {
        spec,
        selection_basis,
    } = plan;
    if let Err(response) =
        save_custom_log_work(&state, &agent_id, spec, selection_basis.as_ref()).await
    {
        rollback_custom_log_source(&state, &agent_id, &source_id, Some(&previous)).await;
        return response;
    }
    let work_status = match custom_log_work(&state, &agent_id).await {
        Ok(work) => work
            .map(|work| work.status)
            .unwrap_or_else(|| "none".to_string()),
        Err(_) => "unknown".to_string(),
    };
    Json(serde_json::json!({
        "agent_id": agent_id,
        "source_id": source_id,
        "deleted": true,
        "work_status": work_status,
    }))
    .into_response()
}

/// 合并派生出来的期望工作。
///
/// `spec = None` 表示合并后一个单元也裁不出来（没有 curated 单元且自定义来源已清空），
/// 调用方据此撤销常驻工作。
struct CustomLogWorkPlan {
    spec: Option<String>,
    /// 知识库与事实可用时一并派生的选中依据；退化到 host_config 物化时为空。
    selection_basis: Option<wist_contracts::work::SelectionBasis>,
}

/// 无内容/无事实时的退化路径：只按 `host_config` 物化，不产生选中依据。
async fn materialize_host_config_plan(
    state: &ApiState,
    agent_id: &str,
    prospective: &[StoredCustomLogSource],
) -> Result<CustomLogWorkPlan, String> {
    if prospective.is_empty() {
        return Ok(CustomLogWorkPlan {
            spec: None,
            selection_basis: None,
        });
    }
    let capabilities = state
        .store
        .get_agent(agent_id)
        .await
        .map_err(|err| format!("读取 Agent 登记失败：{err}"))?
        .and_then(|agent| agent.logs_capabilities);
    let sensitivity_snapshot = state
        .sensitivity_snapshot()
        .await
        .map_err(|err| format!("读取敏感度租户覆盖失败：{err}"))?;
    match work_rules::materialize_custom_log_spec(
        prospective,
        capabilities.as_ref(),
        sensitivity_snapshot.resolver(),
    ) {
        Ok(spec) => Ok(CustomLogWorkPlan {
            spec,
            selection_basis: None,
        }),
        Err(rejection) => Err(rejection.message().to_string()),
    }
}

/// 按 D8 合并派生 `ApplicationLog` 的 spec（curated + host_config）。
///
/// 与 `agent_ops::derive_agent_family_specs` / `admin_ops::grant_standing_work_as`
/// 同源取数；区别只在于自定义来源用**待落库的 `prospective` 集合**，让写库前就能验证
/// 「改完还能不能物化」，失败时状态尚未变更。
async fn derive_merged_application_log_spec(
    state: &ApiState,
    agent_id: &str,
    prospective: &[StoredCustomLogSource],
) -> Result<CustomLogWorkPlan, String> {
    let knowledge = state.knowledge();
    let Some(content) = knowledge.content.as_deref() else {
        return materialize_host_config_plan(state, agent_id, prospective).await;
    };
    let sensitivity_snapshot = state
        .sensitivity_snapshot()
        .await
        .map_err(|err| format!("读取敏感度租户覆盖失败：{err}"))?;
    let (capabilities, agent_version) = match state
        .store
        .get_agent(agent_id)
        .await
        .map_err(|err| format!("读取 Agent 登记失败：{err}"))?
    {
        Some(agent) => (agent.logs_capabilities, agent.version),
        None => (None, String::new()),
    };
    let classification = state
        .store
        .get_agent_classification(agent_id)
        .await
        .ok()
        .flatten();
    let facts = match crate::api::preflight::evaluation_facts(state, agent_id).await {
        Ok(Some(facts)) => facts,
        Ok(None) => {
            // 没有事实摘要时只能按 host_config 物化（取不到 curated 单元），
            // 与配置页既有行为保持一致。
            if prospective.is_empty() {
                return Ok(CustomLogWorkPlan {
                    spec: None,
                    selection_basis: None,
                });
            }
            return match work_rules::materialize_custom_log_spec(
                prospective,
                capabilities.as_ref(),
                sensitivity_snapshot.resolver_for(content),
            ) {
                Ok(spec) => Ok(CustomLogWorkPlan {
                    spec,
                    selection_basis: None,
                }),
                Err(rejection) => Err(rejection.message().to_string()),
            };
        }
        Err(err) => return Err(format!("读取事实摘要失败：{err}")),
    };
    let platform = match facts.os.trim() {
        "" => classification.as_ref().and_then(|item| {
            crate::app::content::platform_for_machine_class(&item.machine_class).map(str::to_string)
        }),
        os => Some(os.to_string()),
    }
    .ok_or_else(|| "平台未知：事实摘要里没有操作系统，也没有可用的机器判定".to_string())?;
    let machine_class = content
        .effective_machine_class(
            &platform,
            classification
                .as_ref()
                .map(|item| item.machine_class.as_str()),
        )
        .ok_or_else(|| format!("平台 {platform} 没有基线模板（内容缺配）"))?;
    let log_sources = state
        .store
        .list_agent_log_sources(agent_id)
        .await
        .map_err(|err| format!("读取 Agent 日志源失败：{err}"))?;
    let flow_interface =
        crate::app::flow_interface::effective_ifname(state.store.as_ref(), agent_id)
            .await
            .map_err(|err| format!("读取平台网卡配置失败：{err}"))?;
    let source_context = crate::app::log_source::SourceContext {
        log_sources: &log_sources,
        roots: &state.config.allowed_source_roots,
        agent_version: Some(agent_version.as_str()).filter(|value| !value.is_empty()),
        flow_interface: flow_interface.as_deref(),
        sensitivity: sensitivity_snapshot.resolver_for(content),
    };
    // 与授权入口**同一份**派生逻辑（curated + host_config 合并）：没有模板/没有 curated 面时，
    // 只要 host_config 有来源就退化为自定义目录派生；两类都没有时才是「没有可采集来源」。
    match work_rules::derive_spec_with_origins(
        content,
        &machine_class,
        &platform,
        CUSTOM_LOG_FAMILY,
        &facts,
        capabilities.as_ref(),
        source_context,
        prospective,
    ) {
        Ok((spec, catalog_version)) => {
            let now = chrono::Utc::now().to_rfc3339();
            let mode = if content.family_supports_origin(
                CUSTOM_LOG_FAMILY,
                wist_contracts::work::unit_origin::HOST_CONFIG,
            ) && !prospective.is_empty()
            {
                "derived"
            } else {
                "template"
            };
            let selection_basis = work_rules::build_selection_basis(
                content,
                &machine_class,
                &platform,
                CUSTOM_LOG_FAMILY,
                &facts,
                source_context,
                prospective,
                &spec,
                catalog_version,
                mode,
                "admin",
                &now,
            );
            selection_basis
                .validate()
                .map_err(|detail| format!("构建选中依据失败：{detail}"))?;
            Ok(CustomLogWorkPlan {
                spec: Some(spec),
                selection_basis: Some(selection_basis),
            })
        }
        Err(rejection) => {
            if prospective.is_empty() {
                Ok(CustomLogWorkPlan {
                    spec: None,
                    selection_basis: None,
                })
            } else {
                Err(rejection.message().to_string())
            }
        }
    }
}

// 返回 `Response` 的 Err 是为了让调用点直接 `return response`（与既有 handler 同形状）：
// clippy 的 `result_large_err` 是新 lint，本 crate 未改动的 handler 同样会命中，故这里显式放行。
#[allow(clippy::result_large_err)]
async fn load_capabilities(
    state: &ApiState,
    agent_id: &str,
) -> Result<Option<wist_contracts::capability_report::LogsCapabilities>, Response> {
    state
        .store
        .get_agent(agent_id)
        .await
        .map(|agent| agent.and_then(|agent| agent.logs_capabilities))
        .map_err(|err| {
            ApiError::internal(
                codes::CUSTOM_LOG_SOURCE_UNAVAILABLE,
                "failed to load agent capabilities",
                err,
            )
            .into_response()
        })
}

/// 写库失败时的回滚：恢复旧值，或删掉这次新写入的那条。
async fn rollback_custom_log_source(
    state: &ApiState,
    agent_id: &str,
    source_id: &str,
    previous: Option<&StoredCustomLogSource>,
) {
    let result = match previous {
        Some(previous) => state
            .store
            .upsert_agent_custom_log_source(previous)
            .await
            .map(|_| ()),
        None => state
            .store
            .delete_agent_custom_log_source(agent_id, source_id)
            .await
            .map(|_| ()),
    };
    if let Err(err) = result {
        // 回滚本身失败只能记日志：此时已经把错误返回给调用方，不能再抛第二个错误。
        log::error!(
            "event=CustomLogSourceRollbackFailed agent={agent_id} source={source_id} err={err}"
        );
    }
}

/// 读这台机器的 `ApplicationLog` 常驻工作（未授权过 = `None`）。
async fn custom_log_work(
    state: &ApiState,
    agent_id: &str,
) -> crate::infra::StoreResult<Option<StandingWork>> {
    Ok(state
        .store
        .list_standing_work(agent_id)
        .await?
        .into_iter()
        .find(|work| work.family == CUSTOM_LOG_FAMILY))
}

/// 写“期望工作”：`Some(spec)` = active；`None` = 撤销已有工作。
///
/// 只负责写库 / 推进 plan_version 与序号；能力与来源解析由调用方**前置**完成。
#[allow(clippy::result_large_err)]
async fn save_custom_log_work(
    state: &ApiState,
    agent_id: &str,
    spec: Option<String>,
    selection_basis: Option<&wist_contracts::work::SelectionBasis>,
) -> Result<(), Response> {
    let existing = custom_log_work(state, agent_id).await.map_err(|err| {
        ApiError::internal(
            codes::CUSTOM_LOG_SOURCE_UNAVAILABLE,
            "failed to load custom log work",
            err,
        )
        .into_response()
    })?;
    let spec = match spec {
        Some(spec) => spec,
        None => {
            let Some(existing) = existing else {
                return Ok(());
            };
            if existing.status == "revoked" {
                return Ok(());
            }
            let now = chrono::Utc::now().to_rfc3339();
            let revoked = StandingWork {
                status: "revoked".to_string(),
                updated_at: now,
                ..existing
            };
            state
                .store
                .save_standing_work(&revoked)
                .await
                .map_err(|err| {
                    ApiError::internal(
                        codes::STANDING_WORK_STORE_FAILED,
                        "failed to revoke custom log work",
                        err,
                    )
                    .into_response()
                })?;
            bump_work_sequence(state, agent_id).await?;
            return Ok(());
        }
    };
    let plan_version =
        work_rules::next_plan_version(existing.as_ref().map(|work| work.plan_version), None)
            .map_err(|rejection| {
                ApiError::conflict(
                    codes::CUSTOM_LOG_SOURCE_INVALID,
                    rejection.message().to_string(),
                )
                .into_response()
            })?;
    let now = chrono::Utc::now().to_rfc3339();
    // D8：配置刷新只记 `spec_origin = host_config`，不改 `grant_origin`。
    let grant_origin = existing
        .as_ref()
        .map(|work| {
            if work.grant_origin.trim().is_empty() {
                wist_contracts::work::grant_origin::from_actor(&work.updated_by).to_string()
            } else {
                work.grant_origin.clone()
            }
        })
        .unwrap_or_else(|| wist_contracts::work::grant_origin::ADMIN.to_string());
    let work = StandingWork {
        work_id: existing
            .as_ref()
            .map(|work| work.work_id.clone())
            .unwrap_or_else(|| work_rules::custom_log_work_id(agent_id)),
        agent_id: agent_id.to_string(),
        family: CUSTOM_LOG_FAMILY.to_string(),
        spec,
        catalog_version: state
            .knowledge()
            .content
            .as_deref()
            .map(|content| content.catalog_version)
            .unwrap_or(0),
        plan_version,
        effective_from: now.clone(),
        status: "active".to_string(),
        grant_origin,
        spec_origin: wist_contracts::work::spec_origin::HOST_CONFIG.to_string(),
        updated_by: "admin".to_string(),
        updated_at: now,
    };
    state.store.save_standing_work(&work).await.map_err(|err| {
        ApiError::internal(
            codes::STANDING_WORK_STORE_FAILED,
            "failed to store custom log work",
            err,
        )
        .into_response()
    })?;
    if let Some(selection_basis) = selection_basis {
        if let Err(detail) = selection_basis.validate() {
            return Err(ApiError::internal(
                codes::WORK_GRANT_BUILD_FAILED,
                "failed to build selection basis",
                detail,
            )
            .into_response());
        }
        state
            .store
            .save_standing_work_basis(&work.work_id, selection_basis, &work.updated_at)
            .await
            .map_err(|err| {
                ApiError::internal(
                    codes::STANDING_WORK_STORE_FAILED,
                    "failed to store selection basis",
                    err,
                )
                .into_response()
            })?;
    }
    bump_work_sequence(state, agent_id).await
}

/// 让常驻工作的序号前进，agentd 下一拍才会来取新版本。
#[allow(clippy::result_large_err)]
async fn bump_work_sequence(state: &ApiState, agent_id: &str) -> Result<(), Response> {
    let now = chrono::Utc::now().to_rfc3339();
    state
        .store
        .next_work_sequence(agent_id, &now)
        .await
        .map_err(|err| {
            ApiError::internal(
                codes::WORK_SEQUENCE_BUMP_FAILED,
                "failed to bump work sequence",
                err,
            )
            .into_response()
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_ids_are_lowercase_dash_tokens() {
        for good in ["myproj", "a", "app-1", "web2"] {
            assert!(validate_source_id(good).is_ok(), "{good}");
        }
        for bad in ["", " My", "My", "a_b", "a b", "-a", "a/b", "中文"] {
            assert!(validate_source_id(bad).is_err(), "{bad}");
        }
        assert!(validate_source_id(&"a".repeat(65)).is_err());
    }
}
