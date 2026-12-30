//! 管理面鉴权与两种角色：
//! - **管理员**（`admin`）：`server.admin_api_token`，管理面全部能力；
//! - **维护员**（`maintenance`）：网关本地签发的 `wmg_…` 维护授权码，只能访问控制台/运维面，
//!   不能管理维护授权码、签发接入/安装凭据、改身份/安全配置、删除资源。
//!
//! token 原语与限流桶来自共享 crate `wist-auth`（与 wist-center / wist-ingest-ctrl 同一份）；
//! 这里只保留本服务的角色判定、错误码与错误体。

use super::codes;
use axum::{
    extract::{Request, State},
    http::HeaderMap,
    middleware::Next,
    response::{IntoResponse, Response},
};
use wist_auth::credential::CredentialError;

use super::{ApiState, error::ApiError, rate_limit};

tokio::task_local! {
    /// 当前请求的发起人（审计用）：管理员 `admin:<指纹>` 或维护员 `maintenance:<id>:<subject>`。
    static REQUEST_ACTOR: std::cell::RefCell<Option<String>>;
}

/// 请求级中间件：为每个请求包一层 actor 作用域，鉴权成功后写入真实角色身份。
pub(super) async fn actor_scope(request: Request, next: Next) -> Response {
    REQUEST_ACTOR
        .scope(std::cell::RefCell::new(None), next.run(request))
        .await
}

const ADMIN_AUTH_SCOPE: &str = "admin";
/// 维护码鉴权失败的独立桶：经中心代理的请求都来自 gwlinkd 本机 IP，
/// 不能因为维护码输错把同来源的管理员 token 请求一起封掉。
const ADMIN_MAINTENANCE_SCOPE: &str = "admin_maintenance";
/// 中心代理传入的可信客户端身份头（仅来自本机 host peer 时采信）。
const PROXY_CLIENT_HEADER: &str = "x-wist-proxy-client";
pub(super) const ROLE_MAINTENANCE: &str = crate::infra::MAINTENANCE_ROLE;

/// 限流桶 key：来自中心代理且带可信客户端身份时，按该身份分为独立桶；
/// 否则仍按 peer IP。仅本机 host peer（gwlinkd）可以携带该头，外部直连伪造无效。
fn rate_limit_client_key(state: &ApiState, headers: &HeaderMap, client_key: &str) -> String {
    let Some(proxy_client) = headers
        .get(PROXY_CLIENT_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                })
        })
    else {
        return client_key.to_string();
    };
    let Some(peer) = client_key.parse::<std::net::IpAddr>().ok() else {
        return client_key.to_string();
    };
    if !state.local_peers.is_local(peer) {
        return client_key.to_string();
    }
    format!("{client_key}|proxy:{proxy_client}")
}

/// 鉴权通过后的角色：admin（管理员）/ maintenance（维护员）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AdminRole {
    Admin,
    Maintenance,
}

/// 维护员**永远**不能访问的路径前缀（凭据 / 身份 / 签名密钥 / 接入策略）。
const MAINTENANCE_ADMIN_ONLY_PREFIXES: &[&str] = &[
    "/api/v1/admin/maintenance-grants",
    "/api/v1/admin/gateway/link-request",
    "/api/v1/admin/harvest/enroll-ticket",
    "/api/v1/admin/harvest/workers/",
    "/api/v1/admin/harvest/standing",
    "/api/v1/admin/approver-keys",
    "/api/v1/admin/approver/install-package",
    "/api/v1/admin/key-services/grants",
];

/// 维护员只读、写入需要管理员的配置路径（GET/HEAD/OPTIONS 允许，其余方法拒绝）。
const MAINTENANCE_ADMIN_ONLY_WRITE_PREFIXES: &[&str] = &[
    "/api/v1/admin/agent/install-policy",
    "/api/v1/admin/agent/advertise-url",
    "/api/v1/admin/agent/uplink",
    "/api/v1/admin/agent/install-package",
    "/api/v1/admin/agent/install-packages",
    "/api/v1/admin/collection/settings",
    "/api/v1/admin/exposure/settings",
    "/api/v1/admin/light/settings",
    "/api/v1/admin/collection/sensitivity-overrides",
];

/// 维护员只读、写入需要管理员的**路径后缀**：按机器路径（`/agents/{id}/...`）也一并覆盖。
const MAINTENANCE_ADMIN_ONLY_WRITE_SUFFIXES: &[&str] = &["/discovery/snapshot"];

/// 维护员不能访问的路径后缀（凭据吊销 / 隔离配置等）。
const MAINTENANCE_ADMIN_ONLY_SUFFIXES: &[&str] = &["/credentials:revoke", "/revocation"];

/// 维护员**可以**操作的授权端点（含撤销）：控制台授权页的日常运维能力 ——
/// 调查面按机器授权（`PUT/DELETE …/investigations/grant`）与处置授权单
/// （`GET/PUT/DELETE …/response-grant`）。它们只调整单台机器的授权，不碰
/// 凭据 / 身份 / 安全配置，所以代理维护（维护员）模式开放。
const MAINTENANCE_GRANT_SUFFIXES: &[&str] = &["/investigations/grant", "/response-grant"];

/// 维护员**可以**访问的非 `/api/v1/admin/**` 端点：控制台「安装 Agent」页签发 / 授权安装码
/// （一次性码、批量码、作废当前批量码）。签发只产短时引导凭据，不改配置、不碰管理员专属项。
const MAINTENANCE_INSTALL_CODE_PATHS: &[&str] = &[
    "/api/v1/agent/install-code",
    "/api/v1/agent/install-code/batch",
    "/api/v1/agent/install-code/batch/revoke",
];

/// 管理面“发起人”标识，写进审计字段（`agent_commands.requested_by`）。
///
/// 为什么不是原 token：它要进库、进页面、进日志 —— 凭据落一次就多一个泄露面。
/// 用 `sha256(token)` 的前 12 个 hex 作**指纹**：能区分不同 token（含轮换前后），
/// 却不能反推。将来管理面有了用户体系，这里换成 `user:<id>` 即可，字段类型不变。
pub(super) fn admin_actor(config: &crate::infra::AdminConfig) -> String {
    if let Some(actor) = request_actor() {
        return actor;
    }
    admin_token_actor(config)
}

fn admin_token_actor(config: &crate::infra::AdminConfig) -> String {
    let fingerprint: String = config.admin_api_token_hash.chars().take(12).collect();
    if fingerprint.is_empty() {
        "admin:unknown".to_string()
    } else {
        format!("admin:{fingerprint}")
    }
}

fn request_actor() -> Option<String> {
    REQUEST_ACTOR
        .try_with(|cell| cell.borrow().clone())
        .ok()
        .flatten()
}

fn set_request_actor(actor: String) {
    let _ = REQUEST_ACTOR.try_with(|cell| {
        *cell.borrow_mut() = Some(actor);
    });
}

fn maintenance_actor(credential: &wist_auth::credential::VerifiedCredential) -> String {
    let subject: String = credential.subject.trim().chars().take(64).collect();
    if subject.is_empty() {
        format!("maintenance:{}", credential.credential_id)
    } else {
        format!("maintenance:{}:{subject}", credential.credential_id)
    }
}

/// 从 Bearer 解析角色（不记录限流失败；调用方决定如何计失败）。
pub(super) fn bearer_role(state: &ApiState, headers: &HeaderMap) -> Option<AdminRole> {
    let token = wist_auth::bearer_token(headers)?;
    if wist_auth::token_matches(token, &state.config.admin_api_token_hash) {
        return Some(AdminRole::Admin);
    }
    match state.maintenance.verify(token) {
        Ok(verified) if verified.roles.iter().any(|role| role == ROLE_MAINTENANCE) => {
            Some(AdminRole::Maintenance)
        }
        _ => None,
    }
}

/// 管理面鉴权：管理员与维护员都通过（维护员的更细范围由
/// [`maintenance_role_gate`] 中间件与 [`require_primary_admin_bearer`] 把关）。
#[allow(clippy::result_large_err)]
pub(super) fn require_admin_bearer(
    state: &ApiState,
    headers: &HeaderMap,
    client_key: &str,
) -> Result<(), Response> {
    authorize_admin(state, headers, client_key, true).map(|_| ())
}

/// 仅管理员（`admin` 角色）：维护授权码管理、凭据/身份/安全配置等只能由管理员操作。
/// 维护员访问时返回 403 `admin_role_required`（而不是 401，避免前端把维护码当成坏凭据清掉）。
#[allow(clippy::result_large_err)]
pub(super) fn require_primary_admin_bearer(
    state: &ApiState,
    headers: &HeaderMap,
    client_key: &str,
) -> Result<(), Response> {
    authorize_admin(state, headers, client_key, false).map(|_| ())
}

#[allow(clippy::result_large_err)]
fn authorize_admin(
    state: &ApiState,
    headers: &HeaderMap,
    client_key: &str,
    allow_maintenance: bool,
) -> Result<AdminRole, Response> {
    let Some(token) = wist_auth::bearer_token(headers) else {
        // A missing token is an unauthenticated request, not a brute-force
        // attempt against a specific credential. Counting it toward the per-IP
        // rate limit lets an unauthenticated client (e.g. the web UI polling
        // the overview every few seconds before a token is entered) lock the IP
        // out for the block window even after the correct token is supplied.
        log::warn!(
            "event=AdminAuthMissingBearer scope={} client={client_key}",
            ADMIN_AUTH_SCOPE
        );
        return Err(ApiError::unauthorized(
            codes::MISSING_ADMIN_BEARER_TOKEN,
            "missing admin bearer token",
        )
        .into_response());
    };
    // 管理员 token 与维护码分桶：经代理的请求来源都是 gwlinkd 本机 IP，
    // 维护码输错 5 次只能封维护码桶，不能连带封掉管理员 token。
    let is_admin_token = wist_auth::token_matches(token, &state.config.admin_api_token_hash);
    let scope = if is_admin_token {
        ADMIN_AUTH_SCOPE
    } else {
        ADMIN_MAINTENANCE_SCOPE
    };

    // 先验维护码再查限流：**真实签发过、但已过期/已撤销**的维护码不是暴力尝试，
    // 必须直接返回具体原因（也不能被之前的 429 封禁盖住），页面据此提示
    // 管理员到中心「资源管理」更新该网关的维护码。
    let mut maintenance_credential = None;
    let role = if is_admin_token {
        Some(AdminRole::Admin)
    } else {
        match state.maintenance.verify(token) {
            Ok(verified) if verified.roles.iter().any(|role| role == ROLE_MAINTENANCE) => {
                maintenance_credential = Some(verified);
                Some(AdminRole::Maintenance)
            }
            Ok(_) => None,
            Err(CredentialError::Expired) => {
                return Err(ApiError::unauthorized(
                    codes::ADMIN_CREDENTIAL_EXPIRED,
                    "maintenance grant expired",
                )
                .with_no_store()
                .into_response());
            }
            Err(CredentialError::Revoked) => {
                return Err(ApiError::unauthorized(
                    codes::ADMIN_CREDENTIAL_REVOKED,
                    "maintenance grant revoked",
                )
                .with_no_store()
                .into_response());
            }
            Err(_) => None,
        }
    };

    let effective_client_key = rate_limit_client_key(state, headers, client_key);
    if let Some(response) = rate_limit::check_rate_limit(state, &effective_client_key, scope) {
        return Err(response);
    }
    let Some(role) = role else {
        // Invalid token: count it toward the brute-force window
        // (`record_auth_failure` logs `event=AuthFailure` / `event=AuthBlocked`).
        rate_limit::record_auth_failure(state, &effective_client_key, scope);
        return Err(ApiError::unauthorized(
            codes::INVALID_ADMIN_BEARER_TOKEN,
            "invalid admin bearer token",
        )
        .into_response());
    };
    if role == AdminRole::Maintenance && !allow_maintenance {
        return Err(ApiError::forbidden(
            codes::ADMIN_ROLE_REQUIRED,
            "admin role required for this operation",
        )
        .with_no_store()
        .into_response());
    }
    rate_limit::clear_auth_failures(state, &effective_client_key, scope);
    let actor = match (&role, maintenance_credential.as_ref()) {
        (AdminRole::Maintenance, Some(credential)) => {
            if state.maintenance.mark_used(&credential.credential_id) {
                log::info!(
                    "event=MaintenanceGrantFirstUsed grant_id={} subject={:?}",
                    credential.credential_id,
                    credential.subject
                );
            }
            maintenance_actor(credential)
        }
        _ => admin_token_actor(&state.config),
    };
    set_request_actor(actor);
    Ok(role)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_path_segment(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let high = hex_value(bytes[index + 1])?;
            let low = hex_value(bytes[index + 2])?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// 把原始（仍 percent-encoded 的）URI path 逐段解码成规整路径。
///
/// 拒绝非法编码、控制字符、`//`、反斜杠，以及解码后为 `.` / `..` / 含分隔符的段
/// （防 `%2e%2e` / `%2f` 构造逃逸，和 center / gwlinkd 的代理白名单同一套口径）。
fn decoded_request_path(raw_path: &str) -> Option<String> {
    if !raw_path.starts_with('/')
        || raw_path.contains('\\')
        || raw_path.contains('?')
        || raw_path.contains('#')
        || raw_path.contains("//")
        || raw_path.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return None;
    }
    let mut decoded = String::new();
    for (index, segment) in raw_path.split('/').enumerate() {
        if segment.is_empty() {
            if index == 0 {
                continue;
            }
            return None;
        }
        let segment = decode_path_segment(segment)?;
        if segment == "."
            || segment == ".."
            || segment.contains('/')
            || segment.contains('\\')
            || segment.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return None;
        }
        decoded.push('/');
        decoded.push_str(&segment);
    }
    Some(decoded)
}

/// 维护员的路径/方法范围。管理员不受此限制。
///
/// 维护员只允许控制台会用的管理面路径：`/api/v1/admin/**`（减去管理员专属项）与只读的
/// `/api/v1/version`；`/api/v1/gateway/**` 等环回面、安装码签发等默认拒绝。
pub(super) fn maintenance_request_allowed(method: &str, raw_path: &str) -> bool {
    let read_only_method = matches!(method, "GET" | "HEAD" | "OPTIONS");
    if !read_only_method && !matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
        return false;
    }
    // 路径必须是规整的（解码后不允许 `..` / 反斜杠 / 空段 / 段内分隔符）。
    let Some(path) = decoded_request_path(raw_path) else {
        return false;
    };
    let path = path.as_str();
    if path != "/api/v1/version"
        && !path.starts_with("/api/v1/admin/")
        && !MAINTENANCE_INSTALL_CODE_PATHS.contains(&path)
    {
        return false;
    }
    // DELETE 默认管理员专属（删除 Agent / 日志源 / 计划等破坏性动作）；
    // 授权端点上的 DELETE 是撤销授权（调查授权删行 / 处置授权单软删），维护面开放。
    let is_grant_path = MAINTENANCE_GRANT_SUFFIXES
        .iter()
        .any(|suffix| path.ends_with(suffix));
    if method == "DELETE" && !is_grant_path {
        return false;
    }
    if path == "/api/v1/version" {
        return true;
    }
    if MAINTENANCE_INSTALL_CODE_PATHS.contains(&path) {
        return true;
    }
    if MAINTENANCE_ADMIN_ONLY_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return false;
    }
    if MAINTENANCE_ADMIN_ONLY_SUFFIXES
        .iter()
        .any(|suffix| path.ends_with(suffix))
    {
        return false;
    }
    if !read_only_method
        && (MAINTENANCE_ADMIN_ONLY_WRITE_PREFIXES
            .iter()
            .any(|prefix| path.starts_with(prefix))
            || MAINTENANCE_ADMIN_ONLY_WRITE_SUFFIXES
                .iter()
                .any(|suffix| path.ends_with(suffix)))
    {
        return false;
    }
    true
}

/// 请求级角色闸门：维护员访问管理员专属路径时返回 403 `admin_role_required`。
pub(super) async fn maintenance_role_gate(
    State(state): State<ApiState>,
    request: Request,
    next: Next,
) -> Response {
    if bearer_role(&state, request.headers()) == Some(AdminRole::Maintenance)
        && !maintenance_request_allowed(request.method().as_str(), request.uri().path())
    {
        return ApiError::forbidden(
            codes::ADMIN_ROLE_REQUIRED,
            "admin role required for this operation",
        )
        .with_no_store()
        .into_response();
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_actor_carries_id_and_subject() {
        let credential = wist_auth::credential::VerifiedCredential {
            credential_id: "mg_abc".to_string(),
            subject: "center-ops".to_string(),
            roles: vec![ROLE_MAINTENANCE.to_string()],
            resources: Default::default(),
            audience: "wist-gateway".to_string(),
            expires_at: 0,
        };
        assert_eq!(
            maintenance_actor(&credential),
            "maintenance:mg_abc:center-ops"
        );
    }

    #[tokio::test]
    async fn request_actor_is_scoped_to_task() {
        assert_eq!(request_actor(), None);
        REQUEST_ACTOR
            .scope(std::cell::RefCell::new(None), async {
                set_request_actor("maintenance:mg_x:ops".to_string());
                assert_eq!(request_actor().as_deref(), Some("maintenance:mg_x:ops"));
            })
            .await;
        assert_eq!(request_actor(), None);
    }

    #[test]
    fn maintenance_scope_allows_console_reads_and_ops() {
        assert!(maintenance_request_allowed("GET", "/api/v1/admin/agents"));
        assert!(maintenance_request_allowed(
            "POST",
            "/api/v1/admin/agents/agent-1/refresh"
        ));
        assert!(maintenance_request_allowed(
            "GET",
            "/api/v1/admin/agent/install-policy"
        ));
        assert!(maintenance_request_allowed(
            "POST",
            "/api/v1/admin/agents/agent-1/work/w-1/revoke"
        ));
        assert!(maintenance_request_allowed("GET", "/api/v1/version"));
        // 授权页的日常动作：调查授权与处置授权单（含撤销）对维护员开放。
        assert!(maintenance_request_allowed(
            "PUT",
            "/api/v1/admin/agents/agent-1/investigations/grant"
        ));
        assert!(maintenance_request_allowed(
            "DELETE",
            "/api/v1/admin/agents/agent-1/investigations/grant"
        ));
        assert!(maintenance_request_allowed(
            "GET",
            "/api/v1/admin/agents/agent-1/response-grant"
        ));
        assert!(maintenance_request_allowed(
            "PUT",
            "/api/v1/admin/agents/agent-1/response-grant"
        ));
        assert!(maintenance_request_allowed(
            "DELETE",
            "/api/v1/admin/agents/agent-1/response-grant"
        ));
        // 发现快照设置：代理维护能看到全局与单机两层面（页面只读展示）
        assert!(maintenance_request_allowed(
            "GET",
            "/api/v1/admin/discovery/snapshot"
        ));
        assert!(maintenance_request_allowed(
            "GET",
            "/api/v1/admin/agents/agent-1/discovery/snapshot"
        ));
        // 安装 Agent 页：安装码签发 / 批量码 / 作废批量码对维护员开放。
        assert!(maintenance_request_allowed(
            "GET",
            "/api/v1/agent/install-code"
        ));
        assert!(maintenance_request_allowed(
            "POST",
            "/api/v1/agent/install-code/batch"
        ));
        assert!(maintenance_request_allowed(
            "POST",
            "/api/v1/agent/install-code/batch/revoke"
        ));
    }

    #[test]
    fn maintenance_scope_blocks_admin_only_and_loopback_paths() {
        // 凭据 / 身份 / 安全配置
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/admin/maintenance-grants"
        ));
        assert!(!maintenance_request_allowed(
            "POST",
            "/api/v1/admin/gateway/link-request"
        ));
        assert!(!maintenance_request_allowed(
            "POST",
            "/api/v1/admin/agents/agent-1/credentials:revoke"
        ));
        assert!(!maintenance_request_allowed(
            "POST",
            "/api/v1/admin/agents/agent-1/revocation"
        ));
        assert!(!maintenance_request_allowed(
            "POST",
            "/api/v1/admin/agent/install-policy"
        ));
        assert!(!maintenance_request_allowed(
            "POST",
            "/api/v1/admin/approver-keys"
        ));
        assert!(!maintenance_request_allowed(
            "DELETE",
            "/api/v1/admin/agents/agent-1"
        ));
        // 发现快照设置只读：全局与单机覆盖的写入都仍属管理员专属。
        assert!(!maintenance_request_allowed(
            "POST",
            "/api/v1/admin/discovery/snapshot"
        ));
        assert!(!maintenance_request_allowed(
            "POST",
            "/api/v1/admin/agents/agent-1/discovery/snapshot"
        ));
        assert!(!maintenance_request_allowed(
            "DELETE",
            "/api/v1/admin/discovery/snapshot"
        ));
        // 授权端点之外的 DELETE 仍默认管理员专属。
        assert!(!maintenance_request_allowed(
            "DELETE",
            "/api/v1/admin/agents/agent-1/investigations"
        ));
        assert!(!maintenance_request_allowed(
            "DELETE",
            "/api/v1/admin/agents/agent-1/response-grant-x"
        ));
        // 非白名单的 agent 面（不经过 `/api/v1/admin/**`）仍默认拒绝。
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/agent/initial-config"
        ));
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/agent/install-code/other"
        ));
        // 环回面（`/api/v1/gateway/**`）一律拒绝
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/gateway/link-request"
        ));
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/gateway/self-state"
        ));
        // 路径逃逸
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/admin/../gateway/link-request"
        ));
    }

    #[test]
    fn maintenance_scope_rejects_percent_encoded_traversal_and_admin_only_paths() {
        // `%2e%2e` / `%2f` 等在路由/提取层解码后可能变成逃逸路径，必须一律拒绝。
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/admin/%2e%2e/gateway/link-request"
        ));
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/admin/%2E%2E/gateway/link-request"
        ));
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/admin/%2e/agents"
        ));
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/admin/agents%2F..%2Fgateway/link-request"
        ));
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/admin/agents/a%5cb"
        ));
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/admin/%00agents"
        ));
        assert!(!maintenance_request_allowed("GET", "/api/v1/admin/%ZZ"));
        // 编码后的管理员专属路径也要拦住（解码后做前缀匹配）。
        assert!(!maintenance_request_allowed(
            "GET",
            "/api/v1/admin/maintenance%2Dgrants"
        ));
        assert!(!maintenance_request_allowed(
            "POST",
            "/api/v1/admin/agents/agent-1/credentials%3Arevoke"
        ));
        // 正常编码的段内字符仍允许（如 agent 名里带空格）。
        assert!(maintenance_request_allowed(
            "GET",
            "/api/v1/admin/agents/a%20b/investigations"
        ));
    }
}
