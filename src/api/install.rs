use super::codes;
use std::sync::Arc;

use axum::{
    Json,
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::infra::{
    AdminConfig, BootstrapTokenCheck, DEFAULT_AGENT_UPLINK_PORT, DEFAULT_AGENT_UPLINK_SETTING_ID,
    MAX_BATCH_BOOTSTRAP_MAX_USES, MAX_BATCH_BOOTSTRAP_TOKEN_TTL_SECONDS, Store, StoreResult,
    StoredAgentUplinkAddress, StoredEnrollmentToken, StoredEnrollmentTokenStatus,
    VerifiedAgentIdentity, bytes_sha256_hex, new_secret_token, sha256_hex,
};
use wist_control::types::{AgentBootstrapBundle, AgentInstallCode, AgentPlatformPackage, DateTime};

use super::ApiState;
use super::error::ApiError;
use super::install_package::{
    AgentPackageSource, PLATFORM_LINUX_ARM, PLATFORM_LINUX_X86, PLATFORM_MACOS_ARM,
    PLATFORM_WINDOWS_X86, effective_package_path, resolve_agent_package,
    resolve_agent_platform_packages,
};
use super::{admin_auth::require_admin_bearer, rate_limit};

const INSTALL_SCRIPT_TEMPLATE: &str = include_str!("install.sh");
/// Windows 安装脚本（PowerShell）：与 Linux/macOS 的 shell 脚本流程同形，见模板头部注释。
const WINDOWS_INSTALL_SCRIPT_TEMPLATE: &str = include_str!("install.ps1");
pub(crate) const ENROLLMENT_TOKEN_RESERVATION_TTL_SECONDS: i64 = 60;
const BOOTSTRAP_AUTH_SCOPE: &str = "bootstrap";
const NO_STORE: &str = "no-store";

pub async fn get_agent_install_code(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match issue_agent_install_code(&state.config, &state.store).await {
        Ok(install_code) => {
            let windows_install_code = windows_install_code_for(&state.config, &install_code);
            log::info!(
                "audit install_code_issued tenant={} environment={} bundle={}",
                state.config.tenant_id,
                state.config.environment_id,
                install_code.bootstrap_bundle.bundle_id,
            );
            (
                [(header::CACHE_CONTROL, NO_STORE)],
                // 追加字段（不改 jumo 模型）：Windows 命令由 `bootstrap_bundle.platforms` 反推。
                Json(InstallCodeResponse {
                    install_code: &install_code,
                    windows_install_code,
                }),
            )
                .into_response()
        }
        Err(err) => ApiError::internal(
            codes::INSTALL_CODE_ISSUE_FAILED,
            "failed to issue install code",
            err,
        )
        .into_response(),
    }
}

/// `AgentInstallCode` 的线上形状 + 追加的 `windows_install_code`。
///
/// `AgentInstallCode` 是 jumo 生成的模型（`wist-control`），没有 Windows 命令字段；
/// 照批量码 `max_uses` 的先例，用纯追加字段承载，旧客户端忽略未知字段即可。
#[derive(serde::Serialize)]
struct InstallCodeResponse<'a> {
    #[serde(flatten)]
    install_code: &'a AgentInstallCode,
    windows_install_code: String,
}

/// 批量安装码：短时（默认 5 分钟）、窗口内可多机复用。
///
/// 与一次性安装码共用同一套安装命令与注册流程，差异只在 token 的**有效期与次数语义**：
/// 一次性码装完一台即失效，批量码在有效期到点前可由多台新主机使用（见
/// `docs/design/agent-identity-mtls.md` §5.1）。
/// 批量安装码的响应：`AgentInstallCode` 的全部字段 + `max_uses`。
///
/// 为什么不改 `AgentInstallCode`：它是 jumo 生成的模型类型（`wist-control`），
/// 为一个展示用的元数据改模型意味着跨 crate 发版；而这是个**纯追加**字段，
/// 旧客户端会忽略未知字段。页面靠它告诉运维「这张最多 N 台」。
#[derive(serde::Serialize)]
struct BatchInstallCodeResponse<'a> {
    #[serde(flatten)]
    install_code: &'a AgentInstallCode,
    max_uses: u32,
    windows_install_code: String,
}

pub async fn get_agent_batch_install_code(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match issue_batch_install_code(&state.config, &state.store).await {
        Ok((install_code, policy)) => {
            let windows_install_code = windows_install_code_for(&state.config, &install_code);
            log::info!(
                "audit batch_install_code_issued tenant={} environment={} bundle={} ttl_seconds={} max_uses={} policy_source={}",
                state.config.tenant_id,
                state.config.environment_id,
                install_code.bootstrap_bundle.bundle_id,
                policy.ttl_seconds,
                policy.max_uses,
                if policy.from_setting {
                    "setting"
                } else {
                    "deployment-config"
                },
            );
            (
                [(header::CACHE_CONTROL, NO_STORE)],
                Json(BatchInstallCodeResponse {
                    install_code: &install_code,
                    max_uses: policy.max_uses,
                    windows_install_code,
                }),
            )
                .into_response()
        }
        Err(err) => ApiError::internal(
            codes::INSTALL_CODE_ISSUE_FAILED,
            "failed to issue batch install code",
            err,
        )
        .into_response(),
    }
}

/// 作废当前仍可用的批量码：泄露时不必干等窗口到期（也用于运维主动收回）。
///
/// 只动同租户/环境下的 `batch-` 码；一次性安装码不受影响。旧码一旦吊销，
/// 在途的注册会失败（预留过但未落库的那台需用新码重试）。
#[derive(Debug, serde::Serialize)]
pub struct RevokeBatchInstallCodeResponse {
    /// 本次实际被吊销的张数（0 = 本来就没有可用批量码）。
    pub revoked: u64,
}

pub async fn revoke_batch_install_code(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let now = chrono::Utc::now().to_rfc3339();
    match state
        .store
        .revoke_active_batch_enrollment_tokens(
            &state.config.tenant_id,
            &state.config.environment_id,
            &now,
        )
        .await
    {
        Ok(revoked) => {
            log::info!("audit batch_install_code_revoked count={revoked}");
            (
                [(header::CACHE_CONTROL, NO_STORE)],
                Json(RevokeBatchInstallCodeResponse { revoked }),
            )
                .into_response()
        }
        Err(err) => ApiError::internal(
            codes::BATCH_INSTALL_CODE_REVOKE_FAILED,
            "failed to revoke batch install code",
            err,
        )
        .into_response(),
    }
}

pub async fn get_agent_install_script(
    State(state): State<ApiState>,
    Path(platform): Path<String>,
) -> Response {
    let Ok(platform) = supported_agent_platform(&platform) else {
        return unknown_platform_response();
    };
    // Windows 的脚本是 PowerShell（`install.ps1`）：`.sh` 路径不承接它。
    if platform == PLATFORM_WINDOWS_X86 {
        return unknown_platform_response();
    }
    let base = effective_advertise_base(&state.config, &state.store).await;
    match crate::error::logged_op(
        module_path!(),
        "resolve agent package",
        &[("platform", platform.to_string())],
        resolve_agent_package(&state.config, &state.store, &base, platform).await,
    ) {
        // 失败已由 logged_op 记（含链路）；这里只投影，不重复记。
        Err(_) => ApiError::handled(
            StatusCode::SERVICE_UNAVAILABLE,
            codes::INSTALL_PACKAGE_UNAVAILABLE,
            format!("agent package for platform {platform} is not available"),
        )
        .with_no_store()
        .into_response(),
        Ok(package) => (
            [
                (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
                (header::CACHE_CONTROL, NO_STORE),
            ],
            install_script(&state.config, platform, &package, &base),
        )
            .into_response(),
    }
}

/// `GET /api/v1/agent/install/{platform}/install.ps1`：Windows 安装脚本。
///
/// 只有 `x86_64-pc-windows-msvc` 走这里；其它平台（以及 Windows 走 `.sh`）一律 404。
pub async fn get_agent_windows_install_script(
    State(state): State<ApiState>,
    Path(platform): Path<String>,
) -> Response {
    let Ok(platform) = supported_agent_platform(&platform) else {
        return unknown_platform_response();
    };
    if platform != PLATFORM_WINDOWS_X86 {
        return unknown_platform_response();
    }
    let base = effective_advertise_base(&state.config, &state.store).await;
    match crate::error::logged_op(
        module_path!(),
        "resolve agent package",
        &[("platform", platform.to_string())],
        resolve_agent_package(&state.config, &state.store, &base, platform).await,
    ) {
        Err(_) => ApiError::handled(
            StatusCode::SERVICE_UNAVAILABLE,
            codes::INSTALL_PACKAGE_UNAVAILABLE,
            format!("agent package for platform {platform} is not available"),
        )
        .with_no_store()
        .into_response(),
        Ok(package) => (
            [
                // PowerShell 脚本按 UTF-8 下发；模板自带 BOM，Windows PowerShell 5.1 才会按 UTF-8 读中文。
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, NO_STORE),
            ],
            install_script(&state.config, platform, &package, &base),
        )
            .into_response(),
    }
}

/// 安装脚本路径里的**平台**（target-triple）：agentd 发布的四个平台。
/// 其余一律 404（安装面是固定的：macOS-ARM + Linux x86_64/ARM64 + Windows x86_64）；
/// 具体某个平台是否有包，另由 `resolve_agent_package` 判定（无则 503）。
pub(crate) fn supported_agent_platform(platform: &str) -> Result<&'static str, ()> {
    match platform.trim() {
        p if p == PLATFORM_LINUX_X86 => Ok(PLATFORM_LINUX_X86),
        p if p == PLATFORM_LINUX_ARM => Ok(PLATFORM_LINUX_ARM),
        p if p == PLATFORM_MACOS_ARM => Ok(PLATFORM_MACOS_ARM),
        p if p == PLATFORM_WINDOWS_X86 => Ok(PLATFORM_WINDOWS_X86),
        _ => Err(()),
    }
}

/// approver（`wist-approve`）安装包的平台白名单：只有 Linux/macOS 三平台。
///
/// 与 agentd 安装包共用 target-triple 常量，但 approver 没有 Windows 制品，不能跟着
/// `supported_agent_platform` 一起放行 Windows。
pub(crate) fn supported_approver_platform(platform: &str) -> Result<&'static str, ()> {
    match supported_agent_platform(platform)? {
        p if p == PLATFORM_WINDOWS_X86 => Err(()),
        p => Ok(p),
    }
}

fn unknown_platform_response() -> Response {
    ApiError::not_found(codes::UNKNOWN_PLATFORM, "unknown agent platform")
        .with_no_store()
        .into_response()
}

pub async fn get_agent_initial_config_with_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Some(response) = rate_limit::check_rate_limit(&state, &client_key, BOOTSTRAP_AUTH_SCOPE)
    {
        return response;
    }
    let Some(token) = bootstrap_bearer_token(&headers) else {
        rate_limit::record_auth_failure(&state, &client_key, BOOTSTRAP_AUTH_SCOPE);
        return unauthorized_no_store(
            codes::BOOTSTRAP_TOKEN_REQUIRED,
            "agent initial config requires a bootstrap bearer token",
        );
    };

    match validate_bootstrap_token_for_config(&state.config, &state.store, token).await {
        Ok(()) => {
            rate_limit::clear_auth_failures(&state, &client_key, BOOTSTRAP_AUTH_SCOPE);
            // 控制面 endpoint 取「网关对外地址」（未设置回落配置值）：agent 拿到的
            // 必须是它对目标主机可见的地址，否则装完连不上。
            let base = effective_advertise_base(&state.config, &state.store).await;
            // 上送目标：管理面设置 → 部署配置派生（与上面同一个域名 + 数据面端口）。
            // 读设置失败不阻断安装：按「没设过」处理，用派生值兜底并留下告警。
            let uplink = match effective_agent_uplink(&state.config, &state.store).await {
                Ok(value) => value,
                Err(err) => {
                    log::warn!("warning: failed to read agent uplink address: {err}");
                    derived_agent_uplink(&state.config, &state.store).await
                }
            };
            (
                [
                    (header::CONTENT_TYPE, "application/toml; charset=utf-8"),
                    (header::CACHE_CONTROL, NO_STORE),
                ],
                agent_initial_config_toml(&state.config, token, uplink.as_ref(), &base),
            )
                .into_response()
        }
        Err(reason) => {
            rate_limit::record_auth_failure(&state, &client_key, BOOTSTRAP_AUTH_SCOPE);
            // 对外只回一句不可区分的口径：不暴露「token 存在但过期/已消费」这类可枚举细节
            // （与安装包分发端点、enroll 路径的对外口径一致）。具体原因只进服务端审计日志，
            // 保留运维可诊断性。
            log::warn!("audit bootstrap_token_rejected endpoint=initial-config reason={reason}");
            unauthorized_no_store(
                codes::BOOTSTRAP_TOKEN_INVALID,
                "invalid bootstrap bearer token",
            )
        }
    }
}

/// 安装包当前分发端点上的目标平台（`?platform=<target-triple>`）。
#[derive(serde::Deserialize)]
pub struct AgentPackageQuery {
    #[serde(default)]
    pub platform: Option<String>,
}

pub async fn download_agent_package(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
    Query(params): Query<AgentPackageQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = authorize_package_download(
        &state,
        client_identity.as_ref().map(|identity| &identity.0),
        &headers,
        &client_key,
    )
    .await
    {
        return response;
    }
    let Some(platform) = params
        .platform
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return ApiError::bad_request(codes::MISSING_PLATFORM, "missing platform query parameter")
            .with_no_store()
            .into_response();
    };
    let Some(package_path) = effective_package_path(&state.config, &state.store, platform).await
    else {
        return ApiError::unavailable(
            codes::AGENT_PACKAGE_NOT_CONFIGURED,
            "agent package for this platform is not configured on this gateway",
        )
        .with_no_store()
        .into_response();
    };
    match std::fs::read(&package_path) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, NO_STORE),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"wist-agentd\"",
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_PACKAGE_READ_FAILED,
            "failed to read agent package",
            err,
        )
        .with_no_store()
        .into_response(),
    }
}

/// 按内容寻址 id 取某个录入过的安装包（升级路径）。
///
/// 与 `/current` 不同：这里取的是历史里**这个包自己**的那份副本，而不是单例缓存。
/// 鉴权与 `/current` 一致（bootstrap token 或 agent 凭据二者其一）。
pub async fn download_agent_package_by_id(
    State(state): State<ApiState>,
    Path(package_id): Path<String>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    headers: HeaderMap,
    rate_limit::OptionalConnectInfo(client): rate_limit::OptionalConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = authorize_package_download(
        &state,
        client_identity.as_ref().map(|identity| &identity.0),
        &headers,
        &client_key,
    )
    .await
    {
        return response;
    }
    let entry = match state
        .store
        .get_agent_install_package_by_id(&package_id)
        .await
    {
        Ok(Some(entry)) => entry,
        Ok(None) => {
            return ApiError::not_found(codes::AGENT_PACKAGE_NOT_FOUND, "unknown agent package")
                .with_no_store()
                .into_response();
        }
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_PACKAGE_HISTORY_LOAD_FAILED,
                "failed to load agent package history",
                err,
            )
            .with_no_store()
            .into_response();
        }
    };
    match std::fs::read(&entry.cached_path) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, NO_STORE),
            ],
            bytes,
        )
            .into_response(),
        // 行在但副本丢了（磁盘被清/被移）：按不存在处理，别把 500 当作“网关挂了”。
        Err(_) => ApiError::not_found(
            codes::AGENT_PACKAGE_COPY_MISSING,
            "agent package copy is missing",
        )
        .with_no_store()
        .into_response(),
    }
}

/// 安装包分发端点的鉴权：接受 **bootstrap（注册）token 或 agent 客户端证书** 二者其一。
///
/// 为什么要两个入口：新装场景手上是注册 token（agent 还没证书）；而升级场景的机器没有
/// enrollment token，靠 mTLS 出示自己的客户端证书（升级器 `/current` 或按 id 取包）。
/// 两者都是「可信的舰队成员」，且包本身不是秘密（install.sh 会内嵌下载地址与摘要）。
///
/// **bearer 凭据路径已随双轨一起删除**（§7 收口）：机器一方的身份只有客户端证书这一条。
///
/// 限流沿用现有 `BOOTSTRAP_AUTH_SCOPE`：这是同一个端点上的**一次**鉴权决策，
/// 桶按客户端 IP 分；沿用旧 scope 能保持 `/current` 现有行为不变（不新立 scope）。
#[allow(clippy::result_large_err)]
async fn authorize_package_download(
    state: &ApiState,
    client_identity: Option<&VerifiedAgentIdentity>,
    headers: &HeaderMap,
    client_key: &str,
) -> Result<(), Response> {
    if let Some(response) = rate_limit::check_rate_limit(state, client_key, BOOTSTRAP_AUTH_SCOPE) {
        return Err(response);
    }
    // 先按 mTLS 客户端证书（升级路径），再按引导 token（新装路径）。
    if client_identity.is_some() {
        return match super::agent_ops::authorize_agent_certificate(state, client_identity).await {
            Ok(()) => {
                rate_limit::clear_auth_failures(state, client_key, BOOTSTRAP_AUTH_SCOPE);
                Ok(())
            }
            Err(reason) => {
                rate_limit::record_auth_failure(state, client_key, BOOTSTRAP_AUTH_SCOPE);
                log::warn!(
                    "audit package_download_rejected reason=invalid_certificate detail={reason}"
                );
                Err(unauthorized_no_store(
                    codes::AGENT_CERTIFICATE_INVALID,
                    "invalid agent client certificate",
                ))
            }
        };
    }
    let Some(token) = bootstrap_bearer_token(headers) else {
        rate_limit::record_auth_failure(state, client_key, BOOTSTRAP_AUTH_SCOPE);
        // 对外仍是一句不可区分的口径；具体原因只进服务端审计日志（**不记 token 本身**）。
        log::warn!("audit package_download_rejected reason=missing_credential");
        return Err(unauthorized_no_store(
            codes::CREDENTIAL_REQUIRED,
            "agent package download requires a bootstrap token or a client certificate",
        ));
    };
    match validate_bootstrap_token_for_config(&state.config, &state.store, token).await {
        Ok(()) => {
            rate_limit::clear_auth_failures(state, client_key, BOOTSTRAP_AUTH_SCOPE);
            Ok(())
        }
        Err(reason) => {
            rate_limit::record_auth_failure(state, client_key, BOOTSTRAP_AUTH_SCOPE);
            log::warn!(
                "audit package_download_rejected reason=invalid_bootstrap_token detail={reason}"
            );
            Err(unauthorized_no_store(
                codes::BOOTSTRAP_TOKEN_INVALID,
                "invalid bootstrap token",
            ))
        }
    }
}

fn unauthorized_no_store(code: &str, message: impl Into<String>) -> Response {
    ApiError::unauthorized(code, message)
        .with_no_store()
        .into_response()
}

pub async fn issue_agent_install_code(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
) -> Result<AgentInstallCode, String> {
    issue_install_code(
        config,
        store,
        config.bootstrap_token_ttl_seconds,
        1,
        "install",
        "admin-api",
        false,
    )
    .await
}

/// 批量安装码：同样是一张注册 token，只是**窗口内可多机且台数有上限**
/// （`[agent] batch_bootstrap_ttl_seconds` / `batch_bootstrap_max_uses`，可在管理面改）。
///
/// 返回「安装码 + 本次生效的策略」：调用方（管理面响应 / 审计日志）需要把实际生效的
/// 窗口与台数报给运维，不能各自再猜一次。
pub async fn issue_batch_install_code(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
) -> Result<(AgentInstallCode, EffectiveBatchInstallPolicy), String> {
    let policy = effective_batch_install_policy(config, store).await?;
    let install_code = issue_install_code(
        config,
        store,
        policy.ttl_seconds,
        policy.max_uses,
        "batch",
        "admin-api:batch",
        true,
    )
    .await?;
    Ok((install_code, policy))
}

/// 批量安装码策略的生效值：管理面设置 → 部署配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveBatchInstallPolicy {
    pub ttl_seconds: i64,
    pub max_uses: u32,
    /// `true` = 来自管理面设置；`false` = 部署配置的默认值。
    pub from_setting: bool,
    pub updated_by: String,
    pub updated_at: Option<String>,
}

/// 两个旋钮的合法范围（管理面写入校验与**读回防御**共用同一判据）。
pub fn batch_install_policy_is_valid(ttl_seconds: i64, max_uses: u32) -> bool {
    ttl_seconds > 0
        && ttl_seconds <= MAX_BATCH_BOOTSTRAP_TOKEN_TTL_SECONDS
        && max_uses > 0
        && max_uses <= MAX_BATCH_BOOTSTRAP_MAX_USES
}

/// 生效的批量安装策略。
///
/// 库里存着越界值（被外部改过 / 旧版本写坏）时**回落到部署配置**（不直接放行）；
/// 但**读库失败时返回 `Err`，由调用方拒绝签发** —— 这里不能像「对外地址」那样回落：
/// 管理员可能把策略调得比部署默认更严（更短、更小），读不出来就默许用默认值
/// 等于**把安全参数放宽**，宁可这次不发码。
pub async fn effective_batch_install_policy(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
) -> Result<EffectiveBatchInstallPolicy, String> {
    let from_config = || EffectiveBatchInstallPolicy {
        ttl_seconds: config.batch_bootstrap_token_ttl_seconds,
        max_uses: config.batch_bootstrap_max_uses,
        from_setting: false,
        updated_by: String::new(),
        updated_at: None,
    };
    match store.get_agent_install_policy().await {
        Ok(Some(policy))
            if batch_install_policy_is_valid(policy.batch_ttl_seconds, policy.batch_max_uses) =>
        {
            Ok(EffectiveBatchInstallPolicy {
                ttl_seconds: policy.batch_ttl_seconds,
                max_uses: policy.batch_max_uses,
                from_setting: true,
                updated_by: policy.updated_by,
                updated_at: Some(policy.updated_at),
            })
        }
        Ok(Some(policy)) => {
            log::warn!(
                "warning: stored agent install policy out of bounds (ttl_seconds={} max_uses={}), \
                 falling back to deployment config",
                policy.batch_ttl_seconds,
                policy.batch_max_uses,
            );
            Ok(from_config())
        }
        Ok(None) => Ok(from_config()),
        Err(err) => Err(format!("failed to read agent install policy: {err}")),
    }
}

async fn issue_install_code(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    ttl_seconds: i64,
    max_uses: u32,
    token_id_prefix: &str,
    issued_by: &str,
    replace_active_batch: bool,
) -> Result<AgentInstallCode, String> {
    let token = new_enrollment_token()?;
    let token_hash = token_hash(&token);
    let issued_at = chrono::Utc::now();
    let expires_at = issued_at + chrono::Duration::seconds(ttl_seconds);
    // 先确认这次真能发行（安装包地址可解析），再落 token：
    // 否则一次注定失败的签发会留下一张死码 —— 对批量码还会把上一张也白白作废。
    //
    // 分发地址恒为网关自身端点；管理面设置的是来源地址，制品已缓存到网关本地。
    // 基址取「网关对外地址」：安装命令、脚本与安装包的分发地址、以及 Agent 的控制面
    // endpoint 全部由它派生，必须同源。
    let base = effective_advertise_base(config, store).await;
    let packages = resolve_agent_platform_packages(config, store, &base).await?;
    if packages.is_empty() {
        return Err(
            "没有可用的 agent 安装包：管理面未录入任何平台（或副本已不在）—— 到「安装包」页按平台录入"
                .to_string(),
        );
    }
    let stored = StoredEnrollmentToken {
        token_id: format!("{}-{}", token_id_prefix, short_token_id(&token)),
        token_hash,
        tenant_id: config.tenant_id.clone(),
        environment_id: config.environment_id.clone(),
        issued_by: issued_by.to_string(),
        allowed_node_selector: None,
        max_uses,
        used_count: 0,
        issued_at: issued_at.to_rfc3339(),
        expires_at: expires_at.to_rfc3339(),
        reserved_at: None,
        revoked_at: None,
        status: StoredEnrollmentTokenStatus::Active,
    };
    if replace_active_batch {
        // 「生成新码即作废旧码」：吊销与插入在同一事务里，并发签发也不会留下两张可用码。
        let revoked = store
            .insert_batch_enrollment_token_replacing_active(
                &stored,
                &config.tenant_id,
                &config.environment_id,
                &issued_at.to_rfc3339(),
            )
            .await
            .map_err(|err| err.to_string())?;
        if revoked > 0 {
            log::info!("audit batch_install_code_replaced previous={revoked}");
        }
    } else {
        store
            .insert_enrollment_token(&stored)
            .await
            .map_err(|err| err.to_string())?;
    }
    Ok(agent_install_code(
        config, &token, expires_at, &packages, &base,
    ))
}

/// 生效的对外基址：管理面设置过就用它（去掉尾斜杠），否则回落 `server.public_base_url`。
///
/// 读设置失败不阻断安装链路，只回落并留下告警 —— 与 [`effective_package_path`] 同一个
/// 取舍：安装端点不该因为管理面的一次读失败而整体不可用。
pub async fn effective_advertise_base(config: &AdminConfig, store: &Arc<dyn Store>) -> String {
    match store.get_agent_advertise_url().await {
        Ok(Some(setting)) => setting.url.trim_end_matches('/').to_string(),
        Ok(None) => config.public_base_url.clone(),
        Err(err) => {
            log::warn!("warning: failed to read gateway advertise url: {err}");
            config.public_base_url.clone()
        }
    }
}

/// 生效的数据面上送目标：**管理面设置 → 部署配置派生 → 都没有**。
///
/// 「一台机器、一个域名」的部署不该再录一遍地址：录进来的域名（[`effective_advertise_base`]）
/// 就是唯一来源 —— 派生规则是「与 Agent 拿到的控制面地址**同域**，端口取数据面约定的入口端口
/// [`DEFAULT_AGENT_UPLINK_PORT`]」。要指到别处（另一台机器的数据面、非约定端口）才需要管理面录入。
///
/// 派生的那条 `updated_at` 留空，管理面据此把「来自部署配置」与「管理面设置过」区分开
/// （见 `admin_ops::uplink_response`）。
pub async fn effective_agent_uplink(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
) -> StoreResult<Option<StoredAgentUplinkAddress>> {
    Ok(match store.get_agent_uplink().await? {
        Some(setting) => Some(setting),
        None => derived_agent_uplink(config, store).await,
    })
}

/// 部署配置派生的上送目标（管理面没设过时的回落）。
///
/// `None` = 连基址里都取不出主机名 —— 这时才是真的「没有上送目标」，调用方按未设置处理。
///
/// `enabled` 恒为 `false`：派生只说明「能连到哪」（同一域名 + 数据面端口），不说明「该不该连」。
/// 把 `true` 当成默认就等于「升级即开始上送」，与「默认零行为变化」相冲。
pub async fn derived_agent_uplink(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
) -> Option<StoredAgentUplinkAddress> {
    let base = effective_advertise_base(config, store).await;
    uplink_host_from_base_url(&base).map(|host| StoredAgentUplinkAddress {
        setting_id: DEFAULT_AGENT_UPLINK_SETTING_ID.to_string(),
        host,
        port: DEFAULT_AGENT_UPLINK_PORT,
        enabled: false,
        updated_by: String::new(),
        updated_at: String::new(),
    })
}

/// 从基址取「裸主机名」：`https://gw.example.com:8443/x` → `gw.example.com`。
///
/// 端口一律丢掉：上送端口是**数据面**端口，与基址里那个（网关自己的监听端口）无关。
///
/// **只接受裸主机名 / IPv4 字面量**（白名单），其余一律判为派生不出：
///   * IPv6 字面量（`[::1]`）拼不出 agentd 要的 `host:port`；
///   * 带 userinfo（`https://user@gw`）、带空白或其它符号的写法：宁可判「无目标」也不猜 ——
///     派生错了会让整队 agent 去连一个不存在的地址（**比没有目标更糟**）。
fn uplink_host_from_base_url(base: &str) -> Option<String> {
    // scheme 按大小写不敏感地切（固定小写是在上游校验里保证的，这里不靠它做正确性）。
    let after_scheme = base.find("://").map_or(base, |index| &base[index + 3..]);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim();
    let host = authority.split(':').next().unwrap_or_default();
    let is_bare_host = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    is_bare_host.then(|| host.to_string())
}

pub fn agent_install_code(
    config: &AdminConfig,
    token: &str,
    expires_at: chrono::DateTime<chrono::Utc>,
    packages: &[(String, AgentPackageSource)],
    base: &str,
) -> AgentInstallCode {
    let macos_install_code = platform_install_command(config, packages, base, PLATFORM_MACOS_ARM);
    // 每平台一份：安装脚本地址（平台限定）+ 网关托管包地址/摘要。
    let platforms: Vec<AgentPlatformPackage> = packages
        .iter()
        .map(|(platform, source)| AgentPlatformPackage {
            platform: platform.clone(),
            install_script_url: config.install_script_url_at(base, platform),
            agent_package_url: source.url.clone(),
            agent_package_sha256: source.sha256.clone(),
        })
        .collect();
    AgentInstallCode {
        x86_linux_install_code: platform_install_command(
            config,
            packages,
            base,
            PLATFORM_LINUX_X86,
        ),
        bootstrap_enrollment_token: token.to_string(),
        arm_linux_install_code: platform_install_command(
            config,
            packages,
            base,
            PLATFORM_LINUX_ARM,
        ),
        macos_install_code,
        bootstrap_bundle: AgentBootstrapBundle {
            bundle_id: format!("agent-bootstrap-{}", short_token_id(token)),
            control_endpoint: base.to_string(),
            trust_bundle: config.trust_bundle.clone(),
            tenant_id: config.tenant_id.clone(),
            environment_id: config.environment_id.clone(),
            expires_at: DateTime::from_rfc3339(&expires_at.to_rfc3339())
                .unwrap_or_else(DateTime::now),
            platforms,
        },
    }
}

/// 渲染安装脚本（Linux/macOS 为 install.sh，Windows 为 install.ps1），
/// 并把生效的安装包地址与校验摘要写进模板。
///
/// 调用方给的 [`AgentPackageSource`] 必须与**引导命令算摘要时用的那份**一致（同 platform + 同包来源）：
/// 两侧各渲一次，换一份来源摘要就对不上、校验白装。
pub fn install_script(
    config: &AdminConfig,
    platform: &str,
    package: &AgentPackageSource,
    base: &str,
) -> String {
    if platform == PLATFORM_WINDOWS_X86 {
        // PowerShell 单引号字符串里的 `'` 要写成 `''`；URL / 摘要来自配置，不能让一个 `'`
        // 把脚本截断成可拼接 PowerShell 的形态。
        let ps_quote = |value: &str| value.replace('\'', "''");
        let initial_config = config.agent_initial_config_url_at(base);
        return WINDOWS_INSTALL_SCRIPT_TEMPLATE
            .replace("{{ARCH}}", &ps_quote(platform))
            .replace("{{AGENT_PACKAGE_URL}}", &ps_quote(&package.url))
            .replace("{{AGENT_INITIAL_CONFIG_URL}}", &ps_quote(&initial_config))
            .replace("{{AGENT_PACKAGE_SHA256}}", &ps_quote(&package.sha256))
            // 这里嵌在单引号 here-string（@' … '@）里：内容原样，不做引号转义。
            .replace("{{TRUST_BUNDLE}}", &config.trust_bundle);
    }
    INSTALL_SCRIPT_TEMPLATE
        .replace("{{ARCH}}", platform)
        .replace("{{AGENT_PACKAGE_URL}}", &package.url)
        .replace(
            "{{AGENT_INITIAL_CONFIG_URL}}",
            &config.agent_initial_config_url_at(base),
        )
        .replace("{{AGENT_PACKAGE_SHA256}}", &package.sha256)
        .replace("{{TRUST_BUNDLE}}", &config.trust_bundle)
}

/// Windows 引导命令：下载 install.ps1，按内嵌的 sha256 校验通过后才执行。
///
/// 与 POSIX 版同理：脚本摘要由运维从已认证的管理面带外粘贴，
/// token 不进命令（由安装页在命令外层注入 `$env:...`）。
pub(super) fn install_command_windows(script_url: &str, script_sha256: &str) -> String {
    // `--ssl-no-revoke`：Windows 的 curl 走 Schannel，内网 CA 没有 CRL/OCSP 时默认会报
    // "revocation status is unknown"；脚本本身由摘要锚定，这里关掉吊销检查。
    const TEMPLATE: &str = r#"$ErrorActionPreference='Stop'; $d=Join-Path $env:TEMP ('wist-install-'+[guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $d | Out-Null; try { $s=Join-Path $d 'install.ps1'; curl.exe -fsSLk --ssl-no-revoke '{{SCRIPT_URL}}' -o $s; if ($LASTEXITCODE -ne 0) { throw '下载安装脚本失败' }; $h=(Get-FileHash -LiteralPath $s -Algorithm SHA256).Hash.ToLower(); if ($h -ne '{{SCRIPT_SHA256}}') { throw '安装脚本摘要不匹配：已中止，未执行任何脚本' }; & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $s } finally { Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue }"#;
    let ps_quote = |value: &str| value.replace('\'', "''");
    TEMPLATE
        .replace("{{SCRIPT_URL}}", &ps_quote(script_url))
        .replace("{{SCRIPT_SHA256}}", &ps_quote(script_sha256))
}

/// 引导命令：下载安装脚本，**按内嵌的 sha256 校验通过后才执行**。三个平台（Linux
/// x86_64/ARM64 + macOS-ARM）同形。
///
/// 下载带 `-k`（跳过证书校验）：管理面用的是自签 CA，全新主机还不信任它。这安全的前提是
/// **完整性由命令里内嵌的摘要保证** —— 摘要是运维从已认证的管理面**带外**粘贴过来的，
/// TLS 在这里只当传输层用。
///
/// 钉**脚本字节**而不是网关证书公钥：证书那条路（`curl --pinnedpubkey`）绑的是
/// 「网关自己那张证书」，一旦网关前面挡着终止 TLS 的代理/LB（客户端看到的是另一张证书），
/// 或证书重签时换了钥，已发出的命令就整批失效。脚本摘要不含 token、不依赖任何证书。
///
/// 老写法（Ed25519 + `openssl pkeyutl -verify -rawin`）已弃用：它要求目标机有
/// **OpenSSL ≥ 3.0**，把兼容底线抬到 EL9+ / Ubuntu 22.04+，与 `install.sh`、agentd 自己的
/// 口径（systemd + curl 的老发行版）不一致。取摘要工具的写法与 `install.sh` 一致
/// （`sha256sum` 优先、`shasum` 兜底）—— 两者都只在底线内。
pub(super) fn install_command(script_url: &str, script_sha256: &str) -> String {
    format!(
        r#"set -eu; D="$(mktemp -d)"; trap 'rm -rf "$D"' EXIT INT TERM
curl -fsSLk "{script_url}" -o "$D/s"
echo "==> 校验安装脚本摘要"
if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum "$D/s" | awk '{{print $1}}')"
elif command -v shasum >/dev/null 2>&1; then actual="$(shasum -a 256 "$D/s" | awk '{{print $1}}')"
else echo "缺少 sha256sum / shasum：无法校验安装脚本（底线要求二者有其一），已中止" >&2; exit 1; fi
if [ "$actual" != "{script_sha256}" ]; then echo "安装脚本摘要不匹配：已中止，未执行任何脚本" >&2; exit 1; fi
sh "$D/s""#,
    )
}

/// 某一平台（target-triple）的引导命令。
///
/// 摘要**必须**取自与脚本端点**同一次渲染**（同 `platform` + 同包来源）：端点下发的就是
/// [`install_script`] 用同一个包渲染出来的字节，换一份来源摘要就对不上、校验白装。
///
/// 该平台没录包时给 [`package_unavailable_command`]（算不出可校验的摘要，就不下发能下载的命令）。
fn platform_install_command(
    config: &AdminConfig,
    packages: &[(String, AgentPackageSource)],
    base: &str,
    platform: &str,
) -> String {
    let Some(package) = package_for_platform(packages, platform) else {
        return if platform == PLATFORM_WINDOWS_X86 {
            windows_package_unavailable_command(platform)
        } else {
            package_unavailable_command(platform)
        };
    };
    let script = install_script(config, platform, package, base);
    let script_url = config.install_script_url_at(base, platform);
    let script_sha256 = bytes_sha256_hex(script.as_bytes());
    if platform == PLATFORM_WINDOWS_X86 {
        install_command_windows(&script_url, &script_sha256)
    } else {
        install_command(&script_url, &script_sha256)
    }
}

fn package_for_platform<'a>(
    packages: &'a [(String, AgentPackageSource)],
    platform: &str,
) -> Option<&'a AgentPackageSource> {
    packages
        .iter()
        .find(|(candidate, _)| candidate == platform)
        .map(|(_, source)| source)
}

/// 该平台**没有可用安装包**时下发的命令：什么都不做，只说明去哪补包。
///
/// 为什么不照旧下发「一条能下载、但注定失败」的命令：摘要只能由网关**从将要下发的那份脚本**
/// 算出来（包不在就算不出脚本），所以这种情况给不出一条**能校验**的命令；
/// 而「跳过校验直接执行」与「跑到一半撞 503」两个都不行。
fn package_unavailable_command(platform: &str) -> String {
    format!(
        r#"set -eu
printf '%s\n' "网关当前没有 {platform} 的 agent 安装包，这条命令不会做任何改动。" >&2
printf '%s\n' "到网关「安装包」页为该平台录入安装包，再回本页重新复制命令。" >&2
exit 1"#
    )
}

/// Windows 平台**没有可用安装包**时下发的 PowerShell 提示：同样什么都不做。
fn windows_package_unavailable_command(platform: &str) -> String {
    format!(
        r#"Write-Host "网关当前没有 {platform} 的 agent 安装包，这条命令不会做任何改动。" -ForegroundColor Red; Write-Host "到网关「安装包」页为该平台录入安装包，再回本页重新复制命令。"; exit 1"#
    )
}

/// 从已签发的安装码反推 Windows 安装命令。
///
/// `AgentInstallCode` 模型没有 Windows 字段；`bootstrap_bundle.platforms` 已经带上该平台的
/// 脚本地址、包地址与包摘要，据此重渲染同一份 PowerShell 脚本再算脚本摘要 —— 与
/// `platform_install_command` 的算法同源。基址取 `bootstrap_bundle.control_endpoint`（签发时
/// 算 `install_script_url` 用的同一个 base），不再二次读管理面设置 —— 否则响应里的脚本摘要
/// 与刚签发的脚本地址可能来自两个不同的对外地址。没录 Windows 包时给「去哪补包」的提示。
pub(crate) fn windows_install_code_for(
    config: &AdminConfig,
    install_code: &AgentInstallCode,
) -> String {
    let Some(entry) = install_code
        .bootstrap_bundle
        .platforms
        .iter()
        .find(|entry| entry.platform == PLATFORM_WINDOWS_X86)
    else {
        return windows_package_unavailable_command(PLATFORM_WINDOWS_X86);
    };
    let package = AgentPackageSource {
        url: entry.agent_package_url.clone(),
        sha256: entry.agent_package_sha256.clone(),
    };
    let script = install_script(
        config,
        PLATFORM_WINDOWS_X86,
        &package,
        &install_code.bootstrap_bundle.control_endpoint,
    );
    install_command_windows(
        &entry.install_script_url,
        &bytes_sha256_hex(script.as_bytes()),
    )
}

pub fn agent_initial_config_toml(
    config: &AdminConfig,
    enrollment_token: &str,
    uplink: Option<&StoredAgentUplinkAddress>,
    base: &str,
) -> String {
    // 每次下发初始配置都换一个新的 instance_name：同一张批量安装码装多台机器时，
    // 若只按 token 派生会拿到同一个名字 → `HostProfile.node_id` → 同一个 `agent_id`，
    // 第 2 台会被 `duplicate_agent_registration` 拒掉。随机后缀让每台机器各自成号
    // （共享 machine-id 的克隆机也一样）；重装时 agentd 会从 `state/agent_runtime.json`
    // 恢复既有身份，不会被这个新名字顶掉。
    let instance_name = unique_instance_name(enrollment_token);
    // 默认**待命**：Agent 不采集日志、也不上送（指标同样不上送）。
    //
    // 待命由 `[telemetry.logs.output] enabled = false` 表达 —— 它与 `kind` **正交**：
    // `kind` 回答「写到哪」（file / tcp），`enabled` 回答「要不要写」。待命是开关状态，
    // 不该由「写到哪」来表达：
    //   * 有上送地址 → 记下真实目标（`kind = "tcp"`），但 `enabled = false` 先关掉；
    //   * 没有上送地址 → 没有目标可指，用 `kind = "file"` 表示，避免记一个会连错的
    //     tcp 默认值（旧默认是 127.0.0.1:9000）。
    //
    // 控制面派活后会在 `uplink:poll` 上下发 `enabled = true` + 目标，Agent 自动开始上送，
    // **无需人工改这份配置**、也无需重装。这也是相对旧实现（用 `kind = "file"` 表达待命）
    // 的修复：旧写法让事实帧走 file 分支返回 Err，默认配置持续打印 `fact summary uplink failed`；
    // `enabled = false` 时事实帧根本不会被上送，噪声自然消失。
    let telemetry = match uplink {
        Some(setting) => format!(
            r#"# 待命：不采集日志、也不上送（指标同样不上送）。
# 待命由 enabled = false 表达，与 kind 正交：目标记成 tcp，但开关先关掉。
# 控制面派活后会在 uplink:poll 上下发 enabled = true + 目标，Agent 自动开始上送 ——
# 不需要人工改这份配置。
[telemetry.logs]
in_memory_buffer_bytes = 1048576
spool_dir = "state/spool/logs"

[telemetry.logs.output]
enabled = false
kind = "tcp"

[telemetry.logs.output.tcp]
addr = "{addr}"
port = {port}
framing = "line"
"#,
            addr = toml_escape(&setting.host),
            port = setting.port,
        ),
        None => r#"# 待命：不采集日志、也不上送（指标同样不上送）。
# 待命由 enabled = false 表达，与 kind 正交。
# 管理面还没设置「数据面上送地址」，所以这里连上送目标都没有，用 kind = "file" 表示
# 「没有目标」（不记一个会连错的 tcp 默认值）。派活后控制面会在 uplink:poll 上下发目标。
[telemetry.logs]
in_memory_buffer_bytes = 1048576
spool_dir = "state/spool/logs"

[telemetry.logs.output]
enabled = false
kind = "file"
"#
        .to_string(),
    };
    format!(
        r#"schema_version = "v1"

[agent]
environment_id = "{environment_id}"
instance_name = "{instance_name}"

[control_plane]
enabled = true
endpoint = "{endpoint}"
enrollment_token = "{enrollment_token}"
credential_request = "csr"
tls_mode = "{tls_mode}"
trust_bundle = "{trust_bundle}"
auth_mode = "enrollment_token"

# 路径布局由 agentd 按**配置目录**推导，此处不声明 [paths]：
#   /etc/wist-agentd（系统级安装）→ 数据 /var/lib/wist-agentd、日志 /var/log/wist-agentd
#   其它位置（用户级安装）→ 数据与日志留在配置目录下
# 一旦在此声明（即使值等于默认），agentd 就不再填默认值，系统级安装会退回配置目录下。
{telemetry}
"#,
        environment_id = toml_escape(&config.environment_id),
        instance_name = toml_escape(&instance_name),
        endpoint = toml_escape(base),
        enrollment_token = toml_escape(enrollment_token),
        tls_mode = toml_escape(tls_mode_for_endpoint(base)),
        trust_bundle = toml_escape(&config.trust_bundle),
        telemetry = telemetry,
    )
}

pub async fn validate_bootstrap_token_for_config(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    token: &str,
) -> Result<(), String> {
    let token_hash = token_hash(token);
    // The store persists its own state transitions (marking an expired token,
    // recovering a stale reservation) even when it rejects, so here we only map
    // the semantic rejection back to the existing outward error strings.
    let rejection = store
        .validate_bootstrap_token(&BootstrapTokenCheck {
            token_hash: &token_hash,
            tenant_id: &config.tenant_id,
            environment_id: &config.environment_id,
            reservation_ttl_seconds: ENROLLMENT_TOKEN_RESERVATION_TTL_SECONDS,
        })
        .await
        .map_err(|err| err.to_string())?
        .err();
    match rejection {
        Some(rejection) => Err(rejection.to_string()),
        None => Ok(()),
    }
}

fn tls_mode_for_endpoint(endpoint: &str) -> &'static str {
    if endpoint.starts_with("https://") {
        "https"
    } else {
        "http"
    }
}

fn toml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            ch if ch.is_control() => {
                escaped.push_str(&format!("\\u{:04X}", ch as u32));
            }
            ch => escaped.push(ch),
        }
    }
    escaped
}

fn new_enrollment_token() -> Result<String, String> {
    new_secret_token("wit")
}

pub fn token_hash(token: &str) -> String {
    sha256_hex(token)
}

fn short_token_id(token: &str) -> String {
    token_hash(token).chars().take(12).collect()
}

/// 初始配置里的实例名：token 短号仅用于溯源，随机后缀保证**每次下发唯一**。
///
/// 只按 token 派生对批量安装码是致命的：多台机器共用一张码时会得到同一个
/// `instance_name`，进而生成同一个 `agent_id`，第二台注册即撞号。
fn unique_instance_name(enrollment_token: &str) -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut suffix = [0u8; 4];
    let nonce = if SystemRandom::new().fill(&mut suffix).is_ok() {
        suffix
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    } else {
        // 极端情况随机源不可用：退回微秒时间戳，仍避免同一次安装窗口内撞名。
        format!("{:08x}", chrono::Utc::now().timestamp_subsec_micros())
    };
    format!("host-{}-{nonce}", short_token_id(enrollment_token))
}

fn bootstrap_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|value| !value.is_empty())
}
