//! wist-hub 软件源：调用 Hub 开放面 API 取「最新版本 / 指定版本 + 制品清单」，
//! 并把 Hub 稳定下载链接变成可用的制品字节。
//!
//! 与中心 `wist-center/src/infra/hub.rs` 同款口径：
//!
//! ```text
//! GET {base}/open/v1/components/{component}/downloads[?version=<tag>][&target=<name>]
//! ```
//! 省略 `version` = Hub 账本里的最新版本；省略 `target` = 全部 target。
//! 鉴权是 `Authorization: Bearer <token>`（Hub 的 `download` 角色令牌）。
//! `base_url` 通常填 Hub「接口清单」页的只读调用基地址（`https://host` / `https://host/open/v1`），
//! 也接受控制台入口（`.../api`，走管理面 `/api/components/...`）；响应形状一致。
//!
//! `artifact_url` 优先用 `packages[].download_path` 对应的稳定入口
//! （`/open/v1/download/...`；不随预签名 URL 过期，且网关可带令牌取兄弟 `.sig`）；
//! 缺失时回落 `packages[].url`（Hub 现签的预签名下载地址，默认 300 秒）。
//! 取稳定入口的字节时带 Bearer 令牌请求 Hub，拿到 302 后**去掉令牌**跟随预签名地址
//! （令牌不能带到第三方对象存储）。

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use wist_release::package::{MAX_PACKAGE_BYTES, PackageError, read_package_identity};

use super::github::{ResolvedAsset, ResolvedRelease};

const HUB_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REDIRECTS: usize = 4;

/// wist-hub 有限 target 目录（云 × 大区，与 Hub OpenAPI 枚举一致）。
pub const HUB_TARGETS: &[&str] = &["txc-cn", "txc-hk", "ali-cn", "ali-hk", "aws-cn", "aws-hk"];

/// `[hub]` 配置：网关作为调用方访问 wist-hub 的开放面 API。
///
/// `base_url` 通常填 Hub「接口清单」页显示的只读「调用基地址」（开放面基址）；
/// 也接受控制台入口（`.../api`）。`token` 只用于服务端取数/下载，不回显、不进日志。
#[derive(Clone, PartialEq, Eq)]
pub struct HubConfig {
    pub base_url: String,
    pub token: String,
    /// Hub 站点的私有 CA（PEM）；`None` = 只用系统根。
    pub ca_file: Option<PathBuf>,
    /// 仅本地开发 / 自签证书联调：跳过 Hub TLS 证书校验。
    /// 与 `ca_file` 互斥；生产不要开。
    pub insecure_skip_tls_verify: bool,
}

impl fmt::Debug for HubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubConfig")
            .field("base_url", &self.base_url)
            .field("token", &"***")
            .field("ca_file", &self.ca_file)
            .field("insecure_skip_tls_verify", &self.insecure_skip_tls_verify)
            .finish()
    }
}

impl HubConfig {
    /// 构造一个仅供测试 / 内存配置使用的 Hub 配置。
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            token: token.into(),
            ca_file: None,
            insecure_skip_tls_verify: false,
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct HubDownloadsResponse {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    packages: Vec<HubPackage>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct HubPackage {
    #[serde(default)]
    file: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    download_path: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Clone)]
struct HubSurface {
    /// 组件下载清单接口前缀：`.../open/v1` 或 `.../api`。
    api_base: String,
    /// 站点根：拼 `download_path` 用（`/open/v1/...` 或 `/api/...`）。
    root: String,
}

/// 归一化并校验 Hub 基地址（配置与请求覆盖共用）。
pub fn normalize_hub_base_url(value: &str) -> Result<String, String> {
    let url = value.trim().trim_end_matches('/').to_string();
    if !(url.starts_with("https://") || url.starts_with("http://"))
        || url.contains(['?', '#'])
        || url.contains(char::is_whitespace)
    {
        return Err(format!(
            "hub base_url must be an http(s) base URL without query/fragment: {url}"
        ));
    }
    Ok(url)
}

/// 归一 Hub 基地址：
/// - `https://host`（开放面基址）→ `.../open/v1`；
/// - `https://host/open/v1` → 直接用；
/// - `https://host/api`（控制台入口下的管理面）→ 直接用。
fn resolve_surface(base_url: &str) -> HubSurface {
    let base = base_url.trim().trim_end_matches('/');
    if let Some(root) = base.strip_suffix("/api") {
        HubSurface {
            api_base: base.to_string(),
            root: root.to_string(),
        }
    } else if let Some(root) = base.strip_suffix("/open/v1") {
        HubSurface {
            api_base: base.to_string(),
            root: root.to_string(),
        }
    } else {
        HubSurface {
            api_base: format!("{base}/open/v1"),
            root: base.to_string(),
        }
    }
}

fn encode_path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// 组件下载清单接口地址（省略 `version` = 最新）。
pub fn hub_downloads_url(hub: &HubConfig, component: &str) -> String {
    let surface = resolve_surface(&hub.base_url);
    format!(
        "{}/components/{}/downloads",
        surface.api_base,
        encode_path_segment(component)
    )
}

/// 同 [`hub_downloads_url`]，可指定版本（`?version=<tag>`）与目标云/地域（`?target=<name>`）。
pub fn hub_downloads_url_for(
    hub: &HubConfig,
    component: &str,
    version: Option<&str>,
    target: Option<&str>,
) -> String {
    let base = hub_downloads_url(hub, component);
    let mut params = Vec::new();
    if let Some(version) = version.map(str::trim).filter(|value| !value.is_empty()) {
        params.push(format!("version={}", encode_path_segment(version)));
    }
    if let Some(target) = target.map(str::trim).filter(|value| !value.is_empty()) {
        params.push(format!("target={}", encode_path_segment(target)));
    }
    if params.is_empty() {
        base
    } else {
        format!("{base}?{}", params.join("&"))
    }
}

/// 把 Hub 响应里的 `download_path`（绝对路径）拼到配置的站点根上。
pub fn hub_join_download_path(hub: &HubConfig, download_path: &str) -> String {
    let path = download_path.trim();
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    let root = resolve_surface(&hub.base_url).root;
    format!(
        "{}/{}",
        root.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// URL 是否是该 Hub 的「稳定下载入口」（这些请求需要带 Bearer 令牌；
/// 预签名对象存储 URL 不需要，也绝不能带令牌）。
pub fn hub_url_matches(hub: &HubConfig, url: &str) -> bool {
    let surface = resolve_surface(&hub.base_url);
    let prefix = if surface.api_base.ends_with("/api") {
        format!("{}/downloads/", surface.api_base)
    } else {
        format!("{}/download/", surface.api_base)
    };
    url.starts_with(&prefix)
}

/// URL 是否**形如** Hub 稳定下载入口（`/open/v1/download/…` 或 `/api/downloads/…`），
/// 用于在还没拼出 Hub 配置时报「缺配置/缺令牌」，而不是回落普通读取通道。
pub fn looks_like_hub_download_url(url: &str) -> bool {
    let path = url.split_once('?').map_or(url, |(path, _)| path);
    if !(path.starts_with("https://") || path.starts_with("http://")) {
        return false;
    }
    path.contains("/open/v1/download/") || path.contains("/api/downloads/")
}

/// 若 `source` 是该 Hub 的稳定下载链，返回其同名 `.sig` 兄弟地址
/// （在 `?query` 之前插 `.sig`，例如 `.../pkg.tar.gz?storage=txc-cn` → `.../pkg.tar.gz.sig?storage=txc-cn`）。
pub fn hub_signature_url(hub: &HubConfig, source: &str) -> Option<String> {
    if !hub_url_matches(hub, source) {
        return None;
    }
    Some(match source.split_once('?') {
        Some((path, query)) => format!("{path}.sig?{query}"),
        None => format!("{source}.sig"),
    })
}

/// 用「请求覆盖 + `[hub]` 配置」拼出本次取件用的 Hub 配置。
///
/// `base_url` / `token` 都是请求值优先、配置值兜底；无效 `base_url` 直接报错。
/// 两者都拼不出来（没配也没传） → `Ok(None)`。
pub fn hub_config_for_request(
    configured: Option<&HubConfig>,
    base_url: Option<&str>,
    token: Option<&str>,
) -> Result<Option<HubConfig>, String> {
    let base = base_url
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| configured.map(|hub| hub.base_url.clone()));
    let Some(base) = base else {
        return Ok(None);
    };
    let base = normalize_hub_base_url(&base)?;
    let token = token
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            configured
                .filter(|hub| !hub.token.is_empty())
                .map(|hub| hub.token.clone())
        });
    let Some(token) = token else {
        return Ok(None);
    };
    Ok(Some(HubConfig {
        base_url: base,
        token,
        ca_file: configured.and_then(|hub| hub.ca_file.clone()),
        insecure_skip_tls_verify: configured.is_some_and(|hub| hub.insecure_skip_tls_verify),
    }))
}

/// 若 `source` 命中该 Hub 的稳定下载链，走带令牌的 [read_hub_source]；否则返回 `None`
/// （调用方回落通用 `read_source_within`）。
pub async fn read_source_if_hub(
    hub: Option<&HubConfig>,
    source: &str,
    max_bytes: u64,
    timeout: Duration,
) -> Option<Result<Vec<u8>, PackageError>> {
    let hub = hub.filter(|hub| hub_url_matches(hub, source))?;
    Some(read_hub_source(hub, source, max_bytes, timeout).await)
}

fn normalize_sha256(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let hex = match value.split_once(':') {
        Some((prefix, rest)) if prefix.eq_ignore_ascii_case("sha256") => rest.trim(),
        Some(_) => return None,
        None => value,
    };
    let hex = hex.to_ascii_lowercase();
    (!hex.is_empty()).then_some(hex)
}

/// 纯映射：Hub 响应 → `ResolvedRelease`（便于单测，不需要网络）。
pub(crate) fn map_hub_downloads(
    hub: &HubConfig,
    response: HubDownloadsResponse,
) -> Result<ResolvedRelease, String> {
    let version = response
        .version
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "hub response is missing version".to_string())?;

    // 同一文件可能被同步到多个 storage：按文件名去重，优先保留带 sha256 的那条。
    let mut assets: BTreeMap<String, ResolvedAsset> = BTreeMap::new();
    for package in response.packages {
        if let Some(state) = package.state.as_deref()
            && !matches!(state, "ok" | "skipped")
        {
            continue;
        }
        if package.error.is_some() {
            continue;
        }
        let file = package.file.trim();
        if file.is_empty() {
            continue;
        }
        // 优先用稳定下载路径（不随预签名 URL 过期，且网关可带令牌取兄弟 `.sig`）；
        // 缺失时才回落 Hub 现签的预签名地址。
        let artifact_url = match package
            .download_path
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty())
        {
            Some(path) => hub_join_download_path(hub, path),
            None => match package
                .url
                .as_deref()
                .map(str::trim)
                .filter(|url| !url.is_empty())
            {
                Some(url) => url.to_string(),
                None => continue,
            },
        };
        let sha256 = package.sha256.as_deref().and_then(normalize_sha256);
        let (_, arch) = read_package_identity(file, &[]);
        let platform = (!arch.is_empty()).then_some(arch);
        let asset = ResolvedAsset {
            name: file.to_string(),
            artifact_url,
            sha256,
            platform,
        };
        match assets.get(file) {
            Some(existing) if existing.sha256.is_some() => {}
            _ => {
                assets.insert(file.to_string(), asset);
            }
        }
    }
    Ok(ResolvedRelease {
        version,
        assets: assets.into_values().collect(),
    })
}

/// Hub 明确返回 404（组件 / 版本 / target 不存在或未配置）。
pub fn hub_error_is_missing(err: &str) -> bool {
    err.starts_with("hub API returned 404")
}

async fn hub_response_error(status: reqwest::StatusCode, response: reqwest::Response) -> String {
    let body = response.text().await.unwrap_or_default();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&body)
        && let Some(error) = value.get("error")
    {
        let code = error.get("code").and_then(|v| v.as_str()).unwrap_or("");
        let message = error.get("message").and_then(|v| v.as_str()).unwrap_or("");
        if !code.is_empty() || !message.is_empty() {
            return format!("hub API returned {status} ({code}: {message})");
        }
    }
    let snippet: String = body.trim().chars().take(200).collect();
    if snippet.is_empty() {
        format!("hub API returned {status}")
    } else {
        format!("hub API returned {status}: {snippet}")
    }
}

/// 构造 Hub HTTP 客户端：可选私有 CA（信任锚只加不替换系统根）。
/// `insecure_skip_tls_verify` 只给本地开发自签证书联调用。
fn hub_client_builder(
    hub: &HubConfig,
    timeout: Duration,
) -> Result<reqwest::ClientBuilder, String> {
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if hub.insecure_skip_tls_verify {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            log::warn!(
                "event=HubInsecureTls base_url={} TLS certificate verification is disabled",
                hub.base_url
            );
        });
        builder = builder.danger_accept_invalid_certs(true);
    } else if let Some(path) = hub.ca_file.as_deref() {
        let pem = std::fs::read(path)
            .map_err(|err| format!("failed to read hub ca_file {}: {err}", path.display()))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|err| format!("failed to parse hub ca_file {}: {err}", path.display()))?;
        builder = builder.add_root_certificate(cert);
    }
    Ok(builder)
}

async fn fetch_hub_downloads(
    hub: &HubConfig,
    component: &str,
    version: Option<&str>,
    target: Option<&str>,
) -> Result<ResolvedRelease, String> {
    let url = hub_downloads_url_for(hub, component, version, target);
    let client = hub_client_builder(hub, HUB_REQUEST_TIMEOUT)?
        .build()
        .map_err(|err| format!("failed to build hub http client: {err}"))?;
    let response = client
        .get(&url)
        .bearer_auth(&hub.token)
        .header("user-agent", "wist-gateway")
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|err| format!("failed to reach hub at {url}: {err}"))?;
    if !response.status().is_success() {
        return Err(hub_response_error(response.status(), response).await);
    }
    let payload: HubDownloadsResponse = response
        .json()
        .await
        .map_err(|err| format!("failed to parse hub response from {url}: {err}"))?;
    map_hub_downloads(hub, payload)
}

/// 查 Hub 上某组件的版本与制品清单（`version` 为空 = 最新版本）。
pub async fn resolve_hub_component(
    hub: &HubConfig,
    component: &str,
    version: Option<&str>,
    target: Option<&str>,
) -> Result<ResolvedRelease, String> {
    fetch_hub_downloads(hub, component, version, target).await
}

fn redirect_target(hub: &HubConfig, current: &str, location: &str) -> Result<String, PackageError> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if location.starts_with('/') {
        let root = resolve_surface(&hub.base_url).root;
        return Ok(format!("{}{}", root.trim_end_matches('/'), location));
    }
    if let Some(index) = current.rfind('/') {
        return Ok(format!("{}/{}", &current[..index], location));
    }
    Err(PackageError::SourceUnavailable(format!(
        "cannot resolve hub redirect location: {location}"
    )))
}

/// 从 Hub 稳定下载链接取制品字节：带 Bearer 令牌请求 Hub，拿到 302 后**去掉令牌**
/// 跟随到预签名对象存储地址（令牌不能带到第三方 URL）。
pub async fn read_hub_source(
    hub: &HubConfig,
    source: &str,
    max_bytes: u64,
    timeout: Duration,
) -> Result<Vec<u8>, PackageError> {
    let client = hub_client_builder(hub, timeout)
        .and_then(|builder| {
            builder
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|err| format!("failed to build hub http client: {err}"))
        })
        .map_err(PackageError::SourceUnavailable)?;
    let mut current = source.to_string();
    let mut attach_token = true;
    for _ in 0..MAX_REDIRECTS {
        let mut request = client.get(&current).timeout(timeout);
        if attach_token {
            request = request.bearer_auth(&hub.token);
        }
        let response = request.send().await.map_err(|err| {
            PackageError::SourceUnavailable(format!(
                "failed to fetch artifact from {current}: {err}"
            ))
        })?;
        if response.status().is_redirection() {
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    PackageError::SourceUnavailable(format!(
                        "hub redirect from {current} has no Location header"
                    ))
                })?;
            current = redirect_target(hub, &current, location)?;
            attach_token = false;
            continue;
        }
        if !response.status().is_success() {
            let message = hub_response_error(response.status(), response).await;
            return Err(PackageError::SourceUnavailable(format!(
                "artifact source {current}: {message}"
            )));
        }
        if let Some(len) = response.content_length()
            && len > max_bytes
        {
            return Err(PackageError::TooLarge(format!(
                "artifact at {current} is {len} bytes, over the {max_bytes} byte limit"
            )));
        }
        let bytes = response.bytes().await.map_err(|err| {
            PackageError::SourceUnavailable(format!(
                "failed to read artifact body from {current}: {err}"
            ))
        })?;
        if bytes.len() as u64 > max_bytes {
            return Err(PackageError::TooLarge(format!(
                "artifact at {current} is {} bytes, over the {max_bytes} byte limit",
                bytes.len()
            )));
        }
        return Ok(bytes.to_vec());
    }
    Err(PackageError::SourceUnavailable(format!(
        "too many redirects fetching hub artifact {source}"
    )))
}

/// 从配置目录解析过的私有 CA 文件路径（供配置层使用）。
pub fn resolve_hub_ca_path(config_dir: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        config_dir.join(path)
    }
}

/// 供测试：按默认上限读取 Hub 制品字节。
#[allow(dead_code)]
pub async fn read_hub_source_default(
    hub: &HubConfig,
    source: &str,
) -> Result<Vec<u8>, PackageError> {
    read_hub_source(hub, source, MAX_PACKAGE_BYTES, HUB_REQUEST_TIMEOUT).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hub(base_url: &str) -> HubConfig {
        HubConfig::new(base_url, "wcr_test")
    }

    fn response(value: serde_json::Value) -> HubDownloadsResponse {
        serde_json::from_value(value).expect("hub response")
    }

    #[test]
    fn resolves_open_and_admin_base_urls() {
        let open = hub("https://hub.example:19445");
        assert_eq!(
            hub_downloads_url(&open, "wist-agentd"),
            "https://hub.example:19445/open/v1/components/wist-agentd/downloads"
        );
        assert!(hub_url_matches(
            &open,
            "https://hub.example:19445/open/v1/download/wist-agentd/v1/file.tar.gz?storage=txc-cn"
        ));
        assert!(!hub_url_matches(
            &open,
            "https://cos.example/wist-agentd/v1/file.tar.gz?sign=abc"
        ));

        let open_explicit = hub("https://hub.example/open/v1/");
        assert_eq!(
            hub_downloads_url(&open_explicit, "wist agentd"),
            "https://hub.example/open/v1/components/wist%20agentd/downloads"
        );
        assert_eq!(
            hub_downloads_url_for(&open, "wist-agentd", Some("v1.0.0"), None),
            "https://hub.example:19445/open/v1/components/wist-agentd/downloads?version=v1.0.0"
        );
        assert_eq!(
            hub_downloads_url_for(&open, "wist-agentd", None, Some("txc-hk")),
            "https://hub.example:19445/open/v1/components/wist-agentd/downloads?target=txc-hk"
        );
        assert_eq!(
            hub_downloads_url_for(&open, "wist-agentd", Some("v1.0.0"), Some("ali-cn")),
            "https://hub.example:19445/open/v1/components/wist-agentd/downloads?version=v1.0.0&target=ali-cn"
        );
        assert_eq!(
            hub_downloads_url_for(&open, "wist-agentd", None, None),
            hub_downloads_url(&open, "wist-agentd")
        );

        let admin = hub("https://hub.example:8443/api");
        assert_eq!(
            hub_downloads_url(&admin, "wist-agentd"),
            "https://hub.example:8443/api/components/wist-agentd/downloads"
        );
        assert_eq!(
            hub_join_download_path(
                &admin,
                "/api/downloads/wist-agentd/v1/wist-agentd-v1-x86_64-unknown-linux-musl.tar.gz?storage=txc-cn"
            ),
            "https://hub.example:8443/api/downloads/wist-agentd/v1/wist-agentd-v1-x86_64-unknown-linux-musl.tar.gz?storage=txc-cn"
        );
    }

    #[test]
    fn derives_signature_sibling_url_and_detects_hub_download_links() {
        let base = hub("https://hub.example");
        let source = "https://hub.example/open/v1/download/wist-baseline/v0.1.0-alpha/wist-baseline-0.1.0-alpha.tar.gz?storage=txc-cn";
        assert_eq!(
            hub_signature_url(&base, source).as_deref(),
            Some(
                "https://hub.example/open/v1/download/wist-baseline/v0.1.0-alpha/wist-baseline-0.1.0-alpha.tar.gz.sig?storage=txc-cn"
            )
        );
        assert_eq!(
            hub_signature_url(&base, "https://cos.example/file.tar.gz?sign=abc"),
            None
        );
        assert!(looks_like_hub_download_url(source));
        assert!(looks_like_hub_download_url(
            "https://hub.example:8443/api/downloads/wist-agentd/v1/file.tar.gz?storage=txc-cn"
        ));
        assert!(!looks_like_hub_download_url(
            "https://cos.example/wist-agentd/v1/file.tar.gz?sign=abc"
        ));
        assert!(!looks_like_hub_download_url("/packages/file.tar.gz"));
    }

    #[test]
    fn maps_hub_packages_to_resolved_assets() {
        let base = hub("https://hub.example");
        let mapped = map_hub_downloads(
            &base,
            response(serde_json::json!({
                "component": "wist-agentd",
                "version": "v1.2.3",
                "packages": [
                    {
                        "storage": "txc-cn",
                        "file": "wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz",
                        "sha256": "sha256:AABBCC",
                        "state": "ok",
                        "download_path": "/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz?storage=txc-cn",
                        "url": "https://cos.example/presigned"
                    },
                    {
                        "storage": "other",
                        "file": "wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz",
                        "sha256": "aabbcc",
                        "state": "ok",
                        "download_path": "/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz?storage=other"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-x86_64-unknown-linux-musl.tar.gz",
                        "sha256": null,
                        "state": "ok",
                        "url": "https://cos.example/linux"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-broken.tar.gz",
                        "state": "failed",
                        "download_path": "/open/v1/download/x"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-errored.tar.gz",
                        "state": "ok",
                        "error": "storage is no longer configured",
                        "download_path": "/open/v1/download/y"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-aarch64-unknown-linux-musl.tar.gz",
                        "sha256": "sha256:dd",
                        "state": "ok",
                        "download_path": "/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-aarch64-unknown-linux-musl.tar.gz?storage=txc-cn"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-x86_64-pc-windows-msvc.zip",
                        "sha256": "sha256:ee",
                        "state": "skipped",
                        "download_path": "/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-x86_64-pc-windows-msvc.zip?storage=txc-cn"
                    }
                ]
            })),
        )
        .expect("map hub response");
        assert_eq!(mapped.version, "v1.2.3");
        let darwin = mapped
            .assets
            .iter()
            .find(|asset| asset.name == "wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz")
            .expect("darwin asset");
        assert_eq!(
            darwin.artifact_url,
            "https://hub.example/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz?storage=txc-cn"
        );
        assert_eq!(darwin.sha256.as_deref(), Some("aabbcc"));
        assert_eq!(darwin.platform.as_deref(), Some("aarch64-apple-darwin"));
        assert!(
            !mapped
                .assets
                .iter()
                .any(|asset| asset.name.contains("broken") || asset.name.contains("errored")),
            "failed / error packages must be skipped"
        );
        let windows = mapped
            .assets
            .iter()
            .find(|asset| asset.name.contains("windows"))
            .expect("skipped package kept");
        assert_eq!(windows.platform.as_deref(), Some("x86_64-pc-windows-msvc"));
        assert_eq!(
            windows.artifact_url,
            "https://hub.example/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-x86_64-pc-windows-msvc.zip?storage=txc-cn"
        );
    }

    #[tokio::test]
    async fn reads_hub_stable_download_and_drops_token_on_redirect() {
        use std::sync::{Arc, Mutex};

        use axum::{
            Router,
            http::{HeaderMap, StatusCode, header},
            response::{IntoResponse, Redirect},
            routing::get,
        };

        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_redirect = Arc::clone(&seen);
        let first = get(move |headers: HeaderMap| {
            let seen = Arc::clone(&seen_redirect);
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                seen.lock().expect("seen").push(auth);
                Redirect::to("/blob/file.tar.gz")
            }
        });
        let seen_blob = Arc::clone(&seen);
        let second = get(move |headers: HeaderMap| {
            let seen = Arc::clone(&seen_blob);
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                seen.lock().expect("seen").push(auth);
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/octet-stream")],
                    b"payload".to_vec(),
                )
                    .into_response()
            }
        });
        let app = Router::new()
            .route("/open/v1/download/wist-agentd/v1/file.tar.gz", first)
            .route("/blob/file.tar.gz", second);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let hub = HubConfig::new(format!("http://{addr}"), "hub-secret-token");
        let source =
            format!("http://{addr}/open/v1/download/wist-agentd/v1/file.tar.gz?storage=txc-cn");
        let bytes = read_hub_source(&hub, &source, 1024, Duration::from_secs(5))
            .await
            .expect("read via hub");
        assert_eq!(bytes, b"payload");
        let seen = seen.lock().expect("seen");
        assert_eq!(
            seen.len(),
            2,
            "expected hub request followed by presigned download"
        );
        assert_eq!(
            seen[0], "Bearer hub-secret-token",
            "hub stable link must carry bearer token"
        );
        assert_eq!(
            seen[1], "",
            "redirect to presigned URL must NOT carry the hub token"
        );
    }
}
