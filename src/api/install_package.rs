//! wist-agentd 安装包的获取、本地缓存与生效来源解析。
//!
//! 管理面设置安装包**来源地址**时，网关先把制品拉到本地（[`fetch_verified_package_with_hub`] +
//! [`cache_verified_package`]），之后所有安装都从网关自身的 `/api/v1/agent/packages/current` 取这份缓存
//! （[`effective_package_path`]）。这样做有两个目的：
//!
//! 1. 安装脚本里内嵌的校验摘要与真正分发出去的内容**天然同源** —— 不会再出现
//!    「分发地址认管理面设置、校验摘要认配置里的本地包」这种矛盾（它会让安装端必然报
//!    `agent package sha256 mismatch`）；
//! 2. 目标主机不必直连外网或第三方制品库，内网 / 离线环境也能安装。
//!
//! 来源地址支持两种形式（与 [`super::admin_ops::validate_package_address`] 的口径一致）：
//! `https://…` 走 HTTP 拉取；`/absolute/path` 直接读本机文件。

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use crate::infra::{AdminConfig, Store, bytes_sha256_hex};

// 安装包内核（来源读取 / 摘要校验 / 身份解析 / 命名）已收进共享 crate `wist-release`，
// 中心与网关共用一份，不再各写一遍。
use wist_release::package::read_verified_source;

/// 取包失败：沿用本模块原名（共享 crate 的类型）。
/// 调用方据此区分「管理面填错了摘要」与「来源拿不到」。
pub use wist_release::package::PackageError as PackageFetchError;
/// 内容寻址 id：`pkg-<sha256 前 16 位>`（裸 hex）——转出自共享 crate。
pub use wist_release::package::package_id_for_sha256;
/// 二进制包身份：只认包内顶层目录名、且必须切出已知 target-triple（读不出整体留空）。
/// 与中心托管包的宽松口径（`read_package_identity`，可回落来源文件名）刻意分开 ——
/// agent 安装包读不出架构时宁可不报，也不把版本错切出来。
pub use wist_release::package::read_binary_package_identity as read_package_identity;

/// agentd 的已知发布平台（target-triple），与 `wist-agentd` 发布矩阵一致。
/// 网关按平台分别托管安装包（macOS-ARM + Linux x86_64/ARM64）。
pub const PLATFORM_LINUX_X86: &str = "x86_64-unknown-linux-musl";
pub const PLATFORM_LINUX_ARM: &str = "aarch64-unknown-linux-musl";
pub const PLATFORM_MACOS_ARM: &str = "aarch64-apple-darwin";
/// Windows Server 制品（msvc + 静态 CRT）。与 agentd 发布工作流里的 target 同名。
pub const PLATFORM_WINDOWS_X86: &str = "x86_64-pc-windows-msvc";

/// 网关实际分发的安装包来源。
///
/// `url` 恒为网关自身的分发端点（目标主机只连网关）；`sha256` 是裸 hex，
/// 与实际会被服务出去的那份制品同源，可直接嵌入 install.sh 用于校验。
#[derive(Debug, Clone)]
pub struct AgentPackageSource {
    pub url: String,
    pub sha256: String,
}

impl AgentPackageSource {
    /// 从某个本地制品文件构造来源（分发地址恒为网关端点）。
    ///
    /// `base` 是**生效的对外基址**（网关对外地址设置；未设置时由调用方传入
    /// `server.public_base_url`）。分发地址必须与安装命令里给出的地址同源，
    /// 否则目标主机拿到的是一个连不上的网关地址。
    pub fn from_local_file(
        config: &AdminConfig,
        base: &str,
        platform: &str,
        path: PathBuf,
    ) -> Result<Self, String> {
        Ok(Self {
            url: config.agent_package_url_at(base, platform),
            sha256: file_sha256_hex(&path)?,
        })
    }
}

/// 生效的本地制品路径：**只有**管理面录入过、且缓存的副本还在时才有值。
///
/// 返回 `None` = 没有可用的安装包（从未录入、或录过的副本已不在）—— 不报错，
/// 由调用方决定怎么提示（安装/分发端点会明确拒绝）。
///
/// 为什么不再有「配置里的内置包」这个回落：安装包只能有一个来源（管理面录入那份），
/// 否则又会回到「分发地址认管理面、校验摘要认配置文件」那种矛盾。
///
/// 读设置失败同样只回落为「没有包」并留下告警 —— 与「安装端点不该因为管理面的一次读失败
/// 而整体不可用」的取舍一致。
pub async fn effective_package_path(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    platform: &str,
) -> Option<PathBuf> {
    let cached = config.install_package_cache_path(platform);
    match store.get_agent_install_package(platform).await {
        Ok(Some(_)) if cached.is_file() => Some(cached),
        Ok(_) => None,
        Err(err) => {
            log::warn!("warning: failed to read agent install package address: {err}");
            None
        }
    }
}

/// 解析当前生效的安装包来源（分发地址 + 同源摘要）。
///
/// `base` 是生效的对外基址，见 [`AgentPackageSource::from_local_file`]。
pub async fn resolve_agent_package(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    base: &str,
    platform: &str,
) -> Result<AgentPackageSource, String> {
    let Some(path) = effective_package_path(config, store, platform).await else {
        return Err(format!(
            "平台 {platform} 没有可用的 agent 安装包：管理面未录入来源，或录入的副本已不在 —— 到「安装包」页看一眼（重新录入会重新拉取）"
        ));
    };
    AgentPackageSource::from_local_file(config, base, platform, path)
}

/// 解析**全部已录入平台**的安装包来源（签发安装代码时组多平台 bundle 用）。
///
/// 只列「记录在案且缓存副本仍在」的平台；某个平台的副本丢了就跳过（只记告警），
/// 不让一个坏平台把整份安装代码弄成不可用。
pub async fn resolve_agent_platform_packages(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    base: &str,
) -> Result<Vec<(String, AgentPackageSource)>, String> {
    let settings = store
        .list_agent_install_package_addresses()
        .await
        .map_err(|err| format!("failed to list agent install packages: {err}"))?;
    let mut resolved = Vec::new();
    for setting in settings {
        let platform = setting.address_id;
        match effective_package_path(config, store, &platform).await {
            Some(path) => {
                resolved.push((
                    platform.clone(),
                    AgentPackageSource::from_local_file(config, base, &platform, path)?,
                ));
            }
            None => log::warn!(
                "warning: recorded agent install package for platform {platform} has no cached copy; skipped"
            ),
        }
    }
    Ok(resolved)
}

/// 一次录入的完整产物：单例缓存与按条副本都已落盘，并已解析出包身份。
#[derive(Debug, Clone)]
pub struct CachedInstallPackage {
    /// 裸 hex sha256（不带 `sha256:` 前缀）。
    pub sha256: String,
    /// 内容寻址 id：`pkg-<sha256 前 16 位>`。
    pub package_id: String,
    /// 网关自己存的那份副本路径。
    pub cached_path: PathBuf,
    /// 包内目录名解析出的版本/架构（解析不出为空串）。
    pub version: String,
    pub arch: String,
}

/// 已经取到并校验过、但**尚未落缓存**的包。
///
/// 拆出这一步是为了让调用方在写缓存**之前**做兼容性检查：不兼容的包不能先覆盖
/// `/api/v1/agent/packages/current` 的那份缓存，否则被拒的包仍会被 agent 安装到。
#[derive(Debug, Clone)]
pub struct VerifiedInstallPackage {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub package_id: String,
    pub version: String,
    pub arch: String,
    pub compat: Option<wist_release::compat::CompatManifest>,
}

/// 取包 + 校验摘要 + 解析身份/兼容声明；**不写任何缓存**。
/// 识别 wist-hub 稳定下载链：带 Bearer 令牌请求 Hub（302 后去令牌）。
/// 预签名 URL / 普通链接 / 本机路径仍走共享 crate 的同一条读取通道。
pub async fn fetch_verified_package_with_hub(
    source: &str,
    expected_sha256: Option<&str>,
    hub: Option<&crate::infra::HubConfig>,
) -> Result<VerifiedInstallPackage, PackageFetchError> {
    let (bytes, sha256) = match hub.filter(|hub| crate::infra::hub_url_matches(hub, source)) {
        Some(hub) => {
            let bytes = crate::infra::read_hub_source(
                hub,
                source,
                wist_release::package::MAX_PACKAGE_BYTES,
                wist_release::package::FETCH_TIMEOUT,
            )
            .await?;
            let actual = wist_release::package::sha256_hex_bytes(&bytes);
            if let Some(expected) = expected_sha256 {
                let expected_hex =
                    wist_release::package::parse_digest(expected).map_err(|detail| {
                        PackageFetchError::DigestMismatch(format!(
                            "expected sha256 is malformed: {detail}"
                        ))
                    })?;
                if actual != expected_hex {
                    return Err(PackageFetchError::DigestMismatch(format!(
                        "artifact sha256 mismatch: expected {expected_hex} got {actual}"
                    )));
                }
            }
            (bytes, actual)
        }
        None => read_verified_source(source, expected_sha256).await?,
    };
    let package_id = package_id_for_sha256(&sha256);
    let (mut version, mut arch) = read_package_identity(&bytes);
    // Windows 制品（zip）：wist-release 的身份解析只认 tar；zip 由本模块补上，口径一致
    // （顶层目录名必须切出版本 + 已知 target-triple）。
    if version.is_empty()
        && arch.is_empty()
        && let Some((zip_version, zip_arch)) = read_zip_identity(&bytes)
    {
        version = zip_version;
        arch = zip_arch;
    }
    let mut compat = wist_release::compat::read_manifest_from_tar(&bytes);
    if compat.is_none() {
        compat = read_zip_compat(&bytes);
    }
    Ok(VerifiedInstallPackage {
        bytes,
        sha256,
        package_id,
        version,
        arch,
        compat,
    })
}

/// zip 包的顶层目录名 → `(version, arch)`。
///
/// 命名解析复用 `wist-release` 的口径（把目录名当"来源名"传进去），并和 tar 一样要求
/// 版本与 target-triple 都切得出来；读不出返回 `None`。
fn read_zip_identity(bytes: &[u8]) -> Option<(String, String)> {
    if !bytes.starts_with(b"PK\x03\x04") {
        return None;
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
    let entry = archive.by_index(0).ok()?;
    // 正常 zip 用 `/` 分隔；个别 Windows 打包工具会写 `\`，两种都认。
    let name = entry.name().replace('\\', "/");
    let dir = name
        .split('/')
        .find(|part| !part.is_empty() && *part != ".")?;
    let (version, arch) = wist_release::package::read_package_identity(dir, bytes);
    if version.is_empty() || arch.is_empty() {
        return None;
    }
    Some((version, arch))
}

/// 从 zip 包读 `compat.json`：只看包根或第一层目录下，行为与 tar 口径一致。
fn read_zip_compat(bytes: &[u8]) -> Option<wist_release::compat::CompatManifest> {
    if !bytes.starts_with(b"PK\x03\x04") {
        return None;
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
    let mut best: Option<(usize, wist_release::compat::CompatManifest)> = None;
    for index in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(index) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let path = entry.name().replace('\\', "/");
        let name = path.rsplit('/').next().unwrap_or("");
        if !wist_release::compat::COMPAT_MANIFEST_FILES.contains(&name) {
            continue;
        }
        let depth = path.matches('/').count();
        if depth > 2 || entry.size() == 0 || entry.size() > 64 * 1024 {
            continue;
        }
        let mut text = String::new();
        if entry.read_to_string(&mut text).is_err() {
            continue;
        }
        let Ok(manifest) = serde_json::from_str::<wist_release::compat::CompatManifest>(&text)
        else {
            continue;
        };
        if best
            .as_ref()
            .map(|(best_depth, _)| depth < *best_depth)
            .unwrap_or(true)
        {
            best = Some((depth, manifest));
        }
    }
    best.map(|(_, manifest)| manifest)
}

/// 把已经校验过的包写入两份缓存（按平台的当前缓存 + 按条副本）。
pub fn cache_verified_package(
    config: &AdminConfig,
    platform: &str,
    verified: VerifiedInstallPackage,
) -> Result<CachedInstallPackage, PackageFetchError> {
    // 按平台的当前缓存：安装路径 /api/v1/agent/packages/current?platform= 从它分发。
    write_cache_to(
        &config.install_package_cache_path(platform),
        &verified.bytes,
    )?;
    let cached_path = config.install_package_history_path(&verified.package_id);
    write_cache_to(&cached_path, &verified.bytes)?;
    Ok(CachedInstallPackage {
        sha256: verified.sha256,
        package_id: verified.package_id,
        cached_path,
        version: verified.version,
        arch: verified.arch,
    })
}

pub(crate) fn write_cache_to(path: &Path, bytes: &[u8]) -> Result<(), PackageFetchError> {
    let dir = path.parent().ok_or_else(|| {
        PackageFetchError::SourceUnavailable(format!(
            "invalid package cache path {}",
            path.display()
        ))
    })?;
    std::fs::create_dir_all(dir).map_err(|err| {
        PackageFetchError::SourceUnavailable(format!(
            "failed to create package cache dir {}: {err}",
            dir.display()
        ))
    })?;
    // 先写临时文件再改名：拉取中途失败不会留下半截文件被当成有效缓存。
    let partial = path.with_extension("partial");
    std::fs::write(&partial, bytes).map_err(|err| {
        PackageFetchError::SourceUnavailable(format!(
            "failed to write package cache {}: {err}",
            partial.display()
        ))
    })?;
    std::fs::rename(&partial, path).map_err(|err| {
        PackageFetchError::SourceUnavailable(format!(
            "failed to activate package cache {}: {err}",
            path.display()
        ))
    })?;
    Ok(())
}

/// 文件 sha256（裸 hex）。
///
/// 按 (路径, mtime, 大小) 缓存：分发端点与签发安装代码都会用到摘要，而制品可能几十 MB，
/// 不能每次请求都整读一遍。
pub fn file_sha256_hex(path: &Path) -> Result<String, String> {
    let metadata = std::fs::metadata(path).map_err(|err| err.to_string())?;
    let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let len = metadata.len();
    let mut cache = PACKAGE_HASH_CACHE
        .lock()
        .map_err(|_| "package hash cache poisoned".to_string())?;
    if let Some(entry) = cache.as_ref()
        && entry.path == path
        && entry.modified == modified
        && entry.len == len
    {
        return Ok(entry.hash.clone());
    }
    let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
    let hash = bytes_sha256_hex(&bytes);
    *cache = Some(PackageHashCacheEntry {
        path: path.to_path_buf(),
        modified,
        len,
        hash: hash.clone(),
    });
    Ok(hash)
}

struct PackageHashCacheEntry {
    path: PathBuf,
    modified: SystemTime,
    len: u64,
    hash: String,
}

static PACKAGE_HASH_CACHE: Mutex<Option<PackageHashCacheEntry>> = Mutex::new(None);

// 包身份解析（顶层目录名 → version/arch，且要求已知 target-triple）已收进共享 crate
// `wist-release`（`read_binary_package_identity`，本模块在上面转出为 `read_package_identity`），
// 未知三元组表的唯一来源也在那里。

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wist-install-package-{label}-{}",
            std::process::id() as u64
                + std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn file_sha256_hex_matches_known_digest() {
        let dir = temp_dir("sha");
        let file = dir.join("pkg");
        std::fs::write(&file, b"abc").expect("write");
        // sha256("abc")
        assert_eq!(
            file_sha256_hex(&file).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn file_sha256_hex_cache_follows_content_change() {
        let dir = temp_dir("cache");
        let file = dir.join("pkg");
        std::fs::write(&file, b"abc").expect("write");
        let first = file_sha256_hex(&file).unwrap();
        // 同大小、不同内容：缓存必须靠 mtime 失效，否则会返回旧摘要。
        std::fs::write(&file, b"abd").expect("rewrite");
        let second = file_sha256_hex(&file).unwrap();
        assert_ne!(first, second, "cache must invalidate when the file changes");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn file_sha256_hex_cache_does_not_cross_paths() {
        let dir = temp_dir("cross");
        let a = dir.join("a");
        let b = dir.join("b");
        std::fs::write(&a, b"abc").expect("write a");
        std::fs::write(&b, b"abd").expect("write b");
        let hash_a = file_sha256_hex(&a).unwrap();
        let hash_b = file_sha256_hex(&b).unwrap();
        assert_ne!(hash_a, hash_b, "cache must be keyed by path");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 把任意字节压成 gzip（构造「合法 gzip 但载荷不是 tar」的输入用）。
    fn gzip_of(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    /// 构造一个 gzip 包住的 tar：按顺序写入 `(归档内路径, 内容)` 若干条目。
    fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, contents) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append_data(&mut header, *path, *contents)
                .expect("append tar entry");
        }
        gzip_of(&builder.into_inner().expect("finish tar"))
    }

    #[test]
    fn package_id_for_sha256_is_stable_prefixed_and_digest_sized() {
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = package_id_for_sha256(digest);
        assert_eq!(id, "pkg-0123456789abcdef");
        assert!(id.starts_with("pkg-"));
        assert_eq!(id.len(), "pkg-".len() + 16);
        // 同一 sha256 两次得到同一 id（幂等，内容寻址的前提）。
        assert_eq!(package_id_for_sha256(digest), id);

        // 不同 sha256 得到不同 id。
        let other = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        assert_ne!(package_id_for_sha256(other), id);
        assert_eq!(package_id_for_sha256(other), "pkg-fedcba9876543210");
    }

    #[test]
    fn read_package_identity_returns_empty_for_non_tar_gzip() {
        // 合法 gzip，但载荷不是 tar：读不出身份，不 panic、留空。
        assert_eq!(
            read_package_identity(&gzip_of(b"this is not a tar archive")),
            (String::new(), String::new())
        );
    }

    #[test]
    fn read_package_identity_returns_empty_for_plain_dot_entry() {
        // 顶层条目就是 `./`：取不到普通段 → 留空（不 panic）。
        let bytes = tar_gz(&[("./", b"")]);
        assert_eq!(
            read_package_identity(&bytes),
            (String::new(), String::new())
        );
    }

    #[test]
    fn read_package_identity_skips_leading_dot_slash() {
        // `./wist-agentd-…/…`：跳过 CurDir 段，仍能取到目录名。
        let bytes = tar_gz(&[(
            "./wist-agentd-1.2.3-x86_64-unknown-linux-gnu/wist-agentd",
            b"bin",
        )]);
        assert_eq!(
            read_package_identity(&bytes),
            ("1.2.3".to_string(), "x86_64-unknown-linux-gnu".to_string())
        );
    }

    #[test]
    fn read_package_identity_uses_only_the_first_entry() {
        // 两个条目：只看第一个（顶层目录名是哪个就报哪个）。
        let bytes = tar_gz(&[
            (
                "wist-agentd-1.2.3-x86_64-unknown-linux-gnu/wist-agentd",
                b"first",
            ),
            (
                "wist-agentd-9.9.9-aarch64-apple-darwin/wist-agentd",
                b"second",
            ),
        ]);
        assert_eq!(
            read_package_identity(&bytes),
            ("1.2.3".to_string(), "x86_64-unknown-linux-gnu".to_string())
        );
    }

    #[test]
    fn read_package_identity_reads_a_symlink_entry_name() {
        // 首个条目是符号链接：取其自身路径名即可，不跟随、不 panic。
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_mtime(0);
        builder
            .append_link(
                &mut header,
                "wist-agentd-1.2.3-x86_64-unknown-linux-gnu/wist-agentd",
                "..",
            )
            .expect("append symlink");
        let bytes = gzip_of(&builder.into_inner().expect("finish tar"));
        assert_eq!(
            read_package_identity(&bytes),
            ("1.2.3".to_string(), "x86_64-unknown-linux-gnu".to_string())
        );
    }

    #[test]
    fn read_package_identity_tolerates_absurd_declared_size() {
        // 头部声明的条目大小离谱（约 4 EiB）：只读头部取名，不按声明大小分配/读取，不 panic。
        let mut header = tar::Header::new_gnu();
        header
            .set_path("wist-agentd-1.2.3-x86_64-unknown-linux-gnu/")
            .expect("path");
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(1 << 62);
        header.set_mode(0o755);
        header.set_mtime(0);
        header.set_cksum();
        let bytes = gzip_of(header.as_bytes());
        assert_eq!(
            read_package_identity(&bytes),
            ("1.2.3".to_string(), "x86_64-unknown-linux-gnu".to_string())
        );
    }

    #[test]
    fn read_package_identity_handles_a_large_payload_package() {
        // 包里带一大块内容：只读首个条目的头部，不受体积影响。
        let big = vec![0u8; 4 * 1024 * 1024];
        let bytes = tar_gz(&[
            (
                "wist-agentd-1.2.3-x86_64-unknown-linux-gnu/README",
                b"readme",
            ),
            (
                "wist-agentd-1.2.3-x86_64-unknown-linux-gnu/wist-agentd",
                &big,
            ),
        ]);
        assert_eq!(
            read_package_identity(&bytes),
            ("1.2.3".to_string(), "x86_64-unknown-linux-gnu".to_string())
        );
    }

    #[test]
    fn read_package_identity_parses_prerelease_and_four_segment_versions() {
        assert_eq!(
            read_package_identity(&tar_gz(&[(
                "wist-agentd-0.2.0-beta.1-aarch64-apple-darwin/wist-agentd",
                b"x",
            )])),
            (
                "0.2.0-beta.1".to_string(),
                "aarch64-apple-darwin".to_string()
            )
        );
        assert_eq!(
            read_package_identity(&tar_gz(&[(
                "wist-agentd-1.2.3.4-x86_64-unknown-linux-gnu/wist-agentd",
                b"x",
            )])),
            (
                "1.2.3.4".to_string(),
                "x86_64-unknown-linux-gnu".to_string()
            )
        );
    }

    #[test]
    fn read_package_identity_returns_empty_for_unknown_triple() {
        // 三元组不认识：整体留空，而不是把版本错切出来。
        assert_eq!(
            read_package_identity(&tar_gz(&[(
                "wist-agentd-1.2.3-some-unknown-triple/wist-agentd",
                b"x",
            )])),
            (String::new(), String::new())
        );
        // 连 `-<triple>` 都没有（整名就是一个未知词）：同样留空。
        assert_eq!(
            read_package_identity(&tar_gz(&[("wist-agentd-1.2.3/wist-agentd", b"x")])),
            (String::new(), String::new())
        );
    }

    /// zip 包（Windows 制品）：读顶层目录名 + `compat.json`，与 tar 同口径。
    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            for (name, content) in entries {
                writer
                    .start_file(*name, zip::write::SimpleFileOptions::default())
                    .expect("zip start file");
                writer.write_all(content).expect("zip write");
            }
            writer.finish().expect("zip finish");
        }
        cursor.into_inner()
    }

    #[test]
    fn zip_package_identity_and_compat_are_read() {
        let zip = zip_of(&[
            (
                "wist-agentd-0.74.0-x86_64-pc-windows-msvc/compat.json",
                br#"{"component":"wist-agentd","requires":{"wist-gateway":">=0.92.0"}}"#,
            ),
            (
                "wist-agentd-0.74.0-x86_64-pc-windows-msvc/wist-agentd.exe",
                b"exe",
            ),
        ]);
        assert_eq!(
            read_zip_identity(&zip),
            Some(("0.74.0".to_string(), "x86_64-pc-windows-msvc".to_string()))
        );
        let compat = read_zip_compat(&zip).expect("zip compat.json");
        assert_eq!(compat.component, "wist-agentd");
        assert_eq!(
            compat.requires.get("wist-gateway").map(String::as_str),
            Some(">=0.92.0")
        );
        // 非 zip 字节不误判。
        assert!(read_zip_identity(b"not a zip").is_none());
        assert!(read_zip_compat(b"not a zip").is_none());
        // 反斜杠分隔的条目（部分 Windows 打包工具）也要能读出身份 / compat。
        let backslash = zip_of(&[
            (
                "wist-agentd-0.74.0-x86_64-pc-windows-msvc\\compat.json",
                br#"{"component":"wist-agentd"}"#,
            ),
            (
                "wist-agentd-0.74.0-x86_64-pc-windows-msvc\\wist-agentd.exe",
                b"exe",
            ),
        ]);
        assert_eq!(
            read_zip_identity(&backslash),
            Some(("0.74.0".to_string(), "x86_64-pc-windows-msvc".to_string()))
        );
        assert_eq!(
            read_zip_compat(&backslash).map(|manifest| manifest.component),
            Some("wist-agentd".to_string())
        );
    }
}
