//! 端点安全基线内容包（B2）：录入 / 验签 / 校验 / 存储 / 激活。
//!
//! 设计：`wist-agentd/docs/design/endpoint-security-baseline-design.md`
//! 实施：`wist-agentd/docs/design/endpoint-security-baseline-development-plan.md`
//!
//! 与 [`crate::app::knowledge`] 同一套生命周期（录入 ≠ 生效、内容寻址副本、切换留痕），
//! 差别：
//! - **强制验签**（未录入公钥直接拒绝导入，`baseline_signing_key_missing`）；
//!   公钥是**录入/中心同步**的信任锚（库内单例），不放在网关配置文件里；
//! - artifact 支持 `source = package | vendor`；`vendor` 仅允许官方 Sysmon zip，且必须与
//!   `windows/sysmon/sysmon.lock.json` 一致；
//! - 导入时把 artifact 内容写入 `<state>/baselines/content/<sha256>`，供后续 agent
//!   `:content` 下载（B3）与 poll 的 `available` 判断。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::infra::{AdminConfig, Store, StoredBaselinePackage};

/// 清单 schema（与 `wist-baseline/baseline.json` 一致）。
pub const PACKAGE_SCHEMA: &str = "wist.baseline/v1";
/// 包 id 前缀（内容寻址：`blp-<sha256 前 16 位>`）。
pub const PACKAGE_ID_PREFIX: &str = "blp";
/// 官方 Sysmon 下载地址（`source=vendor` 唯一允许的 URL）。
pub const OFFICIAL_SYSMON_ZIP_URL: &str = "https://download.sysinternals.com/files/Sysmon.zip";

/// recipe ↔ platform 闭集（与 agentd 实现、`wist-baseline/scripts/check_manifest.py` 对齐）。
pub const RECIPE_WINDOWS_SYSMON: &str = "windows_sysmon";
pub const RECIPE_LINUX_AUDIT: &str = "linux_audit";

pub const PLATFORM_WINDOWS: &str = "windows";
pub const PLATFORM_LINUX: &str = "linux";

/// windows_sysmon 配置必须包含的 Sysmon 规则标签（对应 Event ID 1/3/11/23）。
pub const REQUIRED_SYSMON_EVENTS: &[&str] = &[
    "ProcessCreate",
    "NetworkConnect",
    "FileCreate",
    "FileDelete",
];
/// linux_audit 规则必须包含的 key（agentd recipe 常量同口径）。
pub const REQUIRED_AUDIT_KEYS: &[&str] = &["wist_identity", "wist_exec"];

const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
const VENDOR_FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 16 * 1024;

pub const MAX_CONFIG_BYTES: u64 = 512 * 1024;
pub const MAX_RULES_BYTES: u64 = 256 * 1024;
pub const MAX_INSTALLER_BYTES: u64 = 32 * 1024 * 1024;

/// 包清单（`baseline.json`）——严格解析，字段与发布侧一致。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineManifest {
    pub schema: String,
    pub package_version: String,
    pub baselines: Vec<BaselineEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineEntry {
    pub id: String,
    pub platform: String,
    pub version: String,
    pub recipe: String,
    pub artifacts: Vec<BaselineArtifact>,
    #[serde(default)]
    pub requires: Option<BaselineRequires>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineRequires {
    pub tool: String,
    #[serde(default)]
    pub min_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineArtifact {
    pub role: String,
    /// `package`（包内文件）或 `vendor`（仅 windows_sysmon installer，官方 URL 锁定）。
    pub source: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_sha256: Option<String>,
}

impl BaselineManifest {
    /// 平台匹配的条目（B3 poll 直接用）。
    pub fn entries_for_platform(&self, platform: &str) -> Vec<&BaselineEntry> {
        self.baselines
            .iter()
            .filter(|entry| entry.platform == platform)
            .collect()
    }
}

/// 录入失败原因（稳稳定 code 映射见 [`Self::code`]）。
#[derive(Debug)]
pub enum BaselineRecordError {
    SourceInvalid(String),
    SourceUnavailable(String),
    SigningKeyMissing(String),
    DigestMismatch(String),
    ManifestInvalid(String),
    ContentInvalid(String),
    SignatureInvalid(String),
    Store(String),
}

impl BaselineRecordError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SourceInvalid(_) => "baseline_source_invalid",
            Self::SourceUnavailable(_) => "baseline_source_unavailable",
            Self::SigningKeyMissing(_) => "baseline_signing_key_missing",
            Self::DigestMismatch(_) => "baseline_sha256_mismatch",
            Self::ManifestInvalid(_) => "baseline_manifest_invalid",
            Self::ContentInvalid(_) => "baseline_content_invalid",
            Self::SignatureInvalid(_) => "baseline_signature_invalid",
            Self::Store(_) => "baseline_store_failed",
        }
    }
}

impl fmt::Display for BaselineRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceInvalid(message)
            | Self::SourceUnavailable(message)
            | Self::SigningKeyMissing(message)
            | Self::DigestMismatch(message)
            | Self::ManifestInvalid(message)
            | Self::ContentInvalid(message)
            | Self::SignatureInvalid(message)
            | Self::Store(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for BaselineRecordError {}

/// 内容寻址 id：`blp-<sha256 前 16 位>`（与知识库 `kbp-…` 同一份 `content_id` 逻辑）。
pub fn package_id_for_sha256(sha256_hex: &str) -> String {
    wist_release::package::content_id(PACKAGE_ID_PREFIX, sha256_hex)
}

/// 一次成功录入的产物。
#[derive(Debug, Clone)]
pub struct RecordedBaseline {
    pub package_id: String,
    pub sha256: String,
    pub package_version: String,
    pub cached_path: PathBuf,
    pub manifest: BaselineManifest,
    pub signed_by: String,
}

/// 校验链：来源 → 摘要 → 验签 → 安全解包 → manifest/内容校验 → 落盘 → artifact 入内容库 → 落库。
pub async fn record_package(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    source: &str,
    expected_sha256: Option<&str>,
    created_by: &str,
    created_at: &str,
) -> Result<RecordedBaseline, BaselineRecordError> {
    record_package_with_hub(
        config,
        store,
        source,
        expected_sha256,
        created_by,
        created_at,
        None,
    )
    .await
}

/// 同 [`record_package`]，但支持 wist-hub 稳定下载链（带 Bearer 令牌）及其 `.sig` 兄弟文件。
pub async fn record_package_with_hub(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    source: &str,
    expected_sha256: Option<&str>,
    created_by: &str,
    created_at: &str,
    hub: Option<&crate::infra::HubConfig>,
) -> Result<RecordedBaseline, BaselineRecordError> {
    let source = source.trim();
    if source.is_empty() {
        return Err(BaselineRecordError::SourceInvalid(
            "来源不能为空：给 https:// 链接或容器内绝对路径".to_string(),
        ));
    }
    if !source.starts_with("https://") && !source.starts_with('/') {
        return Err(BaselineRecordError::SourceInvalid(format!(
            "来源必须是 https:// 链接或**容器内**绝对路径（当前：{source}）\
             —— 网关跑在容器里，读不到宿主路径"
        )));
    }
    let bytes = read_source(source, MAX_PACKAGE_BYTES, FETCH_TIMEOUT, hub)
        .await
        .map_err(BaselineRecordError::SourceUnavailable)?;
    let sha256 = crate::infra::bytes_sha256_hex(&bytes);
    if let Some(expected) = expected_sha256
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let expected_hex = expected
            .strip_prefix("sha256:")
            .unwrap_or(expected)
            .to_ascii_lowercase();
        if expected_hex != sha256 {
            return Err(BaselineRecordError::DigestMismatch(format!(
                "基线包 sha256 不一致：期望 {expected_hex}，实际 {sha256}"
            )));
        }
    }

    // baseline 强制验签：信任锚由管理面录入或中心同步（`baseline_trust_anchor`），
    // 不放进网关配置文件。
    let anchor = store.baseline_trust_anchor().await.map_err(|err| {
        BaselineRecordError::Store(format!("读取基线验签公钥失败：{}", err.display_chain()))
    })?;
    let anchor = anchor.ok_or_else(|| {
        BaselineRecordError::SigningKeyMissing(
            "尚未录入基线验签公钥：请到管理面「知识库 → 录入基线库」录入 wist-baseline 的公钥，\
             或由中心同步后再导入；基线会改终端系统配置，必须验签后才能导入"
                .to_string(),
        )
    })?;
    let public_key =
        crate::infra::parse_ed25519_public_key_pem(&anchor.public_key).map_err(|reason| {
            BaselineRecordError::SigningKeyMissing(format!(
                "已录入的基线验签公钥无法解析（{}…）：{reason} —— 请重新录入",
                anchor.fingerprint
            ))
        })?;
    let signature = read_signature(source, hub).await?;
    if !crate::infra::verify_ed25519(&public_key, sha256.as_bytes(), &signature) {
        return Err(BaselineRecordError::SignatureInvalid(format!(
            "签名验不过：{source}.sig 与 {source} 的 sha256（{sha256}）对不上 —— \
             包被动过，或签名不是这套发布私钥签的"
        )));
    }
    let signed_by = crate::infra::public_key_fingerprint(&public_key);

    let package_id = package_id_for_sha256(&sha256);
    let staging = config.baseline_dir().join(format!(".staging-{package_id}"));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|err| {
        BaselineRecordError::SourceUnavailable(format!(
            "创建临时目录失败 {}：{err}",
            staging.display()
        ))
    })?;

    let validated = validate_or_cleanup(&bytes, &staging);
    let (package_root, manifest) = match validated {
        Ok(value) => value,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(err);
        }
    };

    // 原子换入 `<state>/baselines/packages/<package_id>/`（已有则替换，重复录入即修复）。
    let cached_path = config.baseline_package_dir(&package_id);
    if cached_path.exists() {
        std::fs::remove_dir_all(&cached_path).map_err(|err| {
            BaselineRecordError::SourceUnavailable(format!(
                "替换旧副本失败 {}：{err}",
                cached_path.display()
            ))
        })?;
    }
    if let Some(parent) = cached_path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            BaselineRecordError::SourceUnavailable(format!(
                "创建基线目录失败 {}：{err}",
                parent.display()
            ))
        })?;
    }
    std::fs::rename(&package_root, &cached_path).map_err(|err| {
        BaselineRecordError::SourceUnavailable(format!(
            "落盘失败 {} → {}：{err}",
            package_root.display(),
            cached_path.display()
        ))
    })?;
    let _ = std::fs::remove_dir_all(&staging);

    // artifact 入内容寻址库：package 来源直接读已校验文件；vendor 来源按配置决定是否拉取。
    for entry in &manifest.baselines {
        for artifact in &entry.artifacts {
            match artifact.source.as_str() {
                "package" => {
                    let rel = validate_relative_path(artifact.path.as_deref().unwrap_or(""))?;
                    let path = cached_path.join(&rel);
                    let bytes = std::fs::read(&path).map_err(|err| {
                        BaselineRecordError::ContentInvalid(format!(
                            "读取 artifact 失败 {}：{err}",
                            path.display()
                        ))
                    })?;
                    write_content(config, &artifact.sha256, &bytes)?;
                }
                "vendor" => {
                    if config.baseline_allow_vendor_installer_fetch {
                        if let Err(err) = fetch_vendor_artifact(config, artifact).await {
                            log::warn!(
                                "event=BaselineVendorFetchFailed baseline={} role={} url={} error={err}",
                                entry.id,
                                artifact.role,
                                artifact.url.as_deref().unwrap_or("")
                            );
                        }
                    } else {
                        log::info!(
                            "event=BaselineVendorFetchSkipped baseline={} role={} detail=\"allow_vendor_installer_fetch=false\"",
                            entry.id,
                            artifact.role
                        );
                    }
                }
                other => {
                    return Err(BaselineRecordError::ManifestInvalid(format!(
                        "{}/{}: 未知 source {other}",
                        entry.id, artifact.role
                    )));
                }
            }
        }
    }

    let manifest_json = serde_json::to_string(&manifest)
        .map_err(|err| BaselineRecordError::Store(format!("序列化 manifest 失败：{err}")))?;
    let row = StoredBaselinePackage {
        package_id: package_id.clone(),
        source: source.to_string(),
        package_sha256: format!("sha256:{sha256}"),
        package_version: manifest.package_version.clone(),
        manifest_json,
        signed_by: signed_by.clone(),
        cached_path: cached_path.to_string_lossy().to_string(),
        created_by: created_by.to_string(),
        created_at: created_at.to_string(),
    };
    store
        .upsert_baseline_package(&row)
        .await
        .map_err(|err| BaselineRecordError::Store(format!("落库失败：{}", err.display_chain())))?;

    Ok(RecordedBaseline {
        package_id,
        sha256,
        package_version: manifest.package_version.clone(),
        cached_path,
        manifest,
        signed_by,
    })
}

fn validate_or_cleanup(
    bytes: &[u8],
    staging: &Path,
) -> Result<(PathBuf, BaselineManifest), BaselineRecordError> {
    unpack_into(bytes, staging)?;
    let package_root = locate_package_root(staging).ok_or_else(|| {
        BaselineRecordError::ManifestInvalid(format!(
            "包内找不到 baseline.json（顶层一层目录应为 `wist-baseline-<版本>/`）：{}",
            staging.display()
        ))
    })?;
    let manifest = validate_package_dir(&package_root)?;
    if package_root != staging {
        let expected_dir = format!("wist-baseline-{}", manifest.package_version);
        let actual_dir = package_root
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if actual_dir != expected_dir {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "顶层目录名 {actual_dir:?} 与 manifest.package_version 不一致（应为 {expected_dir:?}）"
            )));
        }
    }
    Ok((package_root, manifest))
}

/// 激活前重验副本（文件在盘上可能被改过）：只校验包内文件与 manifest 一致。
pub fn verify_package_copy(
    config: &AdminConfig,
    package_id: &str,
) -> Result<BaselineManifest, BaselineRecordError> {
    let dir = config.baseline_package_dir(package_id);
    if !dir.is_dir() {
        return Err(BaselineRecordError::ContentInvalid(format!(
            "基线包副本不在：{}",
            dir.display()
        )));
    }
    validate_package_dir(&dir)
}

/// 校验一个已解开的包目录（根 = 含 `baseline.json` 的那一层）。
pub fn validate_package_dir(package_root: &Path) -> Result<BaselineManifest, BaselineRecordError> {
    let manifest_path = package_root.join("baseline.json");
    let text = std::fs::read_to_string(&manifest_path).map_err(|err| {
        BaselineRecordError::ManifestInvalid(format!("读 baseline.json 失败：{err}"))
    })?;
    let manifest: BaselineManifest = serde_json::from_str(&text).map_err(|err| {
        BaselineRecordError::ManifestInvalid(format!("baseline.json 解析失败：{err}"))
    })?;
    validate_manifest(&manifest, package_root)?;
    Ok(manifest)
}

fn validate_manifest(
    manifest: &BaselineManifest,
    package_root: &Path,
) -> Result<(), BaselineRecordError> {
    if manifest.schema != PACKAGE_SCHEMA {
        return Err(BaselineRecordError::ManifestInvalid(format!(
            "schema 必须为 {PACKAGE_SCHEMA}（当前：{}）",
            manifest.schema
        )));
    }
    if manifest.package_version.trim().is_empty() {
        return Err(BaselineRecordError::ManifestInvalid(
            "package_version 不能为空".to_string(),
        ));
    }
    if manifest.baselines.is_empty() {
        return Err(BaselineRecordError::ManifestInvalid(
            "baselines 不能为空".to_string(),
        ));
    }
    let mut seen_ids = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    for entry in &manifest.baselines {
        if entry.id.trim().is_empty() {
            return Err(BaselineRecordError::ManifestInvalid(
                "baseline id 不能为空".to_string(),
            ));
        }
        if !seen_ids.insert(entry.id.clone()) {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "baseline id 重复：{}",
                entry.id
            )));
        }
        let expected_platform = match entry.recipe.as_str() {
            RECIPE_WINDOWS_SYSMON => PLATFORM_WINDOWS,
            RECIPE_LINUX_AUDIT => PLATFORM_LINUX,
            other => {
                return Err(BaselineRecordError::ManifestInvalid(format!(
                    "{}: 未知 recipe {other}",
                    entry.id
                )));
            }
        };
        if entry.platform != expected_platform {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "{}: recipe {} 只支持平台 {expected_platform}（当前 {}）",
                entry.id, entry.recipe, entry.platform
            )));
        }
        if entry.version.trim().is_empty() {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "{}: version 不能为空",
                entry.id
            )));
        }
        if entry.artifacts.is_empty() {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "{}: artifacts 不能为空",
                entry.id
            )));
        }
        let allowed_roles: &[&str] = match entry.recipe.as_str() {
            RECIPE_WINDOWS_SYSMON => &["installer", "config"],
            RECIPE_LINUX_AUDIT => &["rules"],
            _ => &[],
        };
        let mut roles = BTreeSet::new();
        for artifact in &entry.artifacts {
            if !allowed_roles.contains(&artifact.role.as_str()) {
                return Err(BaselineRecordError::ManifestInvalid(format!(
                    "{}/{}: 未知 role（recipe {} 允许：{}）",
                    entry.id,
                    artifact.role,
                    entry.recipe,
                    allowed_roles.join(" / ")
                )));
            }
            roles.insert(artifact.role.clone());
            if artifact.size == 0 {
                return Err(BaselineRecordError::ManifestInvalid(format!(
                    "{}/{}: size 不能为 0",
                    entry.id, artifact.role
                )));
            }
            let limit = match artifact.role.as_str() {
                "config" => MAX_CONFIG_BYTES,
                "rules" => MAX_RULES_BYTES,
                "installer" => MAX_INSTALLER_BYTES,
                _ => MAX_CONFIG_BYTES,
            };
            if artifact.size > limit {
                return Err(BaselineRecordError::ManifestInvalid(format!(
                    "{}/{}: size {} 超过上限 {limit}",
                    entry.id, artifact.role, artifact.size
                )));
            }
            if !is_sha256_hex(&artifact.sha256) {
                return Err(BaselineRecordError::ManifestInvalid(format!(
                    "{}/{}: sha256 非法（必须 64 位小写 hex）",
                    entry.id, artifact.role
                )));
            }
            match artifact.source.as_str() {
                "package" => {
                    let rel_text = artifact.path.as_deref().ok_or_else(|| {
                        BaselineRecordError::ManifestInvalid(format!(
                            "{}/{}: source=package 缺少 path",
                            entry.id, artifact.role
                        ))
                    })?;
                    let rel = validate_relative_path(rel_text)?;
                    let key = rel.to_string_lossy().to_string();
                    if !seen_paths.insert(key.clone()) {
                        return Err(BaselineRecordError::ManifestInvalid(format!(
                            "artifact path 重复：{key}"
                        )));
                    }
                    let file_path = package_root.join(&rel);
                    let bytes = std::fs::read(&file_path).map_err(|err| {
                        BaselineRecordError::ManifestInvalid(format!(
                            "{}/{}: 读不到 {key}：{err}",
                            entry.id, artifact.role
                        ))
                    })?;
                    if bytes.len() as u64 != artifact.size {
                        return Err(BaselineRecordError::ManifestInvalid(format!(
                            "{}/{}: size 不符（声明 {}，实际 {}）",
                            entry.id,
                            artifact.role,
                            artifact.size,
                            bytes.len()
                        )));
                    }
                    let actual_sha = crate::infra::bytes_sha256_hex(&bytes);
                    if actual_sha != artifact.sha256 {
                        return Err(BaselineRecordError::ManifestInvalid(format!(
                            "{}/{}: sha256 不符（声明 {}，实际 {actual_sha}）",
                            entry.id, artifact.role, artifact.sha256
                        )));
                    }
                    match artifact.role.as_str() {
                        "config" => validate_sysmon_config(&bytes).map_err(|message| {
                            BaselineRecordError::ContentInvalid(format!(
                                "{}/config: {message}",
                                entry.id
                            ))
                        })?,
                        "rules" => validate_audit_rules(&bytes).map_err(|message| {
                            BaselineRecordError::ContentInvalid(format!(
                                "{}/rules: {message}",
                                entry.id
                            ))
                        })?,
                        _ => {}
                    }
                }
                "vendor" => {
                    if entry.recipe != RECIPE_WINDOWS_SYSMON || artifact.role != "installer" {
                        return Err(BaselineRecordError::ManifestInvalid(format!(
                            "{}/{}: 只有 windows_sysmon 的 installer 可以是 vendor 来源",
                            entry.id, artifact.role
                        )));
                    }
                    if artifact.url.as_deref() != Some(OFFICIAL_SYSMON_ZIP_URL) {
                        return Err(BaselineRecordError::ManifestInvalid(format!(
                            "{}/{}: vendor url 只允许 {OFFICIAL_SYSMON_ZIP_URL}",
                            entry.id, artifact.role
                        )));
                    }
                    if artifact.version.as_deref().unwrap_or("").is_empty()
                        || artifact.executable.as_deref().unwrap_or("").is_empty()
                        || artifact
                            .executable_sha256
                            .as_deref()
                            .unwrap_or("")
                            .is_empty()
                    {
                        return Err(BaselineRecordError::ManifestInvalid(format!(
                            "{}/{}: vendor artifact 缺少 version / executable / executable_sha256",
                            entry.id, artifact.role
                        )));
                    }
                    validate_sysmon_lock(package_root, artifact, &entry.id)?;
                }
                other => {
                    return Err(BaselineRecordError::ManifestInvalid(format!(
                        "{}/{}: 未知 source {other}",
                        entry.id, artifact.role
                    )));
                }
            }
        }
        match entry.recipe.as_str() {
            RECIPE_WINDOWS_SYSMON if !roles.contains("config") => {
                return Err(BaselineRecordError::ManifestInvalid(format!(
                    "{}: windows_sysmon 必须包含 config artifact",
                    entry.id
                )));
            }
            RECIPE_LINUX_AUDIT if !roles.contains("rules") => {
                return Err(BaselineRecordError::ManifestInvalid(format!(
                    "{}: linux_audit 必须包含 rules artifact",
                    entry.id
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// vendor artifact 必须与包内 `windows/sysmon/sysmon.lock.json` 一致。
fn validate_sysmon_lock(
    package_root: &Path,
    artifact: &BaselineArtifact,
    baseline_id: &str,
) -> Result<(), BaselineRecordError> {
    let lock_path = package_root.join("windows/sysmon/sysmon.lock.json");
    let text = std::fs::read_to_string(&lock_path).map_err(|err| {
        BaselineRecordError::ManifestInvalid(format!(
            "{baseline_id}: vendor artifact 缺少 windows/sysmon/sysmon.lock.json：{err}"
        ))
    })?;
    let lock: serde_json::Value = serde_json::from_str(&text).map_err(|err| {
        BaselineRecordError::ManifestInvalid(format!(
            "{baseline_id}: sysmon.lock.json 解析失败：{err}"
        ))
    })?;
    let check_eq = |label: &str,
                    manifest_value: &serde_json::Value,
                    lock_value: Option<&serde_json::Value>| {
        if Some(manifest_value) != lock_value {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "{baseline_id}: installer.{label} 与 sysmon.lock.json 不一致"
            )));
        }
        Ok(())
    };
    check_eq(
        "url",
        &serde_json::Value::String(artifact.url.clone().unwrap_or_default()),
        lock.get("url"),
    )?;
    check_eq(
        "sha256",
        &serde_json::Value::String(artifact.sha256.clone()),
        lock.get("sha256"),
    )?;
    check_eq(
        "size",
        &serde_json::Value::from(artifact.size),
        lock.get("size"),
    )?;
    check_eq(
        "version",
        &serde_json::Value::String(artifact.version.clone().unwrap_or_default()),
        lock.get("version"),
    )?;
    let executable = artifact.executable.clone().unwrap_or_default();
    let executable_entry = lock
        .get("executables")
        .and_then(|value| value.get(&executable));
    let Some(expected_sha) = executable_entry.and_then(|value| value.get("sha256")) else {
        return Err(BaselineRecordError::ManifestInvalid(format!(
            "{baseline_id}: executable {executable} 不在 sysmon.lock.json executables 中"
        )));
    };
    if expected_sha.as_str() != artifact.executable_sha256.as_deref() {
        return Err(BaselineRecordError::ManifestInvalid(format!(
            "{baseline_id}: installer.executable_sha256 与 sysmon.lock.json 不一致"
        )));
    }
    Ok(())
}

fn validate_relative_path(path: &str) -> Result<PathBuf, BaselineRecordError> {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') || path.contains('\\') {
        return Err(BaselineRecordError::ManifestInvalid(format!(
            "artifact path 非法（需 POSIX 相对路径）：{path}"
        )));
    }
    let mut out = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            Component::Normal(part) => out.push(part),
            _ => {
                return Err(BaselineRecordError::ManifestInvalid(format!(
                    "artifact path 非法（不允许 . / ..）：{path}"
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(BaselineRecordError::ManifestInvalid(format!(
            "artifact path 为空：{path}"
        )));
    }
    Ok(out)
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// `windows_sysmon` 配置静态校验（完整 XML 校验在 agentd；网关挡住明显坏包）。
pub fn validate_sysmon_config(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!(
            "配置过大：{} 字节（上限 {MAX_CONFIG_BYTES}）",
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|err| format!("不是合法 UTF-8：{err}"))?;
    let lower = text.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err("禁止 DOCTYPE / ENTITY".to_string());
    }
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let body = if trimmed.starts_with("<?xml") {
        match trimmed.find("?>") {
            Some(index) => trimmed[index + 2..].trim_start(),
            None => trimmed,
        }
    } else {
        trimmed
    };
    if !starts_with_tag(body, "Sysmon") {
        return Err("根元素必须是 Sysmon".to_string());
    }
    if !body.contains("schemaversion") {
        return Err("缺少 schemaversion 属性".to_string());
    }
    for tag in REQUIRED_SYSMON_EVENTS {
        if !contains_tag(body, tag) {
            return Err(format!("缺少必需事件规则 {tag}"));
        }
    }
    Ok(())
}

/// `linux_audit` 规则静态校验（与 `wist-baseline/scripts/check_manifest.py`、agentd recipe 同口径）。
pub fn validate_audit_rules(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() as u64 > MAX_RULES_BYTES {
        return Err(format!(
            "规则过大：{} 字节（上限 {MAX_RULES_BYTES}）",
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|err| format!("不是合法 UTF-8：{err}"))?;
    let mut keys = BTreeSet::new();
    let mut rule_count = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        rule_count += 1;
        if !trimmed.starts_with('-') {
            return Err(format!("规则行必须以 '-' 开头：{trimmed}"));
        }
        if trimmed.contains("/var/log/audit/audit.log") {
            return Err("禁止监视 /var/log/audit/audit.log（会形成读日志反馈环）".to_string());
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        for (index, token) in tokens.iter().enumerate() {
            if *token == "-D" {
                return Err(format!("禁止 -D（会清空既有规则）：{trimmed}"));
            }
            if *token == "-e" {
                return Err(format!("禁止 -e（不可变/开关设置）：{trimmed}"));
            }
            if *token == "-k" {
                if let Some(key) = tokens.get(index + 1) {
                    keys.insert((*key).to_string());
                }
            }
        }
    }
    if rule_count == 0 {
        return Err("没有任何审计规则".to_string());
    }
    for key in REQUIRED_AUDIT_KEYS {
        if !keys.contains(*key) {
            return Err(format!("缺少必需 key {key}"));
        }
    }
    Ok(())
}

fn starts_with_tag(text: &str, tag: &str) -> bool {
    let Some(rest) = text.strip_prefix('<') else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(tag) else {
        return false;
    };
    rest.chars()
        .next()
        .is_none_or(|ch| ch.is_whitespace() || ch == '>' || ch == '/')
}

fn contains_tag(text: &str, tag: &str) -> bool {
    let needle = format!("<{tag}");
    let bytes = text.as_bytes();
    let mut offset = 0;
    while let Some(pos) = text[offset..].find(&needle) {
        let after_index = offset + pos + needle.len();
        let ok = bytes
            .get(after_index)
            .is_none_or(|byte| byte.is_ascii_whitespace() || *byte == b'>' || *byte == b'/');
        if ok {
            return true;
        }
        offset = after_index;
    }
    false
}

/// 读来源字节：与知识库同口径（`https://` / 容器内绝对路径）；分类为来源不可用。
/// 命中 Hub 稳定下载链时带 Bearer 令牌请求 Hub（302 后去令牌）。
async fn read_source(
    source: &str,
    limit: u64,
    timeout: Duration,
    hub: Option<&crate::infra::HubConfig>,
) -> Result<Vec<u8>, String> {
    match crate::infra::read_source_if_hub(hub, source, limit, timeout).await {
        Some(result) => result.map_err(|err| err.to_string()),
        None => wist_release::package::read_source_within(source, limit, timeout)
            .await
            .map_err(|err| err.to_string()),
    }
}

async fn read_signature(
    source: &str,
    hub: Option<&crate::infra::HubConfig>,
) -> Result<Vec<u8>, BaselineRecordError> {
    use base64::Engine as _;

    // Hub 稳定链的签名是 `?query` 之前的同名 `.sig` 兄弟地址（还要带同一串查询参数）。
    let path = hub
        .and_then(|hub| crate::infra::hub_signature_url(hub, source))
        .unwrap_or_else(|| format!("{source}.sig"));
    let bytes = read_source(&path, MAX_SIGNATURE_BYTES, FETCH_TIMEOUT, hub)
        .await
        .map_err(|message| {
            BaselineRecordError::SignatureInvalid(format!(
                "{message}（baseline 强制验签，必须提供 `<来源>.sig`）"
            ))
        })?;
    let text = String::from_utf8(bytes)
        .map_err(|err| BaselineRecordError::SignatureInvalid(format!("{path} 不是文本：{err}")))?;
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|err| {
            BaselineRecordError::SignatureInvalid(format!("{path} 不是合法 base64：{err}"))
        })
}

/// 安全解包：只接受普通文件/目录，拒绝绝对路径、`..`、链接。
fn unpack_into(bytes: &[u8], staging: &Path) -> Result<(), BaselineRecordError> {
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive.entries().map_err(|err| {
        BaselineRecordError::ManifestInvalid(format!("解包失败（期望 tar.gz 制品）：{err}"))
    })?;
    for entry in entries {
        let mut entry = entry
            .map_err(|err| BaselineRecordError::ManifestInvalid(format!("解包条目失败：{err}")))?;
        let path = entry
            .path()
            .map_err(|err| {
                BaselineRecordError::ManifestInvalid(format!("解包条目路径非法：{err}"))
            })?
            .into_owned();
        let mut safe = true;
        for component in path.components() {
            match component {
                Component::Normal(_) | Component::CurDir => {}
                _ => {
                    safe = false;
                    break;
                }
            }
        }
        if !safe || path.is_absolute() {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "包内路径非法：{}",
                path.display()
            )));
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "包内不允许链接条目：{}",
                path.display()
            )));
        }
        if !entry_type.is_dir() && !entry_type.is_file() {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "包内不允许特殊条目：{}",
                path.display()
            )));
        }
        let unpacked = entry
            .unpack_in(staging)
            .map_err(|err| BaselineRecordError::ManifestInvalid(format!("解包写入失败：{err}")))?;
        if !unpacked {
            return Err(BaselineRecordError::ManifestInvalid(format!(
                "解包路径越界：{}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn locate_package_root(staging: &Path) -> Option<PathBuf> {
    if staging.join("baseline.json").is_file() {
        return Some(staging.to_path_buf());
    }
    let mut entries = std::fs::read_dir(staging).ok()?;
    let children: Vec<_> = entries.by_ref().filter_map(Result::ok).collect();
    if children.len() != 1 {
        return None;
    }
    let child = children.into_iter().next()?.path();
    child.join("baseline.json").is_file().then_some(child)
}

fn write_content(
    config: &AdminConfig,
    sha256_hex: &str,
    bytes: &[u8],
) -> Result<(), BaselineRecordError> {
    let dir = config.baseline_content_dir();
    std::fs::create_dir_all(&dir).map_err(|err| {
        BaselineRecordError::SourceUnavailable(format!(
            "创建基线内容目录失败 {}：{err}",
            dir.display()
        ))
    })?;
    let path = config.baseline_content_path(sha256_hex);
    if path.is_file() {
        return Ok(());
    }
    let temp = dir.join(format!(".{sha256_hex}.tmp-{}", std::process::id()));
    std::fs::write(&temp, bytes).map_err(|err| {
        BaselineRecordError::SourceUnavailable(format!("写基线内容失败 {}：{err}", temp.display()))
    })?;
    std::fs::rename(&temp, &path).map_err(|err| {
        let _ = std::fs::remove_file(&temp);
        BaselineRecordError::SourceUnavailable(format!(
            "落盘基线内容失败 {}：{err}",
            path.display()
        ))
    })?;
    Ok(())
}

/// 按 vendor 锁定拉取官方安装包并校验后写入内容库。
async fn fetch_vendor_artifact(
    config: &AdminConfig,
    artifact: &BaselineArtifact,
) -> Result<(), String> {
    let url = artifact.url.as_deref().unwrap_or("");
    if url != OFFICIAL_SYSMON_ZIP_URL {
        return Err(format!("vendor url 不在白名单：{url}"));
    }
    let bytes = read_source(url, MAX_INSTALLER_BYTES, VENDOR_FETCH_TIMEOUT, None)
        .await
        .map_err(|err| format!("拉取 vendor installer 失败：{err}"))?;
    if bytes.len() as u64 != artifact.size {
        return Err(format!(
            "vendor installer size 不符（期望 {}，实际 {}）",
            artifact.size,
            bytes.len()
        ));
    }
    let actual = crate::infra::bytes_sha256_hex(&bytes);
    if actual != artifact.sha256 {
        return Err(format!(
            "vendor installer sha256 不符（期望 {}，实际 {actual}）",
            artifact.sha256
        ));
    }
    write_content(config, &artifact.sha256, &bytes).map_err(|err| err.to_string())
}

/// 某个 artifact 的内容是否已经在内容库（B3 poll / 管理面视图使用）。
pub fn content_available(config: &AdminConfig, sha256_hex: &str) -> bool {
    config.baseline_content_path(sha256_hex).is_file()
}

/// 解析已落库的 manifest_json（给视图 / 后续 poll 使用；坏行返回 None）。
pub fn parse_stored_manifest(package: &StoredBaselinePackage) -> Option<BaselineManifest> {
    serde_json::from_str(&package.manifest_json).ok()
}

/// 汇总包内 artifact 可用性（管理面详情/列表使用）：sha → 内容库是否存在。
pub fn artifact_availability(
    config: &AdminConfig,
    manifest: &BaselineManifest,
) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for entry in &manifest.baselines {
        for artifact in &entry.artifacts {
            out.entry(artifact.sha256.clone())
                .or_insert_with(|| content_available(config, &artifact.sha256));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::SqliteStore;

    fn test_config(root: &Path) -> AdminConfig {
        crate::infra::config::config_for_tests(root)
    }

    async fn test_store() -> Arc<dyn Store> {
        Arc::new(
            SqliteStore::connect("sqlite::memory:")
                .await
                .expect("memory store"),
        )
    }

    async fn store_trust_anchor(
        store: &Arc<dyn Store>,
        signing: &crate::test_support::TestSigningKey,
    ) {
        let pem = std::fs::read_to_string(&signing.public_pem_path).expect("read public key");
        store
            .upsert_baseline_trust_anchor(&crate::infra::StoredBaselineTrustAnchor {
                public_key: pem.clone(),
                fingerprint: crate::infra::public_key_fingerprint(&signing.public_raw),
                source: "admin".to_string(),
                source_ref: String::new(),
                added_by: "tester".to_string(),
                added_at: "2026-12-30T00:00:00Z".to_string(),
            })
            .await
            .expect("store trust anchor");
    }

    async fn signed_valid_package(
        root: &Path,
        store: &Arc<dyn Store>,
    ) -> (PathBuf, crate::test_support::TestSigningKey) {
        let signing = crate::test_support::knowledge_signing_key(root);
        store_trust_anchor(store, &signing).await;
        let tarball = crate::test_support::baseline_package_tarball(root);
        crate::test_support::sign_knowledge_package(&tarball, &signing.private_key);
        (tarball, signing)
    }

    #[tokio::test]
    async fn records_signed_baseline_and_materializes_package_content() {
        let root = crate::test_support::unique_temp_dir("wist-baseline-record");
        let config = test_config(&root);
        let store = test_store().await;
        let (tarball, signing) = signed_valid_package(&root, &store).await;
        let bytes = std::fs::read(&tarball).expect("read tarball");
        let sha = crate::infra::bytes_sha256_hex(&bytes);
        let recorded = record_package(
            &config,
            &store,
            tarball.to_str().expect("path"),
            Some(&sha),
            "tester",
            "2026-12-30T00:00:00Z",
        )
        .await
        .expect("record signed package");
        assert_eq!(recorded.package_id, package_id_for_sha256(&sha));
        assert_eq!(recorded.package_version, "0.1.0-alpha");
        assert_eq!(recorded.manifest.baselines.len(), 2);
        let row = store
            .baseline_package(&recorded.package_id)
            .await
            .expect("read row")
            .expect("row exists");
        assert_eq!(
            row.signed_by,
            crate::infra::public_key_fingerprint(&signing.public_raw)
        );
        assert!(row.cached_path.ends_with(&recorded.package_id));
        // package 来源 artifact 已入内容库；vendor installer 默认不拉取。
        for entry in &recorded.manifest.baselines {
            for artifact in &entry.artifacts {
                let exists = content_available(&config, &artifact.sha256);
                if artifact.source == "package" {
                    assert!(exists, "{} should be materialized", artifact.role);
                } else {
                    assert!(!exists, "vendor installer must not be fetched by default");
                }
            }
        }
    }

    #[tokio::test]
    async fn refuses_import_when_signing_key_is_missing() {
        let root = crate::test_support::unique_temp_dir("wist-baseline-no-key");
        let config = test_config(&root);
        let store = test_store().await;
        let tarball = crate::test_support::baseline_package_tarball(&root);
        let bytes = std::fs::read(&tarball).expect("read tarball");
        let sha = crate::infra::bytes_sha256_hex(&bytes);
        let err = record_package(
            &config,
            &store,
            tarball.to_str().expect("path"),
            Some(&sha),
            "tester",
            "2026-12-30T00:00:00Z",
        )
        .await
        .expect_err("must refuse without signing key");
        assert_eq!(err.code(), "baseline_signing_key_missing");
    }

    #[tokio::test]
    async fn refuses_unsigned_and_tampered_signature() {
        let root = crate::test_support::unique_temp_dir("wist-baseline-signature");
        let config = test_config(&root);
        let store = test_store().await;
        let signing = crate::test_support::knowledge_signing_key(&root);
        store_trust_anchor(&store, &signing).await;
        let tarball = crate::test_support::baseline_package_tarball(&root);
        let bytes = std::fs::read(&tarball).expect("read tarball");
        let sha = crate::infra::bytes_sha256_hex(&bytes);
        let err = record_package(
            &config,
            &store,
            tarball.to_str().expect("path"),
            Some(&sha),
            "tester",
            "2026-12-30T00:00:00Z",
        )
        .await
        .expect_err("must refuse unsigned");
        assert_eq!(err.code(), "baseline_signature_invalid");

        let sig = crate::test_support::sign_knowledge_package(&tarball, &signing.private_key);
        let text = std::fs::read_to_string(&sig).expect("read sig");
        let mut chars: Vec<char> = text.trim().chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        std::fs::write(&sig, chars.into_iter().collect::<String>()).expect("write sig");
        let err = record_package(
            &config,
            &store,
            tarball.to_str().expect("path"),
            Some(&sha),
            "tester",
            "2026-12-30T00:00:00Z",
        )
        .await
        .expect_err("must refuse tampered signature");
        assert_eq!(err.code(), "baseline_signature_invalid");
    }

    #[tokio::test]
    async fn refuses_digest_mismatch() {
        let root = crate::test_support::unique_temp_dir("wist-baseline-digest");
        let config = test_config(&root);
        let store = test_store().await;
        let (tarball, _signing) = signed_valid_package(&root, &store).await;
        let err = record_package(
            &config,
            &store,
            tarball.to_str().expect("path"),
            Some(&"0".repeat(64)),
            "tester",
            "2026-12-30T00:00:00Z",
        )
        .await
        .expect_err("must refuse wrong digest");
        assert_eq!(err.code(), "baseline_sha256_mismatch");
    }

    #[tokio::test]
    async fn refuses_path_traversal_bad_xml_bad_rules_and_untrusted_vendor_url() {
        let root = crate::test_support::unique_temp_dir("wist-baseline-invalid");
        let config = test_config(&root);
        let store = test_store().await;
        let signing = crate::test_support::knowledge_signing_key(&root);
        store_trust_anchor(&store, &signing).await;

        async fn try_record(
            config: &AdminConfig,
            store: &Arc<dyn Store>,
            signing: &crate::test_support::TestSigningKey,
            tarball: PathBuf,
        ) -> BaselineRecordError {
            crate::test_support::sign_knowledge_package(&tarball, &signing.private_key);
            let bytes = std::fs::read(&tarball).expect("read tarball");
            let sha = crate::infra::bytes_sha256_hex(&bytes);
            record_package(
                config,
                store,
                tarball.to_str().expect("path"),
                Some(&sha),
                "tester",
                "2026-12-30T00:00:00Z",
            )
            .await
            .expect_err("expected validation failure")
        }

        // 路径穿越
        let tarball = crate::test_support::baseline_package_tarball_with(
            &root.join("traversal"),
            crate::test_support::TEST_BASELINE_SYSMON_CONFIG,
            crate::test_support::TEST_BASELINE_AUDIT_RULES,
            |manifest| {
                manifest["baselines"][0]["artifacts"][1]["path"] =
                    serde_json::json!("../sysmonconfig.xml");
            },
        );
        let err = try_record(&config, &store, &signing, tarball).await;
        assert_eq!(err.code(), "baseline_manifest_invalid");

        // 缺必需事件
        let tarball = crate::test_support::baseline_package_tarball_with(
            &root.join("bad-xml"),
            "<Sysmon schemaversion=\"4.90\"><EventFiltering><ProcessCreate onmatch=\"include\"/></EventFiltering></Sysmon>",
            crate::test_support::TEST_BASELINE_AUDIT_RULES,
            |_| {},
        );
        let err = try_record(&config, &store, &signing, tarball).await;
        assert_eq!(err.code(), "baseline_content_invalid");

        // 审计规则含 -D
        let tarball = crate::test_support::baseline_package_tarball_with(
            &root.join("bad-rules"),
            crate::test_support::TEST_BASELINE_SYSMON_CONFIG,
            "-D\n-w /etc/passwd -p wa -k wist_identity\n-k wist_exec\n",
            |_| {},
        );
        let err = try_record(&config, &store, &signing, tarball).await;
        assert_eq!(err.code(), "baseline_content_invalid");

        // vendor URL 不是官方地址
        let tarball = crate::test_support::baseline_package_tarball_with(
            &root.join("bad-vendor"),
            crate::test_support::TEST_BASELINE_SYSMON_CONFIG,
            crate::test_support::TEST_BASELINE_AUDIT_RULES,
            |manifest| {
                manifest["baselines"][0]["artifacts"][0]["url"] =
                    serde_json::json!("https://evil.example/Sysmon.zip");
            },
        );
        let err = try_record(&config, &store, &signing, tarball).await;
        assert_eq!(err.code(), "baseline_manifest_invalid");

        // vendor 与 sysmon.lock.json 不一致
        let tarball = crate::test_support::baseline_package_tarball_with(
            &root.join("bad-lock"),
            crate::test_support::TEST_BASELINE_SYSMON_CONFIG,
            crate::test_support::TEST_BASELINE_AUDIT_RULES,
            |manifest| {
                manifest["baselines"][0]["artifacts"][0]["executable_sha256"] =
                    serde_json::json!("c".repeat(64));
            },
        );
        let err = try_record(&config, &store, &signing, tarball).await;
        assert_eq!(err.code(), "baseline_manifest_invalid");
    }

    #[test]
    fn sysmon_config_requires_required_events_and_rejects_dtd() {
        let base = r#"<Sysmon schemaversion="4.90"><EventFiltering>
          <ProcessCreate onmatch="include"><Image condition="contains">:\</Image></ProcessCreate>
          <NetworkConnect onmatch="include"><Image condition="end with">\w3wp.exe</Image></NetworkConnect>
          <FileCreate onmatch="include"><TargetFilename condition="contains">\inetpub\wwwroot\</TargetFilename></FileCreate>
          <FileDelete onmatch="include"><TargetFilename condition="contains">\inetpub\wwwroot\</TargetFilename></FileDelete>
        </EventFiltering></Sysmon>"#;
        assert!(validate_sysmon_config(base.as_bytes()).is_ok());
        // FileDeleteDetected 不能顶替 FileDelete（事件 ID 23）
        let wrong = base.replace("<FileDelete ", "<FileDeleteDetected ");
        assert!(validate_sysmon_config(wrong.as_bytes()).is_err());
        let dtd = format!("<!DOCTYPE Sysmon>{base}");
        assert!(validate_sysmon_config(dtd.as_bytes()).is_err());
    }

    #[test]
    fn audit_rules_validation_matches_manifest_script() {
        let rules = "-w /etc/passwd -p wa -k wist_identity\n\
                     -a always,exit -F arch=b64 -S execve -F auid>=1000 -k wist_exec\n";
        assert!(validate_audit_rules(rules.as_bytes()).is_ok());
        assert!(validate_audit_rules(format!("{rules}-D\n").as_bytes()).is_err());
        assert!(validate_audit_rules(format!("{rules}-e 2\n").as_bytes()).is_err());
        assert!(
            validate_audit_rules(format!("{rules}-w /var/log/audit/audit.log -k x\n").as_bytes())
                .is_err()
        );
        let no_key = "-w /etc/passwd -p wa -k wist_identity\n";
        assert!(validate_audit_rules(no_key.as_bytes()).is_err());
    }

    #[test]
    fn relative_paths_reject_traversal() {
        assert!(validate_relative_path("windows/sysmon/sysmonconfig.xml").is_ok());
        assert!(validate_relative_path("../evil.xml").is_err());
        assert!(validate_relative_path("/abs.xml").is_err());
        assert!(validate_relative_path("a\\b.xml").is_err());
    }
}
