//! 弱口令字典：**独立字典库**（`wist-weak-passwords` 制品）在网关侧的解析 / 存储 / 读取。
//!
//! 字典不随 `wist-knowledge` 发布：它是独立组件（Center → gwlinkd → 网关环回端点
//! `POST /api/v1/gateway/weak-password-dictionary`），存放在网关状态目录
//! `<state>/weak-password-dictionary/<sha256>.txt` + `current.json`，由 agentd 的
//! `weak-password-dictionary:poll` 按 sha256 判新旧下发。
//!
//! 格式（与 `wist-weak-passwords/weak-passwords.txt` 同一份约定）：
//!   * 每行一个候选口令；空行与 `#` 开头视为注释；
//!   * 按文件顺序比较（靠前的更常见）；
//!   * 去重后最多 [`MAX_ENTRIES`] 条，文件不超过 [`MAX_BYTES`] 字节。
//!
//! 制品的两种来源都接受：打包后的 `wist-weak-passwords-<版本>.tar.gz`（找其中的
//! `weak-passwords.txt`，带 `manifest.json` 时核对名字与摘要），以及裸文本（手工调试）。

use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// 制品 / 包内的字典文件名。
pub const FILE_NAME: &str = "weak-passwords.txt";
/// 制品名（包的 `manifest.json` 自报）。
pub const PACKAGE_NAME: &str = "wist-weak-passwords";
/// 当前生效字典的元数据文件名（在字典目录下）。
pub const META_FILE: &str = "current.json";
/// 文件大小上限：字典不需要很大，超大文件不该拖进网关内存。
pub const MAX_BYTES: usize = 512 * 1024;
/// 制品（tar.gz）大小上限。
pub const MAX_PACKAGE_BYTES: usize = 16 * 1024 * 1024;
/// 包内 `manifest.json` 大小上限（防止解压后读入超大文件）。
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// 去重后的条目上限（与 contracts 的 `weak-passwords` 预算同量级）。
pub const MAX_ENTRIES: usize = 100_000;
/// 单条候选口令的长度上限（防抄错/垃圾输入）。
pub const MAX_ENTRY_BYTES: usize = 256;

/// 规范化制品版本：去首尾空白，空串当缺失（否则报告会显示一个空版本号）。
pub fn normalize_version(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// 一份已装载的弱口令字典。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeakPasswordDictionary {
    /// 字典原文的 sha256（裸 hex）；agentd 用它判“有没有最新版本”。
    pub sha256: String,
    /// 原始正文（`#` 注释与空行保留；哈希按这份字节算）。
    pub content: String,
    /// 解析后的候选口令（已去重、按原顺序）。
    pub entries: Vec<String>,
    /// 原始字节数。
    pub size: usize,
}

/// 当前生效字典的元数据（`current.json`，给人看 / 审计）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeakPasswordDictionaryMeta {
    pub sha256: String,
    pub entries: usize,
    pub size: usize,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub requested_by: Option<String>,
    #[serde(default)]
    pub received_at: String,
}

impl WeakPasswordDictionary {
    /// 从文件字节解析。空文件 / 非 UTF-8 / 超限 / 无有效条目都拒绝，
    /// 因为一份坏字典会让调查得出“没有弱口令”的假阴性。
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("字典是空文件".to_string());
        }
        if bytes.len() > MAX_BYTES {
            return Err(format!(
                "字典过大：{} 字节（上限 {MAX_BYTES}）",
                bytes.len()
            ));
        }
        let content = std::str::from_utf8(bytes)
            .map_err(|_| "字典不是合法 UTF-8".to_string())?
            .to_string();
        let entries = parse_entries(&content)?;
        Ok(Self {
            sha256: crate::infra::bytes_sha256_hex(bytes),
            content,
            entries,
            size: bytes.len(),
        })
    }
}

/// 解析字典正文：去空行 / `#` 注释 / 首尾空白，按首次出现顺序去重。
pub fn parse_entries(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.len() > MAX_ENTRY_BYTES {
            return Err(format!(
                "第 {} 行过长（{} 字节，上限 {MAX_ENTRY_BYTES}）",
                index + 1,
                trimmed.len()
            ));
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
            if out.len() > MAX_ENTRIES {
                return Err(format!("字典条目超过上限 {MAX_ENTRIES}"));
            }
        }
    }
    if out.is_empty() {
        return Err("字典没有任何有效条目".to_string());
    }
    Ok(out)
}

/// 从制品字节解析字典：`.tar.gz` 制品（找 `weak-passwords.txt`，有 `manifest.json` 时核对名字与摘要）
/// 或裸文本（手工调试）。
pub fn parse_package_bytes(
    bytes: &[u8],
) -> Result<(WeakPasswordDictionary, Option<String>), String> {
    if bytes.is_empty() {
        return Err("制品是空文件".to_string());
    }
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(format!(
            "制品过大：{} 字节（上限 {MAX_PACKAGE_BYTES}）",
            bytes.len()
        ));
    }
    // gzip 魔数：是制品就解包；否则当裸字典文本（local 调试）。
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let decoder = flate2::read::GzDecoder::new(bytes);
        let mut archive = tar::Archive::new(decoder);
        let entries = archive
            .entries()
            .map_err(|err| format!("解包失败（期望 tar.gz 制品）：{err}"))?;
        let mut dictionary_bytes: Option<Vec<u8>> = None;
        let mut manifest_bytes: Option<Vec<u8>> = None;
        for entry in entries {
            let mut entry = entry.map_err(|err| format!("读取条目失败：{err}"))?;
            let path = entry
                .path()
                .map_err(|err| format!("条目路径非法：{err}"))?
                .to_path_buf();
            let file_name = path.file_name().and_then(|name| name.to_str());
            match file_name {
                Some(name) if name == FILE_NAME => {
                    if entry.size() > MAX_BYTES as u64 {
                        return Err(format!(
                            "{FILE_NAME} 过大：{} 字节（上限 {MAX_BYTES}）",
                            entry.size()
                        ));
                    }
                    let mut data = Vec::new();
                    entry
                        .read_to_end(&mut data)
                        .map_err(|err| format!("读取 {FILE_NAME} 失败：{err}"))?;
                    dictionary_bytes = Some(data);
                }
                Some("manifest.json") => {
                    if entry.size() > MAX_MANIFEST_BYTES as u64 {
                        return Err(format!(
                            "manifest.json 过大：{} 字节（上限 {MAX_MANIFEST_BYTES}）",
                            entry.size()
                        ));
                    }
                    let mut data = Vec::new();
                    entry
                        .read_to_end(&mut data)
                        .map_err(|err| format!("读取 manifest.json 失败：{err}"))?;
                    manifest_bytes = Some(data);
                }
                _ => {}
            }
        }
        let Some(dictionary_bytes) = dictionary_bytes else {
            return Err(format!("制品里找不到 {FILE_NAME}"));
        };
        let dictionary = WeakPasswordDictionary::parse(&dictionary_bytes)?;
        let version = match manifest_bytes {
            Some(manifest_bytes) => {
                let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
                    .map_err(|err| format!("manifest.json 无法解析：{err}"))?;
                let name = manifest.get("name").and_then(serde_json::Value::as_str);
                if let Some(name) = name
                    && name != PACKAGE_NAME
                {
                    return Err(format!(
                        "manifest.name 是 `{name}`，期望 `{PACKAGE_NAME}`（传错了包）"
                    ));
                }
                if let Some(declared) = manifest
                    .get("files")
                    .and_then(|files| files.get(FILE_NAME))
                    .and_then(serde_json::Value::as_str)
                    && declared != dictionary.sha256
                {
                    return Err(format!(
                        "{FILE_NAME} 与 manifest 记的 sha256 不一致（期望 {declared}，实际 {}）",
                        dictionary.sha256
                    ));
                }
                normalize_version(manifest.get("version").and_then(serde_json::Value::as_str))
            }
            None => None,
        };
        return Ok((dictionary, version));
    }
    let dictionary = WeakPasswordDictionary::parse(bytes)?;
    Ok((dictionary, None))
}

/// 读当前生效字典：`<dir>/current.json` + `<dir>/<sha256>.txt`（摘要不符 / 损坏都返回 `None`）。
///
/// 返回（字典正文，元数据）；元数据里的 `version` 会随 `:poll` 响应透传给 agentd。
pub fn load_active(dir: &Path) -> Option<(WeakPasswordDictionary, WeakPasswordDictionaryMeta)> {
    let meta_text = std::fs::read_to_string(dir.join(META_FILE)).ok()?;
    let mut meta: WeakPasswordDictionaryMeta = match serde_json::from_str(&meta_text) {
        Ok(meta) => meta,
        Err(err) => {
            log::warn!("weak password dictionary: invalid meta: {err}");
            return None;
        }
    };
    meta.version = normalize_version(meta.version.as_deref());
    let sha = meta.sha256.clone();
    if sha.len() != 64 || !sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        log::warn!("weak password dictionary: invalid cached sha256 `{sha}`");
        return None;
    }
    let path = dir.join(format!("{sha}.txt"));
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) => {
            log::warn!(
                "weak password dictionary: read {} failed: {err}",
                path.display()
            );
            return None;
        }
    };
    match WeakPasswordDictionary::parse(&bytes) {
        Ok(dict) if dict.sha256 == sha => Some((dict, meta)),
        Ok(dict) => {
            log::warn!(
                "weak password dictionary: stored dictionary digest mismatch (expected {sha}, got {})",
                dict.sha256
            );
            None
        }
        Err(err) => {
            log::warn!("weak password dictionary: invalid stored dictionary: {err}");
            None
        }
    }
}

/// 落盘一份字典为当前生效版本（原字节写入 `<sha>.txt` + `current.json`，清旧版本）。
pub fn store_active(
    dir: &Path,
    dictionary: &WeakPasswordDictionary,
    meta: &WeakPasswordDictionaryMeta,
) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|err| format!("创建字典目录失败：{err}"))?;
    let data_path = dir.join(format!("{}.txt", dictionary.sha256));
    write_raw_atomic(&data_path, dictionary.content.as_bytes())
        .map_err(|err| format!("写入字典失败 {}：{err}", data_path.display()))?;
    let meta_bytes =
        serde_json::to_vec_pretty(meta).map_err(|err| format!("序列化元数据失败：{err}"))?;
    write_raw_atomic(&dir.join(META_FILE), &meta_bytes)
        .map_err(|err| format!("写入元数据失败：{err}"))?;
    // 清掉旧版本（只留当前这一版；best-effort）。
    if let Ok(entries) = std::fs::read_dir(dir) {
        let keep = format!("{}.txt", dictionary.sha256);
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".txt") && name != keep {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    Ok(())
}

fn write_raw_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comments_blanks_and_dedupes_in_order() {
        let entries = parse_entries("# header\n\n 123456 \npassword\n123456\n# note\nqwerty\n")
            .expect("entries");
        assert_eq!(entries, vec!["123456", "password", "qwerty"]);
    }

    #[test]
    fn empty_or_comment_only_dictionary_is_rejected() {
        assert!(parse_entries("").is_err());
        assert!(parse_entries("# only comments\n\n").is_err());
        assert!(WeakPasswordDictionary::parse(b"").is_err());
        assert!(WeakPasswordDictionary::parse(b"\xff\xfe").is_err());
    }

    #[test]
    fn oversized_or_too_long_entries_are_rejected() {
        let long = "x".repeat(MAX_ENTRY_BYTES + 1);
        let err = parse_entries(&long).expect_err("too long");
        assert!(err.contains("过长"), "{err}");
        let huge = vec![b'a'; MAX_BYTES + 1];
        let err = WeakPasswordDictionary::parse(&huge).expect_err("too big");
        assert!(err.contains("过大"), "{err}");
    }

    #[test]
    fn sha256_is_the_identity_of_the_raw_bytes() {
        let dict = WeakPasswordDictionary::parse(b"123456\npassword\n").expect("dict");
        assert_eq!(dict.size, 16);
        assert_eq!(dict.entries, vec!["123456", "password"]);
        assert_eq!(
            dict.sha256,
            crate::infra::bytes_sha256_hex(b"123456\npassword\n")
        );
        assert_eq!(dict.content, "123456\npassword\n");
    }

    fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, *data)
                .expect("append");
        }
        let tar = builder.into_inner().expect("tar");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, &tar).expect("gzip");
        encoder.finish().expect("gzip finish")
    }

    #[test]
    fn parses_weak_passwords_package_archive_and_checks_manifest() {
        let data = b"123456\npassword\n";
        let sha = crate::infra::bytes_sha256_hex(data);
        let manifest = serde_json::json!({
            "name": "wist-weak-passwords",
            "version": "0.1.0",
            "files": { "weak-passwords.txt": sha },
        });
        let archive = tar_gz(&[
            (
                "wist-weak-passwords-0.1.0/weak-passwords.txt",
                data.as_slice(),
            ),
            (
                "wist-weak-passwords-0.1.0/manifest.json",
                serde_json::to_string(&manifest).expect("json").as_bytes(),
            ),
        ]);
        let (dict, version) = parse_package_bytes(&archive).expect("parse package");
        assert_eq!(dict.entries, vec!["123456", "password"]);
        assert_eq!(version.as_deref(), Some("0.1.0"));

        // 名字不对 / 摘要不符都必须拒。
        let wrong_name = tar_gz(&[
            ("pkg/weak-passwords.txt", data.as_slice()),
            (
                "pkg/manifest.json",
                br#"{"name":"wist-knowledge","version":"1"}"#.as_slice(),
            ),
        ]);
        assert!(parse_package_bytes(&wrong_name).is_err());
        let bad_digest = tar_gz(&[
            ("pkg/weak-passwords.txt", data.as_slice()),
            (
                "pkg/manifest.json",
                br#"{"name":"wist-weak-passwords","files":{"weak-passwords.txt":"deadbeef"}}"#
                    .as_slice(),
            ),
        ]);
        assert!(parse_package_bytes(&bad_digest).is_err());
    }

    #[test]
    fn version_is_trimmed_and_blank_means_missing() {
        assert_eq!(normalize_version(Some(" 0.1.0 ")), Some("0.1.0".into()));
        assert_eq!(normalize_version(Some("   ")), None);
        assert_eq!(normalize_version(Some("")), None);
        assert_eq!(normalize_version(None), None);

        let data = b"123456\npassword\n";
        let sha = crate::infra::bytes_sha256_hex(data);
        let trimmed_manifest = serde_json::json!({
            "name": "wist-weak-passwords",
            "version": " 0.2.0 ",
            "files": { "weak-passwords.txt": sha },
        });
        let archive = tar_gz(&[
            ("pkg/weak-passwords.txt", data.as_slice()),
            (
                "pkg/manifest.json",
                serde_json::to_string(&trimmed_manifest)
                    .expect("json")
                    .as_bytes(),
            ),
        ]);
        let (_, version) = parse_package_bytes(&archive).expect("parse");
        assert_eq!(version.as_deref(), Some("0.2.0"));

        let blank_manifest = serde_json::json!({
            "name": "wist-weak-passwords",
            "version": "   ",
            "files": { "weak-passwords.txt": sha },
        });
        let archive = tar_gz(&[
            ("pkg/weak-passwords.txt", data.as_slice()),
            (
                "pkg/manifest.json",
                serde_json::to_string(&blank_manifest)
                    .expect("json")
                    .as_bytes(),
            ),
        ]);
        let (_, version) = parse_package_bytes(&archive).expect("parse");
        assert!(version.is_none());
    }

    #[test]
    fn load_active_normalizes_version_and_tolerates_legacy_meta() {
        let dir = std::env::temp_dir().join(format!(
            "wist-weak-dict-meta-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let dict = WeakPasswordDictionary::parse(b"123456\n").expect("dict");
        let meta = WeakPasswordDictionaryMeta {
            sha256: dict.sha256.clone(),
            entries: dict.entries.len(),
            size: dict.size,
            version: Some(" 0.3.0 ".to_string()),
            ..WeakPasswordDictionaryMeta::default()
        };
        store_active(&dir, &dict, &meta).expect("store");
        let (_, loaded) = load_active(&dir).expect("load");
        assert_eq!(loaded.version.as_deref(), Some("0.3.0"));

        // 旧版 current.json 没有 version 字段：仍能装载，version 为 None。
        let legacy = serde_json::json!({
            "sha256": dict.sha256,
            "entries": dict.entries.len(),
            "size": dict.size,
            "received_at": "2026-12-26T00:00:00Z",
        });
        std::fs::write(
            dir.join(META_FILE),
            serde_json::to_vec(&legacy).expect("json"),
        )
        .expect("write legacy meta");
        let (_, loaded) = load_active(&dir).expect("legacy meta should load");
        assert!(loaded.version.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_tar_members_are_rejected_before_reading() {
        let huge_dictionary = tar_gz(&[(
            "pkg/weak-passwords.txt",
            "x".repeat(MAX_BYTES + 1).as_bytes(),
        )]);
        let err = parse_package_bytes(&huge_dictionary).expect_err("oversized dictionary");
        assert!(err.contains("weak-passwords.txt 过大"), "{err}");

        // manifest 也有上限：即便字典本身很小，畸形的大 manifest 也不该整个读进内存。
        let huge_manifest = vec![b' '; MAX_MANIFEST_BYTES + 1];
        let archive = tar_gz(&[
            ("pkg/weak-passwords.txt", b"123456\n".as_slice()),
            ("pkg/manifest.json", huge_manifest.as_slice()),
        ]);
        let err = parse_package_bytes(&archive).expect_err("oversized manifest");
        assert!(err.contains("manifest.json 过大"), "{err}");
    }

    #[test]
    fn raw_dictionary_text_is_accepted_too() {
        let (dict, version) = parse_package_bytes(b"123456\n").expect("raw");
        assert_eq!(dict.entries, vec!["123456"]);
        assert!(version.is_none());
    }

    #[test]
    fn store_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "wist-weak-dict-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let dict = WeakPasswordDictionary::parse(b"123456\npassword\n").expect("dict");
        let meta = WeakPasswordDictionaryMeta {
            sha256: dict.sha256.clone(),
            entries: dict.entries.len(),
            size: dict.size,
            version: Some("0.1.0".to_string()),
            ..WeakPasswordDictionaryMeta::default()
        };
        store_active(&dir, &dict, &meta).expect("store");
        let (loaded, loaded_meta) = load_active(&dir).expect("load");
        assert_eq!(loaded, dict);
        assert_eq!(loaded_meta.version.as_deref(), Some("0.1.0"));
        // 篡改落盘文件 → 摘要/解析失败，不能当字典用。
        std::fs::write(dir.join(format!("{}.txt", dict.sha256)), "tampered\n").expect("tamper");
        assert!(load_active(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
