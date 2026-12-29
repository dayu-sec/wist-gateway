//! Agent 面向的知识库**模式表**（统一加载 / 校验 / 下发）。
//!
//! 目前有三张表共用同一形态（版本 + 分类 + 条目，`server-software.toml` 还带 `exclude`）：
//!
//! | 表 | 文件 | 版本键 | 条目字段 | 上限 |
//! |---|---|---|---|---|
//! | `server_software` | `server-software.toml` | `server_software_version` | `patterns` | 2048（含 `exclude`） |
//! | `security_libraries` | `security-libraries.toml` | `security_libraries_version` | `stems` | 512 |
//! | `governed_software` | `governed-software.toml` | `governed_software_version` | `patterns` | 512 |
//!
//! 各表的**匹配语义**不同（token/substring、库族前缀、有序子串），匹配留在各自的
//! 消费模块（agentd `discovery/{package,library,governed}.rs`）；网关只做结构校验与下发。
//!
//! 文件缺失（旧包 / 未配置）是合法的可选状态：`None`，不是错误 —— 下游用内置最小集。

use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};

/// 单条目的最大字符数（与 agentd 同值）。
const MAX_ITEM_CHARS: usize = 64;
/// 分类数上限。
const MAX_CATEGORIES: usize = 64;

/// 一张模式表的声明（与知识库 `scripts/tables.py` 的 `AGENT_TABLES` 对应）。
#[derive(Debug, Clone, Copy)]
pub struct PatternTableSpec {
    /// 下发报文里的表名（`tables.<name>`）。
    pub name: &'static str,
    /// 知识包里的文件名。
    pub file: &'static str,
    /// 顶层版本字段名。
    pub version_key: &'static str,
    /// 分类里的条目字段名（`patterns` / `stems`）。
    pub items_key: &'static str,
    /// 是否允许顶层 `exclude`。
    pub allow_exclude: bool,
    /// 条目总数上限（含 `exclude`）。
    pub max_total_items: usize,
}

pub const SERVER_SOFTWARE: PatternTableSpec = PatternTableSpec {
    name: "server_software",
    file: "server-software.toml",
    version_key: "server_software_version",
    items_key: "patterns",
    allow_exclude: true,
    max_total_items: 2048,
};

pub const SECURITY_LIBRARIES: PatternTableSpec = PatternTableSpec {
    name: "security_libraries",
    file: "security-libraries.toml",
    version_key: "security_libraries_version",
    items_key: "stems",
    allow_exclude: false,
    max_total_items: 512,
};

pub const GOVERNED_SOFTWARE: PatternTableSpec = PatternTableSpec {
    name: "governed_software",
    file: "governed-software.toml",
    version_key: "governed_software_version",
    items_key: "patterns",
    allow_exclude: false,
    max_total_items: 512,
};

pub const AGENT_TABLES: [PatternTableSpec; 3] =
    [SERVER_SOFTWARE, SECURITY_LIBRARIES, GOVERNED_SOFTWARE];

/// 一张已装载并校验过的模式表（表名/字段名由 [`PatternTableSpec`] 决定）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatternTable {
    pub version: i64,
    pub published_at: String,
    pub categories: Vec<PatternCategory>,
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatternCategory {
    pub id: String,
    pub items: Vec<String>,
}

impl PatternTable {
    /// 条目总数（各分类 + `exclude`）。
    pub fn total_items(&self) -> usize {
        self.exclude.len()
            + self
                .categories
                .iter()
                .map(|category| category.items.len())
                .sum::<usize>()
    }
}

/// 当前知识库装载着的模式表集合。
#[derive(Debug, Clone, Default)]
pub struct LoadedPatternTables {
    pub server_software: Option<Arc<PatternTable>>,
    pub security_libraries: Option<Arc<PatternTable>>,
    pub governed_software: Option<Arc<PatternTable>>,
}

impl LoadedPatternTables {
    pub fn get(&self, name: &str) -> Option<&Arc<PatternTable>> {
        match name {
            "server_software" => self.server_software.as_ref(),
            "security_libraries" => self.security_libraries.as_ref(),
            "governed_software" => self.governed_software.as_ref(),
            _ => None,
        }
    }

    pub fn set(&mut self, name: &str, table: Arc<PatternTable>) {
        match name {
            "server_software" => self.server_software = Some(table),
            "security_libraries" => self.security_libraries = Some(table),
            "governed_software" => self.governed_software = Some(table),
            _ => {}
        }
    }

    pub fn is_empty(&self) -> bool {
        self.server_software.is_none()
            && self.security_libraries.is_none()
            && self.governed_software.is_none()
    }
}

/// 装载 + 校验。`None` = 文件不在（旧包 / 未配置），不是错误。
pub fn load_optional(path: &Path, spec: &PatternTableSpec) -> Result<Option<PatternTable>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("读 {} 失败：{err}", path.display())),
    };
    let value: toml::Value =
        toml::from_str(&text).map_err(|err| format!("解析 {} 失败：{err}", path.display()))?;
    let table = parse_value(&value, spec).map_err(|err| format!("{}：{err}", path.display()))?;
    validate(&table, spec).map_err(|err| format!("{}：{err}", path.display()))?;
    Ok(Some(table))
}

fn parse_value(value: &toml::Value, spec: &PatternTableSpec) -> Result<PatternTable, String> {
    let root = value.as_table().ok_or("顶层必须是 TOML 表")?;
    for key in root.keys() {
        let allowed = key == spec.version_key
            || key == "published_at"
            || key == "category"
            || (spec.allow_exclude && key == "exclude");
        if !allowed {
            return Err(format!("未知字段 {key}"));
        }
    }
    let version = root
        .get(spec.version_key)
        .and_then(toml::Value::as_integer)
        .ok_or_else(|| format!("缺少数字段 {}", spec.version_key))?;
    let published_at = root
        .get("published_at")
        .and_then(toml::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let exclude = if spec.allow_exclude {
        parse_string_list(root.get("exclude"), "exclude")?
    } else {
        Vec::new()
    };
    let categories = match root.get("category") {
        None => Vec::new(),
        Some(value) => {
            let array = value.as_array().ok_or("category 必须是数组")?;
            let mut categories = Vec::with_capacity(array.len());
            for (index, item) in array.iter().enumerate() {
                let entry = item
                    .as_table()
                    .ok_or_else(|| format!("category[{index}] 必须是表"))?;
                for key in entry.keys() {
                    if key != "id" && key != spec.items_key {
                        return Err(format!("category[{index}] 未知字段 {key}"));
                    }
                }
                let id = entry
                    .get("id")
                    .and_then(toml::Value::as_str)
                    .ok_or_else(|| format!("category[{index}].id 缺失"))?
                    .to_string();
                let items = parse_string_list(entry.get(spec.items_key), spec.items_key)?;
                categories.push(PatternCategory { id, items });
            }
            categories
        }
    };
    Ok(PatternTable {
        version,
        published_at,
        categories,
        exclude,
    })
}

fn parse_string_list(value: Option<&toml::Value>, field: &str) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let array = value
        .as_array()
        .ok_or_else(|| format!("{field} 必须是字符串数组"))?;
    array
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("{field} 里有非字符串条目"))
        })
        .collect()
}

/// 结构校验：版本、分类 id 非空且不重复、条目非空/不超长/无控制字符、总数有界。
pub fn validate(table: &PatternTable, spec: &PatternTableSpec) -> Result<(), String> {
    if table.version < 1 {
        return Err(format!(
            "{} 必须 >= 1（当前 {}）",
            spec.version_key, table.version
        ));
    }
    if table.categories.len() > MAX_CATEGORIES {
        return Err(format!(
            "分类数超过上限 {MAX_CATEGORIES}（当前 {}）",
            table.categories.len()
        ));
    }
    if table.categories.is_empty() {
        return Err("category 不能为空".to_string());
    }
    let mut seen_ids: Vec<String> = Vec::new();
    for category in &table.categories {
        let id = category.id.trim();
        if id.is_empty() {
            return Err("category.id 不能为空".to_string());
        }
        if seen_ids.iter().any(|seen| seen == id) {
            return Err(format!("category.id 重复：{id:?}"));
        }
        seen_ids.push(id.to_string());
        if category.items.is_empty() {
            return Err(format!("category[{id:?}].{} 不能为空", spec.items_key));
        }
        for item in &category.items {
            validate_item(spec.items_key, item)?;
        }
    }
    if !spec.allow_exclude && !table.exclude.is_empty() {
        return Err(format!("{} 不允许 exclude", spec.file));
    }
    for item in &table.exclude {
        validate_item("exclude", item)?;
    }
    let total = table.total_items();
    if total > spec.max_total_items {
        return Err(format!(
            "条目总数超过上限 {}（当前 {total}）",
            spec.max_total_items
        ));
    }
    Ok(())
}

fn validate_item(field: &str, item: &str) -> Result<(), String> {
    let trimmed = item.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} 里有空条目"));
    }
    if trimmed.chars().count() > MAX_ITEM_CHARS {
        return Err(format!(
            "{field} 里的条目超过 {MAX_ITEM_CHARS} 字符：{trimmed:?}"
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{field} 里的条目含控制字符：{trimmed:?}"));
    }
    Ok(())
}

/// 把一张表序列化成统一报文里的 `tables.<name>`（条目字段名按表的 spec 决定）。
pub fn to_json(spec: &PatternTableSpec, table: &PatternTable) -> Value {
    let categories: Vec<Value> = table
        .categories
        .iter()
        .map(|category| {
            let mut map = serde_json::Map::new();
            map.insert("id".to_string(), json!(category.id));
            map.insert(spec.items_key.to_string(), json!(category.items));
            Value::Object(map)
        })
        .collect();
    let mut map = serde_json::Map::new();
    map.insert("version".to_string(), json!(table.version));
    map.insert("categories".to_string(), Value::Array(categories));
    if spec.allow_exclude {
        map.insert("exclude".to_string(), json!(table.exclude));
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> PatternTable {
        PatternTable {
            version: 1,
            published_at: String::new(),
            categories: vec![
                PatternCategory {
                    id: "database".to_string(),
                    items: vec!["postgresql".to_string(), "达梦".to_string()],
                },
                PatternCategory {
                    id: "web".to_string(),
                    items: vec!["nginx".to_string()],
                },
            ],
            exclude: vec!["management studio".to_string()],
        }
    }

    #[test]
    fn a_well_formed_table_passes_and_counts_items() {
        let table = table();
        assert!(validate(&table, &SERVER_SOFTWARE).is_ok());
        assert_eq!(table.total_items(), 4);
        // 不允许 exclude 的表（security_libraries）带 exclude 会被拒。
        assert!(validate(&table, &SECURITY_LIBRARIES).is_err());
        let mut no_exclude = table.clone();
        no_exclude.exclude.clear();
        assert!(validate(&no_exclude, &SECURITY_LIBRARIES).is_ok());
    }

    #[test]
    fn version_zero_and_blank_items_are_rejected() {
        let mut bad = table();
        bad.version = 0;
        assert!(validate(&bad, &SERVER_SOFTWARE).is_err());

        let mut bad = table();
        bad.categories[0].items.push("   ".to_string());
        assert!(validate(&bad, &SERVER_SOFTWARE).is_err());

        let mut bad = table();
        bad.exclude.push(String::new());
        assert!(validate(&bad, &SERVER_SOFTWARE).is_err());
    }

    #[test]
    fn duplicate_or_empty_category_ids_are_rejected() {
        let mut bad = table();
        bad.categories[1].id = "database".to_string();
        assert!(validate(&bad, &SERVER_SOFTWARE).is_err());

        let mut bad = table();
        bad.categories[0].id = "  ".to_string();
        assert!(validate(&bad, &SERVER_SOFTWARE).is_err());
    }

    #[test]
    fn oversized_items_and_totals_are_rejected() {
        let mut bad = table();
        bad.categories[0].items.push("x".repeat(MAX_ITEM_CHARS + 1));
        assert!(validate(&bad, &SERVER_SOFTWARE).is_err());

        let mut bad = table();
        bad.categories[0].items = (0..=SERVER_SOFTWARE.max_total_items)
            .map(|i| format!("p{i}"))
            .collect();
        bad.exclude.clear();
        assert!(validate(&bad, &SERVER_SOFTWARE).is_err());
    }

    #[test]
    fn a_missing_file_is_none_not_an_error() {
        let path = std::env::temp_dir().join("wist-pattern-tables-missing.toml");
        let _ = std::fs::remove_file(&path);
        assert!(matches!(load_optional(&path, &SERVER_SOFTWARE), Ok(None)));
    }

    #[test]
    fn parsing_uses_the_spec_items_key_and_rejects_unknown_fields() {
        let dir = std::env::temp_dir().join("wist-pattern-tables-parse");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("server-software.toml");
        std::fs::write(
            &path,
            "server_software_version = 1\n[[category]]\nid = \"database\"\npatterns = [\"postgresql\"]\n",
        )
        .unwrap();
        let table = load_optional(&path, &SERVER_SOFTWARE)
            .expect("load")
            .expect("some");
        assert_eq!(table.version, 1);
        assert_eq!(table.categories[0].items, vec!["postgresql".to_string()]);
        assert_eq!(
            to_json(&SERVER_SOFTWARE, &table)["categories"][0]["patterns"][0],
            "postgresql"
        );

        std::fs::write(&path, "server_software_version = 1\nunknown_field = true\n").unwrap();
        assert!(load_optional(&path, &SERVER_SOFTWARE).is_err());

        std::fs::write(
            &path,
            "security_libraries_version = 1\n[[category]]\nid = \"crypto\"\nstems = [\"libssl\"]\n",
        )
        .unwrap();
        let security_path = dir.join("security-libraries.toml");
        std::fs::rename(&path, &security_path).unwrap();
        let table = load_optional(&security_path, &SECURITY_LIBRARIES)
            .expect("load")
            .expect("some");
        assert_eq!(table.categories[0].items, vec!["libssl".to_string()]);
        let json = to_json(&SECURITY_LIBRARIES, &table);
        assert_eq!(json["categories"][0]["stems"][0], "libssl");
        assert!(json.get("exclude").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validation_rejects_empty_categories_and_counts_exclude_toward_totals() {
        let mut bad = table();
        bad.categories[0].items.clear();
        assert!(validate(&bad, &SERVER_SOFTWARE).is_err(), "空分类不能上线");

        let mut bad = table();
        bad.categories.clear();
        assert!(validate(&bad, &SERVER_SOFTWARE).is_err(), "零分类不能上线");

        let mut bad = table();
        bad.categories = vec![PatternCategory {
            id: "database".to_string(),
            items: (0..SERVER_SOFTWARE.max_total_items)
                .map(|i| format!("p{i}"))
                .collect(),
        }];
        bad.exclude = vec!["management studio".to_string()];
        assert!(
            validate(&bad, &SERVER_SOFTWARE).is_err(),
            "exclude 也计入总数"
        );
        bad.exclude.clear();
        assert!(validate(&bad, &SERVER_SOFTWARE).is_ok(), "恰好等于上限可以");
    }

    #[test]
    fn parsing_rejects_bad_types_wrong_item_key_and_disallowed_exclude() {
        let dir = std::env::temp_dir().join("wist-pattern-tables-bad");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("server-software.toml");
        let good_category = "[[category]]\nid = \"database\"\npatterns = [\"postgresql\"]\n";
        for bad in [
            "server_software_version = 1\n[[category]]\nid = \"database\"\npatterns = []\n"
                .to_string(),
            "server_software_version = \"1\"\n".to_string(),
            "server_software_version = 1\ncategory = \"nope\"\n".to_string(),
            format!(
                "server_software_version = 1\n{}patterns = 1\n",
                "[[category]]\nid = \"x\"\n"
            ),
            "server_software_version = 1\n[[category]]\nid = \"database\"\nstems = [\"libssl\"]\n"
                .to_string(),
            format!("server_software_version = 1\nexclude = [\"x\"]\n{good_category}").replace(
                "server_software_version = 1",
                "security_libraries_version = 1",
            ),
        ] {
            std::fs::write(&path, &bad).unwrap();
            assert!(
                load_optional(&path, &SERVER_SOFTWARE).is_err(),
                "应该拒收：{bad}"
            );
        }
        // security-libraries 不允许 exclude（即使版本键对上也会被拒）。
        let bad_security = format!(
            "security_libraries_version = 1\nexclude = [\"x\"]\n[[category]]\nid = \"crypto\"\nstems = [\"libssl\"]\n"
        );
        let security_path = dir.join("security-libraries.toml");
        std::fs::write(&security_path, bad_security).unwrap();
        assert!(load_optional(&security_path, &SECURITY_LIBRARIES).is_err());
        // 同一张表，不写 exclude 则通过。
        std::fs::write(
            &security_path,
            "security_libraries_version = 1\n[[category]]\nid = \"crypto\"\nstems = [\"libssl\"]\n",
        )
        .unwrap();
        assert!(load_optional(&security_path, &SECURITY_LIBRARIES).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loaded_tables_get_set_and_serialization_shape() {
        let mut loaded = LoadedPatternTables::default();
        assert!(loaded.is_empty());
        assert!(loaded.get("server_software").is_none());
        let server = Arc::new(table());
        loaded.set("server_software", server.clone());
        assert!(!loaded.is_empty());
        assert_eq!(
            loaded.get("server_software").map(|t| t.version),
            Some(server.version)
        );
        assert!(loaded.get("unknown").is_none());

        let json = to_json(&SERVER_SOFTWARE, &server);
        assert_eq!(json["version"], 1);
        assert_eq!(json["categories"][0]["id"], "database");
        assert_eq!(json["categories"][0]["patterns"][0], "postgresql");
        assert_eq!(json["exclude"][0], "management studio");

        let security = Arc::new(PatternTable {
            version: 2,
            published_at: String::new(),
            categories: vec![PatternCategory {
                id: "crypto".to_string(),
                items: vec!["libssl".to_string()],
            }],
            exclude: Vec::new(),
        });
        loaded.set("security_libraries", security);
        assert!(loaded.get("security_libraries").is_some());
        assert_eq!(
            to_json(&SECURITY_LIBRARIES, &table())["categories"][0]["stems"][0],
            "postgresql"
        );
    }
}
