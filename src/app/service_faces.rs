//! 服务类型 → 采集面投影（D4，来源 `wist-software-kb` profile）。
//!
//! 为什么由知识库包携带：网关运行期只能读到 `wist-knowledge` 包；`wist-software-kb`
//! 的 profile 是值真源，本模块读的是随包投影 `service-faces.toml`，两者一致性由
//! `wist-design/scripts/check-collection-surfaces.sh` 钉住（改 profile 必须同步）。
//!
//! 服务实例的两类面：
//!   * `log_faces`  —— 服务自己的日志面（DatabaseService …）；
//!   * `metric_faces` —— 服务自己的指标面（DatabaseMetrics / MessageQueueMetrics …）。
//! 载体面（容器日志/指标）由运行方式在消费方派生，不在本表。
//! 自动开面目前只消费 `metric_faces`（保持既有行为与探针范围）；`log_faces` 先用于展示。

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

/// 一个服务类型对应的两类面。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceFaces {
    pub log_faces: Vec<String>,
    pub metric_faces: Vec<String>,
}

impl ServiceFaces {
    pub fn is_empty(&self) -> bool {
        self.log_faces.is_empty() && self.metric_faces.is_empty()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FacesFile {
    #[serde(default)]
    schema_version: i64,
    #[serde(default)]
    catalog_version: Option<i64>,
    #[serde(default)]
    service_types: BTreeMap<String, FacesRow>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FacesRow {
    #[serde(default)]
    log_faces: Vec<String>,
    #[serde(default)]
    metric_faces: Vec<String>,
}

/// 已装载的服务类型 → 面投影。
#[derive(Debug, Clone, Default)]
pub struct ServiceFacesTable {
    pub catalog_version: Option<i64>,
    service_types: BTreeMap<String, ServiceFaces>,
}

impl ServiceFacesTable {
    /// 某个服务类型的全部面（日志 + 指标；无映射返回空）。
    pub fn faces_for(&self, service_type: &str) -> ServiceFaces {
        self.service_types
            .get(service_type.trim())
            .cloned()
            .unwrap_or_default()
    }

    /// 自动开面消费的指标面（当前探针只覆盖指标面）。
    pub fn metric_faces_for(&self, service_type: &str) -> Vec<String> {
        self.service_types
            .get(service_type.trim())
            .map(|faces| faces.metric_faces.clone())
            .unwrap_or_default()
    }

    /// 该服务类型的全部服务面（日志 + 指标，去重）。
    pub fn collectable_faces(&self, service_type: &str) -> Vec<String> {
        let face = self.faces_for(service_type);
        let mut out = Vec::new();
        for family in face.log_faces.into_iter().chain(face.metric_faces) {
            if !out.contains(&family) {
                out.push(family);
            }
        }
        out
    }

    /// 该服务类型是否有服务面（不判断就绪度；页面「可采」判定请用 [`Self::has_ready_collectable_face`]）。
    pub fn has_collectable_face(&self, service_type: &str) -> bool {
        !self.collectable_faces(service_type).is_empty()
    }

    /// 至少一个服务面（日志或指标）在当前内容目录里就绪。
    ///
    /// 与 `api::faces::build_host_faces` 的 `collectable = state == "ready" && probeable`
    /// 同一口径：自动开面仍可只消费指标面，但「可采」不能把已就绪的日志面算丢。
    pub fn has_ready_collectable_face(
        &self,
        service_type: &str,
        is_ready: impl Fn(&str) -> bool,
    ) -> bool {
        self.collectable_faces(service_type)
            .iter()
            .any(|family| is_ready(family))
    }

    /// 校验引用的面都在当前内容目录的词表里（防止知识库包投影指向未知面）。
    pub fn validate_against(
        &self,
        content: &crate::app::content::ContentSet,
    ) -> Result<(), String> {
        for (service_type, faces) in &self.service_types {
            for family in faces.log_faces.iter().chain(faces.metric_faces.iter()) {
                if !content.has_family(family) {
                    return Err(format!(
                        "service-faces.toml: service_type {service_type} 引用了未知面 {family:?}"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 装载 + 校验。`None` = 文件不在（旧包 / 未配置），不是错误。
pub fn load_optional(path: &Path) -> Result<Option<ServiceFacesTable>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("读 {} 失败：{err}", path.display())),
    };
    let file: FacesFile =
        toml::from_str(&text).map_err(|err| format!("解析 {} 失败：{err}", path.display()))?;
    if file.schema_version != 0 && file.schema_version != 1 {
        return Err(format!(
            "不支持的 schema_version {}（只认 1）",
            file.schema_version
        ));
    }
    let mut service_types = BTreeMap::new();
    for (service_type, row) in file.service_types {
        if service_type.trim().is_empty() {
            return Err("service_types 含空 service_type".to_string());
        }
        service_types.insert(
            service_type,
            ServiceFaces {
                log_faces: row.log_faces,
                metric_faces: row.metric_faces,
            },
        );
    }
    Ok(Some(ServiceFacesTable {
        catalog_version: file.catalog_version,
        service_types,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checked_in_projection_maps_databases_and_kafka() {
        let path = crate::test_support::knowledge_file("service-faces.toml");
        let table = load_optional(&path).expect("load").expect("present");
        assert_eq!(
            table.catalog_version,
            Some(crate::test_support::real_catalog_version())
        );
        assert_eq!(
            table.metric_faces_for("postgres"),
            vec!["DatabaseMetrics".to_string()]
        );
        assert_eq!(
            table.metric_faces_for("kafka"),
            vec!["MessageQueueMetrics".to_string()]
        );
        assert!(table.faces_for("redis").metric_faces.is_empty());
        assert_eq!(
            table.faces_for("redis").log_faces,
            vec!["DatabaseService".to_string()]
        );
        assert!(table.has_collectable_face("postgres"));
        assert!(table.has_collectable_face("redis"));
        assert!(table.has_ready_collectable_face("postgres", |_| true));
        assert!(
            table.has_ready_collectable_face("redis", |family| { family == "DatabaseService" })
        );
        assert!(!table.has_ready_collectable_face("redis", |_| false));
        assert!(table.faces_for("unknown").is_empty());
        assert!(!table.has_collectable_face("unknown"));
    }
}
