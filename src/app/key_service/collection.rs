//! 从关键服务状态推导「该开哪些采集面」，并把它变成可执行命令。
//!
//! 授权（Grant）与采集（Collection）正交：本模块只处理**采集面**这一侧 ——
//! 哪些面应该 `ensure`、哪些该 `pause`、哪些该 `revoke`。
//!
//! ## 为什么按「面」而不是按实例下发
//!
//! 采集器的端点来自 agent 本机自探（`target = auto`），网关本来就不指定实例地址。
//! 所以工作天然是「一台机器的一个采集面」；关键服务只回答**这个面该不该开**。
//! 按实例下发既做不到（没有远端地址可写），也会把同一个面拆成多份工作。
//!
//! ## 类型 → 面的映射只收「今天就采得动」的
//!
//! `DatabaseMetrics`（PG / MySQL / Doris）与 `MessageQueueMetrics`（Kafka）在知识库里
//! 是 `active` 单元，派下去 agentd 就会自探并出数。
//!
//! **容器不需要宿主发布端口**：agentd 读 `/proc/<pid>/net` 就能拿到容器 netns 的地址，
//! 所以「只在 docker 内网」的库 / 队列同样能采（判定见 [`probeable`]）。
//!
//!
//! 映射来自知识库包 `service-faces.toml`（D4，源于 `wist-software-kb` profile）；
//! 新的可用探针只需更新 profile 并同步投影，不再改网关代码。

use std::collections::BTreeMap;

use async_trait::async_trait;
use wist_contracts::key_service::KeyService;

use super::lifecycle::{CollectionIntent, InstanceRecord};
use crate::app::service_faces::ServiceFacesTable;

/// agentd 能不能采到这个实例。
///
/// 两条通路，满足一条即可：
///
/// - **宿主侧端点**（`endpoints` 非空）：agentd 直接连（含 compose 发布的回环端口）；
/// - **容器**（`container_id` 非空）：agentd 以 root 读 `/proc/<pid>/net`，拿容器 netns
///   自己的地址（docker bridge / pod IP）去连 —— **不需要**宿主发布端口。
///
/// 两者都没有才是真的采不到：授权可以给，但不开采集面，否则一台只跑内部库的机器会领到
/// 一份永远出不了数的工作。
///
/// 与 `api::key_services` 的 `exposure` / `collectable` 是同一判定：页面说「可达」的实例，
/// 这里就必须愿意开面（不一致时现场表现是「页面说能采，但采集面永远没开」）。
pub fn probeable(service: &KeyService) -> bool {
    !service.endpoints.is_empty() || service.container_id.is_some()
}

/// 采集面动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CollectionAction {
    /// 确保这个面正在采（没有就授权，暂停了就恢复）。
    Ensure,
    /// 服务进入慢减期：暂停这个面，但保留授权。
    Pause,
    /// 撤销这个面（服务已撤销 / 不再需要）。
    Revoke,
}

impl CollectionAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ensure => "ensure",
            Self::Pause => "pause",
            Self::Revoke => "revoke",
        }
    }
}

/// 一条采集面命令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionCommand {
    pub agent_id: String,
    pub family: String,
    pub action: CollectionAction,
}

/// 执行采集面命令。实现方负责幂等：`Ensure` 面已开时不得反复重建工作。
#[async_trait]
pub trait CollectionExecutor: Send + Sync {
    async fn apply(&self, command: &CollectionCommand) -> Result<(), String>;
}

/// 已下发的面：`(agent_id, family) → 最后一次成功的动作`。
pub type AppliedFamilies = BTreeMap<(String, String), CollectionAction>;

/// 每台主机**希望**开的面（`Ensure` / `Pause`），只包含有采集器的类型。
///
/// 同一个面下多个实例的优先级：`Ensure` 高于 `Pause` —— 一台机上 PG 正常、MySQL
/// 进入慢减时，`DatabaseMetrics` 不该被暂停（它还承载着 PG 的采集）。
pub fn desired_families(
    records: &BTreeMap<String, InstanceRecord>,
    faces: &ServiceFacesTable,
) -> AppliedFamilies {
    let mut desired: AppliedFamilies = BTreeMap::new();
    for record in records.values() {
        // 采不到的实例（既没有宿主侧端点，也不是容器）：授权可以给，但不该驱动采集面。
        // 容器是例外：没有发布端口也能由 agentd 进容器网络直采。
        if !probeable(&record.service) {
            continue;
        }
        let action = match record.intent {
            CollectionIntent::On => CollectionAction::Ensure,
            CollectionIntent::Paused => CollectionAction::Pause,
            CollectionIntent::Off => continue,
        };
        // D4：服务类型→面读知识库投影（来源软件知识库 profile），不再手写映射。
        // 自动开面消费 metric_faces（当前探针只覆盖指标面）。
        for family in faces.metric_faces_for(&record.service.service_type) {
            let key = (record.service.host_id.clone(), family);
            match desired.get(&key) {
                Some(CollectionAction::Ensure) => {}
                _ => {
                    desired.insert(key, action);
                }
            }
        }
    }
    desired
}

/// 对比「希望」与「已下发」，产出本轮要执行的命令。
///
/// - 新出现或动作变化 → `Ensure` / `Pause`；
/// - 已下发但目前不希望开 → `Revoke`（只撤销**本链路下发过**的面，不碰人工授权）；
/// - 从未下发过且不希望开 → 不产生命令（避免对每个未采的机器刷撤销）。
pub fn plan(
    records: &BTreeMap<String, InstanceRecord>,
    applied: &AppliedFamilies,
    faces: &ServiceFacesTable,
) -> Vec<CollectionCommand> {
    let desired = desired_families(records, faces);
    let mut commands = Vec::new();

    for ((agent_id, family), action) in &desired {
        // `Pause` 只对「已经开过」的面有意义：从未下发的面直接忽略，避免记一条假的
        // applied 状态（后面服务重现时又会发 Ensure，看起来像一次无意义的往返）。
        if *action == CollectionAction::Pause
            && !applied.contains_key(&(agent_id.clone(), family.clone()))
        {
            continue;
        }
        if applied.get(&(agent_id.clone(), family.clone())) == Some(action) {
            continue;
        }
        commands.push(CollectionCommand {
            agent_id: agent_id.clone(),
            family: family.clone(),
            action: *action,
        });
    }
    for (agent_id, family) in applied.keys() {
        if desired.contains_key(&(agent_id.clone(), family.clone())) {
            continue;
        }
        commands.push(CollectionCommand {
            agent_id: agent_id.clone(),
            family: family.clone(),
            action: CollectionAction::Revoke,
        });
    }
    commands
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::key_service::lifecycle::{Grant, LifecycleStage};
    use wist_contracts::key_service::{KeyService, KeyServiceEndpoint, KeyServiceIdentity};

    fn record(
        host: &str,
        service_type: &str,
        intent: CollectionIntent,
        grant: Grant,
    ) -> InstanceRecord {
        let key = format!("{host}::{service_type}::1");
        InstanceRecord {
            service: KeyService {
                key,
                host_id: host.to_string(),
                service_type: service_type.to_string(),
                version: None,
                identity: KeyServiceIdentity {
                    kind: "package".to_string(),
                    value: service_type.to_string(),
                },
                endpoints: vec![KeyServiceEndpoint {
                    protocol: "tcp".to_string(),
                    bind_ip: "127.0.0.1".to_string(),
                    port: 5432,
                }],
                container_id: None,
                evidence: Vec::new(),
                last_seen: "2026-12-04T10:00:00Z".to_string(),
            },
            stage: LifecycleStage::Active,
            grant,
            collection: super::super::lifecycle::Collection::Off,
            intent,
            policy_id: None,
            missed_rounds: 0,
            first_seen_at: "2026-12-04T10:00:00Z".to_string(),
            updated_at: "2026-12-04T10:00:00Z".to_string(),
        }
    }

    fn records(items: Vec<InstanceRecord>) -> BTreeMap<String, InstanceRecord> {
        items
            .into_iter()
            .map(|record| (record.service.key.clone(), record))
            .collect()
    }

    fn faces() -> ServiceFacesTable {
        crate::app::service_faces::load_optional(&crate::test_support::knowledge_file(
            "service-faces.toml",
        ))
        .expect("load service faces")
        .expect("service-faces.toml present")
    }

    #[test]
    fn mapping_comes_from_the_knowledge_projection_not_a_hardcoded_match() {
        let faces = faces();
        assert_eq!(
            faces.metric_faces_for("postgres"),
            vec!["DatabaseMetrics".to_string()]
        );
        assert_eq!(
            faces.metric_faces_for("mysql"),
            vec!["DatabaseMetrics".to_string()]
        );
        assert_eq!(
            faces.metric_faces_for("doris"),
            vec!["DatabaseMetrics".to_string()]
        );
        assert_eq!(
            faces.metric_faces_for("kafka"),
            vec!["MessageQueueMetrics".to_string()]
        );
        // 当前没有指标探针的类型：授权可以给，但自动开面（只消费 metric_faces）不开。
        for service_type in ["redis", "mongodb", "rabbitmq", "nginx", "clickhouse"] {
            assert!(
                faces.metric_faces_for(service_type).is_empty(),
                "{service_type}"
            );
        }
        // 有日志面的类型在页面上仍可能「可采」；两者都没有（或日志面已删除）判不可采。
        // ready 判定由调用方传入（见 `has_ready_collectable_face`）。
        assert!(faces.has_collectable_face("redis"));
        // `NetworkService` 面删除后，nginx 暂无服务日志面。
        assert!(!faces.has_collectable_face("nginx"));
        assert!(!faces.has_collectable_face("rabbitmq"));
        assert!(!faces.has_collectable_face("mongodb"));
    }

    #[test]
    fn one_family_covers_explicitly_granted_instances_only() {
        let records = records(vec![
            record("h1", "postgres", CollectionIntent::On, Grant::Granted),
            record("h1", "mysql", CollectionIntent::On, Grant::Granted),
        ]);
        let desired = desired_families(&records, &faces());
        assert_eq!(desired.len(), 1);
        assert_eq!(
            desired[&("h1".to_string(), "DatabaseMetrics".to_string())],
            CollectionAction::Ensure
        );
    }

    #[test]
    fn internal_resource_does_not_drive_a_collection_family() {
        let mut internal = record("h1", "postgres", CollectionIntent::On, Grant::Granted);
        internal.service.endpoints.clear();
        let desired = desired_families(&records(vec![internal]), &faces());
        assert!(
            desired.is_empty(),
            "既没宿主端口也不是容器，采不到，不该开采集面：{desired:?}"
        );
    }

    /// 容器没有发布端口（只在 docker 网络里）也能采：agentd 读 `/proc/<pid>/net`
    /// 拿到容器 IP。这道闸如果仍按 `endpoints` 判，现场就是「库在跑、授权了、永远未采」。
    #[test]
    fn a_container_without_a_host_port_still_opens_the_family() {
        let mut container = record("h1", "postgres", CollectionIntent::On, Grant::Granted);
        container.service.key = "h1::postgres::container-wist-pg".to_string();
        container.service.endpoints.clear();
        container.service.container_id = Some("3adbdb2a6413".to_string());
        let desired = desired_families(&records(vec![container]), &faces());
        assert_eq!(
            desired[&("h1".to_string(), "DatabaseMetrics".to_string())],
            CollectionAction::Ensure
        );
    }

    #[test]
    fn container_identity_is_what_makes_an_instance_probeable() {
        let mut service = record("h1", "kafka", CollectionIntent::On, Grant::Granted).service;
        service.endpoints.clear();
        assert!(!probeable(&service), "无端点无容器：采不到");
        service.container_id = Some("abc".to_string());
        assert!(probeable(&service), "有容器身份：agentd 能进容器网络");
    }

    #[test]
    fn ensure_wins_over_pause_within_a_family() {
        let records = records(vec![
            record("h1", "postgres", CollectionIntent::On, Grant::Granted),
            record("h1", "mysql", CollectionIntent::Paused, Grant::Granted),
        ]);
        let desired = desired_families(&records, &faces());
        assert_eq!(
            desired[&("h1".to_string(), "DatabaseMetrics".to_string())],
            CollectionAction::Ensure
        );
    }

    #[test]
    fn only_paused_instances_pause_the_family() {
        let records = records(vec![record(
            "h1",
            "postgres",
            CollectionIntent::Paused,
            Grant::Granted,
        )]);
        let desired = desired_families(&records, &faces());
        assert_eq!(
            desired[&("h1".to_string(), "DatabaseMetrics".to_string())],
            CollectionAction::Pause
        );
    }

    #[test]
    fn candidates_never_open_a_family() {
        let records = records(vec![record(
            "h1",
            "postgres",
            CollectionIntent::Off,
            Grant::None,
        )]);
        assert!(desired_families(&records, &faces()).is_empty());
        assert!(plan(&records, &AppliedFamilies::new(), &faces()).is_empty());
    }

    #[test]
    fn plan_emits_only_changes_and_revokes_faces_we_opened() {
        let active = records(vec![record(
            "h1",
            "postgres",
            CollectionIntent::On,
            Grant::Granted,
        )]);
        let key = ("h1".to_string(), "DatabaseMetrics".to_string());

        // 首次：下发 Ensure。
        let commands = plan(&active, &AppliedFamilies::new(), &faces());
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].action, CollectionAction::Ensure);

        // 已下发：不再重复。
        let applied = AppliedFamilies::from([(key.clone(), CollectionAction::Ensure)]);
        assert!(plan(&active, &applied, &faces()).is_empty());

        // 服务撤销 → 只撤销本链路开过的面。
        let revoked = records(vec![]);
        let commands = plan(&revoked, &applied, &faces());
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].action, CollectionAction::Revoke);
        assert_eq!(commands[0].family, "DatabaseMetrics");

        // 从未开过的面不产生撤销。
        assert!(plan(&revoked, &AppliedFamilies::new(), &faces()).is_empty());
    }

    #[test]
    fn pause_for_a_face_we_never_opened_is_not_emitted() {
        let paused = records(vec![record(
            "h1",
            "postgres",
            CollectionIntent::Paused,
            Grant::Granted,
        )]);
        assert!(
            plan(&paused, &AppliedFamilies::new(), &faces()).is_empty(),
            "从没下发过的面不需要 Pause（执行器也无事可做）"
        );
    }

    #[test]
    fn pause_and_resume_are_planned_as_changes() {
        let key = ("h1".to_string(), "DatabaseMetrics".to_string());
        let paused = records(vec![record(
            "h1",
            "postgres",
            CollectionIntent::Paused,
            Grant::Granted,
        )]);
        let active = records(vec![record(
            "h1",
            "postgres",
            CollectionIntent::On,
            Grant::Granted,
        )]);

        let applied = AppliedFamilies::from([(key.clone(), CollectionAction::Ensure)]);
        let commands = plan(&paused, &applied, &faces());
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].action, CollectionAction::Pause);

        let applied = AppliedFamilies::from([(key, CollectionAction::Pause)]);
        let commands = plan(&active, &applied, &faces());
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].action, CollectionAction::Ensure);
    }
}
