//! 把「开通某个数据库实例的采集」编译成一份可审批的执行计划。
//!
//! 这是**采集审批**与**处置审批**共用同一条链路的落点：计划本身只是
//! `db.provision.apply` 一个步骤，审批 / 签发 / 下发 / 验签全部复用现有机制。
//!
//! ## 为什么 `service_key` 能从关键服务记录里推出来
//!
//! agentd 的凭据 key 由**唯一一处**规则决定（`wist_contracts::credential`）：
//! k8s `pod-<ns>-<pod>`、容器 `container-<容器名>`（拿不到名字退 `container-<id>`）、
//! 宿主 `port-<port>`。关键服务记录里正好有这几样线索：
//!
//! - pod 归属 → `evidence` 里的 `k8s=<namespace>/<pod>`；
//! - 容器锚点 → `evidence` 里的 `container=<name>`；
//! - 宿主实例 → `endpoints` 里的监听端口。
//!
//! 因此网关**不需要**再向 agent 要一遍 key，也不需要让调用方填容器 / 地址。
//! 注意是**容器名**不是容器 ID：名字重建不变，且与采集器读 `secrets/<engine>/<key>/password`
//! 的目录名必须逐字一致（不一致的现场表现是「已开通但读不到密码文件」）。

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use wist_contracts::action_plan::{
    ActionPlan, ActionPlanConstraints, ActionPlanMeta, ActionPlanProgram, ActionPlanStep,
    ActionPlanTarget, ApprovalMode, RiskLevel, STEP_KIND_INVOKE,
};
use wist_contracts::credential::{CredentialIdentity, resolve_credential_key};
use wist_contracts::key_service::service_type;

use super::lifecycle::InstanceRecord;

/// `target.selectors` 里的这个键，把审批单与关键服务实例绑起来。
///
/// 签发并成功下发后，网关据此把该实例的授权置为 `granted`。
pub const SELECTOR_KEY_SERVICE: &str = "key_service";
/// `target.selectors` 里的这个键，记录**实际下发给 agentd 的凭据 key**。
///
/// 与 `args.service_key` 是同一份值的两种表示：签发后网关用它做一次交叉校验，
/// 避免「批的是 A、下发到 B」的两处漂移。
pub const SELECTOR_CREDENTIAL_KEY: &str = "credential_key";
/// 自动开通账号的唯一 opcode。
pub const OP_PROVISION_APPLY: &str = "db.provision.apply";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Postgres,
    Mysql,
    Doris,
}

impl Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Doris => "doris",
        }
    }
}

pub fn engine_for(service_type: &str) -> Option<Engine> {
    match service_type {
        service_type::POSTGRES => Some(Engine::Postgres),
        service_type::MYSQL => Some(Engine::Mysql),
        service_type::DORIS => Some(Engine::Doris),
        _ => None,
    }
}

/// 关键服务记录 → agentd 的凭据 key。推不出来就 `None`（调用方回 409，不猜）。
///
/// 与 agentd 用**同一个**推导函数（`wist_contracts::credential::resolve_credential_key`）：
/// 两边各自抄一份规则，漂移一次现场就是「已开通但永远采不到」。
pub fn service_key_for(record: &InstanceRecord) -> Option<String> {
    if let Some(key) = container_credential_key(record) {
        return Some(key);
    }
    // 先认 key 里的稳定定位符（就是提取时选中的监听端口），再退回 endpoints。
    let port = record
        .service
        .key
        .rsplit("::")
        .next()
        .and_then(|locator| locator.trim().parse::<u16>().ok())
        .or_else(|| {
            record
                .service
                .endpoints
                .iter()
                .find(|endpoint| endpoint.protocol.eq_ignore_ascii_case("tcp"))
                .map(|endpoint| endpoint.port)
        })?;
    resolve_credential_key(&CredentialIdentity {
        host_port: Some(port),
        ..Default::default()
    })
    .map(|resolved| resolved.key)
}

/// 容器实例在 agentd 侧的凭据身份：`pod-<ns>-<pod>` / `container-<容器名>`
/// （名字拿不到时退回容器 ID）。`None` = 不是容器实例。
pub(crate) fn container_credential_key(record: &InstanceRecord) -> Option<String> {
    let container_id = record
        .service
        .container_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    // agentd 的容器身份是 **容器名 / pod**，不是容器 ID：容器重建后 ID 会变，名字是部署者固定下来的。
    let (k8s_namespace, k8s_pod) = match pod_of(record) {
        Some((namespace, pod)) => (Some(namespace), Some(pod)),
        None => (None, None),
    };
    resolve_credential_key(&CredentialIdentity {
        k8s_namespace,
        k8s_pod,
        container_name: container_name_of(record),
        container_id: Some(container_id),
        ..Default::default()
    })
    .map(|resolved| resolved.key)
}

/// 容器名：`KeyService::evidence` 里的 `container=<name>`（提取时由
/// `wist_contracts::key_service` 写入；前端 `keyServiceContainerName` 用的是同一个口径）。
pub(crate) fn container_name_of(record: &InstanceRecord) -> Option<&str> {
    record.service.evidence.iter().find_map(|entry| {
        entry
            .strip_prefix("container=")
            .map(str::trim)
            .filter(|name| !name.is_empty())
    })
}

/// pod 归属：`KeyService::evidence` 里的 `k8s=<namespace>/<pod>`。
///
/// 与 agentd 的 `pod-<namespace>-<pod>` 同一口径。只有一半（缺 namespace / 缺 pod）
/// 一律当作没有 —— 半截归属会算出一个谁也不认的 key。
pub(crate) fn pod_of(record: &InstanceRecord) -> Option<(&str, &str)> {
    record.service.evidence.iter().find_map(|entry| {
        let (namespace, pod) = entry.strip_prefix("k8s=")?.split_once('/')?;
        let namespace = namespace.trim();
        let pod = pod.trim();
        (!namespace.is_empty() && !pod.is_empty()).then_some((namespace, pod))
    })
}

/// 这个实例在**当前口径之外**、历史上可能用过的凭据 key。
///
/// 只为一处口径变化存在：容器身份从「容器 ID」改成「容器名」（contracts 0.17.4 / agentd 0.58）。
/// 旧审批单在申请那一刻就把凭据 key 冻进了计划，冻结值仍是 `container-<容器 ID>`；采集器现在
/// 读 `container-<容器名>`。不认这段历史，每次重投都会被判成「第一次开通」，于是
/// `rotate_existing = false` 撞上库里已存在的 `wist-probe` —— 用户点一次、批一次、签一次，
/// 还是不通，而且看不出去哪修。
///
/// 返回空 = 没有可继承的历史形状（宿主端口 / k8s pod 都是新加的，没有旧形状）。
pub fn legacy_credential_keys(record: &InstanceRecord) -> Vec<String> {
    let Some(container_id) = record
        .service
        .container_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Vec::new();
    };
    // 旧口径只有这一种形状：`container-<容器 ID>`（拿不到名字时的降级档也是它）。
    resolve_credential_key(&CredentialIdentity {
        container_id: Some(container_id),
        ..Default::default()
    })
    .map(|resolved| vec![resolved.key])
    .unwrap_or_default()
}

/// 从一份计划里取回绑定的关键服务 key（只有采集开通计划才有）。
pub fn key_service_of_plan(plan: &ActionPlan) -> Option<&str> {
    plan.target
        .selectors
        .get(SELECTOR_KEY_SERVICE)
        .map(String::as_str)
}

/// 计划里**下发给 agentd 的凭据 key**（`program.steps[].args.service_key`）。
pub fn credential_key_of_plan(plan: &ActionPlan) -> Option<&str> {
    plan.program
        .steps
        .iter()
        .find(|step| step.op.as_deref() == Some(OP_PROVISION_APPLY))
        .and_then(|step| step.args.as_ref())
        .and_then(|args| args.get("service_key"))
        .and_then(|value| value.as_str())
}

/// 这份计划是否**必须**由外部（审批人私钥）签发，不能用网关自签。
///
/// 开通计划会创建/轮换数据库里的特权账号，副作用不可撤销。如果允许网关自签，
/// 一个 admin token 就能完成「发起 → 投票 → 自签 → 下发」，请求人与审批人的
/// 分离名存实亡。因此这类计划只接受外部 attestation。
pub fn plan_needs_external_attestation(plan: &ActionPlan) -> bool {
    plan.program
        .steps
        .iter()
        .any(|step| step.kind == STEP_KIND_INVOKE && step.op.as_deref() == Some(OP_PROVISION_APPLY))
}

/// 编一份「开通采集」计划；审批单号由调用方的 `store_pending_approval` 铸。
#[allow(clippy::too_many_arguments)]
pub fn build_plan(
    record: &InstanceRecord,
    mut target: ActionPlanTarget,
    tenant_id: &str,
    environment_id: &str,
    requested_by: &str,
    reason: Option<String>,
    rotate_existing: bool,
    now: DateTime<Utc>,
    ttl_seconds: i64,
) -> Option<ActionPlan> {
    let engine = engine_for(&record.service.service_type)?;
    let service_key = service_key_for(record)?;
    let action_id = new_action_id(now);

    target
        .selectors
        .insert(SELECTOR_KEY_SERVICE.to_string(), record.service.key.clone());
    target
        .selectors
        .insert(SELECTOR_CREDENTIAL_KEY.to_string(), service_key.clone());

    Some(ActionPlan::new(
        ActionPlanMeta {
            action_id: action_id.clone(),
            request_id: action_id,
            template_id: None,
            tenant_id: tenant_id.to_string(),
            environment_id: environment_id.to_string(),
            plan_version: 1,
            compiled_at: format_ts(now),
            expires_at: format_ts(now + Duration::seconds(ttl_seconds.max(60))),
        },
        target,
        ActionPlanConstraints {
            risk_level: RiskLevel::R2,
            approval_ref: None,
            approval_mode: ApprovalMode::Required,
            requested_by: requested_by.to_string(),
            reason,
            max_total_duration_ms: 120_000,
            step_timeout_default_ms: 30_000,
            execution_profile: "agent_exec_v1".to_string(),
            required_capabilities: vec![OP_PROVISION_APPLY.to_string()],
            allow: None,
        },
        ActionPlanProgram {
            entry: "provision".to_string(),
            steps: vec![ActionPlanStep {
                id: "provision".to_string(),
                kind: "invoke".to_string(),
                op: Some(OP_PROVISION_APPLY.to_string()),
                args: Some(serde_json::json!({
                    "engine": engine.as_str(),
                    "service_key": service_key,
                    "rotate_existing": rotate_existing,
                })),
            }],
        },
    ))
}

fn format_ts(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// 与审批单号同一套做法：微秒 + 4 字节随机，撞主键的概率可忽略。
fn new_action_id(now: DateTime<Utc>) -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut suffix = [0u8; 4];
    if SystemRandom::new().fill(&mut suffix).is_ok() {
        let hex: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("act_prov_{}_{hex}", now.timestamp_micros())
    } else {
        format!("act_prov_{}", now.timestamp_micros())
    }
}

/// 方便测试构造一个最小 target。
pub fn target_for(
    agent_id: &str,
    instance_id: Option<String>,
    node_id: &str,
    host_name: Option<String>,
    platform: &str,
    arch: &str,
) -> ActionPlanTarget {
    ActionPlanTarget {
        agent_id: agent_id.to_string(),
        instance_id,
        node_id: node_id.to_string(),
        host_name,
        platform: platform.to_string(),
        arch: arch.to_string(),
        selectors: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::key_service::lifecycle::{Collection, CollectionIntent, Grant, LifecycleStage};
    use wist_contracts::key_service::{KeyService, KeyServiceEndpoint, KeyServiceIdentity};

    fn record(service_type: &str, container_id: Option<&str>, port: u16) -> InstanceRecord {
        let key = format!("agent-a::{service_type}::{port}");
        InstanceRecord {
            service: KeyService {
                key,
                host_id: "agent-a".to_string(),
                service_type: service_type.to_string(),
                version: None,
                identity: KeyServiceIdentity {
                    kind: "container".to_string(),
                    value: service_type.to_string(),
                },
                endpoints: vec![KeyServiceEndpoint {
                    protocol: "tcp".to_string(),
                    bind_ip: "127.0.0.1".to_string(),
                    port,
                }],
                container_id: container_id.map(str::to_string),
                evidence: Vec::new(),
                last_seen: "2026-12-05T00:00:00Z".to_string(),
            },
            stage: LifecycleStage::Active,
            grant: Grant::None,
            collection: Collection::Off,
            intent: CollectionIntent::Off,
            policy_id: None,
            missed_rounds: 0,
            first_seen_at: "2026-12-05T00:00:00Z".to_string(),
            updated_at: "2026-12-05T00:00:00Z".to_string(),
        }
    }

    fn target() -> ActionPlanTarget {
        target_for(
            "agent-a",
            Some("instance-a".to_string()),
            "node-a",
            Some("host-a".to_string()),
            "linux",
            "x86_64",
        )
    }

    #[test]
    fn container_instances_use_the_container_name_not_the_id() {
        let mut record = record("postgres", Some("abc123"), 5432);
        record
            .service
            .evidence
            .push("container=warp-hub-dev-pg".to_string());
        assert_eq!(
            service_key_for(&record).as_deref(),
            Some("container-warp-hub-dev-pg"),
            "agentd 的凭据目录是容器名；用容器 ID 会写成另一个目录，采集器读不到"
        );
    }

    #[test]
    fn container_names_are_sanitised_like_the_collector() {
        let mut record = record("postgres", Some("abc123"), 5432);
        record
            .service
            .evidence
            .push("container=Warp_Hub.PG".to_string());
        assert_eq!(
            service_key_for(&record).as_deref(),
            Some("container-warp-hub-pg"),
            "必须与 agentd 的 sanitize_key 同规则（小写 / 非字母数字变 -）"
        );
    }

    #[test]
    fn an_old_container_record_without_evidence_falls_back_to_the_container_id() {
        // 0.17.2 之前的记录没有 `container=` 行；agentd 拿不到名字时也用容器 ID 当名字。
        let record = record("postgres", Some("abc123"), 5432);
        assert_eq!(
            service_key_for(&record).as_deref(),
            Some("container-abc123")
        );
    }

    #[test]
    fn a_k8s_pod_key_matches_what_agentd_derives() {
        // agentd 对 pod 里的库用 `pod-<ns>-<pod>`；网关必须从 `k8s=` 证据得到同一个值，
        // 否则「已授权」在页面上永远是未采。
        let mut record = record("mysql", Some("abc123"), 3306);
        record.service.evidence = vec![
            "container=mysql".to_string(),
            "k8s=prod/mysql-0".to_string(),
        ];
        assert_eq!(
            service_key_for(&record).as_deref(),
            Some("pod-prod-mysql-0"),
            "pod 归属比容器名优先，且与 agentd 同一口径"
        );
    }

    #[test]
    fn a_half_pod_evidence_is_ignored() {
        for evidence in ["k8s=prod", "k8s=/mysql-0", "k8s=prod/", "k8s=/"] {
            let mut record = record("mysql", Some("abc123"), 3306);
            record.service.evidence = vec!["container=mysql".to_string(), evidence.to_string()];
            assert_eq!(
                service_key_for(&record).as_deref(),
                Some("container-mysql"),
                "{evidence} 不能被当成完整的 pod 归属"
            );
        }
    }

    /// 容器名安全化后为空（纯标点）时不能拼出 `container` 这种共用目录。
    #[test]
    fn an_unusable_container_name_falls_back_to_the_container_id() {
        let mut record = record("mysql", Some("abc123"), 3306);
        record.service.evidence.push("container=___".to_string());
        assert_eq!(
            service_key_for(&record).as_deref(),
            Some("container-abc123")
        );
    }

    #[test]
    fn the_legacy_container_key_is_the_container_id_one() {
        // 迁移前容器用的是容器 ID 目录；重投要认它，否则 `rotate_existing` 永远是 false。
        let mut record = record("postgres", Some("36fa4403"), 35432);
        record
            .service
            .evidence
            .push("container=test-postgres-1".to_string());
        assert_eq!(
            service_key_for(&record).as_deref(),
            Some("container-test-postgres-1")
        );
        assert_eq!(legacy_credential_keys(&record), vec!["container-36fa4403"]);
    }

    #[test]
    fn host_records_have_no_legacy_shape() {
        // 宿主端口实例（没有容器）本次口径没变，不需要继承任何历史目录。
        assert!(legacy_credential_keys(&record("postgres", None, 5432)).is_empty());
    }

    #[test]
    fn k8s_pods_inherit_the_container_id_history_too() {
        // pod 上的库在迁移前也只有 `container-<ID>` 这一种目录；pod key 是这次新加的。
        let mut record = record("mysql", Some("abc123"), 3306);
        record.service.evidence = vec![
            "container=mysql".to_string(),
            "k8s=prod/mysql-0".to_string(),
        ];
        assert_eq!(
            service_key_for(&record).as_deref(),
            Some("pod-prod-mysql-0")
        );
        assert_eq!(legacy_credential_keys(&record), vec!["container-abc123"]);
    }

    #[test]
    fn host_instances_use_the_port_credential_key() {
        let record = record("postgres", None, 5432);
        assert_eq!(service_key_for(&record).as_deref(), Some("port-5432"));
    }

    #[test]
    fn a_non_numeric_locator_falls_back_to_the_listening_endpoint() {
        let mut record = record("postgres", None, 5432);
        record.service.key = "agent-a::postgres::systemd-unit".to_string();
        assert_eq!(service_key_for(&record).as_deref(), Some("port-5432"));
    }

    #[test]
    fn a_record_without_container_or_endpoint_has_no_credential_key() {
        let mut record = record("postgres", None, 5432);
        record.service.key = "agent-a::postgres::systemd-unit".to_string();
        record.service.endpoints.clear();
        assert_eq!(service_key_for(&record), None);
    }

    #[test]
    fn unsupported_service_types_do_not_build_a_plan() {
        let record = record("redis", None, 6379);
        assert!(engine_for("redis").is_none());
        assert!(
            build_plan(
                &record,
                target(),
                "tenant-a",
                "env-a",
                "admin",
                None,
                false,
                Utc::now(),
                600,
            )
            .is_none()
        );
    }

    #[test]
    fn the_plan_is_a_single_approved_provision_step() {
        let record = record("postgres", Some("abc123"), 5432);
        let plan = build_plan(
            &record,
            target(),
            "tenant-a",
            "env-a",
            "admin:test",
            Some("开通采集".to_string()),
            false,
            Utc::now(),
            600,
        )
        .expect("plan");

        assert_eq!(plan.constraints.risk_level, RiskLevel::R2);
        assert_eq!(plan.constraints.approval_mode, ApprovalMode::Required);
        assert_eq!(
            plan.constraints.required_capabilities,
            vec![OP_PROVISION_APPLY.to_string()]
        );
        assert_eq!(plan.program.steps.len(), 1);
        let step = &plan.program.steps[0];
        assert_eq!(step.op.as_deref(), Some(OP_PROVISION_APPLY));
        let args = step.args.as_ref().expect("args");
        assert_eq!(args["engine"], "postgres");
        assert_eq!(args["service_key"], "container-abc123");
        assert_eq!(args["rotate_existing"], false);
        // 审批人看到的 selector 与实际下发的凭据 key 必须是同一份值。
        assert_eq!(
            plan.target
                .selectors
                .get(SELECTOR_CREDENTIAL_KEY)
                .map(String::as_str),
            Some("container-abc123")
        );
        assert_eq!(key_service_of_plan(&plan), Some("agent-a::postgres::5432"));
        assert!(
            plan.meta.expires_at > plan.meta.compiled_at,
            "审批单必须在计划到期之前处理"
        );
        let compiled = DateTime::parse_from_rfc3339(&plan.meta.compiled_at).expect("compiled_at");
        let expires = DateTime::parse_from_rfc3339(&plan.meta.expires_at).expect("expires_at");
        assert!(
            (expires - compiled).num_seconds() >= 600,
            "计划不能比扫描到的 TTL 更短"
        );
    }

    #[test]
    fn rotation_is_visible_in_the_signed_args() {
        let record = record("postgres", Some("abc123"), 5432);
        let plan = build_plan(
            &record,
            target(),
            "tenant-a",
            "env-a",
            "admin",
            None,
            true,
            Utc::now(),
            600,
        )
        .expect("plan");
        assert_eq!(
            plan.program.steps[0].args.as_ref().expect("args")["rotate_existing"],
            true
        );
    }

    #[test]
    fn the_selector_and_args_survive_plan_serialization() {
        let record = record("postgres", Some("abc123"), 5432);
        let plan = build_plan(
            &record,
            target(),
            "tenant-a",
            "env-a",
            "admin",
            None,
            false,
            Utc::now(),
            600,
        )
        .expect("plan");

        // `grant_provisioned_key_service` 解析的是**签发后落库的 JSON**，不是内存对象。
        let json = serde_json::to_string(&plan).expect("serialize");
        let parsed: ActionPlan = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(
            key_service_of_plan(&parsed),
            Some("agent-a::postgres::5432")
        );
        assert_eq!(
            parsed.program.steps[0].args.as_ref().expect("args")["service_key"],
            "container-abc123"
        );
        assert_eq!(
            parsed
                .target
                .selectors
                .get(SELECTOR_CREDENTIAL_KEY)
                .map(String::as_str),
            Some("container-abc123")
        );
    }

    #[test]
    fn a_plan_without_the_selector_has_no_key_service() {
        let record = record("postgres", None, 5432);
        let mut plan = build_plan(
            &record,
            target(),
            "tenant-a",
            "env-a",
            "admin",
            None,
            false,
            Utc::now(),
            600,
        )
        .expect("plan");
        plan.target.selectors.clear();
        assert_eq!(key_service_of_plan(&plan), None);
    }

    #[test]
    fn every_request_gets_its_own_action_id() {
        let record = record("postgres", None, 5432);
        let now = Utc::now();
        let first = build_plan(
            &record,
            target(),
            "tenant-a",
            "env-a",
            "admin",
            None,
            false,
            now,
            600,
        )
        .expect("first");
        let second = build_plan(
            &record,
            target(),
            "tenant-a",
            "env-a",
            "admin",
            None,
            false,
            now,
            600,
        )
        .expect("second");
        assert_ne!(first.meta.action_id, second.meta.action_id);
    }

    #[test]
    fn provision_plans_require_external_attestation_but_other_plans_do_not() {
        let record = record("postgres", Some("abc123"), 5432);
        let plan = build_plan(
            &record,
            target(),
            "tenant-a",
            "env-a",
            "admin",
            None,
            false,
            Utc::now(),
            600,
        )
        .expect("plan");
        assert!(plan_needs_external_attestation(&plan));

        let mut disposal = plan;
        disposal.program.steps[0].op = Some("disk.cleanup.apply".to_string());
        assert!(!plan_needs_external_attestation(&disposal));
    }

    #[test]
    fn every_database_engine_maps_to_its_wire_name() {
        for (service, engine) in [
            ("postgres", "postgres"),
            ("mysql", "mysql"),
            ("doris", "doris"),
        ] {
            assert_eq!(engine_for(service).map(Engine::as_str), Some(engine));
        }
    }
}
