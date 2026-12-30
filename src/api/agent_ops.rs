use super::admin_ops::{GrantWorkRequest, grant_standing_work_as};
use super::codes;
use axum::{
    Json,
    extract::{Extension, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};

use crate::infra::{
    AgentFactSummaryMarks, AgentStatusUpdate, CertificateRegistration,
    DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECONDS, DISCOVERY_SNAPSHOT_SCOPE_AGENT,
    DISCOVERY_SNAPSHOT_SCOPE_APPLIED, DISCOVERY_SNAPSHOT_SCOPE_GLOBAL, RenewCredential,
    StoredAgentCertificateStatus, StoredAgentFactSummary, StoredAgentRegistration,
    StoredDiscoverySnapshotSetting, StoredPurposeSuggestion, StoredWorkResult,
    VerifiedAgentIdentity, effective_standing, new_secret_token, outstanding_one_shot,
};
use wist_api::action_result::{ActionResultAck, ReportActionResult};
use wist_api::discovery_policies::{
    DiscoveryPoliciesReturned, POLL_DISCOVERY_POLICIES_KIND, PollDiscoveryPolicies,
};
use wist_api::discovery_snapshot::{
    DiscoverySnapshotGrant, GRANT_SOURCE_AGENT, GRANT_SOURCE_GLOBAL, POLL_DISCOVERY_SNAPSHOT_KIND,
    PollDiscoverySnapshot,
};
use wist_api::enrollment::{
    CredentialBundle, CredentialRenewal, CredentialRenewed, RENEW_AGENT_CREDENTIAL_KIND,
};
use wist_api::facts::{
    FactSummaryAccepted, FactSummaryAckStatus, REPORT_AGENT_FACT_SUMMARY_KIND,
    ReportAgentFactSummary,
};
use wist_api::status::{AgentCommand, AgentStatusAck, AgentStatusReport, command_kind};
use wist_api::uplink::{AgentUplinkGrant, POLL_AGENT_UPLINK_KIND, PollAgentUplink};
use wist_api::work::{
    ACK_WORK_KIND, AckWork, POLL_WORK_KIND, PollWork, REPORT_WORK_RESULT_KIND, ReportWorkResult,
    WorkAccepted, WorkGrant, WorkResultAccepted,
};
use wist_contracts::API_VERSION_V1;
use wist_contracts::action_result::{FinalStatus, StepStatus};
use wist_contracts::fact_summary::FactContent;
use wist_contracts::work::AGENT_REPORTABLE_WORK_STATUSES;
use wist_control::types::DateTime;
use wist_control::{AgentControlCommandsReturned, PollControlCommands};

use super::ApiState;
use super::error::ApiError;

/// 一次状态回执最多下发多少条待执行命令。
///
/// 命令是低频维护动作，回执是 3s 心跳；设上限是为了不让一条畸形队列把响应体撑大。
/// 超出的部分留在库里，下一次上报继续下发。
const MAX_PENDING_COMMANDS_PER_ACK: usize = 8;

/// 未确认命令的待执行窗口。
///
/// 超过就不再下发：旧 agent 根本不解析回执，没有这个收口就会每 3s 重发一次、永不结束。
/// 与 agentd 自己的 stale 窗口（10 分钟）错开：给「机器短暂离线」留一次真正的执行机会。
///
/// 两处收口都要用这个值：状态上报的回执（下发前扫一遍）、管理面查询（否则一台
/// 长期不上报的 Agent 会永远显示「等待认领」）。
pub(crate) const PENDING_COMMAND_TTL_MS: i64 = 60 * 60 * 1000;

/// 过期命令清理的最小间隔。
///
/// TTL 是 **60 分钟**，而心跳是 30 秒 —— 以前每拍都开一个写事务（绝大多数时候 0 行受影响），
/// 纯属白写。现在按此刻度节流（现场每台每分钟 2 次 → 5 分钟 1 次）。
const COMMAND_EXPIRY_INTERVAL_MS: i64 = 5 * 60 * 1000;

pub async fn submit_agent_status(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<AgentStatusReport>,
) -> Response {
    match authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        Ok(agent) => {
            if let Err(err) = wist_validate::collection::validate_agent_status_report(&input) {
                return ApiError::bad_request(
                    codes::INVALID_AGENT_STATUS_REPORT,
                    format!("invalid agent status report: {}", err.code),
                )
                .into_response();
            }
            let now_utc = chrono::Utc::now();
            let last_seen_at = now_utc.to_rfc3339();
            let memory_bytes = input.memory_bytes;
            let cpu_percent = input.cpu_percent;
            let cpu_cores = input.cpu_cores;
            let admin_latency_ms = input.admin_latency_ms;
            let discovery_policy_version = input.discovery_policy_version;
            // **运行态只写内存**（默认 30s 一拍）。落库会把 SQLite 的单写者占满，并引发
            // `SQLITE_BUSY_SNAPSHOT` 把正常心跳打成 500 —— 见 `infra::runtime_plane`。
            // `authenticate_agent` 已经验明身份且库里确有这行，所以这里不再查存在性。
            state.runtime_plane.record_status(
                &agent.agent_id,
                &AgentStatusUpdate {
                    agent_id: &agent.agent_id,
                    instance_id: &input.instance_id,
                    boot_id: "",
                    version: &input.version,
                    last_seen_at: &last_seen_at,
                    memory_bytes,
                    cpu_percent,
                    cpu_cores,
                    admin_latency_ms,
                    discovery_policy_version,
                    work_state_changes: input.work_state_changes.clone(),
                    local_work: input.local_work.clone(),
                    // 与 local_work 同口径：`None`（旧版本 agentd 没带）保持上一次的值。
                    uplink_state: input.uplink_state.clone(),
                    // D7 能力清单：同样“没带就不清”。旧 agentd 一直不报，网关就一直按
                    // “不知道”处理（不做能力裁剪），不会因为某次老报文把清单擦掉。
                    logs_capabilities: input.logs_capabilities.clone(),
                    // 调查能力（G2）：同样“没带就不清”。`None` 在**入队前**被当作「不可用」
                    // （见 `api::investigations`），而不是「什么都会」。
                    investigation_capabilities: input.investigation_capabilities.clone(),
                    // 执行能力（E2）：同样“没带就不清”。`None` 在**入队前**被当作「不可用」
                    // （见 `api::action_plans`），而不是「什么计划都接」。
                    exec_capabilities: input.exec_capabilities.clone(),
                },
            );
            // 迁出通道能力：事实抽取（与调查能力同口径，`None` 不清上一次的值）。
            if input.fact_extraction_capabilities.is_some() {
                state.runtime_plane.record_fact_extraction_capabilities(
                    &agent.agent_id,
                    input.fact_extraction_capabilities.as_ref(),
                );
            }
            if input.self_check_capabilities.is_some() {
                state.runtime_plane.record_self_check_capabilities(
                    &agent.agent_id,
                    input.self_check_capabilities.as_ref(),
                );
            }
            if input.watch_flow_capabilities.is_some() {
                state.runtime_plane.record_watch_flow_capabilities(
                    &agent.agent_id,
                    input.watch_flow_capabilities.as_ref(),
                );
            }
            // 机器画像回填（机器名 / node_id / 网卡地址）：凭证书首触重建登记时是空的，靠这里补齐。
            // 与心跳同口径：只写内存（重启后靠库里的上次已知值垫着）。
            if let Some(profile) = input.machine_profile.as_ref() {
                let ip_addresses = serde_json::to_string(&profile.ip_addresses).ok();
                state.runtime_plane.record_machine_profile(
                    &crate::infra::AgentMachineProfileUpdate {
                        agent_id: &agent.agent_id,
                        node_id: &profile.node_id,
                        hostname: &profile.hostname,
                        machine_id: &profile.machine_id,
                        ip_addresses: ip_addresses.as_deref(),
                        updated_at: &last_seen_at,
                    },
                );
            }
            // 客户端证书状态（mTLS）：agent 本地判定、网关只留最近一份供页面看。
            if let Some(certificate) = input.certificate_status.as_ref() {
                state
                    .runtime_plane
                    .record_certificate(&StoredAgentCertificateStatus {
                        agent_id: agent.agent_id.clone(),
                        not_after: certificate.not_after.clone(),
                        remaining_seconds: certificate.remaining_seconds,
                        state: certificate.state.clone(),
                        last_renewal: certificate.last_renewal.clone(),
                        reported_at: last_seen_at.clone(),
                    });
            }
            // agent 自身的运行指标**不在这里写时序**：自观测属于指标面，由 agentd 的
            // 指标帧经数据面（wparse）落到这台 VM，网关只把状态里的值留给页面即时展示。
            // 两条链路都写同一组 `agent_*` 名时，VM 上会出现两条同义序列（label 集还不一样），
            // `count`/`sum` 类查询会双计 —— 所以写入权只保留在数据面那一条。
            // 代价：`agentd < 0.20`（不发自观测指标帧）的机器没有自观测历史。
            // 一次性命令：先把 agent 回传的结果落库（条件更新），再取待下发的。
            // 顺序不能反 —— 反了会把刚回传结果的命令又下发一次（agent 会去重，但白一个来回）。
            for ack in &input.command_acks {
                match state
                    .store
                    .ack_agent_command(
                        &agent.agent_id,
                        &ack.command_id,
                        &last_seen_at,
                        &ack.outcome,
                        &ack.detail,
                    )
                    .await
                {
                    // `false` = 命令已被覆盖 / 已确认过（正常竞态），不报错。
                    Ok(_) => {}
                    Err(err) => log::warn!(
                        "event=AgentCommandAckFailed agent_id={} command_id={} detail=\"{err}\"",
                        agent.agent_id,
                        ack.command_id
                    ),
                }
            }
            // 过期命令清理：TTL 60 分钟，按最小间隔节流（心跳 30s 一拍，不节流就是白写）。
            if state.runtime_plane.claim_command_expiry(
                &agent.agent_id,
                now_utc.timestamp_millis(),
                COMMAND_EXPIRY_INTERVAL_MS,
            ) && let Err(err) = state
                .store
                .expire_pending_agent_commands(
                    &agent.agent_id,
                    now_utc.timestamp_millis() - PENDING_COMMAND_TTL_MS,
                    &last_seen_at,
                )
                .await
            {
                log::warn!(
                    "event=AgentCommandExpireFailed agent_id={} detail=\"{err}\"",
                    agent.agent_id
                );
            }
            let commands = match state
                .store
                .list_pending_agent_commands(&agent.agent_id, MAX_PENDING_COMMANDS_PER_ACK)
                .await
            {
                Ok(rows) => {
                    // 调查按 FIFO 串行：同一时刻只把最早一条 `investigate` 交给 agentd，
                    // 后面的排队行留着等第一条回执终态后再下发（agentd 不会替我们串行）。
                    // 其它 kind 不受影响，照旧并行下发。
                    let mut investigation_delivered = false;
                    rows.into_iter()
                        .filter_map(|row| {
                            if row.kind == command_kind::INVESTIGATE {
                                if investigation_delivered {
                                    return None;
                                }
                                investigation_delivered = true;
                            }
                            Some(AgentCommand {
                                command_id: row.command_id,
                                requested_at_ms: row.requested_at_ms,
                                kind: row.kind,
                                params: row.params,
                            })
                        })
                        .collect()
                }
                Err(err) => {
                    log::warn!(
                        "event=AgentCommandLoadFailed agent_id={} detail=\"{err}\"",
                        agent.agent_id
                    );
                    Vec::new()
                }
            };
            (
                StatusCode::ACCEPTED,
                Json(AgentStatusAck {
                    agent_id: input.agent_id,
                    instance_id: input.instance_id,
                    acknowledged_at: now_utc.to_rfc3339(),
                    commands,
                }),
            )
                .into_response()
        }
        Err(response) => response,
    }
}

pub async fn poll_control_commands(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<PollControlCommands>,
) -> Response {
    match authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        Ok(_) => (
            StatusCode::OK,
            Json(AgentControlCommandsReturned {
                messages: Vec::new(),
                next_sequence: input.last_seen_sequence,
                agent_id: input.agent_id,
                returned_at: DateTime::now(),
                instance_id: input.instance_id,
            }),
        )
            .into_response(),
        Err(response) => response,
    }
}

/// agentd 拉取发现方向策略表（控制面，复用 agent 凭据）。
///
/// 未配置策略表时回 **503**，而不是一份空表：空表会让「平台没发布策略」与
/// 「这台网关从未配置」变得无法区分，而 agentd 必须能分辨才能决定是应用空策略
/// 还是继续用自己的内建默认值 —— 静默发空表等于把平台的配置缺失伪装成一次成功下发。
///
/// 策略表是幂等内容：拉到的 `policy_version` 未变时由 agentd 自行跳过重算。
pub async fn poll_discovery_policies(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<PollDiscoveryPolicies>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != POLL_DISCOVERY_POLICIES_KIND {
        return ApiError::bad_request(
            codes::INVALID_DISCOVERY_POLICIES_POLL,
            "invalid discovery policies poll",
        )
        .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }
    let knowledge = state.knowledge();
    match knowledge.discovery_policies.as_deref() {
        Some(set) => {
            // 探测白名单由**采集目录**推导（`path_exists:` 条件），不是策展表自带的：
            // 两处各写一份必然漂移。目录为空时白名单也为空 → agent 不探，`path_exists`
            // 求值自然是 Unknown（不冒充「不存在」）。
            let probe_paths = knowledge
                .content
                .as_deref()
                .map(|content| content.probe_paths())
                .unwrap_or_default();
            let mut set = set.clone();
            set.probe_paths = probe_paths;
            (
                StatusCode::OK,
                Json(DiscoveryPoliciesReturned::from_set(
                    &set,
                    chrono::Utc::now().to_rfc3339(),
                )),
            )
                .into_response()
        }
        None => ApiError::unavailable(
            codes::DISCOVERY_POLICY_TABLE_UNCONFIGURED,
            "discovery policy table is not configured",
        )
        .into_response(),
    }
}

/// agentd → 网关：拉取工作授权快照（`PollWork`）。
///
/// 幂等：同一份拉两次得到同一份（除了 `granted_at`）。不承担「指令重放」的语义 ——
/// 正因如此，agentd 断网重启后只需重新拉一次就回到期望，网关不用记「推到哪了」。
pub async fn poll_work(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<PollWork>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != POLL_WORK_KIND {
        return ApiError::bad_request(codes::INVALID_WORK_POLL, "invalid work poll")
            .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }
    match build_work_grant(&state, &input.agent_id).await {
        Ok(grant) => Json(grant).into_response(),
        Err(err) => ApiError::internal(
            codes::WORK_GRANT_BUILD_FAILED,
            "failed to build work grant",
            err,
        )
        .into_response(),
    }
}

/// agentd → 网关：拉取「数据面上送是否启用、目标在哪」的当前期望（`PollAgentUplink`）。
///
/// 与 [`poll_work`] 同形：同一套 agent 凭据、同一份实例标识、同一类「拉期望状态」的动作，
/// 只是期望状态的内容不同。计算规则见 [`build_agent_uplink_grant`]。
///
/// ## 为什么另开端点，不塞进 [`WorkGrant`] 的字段
///
/// `WorkGrant` 带 `#[serde(deny_unknown_fields)]`。往里加字段会让「新网关 + 旧 agentd」
/// 直接解析失败：旧 agentd 连工作授权都收不到，会停在最后一次应用的工作上 —— 这是
/// 舰队级的静默停摆。独立端点对两个方向都安全：旧 agentd 从不调它；新 agentd 遇到旧网关
/// 得到 404，按「无下发」回落本机 `[telemetry.logs.output]`。契约见 `wist_contracts::agent_uplink`。
///
/// 出错口径与 [`poll_work`] 一致，回 500 而不是「按待命处理」：待命是「关掉上送」的**实质
/// 决定**，会把一台本该上送的 Agent 悄悄停采；而一次失败的 poll 只是让 agentd 重试、
/// 沿用上一次的期望。宁可让它重试，也不要在读库失败时替它做关机决定。
pub async fn poll_agent_uplink(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<PollAgentUplink>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != POLL_AGENT_UPLINK_KIND {
        return ApiError::bad_request(codes::INVALID_UPLINK_POLL, "invalid uplink poll")
            .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }
    match build_agent_uplink_grant(&state, &input.agent_id).await {
        Ok(grant) => Json(grant).into_response(),
        Err(err) => ApiError::internal(
            codes::AGENT_UPLINK_GRANT_BUILD_FAILED,
            "failed to build agent uplink grant",
            err,
        )
        .into_response(),
    }
}

/// agentd → 网关：拉取「原文发现快照上送」的控制面设置。
///
/// **没有设置时回 204**，而不是「按默认值下发」：网关对周期没有意见时，Agent 应当继续用
/// 本机 `[discovery]` —— 本机配置是离线 / 旧网关 / 未入网时唯一的来源，不能被一个空设置
/// 永久压掉（与 `agent_uplink` 的「未设置就不下发上送段」同一取舍）。
///
/// 请求里搭车的 `applied` 回传是**尽力而为**：写库失败只 warn，不影响本次下发。
/// 反过来（因为展示信息写失败而拒绝下发周期）会把小故障放大成采集周期不更新。
pub async fn poll_discovery_snapshot(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<PollDiscoverySnapshot>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != POLL_DISCOVERY_SNAPSHOT_KIND {
        return ApiError::bad_request(
            codes::INVALID_DISCOVERY_SNAPSHOT_POLL,
            "invalid discovery snapshot poll",
        )
        .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }

    if let Some(applied) = input.applied.as_ref() {
        let row = StoredDiscoverySnapshotSetting {
            scope: DISCOVERY_SNAPSHOT_SCOPE_APPLIED.to_string(),
            agent_id: input.agent_id.clone(),
            enabled: applied.enabled,
            interval_seconds: applied
                .interval_seconds
                .max(DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECONDS),
            source: applied.source.clone(),
            updated_by: String::new(),
            updated_at: chrono::Utc::now().to_rfc3339(),
        };
        if let Err(err) = state.store.upsert_discovery_snapshot_applied(&row).await {
            // 只影响管理面的「实际生效」展示，不影响本次下发。
            log::warn!("failed to record applied discovery snapshot state: {err}");
        }
    }

    match effective_discovery_snapshot(&state, &input.agent_id).await {
        Ok(Some(setting)) => {
            let source = if setting.scope == DISCOVERY_SNAPSHOT_SCOPE_AGENT {
                GRANT_SOURCE_AGENT
            } else {
                GRANT_SOURCE_GLOBAL
            };
            Json(DiscoverySnapshotGrant {
                enabled: setting.enabled,
                interval_seconds: setting
                    .interval_seconds
                    .max(DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECONDS),
                source: source.to_string(),
                granted_at: chrono::Utc::now().to_rfc3339(),
            })
            .into_response()
        }
        // 「没有意见」：Agent 继续用本机配置。
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        // 读库失败不能按「没有设置」处理：那会让一台本该 1 小时一帧的机器悄悄变回本机值。
        // 宁可不回（Agent 保留上一次的期望），也不要在读库失败时替它做决定。
        Err(err) => ApiError::internal(
            codes::DISCOVERY_SNAPSHOT_GRANT_BUILD_FAILED,
            "failed to build discovery snapshot grant",
            err,
        )
        .into_response(),
    }
}

/// 解析某 Agent 的原文快照上送设置：**单机覆盖 > 全局**；两者都没有 = 没有意见（`None`）。
///
/// 与 `effective_agent_uplink` 的差别就在这里：上送地址是**部署级单例**，而快照周期要能
/// 按机器不同（这正是本特性存在的理由），所以这里多一层单机覆盖。
pub async fn effective_discovery_snapshot(
    state: &ApiState,
    agent_id: &str,
) -> Result<Option<StoredDiscoverySnapshotSetting>, crate::infra::StoreError> {
    let rows = state.store.list_discovery_snapshot_settings().await?;
    let global = rows
        .iter()
        .find(|row| row.scope == DISCOVERY_SNAPSHOT_SCOPE_GLOBAL)
        .cloned();
    let per_agent = rows
        .iter()
        .find(|row| row.scope == DISCOVERY_SNAPSHOT_SCOPE_AGENT && row.agent_id == agent_id)
        .cloned();
    Ok(per_agent.or(global))
}

/// 组装某 Agent 的授权快照（下发与查看共用同一份口径）。
///
/// 只带**当前生效**的：常驻 `active`/`paused`、一次性未了结。被取代/已撤回/已了结的
/// 留在库里供审计，但不发给 Agent —— 快照是「现在的期望」，不是历史。
pub async fn build_work_grant(
    state: &ApiState,
    agent_id: &str,
) -> Result<WorkGrant, crate::infra::StoreError> {
    let standing = effective_standing(&state.store.list_standing_work(agent_id).await?);
    let one_shot = outstanding_one_shot(&state.store.list_one_shot_work(agent_id).await?);
    let sequence = state.store.work_sequence(agent_id).await?;
    Ok(WorkGrant {
        agent_id: agent_id.to_string(),
        standing,
        one_shot,
        sequence,
        granted_at: chrono::Utc::now().to_rfc3339(),
    })
}

/// 现算某 Agent 的数据面上送期望状态：`enabled = （有生效工作 或 开关打开）且 有上送目标`。
///
/// 没有新状态、没有推送通道 —— 每次被问到时从既有事实推出来：
///   * 「有生效工作」复用工作授权同一口径（[`effective_standing`] / [`outstanding_one_shot`]，
///     两者都空即没有工作）。
///   * 「开关打开」是管理面在**同一行设置**上的部署级开关
///     （`StoredAgentUplinkAddress::enabled`，`docs/design/agent-uplink-enablement.md` §4.1）：
///     它回答的另一半问题 —— 派工回答「这台干什么活」，开关回答「这套网关现在收不收数据」。
///     新装的机器没有活，光靠前者就永远待命（注册成功却什么也干不了）。
///   * 「上送目标」取生效值：管理面设置 → 部署配置派生（同一个域名 + 数据面端口，
///     见 [`super::install::effective_agent_uplink`]）。
///
/// 两者是**并集**：`开关开` 或 `有工作` 都启用。因为开关回答的是部署级问题（「这套网关收不收
/// 数据」），它**会盖过**「该 Agent 没有工作」——所以开关打开时，撤回工作不再能把某一台单独
/// 关掉（要单独停就关开关，或吊销那台 agent）。这是刻意的粒度取舍，见
/// `docs/design/agent-uplink-enablement.md` §4.1。
/// 缺任一条都只能待命：有工作但连目标都派生不出 = 没目标可指（**不猜**目标）；有目标但两个
/// 都关着 = 目标只表示「能连到哪」，不表示「该不该连」。
pub async fn build_agent_uplink_grant(
    state: &ApiState,
    agent_id: &str,
) -> Result<AgentUplinkGrant, crate::infra::StoreError> {
    let has_work = !effective_standing(&state.store.list_standing_work(agent_id).await?).is_empty()
        || !outstanding_one_shot(&state.store.list_one_shot_work(agent_id).await?).is_empty();
    let uplink = super::install::effective_agent_uplink(&state.config, &state.store).await?;
    let granted_at = chrono::Utc::now().to_rfc3339();
    let wants_uplink = has_work || uplink.as_ref().is_some_and(|setting| setting.enabled);
    match (wants_uplink, uplink) {
        (true, Some(setting)) => Ok(AgentUplinkGrant::enabled_at(
            setting.host,
            setting.port,
            granted_at,
        )),
        _ => Ok(AgentUplinkGrant::standby(granted_at)),
    }
}

/// agentd → 网关：确认收到某份工作（`AckWork`）。
///
/// 三种结果**在体内**回报（`accepted` / `stale` / `unknown`），而不是全用 HTTP 状态码：
/// 对 Agent 而言这三者都是「我收到了回音、接下来该怎么做」的同一类事件，
/// 用 200+status 让它的处理分支集中在一处（而不是在 HTTP 错误码与重试策略之间拼）。
///
/// 常驻工作带 `plan_version`：对不上就是 `stale`（网关已经改过版，请重新拉快照）。
/// 一次性工作被确认时从 `dispatched` 进到 `accepted` —— 这正是那个状态存在的意义。
pub async fn ack_work(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<AckWork>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != ACK_WORK_KIND {
        return ApiError::bad_request(codes::INVALID_WORK_ACK, "invalid work ack").into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }
    let now = chrono::Utc::now().to_rfc3339();
    let (status, work_kind) = match state.store.get_standing_work(&input.work_id).await {
        Err(err) => {
            return ApiError::internal(
                codes::STANDING_WORK_LOAD_FAILED,
                "failed to load standing work",
                err,
            )
            .into_response();
        }
        Ok(Some(work)) if work.agent_id == input.agent_id => {
            let status = if work.plan_version == input.plan_version {
                "accepted"
            } else {
                // 版本对不上：不是错误，是「你手上那份旧了」。如实回报，不篡改期望版本。
                "stale"
            };
            (status, "Standing")
        }
        Ok(_) => match state.store.get_one_shot_work(&input.work_id).await {
            Err(err) => {
                return ApiError::internal(
                    codes::ONE_SHOT_WORK_LOAD_FAILED,
                    "failed to load one-shot work",
                    err,
                )
                .into_response();
            }
            Ok(Some(stored)) if stored.work.agent_id == input.agent_id => {
                if stored.work.status == "dispatched" {
                    let mut accepted = stored;
                    accepted.work.status = "accepted".to_string();
                    accepted.work.attempt += 1;
                    if let Err(err) = state.store.save_one_shot_work(&accepted).await {
                        return ApiError::internal(
                            codes::ONE_SHOT_WORK_STORE_FAILED,
                            "failed to store one-shot work",
                            err,
                        )
                        .into_response();
                    }
                }
                // 一次性工作不按 `plan_version` 比：它是命令式的，版本由网关自己推，
                // 对不上也只说明 Agent 报了另一个数，不影响「它已经收到」这个事实。
                ("accepted", "OneShot")
            }
            Ok(_) => ("unknown", "Unknown"),
        },
    };
    if status == "accepted" {
        let ack = crate::infra::StoredWorkAck {
            work_id: input.work_id.clone(),
            agent_id: input.agent_id.clone(),
            work_kind: work_kind.to_string(),
            plan_version: input.plan_version,
            acknowledged_at: now.clone(),
        };
        if let Err(err) = state.store.upsert_work_ack(&ack).await {
            return ApiError::internal(
                codes::WORK_ACK_STORE_FAILED,
                "failed to store work ack",
                err,
            )
            .into_response();
        }
    }
    Json(WorkAccepted {
        work_id: input.work_id,
        status: status.to_string(),
        accepted_at: now,
    })
    .into_response()
}

/// Agent 上报一次性工作的**执行结果**（进度/终态）。
///
/// 为什么与确认分开一条消息：确认丢了只是页面晚一拍，结果丢了则意味着「一件改变机器状态的活
/// 已经做完/回滚，而控制面永远不知道」。两者失效的代价不同，就不该挤在一条路上。
///
/// 拒绝的边界（与 `ack_work` 同一取舍：只做**正确性**检查，不做认证以外的业务判断）：
///   * `status` 必须在 `AGENT_REPORTABLE_WORK_STATUSES` 里 —— `dispatched` 是网关写的，
///     `paused`/`canceled`/`expired` 归控制面与期限管，agent 无权写回去；
///   * 工作不存在、不属于这台 agent、或不是一次性工作 → `unknown`（不报错，也不编一个状态）；
///   * 已经到终态 → `stale`：**状态不覆盖**（一件活只能有一个终态），
///     但结果记录照存 —— 机器上确实发生过那次执行，抹掉它只会让事后无法解释。
pub async fn submit_work_result(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<ReportWorkResult>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != REPORT_WORK_RESULT_KIND {
        return ApiError::bad_request(codes::INVALID_WORK_RESULT, "invalid work result")
            .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }
    if !AGENT_REPORTABLE_WORK_STATUSES.contains(&input.status.as_str()) {
        return ApiError::bad_request(
            codes::INVALID_WORK_RESULT_STATUS,
            format!(
                "status {:?} is not agent-reportable (one of {:?})",
                input.status, AGENT_REPORTABLE_WORK_STATUSES
            ),
        )
        .into_response();
    }
    let now = chrono::Utc::now().to_rfc3339();
    let stored = match state.store.get_one_shot_work(&input.work_id).await {
        Ok(Some(stored)) if stored.work.agent_id == input.agent_id => stored,
        Ok(_) => {
            return Json(WorkResultAccepted {
                work_id: input.work_id,
                status: "unknown".to_string(),
                accepted_at: now,
            })
            .into_response();
        }
        Err(err) => {
            return ApiError::internal(
                codes::ONE_SHOT_WORK_LOAD_FAILED,
                "failed to load one-shot work",
                err,
            )
            .into_response();
        }
    };

    let result_status = if stored.work.is_outstanding() {
        let mut updated = stored;
        updated.work.status = input.status.clone();
        if let Err(err) = state.store.save_one_shot_work(&updated).await {
            return ApiError::internal(
                codes::ONE_SHOT_WORK_STORE_FAILED,
                "failed to store one-shot work",
                err,
            )
            .into_response();
        }
        "accepted"
    } else {
        "stale"
    };

    if let Err(err) = state
        .store
        .upsert_work_result(&StoredWorkResult {
            work_id: input.work_id.clone(),
            agent_id: input.agent_id.clone(),
            status: input.status.clone(),
            detail: input.detail.clone(),
            reported_at: input.reported_at.clone(),
        })
        .await
    {
        return ApiError::internal(
            codes::WORK_RESULT_STORE_FAILED,
            "failed to store work result",
            err,
        )
        .into_response();
    }

    // 若这份工作是某份灰度发布计划物化出来的，把结果回填到计划条目；终态结果还会触发
    // 阶段内的 batch_size 节流补批、以及 advance_rule 的自动推进。
    // 只在结果被「接受」（工作仍未了结、这次上报推进了它）时回填：stale（已了结）的结果
    // 不覆盖条目 —— 与工作自身的终态语义一致（一件活只有一个终态）。
    // 回填失败不阻塞结果上报（结果已落库，计划条目只是派生的观测）——只记一行日志。
    if result_status == "accepted"
        && let Err(err) = super::rollout_ops::reconcile_rollout_result(
            &state,
            &input.work_id,
            &input.status,
            &input.detail,
        )
        .await
    {
        log::warn!(
            "event=RolloutEntryReconcileFailed work_id={} detail=\"{err}\"",
            input.work_id
        );
    }

    Json(WorkResultAccepted {
        work_id: input.work_id,
        status: result_status.to_string(),
        accepted_at: now,
    })
    .into_response()
}

/// 续期凭据：**只换发客户端证书**（mTLS 是唯一凭据路径，不再签 bearer token）。
///
/// 凭据由**证书**验明（`authenticate_agent`）：agent 只需出示一张仍有效的客户端证书 +
/// 一份新 CSR，网关用 agent CA 签一张新证书。**不再要求客户端同时出示旧 token** —— 那正是
/// 「库里换了/丢了 → 自愈重建的行不知道旧 token → 续期永远 401（对 agentd 是终态）」的病根。
pub async fn renew_agent_credential(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<CredentialRenewal>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != RENEW_AGENT_CREDENTIAL_KIND {
        return ApiError::bad_request(
            codes::INVALID_CREDENTIAL_RENEWAL_REQUEST,
            "invalid credential renewal request",
        )
        .into_response();
    }
    // 先验凭据（证书是唯一路径），再谈请求体内容 —— 不向未认证调用者泄露「你只是报文体写错了」。
    let agent = match authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        Ok(agent) => agent,
        Err(response) => return response,
    };
    // 证书是唯一路径：续期也要重新交 CSR，不签 token。
    if input.credential_request != "csr" {
        return ApiError::bad_request(
            codes::UNSUPPORTED_CREDENTIAL_REQUEST,
            "unsupported credential request: only csr",
        )
        .into_response();
    }
    let Some(ca) = state.agent_ca.as_deref() else {
        // 没配 agent CA = 这台网关没开 mTLS；证书是唯一凭据路径，续期无从谈起。
        return ApiError::unavailable(
            codes::AGENT_CERTIFICATE_AUTHORITY_UNCONFIGURED,
            "agent certificate authority is not configured",
        )
        .into_response();
    };
    let csr = input.certificate_signing_request.trim();
    if csr.is_empty() {
        return ApiError::bad_request(
            codes::MISSING_CERTIFICATE_SIGNING_REQUEST,
            "missing_certificate_signing_request",
        )
        .into_response();
    }
    let identity = crate::infra::AgentCertificateIdentity::new(
        state.config.tenant_id.clone(),
        state.config.environment_id.clone(),
        agent.agent_id.clone(),
    );
    let issued =
        match ca.issue_client_certificate(csr, &identity, state.config.client_cert_ttl_seconds) {
            Ok(issued) => issued,
            Err(reason) => {
                return ApiError::internal_with(
                    StatusCode::BAD_REQUEST,
                    codes::INVALID_CERTIFICATE_SIGNING_REQUEST,
                    "invalid_certificate_signing_request",
                    reason,
                )
                .into_response();
            }
        };
    let credential_id = match new_secret_token("cred") {
        Ok(id) => id,
        Err(reason) => {
            return ApiError::internal(
                codes::CREDENTIAL_ID_GENERATION_FAILED,
                "failed to generate credential id",
                reason,
            )
            .into_response();
        }
    };
    let bundle = CredentialBundle {
        credential_id: credential_id.clone(),
        agent_id: agent.agent_id.clone(),
        instance_id: agent.instance_id.clone(),
        certificate: crate::infra::certificate_with_chain(
            &issued.certificate_pem,
            state.config.agent_ca_chain_file.as_deref(),
        ),
        private_key_ref: None,
        ca_bundle: None,
        issued_at: issued.not_before.clone(),
        not_before: Some(issued.not_before.clone()),
        not_after: Some(issued.not_after.clone()),
    };

    // 库里的当前凭据行轮换到**新证书指纹**（供管理视图与吊销按 credential_id 定位）。
    let update_result = state
        .store
        .renew_agent_credential(&RenewCredential {
            agent_id: &agent.agent_id,
            instance_id: &agent.instance_id,
            current_token_hash: None,
            new_credential_id: &credential_id,
            new_token_hash: &issued.fingerprint_sha256_hex,
            auth_scheme: "certificate",
            issued_at: &issued.not_before,
            expires_at: &issued.not_after,
        })
        .await;
    match update_result {
        Ok(true) => {
            log::info!(
                "audit credential_renewed agent_id={} instance_id={} scheme=certificate",
                agent.agent_id,
                agent.instance_id,
            );
            (
                StatusCode::OK,
                Json(CredentialRenewed {
                    credential_bundle: bundle,
                }),
            )
                .into_response()
        }
        Ok(false) => {
            ApiError::unauthorized(codes::INVALID_AGENT_CREDENTIAL, "invalid agent credential")
                .into_response()
        }
        Err(err) => ApiError::internal(
            codes::CREDENTIAL_RENEWAL_FAILED,
            "failed to renew agent credential",
            err,
        )
        .into_response(),
    }
}

pub async fn report_action_result(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<ReportActionResult>,
) -> Response {
    match authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        Ok(_) => {
            // 结果要**落库**：命令队列只有 `outcome` 与一行 `detail`，看不到真正的产出。
            // 清理类动作的价值全在产出里（预览扫出了哪些文件、共多少字节），不存的话人只能盲批。
            if let Err(response) = store_action_result(&state, &input).await {
                return response;
            }
            (
                StatusCode::ACCEPTED,
                Json(ActionResultAck {
                    agent_id: input.agent_id,
                    report_id: input.report_id,
                    acknowledged_at: chrono::Utc::now().to_rfc3339(),
                }),
            )
                .into_response()
        }
        Err(response) => response,
    }
}

/// 把上报结果原样落库（按 `(agent_id, action_id)` 幂等）。
///
/// **不镜像报文结构**：`report_json` 存原文，形状的演进交给 `wist-api` 契约。
/// 落库失败回 500：agentd 带 `report_attempt` 重试，结果不该静默丢掉。
/// **命令没结单也回 500**：结果已落库（幂等），但队列没推进的话，回 200 会让 agent
/// 删掉本地信封、彻底失去重试机会 —— 队列就永远停在「执行中」。
async fn store_action_result(state: &ApiState, input: &ReportActionResult) -> Result<(), Response> {
    let report_json = serde_json::to_string(input).map_err(|err| {
        ApiError::internal(
            codes::ACTION_RESULT_STORE_FAILED,
            "failed to encode action result",
            err,
        )
        .into_response()
    })?;
    // `FinalStatus` 的 wire 值：用 serde 序列化的结果，不另写一份映射（两份映射一定会漂）。
    let final_status = serde_json::to_value(input.final_status)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string());
    let stored = crate::infra::StoredActionResult {
        agent_id: input.agent_id.clone(),
        action_id: input.action_id.clone(),
        execution_id: input.execution_id.clone(),
        plan_digest: input.plan_digest.clone(),
        final_status,
        report_json,
        reported_at: input.reported_at.clone(),
        received_at: chrono::Utc::now().to_rfc3339(),
    };
    state
        .store
        .upsert_action_result(&stored)
        .await
        .map_err(|err| {
            ApiError::internal(
                codes::ACTION_RESULT_STORE_FAILED,
                "failed to store action result",
                err,
            )
            .into_response()
        })?;

    // 结果到了 = 这条命令有终态了。顺手把命令结单：agent 只在「取走」时回报过
    // `accepted`，执行完不会再有终态 ack（本地队列条目里没有 command_id），
    // 不结单的话命令队列会永远显示「执行中」。
    let (outcome, detail) = match input.final_status {
        FinalStatus::Succeeded => (
            wist_api::status::command_outcome::SUCCEEDED,
            format!("执行完成（{}）", outcome_note(input)),
        ),
        other => (
            wist_api::status::command_outcome::FAILED,
            format!(
                "执行结束：{}（{}）",
                other.as_state_name(),
                outcome_note(input)
            ),
        ),
    };
    if let Err(err) = state
        .store
        .settle_action_plan_command(
            &input.agent_id,
            &input.action_id,
            outcome,
            &detail,
            &chrono::Utc::now().to_rfc3339(),
        )
        .await
    {
        // 结果已经落库（幂等），但命令没结单。这里**必须回 5xx**：
        // agent 只在收到 2xx 后才删本地信封，回 200 会让这条结果彻底失去重试机会 ——
        // 队列就永远停在「执行中」而结果页却有数据。重发会重走 upsert + settle，两边最终一致。
        log::warn!(
            "event=ActionPlanCommandSettleFailed agent_id={} action_id={} detail=\"{err}\"",
            input.agent_id,
            input.action_id
        );
        return Err(ApiError::internal(
            codes::ACTION_RESULT_STORE_FAILED,
            "result stored but the action command was not settled",
            err,
        )
        .into_response());
    }

    // 开通计划成功 = 账号/密码已经真正落地。这时才把关键服务置为 `granted`；
    // 失败（或没回执）则保持未授权，不会出现「已授权但采不到」。
    if input.final_status == FinalStatus::Succeeded
        && let Err(err) =
            grant_provisioned_key_service(state, &input.agent_id, &input.action_id).await
    {
        // 结果已落库、命令也已结单；但授权没写下去。回 5xx 让 agent 重发，
        // 重发会幂等地再试一次授权（结果与结单都不会重复生效）。
        log::warn!(
            "event=KeyServiceGrantAfterProvisionFailed agent_id={} action_id={} detail=\"{err}\"",
            input.agent_id,
            input.action_id
        );
        return Err(ApiError::internal(
            codes::ACTION_RESULT_STORE_FAILED,
            "result stored but the collection grant was not written",
            err,
        )
        .into_response());
    }
    Ok(())
}

/// 开通计划的成功回执 → 把关键服务置为 `granted`。
///
/// 用 `action_id` 找回审批单（审批原文里带着 `target.selectors.key_service`）。
/// 只处理**带这个 selector** 的计划：普通的处置计划不受影响。
///
/// 为什么不用 `plan_digest`：它们不是同一个东西。审批单存的是
/// `wist_contracts::action_plan::plan_digest`（`plan-v1:sha256:…`），而 agentd 上报的是
/// 它本地去重用的 `wist_shared::integrity::digest_json`（`fnv64:…`）—— 两侧永远不相等，
/// 匹配就成了静默 no-op：凭据已经落地、采集也跑起来了，实例却一直停在「未授权」，
/// 页面显示「已开通 · 等待上报」（`intent=off` 时逐目标结果会被有意隐藏）。
/// `action_id` 是两侧真正共享的字节：网关编计划时铸、命令与回执都带着它，
/// 且已用于结单（`settle_action_plan_command`）。
async fn grant_provisioned_key_service(
    state: &ApiState,
    agent_id: &str,
    action_id: &str,
) -> Result<(), String> {
    let approvals = state
        .store
        .list_action_approvals(Some(agent_id))
        .await
        .map_err(|err| format!("load approvals: {err}"))?;
    for approval in approvals {
        let Some(issued) = approval.issued_plan_json.as_deref() else {
            continue;
        };
        let Ok(plan) = serde_json::from_str::<wist_contracts::action_plan::ActionPlan>(issued)
        else {
            continue;
        };
        if plan.meta.action_id != action_id {
            continue;
        }
        let Some(key) = crate::app::key_service::collection_request::key_service_of_plan(&plan)
        else {
            continue;
        };
        // 交叉校验：selector 里的凭据 key 必须与下发的 `args.service_key` 一致。
        // 两者由网关从同一条记录推出，且都参与签名；不一致说明计划被改过或编译错位，
        // 这时授权会把「开在 A」记到「B」名下。
        if let (Some(selector), Some(arg)) = (
            plan.target
                .selectors
                .get(crate::app::key_service::collection_request::SELECTOR_CREDENTIAL_KEY)
                .map(String::as_str),
            crate::app::key_service::collection_request::credential_key_of_plan(&plan),
        ) && selector != arg
        {
            // 不返回错误：agent 会无限重发同一条回执。记一条可检索的 error，且不授权。
            log::error!(
                "event=KeyServiceProvisionTargetMismatch approval_id={} key_service={key} \
                 selector={selector} args={arg}",
                approval.approval_id
            );
            return Ok(());
        }
        return match crate::api::key_services::grant_key_service(state, key) {
            Ok(0) => Ok(()),
            Ok(_) => {
                log::info!(
                    "event=KeyServiceGrantedByProvision approval_id={} key_service={}",
                    approval.approval_id,
                    key
                );
                Ok(())
            }
            Err(err) => Err(format!("grant {key}: {err}")),
        };
    }
    Ok(())
}

/// 队列 `detail` 里的一行注脚：`exit_reason`（**机器码**）+ 失败步的人读原因。
///
/// 为什么拼在一起：只给一个 code（如 `unsupported_platform`）时，现场还得去查代码才知道
/// 是「哪个 op、哪个平台」；失败步的 `stderr_summary` 正是 agentd 给的人读原因。
/// code 仍在前缀，按 code 检索/匹配的口径不变。
fn outcome_note(input: &ReportActionResult) -> String {
    let failed_detail = input
        .result
        .step_records
        .iter()
        .rev()
        .filter(|record| record.status == StepStatus::Failed)
        .find_map(|record| {
            record
                .stderr_summary
                .as_deref()
                .map(str::trim)
                .filter(|text| !text.is_empty())
        });

    compose_note(
        input
            .result
            .exit_reason
            .as_deref()
            .map(str::trim)
            .filter(|reason| !reason.is_empty()),
        failed_detail,
        input.result.step_records.len(),
    )
}

/// 纯函数部分（便于单测）：`exit_reason` 居中、人读原因作附注。
fn compose_note(exit_reason: Option<&str>, failed_detail: Option<&str>, steps: usize) -> String {
    match (exit_reason, failed_detail) {
        (Some(reason), Some(detail)) => format!("{reason}：{detail}"),
        (Some(reason), None) => reason.to_string(),
        (None, Some(detail)) => detail.to_string(),
        (None, None) => format!("{steps} 个步骤"),
    }
}

#[cfg(test)]
mod outcome_note_tests {
    use super::compose_note;

    #[test]
    fn reason_keeps_the_code_prefix_and_appends_the_detail() {
        assert_eq!(
            compose_note(
                Some("unsupported_platform"),
                Some("op x 不支持当前平台 macos"),
                2
            ),
            "unsupported_platform：op x 不支持当前平台 macos"
        );
    }

    #[test]
    fn without_detail_the_note_is_the_bare_code() {
        assert_eq!(compose_note(Some("op_failed"), None, 2), "op_failed");
    }

    #[test]
    fn without_reason_the_note_falls_back_to_step_count() {
        assert_eq!(compose_note(None, None, 3), "3 个步骤");
        // 有人读原因但没 exit_reason：也把它显示出来（总比“3 个步骤”有用）。
        assert_eq!(compose_note(None, Some("boom"), 3), "boom");
    }
}

/// 接收 agentd 上报的事实**摘要**（对应模型 `ReportAgentFactSummary` / `IngestAgentFactSummary`）。
///
/// 幂等键是**网关自算**的内容摘要，不是 `input.content_digest`：
/// 用 agent 的声明判重的话，agent 侧算法一退化（比如退化成常量）就会让所有上报都命中重复，
/// 视图静默停在旧内容上，而且没有任何一层能发现。声明与自算不一致时记
/// `FactDigestMismatch` 告警（可能只是版本偏差，**不拒收**）。
///
/// 判重命中时**只刷留痕**（`revision` / `observed_at` / `process_count` / `received_at`）：
/// 内容没变就不重写、不重算、不重复计分，只记录「何时又见到同一份内容」。
///
/// 事实摘要「校验 → 判重 → 入库 → 推断」的唯一实现。
///
/// **入口只有数据面订阅一条**：`POST /api/v1/ingest/agent-facts`
/// （warp-parse 转发，见 [`super::ingest`]）。原来还有一条控制面直报
/// （`POST /api/v1/agent/facts`，agent 凭据认证），已随「统一走数据面」废弃 ——
/// 见 `doc/design/center/agent-work-delivery-plan.md` §4.1。
///
/// **校验放在这里而不是调用方**：body 上限、条数上限、判重键只有一份，
/// 否则同一份摘要在不同入口会得出不同结果。
///
/// 调用方负责的只有一件事：**先把 `agent` 钉死**（身份从哪来由路径决定）。
pub(super) async fn ingest_fact_summary(
    state: &ApiState,
    agent: &StoredAgentRegistration,
    input: ReportAgentFactSummary,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != REPORT_AGENT_FACT_SUMMARY_KIND {
        return ApiError::bad_request(
            codes::INVALID_FACT_SUMMARY_REPORT,
            "invalid agent fact summary report",
        )
        .into_response();
    }
    // 上限由网关自己封顶，不能指望 agent 守规矩。
    if let Err(detail) = validate_fact_summary(&input) {
        return ApiError::bad_request(codes::INVALID_FACT_SUMMARY, detail).into_response();
    }
    let received_at = chrono::Utc::now().to_rfc3339();

    let digest = gateway_digest(&input);
    if digest != input.content_digest {
        // 只作告警：不一致更可能是版本偏差（比如两侧实现不同源），不是非法输入。
        // 自己的这份才是判重依据，所以不一致时仍用 `digest` 走下去。
        log::warn!(
            "event=FactDigestMismatch agent_id={} agent={} gateway={}",
            agent.agent_id,
            input.content_digest,
            digest
        );
    }

    // 判重只读 `content_digest`：三个 JSON 列一旦损坏就不该把写路径也堵死。
    match state
        .store
        .get_agent_fact_summary_digest(&agent.agent_id)
        .await
    {
        Ok(Some(existing_digest)) if existing_digest == digest => {
            // 幂等命中：不改内容、不重算，只刷留痕 + 回带已存建议。
            // 注意「不过期自愈」是有意的：这条路径只读一个 id，不做重算；规则册换版本留下的
            // 过期建议由读取路径（`ensure_fresh_suggestion`）负责。
            let marks = AgentFactSummaryMarks {
                revision: input.revision,
                observed_at: input.observed_at.clone(),
                process_count: input.process_count,
                host_id: input.host_id.clone(),
                host_name: input.host_name.clone(),
                network_addresses: input.network_addresses.clone(),
                received_at: received_at.clone(),
            };
            match state
                .store
                .touch_agent_fact_summary_marks(&agent.agent_id, &marks)
                .await
            {
                Ok(true) => {}
                // 行在判重与刷新之间消失了（并发删除）：下次上报会走覆盖写补回来，
                // 不值得为这个竞争把 agent 卡在 500 上。
                Ok(false) => log::warn!(
                    "warn agent fact summary vanished during dedupe agent_id={}",
                    agent.agent_id
                ),
                // 留痕刷不动不该让 agent 收到 500（它会一直重试）：内容确实没变，照回 duplicate。
                Err(err) => log::warn!(
                    "warn failed to refresh agent fact marks agent_id={}: {err}",
                    agent.agent_id
                ),
            }
            // **判重路径也要落基线类别**：升级现场就是这一条 —— 机器在旧网关上报过事实，
            // 换版后内容没变，每次都走 duplicate；如果只在新内容路径上落类别，
            // 存量机器就永远拿不到类别（页面会把它当成“没上报过事实”）。
            ensure_baseline_classification(state, &agent.agent_id, &input.os, &received_at).await;
            // 方案 A：开箱状态的机器直接拿基线面（判重路径也要 —— 存量机器只走这一条）。
            ensure_baseline_work(state, &agent.agent_id, &input.os).await;
            // 建议已停产：判重路径也清（与写入路径同一条口径）。
            // 以前这里回带已存建议的 id —— 那个 id 现在只会指向一条该被清掉的旧建议。
            if let Err(err) = state.store.clear_purpose_suggestion(&agent.agent_id).await {
                log::warn!(
                    "warn failed to clear purpose suggestion agent_id={}: {err}",
                    agent.agent_id
                );
            }
            let suggestion_id = None;
            return (
                StatusCode::ACCEPTED,
                Json(FactSummaryAccepted {
                    report_id: input.report_id,
                    agent_id: agent.agent_id.clone(),
                    content_digest: digest,
                    ack_status: FactSummaryAckStatus::Duplicate,
                    suggestion_id,
                    received_at,
                }),
            )
                .into_response();
        }
        Ok(_) => {}
        Err(err) => {
            return ApiError::internal(
                codes::AGENT_FACT_SUMMARY_LOAD_FAILED,
                "failed to load agent fact summary",
                err,
            )
            .into_response();
        }
    }

    let summary = StoredAgentFactSummary {
        agent_id: agent.agent_id.clone(),
        content_digest: digest.clone(),
        revision: input.revision,
        observed_at: input.observed_at.clone(),
        os: input.os.clone(),
        arch: input.arch.clone(),
        process_count: input.process_count,
        process_executables: input.process_executables.clone(),
        packages: input.packages.clone(),
        listen_ports: input.listen_ports.clone(),
        probed_paths: input.probed_paths.clone(),
        present_paths: input.present_paths.clone(),
        host_id: input.host_id.clone(),
        host_name: input.host_name.clone(),
        network_addresses: input.network_addresses.clone(),
        service_units: input.service_units.clone(),
        container_names: input.container_names.clone(),
        received_at: received_at.clone(),
    };
    // 先落事实再算建议：规则表坏了不该连带把 Agent 报上来的事实丢掉。
    if let Err(err) = state.store.upsert_agent_fact_summary(&summary).await {
        return ApiError::internal(
            codes::AGENT_FACT_SUMMARY_STORE_FAILED,
            "failed to store agent fact summary",
            err,
        )
        .into_response();
    }

    let suggestion_id = match ensure_fresh_suggestion(state, &summary, None, &received_at).await {
        Ok(suggestion) => suggestion.map(|suggestion| suggestion.suggestion_id),
        Err(detail) => {
            log::warn!(
                "warn purpose inference failed agent_id={}: {detail}",
                summary.agent_id
            );
            None
        }
    };

    // 平台事实到了：直接把基线类别落库（**两个平台都这样**）。见
    // [`ensure_baseline_classification`] —— 新内容路径与判重路径共用同一份实现。
    ensure_baseline_classification(state, &summary.agent_id, &summary.os, &received_at).await;
    // 方案 A：开箱状态的机器直接拿基线面。
    ensure_baseline_work(state, &summary.agent_id, &summary.os).await;
    // 事实内容变了：已经自动开的面跟着重算 spec（判重路径不必 —— 内容没变，spec 也变不了）。
    refresh_baseline_specs(state, &summary.agent_id, &summary.os).await;

    (
        StatusCode::ACCEPTED,
        Json(FactSummaryAccepted {
            report_id: input.report_id,
            agent_id: summary.agent_id,
            content_digest: digest,
            ack_status: FactSummaryAckStatus::Accepted,
            suggestion_id,
            received_at,
        }),
    )
        .into_response()
}

/// 网关从收到的**内容字段**自算的内容摘要（判重键）。
///
/// 与 agentd 共用 `wist_contracts::fact_summary` —— 两侧只有一份规范化实现，
/// 否则「一边认为没变、另一边认为变了」无法被发现。
fn gateway_digest(input: &ReportAgentFactSummary) -> String {
    FactContent::new(
        input.os.clone(),
        input.arch.clone(),
        input.process_executables.clone(),
        input.packages.clone(),
        input.listen_ports.clone(),
        input.probed_paths.clone(),
        input.present_paths.clone(),
    )
    // 推断证据必须一起进摘要：漏掉它，证据变化会被判成 `duplicate` 直接丢掉，
    // 指标就永远带着旧 `app`（且没有任何一层能发现）。
    .with_evidence(wist_contracts::fact_summary::FactEvidence {
        service_units: input.service_units.clone(),
        container_names: input.container_names.clone(),
    })
    .content_digest()
}

/// 上报体上限：摘要是**被管机器上报的内容**，网关必须自己封顶，不能指望 agent 守规矩。
/// 没有上限时，一台机器就能让网关写进超长单行、让管理页渲染数十万 DOM 节点。
pub(super) const MAX_FACT_SUMMARY_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROCESS_EXECUTABLES: usize = 10_000;
const MAX_PACKAGES: usize = 5_000;
const MAX_LISTEN_PORTS: usize = 1_000;
/// 待探测路径条数上限：目录里的 `path_exists` 条件是人工策展的，不会多到几百。
const MAX_PROBE_PATHS: usize = 512;
const MAX_ELEMENT_BYTES: usize = 4096;
/// `content_digest` 是固定格式的标识符（`fact-v3:sha256:<64 hex>`）。
/// 封顶是必要的：它会进告警日志，不限长就能让一条上报写出几 MB 的单行日志。
const MAX_CONTENT_DIGEST_BYTES: usize = 128;
/// 单个展示字段（`host_id` / `host_name`）的字节上限。主机名按 DNS 上限（253）留余量，
/// `host_id` 还有 `hostname:<name>` 这种兜底形态，512 足够。不借 `MAX_ELEMENT_BYTES`
/// （4096）—— 那是给「列表里的一条」的，单值字段用不到那么大，只会让一条上报白写出几 KB。
const MAX_HOST_FIELD_BYTES: usize = 512;
/// 网卡条数上限：一台宿主机（含 docker 网桥 / veth / VPN）几十块网卡是常态，256 留足余量。
/// 上界存在的意义只是让一条上报撑不爆单行与页面，不是去猜机器该有几块网卡。
const MAX_NETWORK_ADDRESSES: usize = 256;
/// 推断证据条数上限。agentd 侧截断在 64，这里放宽到 128：多留一倍余量是为了
/// **第三方实现**（或以后的采集扩展）不必精确对齐这个常量，而不是为了收更大的表。
const MAX_INFERENCE_EVIDENCE: usize = 128;

fn validate_fact_summary(input: &ReportAgentFactSummary) -> Result<(), String> {
    if input.content_digest.len() > MAX_CONTENT_DIGEST_BYTES {
        return Err(format!(
            "content_digest is {} bytes (limit {MAX_CONTENT_DIGEST_BYTES})",
            input.content_digest.len()
        ));
    }
    if input.revision < 0 {
        return Err("revision must not be negative".to_string());
    }
    if input.process_count < 0 {
        return Err("process_count must not be negative".to_string());
    }
    check_list(
        "process_executables",
        &input.process_executables,
        MAX_PROCESS_EXECUTABLES,
    )?;
    check_list("packages", &input.packages, MAX_PACKAGES)?;
    check_list("listen_ports", &input.listen_ports, MAX_LISTEN_PORTS)?;
    check_list("probed_paths", &input.probed_paths, MAX_PROBE_PATHS)?;
    check_list("present_paths", &input.present_paths, MAX_PROBE_PATHS)?;
    // 「存在的路径」必须是「探测过的路径」的子集：否则求值与摘要会各读一套事实。
    // 选择拒收而不是静默丢弃：上报方坏了要看得见，不能把它的错误当成一次正常上报。
    if let Some(extra) = input
        .present_paths
        .iter()
        .find(|path| !input.probed_paths.contains(path))
    {
        return Err(format!(
            "present_paths contains {extra:?} which is not in probed_paths"
        ));
    }
    check_value("host_id", &input.host_id, MAX_HOST_FIELD_BYTES)?;
    check_value("host_name", &input.host_name, MAX_HOST_FIELD_BYTES)?;
    check_list(
        "network_addresses",
        &input.network_addresses,
        MAX_NETWORK_ADDRESSES,
    )?;
    // 推断证据的上限与 agentd 的截断上限同量级（各 64）：超了说明上报方没守约定，
    // 拒收比静默截断好 —— 后者会让「同一台机器两次上报的证据集不同」，摘要跟着抖。
    check_list(
        "service_units",
        &input.service_units,
        MAX_INFERENCE_EVIDENCE,
    )?;
    check_list(
        "container_names",
        &input.container_names,
        MAX_INFERENCE_EVIDENCE,
    )?;
    Ok(())
}

/// 单个值（不是列表）的长度上限：列表用 `check_list`，它还要额外看条数。
fn check_value(field: &str, value: &str, max_bytes: usize) -> Result<(), String> {
    if value.len() > max_bytes {
        return Err(format!(
            "{field} is {} bytes (limit {max_bytes})",
            value.len()
        ));
    }
    Ok(())
}

fn check_list(field: &str, values: &[String], max_len: usize) -> Result<(), String> {
    if values.len() > max_len {
        return Err(format!(
            "{field} has {} entries (limit {max_len})",
            values.len()
        ));
    }
    if values.iter().any(|value| value.len() > MAX_ELEMENT_BYTES) {
        return Err(format!(
            "{field} contains an entry longer than {MAX_ELEMENT_BYTES} bytes"
        ));
    }
    Ok(())
}

/// 自动归档的行标记：`decided_by` 以它开头 = 这条是**平台事实推出来的**，不是人判的。
///
/// 它决定两件事：事实变了可以重写（自动行跟着事实走）；有人判过就不动。
const AUTO_CLASSIFICATION_ACTOR: &str = "auto:platform-baseline";

/// 平台事实到了就把平台基线类别落库（**两个平台都这样**）。
///
/// 为什么要落一条而不是“让下游自己推”：类别仍然是工作模板的键（`linux-host` / `macos`），
/// 页面也要靠它判断“这台机器该有哪些面”。平台已经由事实确定，再让人点一下
/// 就是一道不产生信息的阀。macOS 的 Daily / Dev 也一样 —— 那几块面（开发工具链 /
/// 本地库 / 存储健康）都有自己的事实门。
///
/// 自动行**跟着事实走**：上一次是自动落的、而平台变了的（改了 os，或早期数据不一致），
/// 就按当前平台重写。人工判定过的行永远不动 —— 那是人的决定。
///
/// 失败只记一行：退回到“没判定”也只是少个展示结论，派活那边本来就能按平台基线取模板。
async fn ensure_baseline_classification(
    state: &ApiState,
    agent_id: &str,
    os: &str,
    decided_at: &str,
) {
    let Some(baseline) = crate::app::content::baseline_machine_class(os) else {
        return;
    };
    match state.store.get_agent_classification(agent_id).await {
        // 人工判定：不动它（改判仍是人的事）。
        Ok(Some(existing)) if !existing.decided_by.starts_with(AUTO_CLASSIFICATION_ACTOR) => {}
        Ok(existing) => {
            // 已经是当前平台的基线：不重写（否则每轮上报都刷一次 `decided_at`）。
            if existing.as_ref().map(|row| row.machine_class.as_str()) == Some(baseline) {
                return;
            }
            let classification = crate::infra::StoredAgentClassification {
                agent_id: agent_id.to_string(),
                machine_class: baseline.to_string(),
                suggestion_id: None,
                note: Some("由平台事实自动归档".to_string()),
                decided_by: AUTO_CLASSIFICATION_ACTOR.to_string(),
                decided_at: decided_at.to_string(),
            };
            if let Err(err) = state
                .store
                .upsert_agent_classification(&classification)
                .await
            {
                log::warn!("warn auto classification failed agent_id={agent_id}: {err}");
            }
        }
        Err(err) => {
            log::warn!("warn auto classification read failed agent_id={agent_id}: {err}")
        }
    }
}

/// 自动开通基线面的审计主体（方案 A）：与人工（`admin`）和关键服务（`key-service`）区分开。
const AUTO_BASELINE_ACTOR: &str = "auto:baseline";

/// 这份常驻工作是否由自动基线授权（D6：优先读 `grant_origin`，旧数据回退 `updated_by`）。
fn is_auto_baseline_work(work: &wist_contracts::work::StandingWork) -> bool {
    let origin = if work.grant_origin.trim().is_empty() {
        wist_contracts::work::grant_origin::from_actor(&work.updated_by)
    } else {
        work.grant_origin.as_str()
    };
    origin == wist_contracts::work::grant_origin::AUTO_BASELINE
}

/// 方案 A（保守版）：**开箱状态**的机器自动补上该平台基线面。
///
/// “开箱状态”的判据刻意窄：
///   · 一条工作都没有；或
///   · 已有的工作**全是自动开的**（`grant_origin = auto_baseline`；旧数据回退 `updated_by = auto:baseline`）且**一条都没被撤回**。
///     第二条是为了让“第一次补到一半失败（如 DB 锁）”能在下一轮自愈；
///     而只要有人工 / 关键服务插过手，或者有人撤回过任意一条，就**彻底停手** ——
///     否则“撤回”会在 5 分钟后被下一轮上报静默复活。
///
/// 只补**基线包**里的面（服务面在 Feature 包里，天然不在此列）；只补**采集就绪**的；
/// 已存在的面（任何状态）跳过。
///
/// 派不出去（`409`）时**不在这里发探测命令**：这条路径每 5 分钟就跑一次，在这里发命令的
/// 爆炸半径是整张机队（队列抖动、预检的 `pending` 被污染）。而缺证据这件事本身是可自解释的：
/// 页面把该面标成「不可授权 + 原因」，旁边就有『预检』入口。让“缺证据”走人的入口，
/// 不让周期上报去猜测。
///
/// 失败一律不上抛：它只是“开箱更顺”，不能让 agent 的事实上报收到 5xx（它会一直重试）。
async fn ensure_baseline_work(state: &ApiState, agent_id: &str, platform: &str) {
    if !crate::api::collection_settings::auto_baseline_enabled(state).await {
        return;
    }
    let knowledge = state.knowledge();
    let Some(content) = knowledge.content.as_deref() else {
        return;
    };
    let works = match state.store.list_standing_work(agent_id).await {
        Ok(works) => works,
        Err(err) => {
            log::warn!("warn baseline auto-grant skipped agent_id={agent_id}: {err}");
            return;
        }
    };
    // 自定义文件指标来源是管理面直写的本机来源，不在知识库采集目录里，
    // 不参与“开箱/人是否插过手”的判定，也不得阻挡其它面的基线自动授权。
    let works: Vec<_> = works
        .into_iter()
        .filter(|work| !super::file_metric_sources::is_file_metrics_family(&work.family))
        .collect();
    let untouched = works
        .iter()
        .all(|work| is_auto_baseline_work(work) && work.status != "revoked");
    if !works.is_empty() && !untouched {
        return;
    }
    let existing: std::collections::BTreeSet<&str> =
        works.iter().map(|work| work.family.as_str()).collect();
    // 只补模板真的覆盖的面：基线包里可能留着未挂进模板的积木，
    // 那种面派下去也会回 409（“模板不含此面”），不值得每轮白试一次。
    let Some(template) = content.template_for(platform, None) else {
        return;
    };

    let mut granted = 0usize;
    for family in content.baseline_families(platform) {
        if existing.contains(family.as_str())
            || !template.family_scope.iter().any(|scope| scope == &family)
            || !content.is_family_ready(platform, &family)
        {
            continue;
        }
        let response = grant_standing_work_as(
            state,
            agent_id,
            &GrantWorkRequest {
                work_kind: "Standing".to_string(),
                family: Some(family.clone()),
                action: None,
                spec: String::new(),
                plan_version: None,
                scheduled_at: None,
                deadline_at: None,
                timeout_seconds: None,
            },
            AUTO_BASELINE_ACTOR,
        )
        .await;
        match response.status() {
            StatusCode::OK => granted += 1,
            // `409` 很常见（这台机器的事实裁不出该面的单元，比如没装 docker），不是故障；
            // 但它**每轮上报都会重来一次**，用 `info` 会在日志里堆成噪音 —— 降到 debug，
            // 真正“开通了什么”由下面那条汇总行交代。
            StatusCode::CONFLICT => log::debug!(
                "event=BaselineWorkAutoGrantSkipped agent_id={agent_id} family={family}"
            ),
            status => log::warn!(
                "warn baseline auto-grant failed agent_id={agent_id} family={family} status={status}"
            ),
        }
    }
    if granted > 0 {
        log::info!(
            "event=BaselineWorkAutoGranted agent_id={agent_id} platform={platform} families={granted}"
        );
    }
}

/// 方案 A 的另一半：**自动开的面跟着事实改**。
///
/// [`ensure_baseline_work`] 只补“缺的面”。已经开出来的那一面，spec 是**第一次授权那一刻**
/// 的事实快照：机器后来装了 k8s（`/var/log/containers` 出现）而 spec 还指着 docker 目录，
/// 这一面就会静默采不到东西 —— 以前是人再点一次授权顺带重算，自动开之后没人会点。
///
/// 边界：
///   * 只碰 `grant_origin = auto_baseline`（或旧数据 `updated_by = auto:baseline`）**且** `status = active` 的行。人工 / 关键服务开的、
///     以及被暂停 / 撤回的一律不动 —— 那是人的决定，不是事实的推导结果。
///   * spec（与 catalog_version）没变就**不落库、不 bump 序列**：`plan_version` 每轮上报都涨
///     会把 agentd 一直打醒重取工作。
///   * 只在**事实内容变了**的那条路径上调用（判重路径的内容没变，spec 不可能变）。
///   * 某个面现在裁不出来（日志目录没了、单元不适用于这台机器）就**保持原来的 spec**：
///     “这个面现在采不到东西”与“取消这个面的授权”不是一回事，后者得人来。
///
/// 失败一律不上抛（理由同 `ensure_baseline_work`：不能把事实上报打成 5xx）。
async fn refresh_baseline_specs(state: &ApiState, agent_id: &str, platform: &str) {
    if !crate::api::collection_settings::auto_baseline_enabled(state).await {
        return;
    }
    reconcile_standing_specs(state, agent_id, platform, None).await;
}

/// **平台输入变了**（例如「这台主机用哪张网卡采全流量」）时，重算该面的 spec。
///
/// 与 [`refresh_baseline_specs`] 的差别只有一处：不按 `updated_by` 过滤。
///
/// 为什么必须这样：网卡名是**平台侧配置**，不在 agent 的事实里 —— 它变了不会让事实摘要
/// 变，`refresh(facts)` 的判重路径就会直接跳过；而授权那一刻如果还没配网卡，
/// spec 里压根没有那个单元。结果就是「页面上配了、也显示当前 wt0，但 agent 从来没收到
/// 要在 wt0 上采的活」（2026-12-11 现场）。这不是目录换版（目录换版确实不追改已授权工作），
/// 而是这份工作的**输入**变了，必须重算。
///
/// 边界：只碰这一个 family、`status ∈ {active, paused}` 的行（暂停的活仍随计划下发，
/// `effective_standing` 含 `paused` —— 不重算就会“恢复后还指着旧网卡”）；
/// spec 没变就不落库、不 bump 序列；重算失败（事实缺失 / 单元裁不出来）保持原 spec 不动。
pub(crate) async fn reconcile_family_specs(state: &ApiState, agent_id: &str, family: &str) {
    // 平台取自已观测事实（与授权同一条链）；读不到就没法重算。
    let Some(facts) = (match crate::api::preflight::evaluation_facts(state, agent_id).await {
        Ok(facts) => facts,
        Err(err) => {
            log::warn!("warn family spec reconcile skipped agent_id={agent_id}: {err}");
            return;
        }
    }) else {
        return;
    };
    if facts.os.is_empty() {
        return;
    }
    let platform = facts.os.clone();
    reconcile_standing_specs(state, agent_id, &platform, Some(family)).await;
}

/// 读取某台 Agent 的派生上下文并重算指定面的 spec（模板面 + 自定义日志面）。
///
/// 供两处共用：
///   * 事实/平台输入变化时的自动刷新（[`refresh_baseline_specs`] / [`reconcile_family_specs`]）；
///   * 管理面「锁在旧版目录」的批量对齐（`api::knowledge_ops::reconcile_knowledge_locks`）。
///
/// 返回 `(specs, skipped)`：
///   * `specs`：面 -> `(spec, catalog_version)`，只有派生出可用单元的才在里面；
///   * `skipped`：面 -> 原因（没选到单元 / 能力不支持 / 自定义日志面没有采集目录）。
///
/// `Err(reason)` 表示这台 Agent 整体无法派生（无事实 / 平台未知 / 取数失败）——
/// 调用方据此跳过整台机器（或把它记成对齐失败）。单个面裁不出来（含模板展开失败、
/// 单元被事实裁空、自定义日志面无采集目录）记在 `skipped` 里，不连坐同机其它面。
/// 租户敏感度策略档下限变更后，重算受影响内容形态下已经授权工作的 spec（D9/P6）。
///
/// 只重算内容形态匹配且 `active`/`paused` 的工作；新 spec 与旧值一致时
/// 不落库、不 bump `plan_version` / 授权序号。单个 agent 派生失败只记日志，
/// 不回退策略保存本身（保存是安全收紧动作，不能被某一台机器的缺事实挡住）。
pub(crate) async fn reconcile_sensitivity_works(
    state: &ApiState,
    content_kind_value: &str,
) -> usize {
    let knowledge = state.knowledge();
    let Some(content) = knowledge.content.as_deref() else {
        return 0;
    };
    let families: std::collections::BTreeSet<String> = content
        .families()
        .filter(|meta| {
            let declared = meta.content_kind.trim();
            if !declared.is_empty() {
                return declared == content_kind_value;
            }
            // 旧包没有 `content_kind`：按该面首个单元的能力反推（与物化解析器同一口径）。
            content
                .units()
                .find(|unit| unit.family == meta.id)
                .and_then(|unit| match unit.capability.as_str() {
                    "collect_metrics" => Some("Metrics"),
                    "collect_flows" => Some("FlowRecords"),
                    "collect_logs" => Some("Logs"),
                    _ => None,
                })
                .is_some_and(|derived| derived == content_kind_value)
        })
        .map(|meta| meta.id.clone())
        .collect();
    if families.is_empty() {
        return 0;
    }
    let works = match state.store.list_effective_standing_work().await {
        Ok(works) => works,
        Err(err) => {
            log::warn!(
                "warn sensitivity work reconcile skipped content_kind={content_kind_value}: {err}"
            );
            return 0;
        }
    };
    let mut by_agent: std::collections::BTreeMap<String, Vec<wist_contracts::work::StandingWork>> =
        std::collections::BTreeMap::new();
    for work in works {
        if !families.contains(&work.family) || !matches!(work.status.as_str(), "active" | "paused")
        {
            continue;
        }
        by_agent
            .entry(work.agent_id.clone())
            .or_default()
            .push(work);
    }
    if by_agent.is_empty() {
        return 0;
    }
    let now = chrono::Utc::now().to_rfc3339();
    let mut updated_total = 0usize;
    for (agent_id, agent_works) in by_agent {
        let agent_families: std::collections::BTreeSet<String> =
            agent_works.iter().map(|work| work.family.clone()).collect();
        let (specs, skipped) = match derive_agent_family_specs(
            state,
            content,
            &agent_id,
            None,
            &agent_families,
        )
        .await
        {
            Ok(pair) => pair,
            Err(reason) => {
                log::warn!(
                    "warn sensitivity work reconcile skipped agent_id={agent_id} content_kind={content_kind_value}: {reason}"
                );
                continue;
            }
        };
        let mut sequence_dirty = false;
        for work in agent_works {
            let Some((spec, catalog_version)) = specs.get(&work.family) else {
                if let Some(reason) = skipped.get(&work.family) {
                    log::debug!(
                        "event=SensitivityWorkReconcileSkipped agent_id={agent_id} family={} reason={reason}",
                        work.family
                    );
                }
                continue;
            };
            if spec == &work.spec && *catalog_version == work.catalog_version {
                continue;
            }
            let updated = wist_contracts::work::StandingWork {
                spec: spec.clone(),
                catalog_version: *catalog_version,
                plan_version: work.plan_version + 1,
                updated_at: now.clone(),
                ..work.clone()
            };
            if let Err(err) = state.store.save_standing_work(&updated).await {
                log::warn!(
                    "warn sensitivity work reconcile save failed agent_id={agent_id} family={}: {err}",
                    work.family
                );
                continue;
            }
            sequence_dirty = true;
            updated_total += 1;
        }
        if sequence_dirty && let Err(err) = state.store.next_work_sequence(&agent_id, &now).await {
            log::warn!(
                "warn sensitivity work reconcile sequence bump failed agent_id={agent_id}: {err}"
            );
        }
    }
    if updated_total > 0 {
        log::info!(
            "event=SensitivityWorksReconciled content_kind={content_kind_value} updated={updated_total}"
        );
    }
    updated_total
}

pub(crate) async fn derive_agent_family_specs(
    state: &ApiState,
    content: &crate::app::content::ContentSet,
    agent_id: &str,
    platform_hint: Option<&str>,
    families: &std::collections::BTreeSet<String>,
) -> Result<crate::app::work::FamilySpecs, String> {
    if families.is_empty() {
        return Ok(Default::default());
    }
    // 应用指标由 `file-metric-sources` 配置驱动，源数据存在它自己的常驻工作 spec 里，
    // 不随知识库目录/模板重算。这里单独剔除并记一条 skip，保留原 spec 不动。
    let mut requested = families.clone();
    let metrics_requested = requested.remove(crate::app::work::APPLICATION_METRICS_FAMILY);
    const METRICS_SKIP_REASON: &str =
        "ApplicationMetrics 由「指标采集」配置驱动，不随知识库目录重算";
    if requested.is_empty() {
        let mut skipped = std::collections::BTreeMap::new();
        if metrics_requested {
            skipped.insert(
                crate::app::work::APPLICATION_METRICS_FAMILY.to_string(),
                METRICS_SKIP_REASON.to_string(),
            );
        }
        return Ok((std::collections::BTreeMap::new(), skipped));
    }
    let facts = match crate::api::preflight::evaluation_facts(state, agent_id).await {
        Ok(Some(facts)) => facts,
        Ok(None) => return Err("还没有事实摘要（无事实就无从裁剪）".to_string()),
        Err(err) => return Err(format!("读取事实摘要失败：{err}")),
    };
    let classification = state
        .store
        .get_agent_classification(agent_id)
        .await
        .ok()
        .flatten();
    let platform = platform_hint
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| (!facts.os.trim().is_empty()).then(|| facts.os.clone()))
        .or_else(|| {
            classification.as_ref().and_then(|item| {
                crate::app::content::platform_for_machine_class(&item.machine_class)
                    .map(str::to_string)
            })
        })
        .ok_or_else(|| "平台未知：事实摘要里没有操作系统，也没有可用的机器判定".to_string())?;
    let machine_class = content
        .effective_machine_class(
            &platform,
            classification
                .as_ref()
                .map(|item| item.machine_class.as_str()),
        )
        .ok_or_else(|| format!("平台 {platform} 没有基线模板（内容缺配）"))?;
    let (capabilities, agent_version) = match state
        .store
        .get_agent(agent_id)
        .await
        .map_err(|err| format!("读取 Agent 登记失败：{err}"))?
    {
        Some(agent) => (agent.logs_capabilities, agent.version),
        None => (None, String::new()),
    };
    let log_sources = state
        .store
        .list_agent_log_sources(agent_id)
        .await
        .map_err(|err| format!("读取 Agent 日志源失败：{err}"))?;
    // 平台为这台主机指定的网卡；基线刷新本来按 best-effort 处理，读不到就当没配。
    let flow_interface =
        crate::app::flow_interface::effective_ifname(state.store.as_ref(), agent_id)
            .await
            .map_err(|err| format!("读取平台网卡配置失败：{err}"))?;
    let sensitivity_snapshot = state
        .sensitivity_snapshot()
        .await
        .map_err(|err| format!("读取敏感度租户覆盖失败：{err}"))?;
    let source_context = crate::app::log_source::SourceContext {
        log_sources: &log_sources,
        roots: &state.config.allowed_source_roots,
        agent_version: Some(agent_version.as_str()).filter(|value| !value.is_empty()),
        flow_interface: flow_interface.as_deref(),
        sensitivity: sensitivity_snapshot.resolver_for(content),
    };

    let needs_host_config = requested.iter().any(|family| {
        family == wist_contracts::work::CUSTOM_LOG_FAMILY
            && content
                .family_supports_origin(family, wist_contracts::work::unit_origin::HOST_CONFIG)
    });
    let custom_log_sources = if needs_host_config {
        match state.store.list_agent_custom_log_sources(agent_id).await {
            Ok(sources) => sources,
            Err(err) => {
                let mut skipped = std::collections::BTreeMap::new();
                for family in &requested {
                    if family == wist_contracts::work::CUSTOM_LOG_FAMILY
                        && content.family_supports_origin(
                            family,
                            wist_contracts::work::unit_origin::HOST_CONFIG,
                        )
                    {
                        skipped.insert(family.clone(), format!("读取自定义采集目录失败：{err}"));
                    }
                }
                return Ok((std::collections::BTreeMap::new(), skipped));
            }
        }
    } else {
        Vec::new()
    };
    let mut specs = std::collections::BTreeMap::new();
    let mut skipped = std::collections::BTreeMap::new();
    if metrics_requested {
        skipped.insert(
            crate::app::work::APPLICATION_METRICS_FAMILY.to_string(),
            METRICS_SKIP_REASON.to_string(),
        );
    }
    match crate::app::work::derive_family_specs(
        content,
        &machine_class,
        &platform,
        &requested,
        &facts,
        capabilities.as_ref(),
        source_context,
        &custom_log_sources,
    ) {
        Ok((derived_specs, derived_skipped)) => {
            specs.extend(derived_specs);
            skipped.extend(derived_skipped);
        }
        Err(rejection) => {
            for family in &requested {
                skipped.insert(family.clone(), rejection.message().to_string());
            }
        }
    }
    Ok((specs, skipped))
}

/// 重算已授权工作的 spec。
///
/// `only_family = None` → 基线行为：只碰 `auto:baseline` 的面。
/// `only_family = Some(f)` → 平台输入触发器：只碰 `f` 这一面，不管谁授权的。
async fn reconcile_standing_specs(
    state: &ApiState,
    agent_id: &str,
    platform: &str,
    only_family: Option<&str>,
) {
    let knowledge = state.knowledge();
    let Some(content) = knowledge.content.as_deref() else {
        return;
    };
    let works = match state.store.list_standing_work(agent_id).await {
        Ok(works) => works,
        Err(err) => {
            log::warn!("warn baseline spec refresh skipped agent_id={agent_id}: {err}");
            return;
        }
    };
    let targets: Vec<&wist_contracts::work::StandingWork> = works
        .iter()
        .filter(|work| match only_family {
            // 平台输入变了：`paused` 也算 —— 暂停的活仍随计划下发（`effective_standing` 含 paused），
            // 重算后 agent 会确认新版本；不重算就会「恢复后还指着旧网卡」。
            Some(family) => {
                work.family == family && matches!(work.status.as_str(), "active" | "paused")
            }
            None => work.status == "active" && is_auto_baseline_work(work),
        })
        .collect();
    if targets.is_empty() {
        return;
    }
    let families: std::collections::BTreeSet<String> =
        targets.iter().map(|work| work.family.clone()).collect();
    let (specs, skipped) = match derive_agent_family_specs(
        state,
        content,
        agent_id,
        Some(platform),
        &families,
    )
    .await
    {
        Ok(pair) => pair,
        Err(reason) => {
            log::debug!("event=BaselineSpecRefreshSkipped agent_id={agent_id} reason={reason}");
            return;
        }
    };

    let now = chrono::Utc::now().to_rfc3339();
    let mut changed = 0usize;
    for work in targets {
        let Some((spec, catalog_version)) = specs.get(&work.family) else {
            if let Some(reason) = skipped.get(&work.family) {
                log::debug!(
                    "event=BaselineSpecRefreshSkipped agent_id={agent_id} family={} reason={reason}",
                    work.family
                );
            }
            continue;
        };
        if spec == &work.spec && *catalog_version == work.catalog_version {
            continue;
        }
        // `effective_from` 刻意不动：那是“这份授权从什么时候开始生效”，不是“最后一次改”。
        let updated = wist_contracts::work::StandingWork {
            spec: spec.clone(),
            catalog_version: *catalog_version,
            plan_version: work.plan_version + 1,
            updated_at: now.clone(),
            ..work.clone()
        };
        if let Err(err) = state.store.save_standing_work(&updated).await {
            log::warn!(
                "warn baseline spec refresh failed agent_id={agent_id} family={}: {err}",
                work.family
            );
            continue;
        }
        log::info!(
            "event=BaselineSpecRefreshed agent_id={agent_id} family={} plan_version={}",
            work.family,
            updated.plan_version
        );
        changed += 1;
    }
    if changed > 0
        && let Err(err) = state.store.next_work_sequence(agent_id, &now).await
    {
        log::warn!("warn baseline spec refresh sequence bump failed agent_id={agent_id}: {err}");
    }
}

/// 保证「用途建议」不残留。
///
/// **用途判定已经整体取消**：两个平台的模板各只有一份，面能不能采由单元的事实门回答。
/// 没有“要判的事”，也就没有可建议的类别 —— 这里只负责把历史遗留的建议清掉，
/// 否则页面会继续展示一个“建议类别”，把人引去做一件不再影响采集的判定。
///
/// 规则表（`purpose-rules.toml`）与 `purpose::infer` 现已无消费者，随
/// “删除用途判定体系”一起下线（Phase 3）；本函数保留签名是为了不再改调用点。
pub(super) async fn ensure_fresh_suggestion(
    state: &ApiState,
    summary: &StoredAgentFactSummary,
    _current: Option<StoredPurposeSuggestion>,
    _computed_at: &str,
) -> Result<Option<StoredPurposeSuggestion>, String> {
    // **无条件清**（不搞“有才清”）：上报路径传的 `current` 恒为 `None`，
    // 按 `current.is_some()` 做条件清扫会让历史建议在那一侧永远清不掉。
    state
        .store
        .clear_purpose_suggestion(&summary.agent_id)
        .await
        .map_err(|err| format!("clear purpose suggestion: {err}"))?;
    Ok(None)
}

/// 鉴权：**只有一条凭据路径 —— 客户端证书（mTLS，§5.2）**。
///
/// 这里曾经并存一条 bearer 双轨（§7 迁移期）。删它的理由不是「少写点代码」：那条分支的失败面
/// 是「行在、token 对不上 → 401 `credential_mismatch`（对 agentd 是**终态**）」，而**证书才是权威
/// 身份** —— 一台凭证书自愈重建过的机器会被它判死（重建出来的行不可能知道它的 bearer token，
/// 因为重建只读证书），现象是「自愈一次就死」、只能人工重注册（2026-09-30 实撞）。
///
/// 没带证书时按网关是否配了 agent CA 区分措辞：配了 = `certificate_required`（该带而没带），
/// 没配 = `missing_credential`（这台网关压根没开 mTLS）。两者都可自愈/可重装，都不是终态。
#[allow(clippy::result_large_err)]
pub(super) async fn authenticate_agent(
    state: &ApiState,
    agent_id: &str,
    instance_id: &str,
    client_identity: Option<&VerifiedAgentIdentity>,
) -> Result<StoredAgentRegistration, Response> {
    match client_identity {
        Some(identity) => certificate_authenticate(state, identity, agent_id, instance_id).await,
        None => Err(unauthorized_code(
            if state.config.agent_ca_files().is_some() {
                codes::CERTIFICATE_REQUIRED
            } else {
                codes::MISSING_CREDENTIAL
            },
        )),
    }
}

/// 证书路径：先把证书身份与请求体对齐，再查库；库里没有就**首触重建登记**（§5.3）。
#[allow(clippy::result_large_err)]
async fn certificate_authenticate(
    state: &ApiState,
    identity: &VerifiedAgentIdentity,
    agent_id: &str,
    _instance_id: &str,
) -> Result<StoredAgentRegistration, Response> {
    // 证书身份是权威：不接受「证书说是 A、请求体说是 B」；租户/环境也必须落在本网关上。
    if identity.agent_id != agent_id
        || identity.tenant_id != state.config.tenant_id
        || identity.environment_id != state.config.environment_id
    {
        return Err(unauthorized_code(codes::CERTIFICATE_MISMATCH));
    }
    // 证书在握手期已验过、身份也已对齐：此时才判拒绝名单，且**在查库 / 首触重建之前** ——
    // 被吊销的 agent 不能靠「库丢了 → 首触重建」把自己登记回来。
    if agent_is_revoked(state, agent_id).await? {
        return Err(unauthorized_code(codes::CERTIFICATE_REVOKED));
    }
    if let Some(agent) = state
        .store
        .get_agent(agent_id)
        .await
        .map_err(store_unavailable)?
    {
        return Ok(agent);
    }
    rebuild_agent_registration(state, identity).await?;
    state
        .store
        .get_agent(agent_id)
        .await
        .map_err(store_unavailable)?
        .ok_or_else(|| {
            ApiError::internal(
                codes::AGENT_REGISTRATION_MISSING_AFTER_REBUILD,
                "agent registration missing right after rebuild",
                "agent registration missing right after rebuild",
            )
            .into_response()
        })
}

/// 凭证书**首触重建登记**：库丢失 / 换网关后，agent 仍持有效证书 → 零人工补一条记录。
///
/// 机器画像（node_id / hostname / machine_id / instance_id）在首触时未知，留空；
/// 等 agent 后续的状态上报补齐。
#[allow(clippy::result_large_err)]
async fn rebuild_agent_registration(
    state: &ApiState,
    identity: &VerifiedAgentIdentity,
) -> Result<(), Response> {
    let now = chrono::Utc::now().to_rfc3339();
    // 凭据 id 由指纹派生：同一张证书重复首触落在同一个 id（重建本身也是幂等的）。
    let credential_id = format!(
        "cert-{}",
        identity
            .fingerprint_sha256
            .get(..16)
            .unwrap_or(&identity.fingerprint_sha256)
    );
    let created = state
        .store
        .register_agent_from_certificate(&CertificateRegistration {
            agent_id: &identity.agent_id,
            tenant_id: &identity.tenant_id,
            environment_id: &identity.environment_id,
            credential_id: &credential_id,
            credential_fingerprint: &identity.fingerprint_sha256,
            credential_issued_at: &identity.not_before,
            credential_expires_at: &identity.not_after,
            registered_at: &now,
            now: &now,
        })
        .await
        .map_err(store_unavailable)?;
    if created {
        log::info!(
            "audit agent_rebuilt_from_certificate agent_id={} fingerprint={}",
            identity.agent_id,
            identity.fingerprint_sha256
        );
    }
    Ok(())
}

/// 401 的正文里带一个稳定的 `code`，agentd 按它决定要不要自愈（§5.4）。
fn unauthorized_code(code: &str) -> Response {
    ApiError::unauthorized(code, format!("agent identity rejected: {code}")).into_response()
}

fn store_unavailable(err: impl std::fmt::Display) -> Response {
    ApiError::internal(
        codes::AGENT_STORE_UNAVAILABLE,
        "failed to load agent credential store",
        err,
    )
    .into_response()
}

/// 命中拒绝名单就 `Err`（401 `certificate_revoked`），否则 `Ok(false)`；调用方当 `?` 用。
///
/// **只在凭据已验明后调用**：这样未持凭据的请求探测不到某 `agent_id` 是否被吊销（见 `authenticate_agent`）。
#[allow(clippy::result_large_err)]
async fn agent_is_revoked(state: &ApiState, agent_id: &str) -> Result<bool, Response> {
    state
        .store
        .is_agent_revoked(agent_id)
        .await
        .map_err(store_unavailable)
}

/// 拒绝名单（§5.6）：被吊销的 agent 连升级包也不该能取 —— 取证 / 升级取包同样是
/// 「它还能联系网关」的途径，单单卡业务上报不叫切断。
///
/// 取包路径与 [`authenticate_agent`] 同一套证书口径：先由 mTLS 握手验过客户端证书，
/// 再判拒绝名单（bearer token 路径已随双轨一起删除）。
#[allow(clippy::result_large_err)]
pub(crate) async fn authorize_agent_certificate(
    state: &ApiState,
    identity: Option<&VerifiedAgentIdentity>,
) -> Result<(), String> {
    let Some(identity) = identity else {
        return Err("missing agent client certificate".to_string());
    };
    if identity.tenant_id != state.config.tenant_id
        || identity.environment_id != state.config.environment_id
    {
        return Err("agent certificate is not for this gateway".to_string());
    }
    // 证书只证明「CA 签过它」，不证明「它现在还是本网关的成员」：被删掉登记的 agent 仍可能握着
    // 一张未过期的证书。取包路径**不重建**（与状态上报不同），要求库里确实有这条登记。
    if state
        .store
        .get_agent(&identity.agent_id)
        .await
        .map_err(|err| err.to_string())?
        .is_none()
    {
        return Err("unknown agent".to_string());
    }
    if state
        .store
        .is_agent_revoked(&identity.agent_id)
        .await
        .map_err(|err| err.to_string())?
    {
        return Err("agent is revoked".to_string());
    }
    Ok(())
}
