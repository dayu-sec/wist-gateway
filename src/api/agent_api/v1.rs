//! Agent 面（edge seam B：gateway ↔ agentd）的 **v1** 路由表。
//!
//! 冻结基线：只做**加性**兼容不动它；需要非加性变更就新开 `v2`（另一组路由 + 另一组报文类型），
//! 本模块**只增不删**。

use axum::{
    extract::DefaultBodyLimit,
    routing::{MethodRouter, post},
};

use super::super::agent_baselines::{fetch_baseline_content, poll_baselines, report_baselines};
use super::super::agent_log_sources::agent_log_sources;
use super::super::agent_ops::{
    ack_work, poll_agent_uplink, poll_control_commands, poll_discovery_policies,
    poll_discovery_snapshot, poll_work, renew_agent_credential, report_action_result,
    submit_agent_status, submit_work_result,
};
use super::super::attestation_keys::poll_attestation_keys;
use super::super::enrollment::enroll_agent;
use super::super::exporter_policy::poll_exporter_policy;
use super::super::knowledge_tables::poll_knowledge_tables;
use super::super::metrics_labels::poll_agent_metrics_labels;
use super::super::preflight::agent_preflight;
use super::super::source_search_policy::poll_source_search_policy;
use super::super::weak_password_dictionary::poll_weak_password_dictionary;
use super::ApiState;

pub fn routes() -> Vec<(&'static str, MethodRouter<ApiState>)> {
    vec![
        ("/enroll", post(enroll_agent)),
        ("/status", post(submit_agent_status)),
        // agentd 上报事实**摘要**的原控制面路由 `POST /api/v1/agent/facts` 已删 —— 事实统一走
        // 数据面：agentd 发 `OBSFACT:` 帧 → warp-parse → 网关的**内部**端点
        // `/api/v1/ingest/agent-facts`（见 `ingest_router` 与 api/ingest.rs）。
        ("/credentials:renew", post(renew_agent_credential)),
        ("/control-commands:poll", post(poll_control_commands)),
        ("/action-results", post(report_action_result)),
        // agentd 拉取发现方向策略表。`:poll` 后缀标明它是幂等的「拉当前版本」，而不是一次汇报。
        ("/discovery-policies:poll", post(poll_discovery_policies)),
        // 工作授权快照的拉取：幂等内容、可重复拉取；断网重启后重拉一次即回期望状态。
        ("/work:poll", post(poll_work)),
        // 数据面上送启用的拉取。刻意走**独立端点**而不是给 WorkGrant 加字段 —— WorkGrant 两侧
        // 都 `deny_unknown_fields`，加字段会让「新网关 + 旧 agentd」解析失败（舰队级停摆）。
        // 旧 agentd 不调它，新 agentd 遇旧网关得 404 后回落本机配置。
        ("/uplink:poll", post(poll_agent_uplink)),
        // 原文快照上送的控制面设置（周期按机器不同）。独立端点的理由同上：
        // 旧 agentd 从不调它；新 agentd 遇旧网关得 404，回落本机 `[discovery]`。
        ("/discovery-snapshot:poll", post(poll_discovery_snapshot)),
        // 采集预检：agentd 把本机**实测**的路径结果带上来，网关用授权同一条链求值。
        // 独立端点而不是给已有报文加字段 —— 旧网关没有它，旧 agentd 也不会调。
        ("/collection-preflight", post(agent_preflight)),
        // 日志源候选：agentd 上报本机解析出来的「服务 → 日志目录」，网关逐条校验后落库。
        // 与预检同一姿态（新端点；旧网关 404、旧 agentd 不调）。
        ("/log-sources", post(agent_log_sources)),
        // L3 搜索根下发：知识库 `[[units]] search_roots` ∩ `allowed_source_roots`。
        // agentd 侧没有配置；拿不到（404 / 网络失败）就不搜索（fail-closed）。
        (
            "/source-search-policy:poll",
            post(poll_source_search_policy),
        ),
        // 导出器运行参数（二进制搜索目录 + 周期/超时）：数据在知识库 `exporters.toml`，
        // 网关只校验（ID 属契约闭集、目录属系统目录、周期/超时在界内）后下发。
        // 旧网关于 404 → 新 agentd 回落内置表；旧 agentd 从不调它。
        ("/exporter-policy:poll", post(poll_exporter_policy)),
        // agent 面向知识库模式表（server-software / security-libraries / governed-software）：
        // 数据在知识库同名 TOML，网关校验后**一次**下发；旧网关 404 → 新 agentd 回落内置最小集。
        ("/knowledge-tables:poll", post(poll_knowledge_tables)),
        // 选择类 label（`env` / `cluster` / `app` / …）的拉取。与其它 `:poll` 同形：身份在请求体，
        // `:poll` 表明它是幂等拉取。旧网关 404 → 新 agentd 按「没有选择类 label」继续跑。
        ("/metrics-labels:poll", post(poll_agent_metrics_labels)),
        // 审批人签发公钥（信任锚）的自动下发：网关只下发**未吊销**的公开锚，agentd 落到本地
        // 目录并按文件名加载（验签仍只读本地文件）。旧网关于 404 → agentd 继续用本地已有锚；
        // 旧 agentd 从不调它。见 api/attestation_keys.rs。
        ("/attestation-keys:poll", post(poll_attestation_keys)),
        // 弱口令字典（知识包 `weak-passwords.txt`）：按 sha256 判新旧，`known_sha256` 命中
        // 则不下发正文。旧网关 404 → agentd 用本地缓存。见 api/weak_password_dictionary.rs。
        (
            "/weak-password-dictionary:poll",
            post(poll_weak_password_dictionary),
        ),
        // 安全基线（B3）：poll 当前生效基线元数据 / 按内容寻址取字节 / 上报状态。
        // 旧 agentd 从不调；新 agentd 遇旧网关 404 保持本机现状。
        ("/baselines:poll", post(poll_baselines)),
        ("/baselines:content", post(fetch_baseline_content)),
        (
            "/baselines:report",
            post(report_baselines).layer(DefaultBodyLimit::max(64 * 1024)),
        ),
        // 确认收到某份工作（常驻工作带生效版本）。
        ("/work:ack", post(ack_work)),
        // 一次性工作的执行结果（进度/终态）。与 ack 分开：确认回答「我收到了」，结果回答
        // 「我做得怎么样」—— 失效代价不同，不挤一条路。
        ("/work:result", post(submit_work_result)),
    ]
}
