//! SQLite 后端（默认存储）。
//!
//! * 内嵌、零外部服务：数据库文件放在已有挂载的 state 目录里，不引入新进程/端口。
//! * schema 由 `migrations/sqlite/*.sql` 通过 [`sqlx::migrate!`] 在启动时执行，
//!   已有库同样会补新表/新列（不像 initdb 脚本只在空数据卷跑一次）。
//! * 需要真事务的几处（预留 token、落库注册）用 `pool.begin()`，因此并发下不再
//!   依赖早期的「进程内 mutex + 文件锁 + 整体重写 JSON」。
//!
//! 单写者约束：WAL 下同机可并发读、写串行；**不跨主机共享**。因此当前实现假定
//! 控制面单副本（与 docker-compose 里 1 个 gateway 容器一致）。要多副本负载均衡
//! 就需要换成共享数据库（同一 [`crate::infra::Store`] trait 下的 Postgres 实现）。

use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use orion_error::{conversion::ToStructError, prelude::*};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteRow, SqliteSynchronous,
};
use sqlx::{QueryBuilder, Row, Sqlite, Transaction};
use wist_api::status::command_outcome;
use wist_error::StoreReason;

use super::store::*;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");

const TOKEN_COLUMNS: &str = "token_id, token_hash, tenant_id, environment_id, issued_by, \
                             allowed_node_selector, max_uses, used_count, status, issued_at, \
                             expires_at, reserved_at, revoked_at";

/// Agent 读投影：身份 + 当前实例 + 当前凭据。
const AGENT_PROJECTION: &str = "SELECT a.agent_id, a.tenant_id, a.environment_id, a.node_id, \
     a.hostname, a.machine_id, a.ip_addresses, a.registered_at, \
     COALESCE(a.current_instance_id, '') AS instance_id, \
     COALESCE(i.version, '') AS version, \
     COALESCE(i.last_seen_at, '') AS last_seen_at, \
     COALESCE(i.started_at, '') AS started_at, \
     i.memory_bytes, i.cpu_percent, i.cpu_cores, i.admin_latency_ms, i.work_state_changes, \
     i.discovery_policy_version, i.local_work, i.uplink_state, i.logs_capabilities, \
     i.investigation_capabilities, i.exec_capabilities, \
     COALESCE(a.current_credential_id, '') AS credential_id, \
     COALESCE(c.token_hash, '') AS credential_token_hash, \
     COALESCE(c.issued_at, '') AS credential_issued_at, \
     COALESCE(c.expires_at, '') AS credential_expires_at, \
     COALESCE(c.status, 'active') AS credential_status \
     FROM agents a \
     LEFT JOIN agent_instances i ON i.instance_id = a.current_instance_id \
     LEFT JOIN agent_credentials c ON c.credential_id = a.current_credential_id";

#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    /// 运行时态（纯内存）：心跳/画像/证书、自观测采样、gwlinkd 心跳。
    ///
    /// 这些数据默认 30 秒一拍且可从下一次上报重建 —— 落库会让 SQLite 的单写者成为瓶颈
    /// （曾把正常心跳撞成 `SQLITE_BUSY_SNAPSHOT` / 500），所以由这一层统一接管。
    /// 详见 [`crate::infra::runtime_plane`]。
    runtime: Arc<crate::infra::runtime_plane::RuntimePlane>,
}

/// 删一台 Agent 时要清的 per-agent 表（**子表在前**），与 `delete_agent` 配套。
///
/// 只列**真正按 `agent_id` 分行**的表：`agent_uplink` / `agent_advertise_url` 是单例设置
/// （`setting_id` 主键），`agent_discovery_policy_version` / `local_work` 是 `agent_instances`
/// 的列 —— 都不在这里。`agents` 本身也不列：它是主表，由 `delete_agent` 最后删。
///
/// 第二个元素只是审计/报错用的说明，进 `sql_error` 的 `detail`。
const DELETE_AGENT_TABLES: &[(&str, &str)] = &[
    ("agent_baseline_event", "delete agent baseline event"),
    ("agent_baseline_status", "delete agent baseline status"),
    (
        "agent_purpose_suggestion",
        "delete agent purpose suggestion",
    ),
    ("agent_fact_summary", "delete agent fact summary"),
    ("agent_path_probe", "delete agent path probe"),
    ("agent_log_source", "delete agent log source"),
    ("agent_metrics_labels", "delete agent metrics labels"),
    ("agent_classification", "delete agent classification"),
    ("agent_work_result", "delete agent work result"),
    ("agent_commands", "delete agent commands"),
    ("work_ack", "delete agent work ack"),
    ("one_shot_work", "delete agent one-shot work"),
    ("standing_work", "delete agent standing work"),
    ("agent_work_sequence", "delete agent work sequence"),
    ("agent_credentials", "delete agent credentials"),
    ("agent_instances", "delete agent instances"),
];

fn sql_error(err: impl std::fmt::Display, detail: &str) -> StoreError {
    StoreReason::Sql
        .to_err()
        .with_detail(format!("{detail}: {err}"))
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

/// 凭据轮换时的实例校验。
///
/// 首触重建登记（`register_agent_from_certificate`）故意把 `current_instance_id` 留 NULL ——
/// 那时实例本来就未知。身份已由**客户端证书**验明，再拿一个未知实例去卡续期只会让
/// 「库丢 / 换网关 → 自愈重建」后第一次续期白撞 401（待状态上报补齐实例才能过）。
/// 所以：**库里实例未知（NULL/空）→ 放行；已知 → 必须相等**。
fn instance_matches(stored_instance: Option<&str>, requested_instance: &str) -> bool {
    match stored_instance
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(stored) => stored == requested_instance,
        None => true,
    }
}

/// SQLite 没有无符号整数类型，`u64` 也不实现 `Encode`（可能溢出 i64），
/// 因此写入前显式收敛到 i64；读取侧由 sqlx 的 `u64` decode 做溢出检查。
fn to_sql_int(value: Option<u64>) -> Option<i64> {
    value.map(|value| i64::try_from(value).unwrap_or(i64::MAX))
}

fn parse_rfc3339(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|value| value.with_timezone(&Utc))
}

/// 拒绝名单条目是否仍然「生效」：`retain_until` 可解析且晚于 `now`。
///
/// 解析失败按**仍生效**处理（与 `credential_is_expired` 解析失败即判过期同一口径：
/// 安全侧 fail-closed）。要放行就走解除名单，不指望坏行自己过期。
fn revocation_is_live(retain_until: &str, now: DateTime<Utc>) -> bool {
    match parse_rfc3339(retain_until) {
        Some(until) => until > now,
        None => true,
    }
}

/// 回收超时的预留（仅限**一次性 token**：多用途 token 不进入 `Reserved`，它的容量上限是时间
/// 窗口，进程崩溃留下的那次计数会随窗口到期一起作废）。
/// `reserved_at` 缺失或不可解析视为立即可回收。返回是否发生了回收。
fn recover_stale_reservation(
    token: &mut StoredEnrollmentToken,
    now: DateTime<Utc>,
    ttl_seconds: i64,
) -> bool {
    if token.status != StoredEnrollmentTokenStatus::Reserved {
        return false;
    }
    let stale = match token.reserved_at.as_deref().and_then(parse_rfc3339) {
        Some(reserved_at) => (now - reserved_at).num_seconds() >= ttl_seconds,
        None => true,
    };
    if stale {
        token.used_count = token.used_count.saturating_sub(1);
        token.reserved_at = None;
        token.status = StoredEnrollmentTokenStatus::Active;
    }
    stale
}

impl SqliteStore {
    /// 打开（必要时创建）SQLite 库并执行迁移。
    ///
    /// DSN 形如 `sqlite:/var/lib/wist-gateway/gateway.db` 或 `sqlite::memory:`。
    pub async fn connect(database_url: &str) -> Result<Self, StoreError> {
        Self::connect_with_runtime(
            database_url,
            crate::infra::runtime_plane::RuntimePlane::new(),
        )
        .await
    }

    /// 同一个库，但**运行时态由调用方给定**（多个 store 句柄要共享同一份运行态时用）。
    pub async fn connect_with_runtime(
        database_url: &str,
        runtime: Arc<crate::infra::runtime_plane::RuntimePlane>,
    ) -> Result<Self, StoreError> {
        let in_memory = database_url.contains(":memory:");
        let options = SqliteConnectOptions::from_str(database_url)
            .map_err(|err| sql_error(err, "invalid sqlite dsn"))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(10))
            .foreign_keys(true);
        // 内存库是「每连接一个库」，必须单连接，否则迁移与查询会落在不同库上。
        let max_connections = if in_memory { 1 } else { 5 };
        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options)
            .await
            .map_err(|err| sql_error(err, "connect sqlite"))?;
        MIGRATOR
            .run(&pool)
            .await
            .map_err(|err| sql_error(err, "run sqlite migrations"))?;
        // 拒绝名单的 GC **不在这里**：它不是「打开库」的职责，而是运行期的周期清扫
        // （见 `api::spawn_revocation_gc_tick`）。只放一处，免得两个触发点各自漂移。
        Ok(Self { pool, runtime })
    }

    /// 按文件路径打开默认库（父目录会自动创建）。
    pub async fn connect_path(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).source_err(StoreReason::Io, "create sqlite dir")?;
        }
        Self::connect(&format!("sqlite:{}", path.display())).await
    }

    /// 运行时态（供装配层放进 `ApiState`，以及 `Store::runtime_plane`）。
    pub fn runtime(&self) -> Arc<crate::infra::runtime_plane::RuntimePlane> {
        Arc::clone(&self.runtime)
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// 开一个**写事务**（`BEGIN IMMEDIATE`）。
    ///
    /// 为什么不能用默认的 `BEGIN`（deferred）：一个**先读后写**的延迟事务在 WAL 下要把
    /// 读快照升级成写事务，期间只要别的连接提交过，SQLite 就**立刻**返回
    /// `SQLITE_BUSY_SNAPSHOT`（错误码 517），而且**不调用 busy handler** —— 也就是说
    /// `busy_timeout` 对这种失败**无效**（等多久都没用，那个快照已经过期了）。
    ///
    /// 现场就是这个形状：`record_agent_status` 先 `SELECT` 再 `UPSERT`，7 台 agentd
    /// 每 30s 各报一次，累计刷了 **19,977 条** `database is locked`（全是 517）。
    ///
    /// `BEGIN IMMEDIATE` 在**开头**就拿写锁：拿不到时走 busy handler（最多等
    /// `busy_timeout`），于是并发从“瞬间失败”变成“排队”。代价是写锁从 BEGIN 就持有，
    /// 所以只给**短事务**用它。
    async fn begin_write(&self) -> StoreResult<Transaction<'static, Sqlite>> {
        // 等锁超过 1s 记一行：以前只有“失败”才看得到（517 / 500），看不到“在等”。
        // 这条是运维侧的早期信号（谁在持锁、锁压力什么时候起来），不是故障日志。
        let started = std::time::Instant::now();
        let tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| sql_error(err, "begin write transaction"))?;
        let waited = started.elapsed();
        if waited >= Duration::from_secs(1) {
            log::warn!(
                "event=SqliteWriteLockWaited waited_ms={}",
                waited.as_millis()
            );
        }
        Ok(tx)
    }

    /// 一次性导入旧版单文件 JSON 存储。
    ///
    /// 仅在库中既无 Agent 也无注册 token 时导入（避免覆盖已有数据），导入成功后
    /// 把源文件改名为 `*.imported`，防止重复导入。返回是否真的导入了数据。
    pub async fn import_legacy_json(&self, path: &Path) -> StoreResult<bool> {
        if !path.exists() {
            return Ok(false);
        }
        let agent_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agents")
            .fetch_one(&self.pool)
            .await
            .map_err(|err| sql_error(err, "count agents"))?;
        let token_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM enrollment_tokens")
            .fetch_one(&self.pool)
            .await
            .map_err(|err| sql_error(err, "count enrollment tokens"))?;
        if agent_count > 0 || token_count > 0 {
            return Ok(false);
        }
        let raw = fs::read_to_string(path).source_err(StoreReason::Io, "read legacy store")?;
        if raw.trim().is_empty() {
            return Ok(false);
        }
        let snapshot: LegacyStoreSnapshot =
            serde_json::from_str(&raw).source_err(StoreReason::Json, "parse legacy store")?;
        if snapshot.agents.is_empty() && snapshot.enrollment_tokens.is_empty() {
            return Ok(false);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin legacy import"))?;

        for token in snapshot.enrollment_tokens.into_values() {
            let mut token = token;
            if token.token_id.is_empty() {
                token.token_id = legacy_token_id(&token.token_hash);
            }
            insert_token(&mut tx, &token).await?;
        }

        for mut agent in snapshot.agents.into_values() {
            if agent.agent_id.is_empty() {
                continue;
            }
            let registered_at = if agent.registered_at.is_empty() {
                now_rfc3339()
            } else {
                agent.registered_at.clone()
            };
            let last_seen_at = if agent.last_seen_at.is_empty() {
                registered_at.clone()
            } else {
                agent.last_seen_at.clone()
            };
            let instance_id = agent.instance_id.clone();
            let credential_id = agent.credential_id.clone();
            if agent.credential_issued_at.is_empty() {
                agent.credential_issued_at = registered_at.clone();
            }
            if agent.credential_status == StoredCredentialStatus::Active
                && agent.credential_expires_at.is_empty()
            {
                // 旧数据缺过期时间时给一个明确的过去时间，避免被当成永不过期。
                agent.credential_expires_at = registered_at.clone();
            }

            sqlx::query(
                "INSERT OR REPLACE INTO agents (agent_id, tenant_id, environment_id, node_id, \
                 hostname, machine_id, status, current_instance_id, current_credential_id, \
                 registered_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8, ?9, ?9)",
            )
            .bind(&agent.agent_id)
            .bind(&agent.tenant_id)
            .bind(&agent.environment_id)
            .bind(&agent.node_id)
            .bind(&agent.hostname)
            .bind(&agent.machine_id)
            .bind(&instance_id)
            .bind(&credential_id)
            .bind(&registered_at)
            .execute(&mut *tx)
            .await
            .map_err(|err| sql_error(err, "import legacy agent"))?;

            if !instance_id.is_empty() {
                let work_state_changes = serialize_work_state_changes(agent.work_state_changes)?;
                sqlx::query(
                    "INSERT OR REPLACE INTO agent_instances (instance_id, agent_id, boot_id, \
                     version, started_at, last_seen_at, memory_bytes, cpu_percent, \
                     cpu_cores, admin_latency_ms, work_state_changes) \
                     VALUES (?1, ?2, '', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )
                .bind(&instance_id)
                .bind(&agent.agent_id)
                .bind(&agent.version)
                .bind(&registered_at)
                .bind(&last_seen_at)
                .bind(to_sql_int(agent.last_memory_bytes))
                .bind(agent.last_cpu_percent)
                .bind(agent.last_cpu_cores)
                .bind(to_sql_int(agent.last_admin_latency_ms))
                .bind(work_state_changes)
                .execute(&mut *tx)
                .await
                .map_err(|err| sql_error(err, "import legacy instance"))?;
            }

            if !credential_id.is_empty() && !agent.credential_token_hash.is_empty() {
                sqlx::query(
                    "INSERT OR REPLACE INTO agent_credentials (credential_id, agent_id, \
                     instance_id, auth_scheme, token_hash, status, issued_at, expires_at, \
                     revoked_at) VALUES (?1, ?2, ?3, 'bearer', ?4, ?5, ?6, ?7, NULL)",
                )
                .bind(&credential_id)
                .bind(&agent.agent_id)
                .bind(&instance_id)
                .bind(&agent.credential_token_hash)
                .bind(agent.credential_status.as_str())
                .bind(&agent.credential_issued_at)
                .bind(&agent.credential_expires_at)
                .execute(&mut *tx)
                .await
                .map_err(|err| sql_error(err, "import legacy credential"))?;
            }
        }

        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit legacy import"))?;

        let imported = imported_path(path);
        fs::rename(path, &imported).source_err(StoreReason::Io, "archive legacy store")?;
        Ok(true)
    }
}

fn imported_path(path: &Path) -> std::path::PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(".imported");
    std::path::PathBuf::from(value)
}

fn serialize_work_state_changes(
    changes: Option<Vec<wist_api::status::AgentWorkStateChange>>,
) -> StoreResult<Option<String>> {
    match changes {
        Some(changes) => serde_json::to_string(&changes)
            .map(Some)
            .source_err(StoreReason::Json, "serialize work state changes"),
        None => Ok(None),
    }
}

/// 与 `deserialize_work_state_changes` 同一条取舍：读到坏 JSON 就当「没报过」（`None`），
/// 不让一列坏数据把「读取 agent」整条路打挂。
fn deserialize_local_work(
    raw: Option<String>,
) -> Option<wist_contracts::local_work::AgentLocalWork> {
    match raw.as_deref() {
        Some(value) if !value.is_empty() => serde_json::from_str(value).ok(),
        _ => None,
    }
}

/// 与 `deserialize_local_work` 同一条取舍：读到坏 JSON 就当「没报过」（`None`），
/// 不让一列坏数据把「读取 agent」整条路打挂。
fn deserialize_uplink_state(
    raw: Option<String>,
) -> Option<wist_contracts::agent_uplink::AgentUplinkState> {
    match raw.as_deref() {
        Some(value) if !value.is_empty() => serde_json::from_str(value).ok(),
        _ => None,
    }
}

/// 与 `deserialize_local_work` 同一条取舍：读到坏 JSON 就当「没报过」（`None`）——
/// 效果是退回契约判据（不多派新能力，也不拿坏数据当依据）。
fn deserialize_logs_capabilities(
    raw: Option<String>,
) -> Option<wist_contracts::capability_report::LogsCapabilities> {
    match raw.as_deref() {
        Some(value) if !value.is_empty() => serde_json::from_str(value).ok(),
        _ => None,
    }
}

/// 读到坏 JSON 就当「没报过」（`None`）= 网关侧按「不可用」处理（不发注定失败的调查）。
fn deserialize_investigation_capabilities(
    raw: Option<String>,
) -> Option<wist_contracts::capability_report::InvestigationCapabilities> {
    match raw.as_deref() {
        Some(value) if !value.is_empty() => serde_json::from_str(value).ok(),
        _ => None,
    }
}

/// 坏 JSON 当「没报过」（`None`）= 网关侧按「不可用」处理（入队前回 409）。
fn deserialize_exec_capabilities(
    raw: Option<String>,
) -> Option<wist_contracts::capability_report::ExecCapabilities> {
    match raw.as_deref() {
        Some(value) if !value.is_empty() => serde_json::from_str(value).ok(),
        _ => None,
    }
}

/// 网卡地址列表：存的是 JSON 数组文本；空串 / 解析失败都当空表 —— 这是展示信息，坏值不该影响整行读取。
fn deserialize_ip_addresses(raw: Option<String>) -> Vec<String> {
    match raw.as_deref() {
        Some(value) if !value.is_empty() => serde_json::from_str(value).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// 与 `deserialize_local_work` 同一条取舍：读到坏 JSON 就当「没报过」（`None`）。
fn deserialize_renewal_report(
    raw: Option<String>,
) -> Option<wist_api::status::AgentCredentialRenewal> {
    match raw.as_deref() {
        Some(value) if !value.is_empty() => serde_json::from_str(value).ok(),
        _ => None,
    }
}

fn deserialize_work_state_changes(
    raw: Option<String>,
) -> Option<Vec<wist_api::status::AgentWorkStateChange>> {
    match raw.as_deref() {
        Some(value) if !value.is_empty() => serde_json::from_str(value).ok(),
        _ => None,
    }
}

/// 事实摘要里的三个字符串集合以 JSON 数组落 TEXT 列。
fn serialize_json_array<T: serde::Serialize>(
    values: &[T],
    detail: &'static str,
) -> StoreResult<String> {
    serde_json::to_string(values).source_err(StoreReason::Json, detail)
}

/// 与 `deserialize_work_state_changes` 不同，这里**不吞错**：列里的 JSON 是本服务自己写的，
/// 解析失败就是不变式被破坏；静默当成空集会让推断静默退化成基线类别，那比报错更坏。
fn deserialize_json_array<T: serde::de::DeserializeOwned>(
    raw: &str,
    detail: &'static str,
) -> StoreResult<Vec<T>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(raw).source_err(StoreReason::Json, detail)
}

/// 读取列值的统一入口：把 sqlx 的类型错误映射成 `StoreReason::Sql`。
macro_rules! column {
    ($row:expr, $name:literal) => {
        $row.try_get($name).map_err(|err| {
            StoreReason::Sql
                .to_err()
                .with_detail(format!("read column {}: {err}", $name))
        })?
    };
}

/// 可空列：`NULL` → `None`（不要把 `NULL` 当读取失败 —— 那是两件事）。
macro_rules! column_opt {
    ($row:expr, $name:literal) => {
        $row.try_get::<Option<_>, _>($name).map_err(|err| {
            StoreReason::Sql
                .to_err()
                .with_detail(format!("read column {}: {err}", $name))
        })?
    };
}

fn action_approval_from_row(row: &SqliteRow) -> StoreResult<StoredActionApproval> {
    Ok(StoredActionApproval {
        approval_id: column!(row, "approval_id"),
        agent_id: column!(row, "agent_id"),
        plan_digest: column!(row, "plan_digest"),
        risk_level: column!(row, "risk_level"),
        requested_by: column!(row, "requested_by"),
        reason: column!(row, "reason"),
        requested_at: column!(row, "requested_at"),
        plan_json: column!(row, "plan_json"),
        required_approvers: column!(row, "required_approvers"),
        status: column!(row, "status"),
        approved_at: column!(row, "approved_at"),
        expires_at: column!(row, "expires_at"),
        issued_plan_json: column!(row, "issued_plan_json"),
    })
}

fn approver_key_from_row(row: &SqliteRow) -> StoreResult<StoredApproverKey> {
    Ok(StoredApproverKey {
        key_id: column!(row, "key_id"),
        owner: column!(row, "owner"),
        public_key: column!(row, "public_key"),
        fingerprint: column!(row, "fingerprint"),
        added_by: column!(row, "added_by"),
        added_at: column!(row, "added_at"),
        revoked_at: column!(row, "revoked_at"),
    })
}

fn token_from_row(row: &SqliteRow) -> StoreResult<StoredEnrollmentToken> {
    let status: String = column!(row, "status");
    Ok(StoredEnrollmentToken {
        token_id: column!(row, "token_id"),
        token_hash: column!(row, "token_hash"),
        tenant_id: column!(row, "tenant_id"),
        environment_id: column!(row, "environment_id"),
        issued_by: column!(row, "issued_by"),
        allowed_node_selector: column!(row, "allowed_node_selector"),
        max_uses: column!(row, "max_uses"),
        used_count: column!(row, "used_count"),
        status: StoredEnrollmentTokenStatus::parse(&status),
        issued_at: column!(row, "issued_at"),
        expires_at: column!(row, "expires_at"),
        reserved_at: column!(row, "reserved_at"),
        revoked_at: column!(row, "revoked_at"),
    })
}

/// 把 [`AgentQuery`] 的过滤条件追加到 builder（`list_agents` 与 `count_agents` 共用）。
fn push_agent_filters(builder: &mut QueryBuilder<Sqlite>, query: &AgentQuery) {
    builder.push(" WHERE 1 = 1");
    if let Some(tenant_id) = query.tenant_id.as_deref() {
        builder.push(" AND a.tenant_id = ").push_bind(tenant_id);
    }
    if let Some(environment_id) = query.environment_id.as_deref() {
        builder
            .push(" AND a.environment_id = ")
            .push_bind(environment_id);
    }
    if let Some(status) = query.status.as_deref() {
        builder.push(" AND a.status = ").push_bind(status);
    }
}

fn agent_from_row(row: &SqliteRow) -> StoreResult<StoredAgentRegistration> {
    let credential_status: String = column!(row, "credential_status");
    let work_state_changes: Option<String> = column!(row, "work_state_changes");
    let local_work: Option<String> = column!(row, "local_work");
    let uplink_state: Option<String> = column!(row, "uplink_state");
    let logs_capabilities: Option<String> = column!(row, "logs_capabilities");
    let investigation_capabilities: Option<String> = column!(row, "investigation_capabilities");
    let exec_capabilities: Option<String> = column!(row, "exec_capabilities");
    let ip_addresses: Option<String> = column!(row, "ip_addresses");
    Ok(StoredAgentRegistration {
        agent_id: column!(row, "agent_id"),
        instance_id: column!(row, "instance_id"),
        tenant_id: column!(row, "tenant_id"),
        environment_id: column!(row, "environment_id"),
        node_id: column!(row, "node_id"),
        hostname: column!(row, "hostname"),
        machine_id: column!(row, "machine_id"),
        ip_addresses: deserialize_ip_addresses(ip_addresses),
        version: column!(row, "version"),
        credential_id: column!(row, "credential_id"),
        credential_token_hash: column!(row, "credential_token_hash"),
        credential_issued_at: column!(row, "credential_issued_at"),
        credential_expires_at: column!(row, "credential_expires_at"),
        credential_status: StoredCredentialStatus::parse(&credential_status),
        registered_at: column!(row, "registered_at"),
        last_seen_at: column!(row, "last_seen_at"),
        started_at: column!(row, "started_at"),
        last_memory_bytes: column!(row, "memory_bytes"),
        last_cpu_percent: column!(row, "cpu_percent"),
        last_cpu_cores: column!(row, "cpu_cores"),
        last_admin_latency_ms: column!(row, "admin_latency_ms"),
        last_discovery_policy_version: column!(row, "discovery_policy_version"),
        work_state_changes: deserialize_work_state_changes(work_state_changes),
        local_work: deserialize_local_work(local_work),
        uplink_state: deserialize_uplink_state(uplink_state),
        logs_capabilities: deserialize_logs_capabilities(logs_capabilities),
        investigation_capabilities: deserialize_investigation_capabilities(
            investigation_capabilities,
        ),
        // 迁移期：运行态在内存（`runtime_plane::overlay` 填）；库表不新增列（与其它运行态同口径）。
        fact_extraction_capabilities: None,
        self_check_capabilities: None,
        watch_flow_capabilities: None,
        exec_capabilities: deserialize_exec_capabilities(exec_capabilities),
    })
}

fn agent_install_package_address_from_row(
    row: &SqliteRow,
) -> StoreResult<StoredAgentInstallPackageAddress> {
    Ok(StoredAgentInstallPackageAddress {
        address_id: column!(row, "address_id"),
        package_url: column!(row, "package_url"),
        package_sha256: column!(row, "package_sha256"),
        updated_by: column!(row, "updated_by"),
        updated_at: column!(row, "updated_at"),
    })
}

fn approver_install_package_from_row(row: &SqliteRow) -> StoreResult<StoredApproverInstallPackage> {
    Ok(StoredApproverInstallPackage {
        platform: column!(row, "platform"),
        source: column!(row, "source"),
        package_sha256: column!(row, "package_sha256"),
        cached_path: column!(row, "cached_path"),
        version: column!(row, "version"),
        updated_by: column!(row, "updated_by"),
        updated_at: column!(row, "updated_at"),
    })
}

fn harvest_worker_from_row(row: &SqliteRow) -> StoreResult<HarvestWorker> {
    Ok(HarvestWorker {
        worker_id: column!(row, "worker_id"),
        source_code: column!(row, "source_code"),
        instance_id: column!(row, "instance_id"),
        status: column!(row, "status"),
        enrolled_at: column!(row, "enrolled_at"),
        last_seen_at: column!(row, "last_seen_at"),
        revoked_at: column!(row, "revoked_at"),
        revoked_by: column!(row, "revoked_by"),
        last_auto_run_started_at: column!(row, "last_auto_run_started_at"),
        last_auto_run_finished_at: column!(row, "last_auto_run_finished_at"),
        last_auto_run_status: column!(row, "last_auto_run_status"),
        last_auto_run_detail: column!(row, "last_auto_run_detail"),
        next_auto_run_at: column!(row, "next_auto_run_at"),
        schedule_reported_at: column!(row, "schedule_reported_at"),
    })
}

fn harvest_standing_from_row(row: &SqliteRow) -> StoreResult<StoredHarvestStanding> {
    let spec_json: String = column!(row, "spec");
    let spec = serde_json::from_str(&spec_json)
        .map_err(|err| sql_error(err, "parse harvest standing spec"))?;
    Ok(StoredHarvestStanding {
        work_id: column!(row, "work_id"),
        worker_id: column!(row, "worker_id"),
        family: column!(row, "family"),
        spec,
        catalog_version: column!(row, "catalog_version"),
        plan_version: column!(row, "plan_version"),
        effective_from: column!(row, "effective_from"),
        status: column!(row, "status"),
        updated_by: column!(row, "updated_by"),
        updated_at: column!(row, "updated_at"),
    })
}

fn harvest_ack_from_row(row: &SqliteRow) -> StoreResult<StoredHarvestAck> {
    Ok(StoredHarvestAck {
        work_id: column!(row, "work_id"),
        worker_id: column!(row, "worker_id"),
        work_kind: column!(row, "work_kind"),
        plan_version: column!(row, "plan_version"),
        acknowledged_at: column!(row, "acknowledged_at"),
    })
}

fn harvest_one_shot_from_row(row: &SqliteRow) -> StoreResult<StoredHarvestOneShot> {
    let spec_json: String = column!(row, "spec");
    let spec = serde_json::from_str(&spec_json)
        .map_err(|err| sql_error(err, "parse harvest one-shot spec"))?;
    let interruptible: i64 = column!(row, "interruptible");
    Ok(StoredHarvestOneShot {
        worker_id: column!(row, "worker_id"),
        work: wist_api::harvest_work::OneShotHarvestWork {
            work_id: column!(row, "work_id"),
            action: column!(row, "action"),
            spec,
            scheduled_at: column!(row, "scheduled_at"),
            deadline_at: column!(row, "deadline_at"),
            timeout_seconds: column!(row, "timeout_seconds"),
            interruptible: interruptible != 0,
            status: column!(row, "status"),
            attempt: column!(row, "attempt"),
            issued_by: column!(row, "issued_by"),
            issued_at: column!(row, "issued_at"),
        },
    })
}

fn harvest_result_from_row(row: &SqliteRow) -> StoreResult<StoredHarvestResult> {
    Ok(StoredHarvestResult {
        work_id: column!(row, "work_id"),
        worker_id: column!(row, "worker_id"),
        status: column!(row, "status"),
        detail: column!(row, "detail"),
        reported_at: column!(row, "reported_at"),
    })
}

fn harvest_ticket_from_row(row: &SqliteRow) -> StoreResult<StoredHarvestTicket> {
    Ok(StoredHarvestTicket {
        ticket_hash: column!(row, "ticket_hash"),
        worker_id: column!(row, "worker_id"),
        source_code: column!(row, "source_code"),
        created_at: column!(row, "created_at"),
        expires_at: column!(row, "expires_at"),
        consumed_at: column!(row, "consumed_at"),
        created_by: column!(row, "created_by"),
    })
}

fn discovery_snapshot_from_row(row: &SqliteRow) -> StoreResult<StoredDiscoverySnapshotSetting> {
    // `enabled` 显式按 `i64` 读再判零：不依赖驱动对 bool ⇄ INTEGER 的隐式映射
    // （与 `get_agent_uplink` 同一口径）。
    let enabled: i64 = column!(row, "enabled");
    let interval_seconds: i64 = column!(row, "interval_seconds");
    Ok(StoredDiscoverySnapshotSetting {
        scope: column!(row, "scope"),
        agent_id: column!(row, "agent_id"),
        enabled: enabled != 0,
        interval_seconds: interval_seconds.max(0) as u64,
        source: column!(row, "source"),
        updated_by: column!(row, "updated_by"),
        updated_at: column!(row, "updated_at"),
    })
}

fn agent_install_package_from_row(row: &SqliteRow) -> StoreResult<StoredAgentInstallPackage> {
    Ok(StoredAgentInstallPackage {
        package_id: column!(row, "package_id"),
        source: column!(row, "source"),
        package_sha256: column!(row, "package_sha256"),
        version: column!(row, "version"),
        arch: column!(row, "arch"),
        cached_path: column!(row, "cached_path"),
        compat_manifest: column_opt!(row, "compat_manifest"),
        created_by: column!(row, "created_by"),
        created_at: column!(row, "created_at"),
    })
}

fn baseline_package_from_row(row: &SqliteRow) -> StoreResult<StoredBaselinePackage> {
    Ok(StoredBaselinePackage {
        package_id: column!(row, "package_id"),
        source: column!(row, "source"),
        package_sha256: column!(row, "package_sha256"),
        package_version: column!(row, "package_version"),
        manifest_json: column!(row, "manifest_json"),
        signed_by: column!(row, "signed_by"),
        cached_path: column!(row, "cached_path"),
        created_by: column!(row, "created_by"),
        created_at: column!(row, "created_at"),
    })
}

fn baseline_trust_anchor_from_row(row: &SqliteRow) -> StoreResult<StoredBaselineTrustAnchor> {
    Ok(StoredBaselineTrustAnchor {
        public_key: column!(row, "public_key"),
        fingerprint: column!(row, "fingerprint"),
        source: column!(row, "source"),
        source_ref: column!(row, "source_ref"),
        added_by: column!(row, "added_by"),
        added_at: column!(row, "added_at"),
    })
}

fn baseline_status_from_row(row: &SqliteRow) -> StoreResult<StoredBaselineStatus> {
    Ok(StoredBaselineStatus {
        agent_id: column!(row, "agent_id"),
        baseline_id: column!(row, "baseline_id"),
        version: column!(row, "version"),
        state: column!(row, "state"),
        reason: column_opt!(row, "reason"),
        steps_json: column!(row, "steps_json"),
        observed_json: column!(row, "observed_json"),
        tool_version: column_opt!(row, "tool_version"),
        applied_at: column_opt!(row, "applied_at"),
        observed_at: column_opt!(row, "observed_at"),
        backup_ref: column_opt!(row, "backup_ref"),
        updated_at: column!(row, "updated_at"),
    })
}

fn baseline_event_from_row(row: &SqliteRow) -> StoreResult<StoredBaselineEvent> {
    Ok(StoredBaselineEvent {
        id: column!(row, "id"),
        agent_id: column!(row, "agent_id"),
        baseline_id: column!(row, "baseline_id"),
        version: column!(row, "version"),
        state: column!(row, "state"),
        reason: column_opt!(row, "reason"),
        steps_json: column!(row, "steps_json"),
        observed_json: column!(row, "observed_json"),
        observed_at: column_opt!(row, "observed_at"),
        received_at: column!(row, "received_at"),
    })
}

fn knowledge_package_from_row(row: &SqliteRow) -> StoreResult<StoredKnowledgePackage> {
    Ok(StoredKnowledgePackage {
        package_id: column!(row, "package_id"),
        source: column!(row, "source"),
        package_sha256: column!(row, "package_sha256"),
        version: column!(row, "version"),
        catalog_version: column!(row, "catalog_version"),
        template_version: column!(row, "template_version"),
        policy_version: column!(row, "policy_version"),
        purpose_version: column!(row, "purpose_version"),
        parser_abi: column!(row, "parser_abi"),
        signed_by: column!(row, "signed_by"),
        cached_path: column!(row, "cached_path"),
        created_by: column!(row, "created_by"),
        created_at: column!(row, "created_at"),
    })
}

async fn insert_token(tx: &mut SqliteConnection, token: &StoredEnrollmentToken) -> StoreResult<()> {
    sqlx::query(
        "INSERT OR REPLACE INTO enrollment_tokens (token_id, token_hash, tenant_id, \
         environment_id, issued_by, allowed_node_selector, max_uses, used_count, status, \
         issued_at, expires_at, reserved_at, revoked_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )
    .bind(&token.token_id)
    .bind(&token.token_hash)
    .bind(&token.tenant_id)
    .bind(&token.environment_id)
    .bind(&token.issued_by)
    .bind(&token.allowed_node_selector)
    .bind(token.max_uses as i64)
    .bind(token.used_count as i64)
    .bind(token.status.as_str())
    .bind(&token.issued_at)
    .bind(&token.expires_at)
    .bind(&token.reserved_at)
    .bind(&token.revoked_at)
    .execute(&mut *tx)
    .await
    .map_err(|err| sql_error(err, "insert enrollment token"))?;
    Ok(())
}

async fn fetch_token(
    tx: &mut SqliteConnection,
    token_hash: &str,
) -> StoreResult<Option<StoredEnrollmentToken>> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {TOKEN_COLUMNS} FROM enrollment_tokens WHERE token_hash = ?1"
    )))
    .bind(token_hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| sql_error(err, "select enrollment token"))?;
    row.as_ref().map(token_from_row).transpose()
}

async fn persist_token_state(
    tx: &mut SqliteConnection,
    token: &StoredEnrollmentToken,
) -> StoreResult<()> {
    sqlx::query(
        "UPDATE enrollment_tokens SET status = ?1, used_count = ?2, reserved_at = ?3, \
         revoked_at = ?4 WHERE token_hash = ?5",
    )
    .bind(token.status.as_str())
    .bind(token.used_count as i64)
    .bind(&token.reserved_at)
    .bind(&token.revoked_at)
    .bind(&token.token_hash)
    .execute(&mut *tx)
    .await
    .map_err(|err| sql_error(err, "update enrollment token"))?;
    Ok(())
}

async fn agent_exists_tx(tx: &mut SqliteConnection, agent_id: &str) -> StoreResult<bool> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM agents WHERE agent_id = ?1")
        .bind(agent_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "select agent"))?;
    Ok(found.is_some())
}

/// 吊销同租户/环境下**仍可用**的批量码（事务内用；替换与独立作废共用）。
///
/// 只认 `batch-` 前缀：一次性安装码（`install-`）不受影响；`expired` / `used` / 已 `revoked`
/// 的行不动（它们已经不可用，保留原状态作为审计事实）。
/// `Reserved` 是批量码的在途预留（正常不会出现，但既然还“占着名额”就一并切断）。
async fn revoke_active_batch_tokens(
    tx: &mut SqliteConnection,
    tenant_id: &str,
    environment_id: &str,
    now: &str,
) -> StoreResult<u64> {
    let result = sqlx::query(
        "UPDATE enrollment_tokens SET status = 'revoked', revoked_at = ?1, reserved_at = NULL \
         WHERE token_id LIKE 'batch-%' AND tenant_id = ?2 AND environment_id = ?3 \
         AND status IN ('active', 'reserved')",
    )
    .bind(now)
    .bind(tenant_id)
    .bind(environment_id)
    .execute(&mut *tx)
    .await
    .map_err(|err| sql_error(err, "revoke active batch tokens"))?;
    Ok(result.rows_affected())
}

#[async_trait]
impl Store for SqliteStore {
    fn runtime_plane(&self) -> Option<Arc<crate::infra::runtime_plane::RuntimePlane>> {
        Some(Arc::clone(&self.runtime))
    }

    async fn insert_enrollment_token(&self, token: &StoredEnrollmentToken) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin insert token"))?;
        insert_token(&mut tx, token).await?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit insert token"))?;
        Ok(())
    }

    async fn validate_bootstrap_token(
        &self,
        check: &BootstrapTokenCheck<'_>,
    ) -> StoreResult<Result<(), EnrollmentTokenRejection>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin validate bootstrap token"))?;
        let now = Utc::now();
        let Some(mut token) = fetch_token(&mut tx, check.token_hash).await? else {
            return Ok(Err(EnrollmentTokenRejection::Unknown));
        };

        // 与既有实现一致：租户与环境任一不匹配都返回同一句文案。
        if token.tenant_id != check.tenant_id || token.environment_id != check.environment_id {
            return Ok(Err(EnrollmentTokenRejection::EnvironmentMismatch));
        }
        if token.token_hash != check.token_hash {
            return Ok(Err(EnrollmentTokenRejection::HashMismatch));
        }

        let Some(expires_at) = parse_rfc3339(&token.expires_at) else {
            return Ok(Err(EnrollmentTokenRejection::InvalidExpiration));
        };

        // 关键：过期标记/预留回收即使随后返回错误也要落库（安装路径依赖该语义）。
        if now >= expires_at {
            token.status = StoredEnrollmentTokenStatus::Expired;
            persist_token_state(&mut tx, &token).await?;
            tx.commit()
                .await
                .map_err(|err| sql_error(err, "commit validate bootstrap token"))?;
            return Ok(Err(EnrollmentTokenRejection::Expired));
        }

        let recovered = recover_stale_reservation(&mut token, now, check.reservation_ttl_seconds);

        let rejection = if token.status != StoredEnrollmentTokenStatus::Active {
            Some(EnrollmentTokenRejection::NotActive)
        } else if token.used_count >= token.max_uses {
            Some(EnrollmentTokenRejection::Exhausted)
        } else {
            None
        };

        if recovered {
            persist_token_state(&mut tx, &token).await?;
            tx.commit()
                .await
                .map_err(|err| sql_error(err, "commit validate bootstrap token"))?;
        }
        Ok(match rejection {
            Some(rejection) => Err(rejection),
            None => Ok(()),
        })
    }

    async fn reserve_enrollment_token(
        &self,
        request: &ReserveEnrollmentToken<'_>,
    ) -> StoreResult<Result<(), ReservationRejection>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin reserve token"))?;
        let now = Utc::now();
        let Some(mut token) = fetch_token(&mut tx, request.token_hash).await? else {
            return Ok(Err(ReservationRejection::InvalidToken));
        };
        if token.tenant_id != request.tenant_id || token.environment_id != request.environment_id {
            return Ok(Err(ReservationRejection::InvalidToken));
        }
        // 预留回收与后续失败同事务：拒绝时不落库（与既有 update_result 回滚语义一致）。
        recover_stale_reservation(&mut token, now, request.reservation_ttl_seconds);
        if token.status != StoredEnrollmentTokenStatus::Active
            || token.used_count >= token.max_uses
            || token.token_hash != request.token_hash
        {
            return Ok(Err(ReservationRejection::InvalidToken));
        }
        let Some(expires_at) = parse_rfc3339(&token.expires_at) else {
            return Ok(Err(ReservationRejection::InvalidToken));
        };
        if now >= expires_at {
            return Ok(Err(ReservationRejection::InvalidToken));
        }
        if agent_exists_tx(&mut tx, request.agent_id).await? {
            return Ok(Err(ReservationRejection::DuplicateAgent));
        }

        token.used_count = token.used_count.saturating_add(1);
        token.reserved_at = Some(now.to_rfc3339());
        // 一次性 token 整张独占（Reserved）；多用途 token（批量安装码）保持 Active，
        // 否则同一窗口内其它机器来取配置/取包时会看到「token 已被占用」而直接失败。
        if token.max_uses == 1 {
            token.status = StoredEnrollmentTokenStatus::Reserved;
        }
        persist_token_state(&mut tx, &token).await?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit reserve token"))?;
        Ok(Ok(()))
    }

    async fn commit_reserved_registration(
        &self,
        request: &CommitRegistration<'_>,
    ) -> StoreResult<Result<(), CommitRejection>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin commit registration"))?;
        let Some(mut token) = fetch_token(&mut tx, request.token_hash).await? else {
            return Ok(Err(CommitRejection::InvalidToken));
        };
        // 一次性 token 预留在 `Reserved`；多用途 token 预留期间仍是 `Active`，靠 used_count 认账。
        let reservation_live = token.status == StoredEnrollmentTokenStatus::Reserved
            || (token.status == StoredEnrollmentTokenStatus::Active
                && token.max_uses > 1
                && token.used_count > 0);
        if !reservation_live || token.token_hash != request.token_hash {
            return Ok(Err(CommitRejection::InvalidToken));
        }
        if agent_exists_tx(&mut tx, request.agent_id).await? {
            return Ok(Err(CommitRejection::DuplicateAgent));
        }

        // ① token 收尾
        //
        // 多用途 token **不落 `Used`**：容量一律由 `used_count`/`max_uses` 判定，而同一窗口里
        // 可能还有别的机器在途 —— 先到的那一笔 commit 若把整张标成 `Used`，
        // 后到的那笔（它确实预留过）会在下面的 `reservation_live` 检查里被误拒。
        token.status = if token.max_uses == 1 && token.used_count >= token.max_uses {
            StoredEnrollmentTokenStatus::Used
        } else {
            StoredEnrollmentTokenStatus::Active
        };
        token.reserved_at = None;
        persist_token_state(&mut tx, &token).await?;

        // ② Agent 身份
        sqlx::query(
            "INSERT INTO agents (agent_id, tenant_id, environment_id, node_id, hostname, \
             machine_id, status, current_instance_id, current_credential_id, registered_at, \
             updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8, ?9, ?10)",
        )
        .bind(request.agent_id)
        .bind(request.tenant_id)
        .bind(request.environment_id)
        .bind(request.node_id)
        .bind(request.hostname)
        .bind(request.machine_id)
        .bind(request.instance_id)
        .bind(request.credential_id)
        .bind(request.registered_at)
        .bind(request.now)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "insert agent"))?;

        // ③ Agent 实例（历史起点）
        if !request.instance_id.is_empty() {
            sqlx::query(
                "INSERT INTO agent_instances (instance_id, agent_id, boot_id, version, \
                 started_at, last_seen_at, memory_bytes, cpu_percent, admin_latency_ms, \
                 work_state_changes) VALUES (?1, ?2, ?3, ?4, ?5, ?5, NULL, NULL, NULL, NULL)",
            )
            .bind(request.instance_id)
            .bind(request.agent_id)
            .bind(request.boot_id)
            .bind(request.version)
            .bind(request.now)
            .execute(&mut *tx)
            .await
            .map_err(|err| sql_error(err, "insert agent instance"))?;
        }

        // ④ 凭据（auth_scheme = certificate；token_hash 列存的是证书指纹）
        sqlx::query(
            "INSERT INTO agent_credentials (credential_id, agent_id, instance_id, auth_scheme, \
             token_hash, status, issued_at, expires_at, revoked_at) \
             VALUES (?1, ?2, ?3, 'certificate', ?4, 'active', ?5, ?6, NULL)",
        )
        .bind(request.credential_id)
        .bind(request.agent_id)
        .bind(request.instance_id)
        .bind(request.credential_token_hash)
        .bind(request.credential_issued_at)
        .bind(request.credential_expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "insert agent credential"))?;

        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit registration"))?;
        Ok(Ok(()))
    }

    async fn register_agent_from_certificate(
        &self,
        registration: &CertificateRegistration<'_>,
    ) -> StoreResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin register agent from certificate"))?;
        // 幂等：已存在就一个字段都不碰（不刷新凭据/时间戳）。库丢/换网关后，多台 agent
        // 会并发首触，谁先到谁建，后到的重入必须是无操作而不是覆盖。
        if agent_exists_tx(&mut tx, registration.agent_id).await? {
            return Ok(false);
        }

        // 只写已知的稳定身份；机器画像（node_id/hostname/machine_id）留给后续状态上报，
        // 故置 ''。
        //
        // `current_instance_id` 故意留 NULL（而不是像注册路径那样填一个 instance_id）：
        // 首触时实例本来就未知，且 `get_agent` 的投影对 `agent_instances` 用的是
        // `LEFT JOIN`（见 AGENT_PROJECTION），NULL 不会把整行滤掉 —— 记录仍能读到，
        // 投影里 `instance_id` 经 COALESCE 退化为 ''。再造一条 boot_id/version 都空的
        // 「幽灵实例」反而会污染 `agent_instances`（那张表的语义是「每次真实 Agentd
        // 启动一条」），等 agent 首次上包由 `record_agent_status` 正常写入当前实例。
        sqlx::query(
            "INSERT INTO agents (agent_id, tenant_id, environment_id, node_id, hostname, \
             machine_id, status, current_instance_id, current_credential_id, registered_at, \
             updated_at) VALUES (?1, ?2, ?3, '', '', '', 'active', NULL, ?4, ?5, ?6)",
        )
        .bind(registration.agent_id)
        .bind(registration.tenant_id)
        .bind(registration.environment_id)
        .bind(registration.credential_id)
        .bind(registration.registered_at)
        .bind(registration.now)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "insert agent from certificate"))?;

        // 凭据：证书路径与注册路径的区别只在 `auth_scheme = 'certificate'`，指纹仍占
        // `token_hash` 那列（该列有唯一索引，天然防止同一张证书重复落库）。instance_id
        // 与 agents.current_instance_id 口径一致，留空。
        sqlx::query(
            "INSERT INTO agent_credentials (credential_id, agent_id, instance_id, auth_scheme, \
             token_hash, status, issued_at, expires_at, revoked_at) \
             VALUES (?1, ?2, '', 'certificate', ?3, 'active', ?4, ?5, NULL)",
        )
        .bind(registration.credential_id)
        .bind(registration.agent_id)
        .bind(registration.credential_fingerprint)
        .bind(registration.credential_issued_at)
        .bind(registration.credential_expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "insert certificate credential"))?;

        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit register agent from certificate"))?;
        Ok(true)
    }

    async fn rollback_enrollment_token_reservation(&self, token_hash: &str) -> StoreResult<()> {
        // 一次性 token：只归还处于 reserved 的预留；多用途 token：只要还有用量就归还一笔
        // （它预留期间保持 active，见 Store::reserve_enrollment_token）。
        //
        // 只认「还在途」的状态：`expired` / `revoked` 不能被一次迟到的回滚改回 `active`
        // （回滚来自一次失败的注册，可能发生在窗口到期/管理员吊销之后）。
        sqlx::query(
            "UPDATE enrollment_tokens SET used_count = CASE WHEN used_count > 0 THEN used_count - 1 \
             ELSE 0 END, reserved_at = NULL, status = 'active' \
             WHERE token_hash = ?1 AND used_count > 0 \
             AND (status = 'reserved' OR (max_uses > 1 AND status IN ('active', 'used')))",
        )
        .bind(token_hash)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "rollback token reservation"))?;
        Ok(())
    }

    async fn get_enrollment_token(
        &self,
        token_hash: &str,
    ) -> StoreResult<Option<StoredEnrollmentToken>> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|err| sql_error(err, "acquire connection"))?;
        fetch_token(&mut conn, token_hash).await
    }

    async fn revoke_enrollment_token(&self, token_id: &str) -> StoreResult<bool> {
        let result = sqlx::query(
            "UPDATE enrollment_tokens SET status = 'revoked', revoked_at = ?1, reserved_at = NULL \
             WHERE token_id = ?2 AND status != 'revoked'",
        )
        .bind(now_rfc3339())
        .bind(token_id)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "revoke enrollment token"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn revoke_active_batch_enrollment_tokens(
        &self,
        tenant_id: &str,
        environment_id: &str,
        now: &str,
    ) -> StoreResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin revoke batch tokens"))?;
        let revoked = revoke_active_batch_tokens(&mut tx, tenant_id, environment_id, now).await?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit revoke batch tokens"))?;
        Ok(revoked)
    }

    async fn insert_batch_enrollment_token_replacing_active(
        &self,
        token: &StoredEnrollmentToken,
        tenant_id: &str,
        environment_id: &str,
        now: &str,
    ) -> StoreResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin replace batch token"))?;
        let revoked = revoke_active_batch_tokens(&mut tx, tenant_id, environment_id, now).await?;
        insert_token(&mut tx, token).await?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit replace batch token"))?;
        Ok(revoked)
    }

    async fn get_agent(&self, agent_id: &str) -> StoreResult<Option<StoredAgentRegistration>> {
        let mut builder = QueryBuilder::<Sqlite>::new(AGENT_PROJECTION);
        builder.push(" WHERE a.agent_id = ").push_bind(agent_id);
        let row = builder
            .build()
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| sql_error(err, "select agent"))?;
        let mut agent = row.as_ref().map(agent_from_row).transpose()?;
        // 运行态只存在内存里（见 `runtime_plane`）：读投影必须在**这一层**叠加上去，
        // 否则每个调用点都会读到上一次落库的旧值。
        if let Some(agent) = agent.as_mut() {
            self.runtime.overlay(agent);
        }
        Ok(agent)
    }

    async fn agent_exists(&self, agent_id: &str) -> StoreResult<bool> {
        let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM agents WHERE agent_id = ?1")
            .bind(agent_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| sql_error(err, "select agent"))?;
        Ok(found.is_some())
    }

    async fn list_agents(&self, query: &AgentQuery) -> StoreResult<Vec<StoredAgentRegistration>> {
        let mut builder = QueryBuilder::<Sqlite>::new(AGENT_PROJECTION);
        push_agent_filters(&mut builder, query);
        builder.push(" ORDER BY a.agent_id");
        if let Some(limit) = query.limit {
            builder.push(" LIMIT ").push_bind(limit as i64);
        } else {
            builder.push(" LIMIT -1");
        }
        builder.push(" OFFSET ").push_bind(query.offset as i64);

        let rows = builder
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|err| sql_error(err, "list agents"))?;
        let mut agents: Vec<StoredAgentRegistration> = rows
            .iter()
            .map(agent_from_row)
            .collect::<StoreResult<_>>()?;
        for agent in &mut agents {
            self.runtime.overlay(agent);
        }
        Ok(agents)
    }

    async fn get_agent_install_package(
        &self,
        platform: &str,
    ) -> StoreResult<Option<StoredAgentInstallPackageAddress>> {
        let row = sqlx::query(
            "SELECT address_id, package_url, package_sha256, updated_by, updated_at \
             FROM agent_install_package WHERE address_id = ?1",
        )
        .bind(platform)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent install package"))?;
        match row {
            Some(row) => Ok(Some(agent_install_package_address_from_row(&row)?)),
            None => Ok(None),
        }
    }

    async fn list_agent_install_package_addresses(
        &self,
    ) -> StoreResult<Vec<StoredAgentInstallPackageAddress>> {
        let rows = sqlx::query(
            "SELECT address_id, package_url, package_sha256, updated_by, updated_at \
             FROM agent_install_package ORDER BY address_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list agent install package addresses"))?;
        rows.iter()
            .map(agent_install_package_address_from_row)
            .collect()
    }

    async fn list_agent_install_packages(&self) -> StoreResult<Vec<StoredAgentInstallPackage>> {
        // 按录入时间倒序：最近录入的排前面（管理面列表与「刚录的那个」对齐）。
        let rows = sqlx::query(
            "SELECT package_id, source, package_sha256, version, arch, cached_path, \
             compat_manifest, created_by, created_at FROM agent_install_package_history \
             ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list agent install packages"))?;
        rows.iter().map(agent_install_package_from_row).collect()
    }

    async fn get_agent_install_package_by_id(
        &self,
        package_id: &str,
    ) -> StoreResult<Option<StoredAgentInstallPackage>> {
        let row = sqlx::query(
            "SELECT package_id, source, package_sha256, version, arch, cached_path, \
             compat_manifest, created_by, created_at FROM agent_install_package_history \
             WHERE package_id = ?1",
        )
        .bind(package_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent install package by id"))?;
        row.as_ref().map(agent_install_package_from_row).transpose()
    }

    async fn upsert_agent_install_package_by_id(
        &self,
        package: &StoredAgentInstallPackage,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_install_package_history (package_id, source, package_sha256, \
             version, arch, cached_path, compat_manifest, created_by, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (package_id) DO UPDATE SET source = excluded.source, \
             package_sha256 = excluded.package_sha256, version = excluded.version, \
             arch = excluded.arch, cached_path = excluded.cached_path, \
             compat_manifest = excluded.compat_manifest, \
             created_by = excluded.created_by, created_at = excluded.created_at",
        )
        .bind(&package.package_id)
        .bind(&package.source)
        .bind(&package.package_sha256)
        .bind(&package.version)
        .bind(&package.arch)
        .bind(&package.cached_path)
        .bind(&package.compat_manifest)
        .bind(&package.created_by)
        .bind(&package.created_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent install package by id"))?;
        Ok(())
    }

    async fn set_agent_install_package_compat_manifest(
        &self,
        package_id: &str,
        compat_manifest: &str,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE agent_install_package_history SET compat_manifest = ?1 \
             WHERE package_id = ?2",
        )
        .bind(compat_manifest)
        .bind(package_id)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "backfill agent install package compat manifest"))?;
        Ok(())
    }

    async fn upsert_agent_install_package(
        &self,
        setting: &StoredAgentInstallPackageAddress,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_install_package (address_id, package_url, package_sha256, \
             updated_by, updated_at) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (address_id) DO UPDATE SET package_url = excluded.package_url, \
             package_sha256 = excluded.package_sha256, updated_by = excluded.updated_by, \
             updated_at = excluded.updated_at",
        )
        .bind(&setting.address_id)
        .bind(&setting.package_url)
        .bind(&setting.package_sha256)
        .bind(&setting.updated_by)
        .bind(&setting.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent install package"))?;
        Ok(())
    }

    async fn get_approver_install_package(
        &self,
        platform: &str,
    ) -> StoreResult<Option<StoredApproverInstallPackage>> {
        let row = sqlx::query(
            "SELECT platform, source, package_sha256, cached_path, version, updated_by, updated_at \
             FROM approver_install_package WHERE platform = ?1",
        )
        .bind(platform)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select approver install package"))?;
        row.as_ref()
            .map(approver_install_package_from_row)
            .transpose()
    }

    async fn list_approver_install_packages(
        &self,
    ) -> StoreResult<Vec<StoredApproverInstallPackage>> {
        let rows = sqlx::query(
            "SELECT platform, source, package_sha256, cached_path, version, updated_by, updated_at \
             FROM approver_install_package ORDER BY platform",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list approver install packages"))?;
        rows.iter().map(approver_install_package_from_row).collect()
    }

    async fn upsert_approver_install_package(
        &self,
        package: &StoredApproverInstallPackage,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO approver_install_package (platform, source, package_sha256, cached_path, \
             version, updated_by, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (platform) DO UPDATE SET source = excluded.source, \
             package_sha256 = excluded.package_sha256, cached_path = excluded.cached_path, \
             version = excluded.version, updated_by = excluded.updated_by, \
             updated_at = excluded.updated_at",
        )
        .bind(&package.platform)
        .bind(&package.source)
        .bind(&package.package_sha256)
        .bind(&package.cached_path)
        .bind(&package.version)
        .bind(&package.updated_by)
        .bind(&package.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert approver install package"))?;
        Ok(())
    }

    async fn delete_approver_install_package(&self, platform: &str) -> StoreResult<bool> {
        let result = sqlx::query("DELETE FROM approver_install_package WHERE platform = ?1")
            .bind(platform)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "delete approver install package"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_agent_uplink(&self) -> StoreResult<Option<StoredAgentUplinkAddress>> {
        let row = sqlx::query(
            "SELECT setting_id, host, port, enabled, updated_by, updated_at \
             FROM agent_uplink WHERE setting_id = ?1",
        )
        .bind(DEFAULT_AGENT_UPLINK_SETTING_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent uplink"))?;
        match row {
            Some(row) => Ok(Some(StoredAgentUplinkAddress {
                setting_id: column!(row, "setting_id"),
                host: column!(row, "host"),
                port: column!(row, "port"),
                // 显式按 `i64` 读再判零：不依赖驱动对 bool ⇄ INTEGER 的隐式映射。
                enabled: {
                    let enabled: i64 = column!(row, "enabled");
                    enabled != 0
                },
                updated_by: column!(row, "updated_by"),
                updated_at: column!(row, "updated_at"),
            })),
            None => Ok(None),
        }
    }

    async fn upsert_agent_uplink(&self, setting: &StoredAgentUplinkAddress) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_uplink (setting_id, host, port, enabled, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (setting_id) DO UPDATE SET host = excluded.host, \
             port = excluded.port, enabled = excluded.enabled, updated_by = excluded.updated_by, \
             updated_at = excluded.updated_at",
        )
        .bind(DEFAULT_AGENT_UPLINK_SETTING_ID)
        .bind(&setting.host)
        .bind(i64::from(setting.port))
        .bind(i64::from(setting.enabled))
        .bind(&setting.updated_by)
        .bind(&setting.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent uplink"))?;
        Ok(())
    }

    async fn get_harvest_worker(&self, worker_id: &str) -> StoreResult<Option<HarvestWorker>> {
        let row = sqlx::query(
            "SELECT worker_id, source_code, instance_id, status, enrolled_at, last_seen_at, \
             revoked_at, revoked_by, last_auto_run_started_at, last_auto_run_finished_at, \
             last_auto_run_status, last_auto_run_detail, next_auto_run_at, schedule_reported_at \
             FROM harvest_worker WHERE worker_id = ?1",
        )
        .bind(worker_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "read harvest worker"))?;
        row.as_ref().map(harvest_worker_from_row).transpose()
    }

    async fn list_harvest_workers(&self) -> StoreResult<Vec<HarvestWorker>> {
        let rows = sqlx::query(
            "SELECT worker_id, source_code, instance_id, status, enrolled_at, last_seen_at, \
             revoked_at, revoked_by, last_auto_run_started_at, last_auto_run_finished_at, \
             last_auto_run_status, last_auto_run_detail, next_auto_run_at, schedule_reported_at \
             FROM harvest_worker ORDER BY worker_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list harvest workers"))?;
        rows.iter().map(harvest_worker_from_row).collect()
    }

    async fn upsert_harvest_worker(&self, worker: &HarvestWorker) -> StoreResult<()> {
        // 重接入**不覆盖** `revoked_at` / `revoked_by`：它们是审计事实（谁在何时吊销的）。
        sqlx::query(
            "INSERT INTO harvest_worker (worker_id, source_code, instance_id, status, enrolled_at, \
             last_seen_at, revoked_at, revoked_by) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT (worker_id) DO UPDATE SET source_code = excluded.source_code, \
               instance_id = excluded.instance_id, status = excluded.status, \
               enrolled_at = excluded.enrolled_at, last_seen_at = excluded.last_seen_at",
        )
        .bind(&worker.worker_id)
        .bind(&worker.source_code)
        .bind(&worker.instance_id)
        .bind(&worker.status)
        .bind(&worker.enrolled_at)
        .bind(&worker.last_seen_at)
        .bind(&worker.revoked_at)
        .bind(&worker.revoked_by)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert harvest worker"))?;
        Ok(())
    }

    async fn insert_harvest_certificate(
        &self,
        record: &HarvestCertificateRecord,
    ) -> StoreResult<()> {
        // 不加 `ON CONFLICT DO NOTHING`：序列号已唯一，重复只能是真异常（而不是默默丢一条审计）。
        sqlx::query(
            "INSERT INTO harvest_credential (credential_id, worker_id, cert_serial, cert_sha256, \
             issued_at, not_after, revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&record.credential_id)
        .bind(&record.worker_id)
        .bind(&record.cert_serial)
        .bind(&record.cert_sha256)
        .bind(&record.issued_at)
        .bind(&record.not_after)
        .bind(&record.revoked_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "insert harvest certificate"))?;
        Ok(())
    }

    async fn revoke_harvest_worker(
        &self,
        worker_id: &str,
        revoked_by: &str,
        revoked_at: &str,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE harvest_worker SET status = 'revoked', revoked_at = ?2, revoked_by = ?3 \
             WHERE worker_id = ?1",
        )
        .bind(worker_id)
        .bind(revoked_at)
        .bind(revoked_by)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "revoke harvest worker"))?;
        sqlx::query(
            "UPDATE harvest_credential SET revoked_at = ?2 \
             WHERE worker_id = ?1 AND revoked_at IS NULL",
        )
        .bind(worker_id)
        .bind(revoked_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "revoke harvest certificates"))?;
        Ok(())
    }

    async fn touch_harvest_worker(&self, worker_id: &str, at: &str) -> StoreResult<()> {
        sqlx::query(
            "UPDATE harvest_worker SET last_seen_at = ?2 \
             WHERE worker_id = ?1 AND status <> 'revoked'",
        )
        .bind(worker_id)
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "touch harvest worker"))?;
        Ok(())
    }

    async fn promote_harvest_worker(&self, worker_id: &str, at: &str) -> StoreResult<()> {
        // 目标行更新而不是整行覆盖：否则会把并发写入的吊销擦掉（identity 完全靠这一列）。
        sqlx::query(
            "UPDATE harvest_worker SET status = 'active', last_seen_at = ?2 \
             WHERE worker_id = ?1 AND status = 'pending'",
        )
        .bind(worker_id)
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "promote harvest worker"))?;
        Ok(())
    }

    async fn record_harvest_schedule(
        &self,
        worker_id: &str,
        last_auto_run: Option<&wist_api::harvest_work::HarvestAutoRun>,
        next_run_at: Option<&str>,
        reported_at: &str,
    ) -> StoreResult<()> {
        if let Some(run) = last_auto_run {
            sqlx::query(
                "UPDATE harvest_worker SET last_auto_run_started_at = ?2, \
                 last_auto_run_finished_at = ?3, last_auto_run_status = ?4, \
                 last_auto_run_detail = ?5, next_auto_run_at = ?6, schedule_reported_at = ?7 \
                 WHERE worker_id = ?1 AND status <> 'revoked'",
            )
            .bind(worker_id)
            .bind(&run.started_at)
            .bind(&run.finished_at)
            .bind(&run.status)
            .bind(&run.detail)
            .bind(next_run_at)
            .bind(reported_at)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "record harvest schedule"))?;
        } else {
            sqlx::query(
                "UPDATE harvest_worker SET next_auto_run_at = ?2, schedule_reported_at = ?3 \
                 WHERE worker_id = ?1 AND status <> 'revoked'",
            )
            .bind(worker_id)
            .bind(next_run_at)
            .bind(reported_at)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "record harvest schedule"))?;
        }
        Ok(())
    }

    async fn harvest_standing(
        &self,
        worker_id: &str,
    ) -> StoreResult<Option<StoredHarvestStanding>> {
        let row = sqlx::query(
            "SELECT work_id, worker_id, family, spec, catalog_version, plan_version, \
             effective_from, status, updated_by, updated_at FROM harvest_standing_work \
             WHERE worker_id = ?1",
        )
        .bind(worker_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "read harvest standing"))?;
        row.as_ref().map(harvest_standing_from_row).transpose()
    }

    async fn harvest_standing_by_work_id(
        &self,
        work_id: &str,
    ) -> StoreResult<Option<StoredHarvestStanding>> {
        let row = sqlx::query(
            "SELECT work_id, worker_id, family, spec, catalog_version, plan_version, \
             effective_from, status, updated_by, updated_at FROM harvest_standing_work \
             WHERE work_id = ?1",
        )
        .bind(work_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "read harvest standing by work id"))?;
        row.as_ref().map(harvest_standing_from_row).transpose()
    }

    async fn harvest_grant(&self, worker_id: &str) -> StoreResult<HarvestGrantSnapshot> {
        // 一个读事务：standing 与 sequence 必须是**同一个快照**，否则客户端会按旧 seq 跳过新 spec。
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin harvest grant read"))?;
        let standing_row = sqlx::query(
            "SELECT work_id, worker_id, family, spec, catalog_version, plan_version, \
             effective_from, status, updated_by, updated_at FROM harvest_standing_work \
             WHERE worker_id = ?1",
        )
        .bind(worker_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "read harvest standing snapshot"))?;
        let sequence_row =
            sqlx::query("SELECT sequence FROM harvest_work_sequence WHERE worker_id = ?1")
                .bind(worker_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| sql_error(err, "read harvest sequence snapshot"))?;
        // 未了结的一次性工作也是快照的一部分：客户端一次 poll 拿到全部待办。
        let one_shot_rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {HARVEST_ONE_SHOT_COLUMNS} FROM harvest_one_shot_work \
             WHERE worker_id = ?1 AND status NOT IN ({}) ORDER BY issued_at",
            harvest_one_shot_terminal_status_sql()
        )))
        .bind(worker_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "read harvest one-shot snapshot"))?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit harvest grant read"))?;
        Ok(HarvestGrantSnapshot {
            standing: standing_row
                .as_ref()
                .map(harvest_standing_from_row)
                .transpose()?,
            one_shot: one_shot_rows
                .iter()
                .map(harvest_one_shot_from_row)
                .collect::<StoreResult<Vec<_>>>()?,
            sequence: sequence_row
                .map(|row| row.get::<i64, _>("sequence"))
                .unwrap_or(0),
        })
    }

    async fn upsert_harvest_standing(&self, standing: &StoredHarvestStanding) -> StoreResult<()> {
        let spec = serde_json::to_string(&standing.spec)
            .map_err(|err| sql_error(err, "encode harvest standing spec"))?;
        sqlx::query(
            "INSERT INTO harvest_standing_work (work_id, worker_id, family, spec, catalog_version, \
             plan_version, effective_from, status, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
             ON CONFLICT (work_id) DO UPDATE SET family = excluded.family, \
               spec = excluded.spec, catalog_version = excluded.catalog_version, \
               plan_version = excluded.plan_version, \
               effective_from = excluded.effective_from, status = excluded.status, \
               updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        )
        .bind(&standing.work_id)
        .bind(&standing.worker_id)
        .bind(&standing.family)
        .bind(spec)
        .bind(standing.catalog_version)
        .bind(standing.plan_version)
        .bind(&standing.effective_from)
        .bind(&standing.status)
        .bind(&standing.updated_by)
        .bind(&standing.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert harvest standing"))?;
        Ok(())
    }

    async fn save_harvest_standing_bump(
        &self,
        standing: &StoredHarvestStanding,
    ) -> StoreResult<i64> {
        let spec = serde_json::to_string(&standing.spec)
            .map_err(|err| sql_error(err, "encode harvest standing spec"))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin harvest standing write"))?;
        // 版本在 SQL 里 +1：不能「读出来 +1 再写回」（两个管理员并发会丢掉一次改动）。
        let row = sqlx::query(
            "INSERT INTO harvest_standing_work (work_id, worker_id, family, spec, catalog_version, \
             plan_version, effective_from, status, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9) \
             ON CONFLICT (work_id) DO UPDATE SET family = excluded.family, \
               spec = excluded.spec, catalog_version = excluded.catalog_version, \
               plan_version = harvest_standing_work.plan_version + 1, \
               effective_from = excluded.effective_from, status = excluded.status, \
               updated_by = excluded.updated_by, updated_at = excluded.updated_at \
             RETURNING plan_version",
        )
        .bind(&standing.work_id)
        .bind(&standing.worker_id)
        .bind(&standing.family)
        .bind(spec)
        .bind(standing.catalog_version)
        .bind(&standing.effective_from)
        .bind(&standing.status)
        .bind(&standing.updated_by)
        .bind(&standing.updated_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "bump harvest standing"))?;
        let plan_version: i64 = row.get("plan_version");
        sqlx::query(
            "INSERT INTO harvest_work_sequence (worker_id, sequence, updated_at) \
             VALUES (?1, 1, ?2) ON CONFLICT (worker_id) DO UPDATE SET \
               sequence = sequence + 1, updated_at = excluded.updated_at",
        )
        .bind(&standing.worker_id)
        .bind(&standing.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "bump harvest sequence"))?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit harvest standing write"))?;
        Ok(plan_version)
    }

    async fn set_harvest_standing_status(
        &self,
        work_id: &str,
        status: &str,
        updated_by: &str,
        at: &str,
    ) -> StoreResult<Option<i64>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin harvest status write"))?;
        // `status <> 'revoked'`：撤销是终态，暂停/继续不能把它改回来。
        let row = sqlx::query(
            "UPDATE harvest_standing_work SET status = ?2, \
               plan_version = plan_version + 1, effective_from = ?3, \
               updated_by = ?4, updated_at = ?3 \
             WHERE work_id = ?1 AND status <> 'revoked' \
             RETURNING worker_id, plan_version",
        )
        .bind(work_id)
        .bind(status)
        .bind(at)
        .bind(updated_by)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "update harvest standing status"))?;
        let Some(row) = row else {
            tx.rollback()
                .await
                .map_err(|err| sql_error(err, "rollback harvest status write"))?;
            return Ok(None);
        };
        let worker_id: String = row.get("worker_id");
        let plan_version: i64 = row.get("plan_version");
        sqlx::query(
            "INSERT INTO harvest_work_sequence (worker_id, sequence, updated_at) \
             VALUES (?1, 1, ?2) ON CONFLICT (worker_id) DO UPDATE SET \
               sequence = sequence + 1, updated_at = excluded.updated_at",
        )
        .bind(&worker_id)
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "bump harvest sequence"))?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit harvest status write"))?;
        Ok(Some(plan_version))
    }

    async fn list_harvest_standings(&self) -> StoreResult<Vec<StoredHarvestStanding>> {
        let rows = sqlx::query(
            "SELECT work_id, worker_id, family, spec, catalog_version, plan_version, \
             effective_from, status, updated_by, updated_at FROM harvest_standing_work \
             ORDER BY worker_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list harvest standings"))?;
        rows.iter().map(harvest_standing_from_row).collect()
    }

    async fn harvest_sequence(&self, worker_id: &str) -> StoreResult<i64> {
        let row = sqlx::query("SELECT sequence FROM harvest_work_sequence WHERE worker_id = ?1")
            .bind(worker_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| sql_error(err, "read harvest sequence"))?;
        Ok(row.map(|row| row.get::<i64, _>("sequence")).unwrap_or(0))
    }

    async fn bump_harvest_sequence(&self, worker_id: &str, at: &str) -> StoreResult<i64> {
        let row = sqlx::query(
            "INSERT INTO harvest_work_sequence (worker_id, sequence, updated_at) \
             VALUES (?1, 1, ?2) ON CONFLICT (worker_id) DO UPDATE SET \
               sequence = sequence + 1, updated_at = excluded.updated_at \
             RETURNING sequence",
        )
        .bind(worker_id)
        .bind(at)
        .fetch_one(&self.pool)
        .await
        .map_err(|err| sql_error(err, "bump harvest sequence"))?;
        Ok(row.get::<i64, _>("sequence"))
    }

    async fn upsert_harvest_ack(&self, ack: &StoredHarvestAck) -> StoreResult<()> {
        // 迟到的 ack（版本更小）不能覆盖新的：否则页面会永久显示假漂移。
        sqlx::query(
            "INSERT INTO harvest_work_ack (work_id, worker_id, work_kind, plan_version, \
             acknowledged_at) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (work_id) DO UPDATE SET worker_id = excluded.worker_id, \
               work_kind = excluded.work_kind, plan_version = excluded.plan_version, \
               acknowledged_at = excluded.acknowledged_at \
             WHERE excluded.plan_version >= harvest_work_ack.plan_version",
        )
        .bind(&ack.work_id)
        .bind(&ack.worker_id)
        .bind(&ack.work_kind)
        .bind(ack.plan_version)
        .bind(&ack.acknowledged_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert harvest ack"))?;
        Ok(())
    }

    async fn get_harvest_ack(&self, work_id: &str) -> StoreResult<Option<StoredHarvestAck>> {
        let row = sqlx::query(
            "SELECT work_id, worker_id, work_kind, plan_version, acknowledged_at \
             FROM harvest_work_ack WHERE work_id = ?1",
        )
        .bind(work_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "read harvest ack"))?;
        row.as_ref().map(harvest_ack_from_row).transpose()
    }

    async fn list_harvest_acks(&self) -> StoreResult<Vec<StoredHarvestAck>> {
        let rows = sqlx::query(
            "SELECT work_id, worker_id, work_kind, plan_version, acknowledged_at \
             FROM harvest_work_ack ORDER BY worker_id, work_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list harvest acks"))?;
        rows.iter().map(harvest_ack_from_row).collect()
    }

    // ── 一次性工作（P2）──

    async fn save_harvest_one_shot(&self, work: &StoredHarvestOneShot) -> StoreResult<()> {
        let spec = serde_json::to_string(&work.work.spec)
            .map_err(|err| sql_error(err, "encode harvest one-shot spec"))?;
        let item = &work.work;
        sqlx::query(
            "INSERT INTO harvest_one_shot_work (work_id, worker_id, action, spec, scheduled_at, \
             deadline_at, timeout_seconds, interruptible, status, attempt, issued_by, issued_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT (work_id) DO NOTHING",
        )
        .bind(&item.work_id)
        .bind(&work.worker_id)
        .bind(&item.action)
        .bind(&spec)
        .bind(&item.scheduled_at)
        .bind(&item.deadline_at)
        .bind(item.timeout_seconds)
        .bind(item.interruptible)
        .bind(&item.status)
        .bind(item.attempt)
        .bind(&item.issued_by)
        .bind(&item.issued_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "insert harvest one-shot work"))?;
        Ok(())
    }

    async fn list_harvest_one_shot(
        &self,
        worker_id: &str,
    ) -> StoreResult<Vec<StoredHarvestOneShot>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {HARVEST_ONE_SHOT_COLUMNS} FROM harvest_one_shot_work \
             WHERE worker_id = ?1 ORDER BY issued_at"
        )))
        .bind(worker_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list harvest one-shot work"))?;
        rows.iter().map(harvest_one_shot_from_row).collect()
    }

    async fn list_harvest_one_shot_all(&self) -> StoreResult<Vec<StoredHarvestOneShot>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {HARVEST_ONE_SHOT_COLUMNS} FROM harvest_one_shot_work \
             ORDER BY worker_id, issued_at"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list harvest one-shot work (all)"))?;
        rows.iter().map(harvest_one_shot_from_row).collect()
    }

    async fn expire_harvest_one_shot(&self, now: &str) -> StoreResult<u64> {
        // 只回收**时间已经过去**且未到终态的行：`deadline_at` 是绝对截止，暂停也不顺延
        // （本期一次性工作不可暂停，这条等价于「到点没跑完就作废」）。
        //
        // 比时间用 `julianday()` 而不是字符串：`to_rfc3339()` 的小数位长度不固定，
        // 直接按字典序比在边界上会错（与接入券的过期判定同一口径）。
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE harvest_one_shot_work SET status = 'expired' \
             WHERE julianday(deadline_at) < julianday(?1) AND status NOT IN ({}) ",
            harvest_one_shot_terminal_status_sql()
        )))
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "expire harvest one-shot work"))?;
        Ok(result.rows_affected())
    }

    async fn finish_harvest_one_shot(&self, work_id: &str, status: &str) -> StoreResult<bool> {
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE harvest_one_shot_work SET status = ?2 \
             WHERE work_id = ?1 AND status NOT IN ({})",
            harvest_one_shot_terminal_status_sql()
        )))
        .bind(work_id)
        .bind(status)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "finish harvest one-shot work"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn record_harvest_result(
        &self,
        result: &StoredHarvestResult,
    ) -> StoreResult<HarvestResultOutcome> {
        // 一个事务：判终态 → 写结果 → 推进工作状态。分三次读写的空档里，
        // 迟到的终态会把已终结的结果盖掉。
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin harvest result write"))?;
        let row =
            sqlx::query("SELECT worker_id, status FROM harvest_one_shot_work WHERE work_id = ?1")
                .bind(&result.work_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| sql_error(err, "read harvest one-shot for result"))?;
        let Some(row) = row else {
            return Ok(HarvestResultOutcome::Unknown);
        };
        let worker_id: String = row.get("worker_id");
        let status: String = row.get("status");
        // 归错人 = 这件活不属于你：不泄漏它存不存在，统一 `unknown`。
        if worker_id != result.worker_id {
            return Ok(HarvestResultOutcome::Unknown);
        }
        if wist_api::harvest_work::ONE_SHOT_TERMINAL_STATUSES.contains(&status.as_str()) {
            return Ok(HarvestResultOutcome::Stale);
        }
        sqlx::query(
            "INSERT INTO harvest_work_result (work_id, worker_id, status, detail, reported_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (work_id) DO UPDATE SET worker_id = excluded.worker_id, \
               status = excluded.status, detail = excluded.detail, \
               reported_at = excluded.reported_at",
        )
        .bind(&result.work_id)
        .bind(&result.worker_id)
        .bind(&result.status)
        .bind(&result.detail)
        .bind(&result.reported_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "upsert harvest work result"))?;
        // 工作行跟着最新一次上报走（`dispatched → running → 终态`）：页面读一列就能显示
        // “到底在跑没有”，不用去拼结果表。终态守卫在这里同样生效。
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE harvest_one_shot_work SET status = ?2 \
             WHERE work_id = ?1 AND status NOT IN ({})",
            harvest_one_shot_terminal_status_sql()
        )))
        .bind(&result.work_id)
        .bind(&result.status)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "advance harvest one-shot from result"))?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit harvest result write"))?;
        Ok(HarvestResultOutcome::Recorded)
    }

    async fn list_harvest_results(&self) -> StoreResult<Vec<StoredHarvestResult>> {
        let rows = sqlx::query(
            "SELECT work_id, worker_id, status, detail, reported_at FROM harvest_work_result \
             ORDER BY work_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list harvest work results"))?;
        rows.iter().map(harvest_result_from_row).collect()
    }

    async fn create_harvest_ticket(&self, ticket: &StoredHarvestTicket) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO harvest_enrollment_ticket (ticket_hash, worker_id, source_code, \
             created_at, expires_at, consumed_at, created_by) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT (ticket_hash) DO NOTHING",
        )
        .bind(&ticket.ticket_hash)
        .bind(&ticket.worker_id)
        .bind(&ticket.source_code)
        .bind(&ticket.created_at)
        .bind(&ticket.expires_at)
        .bind(&ticket.consumed_at)
        .bind(&ticket.created_by)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "create harvest ticket"))?;
        Ok(())
    }

    async fn consume_harvest_ticket(
        &self,
        ticket_hash: &str,
        now: &str,
        worker_id: &str,
        source_code: &str,
    ) -> StoreResult<Option<StoredHarvestTicket>> {
        // 原子消费：并发两次接入时只有一次能改到 `consumed_at`。
        // 归属条件放进 WHERE：拿错 worker/source 的请求不把券烧掉。
        // 过期判断用 `julianday()`：RFC3339 字符串的字典序只在同一种格式下等价于时间序。
        let row = sqlx::query(
            "UPDATE harvest_enrollment_ticket SET consumed_at = ?2 \
             WHERE ticket_hash = ?1 AND consumed_at IS NULL \
               AND julianday(expires_at) > julianday(?2) \
               AND worker_id = ?3 AND source_code = ?4 \
             RETURNING ticket_hash, worker_id, source_code, created_at, expires_at, \
                       consumed_at, created_by",
        )
        .bind(ticket_hash)
        .bind(now)
        .bind(worker_id)
        .bind(source_code)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "consume harvest ticket"))?;
        row.as_ref().map(harvest_ticket_from_row).transpose()
    }

    async fn list_discovery_snapshot_settings(
        &self,
    ) -> StoreResult<Vec<StoredDiscoverySnapshotSetting>> {
        let rows = sqlx::query(
            "SELECT scope, agent_id, enabled, interval_seconds, source, updated_by, updated_at \
             FROM agent_discovery_snapshot ORDER BY scope, agent_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list discovery snapshot settings"))?;
        rows.iter().map(discovery_snapshot_from_row).collect()
    }

    async fn upsert_discovery_snapshot_setting(
        &self,
        setting: &StoredDiscoverySnapshotSetting,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_discovery_snapshot \
               (scope, agent_id, enabled, interval_seconds, source, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (scope, agent_id) DO UPDATE SET enabled = excluded.enabled, \
             interval_seconds = excluded.interval_seconds, source = excluded.source, \
             updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        )
        .bind(&setting.scope)
        .bind(&setting.agent_id)
        .bind(i64::from(setting.enabled))
        .bind(setting.interval_seconds as i64)
        .bind(&setting.source)
        .bind(&setting.updated_by)
        .bind(&setting.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert discovery snapshot setting"))?;
        Ok(())
    }

    async fn delete_discovery_snapshot_setting(
        &self,
        scope: &str,
        agent_id: &str,
    ) -> StoreResult<()> {
        sqlx::query("DELETE FROM agent_discovery_snapshot WHERE scope = ?1 AND agent_id = ?2")
            .bind(scope)
            .bind(agent_id)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "delete discovery snapshot setting"))?;
        Ok(())
    }

    async fn upsert_discovery_snapshot_applied(
        &self,
        setting: &StoredDiscoverySnapshotSetting,
    ) -> StoreResult<()> {
        // 值未变就不写：这条路径每轮 poll（≤30s）都会被调，无条件 upsert 会把
        // 「一台机器一次心跳」放大成持续的写事务。`updated_at` 因此表示
        // 「这个生效值自何时起就是它」——不是「最近一次上报时间」。
        sqlx::query(
            "INSERT INTO agent_discovery_snapshot \
               (scope, agent_id, enabled, interval_seconds, source, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (scope, agent_id) DO UPDATE SET enabled = excluded.enabled, \
             interval_seconds = excluded.interval_seconds, source = excluded.source, \
             updated_at = excluded.updated_at \
             WHERE agent_discovery_snapshot.enabled != excluded.enabled \
                OR agent_discovery_snapshot.interval_seconds != excluded.interval_seconds \
                OR agent_discovery_snapshot.source != excluded.source",
        )
        .bind(&setting.scope)
        .bind(&setting.agent_id)
        .bind(i64::from(setting.enabled))
        .bind(setting.interval_seconds as i64)
        .bind(&setting.source)
        .bind(&setting.updated_by)
        .bind(&setting.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert discovery snapshot applied"))?;
        Ok(())
    }

    async fn get_gateway_linkd_status(&self) -> StoreResult<Option<StoredGatewayLinkdStatus>> {
        // 运行态优先；重启后还没收到心跳时回落库里的“上次已知”。
        if let Some(status) = self.runtime.linkd_status() {
            return Ok(Some(status));
        }
        let row = sqlx::query(
            "SELECT setting_id, gateway_id, instance_id, version, gops_version, gx_version, \
             center_endpoint, state, \
             credential_expires_at, last_center_report_at, last_error, reported_at, received_at \
             FROM gateway_linkd_status WHERE setting_id = ?1",
        )
        .bind(DEFAULT_GATEWAY_LINKD_STATUS_SETTING_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "get gateway linkd status"))?;
        match row {
            Some(row) => Ok(Some(StoredGatewayLinkdStatus {
                setting_id: column!(row, "setting_id"),
                gateway_id: column!(row, "gateway_id"),
                instance_id: column!(row, "instance_id"),
                version: column!(row, "version"),
                gops_version: column!(row, "gops_version"),
                gx_version: column!(row, "gx_version"),
                center_endpoint: column!(row, "center_endpoint"),
                state: column!(row, "state"),
                credential_expires_at: column!(row, "credential_expires_at"),
                last_center_report_at: column!(row, "last_center_report_at"),
                last_error: column!(row, "last_error"),
                reported_at: column!(row, "reported_at"),
                received_at: column!(row, "received_at"),
            })),
            None => Ok(None),
        }
    }

    async fn upsert_gateway_linkd_status(
        &self,
        status: &StoredGatewayLinkdStatus,
    ) -> StoreResult<()> {
        // 只进内存（gwlinkd 每拍上报，落库是白写）。
        self.runtime.set_linkd_status(status);
        Ok(())
    }

    async fn append_gateway_linkd_heartbeat(
        &self,
        at_seconds: i64,
        state: &str,
        keep_after: i64,
    ) -> StoreResult<()> {
        // 只进内存环形（同上）。
        self.runtime
            .append_linkd_heartbeat(at_seconds, state, keep_after);
        Ok(())
    }

    async fn list_gateway_linkd_heartbeats(
        &self,
        since_seconds: i64,
    ) -> StoreResult<Vec<StoredGatewayLinkdHeartbeat>> {
        Ok(self.runtime.linkd_heartbeats_since(since_seconds))
    }

    async fn append_gateway_self_state_sample(
        &self,
        sample: &StoredGatewaySelfStateSample,
        keep_after: i64,
    ) -> StoreResult<()> {
        // 只进内存环形（30 秒一拍的观测值；重后曲线重新开始）。
        self.runtime.append_self_state(sample, keep_after);
        Ok(())
    }

    async fn list_gateway_self_state_samples(
        &self,
        since_seconds: i64,
    ) -> StoreResult<Vec<StoredGatewaySelfStateSample>> {
        Ok(self.runtime.self_state_since(since_seconds))
    }

    async fn upsert_agent_certificate_status(
        &self,
        status: &StoredAgentCertificateStatus,
    ) -> StoreResult<()> {
        // 只进内存（随心跳上报的观测量，丢了下一拍就回来）。
        // `last_renewal` 为 `None` 时**保留上一次**：旧 agentd / 本机台账一时读不到时，
        // 不该把已经看到的续签记录丢掉（与之前那段 `CASE WHEN excluded... IS NULL` 同义）。
        self.runtime.record_certificate(status);
        Ok(())
    }

    async fn get_agent_certificate_status(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentCertificateStatus>> {
        // 运行态优先；没有（重启后还没收到第一拍）就回落库里的“上次已知”。
        if let Some(status) = self.runtime.certificate(agent_id) {
            return Ok(Some(status));
        }
        let row = sqlx::query(
            "SELECT agent_id, not_after, remaining_seconds, state, last_renewal_json, reported_at \
             FROM agent_certificate_status WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "load agent certificate status"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let last_renewal_json: Option<String> = row
            .try_get("last_renewal_json")
            .map_err(|err| sql_error(err, "last_renewal_json"))?;
        Ok(Some(StoredAgentCertificateStatus {
            agent_id: row
                .try_get("agent_id")
                .map_err(|err| sql_error(err, "agent_id"))?,
            not_after: row
                .try_get("not_after")
                .map_err(|err| sql_error(err, "not_after"))?,
            remaining_seconds: row
                .try_get("remaining_seconds")
                .map_err(|err| sql_error(err, "remaining_seconds"))?,
            state: row
                .try_get("state")
                .map_err(|err| sql_error(err, "state"))?,
            last_renewal: deserialize_renewal_report(last_renewal_json),
            reported_at: row
                .try_get("reported_at")
                .map_err(|err| sql_error(err, "reported_at"))?,
        }))
    }

    async fn revoke_agent(&self, entry: &StoredAgentRevocation) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_certificate_denylist (entry_id, agent_id, reason_code, denied_by, \
             denied_at, retain_until) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (agent_id) DO UPDATE SET reason_code = excluded.reason_code, \
             denied_by = excluded.denied_by, denied_at = excluded.denied_at, \
             retain_until = excluded.retain_until",
        )
        .bind(&entry.entry_id)
        .bind(&entry.agent_id)
        .bind(&entry.reason_code)
        .bind(&entry.denied_by)
        .bind(&entry.denied_at)
        .bind(&entry.retain_until)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "revoke agent"))?;
        Ok(())
    }

    async fn lift_agent_revocation(&self, agent_id: &str) -> StoreResult<bool> {
        let result = sqlx::query("DELETE FROM agent_certificate_denylist WHERE agent_id = ?1")
            .bind(agent_id)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "lift agent revocation"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn is_agent_revoked(&self, agent_id: &str) -> StoreResult<bool> {
        let retain_until: Option<String> = sqlx::query_scalar(
            "SELECT retain_until FROM agent_certificate_denylist WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "check agent revocation"))?;
        let Some(retain_until) = retain_until else {
            return Ok(false);
        };
        Ok(revocation_is_live(&retain_until, Utc::now()))
    }

    async fn list_agent_revocations(&self) -> StoreResult<Vec<StoredAgentRevocation>> {
        let rows = sqlx::query(
            "SELECT entry_id, agent_id, reason_code, denied_by, denied_at, retain_until \
             FROM agent_certificate_denylist",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list agent revocations"))?;
        let now = Utc::now();
        let mut entries = Vec::with_capacity(rows.len());
        for row in &rows {
            let retain_until: String = column!(row, "retain_until");
            if !revocation_is_live(&retain_until, now) {
                continue;
            }
            entries.push(StoredAgentRevocation {
                entry_id: column!(row, "entry_id"),
                agent_id: column!(row, "agent_id"),
                reason_code: column!(row, "reason_code"),
                denied_by: column!(row, "denied_by"),
                denied_at: column!(row, "denied_at"),
                retain_until,
            });
        }
        // 新的在前：页面默认看到最近吊销的。
        entries.sort_by(|a, b| b.denied_at.cmp(&a.denied_at));
        Ok(entries)
    }

    async fn purge_expired_agent_revocations(&self) -> StoreResult<u64> {
        let rows = sqlx::query("SELECT agent_id, retain_until FROM agent_certificate_denylist")
            .fetch_all(&self.pool)
            .await
            .map_err(|err| sql_error(err, "scan agent revocations"))?;
        let now = Utc::now();
        let mut removed = 0u64;
        for row in &rows {
            let retain_until: String = column!(row, "retain_until");
            // 只清**可解析且已过水位**的；坏行留给人处理（见 `revocation_is_live`）。
            if let Some(until) = parse_rfc3339(&retain_until)
                && until <= now
            {
                let agent_id: String = column!(row, "agent_id");
                // 条件删除（CAS）：只删快照里那条水位已过的记录。若扫描与删除之间管理面把同一
                // agent 重新吊销（upsert 刷了新水位），这里的 `retain_until` 就对不上 → 不删，
                // 避免把一条**仍在生效**的吊销静默丢掉。
                let result = sqlx::query(
                    "DELETE FROM agent_certificate_denylist WHERE agent_id = ?1 AND retain_until = ?2",
                )
                .bind(&agent_id)
                .bind(&retain_until)
                .execute(&self.pool)
                .await
                .map_err(|err| sql_error(err, "purge agent revocation"))?;
                removed += result.rows_affected();
            }
        }
        Ok(removed)
    }

    async fn get_agent_advertise_url(&self) -> StoreResult<Option<StoredAgentAdvertiseUrl>> {
        let row = sqlx::query(
            "SELECT setting_id, url, updated_by, updated_at \
             FROM agent_advertise_url WHERE setting_id = ?1",
        )
        .bind(DEFAULT_AGENT_ADVERTISE_URL_SETTING_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent advertise url"))?;
        match row {
            Some(row) => Ok(Some(StoredAgentAdvertiseUrl {
                setting_id: column!(row, "setting_id"),
                url: column!(row, "url"),
                updated_by: column!(row, "updated_by"),
                updated_at: column!(row, "updated_at"),
            })),
            None => Ok(None),
        }
    }

    async fn upsert_agent_advertise_url(
        &self,
        setting: &StoredAgentAdvertiseUrl,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_advertise_url (setting_id, url, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (setting_id) DO UPDATE SET url = excluded.url, \
             updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        )
        .bind(DEFAULT_AGENT_ADVERTISE_URL_SETTING_ID)
        .bind(&setting.url)
        .bind(&setting.updated_by)
        .bind(&setting.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent advertise url"))?;
        Ok(())
    }

    async fn get_agent_install_policy(&self) -> StoreResult<Option<StoredAgentInstallPolicy>> {
        let row = sqlx::query(
            "SELECT setting_id, batch_ttl_seconds, batch_max_uses, updated_by, updated_at \
             FROM agent_install_policy WHERE setting_id = ?1",
        )
        .bind(DEFAULT_AGENT_INSTALL_POLICY_SETTING_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent install policy"))?;
        match row {
            Some(row) => Ok(Some(StoredAgentInstallPolicy {
                setting_id: column!(row, "setting_id"),
                batch_ttl_seconds: column!(row, "batch_ttl_seconds"),
                batch_max_uses: column!(row, "batch_max_uses"),
                updated_by: column!(row, "updated_by"),
                updated_at: column!(row, "updated_at"),
            })),
            None => Ok(None),
        }
    }

    async fn upsert_agent_install_policy(
        &self,
        policy: &StoredAgentInstallPolicy,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_install_policy (setting_id, batch_ttl_seconds, batch_max_uses, \
             updated_by, updated_at) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (setting_id) DO UPDATE SET \
             batch_ttl_seconds = excluded.batch_ttl_seconds, \
             batch_max_uses = excluded.batch_max_uses, \
             updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        )
        .bind(DEFAULT_AGENT_INSTALL_POLICY_SETTING_ID)
        .bind(policy.batch_ttl_seconds)
        .bind(policy.batch_max_uses as i64)
        .bind(&policy.updated_by)
        .bind(&policy.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent install policy"))?;
        Ok(())
    }

    async fn count_agents(&self, query: &AgentQuery) -> StoreResult<u64> {
        let mut builder = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM agents a");
        push_agent_filters(&mut builder, query);
        let total: i64 = builder
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await
            .map_err(|err| sql_error(err, "count agents"))?;
        Ok(u64::try_from(total).unwrap_or(0))
    }

    async fn list_agent_ids(&self) -> StoreResult<Vec<String>> {
        let rows = sqlx::query("SELECT agent_id FROM agents ORDER BY agent_id")
            .fetch_all(&self.pool)
            .await
            .map_err(|err| sql_error(err, "list agent ids"))?;
        let mut ids = Vec::with_capacity(rows.len());
        for row in &rows {
            ids.push(column!(row, "agent_id"));
        }
        Ok(ids)
    }

    async fn list_agent_identities(&self) -> StoreResult<Vec<StoredAgentIdentity>> {
        // 只取身份四列（不 join 实例/凭据、不读重字段）—— 这正是它相比 `list_agents` 的省处。
        let rows = sqlx::query(
            "SELECT agent_id, node_id, hostname, ip_addresses FROM agents ORDER BY agent_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list agent identities"))?;
        let mut identities = Vec::with_capacity(rows.len());
        for row in &rows {
            let ip_addresses: Option<String> = column!(row, "ip_addresses");
            let mut identity = StoredAgentIdentity {
                agent_id: column!(row, "agent_id"),
                node_id: column!(row, "node_id"),
                hostname: column!(row, "hostname"),
                ip_addresses: deserialize_ip_addresses(ip_addresses),
            };
            // 机器画像（主机名 / node_id / 网卡地址）随心跳只进内存，这里必须补上，
            // 否则指标端点会拿上一次落库的旧主机名去 join（甚至 join 不到）。
            self.runtime.overlay_identity(&mut identity);
            identities.push(identity);
        }
        Ok(identities)
    }

    async fn list_agent_instances(&self, agent_id: &str) -> StoreResult<Vec<StoredAgentInstance>> {
        let rows = sqlx::query(
            "SELECT instance_id, agent_id, boot_id, version, started_at, last_seen_at, \
             memory_bytes, cpu_percent, admin_latency_ms FROM agent_instances \
             WHERE agent_id = ?1 ORDER BY last_seen_at DESC, instance_id",
        )
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list agent instances"))?;
        let mut instances = Vec::with_capacity(rows.len());
        for row in &rows {
            instances.push(StoredAgentInstance {
                instance_id: column!(row, "instance_id"),
                agent_id: column!(row, "agent_id"),
                boot_id: column!(row, "boot_id"),
                version: column!(row, "version"),
                started_at: column!(row, "started_at"),
                last_seen_at: column!(row, "last_seen_at"),
                memory_bytes: column!(row, "memory_bytes"),
                cpu_percent: column!(row, "cpu_percent"),
                admin_latency_ms: column!(row, "admin_latency_ms"),
            });
        }
        Ok(instances)
    }

    async fn record_agent_status(&self, update: &AgentStatusUpdate<'_>) -> StoreResult<bool> {
        // 运行时态**只进内存**（30 秒一拍）。落库会让 SQLite 的单写者成为瓶颈，并引发
        // `SQLITE_BUSY_SNAPSHOT` 把正常心跳打成 500 —— 见 `runtime_plane` 的模块文档。
        // 仍然如实回答“这台 agent 是否存在”：未知 agent 的上报要给上报方看到 404。
        if !self.agent_exists(update.agent_id).await? {
            return Ok(false);
        }
        self.runtime.record_status(update.agent_id, update);
        Ok(true)
    }

    async fn record_agent_machine_profile(
        &self,
        update: &AgentMachineProfileUpdate<'_>,
    ) -> StoreResult<bool> {
        // 与心跳同口径：机器画像每 30 秒随心跳一起报，同样只进内存。
        if !self.agent_exists(update.agent_id).await? {
            return Ok(false);
        }
        self.runtime.record_machine_profile(update);
        Ok(true)
    }

    async fn renew_agent_credential(&self, request: &RenewCredential<'_>) -> StoreResult<bool> {
        // 同样是“先读后写”：见 `begin_write` 的注释（默认 `BEGIN` 会撞 517）。
        let mut tx = self.begin_write().await?;

        let row = sqlx::query(
            "SELECT a.current_instance_id, c.credential_id, c.token_hash, c.status, \
             c.expires_at FROM agents a \
             LEFT JOIN agent_credentials c ON c.credential_id = a.current_credential_id \
             WHERE a.agent_id = ?1",
        )
        .bind(request.agent_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "select agent credential"))?;
        let Some(row) = row else {
            return Ok(false);
        };
        // 实例判据**以内存为准**：`agents.current_instance_id` 不再随心跳更新（那是白写），
        // 而 agentd 重启会换实例号 —— 只看库会把正常续期拒成 401。
        // 内存里还没有（重启后还没收到第一拍）就回落库里那份。
        let staged_instance: Option<String> = column!(row, "current_instance_id");
        let current_instance = self
            .runtime
            .instance_id(request.agent_id)
            .or(staged_instance);
        let credential_id: Option<String> = column!(row, "credential_id");
        let token_hash: Option<String> = column!(row, "token_hash");
        let status: Option<String> = column!(row, "status");

        let matches = instance_matches(current_instance.as_deref(), request.instance_id)
            && request
                .current_token_hash
                .is_none_or(|hash| token_hash.as_deref() == Some(hash))
            && credential_id.is_some()
            && status.as_deref().map(StoredCredentialStatus::parse)
                == Some(StoredCredentialStatus::Active);
        if !matches {
            return Ok(false);
        }

        let now = now_rfc3339();
        // 旧凭据立即失效（轮换语义），保留行以便审计。
        sqlx::query(
            "UPDATE agent_credentials SET status = 'revoked', revoked_at = ?1 \
             WHERE credential_id = ?2",
        )
        .bind(&now)
        .bind(credential_id.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "revoke previous credential"))?;

        sqlx::query(
            "INSERT INTO agent_credentials (credential_id, agent_id, instance_id, auth_scheme, \
             token_hash, status, issued_at, expires_at, revoked_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?7, NULL)",
        )
        .bind(request.new_credential_id)
        .bind(request.agent_id)
        .bind(request.instance_id)
        .bind(request.auth_scheme)
        .bind(request.new_token_hash)
        .bind(request.issued_at)
        .bind(request.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "insert renewed credential"))?;

        sqlx::query(
            "UPDATE agents SET current_credential_id = ?1, updated_at = ?2 WHERE agent_id = ?3",
        )
        .bind(request.new_credential_id)
        .bind(&now)
        .bind(request.agent_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "update agent credential pointer"))?;

        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit renew credential"))?;
        Ok(true)
    }

    async fn revoke_agent_credential(
        &self,
        agent_id: &str,
        credential_id: &str,
    ) -> StoreResult<bool> {
        let result = sqlx::query(
            "UPDATE agent_credentials SET status = 'revoked', revoked_at = ?1 \
             WHERE agent_id = ?2 AND credential_id = ?3 AND status != 'revoked'",
        )
        .bind(now_rfc3339())
        .bind(agent_id)
        .bind(credential_id)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "revoke agent credential"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_agent(&self, agent_id: &str) -> StoreResult<bool> {
        // 运行时态一起清：否则同名重新注册时，页面会先显示上一段生命的数字。
        // 删前删后各清一次：中间可能夹着一条正在处理的状态上报把它写回来。
        self.runtime.forget(agent_id);
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin delete agent"))?;
        // 先删派生行、最后删 `agents`。`agent_purpose_suggestion` 挂在 `agent_fact_summary`
        // 上（级联），所以它排在 fact_summary 之前；其余各表互不相干。
        // 顺序写成「子 → 父」，即便哪天关了外键级联也照样干净。
        // 表名是编译期常量，`format!` 只拼表名本身（无参数注入面）。
        for (table, detail) in DELETE_AGENT_TABLES {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE agent_id = ?1"
            )))
            .bind(agent_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| sql_error(err, detail))?;
        }
        // 审批票没有 `agent_id` 列（它挂在审批单上），单独按审批单删。
        sqlx::query(
            "DELETE FROM action_approval_vote WHERE approval_id IN \
             (SELECT approval_id FROM action_approval WHERE agent_id = ?1)",
        )
        .bind(agent_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "delete action approval votes"))?;
        sqlx::query("DELETE FROM action_approval WHERE agent_id = ?1")
            .bind(agent_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| sql_error(err, "delete action approvals"))?;
        let deleted = sqlx::query("DELETE FROM agents WHERE agent_id = ?1")
            .bind(agent_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| sql_error(err, "delete agent"))?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit delete agent"))?;
        // 删完再清一次：删库前那次 forget 之后，可能还有一条正在处理的状态上报把它写回来。
        self.runtime.forget(agent_id);
        Ok(deleted.rows_affected() > 0)
    }

    // ── 执行计划的审批与签发 ──

    async fn insert_action_approval(&self, approval: &StoredActionApproval) -> StoreResult<()> {
        if self.try_insert_action_approval(approval).await? {
            return Ok(());
        }
        Err(StoreReason::Sql
            .to_err()
            .with_detail("action approval already exists".to_string()))
    }

    async fn try_insert_action_approval(
        &self,
        approval: &StoredActionApproval,
    ) -> StoreResult<bool> {
        let result = sqlx::query(
            "INSERT INTO action_approval (approval_id, agent_id, plan_digest, risk_level, \
             requested_by, reason, requested_at, plan_json, required_approvers, status, \
             approved_at, expires_at, issued_plan_json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT (approval_id) DO NOTHING",
        )
        .bind(&approval.approval_id)
        .bind(&approval.agent_id)
        .bind(&approval.plan_digest)
        .bind(&approval.risk_level)
        .bind(&approval.requested_by)
        .bind(&approval.reason)
        .bind(&approval.requested_at)
        .bind(&approval.plan_json)
        .bind(approval.required_approvers)
        .bind(&approval.status)
        .bind(&approval.approved_at)
        .bind(&approval.expires_at)
        .bind(&approval.issued_plan_json)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "insert action approval"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_action_approval(
        &self,
        approval_id: &str,
    ) -> StoreResult<Option<StoredActionApproval>> {
        let row = sqlx::query(
            "SELECT approval_id, agent_id, plan_digest, risk_level, requested_by, reason, \
             requested_at, plan_json, required_approvers, status, approved_at, expires_at, \
             issued_plan_json FROM action_approval WHERE approval_id = ?1",
        )
        .bind(approval_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "load action approval"))?;
        row.map(|row| action_approval_from_row(&row)).transpose()
    }

    async fn list_action_approvals(
        &self,
        agent_id: Option<&str>,
    ) -> StoreResult<Vec<StoredActionApproval>> {
        const COLUMNS: &str = "approval_id, agent_id, plan_digest, risk_level, requested_by, \
                               reason, requested_at, plan_json, required_approvers, status, \
                               approved_at, expires_at, issued_plan_json";
        let rows = match agent_id {
            Some(agent_id) => {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT {COLUMNS} FROM action_approval WHERE agent_id = ?1 \
                     ORDER BY requested_at DESC, approval_id DESC"
                )))
                .bind(agent_id)
                .fetch_all(&self.pool)
                .await
            }
            None => {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT {COLUMNS} FROM action_approval \
                     ORDER BY requested_at DESC, approval_id DESC"
                )))
                .fetch_all(&self.pool)
                .await
            }
        }
        .map_err(|err| sql_error(err, "list action approvals"))?;
        rows.iter().map(action_approval_from_row).collect()
    }

    async fn upsert_action_approval_vote(
        &self,
        vote: &StoredActionApprovalVote,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO action_approval_vote (approval_id, approver, decision, comment, voted_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (approval_id, approver) DO UPDATE SET decision = excluded.decision, \
             comment = excluded.comment, voted_at = excluded.voted_at",
        )
        .bind(&vote.approval_id)
        .bind(&vote.approver)
        .bind(&vote.decision)
        .bind(&vote.comment)
        .bind(&vote.voted_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert action approval vote"))?;
        Ok(())
    }

    async fn list_action_approval_votes(
        &self,
        approval_id: &str,
    ) -> StoreResult<Vec<StoredActionApprovalVote>> {
        let rows = sqlx::query(
            "SELECT approval_id, approver, decision, comment, voted_at \
             FROM action_approval_vote WHERE approval_id = ?1 ORDER BY approver ASC",
        )
        .bind(approval_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list action approval votes"))?;
        rows.iter()
            .map(|row| {
                Ok(StoredActionApprovalVote {
                    approval_id: column!(row, "approval_id"),
                    approver: column!(row, "approver"),
                    decision: column!(row, "decision"),
                    comment: column!(row, "comment"),
                    voted_at: column!(row, "voted_at"),
                })
            })
            .collect()
    }

    async fn set_action_approval_status(
        &self,
        approval_id: &str,
        status: &str,
        approved_at: Option<&str>,
    ) -> StoreResult<bool> {
        let result = sqlx::query(
            "UPDATE action_approval SET status = ?2, approved_at = COALESCE(?3, approved_at) \
             WHERE approval_id = ?1",
        )
        .bind(approval_id)
        .bind(status)
        .bind(approved_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "set action approval status"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_action_approval_issued(
        &self,
        approval_id: &str,
        issued_plan_json: &str,
    ) -> StoreResult<bool> {
        // `issued_plan_json IS NULL` 让重复签发变成幂等的 no-op（返回 false），
        // 而不是把一份已经签好的计划悄悄换成另一份。
        let result = sqlx::query(
            "UPDATE action_approval SET issued_plan_json = ?2 \
             WHERE approval_id = ?1 AND issued_plan_json IS NULL",
        )
        .bind(approval_id)
        .bind(issued_plan_json)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "set action approval issued"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn clear_action_approval_issued(&self, approval_id: &str) -> StoreResult<bool> {
        let result = sqlx::query(
            "UPDATE action_approval SET issued_plan_json = NULL WHERE approval_id = ?1",
        )
        .bind(approval_id)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "clear action approval issued"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn upsert_approver_key(
        &self,
        key: &StoredApproverKey,
        reactivate: bool,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO approver_key (key_id, owner, public_key, fingerprint, added_by, added_at, \
             revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL) \
             ON CONFLICT (key_id) DO UPDATE SET \
             owner = excluded.owner, public_key = excluded.public_key, \
             fingerprint = excluded.fingerprint, added_by = excluded.added_by, \
             added_at = excluded.added_at, \
             revoked_at = CASE WHEN ?7 THEN NULL ELSE approver_key.revoked_at END",
        )
        .bind(&key.key_id)
        .bind(&key.owner)
        .bind(&key.public_key)
        .bind(&key.fingerprint)
        .bind(&key.added_by)
        .bind(&key.added_at)
        .bind(reactivate)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert approver key"))?;
        Ok(())
    }

    async fn list_approver_keys(&self) -> StoreResult<Vec<StoredApproverKey>> {
        let rows = sqlx::query(
            "SELECT key_id, owner, public_key, fingerprint, added_by, added_at, revoked_at \
             FROM approver_key ORDER BY added_at, key_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list approver keys"))?;
        Ok(rows
            .iter()
            .map(approver_key_from_row)
            .collect::<StoreResult<Vec<_>>>()?)
    }

    async fn get_approver_key(&self, key_id: &str) -> StoreResult<Option<StoredApproverKey>> {
        let row = sqlx::query(
            "SELECT key_id, owner, public_key, fingerprint, added_by, added_at, revoked_at \
             FROM approver_key WHERE key_id = ?1",
        )
        .bind(key_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "load approver key"))?;
        row.as_ref().map(approver_key_from_row).transpose()
    }

    async fn revoke_approver_key(&self, key_id: &str, revoked_at: &str) -> StoreResult<bool> {
        let result = sqlx::query(
            "UPDATE approver_key SET revoked_at = ?2 WHERE key_id = ?1 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .bind(revoked_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "revoke approver key"))?;
        Ok(result.rows_affected() > 0)
    }

    // ── Agent 事实摘要与用途推断 ──

    async fn get_agent_fact_summary(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentFactSummary>> {
        let row = sqlx::query(
            "SELECT agent_id, content_digest, revision, observed_at, os, arch, process_count, \
             process_executables, packages, listen_ports, probed_paths, present_paths, host_id, \
             host_name, network_addresses, service_units, container_names, received_at \
             FROM agent_fact_summary WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent fact summary"))?;
        row.as_ref().map(fact_summary_from_row).transpose()
    }

    async fn get_agent_path_probe(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentPathProbe>> {
        let row = sqlx::query(
            "SELECT agent_id, observed_at, probed_paths, present_paths, unreadable_paths, \
             received_at FROM agent_path_probe WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent path probe"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let probed_raw: String = column!(row, "probed_paths");
        let present_raw: String = column!(row, "present_paths");
        let unreadable_raw: String = column!(row, "unreadable_paths");
        Ok(Some(StoredAgentPathProbe {
            agent_id: column!(row, "agent_id"),
            observed_at: column!(row, "observed_at"),
            probed_paths: deserialize_json_array(&probed_raw, "parse probed paths")?,
            present_paths: deserialize_json_array(&present_raw, "parse present paths")?,
            unreadable_paths: deserialize_json_array(&unreadable_raw, "parse unreadable paths")?,
            received_at: column!(row, "received_at"),
        }))
    }

    async fn upsert_agent_path_probe(&self, probe: &StoredAgentPathProbe) -> StoreResult<()> {
        let probed_paths = serialize_json_array(&probe.probed_paths, "serialize probed paths")?;
        let present_paths = serialize_json_array(&probe.present_paths, "serialize present paths")?;
        let unreadable_paths = serde_json::to_string(&probe.unreadable_paths)
            .map_err(|err| sql_error(err, "serialize unreadable paths"))?;
        sqlx::query(
            "INSERT INTO agent_path_probe (agent_id, observed_at, probed_paths, present_paths, \
             unreadable_paths, received_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (agent_id) DO UPDATE SET observed_at = excluded.observed_at, \
             probed_paths = excluded.probed_paths, present_paths = excluded.present_paths, \
             unreadable_paths = excluded.unreadable_paths, received_at = excluded.received_at",
        )
        .bind(&probe.agent_id)
        .bind(&probe.observed_at)
        .bind(probed_paths)
        .bind(present_paths)
        .bind(unreadable_paths)
        .bind(&probe.received_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent path probe"))?;
        Ok(())
    }

    async fn get_investigation_grant(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredInvestigationGrant>> {
        let row = sqlx::query(
            "SELECT agent_id, topics, updated_at, updated_by FROM investigation_grant \
             WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "load investigation grant"))?;
        let Some(row) = row else { return Ok(None) };
        let topics_raw: String = column!(row, "topics");
        Ok(Some(StoredInvestigationGrant {
            agent_id: column!(row, "agent_id"),
            topics: deserialize_json_array(&topics_raw, "parse investigation grant topics")?,
            updated_at: column!(row, "updated_at"),
            updated_by: column!(row, "updated_by"),
        }))
    }

    async fn upsert_investigation_grant(
        &self,
        grant: &StoredInvestigationGrant,
    ) -> StoreResult<()> {
        let topics = serialize_json_array(&grant.topics, "serialize investigation grant topics")?;
        sqlx::query(
            "INSERT INTO investigation_grant (agent_id, topics, updated_at, updated_by) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (agent_id) DO UPDATE SET topics = excluded.topics, \
             updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        )
        .bind(&grant.agent_id)
        .bind(topics)
        .bind(&grant.updated_at)
        .bind(&grant.updated_by)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert investigation grant"))?;
        Ok(())
    }

    async fn delete_investigation_grant(&self, agent_id: &str) -> StoreResult<()> {
        sqlx::query("DELETE FROM investigation_grant WHERE agent_id = ?1")
            .bind(agent_id)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "delete investigation grant"))?;
        Ok(())
    }

    async fn get_response_grant(&self, agent_id: &str) -> StoreResult<Option<StoredResponseGrant>> {
        let row = sqlx::query(
            "SELECT agent_id, grant_id, max_risk, opcodes_json, not_before, not_after, \
             reason, granted_by, granted_at, revoked_at FROM response_grant WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "load response grant"))?;
        let Some(row) = row else { return Ok(None) };
        let opcodes_raw: Option<String> = column!(row, "opcodes_json");
        Ok(Some(StoredResponseGrant {
            agent_id: column!(row, "agent_id"),
            grant_id: column!(row, "grant_id"),
            max_risk: column!(row, "max_risk"),
            opcodes: match opcodes_raw {
                Some(raw) => Some(deserialize_json_array(
                    &raw,
                    "parse response grant opcodes",
                )?),
                None => None,
            },
            not_before: column!(row, "not_before"),
            not_after: column!(row, "not_after"),
            reason: column_opt!(row, "reason"),
            granted_by: column!(row, "granted_by"),
            granted_at: column!(row, "granted_at"),
            revoked_at: column_opt!(row, "revoked_at"),
        }))
    }

    async fn upsert_response_grant(&self, grant: &StoredResponseGrant) -> StoreResult<()> {
        let opcodes = match grant.opcodes.as_ref() {
            Some(opcodes) => Some(serialize_json_array(
                opcodes,
                "serialize response grant opcodes",
            )?),
            None => None,
        };
        // 重新签发要把 `revoked_at` 清空：新单子就是新的，不能带着旧单的撤销标记。
        sqlx::query(
            "INSERT INTO response_grant (agent_id, grant_id, max_risk, opcodes_json, \
             not_before, not_after, reason, granted_by, granted_at, revoked_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL) \
             ON CONFLICT (agent_id) DO UPDATE SET grant_id = excluded.grant_id, \
             max_risk = excluded.max_risk, opcodes_json = excluded.opcodes_json, \
             not_before = excluded.not_before, not_after = excluded.not_after, \
             reason = excluded.reason, granted_by = excluded.granted_by, \
             granted_at = excluded.granted_at, revoked_at = NULL",
        )
        .bind(&grant.agent_id)
        .bind(&grant.grant_id)
        .bind(&grant.max_risk)
        .bind(opcodes)
        .bind(&grant.not_before)
        .bind(&grant.not_after)
        .bind(&grant.reason)
        .bind(&grant.granted_by)
        .bind(&grant.granted_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert response grant"))?;
        Ok(())
    }

    async fn revoke_response_grant(&self, agent_id: &str, revoked_at: &str) -> StoreResult<bool> {
        let result = sqlx::query(
            "UPDATE response_grant SET revoked_at = ?2 WHERE agent_id = ?1 AND revoked_at IS NULL",
        )
        .bind(agent_id)
        .bind(revoked_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "revoke response grant"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_action_result(
        &self,
        agent_id: &str,
        action_id: &str,
    ) -> StoreResult<Option<StoredActionResult>> {
        let row = sqlx::query(
            "SELECT agent_id, action_id, execution_id, plan_digest, final_status, \
             report_json, reported_at, received_at FROM action_result \
             WHERE agent_id = ?1 AND action_id = ?2",
        )
        .bind(agent_id)
        .bind(action_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "load action result"))?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some(StoredActionResult {
            agent_id: column!(row, "agent_id"),
            action_id: column!(row, "action_id"),
            execution_id: column!(row, "execution_id"),
            plan_digest: column!(row, "plan_digest"),
            final_status: column!(row, "final_status"),
            report_json: column!(row, "report_json"),
            reported_at: column!(row, "reported_at"),
            received_at: column!(row, "received_at"),
        }))
    }

    async fn upsert_action_result(&self, result: &StoredActionResult) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO action_result (agent_id, action_id, execution_id, plan_digest, \
             final_status, report_json, reported_at, received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT (agent_id, action_id) DO UPDATE SET \
             execution_id = excluded.execution_id, plan_digest = excluded.plan_digest, \
             final_status = excluded.final_status, report_json = excluded.report_json, \
             reported_at = excluded.reported_at, received_at = excluded.received_at",
        )
        .bind(&result.agent_id)
        .bind(&result.action_id)
        .bind(&result.execution_id)
        .bind(&result.plan_digest)
        .bind(&result.final_status)
        .bind(&result.report_json)
        .bind(&result.reported_at)
        .bind(&result.received_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert action result"))?;
        Ok(())
    }

    async fn list_action_results(
        &self,
        agent_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<StoredActionResult>> {
        let rows = sqlx::query(
            "SELECT agent_id, action_id, execution_id, plan_digest, final_status, \
             report_json, reported_at, received_at FROM action_result \
             WHERE agent_id = ?1 ORDER BY received_at DESC LIMIT ?2",
        )
        .bind(agent_id)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list action results"))?;
        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            results.push(StoredActionResult {
                agent_id: column!(row, "agent_id"),
                action_id: column!(row, "action_id"),
                execution_id: column!(row, "execution_id"),
                plan_digest: column!(row, "plan_digest"),
                final_status: column!(row, "final_status"),
                report_json: column!(row, "report_json"),
                reported_at: column!(row, "reported_at"),
                received_at: column!(row, "received_at"),
            });
        }
        Ok(results)
    }

    async fn settle_action_plan_command(
        &self,
        agent_id: &str,
        action_id: &str,
        outcome: &str,
        detail: &str,
        acked_at: &str,
    ) -> StoreResult<u64> {
        // `json_valid` 先挡住非 JSON 的 params：`json_extract` 遇到坏 JSON 会让**整条语句**报错，
        // 而不只是跳过那一行。
        let result = sqlx::query(
            "UPDATE agent_commands SET acked_at = ?3, outcome = ?4, detail = ?5 \
             WHERE agent_id = ?1 AND kind = ?2 AND acked_at IS NULL \
             AND json_valid(params) AND json_extract(params, '$.meta.action_id') = ?6",
        )
        .bind(agent_id)
        .bind(wist_api::status::command_kind::ACTION_PLAN)
        .bind(acked_at)
        .bind(outcome)
        .bind(detail)
        .bind(action_id)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "settle action plan command"))?;
        Ok(result.rows_affected())
    }

    async fn list_agent_log_sources(&self, agent_id: &str) -> StoreResult<Vec<StoredLogSource>> {
        // 稳定排序交给 SQL：覆盖在前（人显式指定），其余按**证据档的信任顺序**、再按置信度。
        // 为什么不能直接 `ORDER BY evidence`：那是字母序（`config_file` 会排在
        // `cmdline_datadir` 前面），与设计稿 §4.3 的信任度正好相反。
        let rows = sqlx::query(
            "SELECT agent_id, service, source_ref, dir, evidence, detail, confidence, origin, \
             observed_at, updated_at FROM agent_log_source WHERE agent_id = ?1 \
             ORDER BY CASE origin WHEN 'override' THEN 0 ELSE 1 END, \
                      CASE evidence \
                        WHEN 'human' THEN 0 \
                        WHEN 'cmdline_datadir' THEN 1 \
                        WHEN 'cmdline_logfile' THEN 2 \
                        WHEN 'env_datadir' THEN 3 \
                        WHEN 'open_fd' THEN 4 \
                        WHEN 'config_file' THEN 5 \
                        WHEN 'search_hit' THEN 6 \
                        WHEN 'cwd' THEN 7 \
                        ELSE 8 END, \
                      confidence DESC, source_ref",
        )
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent log sources"))?;
        rows.into_iter()
            .map(|row| {
                Ok(StoredLogSource {
                    agent_id: column!(row, "agent_id"),
                    service: column!(row, "service"),
                    source_ref: column!(row, "source_ref"),
                    dir: column!(row, "dir"),
                    evidence: column!(row, "evidence"),
                    detail: column!(row, "detail"),
                    confidence: column!(row, "confidence"),
                    origin: column!(row, "origin"),
                    observed_at: column!(row, "observed_at"),
                    updated_at: column!(row, "updated_at"),
                })
            })
            .collect()
    }

    async fn upsert_agent_log_source(&self, source: &StoredLogSource) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_log_source (agent_id, service, source_ref, dir, evidence, detail, \
             confidence, origin, observed_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
             ON CONFLICT (agent_id, service, source_ref, origin) DO UPDATE SET \
             dir = excluded.dir, evidence = excluded.evidence, detail = excluded.detail, \
             confidence = excluded.confidence, observed_at = excluded.observed_at, \
             updated_at = excluded.updated_at",
        )
        .bind(&source.agent_id)
        .bind(&source.service)
        .bind(&source.source_ref)
        .bind(&source.dir)
        .bind(&source.evidence)
        .bind(&source.detail)
        .bind(source.confidence)
        .bind(&source.origin)
        .bind(&source.observed_at)
        .bind(&source.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent log source"))?;
        Ok(())
    }

    async fn delete_agent_log_source(
        &self,
        agent_id: &str,
        service: &str,
        source_ref: &str,
    ) -> StoreResult<bool> {
        let result = sqlx::query(
            "DELETE FROM agent_log_source WHERE agent_id = ?1 AND service = ?2 \
             AND source_ref = ?3 AND origin = 'override'",
        )
        .bind(agent_id)
        .bind(service)
        .bind(source_ref)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "delete agent log source"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_agent_log_sources(&self, agent_id: &str, service: &str) -> StoreResult<u64> {
        let result =
            sqlx::query("DELETE FROM agent_log_source WHERE agent_id = ?1 AND service = ?2")
                .bind(agent_id)
                .bind(service)
                .execute(&self.pool)
                .await
                .map_err(|err| sql_error(err, "delete agent log sources"))?;
        Ok(result.rows_affected())
    }

    async fn replace_agent_log_sources(
        &self,
        agent_id: &str,
        sources: &[StoredLogSource],
    ) -> StoreResult<usize> {
        // 一个事务里「先清后写」：中间态（清完还没写）不能对求值可见，
        // 否则那一瞬的预检会把整台机器看成「什么都没有」。
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin replace agent log sources"))?;
        sqlx::query("DELETE FROM agent_log_source WHERE agent_id = ?1 AND origin = 'agent'")
            .bind(agent_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| sql_error(err, "clear agent log sources"))?;
        for source in sources {
            sqlx::query(
                "INSERT INTO agent_log_source (agent_id, service, source_ref, dir, evidence, \
                 detail, confidence, origin, observed_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
                 ON CONFLICT (agent_id, service, source_ref, origin) DO UPDATE SET \
                 dir = excluded.dir, evidence = excluded.evidence, detail = excluded.detail, \
                 confidence = excluded.confidence, observed_at = excluded.observed_at, \
                 updated_at = excluded.updated_at",
            )
            .bind(&source.agent_id)
            .bind(&source.service)
            .bind(&source.source_ref)
            .bind(&source.dir)
            .bind(&source.evidence)
            .bind(&source.detail)
            .bind(source.confidence)
            // 上报路径只能写 `agent`：`override` 是人写的，不能让 agent 自称覆盖。
            .bind("agent")
            .bind(&source.observed_at)
            .bind(&source.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(|err| sql_error(err, "write agent log source"))?;
        }
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit replace agent log sources"))?;
        Ok(sources.len())
    }

    async fn list_agent_custom_log_sources(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<StoredCustomLogSource>> {
        let rows = sqlx::query(
            "SELECT agent_id, source_id, dir, suffixes_json, multiline, exclude_globs_json, \
             drop_if_contains_json, detail, updated_by, updated_at \
             FROM agent_custom_log_source WHERE agent_id = ?1 ORDER BY source_id",
        )
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent custom log sources"))?;
        rows.into_iter()
            .map(|row| {
                Ok(StoredCustomLogSource {
                    agent_id: column!(row, "agent_id"),
                    source_id: column!(row, "source_id"),
                    dir: column!(row, "dir"),
                    suffixes: deserialize_json_array(
                        column!(row, "suffixes_json"),
                        "decode custom log suffixes",
                    )?,
                    multiline: column!(row, "multiline"),
                    exclude_globs: deserialize_json_array(
                        column!(row, "exclude_globs_json"),
                        "decode custom log exclude_globs",
                    )?,
                    drop_if_contains: deserialize_json_array(
                        column!(row, "drop_if_contains_json"),
                        "decode custom log drop_if_contains",
                    )?,
                    detail: column!(row, "detail"),
                    updated_by: column!(row, "updated_by"),
                    updated_at: column!(row, "updated_at"),
                })
            })
            .collect()
    }

    async fn upsert_agent_custom_log_source(
        &self,
        source: &StoredCustomLogSource,
    ) -> StoreResult<()> {
        let suffixes = serialize_json_array(&source.suffixes, "serialize custom log suffixes")?;
        let exclude_globs =
            serialize_json_array(&source.exclude_globs, "serialize custom log exclude_globs")?;
        let drop_if_contains = serialize_json_array(
            &source.drop_if_contains,
            "serialize custom log drop_if_contains",
        )?;
        sqlx::query(
            "INSERT INTO agent_custom_log_source (agent_id, source_id, dir, suffixes_json, \
             multiline, exclude_globs_json, drop_if_contains_json, detail, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
             ON CONFLICT (agent_id, source_id) DO UPDATE SET \
             dir = excluded.dir, suffixes_json = excluded.suffixes_json, \
             multiline = excluded.multiline, exclude_globs_json = excluded.exclude_globs_json, \
             drop_if_contains_json = excluded.drop_if_contains_json, detail = excluded.detail, \
             updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        )
        .bind(&source.agent_id)
        .bind(&source.source_id)
        .bind(&source.dir)
        .bind(&suffixes)
        .bind(&source.multiline)
        .bind(&exclude_globs)
        .bind(&drop_if_contains)
        .bind(&source.detail)
        .bind(&source.updated_by)
        .bind(&source.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent custom log source"))?;
        Ok(())
    }

    async fn delete_agent_custom_log_source(
        &self,
        agent_id: &str,
        source_id: &str,
    ) -> StoreResult<bool> {
        let result = sqlx::query(
            "DELETE FROM agent_custom_log_source WHERE agent_id = ?1 AND source_id = ?2",
        )
        .bind(agent_id)
        .bind(source_id)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "delete agent custom log source"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_agent_fact_summary_digest(&self, agent_id: &str) -> StoreResult<Option<String>> {
        let row = sqlx::query("SELECT content_digest FROM agent_fact_summary WHERE agent_id = ?1")
            .bind(agent_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| sql_error(err, "select agent fact summary digest"))?;
        match row {
            Some(row) => Ok(Some(column!(row, "content_digest"))),
            None => Ok(None),
        }
    }

    async fn upsert_agent_fact_summary(&self, summary: &StoredAgentFactSummary) -> StoreResult<()> {
        let process_executables = serialize_json_array(
            &summary.process_executables,
            "serialize process executables",
        )?;
        let packages = serialize_json_array(&summary.packages, "serialize packages")?;
        let listen_ports = serialize_json_array(&summary.listen_ports, "serialize listen ports")?;
        let probed_paths = serialize_json_array(&summary.probed_paths, "serialize probed paths")?;
        let present_paths =
            serialize_json_array(&summary.present_paths, "serialize present paths")?;
        let network_addresses =
            serialize_json_array(&summary.network_addresses, "serialize network addresses")?;
        let service_units =
            serialize_json_array(&summary.service_units, "serialize service units")?;
        let container_names =
            serialize_json_array(&summary.container_names, "serialize container names")?;
        sqlx::query(
            "INSERT INTO agent_fact_summary (agent_id, content_digest, revision, observed_at, os, \
             arch, process_count, process_executables, packages, listen_ports, probed_paths, \
             present_paths, host_id, host_name, network_addresses, service_units, \
             container_names, received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
             ?17, ?18) \
             ON CONFLICT (agent_id) DO UPDATE SET content_digest = excluded.content_digest, \
             revision = excluded.revision, observed_at = excluded.observed_at, os = excluded.os, \
             arch = excluded.arch, process_count = excluded.process_count, \
             process_executables = excluded.process_executables, packages = excluded.packages, \
             listen_ports = excluded.listen_ports, probed_paths = excluded.probed_paths, \
             present_paths = excluded.present_paths, host_id = excluded.host_id, \
             host_name = excluded.host_name, network_addresses = excluded.network_addresses, \
             service_units = excluded.service_units, \
             container_names = excluded.container_names, received_at = excluded.received_at",
        )
        .bind(&summary.agent_id)
        .bind(&summary.content_digest)
        .bind(summary.revision)
        .bind(&summary.observed_at)
        .bind(&summary.os)
        .bind(&summary.arch)
        .bind(summary.process_count)
        .bind(process_executables)
        .bind(packages)
        .bind(listen_ports)
        .bind(probed_paths)
        .bind(present_paths)
        .bind(&summary.host_id)
        .bind(&summary.host_name)
        .bind(network_addresses)
        .bind(service_units)
        .bind(container_names)
        .bind(&summary.received_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent fact summary"))?;
        Ok(())
    }

    async fn touch_agent_fact_summary_marks(
        &self,
        agent_id: &str,
        marks: &AgentFactSummaryMarks,
    ) -> StoreResult<bool> {
        let network_addresses =
            serialize_json_array(&marks.network_addresses, "serialize network addresses")?;
        let result = sqlx::query(
            "UPDATE agent_fact_summary SET revision = ?2, observed_at = ?3, \
             process_count = ?4, host_id = ?5, host_name = ?6, network_addresses = ?7, \
             received_at = ?8 WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .bind(marks.revision)
        .bind(&marks.observed_at)
        .bind(marks.process_count)
        .bind(&marks.host_id)
        .bind(&marks.host_name)
        .bind(network_addresses)
        .bind(&marks.received_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "touch agent fact summary marks"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_purpose_suggestion(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredPurposeSuggestion>> {
        let row = sqlx::query(
            "SELECT agent_id, suggestion_id, suggested_class, confidence, method, rule_set_id, \
             purpose_version, signals, observed_at, computed_at \
             FROM agent_purpose_suggestion WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent purpose suggestion"))?;
        row.as_ref().map(purpose_suggestion_from_row).transpose()
    }

    async fn upsert_purpose_suggestion(
        &self,
        suggestion: &StoredPurposeSuggestion,
    ) -> StoreResult<()> {
        let signals = serialize_json_array(&suggestion.signals, "serialize purpose signals")?;
        sqlx::query(
            "INSERT INTO agent_purpose_suggestion (agent_id, suggestion_id, suggested_class, \
             confidence, method, rule_set_id, purpose_version, signals, observed_at, computed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
             ON CONFLICT (agent_id) DO UPDATE SET suggestion_id = excluded.suggestion_id, \
             suggested_class = excluded.suggested_class, confidence = excluded.confidence, \
             method = excluded.method, rule_set_id = excluded.rule_set_id, \
             purpose_version = excluded.purpose_version, \
             signals = excluded.signals, observed_at = excluded.observed_at, \
             computed_at = excluded.computed_at",
        )
        .bind(&suggestion.agent_id)
        .bind(&suggestion.suggestion_id)
        .bind(&suggestion.suggested_class)
        .bind(suggestion.confidence)
        .bind(&suggestion.method)
        .bind(&suggestion.rule_set_id)
        .bind(suggestion.purpose_version)
        .bind(signals)
        .bind(&suggestion.observed_at)
        .bind(&suggestion.computed_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent purpose suggestion"))?;
        Ok(())
    }

    async fn clear_purpose_suggestion(&self, agent_id: &str) -> StoreResult<bool> {
        let result = sqlx::query("DELETE FROM agent_purpose_suggestion WHERE agent_id = ?1")
            .bind(agent_id)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "clear agent purpose suggestion"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_agent_classification(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentClassification>> {
        let row = sqlx::query(
            "SELECT agent_id, machine_class, suggestion_id, note, decided_by, decided_at \
             FROM agent_classification WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent classification"))?;
        row.as_ref().map(classification_from_row).transpose()
    }

    async fn upsert_agent_classification(
        &self,
        classification: &StoredAgentClassification,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_classification (agent_id, machine_class, suggestion_id, note, \
             decided_by, decided_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (agent_id) DO UPDATE SET machine_class = excluded.machine_class, \
             suggestion_id = excluded.suggestion_id, note = excluded.note, \
             decided_by = excluded.decided_by, decided_at = excluded.decided_at",
        )
        .bind(&classification.agent_id)
        .bind(&classification.machine_class)
        .bind(&classification.suggestion_id)
        .bind(&classification.note)
        .bind(&classification.decided_by)
        .bind(&classification.decided_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent classification"))?;
        Ok(())
    }

    async fn purpose_coverage(&self) -> StoreResult<PurposeCoverageCounts> {
        let total_agents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agents")
            .fetch_one(&self.pool)
            .await
            .map_err(|err| sql_error(err, "count agents"))?;
        let classified_agents: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM agent_classification")
                .fetch_one(&self.pool)
                .await
                .map_err(|err| sql_error(err, "count agent classifications"))?;
        let rows = sqlx::query(
            "SELECT machine_class, COUNT(*) AS agent_count FROM agent_classification \
             GROUP BY machine_class ORDER BY machine_class",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "group agent classifications"))?;
        let mut by_class = Vec::with_capacity(rows.len());
        for row in &rows {
            by_class.push((column!(row, "machine_class"), column!(row, "agent_count")));
        }
        Ok(PurposeCoverageCounts {
            total_agents,
            classified_agents,
            by_class,
        })
    }

    async fn enqueue_agent_command(
        &self,
        command: &StoredAgentCommand,
        replace_pending_same_kind: bool,
    ) -> StoreResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin enqueue agent command"))?;
        if replace_pending_same_kind {
            // 同一个 kind 只保留最新一条未执行的：重复点击不该排出一串重采。
            // `command_id <> ?6`：重复提交（同一个 id 重试）时不能把它自己标成 superseded ——
            // 后面的 INSERT 是 `ON CONFLICT DO NOTHING`，一旦自己先被 superseded 就永远不会下发。
            sqlx::query(
                "UPDATE agent_commands SET acked_at = ?3, outcome = ?4, detail = ?5 \
                 WHERE agent_id = ?1 AND kind = ?2 AND acked_at IS NULL AND command_id <> ?6",
            )
            .bind(&command.agent_id)
            .bind(&command.kind)
            .bind(now_rfc3339())
            .bind(command_outcome::SUPERSEDED)
            .bind("被同 kind 的新命令覆盖，未执行")
            .bind(&command.command_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| sql_error(err, "supersede pending agent commands"))?;
        }
        sqlx::query(
            "INSERT INTO agent_commands \
             (command_id, agent_id, kind, params, requested_at_ms, acked_at, outcome, detail, \
              requested_by) \
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, NULL, ?6) \
             ON CONFLICT (command_id) DO NOTHING",
        )
        .bind(&command.command_id)
        .bind(&command.agent_id)
        .bind(&command.kind)
        .bind(&command.params)
        .bind(command.requested_at_ms)
        .bind(&command.requested_by)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "insert agent command"))?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit enqueue agent command"))?;
        Ok(())
    }

    async fn list_pending_agent_commands(
        &self,
        agent_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<StoredAgentCommand>> {
        let rows = sqlx::query(
            "SELECT command_id, agent_id, kind, params, requested_at_ms, acked_at, outcome, detail, \
             requested_by, claimed_at \
             FROM agent_commands WHERE agent_id = ?1 AND acked_at IS NULL \
             ORDER BY requested_at_ms ASC, command_id ASC LIMIT ?2",
        )
        .bind(agent_id)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select pending agent commands"))?;
        rows.iter().map(agent_command_from_row).collect()
    }

    async fn list_pending_agent_commands_of_kind(
        &self,
        agent_id: &str,
        kind: &str,
        requested_after_ms: i64,
    ) -> StoreResult<Vec<StoredAgentCommand>> {
        let rows = sqlx::query(
            "SELECT command_id, agent_id, kind, params, requested_at_ms, acked_at, outcome, detail, \
             requested_by, claimed_at \
             FROM agent_commands \
             WHERE agent_id = ?1 AND kind = ?2 AND acked_at IS NULL \
               AND requested_at_ms >= ?3 \
             ORDER BY requested_at_ms ASC, command_id ASC",
        )
        .bind(agent_id)
        .bind(kind)
        .bind(requested_after_ms)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select pending agent commands of kind"))?;
        rows.iter().map(agent_command_from_row).collect()
    }

    async fn expire_pending_agent_commands(
        &self,
        agent_id: &str,
        requested_before_ms: i64,
        expired_at: &str,
    ) -> StoreResult<u64> {
        let result = sqlx::query(
            "UPDATE agent_commands SET acked_at = ?3, outcome = ?4, detail = ?5 \
             WHERE agent_id = ?1 AND acked_at IS NULL AND requested_at_ms < ?2",
        )
        .bind(agent_id)
        .bind(requested_before_ms)
        .bind(expired_at)
        .bind(command_outcome::EXPIRED)
        .bind("超过待执行窗口，网关不再下发")
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "expire pending agent commands"))?;
        Ok(result.rows_affected())
    }

    async fn ack_agent_command(
        &self,
        agent_id: &str,
        command_id: &str,
        acked_at: &str,
        outcome: &str,
        detail: &str,
    ) -> StoreResult<bool> {
        // 阶段回报（`accepted`）：命令被取走了、还在跑 —— **只**记认领时刻。
        //
        // `acked_at` 保持 NULL 是刻意的：待下发集合仍是 `acked_at IS NULL`，所以
        // agent 重启后还能拿到同一条（agent 侧台账会去重、不会重复执行）；
        // 超窗回收（`expire_pending_agent_commands`）也照旧生效。
        if outcome == command_outcome::ACCEPTED {
            // `COALESCE`：网关注重在收不到 ack 时会重发命令，agent 会重复回 `accepted`。
            // 认领时刻只认第一次 —— 否则页面上的「已等 N 秒」会每每被刷新回 0。
            let result = sqlx::query(
                "UPDATE agent_commands SET claimed_at = COALESCE(claimed_at, ?3) \
                 WHERE agent_id = ?1 AND command_id = ?2 AND acked_at IS NULL",
            )
            .bind(agent_id)
            .bind(command_id)
            .bind(acked_at)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "claim agent command"))?;
            return Ok(result.rows_affected() > 0);
        }
        // 终态：条件更新，只认「仍属于该 Agent 且未确认」的那一条 —— 迟到/伪造的确认
        // 不会改写已覆盖或被新命令替代的记录。顺带把 `claimed_at` 补上：旧 agent 不回
        // `accepted`，不能让页面永远停在「未认领」。
        let result = sqlx::query(
            "UPDATE agent_commands SET acked_at = ?3, outcome = ?4, detail = ?5, \
                 claimed_at = COALESCE(claimed_at, ?3) \
             WHERE agent_id = ?1 AND command_id = ?2 AND acked_at IS NULL",
        )
        .bind(agent_id)
        .bind(command_id)
        .bind(acked_at)
        .bind(outcome)
        .bind(detail)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "ack agent command"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn get_latest_agent_command(
        &self,
        agent_id: &str,
        kind: &str,
    ) -> StoreResult<Option<StoredAgentCommand>> {
        let row = sqlx::query(
            "SELECT command_id, agent_id, kind, params, requested_at_ms, acked_at, outcome, detail, \
             requested_by, claimed_at \
             FROM agent_commands WHERE agent_id = ?1 AND kind = ?2 \
             ORDER BY requested_at_ms DESC, command_id DESC LIMIT 1",
        )
        .bind(agent_id)
        .bind(kind)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select latest agent command"))?;
        row.as_ref().map(agent_command_from_row).transpose()
    }

    async fn get_agent_command(&self, command_id: &str) -> StoreResult<Option<StoredAgentCommand>> {
        let row = sqlx::query(
            "SELECT command_id, agent_id, kind, params, requested_at_ms, acked_at, outcome, detail, \
             requested_by, claimed_at \
             FROM agent_commands WHERE command_id = ?1",
        )
        .bind(command_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent command by id"))?;
        row.as_ref().map(agent_command_from_row).transpose()
    }

    async fn has_pending_agent_command(
        &self,
        agent_id: &str,
        kind: &str,
        requested_after_ms: i64,
        exclude_command_id: Option<&str>,
    ) -> StoreResult<bool> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agent_commands \
             WHERE agent_id = ?1 AND kind = ?2 AND acked_at IS NULL \
               AND requested_at_ms >= ?3 \
               AND (?4 IS NULL OR command_id <> ?4)",
        )
        .bind(agent_id)
        .bind(kind)
        .bind(requested_after_ms)
        .bind(exclude_command_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|err| sql_error(err, "count pending agent commands"))?;
        Ok(count > 0)
    }

    async fn list_recent_agent_commands(
        &self,
        agent_id: &str,
        kind: &str,
        since_ms: i64,
        limit: usize,
    ) -> StoreResult<Vec<StoredAgentCommand>> {
        let rows = sqlx::query(
            "SELECT command_id, agent_id, kind, params, requested_at_ms, acked_at, outcome, detail, \
             requested_by, claimed_at \
             FROM agent_commands \
             WHERE agent_id = ?1 AND kind = ?2 AND requested_at_ms >= ?3 \
             ORDER BY requested_at_ms DESC, command_id DESC LIMIT ?4",
        )
        .bind(agent_id)
        .bind(kind)
        .bind(since_ms)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select recent agent commands"))?;
        rows.iter().map(agent_command_from_row).collect()
    }

    async fn list_agent_commands(
        &self,
        agent_id: Option<&str>,
        state: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<StoredAgentCommand>> {
        // SQL 必须是 `&'static str`（sqlx 0.9 的注入防护）：过滤片段来自**闭集**，
        // 用宏在编译期拼出来，运行期没有任何字符串拼接。
        let rows = sqlx::query(agent_command_queue_list_sql(state))
            .bind(agent_id)
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|err| sql_error(err, "select agent command queue"))?;
        rows.iter().map(agent_command_from_row).collect()
    }

    async fn count_agent_commands(
        &self,
        agent_id: Option<&str>,
        state: Option<&str>,
    ) -> StoreResult<u64> {
        let count: i64 = sqlx::query_scalar(agent_command_queue_count_sql(state))
            .bind(agent_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|err| sql_error(err, "count agent commands by state"))?;
        Ok(count.max(0) as u64)
    }

    async fn count_agent_commands_since(
        &self,
        agent_id: &str,
        kind: &str,
        since_ms: i64,
    ) -> StoreResult<u64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agent_commands \
             WHERE agent_id = ?1 AND kind = ?2 AND requested_at_ms >= ?3",
        )
        .bind(agent_id)
        .bind(kind)
        .bind(since_ms)
        .fetch_one(&self.pool)
        .await
        .map_err(|err| sql_error(err, "count agent commands"))?;
        Ok(count.max(0) as u64)
    }

    async fn oldest_agent_command_since(
        &self,
        agent_id: &str,
        kind: &str,
        since_ms: i64,
    ) -> StoreResult<Option<i64>> {
        let oldest: Option<i64> = sqlx::query_scalar(
            "SELECT MIN(requested_at_ms) FROM agent_commands \
             WHERE agent_id = ?1 AND kind = ?2 AND requested_at_ms >= ?3",
        )
        .bind(agent_id)
        .bind(kind)
        .bind(since_ms)
        .fetch_one(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select oldest agent command"))?;
        Ok(oldest)
    }

    async fn save_standing_work(&self, work: &StandingWork) -> StoreResult<()> {
        if let Err(detail) = work.validate_origins() {
            return Err(StoreReason::Conflict
                .to_err()
                .with_detail(format!("invalid standing work: {detail}")));
        }
        sqlx::query(
            "INSERT INTO standing_work (work_id, agent_id, family, spec, catalog_version, \
             plan_version, effective_from, status, grant_origin, spec_origin, \
             updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT (work_id) DO UPDATE SET agent_id = excluded.agent_id, \
             family = excluded.family, spec = excluded.spec, \
             catalog_version = excluded.catalog_version, \
             plan_version = excluded.plan_version, effective_from = excluded.effective_from, \
             status = excluded.status, grant_origin = excluded.grant_origin, \
             spec_origin = excluded.spec_origin, updated_by = excluded.updated_by, \
             updated_at = excluded.updated_at",
        )
        .bind(&work.work_id)
        .bind(&work.agent_id)
        .bind(&work.family)
        .bind(&work.spec)
        .bind(work.catalog_version)
        .bind(work.plan_version)
        .bind(&work.effective_from)
        .bind(&work.status)
        .bind(&work.grant_origin)
        .bind(&work.spec_origin)
        .bind(&work.updated_by)
        .bind(&work.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert standing work"))?;
        Ok(())
    }

    async fn get_standing_work(&self, work_id: &str) -> StoreResult<Option<StandingWork>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {STANDING_WORK_COLUMNS} FROM standing_work WHERE work_id = ?1"
        )))
        .bind(work_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select standing work"))?;
        row.as_ref().map(standing_work_from_row).transpose()
    }

    async fn list_standing_work(&self, agent_id: &str) -> StoreResult<Vec<StandingWork>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {STANDING_WORK_COLUMNS} FROM standing_work WHERE agent_id = ?1 \
             ORDER BY family"
        )))
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list standing work"))?;
        rows.iter().map(standing_work_from_row).collect()
    }

    async fn list_effective_standing_work(&self) -> StoreResult<Vec<StandingWork>> {
        // 只扫在跑的：已撤回/已取代是审计历史，不是要派下去的期望。
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {STANDING_WORK_COLUMNS} FROM standing_work \
             WHERE status IN ('active', 'paused') ORDER BY agent_id, work_id"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list effective standing work"))?;
        rows.iter().map(standing_work_from_row).collect()
    }

    async fn save_standing_work_basis(
        &self,
        work_id: &str,
        basis: &wist_contracts::work::SelectionBasis,
        updated_at: &str,
    ) -> StoreResult<()> {
        if let Err(detail) = basis.validate() {
            return Err(StoreReason::Conflict
                .to_err()
                .with_detail(format!("invalid selection basis: {detail}")));
        }
        let basis_json = serde_json::to_string(basis)
            .source_err(StoreReason::Json, "serialize selection basis")?;
        sqlx::query(
            "INSERT INTO standing_work_selection_basis (work_id, basis_json, updated_at) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT (work_id) DO UPDATE SET basis_json = excluded.basis_json, \
             updated_at = excluded.updated_at",
        )
        .bind(work_id)
        .bind(basis_json)
        .bind(updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert standing work selection basis"))?;
        Ok(())
    }

    async fn get_standing_work_basis(
        &self,
        work_id: &str,
    ) -> StoreResult<Option<wist_contracts::work::SelectionBasis>> {
        let raw: Option<String> = sqlx::query_scalar(
            "SELECT basis_json FROM standing_work_selection_basis WHERE work_id = ?1",
        )
        .bind(work_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select standing work selection basis"))?;
        raw.as_deref()
            .map(|json| {
                serde_json::from_str(json)
                    .source_err(StoreReason::Json, "parse standing work selection basis")
            })
            .transpose()
    }

    async fn get_collection_settings(&self) -> StoreResult<Option<StoredCollectionSettings>> {
        let row = sqlx::query(
            "SELECT setting_id, auto_baseline_enabled, updated_by, updated_at \
             FROM collection_settings WHERE setting_id = ?1",
        )
        .bind(DEFAULT_COLLECTION_SETTINGS_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select collection settings"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        use sqlx::Row;
        let enabled: i64 = row
            .try_get("auto_baseline_enabled")
            .map_err(|err| sql_error(err, "read collection settings auto_baseline_enabled"))?;
        Ok(Some(StoredCollectionSettings {
            setting_id: row
                .try_get("setting_id")
                .map_err(|err| sql_error(err, "read collection settings setting_id"))?,
            auto_baseline_enabled: enabled != 0,
            updated_by: row
                .try_get("updated_by")
                .map_err(|err| sql_error(err, "read collection settings updated_by"))?,
            updated_at: row
                .try_get("updated_at")
                .map_err(|err| sql_error(err, "read collection settings updated_at"))?,
        }))
    }

    async fn save_collection_settings(
        &self,
        settings: &StoredCollectionSettings,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO collection_settings \
             (setting_id, auto_baseline_enabled, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (setting_id) DO UPDATE SET \
             auto_baseline_enabled = excluded.auto_baseline_enabled, \
             updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        )
        .bind(DEFAULT_COLLECTION_SETTINGS_ID)
        .bind(if settings.auto_baseline_enabled {
            1_i64
        } else {
            0_i64
        })
        .bind(&settings.updated_by)
        .bind(&settings.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert collection settings"))?;
        Ok(())
    }

    async fn get_exposure_settings(&self) -> StoreResult<Option<StoredExposureSettings>> {
        let row = sqlx::query(
            "SELECT setting_id, network_level, updated_by, updated_at \
             FROM exposure_settings WHERE setting_id = ?1",
        )
        .bind(DEFAULT_EXPOSURE_SETTINGS_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select exposure settings"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let level: i64 = row
            .try_get("network_level")
            .map_err(|err| sql_error(err, "read exposure settings network_level"))?;
        let network_level = u8::try_from(level)
            .ok()
            .filter(|value| *value <= crate::infra::MAX_EXPOSURE_NETWORK_LEVEL)
            .ok_or_else(|| sql_error(level, "exposure settings network_level out of range"))?;
        Ok(Some(StoredExposureSettings {
            setting_id: row
                .try_get("setting_id")
                .map_err(|err| sql_error(err, "read exposure settings setting_id"))?,
            network_level,
            updated_by: row
                .try_get("updated_by")
                .map_err(|err| sql_error(err, "read exposure settings updated_by"))?,
            updated_at: row
                .try_get("updated_at")
                .map_err(|err| sql_error(err, "read exposure settings updated_at"))?,
        }))
    }

    async fn save_exposure_settings(&self, settings: &StoredExposureSettings) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO exposure_settings \
             (setting_id, network_level, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (setting_id) DO UPDATE SET \
             network_level = excluded.network_level, \
             updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        )
        .bind(DEFAULT_EXPOSURE_SETTINGS_ID)
        .bind(i64::from(settings.network_level))
        .bind(&settings.updated_by)
        .bind(&settings.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert exposure settings"))?;
        Ok(())
    }

    async fn clear_exposure_settings(&self) -> StoreResult<()> {
        sqlx::query("DELETE FROM exposure_settings WHERE setting_id = ?1")
            .bind(DEFAULT_EXPOSURE_SETTINGS_ID)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "delete exposure settings"))?;
        Ok(())
    }

    async fn get_light_settings(&self) -> StoreResult<Option<StoredLightSettings>> {
        let row = sqlx::query(
            "SELECT setting_id, enabled, updated_by, updated_at \
             FROM light_settings WHERE setting_id = ?1",
        )
        .bind(DEFAULT_LIGHT_SETTINGS_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select light settings"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let enabled: i64 = row
            .try_get("enabled")
            .map_err(|err| sql_error(err, "read light settings enabled"))?;
        Ok(Some(StoredLightSettings {
            setting_id: row
                .try_get("setting_id")
                .map_err(|err| sql_error(err, "read light settings setting_id"))?,
            enabled: enabled != 0,
            updated_by: row
                .try_get("updated_by")
                .map_err(|err| sql_error(err, "read light settings updated_by"))?,
            updated_at: row
                .try_get("updated_at")
                .map_err(|err| sql_error(err, "read light settings updated_at"))?,
        }))
    }

    async fn save_light_settings(&self, settings: &StoredLightSettings) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO light_settings \
             (setting_id, enabled, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (setting_id) DO UPDATE SET \
             enabled = excluded.enabled, \
             updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        )
        .bind(&settings.setting_id)
        .bind(if settings.enabled { 1_i64 } else { 0_i64 })
        .bind(&settings.updated_by)
        .bind(&settings.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert light settings"))?;
        Ok(())
    }

    async fn list_sensitivity_tenant_overrides(
        &self,
    ) -> StoreResult<Vec<StoredSensitivityTenantOverride>> {
        let rows = sqlx::query(
            "SELECT content_kind, min_tier, updated_by, updated_at \
             FROM sensitivity_tenant_override ORDER BY content_kind",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list sensitivity tenant overrides"))?;
        rows.iter()
            .map(|row| {
                Ok(StoredSensitivityTenantOverride {
                    content_kind: row
                        .try_get("content_kind")
                        .map_err(|err| sql_error(err, "read sensitivity override content_kind"))?,
                    min_tier: row
                        .try_get("min_tier")
                        .map_err(|err| sql_error(err, "read sensitivity override min_tier"))?,
                    updated_by: row
                        .try_get("updated_by")
                        .map_err(|err| sql_error(err, "read sensitivity override updated_by"))?,
                    updated_at: row
                        .try_get("updated_at")
                        .map_err(|err| sql_error(err, "read sensitivity override updated_at"))?,
                })
            })
            .collect()
    }

    async fn save_sensitivity_tenant_override(
        &self,
        row: &StoredSensitivityTenantOverride,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO sensitivity_tenant_override \
             (content_kind, min_tier, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (content_kind) DO UPDATE SET \
             min_tier = excluded.min_tier, updated_by = excluded.updated_by, \
             updated_at = excluded.updated_at",
        )
        .bind(&row.content_kind)
        .bind(&row.min_tier)
        .bind(&row.updated_by)
        .bind(&row.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert sensitivity tenant override"))?;
        Ok(())
    }

    async fn save_one_shot_work(&self, work: &StoredOneShotWork) -> StoreResult<()> {
        let item = &work.work;
        let completed_steps =
            serialize_json_array(&item.completed_steps, "encode one-shot completed steps")?;
        sqlx::query(
            "INSERT INTO one_shot_work (work_id, agent_id, action, spec, scheduled_at, \
             deadline_at, timeout_seconds, interruptible, status, paused_at, pre_pause_status, \
             paused_total_seconds, current_step, completed_steps, attempt, issued_by, issued_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17) \
             ON CONFLICT (work_id) DO UPDATE SET agent_id = excluded.agent_id, \
             action = excluded.action, spec = excluded.spec, \
             scheduled_at = excluded.scheduled_at, deadline_at = excluded.deadline_at, \
             timeout_seconds = excluded.timeout_seconds, \
             interruptible = excluded.interruptible, status = excluded.status, \
             paused_at = excluded.paused_at, \
             pre_pause_status = excluded.pre_pause_status, \
             paused_total_seconds = excluded.paused_total_seconds, \
             current_step = excluded.current_step, \
             completed_steps = excluded.completed_steps, attempt = excluded.attempt, \
             issued_by = excluded.issued_by, issued_at = excluded.issued_at",
        )
        .bind(&item.work_id)
        .bind(&item.agent_id)
        .bind(&item.action)
        .bind(&item.spec)
        .bind(&item.scheduled_at)
        .bind(&item.deadline_at)
        .bind(item.timeout_seconds)
        .bind(item.interruptible)
        .bind(&item.status)
        .bind(&item.paused_at)
        .bind(&work.pre_pause_status)
        .bind(item.paused_total_seconds)
        .bind(&item.current_step)
        .bind(&completed_steps)
        .bind(item.attempt)
        .bind(&item.issued_by)
        .bind(&item.issued_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert one-shot work"))?;
        Ok(())
    }

    async fn get_one_shot_work(&self, work_id: &str) -> StoreResult<Option<StoredOneShotWork>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ONE_SHOT_WORK_COLUMNS} FROM one_shot_work WHERE work_id = ?1"
        )))
        .bind(work_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select one-shot work"))?;
        row.as_ref().map(one_shot_work_from_row).transpose()
    }

    async fn list_one_shot_work(&self, agent_id: &str) -> StoreResult<Vec<StoredOneShotWork>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ONE_SHOT_WORK_COLUMNS} FROM one_shot_work WHERE agent_id = ?1 \
             ORDER BY issued_at"
        )))
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list one-shot work"))?;
        rows.iter().map(one_shot_work_from_row).collect()
    }

    async fn list_outstanding_one_shot_work(&self) -> StoreResult<Vec<StoredOneShotWork>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ONE_SHOT_WORK_COLUMNS} FROM one_shot_work \
             WHERE status NOT IN ({}) ORDER BY issued_at",
            one_shot_terminal_status_sql()
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list outstanding one-shot work"))?;
        rows.iter().map(one_shot_work_from_row).collect()
    }

    async fn terminate_outstanding_one_shot_work(
        &self,
        work_id: &str,
        status: &str,
    ) -> StoreResult<bool> {
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE one_shot_work SET status = ?2, paused_at = NULL, pre_pause_status = NULL \
             WHERE work_id = ?1 AND status NOT IN ({})",
            one_shot_terminal_status_sql()
        )))
        .bind(work_id)
        .bind(status)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "terminate one-shot work"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn upsert_work_ack(&self, ack: &StoredWorkAck) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO work_ack (work_id, agent_id, work_kind, plan_version, acknowledged_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (work_id) DO UPDATE SET agent_id = excluded.agent_id, \
             work_kind = excluded.work_kind, plan_version = excluded.plan_version, \
             acknowledged_at = excluded.acknowledged_at",
        )
        .bind(&ack.work_id)
        .bind(&ack.agent_id)
        .bind(&ack.work_kind)
        .bind(ack.plan_version)
        .bind(&ack.acknowledged_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert work ack"))?;
        Ok(())
    }

    async fn get_work_ack(&self, work_id: &str) -> StoreResult<Option<StoredWorkAck>> {
        let row = sqlx::query(
            "SELECT work_id, agent_id, work_kind, plan_version, acknowledged_at \
             FROM work_ack WHERE work_id = ?1",
        )
        .bind(work_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select work ack"))?;
        row.as_ref()
            .map(|row| {
                Ok(StoredWorkAck {
                    work_id: column!(row, "work_id"),
                    agent_id: column!(row, "agent_id"),
                    work_kind: column!(row, "work_kind"),
                    plan_version: column!(row, "plan_version"),
                    acknowledged_at: column!(row, "acknowledged_at"),
                })
            })
            .transpose()
    }

    async fn upsert_work_result(&self, result: &StoredWorkResult) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_work_result (work_id, agent_id, status, detail, reported_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (work_id) DO UPDATE SET agent_id = excluded.agent_id, \
             status = excluded.status, detail = excluded.detail, \
             reported_at = excluded.reported_at",
        )
        .bind(&result.work_id)
        .bind(&result.agent_id)
        .bind(&result.status)
        .bind(&result.detail)
        .bind(&result.reported_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert work result"))?;
        Ok(())
    }

    async fn get_work_result(&self, work_id: &str) -> StoreResult<Option<StoredWorkResult>> {
        let row = sqlx::query(
            "SELECT work_id, agent_id, status, detail, reported_at \
             FROM agent_work_result WHERE work_id = ?1",
        )
        .bind(work_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select work result"))?;
        row.as_ref()
            .map(|row| {
                Ok(StoredWorkResult {
                    work_id: column!(row, "work_id"),
                    agent_id: column!(row, "agent_id"),
                    status: column!(row, "status"),
                    detail: column!(row, "detail"),
                    reported_at: column!(row, "reported_at"),
                })
            })
            .transpose()
    }

    async fn next_work_sequence(&self, agent_id: &str, updated_at: &str) -> StoreResult<i64> {
        // 用 RETURNING 一次完成「读-改-写」：序号是漂移判定的依据，
        // 分两次查会在两次查询之间给并发留出「两方拿到同一个号」的缝。
        let sequence: i64 = sqlx::query_scalar(
            "INSERT INTO agent_work_sequence (agent_id, sequence, updated_at) \
             VALUES (?1, 1, ?2) \
             ON CONFLICT (agent_id) DO UPDATE SET sequence = sequence + 1, \
             updated_at = excluded.updated_at \
             RETURNING sequence",
        )
        .bind(agent_id)
        .bind(updated_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|err| sql_error(err, "bump work sequence"))?;
        Ok(sequence)
    }

    async fn work_sequence(&self, agent_id: &str) -> StoreResult<i64> {
        let sequence: Option<i64> =
            sqlx::query_scalar("SELECT sequence FROM agent_work_sequence WHERE agent_id = ?1")
                .bind(agent_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| sql_error(err, "select work sequence"))?;
        Ok(sequence.unwrap_or(0))
    }

    async fn get_agent_metrics_labels(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentMetricsLabels>> {
        let row = sqlx::query(
            "SELECT agent_id, overrides_json, revision, updated_at, updated_by \
             FROM agent_metrics_labels WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent metrics labels"))?;
        row.map(|row| {
            let text: String = column!(row, "overrides_json");
            let overrides = serde_json::from_str(&text).map_err(|err| {
                StoreReason::Sql
                    .to_err()
                    .with_detail(format!("decode agent metrics labels overrides: {err}"))
            })?;
            Ok(StoredAgentMetricsLabels {
                agent_id: column!(row, "agent_id"),
                overrides,
                revision: column!(row, "revision"),
                updated_at: column!(row, "updated_at"),
                updated_by: column!(row, "updated_by"),
            })
        })
        .transpose()
    }

    async fn upsert_agent_metrics_labels(
        &self,
        labels: &StoredAgentMetricsLabels,
    ) -> StoreResult<()> {
        let overrides_json = serde_json::to_string(&labels.overrides).map_err(|err| {
            StoreReason::Sql
                .to_err()
                .with_detail(format!("encode agent metrics labels overrides: {err}"))
        })?;
        sqlx::query(
            "INSERT INTO agent_metrics_labels (agent_id, overrides_json, revision, updated_at, \
             updated_by) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (agent_id) DO UPDATE SET overrides_json = excluded.overrides_json, \
             revision = excluded.revision, updated_at = excluded.updated_at, \
             updated_by = excluded.updated_by",
        )
        .bind(&labels.agent_id)
        .bind(overrides_json)
        .bind(labels.revision)
        .bind(&labels.updated_at)
        .bind(&labels.updated_by)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent metrics labels"))?;
        Ok(())
    }

    async fn get_agent_flow_interface(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<StoredAgentFlowInterface>> {
        let row = sqlx::query(
            "SELECT agent_id, ifname, updated_at, updated_by \
             FROM agent_flow_interface WHERE agent_id = ?1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select agent flow interface"))?;
        match row {
            Some(row) => Ok(Some(StoredAgentFlowInterface {
                agent_id: column!(row, "agent_id"),
                ifname: column!(row, "ifname"),
                updated_at: column!(row, "updated_at"),
                updated_by: column!(row, "updated_by"),
            })),
            None => Ok(None),
        }
    }

    async fn upsert_agent_flow_interface(
        &self,
        record: &StoredAgentFlowInterface,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_flow_interface (agent_id, ifname, updated_at, updated_by) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (agent_id) DO UPDATE SET ifname = excluded.ifname, \
             updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        )
        .bind(&record.agent_id)
        .bind(&record.ifname)
        .bind(&record.updated_at)
        .bind(&record.updated_by)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert agent flow interface"))?;
        Ok(())
    }

    async fn delete_agent_flow_interface(&self, agent_id: &str) -> StoreResult<bool> {
        let result = sqlx::query("DELETE FROM agent_flow_interface WHERE agent_id = ?1")
            .bind(agent_id)
            .execute(&self.pool)
            .await
            .map_err(|err| sql_error(err, "delete agent flow interface"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn save_rollout_plan(&self, plan: &StoredRolloutPlan) -> StoreResult<()> {
        let phases_json = serialize_json_array(&plan.phases, "encode rollout plan phases")?;
        sqlx::query(
            "INSERT INTO rollout_plan (plan_id, action, spec, deadline_at, timeout_seconds, \
             phases_json, batch_size, current_phase, status, created_by, created_at, \
             approved_by, approved_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT (plan_id) DO UPDATE SET action = excluded.action, \
             spec = excluded.spec, deadline_at = excluded.deadline_at, \
             timeout_seconds = excluded.timeout_seconds, phases_json = excluded.phases_json, \
             batch_size = excluded.batch_size, current_phase = excluded.current_phase, \
             status = excluded.status, approved_by = excluded.approved_by, \
             approved_at = excluded.approved_at",
        )
        .bind(&plan.plan_id)
        .bind(&plan.action)
        .bind(&plan.spec)
        .bind(&plan.deadline_at)
        .bind(plan.timeout_seconds)
        .bind(&phases_json)
        .bind(plan.batch_size)
        .bind(plan.current_phase)
        .bind(&plan.status)
        .bind(&plan.created_by)
        .bind(&plan.created_at)
        .bind(&plan.approved_by)
        .bind(&plan.approved_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert rollout plan"))?;
        Ok(())
    }

    async fn get_rollout_plan(&self, plan_id: &str) -> StoreResult<Option<StoredRolloutPlan>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ROLLOUT_PLAN_COLUMNS} FROM rollout_plan WHERE plan_id = ?1"
        )))
        .bind(plan_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select rollout plan"))?;
        row.as_ref().map(rollout_plan_from_row).transpose()
    }

    async fn list_rollout_plans(&self) -> StoreResult<Vec<StoredRolloutPlan>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ROLLOUT_PLAN_COLUMNS} FROM rollout_plan ORDER BY created_at DESC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list rollout plans"))?;
        rows.iter().map(rollout_plan_from_row).collect()
    }

    async fn upsert_rollout_plan_entry(&self, entry: &StoredRolloutPlanEntry) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO rollout_plan_entry (plan_id, target_id, work_id, status, detail, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (plan_id, target_id) DO UPDATE SET work_id = excluded.work_id, \
             status = excluded.status, detail = excluded.detail, updated_at = excluded.updated_at",
        )
        .bind(&entry.plan_id)
        .bind(&entry.target_id)
        .bind(&entry.work_id)
        .bind(&entry.status)
        .bind(&entry.detail)
        .bind(&entry.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert rollout plan entry"))?;
        Ok(())
    }

    async fn list_rollout_plan_entries(
        &self,
        plan_id: &str,
    ) -> StoreResult<Vec<StoredRolloutPlanEntry>> {
        let rows = sqlx::query(
            "SELECT plan_id, target_id, work_id, status, detail, updated_at \
             FROM rollout_plan_entry WHERE plan_id = ?1 ORDER BY target_id",
        )
        .bind(plan_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list rollout plan entries"))?;
        rows.iter().map(rollout_plan_entry_from_row).collect()
    }

    async fn find_rollout_plan_entry_by_work(
        &self,
        work_id: &str,
    ) -> StoreResult<Option<StoredRolloutPlanEntry>> {
        let row = sqlx::query(
            "SELECT plan_id, target_id, work_id, status, detail, updated_at \
             FROM rollout_plan_entry WHERE work_id = ?1",
        )
        .bind(work_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "find rollout plan entry by work"))?;
        row.as_ref().map(rollout_plan_entry_from_row).transpose()
    }

    // ── 知识库内容包（设计 §6.1）──

    async fn upsert_knowledge_package(&self, package: &StoredKnowledgePackage) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO knowledge_package (package_id, source, package_sha256, version, \
             catalog_version, template_version, policy_version, purpose_version, parser_abi, \
             signed_by, cached_path, created_by, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT (package_id) DO UPDATE SET source = excluded.source, \
             package_sha256 = excluded.package_sha256, version = excluded.version, \
             catalog_version = excluded.catalog_version, \
             template_version = excluded.template_version, \
             policy_version = excluded.policy_version, \
             purpose_version = excluded.purpose_version, parser_abi = excluded.parser_abi, \
             signed_by = excluded.signed_by, cached_path = excluded.cached_path, \
             created_by = excluded.created_by, created_at = excluded.created_at",
        )
        .bind(&package.package_id)
        .bind(&package.source)
        .bind(&package.package_sha256)
        .bind(&package.version)
        .bind(package.catalog_version)
        .bind(package.template_version)
        .bind(package.policy_version)
        .bind(package.purpose_version)
        .bind(package.parser_abi)
        .bind(&package.signed_by)
        .bind(&package.cached_path)
        .bind(&package.created_by)
        .bind(&package.created_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert knowledge package"))?;
        Ok(())
    }

    async fn knowledge_package(
        &self,
        package_id: &str,
    ) -> StoreResult<Option<StoredKnowledgePackage>> {
        let row = sqlx::query(
            "SELECT package_id, source, package_sha256, version, catalog_version, \
             template_version, policy_version, purpose_version, parser_abi, signed_by, \
             cached_path, created_by, created_at \
             FROM knowledge_package WHERE package_id = ?1",
        )
        .bind(package_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select knowledge package"))?;
        row.as_ref().map(knowledge_package_from_row).transpose()
    }

    async fn list_knowledge_packages(&self) -> StoreResult<Vec<StoredKnowledgePackage>> {
        let rows = sqlx::query(
            "SELECT package_id, source, package_sha256, version, catalog_version, \
             template_version, policy_version, purpose_version, parser_abi, signed_by, \
             cached_path, created_by, created_at \
             FROM knowledge_package ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list knowledge packages"))?;
        let mut packages = Vec::with_capacity(rows.len());
        for row in rows {
            packages.push(knowledge_package_from_row(&row)?);
        }
        Ok(packages)
    }

    async fn knowledge_active(&self) -> StoreResult<Option<StoredKnowledgeActive>> {
        let row = sqlx::query(
            "SELECT package_id, generation, activated_by, activated_at \
             FROM knowledge_active WHERE setting_id = ?1",
        )
        .bind(DEFAULT_KNOWLEDGE_SETTING_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select active knowledge"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(StoredKnowledgeActive {
            package_id: column!(row, "package_id"),
            generation: column!(row, "generation"),
            activated_by: column!(row, "activated_by"),
            activated_at: column!(row, "activated_at"),
        }))
    }

    async fn activate_knowledge(
        &self,
        activation: &KnowledgeActivation<'_>,
    ) -> StoreResult<StoredKnowledgeActive> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin activate knowledge"))?;
        // 世代号在上一版基础上 +1：必须**单调**，否则"哪一代算的"会重复、归因就失真。
        // 同时读出上一版包 id —— 它是审计里的 `from_package`。
        let previous: Option<(i64, String)> = sqlx::query_as(
            "SELECT generation, package_id FROM knowledge_active WHERE setting_id = ?1",
        )
        .bind(DEFAULT_KNOWLEDGE_SETTING_ID)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "select knowledge generation"))?;
        let (generation, from_package) = match previous {
            Some((generation, package_id)) => (generation + 1, Some(package_id)),
            None => (1, None),
        };
        sqlx::query(
            "INSERT INTO knowledge_active (setting_id, package_id, generation, activated_by, \
             activated_at) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (setting_id) DO UPDATE SET package_id = excluded.package_id, \
             generation = excluded.generation, activated_by = excluded.activated_by, \
             activated_at = excluded.activated_at",
        )
        .bind(DEFAULT_KNOWLEDGE_SETTING_ID)
        .bind(activation.package_id)
        .bind(generation)
        .bind(activation.requested_by)
        .bind(activation.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "activate knowledge"))?;
        sqlx::query(
            "INSERT INTO knowledge_activation_log (from_package, to_package, generation, reason, \
             requested_by, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(from_package)
        .bind(activation.package_id)
        .bind(generation)
        .bind(activation.reason)
        .bind(activation.requested_by)
        .bind(activation.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "log knowledge activation"))?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit activate knowledge"))?;
        Ok(StoredKnowledgeActive {
            package_id: activation.package_id.to_string(),
            generation,
            activated_by: activation.requested_by.to_string(),
            activated_at: activation.created_at.to_string(),
        })
    }

    async fn list_knowledge_activations(
        &self,
        limit: u64,
    ) -> StoreResult<Vec<StoredKnowledgeActivation>> {
        let rows = sqlx::query(
            "SELECT from_package, to_package, generation, reason, requested_by, created_at \
             FROM knowledge_activation_log ORDER BY id DESC LIMIT ?1",
        )
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list knowledge activations"))?;
        let mut activations = Vec::with_capacity(rows.len());
        for row in rows {
            activations.push(StoredKnowledgeActivation {
                from_package: column!(row, "from_package"),
                to_package: column!(row, "to_package"),
                generation: column!(row, "generation"),
                reason: column!(row, "reason"),
                requested_by: column!(row, "requested_by"),
                created_at: column!(row, "created_at"),
            });
        }
        Ok(activations)
    }

    // ── 端点安全基线内容包（B2）──

    async fn upsert_baseline_package(&self, package: &StoredBaselinePackage) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO baseline_package (package_id, source, package_sha256, \
             package_version, manifest_json, signed_by, cached_path, created_by, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (package_id) DO UPDATE SET source = excluded.source, \
             package_sha256 = excluded.package_sha256, \
             package_version = excluded.package_version, \
             manifest_json = excluded.manifest_json, signed_by = excluded.signed_by, \
             cached_path = excluded.cached_path, created_by = excluded.created_by, \
             created_at = excluded.created_at",
        )
        .bind(&package.package_id)
        .bind(&package.source)
        .bind(&package.package_sha256)
        .bind(&package.package_version)
        .bind(&package.manifest_json)
        .bind(&package.signed_by)
        .bind(&package.cached_path)
        .bind(&package.created_by)
        .bind(&package.created_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert baseline package"))?;
        Ok(())
    }

    async fn baseline_package(
        &self,
        package_id: &str,
    ) -> StoreResult<Option<StoredBaselinePackage>> {
        let row = sqlx::query(
            "SELECT package_id, source, package_sha256, package_version, manifest_json, \
             signed_by, cached_path, created_by, created_at \
             FROM baseline_package WHERE package_id = ?1",
        )
        .bind(package_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select baseline package"))?;
        row.as_ref().map(baseline_package_from_row).transpose()
    }

    async fn list_baseline_packages(&self) -> StoreResult<Vec<StoredBaselinePackage>> {
        let rows = sqlx::query(
            "SELECT package_id, source, package_sha256, package_version, manifest_json, \
             signed_by, cached_path, created_by, created_at \
             FROM baseline_package ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list baseline packages"))?;
        let mut packages = Vec::with_capacity(rows.len());
        for row in rows {
            packages.push(baseline_package_from_row(&row)?);
        }
        Ok(packages)
    }

    async fn baseline_active(&self) -> StoreResult<Option<StoredBaselineActive>> {
        let row = sqlx::query(
            "SELECT package_id, generation, activated_by, activated_at \
             FROM baseline_active WHERE setting_id = ?1",
        )
        .bind(DEFAULT_BASELINE_SETTING_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select active baseline"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(StoredBaselineActive {
            package_id: column!(row, "package_id"),
            generation: column!(row, "generation"),
            activated_by: column!(row, "activated_by"),
            activated_at: column!(row, "activated_at"),
        }))
    }

    async fn activate_baseline(
        &self,
        activation: &BaselineActivation<'_>,
    ) -> StoreResult<StoredBaselineActive> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| sql_error(err, "begin activate baseline"))?;
        let previous: Option<(i64, String)> = sqlx::query_as(
            "SELECT generation, package_id FROM baseline_active WHERE setting_id = ?1",
        )
        .bind(DEFAULT_BASELINE_SETTING_ID)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "select baseline generation"))?;
        let (generation, from_package) = match previous {
            Some((generation, package_id)) => (generation + 1, Some(package_id)),
            None => (1, None),
        };
        sqlx::query(
            "INSERT INTO baseline_active (setting_id, package_id, generation, activated_by, \
             activated_at) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (setting_id) DO UPDATE SET package_id = excluded.package_id, \
             generation = excluded.generation, activated_by = excluded.activated_by, \
             activated_at = excluded.activated_at",
        )
        .bind(DEFAULT_BASELINE_SETTING_ID)
        .bind(activation.package_id)
        .bind(generation)
        .bind(activation.requested_by)
        .bind(activation.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "activate baseline"))?;
        sqlx::query(
            "INSERT INTO baseline_activation_log (from_package, to_package, generation, reason, \
             requested_by, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(from_package)
        .bind(activation.package_id)
        .bind(generation)
        .bind(activation.reason)
        .bind(activation.requested_by)
        .bind(activation.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| sql_error(err, "log baseline activation"))?;
        tx.commit()
            .await
            .map_err(|err| sql_error(err, "commit activate baseline"))?;
        Ok(StoredBaselineActive {
            package_id: activation.package_id.to_string(),
            generation,
            activated_by: activation.requested_by.to_string(),
            activated_at: activation.created_at.to_string(),
        })
    }

    async fn baseline_trust_anchor(&self) -> StoreResult<Option<StoredBaselineTrustAnchor>> {
        let row = sqlx::query(
            "SELECT public_key, fingerprint, source, source_ref, added_by, added_at \
             FROM baseline_trust_anchor WHERE anchor_id = ?1",
        )
        .bind(DEFAULT_BASELINE_TRUST_ANCHOR_ID)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| sql_error(err, "select baseline trust anchor"))?;
        row.as_ref().map(baseline_trust_anchor_from_row).transpose()
    }

    async fn upsert_baseline_trust_anchor(
        &self,
        anchor: &StoredBaselineTrustAnchor,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO baseline_trust_anchor (anchor_id, public_key, fingerprint, source, \
             source_ref, added_by, added_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (anchor_id) DO UPDATE SET public_key = excluded.public_key, \
             fingerprint = excluded.fingerprint, source = excluded.source, \
             source_ref = excluded.source_ref, added_by = excluded.added_by, \
             added_at = excluded.added_at",
        )
        .bind(DEFAULT_BASELINE_TRUST_ANCHOR_ID)
        .bind(&anchor.public_key)
        .bind(&anchor.fingerprint)
        .bind(&anchor.source)
        .bind(&anchor.source_ref)
        .bind(&anchor.added_by)
        .bind(&anchor.added_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert baseline trust anchor"))?;
        Ok(())
    }

    async fn upsert_baseline_status(&self, status: &StoredBaselineStatus) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO agent_baseline_status (agent_id, baseline_id, version, state, reason, \
             steps_json, observed_json, tool_version, applied_at, observed_at, backup_ref, \
             updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT (agent_id, baseline_id) DO UPDATE SET version = excluded.version, \
             state = excluded.state, reason = excluded.reason, steps_json = excluded.steps_json, \
             observed_json = excluded.observed_json, tool_version = excluded.tool_version, \
             applied_at = excluded.applied_at, observed_at = excluded.observed_at, \
             backup_ref = excluded.backup_ref, updated_at = excluded.updated_at",
        )
        .bind(&status.agent_id)
        .bind(&status.baseline_id)
        .bind(&status.version)
        .bind(&status.state)
        .bind(&status.reason)
        .bind(&status.steps_json)
        .bind(&status.observed_json)
        .bind(&status.tool_version)
        .bind(&status.applied_at)
        .bind(&status.observed_at)
        .bind(&status.backup_ref)
        .bind(&status.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "upsert baseline status"))?;
        Ok(())
    }

    async fn list_baseline_statuses(
        &self,
        baseline_id: Option<&str>,
    ) -> StoreResult<Vec<StoredBaselineStatus>> {
        let rows = sqlx::query(
            "SELECT agent_id, baseline_id, version, state, reason, steps_json, observed_json, \
             tool_version, applied_at, observed_at, backup_ref, updated_at \
             FROM agent_baseline_status \
             WHERE (?1 IS NULL OR baseline_id = ?1) \
             ORDER BY updated_at DESC, agent_id ASC",
        )
        .bind(baseline_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list baseline statuses"))?;
        let mut statuses = Vec::with_capacity(rows.len());
        for row in rows {
            statuses.push(baseline_status_from_row(&row)?);
        }
        Ok(statuses)
    }

    async fn append_baseline_event(&self, event: &StoredBaselineEvent) -> StoreResult<i64> {
        let result = sqlx::query(
            "INSERT INTO agent_baseline_event (agent_id, baseline_id, version, state, reason, \
             steps_json, observed_json, observed_at, received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&event.agent_id)
        .bind(&event.baseline_id)
        .bind(&event.version)
        .bind(&event.state)
        .bind(&event.reason)
        .bind(&event.steps_json)
        .bind(&event.observed_json)
        .bind(&event.observed_at)
        .bind(&event.received_at)
        .execute(&self.pool)
        .await
        .map_err(|err| sql_error(err, "append baseline event"))?;
        Ok(result.last_insert_rowid())
    }

    async fn list_baseline_events(
        &self,
        agent_id: Option<&str>,
        baseline_id: Option<&str>,
        limit: u64,
    ) -> StoreResult<Vec<StoredBaselineEvent>> {
        let rows = sqlx::query(
            "SELECT id, agent_id, baseline_id, version, state, reason, steps_json, \
             observed_json, observed_at, received_at \
             FROM agent_baseline_event \
             WHERE (?1 IS NULL OR agent_id = ?1) AND (?2 IS NULL OR baseline_id = ?2) \
             ORDER BY id DESC LIMIT ?3",
        )
        .bind(agent_id)
        .bind(baseline_id)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list baseline events"))?;
        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            events.push(baseline_event_from_row(&row)?);
        }
        Ok(events)
    }

    async fn list_baseline_activations(
        &self,
        limit: u64,
    ) -> StoreResult<Vec<StoredBaselineActivation>> {
        let rows = sqlx::query(
            "SELECT from_package, to_package, generation, reason, requested_by, created_at \
             FROM baseline_activation_log ORDER BY id DESC LIMIT ?1",
        )
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "list baseline activations"))?;
        let mut activations = Vec::with_capacity(rows.len());
        for row in rows {
            activations.push(StoredBaselineActivation {
                from_package: column!(row, "from_package"),
                to_package: column!(row, "to_package"),
                generation: column!(row, "generation"),
                reason: column!(row, "reason"),
                requested_by: column!(row, "requested_by"),
                created_at: column!(row, "created_at"),
            });
        }
        Ok(activations)
    }

    async fn standing_work_catalog_versions(&self) -> StoreResult<Vec<(i64, u64)>> {
        // 只数**在跑**的（active / paused）：superseded / revoked 是历史事实，
        // 把它们算进来会让“还有多少锁在旧版”看着永远清不完。
        let rows = sqlx::query_as::<_, (i64, i64)>(
            "SELECT catalog_version, COUNT(*) FROM standing_work \
             WHERE status IN ('active', 'paused') GROUP BY catalog_version \
             ORDER BY catalog_version",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|err| sql_error(err, "count standing work catalog versions"))?;
        Ok(rows
            .into_iter()
            .map(|(version, count)| (version, count.max(0) as u64))
            .collect())
    }
}

/// 列清单单独提出来：读单行与读全表必须选同一组列，
/// 两处各写一遍迟早会漏掉新列（而漏掉的列在那个查询里静默变成默认值）。
const STANDING_WORK_COLUMNS: &str = "work_id, agent_id, family, spec, catalog_version, \
     plan_version, effective_from, status, grant_origin, spec_origin, updated_by, updated_at";

const ONE_SHOT_WORK_COLUMNS: &str = "work_id, agent_id, action, spec, scheduled_at, deadline_at, \
     timeout_seconds, interruptible, status, paused_at, pre_pause_status, paused_total_seconds, \
     current_step, completed_steps, attempt, issued_by, issued_at";

const HARVEST_ONE_SHOT_COLUMNS: &str = "work_id, worker_id, action, spec, scheduled_at, \
     deadline_at, timeout_seconds, interruptible, status, attempt, issued_by, issued_at";

/// harvest 一次性工作的终态取值拼成 `'a', 'b'`（从契约取，不写死字面量）。
fn harvest_one_shot_terminal_status_sql() -> String {
    wist_api::harvest_work::ONE_SHOT_TERMINAL_STATUSES
        .iter()
        .map(|status| format!("'{status}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// 终态取值拼成 `'a', 'b'`，供 `NOT IN (...)` 用。
///
/// 从契约取（不写死字面量）：它一改，这里跟着改，不会各自漂移。
fn one_shot_terminal_status_sql() -> String {
    wist_contracts::work::ONE_SHOT_TERMINAL_STATUSES
        .iter()
        .map(|status| format!("'{status}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// 灰度发布计划的列清单（读单行与读全表选同一组列）。
const ROLLOUT_PLAN_COLUMNS: &str = "plan_id, action, spec, deadline_at, timeout_seconds, \
     phases_json, batch_size, current_phase, status, created_by, created_at, approved_by, approved_at";

fn rollout_plan_from_row(row: &SqliteRow) -> StoreResult<StoredRolloutPlan> {
    let phases_json: String = column!(row, "phases_json");
    Ok(StoredRolloutPlan {
        plan_id: column!(row, "plan_id"),
        action: column!(row, "action"),
        spec: column!(row, "spec"),
        deadline_at: column!(row, "deadline_at"),
        timeout_seconds: column!(row, "timeout_seconds"),
        phases: deserialize_json_array(&phases_json, "decode rollout plan phases")?,
        batch_size: column!(row, "batch_size"),
        current_phase: column!(row, "current_phase"),
        status: column!(row, "status"),
        created_by: column!(row, "created_by"),
        created_at: column!(row, "created_at"),
        approved_by: column!(row, "approved_by"),
        approved_at: column!(row, "approved_at"),
    })
}

fn rollout_plan_entry_from_row(row: &SqliteRow) -> StoreResult<StoredRolloutPlanEntry> {
    Ok(StoredRolloutPlanEntry {
        plan_id: column!(row, "plan_id"),
        target_id: column!(row, "target_id"),
        work_id: column!(row, "work_id"),
        status: column!(row, "status"),
        detail: column!(row, "detail"),
        updated_at: column!(row, "updated_at"),
    })
}

fn standing_work_from_row(row: &SqliteRow) -> StoreResult<StandingWork> {
    Ok(StandingWork {
        work_id: column!(row, "work_id"),
        agent_id: column!(row, "agent_id"),
        family: column!(row, "family"),
        spec: column!(row, "spec"),
        catalog_version: column!(row, "catalog_version"),
        plan_version: column!(row, "plan_version"),
        effective_from: column!(row, "effective_from"),
        status: column!(row, "status"),
        grant_origin: column!(row, "grant_origin"),
        spec_origin: column!(row, "spec_origin"),
        updated_by: column!(row, "updated_by"),
        updated_at: column!(row, "updated_at"),
    })
}

/// SQLite 没有布尔类型，`interruptible` 存 0/1，读回来时映射。
fn one_shot_work_from_row(row: &SqliteRow) -> StoreResult<StoredOneShotWork> {
    let completed_steps: String = column!(row, "completed_steps");
    Ok(StoredOneShotWork {
        work: OneShotWork {
            work_id: column!(row, "work_id"),
            agent_id: column!(row, "agent_id"),
            action: column!(row, "action"),
            spec: column!(row, "spec"),
            scheduled_at: column!(row, "scheduled_at"),
            deadline_at: column!(row, "deadline_at"),
            timeout_seconds: column!(row, "timeout_seconds"),
            interruptible: column!(row, "interruptible"),
            status: column!(row, "status"),
            paused_at: column!(row, "paused_at"),
            paused_total_seconds: column!(row, "paused_total_seconds"),
            current_step: column!(row, "current_step"),
            completed_steps: deserialize_json_array(
                &completed_steps,
                "read one-shot completed steps",
            )?,
            attempt: column!(row, "attempt"),
            issued_by: column!(row, "issued_by"),
            issued_at: column!(row, "issued_at"),
        },
        pre_pause_status: column!(row, "pre_pause_status"),
    })
}

fn fact_summary_from_row(row: &SqliteRow) -> StoreResult<StoredAgentFactSummary> {
    let process_executables: String = column!(row, "process_executables");
    let packages: String = column!(row, "packages");
    let listen_ports: String = column!(row, "listen_ports");
    let probed_paths: String = column!(row, "probed_paths");
    let present_paths: String = column!(row, "present_paths");
    let network_addresses: String = column!(row, "network_addresses");
    let service_units: String = column!(row, "service_units");
    let container_names: String = column!(row, "container_names");
    Ok(StoredAgentFactSummary {
        agent_id: column!(row, "agent_id"),
        content_digest: column!(row, "content_digest"),
        revision: column!(row, "revision"),
        observed_at: column!(row, "observed_at"),
        os: column!(row, "os"),
        arch: column!(row, "arch"),
        process_count: column!(row, "process_count"),
        process_executables: deserialize_json_array(
            &process_executables,
            "read process executables",
        )?,
        packages: deserialize_json_array(&packages, "read packages")?,
        listen_ports: deserialize_json_array(&listen_ports, "read listen ports")?,
        probed_paths: deserialize_json_array(&probed_paths, "read probed paths")?,
        present_paths: deserialize_json_array(&present_paths, "read present paths")?,
        host_id: column!(row, "host_id"),
        host_name: column!(row, "host_name"),
        network_addresses: deserialize_json_array(&network_addresses, "read network addresses")?,
        service_units: deserialize_json_array(&service_units, "read service units")?,
        container_names: deserialize_json_array(&container_names, "read container names")?,
        received_at: column!(row, "received_at"),
    })
}

/// 队列查询的 SQL（编译期拼接；过滤片段来自闭集，运行期零拼接）。
///
/// 队列态（`queued` / `claimed`）按**先到先执行**升序 —— 页面上一眼看出谁是下一条；
/// 终态按新 → 旧。`acked_at` 是「终态」谓词，具体哪种终态看 `outcome`
/// （`expired` / `superseded` 也写 `acked_at`，但它们不是执行完成）。
macro_rules! queue_sql {
    (list, $filter:literal, $order:literal) => {
        concat!(
            "SELECT command_id, agent_id, kind, params, requested_at_ms, acked_at, outcome, detail, ",
            "requested_by, claimed_at FROM agent_commands ",
            "WHERE (?1 IS NULL OR agent_id = ?1) AND ",
            $filter,
            " ORDER BY requested_at_ms ", $order, ", command_id ", $order, " LIMIT ?2",
        )
    };
    (count, $filter:literal) => {
        concat!(
            "SELECT COUNT(*) FROM agent_commands WHERE (?1 IS NULL OR agent_id = ?1) AND ",
            $filter,
        )
    };
}

fn agent_command_queue_list_sql(state: Option<&str>) -> &'static str {
    match state {
        Some("queued") => {
            queue_sql!(list, "acked_at IS NULL AND claimed_at IS NULL", "ASC")
        }
        Some("claimed") => {
            queue_sql!(list, "acked_at IS NULL AND claimed_at IS NOT NULL", "ASC")
        }
        Some("acked") => queue_sql!(
            list,
            "acked_at IS NOT NULL AND (outcome IS NULL OR outcome NOT IN ('expired', 'superseded'))",
            "DESC"
        ),
        Some("expired") => queue_sql!(list, "outcome = 'expired'", "DESC"),
        Some("superseded") => queue_sql!(list, "outcome = 'superseded'", "DESC"),
        // 缺省 / `all`：不过滤。
        _ => queue_sql!(list, "1 = 1", "DESC"),
    }
}

fn agent_command_queue_count_sql(state: Option<&str>) -> &'static str {
    match state {
        Some("queued") => queue_sql!(count, "acked_at IS NULL AND claimed_at IS NULL"),
        Some("claimed") => queue_sql!(count, "acked_at IS NULL AND claimed_at IS NOT NULL"),
        Some("acked") => queue_sql!(
            count,
            "acked_at IS NOT NULL AND (outcome IS NULL OR outcome NOT IN ('expired', 'superseded'))"
        ),
        Some("expired") => queue_sql!(count, "outcome = 'expired'"),
        Some("superseded") => queue_sql!(count, "outcome = 'superseded'"),
        _ => queue_sql!(count, "1 = 1"),
    }
}

fn agent_command_from_row(row: &SqliteRow) -> StoreResult<StoredAgentCommand> {
    Ok(StoredAgentCommand {
        command_id: column!(row, "command_id"),
        agent_id: column!(row, "agent_id"),
        kind: column!(row, "kind"),
        params: column!(row, "params"),
        requested_at_ms: column!(row, "requested_at_ms"),
        acked_at: column!(row, "acked_at"),
        outcome: column!(row, "outcome"),
        detail: column!(row, "detail"),
        // 迁移前的历史行该列为 `NULL`（不是空串），两者都当「没有发起人」。
        requested_by: {
            let value: Option<String> = column!(row, "requested_by");
            value.unwrap_or_default()
        },
        claimed_at: column!(row, "claimed_at"),
    })
}

fn classification_from_row(row: &SqliteRow) -> StoreResult<StoredAgentClassification> {
    Ok(StoredAgentClassification {
        agent_id: column!(row, "agent_id"),
        machine_class: column!(row, "machine_class"),
        suggestion_id: column!(row, "suggestion_id"),
        note: column!(row, "note"),
        decided_by: column!(row, "decided_by"),
        decided_at: column!(row, "decided_at"),
    })
}

fn purpose_suggestion_from_row(row: &SqliteRow) -> StoreResult<StoredPurposeSuggestion> {
    let signals: String = column!(row, "signals");
    Ok(StoredPurposeSuggestion {
        agent_id: column!(row, "agent_id"),
        suggestion_id: column!(row, "suggestion_id"),
        suggested_class: column!(row, "suggested_class"),
        confidence: column!(row, "confidence"),
        method: column!(row, "method"),
        rule_set_id: column!(row, "rule_set_id"),
        purpose_version: column!(row, "purpose_version"),
        signals: deserialize_json_array(&signals, "read purpose signals")?,
        observed_at: column!(row, "observed_at"),
        computed_at: column!(row, "computed_at"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "tenant-test";
    const ENVIRONMENT: &str = "env-test";
    const RESERVATION_TTL: i64 = 60;

    async fn store() -> SqliteStore {
        SqliteStore::connect("sqlite::memory:")
            .await
            .expect("open sqlite store")
    }

    fn harvest_worker(worker_id: &str, source: &str, status: &str) -> HarvestWorker {
        HarvestWorker {
            worker_id: worker_id.to_string(),
            source_code: source.to_string(),
            instance_id: "hinst-1".to_string(),
            status: status.to_string(),
            enrolled_at: "2026-11-14T00:00:00Z".to_string(),
            last_seen_at: None,
            revoked_at: None,
            revoked_by: String::new(),
            ..Default::default()
        }
    }

    fn harvest_standing(worker_id: &str, plan_version: i64) -> StoredHarvestStanding {
        StoredHarvestStanding {
            work_id: format!("hsw:{worker_id}:inventory"),
            worker_id: worker_id.to_string(),
            family: "inventory".to_string(),
            spec: wist_api::harvest_work::HarvestSpec {
                credential_ref: "tcloud:prod".to_string(),
                vendor: "TENCENT_CLOUD".to_string(),
                assets: vec!["vpc".to_string()],
                regions: wist_api::harvest_work::HarvestRegions::Auto("auto".to_string()),
                cadence: wist_api::harvest_work::HarvestCadence::on_demand(),
                rate: None,
            },
            catalog_version: 0,
            plan_version,
            effective_from: "2026-11-14T00:00:00Z".to_string(),
            status: "active".to_string(),
            updated_by: "admin".to_string(),
            updated_at: "2026-11-14T00:00:00Z".to_string(),
        }
    }

    #[tokio::test]
    async fn harvest_standing_bump_is_monotonic_and_bumps_sequence_once() {
        let store = store().await;
        let worker = "harvest:demo";
        // 占位版本被忽略：新行从 1 开始，重复写 +1。
        assert_eq!(
            store
                .save_harvest_standing_bump(&harvest_standing(worker, 0))
                .await
                .expect("first save"),
            1
        );
        assert_eq!(
            store
                .save_harvest_standing_bump(&harvest_standing(worker, 0))
                .await
                .expect("second save"),
            2
        );
        assert_eq!(
            store.harvest_sequence(worker).await.expect("sequence"),
            2,
            "每次授权都要推进 sequence（采集器靠它判断快照变没变）"
        );
        let snapshot = store.harvest_grant(worker).await.expect("grant snapshot");
        assert_eq!(snapshot.sequence, 2);
        assert_eq!(
            snapshot.standing.expect("standing").plan_version,
            2,
            "快照里的 standing 与 sequence 必须是同一读快照"
        );
    }

    #[tokio::test]
    async fn harvest_ack_never_regresses() {
        let store = store().await;
        let work_id = "hsw:harvest:demo:inventory";
        let mut ack = StoredHarvestAck {
            work_id: work_id.to_string(),
            worker_id: "harvest:demo".to_string(),
            work_kind: "standing".to_string(),
            plan_version: 5,
            acknowledged_at: "2026-11-14T01:00:00Z".to_string(),
        };
        store.upsert_harvest_ack(&ack).await.expect("ack v5");
        ack.plan_version = 4;
        ack.acknowledged_at = "2026-11-14T02:00:00Z".to_string();
        store.upsert_harvest_ack(&ack).await.expect("late ack v4");
        let stored = store
            .get_harvest_ack(work_id)
            .await
            .expect("read ack")
            .expect("ack exists");
        assert_eq!(stored.plan_version, 5, "迟到的 ack 不能覆盖更新的");
    }

    #[tokio::test]
    async fn harvest_ticket_consumption_requires_matching_worker() {
        let store = store().await;
        store
            .create_harvest_ticket(&StoredHarvestTicket {
                ticket_hash: "hash-1".to_string(),
                worker_id: "harvest:a".to_string(),
                source_code: "a".to_string(),
                created_at: "2026-11-14T00:00:00Z".to_string(),
                expires_at: "2026-11-15T00:00:00Z".to_string(),
                consumed_at: None,
                created_by: "admin".to_string(),
            })
            .await
            .expect("ticket");
        // 拿错 worker：不能把券烧掉。
        assert!(
            store
                .consume_harvest_ticket("hash-1", "2026-11-14T01:00:00Z", "harvest:b", "b")
                .await
                .expect("consume mismatch")
                .is_none()
        );
        // 正确归属：一次性。
        assert!(
            store
                .consume_harvest_ticket("hash-1", "2026-11-14T01:00:00Z", "harvest:a", "a")
                .await
                .expect("consume")
                .is_some()
        );
        assert!(
            store
                .consume_harvest_ticket("hash-1", "2026-11-14T01:00:00Z", "harvest:a", "a")
                .await
                .expect("consume twice")
                .is_none()
        );
    }

    #[tokio::test]
    async fn harvest_standing_revocation_is_terminal() {
        let store = store().await;
        let worker = "harvest:demo";
        let work_id = format!("hsw:{worker}:inventory");
        store
            .save_harvest_standing_bump(&harvest_standing(worker, 0))
            .await
            .expect("save");
        assert!(
            store
                .set_harvest_standing_status(&work_id, "revoked", "admin", "2026-11-14T02:00:00Z")
                .await
                .expect("revoke")
                .is_some()
        );
        // 暂停/继续不能把终态改回来。
        assert!(
            store
                .set_harvest_standing_status(&work_id, "active", "admin", "2026-11-14T03:00:00Z")
                .await
                .expect("resume after revoke")
                .is_none()
        );
        assert_eq!(
            store
                .harvest_standing(worker)
                .await
                .expect("read")
                .expect("row")
                .status,
            "revoked"
        );
    }

    #[tokio::test]
    async fn harvest_revoke_worker_cuts_off_and_preserves_audit_on_reenroll() {
        let store = store().await;
        let worker = "harvest:demo";
        store
            .upsert_harvest_worker(&harvest_worker(worker, "demo", "active"))
            .await
            .expect("enroll");
        store
            .revoke_harvest_worker(worker, "admin:test", "2026-11-14T02:00:00Z")
            .await
            .expect("revoke");
        let revoked = store
            .get_harvest_worker(worker)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(revoked.status, "revoked");
        assert_eq!(revoked.revoked_by, "admin:test");

        // 重新接入：状态回到 pending，但「谁在何时吊销的」是审计事实，不能被清掉。
        store
            .upsert_harvest_worker(&harvest_worker(worker, "demo", "pending"))
            .await
            .expect("re-enroll");
        let renewed = store
            .get_harvest_worker(worker)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(renewed.status, "pending");
        assert_eq!(renewed.revoked_by, "admin:test");
        assert_eq!(renewed.revoked_at.as_deref(), Some("2026-11-14T02:00:00Z"));
    }

    fn token(token_hash: &str, max_uses: u32) -> StoredEnrollmentToken {
        StoredEnrollmentToken {
            token_id: format!("token-{token_hash}"),
            token_hash: token_hash.to_string(),
            tenant_id: TENANT.to_string(),
            environment_id: ENVIRONMENT.to_string(),
            issued_by: "test".to_string(),
            allowed_node_selector: None,
            max_uses,
            used_count: 0,
            status: StoredEnrollmentTokenStatus::Active,
            issued_at: now_rfc3339(),
            expires_at: (Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
            reserved_at: None,
            revoked_at: None,
        }
    }

    fn reserve<'a>(token_hash: &'a str, agent_id: &'a str) -> ReserveEnrollmentToken<'a> {
        ReserveEnrollmentToken {
            token_hash,
            tenant_id: TENANT,
            environment_id: ENVIRONMENT,
            agent_id,
            reservation_ttl_seconds: RESERVATION_TTL,
        }
    }

    fn bootstrap<'a>(token_hash: &'a str) -> BootstrapTokenCheck<'a> {
        BootstrapTokenCheck {
            token_hash,
            tenant_id: TENANT,
            environment_id: ENVIRONMENT,
            reservation_ttl_seconds: RESERVATION_TTL,
        }
    }

    async fn register(store: &SqliteStore, token_hash: &str, agent_id: &str, instance_id: &str) {
        // 凭据 id/hash 按 agent 派生，保证多 Agent 测试不撞 token_hash 唯一约束。
        let credential_id = format!("cred-{agent_id}");
        let credential_token_hash = format!("cred-hash-{agent_id}");
        store
            .insert_enrollment_token(&token(token_hash, 1))
            .await
            .unwrap();
        store
            .validate_bootstrap_token(&bootstrap(token_hash))
            .await
            .unwrap()
            .expect("token valid");
        store
            .reserve_enrollment_token(&reserve(token_hash, agent_id))
            .await
            .unwrap()
            .expect("reserved");
        let request = CommitRegistration {
            token_hash,
            agent_id,
            instance_id,
            boot_id: "boot-1",
            tenant_id: TENANT,
            environment_id: ENVIRONMENT,
            node_id: "node-1",
            hostname: "host-1",
            machine_id: "machine-1",
            version: "0.1.0",
            credential_id: &credential_id,
            credential_token_hash: &credential_token_hash,
            credential_issued_at: "2026-01-01T00:00:00+00:00",
            credential_expires_at: "2026-12-31T00:00:00+00:00",
            registered_at: "2026-01-01T00:00:00+00:00",
            now: "2026-01-01T00:00:00+00:00",
        };
        store
            .commit_reserved_registration(&request)
            .await
            .unwrap()
            .expect("committed");
    }

    /// 落库一台（与 [`register`] 同形，但 token 由调用方先建好）。
    async fn commit_registration(store: &SqliteStore, token_hash: &str, agent_id: &str) {
        let credential_id = format!("cred-{agent_id}");
        let credential_token_hash = format!("cred-hash-{agent_id}");
        let instance_id = format!("inst-{agent_id}");
        let node_id = format!("node-{agent_id}");
        let hostname = format!("host-{agent_id}");
        let machine_id = format!("machine-{agent_id}");
        let request = CommitRegistration {
            token_hash,
            agent_id,
            instance_id: &instance_id,
            boot_id: "boot-1",
            tenant_id: TENANT,
            environment_id: ENVIRONMENT,
            node_id: &node_id,
            hostname: &hostname,
            machine_id: &machine_id,
            version: "0.1.0",
            credential_id: &credential_id,
            credential_token_hash: &credential_token_hash,
            credential_issued_at: "2026-01-01T00:00:00+00:00",
            credential_expires_at: "2026-12-31T00:00:00+00:00",
            registered_at: "2026-01-01T00:00:00+00:00",
            now: "2026-01-01T00:00:00+00:00",
        };
        store
            .commit_reserved_registration(&request)
            .await
            .unwrap()
            .expect("committed");
    }

    fn cert_registration<'a>(
        agent_id: &'a str,
        credential_id: &'a str,
        fingerprint: &'a str,
        registered_at: &'a str,
        now: &'a str,
    ) -> CertificateRegistration<'a> {
        CertificateRegistration {
            agent_id,
            tenant_id: TENANT,
            environment_id: ENVIRONMENT,
            credential_id,
            credential_fingerprint: fingerprint,
            credential_issued_at: "2026-01-01T00:00:00+00:00",
            credential_expires_at: "2026-12-31T00:00:00+00:00",
            registered_at,
            now,
        }
    }

    /// 库丢/换网关后的首触：证书验链通过但库里没有登记 → 凭证书身份补一条，且必须能被
    /// `get_agent` 读到（重建路径不能在投影上「建了却读不出」）。
    #[tokio::test]
    async fn register_agent_from_certificate_rebuilds_missing_agent() {
        let store = store().await;
        assert!(store.get_agent("agent-cert").await.unwrap().is_none());

        let registration = cert_registration(
            "agent-cert",
            "cred-cert",
            "fingerprint-cert",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:00:00+00:00",
        );
        assert!(
            store
                .register_agent_from_certificate(&registration)
                .await
                .unwrap(),
            "首次接触应真正新建登记"
        );

        let agent = store.get_agent("agent-cert").await.unwrap().expect("agent");
        assert_eq!(agent.agent_id, "agent-cert");
        assert_eq!(agent.tenant_id, TENANT);
        assert_eq!(agent.environment_id, ENVIRONMENT);
        assert_eq!(agent.credential_id, "cred-cert");
        assert_eq!(agent.credential_token_hash, "fingerprint-cert");
        assert_eq!(agent.credential_status, StoredCredentialStatus::Active);
        // 首触时画像未知：node_id/hostname/machine_id 留空是预期，不算异常。
        assert_eq!(agent.node_id, "");
    }

    /// 首触重建的登记（`current_instance_id` 为 NULL）**也能续期**。
    ///
    /// 身份已由客户端证书验明；重建时实例本来就未知，若拿「实例必须相等」去卡，
    /// 「库丢 / 换网关 → 自愈重建」后的第一次续期会白撞 `Ok(false)` → 401。
    #[tokio::test]
    async fn renews_a_credential_for_an_agent_rebuilt_from_certificate() {
        let store = store().await;
        store
            .register_agent_from_certificate(&cert_registration(
                "agent-rebuilt",
                "cert-1",
                "fingerprint-1",
                "2026-01-01T00:00:00+00:00",
                "2026-01-01T00:00:00+00:00",
            ))
            .await
            .unwrap();

        // 重建故意不填实例 → 投影退化为空串（与网关发请求时取到的值一致）。
        let agent = store
            .get_agent("agent-rebuilt")
            .await
            .unwrap()
            .expect("agent");
        assert_eq!(agent.instance_id, "");

        let renewed = store
            .renew_agent_credential(&RenewCredential {
                agent_id: "agent-rebuilt",
                instance_id: "",
                current_token_hash: None,
                new_credential_id: "cert-2",
                new_token_hash: "fingerprint-2",
                auth_scheme: "certificate",
                issued_at: "2026-02-01T00:00:00+00:00",
                expires_at: "2027-01-01T00:00:00+00:00",
            })
            .await
            .unwrap();
        assert!(renewed, "身份由证书验明；实例未知不该把续期卡成 401");

        let after = store
            .get_agent("agent-rebuilt")
            .await
            .unwrap()
            .expect("agent");
        assert_eq!(after.credential_id, "cert-2");
        assert_eq!(after.credential_token_hash, "fingerprint-2");
    }

    /// 实例**已知**时仍要校验：拿别的实例来续期必须被拒（守住原来的语义）。
    #[tokio::test]
    async fn renews_refuse_a_known_instance_mismatch() {
        let store = store().await;
        register(&store, "hash-m", "agent-1", "inst-1").await;

        let refused = store
            .renew_agent_credential(&RenewCredential {
                agent_id: "agent-1",
                instance_id: "some-other-instance",
                current_token_hash: None,
                new_credential_id: "cred-x",
                new_token_hash: "cred-hash-x",
                auth_scheme: "certificate",
                issued_at: "2026-02-01T00:00:00+00:00",
                expires_at: "2027-01-01T00:00:00+00:00",
            })
            .await
            .unwrap();
        assert!(!refused, "已知实例不匹配时必须拒绝");
    }

    /// 幂等：同一张证书重入（并发首触 / 换网关后重复接触）不得改写已存在的登记。
    #[tokio::test]
    async fn register_agent_from_certificate_is_idempotent() {
        let store = store().await;
        let first = cert_registration(
            "agent-cert-2",
            "cred-cert-2",
            "fingerprint-cert-2",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:00:00+00:00",
        );
        assert!(store.register_agent_from_certificate(&first).await.unwrap());

        // 第二次带上不同的时间戳：若实现不是无操作，registered_at 会被改写。
        let second = cert_registration(
            "agent-cert-2",
            "cred-cert-2",
            "fingerprint-cert-2",
            "2026-06-01T00:00:00+00:00",
            "2026-06-01T00:00:00+00:00",
        );
        assert!(
            !store
                .register_agent_from_certificate(&second)
                .await
                .unwrap(),
            "已存在时应返回 false 且不动任何字段"
        );

        let after = store
            .get_agent("agent-cert-2")
            .await
            .unwrap()
            .expect("agent");
        assert_eq!(after.registered_at, "2026-01-01T00:00:00+00:00");
    }

    #[tokio::test]
    async fn registers_agent_and_consumes_one_time_token() {
        let store = store().await;
        register(&store, "hash-a", "agent-1", "inst-1").await;

        let token = store
            .get_enrollment_token("hash-a")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(token.used_count, 1);
        assert_eq!(token.status, StoredEnrollmentTokenStatus::Used);
        assert!(token.reserved_at.is_none());

        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.tenant_id, TENANT);
        assert_eq!(agent.instance_id, "inst-1");
        assert_eq!(agent.version, "0.1.0");
        assert_eq!(agent.credential_id, "cred-agent-1");
        assert_eq!(agent.credential_status, StoredCredentialStatus::Active);

        // 一次性 token 不能重放
        let replay = store
            .reserve_enrollment_token(&reserve("hash-a", "agent-2"))
            .await
            .unwrap();
        assert_eq!(replay, Err(ReservationRejection::InvalidToken));
    }

    /// 批量安装码：同一窗口内多台可以**并发预留**，token 不能被第一台占住。
    ///
    /// 回归点：此前预留把 token 整体置 `Reserved`，第二台既预留不了，连取配置/取包
    /// （`validate` 要求 `Active`）也一起失败 —— 批量安装本身就装不起来。
    #[tokio::test]
    async fn batch_token_allows_multiple_reservations_and_stays_active() {
        let store = store().await;
        store
            .insert_enrollment_token(&token("hash-batch", u32::MAX))
            .await
            .unwrap();

        store
            .reserve_enrollment_token(&reserve("hash-batch", "agent-1"))
            .await
            .unwrap()
            .expect("first reserve");
        // 第一台还没 commit 时，第二台也能预留。
        store
            .reserve_enrollment_token(&reserve("hash-batch", "agent-2"))
            .await
            .unwrap()
            .expect("second reserve");
        // 且窗口内仍然对「取配置 / 取包」可用。
        store
            .validate_bootstrap_token(&bootstrap("hash-batch"))
            .await
            .unwrap()
            .expect("still usable while reserved");

        let reserved = store
            .get_enrollment_token("hash-batch")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(reserved.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(reserved.used_count, 2);

        commit_registration(&store, "hash-batch", "agent-1").await;
        commit_registration(&store, "hash-batch", "agent-2").await;

        let after = store
            .get_enrollment_token("hash-batch")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(after.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(after.used_count, 2);
        assert!(after.reserved_at.is_none());
    }

    /// 批量安装码的单次失败（凭据签发/落库失败）要把那一格还回去，不影响其它在途的机器。
    #[tokio::test]
    async fn batch_token_rollback_returns_only_one_slot() {
        let store = store().await;
        store
            .insert_enrollment_token(&token("hash-batch-rollback", 10))
            .await
            .unwrap();
        store
            .reserve_enrollment_token(&reserve("hash-batch-rollback", "agent-1"))
            .await
            .unwrap()
            .expect("reserved 1");
        store
            .reserve_enrollment_token(&reserve("hash-batch-rollback", "agent-2"))
            .await
            .unwrap()
            .expect("reserved 2");

        store
            .rollback_enrollment_token_reservation("hash-batch-rollback")
            .await
            .unwrap();

        let token = store
            .get_enrollment_token("hash-batch-rollback")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(token.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(token.used_count, 1);

        // 剩下那笔预留仍可正常落库。
        commit_registration(&store, "hash-batch-rollback", "agent-2").await;
    }

    /// 迟到的回滚不能把已经过期的批量码改回 `active`。
    #[tokio::test]
    async fn rollback_does_not_revive_an_expired_multi_use_token() {
        let store = store().await;
        store
            .insert_enrollment_token(&token("hash-expired-rollback", 10))
            .await
            .unwrap();
        store
            .reserve_enrollment_token(&reserve("hash-expired-rollback", "agent-1"))
            .await
            .unwrap()
            .expect("reserved");

        // 窗口到期：validate 会把状态落成 expired。
        sqlx::query("UPDATE enrollment_tokens SET expires_at = ?1 WHERE token_hash = ?2")
            .bind("2020-01-01T00:00:00+00:00")
            .bind("hash-expired-rollback")
            .execute(store.pool())
            .await
            .unwrap();
        assert_eq!(
            store
                .validate_bootstrap_token(&bootstrap("hash-expired-rollback"))
                .await
                .unwrap(),
            Err(EnrollmentTokenRejection::Expired)
        );

        // 一次迟到的失败回滚：终态必须保持 expired。
        store
            .rollback_enrollment_token_reservation("hash-expired-rollback")
            .await
            .unwrap();
        let after = store
            .get_enrollment_token("hash-expired-rollback")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(after.status, StoredEnrollmentTokenStatus::Expired);
        assert_eq!(after.used_count, 1);
    }

    /// 同理，管理员已吊销的批量码不能被回滚“复活”。
    #[tokio::test]
    async fn rollback_does_not_revive_a_revoked_multi_use_token() {
        let store = store().await;
        store
            .insert_enrollment_token(&token("hash-revoked-rollback", 10))
            .await
            .unwrap();
        store
            .reserve_enrollment_token(&reserve("hash-revoked-rollback", "agent-1"))
            .await
            .unwrap()
            .expect("reserved");
        assert!(
            store
                .revoke_enrollment_token("token-hash-revoked-rollback")
                .await
                .unwrap()
        );

        store
            .rollback_enrollment_token_reservation("hash-revoked-rollback")
            .await
            .unwrap();
        let after = store
            .get_enrollment_token("hash-revoked-rollback")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(after.status, StoredEnrollmentTokenStatus::Revoked);
        assert_eq!(after.used_count, 1);
    }

    /// 没有任何在途用量时的回滚是无操作（不能把 used_count 减成负数、也不能改状态）。
    #[tokio::test]
    async fn rollback_without_any_use_is_a_no_op() {
        let store = store().await;
        store
            .insert_enrollment_token(&token("hash-noop-rollback", 10))
            .await
            .unwrap();

        store
            .rollback_enrollment_token_reservation("hash-noop-rollback")
            .await
            .unwrap();

        let after = store
            .get_enrollment_token("hash-noop-rollback")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(after.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(after.used_count, 0);
        assert!(after.reserved_at.is_none());
    }

    /// 批量安装策略：未设置时为 `None`（生效值回落到部署配置）；写入后按单例行覆盖。
    #[tokio::test]
    async fn stores_and_updates_agent_install_policy() {
        let store = store().await;
        assert!(store.get_agent_install_policy().await.unwrap().is_none());

        let policy = StoredAgentInstallPolicy {
            setting_id: DEFAULT_AGENT_INSTALL_POLICY_SETTING_ID.to_string(),
            batch_ttl_seconds: 120,
            batch_max_uses: 30,
            updated_by: "ops".to_string(),
            updated_at: "2026-01-01T00:00:00+00:00".to_string(),
        };
        store.upsert_agent_install_policy(&policy).await.unwrap();
        let stored = store
            .get_agent_install_policy()
            .await
            .unwrap()
            .expect("policy");
        assert_eq!(stored.batch_ttl_seconds, 120);
        assert_eq!(stored.batch_max_uses, 30);
        assert_eq!(stored.updated_by, "ops");

        let mut next = policy.clone();
        next.batch_ttl_seconds = 300;
        next.batch_max_uses = 5;
        next.updated_by = "ops-2".to_string();
        next.updated_at = "2026-01-02T00:00:00+00:00".to_string();
        store.upsert_agent_install_policy(&next).await.unwrap();
        let stored = store
            .get_agent_install_policy()
            .await
            .unwrap()
            .expect("policy");
        assert_eq!(stored.batch_ttl_seconds, 300);
        assert_eq!(stored.batch_max_uses, 5);
        assert_eq!(stored.updated_by, "ops-2");
        assert_eq!(stored.updated_at, "2026-01-02T00:00:00+00:00");
    }

    /// 带指定 `token_id` / 环境的 token（批量码相关测试用）。
    fn token_with_id(
        token_hash: &str,
        token_id: &str,
        environment_id: &str,
        max_uses: u32,
    ) -> StoredEnrollmentToken {
        StoredEnrollmentToken {
            token_id: token_id.to_string(),
            token_hash: token_hash.to_string(),
            tenant_id: TENANT.to_string(),
            environment_id: environment_id.to_string(),
            issued_by: "test".to_string(),
            allowed_node_selector: None,
            max_uses,
            used_count: 0,
            status: StoredEnrollmentTokenStatus::Active,
            issued_at: now_rfc3339(),
            expires_at: (Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
            reserved_at: None,
            revoked_at: None,
        }
    }

    /// 作废批量码：只动**同租户/环境**下仍可用的 `batch-` 码；一次性码与别的环境不碰。
    #[tokio::test]
    async fn revoke_active_batch_tokens_is_scoped_and_leaves_one_time_codes() {
        let store = store().await;
        store
            .insert_enrollment_token(&token_with_id("hash-ba", "batch-a", ENVIRONMENT, 10))
            .await
            .unwrap();
        store
            .insert_enrollment_token(&token_with_id("hash-bb", "batch-b", "env-other", 10))
            .await
            .unwrap();
        store
            .insert_enrollment_token(&token_with_id("hash-bi", "install-i", ENVIRONMENT, 1))
            .await
            .unwrap();
        // 在途的批量码（`max_uses = 1` 会进 `Reserved`）也要切断。
        store
            .insert_enrollment_token(&token_with_id("hash-br", "batch-r", ENVIRONMENT, 1))
            .await
            .unwrap();
        store
            .reserve_enrollment_token(&reserve("hash-br", "agent-br"))
            .await
            .unwrap()
            .expect("reserved");

        let revoked = store
            .revoke_active_batch_enrollment_tokens(TENANT, ENVIRONMENT, &now_rfc3339())
            .await
            .unwrap();
        assert_eq!(revoked, 2, "同环境的两张批量码（一个 active、一个在途）");

        for (hash, expected) in [
            ("hash-ba", StoredEnrollmentTokenStatus::Revoked),
            ("hash-br", StoredEnrollmentTokenStatus::Revoked),
            ("hash-bi", StoredEnrollmentTokenStatus::Active),
            ("hash-bb", StoredEnrollmentTokenStatus::Active),
        ] {
            let stored = store
                .get_enrollment_token(hash)
                .await
                .unwrap()
                .expect("token");
            assert_eq!(stored.status, expected, "{hash}");
        }
    }

    /// 原子替换：吊销旧的批量码并插入新的（同一事务），返回吊销张数。
    #[tokio::test]
    async fn inserting_a_batch_token_replaces_the_active_one() {
        let store = store().await;
        store
            .insert_enrollment_token(&token_with_id("hash-old", "batch-old", ENVIRONMENT, 10))
            .await
            .unwrap();
        store
            .insert_enrollment_token(&token_with_id("hash-keep", "install-keep", ENVIRONMENT, 1))
            .await
            .unwrap();

        let revoked = store
            .insert_batch_enrollment_token_replacing_active(
                &token_with_id("hash-new", "batch-new", ENVIRONMENT, 10),
                TENANT,
                ENVIRONMENT,
                &now_rfc3339(),
            )
            .await
            .unwrap();
        assert_eq!(revoked, 1);

        let old = store
            .get_enrollment_token("hash-old")
            .await
            .unwrap()
            .expect("old token");
        let new = store
            .get_enrollment_token("hash-new")
            .await
            .unwrap()
            .expect("new token");
        let one_time = store
            .get_enrollment_token("hash-keep")
            .await
            .unwrap()
            .expect("one-time token");
        assert_eq!(old.status, StoredEnrollmentTokenStatus::Revoked);
        assert_eq!(new.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(one_time.status, StoredEnrollmentTokenStatus::Active);
    }

    /// 多用途 token 的 `max_uses` 仍然是真的上限（批量码只是把上限取满）；
    /// 且**先落库的那一笔不能把整张标成 `used`**，否则同窗口内在途的最后一笔会被误拒。
    #[tokio::test]
    async fn multi_use_token_still_enforces_max_uses() {
        let store = store().await;
        store
            .insert_enrollment_token(&token("hash-cap", 2))
            .await
            .unwrap();
        store
            .reserve_enrollment_token(&reserve("hash-cap", "agent-1"))
            .await
            .unwrap()
            .expect("reserved 1");
        store
            .reserve_enrollment_token(&reserve("hash-cap", "agent-2"))
            .await
            .unwrap()
            .expect("reserved 2");

        let third = store
            .reserve_enrollment_token(&reserve("hash-cap", "agent-3"))
            .await
            .unwrap();
        assert_eq!(third, Err(ReservationRejection::InvalidToken));

        // 两笔都预留过就都必须能落库（容量是 2，两笔都在容量内）。
        commit_registration(&store, "hash-cap", "agent-1").await;
        commit_registration(&store, "hash-cap", "agent-2").await;

        let after = store
            .get_enrollment_token("hash-cap")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(after.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(after.used_count, 2);

        // 容量已满：再预留、再取配置都拒（但状态不必落成 `used`，计数已经说明一切）。
        let third = store
            .reserve_enrollment_token(&reserve("hash-cap", "agent-4"))
            .await
            .unwrap();
        assert_eq!(third, Err(ReservationRejection::InvalidToken));
        assert_eq!(
            store
                .validate_bootstrap_token(&bootstrap("hash-cap"))
                .await
                .unwrap(),
            Err(EnrollmentTokenRejection::Exhausted)
        );
    }

    /// `delete_agent` 要把**没有外键**的派生态行也清干净 —— 不是只删 `agents`。
    ///
    /// 只有 `agent_instances` / `agent_credentials` 建了 `ON DELETE CASCADE`；其余 per-agent 表
    /// 只删 `agents` 会留下无主的「幽灵」行，之后按 `agent_id` 查还会命中陈旧数据。
    #[tokio::test]
    async fn delete_agent_purges_rows_that_do_not_cascade() {
        let store = store().await;
        register(&store, "hash-del", "agent-del", "inst-del").await;
        register(&store, "hash-keep", "agent-keep", "inst-keep").await;

        // 两张**没有外键**的 per-agent 表：删 agents 不会连带它们（本测试要证明显式删除生效）。
        sqlx::query(
            "INSERT INTO agent_work_sequence (agent_id, sequence, updated_at) \
             VALUES ('agent-del', 7, '2026-01-01T00:00:00Z'), \
                    ('agent-keep', 1, '2026-01-01T00:00:00Z')",
        )
        .execute(&store.pool)
        .await
        .expect("seed work sequence");
        sqlx::query(
            "INSERT INTO agent_classification \
             (agent_id, machine_class, suggestion_id, note, decided_by, decided_at) \
             VALUES ('agent-del', 'LinuxCompute', NULL, NULL, 'admin', '2026-01-01T00:00:00Z')",
        )
        .execute(&store.pool)
        .await
        .expect("seed classification");
        sqlx::query(
            "INSERT INTO agent_commands \
             (command_id, agent_id, kind, params, requested_at_ms) \
             VALUES ('cmd-1', 'agent-del', 'refresh_facts', '', 1)",
        )
        .execute(&store.pool)
        .await
        .expect("seed agent command");
        // 采集预检的本机实测：同样是 per-agent、同样没有外键。
        sqlx::query(
            "INSERT INTO agent_path_probe \
             (agent_id, observed_at, probed_paths, present_paths, unreadable_paths, received_at) \
             VALUES ('agent-del', '2026-01-01T00:00:00Z', '[]', '[]', '[]', '2026-01-01T00:00:00Z')",
        )
        .execute(&store.pool)
        .await
        .expect("seed path probe");
        // 选择类 label 的手工覆盖：同样 per-agent、同样没有外键。
        sqlx::query(
            "INSERT INTO agent_metrics_labels \
             (agent_id, overrides_json, revision, updated_at, updated_by) \
             VALUES ('agent-del', '{\"env\":\"prod\"}', 1, '2026-01-01T00:00:00Z', 'admin')",
        )
        .execute(&store.pool)
        .await
        .expect("seed metrics labels");

        assert!(store.delete_agent("agent-del").await.expect("delete"));

        for table in [
            "agent_work_sequence",
            "agent_classification",
            "agent_commands",
            "agent_path_probe",
            "agent_metrics_labels",
            "agent_instances",
            "agent_credentials",
        ] {
            let left: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT COUNT(*) FROM {table} WHERE agent_id = 'agent-del'"
            )))
            .fetch_one(&store.pool)
            .await
            .expect("count");
            assert_eq!(left, 0, "{table} 仍留着 agent-del 的行");
        }
        assert!(store.get_agent("agent-del").await.expect("get").is_none());

        // 不误伤别的 agent；重复删除返回 false。
        let kept: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agent_work_sequence WHERE agent_id = 'agent-keep'",
        )
        .fetch_one(&store.pool)
        .await
        .expect("count kept");
        assert_eq!(kept, 1);
        assert!(
            !store
                .delete_agent("agent-del")
                .await
                .expect("second delete")
        );
    }

    #[tokio::test]
    async fn rejects_duplicate_agent_without_committing() {
        let store = store().await;
        register(&store, "hash-b", "agent-1", "inst-1").await;

        // 另发一张全新 token，但用已注册的 agent_id 去预留：应判重复且不消费该 token。
        store
            .insert_enrollment_token(&token("hash-b2", 1))
            .await
            .unwrap();
        let second = store
            .reserve_enrollment_token(&reserve("hash-b2", "agent-1"))
            .await
            .unwrap();
        assert_eq!(second, Err(ReservationRejection::DuplicateAgent));
        let untouched = store
            .get_enrollment_token("hash-b2")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(untouched.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(untouched.used_count, 0);
    }

    #[tokio::test]
    async fn recovers_stale_reservation() {
        let store = store().await;
        store
            .insert_enrollment_token(&token("hash-c", 1))
            .await
            .unwrap();
        store
            .reserve_enrollment_token(&reserve("hash-c", "agent-1"))
            .await
            .unwrap()
            .expect("reserved");

        // 把预留时间推到 TTL 之前，模拟进程在发放凭据时崩溃。
        let stale = (Utc::now() - chrono::Duration::seconds(RESERVATION_TTL * 2)).to_rfc3339();
        sqlx::query("UPDATE enrollment_tokens SET reserved_at = ?1 WHERE token_hash = ?2")
            .bind(&stale)
            .bind("hash-c")
            .execute(store.pool())
            .await
            .unwrap();

        store
            .validate_bootstrap_token(&bootstrap("hash-c"))
            .await
            .unwrap()
            .expect("recovered token is usable");
        let token = store
            .get_enrollment_token("hash-c")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(token.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(token.used_count, 0);
        assert!(token.reserved_at.is_none());
    }

    #[tokio::test]
    async fn rollback_returns_reserved_use() {
        let store = store().await;
        store
            .insert_enrollment_token(&token("hash-d", 1))
            .await
            .unwrap();
        store
            .reserve_enrollment_token(&reserve("hash-d", "agent-1"))
            .await
            .unwrap()
            .expect("reserved");
        store
            .rollback_enrollment_token_reservation("hash-d")
            .await
            .unwrap();

        let token = store
            .get_enrollment_token("hash-d")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(token.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(token.used_count, 0);
        assert!(token.reserved_at.is_none());
    }

    #[tokio::test]
    async fn expired_token_is_marked_and_rejected() {
        let store = store().await;
        let mut expired = token("hash-e", 1);
        expired.expires_at = (Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
        store.insert_enrollment_token(&expired).await.unwrap();

        let result = store
            .validate_bootstrap_token(&bootstrap("hash-e"))
            .await
            .unwrap();
        assert_eq!(result, Err(EnrollmentTokenRejection::Expired));
        let stored = store
            .get_enrollment_token("hash-e")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(stored.status, StoredEnrollmentTokenStatus::Expired);
    }

    /// 运行态**不再落库**：状态上报只更新内存，`agent_instances` 保持为空。
    ///
    /// 这条同时钉住「未知 agent 仍然返回 false」（上报方要能看到 404）与「最新一拍生效」。
    /// 背景见 `runtime_plane`。
    #[tokio::test]
    async fn status_reports_stay_in_memory_and_never_touch_instance_history() {
        let store = store().await;
        register(&store, "hash-f", "agent-1", "inst-1").await;

        // 未知 Agent 不静默成功。
        let missing = store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-unknown",
                instance_id: "inst-x",
                boot_id: "",
                version: "0.1.0",
                last_seen_at: "2026-01-02T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
            })
            .await
            .unwrap();
        assert!(!missing);

        for (instance_id, seen_at, memory) in [
            ("inst-1", "2026-01-02T00:00:00+00:00", Some(1024u64)),
            ("inst-2", "2026-01-03T00:00:00+00:00", Some(2048u64)),
        ] {
            assert!(
                store
                    .record_agent_status(&AgentStatusUpdate {
                        logs_capabilities: None,
                        investigation_capabilities: None,
                        exec_capabilities: None,
                        agent_id: "agent-1",
                        instance_id,
                        boot_id: "boot-1",
                        version: "0.2.0",
                        last_seen_at: seen_at,
                        memory_bytes: memory,
                        cpu_percent: Some(1.5),
                        cpu_cores: None,
                        admin_latency_ms: Some(7),
                        discovery_policy_version: None,
                        work_state_changes: None,
                        local_work: None,
                        uplink_state: None,
                    })
                    .await
                    .unwrap()
            );
        }

        // 读投影看到的是**最新一拍**（内存 overlay）。
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.instance_id, "inst-2");
        assert_eq!(agent.last_seen_at, "2026-01-03T00:00:00+00:00");
        assert_eq!(agent.last_memory_bytes, Some(2048));

        // 心跳不再写实例历史（注册时那一行不算）：随本次迁移下线，且没有 API 在读它。
        let instances = store.list_agent_instances("agent-1").await.unwrap();
        assert!(
            instances.iter().all(|row| row.instance_id != "inst-2"),
            "心跳不该再落 agent_instances：{instances:?}"
        );
    }

    #[tokio::test]
    async fn migration_drops_the_legacy_proposal_id_columns() {
        // 迁移 0057 删除两张工作表上恒空的 `proposal_id`；旧迁移 0009/0042 仍保留历史建表语句。
        let store = store().await;
        for table in ["standing_work", "harvest_standing_work"] {
            let columns: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT name FROM pragma_table_info('{table}')"
            )))
            .fetch_all(store.pool())
            .await
            .unwrap();
            assert!(
                columns.iter().all(|name| name != "proposal_id"),
                "{table} 仍残留 proposal_id：{columns:?}"
            );
        }
    }

    #[tokio::test]
    async fn migration_adds_agent_discovery_policy_version_column() {
        // 迁移 0005 是 ALTER TABLE ADD COLUMN（SQLite 不支持 ADD COLUMN IF NOT EXISTS），
        // 直接查 pragma 确认列真存在，而不是只靠“插得进去”。
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_instances')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            columns
                .iter()
                .any(|name| name == "discovery_policy_version"),
            "{columns:?}"
        );
    }

    #[tokio::test]
    async fn migration_adds_agent_cpu_cores_column() {
        // 迁移 0010 同样只是 ALTER TABLE ADD COLUMN（SQLite 不支持 ADD COLUMN IF NOT EXISTS），
        // 直接查 pragma 确认列真存在，而不是只靠“插得进去”。
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_instances')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            columns.iter().any(|name| name == "cpu_cores"),
            "{columns:?}"
        );
    }

    #[tokio::test]
    async fn migration_adds_agent_local_work_column() {
        // 迁移 0013 同样只是 ALTER TABLE ADD COLUMN（SQLite 不支持 ADD COLUMN IF NOT EXISTS），
        // 直接查 pragma 确认列真存在，而不是只靠“插得进去”。
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_instances')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            columns.iter().any(|name| name == "local_work"),
            "{columns:?}"
        );
    }

    #[tokio::test]
    async fn migration_adds_agent_logs_capabilities_column() {
        // 迁移 0031 同样是 ALTER TABLE ADD COLUMN（SQLite 不支持 ADD COLUMN IF NOT EXISTS），
        // 直接查 pragma 确认列真存在 —— “能插不能读”这类错要靠这条拦住。
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_instances')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            columns.iter().any(|name| name == "logs_capabilities"),
            "{columns:?}"
        );
    }

    #[tokio::test]
    async fn migration_adds_the_investigation_columns() {
        // 迁移 0036 是两个 ALTER TABLE ADD COLUMN（SQLite 不支持 ADD COLUMN IF NOT EXISTS）：
        // 一个是能力列，一个是审计列 —— 两者都要真存在，“能插不能读”这类错靠这条拦住。
        let store = store().await;
        let instance_columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_instances')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            instance_columns
                .iter()
                .any(|name| name == "investigation_capabilities"),
            "{instance_columns:?}"
        );
        let command_columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_commands')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            command_columns.iter().any(|name| name == "requested_by"),
            "{command_columns:?}"
        );
    }

    #[tokio::test]
    async fn migration_adds_agent_ip_addresses_column() {
        // 迁移 0023 是 ALTER TABLE ADD COLUMN（SQLite 不支持 ADD COLUMN IF NOT EXISTS），
        // 直接查 pragma 确认列真存在。
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agents')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            columns.iter().any(|name| name == "ip_addresses"),
            "{columns:?}"
        );
    }

    /// 凭证书首触重建登记的机器画像是空的，靠状态上报**回填**；而且只在字段非空时覆盖 ——
    /// 老版本 / 本次没带不能把已知的画像擦掉。
    #[tokio::test]
    async fn machine_profile_backfills_an_empty_registration_and_keeps_last_known_values() {
        let store = store().await;
        // 凭证书重建：机器画像全空（只有稳定身份）。
        assert!(
            store
                .register_agent_from_certificate(&CertificateRegistration {
                    agent_id: "agent-1",
                    tenant_id: TENANT,
                    environment_id: ENVIRONMENT,
                    credential_id: "cert-1",
                    credential_fingerprint: "fp-1",
                    credential_issued_at: "2026-01-01T00:00:00+00:00",
                    credential_expires_at: "2026-12-31T00:00:00+00:00",
                    registered_at: "2026-01-01T00:00:00+00:00",
                    now: "2026-01-01T00:00:00+00:00",
                })
                .await
                .unwrap()
        );
        let before = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(before.hostname, "", "证书重建时机器画像应为空");

        // 首次上报：补齐画像。
        assert!(
            store
                .record_agent_machine_profile(&AgentMachineProfileUpdate {
                    agent_id: "agent-1",
                    node_id: "node-1",
                    hostname: "host-1",
                    machine_id: "machine-1",
                    ip_addresses: Some(r#"["en0 10.0.0.5/24"]"#),
                    updated_at: "2026-01-02T00:00:00+00:00",
                })
                .await
                .unwrap()
        );
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.node_id, "node-1");
        assert_eq!(agent.hostname, "host-1");
        assert_eq!(agent.machine_id, "machine-1");
        assert_eq!(agent.ip_addresses, vec!["en0 10.0.0.5/24".to_string()]);

        // 后续一次「本次没带」：空字段 / null 都保留上一次的值。
        store
            .record_agent_machine_profile(&AgentMachineProfileUpdate {
                agent_id: "agent-1",
                node_id: "",
                hostname: "",
                machine_id: "",
                ip_addresses: None,
                updated_at: "2026-01-03T00:00:00+00:00",
            })
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.hostname, "host-1", "空值不得覆盖已知画像");
        assert_eq!(
            agent.ip_addresses,
            vec!["en0 10.0.0.5/24".to_string()],
            "null 不得擦掉已知地址"
        );

        // 未知 agent：如实返回 false（与 record_agent_status 同口径）。
        assert!(
            !store
                .record_agent_machine_profile(&AgentMachineProfileUpdate {
                    agent_id: "agent-unknown",
                    node_id: "n",
                    hostname: "h",
                    machine_id: "m",
                    ip_addresses: None,
                    updated_at: "t",
                })
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn migration_adds_agent_uplink_state_column() {
        // 迁移 0015 同样只是 ALTER TABLE ADD COLUMN（SQLite 不支持 ADD COLUMN IF NOT EXISTS），
        // 直接查 pragma 确认列真存在，而不是只靠“插得进去”。
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_instances')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            columns.iter().any(|name| name == "uplink_state"),
            "{columns:?}"
        );
    }

    #[tokio::test]
    async fn migration_adds_agent_certificate_status_table() {
        // 迁移 0017 新建一张表（CREATE TABLE IF NOT EXISTS），在已有库上不会重跑建表，
        // 因此直接查 pragma 确认列真存在，而不是只靠“插得进去”。
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_certificate_status')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        for expected in [
            "agent_id",
            "not_after",
            "remaining_seconds",
            "state",
            "reported_at",
        ] {
            assert!(columns.iter().any(|name| name == expected), "{columns:?}");
        }
    }

    #[tokio::test]
    async fn migration_adds_agent_certificate_renewal_column() {
        // 迁移 0019 只是 ALTER TABLE ADD COLUMN（SQLite 不支持 ADD COLUMN IF NOT EXISTS），
        // 直接查 pragma 确认列真存在。
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_certificate_status')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            columns.iter().any(|name| name == "last_renewal_json"),
            "{columns:?}"
        );
    }

    #[tokio::test]
    async fn migration_adds_agent_install_package_history_table() {
        // 迁移 0016 新建一张表（CREATE TABLE IF NOT EXISTS），不会在已有库上重跑建表，
        // 因此直接查 pragma 确认表/列真存在，而不是只靠“插得进去”。
        let store = store().await;
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM pragma_table_info('agent_install_package_history')",
        )
        .fetch_all(store.pool())
        .await
        .unwrap();
        for expected in [
            "package_id",
            "source",
            "package_sha256",
            "version",
            "arch",
            "cached_path",
            "compat_manifest",
            "created_by",
            "created_at",
        ] {
            assert!(
                columns.iter().any(|name| name == expected),
                "missing column {expected}: {columns:?}"
            );
        }
    }

    fn local_work_view() -> wist_contracts::local_work::AgentLocalWork {
        wist_contracts::local_work::AgentLocalWork {
            recorded_at: "2026-01-05T00:00:00+00:00".to_string(),
            gateway_sequence: 7,
            standing: vec![wist_contracts::local_work::AgentLocalStandingWork {
                work_id: "work-1".to_string(),
                family: "SystemLogs".to_string(),
                status: "active".to_string(),
                plan_version: 3,
                acknowledged_version: Some(3),
                effective_from: "2026-01-04T00:00:00+00:00".to_string(),
                tasks: vec![wist_contracts::local_work::AgentLocalTask {
                    input_id: "work-SystemLogs-syslog".to_string(),
                    path: "/var/log/system.log".to_string(),
                    startup_position: "tail".to_string(),
                }],
                collection: None,
            }],
            one_shot: Vec::new(),
            // 本机手工加的输入：不在 work.json 里，但也是「在采的文件」。
            local_inputs: vec![wist_contracts::local_work::AgentLocalTask {
                input_id: "manual-app".to_string(),
                path: "/var/log/app.log".to_string(),
                startup_position: "tail".to_string(),
            }],
            metrics_interval_seconds: Some(15),
        }
    }

    #[tokio::test]
    async fn stores_and_reads_back_the_local_work_view() {
        let store = store().await;
        register(&store, "hash-m", "agent-1", "inst-1").await;

        // 旧 agent（没带这个字段）：写入不失败，读出为 None。
        store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.1.0",
                last_seen_at: "2026-01-02T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
            })
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert!(agent.local_work.is_none());

        // 上报本机工作视图：读写一致（standing.tasks 与手工输入都在）。
        store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.2.0",
                last_seen_at: "2026-01-03T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: Some(local_work_view()),
                uplink_state: None,
            })
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.local_work, Some(local_work_view()));

        // 关键语义（与 `AgentStatusReport::local_work` 的文档口径一致）：本次没带（None）
        // 保持上一次的值，不清成 NULL —— 否则一次不带该字段的旧版心跳就会把「在采哪些文件」
        // 的最后一份可信快照擦掉。
        store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.2.0",
                last_seen_at: "2026-01-04T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
            })
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.local_work, Some(local_work_view()));
    }

    /// D7：能力清单的落库与回读 + “没带就不清”（与 `local_work` 同一条取舍）。
    #[tokio::test]
    async fn stores_and_reads_back_the_logs_capabilities() {
        fn caps(exporters: &[&str]) -> wist_contracts::capability_report::LogsCapabilities {
            wist_contracts::capability_report::LogsCapabilities {
                file_inputs: vec!["absolute-path".to_string(), "glob".to_string()],
                multiline_modes: vec!["none".to_string(), "indented".to_string()],
                exporters: exporters.iter().map(|id| id.to_string()).collect(),
                ..Default::default()
            }
        }

        let store = store().await;
        register(&store, "hash-c", "agent-1", "inst-1").await;
        let update = |capabilities, version: &'static str| AgentStatusUpdate {
            agent_id: "agent-1",
            instance_id: "inst-1",
            boot_id: "boot-1",
            version,
            last_seen_at: "2026-01-02T00:00:00+00:00",
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            logs_capabilities: capabilities,
            investigation_capabilities: None,
            exec_capabilities: None,
        };

        // 旧 agentd（不报）：读出 None —— 网关据此退回契约判据（不做能力裁剪）。
        store
            .record_agent_status(&update(None, "0.8.0"))
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert!(agent.logs_capabilities.is_none());

        // 报了：读写一致（含 `exporters` 这个新桶）。
        let reported = caps(&["journalctl-kernel"]);
        store
            .record_agent_status(&update(Some(reported.clone()), "0.9.0"))
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.logs_capabilities, Some(reported.clone()));

        // 关键语义：一次没带（旧版心跳）不该把最后一次可信的能力清单擦掉。
        store
            .record_agent_status(&update(None, "0.9.0"))
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.logs_capabilities, Some(reported));
    }

    /// G2：调查能力的落库与回读 + “没带就不清”（与 `logs_capabilities` 同一条取舍）。
    #[tokio::test]
    async fn stores_and_reads_back_the_investigation_capabilities() {
        use wist_contracts::capability_report::InvestigationCapabilities;

        fn caps(surfaces: &[&str], privileged: bool) -> InvestigationCapabilities {
            InvestigationCapabilities {
                surfaces: surfaces.iter().map(|s| s.to_string()).collect(),
                privileged,
            }
        }

        let store = store().await;
        register(&store, "hash-i", "agent-1", "inst-1").await;
        let update = |capabilities, version: &'static str| AgentStatusUpdate {
            agent_id: "agent-1",
            instance_id: "inst-1",
            boot_id: "boot-1",
            version,
            last_seen_at: "2026-10-30T00:00:00+00:00",
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            logs_capabilities: None,
            investigation_capabilities: capabilities,
            exec_capabilities: None,
        };

        // 旧 agentd（不报）：读出 None —— 网关据此把调查面当作「不可用」。
        store
            .record_agent_status(&update(None, "0.10.0"))
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert!(agent.investigation_capabilities.is_none());

        // 报了：读写一致（面是按数组存的，顺序不能变）。
        let reported = caps(&["disk"], true);
        store
            .record_agent_status(&update(Some(reported.clone()), "0.11.0"))
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.investigation_capabilities, Some(reported.clone()));

        // 关键语义：一次没带（旧版心跳）不该把最后一次可信的能力清单擦掉。
        store
            .record_agent_status(&update(None, "0.11.0"))
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.investigation_capabilities, Some(reported));
    }

    #[tokio::test]
    async fn stores_exec_capabilities_and_keeps_them_when_the_next_report_omits_them() {
        let store = store().await;
        register(&store, "hash-e", "agent-1", "inst-1").await;

        let update = |capabilities| AgentStatusUpdate {
            agent_id: "agent-1",
            instance_id: "inst-1",
            boot_id: "boot-1",
            version: "0.37.0",
            last_seen_at: "2026-11-22T00:00:00+00:00",
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            exec_capabilities: capabilities,
        };

        store.record_agent_status(&update(None)).await.unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert!(
            agent.exec_capabilities.is_none(),
            "E2 之前的 agentd 不报 → 读出来是 None"
        );

        let reported = wist_contracts::capability_report::ExecCapabilities {
            opcodes: vec!["file.hash".to_string(), "socket.list".to_string()],
            execution_profiles: vec!["agent_exec_v1".to_string()],
        };
        store
            .record_agent_status(&update(Some(reported.clone())))
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.exec_capabilities, Some(reported.clone()));

        // 一次老心跳（没带）不该把最后一次可信的执行能力清单擦掉。
        store.record_agent_status(&update(None)).await.unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.exec_capabilities, Some(reported));
    }

    fn uplink_state(
        kind: &str,
        target: Option<&str>,
        source: &str,
        output_write_failing: bool,
    ) -> wist_contracts::agent_uplink::AgentUplinkState {
        wist_contracts::agent_uplink::AgentUplinkState {
            enabled: true,
            kind: kind.to_string(),
            target: target.map(str::to_string),
            source: source.to_string(),
            output_write_failing,
        }
    }

    /// 文件库（并发用例必须用它：内存库是“每连接一个库”，池被强制成 1 条连接，永远不争）。
    async fn file_store(name: &str) -> (SqliteStore, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "wist-gateway-lock-{name}-{}-{}.db",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let store = SqliteStore::connect_path(&path)
            .await
            .expect("open file store");
        (store, path)
    }

    fn drop_file_db(path: &Path) {
        for suffix in ["", "-wal", "-shm"] {
            std::fs::remove_file(format!("{}{suffix}", path.display())).ok();
        }
    }

    /// `517` 的根因：**先读后写**的延迟事务要把读快照升级成写事务，期间只要别人提交过就
    /// 立刻 `SQLITE_BUSY_SNAPSHOT`（517），而 busy handler 不参与。`begin_write` 把写锁
    /// 提到 BEGIN，矛盾就从“失败”变成“排队”。
    ///
    /// 这条用例钉的就是“写锁提前拿到了”：事务开着时，另一个连接的写**必须**被挡。
    #[tokio::test]
    async fn begin_write_takes_the_write_lock_up_front() {
        let (store, path) = file_store("immediate").await;
        register(&store, "hash-l", "agent-1", "inst-1").await;

        let mut tx = store.begin_write().await.expect("begin write");
        // 先读（正是 `record_agent_status` 的形状）：延迟事务要到这一步才拿读快照。
        sqlx::query_scalar::<_, String>("SELECT agent_id FROM agents WHERE agent_id = ?1")
            .bind("agent-1")
            .fetch_one(&mut *tx)
            .await
            .expect("read inside tx");

        // 另一个连接：busy_timeout 压到 100ms，让它“稍等就报 BUSY”而不是阻塞很久。
        let other = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::from_str(&format!("sqlite:{}", path.display()))
                    .expect("dsn")
                    .busy_timeout(Duration::from_millis(100)),
            )
            .await
            .expect("second pool");
        let blocked = sqlx::query("UPDATE agents SET hostname = 'x' WHERE agent_id = 'agent-1'")
            .execute(&other)
            .await;
        assert!(
            blocked.is_err(),
            "begin_write 必须已经持有写锁；这里被放行就说明还是延迟事务（= 517 的前提）"
        );

        tx.commit().await.expect("commit");
        sqlx::query("UPDATE agents SET hostname = 'x' WHERE agent_id = 'agent-1'")
            .execute(&other)
            .await
            .expect("事务结束后另一个连接应该能写");

        other.close().await;
        store.pool().close().await;
        drop_file_db(&path);
    }

    /// 并发状态上报全部成功（改之前会间歇性 517，返回 500 给 agentd）。
    #[tokio::test]
    async fn concurrent_status_reports_all_succeed() {
        let (store, path) = file_store("concurrent").await;
        register(&store, "hash-c", "agent-1", "inst-1").await;

        let mut tasks = Vec::new();
        for task in 0..8u32 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                for round in 0..25u32 {
                    store
                        .record_agent_status(&AgentStatusUpdate {
                            logs_capabilities: None,
                            investigation_capabilities: None,
                            exec_capabilities: None,
                            agent_id: "agent-1",
                            instance_id: "inst-1",
                            boot_id: "boot-1",
                            version: "0.1.0",
                            last_seen_at: "2026-01-02T00:00:00+00:00",
                            memory_bytes: None,
                            cpu_percent: None,
                            cpu_cores: None,
                            admin_latency_ms: None,
                            discovery_policy_version: None,
                            work_state_changes: None,
                            local_work: None,
                            uplink_state: None,
                        })
                        .await
                        .unwrap_or_else(|err| panic!("task {task} round {round}: {err}"));
                }
            }));
        }
        for task in tasks {
            task.await.expect("join status task");
        }

        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.last_seen_at, "2026-01-02T00:00:00+00:00");

        store.pool().close().await;
        drop_file_db(&path);
    }

    /// 另开一个连接池（同一个库文件）：用来从“另一个连接”角度验证锁行为。
    ///
    /// `busy` 特意可以压得很短：需要“稍等就报 BUSY”的用例不必等满 10s。
    async fn write_pool(path: &Path, busy: Duration) -> SqlitePool {
        SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::from_str(&format!("sqlite:{}", path.display()))
                    .expect("dsn")
                    .busy_timeout(busy),
            )
            .await
            .expect("second pool")
    }

    fn status_update() -> AgentStatusUpdate<'static> {
        AgentStatusUpdate {
            logs_capabilities: None,
            investigation_capabilities: None,
            exec_capabilities: None,
            agent_id: "agent-1",
            instance_id: "inst-1",
            boot_id: "boot-1",
            version: "0.1.0",
            last_seen_at: "2026-01-02T00:00:00+00:00",
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
        }
    }

    /// `517` 的机制本身留一条“文档用例”。
    ///
    /// 延迟事务（默认 `BEGIN`）先读后写，中间别人提交过 → SQLite 必须让这个写失败，
    /// 否则它会基于过期快照写入。这条用例把机制钉在测试里：将来谁把 `begin_write`
    /// 改回 `pool.begin()`，除了并发用例，这里也会直接告诉你为什么错。
    #[tokio::test]
    async fn a_deferred_read_then_write_transaction_fails_when_someone_commits() {
        let (store, path) = file_store("deferred").await;
        register(&store, "hash-d", "agent-1", "inst-1").await;
        let other = write_pool(&path, Duration::from_millis(200)).await;

        let mut tx = store.pool().begin().await.expect("begin deferred");
        sqlx::query_scalar::<_, String>("SELECT agent_id FROM agents WHERE agent_id = ?1")
            .bind("agent-1")
            .fetch_one(&mut *tx)
            .await
            .expect("read inside tx");
        // 别人提交一次 → 上面那个读快照就过期了。
        sqlx::query("UPDATE agents SET hostname = 'y' WHERE agent_id = 'agent-1'")
            .execute(&other)
            .await
            .expect("concurrent commit");

        let failed = sqlx::query("UPDATE agents SET hostname = 'z' WHERE agent_id = 'agent-1'")
            .execute(&mut *tx)
            .await;
        let err = failed.expect_err("延迟事务升级快照必须失败（这正是 517）");
        assert!(
            err.to_string().contains("locked"),
            "期望 database is locked：{err}"
        );

        drop(tx);
        other.close().await;
        store.pool().close().await;
        drop_file_db(&path);
    }

    /// 未知 agent 提前返回时不能把写锁带走（否则后面所有写都要等 10s 才失败）。
    #[tokio::test]
    async fn an_unknown_agent_report_releases_the_write_lock() {
        let (store, path) = file_store("unknown").await;
        // 故意不 register：`record_agent_status` 会 `Ok(false)` 提前返回。
        assert!(
            !store
                .record_agent_status(&status_update())
                .await
                .expect("no error"),
            "未知 agent 返回 false"
        );

        // 另一个连接立刻能写：事务 drop 就该回滚并释放写锁，不用等 busy_timeout。
        let other = write_pool(&path, Duration::from_millis(200)).await;
        sqlx::query("UPDATE agents SET hostname = 'x' WHERE agent_id = 'nobody'")
            .execute(&other)
            .await
            .expect("提前返回必须已经释放写锁");

        other.close().await;
        store.pool().close().await;
        drop_file_db(&path);
    }

    /// WAL 下读快照不妨碍写者提交（把 `journal_mode = WAL` 这个前提也钉住）。
    #[tokio::test]
    async fn an_open_read_snapshot_does_not_block_the_status_write() {
        let (store, path) = file_store("reader").await;
        register(&store, "hash-r", "agent-1", "inst-1").await;

        let reader = write_pool(&path, Duration::from_millis(200)).await;
        let mut read_tx = reader.begin().await.expect("reader txn");
        sqlx::query_scalar::<_, String>("SELECT agent_id FROM agents WHERE agent_id = 'agent-1'")
            .fetch_one(&mut *read_tx)
            .await
            .expect("read");

        store
            .record_agent_status(&status_update())
            .await
            .expect("WAL 下读快照不该挡住写者");

        read_tx.rollback().await.ok();
        reader.close().await;
        store.pool().close().await;
        drop_file_db(&path);
    }

    /// 第二个写者**排队**而不是失败：这是 `BEGIN IMMEDIATE` 相对延迟事务的核心差别。
    #[tokio::test]
    async fn a_second_writer_queues_instead_of_failing() {
        let (store, path) = file_store("queue").await;
        register(&store, "hash-q", "agent-1", "inst-1").await;

        let first = store.begin_write().await.expect("first writer");
        let waiter = {
            let store = store.clone();
            tokio::spawn(async move {
                let mut tx = store.begin_write().await?;
                sqlx::query("UPDATE agents SET hostname = 'w' WHERE agent_id = 'agent-1'")
                    .execute(&mut *tx)
                    .await
                    .map_err(|err| sql_error(err, "queue write"))?;
                tx.commit()
                    .await
                    .map_err(|err| sql_error(err, "queue commit"))?;
                Ok::<(), StoreError>(())
            })
        };

        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !waiter.is_finished(),
            "第二个写者必须还在排队（已结束说明写锁没被提前拿住）"
        );

        first.commit().await.expect("release write lock");
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("排队后应该在 busy_timeout 内完成")
            .expect("join")
            .expect("write");

        store.pool().close().await;
        drop_file_db(&path);
    }

    /// 一次状态上报会按顺序写 4 类表（状态 / 画像 / 证书 / 命令）。多台并发时不能任何一个失败。
    #[tokio::test]
    async fn a_status_report_writing_several_tables_concurrently_all_succeed() {
        let (store, path) = file_store("mixed").await;
        register(&store, "hash-m", "agent-1", "inst-1").await;

        let mut tasks = Vec::new();
        for task in 0..6u32 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                for round in 0..15u32 {
                    let step = format!("{task}/{round}");
                    store
                        .record_agent_status(&status_update())
                        .await
                        .unwrap_or_else(|err| panic!("status {step}: {err}"));
                    store
                        .record_agent_machine_profile(&AgentMachineProfileUpdate {
                            agent_id: "agent-1",
                            node_id: "node-1",
                            hostname: "host-1",
                            machine_id: "machine-1",
                            ip_addresses: None,
                            updated_at: "2026-01-02T00:00:00+00:00",
                        })
                        .await
                        .unwrap_or_else(|err| panic!("profile {step}: {err}"));
                    store
                        .upsert_agent_certificate_status(&StoredAgentCertificateStatus {
                            agent_id: "agent-1".to_string(),
                            not_after: "2026-06-01T00:00:00Z".to_string(),
                            remaining_seconds: 3600,
                            state: "valid".to_string(),
                            last_renewal: None,
                            reported_at: "2026-01-02T00:00:00+00:00".to_string(),
                        })
                        .await
                        .unwrap_or_else(|err| panic!("certificate {step}: {err}"));
                    store
                        .ack_agent_command(
                            "agent-1",
                            "cmd-missing",
                            "2026-01-02T00:00:00+00:00",
                            "succeeded",
                            "",
                        )
                        .await
                        .unwrap_or_else(|err| panic!("ack {step}: {err}"));
                }
            }));
        }
        for task in tasks {
            task.await.expect("join mixed task");
        }

        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.version, "0.1.0");

        store.pool().close().await;
        drop_file_db(&path);
    }

    #[tokio::test]
    async fn stores_uplink_state_and_keeps_it_when_the_next_report_omits_it() {
        let store = store().await;
        register(&store, "hash-u", "agent-1", "inst-1").await;

        // 旧 agent（没带这个字段）：写入不失败，读出为 None。
        store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.1.0",
                last_seen_at: "2026-01-02T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
            })
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert!(agent.uplink_state.is_none());

        // 上报实际生效的上送状态：读写一致（target / source / 失败标志逐项对得上）。
        store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.2.0",
                last_seen_at: "2026-01-03T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: Some(uplink_state("tcp", Some("10.0.1.9:9000"), "grant", true)),
            })
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(
            agent.uplink_state,
            Some(uplink_state("tcp", Some("10.0.1.9:9000"), "grant", true))
        );

        // 关键语义（与 local_work 的文档口径一致）：本次没带（None）保持上一次的值，
        // 不清成 NULL —— 否则「这台为什么不上送」的最后一份可信答案会被一次旧版心跳擦掉。
        store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.2.0",
                last_seen_at: "2026-01-04T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
            })
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(
            agent.uplink_state,
            Some(uplink_state("tcp", Some("10.0.1.9:9000"), "grant", true))
        );
    }

    #[tokio::test]
    async fn stores_agent_discovery_policy_version_and_distinguishes_none_from_zero() {
        let store = store().await;
        register(&store, "hash-l", "agent-1", "inst-1").await;

        // 旧 agent（没带新字段）：写入必须不失败，且留 NULL。
        let legacy = store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.1.0",
                last_seen_at: "2026-01-02T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
            })
            .await
            .unwrap();
        assert!(legacy);
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.last_discovery_policy_version, None);

        // 上报实际生效的版本：读写一致。
        let recorded = store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.2.0",
                last_seen_at: "2026-01-03T00:00:00+00:00",
                memory_bytes: Some(4096),
                cpu_percent: Some(1.5),
                cpu_cores: None,
                admin_latency_ms: Some(7),
                discovery_policy_version: Some(2),
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
            })
            .await
            .unwrap();
        assert!(recorded);
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.last_discovery_policy_version, Some(2));

        // 版本 0 是一个真实版本，必须与 None（还没拉到）区分开。
        store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.2.0",
                last_seen_at: "2026-01-04T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: Some(0),
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
            })
            .await
            .unwrap();
        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.last_discovery_policy_version, Some(0));
    }

    /// 凭据续期的「实例必须匹配」以**内存**为准。
    ///
    /// `agents.current_instance_id` 已不再随心跳更新（那是每 30 秒一次的白写），而 agentd
    /// 重启会换实例号 —— 只看库会把正常续期拒成 401，把机器锁在门外。
    #[tokio::test]
    async fn renewal_accepts_the_instance_reported_in_memory() {
        let store = store().await;
        register(&store, "hash-r2", "agent-1", "inst-1").await;

        // agentd 重启后换了实例号：只通过心跳进来，不再落库。
        store
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-1",
                instance_id: "inst-2",
                boot_id: "",
                version: "0.9.0",
                last_seen_at: "2026-01-04T00:00:00+00:00",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
            })
            .await
            .expect("record status");
        // 前提：库里那份确实没被心跳改写。
        let staged: Option<String> =
            sqlx::query_scalar("SELECT current_instance_id FROM agents WHERE agent_id = 'agent-1'")
                .fetch_one(store.pool())
                .await
                .expect("read staged instance");
        assert_eq!(
            staged.as_deref(),
            Some("inst-1"),
            "心跳不该再写 current_instance_id"
        );

        // 完全不相干的实例仍然被拒（闸门没有被放开）。
        assert!(
            !store
                .renew_agent_credential(&RenewCredential {
                    agent_id: "agent-1",
                    instance_id: "inst-9",
                    current_token_hash: Some("cred-hash-agent-1"),
                    new_credential_id: "cred-x",
                    new_token_hash: "cred-hash-x",
                    auth_scheme: "certificate",
                    issued_at: "2026-02-01T00:00:00+00:00",
                    expires_at: "2027-01-01T00:00:00+00:00",
                })
                .await
                .expect("renew attempt"),
            "对不上的实例必须拒绝"
        );

        // 内存里那个实例（重启后的新实例）必须能续期。
        assert!(
            store
                .renew_agent_credential(&RenewCredential {
                    agent_id: "agent-1",
                    instance_id: "inst-2",
                    current_token_hash: Some("cred-hash-agent-1"),
                    new_credential_id: "cred-2",
                    new_token_hash: "cred-hash-2",
                    auth_scheme: "certificate",
                    issued_at: "2026-02-01T00:00:00+00:00",
                    expires_at: "2027-01-01T00:00:00+00:00",
                })
                .await
                .expect("renew"),
            "重启后的新实例必须能续期"
        );
    }

    /// 网卡地址被上报成空数组时要**清空**（旧 SQL 的 `COALESCE` 语义：有值就盖）。
    #[tokio::test]
    async fn an_empty_address_list_clears_the_known_addresses() {
        let store = store().await;
        register(&store, "hash-a2", "agent-1", "inst-1").await;

        store
            .record_agent_machine_profile(&AgentMachineProfileUpdate {
                agent_id: "agent-1",
                node_id: "node-1",
                hostname: "host-1",
                machine_id: "mid-1",
                ip_addresses: Some(r#"["en0 10.0.0.5/24"]"#),
                updated_at: "2026-01-02T00:00:00+00:00",
            })
            .await
            .expect("profile");
        assert_eq!(
            store
                .get_agent("agent-1")
                .await
                .unwrap()
                .unwrap()
                .ip_addresses,
            vec!["en0 10.0.0.5/24".to_string()]
        );

        // 网卡都拔了：`[]` 是个值，不是“没带”。
        store
            .record_agent_machine_profile(&AgentMachineProfileUpdate {
                agent_id: "agent-1",
                node_id: "",
                hostname: "",
                machine_id: "",
                ip_addresses: Some("[]"),
                updated_at: "2026-01-02T00:01:00+00:00",
            })
            .await
            .expect("profile");
        assert!(
            store
                .get_agent("agent-1")
                .await
                .unwrap()
                .unwrap()
                .ip_addresses
                .is_empty(),
            "空数组必须清掉旧地址"
        );
    }

    /// 重启后（运行态为空）页面看到的是**库里那份上次已知**，而不是空白。
    ///
    /// 同时把“库里的那份是什么”钉住：它是**注册时**的快照，不是进程里最后一次上报
    /// （心跳只进内存，已随进程消失）。
    #[tokio::test]
    async fn a_restart_falls_back_to_the_last_persisted_snapshot() {
        let (before_restart, path) = file_store("cold").await;
        register(&before_restart, "hash-c2", "agent-1", "inst-1").await;

        let mut reported = status_update();
        reported.version = "v-reported";
        reported.last_seen_at = "2026-05-05T00:00:00+00:00";
        before_restart
            .record_agent_status(&reported)
            .await
            .expect("record status");
        // 同一个进程里读：看到的是内存里的最新值。
        assert_eq!(
            before_restart
                .get_agent("agent-1")
                .await
                .unwrap()
                .unwrap()
                .version,
            "v-reported"
        );

        // 另一个 store 句柄（带一份空运行态）= 重启后的网关。
        let after_restart = SqliteStore::connect_path(&path)
            .await
            .expect("reopen store");
        let agent = after_restart
            .get_agent("agent-1")
            .await
            .expect("get")
            .expect("agent");
        assert_eq!(agent.instance_id, "inst-1");
        assert_eq!(
            agent.version, "0.1.0",
            "重启后看到的是注册时那份快照，不是进程里最后的上报"
        );
        assert_ne!(
            agent.last_seen_at, "2026-05-05T00:00:00+00:00",
            "重启后不该凭空看到上一段进程的 last_seen"
        );

        before_restart.pool().close().await;
        after_restart.pool().close().await;
        drop_file_db(&path);
    }

    /// 指标端点的身份投影也要叠加内存里的机器画像（否则会拿旧主机名去 join）。
    #[tokio::test]
    async fn identities_include_the_machine_profile_from_memory() {
        let store = store().await;
        register(&store, "hash-i2", "agent-1", "inst-1").await;
        store
            .record_agent_machine_profile(&AgentMachineProfileUpdate {
                agent_id: "agent-1",
                node_id: "node-mem",
                hostname: "host-mem",
                machine_id: "mid-mem",
                ip_addresses: Some(r#"["en0 10.0.7.7/24"]"#),
                updated_at: "2026-01-02T00:00:00+00:00",
            })
            .await
            .expect("profile");

        let identities = store.list_agent_identities().await.expect("identities");
        let identity = identities
            .iter()
            .find(|identity| identity.agent_id == "agent-1")
            .expect("identity");
        assert_eq!(identity.hostname, "host-mem");
        assert_eq!(identity.node_id, "node-mem");
        assert_eq!(identity.ip_addresses, vec!["en0 10.0.7.7/24".to_string()]);
    }

    #[tokio::test]
    async fn renews_credential_and_invalidates_previous_hash() {
        let store = store().await;
        register(&store, "hash-g", "agent-1", "inst-1").await;

        let renewed = store
            .renew_agent_credential(&RenewCredential {
                agent_id: "agent-1",
                instance_id: "inst-1",
                current_token_hash: Some("cred-hash-agent-1"),
                new_credential_id: "cred-2",
                new_token_hash: "cred-hash-2",
                auth_scheme: "certificate",
                issued_at: "2026-02-01T00:00:00+00:00",
                expires_at: "2027-01-01T00:00:00+00:00",
            })
            .await
            .unwrap();
        assert!(renewed);

        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.credential_id, "cred-2");
        assert_eq!(agent.credential_token_hash, "cred-hash-2");
        assert_eq!(agent.credential_status, StoredCredentialStatus::Active);

        // 旧凭据立即失效，且不能再用来续期。
        let with_old = store
            .renew_agent_credential(&RenewCredential {
                agent_id: "agent-1",
                instance_id: "inst-1",
                current_token_hash: Some("cred-hash-agent-1"),
                new_credential_id: "cred-3",
                new_token_hash: "cred-hash-3",
                auth_scheme: "certificate",
                issued_at: "2026-02-02T00:00:00+00:00",
                expires_at: "2027-01-01T00:00:00+00:00",
            })
            .await
            .unwrap();
        assert!(!with_old);
    }

    #[tokio::test]
    async fn revoking_current_credential_locks_agent_out() {
        let store = store().await;
        register(&store, "hash-h", "agent-1", "inst-1").await;

        assert!(
            store
                .revoke_agent_credential("agent-1", "cred-agent-1")
                .await
                .unwrap()
        );
        // 重复吊销是无操作。
        assert!(
            !store
                .revoke_agent_credential("agent-1", "cred-agent-1")
                .await
                .unwrap()
        );

        let agent = store.get_agent("agent-1").await.unwrap().expect("agent");
        assert_eq!(agent.credential_status, StoredCredentialStatus::Revoked);
    }

    #[tokio::test]
    async fn lists_and_filters_agents_with_pagination() {
        let store = store().await;
        register(&store, "hash-i", "agent-1", "inst-1").await;
        register(&store, "hash-j", "agent-2", "inst-2").await;

        let all = store.list_agents(&AgentQuery::default()).await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].agent_id, "agent-1");

        let page = store
            .list_agents(&AgentQuery {
                limit: Some(1),
                offset: 1,
                ..AgentQuery::default()
            })
            .await
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].agent_id, "agent-2");

        let other_tenant = store
            .list_agents(&AgentQuery {
                tenant_id: Some("tenant-other".to_string()),
                ..AgentQuery::default()
            })
            .await
            .unwrap();
        assert!(other_tenant.is_empty());

        let identities = store.list_agent_identities().await.unwrap();
        assert_eq!(
            identities
                .iter()
                .map(|identity| identity.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["agent-1", "agent-2"]
        );
    }

    #[tokio::test]
    async fn lists_agent_identities_with_hostname_and_addresses() {
        let store = store().await;
        register(&store, "hash-i", "agent-1", "inst-1").await;
        store
            .record_agent_machine_profile(&AgentMachineProfileUpdate {
                agent_id: "agent-1",
                node_id: "node-1",
                hostname: "host-1",
                machine_id: "mid-1",
                ip_addresses: Some(r#"["en0 10.0.0.5/24","utun100 100.64.0.9/32"]"#),
                updated_at: "2026-01-01T00:00:00Z",
            })
            .await
            .unwrap();

        let identities = store.list_agent_identities().await.unwrap();
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].agent_id, "agent-1");
        assert_eq!(identities[0].node_id, "node-1");
        assert_eq!(identities[0].hostname, "host-1");
        assert_eq!(
            identities[0].ip_addresses,
            vec![
                "en0 10.0.0.5/24".to_string(),
                "utun100 100.64.0.9/32".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn revokes_enrollment_token_by_id() {
        let store = store().await;
        store
            .insert_enrollment_token(&token("hash-k", 1))
            .await
            .unwrap();

        assert!(store.revoke_enrollment_token("token-hash-k").await.unwrap());
        assert!(!store.revoke_enrollment_token("token-hash-k").await.unwrap());

        let stored = store
            .get_enrollment_token("hash-k")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(stored.status, StoredEnrollmentTokenStatus::Revoked);
        assert!(stored.revoked_at.is_some());

        let result = store
            .validate_bootstrap_token(&bootstrap("hash-k"))
            .await
            .unwrap();
        assert_eq!(result, Err(EnrollmentTokenRejection::NotActive));
    }

    #[tokio::test]
    async fn imports_legacy_json_store_once() {
        let dir = std::env::temp_dir().join(format!(
            "wist-gateway-legacy-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let legacy_path = dir.join("wist-gateway-store.json");
        std::fs::write(
            &legacy_path,
            r#"{
              "enrollment_tokens": {},
              "agents": {
                "agent-legacy": {
                  "agent_id": "agent-legacy",
                  "instance_id": "inst-legacy",
                  "tenant_id": "tenant-test",
                  "environment_id": "env-test",
                  "node_id": "node-legacy",
                  "hostname": "host-legacy",
                  "machine_id": "machine-legacy",
                  "version": "0.0.9",
                  "credential_id": "cred-legacy",
                  "credential_token_hash": "cred-hash-legacy",
                  "credential_issued_at": "2025-12-01T00:00:00+00:00",
                  "credential_expires_at": "2026-12-01T00:00:00+00:00",
                  "credential_status": "active",
                  "registered_at": "2025-12-01T00:00:00+00:00",
                  "last_seen_at": "2026-01-01T00:00:00+00:00"
                }
              }
            }"#,
        )
        .unwrap();
        let store = SqliteStore::connect_path(&dir.join("db.sqlite"))
            .await
            .unwrap();

        assert!(store.import_legacy_json(&legacy_path).await.unwrap());
        let agent = store
            .get_agent("agent-legacy")
            .await
            .unwrap()
            .expect("imported agent");
        assert_eq!(agent.credential_token_hash, "cred-hash-legacy");
        assert_eq!(agent.version, "0.0.9");
        // 源文件已归档，二次启动不会重复导入。
        assert!(!legacy_path.exists());
        assert!(!store.import_legacy_json(&legacy_path).await.unwrap());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn enqueues_acks_and_supersedes_agent_commands() {
        let store = store().await;
        assert!(
            store
                .list_pending_agent_commands("agent-a", 8)
                .await
                .unwrap()
                .is_empty()
        );

        let first = StoredAgentCommand {
            command_id: "cmd-1".to_string(),
            agent_id: "agent-a".to_string(),
            kind: "refresh_facts".to_string(),
            params: String::new(),
            requested_at_ms: 1_700_000_000_000,
            acked_at: None,
            claimed_at: None,
            outcome: None,
            detail: None,
            requested_by: String::new(),
        };
        store.enqueue_agent_command(&first, true).await.unwrap();
        assert_eq!(
            store
                .list_pending_agent_commands("agent-a", 8)
                .await
                .unwrap(),
            vec![first.clone()]
        );

        // 同一个 id 重提：不能把自己标成 superseded（INSERT 是 DO NOTHING，
        // 一旦先被 superseded 就永远不会下发）。
        store.enqueue_agent_command(&first, true).await.unwrap();
        let pending = store
            .list_pending_agent_commands("agent-a", 8)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].command_id, "cmd-1");
        assert!(pending[0].acked_at.is_none());

        // 确认是条件更新：同一 id 只生效一次，旧 id 不影响当前命令。
        assert!(
            store
                .ack_agent_command("agent-a", "cmd-1", "t1", "succeeded", "ok")
                .await
                .unwrap()
        );
        assert!(
            !store
                .ack_agent_command("agent-a", "cmd-1", "t2", "failed", "late")
                .await
                .unwrap()
        );
        assert!(
            !store
                .ack_agent_command("agent-a", "cmd-old", "t2", "failed", "unknown")
                .await
                .unwrap()
        );
        assert!(
            store
                .list_pending_agent_commands("agent-a", 8)
                .await
                .unwrap()
                .is_empty()
        );

        // 同 kind 覆盖：旧命令标成 superseded，只剩最新一条待下发。
        let second = StoredAgentCommand {
            command_id: "cmd-2".to_string(),
            requested_at_ms: 1_700_000_000_100,
            ..first.clone()
        };
        store.enqueue_agent_command(&second, true).await.unwrap();
        let third = StoredAgentCommand {
            command_id: "cmd-3".to_string(),
            requested_at_ms: 1_700_000_000_200,
            ..first.clone()
        };
        store.enqueue_agent_command(&third, true).await.unwrap();

        let pending = store
            .list_pending_agent_commands("agent-a", 8)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].command_id, "cmd-3");

        let latest = store
            .get_latest_agent_command("agent-a", "refresh_facts")
            .await
            .unwrap()
            .expect("latest");
        assert_eq!(latest.command_id, "cmd-3");
        let superseded = store
            .get_latest_agent_command("agent-a", "refresh_facts")
            .await
            .unwrap()
            .expect("latest");
        assert!(superseded.acked_at.is_none(), "最新一条仍是待执行");
    }

    #[tokio::test]
    async fn agent_commands_keep_the_requested_by_audit_field() {
        // G1：命令落库必须能回答“这是谁发起的”——否则在客户机上读文件/路径这种动作，
        // 库里只留了一个 kind。待下发与“最近一次”两条读路径都要带回来。
        let store = store().await;
        let command = StoredAgentCommand {
            command_id: "cmd-audit".to_string(),
            agent_id: "agent-a".to_string(),
            kind: "investigate".to_string(),
            params: "{}".to_string(),
            requested_at_ms: 1_700_000_000_000,
            acked_at: None,
            claimed_at: None,
            outcome: None,
            detail: None,
            requested_by: "admin:0123456789ab".to_string(),
        };
        store.enqueue_agent_command(&command, true).await.unwrap();

        let pending = store
            .list_pending_agent_commands("agent-a", 8)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].requested_by, "admin:0123456789ab");

        let latest = store
            .get_latest_agent_command("agent-a", "investigate")
            .await
            .unwrap()
            .expect("latest");
        assert_eq!(latest.requested_by, "admin:0123456789ab");
    }

    #[tokio::test]
    async fn an_accepted_ack_claims_the_command_without_finishing_it() {
        // 阶段回报（`accepted`）：命令被取走、还在跑 —— 只记 `claimed_at`，
        // 命令**仍在**待下发集合里（agent 重启后还能拿到，agent 侧台账去重），
        // 终态到达时才收口，且不能把认领时刻覆盖掉。
        let store = store().await;
        let command = StoredAgentCommand {
            command_id: "cmd-claim".to_string(),
            agent_id: "agent-a".to_string(),
            kind: "investigate".to_string(),
            params: "{}".to_string(),
            requested_at_ms: 1_700_000_000_000,
            acked_at: None,
            claimed_at: None,
            outcome: None,
            detail: None,
            requested_by: String::new(),
        };
        store.enqueue_agent_command(&command, true).await.unwrap();

        assert!(
            store
                .ack_agent_command(
                    "agent-a",
                    "cmd-claim",
                    "2026-11-01T09:33:02Z",
                    command_outcome::ACCEPTED,
                    "已取走，扫描中",
                )
                .await
                .unwrap()
        );

        let claimed = store
            .get_latest_agent_command("agent-a", "investigate")
            .await
            .unwrap()
            .expect("latest");
        assert_eq!(claimed.claimed_at.as_deref(), Some("2026-11-01T09:33:02Z"));
        assert_eq!(claimed.acked_at, None, "阶段回报不是终态");
        assert_eq!(claimed.outcome, None);
        assert_eq!(
            store
                .list_pending_agent_commands("agent-a", 8)
                .await
                .unwrap()
                .len(),
            1,
            "认领后仍要留在待下发集合里（agent 重启不丢命令）"
        );

        // 重复的阶段回报（命令重发、ack 丢了重来）不能把认领时刻往后推。
        assert!(
            store
                .ack_agent_command(
                    "agent-a",
                    "cmd-claim",
                    "2026-11-01T09:33:05Z",
                    command_outcome::ACCEPTED,
                    "已取走，扫描中",
                )
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .get_latest_agent_command("agent-a", "investigate")
                .await
                .unwrap()
                .expect("latest")
                .claimed_at
                .as_deref(),
            Some("2026-11-01T09:33:02Z"),
            "认领时刻只认第一次"
        );

        assert!(
            store
                .ack_agent_command(
                    "agent-a",
                    "cmd-claim",
                    "2026-11-01T09:35:17Z",
                    command_outcome::SUCCEEDED,
                    "6 项正常 / 1 项警告",
                )
                .await
                .unwrap()
        );
        let done = store
            .get_latest_agent_command("agent-a", "investigate")
            .await
            .unwrap()
            .expect("latest");
        assert_eq!(done.acked_at.as_deref(), Some("2026-11-01T09:35:17Z"));
        assert_eq!(done.outcome.as_deref(), Some(command_outcome::SUCCEEDED));
        assert_eq!(
            done.claimed_at.as_deref(),
            Some("2026-11-01T09:33:02Z"),
            "终态不能把认领时刻覆盖掉"
        );
        assert!(
            store
                .list_pending_agent_commands("agent-a", 8)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// `accepted` 的两条边界：不认识的命令 / 已被网关收口的命令都不能被它“复活”。
    ///
    /// 为什么重要：`accepted` 只在 `acked_at IS NULL` 上生效。一旦这个守卫写错（比如
    /// 漏了 `acked_at IS NULL`），迟到的阶段回报会把已 `expired` 的命令重新拉回待下发集，
    /// 最后变成“网关把同一条命令又派一遍”。
    #[tokio::test]
    async fn an_accepted_ack_does_not_revive_an_unknown_or_finished_command() {
        let store = store().await;

        // 不认识的 command_id：命中 0 行（agent 回了一条不在册的命令）。
        assert!(
            !store
                .ack_agent_command(
                    "agent-a",
                    "cmd-missing",
                    "2026-11-01T09:33:02Z",
                    command_outcome::ACCEPTED,
                    "已取走，扫描中",
                )
                .await
                .unwrap(),
            "未知命令不能算认领成功"
        );

        // 已过待执行窗口的命令：网关已经把它收口为 expired。
        store
            .enqueue_agent_command(
                &StoredAgentCommand {
                    command_id: "cmd-expired".to_string(),
                    agent_id: "agent-a".to_string(),
                    kind: "investigate".to_string(),
                    params: "{}".to_string(),
                    requested_at_ms: 1_700_000_000_000,
                    acked_at: None,
                    claimed_at: None,
                    outcome: None,
                    detail: None,
                    requested_by: String::new(),
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .expire_pending_agent_commands("agent-a", 1_700_000_500_000, "2026-11-01T09:40:00Z")
                .await
                .unwrap(),
            1
        );
        assert!(
            !store
                .ack_agent_command(
                    "agent-a",
                    "cmd-expired",
                    "2026-11-01T09:41:00Z",
                    command_outcome::ACCEPTED,
                    "已取走，扫描中",
                )
                .await
                .unwrap(),
            "已收口的命令不接受阶段回报"
        );
        let latest = store
            .get_latest_agent_command("agent-a", "investigate")
            .await
            .unwrap()
            .expect("latest");
        assert_eq!(
            latest.outcome.as_deref(),
            Some(command_outcome::EXPIRED),
            "仍是被网关收口的终态"
        );
        assert_eq!(latest.claimed_at, None, "迟到的 accepted 不能补写认领时刻");
        assert!(
            store
                .list_pending_agent_commands("agent-a", 8)
                .await
                .unwrap()
                .is_empty(),
            "已收口的命令不能因为一条 accepted 重新排队"
        );
    }

    fn investigate_command(id: &str, agent_id: &str, at_ms: i64) -> StoredAgentCommand {
        StoredAgentCommand {
            command_id: id.to_string(),
            agent_id: agent_id.to_string(),
            kind: "investigate".to_string(),
            params: r#"{"topic":"disk"}"#.to_string(),
            requested_at_ms: at_ms,
            acked_at: None,
            claimed_at: None,
            outcome: None,
            detail: None,
            requested_by: "center".to_string(),
        }
    }

    /// 某台 agent 的「最近几条调查」：新 → 旧、只看窗口内、只认该 kind、受 limit 约束。
    ///
    /// 机队上报里的 `investigations[]` 就靠这条查询：窗口 / 条数错了，中心页会
    /// 显示一台早就没事的机器「还在查」。
    #[tokio::test]
    async fn recent_agent_commands_are_newest_first_windowed_and_limited() {
        let store = store().await;
        let now = Utc::now().timestamp_millis();
        store
            .enqueue_agent_command(&investigate_command("cmd-new", "agent-a", now), false)
            .await
            .unwrap();
        store
            .enqueue_agent_command(
                &investigate_command("cmd-old", "agent-a", now - 86_400_000),
                false,
            )
            .await
            .unwrap();
        store
            .enqueue_agent_command(
                &investigate_command("cmd-stale", "agent-a", now - 8 * 86_400_000),
                false,
            )
            .await
            .unwrap();
        // 别的 kind / 别的 agent 都不能串进来。
        let mut other_kind = investigate_command("cmd-other-kind", "agent-a", now);
        other_kind.kind = "fact-refresh".to_string();
        store
            .enqueue_agent_command(&other_kind, false)
            .await
            .unwrap();
        store
            .enqueue_agent_command(
                &investigate_command("cmd-other-agent", "agent-b", now),
                false,
            )
            .await
            .unwrap();

        let recent = store
            .list_recent_agent_commands("agent-a", "investigate", now - 7 * 86_400_000, 3)
            .await
            .expect("list recent");
        let ids: Vec<&str> = recent
            .iter()
            .map(|command| command.command_id.as_str())
            .collect();
        assert_eq!(
            ids,
            ["cmd-new", "cmd-old"],
            "新 → 旧、窗口外与别的 kind/agent 都不算"
        );

        let limited = store
            .list_recent_agent_commands("agent-a", "investigate", 0, 1)
            .await
            .expect("list recent");
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].command_id, "cmd-new");
    }

    /// 按 id 读命令（幂等判断用）：跨 agent 唯一，读不到就是 `None`。
    #[tokio::test]
    async fn get_agent_command_reads_by_id_across_agents() {
        let store = store().await;
        let now = Utc::now().timestamp_millis();
        store
            .enqueue_agent_command(&investigate_command("cmd-a1", "agent-a", now), false)
            .await
            .unwrap();

        let found = store
            .get_agent_command("cmd-a1")
            .await
            .expect("get")
            .expect("exists");
        assert_eq!(found.agent_id, "agent-a");
        assert!(
            store
                .get_agent_command("cmd-missing")
                .await
                .expect("get")
                .is_none()
        );
    }

    /// 在飞闸：已回执的不算；`exclude_command_id` 用于「自查重试」不打自己；
    /// 超出待执行窗口的行也不算（否则一台离线机器会永久堵住后续下发）。
    #[tokio::test]
    async fn has_pending_agent_command_ignores_settled_excluded_and_expired_rows() {
        let store = store().await;
        let now = Utc::now().timestamp_millis();
        store
            .enqueue_agent_command(&investigate_command("cmd-live", "agent-a", now), false)
            .await
            .unwrap();
        assert!(
            store
                .has_pending_agent_command("agent-a", "investigate", now - 3_600_000, None)
                .await
                .expect("check")
        );
        assert!(
            !store
                .has_pending_agent_command(
                    "agent-a",
                    "investigate",
                    now - 3_600_000,
                    Some("cmd-live")
                )
                .await
                .expect("check"),
            "自查重试不能把自己当成在飞"
        );

        // 超出窗口：这条还没被 `expire_pending_agent_commands` 扫到，但已经不再下发，
        // 不能再堵住新的下发（离线机器上这是唯一的解锁路径）。
        assert!(
            !store
                .has_pending_agent_command("agent-a", "investigate", now + 1, None)
                .await
                .expect("check"),
            "早于待执行窗口的行不算在飞"
        );

        store
            .ack_agent_command(
                "agent-a",
                "cmd-live",
                "2026-01-01T00:00:00Z",
                "succeeded",
                "ok",
            )
            .await
            .expect("ack");
        assert!(
            !store
                .has_pending_agent_command("agent-a", "investigate", now - 3_600_000, None)
                .await
                .expect("check"),
            "已回执的不算在飞"
        );
    }

    /// 队列视图：状态过滤、队列态升序（先到先执行）、终态降序、计数。
    #[tokio::test]
    async fn agent_command_queue_filters_states_and_orders_by_state() {
        let store = store().await;
        let now = Utc::now().timestamp_millis();
        for (id, agent, at) in [
            ("cmd-queued-1", "agent-a", now - 3_000),
            ("cmd-queued-2", "agent-a", now - 2_000),
        ] {
            store
                .enqueue_agent_command(&investigate_command(id, agent, at), false)
                .await
                .unwrap();
        }
        // 另一台机器的命令不能串进单机视图。
        store
            .enqueue_agent_command(
                &investigate_command("cmd-other-agent", "agent-b", now),
                false,
            )
            .await
            .unwrap();
        // 一条已认领、一条已回执。
        store
            .ack_agent_command(
                "agent-a",
                "cmd-queued-2",
                &Utc::now().to_rfc3339(),
                "accepted",
                "扫描中",
            )
            .await
            .unwrap();
        store
            .ack_agent_command(
                "agent-b",
                "cmd-other-agent",
                &Utc::now().to_rfc3339(),
                "succeeded",
                "ok",
            )
            .await
            .unwrap();

        let queued = store
            .list_agent_commands(Some("agent-a"), Some("queued"), 10)
            .await
            .expect("queued");
        assert_eq!(
            queued
                .iter()
                .map(|command| command.command_id.as_str())
                .collect::<Vec<_>>(),
            ["cmd-queued-1"],
            "只出未被取走的那条"
        );

        let claimed = store
            .list_agent_commands(Some("agent-a"), Some("claimed"), 10)
            .await
            .expect("claimed");
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].command_id, "cmd-queued-2");

        let all = store
            .list_agent_commands(Some("agent-a"), Some("all"), 10)
            .await
            .expect("all");
        assert_eq!(
            all.iter()
                .map(|command| command.command_id.as_str())
                .collect::<Vec<_>>(),
            ["cmd-queued-2", "cmd-queued-1"],
            "全部视图按新 → 旧"
        );

        // 计数：不受 limit / list 内容影响。
        assert_eq!(
            store
                .count_agent_commands(Some("agent-a"), Some("queued"))
                .await
                .expect("count queued"),
            1
        );
        assert_eq!(
            store
                .count_agent_commands(None, Some("claimed"))
                .await
                .expect("count claimed"),
            1
        );
        assert_eq!(
            store
                .count_agent_commands(None, Some("acked"))
                .await
                .expect("count acked"),
            1
        );
    }

    #[tokio::test]
    async fn expires_pending_agent_commands_outside_the_window() {
        let store = store().await;
        let base = StoredAgentCommand {
            command_id: "cmd-old".to_string(),
            agent_id: "agent-a".to_string(),
            kind: "refresh_facts".to_string(),
            params: String::new(),
            requested_at_ms: 1_700_000_000_000,
            acked_at: None,
            claimed_at: None,
            outcome: None,
            detail: None,
            requested_by: String::new(),
        };
        store.enqueue_agent_command(&base, false).await.unwrap();
        let fresh = StoredAgentCommand {
            command_id: "cmd-fresh".to_string(),
            requested_at_ms: 1_700_000_900_000,
            ..base.clone()
        };
        store.enqueue_agent_command(&fresh, false).await.unwrap();
        // 另一台 Agent 的同龄旧命令不能被别人的一次收口带走。
        let other = StoredAgentCommand {
            command_id: "cmd-other".to_string(),
            agent_id: "agent-b".to_string(),
            ..base.clone()
        };
        store.enqueue_agent_command(&other, false).await.unwrap();

        let expired = store
            .expire_pending_agent_commands("agent-a", 1_700_000_500_000, "2026-10-26T00:00:00Z")
            .await
            .unwrap();
        assert_eq!(expired, 1);

        let pending = store
            .list_pending_agent_commands("agent-a", 8)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].command_id, "cmd-fresh");
        // 被收口的那条已经终结：迟到的 agent 确认不能再改写它。
        assert!(
            !store
                .ack_agent_command("agent-a", "cmd-old", "t2", "succeeded", "late")
                .await
                .unwrap()
        );
        let latest = store
            .get_latest_agent_command("agent-a", "refresh_facts")
            .await
            .unwrap()
            .expect("latest");
        assert_eq!(latest.command_id, "cmd-fresh");
        assert!(latest.acked_at.is_none());

        assert_eq!(
            store
                .list_pending_agent_commands("agent-b", 8)
                .await
                .unwrap()
                .len(),
            1
        );
        // 幂等：已收口的不再计数。
        assert_eq!(
            store
                .expire_pending_agent_commands("agent-a", 1_700_000_500_000, "t2")
                .await
                .unwrap(),
            0
        );
    }

    /// 采集预检的本机实测：一台一条、覆盖式，且 `unreadable` 要能完整来回。
    #[tokio::test]
    async fn upserts_and_reads_the_agent_path_probe() {
        let store = store().await;
        assert!(
            store
                .get_agent_path_probe("agent-a")
                .await
                .unwrap()
                .is_none()
        );

        let first = StoredAgentPathProbe {
            agent_id: "agent-a".to_string(),
            observed_at: "2026-10-26T00:00:00Z".to_string(),
            probed_paths: vec![
                "/var/log/containers".to_string(),
                "/var/lib/docker/containers".to_string(),
            ],
            present_paths: vec!["/var/lib/docker/containers".to_string()],
            unreadable_paths: vec![UnreadablePath {
                path: "/var/log/pods".to_string(),
                error: "permission denied".to_string(),
            }],
            received_at: "2026-10-26T00:00:01Z".to_string(),
        };
        store.upsert_agent_path_probe(&first).await.unwrap();
        // 原始错误必须原样回来 —— 它是「该去改权限还是该换机器」的唯一依据。
        assert_eq!(
            store.get_agent_path_probe("agent-a").await.unwrap(),
            Some(first.clone())
        );

        // 再探一次即覆盖（旧的实测不该与新的合并）。
        let second = StoredAgentPathProbe {
            observed_at: "2026-10-26T00:10:00Z".to_string(),
            probed_paths: vec![
                "/var/log/containers".to_string(),
                "/var/lib/docker/containers".to_string(),
            ],
            present_paths: vec!["/var/log/containers".to_string()],
            unreadable_paths: Vec::new(),
            ..first
        };
        store.upsert_agent_path_probe(&second).await.unwrap();
        assert_eq!(
            store.get_agent_path_probe("agent-a").await.unwrap(),
            Some(second)
        );
    }

    /// 调查的按 agent 授权：**无行 = 默认全关**、`[]` = 显式全关。
    ///
    /// 两者在下发行为上都是“一个面都没开”（与采集面一致），存储上仍分开：
    /// 一个回答“没配过”，一个回答“配成了空”。
    /// `try_insert` 把「id 已存在」当成 `Ok(false)`，而不是把冲突变成错误：
    /// 审批单 id 带时间戳，撞了应当换一个 id 重试。
    #[tokio::test]
    async fn try_insert_action_approval_reports_duplicates_instead_of_failing() {
        let store = store().await;
        let approval = StoredActionApproval {
            approval_id: "apv-dup".to_string(),
            agent_id: "agent-1".to_string(),
            plan_digest: format!("plan-v1:sha256:{}", "a".repeat(64)),
            risk_level: "R2".to_string(),
            requested_by: "admin:test".to_string(),
            reason: None,
            requested_at: "2026-06-01T00:00:00Z".to_string(),
            plan_json: "{}".to_string(),
            required_approvers: 1,
            status: "pending".to_string(),
            approved_at: None,
            expires_at: "2026-06-02T00:00:00Z".to_string(),
            issued_plan_json: None,
        };

        assert!(store.try_insert_action_approval(&approval).await.unwrap());
        assert!(!store.try_insert_action_approval(&approval).await.unwrap());
        // “必须插入”的旧语义仍然会报错。
        assert!(store.insert_action_approval(&approval).await.is_err());

        let mut other = approval.clone();
        other.approval_id = "apv-dup-2".to_string();
        assert!(store.try_insert_action_approval(&other).await.unwrap());
    }

    /// 入队失败后回滚「已签发」标记。
    ///
    /// 关键性质：撤回后**能重新签发**。否则「签发成功、下发失败」这条路就堵死了 ——
    /// 审批单永久显示已签发，重签又被 `approval_already_issued` 拒。
    #[tokio::test]
    async fn clearing_the_issued_marker_makes_the_approval_signable_again() {
        let store = store().await;
        store
            .insert_action_approval(&StoredActionApproval {
                approval_id: "apv-rollback".to_string(),
                agent_id: "agent-1".to_string(),
                plan_digest: format!("plan-v1:sha256:{}", "b".repeat(64)),
                risk_level: "R2".to_string(),
                requested_by: "admin:test".to_string(),
                reason: None,
                requested_at: "2026-06-01T00:00:00Z".to_string(),
                plan_json: "{}".to_string(),
                required_approvers: 1,
                status: "approved".to_string(),
                approved_at: Some("2026-06-01T00:00:00Z".to_string()),
                expires_at: "2026-06-02T00:00:00Z".to_string(),
                issued_plan_json: None,
            })
            .await
            .unwrap();

        assert!(
            store
                .set_action_approval_issued("apv-rollback", "{\"v\":1}")
                .await
                .unwrap()
        );
        assert!(
            !store
                .set_action_approval_issued("apv-rollback", "{\"v\":2}")
                .await
                .unwrap(),
            "已签发之后不允许再写第二份"
        );

        assert!(
            store
                .clear_action_approval_issued("apv-rollback")
                .await
                .unwrap()
        );
        let row = store
            .get_action_approval("apv-rollback")
            .await
            .unwrap()
            .expect("approval row");
        assert!(row.issued_plan_json.is_none(), "标记必须真的被清掉");

        assert!(
            store
                .set_action_approval_issued("apv-rollback", "{\"v\":3}")
                .await
                .unwrap(),
            "回滚之后必须能重新签发"
        );
    }

    #[tokio::test]
    async fn response_grant_round_trips_and_revoke_is_soft() {
        let store = store().await;
        assert!(
            store.get_response_grant("agent-a").await.unwrap().is_none(),
            "从未签发过必须是 None"
        );

        let grant = StoredResponseGrant {
            agent_id: "agent-a".to_string(),
            grant_id: "grn_agent-a_1_aaaa".to_string(),
            max_risk: "R2".to_string(),
            opcodes: Some(vec!["log.rotate".to_string()]),
            not_before: "2026-11-22T00:00:00Z".to_string(),
            not_after: "2026-11-23T00:00:00Z".to_string(),
            reason: Some("排障".to_string()),
            granted_by: "admin:9f2c1a7b3d40".to_string(),
            granted_at: "2026-11-22T00:00:00Z".to_string(),
            revoked_at: None,
        };
        store.upsert_response_grant(&grant).await.unwrap();
        assert_eq!(
            store.get_response_grant("agent-a").await.unwrap(),
            Some(grant.clone())
        );

        // 撤销是软删：行还在，`revoked_at` 非空（审计要能回答“谁什么时候撤的”）。
        assert!(
            store
                .revoke_response_grant("agent-a", "2026-11-22T01:00:00Z")
                .await
                .unwrap()
        );
        let revoked = store
            .get_response_grant("agent-a")
            .await
            .unwrap()
            .expect("row is kept after revoke");
        assert_eq!(revoked.revoked_at.as_deref(), Some("2026-11-22T01:00:00Z"));
        // 幂等：再撤一次不报错，只是没改到行。
        assert!(
            !store
                .revoke_response_grant("agent-a", "2026-11-22T02:00:00Z")
                .await
                .unwrap()
        );

        // 重新签发会把撤销标记清掉，并换新的 grant_id。
        let reissued = StoredResponseGrant {
            grant_id: "grn_agent-a_2_bbbb".to_string(),
            granted_at: "2026-11-22T03:00:00Z".to_string(),
            ..grant
        };
        store.upsert_response_grant(&reissued).await.unwrap();
        let stored = store
            .get_response_grant("agent-a")
            .await
            .unwrap()
            .expect("row exists");
        assert_eq!(stored.grant_id, "grn_agent-a_2_bbbb");
        assert!(stored.revoked_at.is_none(), "重新签发要清掉 revoked_at");
    }

    #[tokio::test]
    async fn settle_action_plan_command_only_closes_the_matching_live_one() {
        let store = store().await;
        let plan_command = |command_id: &str, agent_id: &str, action_id: &str| StoredAgentCommand {
            command_id: command_id.to_string(),
            agent_id: agent_id.to_string(),
            kind: wist_api::status::command_kind::ACTION_PLAN.to_string(),
            params: format!(
                r#"{{"api_version":"v1","kind":"action_plan","meta":{{"action_id":"{action_id}"}}}}"#
            ),
            requested_at_ms: 1_700_000_000_000,
            acked_at: None,
            claimed_at: Some("2026-11-22T00:00:01Z".to_string()),
            outcome: None,
            detail: None,
            requested_by: "admin:test".to_string(),
        };
        store
            .enqueue_agent_command(&plan_command("cmd-a", "agent-a", "act-a"), false)
            .await
            .unwrap();
        store
            .enqueue_agent_command(&plan_command("cmd-b", "agent-a", "act-b"), false)
            .await
            .unwrap();
        // 另一台机器上**同名** action 不能被牵连。
        store
            .enqueue_agent_command(&plan_command("cmd-c", "agent-b", "act-a"), false)
            .await
            .unwrap();

        let affected = store
            .settle_action_plan_command(
                "agent-a",
                "act-a",
                command_outcome::SUCCEEDED,
                "done",
                "2026-11-22T00:00:05Z",
            )
            .await
            .unwrap();
        assert_eq!(affected, 1, "只结单匹配的那一条");

        let pending = store
            .list_pending_agent_commands("agent-a", 8)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1, "同机器的另一条计划不该被结单");
        assert_eq!(pending[0].command_id, "cmd-b");

        // 重复上报（agentd 会重试）：已经终态的不再改写。
        assert_eq!(
            store
                .settle_action_plan_command(
                    "agent-a",
                    "act-a",
                    command_outcome::FAILED,
                    "late",
                    "2026-11-22T00:00:09Z",
                )
                .await
                .unwrap(),
            0
        );

        // 另一台机器的同名 action 仍在待下发。
        assert_eq!(
            store
                .list_pending_agent_commands("agent-b", 8)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn investigation_grant_round_trips_and_distinguishes_empty_from_missing() {
        let store = store().await;
        assert!(
            store
                .get_investigation_grant("agent-a")
                .await
                .unwrap()
                .is_none(),
            "没写过就必须是 None（没配过），不能是空集"
        );

        let grant = StoredInvestigationGrant {
            agent_id: "agent-a".to_string(),
            topics: vec!["disk".to_string()],
            updated_at: "2026-10-30T00:00:00Z".to_string(),
            updated_by: "admin:9f2c1a7b3d40".to_string(),
        };
        store.upsert_investigation_grant(&grant).await.unwrap();
        assert_eq!(
            store.get_investigation_grant("agent-a").await.unwrap(),
            Some(grant.clone())
        );

        // 覆盖式：再次保存就换成新的（不合并）。
        let narrowed = StoredInvestigationGrant {
            topics: Vec::new(),
            updated_at: "2026-10-30T00:05:00Z".to_string(),
            ..grant
        };
        store.upsert_investigation_grant(&narrowed).await.unwrap();
        let stored = store
            .get_investigation_grant("agent-a")
            .await
            .unwrap()
            .expect("row exists");
        assert!(stored.topics.is_empty(), "`[]` 是「全关」，必须原样存下来");

        // 删行 = 回到默认（也是全关，但表的形状不同）。
        store.delete_investigation_grant("agent-a").await.unwrap();
        assert!(
            store
                .get_investigation_grant("agent-a")
                .await
                .unwrap()
                .is_none()
        );
        // 删除不存在的行不报错（页面重复点“恢复默认”不该 500）。
        store.delete_investigation_grant("agent-a").await.unwrap();
    }

    /// 日志源候选：一台多行、`(service, source_ref)` 唯一、覆盖排在解析值前面。
    #[tokio::test]
    async fn upserts_reads_and_clears_agent_metrics_label_overrides() {
        let store = store().await;
        // 没有行 = 没有手工覆盖（不是错误）。
        assert!(
            store
                .get_agent_metrics_labels("agent-a")
                .await
                .unwrap()
                .is_none()
        );

        let row = StoredAgentMetricsLabels {
            agent_id: "agent-a".to_string(),
            overrides: std::collections::BTreeMap::from([(
                "cluster".to_string(),
                "kafka-canary".to_string(),
            )]),
            revision: 1,
            updated_at: "2026-11-03T00:00:00Z".to_string(),
            updated_by: "admin:test".to_string(),
        };
        store.upsert_agent_metrics_labels(&row).await.unwrap();
        assert_eq!(
            store.get_agent_metrics_labels("agent-a").await.unwrap(),
            Some(row.clone())
        );

        // 整表替换（调用方先把上一版合并好），不是追加。
        let next = StoredAgentMetricsLabels {
            overrides: std::collections::BTreeMap::from([("app".to_string(), "kafka".to_string())]),
            revision: 2,
            updated_at: "2026-11-03T00:01:00Z".to_string(),
            ..row.clone()
        };
        store.upsert_agent_metrics_labels(&next).await.unwrap();
        let stored = store
            .get_agent_metrics_labels("agent-a")
            .await
            .unwrap()
            .expect("row");
        assert_eq!(stored.revision, 2);
        assert_eq!(
            stored.overrides,
            std::collections::BTreeMap::from([("app".to_string(), "kafka".to_string())])
        );

        // “清空覆盖” = 写一条空覆盖（版本继续 +1），不是删行：
        // 删行会让版本回到 0，agent 侧就看不出“先清空再写回同一份”的变化。
        let cleared = StoredAgentMetricsLabels {
            overrides: std::collections::BTreeMap::new(),
            revision: 3,
            updated_at: "2026-11-03T00:02:00Z".to_string(),
            ..next
        };
        store.upsert_agent_metrics_labels(&cleared).await.unwrap();
        let stored = store
            .get_agent_metrics_labels("agent-a")
            .await
            .unwrap()
            .expect("row");
        assert_eq!(stored.revision, 3);
        assert!(stored.overrides.is_empty());
    }

    #[tokio::test]
    async fn upserts_lists_and_deletes_agent_log_sources() {
        let store = store().await;
        assert!(
            store
                .list_agent_log_sources("agent-a")
                .await
                .unwrap()
                .is_empty()
        );

        let resolved = StoredLogSource {
            agent_id: "agent-a".to_string(),
            service: "postgresql".to_string(),
            source_ref: "port:5432".to_string(),
            dir: "/data/pg/data/log".to_string(),
            evidence: "cmdline_datadir".to_string(),
            detail: "-D /data/pg/data".to_string(),
            confidence: 90,
            origin: "agent".to_string(),
            observed_at: "2026-10-26T00:00:00Z".to_string(),
            updated_at: "2026-10-26T00:00:01Z".to_string(),
        };
        store.upsert_agent_log_source(&resolved).await.unwrap();

        // 第二个实例：多实例 = 多行，彼此独立。
        let second = StoredLogSource {
            source_ref: "port:5433".to_string(),
            dir: "/data/pg2/log".to_string(),
            ..resolved.clone()
        };
        store.upsert_agent_log_source(&second).await.unwrap();

        // 覆盖：同一实例再加一行（主键带 origin），**解析值仍在**——删覆盖即回落。
        let overridden = StoredLogSource {
            dir: "/opt/customer-pg/log".to_string(),
            evidence: "human".to_string(),
            detail: "manual override".to_string(),
            confidence: 100,
            origin: "override".to_string(),
            updated_at: "2026-10-26T01:00:00Z".to_string(),
            ..resolved.clone()
        };
        store.upsert_agent_log_source(&overridden).await.unwrap();

        let listed = store.list_agent_log_sources("agent-a").await.unwrap();
        assert_eq!(listed.len(), 3, "覆盖与解析值并存：{listed:?}");
        // 覆盖排在最前 —— 求值方拿到的就是「覆盖优先」的视图。
        assert_eq!(listed[0], overridden);
        assert_eq!(listed[1], resolved);
        assert_eq!(listed[2], second);

        // 删覆盖只删**覆盖那一行**：解析值立刻回落，不必等下一次发现 tick。
        assert!(
            store
                .delete_agent_log_source("agent-a", "postgresql", "port:5432")
                .await
                .unwrap()
        );
        assert!(
            !store
                .delete_agent_log_source("agent-a", "postgresql", "port:5432")
                .await
                .unwrap()
        );
        assert_eq!(
            store.list_agent_log_sources("agent-a").await.unwrap(),
            vec![resolved, second]
        );

        assert_eq!(
            store
                .delete_agent_log_sources("agent-a", "postgresql")
                .await
                .unwrap(),
            2
        );
        assert!(
            store
                .list_agent_log_sources("agent-a")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn upserts_lists_and_deletes_custom_log_sources() {
        let store = store().await;
        assert!(
            store
                .list_agent_custom_log_sources("agent-a")
                .await
                .unwrap()
                .is_empty()
        );

        let source = StoredCustomLogSource {
            agent_id: "agent-a".to_string(),
            source_id: "myproj".to_string(),
            dir: "/data/logs/myproj".to_string(),
            suffixes: vec!["log".to_string(), ".txt".to_string()],
            multiline: "none".to_string(),
            exclude_globs: vec!["/data/logs/myproj/*.gz".to_string()],
            drop_if_contains: vec!["noise".to_string()],
            detail: "business app logs".to_string(),
            updated_by: "admin".to_string(),
            updated_at: "2026-11-30T00:00:00Z".to_string(),
        };
        store.upsert_agent_custom_log_source(&source).await.unwrap();
        assert_eq!(
            store
                .list_agent_custom_log_sources("agent-a")
                .await
                .unwrap(),
            vec![source.clone()]
        );

        // 同一 `source_id` 再写即覆盖（不是多一行）。
        let updated = StoredCustomLogSource {
            dir: "/data/logs/myproj2".to_string(),
            suffixes: vec!["out".to_string()],
            updated_at: "2026-11-30T00:01:00Z".to_string(),
            ..source.clone()
        };
        store
            .upsert_agent_custom_log_source(&updated)
            .await
            .unwrap();
        assert_eq!(
            store
                .list_agent_custom_log_sources("agent-a")
                .await
                .unwrap(),
            vec![updated]
        );

        // 别的机器看不到这条。
        assert!(
            store
                .list_agent_custom_log_sources("agent-b")
                .await
                .unwrap()
                .is_empty()
        );

        assert!(
            store
                .delete_agent_custom_log_source("agent-a", "myproj")
                .await
                .unwrap()
        );
        assert!(
            !store
                .delete_agent_custom_log_source("agent-a", "myproj")
                .await
                .unwrap()
        );
        assert!(
            store
                .list_agent_custom_log_sources("agent-a")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn upserts_and_reads_agent_classification() {
        let store = store().await;
        // 未判定时为 None（页面看到的是“还没人定”，不是某个默认值）。
        assert!(
            store
                .get_agent_classification("agent-a")
                .await
                .unwrap()
                .is_none()
        );

        let first = StoredAgentClassification {
            agent_id: "agent-a".to_string(),
            machine_class: "MacDev".to_string(),
            suggestion_id: Some("sug-1".to_string()),
            note: Some("人看过".to_string()),
            decided_by: "admin".to_string(),
            decided_at: "2026-09-23T00:00:00Z".to_string(),
        };
        store.upsert_agent_classification(&first).await.unwrap();
        assert_eq!(
            store.get_agent_classification("agent-a").await.unwrap(),
            Some(first.clone())
        );

        // 改判即覆盖（一台一条）。
        let second = StoredAgentClassification {
            machine_class: "MacDaily".to_string(),
            suggestion_id: None,
            ..first
        };
        store.upsert_agent_classification(&second).await.unwrap();
        assert_eq!(
            store.get_agent_classification("agent-a").await.unwrap(),
            Some(second)
        );

        // 覆盖度：库里没有 agents 行 → total 0，但已判定 1 台（不崩、不自相矛盾）。
        let coverage = store.purpose_coverage().await.unwrap();
        assert_eq!(coverage.total_agents, 0);
        assert_eq!(coverage.classified_agents, 1);
        assert_eq!(coverage.by_class, vec![("MacDaily".to_string(), 1)]);
    }

    #[tokio::test]
    async fn stores_agent_install_package_address() {
        let store = store().await;
        let platform = "aarch64-apple-darwin";
        // 未设置过时为 None。
        assert!(
            store
                .get_agent_install_package(platform)
                .await
                .unwrap()
                .is_none()
        );

        let setting = StoredAgentInstallPackageAddress {
            address_id: platform.to_string(),
            package_url: "https://mirror.example.com/agentd.tar.gz".to_string(),
            package_sha256: Some("sha256:abc".to_string()),
            updated_by: "platform-eng".to_string(),
            updated_at: "2026-01-01T00:00:00+00:00".to_string(),
        };
        store.upsert_agent_install_package(&setting).await.unwrap();

        let loaded = store
            .get_agent_install_package(platform)
            .await
            .unwrap()
            .expect("setting");
        assert_eq!(loaded.package_url, setting.package_url);
        assert_eq!(loaded.package_sha256, setting.package_sha256);
        assert_eq!(loaded.updated_by, "platform-eng");

        // 按平台覆盖写入。
        let updated = StoredAgentInstallPackageAddress {
            package_url: "https://other.example.com/agentd.tar.gz".to_string(),
            ..setting.clone()
        };
        store.upsert_agent_install_package(&updated).await.unwrap();
        let loaded = store
            .get_agent_install_package(platform)
            .await
            .unwrap()
            .expect("setting");
        assert_eq!(
            loaded.package_url,
            "https://other.example.com/agentd.tar.gz"
        );

        // 列出：每平台一行（本用例只有一行）。
        let all = store.list_agent_install_package_addresses().await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].address_id, platform);
        assert_eq!(
            all[0].package_url,
            "https://other.example.com/agentd.tar.gz"
        );
    }

    #[tokio::test]
    async fn stores_agent_install_package_history() {
        let store = store().await;
        // 未录入过时为空列表（而不是报错）。
        assert!(
            store
                .list_agent_install_packages()
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .get_agent_install_package_by_id("pkg-missing")
                .await
                .unwrap()
                .is_none()
        );

        let first = StoredAgentInstallPackage {
            package_id: "pkg-0000000000000001".to_string(),
            source: "/tmp/agentd-0.1.9.tar.gz".to_string(),
            package_sha256: "sha256:aaa".to_string(),
            version: "0.1.9".to_string(),
            arch: "aarch64-apple-darwin".to_string(),
            cached_path: "/state/install-package/history/pkg-0000000000000001".to_string(),
            compat_manifest: Some("{\"component\":\"wist-agentd\"}".to_string()),
            created_by: "platform-eng".to_string(),
            created_at: "2026-01-01T00:00:00+00:00".to_string(),
        };
        store
            .upsert_agent_install_package_by_id(&first)
            .await
            .unwrap();
        let loaded = store
            .get_agent_install_package_by_id(&first.package_id)
            .await
            .unwrap()
            .expect("history entry");
        assert_eq!(loaded.source, first.source);
        assert_eq!(loaded.package_sha256, first.package_sha256);
        assert_eq!(loaded.version, "0.1.9");
        assert_eq!(loaded.arch, "aarch64-apple-darwin");
        assert_eq!(loaded.created_by, "platform-eng");
        assert_eq!(loaded.compat_manifest, first.compat_manifest);

        // 同 package_id 再写覆盖同一行（内容寻址幂等）。
        let updated = StoredAgentInstallPackage {
            source: "https://mirror.example.com/agentd-0.1.9.tar.gz".to_string(),
            created_at: "2026-01-02T00:00:00+00:00".to_string(),
            ..first.clone()
        };
        store
            .upsert_agent_install_package_by_id(&updated)
            .await
            .unwrap();
        let list = store.list_agent_install_packages().await.unwrap();
        assert_eq!(list.len(), 1, "same package_id must stay one row");
        assert_eq!(list[0].source, updated.source);

        // 旧行回填：整列覆盖写入（值由包内容决定，幂等）。
        store
            .set_agent_install_package_compat_manifest(&first.package_id, "")
            .await
            .unwrap();
        let backfilled = store
            .get_agent_install_package_by_id(&first.package_id)
            .await
            .unwrap()
            .expect("history entry");
        assert_eq!(backfilled.compat_manifest.as_deref(), Some(""));

        // 新包排前面（created_at DESC）。
        let second = StoredAgentInstallPackage {
            package_id: "pkg-0000000000000002".to_string(),
            created_at: "2026-01-03T00:00:00+00:00".to_string(),
            ..first.clone()
        };
        store
            .upsert_agent_install_package_by_id(&second)
            .await
            .unwrap();
        let list = store.list_agent_install_packages().await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].package_id, second.package_id);
        assert_eq!(list[1].package_id, first.package_id);
    }

    #[tokio::test]
    async fn stores_agent_uplink_address() {
        let store = store().await;
        // 未设置过时为 None（调用方按「不下发上送段」处理）。
        assert!(store.get_agent_uplink().await.unwrap().is_none());

        let setting = StoredAgentUplinkAddress {
            setting_id: DEFAULT_AGENT_UPLINK_SETTING_ID.to_string(),
            host: "10.0.1.9".to_string(),
            port: 9000,
            // 默认（未打开开关）——旧库升上来读到的也是这个值。
            enabled: false,
            updated_by: "platform-eng".to_string(),
            updated_at: "2026-01-01T00:00:00+00:00".to_string(),
        };
        store.upsert_agent_uplink(&setting).await.unwrap();

        let loaded = store.get_agent_uplink().await.unwrap().expect("setting");
        assert_eq!(loaded.host, "10.0.1.9");
        assert_eq!(loaded.port, 9000);
        assert_eq!(loaded.updated_by, "platform-eng");
        // 开关要能**往返**：它是这一行设置里唯一的布尔量，读错就是静默改变了上送行为。
        assert!(!loaded.enabled);

        // 单例覆盖写入（端口与开关都要跟着换）。
        let updated = StoredAgentUplinkAddress {
            host: "10.0.2.10".to_string(),
            port: 9100,
            enabled: true,
            ..setting.clone()
        };
        store.upsert_agent_uplink(&updated).await.unwrap();
        let loaded = store.get_agent_uplink().await.unwrap().expect("setting");
        assert_eq!(loaded.host, "10.0.2.10");
        assert_eq!(loaded.port, 9100);
        assert!(loaded.enabled, "开关必须能往返（true 要读回 true）");
    }

    #[tokio::test]
    async fn stores_gateway_linkd_status() {
        let store = store().await;
        // 从未上报过 → None（调用方按「未检测到 gwlinkd」处理）。
        assert!(store.get_gateway_linkd_status().await.unwrap().is_none());

        let status = StoredGatewayLinkdStatus {
            setting_id: DEFAULT_GATEWAY_LINKD_STATUS_SETTING_ID.to_string(),
            gateway_id: "gw-1".to_string(),
            instance_id: "gw-1/inst-1".to_string(),
            version: "0.4.0".to_string(),
            gops_version: "2.4.0".to_string(),
            gx_version: "0.17.0".to_string(),
            center_endpoint: "https://center.example".to_string(),
            state: "Linked".to_string(),
            credential_expires_at: "2026-12-01T00:00:00+00:00".to_string(),
            last_center_report_at: "2026-10-05T00:00:00+00:00".to_string(),
            last_error: String::new(),
            reported_at: "2026-10-05T00:00:00+00:00".to_string(),
            received_at: "2026-10-05T00:00:00+00:00".to_string(),
        };
        store.upsert_gateway_linkd_status(&status).await.unwrap();
        let loaded = store
            .get_gateway_linkd_status()
            .await
            .unwrap()
            .expect("status");
        assert_eq!(loaded.state, "Linked");
        assert_eq!(loaded.gops_version, "2.4.0");
        assert_eq!(loaded.gx_version, "0.17.0");
        assert_eq!(loaded.received_at, "2026-10-05T00:00:00+00:00");

        // 单例覆盖：重复心跳更新同一行（幂等）。
        let updated = StoredGatewayLinkdStatus {
            state: "Degraded".to_string(),
            last_error: "中心不可达".to_string(),
            received_at: "2026-10-05T00:01:00+00:00".to_string(),
            ..status.clone()
        };
        store.upsert_gateway_linkd_status(&updated).await.unwrap();
        let loaded = store
            .get_gateway_linkd_status()
            .await
            .unwrap()
            .expect("status");
        assert_eq!(loaded.state, "Degraded");
        assert_eq!(loaded.last_error, "中心不可达");
        assert_eq!(loaded.received_at, "2026-10-05T00:01:00+00:00");
    }

    /// 心跳轨迹：追加（同秒去重）、升序读取、写入时裁窗口外的旧行。
    #[tokio::test]
    async fn gateway_linkd_heartbeats_append_list_and_prune() {
        let store = store().await;
        let base = 1_700_000_000;
        // 同秒重复心跳应落在同一行（主键去重），不翻倍。
        store
            .append_gateway_linkd_heartbeat(base, "Linked", base - 10_000)
            .await
            .unwrap();
        store
            .append_gateway_linkd_heartbeat(base, "Linked", base - 10_000)
            .await
            .unwrap();
        store
            .append_gateway_linkd_heartbeat(base + 30, "Degraded", base - 10_000)
            .await
            .unwrap();

        let rows = store
            .list_gateway_linkd_heartbeats(base - 10_000)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2, "同秒重复应落在同一行");
        assert_eq!(rows[0].at_seconds, base);
        assert_eq!(rows[0].state, "Linked");
        assert_eq!(rows[1].at_seconds, base + 30);
        assert_eq!(rows[1].state, "Degraded");

        // 读取带下界：更早的行不会被返回。
        let recent = store
            .list_gateway_linkd_heartbeats(base + 10)
            .await
            .unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].state, "Degraded");

        // 写入时裁旧（环形记录）：晚于保留窗口的旧行被删掉。
        let newer = base + 10_000; // 距前几拍远大于保留窗口（3600s）
        store
            .append_gateway_linkd_heartbeat(newer, "Linked", newer - 3600)
            .await
            .unwrap();
        let rows = store.list_gateway_linkd_heartbeats(0).await.unwrap();
        assert_eq!(rows.len(), 1, "只应剩窗口内的那一拍：{rows:?}");
        assert_eq!(rows[0].at_seconds, newer);
        assert_eq!(rows[0].state, "Linked");
    }

    /// 网关自述状态采样：追加（同秒去重）、升序读取、写入时裁窗；量不出的列存 NULL。
    #[tokio::test]
    async fn gateway_self_state_samples_append_list_and_prune() {
        let store = store().await;
        let base = 1_700_000_000;
        let sample = |at: i64, cpu: Option<f64>, online: i64| StoredGatewaySelfStateSample {
            at_seconds: at,
            cpu_percent: cpu,
            memory_bytes: Some(64 * 1024 * 1024),
            load_1m: Some(0.5),
            online_agents: online,
            disk_usage_percent: None,
        };
        store
            .append_gateway_self_state_sample(&sample(base, Some(1.5), 2), base - 10_000)
            .await
            .unwrap();
        // 同秒重复：忽略后到的那条（先到的快照才算数）。
        store
            .append_gateway_self_state_sample(&sample(base, Some(9.9), 99), base - 10_000)
            .await
            .unwrap();
        store
            .append_gateway_self_state_sample(&sample(base + 30, None, 3), base - 10_000)
            .await
            .unwrap();

        let rows = store
            .list_gateway_self_state_samples(base - 10_000)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2, "同秒重复应落在同一行");
        assert_eq!(rows[0].at_seconds, base);
        assert_eq!(rows[0].cpu_percent, Some(1.5), "同秒后到的不应覆盖先到的");
        assert_eq!(rows[0].memory_bytes, Some(64 * 1024 * 1024));
        assert_eq!(
            rows[0].disk_usage_percent, None,
            "量不出的列存 NULL，不假装 0"
        );
        assert_eq!(rows[1].at_seconds, base + 30);
        assert_eq!(rows[1].cpu_percent, None);
        assert_eq!(rows[1].online_agents, 3);

        // 写入时裁旧（环形记录）。
        let newer = base + 10_000;
        store
            .append_gateway_self_state_sample(&sample(newer, Some(2.0), 1), newer - 3600)
            .await
            .unwrap();
        let rows = store.list_gateway_self_state_samples(0).await.unwrap();
        assert_eq!(rows.len(), 1, "只应剩窗口内的那一拍：{rows:?}");
        assert_eq!(rows[0].at_seconds, newer);
    }

    #[tokio::test]
    async fn migration_adds_gateway_self_state_history_table() {
        // 迁移 0027 新建一张表（CREATE TABLE IF NOT EXISTS）；直接查 pragma 确认列真存在。
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('gateway_self_state_history')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        for expected in [
            "at_seconds",
            "cpu_percent",
            "memory_bytes",
            "load_1m",
            "online_agents",
            "disk_usage_percent",
        ] {
            assert!(
                columns.iter().any(|name| name == expected),
                "missing column {expected}: {columns:?}"
            );
        }
    }

    #[tokio::test]
    async fn migration_adds_gateway_linkd_status_history_table() {
        // 迁移 0026 新建一张表（CREATE TABLE IF NOT EXISTS）；直接查 pragma 确认列真存在。
        let store = store().await;
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM pragma_table_info('gateway_linkd_status_history')",
        )
        .fetch_all(store.pool())
        .await
        .unwrap();
        for expected in ["at_seconds", "state"] {
            assert!(
                columns.iter().any(|name| name == expected),
                "missing column {expected}: {columns:?}"
            );
        }
    }

    #[tokio::test]
    async fn migration_adds_agent_uplink_enabled_column_defaulting_to_off() {
        let store = store().await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('agent_uplink')")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(columns.iter().any(|name| name == "enabled"), "{columns:?}");

        // 模拟升级前的行：INSERT 里没有 `enabled`（那时这一列还不存在）。
        sqlx::query(
            "INSERT INTO agent_uplink (setting_id, host, port, updated_by, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(DEFAULT_AGENT_UPLINK_SETTING_ID)
        .bind("10.0.1.9")
        .bind(9000_i64)
        .bind("legacy")
        .bind("2026-01-01T00:00:00+00:00")
        .execute(store.pool())
        .await
        .unwrap();

        let loaded = store
            .get_agent_uplink()
            .await
            .unwrap()
            .expect("legacy row must be readable");
        assert!(!loaded.enabled, "旧行升上来必须是「关」");
    }

    #[tokio::test]
    async fn rejects_token_bound_to_another_tenant() {
        let store = store().await;
        let mut foreign = token("hash-tenant", 1);
        foreign.tenant_id = "tenant-other".to_string();
        store.insert_enrollment_token(&foreign).await.unwrap();

        // 安装路径：租户不匹配必须被拦住（回归保护）。
        let validated = store
            .validate_bootstrap_token(&bootstrap("hash-tenant"))
            .await
            .unwrap();
        assert_eq!(
            validated,
            Err(EnrollmentTokenRejection::EnvironmentMismatch)
        );

        // 注册路径：同样不可预留，且不消费该 token。
        let reserved = store
            .reserve_enrollment_token(&reserve("hash-tenant", "agent-1"))
            .await
            .unwrap();
        assert_eq!(reserved, Err(ReservationRejection::InvalidToken));
        let untouched = store
            .get_enrollment_token("hash-tenant")
            .await
            .unwrap()
            .expect("token");
        assert_eq!(untouched.status, StoredEnrollmentTokenStatus::Active);
        assert_eq!(untouched.used_count, 0);
    }

    // ── L1a 机械资产清单 ───────────────────────────────────────────────

    fn standing(work_id: &str, agent_id: &str, family: &str, plan_version: i64) -> StandingWork {
        StandingWork {
            work_id: work_id.to_string(),
            agent_id: agent_id.to_string(),
            family: family.to_string(),
            spec: "unit-a".to_string(),
            catalog_version: 1,
            plan_version,
            effective_from: "2026-09-23T00:00:00Z".to_string(),
            status: "active".to_string(),
            grant_origin: "admin".to_string(),
            spec_origin: "curated".to_string(),
            updated_by: "admin".to_string(),
            updated_at: "2026-09-23T00:00:00Z".to_string(),
        }
    }

    fn one_shot(work_id: &str, agent_id: &str, status: &str) -> StoredOneShotWork {
        StoredOneShotWork {
            work: OneShotWork {
                work_id: work_id.to_string(),
                agent_id: agent_id.to_string(),
                action: "upgrade".to_string(),
                spec: "0.1.4".to_string(),
                scheduled_at: "2026-09-23T00:00:00Z".to_string(),
                deadline_at: "2026-09-24T00:00:00Z".to_string(),
                timeout_seconds: 600,
                interruptible: true,
                status: status.to_string(),
                paused_at: Some("2026-09-23T00:10:00Z".to_string()),
                paused_total_seconds: 42,
                current_step: Some("install".to_string()),
                completed_steps: vec!["download".to_string()],
                attempt: 1,
                issued_by: "admin".to_string(),
                issued_at: "2026-09-23T00:00:00Z".to_string(),
            },
            pre_pause_status: Some("running".to_string()),
        }
    }

    #[tokio::test]
    async fn stores_standing_work_per_work_id_and_lists_it_per_agent() {
        let store = store().await;
        assert!(store.get_standing_work("work-a").await.unwrap().is_none());

        store
            .save_standing_work(&standing("work-a", "agent-a", "HostMetrics", 1))
            .await
            .unwrap();
        store
            .save_standing_work(&standing("work-b", "agent-a", "LoginSession", 1))
            .await
            .unwrap();
        store
            .save_standing_work(&standing("work-c", "agent-b", "HostMetrics", 1))
            .await
            .unwrap();

        // 同一 work_id 再存一次 = 改这一份，不是多出一份。
        store
            .save_standing_work(&standing("work-a", "agent-a", "HostMetrics", 2))
            .await
            .unwrap();

        let loaded = store.get_standing_work("work-a").await.unwrap().unwrap();
        assert_eq!(loaded.plan_version, 2);

        // 按 agent 取，且**全量**（含暂停/已撤回 —— 留痕要看得到）。
        let mut revoked = standing("work-b", "agent-a", "LoginSession", 2);
        revoked.status = "revoked".to_string();
        store.save_standing_work(&revoked).await.unwrap();

        let works = store.list_standing_work("agent-a").await.unwrap();
        assert_eq!(works.len(), 2);
        assert_eq!(works[0].family, "HostMetrics");
        assert_eq!(works[0].grant_origin, "admin");
        assert_eq!(works[0].spec_origin, "curated");
        assert_eq!(works[1].status, "revoked");
        assert_eq!(store.list_standing_work("agent-b").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn stores_standing_work_selection_basis_per_work_id() {
        let store = store().await;
        assert!(
            store
                .get_standing_work_basis("work-a")
                .await
                .unwrap()
                .is_none()
        );
        let basis = wist_contracts::work::SelectionBasis {
            mode: "template".to_string(),
            catalog_version: 1,
            catalog_origin: "Gateway".to_string(),
            template_id: Some("macos-daily".to_string()),
            template_version: Some(1),
            facts_used: vec![wist_contracts::work::SelectionFact {
                source: "process".to_string(),
                key: "executable".to_string(),
                value: "/sbin/launchd".to_string(),
            }],
            selected_units: vec!["mac-metrics".to_string()],
            selected_unit_origins: vec![wist_contracts::work::SelectionUnitOrigin {
                unit_id: "mac-metrics".to_string(),
                origin: "curated".to_string(),
            }],
            excluded_units: Vec::new(),
            selected_targets: vec!["postgres".to_string()],
            excluded_targets: vec![wist_contracts::work::SelectionTargetExclusion {
                target: "debug-pod".to_string(),
                reason_code: "match_unsatisfied".to_string(),
                condition: Some("filters:name_not_in".to_string()),
            }],
            required_privileges: vec!["none".to_string()],
            decided_by: "admin".to_string(),
            decided_at: "2026-09-23T00:00:00Z".to_string(),
        };
        store
            .save_standing_work_basis("work-a", &basis, "2026-09-23T00:00:00Z")
            .await
            .unwrap();
        let loaded = store
            .get_standing_work_basis("work-a")
            .await
            .unwrap()
            .expect("basis");
        assert_eq!(loaded, basis);
    }

    #[tokio::test]
    async fn store_rejects_invalid_standing_work_origins_and_selection_basis() {
        let store = store().await;
        let mut invalid_work = standing("work-a", "agent-a", "HostMetrics", 1);
        invalid_work.grant_origin = "bogus".to_string();
        let err = store.save_standing_work(&invalid_work).await.unwrap_err();
        assert!(err.display_chain().contains("grant_origin"), "{err:?}");
        assert!(store.get_standing_work("work-a").await.unwrap().is_none());

        let mut invalid_basis = wist_contracts::work::SelectionBasis {
            mode: "bogus".to_string(),
            catalog_version: 1,
            catalog_origin: "Gateway".to_string(),
            decided_at: "2026-09-23T00:00:00Z".to_string(),
            ..Default::default()
        };
        let err = store
            .save_standing_work_basis("work-a", &invalid_basis, "2026-09-23T00:00:00Z")
            .await
            .unwrap_err();
        assert!(
            err.display_chain().contains("SelectionBasis.mode"),
            "{err:?}"
        );

        invalid_basis.mode = "template".to_string();
        invalid_basis.facts_used = vec![wist_contracts::work::SelectionFact {
            source: "bogus".to_string(),
            key: "executable".to_string(),
            value: "/sbin/launchd".to_string(),
        }];
        assert!(
            store
                .save_standing_work_basis("work-a", &invalid_basis, "2026-09-23T00:00:00Z")
                .await
                .is_err()
        );
        assert!(
            store
                .get_standing_work_basis("work-a")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn outstanding_one_shot_listing_covers_the_fleet_and_skips_terminal_work() {
        let store = store().await;
        store
            .save_one_shot_work(&one_shot("work-run", "agent-a", "running"))
            .await
            .unwrap();
        store
            .save_one_shot_work(&one_shot("work-done", "agent-b", "succeeded"))
            .await
            .unwrap();

        // 跨 agent 一次取齐（到期判定要扫全机队），但**只带未了结的**。
        let outstanding = store.list_outstanding_one_shot_work().await.unwrap();
        let ids: Vec<&str> = outstanding
            .iter()
            .map(|stored| stored.work.work_id.as_str())
            .collect();
        assert_eq!(ids, vec!["work-run"]);
    }

    #[tokio::test]
    async fn terminating_one_shot_work_never_overwrites_a_settled_one() {
        let store = store().await;
        store
            .save_one_shot_work(&one_shot("work-1", "agent-a", "running"))
            .await
            .unwrap();

        assert!(
            store
                .terminate_outstanding_one_shot_work("work-1", "expired")
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .get_one_shot_work("work-1")
                .await
                .unwrap()
                .unwrap()
                .work
                .status,
            "expired"
        );
        // 再推一次：已经终态了，不重复推（返回 false，状态不被改写）。
        assert!(
            !store
                .terminate_outstanding_one_shot_work("work-1", "timed_out")
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .get_one_shot_work("work-1")
                .await
                .unwrap()
                .unwrap()
                .work
                .status,
            "expired"
        );

        // agent 报的终态不会被覆盖：这正是用条件更新而不是先读后写的理由。
        store
            .save_one_shot_work(&one_shot("work-2", "agent-a", "succeeded"))
            .await
            .unwrap();
        assert!(
            !store
                .terminate_outstanding_one_shot_work("work-2", "expired")
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .get_one_shot_work("work-2")
                .await
                .unwrap()
                .unwrap()
                .work
                .status,
            "succeeded"
        );
    }

    #[tokio::test]
    async fn round_trips_one_shot_work_including_the_pause_state_machine() {
        let store = store().await;
        let original = one_shot("work-1", "agent-a", "paused");
        store.save_one_shot_work(&original).await.unwrap();

        let loaded = store.get_one_shot_work("work-1").await.unwrap().unwrap();
        assert_eq!(loaded, original);
        // 布尔、JSON 数组、可空字段都得真的过得去（SQLite 没有布尔类型）。
        assert!(loaded.work.interruptible);
        assert_eq!(loaded.work.completed_steps, vec!["download".to_string()]);
        assert_eq!(loaded.work.current_step.as_deref(), Some("install"));
        assert_eq!(loaded.work.paused_total_seconds, 42);
        assert_eq!(loaded.pre_pause_status.as_deref(), Some("running"));

        // 终态也留在库里（快照会筛，审计要全）。
        let mut finished = original.clone();
        finished.work.status = "succeeded".to_string();
        finished.work.paused_at = None;
        finished.pre_pause_status = None;
        store.save_one_shot_work(&finished).await.unwrap();
        let works = store.list_one_shot_work("agent-a").await.unwrap();
        assert_eq!(works.len(), 1);
        assert_eq!(works[0].work.status, "succeeded");
        assert_eq!(works[0].pre_pause_status, None);
    }

    #[tokio::test]
    async fn work_sequence_is_monotonic_per_agent_and_starts_at_zero() {
        let store = store().await;
        // 从未授权过：0（而不是 1 —— 否则首个快照看起来也像“变过了”）。
        assert_eq!(store.work_sequence("agent-a").await.unwrap(), 0);

        assert_eq!(
            store
                .next_work_sequence("agent-a", "2026-09-23T00:00:00Z")
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .next_work_sequence("agent-a", "2026-09-23T00:00:01Z")
                .await
                .unwrap(),
            2
        );
        // 另一个 agent 自己从 1 开始（序号是 per-agent 的）。
        assert_eq!(
            store
                .next_work_sequence("agent-b", "2026-09-23T00:00:02Z")
                .await
                .unwrap(),
            1
        );
        assert_eq!(store.work_sequence("agent-a").await.unwrap(), 2);
    }

    #[tokio::test]
    async fn work_result_keeps_one_row_per_work() {
        let store = store().await;
        assert!(store.get_work_result("work-1").await.unwrap().is_none());

        store
            .upsert_work_result(&StoredWorkResult {
                work_id: "work-1".to_string(),
                agent_id: "agent-a".to_string(),
                status: "running".to_string(),
                detail: String::new(),
                reported_at: "2026-09-23T00:00:00Z".to_string(),
            })
            .await
            .unwrap();
        store
            .upsert_work_result(&StoredWorkResult {
                work_id: "work-1".to_string(),
                agent_id: "agent-a".to_string(),
                status: "failed".to_string(),
                detail: "digest mismatch".to_string(),
                reported_at: "2026-09-23T00:02:00Z".to_string(),
            })
            .await
            .unwrap();

        // 一份工作一条：只留最新那次上报（运维问的是“现在怎么样了”）。
        let result = store.get_work_result("work-1").await.unwrap().unwrap();
        assert_eq!(result.status, "failed");
        assert_eq!(result.detail, "digest mismatch");
        assert_eq!(result.reported_at, "2026-09-23T00:02:00Z");
    }

    #[tokio::test]
    async fn work_ack_keeps_one_row_per_work() {
        let store = store().await;
        assert!(store.get_work_ack("work-1").await.unwrap().is_none());

        store
            .upsert_work_ack(&StoredWorkAck {
                work_id: "work-1".to_string(),
                agent_id: "agent-a".to_string(),
                work_kind: "Standing".to_string(),
                plan_version: 1,
                acknowledged_at: "2026-09-23T00:00:00Z".to_string(),
            })
            .await
            .unwrap();
        store
            .upsert_work_ack(&StoredWorkAck {
                work_id: "work-1".to_string(),
                agent_id: "agent-a".to_string(),
                work_kind: "Standing".to_string(),
                plan_version: 2,
                acknowledged_at: "2026-09-23T00:01:00Z".to_string(),
            })
            .await
            .unwrap();

        // 一份工作一条：只留最新那次确认（漂移看的是“现在手上是哪一版”）。
        let ack = store.get_work_ack("work-1").await.unwrap().unwrap();
        assert_eq!(ack.plan_version, 2);
        assert_eq!(ack.acknowledged_at, "2026-09-23T00:01:00Z");
    }

    // ── 拒绝名单（吊销状态表，§5.6）──

    fn revocation(agent_id: &str, reason: &str, retain_in_days: i64) -> StoredAgentRevocation {
        StoredAgentRevocation {
            entry_id: format!("denylist-{agent_id}"),
            agent_id: agent_id.to_string(),
            reason_code: reason.to_string(),
            denied_by: "admin".to_string(),
            denied_at: now_rfc3339(),
            retain_until: (Utc::now() + chrono::Duration::days(retain_in_days)).to_rfc3339(),
        }
    }

    #[tokio::test]
    async fn revocation_blocks_only_the_listed_agent_and_lifts_cleanly() {
        let store = store().await;
        store
            .revoke_agent(&revocation("agent-live", "compromised", 30))
            .await
            .unwrap();

        assert!(store.is_agent_revoked("agent-live").await.unwrap());
        assert!(!store.is_agent_revoked("agent-other").await.unwrap());

        let entries = store.list_agent_revocations().await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].agent_id, "agent-live");
        assert_eq!(entries[0].reason_code, "compromised");
        assert_eq!(entries[0].entry_id, "denylist-agent-live");

        assert!(store.lift_agent_revocation("agent-live").await.unwrap());
        assert!(!store.is_agent_revoked("agent-live").await.unwrap());
        // 再解除一次：本来就不在，返回 false（不把空操作当命中）。
        assert!(!store.lift_agent_revocation("agent-live").await.unwrap());
    }

    /// 过了 GC 水位的条目**不再拦**（即便行还在），且 `purge` 会把它真正删掉。
    #[tokio::test]
    async fn expired_revocations_stop_blocking_and_are_purged() {
        let store = store().await;
        store
            .revoke_agent(&revocation("agent-retired", "retired", -1))
            .await
            .unwrap();

        assert!(!store.is_agent_revoked("agent-retired").await.unwrap());
        assert!(store.list_agent_revocations().await.unwrap().is_empty());

        assert_eq!(store.purge_expired_agent_revocations().await.unwrap(), 1);
        // 清过之后没有残留（未过水位的不会被误删）。
        assert_eq!(store.purge_expired_agent_revocations().await.unwrap(), 0);
    }

    /// 重复吊销同一 agent：刷新原因与水位，不插重复行（一台 agent 一条）。
    #[tokio::test]
    async fn revoking_twice_refreshes_the_single_entry() {
        let store = store().await;
        store
            .revoke_agent(&revocation("agent-x", "first", 10))
            .await
            .unwrap();
        store
            .revoke_agent(&revocation("agent-x", "again", 20))
            .await
            .unwrap();

        let entries = store.list_agent_revocations().await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].reason_code, "again");
    }

    /// 坏行（`retain_until` 不可解析）按**仍生效**处理：与 `credential_is_expired` 解析失败即判
    /// 过期同一口径（安全侧 fail-closed）。这类行不会被 `purge` 自然清掉，要放行只能走解除名单。
    #[tokio::test]
    async fn an_unparseable_retention_stays_enforcing_and_is_not_purged() {
        let store = store().await;
        store
            .revoke_agent(&StoredAgentRevocation {
                entry_id: "denylist-agent-bad".to_string(),
                agent_id: "agent-bad".to_string(),
                reason_code: "tampered".to_string(),
                denied_by: "admin".to_string(),
                denied_at: now_rfc3339(),
                retain_until: "not-a-timestamp".to_string(),
            })
            .await
            .unwrap();

        assert!(store.is_agent_revoked("agent-bad").await.unwrap());
        assert!(
            store
                .list_agent_revocations()
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.agent_id == "agent-bad")
        );
        // `purge` 只清「可解析且已过水位」的，不动坏行。
        assert_eq!(store.purge_expired_agent_revocations().await.unwrap(), 0);
        assert!(store.is_agent_revoked("agent-bad").await.unwrap());
    }

    /// 列表按 `denied_at` 新的在前（页面默认看最近吊销的）。
    #[tokio::test]
    async fn revocation_list_is_newest_first() {
        let store = store().await;
        // 不写“将来某个具体日期”：保留期是**真实时钟**判的，写死一个近期时间会在
        // 那天之后把两条记录判成已过期（本用例不测过期，会变成假红）。
        store
            .revoke_agent(&StoredAgentRevocation {
                entry_id: "denylist-old".to_string(),
                agent_id: "agent-old".to_string(),
                reason_code: "".to_string(),
                denied_by: "".to_string(),
                denied_at: "2026-01-01T00:00:00+00:00".to_string(),
                retain_until: "2099-12-01T00:00:00+00:00".to_string(),
            })
            .await
            .unwrap();
        store
            .revoke_agent(&StoredAgentRevocation {
                entry_id: "denylist-new".to_string(),
                agent_id: "agent-new".to_string(),
                reason_code: "".to_string(),
                denied_by: "".to_string(),
                denied_at: "2026-09-01T00:00:00+00:00".to_string(),
                retain_until: "2099-12-01T00:00:00+00:00".to_string(),
            })
            .await
            .unwrap();

        let entries = store.list_agent_revocations().await.unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|e| e.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["agent-new", "agent-old"]
        );
    }

    /// 证书状态里的「最近一次续签判定」能原样往返（JSON 列），且在下一份上报里被覆盖。
    #[tokio::test]
    async fn certificate_status_round_trips_the_last_renewal() {
        let store = store().await;
        // 先落一台 agent（证书状态表有外键指向 agents）。
        store
            .register_agent_from_certificate(&cert_registration(
                "agent-c",
                "cred-c",
                "fp-c",
                "2026-01-01T00:00:00+00:00",
                "2026-01-01T00:00:00+00:00",
            ))
            .await
            .unwrap();
        let renewal = wist_api::status::AgentCredentialRenewal {
            outcome: "renewed".to_string(),
            checked_at: "2026-10-01T00:00:00+00:00".to_string(),
            detail: "credential renewed".to_string(),
            not_after: "2026-11-01T00:00:00+00:00".to_string(),
        };
        store
            .upsert_agent_certificate_status(&StoredAgentCertificateStatus {
                agent_id: "agent-c".to_string(),
                not_after: "2026-11-01T00:00:00+00:00".to_string(),
                remaining_seconds: 100,
                state: "valid".to_string(),
                last_renewal: Some(renewal.clone()),
                reported_at: "2026-10-01T00:00:00+00:00".to_string(),
            })
            .await
            .unwrap();

        let read = store
            .get_agent_certificate_status("agent-c")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.last_renewal.as_ref(), Some(&renewal));

        // 旧版本 agentd（不带 last_renewal）：**保留上一次**的值（与 local_work / uplink_state 同口径）——
        // 降级或本机台账一时读不到时，不该把已经看到的续签记录丢掉。
        store
            .upsert_agent_certificate_status(&StoredAgentCertificateStatus {
                agent_id: "agent-c".to_string(),
                not_after: "2026-11-01T00:00:00+00:00".to_string(),
                remaining_seconds: 100,
                state: "valid".to_string(),
                last_renewal: None,
                reported_at: "2026-10-01T01:00:00+00:00".to_string(),
            })
            .await
            .unwrap();
        let kept = store
            .get_agent_certificate_status("agent-c")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept.last_renewal.as_ref(), Some(&renewal));
        // 必填子字段照常覆盖（只有可选的那份保留）。
        assert_eq!(kept.state, "valid");
    }

    // ── 知识库内容包（设计 §6.1）──

    fn knowledge_package(package_id: &str) -> StoredKnowledgePackage {
        StoredKnowledgePackage {
            package_id: package_id.to_string(),
            source: "/packages/wist-knowledge-0.1.0.tar.gz".to_string(),
            package_sha256: format!("sha256:{package_id}"),
            version: "0.1.0".to_string(),
            catalog_version: Some(2),
            template_version: Some(1),
            policy_version: Some(1),
            purpose_version: Some(1),
            parser_abi: 1,
            signed_by: String::new(),
            cached_path: format!("/state/knowledge/{package_id}"),
            created_by: "admin".to_string(),
            created_at: "2026-09-30T00:00:00Z".to_string(),
        }
    }

    fn knowledge_activation<'a>(package_id: &'a str, reason: &'a str) -> KnowledgeActivation<'a> {
        KnowledgeActivation {
            package_id,
            reason,
            requested_by: "admin",
            created_at: "2026-09-30T00:00:00Z",
        }
    }

    #[tokio::test]
    async fn activates_knowledge_with_monotonic_generations_and_an_audit_trail() {
        let store = store().await;
        // 从未激活过 = 空载，**不是**错误（设计 §8.5）。
        assert!(store.knowledge_active().await.unwrap().is_none());

        for package_id in ["kbp-a", "kbp-b"] {
            store
                .upsert_knowledge_package(&knowledge_package(package_id))
                .await
                .unwrap();
        }
        // 内容寻址幂等：同一个包重复录入落同一行。
        store
            .upsert_knowledge_package(&knowledge_package("kbp-a"))
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM knowledge_package")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(count, 2);

        let first = store
            .activate_knowledge(&knowledge_activation("kbp-a", "activate"))
            .await
            .unwrap();
        assert_eq!((first.generation, first.package_id.as_str()), (1, "kbp-a"));
        let second = store
            .activate_knowledge(&knowledge_activation("kbp-b", "activate"))
            .await
            .unwrap();
        assert_eq!(second.generation, 2);
        // 回滚也是一次切换：世代继续往前走（**不是**回到 1）—— 否则"哪一代算的"会重复。
        let rolled = store
            .activate_knowledge(&knowledge_activation("kbp-a", "rollback"))
            .await
            .unwrap();
        assert_eq!(rolled.generation, 3);
        assert_eq!(
            store.knowledge_active().await.unwrap().unwrap().package_id,
            "kbp-a"
        );

        // 审计：三次切换各一条，首条的 `from_package` 为空（首次激活没有"从哪来"）。
        let log: Vec<(Option<String>, String, i64, String)> = sqlx::query_as(
            "SELECT from_package, to_package, generation, reason \
             FROM knowledge_activation_log ORDER BY id",
        )
        .fetch_all(store.pool())
        .await
        .unwrap();
        assert_eq!(log.len(), 3);
        assert!(log[0].0.is_none());
        assert_eq!(log[0].1.as_str(), "kbp-a");
        assert_eq!((log[2].3.as_str(), log[2].2), ("rollback", 3));
    }

    #[tokio::test]
    async fn activates_baseline_with_monotonic_generations_and_an_audit_trail() {
        let store = store().await;
        assert!(store.baseline_active().await.unwrap().is_none());
        let row = |package_id: &str| StoredBaselinePackage {
            package_id: package_id.to_string(),
            source: "/tmp/pkg.tar.gz".to_string(),
            package_sha256: format!("sha256:{}", "a".repeat(64)),
            package_version: "0.1.0-alpha".to_string(),
            manifest_json:
                r#"{"schema":"wist.baseline/v1","package_version":"0.1.0-alpha","baselines":[]}"#
                    .to_string(),
            signed_by: "fp".to_string(),
            cached_path: format!("/tmp/{package_id}"),
            created_by: "tester".to_string(),
            created_at: "2026-12-30T00:00:00Z".to_string(),
        };
        for package_id in ["blp-a", "blp-b"] {
            store
                .upsert_baseline_package(&row(package_id))
                .await
                .unwrap();
        }
        store.upsert_baseline_package(&row("blp-a")).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM baseline_package")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(count, 2);
        fn activation<'a>(package_id: &'a str, reason: &'a str) -> BaselineActivation<'a> {
            BaselineActivation {
                package_id,
                reason,
                requested_by: "admin",
                created_at: "2026-12-30T00:00:00Z",
            }
        }
        let first = store
            .activate_baseline(&activation("blp-a", "activate"))
            .await
            .unwrap();
        assert_eq!((first.generation, first.package_id.as_str()), (1, "blp-a"));
        let second = store
            .activate_baseline(&activation("blp-b", "activate"))
            .await
            .unwrap();
        assert_eq!(second.generation, 2);
        let rolled = store
            .activate_baseline(&activation("blp-a", "rollback"))
            .await
            .unwrap();
        assert_eq!(rolled.generation, 3);
        assert_eq!(
            store.baseline_active().await.unwrap().unwrap().package_id,
            "blp-a"
        );
        let log: Vec<(Option<String>, String, i64, String)> = sqlx::query_as(
            "SELECT from_package, to_package, generation, reason \
             FROM baseline_activation_log ORDER BY id",
        )
        .fetch_all(store.pool())
        .await
        .unwrap();
        assert_eq!(log.len(), 3);
        assert!(log[0].0.is_none());
        assert_eq!(log[0].1.as_str(), "blp-a");
        assert_eq!((log[2].3.as_str(), log[2].2), ("rollback", 3));
    }

    #[tokio::test]
    async fn migration_adds_all_baseline_tables() {
        let store = store().await;
        for table in [
            "baseline_package",
            "baseline_active",
            "baseline_activation_log",
            "baseline_trust_anchor",
            "agent_baseline_status",
            "agent_baseline_event",
        ] {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            )
            .bind(table)
            .fetch_one(store.pool())
            .await
            .unwrap();
            assert_eq!(count, 1, "缺失基线相关表：{table}");
        }
    }

    #[tokio::test]
    async fn baseline_status_upsert_and_events_history() {
        let store = store().await;
        let status = |state: &str, observed_at: &str| StoredBaselineStatus {
            agent_id: "agent-1".to_string(),
            baseline_id: "windows.sysmon".to_string(),
            version: "15.31+2026.12.1".to_string(),
            state: state.to_string(),
            reason: Some("first_run".to_string()),
            steps_json: r#"{"install":"ok"}"#.to_string(),
            observed_json: r#"{"service_running":true}"#.to_string(),
            tool_version: Some("1.0.0".to_string()),
            applied_at: Some(observed_at.to_string()),
            observed_at: Some(observed_at.to_string()),
            backup_ref: None,
            updated_at: observed_at.to_string(),
        };
        store
            .upsert_baseline_status(&status("applied", "2026-12-30T01:00:00Z"))
            .await
            .unwrap();
        store
            .upsert_baseline_status(&status("drifted", "2026-12-30T02:00:00Z"))
            .await
            .unwrap();
        let statuses = store.list_baseline_statuses(None).await.unwrap();
        assert_eq!(statuses.len(), 1, "同一 agent × baseline 只能保留最新一行");
        assert_eq!(statuses[0].state, "drifted");
        assert_eq!(statuses[0].updated_at, "2026-12-30T02:00:00Z");
        assert!(
            store
                .list_baseline_statuses(Some("linux.audit"))
                .await
                .unwrap()
                .is_empty()
        );

        let event = |state: &str, received_at: &str| StoredBaselineEvent {
            id: 0,
            agent_id: "agent-1".to_string(),
            baseline_id: "windows.sysmon".to_string(),
            version: "15.31+2026.12.1".to_string(),
            state: state.to_string(),
            reason: None,
            steps_json: "{}".to_string(),
            observed_json: "{}".to_string(),
            observed_at: Some(received_at.to_string()),
            received_at: received_at.to_string(),
        };
        let first_id = store
            .append_baseline_event(&event("applied", "2026-12-30T01:00:00Z"))
            .await
            .unwrap();
        let second_id = store
            .append_baseline_event(&event("drifted", "2026-12-30T02:00:00Z"))
            .await
            .unwrap();
        assert!(second_id > first_id);
        let events = store
            .list_baseline_events(Some("agent-1"), Some("windows.sysmon"), 10)
            .await
            .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, second_id, "事件应时间倒序");
        assert_eq!(events[0].state, "drifted");
        assert_eq!(events[1].state, "applied");
        assert!(
            store
                .list_baseline_events(Some("agent-other"), None, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn baseline_trust_anchor_is_a_single_overwritten_row() {
        let store = store().await;
        assert!(store.baseline_trust_anchor().await.unwrap().is_none());
        let anchor = |fingerprint: &str, source: &str| StoredBaselineTrustAnchor {
            public_key: "-----BEGIN PUBLIC KEY-----\npem\n-----END PUBLIC KEY-----".to_string(),
            fingerprint: fingerprint.to_string(),
            source: source.to_string(),
            source_ref: "origin".to_string(),
            added_by: "admin".to_string(),
            added_at: "2026-12-30T00:00:00Z".to_string(),
        };
        store
            .upsert_baseline_trust_anchor(&anchor("fp-admin", "admin"))
            .await
            .unwrap();
        store
            .upsert_baseline_trust_anchor(&anchor("fp-center", "center"))
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM baseline_trust_anchor")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(count, 1, "信任锚是单例行，轮换即覆盖");
        let stored = store.baseline_trust_anchor().await.unwrap().unwrap();
        assert_eq!(
            (stored.fingerprint.as_str(), stored.source.as_str()),
            ("fp-center", "center")
        );
    }

    /// 执行结果列表：**时间倒序**、`limit` 生效、按 agent 隔离。
    ///
    /// 结果列表是刷新页面后唯一还能找回历史的地方，排序错了就会「看到旧的那条」。
    #[tokio::test]
    async fn action_result_list_is_newest_first_and_scoped_per_agent() {
        let store = store().await;
        let result = |agent_id: &str, action_id: &str, received_at: &str| StoredActionResult {
            agent_id: agent_id.to_string(),
            action_id: action_id.to_string(),
            execution_id: format!("exec-{action_id}"),
            plan_digest: "sha256:plan".to_string(),
            final_status: "succeeded".to_string(),
            report_json: format!(r#"{{"action_id":"{action_id}"}}"#),
            reported_at: received_at.to_string(),
            received_at: received_at.to_string(),
        };

        for (action_id, received_at) in [
            ("act-oldest", "2026-11-23T00:00:01+00:00"),
            ("act-middle", "2026-11-23T00:00:02+00:00"),
            ("act-newest", "2026-11-23T00:00:03+00:00"),
        ] {
            store
                .upsert_action_result(&result("agent-node-a", action_id, received_at))
                .await
                .expect("upsert action result");
        }
        // 另一台机器的结果不能串进来。
        store
            .upsert_action_result(&result(
                "agent-node-b",
                "act-other",
                "2026-11-23T00:00:09+00:00",
            ))
            .await
            .expect("upsert other agent");

        let all = store
            .list_action_results("agent-node-a", 10)
            .await
            .expect("list");
        let ids: Vec<&str> = all.iter().map(|item| item.action_id.as_str()).collect();
        assert_eq!(ids, vec!["act-newest", "act-middle", "act-oldest"]);

        let limited = store
            .list_action_results("agent-node-a", 2)
            .await
            .expect("list limited");
        let ids: Vec<&str> = limited.iter().map(|item| item.action_id.as_str()).collect();
        assert_eq!(ids, vec!["act-newest", "act-middle"], "limit 取最近的 N 条");

        // 报文原样带出（网关不镜像结构）。
        assert_eq!(limited[0].report_json, r#"{"action_id":"act-newest"}"#);
        assert_eq!(limited[0].execution_id, "exec-act-newest");

        assert!(
            store
                .list_action_results("agent-node-c", 10)
                .await
                .expect("list unknown")
                .is_empty()
        );
    }

    /// 审批公钥：吊销是软删且幂等；**没有显式 reactivate 就不能把吊销撤回来**。
    ///
    /// 这条是安全语义，不是便利性：吊销通常源于“钥匙可能泄露”，不能被一次重试抹掉。
    #[tokio::test]
    async fn approver_key_upsert_only_reactivates_when_asked() {
        let store = store().await;
        let key = StoredApproverKey {
            key_id: "site-k1".to_string(),
            owner: "role:approver".to_string(),
            public_key: "-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n".to_string(),
            fingerprint: "0123456789abcdef".to_string(),
            added_by: "admin:test".to_string(),
            added_at: "2026-11-23T00:00:00Z".to_string(),
            revoked_at: None,
        };
        store
            .upsert_approver_key(&key, false)
            .await
            .expect("insert");
        assert!(
            store
                .get_approver_key("site-k1")
                .await
                .expect("get")
                .expect("exists")
                .is_active()
        );

        assert!(
            store
                .revoke_approver_key("site-k1", "2026-11-23T01:00:00Z")
                .await
                .expect("revoke")
        );
        // 重复吊销不改时间（幂等）。
        assert!(
            !store
                .revoke_approver_key("site-k1", "2026-11-23T02:00:00Z")
                .await
                .expect("revoke again")
        );
        assert_eq!(
            store
                .get_approver_key("site-k1")
                .await
                .expect("get")
                .expect("exists")
                .revoked_at
                .as_deref(),
            Some("2026-11-23T01:00:00Z")
        );

        // 不带 reactivate 的重导：保持吊销（即使公钥/指纹换了）。
        let rotated = StoredApproverKey {
            fingerprint: "fedcba9876543210".to_string(),
            ..key.clone()
        };
        store
            .upsert_approver_key(&rotated, false)
            .await
            .expect("re-import");
        let after = store
            .get_approver_key("site-k1")
            .await
            .expect("get")
            .expect("exists");
        assert!(!after.is_active(), "吊销不能被一次重导静默撤掉");
        assert_eq!(after.fingerprint, "fedcba9876543210", "公钥仍会被轮换");

        // 显式 reactivate：恢复生效。
        store
            .upsert_approver_key(&rotated, true)
            .await
            .expect("reactivate");
        assert!(
            store
                .get_approver_key("site-k1")
                .await
                .expect("get")
                .expect("exists")
                .is_active()
        );
    }
}

#[cfg(test)]
mod harvest_one_shot_tests {
    use super::*;

    async fn store() -> SqliteStore {
        SqliteStore::connect("sqlite::memory:")
            .await
            .expect("open sqlite store")
    }

    fn work(work_id: &str, deadline_at: &str) -> StoredHarvestOneShot {
        StoredHarvestOneShot {
            worker_id: "harvest:a".to_string(),
            work: wist_api::harvest_work::OneShotHarvestWork {
                work_id: work_id.to_string(),
                action: "inventory.run".to_string(),
                spec: wist_api::harvest_work::OneShotHarvestSpec::default(),
                scheduled_at: "2026-11-14T00:00:00Z".to_string(),
                deadline_at: deadline_at.to_string(),
                timeout_seconds: 3600,
                interruptible: true,
                status: "dispatched".to_string(),
                attempt: 0,
                issued_by: "admin".to_string(),
                issued_at: "2026-11-14T00:00:00Z".to_string(),
            },
        }
    }

    /// 过期回收是**惰性**的（poll 时顺手做）：不回收，页面会永远显示一个早就过期的
    /// `dispatched`，而客户端也早就不再 poll 它了。
    #[tokio::test]
    async fn expired_work_is_reclaimed_and_leaves_the_grant_snapshot() {
        let store = store().await;
        store
            .save_harvest_one_shot(&work("hos:a:run:1", "2026-11-14T01:00:00Z"))
            .await
            .expect("save overdue");
        store
            .save_harvest_one_shot(&work("hos:a:run:2", "2026-11-14T23:00:00Z"))
            .await
            .expect("save live");

        let reclaimed = store
            .expire_harvest_one_shot("2026-11-14T12:00:00Z")
            .await
            .expect("expire");
        assert_eq!(reclaimed, 1, "只回收真的过期的那件");

        let snapshot = store.harvest_grant("harvest:a").await.expect("grant");
        assert_eq!(snapshot.one_shot.len(), 1);
        assert_eq!(snapshot.one_shot[0].work.work_id, "hos:a:run:2");

        let all = store.list_harvest_one_shot_all().await.expect("all");
        let expired = all
            .iter()
            .find(|row| row.work.work_id == "hos:a:run:1")
            .expect("expired row kept");
        assert_eq!(
            expired.work.status, "expired",
            "行要留着（审计），只是不进快照"
        );
    }

    /// 结果写入与工作状态推进必须在一个事务里：迟到的终态不能覆盖已终结的结果。
    #[tokio::test]
    async fn late_terminal_result_never_overwrites_a_settled_failure() {
        let store = store().await;
        store
            .save_harvest_one_shot(&work("hos:a:run:3", "2026-11-14T23:00:00Z"))
            .await
            .expect("save");

        let failure = StoredHarvestResult {
            work_id: "hos:a:run:3".to_string(),
            worker_id: "harvest:a".to_string(),
            status: "failed".to_string(),
            detail: "云 API 超时".to_string(),
            reported_at: "2026-11-14T02:00:00Z".to_string(),
        };
        assert_eq!(
            store.record_harvest_result(&failure).await.expect("first"),
            HarvestResultOutcome::Recorded
        );
        assert_eq!(
            store
                .record_harvest_result(&StoredHarvestResult {
                    status: "running".to_string(),
                    detail: "复活".to_string(),
                    ..failure.clone()
                })
                .await
                .expect("late"),
            HarvestResultOutcome::Stale
        );
        // 已终结 = 不进快照。
        let snapshot = store.harvest_grant("harvest:a").await.expect("grant");
        assert!(snapshot.one_shot.is_empty());
        let results = store.list_harvest_results().await.expect("results");
        assert_eq!(results[0].status, "failed");
        assert_eq!(results[0].detail, "云 API 超时");
    }

    /// 归错人的上报不能改任何东西（也不告诉它这件活存不存在）。
    #[tokio::test]
    async fn a_result_from_another_worker_is_unknown_and_changes_nothing() {
        let store = store().await;
        store
            .save_harvest_one_shot(&work("hos:a:run:4", "2026-11-14T23:00:00Z"))
            .await
            .expect("save");

        assert_eq!(
            store
                .record_harvest_result(&StoredHarvestResult {
                    work_id: "hos:a:run:4".to_string(),
                    worker_id: "harvest:b".to_string(),
                    status: "succeeded".to_string(),
                    detail: String::new(),
                    reported_at: "2026-11-14T02:00:00Z".to_string(),
                })
                .await
                .expect("intruder"),
            HarvestResultOutcome::Unknown
        );
        let snapshot = store.harvest_grant("harvest:a").await.expect("grant");
        assert_eq!(snapshot.one_shot.len(), 1, "别人的上报不能终结这件活");
        assert!(
            store
                .list_harvest_results()
                .await
                .expect("results")
                .is_empty()
        );
    }

    /// `running` 也要落到工作行上：页面读一列就知「到底在跑没有」。
    /// 但它不是终态 —— 快照里仍然带着这件活。
    #[tokio::test]
    async fn a_running_report_advances_the_work_row_without_settling_it() {
        let store = store().await;
        store
            .save_harvest_one_shot(&work("hos:a:run:6", "2026-11-14T23:00:00Z"))
            .await
            .expect("save");
        assert_eq!(
            store
                .record_harvest_result(&StoredHarvestResult {
                    work_id: "hos:a:run:6".to_string(),
                    worker_id: "harvest:a".to_string(),
                    status: "running".to_string(),
                    detail: "采集中".to_string(),
                    reported_at: "2026-11-14T02:00:00Z".to_string(),
                })
                .await
                .expect("running"),
            HarvestResultOutcome::Recorded
        );

        let all = store.list_harvest_one_shot_all().await.expect("all");
        assert_eq!(all[0].work.status, "running");
        let snapshot = store.harvest_grant("harvest:a").await.expect("grant");
        assert_eq!(snapshot.one_shot.len(), 1, "running 还不是终态");
    }

    /// 派发幂等：同一 work_id 重复写不改已有行（否则重放会把已跑完的活打回 dispatched）。
    #[tokio::test]
    async fn re_dispatching_the_same_work_id_keeps_the_existing_row() {
        let store = store().await;
        store
            .save_harvest_one_shot(&work("hos:a:run:5", "2026-11-14T23:00:00Z"))
            .await
            .expect("save");
        store
            .finish_harvest_one_shot("hos:a:run:5", "canceled")
            .await
            .expect("cancel");
        store
            .save_harvest_one_shot(&work("hos:a:run:5", "2027-11-14T23:00:00Z"))
            .await
            .expect("replay");

        let all = store.list_harvest_one_shot_all().await.expect("all");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].work.status, "canceled");
        assert_eq!(all[0].work.deadline_at, "2026-11-14T23:00:00Z");
    }
}
