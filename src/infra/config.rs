use std::{
    env, fs,
    path::{Path, PathBuf},
};

use orion_error::conversion::ToStructError;
use orion_sec::sec::NoSecConv;
use orion_sec::{SecFileFmt, load_sec_dict, load_secfile_by};
use orion_variate::vars::{EnvChecker, EnvDict, EnvEvaluable, ValueType};
use serde::Deserialize;

use super::{HubConfig, IpNet, sha256_hex};
use wist_error::ConfigReason;

const DEFAULT_CONFIG_PATH: &str = "wist-gateway.toml";
/// `[ingest]` 段缺省时的内部接入端点：只绑环回，避免明文监听被动暴露到网卡上。
const DEFAULT_INGEST_LISTEN_ADDR: &str = "127.0.0.1:3001";

/// 关键服务链路：DSNAP 输出文件相对 `[data_plane] work_dir` 的位置。
const KEY_SERVICE_DSNAP_RELATIVE: &str = "data/out_dat/agent-dsnap.jsonl";
/// 关键服务链路：默认轮询间隔（秒）。数据面 5 分钟一轮，10 秒足够及时。
const KEY_SERVICE_DEFAULT_POLL_SECONDS: u64 = 10;
const CONFIG_ENV: &str = "WIST_GATEWAY_CONFIG";
/// 可选的**接口层**配置（默认文件名 `wist-gateway-pub.toml`）：现场选择（对外地址 / 身份引用 /
/// 归属）单独一份，与主配置**分文件**。
///
/// 为什么要分：主配置是**交付物**（模板渲染、升级该被覆盖），接口层是**现场选择**（升级必须保留）。
/// 混在一个文件里时，`preserve` / `ignore` / `backup` 只能互相让步。
/// 显式设了 `PUB_CONFIG_ENV` 就用它（相对路径按主配置目录解析）；未设则取主配置同目录的同名文件（**存在才用**）。
const PUB_CONFIG_ENV: &str = "WIST_GATEWAY_PUB_CONFIG";
const PUB_CONFIG_FILE_NAME: &str = "wist-gateway-pub.toml";
/// 现场态**值**的约定文件名：与现场态声明同目录（docker-compose 的 `.env` 口径）。
const PUB_ENV_FILE_NAME: &str = ".env";
/// 指向现场态 `.env` 的环境变量（docker-compose 的 `--env-file` 对应物）：
/// 显式设了就用它（相对路径按现场态声明目录解析）；未设 = 声明旁边的 `.env`。
const PUB_ENV_FILE_ENV: &str = "WIST_GATEWAY_ENV_FILE";

/// 本组件的「分层配置」约定 —— 交给共享 crate `wist-config` 干活
/// （主配置 + 现场态声明 `${VAR}` 插值 + 同目录 `.env` 合并），与 center / gwlinkd 同一套口径。
const LAYER: wist_config::LayerSpec = wist_config::LayerSpec {
    overlay_file: PUB_CONFIG_FILE_NAME,
    overlay_env: PUB_CONFIG_ENV,
    values_file: PUB_ENV_FILE_NAME,
    values_env: PUB_ENV_FILE_ENV,
};

/// 显式指定密钥文件（**绝对路径**）；未设则用 orion 默认
/// `./.galaxy/sec_value.yml` → `~/.galaxy/sec_value.yml`。
const SEC_FILE_ENV: &str = "WIST_GATEWAY_SEC_FILE";
/// 显式设置即覆盖文件值；显式置空 = 回到默认 SQLite 文件存储。
const ENV_DATABASE_URL: &str = "WIST_GATEWAY_DATABASE_URL";
// Lower bound on the admin token length; the actual strength gate is the
// entropy check in require_non_weak_admin_token (>= 8 alphanumeric chars).
const MIN_ADMIN_API_TOKEN_BYTES: usize = 8;
const MAX_BOOTSTRAP_TOKEN_TTL_SECONDS: i64 = 60 * 60;
/// 批量安装码的有效期上限（秒）。它可在窗口内被多台主机复用，所以窗口必须短：
/// 默认 300s（5 分钟），最多 10 分钟（再长就不该用「批量码」而该走逐台发放）。
pub const MAX_BATCH_BOOTSTRAP_TOKEN_TTL_SECONDS: i64 = 60 * 10;
/// 批量安装码的**注册台数上限**的允许配置上限。
///
/// 允许调大，但不能把它配成事实上的「无上限」（那等于把泄露时的爆炸半径又交回给时间窗口）。
pub const MAX_BATCH_BOOTSTRAP_MAX_USES: u32 = 10_000;
/// 采集日志单文件上限的下限。
///
/// 必须**大于单次 append 的字节数**（内部接入端点 body 上限 4 MiB）：否则一批就能把文件顶到上限
/// 之上，下一批会把它当成「遗留超大文件」丢掉 —— 丢数据。取回看窗口（8 MiB）作为下限，
/// 比窗口还小的文件，按窗口回看本身也没意义。
const MIN_AGENT_LOG_BYTES: u64 = crate::infra::TAIL_WINDOW_BYTES;

/// 一次性调查的默认额度：每台 agent 每小时 12 次（= 5 分钟一次，远高于人工排障的频率）。
///
/// 为什么需要额度：调查会在客户机上扫盘，而管理面一个“重试”就能把一台机器扫一整天；
/// 12 次/小时足够连点排障，又能把脚本误触挡在门外。`0` = 不限。
pub(crate) const DEFAULT_INVESTIGATION_MAX_PER_AGENT_PER_HOUR: u32 = 12;

/// 报告的默认保留天数（`0` = 不限）。
///
/// 报告含客户机的路径/文件名（`sensitivity = paths`），默认不该在网关上永远留着；
/// 7 天够一次事故回看。**只过滤不删文件**（报告由数据面写，网关是只读方）。
pub(crate) const DEFAULT_INVESTIGATION_REPORT_RETENTION_DAYS: u32 = 7;
/// Well-known weak values that must never be used as the admin API token.
const WEAK_ADMIN_API_TOKENS: &[&str] = &[
    "admin",
    "password",
    "changeme",
    "letmein",
    "secret",
    "1234567890123456",
    "install-test-admin-token",
];

/// 关键服务链路：DSNAP 文件订阅的落地配置。
#[derive(Debug, Clone)]
pub struct KeyServiceConfig {
    /// 关闭时不读文件、不消费 CPU。
    pub enabled: bool,
    /// `agent-dsnap.jsonl` 的绝对路径；`None` = 无法定位（不启用）。
    pub dsnap_file: Option<PathBuf>,
    /// checkpoint、归并结果与状态机的目录。
    pub state_dir: PathBuf,
    pub poll_interval_seconds: u64,
    /// 是否把采集意愿真的下成采集面工作（阶段 4）。
    pub auto_collection: bool,
    /// 慢减阈值（轮数）：疑似消失 / 待撤销 / 自动撤销。
    pub suspect_after_rounds: u32,
    pub pending_revoke_after_rounds: u32,
    pub auto_revoke_after_rounds: u32,
}

#[derive(Debug, Clone)]
pub struct AdminConfig {
    pub listen_addr: String,
    pub public_base_url: String,
    pub tls_cert_file: PathBuf,
    pub tls_key_file: PathBuf,
    pub admin_api_token_hash: String,
    /// 环回面（`self-state` / `link-request` / `linkd-status` / `agent-package`）
    /// 除环回外**额外**放行的对端（`[server] self_face_allow`；IP 或 CIDR）。
    ///
    /// 容器部署时**通常不用填**：网关启动时会自动认**容器默认路由的下一跳**（= 宿主在容器网络
    /// 上的地址）为本机（见 [`crate::infra::LocalPeers`]）。这里填是给非标准网络（自建网桥 /
    /// 宿主源 IP 被 SNAT 成别处）兑底。
    ///
    /// **`/0` 一律拒启**（那等于把这些**无鉴权**面公开给所有地址）—— 手滑写 `0.0.0.0/0` 是最容易
    /// 犯的错，宁可起不来也不静默放行。
    pub self_face_allow: Vec<IpNet>,
    pub bootstrap_token_ttl_seconds: i64,
    /// 批量安装码（`POST /api/v1/agent/install-code/batch`）的有效期（秒）。
    ///
    /// 与 [`Self::bootstrap_token_ttl_seconds`] 分开：一次性安装码可以有几分钟，
    /// 而批量码**同一窗口里可装多台**，窗口本身就暴露面 —— 默认 300s（5 分钟），上限 600s。
    pub batch_bootstrap_token_ttl_seconds: i64,
    /// 批量安装码最多可注册多少台（`[agent] batch_bootstrap_max_uses`，默认 200）。
    ///
    /// 与有效期是**两个独立旋钮**：时间是窗口，次数是「泄露时最坏能加进来多少台」——
    /// 两者都不限，等于把爆炸半径交给窗口长度。到上限后再拿这张码注册一律被拒，
    /// 需重新生成（拒绝口径与其它 token 失败一致，不向外区分原因）。
    /// 配成 1 时退化为一次性码语义（预留期间整张占用），但仍是短时的。
    pub batch_bootstrap_max_uses: u32,
    pub credential_ttl_seconds: i64,
    /// 旧版单文件 JSON 存储路径：现在只作为「首次启动一次性导入」的来源。
    pub store_file: PathBuf,
    /// SQLite DSN（显式配置时），留空则由 [`AdminConfig::sqlite_path`] 决定。
    pub database_url: Option<String>,
    /// 默认 SQLite 数据库文件（DSN 未配置时使用）。
    pub sqlite_path: PathBuf,
    pub trust_bundle: String,
    /// agent 客户端证书签发 CA（证书 + 私钥，PEM）。这是与「服务端叶证书的 CA」**分开**的
    /// 一把 CA（见 `docs/design/agent-identity-mtls.md` §4.1）。两者**要么都给、要么都不给**：
    /// 都缺 = 关闭 mTLS 签发（双轨期，bearer 路径照常）。
    pub agent_ca_cert_file: Option<PathBuf>,
    pub agent_ca_key_file: Option<PathBuf>,
    /// 中心 CA 签发的网关 agent CA 中间证书（PEM；由 gwlinkd 向中心签名后写入）。
    ///
    /// 可选：存在时签发 agent 证书会把 `leaf + 中间 CA` 一起放进证书字段，供共享灯塔
    /// （只信中心 CA-G）验链；文件还没生成（未向中心签名 / 旧栈）时退回只发 leaf。
    pub agent_ca_chain_file: Option<PathBuf>,
    /// 签发的 agent 客户端证书有效期（秒）。缺省 37 天 = 保底 30 天 + 提前 7 天续期（§4.2）。
    pub client_cert_ttl_seconds: i64,
    pub tenant_id: String,
    pub environment_id: String,
    pub victoria_metrics_url: String,
    /// 用途推断规则表（策展数据）。未配置时：事实照常入库，但不产出建议。
    pub purpose_rules_file: Option<PathBuf>,
    /// 发现方向策略表（策展数据）。未配置时：不下发该端点，Agent 回落到自己的内建默认值。
    pub discovery_policies_file: Option<PathBuf>,
    /// 采集内容三件套（catalog / packs / templates，策展数据）。
    /// 三者**要么都给、要么都不给** —— 内容集内部互相引用，缺一不可。
    pub content_catalog_file: Option<PathBuf>,
    pub content_packs_file: Option<PathBuf>,
    pub content_templates_file: Option<PathBuf>,
    /// 数据面订阅端的内部接入端点（明文 HTTP，只应绑环回）。
    /// `None` = 关闭订阅（见 [`RawIngestConfig`]）。
    pub ingest_listen_addr: Option<String>,
    /// 数据面工作根（宿主 `data-plane-run/work`，容器内只读挂载）：
    /// 管理面「配置与规则」从这里读 conf / topology / connectors / models。
    /// `None` = 没挂载（该页面回 503）。
    pub data_plane_work_dir: Option<PathBuf>,
    /// 关键服务链路：DSNAP 文件订阅（见 `docs/design/key-service-collection.md`）。
    pub key_service: KeyServiceConfig,
    /// 允许触发的一次性调查面（`None` = 全部已知面；空表 = 一个都不许）。
    ///
    /// 这是**上界**：每台机器实际开哪几面由 `investigation_grant` 决定，**默认全关**
    /// （与采集面一致）—— `None` 不等于“所有机器都能查”。
    ///
    /// 为什么网关侧要再拦一道：agentd 只保证「能跑」，**谁允许在这台机器上读什么**是控制面的事
    /// （见 `doc/design/center/investigation-surfaces.md` §3 G1）。在还没有按调用者身份分权之前，
    /// 这一节就是最小的「按面授权」：关掉一个面是**整个网关**的开关，不必去下线 agent。
    pub investigation_allowed_topics: Option<Vec<String>>,
    /// 每台 agent 每小时最多几次调查（`0` = 不限）。默认 [`DEFAULT_INVESTIGATION_MAX_PER_AGENT_PER_HOUR`]。
    ///
    /// 为什么需要：调查会在客户机上扫盘，而管理面一个“重试”按钮就能把一台机器扫一整天。
    /// 计数看的是**尝试**（含已被覆盖/未确认的），已确认的不回退名额。
    pub investigation_max_per_agent_per_hour: u32,
    /// 报告保留天数（`0` = 不限）。超过的**不再出现在列表/详情**（不删文件）。
    ///
    /// 为什么只过滤不删：报告目录是数据面（wparse）写的，网关只是读者；
    /// 一个只读视图不该替写者删数据。真要清盘，按运维的保留策略清。
    pub investigation_report_retention_days: u32,
    /// 调查报告目录（`[investigations] report_dir`）。
    ///
    /// 相对路径 = 相对 `[data_plane] work_dir`；绝对路径 = 直接就是那个目录（不要求挂 work_dir）。
    /// 缺省 `None` → `data/ivsrep`（与数据面 `business.d/agent_ivsrep.toml` 的 `base` 对齐）。
    /// 改这个值 = 数据面 sink 的 `base` 也改了，或报告单独挂了一个卷；两侧必须一起改。
    pub investigation_report_dir: Option<PathBuf>,
    /// `[agent] metrics_labels`：本部署的选择类 label 默认值（`env` / `cluster` 必需）。
    ///
    /// 这些值会贴到**该部署里每台 agent** 的指标序列上；agent 侧没有配置（见
    /// `wist-agentd/docs/design/metrics-selection-labels.md`）。放部署级是因为
    /// `env` / `cluster` 是「这台机器属于哪个环境/部署单元」，只有控制面知道 ——
    /// 让 agent 拿机器名或路径猜一个，不同部署单元会静默合流。
    ///
    /// 缺省空表 = 不贴任何选择类 label（合法，但查询侧只能在 `{cluster=""}` 里找到它们）。
    pub metrics_labels: std::collections::BTreeMap<String, String>,
    /// `app` / `role` 的推断注册表（策展数据，`[metrics] registry_file`）。
    ///
    /// `None` = 不推断（`app` 留空，合法状态）。注册表是**闭集**：写出去的值必须已登记 ——
    /// 选择类 label 会把指标序列分段，自由发挥的值等于把历史切断且查不回来。
    pub metrics_registry_file: Option<PathBuf>,
    /// 日志源（`from_dir` / 人工覆盖）允许落地的目录 roots。
    ///
    /// **这是网关策略，对所有人一致**：agent 上报什么、人显式指定什么，都要过这一关。
    /// 人工覆盖**不能**借它越权（要采 roots 外的东西 = 改这里，那是策略级变更）。
    /// 缺省 `["/var/log", "/data", "/srv", "/opt", "/home", "/root", "/Users"]`
    ///（`/Users` 是 macOS 的家目录根；Linux 上不存在，留着无害）。
    pub allowed_source_roots: Vec<String>,
    /// 是否开启开箱自动基线（D6；`[collection] auto_baseline_enabled`，默认 `true`）。
    ///
    /// 关闭只停止新建自动授权与自动重算 spec；**不撤回**已有 `auto:baseline` 工作，
    /// 也不影响人工 / 关键服务授权。
    pub auto_baseline_enabled: bool,
    /// 启动期知识源：一个**已解开的包目录**（五份数据；`manifest.json` 不参与装载），
    /// 即 `[knowledge] source_dir`。
    /// 只在管理面**没有可用生效包**时启用 —— 出厂初始包放这里；它自己不可用也只告警回落，
    /// 绝不把网关挡在启动之外（见 [`crate::app::knowledge::LoadedKnowledge::resolve`]）。
    pub knowledge_source_dir: Option<PathBuf>,
    /// 允许的知识包成熟度（`experimental` / `preview` / `stable` / `unknown`）。
    ///
    /// 装载期已把发布通道名归一成规范值（`alpha` → `experimental`、`beta` → `preview`），
    /// 所以这里只会出现 manifest 认识的那四个值。缺省 `["stable", "unknown"]`，
    /// 见 [`RawKnowledgeConfig::allowed_maturity`]。
    pub knowledge_allowed_maturity: Vec<String>,
    /// 知识库内容包的签名公钥文件（Ed25519 SPKI PEM）。`None` = 不验签（只记 sha256）。
    pub knowledge_signing_public_key_file: Option<PathBuf>,
    /// 上面那个文件解析出的**裸公钥**（32 字节）。验签用它，省得每次重解 PEM。
    pub knowledge_signing_public_key: Option<Vec<u8>>,
    /// 端点安全基线包的验签公钥**不来自配置文件**：由管理面录入，或由中心经 gwlinkd
    /// 环回同步（`baseline_trust_anchor` 表）。未录入时导入被拒绝
    /// （`baseline_signing_key_missing`），不影响网关启动。
    ///
    /// 是否允许网关在导入 baseline 包时按 manifest 的 `source=vendor` 拉取官方安装包
    /// （Sysmon zip）并缓存到 content store。默认 `false`（EULA/网络策略由部署方显式开启）。
    pub baseline_allow_vendor_installer_fetch: bool,
    /// 采集日志落盘的**单文件上限**（字节）：写满就轮转（见 [`crate::infra::LogRetention`]）。
    pub log_max_bytes: u64,
    /// 采集日志保留的历史分卷个数（`<file>.1` … `<file>.N`）。
    pub log_keep_files: usize,
    /// 采集日志历史分卷的保留时长（秒）；`0` = 不按时间清。
    pub log_max_age_seconds: i64,
    /// `[log]` 段：本进程运行日志（级别 / 格式 / 落点 / 轮转）。与 `[logs]`（被采集 agent 日志）不同。
    pub log: wist_log::LogSection,
    /// 计划签发私钥（Ed25519 PKCS#8 PEM，0600）。`None` = 不签发（审批端点回 503）。
    ///
    /// **本轮私钥在网关**是刻意的临时状态：审批与签发同在控制面才能先把闭环跑通。
    /// 代价是「网关被控 = 可自签」——这条限制写进了 `docs/design/plan-attestation.md`。
    pub plan_signing_key_file: Option<PathBuf>,
    /// 与 agentd 端 `[attestation] trusted_keys[].key_id` 对应。
    pub plan_signing_key_id: String,
    /// 写进 attestation 的 `issued_by`（审计：这份证明是哪台控制面签的）。
    pub plan_signing_issued_by: String,
    /// 一份证明的有效期（秒）。
    pub plan_signing_ttl_seconds: i64,
    /// 一张审批单从创建到过期的时长（秒）。到期后不能再投票 / 签发。
    pub plan_approval_ttl_seconds: i64,
    /// 已加载的签发器。`None` = 没配私钥 —— 端点必须回 503，**不**做“跳过签名”的降级。
    pub plan_signer: Option<std::sync::Arc<crate::infra::PlanSigner>>,
    /// `[open_data].api_token` 的 sha256（None = 第三方只读数据接口关闭）。
    pub open_data_api_token_hash: Option<String>,
    /// `[light]` 段：随本栈集成的办公灯塔（`wist-light-ctrl`）内部只读面。
    pub light: LightConfig,
    /// `[hub]` 段：wist-hub 软件源（安装包解析 + 稳定下载链接取件）。`None` = 未接入。
    pub hub: Option<HubConfig>,
}

/// 明文令牌包装：只用于进程内出站调用（如网关 → 办公灯塔只读面）。
///
/// `Debug` 永远输出 `<redacted>` —— `AdminConfig` 实现了 `Debug`，不能因为多存一份出站令牌
/// 就让它在日志 / 错误输出里泄漏。
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedToken(String);

impl RedactedToken {
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RedactedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// `[light]` 段：办公灯塔（`wist-light-ctrl`）只读运维面的出站配置。
///
/// 灯塔控制面在 gateway-stack 里是独立进程（明文内部监听 19501、不对外发布端口）；
/// 浏览器只能经网关管理面 `/api/v1/admin/light/probe-records` 读取，这里给出出站目标与令牌。
/// 缺省（`probe_records_url = None`）= 未集成办公灯塔：该端点回 503，不猜测别的地址。
#[derive(Debug, Clone, Default)]
pub struct LightConfig {
    /// 灯塔内部只读面的基址（如 `http://wist-light-ctrl:19501`）；`None` = 未集成。
    pub probe_records_url: Option<String>,
    /// 出站调用用的 Bearer 令牌（与 `server.admin_api_token` 同值：两栈共用 `SEC_ADMIN_TOKEN`）。
    pub probe_records_token: Option<RedactedToken>,
}

pub use wist_error::ConfigError;

fn config_validation(message: impl Into<String>) -> ConfigError {
    ConfigReason::Validation.to_err().with_detail(message)
}

fn config_io(message: impl Into<String>) -> ConfigError {
    ConfigReason::Io.to_err().with_detail(message)
}

fn config_parse(message: impl Into<String>) -> ConfigError {
    ConfigReason::Parse.to_err().with_detail(message)
}

/// 签发私钥不能被「其他用户」访问。
///
/// 允许 `0600`（推荐）与 `0640`（容器里常见的服务组挂载）：真正的事故是 `0644` ——
/// 同一台宿主机上的任何进程都能拷走签发权，而它正是“审批”这一层唯一的根。
/// 宁可拒启，也不静默接受一个可以被抄走的私钥。
#[cfg(unix)]
fn require_private_key_permissions(path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::metadata(path).map_err(|err| {
        config_validation(format!(
            "failed to stat plan signing key {}: {err}",
            path.display()
        ))
    })?;
    let mode = metadata.permissions().mode();
    if mode & 0o007 != 0 {
        return Err(config_validation(format!(
            "plan signing key {} is accessible by other users (mode {:o}); \
             chmod 600 (or 640 with a trusted group)",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_private_key_permissions(_path: &Path) -> Result<(), ConfigError> {
    // Windows / 其他平台没有 POSIX mode；信任由文件 ACL 决定，这里不替它做判断。
    Ok(())
}

// 接口层（`wist-gateway-pub.toml`）的**路径解析**与**无重复叶子合并**不再在本文件手写：
// 统一由共享 crate `wist-config` 提供（`overlay_path` / `merge_disjoint` / `load_layered_toml`），
// 与 center / gwlinkd 同一套口径（见上面的 `LAYER`）。

#[derive(Debug, Deserialize)]
struct RawAdminConfig {
    server: RawServerConfig,
    agent: RawAgentConfig,
    #[serde(default)]
    store: RawStoreConfig,
    #[serde(default)]
    purpose: RawPurposeConfig,
    #[serde(default)]
    discovery: RawDiscoveryConfig,
    #[serde(default)]
    content: RawContentConfig,
    /// `[collection]` 段：日志源允许落地的目录 roots（跑时也会被 `from_dir` / 覆盖用到）。
    #[serde(default)]
    collection: RawCollectionConfig,
    #[serde(default)]
    ingest: RawIngestConfig,
    /// `[data_plane]` 段：数据面工作根的只读浏览器（管理面页面用）。
    #[serde(default)]
    data_plane: RawDataPlaneConfig,
    /// `[key_service]` 段：DSNAP 文件订阅（关键服务链路）。
    #[serde(default)]
    key_service: RawKeyServiceConfig,
    /// `[investigations]` 段：一次性调查的**网关侧**授权与配额。
    #[serde(default)]
    investigations: RawInvestigationConfig,
    #[serde(default)]
    knowledge: RawKnowledgeConfig,
    /// `[baseline]` 段：端点安全基线包的信任与 vendor 拉取配置（B2）。
    #[serde(default)]
    baseline: RawBaselineConfig,
    /// `[metrics]` 段：选择类 label 的推断注册表（`app` / `role` 的取值闭集）。
    #[serde(default)]
    metrics: RawMetricsConfig,
    #[serde(default)]
    logs: RawLogsConfig,
    /// `[log]` 段：**本网关进程自己**的运行日志（与上面 `[logs]` 的“被采集 agent 日志落盘保留”不同）。
    #[serde(default)]
    log: RawLogConfig,
    /// `[plan_signing]` 段：执行计划的**审批与签发**（私钥、key_id、有效期）。
    #[serde(default)]
    plan_signing: RawPlanSigningConfig,
    /// `[open_data]` 段：开放给第三方服务的只读数据接口（目前是 Atlas 快照）。
    #[serde(default)]
    open_data: RawOpenDataConfig,
    /// `[light]` 段：随本栈集成的办公灯塔（`wist-light-ctrl`）内部只读面。
    #[serde(default)]
    light: RawLightConfig,
    /// `[hub]` 段：wist-hub 软件源（`base_url` 与 `token` 成对出现）。
    #[serde(default)]
    hub: RawHubConfig,
}

/// `[hub]`：wist-hub 开放面 API（比照 wist-center 的 `[packages.hub]`）。
///
/// `base_url` 通常填 Hub「接口清单」页的只读调用基地址（`https://host` 或 `.../open/v1`）；
/// 也接受控制台入口（`.../api`）。`token` 只用于服务端取数/下载，不回显、不进日志。
#[derive(Debug, Default, Deserialize)]
struct RawHubConfig {
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    ca_file: Option<String>,
    #[serde(default)]
    insecure_skip_tls_verify: Option<bool>,
}

/// `[light]`：办公灯塔内部只读面的出站配置。缺省 = 未集成（管理面读口回 503）。
#[derive(Debug, Default, Deserialize)]
struct RawLightConfig {
    #[serde(default)]
    probe_records_url: Option<String>,
}

/// `[open_data]`：第三方只读数据面（Atlas 快照）。
///
/// 缺省不配 `api_token` = 开放数据接口关闭（503），不会默认裸奔。
#[derive(Debug, Default, Deserialize)]
struct RawOpenDataConfig {
    /// 第三方调 `GET /api/v1/open/atlas/snapshots/{kind}` 用的 Bearer token。
    /// 推荐写 `${SEC_OPEN_DATA_TOKEN}`；未配置则开放接口拒绝服务。
    #[serde(default)]
    api_token: Option<String>,
}

/// `[plan_signing]` 段：执行计划的审批与签发。
///
/// 缺省 = 不配私钥：所有审批/签发端点回 503，E2 的直发路径不受影响
/// （但 R2/R3 计划在 agentd 上仍会因缺少签发证明被拒——验签恒强制）。
#[derive(Debug, Default, Deserialize)]
struct RawPlanSigningConfig {
    /// Ed25519 PKCS#8 PEM 私钥文件（相对配置目录）。私钥**只在控制面**。
    #[serde(default)]
    key_file: Option<String>,
    /// 与 agentd 端信任锚的 `key_id` 对应。缺省 `gw-plan-k1`。
    #[serde(default)]
    key_id: Option<String>,
    /// 写进 attestation 的 `issued_by`。缺省 `gateway`。
    #[serde(default)]
    issued_by: Option<String>,
    /// 一份证明的有效期（秒）。缺省 [`crate::infra::DEFAULT_ATTESTATION_TTL_SECONDS`]。
    #[serde(default)]
    ttl_seconds: Option<i64>,
    /// 一张审批单从创建到过期的时长（秒）。缺省 86400（24 小时）。
    #[serde(default)]
    approval_ttl_seconds: Option<i64>,
}

/// `[metrics]` 段：选择类 label 的推断注册表。
///
/// 缺省 = 不推断：`env` / `cluster` 照常下发，`app` 留空（`{app=""}` 可查）。
#[derive(Debug, Default, Deserialize)]
struct RawMetricsConfig {
    /// 注册表文件（相对配置目录）。源头是知识库仓 `wist-knowledge/metrics-app-registry.toml`。
    /// 为什么不做内嵌默认副本：那会有两份真相，改登记时必然漂移。
    #[serde(default)]
    registry_file: Option<String>,
}

/// `[knowledge]` 段：知识库内容包的**信任配置**（设计 §9）。
///
/// 缺省 = 不验签：录入只记 sha256（M1 行为）。
/// 给了公钥就**必须**验过签名才允许录入 —— 与安装脚本那把密钥同一简单度：
/// 一把钥匙，不做多密钥共存，轮换就是换文件 + 重启。
#[derive(Debug, Default, Deserialize)]
struct RawKnowledgeConfig {
    /// 签名公钥（Ed25519，SPKI PEM，相对配置目录）。只验签，不需要私钥 ——
    /// 私钥在发布侧（wist-knowledge 的 CI），网关永远拿不到也不应该拿到。
    #[serde(default)]
    signing_public_key_file: Option<String>,
    /// 启动期知识源：一个**已解开的包目录**（五份数据齐全）。
    ///
    /// 语义是「出厂初始包」：管理面还没激活过任何包（或激活的那个已不可用）时用它，
    /// 一旦管理面切了可用包就由包接管（见 `LoadedKnowledge::resolve` 的优先级）。
    /// **故意不做存在性校验**：配了却读不到只告警回落，不能反过来把网关挡在启动之外。
    #[serde(default)]
    source_dir: Option<String>,
    /// 允许录入 / 激活的知识包**成熟度**（打包侧 `manifest.maturity`）。
    ///
    /// 写法有两种，都在装载期归一成 manifest 的规范值：
    /// - 规范值：`stable` / `preview` / `experimental` / `unknown`；
    /// - 发布通道名：`beta` = `preview`、`alpha` = `experimental` —— 运维按 tag 通道说话，
    ///   没必要在配置里再翻译一次。
    ///
    /// 缺省 `["stable", "unknown"]`：`unknown` 是给**没有该字段的旧包**留的，
    /// 不放行的话升级网关后连旧包都录不进来。收紧成只认 `stable`，就把 `unknown` 去掉。
    #[serde(default)]
    allowed_maturity: Option<Vec<String>>,
}

/// `[baseline]` 段：端点安全基线包的 vendor 拉取配置（设计 §4.1）。
///
/// 验签公钥不在配置里：由管理面录入或中心同步（见 `baseline_trust_anchor` 表）。
#[derive(Debug, Default, Deserialize)]
struct RawBaselineConfig {
    /// 是否允许按 manifest 的 `source=vendor` 拉取官方 Sysmon 安装包并缓存（默认 false）。
    #[serde(default)]
    allow_vendor_installer_fetch: Option<bool>,
}

/// `[ingest]` 段：数据面（warp-parse）**订阅端**的内部接入端点。
///
/// 为什么不复用 `server.listen_addr`：那张监听是 HTTPS（自签证书），而数据面的 sink
/// 连接器**没有 TLS 参数**，打不进来。按设计这就是「数据面 → 网关的**内部信任边界**」
/// （见 doc/design/center/agent-work-delivery-plan.md §4），所以是**明文 HTTP 且只绑环回**。
///
/// 缺省（无此段）→ **默认开启**，否则数据面上报落地无处可去；
/// 显式置空（`listen_addr = ""`）→ 关闭，即网关不订阅数据面。
#[derive(Debug, Default, Deserialize)]
struct RawIngestConfig {
    #[serde(default)]
    listen_addr: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawKeyServiceConfig {
    /// 缺省跟随 `[data_plane] work_dir` 是否能定位到输出文件。
    #[serde(default)]
    enabled: Option<bool>,
    /// 显式指定 `agent-dsnap.jsonl` 路径（相对配置目录）。
    #[serde(default)]
    dsnap_file: Option<String>,
    #[serde(default)]
    poll_interval_seconds: Option<u64>,
    /// 是否按关键服务自动开/停采集面（默认真）。
    #[serde(default)]
    auto_collection: Option<bool>,
    #[serde(default)]
    suspect_after_rounds: Option<u32>,
    #[serde(default)]
    pending_revoke_after_rounds: Option<u32>,
    #[serde(default)]
    auto_revoke_after_rounds: Option<u32>,
}

/// `[data_plane]` 段：数据面工作根（只读浏览）。
///
/// 缺省 = 不挂载，管理面「配置与规则」回 503；容器部署时由 compose 把宿主
/// `data-plane-run/work` 只读挂到 `/data-plane`，模板里写死 `work_dir = "/data-plane"`。
#[derive(Debug, Default, Deserialize)]
struct RawDataPlaneConfig {
    /// 数据面工作根（`conf/`、`topology/`、`connectors/`、`models/` 的父目录）。
    /// **故意不做存在性校验**：没挂载只让这一个页面不可用，不能把网关挡在启动之外。
    #[serde(default)]
    work_dir: Option<String>,
}

/// `[investigations]` 段：一次性调查的网关侧闸（按面授权 / 配额 / 保留期）。
///
/// 缺省全用默认值（上界全开、每小时 12 次、保留 7 天）——**旧配置不需要改**。
///
/// 注意“上界全开”不是“调查默认可用”：每台机器还要在「授权 → 调查授权」里显式开面，
/// 没有授权行 = 一个面都不开。
#[derive(Debug, Default, Deserialize)]
struct RawInvestigationConfig {
    /// 允许触发的工作面；`None` = 全部已知面，空表 = 一个都不许。
    #[serde(default)]
    allowed_topics: Option<Vec<String>>,
    /// 每台 agent 每小时次数；`0` = 不限。
    #[serde(default)]
    max_per_agent_per_hour: Option<u32>,
    /// 报告保留天数；`0` = 不限。
    #[serde(default)]
    report_retention_days: Option<u32>,
    /// 报告目录：相对 `[data_plane] work_dir`，也接受绝对路径；缺省 `data/ivsrep`。
    #[serde(default)]
    report_dir: Option<String>,
}

/// `[purpose]` 段。缺省时不装载规则表：摘要照常入库，但不产出建议。
#[derive(Debug, Default, Deserialize)]
struct RawPurposeConfig {
    /// 源头是知识库仓 `wist-knowledge/purpose-rules.toml`，由部署侧提供给网关。
    /// 为什么不做内嵌默认副本：那会有两份真相，改规则时必然漂移。
    #[serde(default)]
    rules_file: Option<String>,
}

/// `[discovery]` 段。缺省时不装载策略表：不提供下发端点，Agent 用自己的内建默认值。
#[derive(Debug, Default, Deserialize)]
struct RawDiscoveryConfig {
    /// 源头是知识库仓 `wist-knowledge/aspect-policies.toml`，由部署侧提供给网关。
    /// 为什么不做内嵌默认副本：那会有两份真相，改策略时必然漂移。
    #[serde(default)]
    policies_file: Option<String>,
}

/// `[content]` 段。缺省时不装载内容目录（不影响事实 / 用途 / 清单）。
/// 三份文件互相引用，**要么都给、要么都不给**（校验在 `validate` 里）。
#[derive(Debug, Default, Deserialize)]
struct RawContentConfig {
    /// 源头是知识库仓 `wist-knowledge/catalog.toml`。
    #[serde(default)]
    catalog_file: Option<String>,
    /// `wist-knowledge/packs.toml`。
    #[serde(default)]
    packs_file: Option<String>,
    /// `wist-knowledge/templates.toml`。
    #[serde(default)]
    templates_file: Option<String>,
}

/// `[collection]` 段：采集来源的**策略边界**。
///
/// 为什么不做「每个 agent 一套」：roots 是**安全边界**，随机器变化就会变成「谁配的谁说了算」，
/// 审计时无法回答「这台机器允许读哪里」。要放宽就地改这一处（策略级变更 + 留痕）。
#[derive(Debug, Default, Deserialize)]
struct RawCollectionConfig {
    /// 允许的日志源目录（绝对路径）。空 = 只允许目录字面值，禁止任何解析 / 覆盖目录。
    #[serde(default)]
    allowed_source_roots: Option<Vec<String>>,
    /// 开箱自动基线开关（D6）；缺省 `true`（保持现状）。
    #[serde(default)]
    auto_baseline_enabled: Option<bool>,
}

/// 缺省 roots：与设计稿 §5.4 一致。
///
/// 不收 `/`（那等于放开整个盘），也不收相对路径：roots 是**边界**，写得越宽越难审计。
pub fn default_allowed_source_roots() -> Vec<String> {
    // 家目录根（Linux `/home` `/root`、macOS `/Users`）是真实客户放日志的常见位置；
    // 目录里不该采的东西（`.ssh`、私钥、历史命令等）由硬黑名单在两层拦（见 `log_source`）。
    [
        "/var/log", "/data", "/srv", "/opt", "/home", "/root", "/Users",
    ]
    .iter()
    .map(|root| (*root).to_string())
    .collect()
}

/// `[knowledge] allowed_maturity` 缺省值：`stable` + `unknown`。
///
/// `unknown` 专给**没有 `maturity` 字段的旧包**（0.9.2 及更早）：一上来只认 `stable`，
/// 会让存量现场升级网关后连已有的旧包都无法重新录入。要收紧就显式写配置，
/// 让“旧包被拒”是一个**有意的动作**而不是默认行为。
pub fn default_knowledge_allowed_maturity() -> Vec<String> {
    ["stable", "unknown"]
        .iter()
        .map(|maturity| (*maturity).to_string())
        .collect()
}

/// 把一个成熟度配置项归一成 `manifest.json` 的规范值。
///
/// 配置是**人写的**（运维按发布通道说 `-alpha` / `-beta`），manifest 是**机器写的**
/// （只有 `experimental` / `preview`）。两种写法都认，闸门只跟规范值比 —— 否则同一个语义
/// 要人在配置里手动翻译一次，写错就是一次启动失败。
fn canonical_knowledge_maturity(value: &str) -> Result<&'static str, ConfigError> {
    match value.trim() {
        "alpha" | "experimental" => Ok("experimental"),
        "beta" | "preview" => Ok("preview"),
        "stable" => Ok("stable"),
        "unknown" => Ok("unknown"),
        other => Err(config_validation(format!(
            "knowledge.allowed_maturity: 不认识 {other:?}（只认 stable / preview（或 beta）/ experimental（或 alpha）/ unknown）"
        ))),
    }
}

/// 归一 + 去重（`beta,preview` 这种别名与规范名混写会让白名单出现重复项）。
/// 写错值启动即拒：它是装载闸门，含糊接受比拦下来更糟。
fn normalize_knowledge_allowed_maturity(values: Vec<String>) -> Result<Vec<String>, ConfigError> {
    let mut normalized: Vec<String> = Vec::with_capacity(values.len());
    for value in &values {
        let canonical = canonical_knowledge_maturity(value)?;
        if !normalized.iter().any(|seen| seen == canonical) {
            normalized.push(canonical.to_string());
        }
    }
    Ok(normalized)
}

/// `[store]` 段。缺省（旧配置无此段）时回退到本地 SQLite 文件。
#[derive(Debug, Default, Deserialize)]
struct RawStoreConfig {
    /// 持久化 DSN，目前支持 `sqlite:` 前缀（如 `sqlite:state/wist-gateway.db`）。
    /// 留空 → 使用 `agent.store_file` 同目录下的 `wist-gateway.db`。
    #[serde(default)]
    database_url: Option<String>,
}

/// `[logs]` 段：采集日志落盘的保留 / 轮转。缺省时用下面的默认值（不设上界就会无限长）。
#[derive(Debug, Deserialize)]
struct RawLogsConfig {
    /// 单文件上限（字节）：写满就轮转。默认 64 MiB。
    #[serde(default = "default_log_max_bytes")]
    max_bytes: u64,
    /// 保留的历史分卷个数。默认 4。
    #[serde(default = "default_log_keep_files")]
    keep_files: usize,
    /// 历史分卷保留时长（秒）；`0` = 不按时间清。默认 7 天。
    #[serde(default = "default_log_max_age_seconds")]
    max_age_seconds: i64,
}

impl Default for RawLogsConfig {
    fn default() -> Self {
        Self {
            max_bytes: default_log_max_bytes(),
            keep_files: default_log_keep_files(),
            max_age_seconds: default_log_max_age_seconds(),
        }
    }
}

/// `[log]` 段：本网关进程自己的运行日志（级别 / 格式 / 落点）。
#[derive(Debug, Default, Deserialize)]
struct RawLogConfig {
    /// 过滤器指令（`info`，或 `wist_gateway=debug,hyper=warn`）。缺省 `info`。
    #[serde(default)]
    level: Option<String>,
    /// 输出格式（`text` | `json`）。缺省 `text`。
    #[serde(default)]
    format: wist_log::LogFormat,
    /// 写文件（追加；相对 config 目录解析；自动建父目录；写满轮转）。缺省写 stderr。
    #[serde(default)]
    file: Option<String>,
    /// 单文件上限（字节）；缺省 64 MiB。
    #[serde(default)]
    max_bytes: Option<u64>,
    /// 保留的历史分卷个数；缺省 4。
    #[serde(default)]
    keep_files: Option<usize>,
    /// 历史分卷保留时长（秒）；缺省 7 天。旧名 `max_age_seconds` 仍接受。
    #[serde(default, alias = "max_age_seconds")]
    max_seconds: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RawServerConfig {
    listen_addr: String,
    public_base_url: String,
    tls_cert_file: String,
    tls_key_file: String,
    admin_api_token: String,
    #[serde(default = "default_victoria_metrics_url")]
    victoria_metrics_url: String,
    /// 环回面额外放行的对端（IP / CIDR）；缺省空（容器里靠自动认默认网关）。
    #[serde(default)]
    self_face_allow: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawAgentConfig {
    #[serde(default = "default_bootstrap_ttl_seconds")]
    bootstrap_ttl_seconds: i64,
    /// 批量安装码有效期（秒）：一张 token 在窗口内可给多台新主机用。
    #[serde(default = "default_batch_bootstrap_ttl_seconds")]
    batch_bootstrap_ttl_seconds: i64,
    /// 批量安装码最多可注册的台数（防泄露后的爆炸半径；`0` 不是合法取值）。
    #[serde(default = "default_batch_bootstrap_max_uses")]
    batch_bootstrap_max_uses: u32,
    #[serde(default = "default_credential_ttl_seconds")]
    credential_ttl_seconds: i64,
    #[serde(default = "default_store_file")]
    store_file: String,
    /// 外部信任锚文件（相对 config 目录的 PEM）。信任锚**只走文件**：证书不内联进本配置，
    /// 便于轮换（换证书只换文件），也免去把多行 PEM 塞进 TOML。
    trust_bundle_file: String,
    /// agent 客户端证书签发 CA（相对 config 目录的 PEM）。两者同给同缺，见 [`AdminConfig`]。
    /// 段名已含 `agent`，键名不再重复该前缀（配置里写作 `[agent] ca_cert_file`）。
    #[serde(default)]
    ca_cert_file: Option<String>,
    #[serde(default)]
    ca_key_file: Option<String>,
    /// 中心 CA 签发的 agent CA 中间证书（可选；见 [`AdminConfig::agent_ca_chain_file`]）。
    #[serde(default)]
    ca_chain_file: Option<String>,
    #[serde(default = "default_client_cert_ttl_seconds")]
    client_cert_ttl_seconds: i64,
    tenant_id: String,
    environment_id: String,
    /// 选择类 label 的**部署默认值**（`[agent] metrics_labels`）。
    /// 与 `environment_id` 是两件事：后者是租户/环境的**内部标识**，前者是要贴到指标上的
    /// `env` 值（闭集 `prod` / `staging` / `dev` / `test`）。不自动映射 —— 内部标识的取值
    /// 由接入流程决定，猜错会把两个环境的序列合到一起。
    #[serde(default)]
    metrics_labels: std::collections::BTreeMap<String, String>,
}

pub fn default_config_path() -> String {
    DEFAULT_CONFIG_PATH.to_string()
}

/// Default admin config loaded from the `wist-gateway.toml` template with
/// the admin API token placeholder replaced by a freshly random value. Used by
/// the `init-config` command so a newly generated config never ships with a
/// predictable or shared default token, and editing the template file is the
/// single place to change the generated config shape.
pub fn default_config_text(admin_api_token: &str) -> String {
    include_str!("../../wist-gateway.toml").replace("${WARP_INSIGHT_ADMIN_TOKEN}", admin_api_token)
}

impl AdminConfig {
    pub fn load_from_env() -> Result<Self, ConfigError> {
        let path = env::var(CONFIG_ENV).unwrap_or_else(|_| DEFAULT_CONFIG_PATH.to_string());
        Self::load_from_path(path)
    }

    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let config_path = absolutize_config_path(path.as_ref())?;
        // 主配置 + 可选的现场态**声明**（`wist-gateway-pub.toml`，其中 `${VAR}` 由「进程环境 > 同目录
        // `.env`」插值）+ **无重复叶子**合并 —— 全部交给共享 crate `wist-config`（与 center / gwlinkd
        // 同一套口径）。声明不存在时只读主配置，行为与之前一致。
        let doc: toml::Value = wist_config::load_layered_toml(&config_path, &LAYER)?;
        let raw: RawAdminConfig = doc.try_into().map_err(|err| {
            config_parse(format!(
                "failed to parse config {}: {err}",
                config_path.display()
            ))
        })?;
        let config_dir = config_path.parent().ok_or_else(|| {
            config_validation(format!(
                "failed to resolve config dir for {}",
                config_path.display()
            ))
        })?;
        let config = AdminConfig::from_raw(raw, config_dir)?;
        config.validate()?;
        Ok(config)
    }

    fn from_raw(raw: RawAdminConfig, config_dir: &Path) -> Result<Self, ConfigError> {
        let env = secret_dict()?;
        let tls_cert_file = expand(&env, &raw.server.tls_cert_file)?;
        let tls_key_file = expand(&env, &raw.server.tls_key_file)?;
        let admin_api_token = expand(&env, &raw.server.admin_api_token)?;
        // 知识库内容包的验签公钥：只读**公钥**（私钥在发布侧，网关不持有）。
        // 格式错就地拒绝启动 —— 它是信任锚，含糊地接受比验不了更糟。
        let knowledge_signing_public_key_file = normalize_optional(
            raw.knowledge
                .signing_public_key_file
                .as_deref()
                .map(|value| expand(&env, value))
                .transpose()?,
        )
        .map(|value| absolutize_path(config_dir, Path::new(&value)));
        let knowledge_signing_public_key = match knowledge_signing_public_key_file.as_deref() {
            Some(path) => {
                let pem = fs::read_to_string(path).map_err(|err| {
                    config_validation(format!(
                        "failed to read knowledge signing public key {}: {err}",
                        path.display()
                    ))
                })?;
                Some(
                    crate::infra::parse_ed25519_public_key_pem(&pem).map_err(|err| {
                        config_validation(format!(
                            "invalid knowledge signing public key {}: {err}",
                            path.display()
                        ))
                    })?,
                )
            }
            None => None,
        };
        // 启动期知识源（出厂初始包）：归一化 + 相对配置目录化；**不做存在性校验** ——
        // 它是「尽量可用」的回落来源，配了却读不到只告警（见 [`LoadedKnowledge::resolve`]）。
        let knowledge_source_dir = normalize_optional(
            raw.knowledge
                .source_dir
                .as_deref()
                .map(|value| expand(&env, value))
                .transpose()?,
        )
        .map(|value| absolutize_path(config_dir, Path::new(&value)));
        let knowledge_allowed_maturity = normalize_knowledge_allowed_maturity(
            raw.knowledge
                .allowed_maturity
                .unwrap_or_else(default_knowledge_allowed_maturity),
        )?;
        let baseline_allow_vendor_installer_fetch =
            raw.baseline.allow_vendor_installer_fetch.unwrap_or(false);
        let plan_signing_key_file = normalize_optional(
            raw.plan_signing
                .key_file
                .as_deref()
                .map(|value| expand(&env, value))
                .transpose()?,
        )
        .map(|value| absolutize_path(config_dir, Path::new(&value)));
        let plan_signing_key_id = normalize_optional(
            raw.plan_signing
                .key_id
                .as_deref()
                .map(|value| expand(&env, value))
                .transpose()?,
        )
        .unwrap_or_else(|| "gw-plan-k1".to_string());
        let plan_signing_issued_by = normalize_optional(
            raw.plan_signing
                .issued_by
                .as_deref()
                .map(|value| expand(&env, value))
                .transpose()?,
        )
        .unwrap_or_else(|| "gateway".to_string());
        let plan_signing_ttl_seconds = raw
            .plan_signing
            .ttl_seconds
            .unwrap_or(crate::infra::DEFAULT_ATTESTATION_TTL_SECONDS);
        let open_data_api_token = normalize_optional(
            raw.open_data
                .api_token
                .as_deref()
                .map(|value| expand(&env, value))
                .transpose()?,
        );
        if let Some(token) = open_data_api_token.as_deref() {
            require_min_secret_length("open_data.api_token", token, 16)?;
        }
        let plan_approval_ttl_seconds = raw.plan_signing.approval_ttl_seconds.unwrap_or(86_400);
        // 私钥格式错就地拒绝启动：它是信任链的起点，含糊地接受比验不了更糟。
        let plan_signer = match plan_signing_key_file.as_deref() {
            Some(path) => {
                // 权限先于内容：一份 world-readable 的私钥，格式再对也是事故。
                require_private_key_permissions(path)?;
                let pem = fs::read_to_string(path).map_err(|err| {
                    config_validation(format!(
                        "failed to read plan signing key {}: {err}",
                        path.display()
                    ))
                })?;
                Some(std::sync::Arc::new(
                    crate::infra::PlanSigner::from_pkcs8_pem(
                        &pem,
                        plan_signing_key_id.clone(),
                        plan_signing_issued_by.clone(),
                        plan_signing_ttl_seconds,
                    )
                    .map_err(|err| {
                        config_validation(format!(
                            "invalid plan signing key {}: {err}",
                            path.display()
                        ))
                    })?,
                ))
            }
            None => None,
        };
        require_non_empty("server.admin_api_token", &admin_api_token)?;
        require_min_secret_length(
            "server.admin_api_token",
            &admin_api_token,
            MIN_ADMIN_API_TOKEN_BYTES,
        )?;
        require_non_weak_admin_token(&admin_api_token)?;
        let light_probe_records_url = normalize_optional(
            raw.light
                .probe_records_url
                .as_deref()
                .map(|value| expand(&env, value))
                .transpose()?,
        )
        .map(|url| url.trim_end_matches('/').to_string());
        let hub = normalize_hub_config(raw.hub, &env, config_dir)?;
        let trust_bundle = read_trust_bundle_file(config_dir, &raw.agent.trust_bundle_file, &env)?;
        // `[data_plane] work_dir` 既是管理面只读浏览的根，也是关键服务找 DSNAP 文件的基准，
        // 先算出来复用，不在结构体字面量里算两遍。
        let data_plane_work_dir = normalize_optional(
            raw.data_plane
                .work_dir
                .as_deref()
                .map(|value| expand(&env, value))
                .transpose()?,
        )
        .map(|value| absolutize_path(config_dir, Path::new(&value)));
        let key_service = resolve_key_service_config(
            &raw.key_service,
            &env,
            config_dir,
            data_plane_work_dir.as_deref(),
            &raw.agent.store_file,
        )?;
        Ok(Self {
            listen_addr: expand(&env, &raw.server.listen_addr)?,
            public_base_url: trim_trailing_slash(expand(&env, &raw.server.public_base_url)?),
            tls_cert_file: absolutize_path(config_dir, Path::new(&tls_cert_file)),
            tls_key_file: absolutize_path(config_dir, Path::new(&tls_key_file)),
            admin_api_token_hash: sha256_hex(&admin_api_token),
            // 环回面额外放行的对端：在这里就解析成网段（形态不对 → 启动即拒，不拖到第一个请求）。
            self_face_allow: raw
                .server
                .self_face_allow
                .iter()
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .map(|value| {
                    let value = expand(&env, value)?;
                    let net = IpNet::parse(&value).map_err(|err| {
                        config_validation(format!("server.self_face_allow: {err}"))
                    })?;
                    // `/0` = 「谁都放」：这几个面无鉴权，写它等于公开 —— 拒启（fail-closed）。
                    if net.is_unbounded() {
                        return Err(config_validation(format!(
                            "server.self_face_allow: 不允许 /0（会把这些无鉴权面暴露给所有地址）：{value}"
                        )));
                    }
                    Ok(net)
                })
                .collect::<Result<Vec<IpNet>, ConfigError>>()?,
            bootstrap_token_ttl_seconds: raw.agent.bootstrap_ttl_seconds,
            batch_bootstrap_token_ttl_seconds: raw.agent.batch_bootstrap_ttl_seconds,
            batch_bootstrap_max_uses: raw.agent.batch_bootstrap_max_uses,
            credential_ttl_seconds: raw.agent.credential_ttl_seconds,
            store_file: absolutize_path(
                config_dir,
                Path::new(&expand(&env, &raw.agent.store_file)?),
            ),
            database_url: resolved_database_url(&raw.store, &env)?,
            sqlite_path: default_sqlite_path(config_dir, &raw.agent.store_file, &env)?,
            trust_bundle,
            agent_ca_cert_file: resolve_optional_agent_ca_path(
                config_dir,
                raw.agent.ca_cert_file.as_deref(),
                &env,
            )?,
            agent_ca_key_file: resolve_optional_agent_ca_path(
                config_dir,
                raw.agent.ca_key_file.as_deref(),
                &env,
            )?,
            agent_ca_chain_file: resolve_optional_agent_ca_path(
                config_dir,
                raw.agent.ca_chain_file.as_deref(),
                &env,
            )?,
            client_cert_ttl_seconds: raw.agent.client_cert_ttl_seconds,
            tenant_id: expand(&env, &raw.agent.tenant_id)?,
            environment_id: expand(&env, &raw.agent.environment_id)?,
            victoria_metrics_url: trim_trailing_slash(expand(
                &env,
                &raw.server.victoria_metrics_url,
            )?),
            purpose_rules_file: normalize_optional(
                raw.purpose
                    .rules_file
                    .as_deref()
                    .map(|value| expand(&env, value))
                    .transpose()?,
            )
            .map(|value| absolutize_path(config_dir, Path::new(&value))),
            discovery_policies_file: normalize_optional(
                raw.discovery
                    .policies_file
                    .as_deref()
                    .map(|value| expand(&env, value))
                    .transpose()?,
            )
            .map(|value| absolutize_path(config_dir, Path::new(&value))),
            content_catalog_file: normalize_optional(
                raw.content
                    .catalog_file
                    .as_deref()
                    .map(|value| expand(&env, value))
                    .transpose()?,
            )
            .map(|value| absolutize_path(config_dir, Path::new(&value))),
            content_packs_file: normalize_optional(
                raw.content
                    .packs_file
                    .as_deref()
                    .map(|value| expand(&env, value))
                    .transpose()?,
            )
            .map(|value| absolutize_path(config_dir, Path::new(&value))),
            content_templates_file: normalize_optional(
                raw.content
                    .templates_file
                    .as_deref()
                    .map(|value| expand(&env, value))
                    .transpose()?,
            )
            .map(|value| absolutize_path(config_dir, Path::new(&value))),
            ingest_listen_addr: match raw.ingest.listen_addr.as_deref() {
                // 缺省（无 `[ingest]` 段）= 开，默认只绑环回；显式置空 = 关。
                None => Some(DEFAULT_INGEST_LISTEN_ADDR.to_string()),
                Some(value) => normalize_optional(Some(expand(&env, value)?)),
            },
            data_plane_work_dir,
            key_service,
            investigation_allowed_topics: raw.investigations.allowed_topics.map(|topics| {
                topics
                    .into_iter()
                    .map(|topic| topic.trim().to_string())
                    .filter(|topic| !topic.is_empty())
                    .collect::<Vec<_>>()
            }),
            investigation_max_per_agent_per_hour: raw
                .investigations
                .max_per_agent_per_hour
                .unwrap_or(DEFAULT_INVESTIGATION_MAX_PER_AGENT_PER_HOUR),
            investigation_report_retention_days: raw
                .investigations
                .report_retention_days
                .unwrap_or(DEFAULT_INVESTIGATION_REPORT_RETENTION_DAYS),
            // 只做 `$VAR` 展开与去空白：**不** absolutize —— 相对路径的基准是
            // `[data_plane] work_dir`，不是配置文件所在目录。
            investigation_report_dir: normalize_optional(
                raw.investigations
                    .report_dir
                    .as_deref()
                    .map(|value| expand(&env, value))
                    .transpose()?,
            )
            .map(PathBuf::from),
            allowed_source_roots: {
                let raw_roots = match raw.collection.allowed_source_roots {
                    None => default_allowed_source_roots(),
                    Some(roots) => roots
                        .iter()
                        .map(|root| expand(&env, root))
                        .collect::<Result<Vec<_>, _>>()?,
                };
                // 装载期就归一 + 拒绝危险值：roots 是**安全边界**，
                // 留一个 `/` 或相对路径到运行期才发现，等于这段时间内边界是假的。
                crate::app::log_source::normalize_roots(&raw_roots).map_err(|err| {
                    config_validation(format!("collection.allowed_source_roots: {err}"))
                })?
            },
            auto_baseline_enabled: raw.collection.auto_baseline_enabled.unwrap_or(true),
            knowledge_source_dir,
            knowledge_allowed_maturity,
            knowledge_signing_public_key_file,
            knowledge_signing_public_key,
            baseline_allow_vendor_installer_fetch,
            metrics_labels: raw.agent.metrics_labels,
            metrics_registry_file: normalize_optional(
                raw.metrics
                    .registry_file
                    .as_deref()
                    .map(|value| expand(&env, value))
                    .transpose()?,
            )
            .map(|value| absolutize_path(config_dir, Path::new(&value))),
            log_max_bytes: raw.logs.max_bytes,
            log_keep_files: raw.logs.keep_files,
            log_max_age_seconds: raw.logs.max_age_seconds,
            log: wist_log::LogSection {
                level: normalize_optional(
                    raw.log
                        .level
                        .as_deref()
                        .map(|value| expand(&env, value))
                        .transpose()?,
                ),
                format: raw.log.format,
                file: normalize_optional(
                    raw.log
                        .file
                        .as_deref()
                        .map(|value| expand(&env, value))
                        .transpose()?,
                )
                .map(|value| absolutize_path(config_dir, Path::new(&value))),
                max_bytes: raw.log.max_bytes,
                keep_files: raw.log.keep_files,
                max_seconds: raw.log.max_seconds,
            },
            plan_signing_key_file,
            plan_signing_key_id,
            plan_signing_issued_by,
            plan_signing_ttl_seconds,
            plan_approval_ttl_seconds,
            plan_signer,
            open_data_api_token_hash: open_data_api_token.as_deref().map(sha256_hex),
            light: LightConfig {
                probe_records_token: light_probe_records_url
                    .as_ref()
                    .map(|_| RedactedToken::new(admin_api_token.clone())),
                probe_records_url: light_probe_records_url,
            },
            hub,
        })
    }

    /// agent CA 的（证书文件, 私钥文件）。两者都配了才返回 `Some` —— 也就是这台网关启用了
    /// agent 客户端证书签发/验证（mTLS）。见 `docs/design/agent-identity-mtls.md` §4.1。
    pub fn agent_ca_files(&self) -> Option<(&Path, &Path)> {
        match (
            self.agent_ca_cert_file.as_deref(),
            self.agent_ca_key_file.as_deref(),
        ) {
            (Some(cert), Some(key)) => Some((cert, key)),
            _ => None,
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        require_positive_seconds("plan_signing.ttl_seconds", self.plan_signing_ttl_seconds)?;
        require_positive_seconds(
            "plan_signing.approval_ttl_seconds",
            self.plan_approval_ttl_seconds,
        )?;
        if self.plan_signing_key_file.is_some() {
            require_non_empty("plan_signing.key_id", &self.plan_signing_key_id)?;
            require_non_empty("plan_signing.issued_by", &self.plan_signing_issued_by)?;
        }
        require_non_empty("server.listen_addr", &self.listen_addr)?;
        require_https_url("server.public_base_url", &self.public_base_url)?;
        if let Some(url) = self.light.probe_records_url.as_deref() {
            require_http_url("light.probe_records_url", url)?;
        }
        require_existing_file("server.tls_cert_file", &self.tls_cert_file)?;
        require_existing_file("server.tls_key_file", &self.tls_key_file)?;
        require_positive_seconds(
            "agent.bootstrap_ttl_seconds",
            self.bootstrap_token_ttl_seconds,
        )?;
        require_seconds_at_most(
            "agent.bootstrap_ttl_seconds",
            self.bootstrap_token_ttl_seconds,
            MAX_BOOTSTRAP_TOKEN_TTL_SECONDS,
        )?;
        require_positive_seconds(
            "agent.batch_bootstrap_ttl_seconds",
            self.batch_bootstrap_token_ttl_seconds,
        )?;
        require_seconds_at_most(
            "agent.batch_bootstrap_ttl_seconds",
            self.batch_bootstrap_token_ttl_seconds,
            MAX_BATCH_BOOTSTRAP_TOKEN_TTL_SECONDS,
        )?;
        if self.batch_bootstrap_max_uses == 0 {
            return Err(config_validation(
                "agent.batch_bootstrap_max_uses must be greater than 0".to_string(),
            ));
        }
        require_count_at_most(
            "agent.batch_bootstrap_max_uses",
            self.batch_bootstrap_max_uses,
            MAX_BATCH_BOOTSTRAP_MAX_USES,
        )?;
        require_positive_seconds("agent.credential_ttl_seconds", self.credential_ttl_seconds)?;
        require_positive_seconds(
            "agent.client_cert_ttl_seconds",
            self.client_cert_ttl_seconds,
        )?;
        require_agent_ca_together(
            self.agent_ca_cert_file.as_deref(),
            self.agent_ca_key_file.as_deref(),
        )?;
        // 启动时就把 CA 读一遍：文件坏了/不是 PEM，现在就报出来，而不是等第一次签发或握手才炸。
        if let Some((cert_file, key_file)) = self.agent_ca_files() {
            crate::infra::agent_ca::AgentCa::load(cert_file, key_file)
                .map_err(config_validation)?;
        }
        require_non_empty("agent.trust_bundle", &self.trust_bundle)?;
        require_non_empty("agent.tenant_id", &self.tenant_id)?;
        require_non_empty("agent.environment_id", &self.environment_id)?;
        require_non_empty("server.victoria_metrics_url", &self.victoria_metrics_url)?;
        require_min_bytes("logs.max_bytes", self.log_max_bytes, MIN_AGENT_LOG_BYTES)?;
        if let Some(rules_file) = self.purpose_rules_file.as_deref() {
            require_existing_file("purpose.rules_file", rules_file)?;
            // 用**真实的装载器**做结构化校验（不只是 TOML 语法）：规则表写错必须在启动时
            // 就被拒，而不是静默降级成「不推断」。
            //
            // 取舍：这是 infra 调 app（同 crate 内允许，非硬循环）。要彻底消掉这层反向引用，
            // 得把 PurposeRule* 的类型与装载器从 `app/purpose.rs` 挪到 `infra/`，
            // 只把 `infer` 留在 app —— 当下换来的是 fail-fast，值得。
            crate::app::purpose::load_rule_table(rules_file).map_err(|err| {
                config_validation(format!(
                    "purpose.rules_file {}: {err}",
                    rules_file.display()
                ))
            })?;
        }
        if let Some(policies_file) = self.discovery_policies_file.as_deref() {
            require_existing_file("discovery.policies_file", policies_file)?;
            // 同 purpose：用**真实的装载器**做结构化校验，策略表写错必须在启动时被拒，
            // 而不是静默降级成「不下发」（那会让 agentd 悄悄回落内建默认值）。
            crate::app::discovery_policy::load_policy_table(policies_file).map_err(|err| {
                config_validation(format!(
                    "discovery.policies_file {}: {err}",
                    policies_file.display()
                ))
            })?;
        }
        // 内容三件套：要么都给、要么都不给；给了就逐一存在 + 用**真实装载器**校验
        // （模板引用写错必须在启动时被拒，而不是等到展开时才发现）。
        let content_provided = [
            self.content_catalog_file.is_some(),
            self.content_packs_file.is_some(),
            self.content_templates_file.is_some(),
        ]
        .iter()
        .filter(|present| **present)
        .count();
        if content_provided != 0 && content_provided != 3 {
            return Err(config_validation(
                "content.*: catalog_file / packs_file / templates_file 必须同时提供（缺一不可）",
            ));
        }
        if let (Some(catalog), Some(packs), Some(templates)) = (
            self.content_catalog_file.as_deref(),
            self.content_packs_file.as_deref(),
            self.content_templates_file.as_deref(),
        ) {
            require_existing_file("content.catalog_file", catalog)?;
            require_existing_file("content.packs_file", packs)?;
            require_existing_file("content.templates_file", templates)?;
            crate::app::content::load_content(catalog, packs, templates)
                .map_err(|err| config_validation(format!("content: {err}")))?;
        }
        // roots 是**安全边界**：装载期已经归一过一次，这里再守一道（`AdminConfig` 也
        // 会被测试/嵌入方直接构造）。`/` 与相对路径一律拒启 —— 前者等于放开整个盘，
        // 后者会把「相对什么」留给运行期 cwd 决定。
        for root in &self.allowed_source_roots {
            let normalized = crate::app::log_source::normalize_dir(root).map_err(|err| {
                config_validation(format!("collection.allowed_source_roots: {err}"))
            })?;
            if normalized != *root {
                return Err(config_validation(format!(
                    "collection.allowed_source_roots: {root:?} 未归一（应为 {normalized:?}）"
                )));
            }
        }
        // 部署默认的选择类 label：**启动期就判**。值不合法会让每条指标序列带上一个
        // 无法查询的键（比如 `env = "production"`），而现场只会看到「加了 label 还是选不出来」。
        crate::app::metrics_labels::validate_defaults(&self.metrics_labels)
            .map_err(|err| config_validation(format!("[agent] metrics_labels: {err}")))?;
        // 注册表写错必须在**启动时**被拒，而不是静默降级成「不推断」——
        // 后者在查询侧只表现为 `{app=""}`，与"这台机器确实还没判定"无法区分。
        if let Some(registry_file) = self.metrics_registry_file.as_deref() {
            require_existing_file("metrics.registry_file", registry_file)?;
            crate::app::metrics_registry::load(registry_file).map_err(|err| {
                config_validation(format!(
                    "metrics.registry_file {}: {err}",
                    registry_file.display()
                ))
            })?;
        }
        if let Some(database_url) = self.database_url.as_deref()
            && !database_url.starts_with("sqlite:")
        {
            return Err(config_validation(format!(
                "unsupported store.database_url scheme (this build implements SQLite only): {database_url}"
            )));
        }
        if let Some(ingest_addr) = self.ingest_listen_addr.as_deref() {
            // 这个监听器是**明文 HTTP**：地址写错必须在启动时被拒，而不是等到第一个
            // 数据面帧打进来才发现。也不允许与 TLS 监听撞端口（两者语义完全不同）。
            if ingest_addr.parse::<std::net::SocketAddr>().is_err() {
                return Err(config_validation(format!(
                    "ingest.listen_addr must be host:port, got {ingest_addr}"
                )));
            }
            if ingest_addr == self.listen_addr {
                return Err(config_validation(format!(
                    "ingest.listen_addr must differ from server.listen_addr ({ingest_addr}): \
                     the ingest endpoint is plain HTTP and must not share the TLS listener"
                )));
            }
        }
        Ok(())
    }

    /// 安装脚本分发地址（基址取配置里的 `server.public_base_url`）。
    ///
    /// **运行期分发不要用这个**：基址应取「网关对外地址」（管理面设置，未设置时回落
    /// 配置值），见 [`Self::install_script_url_at`]。
    pub fn install_script_url(&self, platform: &str) -> String {
        self.install_script_url_at(&self.public_base_url, platform)
    }

    /// 同 [`Self::install_script_url`]，但基址由调用方给出（网关对外地址）。
    ///
    /// 脚本按**平台（target-triple）**寻址：`/api/v1/agent/install/{platform}/install.sh`；
    /// Windows（`x86_64-pc-windows-msvc`）走 `/install.ps1`。
    /// 每个平台的脚本内嵌对应平台的托管包与摘要（agentd 是平台专用制品）。
    pub fn install_script_url_at(&self, base: &str, platform: &str) -> String {
        // 与 `api::install_package::PLATFORM_WINDOWS_X86` 同一个 triple（infra 不反向依赖 api，
        // 这里直接用字符串；两处一致性由网关测试 `windows_platform_constants_agree` 钉住）。
        let script = if platform == "x86_64-pc-windows-msvc" {
            "install.ps1"
        } else {
            "install.sh"
        };
        format!(
            "{}/api/v1/agent/install/{platform}/{script}",
            trim_base_url(base),
        )
    }

    /// 安装包分发地址（基址取配置里的 `server.public_base_url`）；运行期见
    /// [`Self::agent_package_url_at`]。
    pub fn agent_package_url(&self, platform: &str) -> String {
        self.agent_package_url_at(&self.public_base_url, platform)
    }

    /// 同 [`Self::agent_package_url`]，但基址由调用方给出。
    ///
    /// `?platform=` 标注目标平台：同一网关上不同平台的 agent 各取到自己那份包。
    pub fn agent_package_url_at(&self, base: &str, platform: &str) -> String {
        format!(
            "{}/api/v1/agent/packages/current?platform={platform}",
            trim_base_url(base)
        )
    }

    /// 某个内容寻址 id 的安装包下载地址（基址由调用方给出，通常取
    /// `effective_advertise_base`）。
    ///
    /// 与 [`Self::agent_package_url_at`] 同一口径，只是路径尾部是 `package_id` 而非
    /// `current`；由网关派生，避免前端自己拼。
    pub fn agent_package_url_by_id_at(&self, base: &str, package_id: &str) -> String {
        format!("{}/api/v1/agent/packages/{package_id}", trim_base_url(base))
    }

    /// Agent 初始配置地址（基址取配置里的 `server.public_base_url`）；运行期见
    /// [`Self::agent_initial_config_url_at`]。
    pub fn agent_initial_config_url(&self) -> String {
        self.agent_initial_config_url_at(&self.public_base_url)
    }

    /// 同 [`Self::agent_initial_config_url`]，但基址由调用方给出。
    pub fn agent_initial_config_url_at(&self, base: &str) -> String {
        format!("{}/api/v1/agent/initial-config", trim_base_url(base))
    }

    /// 管理面设置的安装包**本地缓存**路径（**按平台**一份）。
    ///
    /// 设置来源地址时网关会把制品拉到这里，之后该平台的安装都从这份缓存分发；
    /// 放在 SQLite 库同目录（`state/`）下，便于随 `state/` 一起备份或清理。
    pub fn install_package_cache_path(&self, platform: &str) -> PathBuf {
        let state_dir = self.sqlite_path.parent().unwrap_or(Path::new("."));
        state_dir
            .join("install-package")
            .join("current")
            .join(platform)
    }

    /// 内容寻址的安装包**按条副本**路径：每个录入过的包单独存一份（升级要按条目取包）。
    ///
    /// 与单例 [`Self::install_package_cache_path`] 是两回事：那个 `agent-package` 是
    /// 「当前生效来源」的单文件缓存（安装仍用它），这里 `history/<package_id>` 是历史里
    /// 每个包各自的副本。调用方写入前会确保 parent 目录存在（见 `install_package::write_cache_to`）。
    /// wist-approve 安装包的按平台缓存（分发端点读它）。
    ///
    /// 存**原包**（tar.gz），由安装脚本解包 —— 网关不做解包，也就不需要多归档依赖。
    pub fn approver_package_cache_path(&self, platform: &str) -> PathBuf {
        let state_dir = self.sqlite_path.parent().unwrap_or(Path::new("."));
        state_dir
            .join("approver-package")
            .join(platform)
            .join("package.tar.gz")
    }

    pub fn install_package_history_path(&self, package_id: &str) -> PathBuf {
        let state_dir = self.sqlite_path.parent().unwrap_or(Path::new("."));
        state_dir
            .join("install-package")
            .join("history")
            .join(package_id)
    }

    /// 知识库内容包副本的**根目录**：`<state>/knowledge/`。
    ///
    /// 与安装包缓存同一约定：放在 SQLite 库同目录（`state/`）下，随 `state/` 一起备份或清理。
    /// 目录下每个包一份（`<package_id>/`）；与安装包不同的是，这里是**目录**（解开的五份
    /// 数据加 `manifest.json`），而且**每版都要留着**：在跑的常驻工作锁在它展开时那一版
    /// 目录上（见 `docs/design/knowledge-content-management.md` §4）。
    pub fn knowledge_dir(&self) -> PathBuf {
        let state_dir = self.sqlite_path.parent().unwrap_or(Path::new("."));
        state_dir.join("knowledge")
    }

    /// 某一个知识库内容包的目录。
    pub fn knowledge_package_dir(&self, package_id: &str) -> PathBuf {
        self.knowledge_dir().join(package_id)
    }

    /// 端点安全基线包的根目录：`<state>/baselines/`。
    ///
    /// 与知识库同一约定：放在 SQLite 库同目录（`state/`）下；每版一份目录留着，
    /// 另有 `content/<sha256>` 内容寻址缓存供后续 agent `:content` 下载使用。
    pub fn baseline_dir(&self) -> PathBuf {
        let state_dir = self.sqlite_path.parent().unwrap_or(Path::new("."));
        state_dir.join("baselines")
    }

    /// 某一个基线内容包的解包目录。
    pub fn baseline_package_dir(&self, package_id: &str) -> PathBuf {
        self.baseline_dir().join("packages").join(package_id)
    }

    /// 基线 artifact 内容寻址目录（`<state>/baselines/content/`）。
    pub fn baseline_content_dir(&self) -> PathBuf {
        self.baseline_dir().join("content")
    }

    /// 某个 sha256 的 artifact 文件路径。
    pub fn baseline_content_path(&self, sha256_hex: &str) -> PathBuf {
        self.baseline_content_dir().join(sha256_hex)
    }

    /// 弱口令字典（独立字典库 `wist-weak-passwords`）的落盘目录：`<state>/weak-password-dictionary/`。
    ///
    /// 与知识库同一约定：放在 SQLite 库同目录下，随 `state/` 一起备份或清理；
    /// 目录里只留当前生效的一版（`<sha256>.txt` + `current.json`）。
    pub fn weak_password_dictionary_dir(&self) -> PathBuf {
        let state_dir = self.sqlite_path.parent().unwrap_or(Path::new("."));
        state_dir.join("weak-password-dictionary")
    }

    /// Atlas 快照的本地落盘目录（`<state>/atlas-snapshots/`），与知识库同一约定：
    /// 放在 SQLite 库同目录（`state/`）下，随 `state/` 一起备份。
    pub fn atlas_snapshot_dir(&self) -> PathBuf {
        let state_dir = self.sqlite_path.parent().unwrap_or(Path::new("."));
        state_dir.join("atlas-snapshots")
    }

    /// 采集日志（数据面转发的 `LOGRAW:` 记录）的本地落盘文件。
    ///
    /// 与安装包缓存同一约定：放在 SQLite 库同目录（`state/`）下，随 `state/` 一起备份或清理。
    /// 为什么先落文件而不是入库：日志是无界的观测流，索引键尚未定档 —— 先落 NDJSON
    /// （可以 `tail`、可以 `grep`）；**保留 / 轮转**已由 [`Self::agent_log_retention`] 给定
    /// （写满即轮转，历史按数量与时长清理）。
    pub fn agent_log_file(&self) -> PathBuf {
        let state_dir = self.sqlite_path.parent().unwrap_or(Path::new("."));
        state_dir.join("logs").join("agent-logs.ndjson")
    }

    /// 运行日志的 `[log]` 段（供 [`wist_log::init`] 用）。
    pub fn log_section(&self) -> wist_log::LogSection {
        self.log.clone()
    }

    /// 采集日志落盘的保留 / 轮转策略（由 `[logs]` 段决定，缺省见 [`crate::infra::LogRetention`]）。
    pub fn agent_log_retention(&self) -> crate::infra::LogRetention {
        crate::infra::LogRetention {
            max_bytes: self.log_max_bytes,
            keep_files: self.log_keep_files,
            max_age_seconds: self.log_max_age_seconds,
        }
    }
}

fn default_bootstrap_ttl_seconds() -> i64 {
    900
}

/// 批量安装码默认活 5 分钟：「在一台机器上复制命令、再逐台粘到下一个终端」的实际节奏
/// 决定的 —— 1 分钟常常只够装两三台，窗口得留到能覆盖一批首装。
fn default_batch_bootstrap_ttl_seconds() -> i64 {
    300
}

/// 批量安装码默认最多注册 200 台：覆盖常见的一批，又不把泄露时的爆炸半径交给窗口长度。
fn default_batch_bootstrap_max_uses() -> u32 {
    200
}

fn default_credential_ttl_seconds() -> i64 {
    30 * 24 * 60 * 60
}

fn default_client_cert_ttl_seconds() -> i64 {
    crate::infra::agent_ca::DEFAULT_CLIENT_CERT_TTL_SECONDS
}

fn default_victoria_metrics_url() -> String {
    "http://127.0.0.1:18429".to_string()
}

fn default_store_file() -> String {
    "state/wist-gateway-store.json".to_string()
}

fn default_log_max_bytes() -> u64 {
    crate::infra::LogRetention::default().max_bytes
}

fn default_log_keep_files() -> usize {
    crate::infra::LogRetention::default().keep_files
}

fn default_log_max_age_seconds() -> i64 {
    crate::infra::LogRetention::default().max_age_seconds
}

/// 未配置 `database_url` 时的默认 SQLite 库：与旧存储文件同目录。
fn default_sqlite_path(
    config_dir: &Path,
    store_file: &str,
    env: &EnvDict,
) -> Result<PathBuf, ConfigError> {
    let store_file = absolutize_path(config_dir, Path::new(&expand(env, store_file)?));
    let file_name = store_file
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("wist-gateway-store.json")
        .replace(".json", ".db");
    Ok(store_file.with_file_name(file_name))
}

/// `database_url` 的解析：文件值 → 环境变量覆盖（显式置空等于「回到默认 SQLite 文件」）。
fn resolved_database_url(
    raw: &RawStoreConfig,
    env: &EnvDict,
) -> Result<Option<String>, ConfigError> {
    let file_value = match raw.database_url.as_deref() {
        Some(value) => Some(expand(env, value)?),
        None => None,
    };
    let value = match env::var(ENV_DATABASE_URL) {
        Ok(value) => Some(value),
        Err(_) => file_value,
    };
    Ok(normalize_optional(value))
}

/// 关键服务链路：把 `[key_service]` 段落成 [`KeyServiceConfig`]。
///
/// 文件位置优先取显式 `dsnap_file`（相对配置目录）；否则退到
/// `[data_plane] work_dir` + [`KEY_SERVICE_DSNAP_RELATIVE`]。两者都没有 → 关闭，
/// 不猜测、不空转（容器没挂数据面输出目录时读不到任何东西）。
fn resolve_key_service_config(
    raw: &RawKeyServiceConfig,
    env: &EnvDict,
    config_dir: &Path,
    data_plane_work_dir: Option<&Path>,
    store_file: &str,
) -> Result<KeyServiceConfig, ConfigError> {
    let dsnap_file = normalize_optional(
        raw.dsnap_file
            .as_deref()
            .map(|value| expand(env, value))
            .transpose()?,
    )
    .map(|value| absolutize_path(config_dir, Path::new(&value)))
    .or_else(|| data_plane_work_dir.map(|dir| dir.join(KEY_SERVICE_DSNAP_RELATIVE)));
    let enabled = raw.enabled.unwrap_or(dsnap_file.is_some()) && dsnap_file.is_some();

    // 与 SQLite 同级：`/config/state/key-services`。checkpoint 与归并结果都在这里，
    // 跟着网关自己的状态目录走，换数据卷不会丢。
    let sqlite_path = default_sqlite_path(config_dir, store_file, env)?;
    let state_dir = sqlite_path
        .parent()
        .map(|dir| dir.join("key-services"))
        .unwrap_or_else(|| config_dir.join("state").join("key-services"));

    // 慢减阈值：默认 3 / 12 / 288（设计稿 §5.3）；必须单调递增且非零。
    let suspect_after_rounds = raw.suspect_after_rounds.unwrap_or(3);
    let pending_revoke_after_rounds = raw.pending_revoke_after_rounds.unwrap_or(12);
    let auto_revoke_after_rounds = raw.auto_revoke_after_rounds.unwrap_or(288);
    if suspect_after_rounds == 0 {
        return Err(config_validation(
            "key_service.suspect_after_rounds 必须 >= 1".to_string(),
        ));
    }
    if pending_revoke_after_rounds < suspect_after_rounds {
        return Err(config_validation(
            "key_service.pending_revoke_after_rounds 必须 >= suspect_after_rounds".to_string(),
        ));
    }
    if auto_revoke_after_rounds < pending_revoke_after_rounds {
        return Err(config_validation(
            "key_service.auto_revoke_after_rounds 必须 >= pending_revoke_after_rounds".to_string(),
        ));
    }

    Ok(KeyServiceConfig {
        enabled,
        dsnap_file,
        state_dir,
        poll_interval_seconds: raw
            .poll_interval_seconds
            .unwrap_or(KEY_SERVICE_DEFAULT_POLL_SECONDS)
            .max(1),
        auto_collection: raw.auto_collection.unwrap_or(true),
        suspect_after_rounds,
        pending_revoke_after_rounds,
        auto_revoke_after_rounds,
    })
}

fn normalize_optional(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// 归一化 `[hub]`：`base_url` 与 `token` 必须成对出现；只写一半直接报错，
/// 避免「配了地址但没令牌」被静默当成未配置。语义与中心 `[packages.hub]` 同口径。
fn normalize_hub_config(
    raw: RawHubConfig,
    env: &EnvDict,
    config_dir: &Path,
) -> Result<Option<HubConfig>, ConfigError> {
    let base_url = normalize_optional(
        raw.base_url
            .as_deref()
            .map(|value| expand(env, value))
            .transpose()?,
    );
    let token = normalize_optional(
        raw.token
            .as_deref()
            .map(|value| expand(env, value))
            .transpose()?,
    );
    let ca_file = normalize_optional(
        raw.ca_file
            .as_deref()
            .map(|value| expand(env, value))
            .transpose()?,
    )
    .map(|path| absolutize_path(config_dir, Path::new(&path)));
    let insecure_skip_tls_verify = raw.insecure_skip_tls_verify.unwrap_or(false);
    let Some(url) = base_url else {
        if token.is_some() {
            return Err(config_validation(
                "hub.base_url is required when hub.token is set",
            ));
        }
        return Ok(None);
    };
    let url = crate::infra::normalize_hub_base_url(&url)
        .map_err(|detail| config_validation(detail.replace("hub base_url", "hub.base_url")))?;
    if insecure_skip_tls_verify && ca_file.is_some() {
        return Err(config_validation(
            "hub.ca_file and hub.insecure_skip_tls_verify are mutually exclusive",
        ));
    }
    // token 可省：页面可按请求输入（不落配置/数据库）；配了则作为默认。
    Ok(Some(HubConfig {
        base_url: url,
        token: token.unwrap_or_default(),
        ca_file,
        insecure_skip_tls_verify,
    }))
}

fn absolutize_config_path(path: &Path) -> Result<PathBuf, ConfigError> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = env::current_dir()
        .map_err(|err| config_io(format!("failed to resolve current dir: {err}")))?;
    Ok(cwd.join(path))
}

fn absolutize_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    base_dir.join(path)
}

/// 构建 `${VAR}` 展开用的变量表：**进程环境变量优先**，其下是密钥文件里的 `SEC_*`
/// （`WIST_GATEWAY_SEC_FILE` 指定，或 orion 默认 `.galaxy/sec_value.yml`）。变量表里查不到时
/// [`expand`] 再回落到系统环境变量（orion 内建）。
fn secret_dict() -> Result<EnvDict, ConfigError> {
    let mut dict = match env::var_os(SEC_FILE_ENV).filter(|path| !path.is_empty()) {
        Some(path) => load_sec_file(Path::new(&path))?,
        None => load_sec_dict()
            .map_err(|err| config_validation(format!("failed to load secrets: {err}")))?,
    };
    // 环境变量后写入 = 优先（`EnvDict` 查表优先于系统 env，故把 env 盖进去实现 env-first）。
    for (key, value) in env::vars() {
        dict.insert(key, ValueType::from(value.as_str()));
    }
    Ok(dict)
}

/// 从指定文件载入密钥表（`WIST_GATEWAY_SEC_FILE`，YAML；键自动规范成 `SEC_<UPPER>`）。
/// **显式指定的文件必须存在** —— 缺了就报清楚，别让下游只报「`SEC_xxx` 未解析」。
fn load_sec_file(path: &Path) -> Result<EnvDict, ConfigError> {
    if !path.exists() {
        return Err(config_validation(format!(
            "secrets file not found: {}（WIST_GATEWAY_SEC_FILE）",
            path.display()
        )));
    }
    let space = load_secfile_by(path.to_path_buf(), SecFileFmt::Yaml).map_err(|err| {
        config_validation(format!("failed to load secrets {}: {err}", path.display()))
    })?;
    let mut dict = EnvDict::new();
    for (key, value) in space.no_sec() {
        dict.insert(key, value);
    }
    Ok(dict)
}

/// 展开 `${VAR}` / `${VAR:default}`：先查 [`secret_dict`] 的变量表（env 优先），再回落系统环境变量。
/// **展开后仍含占位符 → 报错**（fail-closed）—— 绝不把未解析的 `${SEC_...}` 当字面值用。
fn expand(env: &EnvDict, value: &str) -> Result<String, ConfigError> {
    let expanded: String = value.to_string().env_eval(env);
    if expanded.needs_env_eval() {
        return Err(config_validation(format!(
            "unresolved environment variable(s) in {value:?}: {}",
            expanded.list_env_vars().join(", ")
        )));
    }
    Ok(expanded)
}

fn trim_trailing_slash(value: String) -> String {
    value.trim_end_matches('/').to_string()
}

/// 读 agent 的信任锚文件（相对 config 目录的 PEM）。
fn read_trust_bundle_file(
    config_dir: &Path,
    file: &str,
    env: &EnvDict,
) -> Result<String, ConfigError> {
    let resolved = absolutize_path(config_dir, Path::new(&expand(env, file)?));
    fs::read_to_string(&resolved).map_err(|err| {
        config_io(format!(
            "failed to read agent.trust_bundle_file {}: {err}",
            resolved.display()
        ))
    })
}

/// 拼路径前把基址的尾斜杠裁掉：管理面设置的对外地址允许带 `/` 收尾。
fn trim_base_url(base: &str) -> &str {
    base.trim_end_matches('/')
}

/// 解析可选的 agent CA 路径（相对 config 目录）。
fn resolve_optional_agent_ca_path(
    config_dir: &Path,
    value: Option<&str>,
    env: &EnvDict,
) -> Result<Option<PathBuf>, ConfigError> {
    let value = match value {
        Some(value) => normalize_optional(Some(expand(env, value)?)),
        None => None,
    };
    Ok(value.map(|value| absolutize_path(config_dir, Path::new(&value))))
}

/// agent CA 的证书与私钥必须**同给同缺**：只有一半是配置错误，宁可起不来也不静默降级。
fn require_agent_ca_together(
    cert_file: Option<&Path>,
    key_file: Option<&Path>,
) -> Result<(), ConfigError> {
    match (cert_file, key_file) {
        (None, None) => Ok(()),
        (Some(cert), Some(key)) => {
            require_existing_file("agent.ca_cert_file", cert)?;
            require_existing_file("agent.ca_key_file", key)
        }
        (Some(_), None) => Err(config_validation(
            "agent.ca_cert_file is set but agent.ca_key_file is missing",
        )),
        (None, Some(_)) => Err(config_validation(
            "agent.ca_key_file is set but agent.ca_cert_file is missing",
        )),
    }
}

fn require_non_empty(field: &str, value: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        return Err(config_validation(format!("{field} must not be empty")));
    }
    Ok(())
}

/// 内部服务地址：允许 `http://`（compose 内网明文）与 `https://`；只做形态检查。
fn require_http_url(field: &str, value: &str) -> Result<(), ConfigError> {
    require_non_empty(field, value)?;
    if !(value.starts_with("http://") || value.starts_with("https://")) {
        return Err(config_validation(format!(
            "{field} must start with http:// or https://"
        )));
    }
    if contains_shell_metacharacters(value) {
        return Err(config_validation(format!(
            "{field} contains unsafe characters"
        )));
    }
    Ok(())
}

fn require_https_url(field: &str, value: &str) -> Result<(), ConfigError> {
    require_non_empty(field, value)?;
    if !value.starts_with("https://") {
        return Err(config_validation(format!(
            "{field} must start with https://"
        )));
    }
    if contains_shell_metacharacters(value) {
        return Err(config_validation(format!(
            "{field} contains characters that are unsafe in generated install scripts"
        )));
    }
    Ok(())
}

/// The value is embedded verbatim into install scripts that run under `sh` on
/// target hosts (inside double-quoted URLs). Reject characters that would break
/// out of that context or that are never valid in a control-plane base URL.
///
/// `pub(crate)`：管理面设置「网关对外地址」时要按同一口径校验（它同样会被拼进
/// 安装命令），两处绝不能各写一份。
pub(crate) fn contains_shell_metacharacters(value: &str) -> bool {
    value.chars().any(|ch| {
        matches!(
            ch,
            '"' | '\\'
                | '$'
                | '`'
                | ';'
                | '|'
                | '&'
                | '<'
                | '>'
                | '('
                | ')'
                | ' '
                | '\''
                | '!'
                | '\n'
                | '\r'
                | '\t'
        )
    })
}

fn require_positive_seconds(field: &str, value: i64) -> Result<(), ConfigError> {
    if value > 0 {
        return Ok(());
    }
    Err(config_validation(format!("{field} must be greater than 0")))
}

fn require_seconds_at_most(field: &str, value: i64, max: i64) -> Result<(), ConfigError> {
    if value <= max {
        return Ok(());
    }
    Err(config_validation(format!(
        "{field} must be less than or equal to {max}"
    )))
}

fn require_count_at_most(field: &str, value: u32, max: u32) -> Result<(), ConfigError> {
    if value <= max {
        return Ok(());
    }
    Err(config_validation(format!(
        "{field} must be less than or equal to {max}"
    )))
}

fn require_min_bytes(field: &str, value: u64, min: u64) -> Result<(), ConfigError> {
    if value < min {
        return Err(config_validation(format!(
            "{field} must be at least {min} bytes, got {value}"
        )));
    }
    Ok(())
}

fn require_min_secret_length(field: &str, value: &str, min: usize) -> Result<(), ConfigError> {
    if value.len() >= min {
        return Ok(());
    }
    Err(config_validation(format!(
        "{field} must be at least {min} bytes"
    )))
}

/// Minimum accepted admin token entropy in bits. 40 bits admits an 8-character
/// alphanumeric token while rejecting short digit/hex tokens (~20-32 bits).
const MIN_ADMIN_TOKEN_ENTROPY_BITS: f64 = 40.0;

fn require_non_weak_admin_token(value: &str) -> Result<(), ConfigError> {
    let trimmed = value.trim();
    let normalized = trimmed.to_ascii_lowercase();
    if WEAK_ADMIN_API_TOKENS.iter().any(|weak| *weak == normalized) {
        return Err(config_validation(
            "server.admin_api_token uses a known weak value; use a randomly generated token",
        ));
    }
    if estimate_token_entropy_bits(trimmed) < MIN_ADMIN_TOKEN_ENTROPY_BITS {
        return Err(config_validation(format!(
            "server.admin_api_token is too weak: use a mixed-case alphanumeric token with at least \
             {MIN_ADMIN_TOKEN_ENTROPY_BITS} bits of entropy (an 8-character alphanumeric token qualifies)"
        )));
    }
    let distinct = trimmed.chars().collect::<std::collections::HashSet<char>>();
    if distinct.len() < 3 {
        return Err(config_validation(
            "server.admin_api_token is too weak: too few distinct characters",
        ));
    }
    Ok(())
}

/// Conservative entropy estimate (bits) based on the character classes present:
/// each class contributes its alphabet size, symbols are counted as a small
/// set, and the result is `length * log2(alphabet)`. This rejects short
/// digit/hex tokens while leaving strong single-case values (e.g. a long hex
/// key) accepted.
fn estimate_token_entropy_bits(value: &str) -> f64 {
    let has_upper = value.chars().any(|ch| ch.is_ascii_uppercase());
    let has_lower = value.chars().any(|ch| ch.is_ascii_lowercase());
    let has_digit = value.chars().any(|ch| ch.is_ascii_digit());
    let has_symbol = value.chars().any(|ch| !ch.is_ascii_alphanumeric());
    let mut alphabet = 0.0f64;
    if has_upper {
        alphabet += 26.0;
    }
    if has_lower {
        alphabet += 26.0;
    }
    if has_digit {
        alphabet += 10.0;
    }
    if has_symbol {
        alphabet += 10.0; // conservative guess for a small symbol set
    }
    let alphabet = alphabet.max(2.0);
    value.chars().count() as f64 * alphabet.log2()
}

fn require_existing_file(field: &str, path: &Path) -> Result<(), ConfigError> {
    if !path.exists() {
        return Err(config_validation(format!(
            "{field} does not exist: {}",
            path.display()
        )));
    }
    if !path.is_file() {
        return Err(config_validation(format!(
            "{field} is not a file: {}",
            path.display()
        )));
    }
    Ok(())
}

/// 只给测试用的最小配置：状态目录 = `root`（SQLite 库与知识库副本都在它下面）。
///
/// 为什么集中一份而不是各测试模块各写一遍：`AdminConfig` 字段多，加一个字段就会让
/// 每一处字面量同时过期 —— 一份就够（`api::tests::TestEnv` 有自己的夹具，那是因为它
/// 还要挂内容/规则/策略文件；这里只要一个"什么都不配"的干净配置）。
#[cfg(test)]
pub(crate) fn config_for_tests(root: &Path) -> AdminConfig {
    AdminConfig {
        listen_addr: "127.0.0.1:3000".to_string(),
        public_base_url: "https://127.0.0.1:3000".to_string(),
        tls_cert_file: root.join("admin-tls.crt.pem"),
        tls_key_file: root.join("admin-tls.key.pem"),
        admin_api_token_hash: sha256_hex("test-admin-token-0001"),
        self_face_allow: Vec::new(),
        bootstrap_token_ttl_seconds: 900,
        batch_bootstrap_token_ttl_seconds: 300,
        batch_bootstrap_max_uses: 200,
        credential_ttl_seconds: 30 * 24 * 60 * 60,
        store_file: root.join("state").join("admin-store.json"),
        database_url: None,
        sqlite_path: root.join("state").join("wist-gateway.db"),
        trust_bundle: "internal-ca-stub".to_string(),
        agent_ca_cert_file: None,
        agent_ca_key_file: None,
        agent_ca_chain_file: None,
        client_cert_ttl_seconds: super::agent_ca::DEFAULT_CLIENT_CERT_TTL_SECONDS,
        tenant_id: "tenant-default".to_string(),
        environment_id: "env-default".to_string(),
        victoria_metrics_url: "http://127.0.0.1:18429".to_string(),
        purpose_rules_file: None,
        discovery_policies_file: None,
        content_catalog_file: None,
        content_packs_file: None,
        content_templates_file: None,
        ingest_listen_addr: None,
        data_plane_work_dir: None,
        key_service: KeyServiceConfig {
            enabled: false,
            dsnap_file: None,
            state_dir: root.join("state").join("key-services"),
            poll_interval_seconds: KEY_SERVICE_DEFAULT_POLL_SECONDS,
            auto_collection: true,
            suspect_after_rounds: 3,
            pending_revoke_after_rounds: 12,
            auto_revoke_after_rounds: 288,
        },
        investigation_allowed_topics: None,
        investigation_max_per_agent_per_hour: DEFAULT_INVESTIGATION_MAX_PER_AGENT_PER_HOUR,
        investigation_report_retention_days: DEFAULT_INVESTIGATION_REPORT_RETENTION_DAYS,
        investigation_report_dir: None,
        allowed_source_roots: default_allowed_source_roots(),
        auto_baseline_enabled: true,
        knowledge_source_dir: None,
        knowledge_allowed_maturity: default_knowledge_allowed_maturity(),
        knowledge_signing_public_key_file: None,
        knowledge_signing_public_key: None,
        baseline_allow_vendor_installer_fetch: false,
        metrics_labels: std::collections::BTreeMap::new(),
        metrics_registry_file: None,
        log_max_bytes: crate::infra::LogRetention::default().max_bytes,
        log_keep_files: crate::infra::LogRetention::default().keep_files,
        log_max_age_seconds: crate::infra::LogRetention::default().max_age_seconds,
        log: wist_log::LogSection::default(),
        plan_signing_key_file: None,
        plan_signing_key_id: "gw-plan-k1".to_string(),
        plan_signing_issued_by: "gateway".to_string(),
        plan_signing_ttl_seconds: crate::infra::DEFAULT_ATTESTATION_TTL_SECONDS,
        plan_approval_ttl_seconds: 86_400,
        plan_signer: None,
        open_data_api_token_hash: None,
        light: LightConfig::default(),
        hub: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand as ring_rand,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn rejects_short_admin_token() {
        assert!(require_non_weak_admin_token("1234567").is_err()); // 7 chars < minimum
    }

    /// 私钥不能被「其他用户」访问；group 读（0640）在容器里常见，允许。
    #[cfg(unix)]
    #[test]
    fn a_world_readable_plan_signing_key_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "wist-gw-plan-key-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("plan.key");
        std::fs::write(&path, b"placeholder").expect("write");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(
            require_private_key_permissions(&path).is_err(),
            "0644 必须拒"
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        require_private_key_permissions(&path).expect("0640 允许");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        require_private_key_permissions(&path).expect("0600 允许");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_low_entropy_admin_tokens() {
        assert!(require_non_weak_admin_token("12345678").is_err()); // 8 digits ~27 bits
        assert!(require_non_weak_admin_token("abcdefgh").is_err()); // 8 lowercase ~37 bits
        assert!(require_non_weak_admin_token("0123456789").is_err()); // 10 digits ~33 bits
    }

    #[test]
    fn rejects_known_weak_admin_token() {
        assert!(require_non_weak_admin_token("password").is_err());
        assert!(require_non_weak_admin_token("install-test-admin-token").is_err());
    }

    #[test]
    fn accepts_strong_admin_tokens() {
        assert!(require_non_weak_admin_token("aB3kQ9x2Zz").is_ok()); // 10 alphanumeric ~60 bits
        assert!(require_non_weak_admin_token("test-admin-token").is_ok()); // existing test fixture
    }

    #[test]
    fn loads_config_with_environment_expansion() {
        unsafe {
            env::set_var("WARP_INSIGHT_TEST_ADMIN_API_TOKEN", "test-admin-token");
        }
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000/"
admin_api_token = "${WARP_INSIGHT_TEST_ADMIN_API_TOKEN}"

[agent]
enrollment_token = "test-token"
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let config = AdminConfig::load_from_path(&path).expect("config loads");

        assert_eq!(config.admin_api_token_hash, sha256_hex("test-admin-token"));
        assert_eq!(config.public_base_url, "https://127.0.0.1:3000");
        assert_eq!(
            config.install_script_url("x86_64-unknown-linux-musl"),
            "https://127.0.0.1:3000/api/v1/agent/install/x86_64-unknown-linux-musl/install.sh"
        );
        assert_eq!(
            config.agent_package_url("x86_64-unknown-linux-musl"),
            "https://127.0.0.1:3000/api/v1/agent/packages/current?platform=x86_64-unknown-linux-musl"
        );
        let _ = fs::remove_file(path);
    }

    /// 未解析的占位符 → 拒绝启动（fail-closed），且报出缺哪个变量。
    #[test]
    fn unresolved_placeholder_fails_closed() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "${WIST_GW_TEST_MISSING_TOKEN_XYZ}"

[agent]
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );
        let err = AdminConfig::load_from_path(&path).expect_err("unresolved secret must fail");
        assert!(
            err.to_string().contains("WIST_GW_TEST_MISSING_TOKEN_XYZ"),
            "{err}"
        );
        let _ = fs::remove_file(path);
    }

    /// 支持 `${VAR:default}`：查不到变量时用默认值。
    #[test]
    fn env_default_syntax_is_supported() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
trust_bundle = "internal-ca-stub"
tenant_id = "${WIST_GW_TEST_MISSING_TENANT:tenant-default}"
environment_id = "env-default"
"#,
        );
        let config = AdminConfig::load_from_path(&path).expect("default used");
        assert_eq!(config.tenant_id, "tenant-default");
        let _ = fs::remove_file(path);
    }

    /// 自定义密钥文件（`WIST_GATEWAY_SEC_FILE` 指向的那个）：按键规范成 `SEC_<UPPER>` 载入。
    #[test]
    fn custom_sec_file_loads_and_prefixes_keys() {
        let path = write_temp_file("admin_token: custom-secret-token-1234567890\n");
        let dict = load_sec_file(&path).expect("load sec file");
        assert!(dict.get_case_insensitive("SEC_ADMIN_TOKEN").is_some());
        let _ = fs::remove_file(path);
    }

    /// 显式指定的密钥文件**缺失** → 明确报错（而不是含糊的「SEC_xxx 未解析」）。
    #[test]
    fn missing_explicit_sec_file_is_an_error() {
        let missing = env::temp_dir().join("wist-gateway-sec-file-that-does-not-exist.yml");
        let err = load_sec_file(&missing).expect_err("missing explicit sec file must fail");
        assert!(err.to_string().contains("secrets file not found"), "{err}");
    }

    #[test]
    fn relative_config_path_is_absolutized_against_current_dir() {
        let cwd = env::current_dir().expect("current dir");
        let path = absolutize_config_path(Path::new("wist-gateway.toml")).expect("path");

        assert!(path.is_absolute());
        assert_eq!(path, cwd.join("wist-gateway.toml"));
    }

    #[test]
    fn relative_paths_are_absolutized_against_config_dir() {
        let dir = env::temp_dir().join(format!("wist-gateway-dir-{}", unique_suffix()));
        fs::create_dir_all(&dir).expect("create dir");
        let config_path = dir.join("admin.toml");
        fs::write(
            &config_path,
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
tls_cert_file = "admin-tls.crt.pem"
tls_key_file = "admin-tls.key.pem"
admin_api_token = "test-admin-token"

[agent]
enrollment_token = "test-token"
trust_bundle_file = "trust-bundle.pem"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        )
        .expect("write config");
        fs::write(dir.join("admin-tls.crt.pem"), "cert").expect("write cert");
        fs::write(dir.join("admin-tls.key.pem"), "key").expect("write key");
        fs::write(dir.join("trust-bundle.pem"), "bundle").expect("write trust bundle");

        let config = AdminConfig::load_from_path(&config_path).expect("config loads");

        assert_eq!(config.tls_cert_file, dir.join("admin-tls.crt.pem"));
        assert_eq!(config.tls_key_file, dir.join("admin-tls.key.pem"));
        let _ = fs::remove_dir_all(dir);
    }

    const RULES_TOML: &str = r#"
purpose_version = 1
[[rule_set]]
rule_set_id = "macos-v1"
platform = "macos"
baseline_class = "MacDaily"
weak_score = 20
"#;

    /// 一份合法的发现策略表：七个方向各一条（校验要求不许缺/重）。
    const DISCOVERY_POLICIES: &str = r#"
policy_version = 1
published_at = "2026-09-22T00:00:00Z"
policies = [
  { aspect = "host", default_interval_seconds = 900, min_interval_seconds = 300, max_interval_seconds = 3600, baseline = true, enabled_by_default = true, platforms = ["macos", "linux"] },
  { aspect = "network", default_interval_seconds = 900, min_interval_seconds = 300, max_interval_seconds = 3600, baseline = false, enabled_by_default = true, platforms = ["macos", "linux"] },
  { aspect = "process", default_interval_seconds = 300, min_interval_seconds = 60, max_interval_seconds = 1800, baseline = false, enabled_by_default = true, platforms = ["macos", "linux"] },
  { aspect = "endpoint", default_interval_seconds = 300, min_interval_seconds = 60, max_interval_seconds = 1800, baseline = false, enabled_by_default = true, platforms = ["linux"] },
  { aspect = "container", default_interval_seconds = 300, min_interval_seconds = 60, max_interval_seconds = 1800, baseline = false, enabled_by_default = false, platforms = ["macos", "linux"] },
  { aspect = "k8s", default_interval_seconds = 300, min_interval_seconds = 60, max_interval_seconds = 1800, baseline = false, enabled_by_default = false, platforms = ["macos", "linux"] },
  { aspect = "package", default_interval_seconds = 1800, min_interval_seconds = 900, max_interval_seconds = 21600, baseline = false, enabled_by_default = true, platforms = ["linux"] },
    { aspect = "service", default_interval_seconds = 900, min_interval_seconds = 300, max_interval_seconds = 3600, baseline = false, enabled_by_default = true, platforms = ["windows"] },
    # 办公终端三面（contracts 0.18）：会话/自启动/外设。
    { aspect = "session", default_interval_seconds = 300, min_interval_seconds = 60, max_interval_seconds = 1800, baseline = false, enabled_by_default = true, platforms = ["windows", "macos"] },
    { aspect = "autostart", default_interval_seconds = 900, min_interval_seconds = 300, max_interval_seconds = 3600, baseline = false, enabled_by_default = true, platforms = ["windows", "macos"] },
    { aspect = "device", default_interval_seconds = 900, min_interval_seconds = 300, max_interval_seconds = 3600, baseline = false, enabled_by_default = true, platforms = ["windows", "macos"] },
]
"#;

    /// 生成一份最小可用配置，其中 `[purpose]` 表体由调用方给出（可为空）。
    /// `[purpose]` 放在最前面：`write_temp_config` 会在文末补签名私钥行，
    /// 那行应落在 `[agent]` 里而不是 `[purpose]` 里。
    fn config_with_purpose(purpose_body: &str) -> String {
        format!(
            "[purpose]\n{purpose_body}\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        )
    }

    /// 同 `config_with_purpose`，但给出的是 `[discovery]` 表体。
    fn config_with_discovery(discovery_body: &str) -> String {
        format!(
            "[discovery]\n{discovery_body}\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        )
    }

    /// 同 `config_with_purpose`，但给出的是 `[collection]` 表体。
    fn config_with_collection(collection_body: &str) -> String {
        format!(
            "[collection]\n{collection_body}\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        )
    }

    /// 同 `config_with_purpose`，但给出的是 `[data_plane]` 表体。
    fn config_with_data_plane(data_plane_body: &str) -> String {
        format!(
            "[data_plane]\n{data_plane_body}\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        )
    }

    /// 同 `config_with_purpose`，但给出的是 `[investigations]` 表体。
    fn config_with_investigations(investigations_body: &str) -> String {
        format!(
            "[investigations]\n{investigations_body}\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        )
    }

    #[test]
    fn metrics_labels_defaults_load_and_are_validated_at_startup() {
        // 不写这一段：合法（不贴任何选择类 label）。
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_purpose("")))
            .expect("config loads");
        assert!(config.metrics_labels.is_empty());

        // 正常的一段：一个部署一套的 `env` / `cluster`。
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_metrics_labels(
            "{ env = \"prod\", cluster = \"kafka-prod\" }",
        )))
        .expect("config loads");
        assert_eq!(
            config.metrics_labels,
            std::collections::BTreeMap::from([
                ("env".to_string(), "prod".to_string()),
                ("cluster".to_string(), "kafka-prod".to_string()),
            ])
        );

        // 写错的值必须**起不来**：贴上去以后查询永远选不中，而现场只会看到“加了 label 还是查不到”。
        for body in [
            "{ env = \"production\" }",
            "{ cluster = \"Kafka Prod\" }",
            "{ service = \"kafka\" }",
            "{ app = \"kafka\", role = \"leader\" }",
            "{ env = \"prod\", cluster = \"a\", region = \"b\", zone = \"c\", app = \"d\", shard = \"0\", tier = \"hot\" }",
        ] {
            let err =
                AdminConfig::load_from_path(write_temp_config(&config_with_metrics_labels(body)))
                    .expect_err("config must be rejected");
            assert!(
                err.to_string().contains("metrics_labels"),
                "错误要指向 [agent] metrics_labels（got {err}）"
            );
        }
    }

    #[test]
    fn a_broken_metrics_registry_refuses_to_start() {
        // 注册表写错必须**起不来**：静默降级成“不推断”后，查询侧只看到 `{app=""}`，
        // 与“这台机器确实还没判定”无法区分 —— 那种问题现场查一整天。
        let dir = env::temp_dir().join(format!("wist-metrics-registry-{}", unique_suffix()));
        fs::create_dir_all(&dir).expect("create dir");
        let bad = dir.join("registry.toml");
        fs::write(&bad, "schema_version = \"v1\"\n[[apps]]\napp = \"kafka\"\n").expect("write");
        let path = write_temp_config(&config_with_metrics_registry(&bad.display().to_string()));
        let err = AdminConfig::load_from_path(path).expect_err("must be rejected");
        assert!(err.to_string().contains("metrics.registry_file"), "{err}");

        // 一份合法的注册表能起。
        fs::write(
            &bad,
            "schema_version = \"v1\"\n[[apps]]\napp = \"kafka\"\nunits = [\"kafka\"]\n",
        )
        .expect("write");
        let path = write_temp_config(&config_with_metrics_registry(&bad.display().to_string()));
        let config = AdminConfig::load_from_path(path).expect("config loads");
        assert_eq!(config.metrics_registry_file.as_deref(), Some(bad.as_path()));
    }

    /// 最小配置 + `[metrics] registry_file`。
    fn config_with_metrics_registry(registry_file: &str) -> String {
        format!(
            "[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n\n[metrics]\nregistry_file = \"{registry_file}\"\n",
        )
    }

    /// 生成一份最小可用配置，其中 `[agent] metrics_labels` 表体由调用方给出。
    fn config_with_metrics_labels(labels_body: &str) -> String {
        format!(
            "[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\nmetrics_labels = {labels_body}\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        )
    }

    #[test]
    fn investigation_gates_default_and_tighten_via_config() {
        // 不写 `[investigations]` → 上界全开 / 每小时 12 次 / 保留 7 天：**旧配置不需要改**。
        // （按机器授权另算：默认全关，与采集面一致。）
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_purpose("")))
            .expect("config loads");
        assert_eq!(config.investigation_allowed_topics, None);
        assert_eq!(
            config.investigation_max_per_agent_per_hour,
            DEFAULT_INVESTIGATION_MAX_PER_AGENT_PER_HOUR
        );
        assert_eq!(
            config.investigation_report_retention_days,
            DEFAULT_INVESTIGATION_REPORT_RETENTION_DAYS
        );
        assert_eq!(
            config.investigation_report_dir, None,
            "缺省跟数据面布局（`data/ivsrep`），不是写进配置的一份拷贝"
        );

        // 空白项被滤掉：允许集是**安全边界**，不该因为多一个逗号就多出一个面。
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_investigations(
            "allowed_topics = [\"disk\", \" \", \"\"]",
        )))
        .expect("config loads");
        assert_eq!(
            config.investigation_allowed_topics,
            Some(vec!["disk".to_string()])
        );

        // 空表 ≠ 没写：`[]` 是「上界一个都不许」，`None` 是「上界全开」。
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_investigations(
            "allowed_topics = []",
        )))
        .expect("config loads");
        assert_eq!(config.investigation_allowed_topics, Some(Vec::new()));

        // `0` 是显式的「不限」，与「没写 → 默认值」区分开。
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_investigations(
            "max_per_agent_per_hour = 0\nreport_retention_days = 0",
        )))
        .expect("config loads");
        assert_eq!(config.investigation_max_per_agent_per_hour, 0);
        assert_eq!(config.investigation_report_retention_days, 0);

        // 报告目录：相对路径**不**转绝对（基准是 `[data_plane] work_dir`）；空白归成没写。
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_investigations(
            "report_dir = \"reports/ivsrep\"",
        )))
        .expect("config loads");
        assert_eq!(
            config.investigation_report_dir,
            Some(PathBuf::from("reports/ivsrep"))
        );
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_investigations(
            "report_dir = \"  \"",
        )))
        .expect("config loads");
        assert_eq!(config.investigation_report_dir, None);
    }

    /// 同 `config_with_purpose`，但给出 `[data_plane]` 与 `[key_service]` 两段表体。
    fn config_with_key_service(data_plane_body: &str, key_service_body: &str) -> String {
        format!(
            "[data_plane]\n{data_plane_body}\n\n[key_service]\n{key_service_body}\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        )
    }

    #[test]
    fn key_service_defaults_off_without_work_dir() {
        // 既无 `[data_plane]` 也无 `[key_service]`：定位不到文件 → 关，不空转。
        let path = write_temp_config(&config_with_key_service("", ""));
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert!(!config.key_service.enabled);
        assert_eq!(config.key_service.dsnap_file, None);
        assert_eq!(config.key_service.poll_interval_seconds, 10);
        assert!(config.key_service.auto_collection);
        assert_eq!(config.key_service.suspect_after_rounds, 3);
        assert_eq!(config.key_service.pending_revoke_after_rounds, 12);
        assert_eq!(config.key_service.auto_revoke_after_rounds, 288);
        assert!(
            config.key_service.state_dir.ends_with("key-services"),
            "state 目录应跟 SQLite 同级：{:?}",
            config.key_service.state_dir
        );
        assert!(config.key_service.state_dir.is_absolute());
    }

    #[test]
    fn key_service_follows_data_plane_work_dir() {
        // 有工作根就默认开，文件位置 = `<work_dir>/data/out_dat/agent-dsnap.jsonl`。
        let path = write_temp_config(&config_with_key_service("work_dir = \"data-plane\"", ""));
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert!(config.key_service.enabled);
        let work_dir = config.data_plane_work_dir.clone().expect("work dir");
        assert_eq!(
            config.key_service.dsnap_file.as_deref(),
            Some(work_dir.join("data/out_dat/agent-dsnap.jsonl").as_path())
        );
    }

    #[test]
    fn key_service_explicit_file_wins_and_can_be_disabled() {
        // 显式路径优先，且相对配置目录解析；显式 `enabled = false` 能压过工作根的默认开。
        let path = write_temp_config(&config_with_key_service(
            "work_dir = \"data-plane\"",
            "dsnap_file = \"in/dsnap.jsonl\"\npoll_interval_seconds = 0",
        ));
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        let expected = path.parent().expect("parent").join("in/dsnap.jsonl");
        assert_eq!(
            config.key_service.dsnap_file.as_deref(),
            Some(expected.as_path())
        );
        // `0` 会被抬到 1，避免热循环。
        assert_eq!(config.key_service.poll_interval_seconds, 1);

        let path = write_temp_config(&config_with_key_service(
            "work_dir = \"data-plane\"",
            "enabled = false",
        ));
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert!(!config.key_service.enabled);
        assert!(config.key_service.dsnap_file.is_some(), "文件仍可解析出来");
    }

    #[test]
    fn key_service_thresholds_are_configurable() {
        let path = write_temp_config(&config_with_key_service(
            "",
            "auto_collection = false\nsuspect_after_rounds = 5\npending_revoke_after_rounds = 10\nauto_revoke_after_rounds = 100",
        ));
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert!(!config.key_service.auto_collection);
        assert_eq!(config.key_service.suspect_after_rounds, 5);
        assert_eq!(config.key_service.pending_revoke_after_rounds, 10);
        assert_eq!(config.key_service.auto_revoke_after_rounds, 100);
    }

    #[test]
    fn key_service_rejects_non_monotonic_thresholds() {
        for body in [
            "suspect_after_rounds = 0",
            "suspect_after_rounds = 10\npending_revoke_after_rounds = 5",
            "pending_revoke_after_rounds = 20\nauto_revoke_after_rounds = 10",
        ] {
            let path = write_temp_config(&config_with_key_service("", body));
            assert!(
                AdminConfig::load_from_path(&path).is_err(),
                "阈值写反了必须在启动时拒绝：{body}"
            );
        }
    }

    #[test]
    fn data_plane_work_dir_is_optional_and_absolutized() {
        let unset = write_temp_config(&config_with_data_plane(""));
        let config = AdminConfig::load_from_path(&unset).expect("config loads");
        assert_eq!(config.data_plane_work_dir, None);

        // 空串归成 None：否则会变成配置目录本身（页面会把整棵目录当工作根）。
        let blank = write_temp_config(&config_with_data_plane("work_dir = \"\""));
        let config = AdminConfig::load_from_path(&blank).expect("config loads");
        assert_eq!(config.data_plane_work_dir, None);

        // 相对路径按配置目录解析（容器部署写绝对路径 /data-plane）。
        let relative = write_temp_config(&config_with_data_plane("work_dir = \"data-plane\""));
        let config = AdminConfig::load_from_path(&relative).expect("config loads");
        let expected = relative.parent().expect("parent").join("data-plane");
        assert_eq!(
            config.data_plane_work_dir.as_deref(),
            Some(expected.as_path())
        );
    }

    #[test]
    fn collection_roots_default_and_are_normalized() {
        // 不写 `[collection]` → 默认四条（与设计稿 §5.4 一致）。
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_purpose("")))
            .expect("config loads");
        assert_eq!(config.allowed_source_roots, default_allowed_source_roots());

        // 尾斜杠 + 重复 → 归一（roots 是审计口径，重复只会多噪声）。
        let config = AdminConfig::load_from_path(write_temp_config(&config_with_collection(
            "allowed_source_roots = [\"/data/\", \"/data\", \"/srv\"]",
        )))
        .expect("config loads");
        assert_eq!(
            config.allowed_source_roots,
            vec!["/data".to_string(), "/srv".to_string()]
        );
    }

    #[test]
    fn collection_roots_reject_root_and_relative_paths() {
        // `/` 等于放开整个盘；相对路径把「相对什么」留给运行期 cwd；`..` 绕过 roots。
        for body in [
            "allowed_source_roots = [\"/\"]",
            "allowed_source_roots = [\"data/pg\"]",
            "allowed_source_roots = [\"/data/../etc\"]",
            "allowed_source_roots = [\"/data/*\"]",
        ] {
            let path = write_temp_config(&config_with_collection(body));
            let err = AdminConfig::load_from_path(&path).expect_err("must reject");
            assert!(
                err.to_string().contains("allowed_source_roots"),
                "{body}: {err}"
            );
        }
    }

    #[test]
    fn purpose_rules_file_is_none_when_unset_or_blank() {
        let unset = write_temp_config(&config_with_purpose(""));
        let config = AdminConfig::load_from_path(&unset).expect("config loads");
        assert_eq!(config.purpose_rules_file, None);

        // 空串必须归成 None；否则会变成 config 目录本身，校验时报“不是文件”。
        let blank = write_temp_config(&config_with_purpose("rules_file = \"\""));
        let config = AdminConfig::load_from_path(&blank).expect("config loads");
        assert_eq!(config.purpose_rules_file, None);
    }

    #[test]
    fn purpose_rules_file_is_absolutized_and_must_load() {
        // 规则表写进 temp_dir（与 write_temp_config 同目录），所以相对路径可解析。
        let rules = write_temp_file(RULES_TOML);
        let name = rules
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .to_string();
        let path = write_temp_config(&config_with_purpose(&format!("rules_file = \"{name}\"")));
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert_eq!(config.purpose_rules_file.as_deref(), Some(rules.as_path()));

        // 配了就必须能读到：不存在的文件在启动时就被拒。
        let missing =
            write_temp_config(&config_with_purpose("rules_file = \"no-such-rules.toml\""));
        assert!(AdminConfig::load_from_path(&missing).is_err());

        // 语法坏掉同样在启动时被拒，不拖到“收到第一份事实才报错”。
        let broken = write_temp_file("[[rule_set]\nbroken");
        let broken_name = broken
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .to_string();
        let path = write_temp_config(&config_with_purpose(&format!(
            "rules_file = \"{broken_name}\""
        )));
        assert!(AdminConfig::load_from_path(&path).is_err());
    }

    #[test]
    fn discovery_policies_file_is_none_when_unset_or_blank() {
        let unset = write_temp_config(&config_with_discovery(""));
        let config = AdminConfig::load_from_path(&unset).expect("config loads");
        assert_eq!(config.discovery_policies_file, None);

        // 空串必须归成 None；否则会变成 config 目录本身，校验时报“不是文件”。
        let blank = write_temp_config(&config_with_discovery("policies_file = \"\""));
        let config = AdminConfig::load_from_path(&blank).expect("config loads");
        assert_eq!(config.discovery_policies_file, None);
    }

    #[test]
    fn discovery_policies_file_is_absolutized_and_must_load() {
        // 策略表写进 temp_dir（与 write_temp_config 同目录），所以相对路径可解析。
        let policies = write_temp_file(DISCOVERY_POLICIES);
        let name = policies
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .to_string();
        let path = write_temp_config(&config_with_discovery(&format!(
            "policies_file = \"{name}\""
        )));
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert_eq!(
            config.discovery_policies_file.as_deref(),
            Some(policies.as_path())
        );

        // 配了就必须能读到：不存在的文件在启动时就被拒。
        let missing = write_temp_config(&config_with_discovery(
            "policies_file = \"no-such-policies.toml\"",
        ));
        assert!(AdminConfig::load_from_path(&missing).is_err());

        // 语法坏掉同样在启动时被拒，不拖到“Agent 来拉表才发现”。
        let broken = write_temp_file("policy_version = 1\n[[policies]\nbroken");
        let broken_name = broken
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .to_string();
        let path = write_temp_config(&config_with_discovery(&format!(
            "policies_file = \"{broken_name}\""
        )));
        assert!(AdminConfig::load_from_path(&path).is_err());

        // 语法合法但**内容非法**（缺方向）也要在启动时被拒 —— 这正是把真实装载器
        // 接进 validate 的意义：否则一份半截表会被当成配好了而下发。
        let incomplete = write_temp_file(
            "policy_version = 1\npublished_at = \"x\"\n[[policies]]\naspect = \"host\"\ndefault_interval_seconds = 900\nmin_interval_seconds = 300\nmax_interval_seconds = 3600\nbaseline = true\nenabled_by_default = true\nplatforms = [\"linux\"]\n",
        );
        let incomplete_name = incomplete
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .to_string();
        let path = write_temp_config(&config_with_discovery(&format!(
            "policies_file = \"{incomplete_name}\""
        )));
        let err = AdminConfig::load_from_path(&path).expect_err("incomplete table rejected");
        assert!(err.to_string().contains("discovery.policies_file"), "{err}");
    }

    #[test]
    fn rejects_missing_tls_certificate_file() {
        let key_file = write_temp_file("key");
        let missing_cert = env::temp_dir().join(format!(
            "warp-insight-missing-admin-tls-{}.crt.pem",
            unique_suffix()
        ));
        let path = write_temp_config(&format!(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
tls_cert_file = "{}"
tls_key_file = "{}"
admin_api_token = "test-admin-token"

[agent]
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
            missing_cert.display(),
            key_file.display(),
        ));

        let err = AdminConfig::load_from_path(&path).expect_err("missing TLS cert rejected");

        assert!(err.to_string().contains("server.tls_cert_file"));
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(key_file);
    }

    #[test]
    fn rejects_short_admin_api_token() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "short"

[agent]
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let err = AdminConfig::load_from_path(&path).expect_err("short token rejected");

        assert!(err.to_string().contains("server.admin_api_token"));
        assert!(err.to_string().contains("at least 8 bytes"));
        let _ = fs::remove_file(path);
    }

    /// `init-config` 直接把仓库里的 `wist-gateway.toml` 模板写出去（`default_config_text`），
    /// 所以模板里的键名必须仍是当前配置结构认的 —— 否则现场 `wist-gateway init-config`
    /// 生成的配置一启动就报 missing field。改模板/改结构时这条会当场报。
    #[test]
    fn generated_config_template_parses() {
        let text = default_config_text("test-admin-token");
        let parsed: RawAdminConfig = toml::from_str(&text).expect("config template parses");

        assert_eq!(parsed.server.listen_addr, "127.0.0.1:3000");
        assert_eq!(parsed.server.public_base_url, "https://127.0.0.1:3000");
        assert_eq!(parsed.agent.tenant_id, "tenant-default");
        assert_eq!(parsed.agent.environment_id, "env-default");
        // 安装包不是配置项（`agent.package_file` 已删）：模板里不该再有这个键。
        assert!(!text.contains("package_file"));
    }

    /// 0.1.8 起 `agent.package_file` 已删。既有部署渲染出的配置里还留着这一行，
    /// 把镜像升上去后必须照常启动 —— 所以 `RawAgentConfig` **有意不**给 deny_unknown_fields。
    #[test]
    fn legacy_agent_package_file_key_does_not_block_startup() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
package_file = "/config/wist-agentd.tar.gz"
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let config = AdminConfig::load_from_path(&path).expect("legacy key must not block startup");

        assert_eq!(config.public_base_url, "https://127.0.0.1:3000");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_long_bootstrap_token_ttl() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
bootstrap_ttl_seconds = 7200
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let err = AdminConfig::load_from_path(&path).expect_err("long ttl rejected");

        assert!(err.to_string().contains("agent.bootstrap_ttl_seconds"));
        assert!(err.to_string().contains("less than or equal to 3600"));
        let _ = fs::remove_file(path);
    }

    /// 台数上限没配时默认 200：覆盖常见的一批，同时又不把泄露爆炸半径交给窗口长度。
    #[test]
    fn batch_bootstrap_max_uses_defaults_to_200() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let config = AdminConfig::load_from_path(&path).expect("config loads");

        assert_eq!(config.batch_bootstrap_max_uses, 200);
        let _ = fs::remove_file(path);
    }

    /// `0` 不是「不限」的意思，而是一台也装不了 —— 不许配成这种无效状态。
    #[test]
    fn rejects_zero_batch_bootstrap_max_uses() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
batch_bootstrap_max_uses = 0
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let err = AdminConfig::load_from_path(&path).expect_err("zero max_uses rejected");

        assert!(err.to_string().contains("agent.batch_bootstrap_max_uses"));
        assert!(err.to_string().contains("greater than 0"));
        let _ = fs::remove_file(path);
    }

    /// 允许调大，但不允许配成事实上的「无上限」。
    #[test]
    fn rejects_excessive_batch_bootstrap_max_uses() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
batch_bootstrap_max_uses = 10001
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let err = AdminConfig::load_from_path(&path).expect_err("excessive max_uses rejected");

        assert!(err.to_string().contains("agent.batch_bootstrap_max_uses"));
        assert!(err.to_string().contains("less than or equal to 10000"));
        let _ = fs::remove_file(path);
    }

    /// 批量安装码没配时默认 300s（5 分钟）：够装一批，又不跟着一次性码走 900s。
    #[test]
    fn batch_bootstrap_ttl_defaults_to_five_minutes() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let config = AdminConfig::load_from_path(&path).expect("config loads");

        assert_eq!(config.batch_bootstrap_token_ttl_seconds, 300);
        let _ = fs::remove_file(path);
    }

    /// 批量码可在窗口内多机复用，窗口本身就是暴露面 —— 超过 10 分钟拒启。
    #[test]
    fn rejects_long_batch_bootstrap_token_ttl() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
batch_bootstrap_ttl_seconds = 601
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let err = AdminConfig::load_from_path(&path).expect_err("long batch ttl rejected");

        assert!(
            err.to_string()
                .contains("agent.batch_bootstrap_ttl_seconds")
        );
        assert!(err.to_string().contains("less than or equal to 600"));
        let _ = fs::remove_file(path);
    }

    /// 缺席 `[logs]` 段 = 用默认保留策略（64 MiB / 4 卷 / 7 天）。
    #[test]
    fn agent_log_retention_defaults_when_the_logs_section_is_absent() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert_eq!(
            config.agent_log_retention(),
            crate::infra::LogRetention::default()
        );
        let _ = fs::remove_file(path);
    }

    /// 单文件上限太小（每次追加都轮转 = 等于不留日志）→ 启动就拒。
    #[test]
    fn rejects_a_tiny_log_max_bytes() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[logs]
max_bytes = 1024

[agent]
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );
        let err = AdminConfig::load_from_path(&path).expect_err("tiny max_bytes rejected");
        assert!(err.to_string().contains("logs.max_bytes"), "{err}");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_http_public_base_url() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "0.0.0.0:3000"
public_base_url = "http://127.0.0.1:3000"
admin_api_token = "test-admin-token"

[agent]
enrollment_token = "test-token"
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let err = AdminConfig::load_from_path(&path).expect_err("insecure URL rejected");

        assert!(err.to_string().contains("must start with https://"));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn accepts_https_public_base_url() {
        let path = write_temp_config(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://localhost:3000/"
admin_api_token = "test-admin-token"

[agent]
enrollment_token = "test-token"
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
        );

        let config = AdminConfig::load_from_path(&path).expect("https config loads");

        assert_eq!(config.public_base_url, "https://localhost:3000");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_public_base_url_with_shell_metacharacters() {
        let text = r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://127.0.0.1:3000\"; touch /tmp/pwned"
admin_api_token = "test-admin-token"

[agent]
trust_bundle = "internal-ca-stub"
tenant_id = "tenant-default"
environment_id = "env-default"
"#;
        let path = write_temp_config(text);

        let err = AdminConfig::load_from_path(&path).expect_err("injected URL rejected");

        assert!(
            err.to_string()
                .contains("unsafe in generated install scripts")
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn loads_trust_bundle_from_file() {
        let bundle_path = env::temp_dir().join(format!("trust-bundle-{}.pem", unique_suffix()));
        fs::write(
            &bundle_path,
            "-----BEGIN CERTIFICATE-----\nMIIBfromfile\n-----END CERTIFICATE-----\n",
        )
        .expect("write trust bundle");
        let path = write_temp_config(&format!(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://localhost:3000/"
admin_api_token = "test-admin-token"

[agent]
trust_bundle_file = "{}"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
            bundle_path.display()
        ));

        let config = AdminConfig::load_from_path(&path).expect("config loads");

        assert_eq!(
            config.trust_bundle,
            "-----BEGIN CERTIFICATE-----\nMIIBfromfile\n-----END CERTIFICATE-----\n"
        );
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(bundle_path);
    }

    #[test]
    fn missing_trust_bundle_file_is_an_error() {
        let missing = env::temp_dir().join(format!("does-not-exist-{}.pem", unique_suffix()));
        let path = write_temp_config(&format!(
            r#"
[server]
listen_addr = "127.0.0.1:3000"
public_base_url = "https://localhost:3000/"
admin_api_token = "test-admin-token"

[agent]
trust_bundle_file = "{}"
tenant_id = "tenant-default"
environment_id = "env-default"
"#,
            missing.display()
        ));

        assert!(AdminConfig::load_from_path(&path).is_err());
        let _ = fs::remove_file(path);
    }

    // ── `[content]` 三件套 ────────────────────────────────────────────

    /// 把三份内容写进 temp 目录（与 `write_temp_config` 同目录），再用相对路径引用。
    fn config_with_content(catalog: &str, packs: &str, templates: &str) -> String {
        let catalog_file = write_temp_file(catalog);
        let packs_file = write_temp_file(packs);
        let templates_file = write_temp_file(templates);
        let rel = |path: &PathBuf| {
            path.file_name()
                .expect("name")
                .to_string_lossy()
                .to_string()
        };
        format!(
            "[content]\ncatalog_file = \"{}\"\npacks_file = \"{}\"\ntemplates_file = \"{}\"\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
            rel(&catalog_file),
            rel(&packs_file),
            rel(&templates_file),
        )
    }

    #[test]
    fn knowledge_signing_public_key_is_loaded_and_must_parse() {
        // 不配 → 不验签（现有部署不受影响）。
        let path = write_temp_config(&config_with_purpose(""));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        assert!(config.knowledge_signing_public_key.is_none());
        assert!(config.knowledge_signing_public_key_file.is_none());

        // 配了合法公钥 → 装载出**裸公钥**（验签用的那 32 字节）。
        let rng = ring_rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate key");
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse key");
        let raw = key_pair.public_key().as_ref().to_vec();
        let pem = crate::infra::ed25519_public_key_pem_for_tests(&raw);
        let pem_path = write_temp_file(&pem);
        let path = write_temp_config(&format!(
            "[knowledge]\nsigning_public_key_file = \"{}\"\n\n{}",
            pem_path.display(),
            config_with_purpose("")
        ));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        assert_eq!(
            config.knowledge_signing_public_key.as_deref(),
            Some(raw.as_slice())
        );
        assert_eq!(
            config.knowledge_signing_public_key_file.as_deref(),
            Some(pem_path.as_path())
        );

        // 配了个不是公钥的文件 → **拒绝启动**：它是信任锚，含糊地接受比验不了更糟。
        let bad_path = write_temp_file("not a pem");
        let path = write_temp_config(&format!(
            "[knowledge]\nsigning_public_key_file = \"{}\"\n\n{}",
            bad_path.display(),
            config_with_purpose("")
        ));
        let err = AdminConfig::load_from_path(&path).expect_err("must refuse");
        assert!(
            err.to_string().contains("knowledge signing public key"),
            "{err}"
        );
    }

    /// 启动期知识源（`[knowledge] source_dir`）：可选、相对配置目录绝对化、置空当没配。
    ///
    /// 刻意**不校验存在性**（配了读不到只告警回落），所以这里只验“值怎么落到 `AdminConfig`”，
    /// 不验目录在不在 —— 那一条由 `app::knowledge` 的用具管。
    #[test]
    fn knowledge_source_dir_is_optional_and_resolved_against_the_config_dir() {
        // 不配 → `None`（现有部署不受影响）。
        let path = write_temp_config(&config_with_purpose(""));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        assert!(config.knowledge_source_dir.is_none());

        // 配了**相对路径** → 相对配置目录绝对化。
        let path = write_temp_config(&format!(
            "[knowledge]\nsource_dir = \"knowledge/initial\"\n\n{}",
            config_with_purpose("")
        ));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        assert_eq!(
            config.knowledge_source_dir.as_deref(),
            Some(
                path.parent()
                    .expect("config dir")
                    .join("knowledge/initial")
                    .as_path()
            )
        );

        // 置空 = 当没配（而不是“空路径的目录”）。
        let path = write_temp_config(&format!(
            "[knowledge]\nsource_dir = \"\"\n\n{}",
            config_with_purpose("")
        ));
        let config = AdminConfig::load_from_path(&path).expect("blank source_dir loads as unset");
        assert!(config.knowledge_source_dir.is_none());
    }

    /// 知识包成熟度策略：缺省 `stable` + `unknown`（后者给没有该字段的旧包），
    /// 可收紧；发布通道名（`alpha` / `beta`）归一成规范值；写错值启动即拒。
    #[test]
    fn knowledge_allowed_maturity_defaults_and_rejects_typos() {
        let path = write_temp_config(&config_with_purpose(""));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        assert_eq!(
            config.knowledge_allowed_maturity,
            vec!["stable".to_string(), "unknown".to_string()]
        );

        let path = write_temp_config(&format!(
            "[knowledge]\nallowed_maturity = [\"stable\"]\n\n{}",
            config_with_purpose("")
        ));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        assert_eq!(
            config.knowledge_allowed_maturity,
            vec!["stable".to_string()]
        );

        // 通道名与规范名等价：`-alpha` 包自报 `experimental`，`-beta` 包自报 `preview`。
        let path = write_temp_config(&format!(
            "[knowledge]\nallowed_maturity = [\"stable\", \"beta\", \"alpha\"]\n\n{}",
            config_with_purpose("")
        ));
        let config = AdminConfig::load_from_path(&path).expect("channel names load");
        assert_eq!(
            config.knowledge_allowed_maturity,
            vec![
                "stable".to_string(),
                "preview".to_string(),
                "experimental".to_string()
            ]
        );

        // 别名与规范名同时出现时归一后去重（否则白名单里两个 `preview`）。
        let path = write_temp_config(&format!(
            "[knowledge]\nallowed_maturity = [\"beta\", \"preview\", \" experimental \"]\n\n{}",
            config_with_purpose("")
        ));
        let config = AdminConfig::load_from_path(&path).expect("aliases dedupe");
        assert_eq!(
            config.knowledge_allowed_maturity,
            vec!["preview".to_string(), "experimental".to_string()]
        );

        let path = write_temp_config(&format!(
            "[knowledge]\nallowed_maturity = [\"nightly\"]\n\n{}",
            config_with_purpose("")
        ));
        let err = AdminConfig::load_from_path(&path).expect_err("bogus value must be refused");
        assert!(err.to_string().contains("allowed_maturity"), "{err}");
    }

    #[test]
    fn content_files_are_none_when_unset_or_blank() {
        let unset = write_temp_config(&config_with_purpose(""));
        let config = AdminConfig::load_from_path(&unset).expect("config loads");
        assert_eq!(config.content_catalog_file, None);
        assert_eq!(config.content_packs_file, None);
        assert_eq!(config.content_templates_file, None);

        let blank = write_temp_config(
            "[content]\ncatalog_file = \"\"\npacks_file = \"\"\ntemplates_file = \"\"\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        );
        let config = AdminConfig::load_from_path(&blank).expect("blank content loads as unset");
        assert_eq!(config.content_catalog_file, None);
    }

    #[test]
    fn content_files_must_all_be_provided() {
        // 只给一份：内容集内部互相引用（模板 → 包 → 单元），缺一不可。
        let catalog_file = write_temp_file("catalog_version = 1\nunits = []\n");
        let body = format!(
            "[content]\ncatalog_file = \"{}\"\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
            catalog_file.file_name().expect("name").to_string_lossy(),
        );
        let path = write_temp_config(&body);
        let err = AdminConfig::load_from_path(&path).expect_err("partial content must be rejected");
        assert!(err.to_string().contains("同时提供"), "{err}");
    }

    #[test]
    fn content_files_are_validated_at_load() {
        // 三份都在，但内容不合法（这里 catalog 无单元）→ 启动就被拒，而不是静默不装载。
        let body = config_with_content("catalog_version = 1\nunits = []\n", "", "");
        let path = write_temp_config(&body);
        let err = AdminConfig::load_from_path(&path).expect_err("invalid content must be rejected");
        assert!(err.to_string().contains("content"), "{err}");
    }

    #[test]
    fn log_section_parses_and_absolutizes_file() {
        let path = write_temp_config(
            "[log]\nlevel = \"warn\"\nformat = \"json\"\nfile = \"logs/gateway.log\"\n\n[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        );
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert_eq!(config.log.level.as_deref(), Some("warn"));
        assert_eq!(config.log.format, wist_log::LogFormat::Json);
        let file = config.log.file.expect("log file resolved");
        assert!(
            file.is_absolute(),
            "log file should be absolutized: {file:?}"
        );
        assert!(file.ends_with("logs/gateway.log"), "{file:?}");
    }

    #[test]
    fn log_section_defaults_when_absent() {
        let path = write_temp_config(&config_with_purpose(""));
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert_eq!(config.log.level, None);
        assert_eq!(config.log.format, wist_log::LogFormat::Text);
        assert_eq!(config.log.file, None);
    }

    /// 接口层（pub）与主配置**段可以重合**（`[server]` / `[agent]`），各自的键各写各的。
    #[test]
    fn pub_overlay_merges_disjoint_keys_within_the_same_section() {
        let mut base: toml::Value =
            toml::from_str("[server]\nlisten_addr = \"0.0.0.0:3000\"\n").expect("base");
        let overlay: toml::Value =
            toml::from_str("[server]\npublic_base_url = \"https://gw.example\"\n").expect("pub");
        wist_config::merge_disjoint(&mut base, overlay, Path::new("wist-gateway-pub.toml"))
            .expect("merge");
        let server = base.get("server").expect("server table");
        assert_eq!(
            server.get("public_base_url").and_then(|v| v.as_str()),
            Some("https://gw.example")
        );
        assert_eq!(
            server.get("listen_addr").and_then(|v| v.as_str()),
            Some("0.0.0.0:3000"),
            "主配置的键不被接口层动到"
        );
    }

    /// 同一个键出现在两份里 —— 归属错乱，必须拒（“哪份说了算”不能靠加载顺序）。
    #[test]
    fn pub_overlay_rejects_a_key_defined_in_both_files() {
        let mut base: toml::Value = toml::from_str("[agent]\ntenant_id = \"t1\"\n").expect("base");
        let overlay: toml::Value = toml::from_str("[agent]\ntenant_id = \"t2\"\n").expect("pub");
        assert!(
            wist_config::merge_disjoint(&mut base, overlay, Path::new("wist-gateway-pub.toml"))
                .is_err(),
            "同一个键两处都写必须拒绝"
        );
    }

    /// 兄弟文件（`wist-gateway-pub.toml`）**存在才用**；不存在就回到单文件行为。
    #[test]
    fn pub_sibling_is_resolved_only_when_it_exists() {
        let dir = env::temp_dir().join(format!("wist-gateway-pub-{}", unique_suffix()));
        fs::create_dir_all(&dir).expect("create dir");
        let main = dir.join("wist-gateway.toml");
        assert_eq!(
            wist_config::resolve_overlay_path(&main, &LAYER),
            None,
            "兄弟文件不在就不用它"
        );
        let pub_path = dir.join("wist-gateway-pub.toml");
        fs::write(&pub_path, "[server]\n").expect("write pub");
        assert_eq!(
            wist_config::resolve_overlay_path(&main, &LAYER),
            Some(pub_path)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// 端到端：主配置（不含对外地址）+ 接口层（给对外地址与归属）→ 合并后可加载。
    #[test]
    fn pub_sibling_overlay_is_merged_into_the_loaded_config() {
        let dir = env::temp_dir().join(format!("wist-gateway-pub-{}", unique_suffix()));
        fs::create_dir_all(&dir).expect("create dir");
        let config_path = dir.join("wist-gateway.toml");
        fs::write(
            &config_path,
            r#"
[server]
listen_addr = "127.0.0.1:3000"
tls_cert_file = "admin-tls.crt.pem"
tls_key_file = "admin-tls.key.pem"
admin_api_token = "test-admin-token"

[agent]
trust_bundle_file = "trust-bundle.pem"
environment_id = "env-default"
"#,
        )
        .expect("write config");
        fs::write(dir.join("admin-tls.crt.pem"), "cert").expect("write cert");
        fs::write(dir.join("admin-tls.key.pem"), "key").expect("write key");
        fs::write(dir.join("trust-bundle.pem"), "bundle").expect("write bundle");
        // 接口层：**现场选择**（对外地址 / 归属）。
        fs::write(
            dir.join("wist-gateway-pub.toml"),
            "[server]\npublic_base_url = \"https://gw.example.com\"\n\n[agent]\ntenant_id = \"tenant-acme\"\n",
        )
        .expect("write pub");

        let config = AdminConfig::load_from_path(&config_path).expect("config loads");
        assert_eq!(config.public_base_url, "https://gw.example.com");
        assert_eq!(config.tenant_id, "tenant-acme", "接口层的键生效");
        let _ = fs::remove_dir_all(dir);
    }

    /// `[server] self_face_allow`：解析成网段（单地址 / CIDR），供环回面准入用。
    #[test]
    fn self_face_allow_parses_ips_and_cidrs() {
        let path = write_temp_config(
            "[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\n\
             admin_api_token = \"test-admin-token\"\n\
             self_face_allow = [\"172.17.0.1\", \"172.28.0.0/16\"]\n\n\
             [agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        );
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert_eq!(config.self_face_allow.len(), 2);
        // 单个地址 = /32：只命中它自己。
        assert!(config.self_face_allow[0].contains("172.17.0.1".parse().expect("ip")));
        assert!(!config.self_face_allow[0].contains("172.17.0.2".parse().expect("ip")));
        // CIDR：命中网段内。
        assert!(config.self_face_allow[1].contains("172.28.9.9".parse().expect("ip")));
    }

    /// 缺省（不写该项）= 空 —— 容器里靠自动认默认网关，不是配置错。
    #[test]
    fn self_face_allow_defaults_to_empty() {
        let path = write_temp_config(&config_with_purpose(""));
        let config = AdminConfig::load_from_path(&path).expect("config loads");
        assert!(config.self_face_allow.is_empty());
    }

    /// 形态不对 → **启动即拒**（而不是拖到第一个请求才爆），且报出是哪个字段。
    #[test]
    fn self_face_allow_rejects_a_bad_value() {
        let path = write_temp_config(
            "[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\n\
             admin_api_token = \"test-admin-token\"\n\
             self_face_allow = [\"not-an-ip\"]\n\n\
             [agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        );
        let err = AdminConfig::load_from_path(&path).expect_err("bad allow entry must be rejected");
        let text = err.to_string();
        assert!(text.contains("server.self_face_allow"), "{text}");
    }

    /// `0.0.0.0/0` = 「谁都放」：这几个面无鉴权，必须**拒启**（fail-closed），不能静默生效。
    #[test]
    fn self_face_allow_rejects_the_unbounded_net() {
        let path = write_temp_config(
            "[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\n\
             admin_api_token = \"test-admin-token\"\n\
             self_face_allow = [\"0.0.0.0/0\"]\n\n\
             [agent]\ntrust_bundle = \"internal-ca-stub\"\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n",
        );
        let err = AdminConfig::load_from_path(&path).expect_err("/0 must be rejected");
        let text = err.to_string();
        assert!(text.contains("server.self_face_allow"), "{text}");
        assert!(text.contains("/0"), "{text}");
    }

    fn write_temp_config(content: &str) -> PathBuf {
        let path = env::temp_dir().join(format!("wist-gateway-{}.toml", unique_suffix()));
        let tls_cert_path = path.with_extension("tls.crt.pem");
        let tls_key_path = path.with_extension("tls.key.pem");
        let bundle_path = path.with_extension("trust-bundle.pem");
        fs::write(&tls_cert_path, "cert").expect("write TLS cert");
        fs::write(&tls_key_path, "key").expect("write TLS key");
        fs::write(
            &bundle_path,
            "-----BEGIN CERTIFICATE-----\ntest-bundle\n-----END CERTIFICATE-----\n",
        )
        .expect("write trust bundle");
        // 信任锚只走文件：把内联 `trust_bundle = ...` 改写成 `trust_bundle_file = "<...>"`；
        // 原配置若没有锚字段，再注入一行（见下方 inject_agent_field）。
        let mut has_bundle = false;
        let content = content
            .lines()
            .map(|line| {
                let trimmed = line.trim_start();
                if trimmed.starts_with("trust_bundle =") {
                    has_bundle = true;
                    let indent = &line[..line.len() - trimmed.len()];
                    format!("{indent}trust_bundle_file = \"{}\"", bundle_path.display())
                } else {
                    if trimmed.starts_with("trust_bundle_file =") {
                        has_bundle = true;
                    }
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let content = if content.contains("tls_cert_file") {
            content
        } else {
            inject_server_field(
                &content,
                "tls_cert_file",
                &tls_cert_path.display().to_string(),
            )
        };
        let content = if content.contains("tls_key_file") {
            content
        } else {
            inject_server_field(
                &content,
                "tls_key_file",
                &tls_key_path.display().to_string(),
            )
        };
        let content = if has_bundle {
            content
        } else {
            inject_agent_field(
                &content,
                "trust_bundle_file",
                &bundle_path.display().to_string(),
            )
        };
        fs::write(&path, content).expect("write config");
        path
    }

    fn inject_server_field(content: &str, key: &str, value: &str) -> String {
        let mut output = Vec::new();
        let mut inserted = false;
        for line in content.lines() {
            output.push(line.to_string());
            if !inserted && line.trim() == "[server]" {
                output.push(format!("{key} = \"{value}\""));
                inserted = true;
            }
        }
        assert!(inserted, "test config must include [server]");
        format!("{}\n", output.join("\n"))
    }

    fn inject_agent_field(content: &str, key: &str, value: &str) -> String {
        let mut output = Vec::new();
        let mut inserted = false;
        for line in content.lines() {
            output.push(line.to_string());
            if !inserted && line.trim() == "[agent]" {
                output.push(format!("{key} = \"{value}\""));
                inserted = true;
            }
        }
        assert!(inserted, "test config must include [agent]");
        format!("{}\n", output.join("\n"))
    }

    fn write_temp_file(content: &str) -> PathBuf {
        let path = env::temp_dir().join(format!("warp-insight-agent-package-{}", unique_suffix()));
        fs::write(&path, content).expect("write file");
        path
    }

    fn unique_suffix() -> u128 {
        // 加一个自增序号：只用纳秒时，并行跑的测试有几率拿到同一个后缀从而互相覆写
        // 临时配置文件（曾表现为「不存在的策略表竟然装载成功」这种偶发失败）。
        // `src/api/tests.rs` 的同名函数早就踩过并这么修了，这里补上。
        static NEXT_SUFFIX: AtomicU64 = AtomicU64::new(1);
        let seq = NEXT_SUFFIX.fetch_add(1, Ordering::Relaxed) as u128;
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos()
            + seq
    }

    /// 只给一半的 agent CA 是配置错误：宁可起不来，也不静默降级成「没有 mTLS」。
    #[test]
    fn agent_ca_requires_certificate_and_key_together() {
        let (ca_cert_name, _) = write_agent_ca_files();
        let only_cert = write_temp_config(&agent_config_toml(&format!(
            "ca_cert_file = \"{ca_cert_name}\"\n"
        )));
        let err = AdminConfig::load_from_path(&only_cert).expect_err("cert without key");
        assert!(err.to_string().contains("ca_key_file"), "{err}");
        let _ = fs::remove_file(only_cert);

        let (_, ca_key_name) = write_agent_ca_files();
        let only_key = write_temp_config(&agent_config_toml(&format!(
            "ca_key_file = \"{ca_key_name}\"\n"
        )));
        let err = AdminConfig::load_from_path(&only_key).expect_err("key without cert");
        assert!(err.to_string().contains("ca_cert_file"), "{err}");
        let _ = fs::remove_file(only_key);
    }

    /// 文件不是可解析的 CA 时，配置加载就应失败（fail fast），而不是等签发/握手才炸。
    #[test]
    fn agent_ca_with_unparsable_certificate_fails_at_load() {
        let cert = write_temp_file("not a certificate");
        let key = write_temp_file("not a key");
        let path = write_temp_config(&agent_config_toml(&format!(
            "ca_cert_file = \"{}\"\nca_key_file = \"{}\"\n",
            file_name(&cert),
            file_name(&key),
        )));
        let err = AdminConfig::load_from_path(&path).expect_err("unparsable CA");
        assert!(err.to_string().contains("agent CA certificate"), "{err}");
        let _ = fs::remove_file(path);
    }

    /// 两个都不给 = 关闭 mTLS 签发（双轨期），且签发有效期缺省 37 天（= 保底 30 + 提前 7）。
    #[test]
    fn agent_ca_absent_disables_mtls_and_defaults_ttl_to_37_days() {
        let path = write_temp_config(&agent_config_toml(""));
        let config = AdminConfig::load_from_path(&path).expect("config loads");

        assert!(config.agent_ca_cert_file.is_none());
        assert!(config.agent_ca_key_file.is_none());
        assert_eq!(
            config.client_cert_ttl_seconds,
            crate::infra::agent_ca::DEFAULT_CLIENT_CERT_TTL_SECONDS
        );
        assert_eq!(config.client_cert_ttl_seconds, 37 * 24 * 60 * 60);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn agent_ca_paths_are_absolutized_and_ttl_override_is_honored() {
        let (ca_cert_name, ca_key_name) = write_agent_ca_files();
        let path = write_temp_config(&agent_config_toml(&format!(
            "ca_cert_file = \"{ca_cert_name}\"\nca_key_file = \"{ca_key_name}\"\nclient_cert_ttl_seconds = 1000\n",
        )));
        let config = AdminConfig::load_from_path(&path).expect("config loads");

        assert_eq!(
            config.agent_ca_cert_file,
            Some(env::temp_dir().join(&ca_cert_name))
        );
        assert_eq!(
            config.agent_ca_key_file,
            Some(env::temp_dir().join(&ca_key_name))
        );
        assert_eq!(config.client_cert_ttl_seconds, 1000);
        assert!(config.agent_ca_files().is_some(), "both paths = mTLS on");
        let _ = fs::remove_file(path);
    }

    /// 一份可用的 agent CA（证书 + 私钥）PEM，落到临时目录，返回**文件名**（相对临时目录）。
    fn write_agent_ca_files() -> (String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Wist Test Agent CA");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let key = KeyPair::generate().expect("ca key");
        let certificate = params.self_signed(&key).expect("ca cert");
        let cert_path = write_temp_file(&certificate.pem());
        let key_path = write_temp_file(&key.serialize_pem());
        (file_name(&cert_path), file_name(&key_path))
    }

    #[test]
    fn hub_config_is_loaded_and_requires_base_url_and_token_together() {
        // 缺省：未接入 Hub。
        let path = write_temp_config(&config_with_purpose(""));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        assert!(config.hub.is_none());

        // base_url + token 成对 → 装载，并归一尾部斜杠 / 解析相对 ca_file。
        let path = write_temp_config(&format!(
            "[hub]\nbase_url = \"https://hub.example:19445/\"\ntoken = \"wcr_test\"\nca_file = \"ca/hub.pem\"\n\n{}",
            config_with_purpose("")
        ));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        let hub = config.hub.expect("hub configured");
        assert_eq!(hub.base_url, "https://hub.example:19445");
        assert_eq!(hub.token, "wcr_test");
        assert!(
            hub.ca_file
                .as_deref()
                .is_some_and(|file| file.ends_with("ca/hub.pem")),
            "ca_file should resolve relative to config dir: {:?}",
            hub.ca_file
        );
        assert!(!hub.insecure_skip_tls_verify);

        // 只有 base_url（token 留空提供给页面按请求输入）→ 装载成功，token 为空。
        let path = write_temp_config(&format!(
            "[hub]\nbase_url = \"https://hub.example/\"\n\n{}",
            config_with_purpose("")
        ));
        let config = AdminConfig::load_from_path(&path).expect("base_url without token");
        let hub = config.hub.expect("hub configured");
        assert_eq!(hub.base_url, "https://hub.example");
        assert!(hub.token.is_empty());

        // 只写 token 没有 base_url → 拒启。
        let path = write_temp_config(&format!(
            "[hub]\ntoken = \"wcr_test\"\n\n{}",
            config_with_purpose("")
        ));
        let err = AdminConfig::load_from_path(&path).expect_err("missing base_url");
        assert!(err.to_string().contains("hub.base_url"), "{err}");

        // ca_file 与 insecure_skip_tls_verify 互斥。
        let path = write_temp_config(&format!(
            "[hub]\nbase_url = \"https://hub.example\"\ntoken = \"wcr_test\"\nca_file = \"ca/hub.pem\"\ninsecure_skip_tls_verify = true\n\n{}",
            config_with_purpose("")
        ));
        let err = AdminConfig::load_from_path(&path).expect_err("mutually exclusive");
        assert!(err.to_string().contains("mutually exclusive"), "{err}");

        // base_url 带 query / fragment → 拒启。
        let path = write_temp_config(&format!(
            "[hub]\nbase_url = \"https://hub.example/?x=1\"\ntoken = \"wcr_test\"\n\n{}",
            config_with_purpose("")
        ));
        let err = AdminConfig::load_from_path(&path).expect_err("query not allowed");
        assert!(err.to_string().contains("hub.base_url"), "{err}");
    }

    #[test]
    fn baseline_vendor_fetch_defaults_to_false_and_can_be_enabled() {
        // 缺省：不拉取 vendor installer（现有部署不受影响）。
        let path = write_temp_config(&config_with_purpose(""));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        assert!(!config.baseline_allow_vendor_installer_fetch);

        // 显式开启 → 装载成功。
        let path = write_temp_config(&format!(
            "[baseline]\nallow_vendor_installer_fetch = true\n\n{}",
            config_with_purpose("")
        ));
        let config = AdminConfig::load_from_path(&path).expect("load config");
        assert!(config.baseline_allow_vendor_installer_fetch);
    }

    fn file_name(path: &Path) -> String {
        path.file_name()
            .expect("file name")
            .to_string_lossy()
            .to_string()
    }

    /// 最小的可加载配置：`[server]` + `[agent]`，其余交给 `write_temp_config` 注入。
    fn agent_config_toml(extra_agent_lines: &str) -> String {
        format!(
            "[server]\nlisten_addr = \"127.0.0.1:3000\"\npublic_base_url = \"https://127.0.0.1:3000\"\nadmin_api_token = \"test-admin-token\"\n\n[agent]\ntenant_id = \"tenant-default\"\nenvironment_id = \"env-default\"\n{extra_agent_lines}",
        )
    }
}
