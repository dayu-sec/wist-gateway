// @jumo generated
// @jumo hash=40af1338bd7dce38

pub mod global_service;
pub use global_service::*;

// NOTE(hand-added): `app` / `role` 的推断注册表（策展数据）与推断逻辑。
// 只接受高置信度证据（服务管理器单元 / 容器名），命不中注册表就留空。
// 重新生成控制面代码时需回补本模块。
pub mod metrics_registry;

// NOTE(hand-added): 选择类 label 的生效值合并（部署默认 ∪ 推断 ∪ 手工覆盖）。
// 三层里只有最后一层是数据库里人写的；合并留在读路径，避免“库里的旧值 vs 新配置”分不清。
// 重新生成控制面代码时需回补本模块。
pub mod flow_interface;
pub mod metrics_labels;

// NOTE(hand-added): 用途推断（按规则表从事实摘要算建议）。对应 jumo 模型
// Control.Agent.Purpose 的 IngestAgentFactSummaryFlow 里那一步 InferPurpose；
// 规则表是策展数据，只读不内嵌。重新生成控制面代码时需回补本模块。
pub mod purpose;

// NOTE(hand-added): 发现方向策略表（策展数据）。网关装载并校验后通过控制面下发给
// agentd；与 purpose 同类 —— 模型留结构、值留 content/。重新生成控制面代码时需回补本模块。
pub mod discovery_policy;

// NOTE(hand-added): 知识库内容的装载与持有（采集目录三件套 + 用途规则 + 发现策略；
// 管理面登记生效包，运行时切换）。重生成控制面代码时需回补本模块。
pub mod knowledge;

// NOTE(hand-added): 端点安全基线内容包（B2：录入/验签/校验/存储/激活）。
// 设计见 wist-agentd docs/design/endpoint-security-baseline-design.md；
// 重新生成控制面代码时需回补本模块。
pub mod baseline;

/// 导出器运行参数表（知识库 `exporters.toml`）：二进制搜索目录 + 周期 / 超时。
///
/// 与 `discovery_policy` 同一姿态：**结构 + 校验在网关，值在知识库**；
/// 不同点是它允许“可选”（旧包没有这个文件时回落到 agentd 内置表）。
pub mod exporter_policy;

/// Agent 面向的知识库模式表（`server-software.toml` / `security-libraries.toml` /
/// `governed-software.toml`）：统一加载、校验与下发。
pub mod pattern_tables;

/// 弱口令字典（独立字典库 `wist-weak-passwords`）：`weak-passwords` 调查经 `:poll` 下发。
pub mod weak_password_dictionary;

/// 采集敏感度策略表（知识库 `sensitivity-policy.toml`，D9）：两维 → 策略档/参数基线。
/// 与 `exporter_policy` 同一姿态：可选、只读、随知识库包按 `catalog_version` 生效。
pub mod sensitivity;

/// 服务类型 → 采集面投影（D4，来源 wist-software-kb profile，随知识库包发布）。
pub mod service_faces;

// NOTE(hand-added): 采集内容目录（catalog / packs / templates）的装载、校验与
// 「按面展开」。对应模型 Control.Agent.Content；与 purpose/discovery_policy 同类，
// 值留 content/、只读不内嵌。重新生成控制面代码时需回补本模块。
pub mod content;

// NOTE(hand-added): 工作授权（模型 Control.Agent.Work）的校验与状态机：
// 面就绪度闸门、spec 由目录展开/逐条校验、暂停与恢复的边界。
// 重新生成控制面代码时需回补本模块。
pub mod work;

// NOTE(hand-added): 日志源定位的纯逻辑（路径规范化 / roots 判定 / 按实例展开）。
// 管理 API、目录装载期与派活物化三处共用一个口径 —— 它是安全边界，不允许各写一套。
// 重生成控制面代码时需回补本模块。
pub mod log_source;

// NOTE(hand-added): agentd 版本比较（知识库可声明「最低 agentd 版本」）。
// 只比不推：版本号回答不了“这一版在**这个环境**里真能不能采”（那是 logs_capabilities 的事），
// 但能回答“这台机器是不是旧到连该能力都没有”。重生成控制面代码时需回补本模块。
pub mod agent_version;

// NOTE(hand-added): 关键服务链路第一段 —— DSNAP 文件订阅（只读最新文件、按 agent 归并）。
// 判定与授权在后续阶段，见 `docs/design/key-service-collection.md`。
// 重新生成控制面代码时需回补本模块。
pub mod key_service;

// NOTE(hand-added): 灰度发布计划（模型 Control.Rollout）的校验与物化：
// 推进闸门、target → OneShotWork 的物化、结果 → 条目的折算。与 Control.Agent.Work 分离，
// 物化时才落到一次性工作。重新生成控制面代码时需回补本模块。
pub mod rollout;
