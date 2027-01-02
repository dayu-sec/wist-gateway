# 更新日志

本文件记录 `wist-gateway` 的所有重要变更。格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [0.105.0-beta] - 2027-01-02

与 `0.105.0-alpha` 内容相同，推进到 beta 通道（代码与制品内容无变化）。

## [0.105.0-alpha] - 2027-01-02

### 新增

- 新增 gateway-plane 环回端点 `POST /api/v1/gateway/agents/{agent_id}/fact-refresh`：
  接受中心铸的 `command_id` / `requested_by`，复用 agentd 既有的 `refresh_facts`
  命令入队（202 回执）；用于中心「发现快照（立即重采）」指令
  （`gateway.agent-fact-refresh`，经 `wist-gwlinkd` ≥ 0.38.0 转发）。
- 新增错误码 `fact_refresh_bad_params`（非法 `command_id`）。

## [0.104.1-alpha] - 2027-01-01

### 修正

- `GET /api/v1/admin/discovery/snapshot` 的每台机器新增 `registered`：区分仍在注册表的
  Agent 与只剩历史设置行的 `agent_id`（已删除/重建换 id），前端据此跳过无效的
  `refresh_facts` 触发并避免把 404 `agent_not_found` 误报成“网关旧构建”。

## [0.104.0-alpha] - 2027-01-01

### 新增

- 知识库模式表下发支持 `server-software.toml` v4 **产品层**：装载与校验 `products[]`
  （产品 id / 分类 / 名称 / 匹配 pattern，可选 `canonical`），并随 `server_software`
  表下发，同时从产品派生扁平 `categories` 兼容旧 agentd；旧 `[[category]]` 格式仍支持。

## [0.103.1-alpha] - 2026-12-31

### 修正

- 代理维护（维护员）模式放开「发现快照」只读：`GET /api/v1/admin/discovery/snapshot`
  不再返回 `403 admin_role_required`；全局与单机覆盖的写入（POST/DELETE）仍为管理员专属。
- 代理维护模式放开安装码端点（非 `/api/v1/admin/**`）：
  `GET /api/v1/agent/install-code`、`POST /api/v1/agent/install-code/batch`、
  `POST /api/v1/agent/install-code/batch/revoke`，「安装 Agent」页可正常签发/作废安装码；
  其它 `/api/v1/agent/**` 仍默认拒绝。

## [0.103.0-alpha] - 2026-12-30

### 新增

- 新增部署模式配置 `[deployment] mode = "self" | "platform"`（缺省 `self`，
  非法值启动即拒），启动日志输出 `event=DeploymentMode mode=...`。
- 公开版本接口 `GET /api/v1/version` 与环回自述面 `GET /api/v1/gateway/self-state`
  返回 `deployment_mode`，供网关控制台展示与中心发布 infra 时按模式匹配。

## [0.102.0-alpha] - 2026-12-30

### 变更

- 日志采集恢复「配置即授权」：`/custom-log-sources` 写入/删除即同步物化/刷新/撤销
  `ApplicationLog` 常驻工作（不再要求先到工作页手工授权）；有知识库与事实时同时刷新选中依据。
- 自定义文件指标从临时 `CustomMetrics` 对齐为正式采集面 `ApplicationMetrics`：
  `/file-metric-sources` 写入/删除物化该面常驻工作（单元 `file-metrics-<source_id>`），
  支持标准授权入口重复授权；旧 `CustomMetrics` 工作在下一次写入时自动迁移。

### 修复

- `/api/v1/agent/initial-config` 的 `instance_name` 不再只由安装码派生：同一张批量安装码
  下发多台主机时，第 2 台起会因同名生成相同 `agent_id` 被 `duplicate_agent_registration` 拒掉。
  现每次下发都带随机后缀，仍保证克隆机（共享 machine-id）也能各自成号。

## [0.101.2-alpha] - 2026-12-30

### 新增

- 管理面新增批量强制续期客户端证书 `POST /api/v1/admin/agents/credentials:refresh`
  （同 0.101.1：逐台排 `refresh(credentials)` 命令，用于存量 leaf-only 证书补链 / 强制轮换）。

### 修复

- 知识库目录版本相关用例改用运行时读取的 `catalog_version`（不再写死 45），
  修复跨仓 `wist-knowledge@alpha` 目录抬到 46 时的发布门禁误报
  （`sensitivity` / `service_faces`）。

## [0.101.1-alpha] - 2026-12-30

### 新增

- 管理面新增批量强制续期客户端证书：`POST /api/v1/admin/agents/credentials:refresh`，
  请求体 `{"agent_ids":[…]}`（必填、非空、自动去重；先全部校验存在性再排队，
  任一台不存在整体 404 且不排任何命令）→ 逐台排 `kind=refresh, what=["credentials"]` 命令，
  agentd 走 forced 续期（不看剩余有效期），网关按 `[agent].ca_chain_file` 给新证书拼中间链。
  用于存量 leaf-only 证书批量补链 / 强制轮换（不再逐台 ssh）。

## [0.101.0-alpha] - 2026-12-29

### 新增

- 新增 `POST /api/v1/agent/knowledge-tables:poll`：一次下发全部 agent 面向知识库模式表
  （`server_software` / `security_libraries` / `governed_software`，来自知识库
  `server-software.toml` / `security-libraries.toml` / `governed-software.toml`）。
- 新增 `app/pattern_tables.rs` 统一模式表装载、严格字段校验与序列化（各表共享版本 +
  分类 + 条目形态，`server_software` 另带 `exclude`；按 spec 区分 `patterns` / `stems`）。
  单张表缺失或损坏不阻塞其它表/整包；知识库空载返回 200 + `tables: {}`，旧网关 404 时
  agentd 回落内置最小集。
- 新增错误码 `invalid_knowledge_tables_poll`；补充装载、校验、路由身份/参数与空载集成测试。

## [0.100.1-alpha] - 2026-12-29

### 改进

- 安装包历史列表不再逐包读取归档：录入包时把包内 `compat.json` 落库到
  `agent_install_package_history.compat_manifest`（新增迁移
  `0061_agent_install_package_compat_manifest.sql`），
  `GET /api/v1/admin/agent/install-packages` 直接查库出兼容性报告。修复「新建升级计划」页
  长时间卡在「正在读取可用版本…」：此前每次请求都要把每条历史包整读一遍（现场 100+ 个
  ~15 MB 的包是 GB 级 I/O）。升级前的旧行仍回退读包并懒回填，网关启动时后台预回填一次。
- 按版本升级派活（`dispatch_spec_for`）优先用落库的兼容声明，旧行回落到带缓存的读包，
  不再每派一台就把 15 MB 的包归档整读一遍。
- 新增回归测试：落库声明在包副本缺失时仍能给出兼容性结论、旧行懒回填与启动后台回填幂等、
  新旧行混排对齐、无 `compat.json` 记为确认无声明、派活对落库/旧行不兼容声明的拦截。

## [0.100.0-alpha] - 2026-12-28

### 新增

- 暴露面调查命令透传 `lighthouses[].network`（灯塔侧网段 CIDR）并校验其合法性；
  旧命令不带该字段时保持兼容，报告与 Atlas 可显示「灯塔侧网段 → 本机观测源 IP」。

## [0.99.1-alpha] - 2026-12-27

### 修复

- 弱口令字典包解析增加 tar 成员大小上限：`weak-passwords.txt` 按 `MAX_BYTES`、`manifest.json` 按
  64 KiB 校验，超限直接拒绝，避免畸形包在解压前把超大文件读进内存。

## [0.99.0-alpha] - 2026-12-27

### 新增

- 办公灯塔运行态开关：新增 `GET/PUT /api/v1/admin/light/settings`（管理面 singletons 设置，
  默认开启）；网关自述面带出 `light_enabled`，gwlinkd 上报中心后，中心据此入队/拒绝灯塔拉取，
  切换无需重启服务。
- 暴露面网络暴露等级扩充到 `0..=4`（2 开发网 / 3 生产网 / 4 机密网）：`PUT /api/v1/admin/exposure/settings`
  接受 0..4，越界仍返回 `400 exposure_settings_invalid`；新增迁移 `0060_exposure_network_level_4.sql`
  重建设置表 CHECK 约束并保留已有行。

### 变更

- 暴露面等级错误提示同步为 `0 (internet) / 1 (office) / 2 (dev) / 3 (prod) / 4 (classified)`。

## [0.98.0-alpha] - 2026-12-27

### 变更

- `POST /api/v1/agent/weak-password-dictionary:poll` 响应新增可选 `version`（取自当前生效字典的
  `current.json`，旧数据缺失时省略）；`unchanged=true` 时也返回 `version`，让 agentd 把独立字典库
  制品版本透传到报告 `weak-passwords.dictionary` 行。版本号统一去空白（空白视为缺失），
  旧版无 `version` 的 `current.json` 仍可下发（响应省略 `version`）；golden 夹具与集成测试同步。

## [0.97.0-alpha] - 2026-12-26

### 新增

- 弱口令字典（独立字典库 `wist-weak-passwords`）两个端点：
  `POST /api/v1/gateway/weak-password-dictionary`（环回，gwlinkd 交付）：校验制品摘要、从 tar.gz
  取 `weak-passwords.txt`、解析后落 `<state>/weak-password-dictionary/<sha256>.txt` + `current.json`
  成为当前生效字典；`POST /api/v1/agent/weak-password-dictionary:poll`（agent mTLS 认证）：把当前
  生效字典按 sha256 判新旧下发给 agentd（带 `known_sha256` 且一致时不带正文；没有字典时
  `available=false`）。响应带 `schema=wist.weak_password_dictionary/v1`。
- 暴露面网络暴露等级管理面设置：`GET/PUT/DELETE /api/v1/admin/exposure/settings`
  （`PUT {network_level: 0..3}` 落单例表 `exposure_settings`，越界 `400 exposure_settings_invalid`；
  `DELETE` 清除设置回到未设置；不落部署配置、保存后无需重启；维护员只读、写入需管理员令牌）。
  发起 `exposure` 调查时读取当前设置并向窄参数注入 `network_exposure_level`（仅 `exposure`、
  调用方 `deny_unknown_fields` 不能自报；读设置失败告警并按未设置处理）；agentd 据此在报告
  `exposure.reachability` 上写 `network_exposure_level` 与声明映射的 `threat_level`
  （0 high / 1 medium / 2 low / 3 none / 未设置 unknown）。e2e 已验证设 1 → `medium`、
  清除后 → `unknown`。
- 办公灯塔（`wist-light-ctrl`）只读探测记录代理：`GET /api/v1/admin/light/probe-records?limit=`
  （admin bearer 鉴权；出站带网关自己的 admin token，不回传调用方；上游 19501 明文内部监听；
  `Cache-Control: no-store`；未配置 `[light].probe_records_url` 回 503；limit 默认 50、夹紧
  1..=200，上游错误细节仅记日志）。
- `[light]` 配置段：`probe_records_url`（缺省 = 未集成办公灯塔）；出站令牌复用
  `server.admin_api_token`（`RedactedToken`，Debug 脱敏）。
- 调查下发透传暴露面灯塔通道字段：`probe_token` / `probe_id` / `lighthouses[]`（仅 `exposure`
  题面；逐项规范化只保留契约内字段并校验长度 / `ca_pem` 上限；非 exposure 携带直接拒绝）到
  `gateway.agent-investigate` 参数中并发给 agentd。

### 测试

- 新增暴露面等级设置 API 测试：未设置 / 保存 / 越界 400 / 非法类型 422 / DELETE 清除 /
  未认证 401 / 设置与清除实际影响 `exposure` 调查下发参数（其他题不带、调用方自报 422）；dev 实测
  设置 1 → `threat_level = medium`、清除后 → `unknown`（不重启网关）。
- 新增 `exposure` 注入与非 exposure / 未设置不注入、非 JSON 参数原样返回单测。
- 新增探测记录代理（鉴权 / `no-store` / limit 夹紧 / 未配置 503）、灯塔通道字段透传与非法题目 /
  字段拒绝 / 未知字段剥离测试。

## [0.96.2-alpha] - 2026-12-24

**修复代理维护（维护员）场景下的授权操作与维护码错误提示。**

### 修正

- 代理维护时开放授权页的日常运维能力：调查授权（`PUT/DELETE …/investigations/grant`）与
  处置授权单（`GET/PUT/DELETE …/response-grant`，含撤销）对维护员放行，不再返回
  `403 admin_role_required`；授权端点以外的 `DELETE` 仍为管理员专属。
- 维护授权码过期或被撤销时返回明确的 `401 admin_credential_expired` /
  `admin_credential_revoked`（`Cache-Control: no-store`），且在校验凭据后先于限流判定，
  不再累计失败或被 429 覆盖。

## [0.96.1-alpha] - 2026-12-23

**对齐 `wist-knowledge@alpha` 的 catalog 45（修复发布门禁）。**

### 修正

- 已装载 `sensitivity-policy.toml` / `service-faces.toml` 的 `catalog_version` 断言同步到 45。

## [0.96.0-alpha] - 2026-12-23

**维护授权码（`wmg_…`）与两种角色（管理员 / 维护员）。**

### 新增

- `POST/GET /api/v1/admin/maintenance-grants` 与
  `POST /api/v1/admin/maintenance-grants/{grant_id}/revoke`：网关本地签发有时效（60s–90d）、
  可撤销的维护授权码（`wmg_…`，只落 sha256，受众 `wist-gateway`）。
- 管理面鉴权区分 **admin**（`admin_api_token`）与 **maintenance**（维护码）：维护员可访问控制台维护面，
  访问管理员专属路径/方法返回 `403 admin_role_required`（凭据管理、接入券、approver 密钥、
  key-services grants、DELETE、环回面等一律拒绝；安装策略 / 上联 / 发现等配置只读）。
- 维护码签发 / 撤销写审计日志，首次使用记 `event=MaintenanceGrantFirstUsed` 并落盘已用 id；
  请求级 actor（`admin:<指纹>` / `maintenance:<id>:<subject>`）写入审计字段。
- 维护码与管理员 token 分桶限流；经中心代理（本机 host peer）携带 `x-wist-proxy-client` 时按身份分桶。

### 变更

- 维护授权接口响应（含鉴权失败 / 未找到）与角色拒绝响应统一 `Cache-Control: no-store`。
- 依赖 `wist-auth` 升级到 0.4（credential 特性）。

### 修正

- 维护员路径校验改为逐段 percent-decode 后匹配，封堵 `%2e%2e` / `%2f` / 编码管理员路径绕过。

### 测试

- 角色边界集成测试 `maintenance_role_is_scoped_and_admin_role_is_full`、`maintenance_grant_responses_are_no_store`；
- 维护码持久化（重开仍校验 / 已用 id 落盘）、错误受众、空 subject、列表与撤销、TTL 下限；
- 维护员编码穿越与路径矩阵单测；限流分桶测试。

## [0.95.0-alpha] - 2026-12-21

**Windows 安全审计事件的来源过滤与单元版本门控。**

### 新增

- 知识库单元来源支持 `event_filter`（`include_event_ids` / `exclude_event_ids`），
  物化 `WorkSpec` 时原样传给 agentd；
- 单元支持 `max_agentd_version`：旧全量单元可只服务旧 agent，新基线单元用
  `min_agentd_version` 只服务新 agent；
- 新增预检原因 `agent_too_new`（旧单元与新 agent 不匹配）。

### 配套

- 要求知识库 `>=0.26.0` / `wist-contracts >=0.24.1`；
- 新 agent 的 Windows 基线不再默认全量采 Security / System / Application，
  改由按面拆分、带 Event ID 来源参数的单元采集。

## [0.94.0-alpha] - 2026-12-21

**Windows 主机指标：网关读出 `system_cpu_usage_ratio`（`cpu_usage_percent`）；安装名/目录统一为 `Wist Agent` / `WistAgent`。**

### 新增

- `GET /api/v1/admin/agents/{agent_id}/host-metrics` 与 `/api/v1/admin/agents/host-metrics` 追加
  `cpu_usage_percent`（0–100，由 `system_cpu_usage_ratio` × 100）；详情补 `history.cpu_usage_percent` 序列。
  Windows 不产出负载均值（`system_load_average_*`），页面改用它展示 CPU。
- 列表摘要白名单加入 `system_cpu_usage_ratio`。

### 变更

- Windows 安装脚本默认目录 `C:\Program Files\Wist\WistAgent`（原 `WARP Agent`），
  `docs/design/windows-agent-install.md` 同步。

### 修正

- 知识库 `catalog_version` 43 → 44：`sensitivity-policy.toml` / `service-faces.toml` 的已装载版本断言同步到 44。
- `query_all_host_metrics` 的逐序列合并抽成纯函数 `merge_summary_series`，补单测（百分比换算、身份 join、
  未注册 agent 过滤）。

### 测试

- `cargo test --lib`：`build_metrics_reads_cpu_usage_ratio_as_percent`、
  `summary_merge_reads_cpu_usage_ratio_as_percent`、白名单断言 `system_cpu_usage_ratio`。

## [0.93.0-alpha] - 2026-12-20

**Windows 机器的远程安装路径：`install.ps1` + `windows_install_code` + zip 安装包解析。**

### 新增

- `GET /api/v1/agent/install/{platform}/install.ps1`：Windows（`x86_64-pc-windows-msvc`）安装脚本；
  平台白名单加入 Windows（`.sh` 路径拒绝 Windows），approver（`wist-approve`）仍只支持 Linux/macOS 三平台。
- 安装码响应追加 `windows_install_code`（单次 + 批量；`AgentInstallCode` jumo 模型不变，从
  `bootstrap_bundle.platforms` 的 Windows 条目重渲染脚本并钉脚本 sha256；`control_endpoint` 与签发同源）。
  没录 Windows 包时给 PowerShell「去哪补包」提示（不下载、不改动）。
- 网关读取 zip 安装包：顶层目录名 → 版本/target-triple、`compat.json` 参与 `requires` 兼容性检查
  （新增 `zip` 依赖）；zip 条目支持 `/` 与 `\` 分隔。
- `install.ps1`：平台校验（AMD64）、UAC 自提权（token / 布局 / 跳过托管参数随 UAC 传递）、内嵌 CA +
  `curl.exe --ssl-no-revoke` 下载 zip / 初始配置、sha256 校验、停旧服务、三件 exe 安装到
  `C:\Program Files\Wist\WARP Agent`（与 MSI 同布局）、`icacls` 收紧配置 ACL、
  `enroll --token` + `service install --force`；支持重装（`enroll --force`）与
  `WIST_AGENTD_SERVICE=0` / `-SkipService`（保留已有服务注册）。安装命令里的 URL / 摘要按 PowerShell
  单引号规则转义。
- 文档：`docs/design/windows-agent-install.md`；配套安装页 / 安装包录入页的 Windows 改动在
  `wist-gateway-web`。

### 测试

- 11 个 Windows 安装相关单测通过：脚本摘要与服务端字节一致（含 UTF-8 BOM、`--ssl-no-revoke`）、
  无包 503 / 错配路径 404、`install.ps1` URL 后缀、`control_endpoint` 固定、PowerShell 单引号转义、
  zip 身份 + compat（含反斜杠）、approver 隔离、GitHub release 资产解析 Windows zip、
  提权参数 / 服务保留回归守卫。
- 本机模拟 HTTPS 网关 + 自签 CA 演练 `install.ps1`（非管理员、`-SkipService`；环境变量与显式参数
  两种入口）：下载 → 验摘要 → 解包 → 安装三件 exe → `version` 自检 → 写初始配置全部通过。
- 真实网关 `enroll` 与 SCM 服务注册仍待在管理员 Windows 主机上现场验收。

## [0.92.0-alpha] - 2026-12-20

**依赖升级：`wist-contracts 0.24`（Windows Sysmon 流记录与 `SysmonFlow` 来源）。**

### 变更

- `wist-contracts` 0.23 → **0.24**、`wist-api` 0.23 → **0.24**、`wist-validate` 0.22 → **0.23**、
  `wist-metrics` 0.31 → **0.32**。
- 网关源码无逻辑改动：来源 kind 闭集与内容形态**由契约派生**
  （`is_known_source_kind` = `CollectionSourceKind::parse`），`SysmonFlow` / `FlowRecords` 自动被识别；
  `NetworkFlow` 家族已在词表里。

### 兼容性

- **破坏性**（0.x 次版本）：需要 `wist-knowledge` 的配套包（`windows-flow` + `windows-sysmon-flow` 单元）；
  旧知识包可继续加载（新增 kind 不影响旧包）。旧网关（< 0.92.0）会把含 `SysmonFlow` 的包整包拒绝。

## [0.91.1-alpha] - 2026-12-20

**采集日志记录的来源（family / unit）口径同步。**

### 变更

- `AgentLogRecord` 注释同步 P1 契约口径：`family` / `unit` 按采集产物必填处理，
  空串只可能来自旧落盘记录（`#[serde(default)]` 兼容读取）。
- 依赖锁同步 `wist-contracts 0.23.1`（旧报文仍兼容读取）。

## [0.91.0-alpha] - 2026-12-20

**目录更新时，已删除采集面的旧常驻工作自动退场。**

### 新增

- `POST /api/v1/admin/knowledge/locks:reconcile` 新增 `retired` 分类：当前生效目录里已删除的采集面，
  其旧常驻工作不再落入 `failed`，而是归类为 `retired`；预演只报告，应用时自动置为 `revoked`
  并 bump 授权序号（Agent 下次拉取快照即停止）。
- 对齐结果新增 `retired` 计数与 `action: "retired"` 明细；旧网关/旧客户端字段兼容。
- 仍在目录里但暂时派生失败的面（无事实、无可用单元等）继续归为 `failed`，保留原锁不改写。

### 测试

- 补充已删除面退场（含无事实摘要 Agent）、已删除面与派生失败面混合、计数守恒等用例。

## [0.90.1-alpha] - 2026-12-20

**镜像发布改为单一多架构 tag，不再发布单平台镜像。**

### 变更

- Release workflow 合并 `docker` 与 `manifest` 两个 job：一次 Buildx 多架构构建直接产出
  `ghcr.io/dayu-sec/wist-gateway:<版本>`（稳定版另加 `:latest`）。
- 不再推送 `-amd64` / `-arm64` 单平台 tag；`linux/amd64` 与 `linux/arm64` 只在多架构
  manifest list 内提供。

## [0.90.0-alpha] - 2026-12-20

**采集面词表清理：删除空转与重复面，精简目录单元。**

### 变更

- 采集面闭集由 27 个精简为 19 个：删除 `MiscSystem`、`NetworkService`、`NetworkFirewall`、
  `PrivacyTcc`、`GatekeeperQuarantine`、`DevToolchain`、`ComputeWorkload`、`BackupJob`；
  对应单元一并下线。
- 知识库激活时的追加式校验：同时从模型 / 网关闭集退场的面允许删除；从未可采（全 draft）
  的面也允许一次性删除；仍在闭集内却被误删的面继续拒绝。
- 服务面映射与敏感度策略的 `catalog_version` 跟随知识库更新。
- 采集面展示与测试夹具同步新词表；`CrashPanic` / `KernelSystem` / `RebootPower` 归属拆分
  （非 systemd 的 dmesg panic 兜底单元）见知识库 0.23.0。

## [0.89.0-alpha] - 2026-12-20

**采集敏感度 v3 物化与采集结果/授权模型收尾（D5/D6/D9/D10）。**

### 新增

- 物化 `WorkSpec` v3：按面/单元默认敏感度 + 租户覆盖下限计算每单元 `sensitivity`，
  旧 agentd 按能力继续收 v2/v1。
- 租户敏感度覆盖变更后重算受影响内容形态的已有工作（只 bump 变化的 `plan_version` 与授权序号）。

### 变更

- 采集结果去旧字段：网关不再投影/派生 `collection_status` / `collection_detail`，以
  `collection_prerequisites` / `collection_result` / `collection_reasons` / `collection_targets` 为准。
- 删除 `WorkProposal` / `proposal_id` 相关字段与存储列（migration `0057_drop_proposal_id.sql`）。
- 敏感度元数据变化不被误判为采集范围 `expanded`。
- v1 `WorkSpec` 编码保留并标注下线窗口（计划 contracts 0.24 / gateway 0.90 / agentd 0.73）。
- 依赖升级：`wist-contracts 0.23`、`wist-api 0.23`、`wist-control 0.28`、`wist-validate 0.22`、`wist-metrics 0.31`。

### 兼容性

- **破坏性**：工作视图/数据清单不再输出旧 `proposal_id` / `collection_status` / `collection_detail`；
  需升级 agentd / gwlinkd / 前端到对应新版本。

## [0.88.0-alpha] - 2026-12-19

**采集正交化 D0–D12 网关侧落地：面级元数据与视图、两维敏感度策略、授权来源与选中依据、采集结果收口。**

### 新增

- 采集面视图（D4）：`GET /api/v1/admin/hosts/{host_id}/faces`（载体面 + 服务面/运行方式）、
  `GET /api/v1/admin/faces/overview`（面覆盖/在采主机数）；服务类型 → 面改读知识库
  `service-faces.toml`（无手写映射），装载时校验引用的面在词表内。
- 采集运行时设置（D6）：`GET/PUT /api/v1/admin/collection/settings`
  （`auto_baseline_enabled`；单例表 `collection_settings`，缺行回落启动配置
  `[collection] auto_baseline_enabled`，默认 `true`；关闭只停新建/重算，不撤回已有）。
- 租户敏感度策略下限（D9）：`GET /api/v1/admin/collection/sensitivity-overrides`、
  `PUT .../sensitivity-overrides/{content_kind}`（只能收紧，写操作留审计，
  落 `sensitivity_tenant_override`）。
- 目录响应补充面级正交轴（`content_kind` / `scope` / `impact_scope` / `exploitability` /
  `origins`）、派生 `policy_tier` 与单元 `origin`；装载校验闭集与策略表
  （`sensitivity-policy.toml` 的 3×3 单调 / 规则组 / 版本一致）。
- 常驻工作授权来源（D6）：`StandingWork.grant_origin` / `spec_origin`（migration 0054 回填），
  授权/重新授权时持久化 `SelectionBasis`（含容器选择器展开 `selected_targets` /
  `excluded_targets`），管理面工作视图暴露。
- 采集结果收口（D10）：接收并透传 agentd 的 `prerequisites` / `result` / `reasons` /
  `targets`，兼容旧 `status` / `detail`；状态上报增加契约校验（`invalid_agent_status_report`）。
- 应用日志（D8）：`ApplicationLog` 合并 curated + host_config 单元派生；自定义采集目录
  刷新只改 `spec_origin = host_config`，不改 `grant_origin`；删掉最后一条自定义目录时
  Windows curated 单元保留。
- `LogsCapabilities` 协商字段：`content_kinds` / `work_spec_schema_versions`。

### 变更

- 依赖升级：`wist-contracts 0.21`、`wist-api 0.21`、`wist-control 0.27`、
  `wist-metrics 0.29`、`wist-validate 0.20`。
- 采集面闭集新增 `InternalFlow`（D7），流单元能力支持 `collect_flows`（D3）。
- 选源排除 / 预检 / 运行时原因码统一到 `collection_reason_kind` canonical 闭集（D10）。
- `WorkProposal` 本期不接线（模型标 deprecated）；`docs/design/harvest-work-grant.md`
  补充 D12 边界说明。

## [0.87.0-alpha] - 2026-12-19

### 新增

- 知识库旧版目录工作批量对齐：`POST /api/v1/admin/knowledge/locks:reconcile`。
  按当前生效目录版本重算锁在旧版目录的常驻工作：等价只重贴 `catalog_version`（不动
  `plan_version` / 授权序号，Agent 无感），范围收缩自动应用，范围扩张（新增单元/来源、
  权限升级等）默认仅报告、显式 `allow_expand: true` 才应用，派生失败保留原锁并给出原因。
  支持 `dry_run`（缺省 true）与 `agent_id` / `family` 过滤，保留 `paused` 状态与 `effective_from`。

## [0.86.0-alpha] - 2026-12-19

### 新增

- 升级计划支持「放弃」：`POST /api/v1/admin/rollout-plans/cancel`，只接受 `draft` / `rolling`；
  取消未完成阶段与条目、撤回在飞的一次性升级工作，已成功 / 失败结果保留，取消后不可推进或重试。
- Atlas 数据快照开放读口：gwlinkd 经环回 `POST /api/v1/gateway/atlas-snapshot?kind=<kind>` 推送，
  第三方用 Bearer `open_data.api_token` 走 `GET /api/v1/open/atlas/snapshots/<kind>` 读取
  （支持 ETag / `If-None-Match`；未配置时 503 `open_data_api_disabled`）。

### 变更

- 审批终端安装脚本要求包内同时存在 `wist-approve` 与 `wist-approve-svc`，缺一即中止，
  不再留下半截安装；旧包需重新录入或投放。
- 管理面 TLS 证书生成统一 EC P-384（`docker/init-gateway.sh`），`keyUsage` 改为 `digitalSignature`。
- 升级计划取消会 bump 受影响 Agent 的 `work_sequence`，并清理工作暂停状态；补充取消 / 重试 / 并发回填测试。

## [0.85.0-alpha] - 2026-12-18

**调查定义正交化：保留 7 个 `EvidenceTable` 题面，迁出诊断 / 限时观测 / 事实抽取三条独立通道。**

### 新增

- 新增三条迁出通道端点（admin + gateway-plane，环回）：
  - 自检：`/api/v1/admin/agents/{agent_id}/self-check`（`kind=diagnose`）
  - 限时观测：`/api/v1/admin/agents/{agent_id}/watch-flows`（`kind=watch_flow`）
  - 事实抽取：`/api/v1/admin/agents/{agent_id}/facts/extract`（`kind=extract_fact`）
- 解析并记录 agentd 上报的 `self_check_capabilities` / `watch_flow_capabilities` /
  `fact_extraction_capabilities`，入队前按能力拒绝。

### 变更

- 调查词表收敛到 7 题：`disk` / `load` / `accounts` / `persistence` / `exposure` /
  `logins` / `telemetry-health`；`diagnose` / `sessions` / `packages` /
  `flow-watch` / `process` 返回迁移提示。
- 按题强类型参数：跨题/未知参数返回 400（`investigation_bad_params`）；
  `path` 仅 `disk` 可用。
- 升级依赖 `wist-contracts` / `wist-api` 到 0.20。

## [0.84.0-alpha] - 2026-12-17

**调查新增限时流量观测题目 `flow-watch`（#68）。**

### 新增

- 调查题目词表新增 `flow-watch`：下发限时内网流量观测（WatchFlow）调查，
  支持参数 `duration_seconds`（1..=1800，缺省 600）、`cidrs`、`ports`、`ifname`。
- `build_params` 用契约 `parse_watch_flow_target` 校验关注网段/端口/网卡；
  gateway-plane 入口与主调查入口透传上述参数。

## [0.83.0-alpha] - 2026-12-17

**依赖 `wist-contracts 0.19`：内网关注来源 `InternalFlow` 改名 `WatchFlow`（#68）。**

### 变更

- 契约词表 `WatchFlow`（原 `InternalFlow`）与知识库单元 `linux-watch-flow`
  （原 `linux-internal-flow`）同步；target 语法不变
  （`rule:<id>|cidr:<cidr>[|port:<n>][|iface:<name>]`）。
- 依赖抬版：`wist-contracts` 0.19 / `wist-api` 0.19 / `wist-metrics` 0.26 /
  `wist-validate` 0.17。

### 兼容性

- **破坏性**：旧知识库（`kind = "InternalFlow"` / `linux-internal-flow`）在本版会被
  报 unknown source kind，需配套 `wist-knowledge >= 0.21.0`。

## [0.82.0-alpha] - 2026-12-17

**依赖 `wist-contracts 0.18.2`：来源词表直接复用契约，识别 `InternalFlow` 内网关注来源（#68）。**

- 网关零代码改动即可装载/派发 `InternalFlow` 来源与
  `rule:<id>|cidr:<cidr>[|port:<n>][|iface:<name>]` target 语法；新增词汇表/可采集性测试钉住行为。

## [0.81.0-alpha] - 2026-12-17

**调查面词表补齐 `process` 与 Windows 专用的 `sessions` / `packages`（issue #6）。**

### 新增

- 调查下发与按面授权新增 `process`：配套 agentd `0.66.0-alpha` 产出进程扩展事实（经 ` DSNAP: `
  路由到 Atlas 合并进进程视图）。
- 调查面词表补齐 `sessions` / `packages`（Windows 专用面，与 agentd 能力位对齐）。
- 词表测试逐题验证可下发/可授权，并锁定词表题目集合。

## [0.80.0-alpha] - 2026-12-16

**调查支持在飞时排队，回执带上配额与重试时间。**

### 新增

- 中心下发调查支持 `on_busy=queue`：同一主机已有未回执调查时按 FIFO 排队（最多 3 条等待，
  不取代在飞那条），队列满仍回 `409 investigation_in_flight`；缺省仍直接拒绝。
- `409 investigation_in_flight` 返回 `retry_after_seconds`、在飞命令 `command_id` / `topic`；
  `202`、`409`、`429` 统一返回 `quota.limit / remaining / reset_at`。
- 机队视图新增 `investigation_runtime`（在飞命令、等待容量与排队数、配额快照），
  中心与开放面可以事前看到每台 Agent 的调查运行态。

### 变更

- 升级 `wist-control` 到 0.26。

## [0.79.0-alpha] - 2026-12-15

### 新增

- **调查面新增 `logins`**：网关可下发登录历史调查（成功/失败登录、最后登录与当前会话），并支持 `since` / `limit` / `source`（IP 或 CIDR）参数；与 agentd `0.63.0-alpha` 配套。

## [0.78.0-alpha] - 2026-12-15

**云资产采集：显示上次 / 下次自动采集时间。**

- 新增 worker 面端点 `POST /api/v1/harvest/schedule:report`（mTLS）：采集器上报
  `last_auto_run`（上次自动轮次的时间 / 结果 / 触发方式）与 `next_run_at`（含抖动）。
  独立端点，不改 v1 既有 `deny_unknown_fields` 报文（旧采集器不受影响）。
- 迁移 `0053_harvest_schedule.sql`：`harvest_worker` 新增 `last_auto_run_started_at` /
  `last_auto_run_finished_at` / `last_auto_run_status` / `last_auto_run_detail` /
  `next_auto_run_at` / `schedule_reported_at`；`GET /api/v1/admin/harvest/workers` 返回这些字段。
  `last_auto_run=null` 的上报保留已记录的上次轮次（重启后只刷新下次时间）。
- 依赖 `wist-api` 0.17 → **0.18**（新增调度状态上报报文类型）。

## [0.77.0-alpha] - 2026-12-13

**Windows Server 主机终于有可派内容了。**

之前 Windows 主机接进来后是「装上了、数据也上报了，但一个采集面都不开」：内容层的平台闭集
只有 macos / linux，机器类别也没有 windows —— 管线静默空转，页面上只看到「没有可用模板」。

- 内容层的平台闭集改为**直接取契约的发现平台词表**（内容与发现用同一份，不再手抄）；
  family / unit / pack / template / 采集就绪度一起认识 windows。
- 机器类别新增 `WindowsServer`；windows 平台的基线类别落到它，没判定也能开基础采集。
- 用途规则表的平台闭集复用同一份：以前是手抄的 `["macos","linux"]`，知识库一补
  windows 用途册就会被以「unknown platform」拒载**整份**知识包（所有平台一起失去内容）。
- 「每个平台必须有基线包」放宽为「**有单元的**平台必须有基线包」：内容按平台分批落地，
  要求闭集全量齐备会让「只发一个平台的内容」变成不可能；有单元却没基线仍然拦。

配套：contracts 0.17.11（补上 agentd 本来就支持的 6 个自探指标 kind，并让目录里的
`InterfaceFlow:platform` 不再被「active 但没有可采来源」误杀）。

## [0.76.1-alpha] - 2026-12-11

**修复：改「指定网卡」不会重算已授权工作的 spec，全流量面永远派不下去。**

2026-12-11 现场：页面上把网卡配成 `wt0`（`ifname=wt0`、已 `ack`），但 `standing_work`
的 spec 从 11-28 那次授权起就没变过（`pv=1, cv=28`，只有 `linux-host-flow`），
agentd 从来没收到过要在 `wt0` 上采的活。

根因：`flow-interface` 写入只排了 `refresh(facts)`，而重算入口
`refresh_baseline_specs` 只碰 `updated_by = auto:baseline` 的行 —— 管理面授权的行
（`admin`）永远不会被重算；事实内容又没变，判重路径也直接跳过。

### 修复

- 新增 `reconcile_family_specs(agent_id, family)`：平台输入变了就重算**这一面**，
  不看 `updated_by`；碰 `status ∈ {active, paused}`（暂停的活仍随计划下发，不重算会在恢复后
  继续指着旧网卡）；spec/目录版本没变则不落库、不 bump 序列。
- `PUT /api/v1/admin/agents/{id}/flow-interface` 与 `DELETE` 在写库之后**当场重算**
  `NetworkFlow`，再排 `refresh(facts)`（作为拿不到事实时的第二道保险）。
  - 配上网卡 → spec 出现 `InterfaceFlow: iface:<name>`；撤掉 → 该单元从 spec 消失。
- 目录换版**仍然不追改**已授权工作（那是模型里的稳定性保证），只有这种「输入变了」才重算。

### 测试

- `flow_interface_write_reconciles_the_standing_work_spec`：写网卡后 `plan_version` 前进、
  spec 含 `"target":"iface:wt0"`、`catalog_version` 跟上；删掉后单元消失。
- `flow_interface_reconcile_is_idempotent_and_scoped`：重复保存同一张卡不 bump；换卡后旧网卡
  不残留；别的面的 spec / 版本一动不动。
- `flow_interface_reconcile_covers_paused_work`：暂停期间改网卡也会重算，且不会把 status 改回 active。

## [0.76.0-alpha] - 2026-12-11

**采集面的「指定网卡」现在能**按主机**配了（不再由目录写死一个名字）。**

背景：全流量面（`InterfaceFlow`，知识库 0.18.0 起有 `linux-overlay-flow` 单元）要采一张**指定的**
网卡，而网卡名是每台机器的局部事实（NetBird 的覆盖网接口可能是 `wt0` / `wt1` / `enp1s0`）。
目录是全网一份，写死一个名字就等于把某台机器的局部事实当成全网事实。

### 新增

- **每主机网卡配置**：`GET/PUT/DELETE /api/v1/admin/agents/{agent_id}/flow-interface`，
  请求体 `{"ifname":"wt0"}`（裸名字或 `iface:<name>` 均可，存库永远是裸名字）。
  非法名字（`auto` / 空值 / 超 15 字节 / 带空白）→ **400 且不写库**；空串 = 删除。
  **没有站点级默认**：要采哪张卡就按那台主机配。
- 派活时落实：目录里的 `target = "platform"` 在**预检 / 授权 / 基线刷新**三条路上
  统一被替换成 `iface:<本机配置的名字>`；**没配就不派这个单元**（页面是「待配置」，
  不是失败，也不退回去用目录里的字面值）。
- 写入/删除成功后给该 agent 排一条 `refresh(what=["facts"])`：工作参数是在事实上报后
  重新物化的，不排这条就要等下一轮周期上报（那几分钟会被误判成“没改上”）。
- 迁移 `0052_agent_flow_interface.sql`（一主机一行）+ 三个 store 方法。

### 变更

- `is_collectable_source`（目录装载 / 预检的「这条来源能不能派」）改用契约的
  `is_dispatchable_source`：`InterfaceFlow:platform` 在网关**可派发**，但仍是
  agentd **不可执行**的（agentd 收到未替换的 `platform` 会报 `unsupported`，
  文案直接指向网关漏了替换那一步）。
- 没配网卡的失败文案与日志源无关了：不再复用「找不到日志目录 —— 先配人工覆盖」，
  改成「本机没有指定网卡（在 Agent 详情里指定）」。

### 兼容性

- 报文形状零变化：配置只在派活时物化成 `WorkSpecSource.target`，不往 v1 报文加字段。
- 旧 agentd（< 0.61.1）仍会被单元级 `min_agentd_version` 在预检拦住（`agent_too_old`）。
- 依赖：`wist-contracts` 0.17.5 → **0.17.6**。

## [0.75.2-alpha] - 2026-12-10

**认一个新采集面：`InterfaceFlow`（网卡全流量）。**

agentd 0.61.0 起可以按网卡采「不做地址过滤」的全流量记录（正文 `record_schema` 是
`wist.nic_flow/v1`）。网关的采集目录校验**不手抄词表**：来源闭集与 target 语法都交给
`wist-contracts`（`is_executable_source` / `accepts_target`），所以这一版的本质是
**依赖变化**：`wist-contracts` 0.17.4 → 0.17.5。

### 变更

- `wist-contracts` 升到 0.17.5：来源闭集新增 `InterfaceFlow`，target 只认 `iface:<name>`
  （`auto` / 空 / 非法网卡名一律拒，与 `HostFlow` 的 `auto` 正交）。
- 新增一条守门用例：只升依赖就接受 `iface:wt0`，同时仍拒 `auto` / `iface:` / `eth0` ——
  防止有人日后把词表手抄回网关。

### 兼容性

- 报文与现网行为**零变化**：没下发 `InterfaceFlow` 来源的站点不受影响。
- 顺序要求：**网关先升，再让知识库目录里出现这个 kind**。目录在装载期校验来源词表，
  旧网关拿到带 `InterfaceFlow` 的目录会整份装载失败（报 unknown source kind），
  而不是静默丢掉那一条来源。
- 旧网关 + 新 agentd 不丢数据（agentd 有降级重发），但会报「采集目录不认识这个来源」。

## [0.75.1-alpha] - 2026-12-09

**总览/调查页多一个题目 `diagnose`：把 `agentd diagnose` 搬到网关上跑。**

以前回答「这台机器为什么没有数据」必须 SSH 上去跑 `agentd diagnose`（`flows.status` 更是只落本机文件）。现在走已有的调查通道：选面 → 下发 → 报告回到网关。

### 变更

- 调查题目词表新增 `diagnose`（`[investigations] allowed_topics` 不配 = 全开放，与其它题一致）。
- 与采集能力同源：题目能不能用取决于 agent 自报的 `capabilities.surfaces` ——
  **agentd < 0.59.1 不会报这个面**，页面会如实说「这台 Agent 不支持这个调查面」，而不是假装可点。
- 报告的 finding id 为 `diagnose.<类别>`（`diagnose.flows` / `diagnose.uplink` / `diagnose.log_inputs` …），
  每项检查是该章节的一行证据。

### 测试

- 题目词表用例补上 `diagnose`（跳改这里、只改 agentd 的话，页面选得到但下发 400）。

## [0.75.0-alpha] - 2026-12-09

**总览页能看见「流量数据缺了多少」了。**

现场问题：agentd 采集正常、下游却缺流量。以前只有「丢了几条」一个数字，没有分母，
无法判断算不算事故。现在读侧把 agentd 的 FLOW 投递账拼进总览。

### 新增（Agent 总览：FLOW 投递账）

- `GET /api/v1/admin/agents/overview` 的每台 agent 多一个 `selfObservation.flowDelivery`：
  - `collectedIncrease` / `sentIncrease` / `retriedIncrease` / `droppedIncrease`：最近 1 小时增量；
  - `pendingRecords` / `pendingBytes` / `pendingOldestAgeSeconds`：**此刻**的待发队列（instant query）。
- 不变量（同一时刻）：`collected = sent + pending + dropped`。重发只在 `pending → sent` 移动，
  **不进** `collected` —— 所以重发不会把「丢了多少」算成负值。
- 缺省含义：`flowDelivery` 为 `null` = 没有任何有意义的读数——没在采流、没有流量，或连不上 VM
  （agentd 对计数器与 gauge 都是「0 也发」，所以不能靠「序列存在」判断在不在采流）；
  `pending*` 为 `null` = 没有这条序列，`0` = 队列真的空了 —— 两者在页面上必须区分（「—」 vs 「0」）。
- 名字从 `wist-metrics` 常量取（依赖 `wist-metrics` **0.24.1**），不在这里手写字符串。

### 顺带

- 计数器合并（累计 + 窗口内增量、回退算重启）从「只给上送失败」抽成通用 `merge_counter_range`，
  FLOW 四个计数器复用它；语义不变，原有用例不改。

### 测试

- `merge_flow_delivery_range`：四个增量各自正确、重启回退全算新增、BPF 丢包不混进「丢记录」、
  非本批 agent 不入结果。
- `merge_flow_pending`：`Some(0)`（队列空）与 `None`（没这条序列）不混淆、`"4096.0"` 能解析。
- `AgentFlowDelivery::is_empty`：没有任何读数时不渲染空块，但「队列空了」不算没读数。

## [0.74.0-alpha] - 2026-12-08

**高频运行态搬进内存：状态心跳不再写 SQLite。**

现场 7 台机器每分钟大约 ~65 个写事务，其中 ~56 个来自「30 秒一拍、丢了就重建」的数据，
把 SQLite 的**单写者**占满，还把先读后写的事务撞成 `SQLITE_BUSY_SNAPSHOT`（517）。
本轮把这些数据换成内存，写量降到 ~3–5 次/分钟（≈ -93%）。

### 变更（运行态进内存）

- 新增 `infra::runtime_plane`，由 `SqliteStore` **门面统一接管**（对 handler 透明）：
  - agent 心跳（版本 / 实例 / `last_seen` / 内存 / CPU / 核数 / 延迟 / 能力 / `local_work` / `uplink_state`）
  - 机器画像（hostname / node_id / machine_id / 网卡地址）
  - 客户端证书状态
  - 网关自观测采样（30s 一拍）与 gwlinkd 心跳轨迹（环形，写入时裁窗口）
- 停写的表：`agent_instances`、`agent_certificate_status`、`gateway_self_state_history`、
  `gateway_linkd_status(_history)`。**表保留不删**（回滚到 0.73.x 时数据还在，只是陈旧），
  计划 0.75 再清。
- 读路径不变：`get_agent` / `list_agents` / `list_agent_identities` 在**存储层**叠加上运行态；
  证书与 gwlinkd 状态内存优先、没有则回落库里的「上次已知」。

### 边界（按现场要求定的）

- **命令队列仍落库**：重启丢未执行命令不可接受。
- **事实摘要仍落库**：单条可达 MB 级（进程/包清单上限 1 万条），进内存会爆。
- **工作序号仍落库**：跨重启必须单调，否则 agentd 会以为工作没变。
- **重启即空**：最多 30 秒页面恢复；不写退出快照。期间显示库里的「上次已知」而不是空白。

### 顺带

- 过期命令清理从「每 30 秒一次」节流到 **5 分钟一次**（TTL 是 60 分钟，以前纯白写）。
- `renew_agent_credential`（同样是先读后写）改用 `begin_write`，517 的修复覆盖到它。
- 删除 agent 时一并清运行态（否则重注册会先看到上一段生命的数字）。

### 测试

- `runtime_plane` 单测 10 条：未带字段不清已知值 / 能力清单没带也不清 / `last_seen` 推进但
  `started_at` 不动 / 重启后回落「上次已知」/ `forget` 清干净 / 自观测环形裁窗口+同秒去重 /
  gwlinkd 心跳环形 / 命令过期节流 / 实例号取自内存 / 反复上报只占一份（泄漏守卫）。
- API 级 3 条：状态上报后**读得到、库里没有**（含证书表为 0）；删除 agent 清运行态；
  `ApiState` 与 store **必须共用同一份运行态**（否那么就是“写进 A、读看 B”）。
- store 级 4 条：续期接受内存里的新实例号（旧实例仍拒）/ 空地址数组清空旧地址 /
  重启回落注册时的快照 / 身份投影叠上内存里的主机名与地址。

### review 后修正（共 8 轮）

前 5 轮（语义/并发/重启/边界/装配）：

- **凭据续期会被锁在门外**（真回归）：`agents.current_instance_id` 不再随心跳更新，
  而 agentd 重启会换实例号 —— 只看库会把正常续期拒成 401。现在实例判据**以内存为准**，
  库里那份只当重启后的回落值。
- **网卡地址拔完清不掉**：旧 SQL 是 `COALESCE(?5, ip_addresses)`（`[]` 也是值），
  而第一版 overlay 把空数组当成“没报”。现在用“画像到过没有”作判据。
- **删除 agent 的竞态**：删库前清一次运行态后，可能被一条正在处理的心跳写回来 —— 删后也清一次。
- 重启语义已核并用例钉住：重启后看到的是**注册时的快照**，不是上一段进程的 `last_seen`。
- 装配不变式已核：生产只经 `build_state_with_knowledge` 装配，并从 store 取同一份运行态。

后 3 轮（一致性 / 容量 / 轨迹正确性）：

- 核实 `src/api` 里**没有任何直读 SQL**（全部走 store 门面），`agents.updated_at` 也无人读；
  所有「在线」判定都基于叠加后的 `last_seen_at`（否则重启后会拿陈旧时间误判离线）。
- 删掉 `overlay` 里不可达的 `started_at` 分支，并修正模块文档里与之矛盾的描述。
- 新增 `tracked_agents()` 与“反复上报只占一份、删除后收缩”的用例（内存泄漏守卫）。
- 轨迹去重从“只看队尾”改为**全环查找**：时钟小幅回拨时同一秒可能不紧邻，旧写法会写出重复点。

## [0.73.3-alpha] - 2026-12-08

**修复：状态心跳被 SQLite 的 `SQLITE_BUSY_SNAPSHOT`（错误码 517）打成 500。**

### 修复（先读后写的延迟事务在 WAL 下会瞬间失败）

- `record_agent_status` 用默认 `BEGIN`（deferred）先 `SELECT` 再 `UPSERT`。WAL 下这要把
  读快照升级成写事务，期间只要别的连接提交过，SQLite **立刻**返回
  `SQLITE_BUSY_SNAPSHOT`（517），**且不调用 busy handler** —— `busy_timeout(10s)` 对它无效。
- 现场 7 台 agentd 每 30s 上报一次，累计刷了 **19,977 条** `database is locked`（517），
  每条都把一次正常心跳变成 500（agentd 会重试，不丢数据，但告警被淡掉）。
- 现在短的**写事务**统一走 `begin_write()`（`BEGIN IMMEDIATE`）：开头就拿写锁，
  拿不到时走 busy handler 排队，而不是瞬间失败。
- 只动日志里实际报错的入口（`record_agent_status`）。其余 `.begin()` 站点是同样的形状但
  未在日志中出现 —— 留待有证据时再改，不顺手扩大战线。

### 测试

- `begin_write_takes_the_write_lock_up_front`：事务开着时另一个连接的写必须被挡住
  （钉住“写锁提前拿到”）。
- `concurrent_status_reports_all_succeed`：8 任务 × 25 轮并发 `record_agent_status`
  全部成功。**这条对旧代码可复现**：改回延迟事务后立即跑出 `code: 517 / code: 5`
  （与现场签名一致），改后连跑 5 次全绿。
- `a_second_writer_queues_instead_of_failing`：第二个写者**阻塞**，第一个提交后才完成。
  对旧代码同样失败（“已结束说明写锁没被提前拿住”）。
- `an_unknown_agent_report_releases_the_write_lock`：提前返回（未知 agent）不把写锁带走。
- `an_open_read_snapshot_does_not_block_the_status_write`：WAL 下读快照不阻碍写 ——
  同时钉住 `journal_mode = WAL` 这个前提没被改掉。
- `a_status_report_writing_several_tables_concurrently_all_succeed`：一次上报实际会写
  4 类表（状态 / 画像 / 证书 / 命令 ack），并发下不能任何一个失败。
- `a_deferred_read_then_write_transaction_fails_when_someone_commits`：把 517 的**机制**
  本身写成用例（以后有人把 `begin_write` 改回 `pool.begin()`，这里会直接告诉你为什么错）。

### 可观测性

- 新增 `event=SqliteWriteLockWaited waited_ms=...`（等锁 ≥1s）：以前只有“失败”才看得到
  （517 / 500），看不到“在等”。这条是运维侧的早期信号，不是故障日志。

### 已知未覆盖

- 其余 ~300 条 `database is locked`（`code: 5`）来自**单语句写**（自观测采样、
  gwlinkd 心跳、快照配置等）。它们会走 busy handler，是真等满 10s 才失败 —— 说明当时
  有别的写事务长时间持锁，与 517 不是同一个根因。下一步的“运行时态进内存”会把这些
  高频写整体消掉。

## [0.73.2-alpha] - 2026-12-08

**补丁：让自动开的面真的“跟着事实改”，并把两处会误导人的地方修正。**

### 新增（方案 A 的第二半：自动行跟着事实改 spec）

- 以前自动开出的面只在**第一次**授权时按事实算一次 spec：机器后来装了 k8s
  （`/var/log/containers` 出现）而 spec 还指着 docker 目录，这一面就**静默采不到东西**。
  以前是人再点一次授权顺带重算，自动开之后没人会点。
- 现在事实**内容变了**时（判重路径不会）重算这些面的 spec：变了才落库、`plan_version + 1`
  （agentd 下一轮就重取）；没变就**不落库、不 bump 序列**，不会每轮把 agentd 打醒。
- 只碰 `updated_by = auto:baseline` **且** `status = active` 的行：人工 / 关键服务开的、
  暂停 / 撤回的一律不动。某个面现在裁不出来（日志目录没了）就**保持原 spec** ——
  “这个面现在采不到东西”与“取消这个面的授权”不是一回事。
- 成本控制：一次模板展开批量算所有目标面（`work::derive_family_specs`），不是一面一展开。
  这点在现场尤其重要 —— 那台网关的 SQLite 锁告警已经上万条，不能为刷新再造额外压力。

### 修复（页面把人指到一个点了没反应的地方）

- `no_facts` 的结论以前写“点『预检』即可”。0.73.0 起探测的路径名单只能按**已上报事实**
  里的平台取（`probe_paths_for_platform`），没有事实就**入不了队** —— 那个按钮点下去
  什么都不会发生。现在改成“确认 agentd 在运行（它注册后会自动上报）”。

### 变更（自动开面的日志）

- 方案 A 每轮上报都会重算要不要补面。以前每个派不出去的面都打一条 `info`
  （`event=BaselineWorkAutoGrant status=409`），在机队上就是噪音；现在：
  - 真开通了打**一条汇总**（`event=BaselineWorkAutoGranted families=N`）；
  - `409`（这台机器的事实裁不出该面，比如没装 docker）降到 `debug`；
  - 其它状态（`5xx` 等）打 `warn`，带上面名。

### 不变（刻意的）

- 自动开面**不发探测命令**：这条路径每 5 分钟跑一次，在这里发命令的爆炸半径是整张机队
  （队列抖动、还把预检的 `pending` 污染成永远在探）。缺证据的出口是页面上的『预检』。

### 测试

- 新增 10 条用例钉住方案 A 的边界：判重路径也开面（升级现场）、已有面不被重写
  （`plan_version` 不涨）、半途失败下一轮自愈、暂停的面不被恢复、平台不受支持就什么都不做、
  服务面（Feature 包）即便完全可派也**不**自动开；以及 spec 跟随事实（docker → k8s）、
  裁出的 spec 没变就不抬版本、人工开的面不刷新、暂停的自动面不刷新。

## [0.73.1-alpha] - 2026-12-08

**修复 0.73.0 的一个回归：升级后的存量机器拿不到基线类别，页面误报「没上报过事实」。**
同时把「基线面」改成自动开通（方案 A）。

### 修复（判重路径漏了自动归档与清理）

- 0.73.0 把“自动落基线类别”写在了**新内容**路径上。升级现场恰好相反：机器在旧网关
  已经报过事实，换版后摘要内容未变 → 每次都走 `Duplicate` 短路 → 类别永远不落库。
  后果是页面把它当成“没上报过事实”，**一条可派面也不显示**（现场已撞：agentd 在报、
  页面说没上报）。现在判重路径也落类别。
- 同一路径也把历史「用途建议」清掉（以前只有写入路径清，旧建议会一直挂着）。

### 新增（方案 A：基线面自动开通）

- 一台**开箱状态**的机器首次上报事实后，网关自动授予该平台**基线包**（`kind = Baseline`）
  里**采集就绪**的面：Linux 11 个、macOS 5 个（其余仍是 draft）。
- 边界：服务面（数据库 / 消息队列 / 网络服务）全在 Feature 包里，**天然不会被自动开**；
  这条边界由内容结构保证，不靠代码黑名单。
- “开箱状态”判据刻意窄：一条工作都没有，或已有的工作**全是自动开的且一条未撤回**。
  只要人工 / 关键服务插过手、或有人撤回过任意一条，就**彻底停手** —— 撤回不会被下一轮
  上报静默复活；第一次补到一半失败（如 DB 锁）则能在下一轮自愈。
- 审计：自动开通的行 `updated_by = auto:baseline`，页面照常显示、可撤回。
- 授权一落，agentd 下一轮 poll 就拿到 `enabled = true` + 目标，≤ 30s 开始上送，
  不需要改配置或重装。

### 兼容

- 不涉及知识库格式；对知识库 0.16 / 0.17 都成立。
- 存量机器（已有工作）不受影响：A1 只救“从来没派过活”的。

## [0.73.0-alpha] - 2026-12-08

**采什么不再由“人判机器用途”决定：平台取自事实，面由单元的事实门裁剪。**

### 变更（取消用途判定作为派活前置）

- 模板合并成**每平台一份**：知识库删掉 `linux-compute` / `linux-data` / `macos-daily` /
  `macos-dev`，只剩 `linux-host` 与 `macos`（知识库 0.17.0）。面能不能采，由单元自己的
  `match = path_exists:… | port:… | container:…` 回答。
- **平台一律取自事实**（`fact_summary.os`）：以前从人判的类别反推，而类别是猜的、
  事实是观测到的。无事实 → 报“还没事实摘要”（以前报“先归档用途判定”）。
- 旧类别**不需要重新判定**：`template_for` 精确命中失败就回退到平台基线模板
  （`LinuxHost` / `MacDaily`），所以已判成 `LinuxData` / `LinuxCompute` / `MacDev` 的机器
  发版后照常派活（有用例钉住：旧类别授权、旧类别预检）。
- 首份事实到达即**自动落基线类别**（`decided_by = auto:platform-baseline`）：类别仍是
  模板键与页面展示依据，但不再需要人点一下。自动行**跟着事实改**，人工判定过的行永不动。
- **用途建议停产**：规则表还在（下次一起删），但不再算建议；历史遗留的建议在上报与读取
  两条路径上都会被清掉（否则页面会留着一个“建议类别”引子）。
- `preflight` 的 `undetermined_reason` 去掉 `unclassified`：只剩
  `no_content` / `no_template` / `no_facts` / `catalog_error`。

### 兼容与顺序

- **先升网关，再升知识库**（知识库 0.17.0 已声明 `requires.wist-gateway >=0.73.0`）：
  旧网关找不到合并掉的模板时会把派活直接拒掉。
- macOS 的 Daily / Dev 也不再需要人判：dev 包的库面本来就带门；`StorageHealth` 与 Linux
  同姿态不设门（缺 `smartctl` 只是 `MISSING_TOOL` 警告，装上即恢复）。

## [0.72.1-alpha] - 2026-12-07

**开通成功回执终于能把实例置为「已授权」（以前是一直静默失效）。**

### 修复（回执与审批单的 join 用错了摘要）

- `grant_provisioned_key_service` 拿 agentd 上报的 `plan_digest` 去比审批单的
  `plan_digest`：前者是 agentd 本地去重用的 `wist_shared::integrity::digest_json`
  （`fnv64:…`），后者是 `wist_contracts::action_plan::plan_digest`
  （`plan-v1:sha256:…`）—— 两侧**永远不相等**，于是每次开通成功都静默 no-op。
- 现改为用 `action_id` 对（网关铸计划时写入、命令与回执都带着它，且已用于结单）。
- 现场症状：凭据已落地、`MetricsCollectionRecovered` 也打了，实例却一直 `grant=none` /
  `intent=off`，页面停在「已开通 · 等待上报」—— 逐目标采集结果在 `intent=off` 时会被
  有意隐藏，所以看起来像“从未上报”。
- 新增两条用例：开通计划成功回执必须写 `granted`（回执摘要故意用 `fnv64:` 形状）；
  普通处置计划的成功回执不得写任何授权。

### 存量现场

- 已经签发并执行成功、但卡在「未授权」的实例不会自动回补（回执已 ack）。
  对它们做一次实例级「授权」即可（`POST /api/v1/admin/key-services/grants`
  `{"keys":[...],"action":"grant"}`），采集会立刻开始上报。

## [0.72.0-alpha] - 2026-12-07

**凭据目录口径升级（容器 ID → 容器名）不再是「一台台重新授权」。**

### 新增（重新申请授权）

- 关键服务列表新增 `migration`：实例的凭据目录换过口径时，带出历史单的
  `from_credential_key` 与 `approval_id`。页面上可以据此把「申请采集」叫成「重新申请授权」。
- 迁移过来的实例发起申请时，计划自动带 `rotate_existing = true`：历史那张**已签发**的
  单说明库里那个 `wist-probe` 是本链路建的、旧目录已经没人读了。不认这段历史，重投会被
  当成「首次开通」→ apply 撞「账号已存在」—— 用户点一次、批一次、签一次还是不通。
- 首次开通的判定没有放宽：没有历史（或历史单只是 `pending`）时仍是 `rotate_existing = false`，
  不会去接管一个人类/其它工具建的 `wist-probe`。
- 申请时打 `event=CollectionReauthorizeMigrated`，带上旧目录与旧单号，便于事后追溯。

### 修复（服务 key 迁移后残留两条）

- 同一个库换 key 形状后会先以旧 key、再以新 key 出现。旧的那条不再按慢减倒计时陪着耗
  （默认 `288+12=300` 轮；按小时级的快照周期就是十来天），而是**新 key 一在场立即可淘汰**：
  依据只有「同一主机 + 同一服务类型 + 同一容器」。同一个容器里的 MySQL 与 PostgreSQL
  是两个库，不会互相顶掉。
- 注册表调和日志加上 `superseded` 计数（`event=KeyServiceRegistryReconciled`）。

### 升级注意

- 需要宿主侧 `wist-agentd` ≥ `0.58.0-alpha`（容器名口径）。
- 存量站点升级后：容器里的库会以新 key 重新出现，旧的重复行会自动消失；对新条目做一次
  「申请采集」+ 审批签发即可重新投放凭据（会自动轮换旧的 `wist-probe` 密码）。

## [0.71.0-alpha] - 2026-12-07

**新装机器不再带「发现开关」；关键服务的凭据身份与 agentd 用同一份实现。**

### 变更（初始配置不再下发发现开关）

- `agentd.toml` 初始配置模板删除整个 `[discovery]` 段：发现探针在 agentd 侧恒开、无开关。
  旧模板写死的 `container_enabled = false` 是「容器里的库推不出名字」的源头。

### 修复（凭据身份与 agentd 对齐）

- 审批计划的 `credential_key` 与观测 join 改用 `wist_contracts::credential`（与 agentd 同一份）：
  k8s `pod-<ns>-<pod>`（新增 `k8s=<ns>/<pod>` 证据）、容器名、容器 ID（降级）、宿主端口。
  两边各自抄一份规则，漂移一次就是「已开通但永远采不到」。
- 依赖 `wist-contracts 0.17.4`。

### 新增（自签公钥自检）

- 配了 `[plan_signing]` 而它的 `key_id` 没有登记为审批公钥时，启动打
  `event=PlanSigningKeyNotDistributed`：agentd 强制验签，自签的 R2/R3 会被
  `unknown_signing_key` 拒绝；在网关登记公钥后会自动下发到机器。

### 测试

- 初始配置契约测试钉死：不允许再出现 8 个已废弃开关（发现 7 个 + `enforced`）。

## [0.70.0-alpha] - 2026-12-06

### 新增（审批终端包下发）

- 新增环回端点 `POST /api/v1/gateway/approver-package`（loopback-only）：
  gwlinkd 把中心下发的 `wist-approve` 三平台包交付给网关的「审批终端安装包」管理。
- 载荷与 Agent 包下发同形（`artifacts[]`：platform / package_url / origin / package_sha256），
  内核与 admin 录入共用：校验平台与架构、按摘要取包、缓存、写入记录。
- `source` 记**中心镜像地址**（origin/留痕），不记 gwlinkd 的临时投放路径。

## [0.69.0-alpha] - 2026-12-06

**容器里的库 / 队列不再因「没有宿主发布端口」被判不可采；Kafka 不再显示「未开通」。**

### 新增（可达性三态）

- `GET /key-services` 的 `exposure` 新增 `container`：没有宿主侧端点、但能定位到容器
  （实例带 `container_id`）。agentd 以 root 读 `/proc/<pid>/net` 拿容器 netns 地址直采，
  **不需要**宿主发布端口。
- `collectable` 同口径：`有采集面 && (有宿主端点 ‖ 有容器身份)`。
- 采集面（`DatabaseMetrics` / `MessageQueueMetrics`）的开启判定同步放宽：容器实例不再被跳过。
  此前未发布端口的 compose 数据库会被永久判成「仅容器内网 / 不可达」，即使 agentd 实际连得上。

### 修复

- 没有自动开通流程的类型（Kafka 等）现在报 `provisioning.state = not_required`：
  `null` 的语义是「没有绑在实例上的单」，页面会据此说「未开通」——对 Kafka 是永远为真的假信息。
- 实例的开通进度统一由 `provisioning_of` 给出，与 `collection_request::engine_for` 同源。

### 文档

- `key-service-collection.md`：5.2.1 / 6.5.1 更新为三态可达性与新的兜底文案。

## [0.68.0-alpha] - 2026-12-06

### 新增（采集开通闭环：重投 / 陈旧单 / 实例级进度）

- **`POST /api/v1/admin/approvals/{id}/redispatch`**：已签发的计划可以**重新投递**，
  不需要重新签名（执行的就是 `issued_plan_json` 里那份冻结的计划 + 证明）。
  此前「签发成功、下单也发了，但 agentd 拒收 / 离线 / 执行失败」之后，`issue` 只会回
  `approval_already_issued`，人只能「驳回 → 重新申请 → 重新签」，审计上也看不出为什么又签了一次。
  计划自身或证明过期会明确拒绝（`approval_expired` / `attestation_invalid`）。
- **`GET /key-services` 新增 `provisioning`**：按审批单事实派生
  `pending / approved / issued / rejected / expired`（附 `approval_id` 与到期时刻）。
  页面据此把「待审批 / 未开通」与「采集失败」分开——凭据还没投放时 agentd 必然报
  「读不到密码文件」，那是流程的预期结果，不是故障。字段**缺失**（旧网关）与 `null`
  （明确没有单）语义不同，前端据此区分。

### 修复

- **陈旧占位单不再把实例永久卡在 409**：同一实例只允许一张未签发审批单，但计划摘要冻在
  申请那一刻，口径升级前（容器凭据 key 还写容器 ID 的那一版）建的单会一直占位，导致该实例
  再也发不出新申请。现在签发不出去的旧单（冻结的 `credential_key` 与当前口径不一致）
  不再占位，并置为 `expired`，同时记一条 `event=StaleCollectionApprovalExpired` 说明原因。

### 其它

- 总览接口返回 agentd 自观测读数：指标帧上送失败次数与 1h 增量、采集记账
  （`target_kind × outcome`）、本机实际生效的发现策略版本。

## [0.67.1-alpha] - 2026-12-06

### 新增（响应契约版本 + 形状锁定）

- `attestation-keys:poll` 响应新增 `schema`：`wist.attestation_keys/v1`。
  规则：**同版本内只允许追加可忽略字段**（如诊断信息）；改变信任判定语义
  （有效期 / 吐销列表 / 算法）必须升 v2，让旧 agent fail-closed。
- 新增 golden 夹具 `tests/fixtures/attestation_keys_response_v1.json`：网关侧断言序列化形状，
  agentd 侧用同一份夹具解码 —— 两侧各写 wire 结构时，靠它挡住「发出去的」与「能解开的」漂移。
- 兼容：旧 agentd（不认识本端点）不受影响；0.54 起 agentd 对**缺失** `schema`
  视为 v1，所以本版与 0.67.0 都能被同一版 agent 正常消费。

## [0.67.0-alpha] - 2026-12-06

### 新增（审批公钥自动下发到 agent）

- `POST /api/v1/agent/attestation-keys:poll`：agentd 拉取**审批人签发公钥**（计划验签的信任锚）。
  只下发**未吐销**的公开钥（`key_id` / `public_key` / `fingerprint`），按 `key_id` 稳定排序。
- 运维只需在网关登记一次（`/api/v1/admin/approver-keys`），不用再逐台机器
  `scp + vim + 重启 agentd.toml`。吐销一把锚后，agent 下一次拉取会删掉本地对应文件。
- 与其它 `:poll` 同姿态：旧 agentd 从不调它；新 agentd 遇旧网关得 404 后继续用本地已有锚。

### 修复（容器实例开通采集写错凭据目录）

- 「申请采集」给容器实例推导 `service_key` 时用的是**容器 ID**，而 agentd 的凭据目录与
  采集器读取的是 `container-<容器名>`。两边不一致时，计划要么在 agentd 上找不到目标，要么把
  密码写到另一个目录，采集器随即报「读不到密码文件 …（该实例未投放凭据）」。
- 现在按**容器名**推导（与 agentd 同一套 sanitize 规则：小写、非字母数字变 `-`）；
  没有 `container=` 证据的旧记录退回容器 ID（agentd 拿不到名字时也用 ID 当名字）。
- 实例视图的 `observed_collection` 只对 **intent = on**（已授权、在用）的实例展示：
  采集面是按主机开的，没批准 / 没开通的实例必然报「未投放凭据」—— 那种失败不该显示成
  用户需要处理的问题。
- 升级后注意：如果之前对容器实例提交过「申请采集」但开通失败，需要**重新提交一次**
  （旧计划里的凭据 key 是错的，重发也不会成功）。

## [0.66.0-alpha] - 2026-12-06

### 新增（关键服务实例的采集列显示真实状态）

- `GET /api/v1/admin/key-services` 的实例视图新增只读字段 `observed_collection`：
  按 `target_ref` 把 agentd 上报的**逐目标**采集结果 join 回实例，带出
  `status`（`succeeded` / `failed` / `pending`）、`error`、`observed_at`。
- 匹配口径与 agentd 同源：宿主 `<类型>:<回环|绑定 IP>:<端口>`，容器 `<类型>:container-<容器名>`
  （容器名取自记录的 `evidence`，与前端同口径）。
- 原有 `collection` 字段保留不变；没上报过 / 匹配不上时为 `null`，旧前端不受影响。
- 存储读失败时返回 500，**不**静默当作「没报过」（否则一次存储故障会把「采集中」伪造成「未采」）。

## [0.65.0-alpha] - 2026-12-05

### 新增（数据库采集审批）

- `POST /api/v1/admin/key-services/collection-requests`：把数据库实例编成一份 R2 的
  `db.provision.apply` 计划，走既有审批 / 签发；计划成功下发并收到 `succeeded` 回执后
  才把实例置为 `granted`。
- `db.provision.apply` 只接受**外部签发**（审批人私钥，`wist-approve`），网关不自签；
  直发端点与授权单路径同样拒绝（`approval_external_required`）。

### 安全

- 同一实例只允许一张未签发审批单（「查重 + 建单」串行化）。
- 人工 `deny` 优先于开通回执：重放旧的 `succeeded` 不会复活授权。
- 计划新增 `credential_key` selector，授予前与 `args.service_key` 交叉校验。
- 计划带 `rotate_existing`：首次开通不允许静默接管同名账号。

## [0.64.0-alpha] - 2026-12-05

**删除预授权策略机制：授权只剩「人对实例的决定」这一条路。**

- **移除策略**：`app/key_service/policy.rs` 整体删除 —— `PolicySet` / `KeyCollectionPolicy` /
  `PolicyScope` / `expires_at` / `max_instances` / `builtin_defaults` / `policies.json`
  全部不复存在。授权只有一个来源：`grants.json` 里对这个**实例**的 `granted` / `denied`；
  没有例外就是 `none`（候选，不采）。
- **接口**：删除 `GET/POST /api/v1/admin/key-collection-policies` 与
  `DELETE /api/v1/admin/key-collection-policies/{id}`；`/key-services` 视图去掉
  `grant_source`（`manual` / `default`）与 `policy_id` 两个字段。
- **配置**：`[key_service]` 去掉 `policies_file` 与 `seed_builtin_policies`；
  订阅端不再每轮重载策略，也不再需要 `tenant_id` / `environment_id`（只给策略作用域用过）。
- **语义收紧**：`inherit`（恢复默认）之后回到「未表态」，不再回落到类型默认；
  自动撤销那一轮 `intent` 归零，但人工决定保留（实例再现直接生效）。
- **兼容**：旧 `registry.json` 里的 `policy_id` 仍可读入（只读字段，不再序列化），
  避免升级瞬间把注册表当坏文件、把慢减倒计时清零；`policies.json` 不再被读取，可删。
- 设计稿 `key-service-collection.md` §6.3 / §6.4 / §8 / §9.2 / §12 同步（并同步到 `wist-design`）。

## [0.63.0-alpha] - 2026-12-04

**授权以实例为单位；默认不采。**

- **实例级授权（新）**：`POST /api/v1/admin/key-services/grants {keys, action}`，
  `action = grant | deny | inherit`；写 `grants.json`（与 `policies.json` 同目录），
  优先级 **手动 > 策略默认 > 未表态**；一次最多 1000 个实例，人工决定不受 `max_instances` 限制。
  实例被慢减淘汰后例外一并清除（注册表为空时不清理，避免启动瞬间丢掉决定）。
- **默认不采**：内置默认集清空，`seed_builtin_policies` 默认改 `false`。新实例一律
  「未表态」，由人工单行/批量批准；策略降为「类型默认」。
- **视图**：新增 `grant_source`（`manual` / `default`）与 `collectable`（有探针 且 宿主可达）；
  内部资源（无宿主端点）不驱动采集面。
- **跟版 `wist-contracts 0.17.2`**：无发布端口的容器用容器名做定位符。
- 设计稿 §6.3 / §6.5.1 / §6.5.2 / §9.2 同步（默认不采、grants.json、采集列口径）。

## [0.62.8-alpha] - 2026-12-04

**关键服务：内部资源可识别但不驱动采集；容器发布端口不再被当成临时端口。**

- **API 视图新增派生字段 `exposure`**：`published`（有宿主端点）/ `internal`（只在容器内网）。
  由 `endpoints` 派生，不单独存储 —— 两者是同一件事的两种表达，存两份迟早不一致。
- **内部资源不驱动采集面**：`desired_families` 跳过 `endpoints` 为空的实例。内部库宿主碰不到，
  授权可以给（授权与采集正交），但开面只会领到一份永远出不了数的工作。
- **跟版 `wist-contracts 0.17.2`**：没有宿主发布端口的容器用**容器名**做定位符
  （名字从 `snapshot.resources` 取，DSNAP 报文形状不变）。
- 设计稿 §5.1 / §5.2 / §5.2.1 同步口径（容器发布端口、`exposure`）。

## [0.62.7-alpha] - 2026-12-04

**关键服务链路：用「主机上的服务实例」驱动采集，不再依赖机器用途。**

- **DSNAP 文件订阅**：只读数据面最新的 `agent-dsnap.jsonl`，checkpoint 只推进到完整行
  （`(inode, offset)`，轮转复位、重启续读），按 agent 归并最新快照。
- **关键服务判定**：调用 `wist-contracts 0.17.1` 的 `key_service::extract`（与 atlas 共用）。
  `roles` 含 `agent` 的平台组件、客户端/工具进程与认不出来路的业务进程都不入选。
- **预授权策略 + 快增慢减状态机**：默认策略覆盖数据库 / 中间件 / Web；未知类型留候选；
  消失 3 / 12 / 288 轮（可配）依次降级、暂停、撤销；只在快照真的更新时计数。
- **授权与采集正交**：`granted + off` 是合法常态（缺凭据/探针）；`intent` 表示状态机
  希望采什么，`collection` 表示实际状态。
- **采集面下发**：PG / MySQL / Doris → `DatabaseMetrics`，Kafka → `MessageQueueMetrics`；
  复用既有常驻工作授权（审计主体 `key-service`），已 `active` 的面不重复下发。
- **管理接口**：`GET /api/v1/admin/key-services[/candidates]`、
  `GET/POST/DELETE /api/v1/admin/key-collection-policies`。
- **配置**：`[key_service]` 默认跟随 `[data_plane] work_dir`；`auto_collection` / 
  `seed_builtin_policies` / 三个慢减阈值可配。
- 依赖：`wist-contracts 0.17.1`（registry 版本，无本地 patch）。

## [0.62.6-alpha] - 2026-12-01

**安装包历史列表不再每次把全部包读一遍（页面从 ~6s 降到 ~1s，之后 ~0ms）。**

`GET /api/v1/admin/agent/install-packages` 会为**每一条**历史包调
`read_manifest_from_path`（`std::fs::read` 整个文件）。现场 109 个 ~15 MB 的包就是
1.2 GB/次，而升级页每打开一次就调一次。

- 新增按 `路径 + (len, mtime)` 失效的清单缓存：文件没变就不再读。
- 首次仍要读一遍，但改成**分批并行**（并发度 8）：串行 6s → 约 1s；
  限并发是为了避免 109 × 15 MB 同时进内存。
- 目录形式的包（本地联调）不走缓存：改目录里的文件不会改目录自身的 len/mtime，
  按元数据缓存会读到旧清单。
- 返回顺序与字段完全不变（清单按原下标回填，空 `cached_path` 仍为 `None`）。


## [0.62.5-alpha] - 2026-12-01

**默认采集范围补上 macOS 家目录根 `/Users`。**

- `default_allowed_source_roots()`：`/var/log` `/data` `/srv` `/opt` `/home` `/root` `/Users`。
  Linux 上 `/Users` 不存在，留着无害；macOS 上它就是家目录根。
- 目录里的凭据依旧由硬黑名单在两层拦（`.ssh` / `id_rsa` / `*.pem` / 历史命令等）。

## [0.62.4-alpha] - 2026-12-01

**硬黑名单口径改为“凭据材料”：家目录本身可采。**

- 从目录级黑名单中**移除** `/root`：客户把日志放在 `/home` 或 `/root` 下是真实布局，
  家目录本身不再被整块拒绝。
- 仍拦住（不可配）：`.ssh` / `.gnupg` / `.aws` / `.kube` / `.docker` / `.password-store`
  **目录段**（`/home`、`/root` 下都适用），以及 `/proc` `/sys` `/dev` `/run/secrets`
  `/etc/shadow*` `/etc/gshadow*` `/etc/sudoers*` `/etc/ssh` `/var/lib/docker` 前缀。
- 文件级（`id_rsa` / `*.pem` / `*.env` / 历史命令等）由 agentd `0.48.3` 拦。

## [0.62.3-alpha] - 2026-12-01

**采集路径加硬黑名单（不可配置）：凭据目录/文件永不采。**

- 网关在写入时按**真实路径**（canonicalize 后）判定：
  - 目录段：`.ssh` / `.gnupg` / `.aws` / `.kube` / `.docker` / `.password-store`；
  - 前缀：`/proc` `/sys` `/dev` `/run/secrets` `/root` `/etc/shadow*` `/etc/gshadow*`
    `/etc/sudoers*` `/etc/ssh` `/var/lib/docker`。
  命中就 400 —— **即使落在 `allowed_source_roots` 内**（roots 是业务边界，这张表是凭据边界）。
- 与 agentd `0.48.2` 的文件级黑名单配套：网关判“目录在哪”，agentd 判“具体哪个文件”。

## [0.62.2-alpha] - 2026-12-01

**`source_id` 不再需要人填：新增接口由网关按目录派生。**

- 新增 `POST /api/v1/admin/agents/{agent_id}/custom-log-sources`：请求体同 `PUT`（不含 id），
  `source_id` 由目录派生（`/home/logs/myproj` → `home-logs-myproj`）。
  - **同一目录再提交幂等**：复用已有 id，不会长出两条；
  - 不同目录撞到同一个 slug（非 ASCII 被剥掉后可能相同）→ 追加 `-2`、`-3`…；
  - 形状与 `validate_source_id` 同口径（≤64、`[a-z0-9-]`、字母/数字开头）。
- `PUT /{source_id}` 保留给编辑：id 由新增时返回，**编辑不允许改**（它同时是数据面的 `unit`，
  改它等于换了一个来源）。
- 校验逻辑抽到 `validate_upsert_input`，`PUT` / `POST` 共用同一份。

## [0.62.1-alpha] - 2026-12-01

**`ApplicationLog` 改走标准受权流：配置 ≠ 授权。**

### 变更

- `POST /api/v1/admin/agents/{agent_id}/work`（`family = ApplicationLog`）不再 400 拒绝：
  授权时按这台机器 `/custom-log-sources` 的配置物化常驻工作
  （`unit_id = application-log-<source_id>`）。没有配置时回 409，并点名先去「采集目录」页配置。
- `check_family_grantable` 对「按主机配置」的面（`ApplicationLog`）**不**要求知识库单元 ——
  它的就绪来自每台机器的配置，而不是 `catalog.toml` 的 `units`；其它面不变。
- 自定义采集目录的写/删**不再自动派活**：未授权时只落配置（`work_status = not_granted`）；
  已授权时变更刷新下发内容，删到最后一条时工作转 `revoked`。
- `GET /api/v1/admin/content` 的 `families[]` 新增 **`host_configured`**，前端据此显示
  「按主机配置」而不是「未建单元」。

## [0.62.0-alpha] - 2026-11-30

### 新增（自定义采集目录 → `ApplicationLog` 面）

- **新端点**（仅 API、不做界面）：
  - `GET    /api/v1/admin/agents/{agent_id}/custom-log-sources`
  - `PUT    /api/v1/admin/agents/{agent_id}/custom-log-sources/{source_id}`
  - `DELETE /api/v1/admin/agents/{agent_id}/custom-log-sources/{source_id}`

  一条配置 = 一个采集目录（必须在 `[collection] allowed_source_roots` 内）+ 可选
  `suffixes` / `multiline` / `exclude_globs` / `drop_if_contains`。幂等写（同 `source_id` 覆盖）。
- **配置即授权**：写入/删除会**同步**物化 `ApplicationLog` 面的常驻工作
  （**一个目录一个单元**：`application-log-<source_id>`，`rule_ref = agent_uplink`）。
  拆单元是为了让 agentd 的 `input_id` 稳定：同一单元里增删来源会让其它来源从头 tail、
  丢掉停机期间的字节。最后一条删完，工作转 `revoked`。
- **能力不齐就不落库**：旧 agentd 不认 `suffixes`（或读法）时写入直接 409，并点名缺的能力。
  **未上报能力（`None`）也按缺算**加法能力 —— 否则会存下一条“页面显示已配置、agent
  整份拒收”的幽灵配置（`drop_if_contains` 这类减法维度仍按降级处理）。
- 写入顺序是「先校验/物化、再落库」，保存工作失败时回滚该条配置 —— 避免“保存成功但没下发”。
- **知识库 `UnitSource.suffixes`**：策展侧也能给目录 / glob 来源加文件名后缀（装载期校验
  字面后缀、拒绝通配）；派活时与自定义目录走**同一个** wire 字段。
- 通用授权接口拒绝直接授权 `ApplicationLog`（指向 custom-log-sources，避免“模板里没这个面”的误报）。

### 兼容性

- `WorkSpecSource.suffixes` 是新字段：旧 agentd 会整份拒收，所以派活前按
  `LogsCapabilities.suffixes` **裁源**（不是去字段降级）。
### 已知缺口（数据面）

- 数据面**还没有 `ApplicationLog` 的 WPL/OML**：本面的 `LOGRAW` 帧会落到 `raw_log` 的
  `#[no_match]` 旁路，那条 OML **只输出 `raw_msg`/`log_type`，不保留 `family`/`unit`**；
  若该 sink 接到网关 `/api/v1/ingest/agent-logs`，会因缺 `agent_id` 被 400 拒收。
  即：采集与上行通了，但“记录归属 ApplicationLog”这件事要等数据面补规则/OML/sink。
  上线前需要同批补 `application_log` 的 WPL/OML + sink 路由，或明确接受只落 `raw_log`。

### 兼容性

- `WorkSpecSource.suffixes` 是新字段：旧 agentd 会整份拒收，所以派活前按
  `LogsCapabilities.suffixes` **裁源**（不是去字段降级）。
- **升级顺序：先升网关，再升 agentd**（agentd 0.48 的状态报文带新能力字段，旧网关拒收）。
## [0.61.0-alpha] - 2026-11-29

### 移除（资产清单下线，改由数据面走 atlas）

- 删除两个只读端点：`GET /api/v1/admin/software`（按软件看机器）与
  `GET /api/v1/admin/agents/{id}/software`（按机器看软件）。资产发现已改为
  经 DSNAP 数据面进 atlas、由 field 页面统一展示，网关不再自己算这份派生清单。
  这是**不兼容变更**：仍在调这两个端点的客户端需要切到 field 侧接口。
- 删除 `agent_software_inventory` 表（迁移 `0050_drop_agent_software_inventory.sql`）。
  旧迁移 `0007_*` 保留不动 —— 删已应用的迁移会让升级时对不上、启动即失败。
- 删除网关侧对应的存储层与设计模型：`src/infra/store.rs` 的
  `StoredSoftwareEntry`/`SoftwareInventorySummary`/`StoredSoftwareHolding`/`SoftwareHolder`
  与 6 个 trait 方法、`src/infra/sqlite_store.rs` 的实现与自愈逻辑、
  `src/api/software_ops.rs`、`src/app/inventory.rs`，以及 `Control.Agent.Inventory` 模型。
- 上报路径同步收紧：`agent_ops` 不再在重复上报时触发清单重建，去除相关自愈分支。

## [0.60.0-alpha] - 2026-11-28

### 变更（批量安装码默认有效期 1 分钟 → 5 分钟）

- `[agent] batch_bootstrap_ttl_seconds` 的默认值改为 **300 秒（5 分钟）**（上限仍是 600 秒）：
  1 分钟常常只够装两三台，一批首装还没跑完窗口就没了；5 分钟够走完一批。
- 只改**部署默认值**：管理面设置过「批量安装策略」的（`source=setting`）与显式配了这个键的现场
  不受影响；已经发出的批量码仍按它签发时的窗口走，不会被改设置提前作废或放宽。

## [0.59.0-alpha] - 2026-11-28

### 新增（容器指标独立面 `ContainerMetrics`）

- 采集面词表新增 `ContainerMetrics`：容器运行指标（**每个容器**一条序列）。与 `HostMetrics` 的粒度
  不同（整机 vs 每容器，与把 `ProcessMetrics` 拆出去同构），与 `ContainerWorkload`（容器 stdout 日志）
  是完全不同的两类内容。
- 来源 kind `ContainerMetrics`：`target` **只认 `auto`**（含空，兼容旧网关）—— 采哪些容器是本机发现的事实。
  写容器 id / 运行时路径一律不可执行，页面给可操作原因而不是「未知类型」。
- 预检白名单与派活求值同源：新单元的 `match` 用 `path_exists:` 判「这台机器有没有容器运行时」
  （`/run/containerd`、`/var/run/containerd`、`/run/docker`、`/var/run/docker`），四条路径自动进探测白名单。
- 旧 agent 未达 `min_agentd_version` 时单元在派下前就被裁掉（`agent_too_old`），不会派下去再报 unsupported。

### 变化（采集状态：空集不是故障）

- 指标域的 `idle` 且**本机说不出原因** → `no_targets`（信息级），不再把整面拉成「部分失败」。
  一台没跑容器的机器不再因为「容器指标零目标」被判成采集有问题。
- `idle` 但**带原因**（关键进程签名一条没命中 / 容器运行时读不了）仍算 `target_not_ready`，
  并把这句原因带到管理面 —— 「授权了为什么没数据」能直接看到。

### 新增（导出器运行参数由知识库下发）

- 新端点 `POST /api/v1/agent/exporter-policy:poll`：下发导出器二进制的**搜索目录**（按平台）
  与可选周期/超时覆盖，数据在 `wist-knowledge` 的 `exporters.toml`。
- 装载时校验，不过则**整份拒载**（宁可不采，也不按半份坏策略跑）：`id` 必须在契约
  `EXPORTER_IDS` 闭集里（数据引入不了新命令）；`bin_dirs` 必须是绝对路径、不含 `..`、
  且落在网关的系统目录白名单内；`period_secs` / `timeout_secs` 在上下界内。
- 旧包没有 `exporters.toml` 照常工作（端点回“无策略”，agentd 用内置目录表）；
  旧 agentd 从不调这个端点。

### 新增（批量安装码：一分钟内可给多台新主机首装）

- 管理面新增 `POST /api/v1/agent/install-code/batch`：签发**短时、窗口内可复用**的注册码
  （默认 60s，`[agent] batch_bootstrap_ttl_seconds`，上限 600s）。窗口到点即失效，
  每次显式签发 —— 不是站点级长期共享凭据。
- 批量码另设**注册台数上限** `[agent] batch_bootstrap_max_uses`（默认 200，上限 10000，
  `0` 非法）：时间与次数是两个独立旋钮 —— 泄露时最坏能加进来多少台不再随窗口长度放大。
  到上限后同窗口内再注册一律拒（对外口径与其它 token 失败一致），需重新生成。
  响应在 `AgentInstallCode` 全字段之外**追加** `max_uses`，供页面显示台数上限。
- 两个旋钮可在**管理面**当场调整（`GET/POST /api/v1/admin/agent/install-policy`），
  不必改配置文件 + 重启：只影响之后签发的批量码，已发出的码按签发时的窗口/台数走。
  `[agent] batch_bootstrap_*` 仍是**部署默认值**；未在管理面设置过时生效值回落到它们。
  响应带 `source`（`setting` / `config`）与 `limits`，页面据此显示来源并做输入约束。
  库里越界的策略行（被外部改坏）不放行，回落部署配置；**策略读不出来时拒绝签发**
  （fail-closed）—— 否则管理员把策略调严后，一次读失败会按可能更宽的部署默认发码。
- 批量码支持**主动作废**与**替换**：`POST /api/v1/agent/install-code/batch/revoke`
  立即吊销同租户/环境下仍可用的批量码（泄露时不必干等窗口）；签发新码时也会**原子替换**旧码
  （吊销与插入同一事务，并发签发不会留下两张可用码）。一次性安装码不受影响；
  包地址解析失败时不会作废旧码（先确认能发行，再替换）。
- 安装页新增「批量安装」模式：点一下生成、显示剩余秒数，三种架构命令复用同一张 token；
  批量模式**不会**在页面打开时自动签发（短时码的寿命不该烧在等用户复制上）。
- 注册 token 的预留语义按用途分开：一次性码（`max_uses = 1`）仍整张占用（`Reserved`）；
  多用途码预留时保持 `Active`，容量靠 `used_count` 逐次计数。否则同一窗口内第一台在途时，
  其它机器连取配置/取包都会被一起拒掉（`validate` 只认 `Active`），批量安装根本装不起来。
  失败回滚对两种码都只归还一笔。

### 变更（依赖）

- 升 `wist-contracts 0.16.1`（`ContainerMetrics` 来源与 `metric_domain()`）；
  `api 0.15` / `metrics 0.22` / `validate 0.14` 本版未动（`^0.16` 可解析到 0.16.1）。

### 升级注意

- 先升网关（本版），再升 agentd（≥ 0.45.0），最后才录入/激活带 `ContainerMetrics` 单元的知识库包。
  旧网关遇到未知来源 kind 会把整个单元判成不可采 —— 不会坏事，但容器指标面暂时不出现。

## [0.58.2-alpha] - 2026-11-27

- 管理面新增 `POST /api/v1/agent/install-code/batch`：签发**短时、窗口内可复用**的注册码
  （默认 60s，`[agent] batch_bootstrap_ttl_seconds`，上限 600s）。窗口到点即失效，
  每次显式签发 —— 不是站点级长期共享凭据。
- 批量码另设**注册台数上限** `[agent] batch_bootstrap_max_uses`（默认 200，上限 10000，
  `0` 非法）：时间与次数是两个独立旋钮 —— 泄露时最坏能加进来多少台不再随窗口长度放大。
  到上限后同窗口内再注册一律拒（对外口径与其它 token 失败一致），需重新生成。
  响应在 `AgentInstallCode` 全字段之外**追加** `max_uses`，供页面显示台数上限。
- 两个旋钮可在**管理面**当场调整（`GET/POST /api/v1/admin/agent/install-policy`），
  不必改配置文件 + 重启：只影响之后签发的批量码，已发出的码按签发时的窗口/台数走。
  `[agent] batch_bootstrap_*` 仍是**部署默认值**；未在管理面设置过时生效值回落到它们。
  响应带 `source`（`setting` / `config`）与 `limits`，页面据此显示来源并做输入约束。
  库里越界的策略行（被外部改坏）不放行，回落部署配置；**策略读不出来时拒绝签发**
  （fail-closed）—— 否则管理员把策略调严后，一次读失败会按可能更宽的部署默认发码。
- 批量码支持**主动作废**与**替换**：`POST /api/v1/agent/install-code/batch/revoke`
  立即吊销同租户/环境下仍可用的批量码（泄露时不必干等窗口）；签发新码时也会**原子替换**旧码
  （吊销与插入同一事务，并发签发不会留下两张可用码）。一次性安装码不受影响；
  包地址解析失败时不会作废旧码（先确认能发行，再替换）。
- 安装页新增「批量安装」模式：点一下生成、显示剩余秒数，三种架构命令复用同一张 token；
  批量模式**不会**在页面打开时自动签发（短时码的寿命不该烧在等用户复制上）。
- 注册 token 的预留语义按用途分开：一次性码（`max_uses = 1`）仍整张占用（`Reserved`）；
  多用途码预留时保持 `Active`，容量靠 `used_count` 逐次计数。否则同一窗口内第一台在途时，
  其它机器连取配置/取包都会被一起拒掉（`validate` 只认 `Active`），批量安装根本装不起来。
  失败回滚对两种码都只归还一笔。

## [0.58.2-alpha] - 2026-11-27

### 修复（采集授权：一次旧实测会让一个面永远授不了权）

- **根因**：`collection-preflight` 的路径实测是**一次性**写入的（只在 agent 回传时落库），
  而事实摘要每 5 分钟上报一次。此前合并两份路径事实时**无条件**用实测覆盖摘要，
  于是「预检跑在日志文件还不存在时」得到的负向结论会永久压住后来变真的事实。
  现场表现：auditd 已经启动、`/var/log/audit/audit.log` 就在，`POST /admin/agents/<id>/work`
  仍回 `409 no unit selected for PrivilegeExecution: ... match_unsatisfied(path_exists:...)`；
  而 409 的自动重探只判「证据缺失」，探全了（只是旧了）就再也不探，问题不会自愈。
- 路径维度改为**谁新用谁**（比较 `probe.observed_at` 与事实摘要的 `observed_at`）：
  实测只在确实更新时才覆盖摘要；页面的 `probe.source` / `observed_at` 与求值同源，
  不会再出现「页面说用的是实测、判定其实用的是上报」。
- 409 触发的自动重探改为「证据缺失**或实测过期**」：当路径实测是权威来源且超过
  `STALE_PROBE_SECONDS`（10 分钟）时，重新入队一次路径探测，人下一次重试即可拿到新结论，
  不必自己去点「预检」。事实摘要的年龄不触发重探（它本来就每 5 分钟刷新，
  且 `observed_at` 是发现快照的时刻，拿它当“实测过期”会让正常机器每次 409 都白跑一次探测）。

## [0.58.1-alpha] - 2026-11-24

### 新增（命令队列带 `action_id`，页面能跳到执行详情）

- `GET /admin/agent-commands`（及单机口）每个 `action_plan` 行多一个 `action_id`
  （取自计划 `meta.action_id`，其它命令恒为 `null`）。队列行只有一行回执摘要，
  「删了什么 / 为什么失败」在执行结果里，页面靠它跳过去。

### 修复（两处状态不一致）

- **签发成功但下发失败**：此前先把审批单标为「已签发」再入队，入队失败就直接返回 ——
  审批单永久显示已签发、队列里却没有命令，重签又被 `approval_already_issued` 拒。
  现在入队失败会**回滚「已签发」标记**（`clear_action_approval_issued`），这张单可以重签。
- **结果已入库但命令没结单**：此前只记一条 warn 就回 200，agent 收到 2xx 即删本地信封，
  队列就永远停在「执行中」而结果页有数据。现在这种情况回 **5xx**，agent 会重发
  （结果入库与结单都幂等，两边最终一致）。

### 变更（命令回执带上人读原因）

- 队列 `detail` 现在把 `exit_reason`（**机器码**）与失败步的 `stderr_summary` 拼在一起：
  `执行结束：rejected（unsupported_platform：op disk.cleanup.apply 不支持当前平台 macos）`。
  只给一个 code 时，现场还得去查代码才知道是“哪个 op、哪个平台”。
- 旧版 agentd 不回 `stderr_summary` 时，回执与以前完全一致（不会多一个空冒号）。

### 测试

- `command_queue_exposes_the_action_id_of_plan_commands`（计划行带 id、其它行为 null）
- `clearing_the_issued_marker_makes_the_approval_signable_again`（回滚后能重签）
- `an_action_result_without_a_matching_command_is_still_accepted`
  （**反向闸**：`settle` 返回 0 行是正常，不能回 5xx 让 agent 无限重送）

## [0.58.0-alpha] - 2026-11-23

### 变更（审批终端拆为独立仓 `wist-approve`）

`wist-approve` 从本仓的 workspace 成员拆成**独立制品仓**（`dayu-sec/wist-approve`），
CI 对齐 `wist-agentd`（三平台构建 + 静态 musl 自证 + 包命名），版本与网关同一发车。

- 本仓不再构建、也不再烘制审批终端：`build-approver-cli` job、镜像内的
  `/usr/share/wist/approver-package` 一并移除；`Cargo.lock` 随之少了 CLI 的依赖树。
- 分发面（`/api/v1/approver/…`）改为从**包管理**里取制品（与 agent 安装包同一套：
  录入来源 → 网关拉取并缓存 → 分发地址与摘要同源）。

### 新增（`wist-approve` 变成字符界面：键盘就能完成审批）

以前审批人得背一串子命令（`list` → `show` → `approve --sign`）。现在**不带参数直接跑**就进
全屏字符界面：左边列表（待审批 / 已批准 / 全部），右边是**将要被签的字节渲染出的摘要**，
`a` 批准、`s` 签发、`A` 批准+签发、`x` 驳回、`Enter` 确认、`?` 帮助、`q` 退出。

- 子命令**全部保留**：脚本 / CI / air-gap（`submit` 带文件进出）没有终端，也不该需要。
  非终端环境不带子命令 → 直接拒绝并提示改用子命令。
- 界面不改变信任边界：签名仍在本机，私钥不出本机；右栏摘要与确认框里的摘要都由
  `signing-payload` 本地重算后渲染（与签名同一份字节）。
- 动作可用性与网关状态机同口径：pending 才能批/驳，approved 且未签发才能签；
  没私钥时签发类直接拒绝并给出生成命令。
- 空闲 15 秒自动重拉列表；全部状态变化都会在状态行留一行。
- 新增依赖：`ratatui` + `crossterm`（Rust 交互式终端的事实标准）。仓库里**没有先例**——
  其它组件都不是给人操作的交互式工具，这次为审批人破例。
- 测试：纯逻辑（过滤档、选中夹取、动作状态机、状态文案）+ **`TestBackend` 真实渲染断言**
  （头部网关/钥匙状态、列表过滤、确认框含摘要）；共 7 条新增。

### 修复（审批终端装完不在 PATH 上、且还得手敲参数）

- 二进制默认装到 **`$HOME/bin`**（与 `gx` 的 `_pub_local` 同一约定）；`WIST_BIN_DIR` 可直指目录，
  `WIST_PREFIX=/usr/local` 保留为旧用法。
- **安装即带来源**：install.sh 把 `gateway` 与 `ca_file` 写进 `~/.wist/config.toml`，
  CLI 新增 `--config`（默认就是这个文件）并默认读取 —— 装完直接跑，**不需要任何参数**；
  命令行参数 / 环境变量（`WIST_GATEWAY` / `WIST_CONFIG`）优先于配置。
  配置里**只有公开信息**；token 是凭据，仍由管理员单独下发到 `~/.wist/approver.token`。
- 配置写错要报错：显式 `--config` 指向不存在的文件、或文件里有未知键，都直接失败，
  不静默降级成「要 --gateway」。
- 网关 CA / 私钥 / token 仍在 `$HOME/.wist`；安装提示分情况（目录已在 PATH 就直说），
  并提示旧位置 `$HOME/.wist/bin` 的副本可删。

## [0.57.1-alpha] - 2026-11-23

### 修复（审批终端装不上：制品内置进镜像，现场不再需要手工投放）

**症状**：审批人按页面上的命令装机，`curl … /api/v1/approver/install/<triple>/install.sh`
回 **503 `approver_package_unavailable`** —— 镜像里根本没有这个文件，需要有人登录网关主机
手工跑一次投放脚本。多站点 / 四十台起步的现场，这一步一定会被漏。

- 三个平台的 `wist-approve`（Linux x86_64 / arm64 静态 musl + macOS arm64）**烘进网关镜像**：
  `/usr/share/wist/approver-package/<triple>/wist-approve`，与网关版本天然一致，且隔离站点
  （没有外网）也能分发。分发面解析顺序：**站点覆盖 → 镜像内置**。
- 站点目录 `<state>/approver-package/` 保留且**优先级更高**：某个站点要不等网关发版就换 CLI，
  仍可覆盖（`wist-gateway-stack` 的 `scripts/install-approver-package.sh`）。
- 非容器部署可用 `WIST_APPROVER_PACKAGE_DIR` 指到自己的制品目录。
- 加了两条防止静默漂移的测试：路径解析顺序（覆盖优先 / 回落内置 / 都没有 → 503），
  以及 `BUILTIN_PACKAGE_DIR` 必须与 `docker/Dockerfile` 的 `COPY` 目标逐字一致
  （两边漂了就是现场 503 而单测全绿）。
- 代价：镜像增大约 7 MB（三个平台的静态二进制）。宁可镜像大一点，也不要「每次发版都指望有人
  登录网关主机手工投放」。

### 修复（`wist-approve` 测试偶发红灯）

临时目录名原用 `pid + 纳秒`，并行测试在同一时间片里可能取到相同的值 → `generate_to` 撞
「目标已存在」偶发失败（发版门禁上 1/20）。改为进程内自增序号 + 先清残留目录。

## [0.57.0-alpha] - 2026-11-23

### 新增（外部签发：审批与签名移到客户侧）

审批权必须在**客户**手上：我们代签不算审批。这一版把签发拆成「网关只收签名」：审批人用自己机器上的
`wist-approve` 投票 + 用私钥签名，网关只做校验与留痕。**私钥永不进网关**。

- 新增 `GET /api/v1/admin/approvals/{id}/signing-payload`：返回**将要被签的字节**
  （`plan` 原文 + 服务端事实 `approvers` / `plan_digest`），CLI 据此本地重算摘要并渲染人读摘要。
- `POST /api/v1/admin/approvals/{id}/issue` 接受可选 `attestation`（`{}` / `null` 回退到原来的
  网关自签，老客户端不受影响）。外部证明走**七条校验**：形状、算法、摘要与待签字节一致、
  `approval_ref` 绑定、审批人数与风险相符、有效期不越计划到期、签名对得上已登记公钥。
- 新增审批公钥登记面 `GET/POST /api/v1/admin/approver-keys`、`DELETE /api/v1/admin/approver-keys/{key_id}`：
  导入即验 Ed25519 SPKI 并算指纹；**吊销过的钥匙默认不会被一次重导静默复活**（需显式 `reactivate`，
  判定在 SQL 的 `CASE` 里，不可被并发绕过）。
- 新增审批终端分发面 `GET /api/v1/approver/packages|install|digests`（**公开无鉴权**）：
  客户/隔离站点只连得上自己的网关。安装脚本内嵌包 sha256，`/digests` 另外给出脚本摘要供人核对；
  平台只认三个白名单 triple，文件名固定，不做目录遍历。
- `wist-approve`（workspace 成员，V1 CLI）：`key generate|show`、`list`、`show`、`approve [--sign]`、
  `reject`、`sign`、`submit`、`status`。摘要与规范化**复用 `wist-contracts`**（不写第二份，
  否则「签的东西」和「机器验的东西」会漂）；未知 op / 未知字段直接拒绝；签完本机再验一遍。
- CLI 制品随 release 出三平台 tarball（`wist-approve-<tag>-<triple>.tar.gz`），Linux 为**静态 musl**
  （审批人的跳板机常是老系统）；`--version` 打印发布 tag 与目标平台，便于对账。

### 升级注意

- **agentd 不受影响**：外部证明对 agentd 就是一份普通 attestation（形状与网关自签相同）。
- 现场要另外做两步，否则审批人装不上 CLI / 签了也不生效：把 `wist-approve` 制品投放到网关
  （`wist-gateway-stack` 的 `scripts/install-approver-package.sh`）、把站点签署公钥钉进 agentd 的
  `[attestation] trusted_keys` 并先以 `enforced = false` 观察。
- **临时缺口**：审批接口仍用 admin token（角色分离排在后续版本），发布说明里必须写明。

## [0.56.0-alpha] - 2026-11-23

### 新增（执行结果列表：刷新页面后还能找回历史）

**症状**：响应命令执行成功了，网关也收到了结果、`action_result` 表里也有数据，
但用户刷新页面后**再也没有入口**看到这条结果 —— 发起页的预览只活在当次会话里，
`actionId` 一刷新就丢。用户体感是「执行了但没有任何反馈」。

- 新增 `GET /api/v1/admin/agents/{agent_id}/action-results?limit=N`：
  按 `received_at` **时间倒序**返回这台机器最近的执行结果（默认 10 条，上限 50 条）。
- 每条结果原样透出 `report` 报文（网关不镜像结构）+ 元信息
  （`action_id` / `execution_id` / `plan_digest` / `final_status` / `reported_at` / `received_at`），
  前端可据此展开 `candidates` 与逐项明细。
- 未注册的 agent → 404；`limit` 越界夹到 `1..=50`（不报错、不返回空列表）。
- 抽出 `action_result_view`，单条与列表共用同一份字段映射，避免两边漂移。
- 新 store 方法 `list_action_results`（`ORDER BY received_at DESC LIMIT ?`）；
  为它补了 store 往返/排序/agent 隔离测试与 API 列表测试。

## [0.55.0-alpha] - 2026-11-22

### 修复（`action_plan` 命令永远显示「执行中」）

**症状**：命令队列里那些 `action_plan` 一直是 `claimed`，`outcome` 永远为空 ——
即使机器早就执行完、结果也回来了。

**根因**：agent 只在「取走」时回报 `accepted`，执行完**没有终态 ack**
（本地队列条目里没有 `command_id`，agent 侧无法按命令结单）。
网关收到执行结果时也只落库，没有回头把命令结单。

- `report_action_result` 落库后**顺手结单**：按 `(agent_id, kind=action_plan, params.meta.action_id)`
  把未终态的那条改成 `acked` + `succeeded`/`failed`，`detail` 写「执行完成（N 个步骤）」
  或执行器给的 `exit_reason`。
- 只改**尚未终态**的那条：重复上报（agentd 会重试）幂等，已结单的不会被改写。
- 结单失败只告警、不影响「结果已存下来」：队列显示滞后一拍，不会丢数据。
- 新 store 方法 `settle_action_plan_command`（条件 UPDATE + `json_valid` 护住非 JSON 的 params）。

## [0.54.0-alpha] - 2026-11-22

### 新增（发起响应：执行结果落库 + 目标画像）

两项都是为了让「发起响应」能在页面上真正走通：

- **执行结果落库**：`POST /api/v1/agent/action-results` 过去**只回 ack、结果直接丢弃**
  （命令队列只有 `outcome` 与一行 `detail`）。现在把整份 `ReportActionResult` 写进新表
  `action_result`（migration `0046_action_result.sql`，启动自动迁移），
  **按 `(agent_id, action_id)` 幂等**（重试不产生第二行），报文**原样存**（`report_json`），
  网关不镜像它的结构 —— 镜像一份就会在契约加字段时静默丢数据。
- **读回结果**：`GET /api/v1/admin/agents/{agent_id}/action-results/{action_id}`
  - 200：元信息 + `report`（整份报文，JSON 对象）；
  - 404 `action_result_not_found`：还没收到（发起页据此继续轮询）。
- **目标画像**：`GET /api/v1/admin/agents/{agent_id}/plan-target`
  - 返回一份 `ActionPlan.target` 的形状（`agent_id` / `instance_id` / `node_id` / `host_name`
    / `platform` / `arch`）。
  - `platform` / `arch` **只来自 agent 上报的事实摘要**（`std::env::consts::OS/ARCH`，
    与 opcode 的平台词表同源）；没报过就回 `409 action_plan_target_unknown`，
    **不编默认值** —— 一份会被签名的计划里写错系统信息，事后没法分辨是谁写错的。
- 落库失败回 500（agentd 带 `report_attempt` 重试），结果不该静默丢掉。

## [0.53.0-alpha] - 2026-11-22

### 新增（响应授权单：**时间窗授权**）

授权从「只有单次审批」变成**两条并列的授权来源**：

| 来源 | 粒度 | 用什么换 |
|---|---|---|
| `action_approval` | 一份计划（绑 `plan_digest`） | 一次审批 |
| **`response_grant`（新）** | 一台机器 + 风险上限 + 时间窗 | 一次「批发」授权 |

- 新表 `response_grant`（`migrations/sqlite/0045_response_grant.sql`），**启动时自动迁移**。
- 新端点：`GET / PUT / DELETE /api/v1/admin/agents/{agent_id}/response-grant`
  - `PUT` 请求只收 `max_risk` / `opcodes?` / `duration_minutes?` / `reason?`；
    **期限由服务端算**（客户端不发绝对时刻），默认 24h、范围 15min～7d；
  - 一期风险上限封在 **R2**（R3 必须一次一议）；
  - `DELETE` 是**软删**（打 `revoked_at`），撤销后仍能读到 `state = revoked`。
- 下发闸门（`POST /agents/{id}/plans`）：
  - 有有效授权单且 `风险 ≤ 上限`（可选 opcode 白名单）→ 放行；
  - 否则回 `403 response_grant_missing` / `_revoked` / `_expired` / `_not_yet_valid` / `_insufficient`。
- **放行时由网关即时签发证明**：`approval_id` / `approval_ref` 都是 `grn_…`，
  用同一把 `[plan_signing]` 私钥。**契约零改动** —— agentd 看到的仍是一份
  「摘要对得上、签名验得过」的计划，本地终审逻辑一行不用改。
- 审计可区分来源：`apv_…` = 人批的，`grn_…` = 窗口内授权的（审批页与命令队列都看得到）。

### 变更（安全收紧，升级注意）

- **直发端点不再接受客户端自带的 `attestation`**（回 `400 action_plan_invalid`）。
  网关没有信任锚（那是 agentd 的），无法判断一份证明的真假；照单全收等于任何人
  自造一个证明就能绕过授权。已签发的计划只由网关自己入队（审批流 / 授权单）。
- **R0/R1 不再「免费直发」**：必须先给机器签发授权单，否则回 `403 response_grant_missing`。
  升级后如果只读响应发不出去，先到「采集授权 → 响应授权」页给机器签一张。
- **R2 靠授权单放行时需要 `[plan_signing]`**：没配私钥回 `503 plan_signing_unavailable`，
  不做「跳过签名」的降级。

### 变更（审批策略：多票 → **单次审批**）

- `required_approvers_for`：R3 从 2 降到 **1**。`POST /agents/{id}/approvals` 不再因为
  「R3 需要两名审批人」回 `409 approval_policy_unsupported` —— R3 现在和 R2 一样，
  一人批一次即可签发。
- `approval_policy_unsupported` 仍在词表里（对外契约，删除属破坏性变更），但**本版不再产生**。
- **升级顺序**：被管机的 **agentd 必须 ≥ 0.41.0**。agentd 0.40.0 把 R3 下限硬编码成 2，
  会拒绝本版签发的「1 人 R3」证明（`approval_insufficient`）。仍然是「读者先发」。
- 契约不变：`ActionPlanApproval.required_approvers` 字段保留（在签名覆盖范围内）。

## [0.52.0-alpha] - 2026-11-22

### 新增（B 线：审批 → 签发 → 下发）

控制面闭环。审批绑的是**内容摘要**，不是 `action_id`：

- `POST /api/v1/admin/agents/{agent_id}/approvals`：提交**未签发**的计划。
  网关铸 `approval_id` 并**写回** `constraints.approval_ref`（客户端自填的一律被覆盖），
  然后算 `plan_digest` 存库。id 形如 `apv_{agent}_{micros}_{rand4}`：4 字节随机后缀
  + 3 次有界重试，让「同一微秒两次提交」不会变成 500（撞主键是极端情况，
  但不能成为正常路径的失败模式）。
- `POST /api/v1/admin/approvals/{id}/votes`：投票。审批人身份来自 **bearer token 指纹**
  （`admin:<sha256 前 12 位>`），客户端不能自填。
- `GET /api/v1/admin/approvals/{id}` / `GET /api/v1/admin/approvals?agent_id=…`：查状态。
- `POST /api/v1/admin/approvals/{id}/issue`：满足人数后签发。签发时**重算 digest** 并与
  审批时比对，不一致回 `409 plan_changed_since_approval`（重走审批，而不是重签一份新的）。
  默认签发后**直接入队**（`?dispatch=false` 可只签发）。

新表（`migrations/sqlite/0044_action_approval.sql`）：`action_approval` + `action_approval_vote`。
投票主键 `(approval_id, approver)`：同一个人改主意是**覆盖**，不是加一票。

新配置段：

```toml
[plan_signing]
key_file = "/etc/wist-gateway/plan-signing.key"  # Ed25519 PKCS#8 PEM
key_id = "gw-plan-k1"
issued_by = "gateway:wist-gateway-1"
ttl_seconds = 3600
approval_ttl_seconds = 86400
```

- **没配私钥就不签发**：`issue` 回 `503 plan_signing_unavailable`，不做「跳过签名」的降级。
- 签发私钥支持 **OpenSSL 的 PKCS#8 v1 布局**（`openssl genpkey -algorithm ed25519`）：
  ring 的 `from_pkcs8` 对这种嵌套 OCTET STRING 回 `VersionNotSupported`，现在加了回退解析。
  运维照文档生成密钥就能启动 —— 这条只靠真机自检才能发现（单测一直用的是 ring 生成的密钥）。
- `init-config` 模板补 `[plan_signing]` 注释块（含 openssl 生成与 `chmod` 命令）。
- 启动日志新增 `event=PlanSigning configured=… key_id=…`：配置是否生效不必等到第一次审批。
- `POST /agents/{id}/plans` 加了一道**摘要一致性**检查：带 attestation 但内容对不上 →
  `400 plan_digest_mismatch`（网关不验签，但能在投递前拆穿「批完又改」）。
- 一份已签发的计划只能被签发一次（`issued_plan_json IS NULL` 做 CAS），重复签发回 `409`。

### 已知边界（本轮刻意）

- **私钥在网关**是临时状态：审批与签发同在控制面才能先把闭环跑通。代价是「网关被控 = 可自签」；
  center 接手签发后这条限制才消失。
- **R3 在单 admin token 下不支持**：同一个指纹只能投一票，凑不出两个审批人。
  `create` 时就回 `409 approval_policy_unsupported` 并说明原因，而不是等到 `issue` 说人数不够。

新错误码：`approval_not_found`、`approval_not_required`、`approval_incomplete`、
`approval_expired`、`approval_closed`、`approval_already_issued`、
`approval_policy_unsupported`、`approval_load_failed`、`approval_store_failed`、
`plan_changed_since_approval`、`plan_digest_mismatch`、`plan_signing_unavailable`。

审批单的落库 / 读取有自己的码（`approval_store_failed` / `approval_load_failed`），
**不复用** `agent_command_*`：看到 `agent_command_store_failed` 的人会去查命令队列，
而实际是审批表写失败。

### 依赖

- 新增 `wist-validate` 直依赖（审批前先过契约形状校验）。

## [0.51.0-alpha] - 2026-11-22

### 新增（E2：执行能力落库 + 入队前能力闸）

- `agent_instances` 新增 `exec_capabilities`（JSON）：agentd 状态上报的「本机能跑哪些 opcode /
  支持哪个执行 profile」现在**落库**。`NULL` = 还没报过（E2 之前的 agentd）；
  一次没带（旧心跳）**不会**把最后一次可信的清单擦掉（与 `logs_capabilities` 同口径）。
- `POST /api/v1/admin/agents/{agent_id}/plans` 在**入队前**做能力闸：
  - 还没报过能力 → `409 action_plan_capability_unknown`（提示升级 agentd），
    而不是排一条注定被回 `capability_missing` 的计划；
  - 计划要的 op（`required_capabilities` ∪ `program.steps[].op`）不在上报清单里 →
    `409 action_plan_capability_missing`，message 同时写「要什么 / 报了什么」；
  - `constraints.execution_profile` 不在上报的 profile 里 → 同样是 `409 ..._missing`。
- 为什么要并上 `program.steps[].op`：`required_capabilities` 是计划作者的**声明**，
  它可以漏写；真正会跑的是步骤里的 op —— 两边取并集，漏写的计划也拦得住。
- 能力闸只是**前置拦截**：agentd 仍按自己的 opcode 注册表再判一遍（两边口径不同，不互相替代）。

### 变更（依赖）

- 无契约变更：`AgentStatusReport.exec_capabilities` 自 `wist-api 0.13.1` 已在报文里，
  本版只是把它写进库并在下发前使用。

## [0.50.0-alpha] - 2026-11-22

### 新增（下发 ActionPlan：`kind = action_plan`）

- 新增 `POST /api/v1/admin/agents/{agent_id}/plans`：请求体是一份完整的 `ActionPlan`，
  网关原样写进命令队列（`kind = action_plan`），由 agent 的下一次状态上报取走。
- 只做**投递**：不做审批、不做能力预检（`exec_capabilities` 还没落库）、不做签名。
  本地终审在 agentd（结构 / 过期 / 目标 / 能力 / 审批），失败时 ack 带
  `plan_rejected:<code>`。
- 投递前只校验两件事：计划能按契约解析；`plan.target.agent_id` 与路径一致
  （不一致回 `400 action_plan_target_mismatch`，且不入队）。
- 与其它命令的差别：**不覆盖**同 kind 的待执行命令（两份计划是两件事）；
  重复由 agentd 的 `action_id + plan_digest` 去重。

### 变更（依赖）

- 对齐 `wist-contracts 0.13.0` / `wist-api 0.13.1` / `wist-metrics 0.20.1`。
  `AgentStatusReport.exec_capabilities` 已随 api 一起进来，本版**只解析不落库**。

## [0.49.1-alpha] - 2026-11-21

**旧网关收不下的新知识包，现在会说「先升网关」而不是「内容不合法」。**

- 录入知识包时，**上游版本闸门先于内容校验**：包内 `compat.json` 的 `requires` 不满足当前网关时，
  直接回 `409 package_incompatible`（带要求的版本号），不再先报 `422 package_content_invalid`。
  现场表现：新包里的采集来源（如 `KeyProcessMetrics`）旧网关不认识，原来的报错会把人引去查知识库内容，
  而实际动作是升网关。
- 失败时仍会清掉 `.staging-*` 副本，不在 `state/knowledge/` 留半成品。

## [0.49.0-alpha] - 2026-11-21

### 新增（关键进程指标的派活支持）

- 新采集面 `ProcessMetrics` + 新来源 `KeyProcessMetrics` 验收：`is_collectable_source` 认得
  签名列表（`unit:kafka|port:9092|exe:kafka`），目标约束统一走契约的 `accepts_target` ——
  未知前缀 / 空值 / 值带空白 / `exe` 写路径 / `port` 越界一律拒，不会静默无数据。
- 面词表同步到模型（23 个面）：`FAMILIES` / `LINUX_ONLY_FAMILIES` 加 `ProcessMetrics`，
  与 `families.mju`、`catalog.toml` 的一致性由测试钉住。
- 依赖：`wist-api 0.12 → 0.13`、`wist-metrics 0.19 → 0.20`（整条链随 `wist-contracts 0.12` 一起升）。

### 新增（安装脚本支持 CentOS / RHEL 6：upstart）

- `install.sh` 不再把 Linux 无条件当成 systemd：提权后按 `systemctl` / `/etc/init` + `initctl`
  判定，步骤标题、完成语与「看状态 / 看日志」命令都按实际管理器给出（CentOS 6 上正确显示
  `upstart` + `initctl status`，而不是让人去敲不存在的 `systemctl`）。
- 既无 systemd 也无 upstart 的精简镜像上提前告警，并指向 `WIST_AGENTD_SERVICE=0` 逃生口，
  而不是等到第 4 步才失败。
- 真正的托管选型仍在 `wist-agentd service install`（本轮已支持 upstart）；脚本侧只做提示，
  两边判定同源，极端环境下不一致也不会装错。

### 修复（非交互运行静默退出）

- `[ -r /dev/tty ]` 只判权限，不是「有控制终端」：CM/CI、`ssh host 'sh install.sh'` 下为真但
  打开返回 ENXIO，配上 `set -e` 会**静默退出**（连“缺 token”提示都不打）。改为 `have_tty()`
  （试开一次），非交互时正常走到「missing WIST_ENROLLMENT_TOKEN」并给出取得命令的说明。

## [0.48.0-alpha] - 2026-11-14

### 新增（云资产采集：工作授权代替开关）

采集指令从「一个共享布尔开关」改成「按 worker 下发授权」。设计见
`docs/design/harvest-work-grant.md`。

- **worker 面（mTLS，与 agentd 同一把 `agent-ca`）**
  - `POST /api/v1/harvest/enroll`：一次性接入券 + CSR 换客户端证书（37 天）；
    **先签后消费券**（CSR 坏了不烧券）；主体由网关按 `worker_id` 填。
  - `POST /api/v1/harvest/credentials:renew`：用上一张证书链式续期。
  - `POST /api/v1/harvest/work:poll`：一次性拿到 `standing` + 未了结的 `one_shot` + `sequence`
    （**同一读事务**，否则客户端会按旧 seq 跳过新 spec）。
  - `POST /api/v1/harvest/work:ack`：确认收到的 `plan_version`（落后/超前都回 `stale`）。
  - `POST /api/v1/harvest/work:result`：一次性工作的执行结果，**一个事务**里判终态 →
    写结果 → 推进工作行；迟到的终态不覆盖已终结的结果。
- **管理面（admin bearer）**
  - `POST /admin/harvest/enroll-ticket`、`GET /admin/harvest/workers`、
    `POST /admin/harvest/workers/{id}/revoke`；
  - `PUT /admin/harvest/standing`（`plan_version` 在 SQL 里 +1）、
    `POST /admin/harvest/standing/{work_id}/{pause|resume|revoke}`；
  - `POST /admin/harvest/one-shot`、`POST /admin/harvest/one-shot/{work_id}/cancel`；
  - `GET /admin/harvest/works`：standing + ack 三态（`in_sync` / `awaiting_ack` / `drift`）+
    一次性工作与结果。
- 新表（`0042_harvest_work.sql`）：worker / credential / standing / one_shot / ack / result / sequence / ticket。
  过期的一次性工作在 poll 与页面刷新时惰性回收（`expired`）。

### 变更（破坏性）

- **删掉** `GET /api/v1/harvest/control` 与 `harvest_setting` 表（D5：不做兼容层，混版 fail-closed 停采）。
  迁移把旧表**重命名为** `harvest_setting_removed_0042`（保留审计事实，不删数据）。
- 升级后不会自动合成 standing：同栈部署由 `wist-harvest bootstrap` 用本机数据源建 `plan_version=1`，
  跳机部署需要到页面重新授权。

### 升级注意

- 采集器必须同批升到 `wist-harvest >= 0.6.0`：旧采集器只认 `[control]`/旧端点，会在解析配置时直接失败。
- 需要 `wist-api >= 0.12.0`（`harvest_work` 报文面）。

## [0.47.0-alpha] - 2026-11-13

### 新增（云资产采集开关：中心持有，采集器自拉）

- 新表 `harvest_setting`（单行）+ 两个接口：
  - `GET /api/v1/harvest/control`：挂在**明文 ingest 监听**上，给 `wist-harvest` 轮询
    （同栈内网，不必为它准备 TLS 信任锚）；沿用管理面 admin token。
  - `GET` / `PUT /api/v1/admin/harvest`：管理面读写，写入时记 `updated_by`（admin token 指纹）。
- **默认关闭**：装上去不等于开始采。采集器对读接口的 5xx 处理是 fail-closed，
  所以「读不到」和「明确关闭」在接口层必须区分（库不可用时回 5xx，不回落成 `false`）。

## [0.46.0-alpha] - 2026-11-12

### 新增（调查授权 / 能力上报）

- `AgentDataManifest` 增 `investigation_granted`（网关上界 ∩ 本机 grant）与
  `investigation_capabilities`（agentd 自报能力面），随每 60s 机队上报送到中心：
  中心开放面据此回答「这台主机实际开了哪些调查面、能跑哪些题」。
- 两个集合**分开上报**：`Some([])` = 确实全关；`None` = 旧网关 / 旧 agentd 还没报，
  中心不能把「没上报」当成「全关」。

### 兼容性

- 字段是加性的：旧中心忽略；旧网关不报时中心返回 `grant_reported=false`。
- 依赖 `wist-control` 的新字段（本地联调走 path；发布需先发 control 新版本）。

## [0.45.0-alpha] - 2026-11-10

### 新增（采集状态多字段透传）

- Agent 本机工作视图里的采集结果现在给出三个正交字段：`collectionPrerequisites`
  （`ready` / `blocked`）、`collectionResult`（`success` / `partial` / `failure` /
  `cancelled` / `pending`）、`collectionReasons`（`[{kind, subject, detail}]`），
  来自 `wist-contracts 0.11.0`；网关原样透传给中心与页面。
- 旧 `collectionStatus` / `collectionDetail` 继续输出（由新字段派生），供未升级的
  中心 / 页面使用。

### 为什么

- 缺 `smartctl` 这类**前置条件不满足**不该显示成采集失败：现在能表达成
  `blocked` + `cancelled` + `missing_tool`，装上工具自动恢复。

### 兼容性

- 新增字段可选，旧中心忽略即可；但**旧网关会拒收带新字段的 agentd 上报**
  （`deny_unknown_fields`），所以升级顺序必须是本版网关 → 新 agentd。

## [0.44.1-alpha] - 2026-11-10

### 修复

- **在飞闸不再把「已过期但还没回收」的调查当成在跑**：`has_pending_agent_command`
  增加待执行窗口下界（`requested_at_ms >= now - PENDING_COMMAND_TTL_MS`）。
  此前回收只跑在「agent 状态上报」与「管理面读取」两个入口上：一台离线机器的
  一条 `queued` 调查（1h 前）会让中心后续下发**永久 409 `investigation_in_flight`**，
  而中心只读自己的库，碰不到那两个入口 —— 等于死锁。现在过窗的行自动失效，
  真正在飞的（窗口内）依旧拦。

### 兼容性

- 纯行为修正，接口与错误码不变。

## [0.44.0-alpha] - 2026-11-10

### 新增

- **命令队列只读口**：agentd 要执行的一次性命令现在有统一的观测面 ——
  `GET /api/v1/admin/agents/{agent_id}/commands`（单机）与
  `GET /api/v1/admin/agent-commands`（全机队）。把散在各功能页（调查 / 重采 /
  刷新 / 指标标签）的命令收敛成一队，回答「这台机器现在要执行什么、哪些是中心下发的」。
  - `state` 闭集：`queued` / `claimed` / `acked` / `expired` / `superseded` / `all`，
    未知值 400 `invalid_state`。`expired` / `superseded` 虽然写了 `acked_at`，
    但单独成态 —— 它们**没有执行过**。
  - 队列态按**先到先执行**升序（谁是下一条一眼可见），终态按新 → 旧。
  - `source` 由 `requested_by` 派生：`center` / `admin` / `system`。
  - `counts` 给的是队列态计数（不受 `state` 过滤影响），页面徽标用它。
  - 只读：不新增入队通道，也不改 agentd 投递协议。

### 修复

- **主机身份兜底**：`GET /api/v1/admin/agents/{agent_id}/host/metrics` 与
  全机队指标在注册表画像为空时（证书首触重建 / 老数据 / 被手删）回落到数据面的
  `system_host_info`（`host_name` / `host_ip`），不再返回空主机名与空网卡。
  注册表有值时仍是权威（它带全量网卡列表），逐字段合并、不整体覆盖。

### 兼容性

- 纯加性：新增两条 GET 路由与一个错误码 `invalid_state`；既有端点与投递协议不变。
- 依赖 `wist-control 0.21`。

## [0.43.0-alpha] - 2026-11-10

### 新增

- **中心下发调查（gateway-plane 端点）**：`POST /api/v1/gateway/agents/{agent_id}/investigations`
  （环回-only，由 gwlinkd 转发）。与 admin 端点**同一个内核**，差别只有三件：
  `command_id` 可由中心传入、同 id 重试幂等（200）、同 agent 在飞时 409。
- **机队视图带上调查任务状态**：`GET /api/v1/gateway/agents` 每台 agent 多一个
  `investigations[]`（最多 3 条 / 7 天，新 → 旧）。状态来自 agentd 已有的心跳回执，
  不新增拉取通道。

### 修复 / 约束

- 带 `command_id` 的调用**不再静默取代**同 kind 未确认命令（取代会让先发的永不执行，
  而中心的回执却说「已受理」）；改用 G4 在飞闸。admin 端点行为不变。
- 新增错误码：`investigation_command_conflict`、`investigation_in_flight`、
  `gateway_investigation_loopback_only`。

### 兼容性

- 依赖 `wist-control 0.21`（`AgentRuntimeStatus.investigations`）。
- admin 调查端点、报告目录读、授权面完全不变。

## [0.42.0-alpha] - 2026-11-09

### 新增

- **环回「Agent 明细」面带数据清单**：`GET /api/v1/gateway/agents` 每台 agent 增加
  `data_manifest` —— 采集授权（面 / 版本 / 实测结论 / 来源）与调查数据（报告摘要）。
  授权来自网关自己的 `standing_work` 台账，实测来自 agentd 既有状态心跳，调查来自网关
  报告目录；中心「Agent 状态」页据此回答“这台机器上有什么数据”。

### 兼容性

- 加性字段：旧 gwlinkd 解析时直接忽略（`AgentRuntimeStatus` 没有 `deny_unknown_fields`），
  旧中心也不受影响。要让清单到达中心，需要 gwlinkd ≥ 0.21.0（负责转报）。

## [0.41.0-alpha] - 2026-11-09

### 新增

- **采集目录支持 `container:` 匹配条件**：采集单元可以按「本机跑着哪些容器」门控
  （命中容器名或镜像名里的关键词，如 `container:postgres`）。macOS 上库/中间件跑在
  Docker 的 Linux VM 里，宿主既看不到它的进程、发布端口也常落在临时端口段 —— 这条条件让
  数据库指标这类采集面在容器现场能正确展开。需要 agentd ≥ 0.30.0 上报容器名；旧 agent
  只是让该条件「无法判定」（单元不展开），不会误判成「不满足」。

### 变更

- **`[knowledge] allowed_maturity` 认发布通道名**：`alpha` = `experimental`、`beta` = `preview`，
  装载期归一成 `manifest.json` 的规范值并去重（`beta,preview` 不会变成两条 `preview`）。
  规范值写法保持兼容，未知值仍然拒绝。以前写 `alpha` 会让网关**启动即拒**，与打包侧
  按 tag 写 `maturity` 的命名对不上。

## [0.40.11-alpha] - 2026-11-08

### 新增

- **Agent 采集结果可见**：接受并透传 agentd 上报的 `local.standing[].collection`（采集状态 +
  原因 + 观测时间），「Agent 工作」页可直接看到每个采集面到底采成没采成。依赖
  `wist-contracts 0.10.4`。
  - **升级顺序**：先升 gateway，再升 agentd（旧网关不认识新字段会拒收整份状态上报）。

### 变更

- **采集面闭集删除四个已废弃的指标面**：`KafkaMetrics` / `PostgresMetrics` /
  `MysqlMetrics` / `DorisMetrics`。它们自 0.9.3 起已无单元、且确认没有历史数据，
  与知识库 0.9.4 同步删除；旧知识包不再能激活包含这些面的内容。

## [0.40.10-alpha] - 2026-11-08

### 修复

- **0.40.9 的镜像起不来**（容器无重启，退出码 `127`）：
  `error while loading shared libraries: libgcc_s.so.1: cannot open shared object file`。
  Rust 产物动态链接了 `libgcc_s.so.1`（panic 展开用），而 `distroless/**base**-debian13`
  不含它。改用 **`cc`** 变体（实测只大 1.1 MB：压缩后 20.3 vs 19.2 MB）。
  - 误判原因：发布前用**从 0.40.7 镜像里提取的旧二进制**做的本地验证，那个没依赖
    libgcc；CI 新构建的产物有。已把“必须用 cc 而不是 base”写进 Dockerfile 注释。

## [0.40.9-alpha] - 2026-11-08

### 变更

- **运行镜像换成 `distroless/base-debian13:nonroot`**（原 `ubuntu:24.04`）：压缩后
  **38.2 MB → 19.2 MB**（本地实测）。为什么不用 debian12 / alpine：二进制是 glibc 动态链接，
  最高需要 `GLIBC_2.38`，debian12 的 2.36 不够，alpine 是 musl 更不行。
  - 镜像里**没有 shell**：gateway 的排障脚本（`show-wparse-state.sh` /
    `diagnose-wparse-drift.sh`）都是 `docker exec` 到 **wparse** 容器，不受影响；
    但直接 `docker exec --it wist-gateway sh` 现在会失败。
  - 时区不受影响：栈的 compose 本来就挂 `TZ=:/etc/tz-runtime/localtime`，不依赖镜像内置 tzdata。
- **镜像发布拆成每架构一个 job + manifest 合并**（原是 `--platform amd64,arm64` 一次构建）：
  两个架构并行，每个 job 只下载自己的一份二进制（~25 MB 而不是 50 MB），一个架构失败
  不再拖死另一个；最终 tag 由 `docker buildx imagetools create` 合并（与 Prometheus
  官方发布流水线同形）。
- `cache-to` 从 `mode=max` 改为 `mode=min`：单镜像只有三层，`max` 会把基础镜像层也导出到
  gha cache（官方文档里 `preparing build cache for export … maximum timeout reached` 的成因）；
  按架构分 scope，避免两个 job 互相覆盖。
- `provenance: false`：合并 manifest 时不再多出 `unknown/unknown` 条目。

## [0.40.8-alpha] - 2026-11-08

### 变更

- **镜像构建不再走 QEMU**（docker job 从 13:49 → 预期 2~4 分钟）：`docker/Dockerfile`
  的目标架构阶段里原来有两层 `RUN`（`apt-get install ca-certificates` 与 `useradd`），
  `linux/arm64` 那一侧只能靠 QEMU 模拟，一次就是几分钟，而且没有构建缓存，
  **每发一个 tag 就重付一次**。现在：
  - 根证书在 `FROM --platform=$BUILDPLATFORM alpine:3` 阶段用 `apk` 装（原生架构，几秒），`COPY` 进最终镜像；
  - 删掉没用的 `useradd`：栈的 compose 已钉 `user: "999:999"`，镜像改成同一数值
    （`COPY --chown=999:999` + `USER 999:999`），以前那个 `wist` 系统用户根本没人用；
  - 最终阶段不再有任何 `RUN`，因此 release 流水线也去掉了 `setup-qemu-action`；
  - 加 `cache-from/to: type=gha`，基础镜像层不再每次重拉。

  实测（本地 M2，同一 Dockerfile）：改前 amd64 152.9s / arm64 211.9s，其中
  `RUN apt-get` 一层就 136.0s；改后双平台合计 52.5s，除 `apk` 外每层 0.1s。

## [0.40.7-alpha] - 2026-11-08

### 修复

- **预发布知识包不再挂一条无关的“身份不一致”警告**：`wist-release` 升到 0.6.2，
  `compat.json` 的 `version`（组件版本，= `version.txt`）与包版本（tag，带 `-alpha` / `-beta`）
  只比数字核心。之前每个 `-alpha` 包录入时 `compatibility.status` 都是 `warn`，
  报「`compat.json` 自报 version 是 `0.9.3`，与包的版本 `0.9.3-alpha` 不一致」——不影响安装，
  但会把真正的兼容性问题淹掉。

## [0.40.6-alpha] - 2026-11-08

### 变更

- **采集面词表加两个领域面**：`DatabaseMetrics` / `MessageQueueMetrics`（对应 `wist-knowledge`
  0.9.3 的指标面收敛）。目的是让「模型 ↔ 网关常量 ↔ 知识库词表」三处保持一致。
  运行期仍以知识库的 `[[families]]` 为准，本常量只作旧包回落。
  四个旧面（`KafkaMetrics` / `PostgresMetrics` / `MysqlMetrics` / `DorisMetrics`）保留在词表里（已废弃、无单元）。

## [0.40.5-alpha] - 2026-11-08

### 新增

- **知识包成熟度闸门（`[knowledge] allowed_maturity`）**：录入包时校验包内 `manifest.json`
  的 `maturity`（`wist-knowledge` 打包侧按 tag 通道写入：`-alpha`=experimental /
  `-beta`=preview / 无后缀=stable）。
  - 不在允许列表 → **409 `package_maturity_not_allowed`**（包本身合法，是策略不允许）；
  - `maturity` 写错值 → 422 `package_manifest_inconsistent`（是包自己的错）；
  - 缺省 `["stable", "unknown"]`：`unknown` 给**没有该字段的旧包**（0.9.2 及更早），
    否则升级网关后连旧包都录不进来。要收紧就在配置里显式写。

### 修复

- `Cargo.lock` 里 `wist-gateway` 的版本停在 `0.40.2`（与 `Cargo.toml` 的 `0.40.4` 不一致），
  随手更新 —— 否则 `--locked` 构建会因自身版本漂移而失败。

## [0.40.4-alpha] - 2026-11-07

### 修复

- **`Cargo.toml` 的版本自 0.40.1 起就没再跟上 `version.txt`**：`gx adm` 只改
  `version.txt`，而发版提交漏了 stage `Cargo.toml` —— 导致 `v0.40.3-alpha` 的二进制
  `--version` 仍报 0.40.1（镜像 tag 却是 0.40.3）。本版补上并重新发一版。
  （后续建议：CI 加一条「`cargo metadata` 版本 == `version.txt`」的闸门。）

## [0.40.3-alpha] - 2026-11-07

### 新增

- **采集目录认识外部系统指标来源**（配合 `wist-knowledge 0.9.2` / `wist-contracts 0.10.3`）：
  `SOURCE_KINDS` 不再手抄，改为从契约的 `CollectionSourceKind` 取；
  「active 单元必须有可采来源」的闸门改为**按能力分派**：
  `collect_metrics` 额外接受 `KafkaCluster` / `MysqlInstance` / `PostgresInstance` / `DorisCluster`
  （后四者的 `target` 只认 `auto`），`collect_logs` 仍只认文件 / 导出器 / 指标周期。
  单元详情接口的 `executable` 标记同步按能力判定。
- `FAMILIES` / `LINUX_ONLY_FAMILIES` 追加 `KafkaMetrics` / `PostgresMetrics` / `MysqlMetrics` /
  `DorisMetrics`（与模型 `families.mju`、知识库 `[[families]]` 逐字一致）。

### 修复

- **调查报告用例里的固定时间戳会随墙钟过期**（`ts = 2026-10-30`，而报告保留期默认 7 天）：
  到期后 `admin_investigation_*` 两条用例会把「报告被保留期清掉」误报成红灯。
  改用相对当前时间生成。

### 变更

- 主机指标端点（`/api/v1/admin/agents/{id}/host-metrics` 与 `/host-metrics`）在注册表
  机器画像为空时（证书首触重建 / 老数据 / 被手删），回落到数据面 `system_host_info`
  的 `host_name` / `host_ip`；两处都有值时仍以注册表为准（它带全量网卡列表，指标侧只有单值主 IP）。
  `node_id` 不受影响：它只在注册表，指标侧没有对应值。
- 兜底时 `ipAddresses` 是**裸地址**（如 `10.0.0.9`，指标侧不带网卡名）；注册表来源仍是
  `en0 10.0.0.9/24` 原格式，前端 `summarizeAddresses` 两种都能解析。

## [0.40.1-alpha] - 2026-11-06

### 修复

- **macOS 主机的安装命令现在可用了**：此前它靠「钉住网关证书」校验下载到的安装脚本 ——
  网关前面挡着终止 TLS 的代理 / 负载均衡、或网关重签证书换了钥时，命令一律报
  `curl: (90) public key does not match pinned public key`，且已发出去的命令会整批失效。
  现在与 Linux 同形：校验脚本自身的 sha256，证书怎么换都不影响。
  **已发出的 macOS 安装命令需要重新复制一次**（形态变了）。

## [0.40.0-alpha] - 2026-11-05

### 变更（内容平台：认识 `container_cri` 读法）

- **依赖 `wist-contracts 0.10.1`**（从 0.10.0）：读法词表 `MULTILINE_MODES` 新增
  `container_cri`，采集目录可以声明它（kubelet `/var/log/containers` 的 CRI 日志多行合并）。
  没有代码改动 —— 词表在 contracts 里，网关只是把包里的值原样校验、原样下发给 agent。
- 搭配关系：知识库 `wist-knowledge 0.9.1` 的 `compat.json` 要求 `wist-gateway >= 0.40.0`；
  本版是第一个能**载入**该目录的构建（旧版会在校验目录时把 `container_cri` 当成未知读法，
  整包拒载）。agentd 侧需要 `>= 0.25.0` 才能真正折叠，旧 agent 由能力清单裁掉这条来源（不阻断）。

## [0.39.0-alpha] - 2026-11-03

### 新增

- 管理面**手工刷新入口** `POST /api/v1/admin/agents/{agent_id}/refresh`：`what` 为闭集
  （与 CLI `refresh --only …` 同一套词），复用通用 `refresh` 命令面，不另开端点。
  `what` 空表 / 未知来源 → 400（`empty_refresh_what` / `unknown_refresh_source`），未知 agent → 404。

### 修复

- **Agent 总览的资源趋势恢复**：读 VM 时改回规范名（`agent_cpu_ratio` / `agent_admin_latency_seconds` …）。
  0.21 改名前，写侧用规范名、读侧还在查旧点分名（`agent.cpu.percent`），曲线一直是空的，
  而两侧各自的单测都能过。

### 变更

- **agent 自身指标只由数据面写入**：网关不再把状态报文里的同组值写进 VM（两个写入者会在同一台
  VM 上产生两条同义序列，`count`/`sum` 类查询双计）。状态里的值仍入库，页面即时值不变。
- 指标名 / label / 单位换算改由 `wist-metrics::names` 提供（与 agentd、center 同一份常量）。

### 升级注意

- `agentd < 0.20`（不发自观测指标帧）的机器没有自观测历史；即时值仍在。

## [0.38.3-alpha] - 2026-11-03

### 修复（label 机制 review 第二轮）

- **同机多实例不再随机挑角色**：一台机器同时跑 `kafka@broker-1` 与 `kafka@controller-1` 时，
  原先按字典序取第一条证据定 `role`，等于随机写一个角色。现在跨**整组证据**看：
  只有一个不同角色词才写，多个 → 不写（规范 §13：多角色节点只写主角色，其余用 one-hot 指标）。
- 注：注册表注册一个实例（`kafka@broker-1`）仍会让同模板的其它实例命中 `app`
  （模板名比对），这是有意的。

### 测试

- 新增「多实例 → app 仍判定、role 留空」「同角色多实例 → role 写出」用例。

## [0.38.2-alpha] - 2026-11-03

### 修复（label 机制专项 review）

- **管理面视图的 `kind` 写错了**：`GET/PUT/DELETE …/metrics-labels` 回的是
  `agent_metrics_labels`，而契约里管理面是 `admin_agent_metrics_labels`
  （线上按 `kind` 分支的脚本会认错报文）。
- **组合校验看错了层**：`PUT` 原先只校验「部署默认 + 覆盖」，于是「删掉手工 `app`、
  而推断层仍能给出 `app`」这种完全合法的改动会被 400 拒掉。改为校验**三层合并后的生效值**。
- **推断出的 `role` 会挂在被覆盖掉的 `app` 上**：`app` 被手工覆盖成别的值后，
  推断层给出的 `role`（只在原 app 的登记表里成立）必须一起撤掉，否则会写出
  `{app="redis", role="broker"}` 这种语义错的值。
- **网关可能下发非法值集**：部署默认 6 个键 + 推断 2 个键会超上限，而 agent 对选择类
  label 是**整包拒收**的（现场表现为“改了标签但指标没变”）。现在读路径先降级：
  丢推断层 → 仍非法则下发空表，并各记一条事件。
- `DELETE` 覆盖后回显改走同一条读路径（原先手写合并会漏掉推断层）。

### 测试

- 新增 12 条用例：管理面/agent 面 `kind`、未知 agent、空改动不涨版本、删除手工 `app`
  在推断可用时允许、覆盖 `app` 后推断角色被撤、超上限降级、错误 `kind`、超 6 对请求等。

## [0.38.1-alpha] - 2026-11-03

### 修复

- **推断证据参与网关自算的内容摘要**：`gateway_digest` 漏了新字段，后果是「只换了服务单元」
  的上报被判成 `duplicate` 丢掉 —— 指标会永远带着旧 `app`，且没有任何一层能发现。
  补了回归用例（证据变化不算重复上报）。

## [0.38.0-alpha] - 2026-11-03

### 新增

- **`app` / `role` 的推断**（`app::metrics_registry`）：拿事实里的**高置信度证据**
  （systemd 单元 / 容器名）命中注册表闭集，判不出就留空（`{app=""}` 可查），绝不猜。
  - `kafka@broker-1` 按模板名 `kafka` 命中 app，实例名里的 `broker` 用来定 `role`；
  - 一台机器命中两个 app（混跑）→ 留空并记一条事件（主机口径不适用，规范 §3.4 规则 5）；
  - 注册表按文件 **mtime 缓存**：补登记**不必重启网关**；读坏时沿用上一份。
- `[metrics] registry_file`：注册表路径（策展数据，来自 `wist-knowledge`）。
  **写错就起不来**（静默降级成“不推断”在查询侧与“还没判定”无法区分）。
- 事实摘要新增 `service_units` / `container_names` 两列（`fact-v4`）。
- 管理面视图与 agent 拉取都按 手工 > 推断 > 部署默认 合并，`sources` 如实标 `inferred`。

### 变更（不兼容）

- 依赖 `wist-api 0.10.2+` / `wist-contracts 0.10`。
- **网关与 agentd 必须同批升级**：新 agentd 上报的摘要带两个新字段，
  旧网关（`deny_unknown_fields`）会 400 整包拒收。

## [0.37.1-alpha] - 2026-11-03

### 修复

- **选择类 label 的写入只读一次库**：版本号与“现有覆盖”必须来自同一份快照，
  否则并发两次写入会各自基于同一版 +1，其中一次被静默覆盖。
- **`DELETE` 改为写一条空覆盖（版本 +1）而不是删行**：删行会让版本回到 0，
  agent 侧看不出“先清空再写回同一份”的变化。

## [0.37.0-alpha] - 2026-11-03

### 新增

- **选择类 label 由网关下发**（`env` / `cluster` / `app` / `role` …）：
  - `[agent] metrics_labels`：部署默认值，启动期校验（键闭集 / 值文法 / `env` 闭集 / ≤ 6 对）；
  - `POST /api/v1/agent/metrics-labels:poll`：agent 拉取生效值（mTLS，身份取客户端证书）；
  - `GET|PUT|DELETE /api/v1/admin/agents/{id}/metrics-labels`：查看 / 逐键手工覆盖 / 清空覆盖。
    写入后给该 agent 排一条 `refresh` 命令，下一次状态上报（≤3s）即送达。
- 生效值 = 部署默认 ∪ 推断 ∪ 手工覆盖（优先级依次升高）；三层都没有的键**不发**，不猜。
- 手工覆盖与部署默认合并后再校验一次：两层各自合法不代表合起来合法
  （例如删掉 `app` 而部署默认里有 `role`）。

### 变更（不兼容）

- 依赖 `wist-api 0.10`（新增 `metrics_labels` seam 与 `refresh` 命令 kind）。

## [0.36.0] - 2026-11-03

正式发布（main 线）：内容与 [`0.36.0-alpha`] 相同，无代码变更。

## [0.36.0-alpha] - 2026-11-03

### 变更（不兼容）

- **主机指标只读规范名**：删除 `system.memory.total`、`system.load_average.1m`、
  `system.disk.usage`、`system.filesystem.usage` 等旧名的回退解析。
- 旧版本 agent 上报的旧名数据不再展示；Agent 与网关应在同一个版本窗口内升级。

## [0.35.0-alpha] - 2026-11-03

### 变更（主机指标查询对齐指标规范 v1）

- 主机指标查询改用新指标名（`system_load_average_1m`、`system_memory_total_bytes`、
  `system_disk_usage_ratio`、`system_filesystem_usage_ratio` 等）与语义化 label
  （`mountpoint` / `disk_role`）。
- 双写期**同时读旧名**：agent 未升级或新旧数据混杂时都能出图，网关与 agent 可以
  各自独立发版，不会出现空看板。
- 字节 / 比例在展示层换算回 `*_kb` / `*_percent` 字段，接口形状不变，前端无需改动。

### 修复

- 磁盘相关旧字段只读 `disk_role="system"` 的序列，`NaN` / `±Inf` 按缺值处理，
  不再返回 `null` 破坏前端解析。

## [0.34.4-alpha] - 2026-11-01

### 变更（流量检测：事实门与采集来源统一到同一路径）

- 跟随知识库 0.8.1：`linux-suricata-eve` 的来源与事实门都是 `/opt/suricata/logs/eve.json`
  （现场是自定义安装，不是发行版包的 `/var/log/suricata`），网关据此推导探针路径并派发
  `TrafficInspection`。
- 把「门与来源必须是同一路径」钉进用例：两处写岔**不会报错**，只是门探 A、采 B ——
  装了 Suricata 的机器永远「不满足」，或者采到别的东西。

### 测试（+2）

- 探针与采集来源同路径（`probe_paths` 里只允许出现一条，出现两条即写岔）。
- `LinuxHost` 只在探到 `eve.json` 时展开 `TrafficInspection`（漏派 / 误派分开断言）。

## [0.34.3-alpha] - 2026-11-01

### 改进（命令「正在跑」与「还没被取走」分开）

- 新增 `agent_commands.claimed_at`（迁移 `0038`）。agent 取走调查命令时会先回一条
  `outcome = accepted` 的阶段回报，网关只记「已认领」：`acked_at` 仍为空，命令仍在待下发集合里
  （agent 重启拿得到，agent 侧台账去重），终态到达时才收口。
- 管理面视图多一个 `claimed_at` 字段，页面据此把「等待认领」换成「调查中」。
- 重复的阶段回报不推后认领时刻；已 `expired` / 未知命令不接受阶段回报。

### 升级提示

- **本版要先于 agentd 0.18.4 上**。旧网关会把 `accepted` 当终态落库（命令被提前收口、
  真结果无处可写）。旧 agentd 不发这个词，先升网关没有副作用。
- 依赖 `wist-api ≥ 0.9.5`。

## [0.34.2-alpha] - 2026-11-01

### 修复（报告目录里有一个空文件，调查页就永远是空的）

- `data/out_dat` 里只要有 0 字节的 JSON（wparse 启动时建的 `ignore.json` / `error.json` 占位），
  读取端会把它当成「读预算已经用完」并**提前结束扫描** —— 排在它后面的 `agent-ivsrep.jsonl`
  一份也读不到，页面一直显示「报告目录里还没有这台主机的报告」（文件其实就在那儿）。
- 现在只有**预算真的用完**才停；空文件跳过，继续读后面的文件。
- 新增用例：0 字节文件排在报告前面时，报告仍必须被读到。

## [0.34.1-alpha] - 2026-11-01

### 修复（报告目录混放时「主机 → 调查」页永远空）

- 报告目录可以指到 `data/out_dat`（那里还有 `raw.json` / `gateway.json` / `ignore.json` 等日志 JSON）。
  读取端原来纯按**路径倒序**取前 32 个文件、总量 8 MiB：`agent-ivsrep.jsonl` 字典序排在最后，
  很可能被日志 JSON 把预算吃满后直接截掉 —— 文件就在目录里，页面却一直「报告未到」。
- 改为**先看是不是报告文件**（文件名含 `ivsrep`）再按路径倒序兑底；不属于报告的文件仍会扫
  （预算还有时），只是不再抢在报告前面。
- 新增用例：混放目录里 35 个 `z*.json` + `agent-ivsrep.jsonl`，报告必须还能读到。

## [0.34.0-alpha] - 2026-11-01

### 变更（调查授权默认全关，与采集面一致）

- **缺行 = 一个面都不开**：`granted_topics` 不再把上界当成默认授权。
  `[investigations] allowed_topics` 仍是环境上界，但每台机器要查什么必须**显式授权**
  （`PUT …/investigations/grant`，或在页面上勾选）—— 与采集面同一逻辑：没派过活就不采。
- `DELETE …/investigations/grant` 删行回到**默认全关**（旧构建里它等于“恢复继承上界 = 全开”）。
- `GET …/investigations` 的 `grant.inherited` 恒为 `false`（字段保留只为旧前端继续解析）；
  默认状态下 `grant.topics = []`、`effective_topics = []`。
- **升级影响**：已有部署升级后，没有授权行的机器将无法发起调查
  （403 `investigation_not_granted`），需要到「授权 → 调查授权」勾选。这是刻意的安全默认。
- 用例：`granted_topics` 默认空、下发前必须授权、收权与删行都不再等于放行。

### 新增（报告目录可配：`[investigations] report_dir`）

- 以前网关只读 `<data_plane work_dir>/data/ivsrep/`（`REPORT_DIR` 写死），而写入侧是
  数据面 `business.d/agent_ivsrep.toml` 的 `base` —— 两侧靠路径约定对齐，改一边就只能改代码。
- 新增 `[investigations] report_dir`：相对路径 = 相对 `[data_plane] work_dir`；
  **绝对路径** = 直接用它（不要求挂 work_dir，报告可单独挂一个卷）：
  缺省仍然是 `data/ivsrep`，旧配置不需要改。
- `GET …/investigations` 回带的 `report_dir.path` 就是真实读取的那份目录。

## [0.33.0-alpha] - 2026-10-31

### 新增（环回「Agent 明细」面：把网关机队送到中心）

- `GET /api/v1/gateway/agents?gateway_id=`（**仅本机**调用）：把网关注册表投影成上报契约
  `AgentRuntimeStatus`，供宿主侧 `wist-gwlinkd` 拉取后 mTLS 转报中心
  `POST /api/v1/gateway/agents/status`。中心「网关详情 → Agent 状态」页由此有真实数据。
- **机器身份**：投影带 `node_id` / `hostname` / `ip_addresses`（空值报 `null`，不写空串），
  中心页能回答“这是哪台机器”。依赖 `wist-control 0.19`。
- 准入沿用环回面通用判据（`LocalPeers`：环回 ∪ 容器默认网关 ∪ `[server] self_face_allow`），
  非本机 / 取不到 peer 一律 403。新错误码
  `gateway_agents_loopback_only` / `gateway_agents_missing_gateway_id`。
- 网关**仍不直连中心**（CR-003）：本面只面向本机常驻，出站仍由 gwlinkd 负责。

### 兼容性

- 纯新增面，不影响既有端点；`wist-control` 0.14 → 0.19（新增字段均为可选）。

## [0.32.1-alpha] - 2026-10-31

### 修复（发版链路：macOS runner 镜像下线）

- CI 矩阵 `macos-14` → `macos-15`。GitHub 从 10 月起对 `macos-14` 做 brownout，
  **11-02 永久下线**；期间 job 一启动就被 `cancelled`（`runner_name` 为空），
  连带把 `Upload to COS` / `release` / `docker` 变成 skipped。
- 因此 **0.32.0 从未产出制品**（GitHub Release / COS / 镜像都没有）。本版内容与它相同，
  只修了 CI，用于把 alpha 通道补发到位。

## [0.32.0-alpha] - 2026-10-31

### 新增（调查词表加四题：账号 / 持久化 / 暴露面 / 遥测健康）

- `TOPICS` 增加 `accounts` / `persistence` / `exposure` / `telemetry-health`：
  `[investigations] allowed_topics`、按机器授权与下发前校验都走同一份词表。
- 报告视图保留新契约的两个字段：
  * `findings_unknown`：“无法判定”不再被折叠成 0；
  * `judged`：`false`（如 `exposure`）时不得把证据渲染成“全部正常”；老报告按 `true` 处理。

### 配套

- agentd ≥ `0.17.0-alpha`（三题）、≥ `0.18.0-alpha`（遥测健康 + 报告头 `boot_id`）；
- web ≥ `0.27.0-alpha`（题目文案与 `judged` 渲染）。

## [0.31.1-alpha] - 2026-10-31

### 修复（仅格式：0.31.0 的 CI 红在 `cargo fmt --check`）

- 0.31.0 改了一行测试断言，超过了 rustfmt 的行宽导致 `Build & Test` 红。
  功能没变（夹紧值 300 从 0.31.0 起就生效），这个 patch 只是让发布标签的 CI 回到全绿。

## [0.31.0-alpha] - 2026-10-31

### 修复（`max_seconds` 被夹到 30s，磁盘调查永远扫不完）

- `POST …/investigations` 的 `params.max_seconds` 夹紧从 `1..=30` 改为 **`1..=300`**（与 agentd
  的 `MAX_SCAN_SECONDS` 同值）。旧值把 UI 传上来的大预算默默夹回去，而真实机器的 `/Users`
  有两百万条、一分多钟才扫完 —— 夹到 30s 等于“永远只给部分答案”。
- 不传 `max_seconds` 时依旧用 agentd 的默认值（现在是 **120s**），网关不替 agent 叠一层默认。
- 配套 agentd ≥ `0.16.0-alpha`（体量改按实际占用、条目上限改时间主导）。

## [0.30.0-alpha] - 2026-10-31

### 新增（调查词表加 `load`：负载过高）

- `src/api/investigations.rs` 的 `TOPICS` 增加 **`load`**（对应 agentd ≥ `0.14.0-alpha` 的
  `investigate load`）：下发校验、`allowed_topics` 默认集、按机器授权的上下界全部自动跟上
  （三处都是“词表 ∩ 配置”，不需要另加开关）。
- 新增测试 `the_vocabulary_covers_the_topics_the_agents_implement`：把「网关认识哪几题」钉住 ——
  漏改这里、只改了 agentd 的表现是「页面能选到、一下发就 400 `unknown investigation topic`」。
- 兼容：旧 agentd（不报 `load` 能力）上，页面按「能力 ∩ 允许集」自然看不到这一题；
  旧网关收到 `load` 会拒（400），所以**发布序：agentd 先、网关后**。

## [0.29.0-alpha] - 2026-10-30

### 新增（调查授权：按 agent 可改，即时生效）

- `PUT /api/v1/admin/agents/{agent_id}/investigations/grant` —— 设置这台机器的允许集：
  `{ "topics": ["disk"] }`，或 `{ "topics": [] }` 表示**这台机器显式全关**。
- `DELETE …/investigations/grant` —— **恢复继承**网关默认（删行，不存快照：默认会被改，
  存快照就会与该网关的策略默默分叉）。
- 授权分两层，语义刻意不同：
  - **上界** `[investigations] allowed_topics` = 环境策略（改配置 + 重启）；
  - **下界** 本表（迁移 `0037_investigation_grant`）= 这台机器开哪几面，页面可改、**即时生效**，
    且**只能在上界内收窄** —— 越界直接 403，不静默夹住（否则页面看到的与配置对不上）。
- 列表响应新增 `grant { inherited, topics, updated_at, updated_by }` 与
  `effective_topics`（= 上界 ∩ 下界 ∩ agent 自报能力）：页面直接拿生效集画菜单，
  不必自己拼三层交集；`inherited` 与“空数组”是两件事，页面要分开说。
- 新错误码 `investigation_not_granted`（403）与 `investigation_grant_store_failed`。
- 授权变更同样写 `updated_by = admin:<token 指纹>`：谁能改“哪台机器能查什么”必须可追。
- 只影响**下发**：已落盘报告的读取不受收权影响（取证记录不该因为事后收权就看不到）。

## [0.28.1-alpha] - 2026-10-30

### 变更（调查：授权与额度在界面上看得见）

- `GET /api/v1/admin/agents/{id}/investigations` 多回一个 `quota: { limit_per_hour, used_last_hour }`。
  以前页面只能看到一句 429，人得去翻代码才知道上限在哪、已经用了几次。
- `wist-gateway.toml`（`init-config` 生成的那份）补了 `[investigations]` 注释段：
  `allowed_topics` / `max_per_agent_per_hour` / `report_retention_days` 与它们的默认值。
  这之前这个授权开关**只存在于代码里** —— 不写这一段，运维不会知道有它。

## [0.28.0-alpha] - 2026-10-30

### 新增（一次性调查：下发 + 报告读取）

管理面新增一组端点，把「主机页发起一次只读取证 → agentd 当场查 → 报告回到网关本机」闭环：

- `POST /api/v1/admin/agents/{agent_id}/investigations` —— 下发一条 `kind = investigate` 的
  一次性命令（走既有命令通道，agent 在下一个状态上报回执里认领）。
  - `topic` 只认词表里的值（目前 `disk`），不认识就 400；
  - `path` 必须是绝对路径且不含 `..`；`top` / `depth` / `max_seconds` **由网关夹紧**
    （50 / 64 / 30），与 agentd 同值 —— 网关不放宽；
  - 同 `kind` 的未确认命令被覆盖（`superseded`）：连点只保留最后一次。
- `GET /api/v1/admin/agents/{agent_id}/investigations` —— 最近一次下发状态 + 该 Agent 的报告列表。
- `GET /api/v1/admin/agents/{agent_id}/investigations/{command_id}` —— 一份完整报告。
- 报告**不由网关接收**：wparse 把 ` IVSREP: ` 帧落到 `<data_plane.work_dir>/data/ivsrep/*.jsonl`，
  网关只读目录（与「采集日志」tail `data/out_dat` 同一模型、同一安全边界：
  固定推导路径、只认文本扩展名、不跟符号链接、文件数 / 字节 / 条数三重上限）。
- 归属只看**帧信封里的 `agent`**；同一 `command_id` 的重复投递保留 `seq` 最大的一条
  （数据面 at-least-once）。
- 新增错误码：`investigation_unknown_topic` / `investigation_bad_params` /
  `investigation_report_not_found`。

#### 调查的两道闸（G1 授权 / G2 能力）

- **G2 能力闸**：agent 在状态上报里报 `investigation_capabilities`
  （`{surfaces, privileged}`；`wist-contracts` 0.9.9 / `wist-api` 0.9.4）。
  网关落 `agent_instances.investigation_capabilities`，并在**入队前**校验：
  - 没报过（旧 agentd / 刚升级）→ **`409 investigation_unsupported`**，当作不可用；
  - 报了但面不在列表里 → 同样 409，并列出它自报的面；
  - 放行时把 `capabilities` 回带在响应里（页面据此提示“非 root = 部分答案”）。
  为什么拦在入队前：agentd 对不认识的题只能回 `failed`，管理面上“命令失败”与
  “这台不会 / 没升级 / 没权限”是两种完全不同的处置。
- **G1 审计**：`agent_commands.requested_by`（迁移 `0036`），值形如 `admin:<sha256(token) 前 12 位>`
  —— 能区分 token（含轮换前后）却不可反推；调查 / 重采 / 采集预检三条入队路径都写，
  视图里一并回显。
- ⚠ 升级顺序：`AgentStatusReport` 是 `deny_unknown_fields` 的，**网关先于 agentd**。
  旧 agentd 永远不报能力 → 调查菜单在它们身上一直置灰（属于预期）。
- 依赖 `wist-contracts` 0.9.9 / `wist-api` 0.9.4（registry）：契约先发，网关随之；
  与 `wist-agentd` 0.11 的先后顺序见下（网关先）。

#### 调查的另三道闸（G1 按面授权 / 配额 / 保留期）

新增 `[investigations]` 配置段，把「谁能查什么、能查几次、报告看多久」交给网关而不是 agent：

```toml
[investigations]
allowed_topics = ["disk"]        # 省略 = 全部已知面；空表 = 一个都不许
max_per_agent_per_hour = 12      # 0 = 不限
report_retention_days = 7        # 0 = 不限
```

- **按面授权（403）**：`allowed_topics` 与内置词表取**交集**（写错的 id 静默滤掉，不会 500）。
  被关掉的面在 `POST` 时回 `403 investigation_not_allowed`，错误里列出当前真正生效的面；
  下发响应与列表响应都回带 `allowed_topics`，页面照着它决定菜单项是否置灰。
  为什么是网关侧：agentd 只保证「能跑」，**谁允许在这台机器上读什么**是控制面的事。
- **配额（429）**：数的是**发起次数**（含被覆盖、未确认的），按 agent 每滑动小时计。
  拦的是“重试按钮连点 / 脚本误触”，不是成果 —— 因此不因确认而退还名额。
  `0` = 不限（给内网/开发环境留出口）。新增错误码 `investigation_quota_exceeded`。
- **保留期**：`report_retention_days` 之外的报告**不再出现在列表与详情**（回 `404`），
  但**不删文件**——报告目录是数据面（wparse）写的，网关只是读者，只读视图不该替写者删数据。
  时间戳缺 / 坏的报告按“未知时间”放行，宁可多看一条也不静默丢证据。
- 闸顺序：`allowed_topics`（403）→ 能力（409）→ 配额（429）→ 入队。
  先授权后能力：**这台不许查**和**这台查不了**要给出不同的处置，且前者不该泄露出能力细节。
- 报告读取改为**读尾部**：wparse 的 file sink 只追加、不轮转，`agent-ivsrep.jsonl` 会一直长；
  旧写法在文件超过上限时把整个文件跳掉，页面会从「有报告」突变成「没报告」（出事时最不能出现的假象）。
  现在按「新 → 旧」遍历文件（预算先花在新证据上），单文件只读尾部 2 MiB、丢掉被切半的首行。

## [0.27.0-alpha] - 2026-10-29

### 新增（采集日志：数据面输出文件 tail）

管理面新增两条只读接口，直接跟随 wparse file sink 的输出文件；页面「采集日志」据此做
`tail -f`，不用再 SSH 到宿主看 wparse 到底写出了什么：

- `GET /api/v1/admin/data-plane/output/files` —— 列出 `<work_dir>/data/out_dat`
  （兼容 `out_data`）下的文本输出，按修改时间倒序，带 `available` / `truncated`。
- `GET /api/v1/admin/data-plane/output/tail?path=…&offset=…&max_bytes=…` —— 按字节偏移
  增量返回；首屏取文件尾部窗口并跳到行首，文件被截断 / 轮转（变小）时回 `reset` 从新文件
  开头重读；UTF-8 多字节字符不会被切一半。
- 只开放文本扩展名（`*.log` / `*.json` / `*.jsonl` / `*.txt` / `*.csv` / `*.dat` 等）；
  二进制 sink 产物拒收。
- 安全边界与配置浏览一致：拒绝绝对路径 / `..` / 反斜杠；`canonicalize` 后必须仍在输出
  目录内；列表不展开符号链接；目录扫描有 512 文件 + 10,000 条目预算。
- 输出目录顶层不可读回 500（`data_plane_read_failed`），不伪装成「还没有文件」。
- 新增错误码：`data_plane_file_not_text`。
- 轮转检测目前只看文件大小：新文件若一上来就比旧偏移大，无法识别（当前栈未启用 file sink
  滚动，不在已知路径上）。

### 配套

- 栈：`wist-gateway-stack v0.7.0-alpha` 把宿主 `data-plane-run/data` 只读挂到容器
  `/data-plane/data`，网关按 `work_root/data/out_dat` 推导输出目录。
- 前端：`wist-gateway-web v0.21.0-alpha`（下拉选文件 + `grep` 式行过滤）。

## [0.26.1-alpha] - 2026-10-29

### 变更（发版带上升级兼容声明）

- 新增仓根 `compat.json`：`requires: { "wist-center": ">=0.24.0" }`，
  `supports: { "wist-gwlinkd": ">=0.18.0", "wist-agentd": ">=0.10.0" }`，
  `compat_mode=true` + `coexists_with: { "wist-center": ">=0.22.0" }`。
- 两个平台的 tarball 都带 `compat.json`（与二进制同级）；中心发布 / 计划批准时据此判定兼容性。

## [0.26.0-alpha] - 2026-10-29

### 新增（升级兼容检查）

按包内可选的 `compat.json`（`requires` / `supports` / `coexists_with` / `compat_mode` /
`bridge` / `reversible`，口径在 `wist-release` 的 `compat` 模块）在所有**包管理入口**做检查：

- **安装包录入** `POST /api/v1/admin/agent/install-package`（人工录入与中心环回推送**共用**这条内核）：
  先全部取包 + 验摘要 + 解析身份 + 兼容检查，**全部平台通过后才写包缓存**；任何一台不满足 →
  `409 install_package_incompatible`（`compatibility` 带逐条原因），**不落缓存**（否则被拒的包
  仍会被 Agent 装走）。响应增加 `compatibility[]`，历史列表（`packages[]`）也带兼容报告。
- **知识库包录入 / 激活**：录入时 `409 package_incompatible`；激活时按**当前网关版本**重算
  （录入 ≠ 生效，生效时再校一次）。
- **计划下发**（rollout）：选中包后检查，不兼容 → `409 rollout_package_incompatible`。
- 新增错误码：`install_package_incompatible` / `knowledge_package_incompatible` /
  `package_incompatible` / `rollout_package_incompatible`。
- 没有 `compat.json` → `compatibility.status = unknown`（允许，但**显式**显示“未验证兼容性”）；
  只有 `requires` 被明确违反才阻断，`supports` 越界 / peer 版本未知只告警。

### 依赖

- `wist-release` 升到 **0.6.1**（新增 `compat` 模块；本仓已切回 registry 依赖，不再走 path）。

## [0.25.0-alpha] - 2026-10-28

### 新增（数据面配置与规则：只读浏览接口）

页面「数据采集 → 配置与规则」需要看到 wparse **实际在用**的配置与规则（也就是宿主
`data-plane-run/work` 的内容）。新增两条只读接口：

- `GET /api/v1/admin/data-plane/files` —— 白名单目录树（`entries[]` 为扁平路径表，
  前端自行建树），带 `truncated` 标志；
- `GET /api/v1/admin/data-plane/file?path=…` —— 单个文件内容（大小 / 修改时间 /
  `binary` / `truncated` / `content`）。

安全与降级：

- **白名单**：只开放 `conf` / `topology` / `connectors` / `models` 四个目录与
  `wparse.local.toml` 一个文件；其余一律不列不可读。
- **逃逸检查**：拒绝绝对路径、`..`、反斜杠、`.` 分量；`canonicalize` 之后仍要求
  顶层分量落在白名单内 —— 挡住指向外部的符号链接；列目录时不展开符号链接。
- **单文件 1 MiB 上限**，超出置 `truncated`；非 UTF-8 只回元数据、不回正文。
- **未挂载即 503**（`data_plane_unavailable`）：新配置项 `[data_plane] work_dir`
  缺省为空，不写就没有这个页面，不影响网关启动；配了也不做存在性校验。
- 新增错误码：`data_plane_unavailable` / `data_plane_path_invalid` /
  `data_plane_file_not_found` / `data_plane_read_failed`。

### 配套

- 页面：`wist-gateway-web v0.20.0-alpha`（`/pipeline` 新增「配置与规则」tab）。
- 栈：`wist-gateway-stack v0.5.0-alpha`（compose 把宿主 `data-plane-run/work`
  只读挂到 `/data-plane`，模板写 `[data_plane] work_dir = "/data-plane"`）。

## [0.24.0-alpha] - 2026-10-28

### 新增

- **Agent 总览：最近上线 Agent 带 `hostname` / `ip_addresses`**：页面主标题用机器名、第二行用 IP，
  `agent_id` 退为底部次级标识（排障 / 日志关联用）。旧 agentd 不报网卡地址时为空，
  前端回落 `agentId`。

### 修复

- 同 0.23.1-alpha：日志接入兼容当前模型的字段名（`agent` / `ts` / `log_type` 别名）与可选 `raw`。

### 配套

- 页面：`wist-gateway-web v0.19.0-alpha`（与本版的 hostname / IP 卡片配套）。

## [0.23.1-alpha] - 2026-10-28

### 修复

- **日志接入兼容当前模型（wp-rules ≥ 1.0.18）的字段名与缺失 `raw`**：
  - `agent_id` / `observed_at` / `category` 增加别名（`agent` / `ts` / `log_type`），
    旧记录形状不变；
  - `raw` 改为**可选**：优先 `raw`，其次 `log`，都没有就把内容字段（剔除信封/元数据）
    压成 JSON 展示；
  - 只有信封、没有任何内容字段的记录仍拒收（错误文案带上收到的形状）。
- **背景**：新模型把日志正文拆成字段后大多不再保留整行（实测 2 万条里 1.7 万条缺 `raw`）。
  旧实现要求 `raw` 必填且只认旧字段名，导致数据面一开日志出站就整批 400，
  把每条都写进 `data/rescue/gateway-logs`（实测 1 分钟 ~350 MB）。
- 验证：`cargo test --lib ingest_endpoint` 16 passed（含新增的两种记录形状）。

## [0.23.0-alpha] - 2026-10-27

### 新增（日志源动态定位：服务装在非标准目录也能采到）

- **日志源候选**：agentd 上报「本机看到的数据库实例 → 它的日志目录」，网关逐条校验后落库
  （新端点 `POST /api/v1/agent/log-sources`，新表 `agent_log_source`）。
  支持多实例、容器（`/proc/<pid>/root` → 宿主可见路径），以及「看得见实例但找不到目录」的占位 ——
  预检因此能说「2 个实例，其中 1 个未定位」。
- **人工覆盖（仅 API，不做界面）**：`GET/PUT/DELETE /api/v1/admin/agents/{id}/log-sources`。
  写入时校验 `allowed_source_roots`（人也不能越权）；删除即回落到解析值；覆盖与解析值并存。
- **受限搜索的生效范围下发**：`POST /api/v1/agent/source-search-policy:poll`。
  生效值 = 知识库 `[[units]] search_roots` ∩ `[collection] allowed_source_roots`（在网关算好，
  被裁掉的留一行日志）。agentd 侧没有配置，拿不到就不搜索。
- **最低 agentd 版本**：知识库可声明包级 / 单元级 `min_agentd_version`（取高者）。不达标的机器
  预检给 `agent_too_old`（「需要 ≥ X（当前 Y），升级后自动恢复」）、授权被拒；**已在跑的工作不自动停**。
- **采集面视图**：`GET /api/v1/admin/content` 的单元增加 `search_roots` 与 `min_agentd_version`。

### 变更（预检状态更诚实）

- 新增面状态 `source_unresolved`（服务在、找不到日志目录）与 `agent_too_old`（agentd 太旧），
  与原有的「本机没有」分开报 —— 三者处置完全不同（配覆盖 / 升级 / 换机器）。
- `absent` 的文案不再断言「这台机器没有」，改为「目录约定的位置没有（服务可能装在非标准目录）」。

### 升级注意

- 新表由迁移 `0035_agent_log_source.sql` 自动建。
- 知识库里的 `search_roots` / `min_agentd_version` 是**新字段**：**网关必须先升级**，
  否则旧网关会拒绝加载整份知识包。
- 新状态值需要配套 `wist-gateway-web >= 0.18.0`（页面遇到未知枚举值会整页报错）。

## [0.22.0-alpha] - 2026-10-26

### 新增（采集预检：为什么这台机器授权不了）

- **管理面** `GET /api/v1/admin/agents/{agent_id}/collection-preflight`：给出结论
  （`grantable` / `partial` / `blocked` / `undetermined`）、一句话原因，以及**每个采集面**的状态
  （可授权 / 本机没有 / 还没探 / 探不了 / 策展未就绪）。证据（逐单元、逐路径实测）附在后面。
- **管理面** `POST …/collection-preflight`：让**机器自己**再探一次。命令走一次性命令通道，
  agentd 在下一个状态上报里认领（≤3s），本机探完回传，网关落库后页面轮询可见。
  **不需要任何人登录客户机**。
- **Agent 端点** `POST /api/v1/agent/collection-preflight`（mTLS）：agentd 回传本机路径实测
  （探过 / 存在 / 探不了 + 原始错误）。
- **授权被 409 拒时自动探测**：`POST …/work` 返回 409 且证据缺失时，网关自动入队一次探测，
  下一次重试（≥3s）就拿到实测 —— 从「授权失败」到「知道为什么」不用再点一次。
- **存储**：迁移 `0034_agent_path_probe.sql`（一台一行；与事实摘要分开，因为它只覆盖路径
  维度且有自己的观测时刻）。删 Agent 时级联清理。

### 修复（判定与证据的一致性）

- **授权与预检现在用同一份事实**（事实摘要 + 路径维度被最新实测覆盖）。此前授权只看摘要，
  会出现「预检说可以、授权却拒绝」。
- **探不了的路径不再被当成「确认不存在」**：网关区分「探过但不在」与「没探过 / 探不了」，
  前者是这台机器确实没有，后者要查权限或再探一次 —— 两种处置方向完全相反。
- **探测白名单按平台收窄**：不再让 Linux 机器去探 macOS 的路径，也不再把「别的平台的路径」
  误报成「还没探」。
- **agent 时钟偏差**：报上来的观测时刻解析不了或跑到未来（>5 分钟）时改用网关时刻，
  否则摘要会「永远新鲜」。乱序到达的旧实测不会覆盖更新的那一份。

## [0.21.0-alpha] - 2026-10-26

### 新增（原文快照上送：按机器设置）

- **Agent 端点** `POST /api/v1/agent/discovery-snapshot:poll`：下发解析后的快照上送设置
  （单机覆盖 > 全局；两层都没有则 `204`，由 agent 用本机 `[discovery]`）。
  新端点而不是给既有契约加字段，理由见 `agent_api/v1.rs` 里 `uplink:poll` 同一段注释。
- **管理面 API**（web「Gateway 信息 → 原文快照上送」使用）：
  `GET/POST/DELETE /api/v1/admin/discovery/snapshot`（全局）、
  `POST/DELETE /api/v1/admin/agents/{agent_id}/discovery/snapshot`（单机覆盖）。
  周期 < 60s 一律 400（不静默夹取 —— 页面显示成功、agent 收到另一个值最难查）。
- **实际生效回显**：agent 在 poll 请求里搭车回传当前生效值，管理面据此标出「配了 1 小时、
  实际还是 5 分钟」这类分叉（典型原因：旧 agentd、或单机覆盖没清）。
- **存储**：迁移 `0032_agent_discovery_snapshot.sql`。一张表、三种 scope
  （`global` / `agent` / `applied`）；`applied` 行只在值变化时写，不把心跳放大成写事务。

### 新增（通用的一次性命令通道）

- **模型**：命令是**通用信封**（`command_id` / `kind` / `params` / `requested_at_ms`），不是
  每条命令一个字段。新增一种命令只加 `kind` 词表值 + agentd 一个执行分支。
- **管理面接口**（admin bearer，首个命令 `refresh_facts`）：
  - `POST /api/v1/admin/agents/{agent_id}/fact-refresh`：入队一条命令（同 kind 未执行的旧命令
    标成 `superseded`，重复点击不会排出一串）；返回 `command_id` / `kind` / `requested_at`。
  - `GET /api/v1/admin/agents/{agent_id}/fact-refresh`：查最近一条与结果
    （`acknowledged_at` / `outcome` / `detail`）。
- **下发通道**：命令搭在 agent 状态上报的回执里（`AgentStatusAck.commands`）。agent 每 3s
  上报一次，所以**≤3s 到达**；不需要给 agent 加入站监听，也不改工作快照。
- **结果**：agent 在下一次上报里带 `command_acks`（`succeeded` / `failed` / `no_uplink` /
  `throttled` / `stale` / `unsupported`），网关按 `command_id` 落库；未确认前每次回执都重发。
- **收口**：未确认的命令只保留 **1 小时**（`PENDING_COMMAND_TTL_MS`），超过就不再下发、标 `expired`。
  两个入口都会扫：状态上报（下发前）与管理面 `GET`（一台不再上报的 Agent 不会在页面上
  永远显示「等待认领」）。与 agentd 的 `stale`（10 分钟）刻意错开：给机器短暂离线留一次
  真正的执行机会。
- **存储**：迁移 `0033_agent_commands.sql`（`agent_commands`，一台多行；命令不因网关重启丢失）。

### 升级提示

- 依赖 `wist-api` 的 `AgentCommand` / `AgentCommandAck`；`AgentStatusReport` 是
  `deny_unknown_fields`，所以 **本网关必须先于 agentd 升级**：旧网关收到带 `command_acks`
  的新报文会整份 400。没有结果时 agentd 不发该字段，未升级的 agent 也不受影响。

## [0.20.5-alpha] - 2026-10-25

### 变更

- **面词表新增 `ContainerWorkload`**（`FAMILIES` 与 `LINUX_ONLY_FAMILIES`）。带 `[[families]]` 的
  知识包本来就按**数据**装载面词表，这一步只为两件事保持一致：旧包回落、以及
  “面闭集 vs 模型”的测试与授权校验。
- **测试跟上面拆分**：两个容器单元的派活用例改到 `ContainerWorkload`；
  新增“`LinuxHost` + docker 根存在也能展开容器面”的验收位（面拆分要解决的正是这个：
  容器 stdout 是主机普遍能力，不该由机器用途决定）。
- `ComputeWorkload` 现在只有 draft 单元，断言从“可采就绪”改为“未就绪”（诚实状态）。

## [0.20.4-alpha] - 2026-10-24

### 修复

- **`match` 装载期改为 fail-closed 校验**。以前写坏的表达式会在求值层**静默**变成两种相反后果：
  * 漏冒号（如 `not_path_exists`）会被 `parse_conditions` 丢弃 → 空表达式 = 平台基线必采
    → cri-dockerd 主机上两个容器单元**双采**；
  * 漏分号（`path_exists:/a not_path_exists:/b`）会把第二个条件并进第一个值，以 `/` 开头
    骗过绝对路径校验 → 单元**永不展开**，报错还指向一条假路径。

  现在装载期逐片段校验：必须有 `kind:value`、kind 必须在闭集里（`MATCH_KINDS`）、
  值不能为空或含空白（含空白 = 几乎肯定是漏了 `;`）。
- **减法过滤维度缺能力时不再整条裁源**：`pod_not_in` / `name_not_in` 只减不增，
  旧 agentd 不认识时**去掉该维度继续采**（与 `drop_if_contains` 同一档）。
  包含式维度（`namespace_in` / `name_in`）仍然裁源 —— 去掉等于全收。
  以前单来源容器单元碰到这种情况会直接“面不可授权”（少采变成不采）。
- `filters` 的目标校验改用契约共享的 `is_container_log_target`：接受目录形态
  （`…/containers`），不再只认字面 `contains("/containers/")`。

### 依赖

- `wist-contracts` 0.9.8。

## [0.20.3-alpha] - 2026-10-24

### 新增

- **`match` 支持否定条件 `not_path_exists:<绝对路径>`**：三态求值 —— 任一路径探测到且存在
  → 不满足；全部探测过且都不存在 → 满足；有路径没探过 → 无法判定（不拿“没探”冒充“不存在”）。
  否定条件里的路径也进**探测白名单**（`probe_paths`），否则单元永远展不开；装载期要求
  绝对路径（与 `path_exists` 同口径）。用途：`k8s + cri-dockerd` 主机上把纯 Docker 容器
  单元排除掉，避免同一份日志被 `/var/log/containers` 与 docker 目录各采一遍。
- **`filters.name_in` / `name_not_in` 的装载校验按维度分开**：
  `namespace_in` / `pod_not_in` 仍要求来源在 `/var/log/containers` 下；
  `name_in` / `name_not_in` 放宽到目标含 `containers/` 的来源（不写死 data-root）。
  能力轴随 `CONTAINER_FILTERS` 自动扩到 4 维，旧 agentd 未声明的维度照旧裁源。

### 依赖

- `wist-contracts` 0.9.7。

## [0.20.2-alpha] - 2026-10-24

### 变更

- **`work_conflict` 文案带上“卡在哪条条件”**：
  `linux-db-service=fact_not_collected` →
  `linux-db-service=fact_not_collected(path_exists:/var/log/postgresql)`。
  只有原因码时，看不出是 `path_exists:`（等探测白名单）还是 `installed:`（装包 / 等包清单
  探针）—— 两者的处置完全不同。
- **管理面 `GET /api/v1/admin/discovery-policies` 回网关实际会下发的那一份**：
  `probe_paths` 不再恒为空，与 agent 的 poll 接口同源（都从采集目录的 `path_exists:` 推导）。
  以前回策略表原样，运维无法自证“网关到底让 agent 探了什么”。

## [0.20.1-alpha] - 2026-10-24

### 新增

- **能力轴补全（G1 / G3）**：`materialize_spec` 除了 `file_inputs` / `multiline_modes` /
  `exporters`，还按 `filters:<维度>` 与 `drop_if_contains:substring` 裁剪来源。
  带这些字段的 spec 落到旧 agentd 会被 `deny_unknown_fields` **整份拒收** —— 现在在派活时
  就点名缺什么，不把坏参数发下去。
- **目录装载期新增 `drop_if_contains` 校验**（只许 `FileGlob`；精确子串、限条数 / 长度），
  与管理面 `sources[].drop_if_contains` 输出。
- 读法词表改为**直接复用契约** `MULTILINE_MODES`：新增 `mysql_slow` / `postgres_csv` 时
  不再需要两处手抄。

### 变更

- 能力判定改为看**即将发出去的 wire 来源**（先拼 `WorkSpecSource`，再按它判能力），
  避免“按目录字段判、发出去却多带一个字段”的偏差。
- **`drop_if_contains` 改为降级而不是裁源**：agent 不支持/没报能力时去掉该字段继续采
  （`event=WorkSourceDegraded`）。裁源会让 `linux-auth-session` 这种两条来源都带过滤器的面
  在老 agent 上直接不可授权，且“少采”变成“不采”。
- **就绪不再把同面的 `draft` 单元一起派**：`expand()` 先按 `unit.status = active` 过滤
  （未就绪单元进 `collect_not_ready`）。以前只要面就绪，同面的 draft 单元也会被出发。
- **人工 `spec=` 也做能力裁剪**（不再只看事实）：能力不匹配会导致 agentd 整份拒收，
  不是“这个文件采不到”，不该被当作可见失败放过去。
- **用途规则册跟上 `fact-v3`**：`listen_port` 规则要求稳定服务端口（装载期拒掉临时区间的
  端口，否则是一条永远不命中的死规则），且端口按**数值**比对 —— 字符串包含会让 `35432`
  命中 `5432`，一台机器上百个临时端口时这是必然事件。

## [0.20.0-alpha] - 2026-10-23

### 新增

- **容器选源可以用结构化过滤器（W2）**：`[[units.sources]]` 支持 `filters = { namespace_in, pod_not_in }`，
  随工作参数下发；装载期校验（只允许 `FileGlob`、值必须是精确名字、目标必须在 `/var/log/containers` 下）。
  管理面 `sources[]` 一并返回（空不输出，旧响应字节不变）。
- **派活按 agent 自报的日志能力裁剪（D7）**：agent 上报自己能采的 `file_inputs` /
  `multiline_modes` / `exporters` 后，网关不再把「这台机器接不了的来源」派下去，
  而是直接不派、并说明了缺什么。**旧 agentd（不报清单）行为不变**。
- 主机列表带出 `logs_capabilities`（页面暂未渲染）。

### 变更

- 采集目录里 `linux-kernel-system` 改走 `journalctl-kernel` 后，网关无需改动：
  `EXPORTER_IDS` 跟随契约自动认识它。
- 部分裁剪不再静默：单元仍在、但某条来源因能力被剔时记
  `event=WorkSourceDropped reason=capability`。

### 升级提示

- **依赖 `wist-contracts` 0.9.4 / `wist-api` 0.9.1**；发布顺序 contracts → api → 本仓。
- ⚠ 本仓必须**先于 agentd** 升级：`AgentStatusReport` 是 `deny_unknown_fields`，
  旧网关收到 `logs_capabilities` 会**整份拒收**，agentd 会一直报 400。
- 知识库 `0.5.0`（内核面改走 journald）必须等**本版部署后**再推送：
  旧网关不认识 `journalctl-kernel`，会把「active 但无可执行来源」当成装载错误。

## [0.19.0-alpha] - 2026-10-22

### 新增

- **采集目录接受文件族 glob 来源（W1）**：`FileGlob` 的 target 现在可以是绝对路径 + 单层通配
  （`/var/log/containers/*.log`），`**` 仍被拒（采集端未实现递归展开）。
  `active` 单元的「至少一条可执行来源」判据随 `wist-contracts` 0.9.1 自动放宽。
- **来源级 `exclude_globs`**：`[[units.sources]]` 可声明绝对路径排除项（只允许 `FileGlob`，
  相对路径被拒），随工作参数一起下发；管理面 `content-catalog` 的 `sources[]`
  也会返回 `exclude_globs`（空则不输出，旧响应字节不变）。

### 变更

- 派活物化（`materialize_spec`）透传 `exclude_globs`；按事实裁剪仍只针对**显式路径**，
  文件族不参与（通配目标不探存在性）。

### 升级提示

- **依赖 `wist-contracts` 0.9.1**；先发 contracts 再发本仓。
- 知识库里靠通配的单元**仍保持 `draft`**：机队里还有不认识 glob 的旧 agentd，
  要等能力协商/机队验证后再单独发一版目录翻 `active`。
- **目录与网关的耦合**：`catalog.toml` 的 `[[units.sources]]` 若写了 `exclude_globs`，
  需要网关 ≥ 0.19（旧网关的 `SourceRow` 是 `deny_unknown_fields`，会把整份目录判为非法）。
  当前目录没有单元声明排除项，所以本版无此约束。

## [0.18.1-alpha] - 2026-10-19

### 新增

- **主机列表摘要带上最紧张挂载点路径**：新增 `maxFilesystemUsageMount`，与
  `maxFilesystemUsagePercent` 成对返回；列表页可以直接显示「95% · /var」。

## [0.18.0-alpha] - 2026-10-19

### 新增

- **主机指标逐挂载点容量**：`GET /api/v1/admin/agents/{id}/host-metrics` 新增 `filesystems[]`
  （`mount` / `fstype` / `usagePercent` / `totalKb` / `availableKb`），主机列表摘要新增
  `maxFilesystemUsagePercent`；旧 `disk*` 字段保留兼容。

### 修复

- **COS 示例桶名对齐当前对象存储**：`wist-1347593047` → `github-1347593047`
  （解析逻辑不变，仅示例、测试与前端提示）。

## [0.17.0-alpha] - 2026-10-18

### 新增

- **gwlinkd 心跳带上宿主依赖工具版本**：`POST /api/v1/gateway/linkd-status` 新增
  `gops_version` / `gx_version`（可选）；admin 视图同步返回（空串 = 未安装 / 探测失败）。
  网关栈由 `gops` 部署与升级，容器里看不见这两个工具 —— 只有宿主侧 gwlinkd 能探测。
- 存储：`gateway_linkd_status` 加两列（迁移 `0030`），心跳单行 upsert 一并更新；
  页面在「接入代理」明细里能看到宿主工具是否就绪。

### 兼容性

- 老 gwlinkd 不传这两个键 → 存空串，页面显示「—」；新 gwlinkd 对旧网关也安全
  （载荷反序列化不拒绝未知字段）。

## [0.16.0-alpha] - 2026-10-18

### 新增

- **`POST /api/v1/gateway/knowledge-package`（环回，仅同机 gwlinkd）**：中心下发知识库包的
  接收面 —— 与 admin 录入**同内核**（校验摘要 / 验签 → 内容寻址缓存 → 记历史），
  `activate = true` 时在同一次请求里切生效指针。
  - 载荷：`{source, sha256, origin?, activate?, requested_by?}`；`source` 是网关能取的
    容器内路径，`origin` 只作 provenance（网关不用它取包）。
  - 非环回一律 403（`knowledge_package_loopback_only`）。
  - 签名旁文件按既有约定读 `<source>.sig`：gwlinkd 交付时会把 `.sig` 一起落到投放目录。

### 升级提示

- 中心「知识库下发」需要本版网关；顺序：**网关 → gwlinkd → 中心 → 前端**。
- 本版无端点 / 存储 / 迁移变更，可独立升级。

## [0.15.0-alpha] - 2026-10-18

### 新增

- **`POST /api/v1/admin/cos/resolve`：解析腾讯 COS 路径**（管理面，供录入页一键填充）。
  输入 `github-1347593047/wist-agentd/v0.5.0-alpha`（也接受 `cos://桶/前缀` 与带 region 的
  `https://<桶>.cos.<region>.myqcloud.com/…`），按发布命名约定展开各平台制品，返回与
  GitHub Release 解析**同形**的 `{version, assets:[{name, artifact_url, sha256, platform}]}`。
  - **无凭据**：桶公有读，sha256 随对象自定义元数据 `x-cos-meta-artifact-sha256` 带回
    （COS 只存 MD5 ETag）；按命名约定拼候选对象地址逐个匿名 `HEAD`。
  - 下载 host 带 region，用错 region 时 COS 只回 404：路径里带了就用，否则读
    `WIST_GATEWAY_COS_REGION`，都没有时按常见区域逐个探测。整体 60s 上限。
  - 兼容两种制品命名：文件名带 `v`（agentd / gwlinkd）与不带 `v`（知识库打包脚本）。

### 升级提示

- 前端 `wist-gateway-web` ≥ 0.11.0 的「一键填充（COS 路径）」依赖本接口；旧网关会 404。

## [0.14.0-alpha] - 2026-10-18

### 新增

- **`GET /api/v1/admin/content` 返回采集单元明细（`units`）**：每个单元的来源、`match` 前提、
  `rule_ref`、权限与**来源可执行性**（与派活闸门同一判据）。管理面因此能展开看到
  「这个面具体采什么」，而不只是计数。
- **`match` 支持 `path_exists:<绝对路径>`**：只在路径真存在时才派该单元（三态：
  没探测过 = 无法判定，探测过但不存在 = 不命中）。探测白名单由目录的 `path_exists`
  条件推导，随发现策略下发给 agentd。

### 变更

- **事实摘要随 `wist-contracts 0.9` / `wist-api 0.9` 升级**：落库增加 `probed_paths` /
  `present_paths`（迁移 `0029`），摘要版本 `fact-v2`。
- **入库校验**：「存在的路径」必须是「探测过的路径」的子集，否则拒收（不静默丢弃）。

### 升级提示

- **先升网关，再升 agentd，最后上新知识包**：新 agentd 多报两个字段，旧网关
  （`deny_unknown_fields`）会拒整份事实上报。

## [0.13.0-alpha] - 2026-10-18

### 新增

- **采集面词表改由知识库装载**：`catalog.toml` 新增 `[[families]]`（面 ID、平台归属、
  中英文名称与说明），网关装载后用它做值域校验与平台判断 —— **新增采集面不再需要发网关**。
  `FAMILIES` 常量降级为**旧包回落**（包还没有 `[[families]]` 时用它，避免升级即拒载）。
- **`GET /api/v1/admin/content` 返回 `families`**：ID、`platforms`、`semantics_version`
  与中英文名称/说明，供管理面直接渲染（面名是协议值，不翻译）。

### 变更

- **词表追加式校验**：激活知识包时对比当前生效词表，删面 / 改名（值集上等于删 + 增）
  直接拒绝，错误码 `vocabulary_not_append_only`；`reason = rollback` 除外（回滚本就要落回旧版）。
- **面与平台的对应改读词表的 `platforms`**：`MACOS_ONLY` / `LINUX_ONLY` 两份常量只留给旧包回落。

### 升级提示

- **必须先升级网关，再激活带 `[[families]]` 的知识包**：旧网关的目录结构是
  `deny_unknown_fields`，遇到不认识的 `families` 会拒载整包。顺序：网关 → 知识包 → 激活。

## [0.12.0-alpha] - 2026-10-17

### 修复

- **安装命令不再要求目标机有 OpenSSL ≥ 3**：Linux 引导命令改用「命令内嵌的脚本 sha256」校验
  （`sha256sum`，缺失时 `shasum`），一致才执行；不匹配则明确报错且**不执行**（fail-closed）。
  此前用 `openssl pkeyutl -verify -rawin`，它要求 OpenSSL ≥ 3.0 —— EL7/8、Ubuntu 16.04–20.04、
  Debian 8–11 一律报 `pkeyutl: Option unknown option -rawin`，脚本没跑、也装不上。现在底线回到
  「curl + systemd」的老发行版（见 README「Supported target hosts」：Ubuntu 20.04+ / Debian 11+ /
  EL8+ / macOS 11+）。
- **某平台未录入安装包时**：该平台的安装命令不再下发一条注定 503 的命令，而是直接说明
  「网关当前没有该平台的包、去哪补」。

### 变更

- **移除安装脚本签名（`.sig`）**：它唯一的消费者就是上面那条 OpenSSL 校验。随之删除
  `GET /api/v1/agent/install/{platform}/install.sh.sig`、`[agent] signing_key_file` 及其
  **启动校验**（不再要求该文件存在）、`init-config` 的签名密钥生成。
  **无需迁移**：旧配置里残留的 `signing_key_file` 会被静默忽略；磁盘上旧的
  `install-script-signing-*.pkcs8.pem` 已无消费者、可删。
  已发出的旧安装命令（若还留着）会因摘要不匹配而拒跑 —— 重新复制一次命令即可。
- 知识库内容包的验签**不受影响**（`[knowledge] signing_public_key_file` 是另一把钥匙，仍保留）。

## [0.11.0-alpha] - 2026-10-16

### 新增

- **`[server] self_face_allow`**：给非标准网络（自建网桥 / 宿主源 IP 被 SNAT 成别处）显式列出可信
  对端（IP 或 CIDR）。一般不用填 —— 容器里会自动认默认网关。`/0` 会被**拒启**（那等于把无鉴权的
  环回面公开给所有地址）。

### 修复

- **容器部署下宿主侧常驻（`wist-gwlinkd`）连不上网关**：网关跑在容器里时，本机环回面（自述面 /
  接入请求 / gwlinkd 心跳 / agent 包下发）会把宿主自己的连接当成「外来」而一律 403 —— 表现为
  `journalctl -u wist-gwlinkd` 每 30s 一对 `LinkRequestFailed` / `LinkdStatusPushFailed`，且网关页
  「接入代理」报「未检测到 gwlinkd 心跳」（进程其实活着）。现在这些面把**容器所在网络的网关**
  （= 宿主在该网络上的地址）也认作本机。**外部客户端仍被拒**（在发布端口上它们带的是真实源 IP）。
  排查入口：启动日志新增 `event=LocalHostPeers loopback + container_gateway=<ip> + allow=[…]`。

## [0.10.0-alpha] - 2026-10-15

### 新增

- **安装脚本支持「重装（替换客户端证书）」**：`WIST_AGENTD_REINSTALL=1`（自我提权重跑时用 `--reinstall`
  回传）—— 先停旧服务，再用 `wist-agentd enroll --force` 丢掉本机旧身份、凭一次性 token 换一张新证书后
  重建服务。用于证书已过期 / 换过网关 / 本机身份错乱。默认（首次安装与升级）**不会**动本机已有证书。

### 变更

- **安装脚本只装系统级**：agentd 0.4.0 起 `service` 子命令不再接受作用域旗标，脚本因此不再支持
  `WIST_AGENTD_SCOPE=user`（以前传 `--system` 会让安装卡在第 4 步）。

### 修复

- **总览「最近上线注册 Agent」不再硬截到 6 张**：以前 7 台的网关会出现「已接入 Agent = 7、下面只列 6」
  且不提示被截断，多出来的那台在总览页根本看不到 —— 上限改为 100（前端在截断时会明说）。
- **安装脚本装错平台立刻拒绝**（在提权 / 下载**之前**判断，含 Rosetta 归一化），装完**自检二进制**；
  旧服务停不掉时不再误报成「本来就没有」。

## [0.9.3-alpha] - 2026-10-14

### 变更

- **制品推送到 COS 时自带 sha256**：上传的每个对象带自定义元数据 `x-cos-meta-artifact-sha256`
  （COS 只存 MD5 ETag，GitHub 资产摘要过不来）；可用 `coscli stat`（HEAD）读回。`x-cos-meta-`
  是 COS 对自定义元数据的强制前缀。

## [0.9.2-alpha] - 2026-10-13

### 变更

- **发布时可选把制品推送到腾讯云 COS**：打 tag 时新增 `upload-cos` job，把各平台 tarball 上传到
  `cos://<桶>/wist-gateway/<tag>/` 与 `.../latest/`（未配置 `COS_BUCKET` 时自动跳过，不影响发布）。

## [0.9.1-alpha] - 2026-10-13

### 变更

- **分层配置读取改用共享 crate `wist-config`**（与 `wist-center` / `wist-gwlinkd` 同一套口径）：接口层配置的
  路径解析 + 「段可重合、**叶子键不许重复**」合并 + 可选的同目录 `.env` 插值不再在本仓手写；
  行为与 0.9.0 一致（**不提供 pub 文件时行为不变**）。

## [0.9.0-alpha] - 2026-10-12

### 新增

- **接口层配置（`wist-gateway-pub.toml`）**：主配置之外可再读一份**接口层**文件，承载**现场选择**
  （对外基址 / 归属等）。与主配置**段可重合、叶子键不许重复**（重复即启动即错，fail-closed）。
  路径由 `WIST_GATEWAY_PUB_CONFIG` 显式指定，否则取主配置同目录的同名文件（**存在才用**）。
  于是「渲染物（可被升级/重渲覆盖）」与「现场态（升级必须保留）」可分开存放；
  **不提供 pub 文件时行为与之前完全一致**。
- **公开端点 `GET /api/v1/version`（无鉴权）**：返回网关版本（编译期烧入），供管理页面在
  **未登录**时也显示后端版本号。

## [0.8.0-alpha] - 2026-10-11

### 变更

- **对齐生态 0.8**：`wist-contracts` / `wist-api` 由 `0.7` 升到 `0.8`（后者删了 agent 的本地运行配置
  `agent_config` 模块），`wist-release` 收到 `0.6`。无线上 JSON 变化。
- **运行日志实现改用共享 crate `wist-log`**：删掉本仓 `logging.rs`，`[log]` 段由 `wist_log::init`
  装配（级别 / 格式 / 落点 / 轮转），与 center / gwlinkd / agentd 同口径；键名规范为 `max_seconds`
  （旧名 `max_age_seconds` 以 alias 继续接受）。
- **配置键名精简（可读性）**：`[agent]` 段去掉冗余前缀/词 —— `agent_ca_cert_file` → `ca_cert_file`、
  `agent_ca_key_file` → `ca_key_file`、`bootstrap_token_ttl_seconds` → `bootstrap_ttl_seconds`、
  `install_script_signing_private_key_file` → `signing_key_file`。段名已含 `agent`，键里不重复；
  该键签名的是**安装脚本**，段内无别的签名密钥、且只有私钥文件，故取最短名（省去 `install_`/`script_`/`private_`）。
  模板 `wist-gateway.toml` 同步。
  迁移：`RawAgentConfig` 有意无 `deny_unknown_fields`（兼容历史键），**旧键会被静默忽略**；其中
  `signing_key_file` 为必填，旧键会导致启动报 missing field。升级请用新版模板重渲染
  （`gops sys localize`），不要沿用旧配置。
- **配置里的 `${SEC_...}` 解析改用 `orion-sec` + `orion-variate`**：所有字符串字段支持 `${VAR}` /
  `${VAR:default}`；变量来源为**进程环境变量优先**，其下是密钥文件（`WIST_GATEWAY_SEC_FILE` 指定，
  或 orion 默认 `./.galaxy/sec_value.yml` / `~/.galaxy/sec_value.yml`），键规范成 `SEC_<UPPER>`。
  **展开后仍含占位符 → 拒绝启动**（fail-closed）。据此 `server.admin_api_token` 等密钥可以留成
  `${SEC_...}` 由外部注入，**配置不再写明文**。依赖：`orion-sec 0.7` / `orion-variate 0.14`
  （`orion-error` 从两份收敛到 0.9 一份）。

## [0.7.0-alpha] - 2026-10-10

### 新增

- **中心交付 Agent 包到网关包管理（发布 ②）**：`POST /api/v1/gateway/agent-package`（**loopback-only**，仅本机
  host 侧常驻 `wist-gwlinkd` 可用）。**取包由 gwlinkd 完成**（它持中心信任、是唯一面向中心者），把包落到本机路径后
  交付本端点；载荷 `{artifacts:[{platform,package_url(=本机路径),origin(=中心地址,留痕),package_sha256}],requested_by?}`，
  与 `POST /api/v1/admin/agent/install-package` **共用同一内核**（校验摘要 → 从本机路径取 → 落每平台设置 + 内容寻址历史）。
  非环回 / 取不到对端一律 403；坏输入整次不生效。`origin` 记进历史的 `source` 作 provenance（设置里的来源仍是网关能取的本机路径）。
  见设计 `doc/design/edge/center-content-delivery.md`（分层：中心内容 gwlinkd 取、网关只托管）与 `.../agent-package-push-to-gateways.md`（特性）。

### 变更

- **`init-config` 覆盖已存在配置时明确告知**：不再静默覆盖 —— 打印 `overwrote existing config`（新建仍是
  `generated admin config`），与 `wist-gwlinkd init-config` 同口径。
- **运行日志支持配置 `[log]` 段**：`level`（过滤器指令）、`format`（`text` | `json`）、`file`（给了就写文件、
  相对配置目录解析、自动建父目录；否则 stderr）。优先级 **`RUST_LOG` > `[log] level` > 缺省 `info`**。
  文件**写满自轮转**：`max_bytes`（单文件上限，缺省 64 MiB）、`keep_files`（保留分卷数，缺省 4）、
  `max_age_seconds`（分卷保留时长，缺省 7 天）—— 日志文件不再无界增长。
  注意与 `[logs]`（**被采集 agent 日志**的落盘保留）区分：`[log]` 是**网关进程自己**的运行日志。
  日志在读到配置之后才初始化；配置读不了时退写 stderr。`init-config` 模板同步。
- **对齐生态版本（收口漂移）**：`wist-contracts` `0.3 → 0.7`、`wist-api` `0.6 → 0.7`、
  `wist-control` `0.11 → 0.14`。0.4–0.7 期间 `enrollment` / `gateway` / `work` / `agent_uplink` 的 seam
  报文陆续迁入 `wist-api`，本仓领域类型改自 `wist-contracts 0.7` 取 —— **纯版本 pin，无代码改动**，
  依赖图里 `wist_contracts` 单版本（不再双份）。
- **管理面错误响应统一为 `{ "error": { code, message, … } }` 信封**：跨进程 wire 类型放在
  `wist_shared::protocol`（`ProtocolError` / `Severity` / `ProtocolErrorEnvelope`，设计 §6 指定之家），
  axum 侧的 `api::error::ApiError` 负责投影。**全部**管理面 / agent 面端点从 `(StatusCode, format!("…{err}"))`
  改为 `ApiError`：4xx 给**稳定 `code`** + 可暴露 `message`；5xx 把内部因果链移进本地日志（`internal(...)`）、
  对外不再泄 `err.to_string()`；带 `Cache-Control: no-store` 的错误响应经 `with_no_store()` 保留该头。
  前端 `requestJson` 相应地**全局**解析信封（`ApiError.code` / `.detail`），各页面提示随之复用（
  未识别 code 时回退原文）。ingest（facts / logs）的逐条失败响应 `{ingested,rejected,failures}`
  是领域响应，不套信封、保持原样。
- **升级 `orion-error` 0.8 → 0.9、`wist-error` 0.1 → 0.2**：`wist-error` 同步升级以对齐 `orion-error` 0.9
  的错误身份 trait（否则依赖树里两版 `DomainReason` 共存、`ConfigReason`/`StoreReason` 无法满足
  0.9 的 `ToStructError` / `SourceErr` 约束）。本仓直接依赖随之升到 0.9；对外行为不变。
- **运行日志接入 `log` / `env_logger`**：启动 / 监听 / TLS 握手与连接失败 / 知识库来源 / ingest /
  legacy store 导入等运行期诊断从 `println!` / `eprintln!` 改走 `log`，级别由 `RUST_LOG` 控制（缺省
  `info`），落 stderr（systemd / journald 收集）。
- **进程边界统一到结构化错误**：`main` 的 `Box<dyn Error>` 边界改为 `wist_error::AppError`（`orion-error`）——
  配置 / 库 / TLS / 绑端口的失败以 `display_chain` 打印**完整因果链**再退非零；`init-config` / `build_store` /
  `serve_tls` 同步。对外行为不变。
- **错误信封加固（P0–P3 复核）**：管理面错误 `code` 收敛为**唯一词表** `api::codes`（174 个稳定码，
  调用点只引用常量，附唯一性 / 契约关键码守护测试；`knowledge` 录入错误码与词表对齐）。`ApiError` 按 status
  **默认填 `severity` / `retryable`**（5xx→`error`；`429/502/503/504`→可重试；其余 4xx→不可重试；其它 5xx 不臆断）。
  新增 `error::logged_op`（对齐 `wist-gwlinkd` 的结构化生命周期日志）用于**低频外呼**（GitHub release / agent 包解析），
  并新增 `ApiError::handled` 只投影、**不再记** —— 避免同一故障记两条。落库错误记完整 `display_chain`；
  `try_init` 失败不再静默（打印告警）；`[log] file` 明确由进程自轮转、**不要**再挂 logrotate。

### 修复

- 环回写口的**生产注入层**补测试（`main.rs` `inject_connection_context`）：钉住真实对端 → 环回判定，
  防该层被漏改导致所有环回写口 fail-closed（403）却无人察觉。

## [0.6.0-alpha] - 2026-10-08

### 新增

- **失败的升级目标可以重试**：`POST /api/v1/admin/rollout-plans/retry`
  （body `{plan_id, target_ids?}`；`target_ids` 不传 = 该计划全部失败项）。为每个失败目标派一件
  **新工作**（新的 `work_id` —— agentd 只对没跑过的 id 才重跑），并把计划 / 阶段重开为「进行中」，
  接着走推进闸门；逐台或一次全部都可。草稿计划与没有失败项的计划会被拒。

### 变更

- **升级计划可按「版本」下发（不必再手选制品）**：新建 Agent 升级计划时只给 agentd 版本，
  网关在派活时按**每个目标 Agent 的平台**（macOS-ARM / Linux x86_64·ARM64）自动挑对应平台的
  安装包下发。建计划时即校验「每个目标平台都有该版本的包」——缺任一平台当场 **400** 并列出缺的
  目标与平台，不再等到逐台派活才失败。显式制品（`package_url`）的老计划行为不变。

## [0.5.0-alpha] - 2026-10-08

### 新增

- **解析 GitHub Release（安装包页一键填充）**：`POST /api/v1/admin/github-release/resolve`
  （body `{release_url}`）—— 从 release 页面地址拉出 tag 与各平台资产
  （`{version, assets: [{name, artifact_url, sha256, platform}]}`，`platform` = 从文件名读出的
  target-triple）。供「安装包」页按平台自动填址+摘要（对齐 gops 的录入范式）。
  与中心 `wist-center` 同款口径；公开仓匿名即可，私有仓可设 `WIST_GATEWAY_GITHUB_TOKEN` / `GITHUB_TOKEN`。

## [0.4.0-alpha] - 2026-10-08

### 变更（不兼容）

- **Agent 安装包改为按平台托管（多平台）**：`wist-agentd` 和 galaxy-ops 一样是三平台制品
  （macOS-ARM + Linux x86_64/ARM64），而网关此前只能托管**一份**当前包 —— 换平台的机器装到的是错包。
  现在按平台（target-triple）各托管一份：
  - `POST /api/v1/admin/agent/install-package` 请求体改为 `{artifacts: [{platform, package_url, package_sha256}], requested_by?}`；
    一次提交多平台，任一拉取/校验失败整次不生效（不落库、不覆盖缓存）；平台与包内 triple 不符即拒。
  - `GET /api/v1/admin/agent/install-package` 响应改为 `{packages: [{platform, package_url, package_sha256, updated_by, updated_at}]}`（**去掉**单值 `address_id` / 顶层 `package_url`）。
  - 安装脚本路由改为**平台化**：`/api/v1/agent/install/{platform}/install.sh`（+ `.sig`）；
    包下发 `GET /api/v1/agent/packages/current?platform=<triple>`（缺 `platform` 回 400）。
  - 缓存在 `state/install-package/current/<platform>`；存储 `agent_install_package` 复用 `address_id` 列作平台键（无 schema 改动，旧的 `default` 行需重录）。
  - 安装代码/引导包：`AgentBootstrapBundle.platforms`（`wist-control` 0.11）列出各平台的脚本地址 + 包地址/摘要；三条安装命令各指向自己平台的脚本。
  - 已签发的安装命令会失效（脚本 URL 变了），需重发。

## [0.3.0-alpha] - 2026-10-07

### 新增

- **主机指标带上机器身份**：`GET /api/v1/admin/agents/{agent_id}/host-metrics` 与
  `GET /api/v1/admin/agents/host-metrics`（列表）的响应新增 `node_id` / `hostname` /
  `ip_addresses` —— 指标本身只有 `agent` 标签，主机身份由网关 **join 注册表**补齐
  （不往指标标签里塞，避免重复与过期）。列表用轻量身份投影读注册表，不拉整个注册行。

### 变更

- **Agent 安装包 / 知识库包的摘要改为必填**：`POST /api/v1/admin/agent/install-package`（`package_sha256`）
  与 `POST /api/v1/admin/knowledge/packages`（`sha256`）缺字段即 422、空串即 400 ——不再「不给就跳过校验」；
  `scripts/import-package.sh` 同步带上摘要（`import-knowledge.sh` 本已带）。

## [0.2.0-alpha] - 2026-10-07

### 新增

- **代理日志采集与裁剪**：网关接收 Agent 上报日志并落盘（`state/logs/agent-logs.ndjson`），按大小轮转、
  按份数/时长裁剪（`[logs] max_bytes / keep_files / max_age_seconds`），管理面可看最近日志。

### 变更

- **灰度推进闸门收紧**：`advance` 要求当前阶段**已全部了结**（含失败）才放行；末阶段有失败落 `failed`、
  否则 `completed`（不再把失败抹成「完成」）。口径在共享 crate `wist-release::rollout`。

## [0.1.29-alpha] - 2026-10-06

### 变更

- **`reqwest` 0.12 → 0.13**（`features = ["json", "query", "rustls"]`）：本仓是最后一个 0.12 的落单者，
  而共享 crate `wist-release` 已升到 0.13 —— 不跟就是构建里带**两份 reqwest**。现在四仓（center /
  gateway / gwlinkd / agentd）与 crate 全在 0.13.5。**行为不变**。
  - 顺带修了一个潜在断链：`webpki-roots` 不是 reqwest 0.13 的 feature（它只是可选依赖的隐式
    feature，且 reqwest 源码并不引用），0.13.5 已把它去掉 —— 0.13 里 TLS 根由 `rustls`
    （系统根）决定。

## [0.1.28-alpha] - 2026-10-06

### 变更

- **灰度发布计划的推进口径收进共享 crate `wist-release` 0.3**（`rollout` 模块）：阶段推进闸门的
  校验、`phase_settled` / `phase_should_advance`、批次节流（`phase_start_targets` /
  `next_refill_targets`）、条目状态折叠、以及**确定性 work id** 统一由共享 crate 提供 ——
  与中心算阶段的是同一份口径。本仓 `app/rollout.rs` 只剩「接到网关存储类型上」的适配，
  外加网关独有的物化（target → `OneShotWork`）。**行为不变**。

## [0.1.27-alpha] - 2026-10-06

### 变更

- **自述面带上网关对外域名**：`GatewaySelfState` 加 `public_base_url`（管理面「对外地址」优先，
  未设回落 `[server] public_base_url`）—— 网关自己才知道这个值，host 侧 `wist-gwlinkd` 读自述面后
  随注册 / 状态上报转带给中心。**线上 JSON 加键（向后兼容）**，无行为变化。
- **安装包内核收进共享 crate `wist-release` 0.2**：包来源读取 / 摘要校验 / 身份解析（含架构名表）/ 
  内容寻址 id 由共享 crate 提供，中心与网关共用一份；本仓 `api/install_package.rs` 只剩薄转发。
  **身份解析口径不变**：agent 包仍是「只认包内目录名、且必须切出已知 target-triple」的严格口径。
- 顺带把三处同类副本收编到同一 crate：`infra::secret::bytes_sha256_hex`（转发 `sha256_hex_bytes`）、
  知识库包的 `kbp-` id（转发 `content_id`，与安装包 `pkg-` 同一份逻辑）、知识库 `read_source`
  （**读字节机制**转发，**策略与错误分类**留本仓：16 MiB / 60s / 「来源是目录」提示）。

## [0.1.26-alpha] - 2026-10-06

### 新增

- **gwlinkd 心跳轨迹**：新增 `GET /api/v1/admin/gateway/linkd-status/history?window_seconds=`（admin bearer）。
  网关收到每拍心跳时顺手落一条**环形记录**（`0026_gateway_linkd_status_history`：同秒去重、写时裁旧、
  保留 2h），页面据此画「最近一小时稳不稳」（状态条 + 心跳间隔）。窗口缺省 1h，夹到 `[60s, 2h]`。
  轨迹写失败**不影响**心跳受理——当前态才是页面「在不在跑」的主判据。
- **网关自身状态轨迹**：新增 `GET /api/v1/admin/gateway/self-state/history?window_seconds=`（admin bearer）。
  网关**自身 tick** 每 30s 自采自述面（CPU / RSS / load / 在线 agent 数 / 磁盘），落
  `0027_gateway_self_state_history`（保留 2h）；**量不出的列写 `null`**，不假装 0。
  采样与请求路径**解耦**：不搭页面轮询、不搭 gwlinkd 回环读。

## [0.1.25-alpha] - 2026-10-06

### 变更

- 依赖 `wist-api` `0.5` → **`0.6`**：该版把杂物袋模块 `gateway` 拆成
  `action_plan` / `action_result` / `facts` / `discovery_policies`，并把 `agent_status` / `agent_uplink`
  改名为 `status` / `uplink`（**线上 JSON 不变**）。本仓只改 `use` / 类型路径，**无行为变化**。

## [0.1.24-alpha] - 2026-10-06

### 变更

- 依赖 `wist-api` `0.4` → **`0.5`**（该版把 `gateway` / `work` / `agent_uplink` 规范成 `v1` 子模块，
  报文路径经 `pub use v1::*` 不变——**非破坏、无行为变化**）。

## [0.1.23-alpha] - 2026-10-05

### 变更

- **`work` / `agent_uplink` 的 seam 报文改用 `wist-api`**：`PollWork` / `WorkGrant` / `AckWork` /
  `WorkAccepted` / `ReportWorkResult` / `WorkResultAccepted`（`wist-api::work`）与 `PollAgentUplink` /
  `AgentUplinkGrant`（`wist-api::agent_uplink`）；**领域 / 状态类仍在 `wist-contracts`**。
  **线上 JSON 不变**。依赖 `wist-api` 0.4。

## [0.1.22-alpha] - 2026-10-05

### 变更

- **agent 面其余 seam 报文改用 `wist-api::gateway`**：action-plan / action-results / facts /
  discovery-policies（`DispatchActionPlan` / `ActionPlanAck` / `ReportActionResult` /
  `ReportAgentFactSummary` / `PollDiscoveryPolicies` 等）由 `wist-api` 提供
  （`wist_contracts::gateway` 已整体移出）。**线上 JSON 不变**。

## [0.1.21-alpha] - 2026-10-05

### 变更

- **`agent/status` 报文改用独立 seam crate `wist-api` 0.2**：`AgentStatusReport` / `AgentStatusAck` /
  `AgentWorkState` / `AgentWorkStateChange` / `AgentCertificateStatus` / `AgentCredentialRenewal`
  由 `wist_api::agent_status` 提供（`wist_contracts::gateway` 里的对应报文已移出）。**线上 JSON 不变**。

## [0.1.20-alpha] - 2026-10-05

### 变更

- **对齐 `wist-contracts` 0.3；agent 注册/续期报文改用独立 seam crate `wist-api` 0.1**：
  `agent/enroll`、`agent/credentials:renew` 的请求/响应体由 `wist_api::enrollment` 提供
  （`wist_contracts::enrollment` 里的报文已移出）。**线上 JSON 不变**，纯依赖归位。
  报文引用的领域类型（`HostProfile` / `CredentialBundle` 等）仍在 `wist-contracts`。

## [0.1.19-alpha] - 2026-10-05

### 变更

- **对齐 `wist-contracts` 依赖**：由 `0.1` 升至 `0.2`（实际 0.2.0），与 `wist-center` 统一契约版本。
  网关侧用到的 agent 面契约（工作 / 上送 / 机器画像等）在 0.2.0 中未变；0.2.0 的破坏性变更集中在
  **网关 ↔ 中心注册/凭据（mTLS）** 类型，网关不消费这些类型，故无需改动。

## [0.1.18-alpha] - 2026-10-05

### 变更

- **对齐 `wist-control` 依赖**：由 `0.1` 升至 `0.6`（实际 0.6.1），与 `wist-center` / `wist-gwlinkd`
  统一契约版本、消除版本漂移。本网关用到的类型（`PollControlCommands` / `SubmitEnrollmentRequest` /
  `AgentInstallCode` / `AgentRuntimeStatus` / `DateTime` 等）在 0.6.1 中保持兼容。

## [0.1.17-alpha] - 2026-10-05

### 新增

- **gwlinkd 状态通道**（CR-003）：环回 `POST /api/v1/gateway/linkd-status`（host 侧 `wist-gwlinkd` 心跳推
  自身状态）+ admin `GET /api/v1/admin/gateway/linkd-status`（页面读；含服务端按**网关时钟**算的
  `age_seconds` / `stale`）。单行表 `gateway_linkd_status`（迁移 0025）；载荷**无密钥**（admin 可原样回显）。
  设计 `wist-design/doc/design/edge/gateway-linkd-status.md`。

### 变更

- **接入请求的 CA 改为按 scheme 条件必需**：`POST /api/v1/admin/gateway/link-request` 只在
  `center_endpoint` 为 `https://` 时才要求 `trust_bundle_pem`；明文 `http://` 中心允许为空（无 TLS 可校）。
  https 无 CA 仍拒绝 —— 不允许静默回落到系统根。

- **自述面富化（进程 / 机队 / 存储 / 数据面 / 主机资源）**：`GatewaySelfState`（环回
  `GET /api/v1/gateway/self-state`）与 admin 读口（`GET /api/v1/admin/gateway/self-state`）新增
  `uptime_seconds` / 进程 `cpu_percent` / `memory_bytes` / 机队 `agent_count` / `online_agents` / `offline_agents` /
  `last_seen_lag_seconds` / `store_bytes` / 数据面 `ingest_accepted_total` / `ingest_rejected_total` /
  `last_ingest_at` / 主机 `memory_total_bytes` / `load_1m` / `load_5m` / `load_15m` /
  `disk_usage_percent` / `disk_total_bytes` / `disk_available_bytes`。量不出即 `null`。
  新增依赖 `sysinfo`（与 `wist-agentd` 同版本）。

## [0.1.16-alpha] - 2026-10-05

### 新增

- **页面发起接入的网关侧通道**（CR-003）：新增 admin 面 `POST/GET /api/v1/admin/gateway/link-request`
  （页面提交/查看接入物；视图**不回传**接入券与 CA）与环回 `GET /api/v1/gateway/link-request`
  + `POST /api/v1/gateway/link-result`（供 host 侧 `wist-gwlinkd` 拉取/回报）。
  存储：新增 `gateway_link_request` 单例表（迁移 0024）。见设计
  `wist-design/doc/design/edge/gateway-onboard-request.md`。

## [0.1.15-alpha] - 2026-10-03

### 新增

- **Agent 列表与运行状态能看到「这是哪台机器」**：机队页新增 **IP 列**，运行状态响应带上
  `hostname` / `node_id` / `ip_addresses`。凭客户端证书首触注册的机器以前机器画像是空的，
  现在由 agent 的状态上报自动补齐（网关侧新增原子回填，空值不覆盖已知画像）。
  依赖 `wist-contracts` 0.1.14。

### 说明

- **上线须先网关、后 agent**：状态上报契约新增了字段，旧网关会拒收带新字段的上报。

## [0.1.14-alpha] - 2026-10-03

### 新增

- **`Exporter`（定时导出器）来源可采**：采集内容目录里配了 `Exporter` 的单元不再被一律判成
  「接不了」—— 只要目标是**已知导出器 ID**（journald / `last` / `smartctl` / `nft` /
  `iptables-save` / `dmesg` / `auditd`），该单元就能置 `active` 并派下去采。
  判据与 agentd **同一个**（`wist-contracts::work::is_executable_source`，随 contracts 0.1.13 抬档）。

### 修复

- **知识库目录抬档后，知识包相关用例跟着走**：不再因 `catalog_version` 变化而假红。

### 说明

- 采集就绪度（单元 `status`）与解析就绪度（单元 `rule_ref`）口径不变：导出器只解决「采得到」。

## [0.1.13-alpha] - 2026-10-02

### 变更

- **新增机器类别 `LinuxHost`（通用 Linux 服务器）**。以前 Linux 只有「计算服务器 / 数据服务器」两类，
  一台普通服务器（docker/nginx/… 这类）用途规则一条都不命中，于是**永远没有用途建议** ——
  工作页也就无从归档、更派不出采集任务。现在 `linux-v1` 规则册带上了基线兜底：无命中时给出
  `LinuxHost`（置信度 0），普通 Linux 机器从此有建议可采纳。
- **Linux 侧第一个能真正派下去的采集面**：`linux-host-metrics`（主机指标，周期采）标为采集就绪。
  以前 Linux 的单元全是 `draft`，「面就绪」闸门对 Linux 全关 —— 判了类别也派不出活。
- **知识库版本抬档**：目录 `catalog_version` 2 → 3、用途规则 `purpose_version` 1 → 2。内容改了
  版本号要跟着走，否则 0.1.1 与 0.1.2 两版内容同标一版，`standing_work.catalog_version`
  这个归因锚就说不清「这条工作算自哪一版」。

## [0.1.12-alpha] - 2026-10-01

### 变更

- **知识库装载不再阻止网关启动**。以前「生效指针指向的包副本缺失/损坏」会让网关**拒绝启动**
  （现场真踩过：搬了库没搬盘 → 网关反复重启，页面上只看到连不上，日志埋在容器 stdout 里）。
  现在改成**告警 + 逐级回落**：管理面生效包 → 启动期 `source_dir` → 配置文件 → 空载。
  拒绝启动等于把**处置入口**（管理面）也一起关掉 —— 报错让人“用管理面切到另一个包”，
  而管理面正是起不来的那个进程。
- **新增 `[knowledge] source_dir`（出厂初始包）**：一个已解开的包目录。干净机器上管理面还没
  激活过任何包时就有内容可用，不必先手工导入一次；管理面一旦切了**可用**的包，包就接管。
  它配错/没铺只告警回落，**不挡启动**。
- **启动日志多一行** `knowledge source = package:<id> | dir:<path> | config-files | none`：
  一眼看出这次到底装的是哪一份。以前“空载”是完全静默的，现在不会再悄悄发生。
- 知识包不可用时的报错更有指向：给到**一个文件**（最容易犯的：把 tar.gz 制品当目录）会
  明说“要的是已解开的包目录”，不再含糊成一句 io 错误。

## [0.1.11-alpha] - 2026-10-01

### 变更

- **新增数据面上送的「启用开关」**（管理面「Gateway 信息」页）：打开后，本网关授权的**所有**
  Agent 都会开始上送日志与指标，**不必先逐台派工**。新装的机器由此不再“注册成功却什么也干不了”——
  这是这个开关存在的全部理由。默认**关闭**，升级后的行为与升级前**逐字一致**；
  开关与上送地址**共处一页**（那一页之前是只读的，改地址只能改部署配置）。
  改动对**已在网**的 Agent 下一个上报周期（≤30s）生效，**不需要重装**。
  代价要写清楚：它的粒度是**部署级** —— 开关打开时，撤回某台的工作**不再能单独停掉那台**
  （要单独停，就关开关或吊销该 Agent）。
- 上送设置与开关同一行存储：用旧客户端只提交地址时，**开关保持原值**——不会被顺带打开，
  也不会被静默关掉（后者会一次性掐掉全队上送，是更危险的那个方向）。
- 「Gateway 信息」页从**只读**改为分界：网关对外地址仍只读（由部署配置决定），
  数据面上送地址与开关变为**可改**；打开开关前会提示这是全队动作、影响多少台已注册 Agent。

## [0.1.10-alpha] - 2026-09-30

### 变更

- **Agent 身份收口为客户端证书（mTLS），删除 bearer 凭据**：agent 的日常上报 / 派活 / 数据面 /
  取包 / 续期都**只认 CA 签的客户端证书**，不再解析 `Authorization` 头；注册回包只下发客户端证书，
  不再下发 bearer token。
- **升级取包只接受 bootstrap token（新装）或客户端证书（升级）**，凭据 token 取包路径删除。
- **注册要求带 CSR**：未配 agent CA 或未带 CSR 直接拒绝（不再静默回落 bearer）。

### 修复

- **库丢失 / 换网关后的“自愈重建”能正常续期**：此前重建登记的实例未知，会把自愈后的第一次
  证书续期误判为 401；现已放行（身份已由证书验明）。
- 升级取包不再接受「未登记 / 已删除」agent 的证书。

## [0.1.9-alpha] - 2026-09-29

### 变更

- **新装 Agent 默认申请客户端证书（mTLS）**：生成的注册材料由 `credential_request = "bearer"` 改为
  `"csr"`。配合网关侧配置的 agent CA（`agent.agent_ca_cert_file` / `agent_ca_key_file`），agent 注册时就会
  用本地 CSR 换到一张客户端证书 —— 这也是**换库/丢库后 agent 能自动重建身份**（网关按证书重建登记）的前提。
  未配 agent CA 时行为不变（证书申请被忽略，回落 bearer）。

## [0.1.8-alpha] - 2026-09-29

### 变更

- **新装 Agent 的上送目标不必再人工录入**：管理面没设过「数据面上送地址」时，网关按部署配置派生
  ——与 Agent 拿到的控制面地址**同域** + 数据面端口 9000。「一台机器、一个域名」的部署因此
  **装完 + 派活即可上送**，不存在「地址还没录」这一步；待命期也会把进程列表等事实摘要推上去。
  管理面设过的值仍然优先（留给「数据面在另一台机器 / 非约定端口」的部署）。
- **`agent.package_file` 已删除**（破坏性）：安装包只认管理面录入的那一份。以前配置文件里那份
  「内置包」既可能与录入的来源不一致（分发地址与校验摘要各说一套），又会在文件缺失时把整个
  控制面拖下水。现在没录入就是**没有可用包**：`/api/v1/agent/packages/current` 回 `503`，
  安装脚本/签名回 `500` 且说明去哪补。

### 修复

- 安装包缺失时的错误口径不再把「录过但副本丢了」说成「未录入」。
- 老配置里残留的 `agent.package_file` 不会导致启动失败（未知键被忽略）。

## [0.1.7-alpha] - 2026-09-29

### 变更

- **内置 agent 安装包改为可选**：`agent.package_file` 为空、或指向的文件不存在，都**不再阻断启动**
  （只在日志里留一条告警）。以前一个包里缺失的安装包会让整个控制面起不来。
  真正用到它的端点会在被调用时明确报错：安装脚本 / 签名 → `500 未配置 agent 安装包…`；
  `/api/v1/agent/packages/current` 无可用包 → `503`。
