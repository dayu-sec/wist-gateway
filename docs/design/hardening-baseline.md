# 基线加固（Hardening Baseline）：第三类变更面

> 状态：草案（待批准）
> 关联：`agent-work-templates.md`（采集面）、`investigation-surfaces.md`（排查面）、`plan-approval-signing-impl.md`（处置面）

## 0. 一句话

**把「让机器具有可观测/可管控的最小条件」从人脑里的前置动作，变成一条声明式、幂等、可回滚、面向机队的基线**；
它既不是采集面（不产生外发内容），也不是处置（不是事件驱动、没有时限配额）。

## 1. 命名：别叫 Baseline

`wist-knowledge/packs.toml` 里 `kind = "Baseline"` 已经占用了这个词，而且语义完全不同：

| 现有 `kind = "Baseline"` | 本文的「基线」 |
| --- | --- |
| 内容包的**采集面公共集** | 主机**期望状态**的加固项 |
| `baseline_families()` 据此**自动授予采集面** | 与采集面**完全无关**，不走 `packs.toml` |
| 产物是「采什么」 | 产物是「改了什么、现在是什么」 |

所以：

- **代码/契约**：`Hardening`（`hardening.toml`、`HardeningItem`、`hardening.probe`）
- **页面/文案**：三个 tab 叫 **采集 / 基线加固 / 处置**（排查仍挂在机器详情里，不占 tab）
- 禁止在任何地方复用 `baseline_families()` 表达加固项

## 2. 与三类的边界

| | 采集（Collection） | 基线加固（Hardening） | 处置（Response） |
| --- | --- | --- | --- |
| 触发 | 常驻，agent 按授权展开单元 | **对账**：定期探测期望状态 | 人/事件发起一次 |
| 语义 | 我把数据发给你 | 我要机器保持某个状态 | 现在就做这件事 |
| 幂等 | 是 | **是**（重复 apply 不产生变化） | 否（一次性） |
| 时限 | 长期 | 长期（漂移会被发现并重新报） | 有（计划过期即废） |
| 权限 | 采集授权（面） | 加固授权（item 白名单）；**检测 R1 免审批，应用 R2+ 走审批+签发** | 处置授权 + 审批 + 签发 |
| 边角 | `baseline_families` 自动授予 | 新增 `hardening grant`，**默认不授权** | `ResponseGrant` |
| 产物 | 数据面上送 | 本机文件/服务状态 + 状态回执 | 执行回执 |
| 处置 vs 加固的**重叠区** | — | 安装软件包 = `kind = Install` 的 item，走**同一条审批+签发链路**（不是「处置」的子菜单） | 一次性动作 |

**关键取舍**：加固项**不**自动授予。现场 7/7 台没有 `audit.log` 正是这次讨论的起点 —— 但自动授予加固 = 自动改主机，那比自动开采集面严重一个量级。所以：

> 一键「纳管这台机器的基线」= 批量授权 N 个 item 的**检测**（R1，只读，零风险）；
> **应用**始终逐项审批。页面把这两件事写成两个按钮，不合并。

## 3. 内容模型（`wist-knowledge/hardening.toml`）

与 `catalog.toml` 同风格，独立文件、独立 `catalog_version`（不复用 `packs.toml` 的版本号，两者的发布节奏不同）。

```toml
# 加固项：声明式期望状态。一条 item 回答四个问题：
#   什么时候适用于我（requires）→ 现在是不是期望状态（detect）→ 怎么变成期望状态（apply）
#   → 怎么变回去（rollback）。
# 所有 step 都是既有 opcode；内容里不出现任何「执行一段脚本」。

[[item]]
item_id = "linux-audit-watch"
platform = "linux"
topic = "AuditVisibility"          # 页面分组（不是采集面的 family，两者不共享词表）
title = "关键身份/授权文件的写操作审计"
why = "口令、sudoers、sshd 配置被改是主机被拿下的第一步；没有这条审计，事后只有结果、没有过程。"
risk = "R2"
kind = "Config"                  # Config（文件/服务状态，可回滚） | Install（包，**无自动回滚**）
depends_on = ["linux-pkg-auditd"] # 前置项未 satisfied 时不可 apply；报 409 并指向前置项
requires = "path_exists:/etc/audit"          # 复用 Condition 词表（path_exists / any / installed）
# 检测：一组只读 check，全部成立才算 satisfied；任一项 unknown 则整体 unknown（不猜）
detect = [{ op = "hardening.probe", args = { checks = [
  { kind = "service_running", unit = "auditd" },
  { kind = "text_contains", path = "/etc/audit/rules.d/99-wist.rules", needle = "-w /etc/shadow" },
] } }]
# 应用：内容内联，写的是**我们自己的文件**，不动被管系统的既有配置
apply = [{ op = "config.put", args = {
  path = "/etc/audit/rules.d/99-wist.rules",
  expect_absent = true,
  mode = "0640", uid = 0, gid = 0,
  format = "none",
  content = "…# 由 wist 托管…",
  content_sha256 = "…",             # 内容摘要进计划，签的是一份可复算的字节
} }, { op = "audit.load" }]
rollback = [{ op = "config.rollback", args = { path = "/etc/audit/rules.d/99-wist.rules" } },
            { op = "audit.load" }]
allow_paths = ["/etc/audit/rules.d"]
# 后验：不看文件（写进去了也可能没加载），而是看**规则真的生效了**
verify = [{ op = "hardening.probe", args = { checks = [
  { kind = "audit_rule_loaded", needle = "wist-identity" },
] } }]
```

四条内容纪律：

1. **只写我们自己的文件**：`99-*.rules`、`90-wist-*.conf`、`/etc/sudoers.d/90-wist-*`；不改 `sshd_config`、不改 `/etc/sudoers`、不删任何东西。
2. **`content` 必须是纯文本常量 + 少量确定性的架构分支**（x86_64 出 b32/b64 两条 execve 规则，aarch64 只出 b64）。不允许在 agentd/网关里现场渲染脚本。
3. **`expect_absent` 与「目标已存在」互斥**：目标已存在但内容不是我们的 → 报 `target_occupied`，**不覆盖**。目标已存在且头部是我们的托管标记 → 视为幂等，改写。
4. **`verify` 必须存在**：只有 `apply` 没有 `verify` 的 item 不许入库（`hardening.toml` 校验期直接报错）。

## 4. 运行态

### 4.1 每台每项的状态

| 状态 | 含义 | 会显示 |
| --- | --- | --- |
| `not_applicable` | `requires` 不成立（如没装 auditd 的机器对 audit-watch） | 灰，"不适用（本机没有 /etc/audit）" |
| `satisfied` | 全部 check 成立 | 绿 |
| `unsatisfied` | 至少一项明确不成立 | 红 + 证据 + 「应用」按钮 |
| `unknown` | 探测超时/无能力/**探了但读不懂** | 黄，"无法判定"（**不冒充红也不冒充绿**） |
| `drifted` | 曾 `satisfied`，本轮变成不成立 | 橙 + "上次应用后又被改回去了" + 最近一次 action_id |

`unknown` 与 `not_applicable` 必须分开：前者是"我们瞎了"，后者是"不关它的事"。混成一个灰点，现场就分不清「基线没做」和「我们没看见」。

### 4.2 存哪里（按 0.74 的纪律）

- **探测结果**（`status` + `evidence` + `checked_at`）→ **内存**（挂在 `runtime_plane` 上，随 `SqliteStore` 门面暴露）。
  理由：这是高频小数据（7 台 × N 项 × 每小时），落库就是又一轮写放大。
- **应用/回滚事件**（`action_id`、`item_id`、`agent_id`、字节摘要、`applied_at`、`approved_by`、结果）→ **落库**
  理由：这是**合规留痕**，必须跨重启、必须可追责；频率极低（人一键一次）。
- 落库表：`agent_hardening_applied`（只追加，不更新）。**不**建 `agent_hardening_state` —— 状态在内存，重启后第一轮探测就会重建。

## 5. 生命周期

```mermaid
stateDiagram-v2
    [*] --> not_applicable: requires 不成立
    [*] --> probe_due: 已授权
    probe_due --> satisfied: R1 全绿
    probe_due --> unsatisfied: 明确不成立
    probe_due --> unknown: 探不到/读不懂
    unsatisfied --> approving: 人点「应用」
    approving --> applying: 审批通过 + 签发
    applying --> satisfied: verify 通过
    applying --> unsatisfied: 失败（Config 已自动回滚 / Install 不自愈，如实报错）
    satisfied --> drifted: 下一轮探测不成立
    drifted --> approving
    satisfied --> [*]: 撤销授权
```

对账节奏（**算出来，不做成配置项**）：

| 条件 | 检测频率 |
| --- | --- |
| item 在 `satisfied` | 6 小时一次 |
| item 在 `unsatisfied` / `drifted` / `unknown` | 1 小时一次 |
| 最近 10 分钟内有 apply/rollback | 立即补一次（验证刚做的事） |
| 未授权 | 不探 |

入口挂在 `submit_agent_status`（已有每 3s 一次的上报）：按到期项取最多 3 个 item 入 `agent_commands` 队列，复用现有一次性命令通道与 TTL，不新开端点、不新开队列。7 台 × 5 项 ≈ **每小时 ≤ 35 条命令**，相对现有队列可忽略。

## 6. agentd 能力缺口（四个新 opcode）

现有能力**不够**，缺口是查过代码确认的，不是猜的：

| 缺口 | 证据 | 后果 |
| --- | --- | --- |
| `config.backup` 要求目标**已存在** | `backup.rs` 直接 `open_regular(&canonical)?` | 新建 `99-wist.rules` / `90-wist-logfile` 这条路**走不通** |
| `file.stat` 对缺失路径返回**错误** | `stat()` 把 `NotFound` 归进 `op_failed` | 拿它当"文件在不在"的探测，会把"不存在"和"我失败了"混成一条红 |
| `config.apply` 只吃**本机已存在的 staged 文件** | `ApplyArgs.source` 是路径 | 网关没法把内容送到机器上（要么另开传文件通道，要么内联） |
| 没有任何"执行固定命令"的 op | 全表：cleanup/process/service/socket/file/db.provision/config/logs/log_rotate | auditd 规则写好也要 `augenrules --load` 才生效 |
| 没有任何"装一个包"的 op | 同上；`db.provision` 只调 psql/mysql 客户端 | 审批过了也装不了 auditd |

### 6.1 `hardening.probe`（R1，只读）

闭集 check kinds —— 这就是「检测」的全部词汇表，加一种要走词表评审：

| kind | 参数 | 判定 |
| --- | --- | --- |
| `path_exists` / `path_absent` | `path` | 存在/不存在（**不存在 = `ok:false`，不是错误**） |
| `path_mode` | `path`、`mode`、`uid`、`gid` | 权限与属主（可只给部分字段） |
| `text_contains` / `text_absent` | `path`、`needle`、`ignore_commented` | 是否有某一行（字面匹配，**无正则**） |
| `service_running` | `unit` | 复用 `service.status` 的 cgroup 判定，`running` 才算成立 |
| `sysctl_value` | `key`、`expect` | `/proc/sys/<key>` 归一化后比较（`1` / `yes` 视作同义） |
| `pkg_installed` | `package`（闭集） | `dpkg-query -W` / `rpm -q` 退出码 + 版本。**不用 `installed:` 事实门**（它现在恒为无法判定，B119） |
| `audit_rule_loaded` | `needle` | `auditctl -l` 输出里是否含该 key（**证明规则真生效**，不是文件写对了） |

预算：≤ 16 个 check、≤ 1 MB 读、3s、`allow_paths` 强制。任一 check `unknown` → 整体 `unknown`。

### 6.2 `config.put`（R2）

`config.apply` 的孪生兄弟，保留它全部五道闸（必须已有本次 `action_id` 的备份记录、写前摘要、目标未被他人改动、写后重读校验、失败自动回滚），差异只有三点：

1. 内容**内联**：`content` + `content_sha256`（不再需要 staged 文件）；
2. `expect_absent = true`：目标不存在时备份记 `state = absent`，`rollback` 变为 unlink；目标已存在则要求内容等于 `content`（幂等）或带我们的托管标记，否则 `target_occupied`；
3. `mode` / `uid` / `gid` 可显式指定（sudoers drop-in 必须 0440 root:root，否则 sudo 拒绝加载）。

词表纪律：**因为 `args` 是 `deny_unknown_fields`，给旧 op 加字段会让旧 agentd 整份拒收**，所以出新 id，不改 `config.apply`。

### 6.3 `audit.load`（R2）

固定 argv，无参数：`/sbin/augenrules --load`（不存在时回退 `/usr/sbin/augenrules`）。返回加载了多少条规则、`auditctl -l` 的条数与我们的 key 是否出现。失败（其中一条规则非法会导致**整批不加载**）报 `audit_load_failed` 并把 `augenrules` 的 stderr 洗过再截断回传。

前置：`allow_paths` 必须覆盖 `/etc/audit/rules.d`（证明调用方确实有权改这块），否则拒绝。

> 为什么不复用 `service.*`：重启 `auditd` 会丢缓冲区里的既存审计记录，而 `augenrules --load` 不会。语义不同就不能共用 op。

### 6.4 `pkg.install`（R3）

> 这一节是**对 §9 早期结论的推翻**：安装从「永远不做」改为「审批后做」。

**包名是闭集，不是字符串**：`package` 只能是注册表里的 id，v1 只有 `auditd`。加一个包 = 改一遍词表 + 抬 agentd 版本，不是网关传什么就装什么。

| 关 | 内容 |
| --- | --- |
| 前置体检（任一不过→**一个字节都不写**） | 已装 → `already_installed`（幂等成功，报现有版本）；包管理器锁被占 → `pkg_manager_busy`；`/var` 可用空间 < 200 MB → `insufficient_space`；`apt-get -s install auditd`（**只模拟**）解析不出来 → `repo_unresolvable`（页面出口见 §9.4.5） |
| argv | 固定，无参数：`apt-get install -y --no-install-recommends auditd` / `dnf install -y auditd`（按包管理器选，不接受调用方指定） |
| 非交互 | `DEBIAN_FRONTEND=noninteractive` + `-o Dpkg::Options::=--force-confold`：**已有配置一律保留**，不覆盖客户改过的 `auditd.conf` |
| 预算 | 180s（不是 8s）。计划必须同步抬 `step_timeout_default_ms ≥ 240_000`，否则 `execute` 的前置断言直接拒——这是 v1 第一个需要抬 step 超时的 op |
| 回滚 | **不提供**。包安装没有文件级前像，`apt remove` 会连带删配置与依赖，那叫「再改一次」不叫「回滚」。页面对 `kind = Install` 不显示回滚按钮，改显示：「卸载需走你的变更流程（命令已复制）」 |
| 留痕 | 落 `agent_hardening_applied`：`package`、`version_before`（`dpkg-query -W`）、`version_after`、stderr 洗过摘要 |
| 失败 | `dpkg` 半截状态不自己修（不跑 `-f install`、不 `--reinstall`）——报 `pkg_install_failed` + 原始 stderr 摘要，交给人。自愈式重试会把一台机器的包数据库搅得更乱 |

**为什么 R3**：不可回滚 + 全机影响 + 拉入新依赖。R3 在现有单票制下与 R2 同为人点一次审批（`required_approvers_for` 里 R2/R3 都是 1），所以对现场的操作成本**没有增加**，但审计记录里能区分开。且 R3 天然触发验签强制（`policy_min_approvers > 0`），不需要新增一条 `ATTESTATION_ALWAYS_REQUIRED_OPS`。

**依赖是显式的**：`linux-audit-watch` / `linux-audit-execve` 的 `depends_on = ["linux-pkg-auditd"]`。没装 auditd 的机器上，用户点「应用」得到的是：

> 409：本机未安装 auditd。请先应用「安装 auditd（命令执行审计前置）」，该项已进入同一审批流程。

而不是一个 `path_not_allowed` 或 `audit_load_failed`。这条 409 是**导航**，不是报错。

**v1 仍不做**：`service.reload`、用户/权限修改、`/etc/sudoers` 本体写入、任意包名安装（含 `auditd` 之外的任何包）。

## 7. 网关 API

| 方法 | 路径 | 风险 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/api/v1/admin/hardening/items?platform=linux` | — | 内容清单（含 `why`、`risk`、`requires`） |
| `GET` | `/api/v1/admin/agents/{agent_id}/hardening` | — | 本机每项状态 + 证据 + 下次检测时间 |
| `POST` | `.../hardening/grant` | — | 授权 item 白名单（闭集校验；未知 item → 400） |
| `DELETE` | `.../hardening/grant` | — | 撤销（**不回滚已应用的项**，只停检测；回滚是单独动作） |
| `POST` | `.../hardening/{item_id}/probe` | R1 | 立即检测（免审批） |
| `POST` | `.../hardening/{item_id}/apply` | R2 / R3（按 item） | **编译成 action_plan**，进既有审批 + 签发链路 |
| `POST` | `.../hardening/{item_id}/rollback` | R2 | 同上，走 `rollback` 程序；`kind = Install` 的 item 没有这个端点（405） |

`apply` 不新造执行通道：生成 `ActionPlan`（`template_id = "hardening:<item_id>"`）→ 审批 → 签发 → `dispatch_agent_plan`。`constraints.required_capabilities` 自动填 item 用到的 op id，老版本 agentd 在**入队前**就被 `ensure_plan_capable` 挡掉（409 + 明确文案"该机器 agentd 版本不支持…"），而不是下发后变成一条看不懂的失败回执。

409 文案分四类，别混：

| 情况 | HTTP | 文案 |
| --- | --- | --- |
| 本机不适用（`requires` 不成立） | 409 | 「这台机器没有 /etc/audit，该项不适用」 |
| agentd 能力不足 | 409 | 「该机器 agentd 版本不支持 hardening.probe，请先升级」 |
| 目标文件已被别人占着 | 409 | 「`/etc/audit/rules.d/99-wist.rules` 已存在且不是 wist 托管的，拒绝覆盖」 |
| 前置 item 未满足（`depends_on`） | 409 | 「本机未安装 auditd，请先应用『安装 auditd』」—— 这条是**导航**，不是报错 |

## 8. 纳入基线的内容清单

### 8.1 P0：检测 + 应用（4 项，解锁现有采集面）

这四项直接对上现场 7/7 台的那个 409：`linux-audit-log` / `linux-sudo-log` 的事实门会**由我们自己的动作**变成成立。

| item_id | kind | 期望状态 | 检测 | 应用 | R |
| --- | --- | --- | --- | --- | --- |
| `linux-pkg-auditd` | **Install** | 本机有 auditd 且版本可查询 | `pkg_installed:auditd`（**不用 `installed:` 事实门**，它现在恒为无法判定，见 B119） | `pkg.install` | **R3** |
| `linux-audit-watch` | Config | auditd 在跑，且 99-wist.rules 含关键文件 watch | `service_running:auditd` + `text_contains` + `audit_rule_loaded` | `config.put` + `audit.load` | R2 |
| `linux-audit-execve` | Config | 含 execve 规则（命令级审计） | `audit_rule_loaded:wist-exec` | `config.put`（同一文件追加段落）+ `audit.load` | R2 |
| `linux-sudo-logfile` | Config | `/var/log/sudo.log` 被 sudo 使用 | `text_contains(/etc/sudoers, "@includedir /etc/sudoers.d")` + `text_contains(/etc/sudoers.d/90-wist-logfile, "logfile=")` | `config.put`（新建，0440 root:root） | R2 |

后三项的 `depends_on = ["linux-pkg-auditd"]`（`linux-sudo-logfile` 除外，它只需 sudo）。

**默认勾选状态**：`linux-pkg-auditd` + `linux-audit-watch` 勾；`linux-audit-execve` 不勾。

**`linux-audit-execve` 默认不勾**，页面写清代价：execve 审计是**每进程一条**，7 台 1 万行/分钟量级的机器上，audit.log 一天能到 GB 级、CPU 有可测开销。中小客户想"看得见命令"就开，想"只看关键文件"就只开 `linux-audit-watch`。这不是配置项，是两个不同的 item —— 用户自己选。

`sudo-logfile` 的诚实定位：Debian 系 sudo 记录本来就在 `auth.log`（已被 `LoginSession` 采到），**增量是"独立日志 + 独立留存 + sudo 自己 rotate"**；真正让 `linux-sudo-log` 单元从 409 变成可采，是它顺带解开的门。

规则文件正文（`/etc/audit/rules.d/99-wist.rules`，x86_64）：

```
## 由 wist 托管（网关「基线加固」维护，请勿手工编辑；回滚见同一页面）
-w /etc/passwd     -p wa -k wist-identity
-w /etc/shadow     -p wa -k wist-identity
-w /etc/group      -p wa -k wist-identity
-w /etc/sudoers    -p wa -k wist-privilege
-w /etc/sudoers.d/ -p wa -k wist-privilege
-w /etc/ssh/sshd_config -p wa -k wist-access
```

`/etc/sudoers.d/90-wist-logfile`：

```
# 由 wist 托管
Defaults logfile="/var/log/sudo.log"
```

两个必须写进实现的细节：

- `-w /etc/sudoers.d/` 在目录不存在的机器上会让 `augenrules --load` **整批失败**。生成前先 `path_exists` 探一次，不存在就整行不生成。
- `/etc/sudoers` 里 `includedir` 被注释掉的机器，drop-in 是**死文件**。检测如实报 `unknown` + 「`/etc/sudoers` 未启用 includedir，需人工确认」，**不自动改 `/etc/sudoers`**。

### 8.2 P1：仅检测（只读，零风险，纯增量价值）

只读项不需要新 opcode，`hardening.probe` 一个就够。**先上这一批**：不需要审批、不需要签发、不可能改坏机器，但立刻能在页面上回答"这台机器现在有多危险"。

| item_id | 检查 | 为什么值得单独一项 |
| --- | --- | --- |
| `linux-auditd-running` | `service_running:auditd` + `text_contains(/etc/audit/audit.rules)` | 「装了但没跑」比"没装"更常见 |
| `linux-empty-password` | shadow 里 `::` 的账号 | 空口令账号是最低成本的入侵点；**只报不改**（写 shadow 风险太高，交给人） |
| `linux-uid0-unique` | `/etc/passwd` 里 uid=0 的账号数 = 1 | 后门账号的标准形态 |
| `linux-sudo-nopasswd` | sudoers 里 `NOPASSWD` 条目 | 需要业务判断，只报不判红绿（`unknown` + 证据） |
| `linux-ssh-root-login` | `PermitRootLogin` 当前值 | 报**现在的值**，不改（改 sshd 需 `sshd -t` 前置校验，P2） |
| `linux-ssh-password-auth` | `PasswordAuthentication` 当前值 | 同上 |
| `linux-firewall-policy` | nft/iptables 默认策略 + 规则条数 | "有没有防火墙"是等保必问项 |
| `linux-journald-persistent` | `Storage=persistent` | 重启后历史还在不在 |
| `linux-agentd-readability` | agentd 能否读 `/var/log/auth.log`、`/var/log/audit/audit.log` | **我们自己的健康**：读不到就等于瞎了，且现场不会有人告诉我们 |
| `macos-filevault` | `fdesetup status` | macOS 侧对应项（现场 mac 少，但模板在） |
| `macos-firewall` | socketfilterfw 全局状态 | 同上 |
| `macos-sip` | `csrutil status` | 同上 |

`linux-agentd-readability` 是我认为**最该先做**的一项：它把"我们瞎了"从"事后发现没数据"变成"页面上一个黄点"。

### 8.3 P2：需要高危写入，暂不做（列出是为了明确划界）

| item_id | 为什么现在不做 |
| --- | --- |
| `linux-ssh-hardening-apply` | 写 sshd drop-in + `sshd -t` 校验 + reload；写错锁死整台机器，且需要 `service.reload` opcode |
| `linux-journald-persistent-apply` | 写 drop-in 后必须重启 journald，否则假绿；同样需要 `service.reload` |
| `linux-firewall-default-deny` | 默认 drop 会切断现有业务连接，必须有人参与 |
| `linux-time-sync-enable` | 需要 `systemctl enable --now`，即 `service` 写能力 |
| 任意包名安装（`auditd` 以外的包） | 包名是闭集；加包要改词表 + 抬 agentd 版本 |

## 9. 软件安装：审批后由 agentd 执行

早期结论是「永远不装」。修正后的结论：**装，但只能是一次带审批的任务**。

### 9.1 为什么可以装（推翻原结论的三条）

| 原顾虑 | 为什么被审批打消 |
| --- | --- |
| 企业基线可能禁 auditd | 禁令是**人的决定**，不是我们的推断。我们不做的是「静默安装」，不是「安装」—— 审批那一票就是禁令的入口：客户有团队就自己拒掉 |
| 装包不可回滚 | 不可回滚的东西才需要审批。R3 + 验签（`policy_min_approvers>0` 自动强制）+ 落库留痕，正好是这种动作该有的包装 |
| 失败模式不可控 | 前置体检（模拟安装 + 锁检测 + 空间检测）+ **失败不自愈**，把「一半成功一半失败」收敛成「要么没动手，要么明确报错」 |

真正不能接受的是「基线一开、十几台机器一起悄悄装包」。所以 `pkg.install` 是**逐项审批**的 item，不是某个基线包里的副作用。

### 9.2 三道防误操作

| 防的是 | 做法 |
| --- | --- |
| 批量误装 | 无「批量应用」。`pkg.install` 一次只对一个 agent 的一个 item；机队范围要看 N 次审批（这是故意的，不是没做） |
| 装错包 | 包名闭集（v1 只有 `auditd`），不接受版本号、不接受源、不接受 `--reinstall` |
| 装完把机器搞坏 | `--no-install-recommends` + `--force-confold`（保留客户改过的 `auditd.conf`）；不跑 `apt -f install`、不自动重启 |

### 9.3 客户明确拒绝时的产品出口

客户说「不许装 auditd」不是死路：

1. 页面上该项保持红灯 + 原因（「已审批拒绝」/「本机策略禁装」），**继续跑其余基线项**；
2. `linux-audit-watch` 保持 `unsatisfied` 且 409 指向它，但**不阻塞其他项**；
3. 命令执行审计退化为 `auth.log` 里的 sudo 记录（现有 `LoginSession` 面）—— 这是产品能力的**如实降级**，不是失败。

### 9.4 「是不是公有云」不是自动安装的判据

早期有一个直觉：「只有公有云才敢自动安装」。核对后结论是：**公有云既不是必要条件，也不是充分条件**。

#### 9.4.1 技术上：仓库可达性才是硬门

| 场景 | 能自动装 | 原因 |
| --- | --- | --- |
| 公有云 VM，源可解析 | ✅ | 通道通 |
| 公有云 VM，**无 NAT / 无内网镜像**（air-gapped VPC） | ❌ | 包下不下来 |
| 公有云 VM，**CentOS 7 已 EOL**（镜像下线） | ❌ | 公有云上照样装不了 |
| **私有云 / 内网**，有内网 apt/yum 镜像 | ✅ | **技术上完全能装** |
| 物理机 / 一体机，源可达 | ✅ | 同上 |

硬门只有一条：**仓库能不能解析**。这一条**机器自己会说**（`apt-get -s install` 模拟），不需要我们猜云类型。

#### 9.4.2 治理上：真正的分界是「机器坏了能不能换一台」

| | 公有云 VM（牲畜） | 私有云 / 物理机上的业务库（宠物） |
| --- | --- | --- |
| 装坏了 | 毁掉重开一台 | 要人熬夜 |
| 能不能装 | 能 | 不能 —— **哪怕它在公有云上** |

两个必须承认的偏差：

1. 「只有公有云才自动装」会**漏掉最该自动装的那批**：甲方把机器交给我们托管的场景，通常不是公有云。
2. 同一朵公有云上，客户自己搬上去的数据库实例一样不敢动 —— 云类型不代表可重建。

#### 9.4.3 这个事实我们已经在采，只是没用

`wist-agentd/src/discovery/cloud_meta.rs` 已经在探云元数据，`discovery/host.rs:64` 上报两个 host 属性：

| 属性 | 取值 | 含义 |
| --- | --- | --- |
| `cloud.provider` | `tencent` / `aliyun` / `aws` / **`imds`** | `imds` = 「在云上，但这家云不认」（`169.254.169.254` 被多家共用，不被确认就不猜厂商） |
| `cloud.instance_id` | `i-xxx` 等 | 云侧实例 ID |

**网关侧目前零消费者**（`rg 'cloud\.provider' wist-gateway/src` 为空）—— 数据在手，只是没人看。

#### 9.4.4 结论：做默认值，不做闸门

| | 闸门（否决） | 默认值（推荐） |
| --- | --- | --- |
| 做法 | 非公有云 → 禁用安装按钮 | 识别到公有云实例 → 确认框**默认勾上**「该实例可由镜像重建」；`imds` / 无 provider → 默认不勾 |
| 私有云客户 | 明明有内网源，被拦住，只能去找配置项 | 自己勾一下就能装 |
| 风险 | 违背「不加配置项」 | 无 |

`imds` **不算**公有云：不可确认就等于可能只是内网里有人开了个元数据服务，默认不勾。

**「这机器可不可重建」agentd 判不出来**。想用小信号推（有本地数据库 → 疑似宠物）也推不准，所以不假装能算 —— 就是一个人勾的确认框，默认值来自 `cloud.provider`。

#### 9.4.5 因此产生的三处改动

1. **`repo_unresolvable` 的产品出口**：不显示「安装」按钮，改显示「复制安装命令」（状态仍 `unsatisfied`，但 `reason` 区分），别让客户以为「基线失败」。
2. **机器详情加一行**：「公有云实例（阿里云，i-xxxx）」—— 这个事实现在完全不上页面。
3. **Install 类确认框的默认值**来自 `cloud.provider`，**不是**来自配置项。

## 10. 页面

机器详情下新增 tab「基线加固」，与「采集」「处置」并列：

- **顶部三条计数**：绿 N / 红 N / 黄 N（黄 = `unknown`，含"不适用"折叠在灰里，不占黄）
- **每个 item 一行**：状态点 / 标题 / `why`（折叠）/ 上次检测 / 证据摘要 / 动作
  - `kind = Config`：`unsatisfied` → 「应用」（二次确认，显示**将要写入的文件路径 + 摘要 + 权限**）；`satisfied` → 「回滚」；`unknown` → 「重新检测」
  - `kind = Install`：`unsatisfied` → 「安装」（确认框列出**包名、将执行的 argv、不可自动回滚**）；`satisfied` → **不显示回滚**，只显示版本号与「卸载需走变更流程」
- **诚实优先**：`drifted` 必须显示上次的 `action_id` 和"被谁改回去的"（能判就判，判不出就说"无法判定谁改的"）
- 全文不许出现"全部正常"——这是 §3 `verify` 与 `unknown` 状态存在的理由

## 11. 验收

| 层 | 断言 |
| --- | --- |
| `hardening.toml` 校验 | 每个 item 有 `verify`；`apply` 的每个 op 都在 agentd 注册表内；`allow_paths` 覆盖 apply step 涉及的所有路径；`risk` 与 op 的最高风险一致（不允许 item 声明 R1 却用 R2 op） |
| agentd `hardening.probe` | 缺失路径 → `ok:false` 且**不报错**；任一 check unknown → 整体 unknown；超预算 → `truncated` 且**不**升级为 satisfied |
| agentd `config.put` | 目标已存在且非托管 → `target_occupied` 且一个字节都没写；`expect_absent` 下 rollback = 文件消失；mode/uid/gid 精确落盘（0440） |
| agentd `audit.load` | 一条非法规则 → 整批不加载 + 错误码 + stderr 洗完再回传；`allow_paths` 不覆盖 → 拒绝 |
| agentd `pkg.install` | 包名不在闭集 → `unknown_package`；已装 → `already_installed` 且**不执行任何命令**；模拟安装失败 → `repo_unresolvable` 且未动包库；非零退出 → 不重试、不 `-f install`；版本前后可查 |
| `pkg.install` 的时间预算 | 计划 `step_timeout_default_ms < 240_000` 时 `execute` 直接拒（`budget > step limit`）—— 用例要钉住这条 |
| 依赖导航 | `depends_on` 未 satisfied 时 apply 回 **409 + 指向前置 item**，不是 `audit_load_failed` |
| 网关 | `not_applicable` 与 `unknown` 不互相冒充；未授权 item 不可 probe；`required_capabilities` 缺 op → 入队前 409 |
| 端到端 | 现场 7 台：应用 `linux-audit-watch` 后，`linux-audit-log` 单元的事实门从 `match_unsatisfied` 变成成立，且**不产生额外写库**（守住 0.74 的写量） |

## 12. 待确认（4 个决策点）

1. ~~命名~~ → **已定：`Hardening` / 「基线加固」**
2. **P0 范围**：`linux-pkg-auditd`（R3）+ `linux-audit-watch` + `linux-sudo-logfile`（3 项必做），要不要同版带上默认不勾的 `linux-audit-execve`？
3. **`pkg.install` 的审批口径**：现在 R2/R3 都是单票。要不要给 Install 类项在页面上加一个**必须勾的确认框**（「我确认这将修改本机软件包，且不可自动回滚」）—— 不新增审批人，只新增一次确认？
4. **`cloud.provider` 要不要现在消费**（见 §9.4.5）：它现在是纯浪费的采集项——采了、传了、没人看。三个改动都很小，但都跨仓（agentd 无改动，网关 + web）。

已默认采纳、无需再议：**R3**（不可回滚 + 全机影响）、**需要 `--force-confold`**、**失败不自愈**、**无批量安装**。

---

## 附：与本次 409 的关系

这次现场的 409
（`linux-audit-log=match_unsatisfied(path_exists:/var/log/audit/audit.log)`,
`linux-sudo-log=match_unsatisfied(path_exists:/var/log/sudo.log)`）
**是事实门在正确工作**。它不是 bug，是一个产品缺口：

> 系统要求「机器上得有 audit.log」，但从来不提供「怎么让它有」。

本设计补的就是这一环 —— 用**一个带审批的基线动作**替代"让人去 7 台机器上手工装 auditd、写规则、改 sudoers"。
