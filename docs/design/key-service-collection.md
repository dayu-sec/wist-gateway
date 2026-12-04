# 关键服务发现与采集授权

> 状态：**阶段 1/2/2.5/3/3.5/4 已实现（未发版）**（2026-12-04）
>
> 定位：把「网关判断主机用途」改为「网关识别主机上的**关键服务**，并据此开启采集面」。
> 采集授权与采集执行解耦，采用**预授权为主、快增慢减**的生命周期。
>
> 相关：[`harvest-work-grant.md`](./harvest-work-grant.md)（WorkGrant 的既有形态）、
> [`agent-uplink-enablement.md`](./agent-uplink-enablement.md)（数据面开关）、
> `wist-contracts/src/fact_summary.rs`（OBSFACT 的现状与边界）。
>
> **标注约定**：**【现状】** = 代码已具备；**【待做】** = 本文要求、今天还不具备。
>
> **实现落点**（2026-12-04）：
> - 阶段 1：`wist-gateway/src/app/key_service.rs`（DSNAP 文件订阅 + 归并）
> - 阶段 2：`wist-contracts/src/key_service.rs`（`extract` 纯函数 + 13 条单测），发版号 **0.17.1**
>   （`0.17.x` 补丁版：纯新增，不破已有使用方，不必跑连锁发版）
> - 阶段 2.5：网关订阅端已接 `extract`，`agents.json` 里落 `key_services`；
>   contracts 0.17.1 上 crates.io 之前，gateway 的 `[patch.crates-io]` 指向本地 contracts（**不提交**）
> - 阶段 3：`wist-gateway/src/app/key_service/policy.rs`（策略匹配）与 `lifecycle.rs`
>   （Grant/Collection 状态机，快增慢减）；状态落 `registry.json`，策略落 `policies.json`
> - 阶段 4：`app/key_service/collection.rs`（类型 → 采集面映射 + 命令规划）与
>   `api/key_collection.rs`（复用 `grant_standing_work_as` 落常驻工作）
> - 阶段 3.5：`api/key_services.rs`（实例/候选只读接口 + 策略 CRUD，读订阅端快照）；
>   页面 `wist-gateway-web` `/key-services`（候选 / 全部实例 / 预授权策略）

---

## 1. 问题

### 1.1 用途不是事实

网关现在用 `OBSFACT`（事实摘要）+ 知识库 `purpose_rules` 推断机器用途（`purpose_suggestion`）。
这条路的三个固有缺陷：

1. **用途是推断标签，不是观测事实**。一台机可以同时跑 PG、Kafka、nginx，而用途只能给一个值。
2. **OBSFACT 是摘要**（`FactContent`：os/arch、可执行名、包、稳定端口、路径探测、unit、容器名）。
   它没有容器镜像、没有进程到端口的绑定、没有容器到进程的归属。
3. **用用途驱动采集**，等于把「一台机只干一件事」写死；用途一错，采集就漏或采错。

### 1.2 采集对象本来就是服务实例

真实的采集需求是「这台机上在跑哪些关键服务、各自的端点在哪」，天然是一台机多个对象。
所以判据应该是 **服务实例**，而不是 **机器用途**。

---

## 2. 目标与非目标

### 目标

- 基于 `DSNAP`（全量发现快照）识别**关键服务**，输出可审计的服务清单；
- 关键服务驱动采集授权，并最终生成 `WorkGrant`；
- 授权与采集**正交**：授权是「允不允许」，采集是「实际做没做」；
- 发现快、消失慢（快增慢减），避免采集面频繁开关；
- 判定规则只有一份，atlas 与网关共用。

### 非目标

- 不追求「容器内每个软件包都精确识别」：镜像 tag 是声称值，一个镜像给一个身份；
- 不自动提供数据库/JMX 采集凭据（凭据是安全边界，见 §7）；
- 不长期保存 DSNAP 原文（文件滚动即可，见 §8）。

---

## 3. 架构决策

### D1 用途不再驱动采集

`purpose_rules` / `purpose_suggestion` 只保留为展示与分组，不再参与采集授权。
机器的「用途」可以由关键服务**聚合展示**（例如「以 postgres 为主」），但不作为判据。

### D2 DSNAP 通过文件订阅，不新增 HTTP 通道

**【现状】** wparse 已经把 DSNAP 落文件：

```
sys/data-plane/topology/sinks/business.d/host_dsnap.toml
  sink_group = agent-dsnap
  file       = agent-dsnap.jsonl
  max_size   = 100MB, max_rolls = 1, gzip   → 总量上限约 300MB
```

**【现状】** 网关已经只读挂载该输出目录（`sys/docker-compose.yml`）：

```yaml
- ${WPARSE_RUN_DATA}:/data-plane/data:ro
```

所以网关可直接读：

```
/data-plane/data/out_dat/agent-dsnap.jsonl
```

**决策：只读最新的 `agent-dsnap.jsonl`，不读轮转后的 `.1.gz`。**
轮转瞬间最多丢一个文件的尾巴；关键服务是「最近状态」，不要求完整性。

不选 HTTP 的理由：DSNAP 单机 143KB ~ 数 MB，HTTP 会多一次序列化、要放宽 body 上限，
且失败即丢；文件天然可回放、可按大小滚动。

### D3 授权与采集正交

两个独立维度，组合受约束（见 §6）。授权可以早于采集配置完成。

### D4 预授权为主

策略（policy）由人工批准**一次**；实例命中策略即自动 `granted`，不再逐条人工确认。
策略未覆盖的服务默认 `pending`，不自动采集。

### D5 快增慢减

发现 1 轮即可入列；消失需要多轮 + 长窗口才降级/停采（见 §5）。

---

## 4. 数据流

```mermaid
flowchart LR
    A[agentd] -->|DSNAP 帧| B[wparse]
    B -->|现有| C[atlas /internal/atlas]
    B -->|现有 file sink| F[agent-dsnap.jsonl]
    F -->|只读订阅| G[gateway dsnap subscriber]
    G --> K[KeyService 判定]
    K --> P[策略匹配]
    P --> R[Grant / Collection 状态]
    R --> W[WorkGrant]
    W --> A
```

- `KeyService` 判定是纯函数，atlas 与网关共用同一实现；
- 网关用**已有的 agent 注册表**把 `agent_id → host_id / 租户`，不从快照里猜。

---

## 5. 关键服务判定与生命周期

### 5.1 稳定键

```
key = host_id + service_type + 稳定定位符
稳定定位符 = 监听端口 | 容器名 | systemd unit | 镜像 repo（按身份优先级取一个）
```

**禁止进 key**：容器 ID、PID、容器 IP、snapshot revision。
容器滚动重建时这些都会变，但服务没变。**容器名**（`docker compose` 的服务名，部署者命名）
重建后不变，所以可以进 key —— 它只用于**没有宿主发布端口**的容器；有端口时仍按端口定位
（现场已经按端口落了 key）。

### 5.2 入选与排除

| 入选（满足任一） | 例子 |
|---|---|
| 稳定监听 | 非回环、端口 < 32768、有进程归属 |
| 容器发布端口 | `-p 55439:5432`：宿主端口落在临时区间也入选 —— 那是部署决策，不是内核临时 socket |
| 中间件角色 | postgres / mysql / mongodb / redis / kafka / rabbitmq / nats / pulsar / clickhouse / doris |
| Web / 代理 | nginx / httpd / caddy / haproxy / envoy |
| 显式治理 | systemd unit 命中治理规则，或人工标记 |

容器只看镜像：镜像命中角色就入选，**不要求它发布宿主端口**。

**排除**：agentd / wparse 等平台自身组件、内核线程、僵尸、临时端口（`service_endpoint` 上）、已退役容器。

**身份优先级**：镜像 tag > 包名 > 可执行名。JVM 应用用主类（`kafka.Kafka`）判定角色，
但身份仍优先取镜像/包。

### 5.2.1 宿主可达性（`exposure`）

管理面视图里的 `exposure` 由 `endpoints` **派生**，不单独存储：

| 值 | 含义 | 采集行为 |
|---|---|---|
| `published` | 有宿主侧监听（含回环发布），agentd 在本机能探到 | 按授权正常开面 |
| `internal` | 只在容器内网，宿主没有任何端点 | 授权可以给，但**不驱动采集面**（永远采不到） |

页面把 `internal` 标成「内部资源」，端点列写「容器内网」，不提供采集预期。

### 5.3 生命周期（快增慢减）

```mermaid
stateDiagram-v2
    [*] --> Candidate: 新 key 出现
    Candidate --> Active: 策略命中 / 人工确认
    Candidate --> Ignored: 人工拒绝
    Active --> Suspect: 连续未见
    Suspect --> Active: 重新出现（清零）
    Suspect --> PendingRevoke: 达到阈值
    PendingRevoke --> Active: 重新出现
    PendingRevoke --> Revoked: 达到长窗口
    Revoked --> Candidate: 再次出现
```

| 事件 | 默认阈值 |
|---|---|
| 首次发现 → 候选 | **1 轮（≈5 分钟）** |
| 已确认服务重现 → 恢复 | **0 轮** |
| 疑似消失 | **3 轮（15 分钟）** |
| 待撤销 | **12 轮（1 小时）** |
| 自动停止采集 | **288 轮（24 小时）** |

**计数前提**：只有该主机的快照**确实更新过**（订阅端换上了更新的一版）才累计「未见」。
agent 离线、网关重启、文件轮转都不计数，否则一次抖动会让所有服务进入 24 小时倒计时。

阈值可配，不硬编码。

**【现状】** 实现对照：

- `updated` 由订阅端的 `should_replace`（revision / reported_at）决定，随观测传给状态机；
- 自动撤销那一轮：`grant` 回到 `none`、`policy_id` 清空、`intent = off`；
  服务再现时策略重新命中 → 自动恢复，不需要人工重新批准；
- 撤销后再过一个长窗口（`auto + pending` 轮）才清掉记录，避免无界增长；
- 「未见」计数随每轮落盘（不只阶段变化时），否则重启会把倒计时清零。

---

## 6. 授权模型

### 6.1 两个维度

| Grant | 含义 |
|---|---|
| `none` | 未表态（候选） |
| `granted` | 允许采集 |
| `denied` | 明确拒绝 |

| Collection | 含义 |
|---|---|
| `off` | 未在采集 |
| `on` | 采集中 |
| `paused` | 服务慢减期 / 暂停 |
| `failing` | 采集失败（凭据、连通性、配置） |

### 6.2 合法组合

| Grant \ Collection | off | on | paused | failing |
|---|---|---|---|---|
| `none` | ✅ 候选 | ❌ | ❌ | ❌ |
| `granted` | ✅ 已授权待开 | ✅ | ✅ | ✅ |
| `denied` | ✅ | ❌ | ❌ | ❌ |

`granted + off` 是合法且常见的中间态：授权已完成，采集器等凭据/探针就绪。

### 6.3 策略（Policy）

| 字段 | 说明 |
|---|---|
| `scope` | 租户 / 主机组 / 环境，禁止无边界全局 |
| `service_types` | 命中的服务类型 |
| `action` | `grant` / `deny` / `pending` |
| `expires_at` | 到期自动回到 `pending` |
| `max_instances` | 单条策略最多匹配数量，超限转人工 |
| `created_by` | 审计 |

**默认：不采**（2026-12-04 变更）

产品**不再预置**任何默认授权集（`PolicySet::builtin_defaults()` 返回空集）。新实例一律
`none`（未表态），由人工单行或批量批准。站点要「一类服务自动放行」时自己写策略
（种子文件或 `policies.json`）—— 此时策略的角色是**类型默认值**，不是产品的默认行为。

| 情况 | 结果 |
|---|---|
| 没有策略、没有人工例外 | `none`（候选，不采） |
| 命中策略 | 按策略 `grant` / `deny` / `pending` |
| 有人工例外（`grants.json`） | 人工为准（优先级最高） |

**为什么改**：内置默认把常见类型全自动授权，候选队列常年为空，「人工批准」形同虚设；
而且授权的最小单位实际是实例 —— 默认值应由站点显式选择，而不是产品替他们选。

### 6.4 实现要点（阶段 3，**【现状】**）

- **deny 优先**：同一实例同时命中 grant 与 deny 时 deny 胜 —— 否则一条后来的宽策略
  就能静默盖掉显式拒绝。
- **过期回候选，不转 deny**：`expires_at` 过了就不再命中；转成 deny 会让到期变成
  一次静默的永久拒绝。
- **`max_instances` 按 key 取稳定前缀**：已授权且仍在场的实例先占位（不因为新实例
  出现而换来换去），剩下的按 key 升序填；超限落回 `pending`（人工）。
- **策略来源优先级**：运行态 `policies.json` > 配置里的 `policies_file` 种子 > 内置默认集
  （`seed_builtin_policies = true` 时）。运行态文件存在但为空，视为「没有策略」，不往下退。
- **内置默认集**为空：见 §6.3「默认：不采」。

### 6.5 `collection` 与 `intent`（阶段 3 新增）

两个字段分开：

| 字段 | 含义 | 由谁写 |
|---|---|---|
| `collection` | **实际**采集状态（off/on/paused/failing） | 阶段 4 的采集器（阶段 3 恒为 `off`，外部可置 `failing`） |
| `intent` | 状态机**希望**采什么（off/on/paused） | 本状态机 |

这样页面能同时回答「该不该采」与「实际有没有在采」。

### 6.5.1 页面显示：`collectable` 与合并的「采集」列

`intent` 是 `(grant, stage)` 的纯函数（`granted + active → on`，`granted + pending_revoke → paused`，
其余 `off`），**作为页面上的一列是冗余的**；对内部资源它还会显示「希望采集」，
与「永远采不到」相矛盾。所以页面不展示 `intent`，改用派生的 `collectable`：

```
collectable = family_for_service_type(type).is_some() && !endpoints.is_empty()
```

| 情况 | `collectable` | 例子 |
|---|---|---|
| 有探针 + 宿主可达 | `true` | 发布端口的 PG / MySQL / Doris / Kafka |
| 有探针但宿主碰不到 | `false` | 只在容器内网的 PG |
| 无探针 | `false` | nginx / redis（采集面还是 draft） |

页面把「实际采集」与「可采集」合并成一列「采集」：

| 文案 | 含义 |
|---|---|
| `采集中` / `采集失败` / `已暂停` | 采集器实际状态 |
| `未采 · 待下发` | 可采但还没开面 |
| `未采 · 无采集面` | 该类型暂无探针（draft） |
| `未采 · 宿主不可达` | 内部资源 / 无宿主端点 |

探针清单仍然只在 `family_for_service_type` 一处维护，前端不复制。

### 6.5.2 实例级授权例外（`grants.json`）

授权的最小单位是**实例**。人工的单行/批量操作写到 `grants.json`（与 `policies.json` 同目录）：

```json
{ "overrides": { "host-1::postgres::55439": "granted" } }
```

- 优先级：**手动 > 策略默认 > 未表态**。
- 接口：`POST /api/v1/admin/key-services/grants {keys, action}`，
  `action = grant | deny | inherit`（`inherit` = 删除例外、回到默认）；一次最多 1000 个实例。
- 人工批准/拒绝**不受 `max_instances` 限制**（配额是策略的，不是人工的）。
- 实例被慢减淘汰后，它的例外一并清除（订阅端每轮 `retain`）；注册表为空
  （还没收到快照 / 状态文件丢了）时不动，避免启动瞬间清掉用户的决定。
- 视图用 `grant_source`（`manual` / `default`）区分来源；它和 `grant` 必须来自同一次调和
  （写接口只落盘，不即时改快照）。

### 6.6 采集面映射与下发（阶段 4，**【现状】**）

`intent` 不是直接下发的东西，它要变成**采集面（常驻工作）**：

| `service_type` | 采集面（family） | 说明 |
|---|---|---|
| postgres / mysql / doris | `DatabaseMetrics` | 知识库单元 `active`；端点由 agentd 自探 |
| kafka | `MessageQueueMetrics` | 同上 |
| redis / mongodb / rabbitmq / nats / pulsar / clickhouse / oracle … | — | 暂无探针：`granted + off` |
| nginx / httpd / caddy / haproxy / envoy … | —（以后是 `NetworkService`） | 日志面目前是 `draft`，转 `active` 后加一行映射即可 |

下发的三条命令：

| 命令 | 条件 | 落地 |
|---|---|---|
| `Ensure` | 面内有实例 `intent = on` | 已 `active` 则 no-op；否则走标准授权（与人工授权**同一实现**，审计主体 `key-service`） |
| `Pause` | 面内只有 `intent = paused` | 常驻工作 → `paused`（保留授权） |
| `Revoke` | 已开过的面不再需要 | 常驻工作 → `revoked` |

关键约束：

- **按面而不是按实例**：端点来自 agent 本机自探，网关本来就不指定实例地址；
  关键服务只回答「这个面该不该开」。
- **`Ensure` 高于 `Pause`**：一台机上 PG 正常、MySQL 慢减时，`DatabaseMetrics` 不能暂停。
- **只撤销本链路开过的面**：从没下发过的面不产生 `Revoke`，不会清掉人工授权。
  但一旦本链路开过，后续撤销就是权威的。
- **命令幂等 + 失败重试**：成功的命令进内存 `applied`，稳态不重复；失败的下一轮（≈5 分钟）
  自动重试。重启后重发一次 `Ensure` 也是幂等的（已 `active` 直接 no-op）。
- **回滚开关**：`auto_collection = false` 只停下发，状态机照常记录（便于观察后再开）。

---

## 7. 采集可运行度（与授权正交）

授权自动 ≠ 采集能跑。采集还依赖：

- **凭据**：PG/MySQL 的账号密码、Kafka 的 JMX/SASL；
- **探针可达**：端口、网络策略；
- **配置就绪**：采集周期、目标实例。

凭据**不可自动生成**，由凭据中心/人工提供。页面必须能区分：

```
已授权、等待凭据   granted + off
已授权、等待探针   granted + off（redis / mongodb / rabbitmq 等，探针后续支持）
采集中             granted + on
采集失败           granted + failing（附原因）
```

采集失败**不回退授权**，避免一次网络故障污染授权状态。

---

## 8. 存储与保留

| 数据 | 位置 | 保留 |
|---|---|---|
| DSNAP 原文 | `/data-plane/data/out_dat/agent-dsnap.jsonl`（wparse 写） | 按 `max_size`/`max_rolls` 滚动 |
| 订阅 checkpoint + 归并结果 | `/config/state/key-services/agents.json` | 长期（小） |
| 关键服务实例状态 | `/config/state/key-services/registry.json` | 长期（小，撤销后再过一个长窗口清掉） |
| 策略 | `/config/state/key-services/policies.json` | 长期（小） |

- 网关**不把 DSNAP 写入 SQLite**；
- checkpoint 与归并结果同写一个 `agents.json`（原子 rename），**不另分文件**：
  它们必须一起更新，分开写会出现「offset 前进了、快照没落盘」的半状态；
- checkpoint 只记 `(inode, offset)`：
  - inode 变化（rename 轮转）或 `size < offset`（truncate）→ 从 0 重读；
  - 只处理到最后一个换行，半行留在缓冲区。

### 8.0 网关配置（`[key_service]`）

**【现状】** 配置默认跟随 `[data_plane] work_dir`，现场不需要新增配置：

```toml
[data_plane]
work_dir = "/data-plane"

# 可选覆盖（一般不用写）
[key_service]
# enabled = true               # 缺省：能定位到文件就开
# dsnap_file = "..."           # 缺省：<work_dir>/data/out_dat/agent-dsnap.jsonl
# poll_interval_seconds = 10
# policies_file = "..."        # 策略种子（相对配置目录）；运行态 policies.json 优先
# seed_builtin_policies = true # 没有运行态策略、也没种子时，装内置默认集
# auto_collection = true       # 按关键服务自动开/停采集面（阶段 4）
# suspect_after_rounds = 3
# pending_revoke_after_rounds = 12
# auto_revoke_after_rounds = 288
```

- 三处都没有 → **关闭**，不空转（没挂数据面输出目录时读不到任何东西）；
- `dsnap_file` / `policies_file` 相对路径按**配置文件目录**解析，不是 `work_dir`；
- `state_dir` 固定跟 SQLite 同级（`/config/state/key-services`），不单独配；
- `poll_interval_seconds` 抬到最小 1 秒，避免 `0` 变成热循环；
- 三个慢减阈值必须单调递增且非零，写反了**启动即拒**（否则「疑似消失」永远到不了）。

### 8.1 行格式与解析链

```
一行 = {cust_id, content:{body:"<字符串>"}}
  body → DiscoveryReport {
    kind: "report_discovery_snapshot",
    agent_id, instance_id, revision, reported_at,
    snapshot: DiscoverySnapshot { resources, targets, governed_software, ... }
  }
  → 按 agent_id 归并，保留 revision 最大者
  → agent_id → host_id / 租户（网关 agent 注册表）
  → 从 resources 提取 KeyService
```

---

## 9. 契约与接口

### 9.1 共用判定（**【现状】** `wist-contracts/src/key_service.rs`）

```rust
pub struct KeyService {
    pub key: String,                 // host_id::service_type::locator
    pub host_id: String,
    pub service_type: String,
    pub version: Option<String>,
    pub identity: KeyServiceIdentity,  // kind: image | package | executable
    pub endpoints: Vec<KeyServiceEndpoint>,
    pub container_id: Option<String>, // 仅展示，不参与 key
    pub evidence: Vec<String>,       // 证据链，供人工复核
    pub last_seen: String,
}

pub fn extract(host_id: &str, snapshot: &DiscoverySnapshot) -> Vec<KeyService>;
```

`host_id` 由调用方从**自己的注册表**给出（网关今天直接用 `agent_id`，agent 与主机一对一），
不从快照里猜 —— 否则 agent 重装换了实例 ID 就会变成一台新机器。

atlas 与网关调用同一函数，禁止各写一份（与 `fact_summary` 同一条纪律）。

实现约定：

- 身份优先级：镜像 repo（`source = image_tag`）> 包名 > 可执行名；`argv0` 锚点**不**参与匹配
  （完整路径会被目录名误伤）；
- **运行时形状闸**：非镜像身份需有监听，或 `systemd_unit` / `container` / `app_bundle` 锚点 ——
  `redis-cli` / `psql` / `mysql` 等客户端工具不能仅凭可执行名成为关键服务；镜像身份豁免；
- 定位符优先级：稳定非回环端口（< 32768）> 非回环端口 > 任意端口 > 镜像 repo > unit/bundle；
- 去重：镜像身份 > 端点数 > 有版本，同分用身份值字典序；输出按 key 升序（确定性）；
- 平台组件（`roles` 含 `agent`）与认不出来的业务进程**不**产生关键服务。

### 9.2 网关内部接口（**【现状】** `api/key_services.rs`）

```
GET    /api/v1/admin/key-services                     实例清单（?grant=&stage=&service_type=&host_id=）
GET    /api/v1/admin/key-services/candidates          候选（grant=none 且未 revoked）
POST   /api/v1/admin/key-services/grants              实例级授权：{keys, action=grant|deny|inherit}
GET    /api/v1/admin/key-collection-policies          生效策略（类型默认）+ 覆盖类型
POST   /api/v1/admin/key-collection-policies          新增/按 policy_id 覆盖
DELETE /api/v1/admin/key-collection-policies/{id}     删除（删到空集 = 全部回到未表态）
```

实现约定：

- 读的是订阅端发布的**只读快照**（`ApiState::key_services`），不直接碰状态机；
- 写策略只写 `policies.json` + 同步快照；写人工例外只写 `grants.json` + 同步快照；
  订阅端下一拍（≈10s）重载并**立即调和一轮**；
- 审计字段由网关写（`created_by = admin:<token指纹>`），不接受客户端自称；
- 形状校验失败（空 `policy_id`/`service_types`、`max_instances = 0`、`expires_at` 非 RFC3339、
  空 `keys`、未知 `action`）直接 400，**不落盘**；
- 列表返回 `counts`（total / granted / pending / denied）、`grant_source` 与 `generated_at`。

页面：`wist-gateway-web` 的 `/key-services`（采集组）——
「待授权候选」默认 tab（逐行批准 = 写一条 `scope = 主机 × 类型` 的 grant 策略）、
「全部实例」（阶段 / 授权 / 采集意愿 / 实际采集 / 策略）、
「预授权策略」（查看与删除）。

---

## 10. OBSFACT 的去留

`OBSFACT` 承担三件事，拆开处理：

| 职责 | 处理 |
|---|---|
| 用途 / app 推断 | **停用**（D1），只作展示 |
| 变更检测（`content_digest`） | 由 DSNAP 的 `revision` / 关键服务投影 digest 替代 |
| 路径可读性派活（`probed_paths`/`present_paths`） | **保留**，输入改为「关键服务 → 要采的路径」 |

先停用途，保留幂等与派活；等关键服务链路稳定后再整体下线 OBSFACT。

---

## 11. 分阶段实施

| 阶段 | 内容 | 状态 | 验收 |
|---|---|---|---|
| 1 | gateway `dsnap` subscriber：只读最新文件、checkpoint、解析归并 | **已实现** | `agents.json` 前进；按 agent 输出最新快照摘要 |
| 2 | `wist-contracts::key_service::extract` + 单测 | **已实现** | 合成快照能判定 postgres/kafka/nginx，排除平台组件 |
| 2.5 | 网关订阅端接 `extract`（`AgentSnapshot.key_services`） | **已实现（本地联调）** | 网关 `agents.json` 里出现 `key_services` |
| 3.5 | 管理接口（实例 / 候选 / 策略 CRUD） | **已实现** | `GET /api/v1/admin/key-services(/candidates)` + 策略 CRUD |
| 3 | 策略匹配 + Grant/Collection 状态机 | **已实现** | 候选列表、预授权生效、慢减不误停 |
| 4 | WorkGrant 下发（复用 `collect_metrics` / kafka / mysql / pg / doris） | **已实现** | 授权后采集面按类型开启 |
| 5 | 停用 `purpose_rules` 的采集作用 | 待做 | 用途只影响展示 |

---

## 12. 风险与开放问题

| 风险 | 说明 | 处理 |
|---|---|---|
| 只读最新文件的缺口 | 轮转瞬间最多丢一个文件尾巴 | 接受；关键服务不要求完整性 |
| 预授权误放量 | 策略范围过宽 | `scope` + `max_instances` + 有效期 + 审计 |
| 采集无凭据 | 授权了但采不了 | 页面区分 `granted+off` 与 `failing` |
| 判定规则分叉 | atlas / gateway 各写一份 | 规则只在 `wist-contracts` |
| `MAX_UNITS` 截断 | agentd 治理软件单机上限 256 | 容器多的现场观察 `GovernedSoftwareTruncated` 告警 |
| 已删除主机的残留记录 | `agents.json` / `registry.json` 按 agent 归档，没有 TTL；网关侧删除 agent 不会清理它们 | 记录小、有界；后续可加「N 天未见则清」 |
| 知识库升级不重算已开的面 | `Ensure` 在面已 `active` 时 no-op，不会重新展开 spec | 需要时由人工重授权，或后续阶段加 catalog_version 对比 |
| 策略并发写 | API 采用「读当前生效集 → 修改 → 落盘」，两个并发写会 last-write-wins | 单管理员工具，可接受；多写场景需文件锁 |

### 已定决策（2026-12-04）

无。以下两项已定（2026-12-04）：

- Web / 代理（nginx、httpd、caddy、haproxy、envoy）**全部纳入默认 `grant`**（采集面为日志）；
- redis / mongodb / rabbitmq 等暂无探针的类型**先 `grant + off`**，探针上线后自动转 `on`，不重新授权。
