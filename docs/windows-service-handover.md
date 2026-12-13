# Windows 服务面：剩余任务交接

> 2026-12-13。写这份的原因：Windows 上的实现已完成并推送，剩下的活要在 Linux 上做。
> **按顺序做**，每步都给了命令和预期。

## 0. 现状（远端就是事实源）

| 仓库 | 分支 | HEAD | 说明 |
|---|---|---|---|
| wist-contracts | `main` | `33d7a7d` | 0.17.10 已发 crates.io：`service` 方向、`windows` 平台、5 个原因码、2 个 exporter id |
| wist-agentd | `alpha` | `be52f91` | Windows Server v1 全部采集面 + CI（含 `windows-smoke`）+ 文档；Windows 上 `cargo test` 全绿 |
| wist-gateway | `feat/windows-service` | `ddd34eb` | 升 contracts 0.17.10 + 测试编译修复 + 来源 kind 闭集补齐 |
| wist-knowledge | `feat/service-aspect` | `3de0529` | `service` 策略行（`policy_version` 1→2） |

## 1. 唯一的硬阻塞：知识库领先于契约

`wist-knowledge` main 的 `linux-kafka-metrics` 单元把 `KafkaCluster` 作为来源 kind，
但契约 `is_executable_source` 只认 4 个 kind，网关加载知识包时直接失败：

```
unit linux-kafka-metrics: status = active but no source agentd can collect
  (kind 要去 ["FileGlob", "MetricInterval", "Exporter", "HostFlow"]；…)
```

这是**知识库 main 领先于网关/契约**造成的，与 Windows 无关；网关 main 的 CI 今天大概率也是红的。

### 方案 A（推荐，治本）：contracts 0.17.11

**改 `wist-contracts/src/work.rs` 两处：**

1. `EXECUTABLE_SOURCE_KINDS`：

```rust
pub const EXECUTABLE_SOURCE_KINDS: &[&str] = &[
    "FileGlob", "MetricInterval", "Exporter", "HostFlow",
    // 外部系统指标：agentd 的指标探针本来就采它们
    "KafkaCluster", "MysqlInstance", "PostgresInstance", "DorisCluster",
    "KeyProcessMetrics", "ContainerMetrics",
];
```

2. `is_executable_source` 的 `match` 增加分支（`accepts_target` 已经实现好，直接复用）：

```rust
// 外部系统指标：target 只接受空 / "auto"（由 agentd 的探针自己判定实例）
"KafkaCluster" | "MysqlInstance" | "PostgresInstance" | "DorisCluster"
| "ContainerMetrics" => {
    CollectionSourceKind::KafkaCluster.accepts_target(target)
        || CollectionSourceKind::ContainerMetrics.accepts_target(target)
}
"KeyProcessMetrics" => parse_key_process_target(target).is_ok(),
```

> `accepts_target` 对上述指标 kind 的规则一致（空或 `auto`）；`ContainerMetrics` 也走同一条。
> 若想严格，按 kind 分别调用对应的 `accepts_target`。

3. 版本 `0.17.10 → 0.17.11`、`version.txt`、`CHANGELOG.md`（写清"补 agentd 能采的指标 kind"）。

4. 测试：`is_executable_source("KafkaCluster", "auto")` 必须为 true、`"…", "doris-fe:9030"` 按规则为 false；
   再跑 `cargo test --lib`。

5. 发布：

```bash
git push origin main
git tag v0.17.11 && git push origin refs/tags/v0.17.11   # 触发 CI 的 cargo publish
# 等 crates.io：https://crates.io/api/v1/crates/wist-contracts 的 max_version 变成 0.17.11
```

6. 网关抬补丁：

```bash
cd wist-gateway && git checkout feat/windows-service
# Cargo.toml: wist-contracts = "0.17.11"（其余不动，wist-api 0.16 已兼容 ^0.17）
cargo update -p wist-contracts
cargo check --lib && cargo test
```

### 方案 B（治标，5 分钟）：网关 CI 钉住知识库

`wist-gateway/.github/workflows/build-and-test.yml` 里两处 `Checkout wist-knowledge` 的
`ref: main` 改成已发布的 tag（如 `ref: v0.x.y`）。可复现，但知识库与网关的版本偏差会一直存在。

> 两条都做也可以：A 解决根因，B 让 CI 可复现。

## 1.5 网关还认不出 Windows 制品（自升级的前置）

agentd 侧的自升级已支持 Windows（`src/upgrade.rs` 的 zip 解包 / 改名换件 / `sc.exe start`），
但网关这两处不认 Windows，**Windows agent 收不到升级工作**：

1. `src/api/rollout_ops.rs` 的 `agent_target_triple()` 只映射 linux/macos，
   `("windows", "x86_64")` 返回 `None`；
2. 制品名按 `.tar.gz` 组织（`install_package::PLATFORM_*`），而 Windows 制品是 **zip**
   （`wist-agentd-<tag>-x86_64-pc-windows-msvc.zip`）。

改法：给 `agent_target_triple` 加 `("windows","x86_64") => PLATFORM_WINDOWS_X86`，
并让制品名/后缀随平台走（zip vs tar.gz）；同时更新
`agent_target_triple_maps_only_published_platforms` 里那条 `windows → None` 的断言。

## 2. 过网关测试（Linux）

```bash
cd wist-gateway && git checkout feat/windows-service
# 需要同级目录有 wist-knowledge（CI 就是这么 checkout 的）
cargo test
```

**预期**：

- `discovery_policy` / `content` 相关测试从红转绿（`SOURCE_KINDS` 已补齐，且有与契约比对的守卫测试）；
- 我在 Windows 上看到的 6 个失败（`\\?\` 路径前缀、`/var` 非绝对路径、文件锁语义、毫秒同刻排序）**在 Linux 上会自动消失**；
- 若仍有红：大概率是知识库内容与网关期望不一致，先看报错里的 unit 名。

## 3. 合并顺序（不能乱）

```
contracts 0.17.11（若选 A） → 网关 feat/windows-service → 知识库 feat/service-aspect
```

知识库**不能先合**：网关还在 contracts < 0.17.10 时读到 `service` 行会启动即失败
（`unknown aspect "service"`）。知识库文件头也写了这条。

## 4. agentd 侧：只需看 CI，不需要改

`alpha` 上 `.github/workflows/` 已包含三条 Windows 任务，本机按 CI 口径都验过：

| 任务 | 本机结果 |
|---|---|
| `test` 的 windows-2022 腿（`cargo test --release --all`） | EXIT=0，2237 用例 |
| `windows-smoke`（三件套在空目录跑） | SMOKE OK |
| `release` 的 msvc 制品（zip + dumpbin 静态 CRT 断言） | 三个 exe、无 `vcruntime140/ucrtbase` |

若 Windows 腿红，优先看 runner 镜像差异（dumpbin 路径已在 workflow 里做了多路径查找 + 兜底扫描）。

## 5. 已知未做（不阻塞本轮，写进发布说明）

1. **代码签名**：Windows 制品未签名，SmartScreen/杀软可能告警；
2. ~~服务安装（SCM）~~：agentd `alpha` 已实现 `service install/uninstall/status/print`
   与服务模式入口（`f5fe677`）。**需要一台管理员机器**按
   `wist-agentd/docs/usage/windows-release-checklist.md` §3 跑一遍真实
   install→start→stop→uninstall 与失败重启；
3. **审计基线进发现快照**：体检逻辑已有（`audit_policy_off` 归因在用），`host.audit.*` 事实尚未接入发现面；
4. **`DISCOVERY_PLATFORMS` 已含 `windows`**，但网关 `app/purpose.rs` 的 `RULE_PLATFORMS` 仍只有 macos/linux
   —— Windows 机器的**用途规则**会全部落空（不是本轮的阻塞项，但做 Windows 支持时一定会撞到）；
5. `local_exec` / `upgrade_e2e` 两个集成套件在 Windows 上是 0 用例（exec 面不在 v1 范围）。

## 6. 快速验收清单

```bash
# 契约
cargo test --lib                                   # 0.17.11 全绿
cargo publish --dry-run                            # 或等 tag 触发 CI

# 网关
cargo check --lib && cargo test                     # 期望全绿（Linux）

# 知识库
python -c "import tomllib,pathlib; d=tomllib.loads(pathlib.Path('aspect-policies.toml').read_text()); print(d['policy_version'], [p['aspect'] for p in d['policies']])"
# 期望：2 ['host','network','process','service','endpoint','container','k8s','package']

# agentd（可选，确认没被带坏）
cd wist-agentd && cargo check --all-targets && cargo test --lib
```

PR 链接（如果走评审）：

```
网关     https://github.com/dayu-sec/wist-gateway/compare/main...feat/windows-service?expand=1
知识库   https://github.com/dayu-sec/wist-knowledge/compare/main...feat/service-aspect?expand=1
agentd   https://github.com/dayu-sec/wist-agentd/compare/main...alpha?expand=1
```
