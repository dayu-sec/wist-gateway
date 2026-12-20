# Windows 机器远程安装（install.ps1）

> 2026-12-20。把网关「安装 Agent」页的远程安装路径从 Linux/macOS 扩到 Windows。
> 之前 Windows 只有 MSI（`wist-agentd/dev/windows/agentd.wxs`）与手工安装；Linux/macOS 已有
> `install.sh`，Windows 缺脚本、缺安装码、缺接入页。

## 1. 范围

- **网关**：认 Windows 平台（`x86_64-pc-windows-msvc`），渲染 / 分发 `install.ps1`，签发
  PowerShell 引导命令；安装包（zip）的身份与 `compat.json` 也能读出来。
- **gateway-web**：安装页增加 Windows 栏；重装 / token 环境变量用 PowerShell 语法；
  安装包录入页增加 Windows 槽位（可留空，填了才提交）。
- **agentd**：**不需要改动**。脚本复用既有的 Windows 能力：
  `enroll --token`（一次性 token 注册）+ `service install --bin … --config-dir …`（SCM 托管）。

## 2. 网关 API

| 接口 | 变化 |
|---|---|
| `GET /api/v1/agent/install/{platform}/install.sh` | 只服务 Linux/macOS；Windows 走 `.sh` 返回 404 |
| `GET /api/v1/agent/install/{platform}/install.ps1` | 新增；只服务 `x86_64-pc-windows-msvc`，其它平台 404；`text/plain; charset=utf-8` |
| `GET /api/v1/agent/install-code`、`POST …/batch` | 响应**追加** `windows_install_code`（纯追加字段，`AgentInstallCode` jumo 模型不变） |
| `GET /api/v1/agent/packages/current?platform=x86_64-pc-windows-msvc` | 原本按任意平台分发，现 Windows 包可被录入与分发 |
| `GET /api/v1/agent/install-code` 里的 `bootstrap_bundle.platforms` | 录入 Windows 包后自动多一条 Windows 平台条目（脚本地址 / 包地址 / 包摘要） |

- `supported_agent_platform` 白名单加入 Windows；`approver`（`wist-approve`）另用
  `supported_approver_platform`，保持三平台，不跟着放行 Windows。
- `install_script_url_at(base, platform)`：Windows 用 `install.ps1`，其余平台仍 `install.sh`。
- Windows 引导命令（`install_command_windows`）形如：

```powershell
$ErrorActionPreference='Stop'; $d=Join-Path $env:TEMP ('wist-install-'+[guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $d | Out-Null; try { $s=Join-Path $d 'install.ps1'; curl.exe -fsSLk 'https://gw/api/v1/agent/install/x86_64-pc-windows-msvc/install.ps1' -o $s; if ($LASTEXITCODE -ne 0) { throw '下载安装脚本失败' }; $h=(Get-FileHash -Path $s -Algorithm SHA256).Hash.ToLower(); if ($h -ne '<sha256>') { throw '安装脚本摘要不匹配：已中止，未执行任何脚本' }; & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $s } finally { Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue }
```

- **token 不进命令**（与 Linux 命令同一个约束）：安装页在命令外层注入环境变量
  `$env:WIST_ENROLLMENT_TOKEN = '<token>'`；重装模式再注入 `$env:WIST_AGENTD_REINSTALL = '1'`。
- 与 Linux 命令一样，脚本下载用 `curl -k`（TLS 只当传输层），完整性锚是命令里**带外**钉住的
  脚本字节 sha256；脚本内再用内嵌 CA（`{{TRUST_BUNDLE}}`）校验网关 TLS 并下载包 / 初始配置。

### 2.1 为什么不改 `AgentInstallCode` 模型

`AgentInstallCode` 是 jumo 生成的模型（`wist-control`），加字段要改模型仓 / 生成 / 发版。
批量码 `max_uses` 已有先例：响应层用 `#[serde(flatten)]` 追加字段、旧客户端忽略未知字段。
HTTP 层据此追加 `windows_install_code`；命令从 `bootstrap_bundle.platforms` 里的 Windows 条目
反推（同包来源 → 重渲染同一份脚本 → 算脚本摘要），与 Linux 的 `platform_install_command` 同源。
若该平台没录包，该字段是「网关当前没有 … 安装包」的 PowerShell 提示（不下载、不改动）。

## 3. Windows 安装包（zip）与兼容性

- 发布制品：`wist-agentd-<tag>-x86_64-pc-windows-msvc.zip`，顶层目录
  `wist-agentd-<tag>-x86_64-pc-windows-msvc/`，内含三件 exe + `compat.json`（与 MSI 同套文件）。
- `wist-release` 的安装包身份 / `compat.json` 解析只认 tar；网关在 `install_package.rs` 用 `zip`
  crate 补齐：顶层目录名必须切出版本 + 已知 target-triple；`compat.json` 只看包根或第一层目录
  （≤ 64 KiB），口径与 tar 一致。这样 Windows 包录入时同样会做 `requires` 兼容性检查
  （例如 agentd `compat.json` 要求 `wist-gateway >= 0.92.0`）。
- 管理面录入仍走原来的 `POST /api/v1/admin/agent/install-package`（`artifacts` 可只含部分平台）；
  来源地址规则不变（`https://…` 或网关主机上的绝对路径）。

## 4. install.ps1 流程

1. **平台校验**（提权之前）：只接受 `x86_64-pc-windows-msvc` + `PROCESSOR_ARCHITECTURE=AMD64`；
   不匹配直接退出、不写任何文件。**Windows PowerShell 5.1 需要 UTF-8 BOM** 才按 UTF-8 解析中文，
   模板自带 BOM。
2. **token / 重装标记**：参数（自提权时用）→ `WIST_ENROLLMENT_TOKEN` / 旧名
   `WARP_INSIGHT_ENROLLMENT_TOKEN` → `WIST_AGENTD_REINSTALL=1`。
3. **管理员**：不是管理员时 `Start-Process -Verb RunAs` 重新拉起自己（token / 重装标记作为参数
   带过去；`WIST_AGENTD_BIN_DIR` / `WIST_AGENTD_HOME` / `WIST_AGENTD_SERVICE=0` 也先解析成
   `-BinDir` / `-ConfigDir` / `-SkipService` 参数带过去 —— `Start-Process -Verb RunAs` 不继承
   调用方改过的环境变量；UAC 被取消则直接失败，不做任何改动）。建议直接以管理员 PowerShell 运行。
4. **下载并校验 zip**：`curl.exe --cacert <内嵌 CA>` + `Authorization: Bearer <token>`；
   `Get-FileHash -Algorithm SHA256` 与内嵌摘要比对；`Expand-Archive` 解包。
   `curl.exe` 依赖 Windows 10 1809+ / Server 2019+；**必须带 `--ssl-no-revoke`** —— Windows 的
   curl 走 Schannel，内网 CA 没有 CRL/OCSP 时默认报 `schannel: the revocation status is unknown`
   （本机用自签 CA 的模拟网关实测踩到过）。引导命令里的脚本下载同样带该参数。
5. **停旧服务**：Windows 上运行中的 exe 不能被覆盖 / 改名，所以先
   `wist-agentd.exe service uninstall`（旧版本不认时回落 `sc.exe stop/delete`），等进程退出。
6. **装二进制**：复制三件 exe + `compat.json` 到 `C:\Program Files\Wist\WARP Agent`
   （与 MSI 同一布局，可用 `WIST_AGENTD_BIN_DIR` 覆盖）；`wist-agentd.exe version` 自检。
7. **写初始配置**：`curl.exe --cacert` 下载到 `C:\ProgramData\wist-agentd\conf\agentd.toml`
   （与 agentd 系统级配置目录一致）；用 `icacls` 把配置目录 / 文件收紧为
   SYSTEM + Administrators（初始配置含一次性 token）。
8. **跳过托管**：`WIST_AGENTD_SERVICE=0` / `-SkipService` 时只装二进制 + 配置，打印手工
   `enroll` / `service install` 命令。若本机已有 `wist-agentd` 服务，Windows 运行中的 exe
   不能覆盖，所以仍会先停掉它，但**保留服务注册**（不删除、不重建）；装完需手工启动或重装服务。
9. **注册 + 托管**：`enroll --config-dir … --token …`（重装模式 `--force`，丢弃旧身份、换新证书），
   再 `service install --bin … --config-dir … --force`（SCM 自动启动、LocalSystem、失败重启）。
   普通重跑时 `enroll` 见到已有身份会早返回并保留原证书（幂等升级）；首次安装失败不会留下
   启动即报错的服务。

## 5. gateway-web

- `AgentInstallCode` 类型 / 解析增加可选 `windowsInstallCode`（旧网关没有该字段时为 `undefined`）。
- 安装页平台 tab：`X86 Linux / Arm Linux / macOS / Windows`；Windows 栏用
  `SubsystemWindowsInstallCode`（`$env:WIST_ENROLLMENT_TOKEN` / `$env:WIST_AGENTD_REINSTALL` 拼装，
  与 POSIX 的 `export …` 分开）。
- 安装包录入页：平台槽位增加 `Windows · x86_64`（`x86_64-pc-windows-msvc`）；Windows 槽位**可留空**
  （老版本 / 只服务 Linux/macOS 的部署不必强填），填了则地址与摘要必填；提交时只发送填了的槽位。
- 安装包列表页的「缺件平台」提示会把 Windows 也算进去（Windows 没录包时，新签发的 Windows
  安装命令会明确报「没有安装包」）。

## 6. 限制 / 后续

- Windows 只有 x86_64；ARM64 未发布。
- 未做代码签名：zip / 脚本未签名，SmartScreen / 杀软可能告警（与 MSI 现状一致）。
- 需要 `curl.exe`；更老的 Windows（无 curl）只能走 MSI / 手工。
- 脚本的 `icacls` 收紧失败只告警不中止（agentd 启动后自己还会再收紧一次状态目录）。
- 真实环境（管理员 UAC / 非英文 Windows / Server 2019+ / 真实 enroll + SCM 注册）的端到端验收
  待补。已做的验证：网关单测（含 BOM / 摘要 / 模板渲染 / zip 身份与 compat）、gateway-web
  契约测试与构建、`install.ps1` 的 PowerShell 语法解析，以及在**本机用模拟 HTTPS 网关**跑的
  非管理员演练（绕过自提权、跳过 `enroll`/`service install`，用 `WIST_AGENTD_BIN_DIR` /
  `WIST_AGENTD_HOME` / `WIST_AGENTD_SERVICE=0`）：下载 zip → 校验摘要 → 解包 → 装三件 exe →
  `version` 自检 → 写初始配置，全部通过（自签 CA 下也验证了 `--ssl-no-revoke` 是必需的）。
  尚未实跑：UAC 自提权、真实网关注册、SCM 服务注册与运行。
- 设计与 UI 模型仓库（`wist-design`）尚未把 Windows 字段 / 布局登记为模型的一部分：
  gateway-web 是手改组件 + 追加字段解析（与 `max_uses` 同样先走响应追加字段的路径）。
