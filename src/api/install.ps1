# wist-agentd Windows 安装脚本（由 wist-gateway 渲染后下发，本文件已被摘要校验过）。
#
# 顺序：平台校验 →（必要时）请求提权 → 下载并校验 zip → 停旧服务 → 装二进制 → 写初始配置
#       → enroll（一次性 token）→ 注册常驻服务（SCM）。
# 幂等：重跑等价于升级（换二进制 + 配置，已注册身份不变）；WIST_AGENTD_REINSTALL=1 或
#       -Reinstall 才替换本机客户端证书（enroll --force）。
# 依赖：Windows 10 1809+ / Server 2019+ 自带的 curl.exe 与 Windows PowerShell 5.1。
# 脚本是 UTF-8（带 BOM）：Windows PowerShell 5.1 只有见到 BOM 才会按 UTF-8 解析中文。
param(
    [string]$EnrollmentToken = "",
    [switch]$Reinstall,
    [string]$BinDir = "",
    [string]$ConfigDir = "",
    [switch]$SkipService
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Arch = '{{ARCH}}'
$PackageUrl = '{{AGENT_PACKAGE_URL}}'
$PackageSha256 = '{{AGENT_PACKAGE_SHA256}}'
$InitialConfigUrl = '{{AGENT_INITIAL_CONFIG_URL}}'
$TrustBundle = @'
{{TRUST_BUNDLE}}
'@

$script:TempDir = $null

function Fail([string]$Message) {
    Write-Host ""
    Write-Host "错误：$Message" -ForegroundColor Red
    if ($script:TempDir -and (Test-Path -LiteralPath $script:TempDir)) {
        Remove-Item -Recurse -Force -LiteralPath $script:TempDir -ErrorAction SilentlyContinue
    }
    exit 1
}

trap {
    if ($script:TempDir -and (Test-Path -LiteralPath $script:TempDir)) {
        Remove-Item -Recurse -Force -LiteralPath $script:TempDir -ErrorAction SilentlyContinue
    }
    Write-Host ("错误：" + $_.Exception.Message) -ForegroundColor Red
    exit 1
}

function Write-Step([string]$Message) {
    Write-Host ""
    Write-Host "==> $Message"
}

# 平台校验：只接受 x86_64-pc-windows-msvc（AMD64），在提权 / 下载 / 写任何文件之前做。
if ($Arch -ne 'x86_64-pc-windows-msvc') {
    Fail "这份安装脚本是给 $Arch 的，本脚本只支持 Windows x86_64（x86_64-pc-windows-msvc）—— 已中止，未做任何改动。"
}
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    Fail "这份安装命令是给 x86_64 Windows 的，但本机 PROCESSOR_ARCHITECTURE=$($env:PROCESSOR_ARCHITECTURE) —— 已中止，未做任何改动。"
}

# token 与重装标记：优先参数（自提权时通过参数传下去，sudo / UAC 会清掉环境变量），其次环境变量。
if ([string]::IsNullOrEmpty($EnrollmentToken)) {
    if ($env:WIST_ENROLLMENT_TOKEN) {
        $EnrollmentToken = $env:WIST_ENROLLMENT_TOKEN
    } elseif ($env:WARP_INSIGHT_ENROLLMENT_TOKEN) {
        $EnrollmentToken = $env:WARP_INSIGHT_ENROLLMENT_TOKEN
    }
}
if ([string]::IsNullOrEmpty($EnrollmentToken)) {
    Fail "缺少 WIST_ENROLLMENT_TOKEN：请用网关页面生成的安装命令（它会把 token 注入命令外层），或让本脚本交互读取。"
}
if (-not $Reinstall -and $env:WIST_AGENTD_REINSTALL -eq '1') {
    $Reinstall = $true
}

# 可选布局 / 逃生口：先在这里从环境变量解析成参数值，自提权时才能把它们带过 UAC
# （Start-Process -Verb RunAs 不会继承调用方改过的环境变量）。
if ([string]::IsNullOrEmpty($BinDir) -and $env:WIST_AGENTD_BIN_DIR) {
    $BinDir = $env:WIST_AGENTD_BIN_DIR
}
if ([string]::IsNullOrEmpty($ConfigDir) -and $env:WIST_AGENTD_HOME) {
    $ConfigDir = $env:WIST_AGENTD_HOME
}
if (-not $SkipService -and $env:WIST_AGENTD_SERVICE -eq '0') {
    $SkipService = $true
}

# 系统级安装需要管理员：不在管理员上下文时重新拉起自己（UAC），并把 token / 重装标记作为参数带过去。
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ([string]::IsNullOrEmpty($PSCommandPath)) {
        Fail "系统级安装需要管理员权限：请以管理员身份打开 PowerShell 后重跑本脚本。"
    }
    $argLine = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -EnrollmentToken `"$EnrollmentToken`""
    if ($Reinstall) {
        $argLine = "$argLine -Reinstall"
    }
    if (-not [string]::IsNullOrEmpty($BinDir)) {
        $argLine = "$argLine -BinDir `"$BinDir`""
    }
    if (-not [string]::IsNullOrEmpty($ConfigDir)) {
        $argLine = "$argLine -ConfigDir `"$ConfigDir`""
    }
    if ($SkipService) {
        $argLine = "$argLine -SkipService"
    }
    Write-Host "==> 系统级安装需要管理员权限，正在请求提权（UAC）..."
    try {
        $proc = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argLine -PassThru -Wait
    } catch {
        Fail "提权失败：$($_.Exception.Message)"
    }
    exit $proc.ExitCode
}

# 与 MSI 同一个安装布局：二进制在 Program Files，配置在 ProgramData（服务参数里的 config-dir）。
if ([string]::IsNullOrEmpty($BinDir)) {
    $BinDir = 'C:\Program Files\Wist\WARP Agent'
}
if ([string]::IsNullOrEmpty($ConfigDir)) {
    $ConfigDir = 'C:\ProgramData\wist-agentd\conf'
}
$ServiceName = 'wist-agentd'

Write-Host "wist-agentd 安装程序"
Write-Host "  主机    Windows x86_64"
Write-Host "  托管    Windows 服务管理器（SCM）"
if ($Reinstall) {
    Write-Host "  模式    重装（替换本机客户端证书）"
} else {
    Write-Host "  模式    首次安装 / 升级"
}
Write-Host "  二进制  $BinDir"
Write-Host "  配置    $ConfigDir"

$curlCmd = Get-Command curl.exe -ErrorAction SilentlyContinue
if (-not $curlCmd) {
    Fail "未找到 curl.exe（Windows 10 1809+ / Server 2019+ 自带）：请升级系统后再试。"
}
$CurlExe = $curlCmd.Source

$script:TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wist-agentd-install-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null
$TempDir = $script:TempDir
$CaPath = Join-Path $TempDir 'gateway-ca.pem'
[System.IO.File]::WriteAllText($CaPath, ($TrustBundle.Trim() + "`n"), (New-Object System.Text.UTF8Encoding($false)))
$PackageZip = Join-Path $TempDir 'package.zip'
$ExtractDir = Join-Path $TempDir 'package'

function Stop-ExistingService([switch]$KeepService) {
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $existing) {
        return
    }
    if ($KeepService) {
        Write-Host "    停止已存在的服务 $ServiceName（WIST_AGENTD_SERVICE=0 / -SkipService：保留服务注册，不重新托管）"
    } else {
        Write-Host "    停止并移除已存在的服务 $ServiceName（Windows 上运行中的 exe 不能覆盖，必须先停）"
    }
    $oldExe = Join-Path $BinDir 'wist-agentd.exe'
    if (-not $KeepService -and (Test-Path -LiteralPath $oldExe)) {
        try {
            & $oldExe service uninstall --config-dir $ConfigDir 2>&1 | Out-Null
        } catch {
            # 旧版本可能不认这个参数；下面用 sc.exe 兜底。
        }
    }
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        & sc.exe stop $ServiceName 2>&1 | Out-Null
        # 先等它真正 Stopped 再 delete：只等“服务消失”会空等 30 秒（停服务不会删除注册项）。
        for ($i = 0; $i -lt 60; $i++) {
            $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            if (-not $svc -or $svc.Status -eq 'Stopped') {
                break
            }
            Start-Sleep -Milliseconds 500
        }
    }
    if ($KeepService) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            Fail "无法停止现有服务 $ServiceName（当前状态 $($svc.Status)）：请先手工停止，再重跑本脚本。"
        }
        return
    }
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        & sc.exe delete $ServiceName 2>&1 | Out-Null
        for ($i = 0; $i -lt 30; $i++) {
            if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
                break
            }
            Start-Sleep -Milliseconds 500
        }
    }
    $running = Get-Process -Name 'wist-agentd' -ErrorAction SilentlyContinue
    if ($running) {
        $running | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }
}

Write-Step "[1/4] 下载安装包并校验摘要"
# Windows 的 curl 走 Schannel：内网 CA（无 CRL/OCSP）默认会报 "revocation status is unknown"，
# 所以显式关掉吊销检查（完整性/身份由内嵌 CA + 摘要锚定）。
& $CurlExe -fsSL --ssl-no-revoke --cacert $CaPath -H "authorization: Bearer $EnrollmentToken" $PackageUrl -o $PackageZip
if ($LASTEXITCODE -ne 0) {
    Fail "下载安装包失败：见上方 curl 报错（网络不可达 / 证书不受信任 / token 失效）。"
}
if (-not [string]::IsNullOrEmpty($PackageSha256)) {
    $expected = $PackageSha256.ToLower() -replace '^sha256:', ''
    $actual = (Get-FileHash -LiteralPath $PackageZip -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) {
        Fail "agent package sha256 mismatch: expected $expected got $actual`n  下发内容与网关记录的摘要不一致，已中止（本地已有安装未被改动）。"
    }
    Write-Host "    形态 zip · sha256 $actual"
} else {
    Write-Host "    形态 zip ·（网关未设置校验摘要）"
}

try {
    Expand-Archive -LiteralPath $PackageZip -DestinationPath $ExtractDir -Force
} catch {
    Fail "解开安装包失败（zip 损坏或不是 agent 安装包）：$($_.Exception.Message)"
}
$exeNames = @('wist-agentd', 'wist-exec', 'wist-upgrader')
$found = @{}
foreach ($file in (Get-ChildItem -LiteralPath $ExtractDir -Recurse -File)) {
    foreach ($name in $exeNames) {
        if ($file.Name -ieq "$name.exe" -and -not $found.ContainsKey($name)) {
            $found[$name] = $file.FullName
        }
    }
    if ($file.Name -ieq 'compat.json' -and -not $found.ContainsKey('compat.json')) {
        $found['compat.json'] = $file.FullName
    }
}
foreach ($name in $exeNames) {
    if (-not $found.ContainsKey($name)) {
        Fail "agent package is missing $name.exe（包发布不完整）"
    }
}

# 先停旧服务再换二进制：Windows 上运行中的 exe 不能被覆盖 / 改名。
# 跳过托管时只停服务、保留注册（不删除别人的服务定义）。
Stop-ExistingService -KeepService:$SkipService

Write-Step "[2/4] 安装二进制到 $BinDir"
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
foreach ($name in $exeNames) {
    $dst = Join-Path $BinDir "$name.exe"
    Copy-Item -LiteralPath $found[$name] -Destination $dst -Force
    Write-Host "    $dst"
}
if ($found.ContainsKey('compat.json')) {
    Copy-Item -LiteralPath $found['compat.json'] -Destination (Join-Path $BinDir 'compat.json') -Force
}

# 装上去的二进制必须能跑：平台不对 / 包损坏 / 缺执行权限都在这里拦住。
$versionOutput = & (Join-Path $BinDir 'wist-agentd.exe') version 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
    Write-Host $versionOutput
    Fail "装上去的 wist-agentd 跑不起来（平台不对 / 包损坏）。"
}
Write-Host ("    自检通过：wist-agentd " + $versionOutput.Trim())

Write-Step "[3/4] 写入初始配置"
New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
# 配置目录只给 SYSTEM + Administrators：初始配置里有一次性 token，写盘后立刻收紧 ACL。
& icacls.exe $ConfigDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "    警告：收紧配置目录 ACL 失败（icacls 退出码 $LASTEXITCODE），继续安装。" -ForegroundColor Yellow
}
$ConfigFile = Join-Path $ConfigDir 'agentd.toml'
& $CurlExe -fsSL --ssl-no-revoke --cacert $CaPath -H "authorization: Bearer $EnrollmentToken" $InitialConfigUrl -o $ConfigFile
if ($LASTEXITCODE -ne 0) {
    Fail "下载初始配置失败：见上方 curl 报错。"
}
& icacls.exe $ConfigFile /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "    警告：收紧配置文件 ACL 失败（icacls 退出码 $LASTEXITCODE），继续安装。" -ForegroundColor Yellow
}
Write-Host "    $ConfigFile（注册成功后 token 会被清掉）"

if ($SkipService) {
    Write-Host ""
    Write-Host "已跳过注册（WIST_AGENTD_SERVICE=0 / -SkipService）"
    Write-Host "    自行注册：`"$BinDir\wist-agentd.exe`" enroll --config-dir `"$ConfigDir`" --token <token>"
    Write-Host "    再装服务：`"$BinDir\wist-agentd.exe`" service install --bin `"$BinDir\wist-agentd.exe`" --config-dir `"$ConfigDir`" --force"
    Write-Host "    或前台运行：`"$BinDir\wist-agentd.exe`" --config-dir `"$ConfigDir`""
    if ($Reinstall) {
        Write-Host "    客户端证书已按重装模式替换（只跳过了常驻服务注册）。"
    }
    Remove-Item -Recurse -Force -LiteralPath $TempDir -ErrorAction SilentlyContinue
    exit 0
}

Write-Step "[4/4] 注册并托管常驻服务（Windows SCM）"
$agentd = Join-Path $BinDir 'wist-agentd.exe'
if ($Reinstall) {
    $enrollArgs = @('enroll', '--force', '--config-dir', $ConfigDir, '--token', $EnrollmentToken)
} else {
    $enrollArgs = @('enroll', '--config-dir', $ConfigDir, '--token', $EnrollmentToken)
}
$out = & $agentd @enrollArgs 2>&1 | Out-String
$code = $LASTEXITCODE
if ($out) {
    Write-Host ($out.TrimEnd())
}
if ($code -ne 0) {
    Fail "注册失败（enroll，退出码 $code）：见上方输出。token 若已过期或已被用掉，请换一条新的安装命令。"
}

$out = & $agentd service install --bin $agentd --config-dir $ConfigDir --force 2>&1 | Out-String
$code = $LASTEXITCODE
if ($out) {
    Write-Host ($out.TrimEnd())
}
if ($code -ne 0) {
    Fail "注册常驻服务失败（service install，退出码 $code）：二进制与配置已就位，重跑本脚本即可重试。"
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
Write-Host ""
if ($svc) {
    Write-Host "安装完成：wist-agentd 已交给 Windows 服务管理器托管，当前状态 $($svc.Status)" -ForegroundColor Green
} else {
    Write-Host "安装完成，但未查到服务 $ServiceName；请检查上面的 service install 输出。" -ForegroundColor Yellow
}
Write-Host "    看状态：Get-Service $ServiceName"
Write-Host "    看命令：`"$BinDir\wist-agentd.exe`" service status"
if ($Reinstall) {
    Write-Host "    重装模式：本机客户端证书已替换；agent_id 是机器标识的稳定哈希，保持不变。"
}
Remove-Item -Recurse -Force -LiteralPath $TempDir -ErrorAction SilentlyContinue
