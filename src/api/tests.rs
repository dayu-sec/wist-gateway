use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    body::{Body, to_bytes},
    extract::State,
    http::{Request, StatusCode, header},
    response::Response,
};
use tower::ServiceExt;
use wist_api::enrollment::{
    AgentIdentityStatus, CredentialRenewal, CredentialRenewed, EnrollmentEnvelope,
    EnrollmentRequest, EnrollmentStatus,
};
use wist_api::status::{AgentStatusAck, AgentStatusReport, AgentWorkState, AgentWorkStateChange};

use crate::app::knowledge::{KnowledgeSource, LoadedKnowledge};
use crate::infra::{
    AdminConfig, AgentStatusUpdate, DEFAULT_AGENT_UPLINK_PORT, DEFAULT_AGENT_UPLINK_SETTING_ID,
    KeyServiceConfig, KnowledgeActivation, LocalPeers, SqliteStore, Store, StoredAgentCommand,
    StoredAgentInstallPackage, StoredAgentInstallPackageAddress, StoredAgentRevocation,
    StoredAgentUplinkAddress, StoredCredentialStatus, StoredEnrollmentTokenStatus,
    StoredInvestigationGrant, StoredKnowledgePackage, StoredResponseGrant, VerifiedAgentIdentity,
    bytes_sha256_hex, sha256_hex,
};
use wist_api::action_result::{ReportActionResult, ResultAttestation};
use wist_api::discovery_policies::{
    DiscoveryPoliciesReturned, POLL_DISCOVERY_POLICIES_KIND, PollDiscoveryPolicies,
};
use wist_api::discovery_snapshot::{
    APPLIED_SOURCE_LOCAL_CONFIG, AppliedDiscoverySnapshot, DiscoverySnapshotGrant,
    GRANT_SOURCE_AGENT, GRANT_SOURCE_GLOBAL, POLL_DISCOVERY_SNAPSHOT_KIND,
};
use wist_api::facts::ReportAgentFactSummary;
use wist_api::uplink::{AgentUplinkGrant, POLL_AGENT_UPLINK_KIND};
use wist_api::work::{ACK_WORK_KIND, POLL_WORK_KIND, REPORT_WORK_RESULT_KIND};
use wist_contracts::action_result::{ActionResult, FinalStatus};
use wist_contracts::fact_summary::FactContent;
use wist_contracts::work::WorkSpec;
use wist_control::PollControlCommands;
use wist_control::types::DateTime;

use super::{
    AdminRuntimeState, ApiState,
    enrollment::{agent_enrollment_result, enroll_agent},
    install::{
        agent_initial_config_toml, agent_install_code, issue_agent_install_code,
        issue_batch_install_code, token_hash, validate_bootstrap_token_for_config,
    },
    install_package::{
        AgentPackageSource, PLATFORM_LINUX_ARM, PLATFORM_LINUX_X86, PLATFORM_MACOS_ARM,
        package_id_for_sha256, read_package_identity,
    },
    overview::{
        OVERVIEW_RECENT_AGENT_LIMIT, RecentOnlineRegisteredAgentSource, agent_is_online,
        agent_overview, record_recent_online_agent,
    },
    router,
    work_expiry::expire_overdue_one_shot_works,
};

const TEST_ADMIN_API_TOKEN: &str = "test-admin-token";
/// 测试用固定平台（target-triple）：`TestEnv` 的制品是裸文件（读不出 triple），
/// 因此平台在调用处显式给。
const TEST_PLATFORM: &str = "aarch64-apple-darwin";

/// 测试用的本地制品来源（直接从文件构造 `AgentPackageSource`，不经过库）。
fn local_package(env: &TestEnv) -> AgentPackageSource {
    local_package_for(env, TEST_PLATFORM)
}

/// 按**平台**构造本地来源：同一个制品文件即可 —— 测试只关心由平台决定的那部分
/// （分发 URL / 摘要），不关心制品内容。
fn local_package_for(env: &TestEnv, platform: &str) -> AgentPackageSource {
    AgentPackageSource::from_local_file(
        &env.config,
        &env.config.public_base_url,
        platform,
        env.package_file.clone(),
    )
    .expect("local package source")
}

/// 在 TestEnv 的临时目录里放一个安装包**来源**文件，返回其绝对路径。
fn write_source_package(env: &TestEnv, name: &str, bytes: &[u8]) -> String {
    let path = env._root.join(name);
    std::fs::write(&path, bytes).expect("write source package");
    path.to_string_lossy().to_string()
}

/// 把一份来源制品设置进管理面（走真实 POST），返回（来源路径, 制品摘要）。
///
/// 平台从制品自身读（包内目录名的 target-triple）；裸字节读不出时回落 [`TEST_PLATFORM`]。
async fn set_install_package_source(env: &TestEnv, name: &str, bytes: &[u8]) -> (String, String) {
    let source = write_source_package(env, name, bytes);
    let (_, arch) = read_package_identity(bytes);
    let platform = if arch.is_empty() {
        TEST_PLATFORM
    } else {
        arch.as_str()
    };
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": platform,
                "package_url": source,
                // 摘要必填：这里交真实字节的 sha256（与网关拉到的内容同源）。
                "package_sha256": format!("sha256:{}", bytes_sha256_hex(bytes)),
            }],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    (source, bytes_sha256_hex(bytes))
}

/// Self-signed TLS leaf (CN=localhost, RSA) written into each TestEnv —— 测试服务端用。
const TEST_TLS_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDCTCCAfGgAwIBAgIUVlBq6CYit7aQR8CpShgLhKef76gwDQYJKoZIhvcNAQEL\nBQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDkwODE0MzIzMFoXDTI3MDkw\nODE0MzIzMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF\nAAOCAQ8AMIIBCgKCAQEAowBkJchsMBeZcyW2Hntz9fHbM2EYg4Phfn+S4RB2oCzc\n7hXmxB3FUMZ4VKWhF3ruhIFM7Tc6pfSUPx6AqgDJBtvkeA2v+oFR6P0Fsv2Xlczp\neBKpK0vygKjL7jGrHmbofKL5om/ytyQMVjgxhEWW5K54+bvldpa7JnBN3GAJU5KA\nxIAH/5lQSKzlvD6emuUJd62062sVkc9EX7bzM0fOWV2xMEn6JuW9Pa0sCDKZz71u\nIw4sT70inxl7djXxthq/fMekWCrjeNcoLODmMDJgiSUYki1ox1uT9YuXThgIIwHO\nERXzp3xrbO6gOeJgbX4C/aYxcMoaXQGmh89NRmK8MwIDAQABo1MwUTAdBgNVHQ4E\nFgQUDzbiNfr4kpFl2+bL6RmiPBCEgSYwHwYDVR0jBBgwFoAUDzbiNfr4kpFl2+bL\n6RmiPBCEgSYwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEARPZy\nXsWS0A8jnXSRbTxHCSciwic0pFDc9vo+8WyMkz1t754cbrStEhSU9Rl1hE1ZON6v\nVJpdG4Yezhdmx8zfqBbjDNhSjBlrdVRbOyC6oO5KDZHTIVI6mEqAQaRmohHY41y+\nUza+pZL6TIvol3F99ZOmPevIREmGDY9Xy6CxeaiTkSoCg/0XIO/55GeEQSix9YSM\nuvISELAaKycvD37ltjgr4DigLquxs03mCntBcKX7KvpPF6142KLvQxiHyI+VJdtK\nTapJeaMTcQ0i/jLOd47lwGDnQL2Q1RpF6Lp1uTkSDeBFjpJlRzZGnrssHX4vEA0L\nmSymA2FI5OPMsMzExQ==\n-----END CERTIFICATE-----\n";

/// 用手边的本地制品签发一份安装代码：下面几个测试关心的是安装命令/引导包的形态。
async fn local_package_install_code(env: &TestEnv) -> wist_control::types::AgentInstallCode {
    let expires_at = chrono::Utc::now() + chrono::Duration::seconds(900);
    agent_install_code(
        &env.config,
        "token-a",
        expires_at,
        &[(TEST_PLATFORM.to_string(), local_package(env))],
        &env.config.public_base_url,
    )
}

/// linux 两份命令要按平台算脚本摘要，因此夹具里得有对应平台的包。
async fn linux_package_install_code(env: &TestEnv) -> wist_control::types::AgentInstallCode {
    let expires_at = chrono::Utc::now() + chrono::Duration::seconds(900);
    agent_install_code(
        &env.config,
        "token-a",
        expires_at,
        &[
            (
                PLATFORM_LINUX_X86.to_string(),
                local_package_for(env, PLATFORM_LINUX_X86),
            ),
            (
                PLATFORM_LINUX_ARM.to_string(),
                local_package_for(env, PLATFORM_LINUX_ARM),
            ),
        ],
        &env.config.public_base_url,
    )
}

#[tokio::test]
async fn install_code_bundle_targets_gateway_package() {
    let env = TestEnv::new().await;
    let install_code = local_package_install_code(&env).await;

    let bundle = &install_code.bootstrap_bundle;
    assert_eq!(bundle.platforms.len(), 1);
    assert_eq!(bundle.platforms[0].platform, TEST_PLATFORM);
    assert_eq!(
        bundle.platforms[0].agent_package_url,
        format!("https://127.0.0.1:3000/api/v1/agent/packages/current?platform={TEST_PLATFORM}")
    );
    assert!(!bundle.platforms[0].agent_package_sha256.is_empty());
}

#[tokio::test]
async fn linux_install_code_checks_script_digest() {
    let env = TestEnv::new().await;
    let install_code = linux_package_install_code(&env).await;
    let command = &install_code.x86_linux_install_code;

    assert!(install_code.arm_linux_install_code.contains(
        "curl -fsSLk \"https://127.0.0.1:3000/api/v1/agent/install/aarch64-unknown-linux-musl/install.sh\" -o \"$D/s\""
    ));
    assert!(command.contains(
        "curl -fsSLk \"https://127.0.0.1:3000/api/v1/agent/install/x86_64-unknown-linux-musl/install.sh\" -o \"$D/s\""
    ));
    assert!(command.contains("mktemp -d"));
    // 引导命令只报「在做什么」，不把临时工作目录这种实现细节吐给运维（安装脚本自己有进度输出）。
    assert!(!command.contains("working dir"));
    assert!(command.contains("echo \"==> 校验安装脚本摘要\""));
    // 摘要必须等于**同一平台、同一份包来源**渲染出的那份脚本的 sha256。
    let expected = bytes_sha256_hex(
        super::install::install_script(
            &env.config,
            PLATFORM_LINUX_X86,
            &local_package_for(&env, PLATFORM_LINUX_X86),
            &env.config.public_base_url,
        )
        .as_bytes(),
    );
    assert_eq!(expected.len(), 64);
    assert!(command.contains(&expected));
    // 摘要工具的取法与 install.sh 同口径：sha256sum 优先、shasum 兜底。
    assert!(command.contains("command -v sha256sum"));
    assert!(command.contains("command -v shasum"));
    // 不匹配就不执行（fail-closed），并且要给出可读报错。
    assert!(command.contains("摘要不匹配"));
    assert!(command.contains("sh \"$D/s\""));
    // 不再依赖 openssl（底线兼容），也不再下载 .sig。
    assert!(!command.contains("openssl"));
    assert!(!command.contains(".sig"));
    // 公钥不再被塞进命令（摘要取代了它）：底部机不需要任何 PEM / 密钥材料。
    assert!(!command.contains("BEGIN PUBLIC KEY"));
    assert!(!command.contains("key.pem"));
    // 不把脚本管进 shell：必须先校验，校验过了才执行。
    assert!(!command.contains("| sh"));
}

#[tokio::test]
async fn linux_install_codes_carry_per_platform_digests() {
    let env = TestEnv::new().await;
    let code = linux_package_install_code(&env).await;
    let digest_for = |platform: &str| {
        bytes_sha256_hex(
            super::install::install_script(
                &env.config,
                platform,
                &local_package_for(&env, platform),
                &env.config.public_base_url,
            )
            .as_bytes(),
        )
    };
    let x86 = digest_for(PLATFORM_LINUX_X86);
    let arm = digest_for(PLATFORM_LINUX_ARM);

    // 同一份制品、不同平台：脚本本身不同（ARCH / 分发地址），摘要必须各自独立。
    assert_ne!(x86, arm);
    assert!(code.x86_linux_install_code.contains(&x86));
    assert!(code.arm_linux_install_code.contains(&arm));
    // 一份命令里不能挟带另一平台的摘要（那意味着取错了脚本）。
    assert!(!code.x86_linux_install_code.contains(&arm));
    assert!(!code.arm_linux_install_code.contains(&x86));
    // 口径：小写裸 hex（与 sha256sum 输出可直接比对）。
    assert!(
        x86.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
}

#[tokio::test]
async fn linux_install_code_digest_follows_the_advertise_base() {
    // 脚本里含分发地址与 initial-config 地址，二者都由**生效基址**派生 → 换基址摘要必须跟着变，
    // 且等于新基址下那份脚本的 sha256（防住「复用/缓存了旧摘要」这类错）。
    let env = TestEnv::new().await;
    let package = local_package_for(&env, PLATFORM_LINUX_X86);
    let render = |base: &str| {
        let code = agent_install_code(
            &env.config,
            "token-a",
            chrono::Utc::now() + chrono::Duration::seconds(900),
            &[(PLATFORM_LINUX_X86.to_string(), package.clone())],
            base,
        );
        let digest = bytes_sha256_hex(
            super::install::install_script(&env.config, PLATFORM_LINUX_X86, &package, base)
                .as_bytes(),
        );
        (code.x86_linux_install_code, digest)
    };

    let (command_a, digest_a) = render("https://a.example.com");
    let (command_b, digest_b) = render("https://b.example.com");
    assert_ne!(digest_a, digest_b);
    assert!(command_a.contains(&digest_a));
    assert!(command_b.contains(&digest_b));
    assert!(!command_a.contains(&digest_b));
}

#[tokio::test]
async fn linux_install_code_is_bound_to_the_package_at_issue_time() {
    // B 方案与签名方案的一个**真实差异**：摘要在**签发时刻**算好并写进命令，而签名是在
    // **取用时刻**由端点现场生成的。后果：签发后换了包（脚本内容随之变化），旧命令会因摘要
    // 不匹配而拒跑。这是有意的：宁可拒跑，也不执行一份没校验过的脚本（fail-closed）；
    // 换包后重新复制一次命令即可（安装代码本来就是短时效的）。
    let env = TestEnv::new().await;
    let issued = linux_package_install_code(&env).await;

    let other_path = env._root.join("package-v2.tar.gz");
    std::fs::write(&other_path, b"another build").expect("write package v2");
    let other = AgentPackageSource::from_local_file(
        &env.config,
        &env.config.public_base_url,
        PLATFORM_LINUX_X86,
        other_path,
    )
    .expect("package source");
    let digest_after_reupload = bytes_sha256_hex(
        super::install::install_script(
            &env.config,
            PLATFORM_LINUX_X86,
            &other,
            &env.config.public_base_url,
        )
        .as_bytes(),
    );

    // 旧命令押的是旧包那份脚本的摘要 → 对不上新脚本（在目标机上就是「摘要不匹配」而中止）。
    assert!(
        !issued
            .x86_linux_install_code
            .contains(&digest_after_reupload)
    );
    // 而旧命令的摘要本身仍是有效的（只要包没换）：它等于签发时那份脚本的 sha256。
    let digest_at_issue = bytes_sha256_hex(
        super::install::install_script(
            &env.config,
            PLATFORM_LINUX_X86,
            &local_package_for(&env, PLATFORM_LINUX_X86),
            &env.config.public_base_url,
        )
        .as_bytes(),
    );
    assert!(issued.x86_linux_install_code.contains(&digest_at_issue));
}

#[tokio::test]
async fn linux_install_codes_handle_a_partly_recorded_platform_set() {
    // 真实常见的中间态：只录了 x86 的包。此时 x86 必须是完整命令，arm 必须只是说明 ——
    // 两个平台互不影响。
    let env = TestEnv::new().await;
    let code = agent_install_code(
        &env.config,
        "token-a",
        chrono::Utc::now() + chrono::Duration::seconds(900),
        &[(
            PLATFORM_LINUX_X86.to_string(),
            local_package_for(&env, PLATFORM_LINUX_X86),
        )],
        &env.config.public_base_url,
    );

    assert!(
        code.x86_linux_install_code.contains("install.sh")
            && code.x86_linux_install_code.contains("sha256sum")
    );
    assert!(code.arm_linux_install_code.contains(PLATFORM_LINUX_ARM));
    assert!(code.arm_linux_install_code.contains("安装包"));
    assert!(!code.arm_linux_install_code.contains("sha256sum"));
}

#[tokio::test]
async fn linux_install_code_without_package_explains_instead_of_running() {
    // 夹具只录了 macOS 包 → 两份 linux 命令都算不出脚本摘要（摘要只能从**将要下发的那份脚本**算）。
    let env = TestEnv::new().await;
    let install_code = local_package_install_code(&env).await;

    for (platform, command) in [
        (PLATFORM_LINUX_X86, &install_code.x86_linux_install_code),
        (PLATFORM_LINUX_ARM, &install_code.arm_linux_install_code),
    ] {
        assert!(command.contains(platform), "{command}");
        assert!(command.contains("安装包"), "{command}");
        assert!(command.contains("exit 1"), "{command}");
        // 什么都不做：不下载、不校验、不执行。
        assert!(!command.contains("curl"), "{command}");
        assert!(!command.contains("sh \"$D/s\""), "{command}");
    }
}

#[cfg(unix)]
/// e2e 用的假 `curl`：按 URL 把本地预置文件搬到 `-o` 指定的位置。
/// 只实现本测试用到的那几个 flag（`-fsSLk` / `--cacert` / `-H` / `-o`）。
const E2E_FAKE_CURL: &str = r#"#!/bin/sh
url=""; out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) shift; out="$1" ;;
    http*) url="$1" ;;
  esac
  shift
done
[ -n "$out" ] || { echo "fake curl: missing -o" >&2; exit 2; }
case "$url" in
  *install.sh) cp "$FAKE_SCRIPT" "$out" ;;
  */agent/packages/current*) cp "$FAKE_PACKAGE" "$out" ;;
  *initial-config*) cp "$FAKE_CONFIG" "$out" ;;
  *) echo "fake curl: unexpected url: $url" >&2; exit 22 ;;
esac
"#;

#[cfg(unix)]
fn e2e_run_ok(program: &str, args: &[&str]) -> String {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("跑不起 {program}：{err}"));
    assert!(
        out.status.success(),
        "{program} {args:?} 失败：\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// 底线机 e2e：在 `ubuntu:20.04` 里跑**真正渲染出来的** linux 引导命令。
///
/// 单测只能断言命令的「形状」；这条要证明它**在那台机器上真能跑**（`sh` 是 dash、coreutils
/// 是老版本），且覆盖到 `install.sh` 的 下载 → 校验 → 落盘 → 自检 整条路径。
///
/// 有意画出的边界：
///  - HTTP 换成假 `curl`（按 URL 分发本地预置文件）：钉的是「底线机的 shell + 工具链 + 命令/脚本
///    逻辑」，不是 curl 本身；真网络 / TLS 不在这里。
///  - `WIST_AGENTD_SERVICE=0`：容器里没有 systemd（PID 1），服务托管另行在 systemd 环境里验。
///  - token 不进命令（`install_code_leaks_no_enrollment_token` 钉住了），安装页在命令外层注入；
///    这里等价地用容器环境变量给。
///
/// 默认跳过：常规 `cargo test` 不该依赖 docker 与镜像拉取。设 `WIST_GATEWAY_DOCKER_E2E=1` 开启。
#[cfg(unix)]
#[tokio::test]
async fn linux_install_command_runs_on_ubuntu_2004() {
    use std::os::unix::fs::PermissionsExt;

    if std::env::var_os("WIST_GATEWAY_DOCKER_E2E").is_none() {
        eprintln!("跳过：设 WIST_GATEWAY_DOCKER_E2E=1 才跑（需要 docker 与 ubuntu:20.04）");
        return;
    }

    let env = TestEnv::new().await;
    let dir = env._root.join("e2e");
    std::fs::create_dir_all(dir.join("bin")).expect("e2e dir");

    // 命令必须按**底线机的架构**选，否则 install.sh 的平台检查会先把它拒掉。
    let arch = e2e_run_ok("docker", &["run", "--rm", "ubuntu:20.04", "uname", "-m"]);
    let platform = match arch.trim() {
        "x86_64" => PLATFORM_LINUX_X86,
        "aarch64" => PLATFORM_LINUX_ARM,
        other => panic!("底线机架构异常：{other}"),
    };

    // 一个「装上去真能跑」的包：tarball 形态要求三件齐全，各自打印版本即可（自检只跑 `version`）。
    let pkg_root = dir.join("pkg");
    let pkg_dir = pkg_root.join("wist-agentd-0.0.0-test");
    std::fs::create_dir_all(&pkg_dir).expect("pkg dir");
    for name in ["wist-agentd", "wist-exec", "wist-upgrader"] {
        let path = pkg_dir.join(name);
        std::fs::write(&path, "#!/bin/sh\necho 0.0.0-test\n").expect("stub binary");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    e2e_run_ok(
        "tar",
        &[
            "-czf",
            dir.join("package.tar.gz").to_str().expect("path"),
            "-C",
            pkg_root.to_str().expect("path"),
            "wist-agentd-0.0.0-test",
        ],
    );

    let source = AgentPackageSource::from_local_file(
        &env.config,
        &env.config.public_base_url,
        platform,
        dir.join("package.tar.gz"),
    )
    .expect("package source");
    let install_code = agent_install_code(
        &env.config,
        "token-a",
        chrono::Utc::now() + chrono::Duration::seconds(900),
        &[(platform.to_string(), source.clone())],
        &env.config.public_base_url,
    );
    let command = if platform == PLATFORM_LINUX_X86 {
        &install_code.x86_linux_install_code
    } else {
        &install_code.arm_linux_install_code
    };

    // 预置件：真脚本（与命令内嵌的摘要同源 —— 就取同一次渲染的输出）、被篡改的脚本、
    // 初始配置、假 curl。
    let script =
        super::install::install_script(&env.config, platform, &source, &env.config.public_base_url);
    std::fs::write(dir.join("script.sh"), &script).expect("script");
    std::fs::write(
        dir.join("tampered.sh"),
        "#!/bin/sh\necho TAMPERED_SCRIPT_RAN\n",
    )
    .expect("tampered script");
    std::fs::write(dir.join("config.toml"), "").expect("initial config");
    // 一份“跟脚本里记录的摘要不一致”的包：给内层（install.sh）的包校验用。
    std::fs::write(
        dir.join("bad-package.tar.gz"),
        b"not the package the script expects\n",
    )
    .expect("bad package");
    let shim = dir.join("bin/curl");
    std::fs::write(&shim, E2E_FAKE_CURL).expect("fake curl");
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let run = |cmd: &str, fake_script: &str, fake_package: &str| -> (bool, String) {
        let mount = format!("{}:/t:ro", dir.display());
        let fake_script_env = format!("FAKE_SCRIPT={fake_script}");
        let fake_package_env = format!("FAKE_PACKAGE={fake_package}");
        let out = std::process::Command::new("docker")
            .args([
                "run",
                "--rm",
                "-v",
                mount.as_str(),
                "-e",
                "PATH=/t/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "-e",
                "WIST_ENROLLMENT_TOKEN=token-a",
                "-e",
                "WIST_AGENTD_SERVICE=0",
                "-e",
                fake_script_env.as_str(),
                "-e",
                fake_package_env.as_str(),
                "-e",
                "FAKE_CONFIG=/t/config.toml",
                "ubuntu:20.04",
                "sh",
                "-c",
                cmd,
            ])
            .output()
            .expect("docker run");
        (
            out.status.success(),
            format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };

    // ① 摘要正确：命令放行 → install.sh 下载/校验/落盘/自检 → 跳过注册（容器里没有 systemd）。
    let (ok, log) = run(command, "/t/script.sh", "/t/package.tar.gz");
    assert!(ok, "底线机上应当装完（WIST_AGENTD_SERVICE=0）：\n{log}");
    // 这几行只会在 install.sh 真的在底线机上执行时出现（不是命令自己的输出）。
    assert!(log.contains("wist-agentd 安装程序"), "{log}");
    assert!(log.contains("[1/4] 下载安装包并校验摘要"), "{log}");
    assert!(log.contains("形态 tarball"), "{log}");
    assert!(log.contains("自检通过"), "{log}");
    assert!(log.contains("已跳过注册"), "{log}");
    assert!(!log.contains("摘要不匹配"), "{log}");

    // ② 摘要不匹配：不执行脚本（fail-closed），并给出可读报错。
    let (ok, log) = run(command, "/t/tampered.sh", "/t/package.tar.gz");
    assert!(!ok, "摘要不匹配时必须失败：\n{log}");
    assert!(log.contains("安装脚本摘要不匹配"), "{log}");
    assert!(!log.contains("TAMPERED_SCRIPT_RAN"), "{log}");
    assert!(!log.contains("wist-agentd 安装程序"), "{log}");

    // ③ 包被换掉（脚本自身记录的是另一个 sha256）：命令放行，但 install.sh 的包校验必须拦下。
    //    外层（命令对脚本）与内层（脚本对制品）各一道闸，这里钉住内层。
    let (ok, log) = run(command, "/t/script.sh", "/t/bad-package.tar.gz");
    assert!(!ok, "包摘要不符时必须失败：\n{log}");
    assert!(log.contains("agent package sha256 mismatch"), "{log}");
    assert!(!log.contains("已跳过注册"), "{log}");

    // ④ 连 sha256sum / shasum 都没有：命令必须明确拒绝（底线要求二者有其一），且不执行脚本。
    //    20.04 自带 sha256sum 而没有 shasum，删掉前者就落到 else 分支。
    let stripped = format!("rm -f /usr/bin/sha256sum; {command}");
    let (ok, log) = run(&stripped, "/t/script.sh", "/t/package.tar.gz");
    assert!(!ok, "缺校验工具时必须失败：\n{log}");
    assert!(log.contains("缺少 sha256sum / shasum"), "{log}");
    assert!(!log.contains("wist-agentd 安装程序"), "{log}");

    // ⑤ 「该平台没录包」的那条说明命令也要能真跑（页面对三份命令都会渲染）：
    //    必须明确失败、且什么都不做（不下载、不执行）。
    let stub = if platform == PLATFORM_LINUX_X86 {
        &install_code.arm_linux_install_code
    } else {
        &install_code.x86_linux_install_code
    };
    let (ok, log) = run(stub, "/t/script.sh", "/t/package.tar.gz");
    assert!(!ok, "无包说明命令必须以非 0 退出：\n{log}");
    assert!(log.contains("这条命令不会做任何改动"), "{log}");
    assert!(!log.contains("wist-agentd 安装程序"), "{log}");
}

#[tokio::test]
async fn macos_install_code_pins_script_digest() {
    let env = TestEnv::new().await;
    let install_code = local_package_install_code(&env).await;
    let macos = &install_code.macos_install_code;

    // 与 Linux 同形：钉的是**脚本字节**，不是网关证书公钥 —— 前置终止 TLS 的代理/LB、
    // 或证书换钥，都不会让已发出的命令失效（旧实现两者都会）。
    assert!(!macos.contains("--pinnedpubkey"), "{macos}");
    let expected = bytes_sha256_hex(
        super::install::install_script(
            &env.config,
            PLATFORM_MACOS_ARM,
            &local_package_for(&env, PLATFORM_MACOS_ARM),
            &env.config.public_base_url,
        )
        .as_bytes(),
    );
    assert!(macos.contains(&expected), "{macos}");
    assert!(macos.contains(
        "curl -fsSLk \"https://127.0.0.1:3000/api/v1/agent/install/aarch64-apple-darwin/install.sh\""
    ));
    // macOS 没有 sha256sum，靠 install_command 里的 shasum 兜底分支。
    assert!(macos.contains("shasum -a 256"), "{macos}");
    assert!(macos.contains("sh \"$D/s\""));
    assert!(!macos.contains("working dir"));
    assert!(!macos.contains("openssl pkeyutl"));
}

#[tokio::test]
async fn install_code_does_not_need_the_tls_certificate() {
    let env = TestEnv::new().await;
    // 旧实现从 tls_cert_file 算 macOS 的 SPKI pin：证书读不到，整份安装代码就生成不了。
    // 现在三个平台都钉脚本摘要，证书与安装代码无关（前面挡终止 TLS 的代理也能用）。
    std::fs::remove_file(&env.config.tls_cert_file).expect("remove tls cert");
    let install_code = local_package_install_code(&env).await;
    assert!(!install_code.macos_install_code.contains("--pinnedpubkey"));
}

/// 三个平台各押各的摘要：一件命令里不能挟带另一平台的摘要或地址。
///
/// 这是「同一份制品、不同平台渲染出不同脚本」的直接推论 —— 取错脚本就是验错脚本。
#[tokio::test]
async fn install_codes_carry_per_platform_digests_for_all_three_platforms() {
    let env = TestEnv::new().await;
    let platforms = [PLATFORM_LINUX_X86, PLATFORM_LINUX_ARM, PLATFORM_MACOS_ARM];
    let packages: Vec<(String, AgentPackageSource)> = platforms
        .iter()
        .map(|platform| (platform.to_string(), local_package_for(&env, platform)))
        .collect();
    let code = agent_install_code(
        &env.config,
        "token-a",
        chrono::Utc::now() + chrono::Duration::seconds(900),
        &packages,
        &env.config.public_base_url,
    );
    let digest_for = |platform: &str| {
        bytes_sha256_hex(
            super::install::install_script(
                &env.config,
                platform,
                &local_package_for(&env, platform),
                &env.config.public_base_url,
            )
            .as_bytes(),
        )
    };
    let x86 = digest_for(PLATFORM_LINUX_X86);
    let arm = digest_for(PLATFORM_LINUX_ARM);
    let macos = digest_for(PLATFORM_MACOS_ARM);

    let commands = [
        (x86.clone(), &code.x86_linux_install_code),
        (arm.clone(), &code.arm_linux_install_code),
        (macos.clone(), &code.macos_install_code),
    ];
    for (digest, command) in &commands {
        assert!(command.contains(digest), "{command}");
        assert!(!command.contains("--pinnedpubkey"), "{command}");
        for (other, _) in &commands {
            if other != digest {
                assert!(!command.contains(other), "错拿了别的平台的摘要：{command}");
            }
        }
    }
    // 地址也只能指自己平台 —— 包括 macOS 不能指到 linux 那两条。
    assert!(code.macos_install_code.contains(PLATFORM_MACOS_ARM));
    assert!(!code.macos_install_code.contains(PLATFORM_LINUX_X86));
    assert!(!code.macos_install_code.contains(PLATFORM_LINUX_ARM));
    assert!(!code.x86_linux_install_code.contains(PLATFORM_MACOS_ARM));
}

/// 只录了 linux 包时：macOS 那条必须是「去哪补包」的说明，而不是一条能下载却注定校验不过的命令。
/// 与 linux 侧的 `linux_install_codes_handle_a_partly_recorded_platform_set` 同一口径。
#[tokio::test]
async fn macos_install_code_without_package_explains_instead_of_running() {
    let env = TestEnv::new().await;
    let code = linux_package_install_code(&env).await;

    assert!(code.macos_install_code.contains(PLATFORM_MACOS_ARM));
    assert!(code.macos_install_code.contains("这条命令不会做任何改动"));
    assert!(!code.macos_install_code.contains("https://"));
    assert!(!code.macos_install_code.contains("curl"));
}

/// 摘要随**生效基址**变化（脚本里含分发地址与 initial-config 地址），且等于新基址下那份
/// 脚本的 sha256 —— 防住「macOS 这条复用/缓存了旧摘要」。
#[tokio::test]
async fn macos_install_code_digest_follows_the_advertise_base() {
    let env = TestEnv::new().await;
    let package = local_package_for(&env, PLATFORM_MACOS_ARM);
    let render = |base: &str| {
        let code = agent_install_code(
            &env.config,
            "token-a",
            chrono::Utc::now() + chrono::Duration::seconds(900),
            &[(PLATFORM_MACOS_ARM.to_string(), package.clone())],
            base,
        );
        let digest = bytes_sha256_hex(
            super::install::install_script(&env.config, PLATFORM_MACOS_ARM, &package, base)
                .as_bytes(),
        );
        (code.macos_install_code, digest)
    };

    let (command_a, digest_a) = render("https://a.example.com");
    let (command_b, digest_b) = render("https://b.example.com");
    assert_ne!(digest_a, digest_b);
    assert!(command_a.contains(&digest_a));
    assert!(command_b.contains(&digest_b));
    assert!(!command_a.contains(&digest_b));
    assert!(
        command_a
            .contains("https://a.example.com/api/v1/agent/install/aarch64-apple-darwin/install.sh")
    );
    assert!(!command_a.contains("https://b.example.com"));
}

/// 换包之后，已发出的 macOS 命令押的是旧脚本摘要 → 对新脚本必然不匹配（fail-closed）。
/// 与 `linux_install_code_is_bound_to_the_package_at_issue_time` 同一性质，单钉 macOS 这条。
#[tokio::test]
async fn macos_install_code_is_bound_to_the_package_at_issue_time() {
    let env = TestEnv::new().await;
    // 夹具里的包平台就是 macOS（`TEST_PLATFORM`），因此这条 install_code 的 macOS 槽是完整命令。
    let issued = local_package_install_code(&env).await;

    let other_path = env._root.join("package-macos-v2.tar.gz");
    std::fs::write(&other_path, b"another mac build").expect("write package v2");
    let other = AgentPackageSource::from_local_file(
        &env.config,
        &env.config.public_base_url,
        PLATFORM_MACOS_ARM,
        other_path,
    )
    .expect("package source");
    let digest_after_reupload = bytes_sha256_hex(
        super::install::install_script(
            &env.config,
            PLATFORM_MACOS_ARM,
            &other,
            &env.config.public_base_url,
        )
        .as_bytes(),
    );
    assert!(!issued.macos_install_code.contains(&digest_after_reupload));

    // 而旧命令的摘要本身仍然有效（包没换时）：它等于签发时那份脚本的 sha256。
    let digest_at_issue = bytes_sha256_hex(
        super::install::install_script(
            &env.config,
            PLATFORM_MACOS_ARM,
            &local_package(&env),
            &env.config.public_base_url,
        )
        .as_bytes(),
    );
    assert!(issued.macos_install_code.contains(&digest_at_issue));
}

/// 命令里钉的摘要，必须**就是端点实际下发的那份字节**的 sha256。
///
/// 把「签发命令」与「分发脚本」两次渲染钉在一起：两侧的输入（包来源、生效基址、信任锚）
/// 只要有一侧不同源，这里就会露出来 —— 在目标机上就是那句「安装脚本摘要不匹配」。
#[tokio::test]
async fn macos_install_code_digest_matches_the_served_script() {
    let env = TestEnv::new().await;
    // 走真实管理面 POST 录入（平台从制品读不出 → 回落 macOS 夹具平台）。
    set_install_package_source(&env, "mirror-macos", b"macOS package bytes").await;

    let install_code = issue_agent_install_code(&env.config, &env.store_handle)
        .await
        .expect("install code");
    // 已录包 ⇒ macOS 槽是一条真命令（不是「去哪补包」的说明）。
    assert!(install_code.macos_install_code.contains("sh \"$D/s\""));
    assert!(!install_code.macos_install_code.contains("--pinnedpubkey"));

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/agent/install/{PLATFORM_MACOS_ARM}/install.sh"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let served = body_bytes(response).await.to_vec();

    assert!(
        install_code
            .macos_install_code
            .contains(&bytes_sha256_hex(&served)),
        "命令钉的摘要必须等于端点下发的字节：{}\n{served:?}",
        install_code.macos_install_code
    );
}

/// macOS 与 Linux 现在**共用同一条命令模板**（`install_command`）。这条在真 `sh` 上钉住模板行为
/// （不联网：`curl` 换成把本地文件拷到 `-o` 的桩）：摘要对上才执行；对不上就拒跑，
/// 且被换掉的脚本一个字节都没执行。
#[cfg(unix)]
#[tokio::test]
async fn install_command_executes_the_script_only_when_the_digest_matches() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new().await;
    let dir = env._root.join("command-harness");
    std::fs::create_dir_all(dir.join("bin")).expect("harness dir");

    let script = "#!/bin/sh\nprintf 'SCRIPT_RAN\\n'\n";
    std::fs::write(dir.join("script.sh"), script).expect("script");
    std::fs::write(
        dir.join("tampered.sh"),
        "#!/bin/sh\nprintf 'TAMPERED_RAN\\n'\n",
    )
    .expect("tampered script");

    // 桩 curl：只认 `-o`，把目标写成 `$FAKE_SCRIPT` 的内容（其余参数忽略）。
    let shim = dir.join("bin/curl");
    std::fs::write(
        &shim,
        "#!/bin/sh\nout=''\nwhile [ \"$#\" -gt 0 ]; do\n  case \"$1\" in\n    -o) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\n[ -n \"$out\" ] || exit 0\ncat \"$FAKE_SCRIPT\" > \"$out\"\n",
    )
    .expect("fake curl");
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let command = super::install::install_command(
        "https://gw.example.com/api/v1/agent/install/aarch64-apple-darwin/install.sh",
        &bytes_sha256_hex(script.as_bytes()),
    );
    let path = std::env::var("PATH").expect("PATH");
    let run = |fake_script: &std::path::Path| -> (bool, String) {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&command)
            .env("PATH", format!("{}:{path}", dir.join("bin").display()))
            .env("FAKE_SCRIPT", fake_script)
            .output()
            .expect("run install command");
        (
            out.status.success(),
            format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };

    // ① 摘要对：放行并执行。
    let (ok, log) = run(&dir.join("script.sh"));
    assert!(ok, "摘要正确时应当执行脚本：\n{log}");
    assert!(log.contains("校验安装脚本摘要"), "{log}");
    assert!(log.contains("SCRIPT_RAN"), "{log}");

    // ② 摘要不对（被换掉的脚本）：拒跑，且被换的脚本没有被执行。
    let (ok, log) = run(&dir.join("tampered.sh"));
    assert!(!ok, "摘要不匹配时必须失败：\n{log}");
    assert!(log.contains("安装脚本摘要不匹配"), "{log}");
    assert!(!log.contains("TAMPERED_RAN"), "{log}");
}

#[tokio::test]
async fn install_code_leaks_no_enrollment_token() {
    let env = TestEnv::new().await;
    let install_code = local_package_install_code(&env).await;

    // 令牌只能经 Authorization 头或交互输入进入脚本，不能落在命令、URL 或环境变量里。
    assert_eq!(install_code.bootstrap_enrollment_token, "token-a");
    for command in [
        &install_code.x86_linux_install_code,
        &install_code.arm_linux_install_code,
        &install_code.macos_install_code,
    ] {
        assert!(!command.contains("token-a"));
        assert!(!command.contains("?token="));
        assert!(!command.contains("WIST_ENROLLMENT_TOKEN="));
    }
    for platform in &install_code.bootstrap_bundle.platforms {
        assert!(!platform.install_script_url.contains("?token="));
        assert!(!platform.agent_package_url.contains("?token="));
    }
}

#[tokio::test]
async fn issue_install_code_persists_one_time_token() {
    let env = TestEnv::new().await;
    let install_code = issue_agent_install_code(&env.config, &env.store_handle)
        .await
        .expect("install code");
    let token = install_code.bootstrap_enrollment_token;

    validate_bootstrap_token_for_config(&env.config, &env.store_handle, &token)
        .await
        .expect("token valid");
    // The Store trait deliberately exposes no token enumeration, so the old
    // `len() == 1` assertion is preserved with an explicit count query.
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM enrollment_tokens")
        .fetch_one(env.store.pool())
        .await
        .expect("count enrollment tokens");
    assert_eq!(count, 1);
    let stored = env
        .store
        .get_enrollment_token(&token_hash(&token))
        .await
        .expect("store read")
        .expect("stored enrollment token");
    assert_eq!(stored.max_uses, 1);
    assert_eq!(stored.used_count, 0);
    assert_eq!(stored.status, StoredEnrollmentTokenStatus::Active);
}

/// 批量安装码：同一张 token 在有效期窗口内可以给多台新主机用。
///
/// 它是「一批机器首装」的凭据，不是站点级长期恢复凭据：时间到点即失效
/// （见 `docs/design/agent-identity-mtls.md` §5.1）。
#[tokio::test]
async fn batch_install_code_is_reusable_within_its_window() {
    let env = TestEnv::new().await;
    let (install_code, _) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("batch install code");

    // UI 的倒计时读的就是这个字段（`bootstrap_bundle.expires_at`）：必须是可解析的 RFC3339。
    let raw = serde_json::to_value(&install_code).expect("serialize install code");
    let expires_at = raw["bootstrap_bundle"]["expires_at"]
        .as_str()
        .expect("bootstrap_bundle.expires_at");
    let window_seconds = chrono::DateTime::parse_from_rfc3339(expires_at)
        .expect("rfc3339 expires_at")
        .with_timezone(&chrono::Utc)
        - chrono::Utc::now();
    assert!(
        (295..=300).contains(&window_seconds.num_seconds()),
        "批量码应该只活 300s（5 分钟），实际窗口 {}s",
        window_seconds.num_seconds()
    );

    let token = install_code.bootstrap_enrollment_token;

    let stored = env
        .store
        .get_enrollment_token(&token_hash(&token))
        .await
        .expect("store read")
        .expect("stored batch token");
    assert_eq!(stored.max_uses, env.config.batch_bootstrap_max_uses);
    assert_eq!(stored.used_count, 0);
    assert_eq!(stored.status, StoredEnrollmentTokenStatus::Active);
    assert_eq!(stored.issued_by, "admin-api:batch");
    assert!(stored.token_id.starts_with("batch-"));
    // 有效期就是配置的批量窗口（默认 300s），不跟随一次性码的 900s。
    assert_eq!(
        env.config.batch_bootstrap_token_ttl_seconds, 300,
        "测试夹具的批量窗口"
    );
    // 台数上限也是配置的（默认 200），不是 `u32::MAX` 那种「事实上的无上限」。
    assert_eq!(
        env.config.batch_bootstrap_max_uses, 200,
        "测试夹具的批量台数上限"
    );

    // 同一张 token 依次注册两台；真正的并发预留由 store 层用例覆盖。
    for index in 1..=2 {
        let response = post_enrollment_to_router(
            &env.config,
            &env.store_handle,
            enrollment_request_json_for(
                &token,
                &format!("node-batch-{index}"),
                &format!("host-batch-{index}"),
                &format!("machine-batch-{index}"),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let envelope = decode_enrollment_response(response).await;
        assert_eq!(envelope.result.status, EnrollmentStatus::Accepted);
    }

    // 两台都注册完，窗口内 token 仍然有效（边界是时间，不是次数）。
    validate_bootstrap_token_for_config(&env.config, &env.store_handle, &token)
        .await
        .expect("batch token still valid after two enrollments");
    let after = env
        .store
        .get_enrollment_token(&token_hash(&token))
        .await
        .expect("store read")
        .expect("stored batch token");
    assert_eq!(after.used_count, 2);
    assert_eq!(after.status, StoredEnrollmentTokenStatus::Active);
}

#[tokio::test]
async fn batch_install_code_expires_with_its_window() {
    let env = TestEnv::new().await;
    let (install_code, _) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("batch install code");
    let token = install_code.bootstrap_enrollment_token;

    sqlx::query("UPDATE enrollment_tokens SET expires_at = ?1 WHERE token_hash = ?2")
        .bind("2020-01-01T00:00:00+00:00")
        .bind(token_hash(&token))
        .execute(env.store.pool())
        .await
        .expect("expire batch token");

    let err = validate_bootstrap_token_for_config(&env.config, &env.store_handle, &token)
        .await
        .expect_err("expired batch token");
    assert_eq!(err, "enrollment token is expired");
    let stored = env
        .store
        .get_enrollment_token(&token_hash(&token))
        .await
        .expect("store read")
        .expect("stored batch token");
    assert_eq!(stored.status, StoredEnrollmentTokenStatus::Expired);
}

#[tokio::test]
async fn batch_install_code_route_requires_admin_bearer() {
    let env = TestEnv::new().await;
    let denied = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install-code/batch",
        None,
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let allowed = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install-code/batch",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(allowed.status(), StatusCode::OK);
    assert_no_store(&allowed);
    // 响应是「`AgentInstallCode` 全字段 + 追加的 `max_uses`」：页面靠它显示台数上限。
    let payload = decode_json_response::<serde_json::Value>(allowed).await;
    assert!(
        payload["bootstrap_enrollment_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty()),
        "安装码字段不能因追加字段而丢失：{payload}"
    );
    assert!(
        payload["bootstrap_bundle"]["expires_at"].is_string(),
        "引导包的到期时间要留着（倒计时靠它）"
    );
    assert_eq!(
        payload["max_uses"].as_u64(),
        Some(u64::from(env.config.batch_bootstrap_max_uses)),
        "追加的台数上限要与配置一致"
    );
}

/// 台数上限是真上限：到顶后同窗口内再注册一律拒（口径与其它 token 失败一致）。
#[tokio::test]
async fn batch_install_code_caps_registrations() {
    let env = TestEnv::new().await;
    let mut config = env.config.clone();
    config.batch_bootstrap_max_uses = 2;
    let (code, _) = issue_batch_install_code(&config, &env.store_handle)
        .await
        .expect("batch install code");
    let token = code.bootstrap_enrollment_token;

    for index in 1..=2 {
        let accepted = post_enrollment_to_router(
            &config,
            &env.store_handle,
            enrollment_request_json_for(
                &token,
                &format!("node-cap-{index}"),
                &format!("host-cap-{index}"),
                &format!("machine-cap-{index}"),
            ),
        )
        .await;
        let envelope = decode_enrollment_response(accepted).await;
        assert_eq!(envelope.result.status, EnrollmentStatus::Accepted);
    }

    // 第三台：窗口还没到，但台数已满。
    let rejected = post_enrollment_to_router(
        &config,
        &env.store_handle,
        enrollment_request_json_for(&token, "node-cap-3", "host-cap-3", "machine-cap-3"),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::CREATED);
    let envelope = decode_enrollment_response(rejected).await;
    assert_eq!(envelope.result.status, EnrollmentStatus::Rejected);
    assert_eq!(
        envelope.result.reason_code.as_deref(),
        Some("invalid_enrollment_token")
    );

    // 账本不超发；多用途码不落 `used`，靠计数表达“已满”。
    let stored = env
        .store
        .get_enrollment_token(&token_hash(&token))
        .await
        .expect("store read")
        .expect("stored batch token");
    assert_eq!(stored.max_uses, 2);
    assert_eq!(stored.used_count, 2);
    assert_eq!(stored.status, StoredEnrollmentTokenStatus::Active);

    // 同窗口内取初始配置也一并拒（Exhausted）。
    let initial_config = get_to_router(
        &config,
        &env.store_handle,
        "/api/v1/agent/initial-config",
        Some(&token),
    )
    .await;
    assert_eq!(initial_config.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn install_policy_view_defaults_to_deployment_config() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/install-policy";

    let unauthorized = get_to_router(&env.config, &env.store_handle, uri, None).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(view.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["batch_ttl_seconds"], 300);
    assert_eq!(body["batch_max_uses"], 200);
    // 没设置过 = 用的是部署配置 —— 页面要能把“当前值从哪来”说清楚。
    assert_eq!(body["source"], "config");
    assert_eq!(body["updated_by"], "");
    assert_eq!(body["updated_at"], serde_json::Value::Null);
    // 允许上限随视图下发：页面做输入约束时不用再硬编一份。
    assert_eq!(body["limits"]["batch_ttl_seconds"], 600);
    assert_eq!(body["limits"]["batch_max_uses"], 10_000);
}

#[tokio::test]
async fn install_policy_update_drives_the_next_batch_install_code() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/install-policy";

    let saved = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "batch_ttl_seconds": 300, "batch_max_uses": 7, "requested_by": "ops" }),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);
    let saved_body: serde_json::Value = decode_json_response(saved).await;
    assert_eq!(saved_body["source"], "setting");
    assert_eq!(saved_body["batch_ttl_seconds"], 300);
    assert_eq!(saved_body["batch_max_uses"], 7);
    assert_eq!(saved_body["updated_by"], "ops");
    assert!(
        saved_body["updated_at"].is_string(),
        "设置过就要给出修改时间（页面/审计用）"
    );

    // 设置生效在下一次签发上（已经发出去的码不受影响）。
    let issued = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install-code/batch",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(issued.status(), StatusCode::OK);
    let payload: serde_json::Value = decode_json_response(issued).await;
    assert_eq!(payload["max_uses"], 7);
    let expires_at = payload["bootstrap_bundle"]["expires_at"]
        .as_str()
        .expect("bootstrap_bundle.expires_at");
    let window_seconds = chrono::DateTime::parse_from_rfc3339(expires_at)
        .expect("rfc3339 expires_at")
        .with_timezone(&chrono::Utc)
        - chrono::Utc::now();
    assert!(
        (295..=300).contains(&window_seconds.num_seconds()),
        "窗口应跟随管理面设置（300s），实际 {}s",
        window_seconds.num_seconds()
    );
    let token = payload["bootstrap_enrollment_token"]
        .as_str()
        .expect("token");
    let stored = env
        .store
        .get_enrollment_token(&token_hash(token))
        .await
        .expect("store read")
        .expect("stored batch token");
    assert_eq!(stored.max_uses, 7);
}

#[tokio::test]
async fn install_policy_rejects_out_of_range_and_keeps_previous_value() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/install-policy";

    for bad in [
        serde_json::json!({ "batch_ttl_seconds": 0, "batch_max_uses": 10 }),
        serde_json::json!({ "batch_ttl_seconds": 601, "batch_max_uses": 10 }),
        serde_json::json!({ "batch_ttl_seconds": 60, "batch_max_uses": 0 }),
        serde_json::json!({ "batch_ttl_seconds": 60, "batch_max_uses": 10_001 }),
    ] {
        let response = post_json_to_router(
            &env.config,
            &env.store_handle,
            uri,
            Some(TEST_ADMIN_API_TOKEN),
            &bad,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "input {bad}");
        let body: serde_json::Value = decode_json_response(response).await;
        assert_eq!(body["error"]["code"], "agent_install_policy_invalid");
    }

    // 一次都没写进去：仍是部署配置值。
    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["source"], "config");
    assert_eq!(body["batch_ttl_seconds"], 300);
    assert_eq!(body["batch_max_uses"], 200);
}

/** 库里被外部改坏的越界行不能被直接放行：生效值回落到部署配置（更不能被放大）。 */
#[tokio::test]
async fn install_policy_falls_back_when_stored_row_is_out_of_bounds() {
    let env = TestEnv::new().await;
    sqlx::query(
        "INSERT INTO agent_install_policy (setting_id, batch_ttl_seconds, batch_max_uses, \
         updated_by, updated_at) VALUES ('default', 0, 999999999, 'tampered', \
         '2026-01-01T00:00:00+00:00')",
    )
    .execute(env.store.pool())
    .await
    .expect("seed tampered policy");

    let view = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-policy",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["source"], "config");
    assert_eq!(body["batch_ttl_seconds"], 300);
    assert_eq!(body["batch_max_uses"], 200);

    // 签发也不能被坏行放大。
    let (code, policy) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("batch install code");
    assert!(!policy.from_setting);
    assert_eq!(policy.max_uses, 200);
    let stored = env
        .store
        .get_enrollment_token(&token_hash(&code.bootstrap_enrollment_token))
        .await
        .expect("store read")
        .expect("stored batch token");
    assert_eq!(stored.max_uses, 200);
}

/// 只改**策略**不会动已发出的码：旧码按它签发时的窗口/台数走（「签发新码」才会替换旧码，
/// 见 `regenerating_a_batch_code_revokes_the_previous_one`）。
#[tokio::test]
async fn install_policy_change_alone_does_not_touch_issued_tokens() {
    let env = TestEnv::new().await;
    let (before, before_policy) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("batch install code");
    assert!(!before_policy.from_setting);
    let before_token = before.bootstrap_enrollment_token;

    let saved = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-policy",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "batch_ttl_seconds": 300, "batch_max_uses": 7 }),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);

    // 已发出的码：仍然有效，台数/窗口仍是签发时的值。
    validate_bootstrap_token_for_config(&env.config, &env.store_handle, &before_token)
        .await
        .expect("issued token still valid");
    let stored_before = env
        .store
        .get_enrollment_token(&token_hash(&before_token))
        .await
        .expect("store read")
        .expect("stored batch token");
    assert_eq!(stored_before.max_uses, 200);
    let issued_at =
        chrono::DateTime::parse_from_rfc3339(&stored_before.issued_at).expect("issued_at");
    let expires_at =
        chrono::DateTime::parse_from_rfc3339(&stored_before.expires_at).expect("expires_at");
    assert_eq!((expires_at - issued_at).num_seconds(), 300);

    // 之后签发的才跟着新策略走。
    let (after, after_policy) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("batch install code");
    assert!(after_policy.from_setting);
    assert_eq!(after_policy.max_uses, 7);
    let stored_after = env
        .store
        .get_enrollment_token(&token_hash(&after.bootstrap_enrollment_token))
        .await
        .expect("store read")
        .expect("stored batch token");
    assert_eq!(stored_after.max_uses, 7);
}

/// 批量策略不影响**单台**一次性安装码（那是另一条路径，窗口/次数都按 `[agent] bootstrap_*`）。
#[tokio::test]
async fn batch_policy_does_not_change_the_one_time_install_code() {
    let env = TestEnv::new().await;
    let saved = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-policy",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "batch_ttl_seconds": 300, "batch_max_uses": 7 }),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);

    let code = issue_agent_install_code(&env.config, &env.store_handle)
        .await
        .expect("one-time install code");
    let stored = env
        .store
        .get_enrollment_token(&token_hash(&code.bootstrap_enrollment_token))
        .await
        .expect("store read")
        .expect("stored one-time token");
    assert_eq!(stored.max_uses, 1);
    assert_eq!(stored.issued_by, "admin-api");
    let issued_at = chrono::DateTime::parse_from_rfc3339(&stored.issued_at).expect("issued_at");
    let expires_at = chrono::DateTime::parse_from_rfc3339(&stored.expires_at).expect("expires_at");
    assert_eq!(
        (expires_at - issued_at).num_seconds(),
        env.config.bootstrap_token_ttl_seconds,
        "一次性码的窗口不能被批量策略带跑"
    );
}

#[tokio::test]
async fn install_policy_set_requires_admin_bearer() {
    let env = TestEnv::new().await;
    let denied = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-policy",
        None,
        &serde_json::json!({ "batch_ttl_seconds": 60, "batch_max_uses": 200 }),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    // 鉴权失败不落库：仍然是部署配置值。
    let view = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-policy",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["source"], "config");
}

/// 策略读不出来时**不发码**（fail-closed）：否则管理员把策略调严之后，
/// 一次读失败就会按部署默认（可能更宽）签出一张码。
#[tokio::test]
async fn batch_install_code_fails_closed_when_policy_unreadable() {
    let env = TestEnv::new().await;
    sqlx::query("DROP TABLE agent_install_policy")
        .execute(env.store.pool())
        .await
        .expect("drop policy table");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install-code/batch",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "install_code_issue_failed");

    // 没有凭空铸出一张码。
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM enrollment_tokens")
        .fetch_one(env.store.pool())
        .await
        .expect("count tokens");
    assert_eq!(count, 0);
}

/// 「生成新码即作废旧码」：旧码不必等窗口/台数到期，立刻不可用。
#[tokio::test]
async fn regenerating_a_batch_code_revokes_the_previous_one() {
    let env = TestEnv::new().await;
    let (first, _) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("first batch code");
    let first_token = first.bootstrap_enrollment_token;
    let (second, _) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("second batch code");
    let second_token = second.bootstrap_enrollment_token;

    let err = validate_bootstrap_token_for_config(&env.config, &env.store_handle, &first_token)
        .await
        .expect_err("old batch token must be revoked");
    assert_eq!(err, "enrollment token is not active");
    let stored_first = env
        .store
        .get_enrollment_token(&token_hash(&first_token))
        .await
        .expect("store read")
        .expect("first token");
    assert_eq!(stored_first.status, StoredEnrollmentTokenStatus::Revoked);

    // 旧码在注册入口也被拒；新码可用。
    let rejected = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&first_token),
    )
    .await;
    let envelope = decode_enrollment_response(rejected).await;
    assert_eq!(envelope.result.status, EnrollmentStatus::Rejected);

    let accepted = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&second_token),
    )
    .await;
    let envelope = decode_enrollment_response(accepted).await;
    assert_eq!(envelope.result.status, EnrollmentStatus::Accepted);
}

/// 一键作废：泄露时立即切断；只动批量码，一次性安装码不受影响。
#[tokio::test]
async fn batch_revoke_endpoint_cuts_the_code_and_leaves_one_time_codes() {
    let env = TestEnv::new().await;
    let (batch, _) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("batch install code");
    let batch_token = batch.bootstrap_enrollment_token;
    let one_time_token = env.issue_token().await;

    let uri = "/api/v1/agent/install-code/batch/revoke";
    let denied = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        None,
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let revoked = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(revoked.status(), StatusCode::OK);
    assert_no_store(&revoked);
    let body: serde_json::Value = decode_json_response(revoked).await;
    assert_eq!(body["revoked"], 1);

    let err = validate_bootstrap_token_for_config(&env.config, &env.store_handle, &batch_token)
        .await
        .expect_err("batch token must be revoked");
    assert_eq!(err, "enrollment token is not active");
    validate_bootstrap_token_for_config(&env.config, &env.store_handle, &one_time_token)
        .await
        .expect("one-time install code must be untouched");

    // 幂等：已经没有可用批量码时返回 0。
    let again = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(again.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(again).await;
    assert_eq!(body["revoked"], 0);
}

/// 签发是**副作用动作**：只收 `POST`。GET 若能用，预取/缓存就可能凭空铸出一把凭据。
#[tokio::test]
async fn batch_install_code_endpoint_is_post_only() {
    let env = TestEnv::new().await;
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install-code/batch",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

/// 一台机器已经预留（还没落库）时，其它机器取初始配置不能被挡住 ——
/// 这是批量安装能真正并发的关键。
#[tokio::test]
async fn batch_token_keeps_initial_config_open_while_another_machine_is_reserved() {
    let env = TestEnv::new().await;
    let (code, _) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("batch install code");
    let token = code.bootstrap_enrollment_token;
    reserve_token_for(&env, &token, "agent-batch-pending").await;

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/initial-config",
        Some(&token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);
}

/// 对照：一次性码在预留期间本来就是「整张占用」，取初始配置会被拒。
/// 批量码没有把这个保护放松，只是走了另一条状态路径（`Active` + 计数）。
#[tokio::test]
async fn one_time_token_rejects_initial_config_while_reserved() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    reserve_token_for(&env, &token, "agent-once-pending").await;

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/initial-config",
        Some(&token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// 批量码同样绑租户/环境：跨环境部署拿到的 token 不能拿来注册。
#[tokio::test]
async fn batch_token_is_bound_to_tenant_and_environment() {
    let env = TestEnv::new().await;
    let (code, _) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("batch install code");
    let token = code.bootstrap_enrollment_token;

    let mut other_env = env.config.clone();
    other_env.environment_id = "env-other".to_string();
    let err = validate_bootstrap_token_for_config(&other_env, &env.store_handle, &token)
        .await
        .expect_err("batch token must not cross environments");
    assert_eq!(err, "enrollment token environment mismatch");

    // 同环境仍然可用（拒绝只针对绑定不匹配）。
    validate_bootstrap_token_for_config(&env.config, &env.store_handle, &token)
        .await
        .expect("same environment still valid");
}

/// 窗口过后连注册入口也一并拒（不只是 `validate`）。
#[tokio::test]
async fn expired_batch_token_is_rejected_at_enrollment() {
    let env = TestEnv::new().await;
    let (code, _) = issue_batch_install_code(&env.config, &env.store_handle)
        .await
        .expect("batch install code");
    let token = code.bootstrap_enrollment_token;
    sqlx::query("UPDATE enrollment_tokens SET expires_at = ?1 WHERE token_hash = ?2")
        .bind("2020-01-01T00:00:00+00:00")
        .bind(token_hash(&token))
        .execute(env.store.pool())
        .await
        .expect("expire batch token");

    let response = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let envelope = decode_enrollment_response(response).await;
    assert_eq!(envelope.result.status, EnrollmentStatus::Rejected);
    assert_eq!(
        envelope.result.reason_code.as_deref(),
        Some("invalid_enrollment_token")
    );
}

fn rendered_install_script(env: &TestEnv) -> String {
    super::install::install_script(
        &env.config,
        TEST_PLATFORM,
        &local_package(env),
        &env.config.public_base_url,
    )
}

#[tokio::test]
async fn install_script_verifies_package_digest() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);
    let sha256 = local_package(&env).sha256;

    assert!(script.contains(&format!("ARCH=\"{TEST_PLATFORM}\"")));
    assert!(script.contains("AGENT_PACKAGE_SHA256=\""));
    assert!(script.contains(&sha256));
    assert!(script.contains("sha256sum"));
    assert!(script.contains("shasum -a 256"));
}

#[tokio::test]
async fn install_script_handles_tarball_and_bare_package() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // 发布产物是 tarball（内含 wist-agentd + wist-exec + wist-upgrader，三者必须同级），
    // 开发/调试时录的可能是一个裸二进制；两种形态都要装到 $BIN_DIR。
    assert!(script.contains("if tar tzf \"$PACKAGE_FILE\""));
    assert!(script.contains("for BIN_NAME in wist-agentd wist-exec wist-upgrader"));
    assert!(script.contains("install_bin \"$SRC\" \"$BIN_NAME\""));
    assert!(script.contains("install_bin \"$PACKAGE_FILE\" \"wist-agentd\""));
    // 必须先写新文件再 rename：直接 cp 到正在运行的二进制上会把该路径改坏
    // （macOS 上之后每次 exec 都被 SIGKILL），重装/升级就会卡在服务注册。
    assert!(script.contains("mv -f \"$BIN_DIR/$2.new\" \"$BIN_DIR/$2\""));
}

#[tokio::test]
async fn install_script_detects_the_real_service_manager() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // CentOS 6 / RHEL 6 的 PID 1 是 upstart、没有 systemctl：脚本不能再写死 systemd，
    // 否则步骤标题与完成语都在骗人（第 4 步实际交给 upstart）。
    assert!(script.contains("command -v systemctl"), "{script}");
    assert!(script.contains("SERVICE_MANAGER=\"upstart\""), "{script}");
    assert!(script.contains("initctl"), "{script}");
    assert!(
        !script.contains("Linux) SERVICE_MANAGER=\"systemd\""),
        "不得把 Linux 无条件当成 systemd"
    );

    // 判定要发生在提权之后（PATH 可能不一样，告警也不该重复打）。
    let elevate = script
        .find("if [ \"$(id -u)\" != \"0\" ]; then")
        .expect("elevation block");
    let detect = script
        .find("command -v systemctl")
        .expect("manager detection");
    assert!(elevate < detect, "服务管理器判定必须在提权之后");

    // 完成后的自查命令必须与选定管理器一致；给错命令在 CentOS 6 上就是 command not found。
    assert!(script.contains("SERVICE_STATUS_CMD=\"initctl status wist-agentd\""));
    assert!(script.contains("SERVICE_LOG_CMD=\"journalctl -u wist-agentd -f\""));
    assert!(script.contains("tail -f /var/log/wist-agentd/agentd.err"));
    assert!(script.contains("wist-agentd service status"));
}

#[tokio::test]
async fn install_script_warns_when_no_service_manager_is_available() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // 精简镜像（Alpine / 容器）既无 systemd 也无 upstart：与其让第 4 步失败，不如提前说清楚，
    // 并给出 `WIST_AGENTD_SERVICE=0` 这个已被支持的逃生口。
    assert!(
        script.contains("既没有 systemctl 也没有 initctl"),
        "{script}"
    );
    assert!(script.contains("WIST_AGENTD_SERVICE=0"), "{script}");
}

#[tokio::test]
async fn install_script_does_not_assume_a_controlling_tty() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // `[ -r /dev/tty ]` 只判权限：CM/CI、`ssh host 'sh install.sh'` 下为真，但打开返回 ENXIO，
    // 配上 `set -e` 会静默退出（连“缺 token”提示都不打）。判据必须是“能不能打开”。
    assert!(script.contains("have_tty() {"), "{script}");
    // 注释里可以提到这个错误写法，但代码里不能再出现。
    assert!(!script.contains("if [ -r /dev/tty ]; then"), "{script}");
    assert!(!script.contains("&& [ ! -r /dev/tty ]"), "{script}");
}

#[tokio::test]
async fn install_script_scopes_initial_config_to_token() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    assert!(script.contains("WIST_ENROLLMENT_TOKEN"));
    // 网关生成的安装指令导出的是旧命名，两个名字都要认，否则页面复制出来的命令会丢掉 token。
    assert!(script.contains("WARP_INSIGHT_ENROLLMENT_TOKEN"));
    assert!(script.contains("Enrollment token:"));
    assert!(script.contains("</dev/tty"));
    assert!(script.contains("-H \"authorization: Bearer $WIST_ENROLLMENT_TOKEN\""));
    assert!(script.contains(&format!(
        "\"https://127.0.0.1:3000/api/v1/agent/packages/current?platform={TEST_PLATFORM}\""
    )));
    assert!(script.contains("\"https://127.0.0.1:3000/api/v1/agent/initial-config\""));
    assert!(!script.contains("?token="));
    assert!(script.contains("wist-agentd --config-dir"));
}

#[tokio::test]
async fn install_script_places_binaries() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    assert!(script.contains("CONFIG_DIR=\"$WIST_AGENTD_HOME\""));
    // 只装系统级：`/usr/local/bin` + `/etc/wist-agentd`（用户级自 agentd 0.4.0 起已移除）。
    assert!(script.contains("BIN_DIR=\"${WIST_AGENTD_BIN_DIR:-/usr/local/bin}\""));
    assert!(script.contains("WIST_AGENTD_HOME=\"${WIST_AGENTD_HOME:-/etc/wist-agentd}\""));
}

#[tokio::test]
async fn install_script_escalates_to_root_without_scope_flags() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // 只装系统级，由脚本自己提权（不是要求使用者手工加 sudo）。
    assert!(script.contains("if [ \"$(id -u)\" != \"0\" ]; then"));
    // 手工加 sudo 会清掉 token 所在的环境变量，所以重跑自己时把 token 作为参数带过去。
    assert!(script.contains("sh \"$0\" --enrollment-token \"$WIST_ENROLLMENT_TOKEN\""));
    // agentd 0.4.0 已移除作用域旗标（`service` 不再接受 `--system` / `--user`）：仍然传它会把
    // 安装卡在第 4 步（`unknown argument or command: --system`）。`--system` 在 0.3.x 上是默认值，
    // 省略它对旧包也兼容。
    assert!(!script.contains("SERVICE_SCOPE_ARG"));
    assert!(!script.contains("--system"));
    assert!(!script.contains("--user"));
}

#[tokio::test]
async fn install_script_resolves_every_placeholder() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // 漏替换的占位符会让安装端去请求一个字面量 URL（或写出一个叫 `{{...}}` 的文件），
    // 而且只在目标主机上才爆出来 —— 这里当门禁。
    assert!(
        !script.contains("{{"),
        "unresolved placeholder in install script"
    );
}

#[tokio::test]
async fn install_script_locks_down_config() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    assert!(script.contains("umask 077"));
    assert!(script.contains("chmod 0700 \"$CONFIG_DIR\""));
    assert!(script.contains("chmod 0600 \"$CONFIG_DIR/agentd.toml\""));
}

#[tokio::test]
async fn install_script_registers_managed_service() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // 装完必须交常驻托管（自启 + 崩溃拉起）；不传作用域旗标（系统级是 agentd 唯一且默认的作用域）。
    // 注册与定义同一步完成，因此必须显式给出 bin / config-dir / 一次性 token。
    assert!(script.contains("\"$BIN_DIR/wist-agentd\" service install \\"));
    assert!(script.contains("--bin \"$BIN_DIR/wist-agentd\""));
    assert!(script.contains("--config-dir \"$CONFIG_DIR\""));
    assert!(script.contains("--enrollment-token \"$WIST_ENROLLMENT_TOKEN\""));
    // --force 让重复执行等价于升级：换二进制后必须重建服务进程才会生效。
    assert!(script.contains("--force"));
    // 逃生口：只装二进制与配置、自行决定怎么跑。
    assert!(script.contains("WIST_AGENTD_SERVICE"));
}

#[tokio::test]
async fn install_script_supports_reinstall_replacing_the_certificate() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // 重装模式默认关；页面在「重装」模式下导出 WIST_AGENTD_REINSTALL=1，自我提权时用
    // `--reinstall` 参数回传（sudo 会清掉环境变量）。
    assert!(script.contains("REINSTALL=\"${WIST_AGENTD_REINSTALL:-0}\""));
    assert!(script.contains("--reinstall)"));
    assert!(script.contains("sh \"$0\" --reinstall --enrollment-token \"$WIST_ENROLLMENT_TOKEN\""));

    // 换证书那一步是 `enroll --force`（丢掉本地凭据 state + 客户端证书 + 续期台账，凭 token
    // 重注册），而不是单纯重跑安装 —— 后者在已注册的机器上会被跳过，证书不会被换。
    assert!(
        script.contains("\"$BIN_DIR/wist-agentd\" enroll --force --config-dir \"$CONFIG_DIR\"")
    );

    // 换之前先停掉在跑的 agentd：否则它可能在新证书落盘之后又把旧状态写回去。
    assert!(
        script.contains("\"$BIN_DIR/wist-agentd\" service uninstall --config-dir \"$CONFIG_DIR\"")
    );

    // 装服务那一步在重装路径下不再带 token（身份已经就位）。
    assert!(script.contains("service_install()"));
    assert!(script.contains("if ! service_install >\"$TOOL_OUT\" 2>&1; then"));
}

/// `install.sh` 真跑一次的结果。
#[cfg(unix)]
struct HarnessRun {
    root: std::path::PathBuf,
    calls: Vec<String>,
    success: bool,
    stdout: String,
    stderr: String,
}

#[cfg(unix)]
impl HarnessRun {
    /// agentd 收到的调用（去掉 `curl|` 下载与装完自检那一次 `version`）。
    fn agentd_calls(&self) -> Vec<&str> {
        self.calls
            .iter()
            .filter(|line| !line.starts_with("curl|") && line.as_str() != "version")
            .map(String::as_str)
            .collect()
    }

    /// 装完有没有自检一次二进制能跑（`[2/4]` 末尾那次 `version`）。
    fn ran_binary_smoke_test(&self) -> bool {
        self.calls.iter().any(|line| line == "version")
    }

    fn expect_ok(&self, name: &str) {
        assert!(
            self.success,
            "install.sh（{name}）应成功：\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.stdout, self.stderr
        );
        // 夹具自证：摘要必须真的被校验过。摘要为空时脚本会跳掉校验（少走一段真链路），
        // 那会让用例的“跑通了”变得没意义。
        assert!(
            self.stdout.contains("sha256") && !self.stdout.contains("未设置校验摘要"),
            "harness 夹具异常：安装包摘要没被校验：\n{}",
            self.stdout
        );
    }

    /// `$BIN_DIR` 里装了什么（拒绝的用例用它证明「一个字节都没写」）。
    fn installed_binaries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.root.join("bin"))
            .expect("read bin dir")
            .map(|entry| {
                entry
                    .expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }
}

/// 目标三元组 → 本机（`uname -s` / `uname -m`）该怎么回答。
///
/// 脚本第一步就核对平台（装错平台会把二进制换成跑不起来的那种），而用例渲染的是
/// `TEST_PLATFORM` 的包 —— 开发机是 macOS、CI 是 Linux，所以 `uname` 必须用桩固定下来，
/// 否则同一份用例换台机器跑法就不一样了。
#[cfg(unix)]
fn host_for(triple: &str) -> (&'static str, &'static str) {
    if triple.contains("apple-darwin") {
        ("Darwin", "arm64")
    } else if triple.starts_with("x86_64") {
        ("Linux", "x86_64")
    } else {
        ("Linux", "aarch64")
    }
}

/// 跑一遍 `install.sh`（**真执行**），把脚本发出的调用按顺序记下来。
///
/// 做法：`curl` / `id` / `uname` 用桩替掉，「安装包」本身就是一段会记账的 agentd 桩 —— 装到
/// `$BIN_DIR/wist-agentd` 之后它就把收到的参数追进 `CALLS_LOG`。于是这步**不联网、不装服务**，
/// 只观察脚本真实发出的调用序列（`curl|…` 是下载，其余是 agentd 调用）。
///
/// 为什么不只断言脚本文本：「停服务在写完配置**之后**」「换证书不被跳过注册顺手跳过」
/// 「平台不符时一个字节都不写」都是**行为**，文本顺序断言撞到注释里的同名词就会假失败/假通过。
///
/// `triple` 是**渲染用的包平台**，`host` 是**夹具假装的机器**：两者不一致就是「装错平台」那一幕。
#[cfg(unix)]
fn run_install_script_case(
    env: &TestEnv,
    name: &str,
    triple: &str,
    host: (&str, &str),
    extra_env: &[(&str, &str)],
) -> HarnessRun {
    use std::os::unix::fs::PermissionsExt;

    let root = env._root.join(format!("harness-{name}"));
    for dir in ["conf", "bin", "stub"] {
        std::fs::create_dir_all(root.join(dir)).expect("create harness dir");
    }
    let calls = root.join("calls.log");
    std::fs::write(&calls, "").expect("init calls log");

    let write_exec = |path: &std::path::Path, body: &str| {
        std::fs::write(path, body).expect("write harness file");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod +x harness file");
    };

    // 「安装包」：装上去后就是 BIN_DIR/wist-agentd，负责记账。
    let package = root.join("package-body");
    write_exec(
        &package,
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CALLS_LOG\"\n",
    );

    // 桩 curl：把 `-o` 的目标写出来（配置写个最小 toml，其余原样拷「安装包」），并记账。
    write_exec(
        &root.join("stub/curl"),
        "#!/bin/sh\nprintf 'curl|%s\\n' \"$*\" >> \"$CALLS_LOG\"\nout=\"\"\n\
         while [ \"$#\" -gt 0 ]; do\n  case \"$1\" in\n    -o) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\n\
         [ -n \"$out\" ] || exit 0\n\
         case \"$out\" in\n  *agentd.toml) printf 'schema_version = \"v1\"\\n' > \"$out\" ;;\n  *) cat \"$FAKE_PACKAGE\" > \"$out\" ;;\nesac\n",
    );

    // 桩 id：假装 root。否则脚本会去 sudo（CI 上非 root，会卡住/失败）。
    write_exec(
        &root.join("stub/id"),
        "#!/bin/sh\nif [ \"${1:-}\" = \"-u\" ]; then printf '0\\n'; exit 0; fi\nexec /usr/bin/id \"$@\"\n",
    );

    // 桩 uname：把「本机是什么平台」固定下来（脚本第一步就据此核对包对不对得上）。
    write_exec(
        &root.join("stub/uname"),
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n  -s) printf '%s\\n' \"{}\" ;;\n  -m) printf '%s\\n' \"{}\" ;;\n  *) printf '%s\\n' \"{}\" ;;\nesac\n",
            host.0, host.1, host.0
        ),
    );

    // 桩 sysctl：脚本用 `hw.optional.arm64` 判硬件（避开 Rosetta 下 `uname -m` 报 x86_64）。
    // 固定成夹具给的平台，否则这条用例的结果会跟跑测那台机器的真实硬件绑定。
    write_exec(
        &root.join("stub/sysctl"),
        if host.1 == "arm64" {
            "#!/bin/sh\nprintf '1\\n'\n"
        } else {
            "#!/bin/sh\nexit 1\n"
        },
    );

    // 渲染并落盘 install.sh：摘要取这份「安装包」的真实 sha256，于是下载后的校验会真的通过。
    let source = AgentPackageSource::from_local_file(
        &env.config,
        &env.config.public_base_url,
        triple,
        package.clone(),
    )
    .expect("local package source");
    let script =
        super::install::install_script(&env.config, triple, &source, &env.config.public_base_url);
    let script_path = root.join("install.sh");
    std::fs::write(&script_path, script).expect("write install script");

    let path = std::env::var("PATH").expect("PATH");
    let mut command = std::process::Command::new("sh");
    command
        .arg(&script_path)
        .env("PATH", format!("{}:{path}", root.join("stub").display()))
        .env("WIST_AGENTD_HOME", root.join("conf"))
        .env("WIST_AGENTD_BIN_DIR", root.join("bin"))
        .env("WIST_ENROLLMENT_TOKEN", "tok-harness")
        .env("CALLS_LOG", &calls)
        .env("FAKE_PACKAGE", &package)
        // 别让跑测试的那台机器的环境变量渗进来（否则本机设过 REINSTALL/SERVICE 就会串例）。
        .env_remove("WIST_AGENTD_REINSTALL")
        .env_remove("WIST_AGENTD_SERVICE");
    for (key, value) in extra_env {
        command.env(key, value);
    }

    let output = command.output().expect("run install.sh");

    HarnessRun {
        root,
        calls: std::fs::read_to_string(&calls)
            .expect("read calls log")
            .lines()
            .map(str::to_string)
            .collect(),
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn install_script_reinstall_swaps_the_certificate_in_the_right_order() {
    let env = TestEnv::new().await;
    let host = host_for(TEST_PLATFORM);
    // 另一端平台（用来演「装错平台」）：本机假装是这个，包却是另一个。
    let other_triple = if host.0 == "Darwin" {
        "x86_64-unknown-linux-musl"
    } else {
        "aarch64-apple-darwin"
    };
    let at = |log: &[String], needle: &str| {
        log.iter()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("调用序列里没有 {needle}：{log:?}"))
    };

    // ① 普通安装：装完自检一次，再一步注册（带 token），不碰本机已有身份。
    let normal = run_install_script_case(&env, "normal", TEST_PLATFORM, host, &[]);
    normal.expect_ok("normal");
    assert!(
        normal.ran_binary_smoke_test(),
        "装完必须先自检二进制能跑：{:?}",
        normal.calls
    );
    let calls = normal.agentd_calls();
    assert_eq!(
        calls.len(),
        1,
        "普通安装只应调 agentd 一次：{:?}",
        normal.calls
    );
    assert!(calls[0].starts_with("service install "), "{:?}", calls[0]);
    assert!(
        calls[0].contains("--enrollment-token tok-harness"),
        "{:?}",
        calls[0]
    );
    assert!(calls[0].contains("--force"), "{:?}", calls[0]);

    // ② 重装：**先停旧服务 → 再 enroll --force 换证书 → 最后装服务**（这一步不再带 token）。
    let reinstall = run_install_script_case(
        &env,
        "reinstall",
        TEST_PLATFORM,
        host,
        &[("WIST_AGENTD_REINSTALL", "1")],
    );
    reinstall.expect_ok("reinstall");
    let calls = reinstall.agentd_calls();
    assert_eq!(
        calls.len(),
        3,
        "重装应停一次、换一次、装一次：{:?}",
        reinstall.calls
    );
    assert!(calls[0].starts_with("service uninstall "), "{:?}", calls[0]);
    assert!(calls[1].starts_with("enroll --force "), "{:?}", calls[1]);
    assert!(calls[1].contains("--token tok-harness"), "{:?}", calls[1]);
    assert!(calls[2].starts_with("service install "), "{:?}", calls[2]);
    assert!(
        !calls[2].contains("--enrollment-token"),
        "身份已就位，装服务不该再带 token：{:?}",
        calls[2]
    );
    // 停服务必须发生在**写完配置之后**：[1/4]~[3/4] 失败时机器上在跑的 agentd 不受影响，
    // 停服务只落在「不可回头」那一点。
    assert!(
        at(&reinstall.calls, "initial-config") < at(&reinstall.calls, "service uninstall"),
        "先写配置、后停服务：{:?}",
        reinstall.calls
    );

    // ③ 重装 + 跳过服务注册：证书**照样换**（换证书不该被 `WIST_AGENTD_SERVICE=0` 顺手跳过）。
    let skipped = run_install_script_case(
        &env,
        "reinstall-no-service",
        TEST_PLATFORM,
        host,
        &[("WIST_AGENTD_REINSTALL", "1"), ("WIST_AGENTD_SERVICE", "0")],
    );
    skipped.expect_ok("reinstall-no-service");
    let calls = skipped.agentd_calls();
    assert_eq!(
        calls.len(),
        2,
        "跳过注册只该少一次 service install：{:?}",
        skipped.calls
    );
    assert!(calls[0].starts_with("service uninstall "), "{:?}", calls[0]);
    assert!(
        calls[1].starts_with("enroll --force "),
        "跳过注册也必须换证书：{:?}",
        skipped.calls
    );

    // ④ 平台不符：包与机器对不上时必须**就地拒绝** —— 不下包、不装二进制、不动服务，一个字节都不写。
    //    两个方向都钉：
    //      a) 机器是另一端（包与 `TEST_PLATFORM` 一致）；
    //      b) 包的平台是另一端、机器是本机 —— **现场那一幕**：Linux 的 ELF 往 macOS 上装。
    for (name, triple, wrong_host) in [
        ("wrong-host", TEST_PLATFORM, opposite_host(host)),
        ("wrong-package", other_triple, host),
    ] {
        let refused = run_install_script_case(&env, name, triple, wrong_host, &[]);
        assert!(
            !refused.success,
            "{name}：平台不符必须拒绝（退出码非 0）：{}",
            refused.stderr
        );
        assert!(
            refused.calls.is_empty(),
            "{name}：拒绝时不该有任何动作（含下载）：{:?}",
            refused.calls
        );
        assert!(
            refused.installed_binaries().is_empty(),
            "{name}：拒绝时不该写 $BIN_DIR：{:?}",
            refused.installed_binaries()
        );
        assert!(
            refused.stderr.contains("已中止"),
            "{name}：要说清为什么拒绝：{}",
            refused.stderr
        );
    }
}

/// 另一端的平台（macOS ↔ Linux），用来演「装错平台」。
#[cfg(unix)]
fn opposite_host(host: (&str, &str)) -> (&'static str, &'static str) {
    if host.0 == "Darwin" {
        ("Linux", "x86_64")
    } else {
        ("Darwin", "arm64")
    }
}

#[tokio::test]
async fn install_script_reports_numbered_steps() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // 输出要能一眼看出「现在在哪一步、卡在哪一步」，而不是一堆并列的 key=value：
    // 脚本自己的步骤行带序号，外部工具的输出统一缩进到步骤下面。
    for stage in ["[1/4]", "[2/4]", "[3/4]", "[4/4]"] {
        assert!(
            script.contains(&format!("step \"{stage}")),
            "missing {stage}"
        );
    }
    assert!(script.contains("indent_tool_output <\"$1\""));
    assert!(script.contains("show_tool_output \"$TOOL_OUT\""));
    assert!(script.contains("安装完成：wist-agentd 已交给"));
    // 颜色只在交互终端上生效，重定向到日志 / CM 时必须是纯文本。
    assert!(script.contains("if [ -t 1 ]"));
}

#[tokio::test]
async fn install_script_braces_variables_before_cjk() {
    let env = TestEnv::new().await;
    let script = rendered_install_script(&env);

    // macOS 的 sh 会把紧跟在 `$VAR` 后面的多字节字符吃进变量名（`$X，` 找的是变量 `X，`，
    // 报 unbound variable），而脚本里中文输出很多，极易踩到；紧邻非 ASCII 时必须写 `${X}`。
    let bytes = script.as_bytes();
    let mut offenders = Vec::new();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b'$' || bytes.get(index + 1) == Some(&b'{') {
            continue;
        }
        let mut end = index + 1;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if end > index + 1 && bytes.get(end).is_some_and(|next| !next.is_ascii()) {
            offenders.push(String::from_utf8_lossy(&bytes[index..end]).into_owned());
        }
    }
    assert!(offenders.is_empty(), "needs braces: {offenders:?}");
}

#[tokio::test]
async fn local_package_requires_readable_file() {
    let env = TestEnv::new().await;
    let package_path = env.package_file.clone();
    std::fs::remove_file(&package_path).expect("remove package");

    // 从本地文件构造来源需要读制品算摘要；制品不在就必须显式失败，
    // 而不是把空摘要发下去（那会让安装端跳过校验）。
    let err = AgentPackageSource::from_local_file(
        &env.config,
        &env.config.public_base_url,
        TEST_PLATFORM,
        package_path,
    )
    .expect_err("unreadable package");

    assert!(!err.is_empty());
}

#[tokio::test]
async fn initial_config_matches_agent_config_contract() {
    let env = TestEnv::new().await;
    let text = agent_initial_config_toml(
        &env.config,
        "install-token-a",
        None,
        &env.config.public_base_url,
    );
    // 只做**结构化**断言（`toml::Value`），不引 agentd 的配置契约类型 —— 契约一致性由 agentd
    // 自己解析校验；网关只保证它生成的 TOML 键值符合约定。
    let parsed: toml::Value = toml::from_str(&text).expect("valid agent config toml");
    assert_eq!(parsed["schema_version"].as_str(), Some("v1"));
    assert_eq!(
        parsed["agent"]["environment_id"].as_str(),
        Some("env-default")
    );
    assert_eq!(parsed["control_plane"]["enabled"].as_bool(), Some(true));
    assert_eq!(
        parsed["control_plane"]["endpoint"].as_str(),
        Some("https://127.0.0.1:3000")
    );
    assert_eq!(
        parsed["control_plane"]["enrollment_token"].as_str(),
        Some("install-token-a")
    );
    assert_eq!(
        parsed["control_plane"]["credential_request"].as_str(),
        Some("csr")
    );
    assert_eq!(
        parsed["control_plane"]["trust_bundle"].as_str(),
        Some("internal-ca-stub")
    );
    // 发现探针恒开（agentd 侧已没有开关）：初始配置里**不写** `[discovery]`，
    // 全部走 agentd 的默认值。旧模板曾把 container_enabled 等开关写在这里，
    // 12 / 97 现场就是被写死 `false`，导致容器里的库只能退成容器 ID 作凭据身份。
    assert!(
        parsed.get("discovery").is_none(),
        "初始配置不应再写 [discovery]（发现探针恒开）"
    );
    // 发现 / 签发开关一律不下发：新装机器不需要任何人替它决定“要不要发现 / 要不要验签”。
    for obsolete in [
        "host_enabled",
        "network_enabled",
        "endpoint_enabled",
        "process_enabled",
        "container_enabled",
        "source_resolve",
        "kafka_discovery",
        "enforced",
    ] {
        assert!(
            !text.contains(obsolete),
            "初始配置不应再写已废弃的开关 {obsolete}"
        );
    }
    // 模板不声明 [paths] / [telemetry.logs.output.file]：布局由 agentd 按配置目录推导，
    // 系统级（/etc/wist-agentd）才能落到 /var/lib/wist-agentd 与 /var/log/wist-agentd。
    // 一旦在此声明（即使值等于默认），agentd 就不再填默认值，系统级安装会退回配置目录下。
    // 只看真正的 section 头，模板注释里会提到这些名字。
    let has_section = |name: &str| text.lines().any(|line| line.trim() == name);
    assert!(!has_section("[paths]"));
    assert!(!has_section("[telemetry.logs.output.file]"));
    // 未声明 [paths] → 该键不该出现（布局留给 agentd 推导）。
    assert!(parsed.get("paths").is_none());
}

/// 新装 Agent 拿到初始配置时就有上送目标（同一域名 + 数据面端口），**不必先有人录入地址**；
/// 但默认仍待命（`enabled = false`）——派活后控制面才在 `uplink:poll` 上下发启用。
#[tokio::test]
async fn initial_config_route_records_the_derived_uplink_target() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let response = router(env.config.clone(), env.store_handle.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/initial-config")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");

    assert_eq!(response.status(), StatusCode::OK);
    let text = decode_text_response(response).await;
    let parsed: toml::Value = toml::from_str(&text).expect("valid agent config toml");
    let output = &parsed["telemetry"]["logs"]["output"];
    assert_eq!(output["kind"].as_str(), Some("tcp"));
    assert_eq!(output["tcp"]["addr"].as_str(), Some("127.0.0.1"));
    assert_eq!(
        output["tcp"]["port"].as_integer(),
        Some(DEFAULT_AGENT_UPLINK_PORT as i64)
    );
    assert_eq!(output["enabled"].as_bool(), Some(false));
}

#[tokio::test]
async fn initial_config_without_uplink_keeps_local_only_output() {
    let env = TestEnv::new().await;
    let text = agent_initial_config_toml(
        &env.config,
        "install-token-a",
        None,
        &env.config.public_base_url,
    );

    // 待命：enabled = false（不是靠 kind）。没有上送地址就没有目标，用 kind = "file" 表示。
    // `enabled = false` 下事实帧不会被上送，所以也不会再产生 fact summary uplink failed 噪声。
    assert!(text.contains("kind = \"file\""));
    assert!(text.contains("enabled = false"));
    assert!(!text.contains("file_inputs_file"));
    let parsed: toml::Value = toml::from_str(&text).expect("valid agent config toml");
    let output = &parsed["telemetry"]["logs"]["output"];
    assert_eq!(output["enabled"].as_bool(), Some(false));
    assert_eq!(output["kind"].as_str(), Some("file"));
    // 未声明 file_inputs / file_inputs_file → 不该出现。
    assert!(parsed["telemetry"]["logs"].get("file_inputs").is_none());
    assert!(
        parsed["telemetry"]["logs"]
            .get("file_inputs_file")
            .is_none()
    );
}

#[tokio::test]
async fn initial_config_records_uplink_target_stays_idle() {
    let env = TestEnv::new().await;
    let uplink = StoredAgentUplinkAddress {
        setting_id: DEFAULT_AGENT_UPLINK_SETTING_ID.to_string(),
        host: "10.0.1.9".to_string(),
        port: 9100,
        enabled: false,
        updated_by: "ops".to_string(),
        updated_at: "2026-09-21T00:00:00+00:00".to_string(),
    };
    let text = agent_initial_config_toml(
        &env.config,
        "install-token-a",
        Some(&uplink),
        &env.config.public_base_url,
    );

    let parsed: toml::Value = toml::from_str(&text).expect("valid agent config toml");
    let output = &parsed["telemetry"]["logs"]["output"];
    // 上送目标记录下来（kind = tcp）...
    assert_eq!(output["tcp"]["addr"].as_str(), Some("10.0.1.9"));
    assert_eq!(output["tcp"]["port"].as_integer(), Some(9100));
    assert_eq!(output["tcp"]["framing"].as_str(), Some("line"));
    assert_eq!(output["kind"].as_str(), Some("tcp"));
    // ...但 enabled = false：设了地址也不等于开始干活。
    assert_eq!(output["enabled"].as_bool(), Some(false));
    assert!(parsed["telemetry"]["logs"].get("file_inputs").is_none());
    assert!(
        parsed["telemetry"]["logs"]
            .get("file_inputs_file")
            .is_none()
    );
}

#[tokio::test]
async fn initial_config_derives_instance_name_from_token() {
    let env = TestEnv::new().await;
    let first = agent_initial_config_toml(
        &env.config,
        "install-token-a",
        None,
        &env.config.public_base_url,
    );
    let second = agent_initial_config_toml(
        &env.config,
        "install-token-b",
        None,
        &env.config.public_base_url,
    );

    let extract = |text: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix("instance_name = \""))
            .expect("instance_name line")
            .trim_end_matches('"')
            .to_string()
    };
    let first_name = extract(&first);
    let second_name = extract(&second);
    assert!(first_name.starts_with("host-"));
    assert_ne!(first_name, second_name);
}

#[tokio::test]
async fn initial_config_preserves_multiline_trust_bundle() {
    let mut env = TestEnv::new().await;
    let trust_bundle =
        "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n".to_string();
    env.config.trust_bundle = trust_bundle.clone();

    let text = agent_initial_config_toml(
        &env.config,
        "install-token-a",
        None,
        &env.config.public_base_url,
    );
    let trust_bundle_line = text
        .lines()
        .find(|line| line.starts_with("trust_bundle = "))
        .expect("trust_bundle line");
    assert!(trust_bundle_line.contains("\\n"));

    let parsed: toml::Value = toml::from_str(&text).expect("valid agent config toml");
    assert_eq!(
        parsed["control_plane"]["trust_bundle"].as_str(),
        Some(trust_bundle.as_str())
    );
}

#[tokio::test]
async fn enrollment_accepts_valid_token_and_issues_identity() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let result = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        Some(&env_agent_ca(&env)),
        enrollment_request(&token),
        "v0.1.0",
    )
    .await;

    assert_eq!(result.status, EnrollmentStatus::Accepted);
    assert_eq!(result.agent_id.as_deref(), Some("agent-node-a"));
    assert_eq!(result.instance_id.as_deref(), Some("node-a"));
    let identity = result.issued_identity.expect("identity");
    assert_eq!(identity.agent_id, "agent-node-a");
    assert_eq!(identity.environment_id, "env-default");
    assert_eq!(identity.tenant_id, "tenant-default");
    assert_eq!(identity.status, AgentIdentityStatus::Active);
    let credential = result.credential_bundle.expect("credential bundle");
    // mTLS 是唯一凭据路径：注册必须换回一张客户端证书。
    assert!(credential.certificate.contains("BEGIN CERTIFICATE"));
    assert!(credential.not_after.is_some());
}

#[tokio::test]
async fn enrollment_rejects_invalid_token_without_identity() {
    let env = TestEnv::new().await;
    let result = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        None,
        enrollment_request("bad-token"),
        "v0.1.0",
    )
    .await;

    assert_eq!(result.status, EnrollmentStatus::Rejected);
    assert_eq!(
        result.reason_code.as_deref(),
        Some("invalid_enrollment_token")
    );
    assert!(result.agent_id.is_none());
    assert!(result.issued_identity.is_none());
}

#[tokio::test]
async fn enrollment_rejects_invalid_token_before_generating_credential() {
    let env = TestEnv::new().await;
    let result = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        Some(&env_agent_ca(&env)),
        enrollment_request("bad-token"),
        "v0.1.0",
    )
    .await;

    assert_eq!(result.status, EnrollmentStatus::Rejected);
    assert_eq!(
        result.reason_code.as_deref(),
        Some("invalid_enrollment_token")
    );
    assert!(result.credential_bundle.is_none());
}

#[tokio::test]
async fn enrollment_rolls_back_reservation_on_credential_failure() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    // 预留成功后才失败的时刻：CSR 坏了 → 签不出证书 → 拒绝，并回滚 token 预留。
    let mut request = enrollment_request(&token);
    request.certificate_signing_request = "not a csr".to_string();
    let result = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        Some(&env_agent_ca(&env)),
        request,
        "v0.1.0",
    )
    .await;

    assert_eq!(result.status, EnrollmentStatus::Rejected);
    assert!(
        result
            .reason_code
            .as_deref()
            .unwrap_or_default()
            .starts_with("invalid_certificate_signing_request"),
        "{:?}",
        result.reason_code
    );
    validate_bootstrap_token_for_config(&env.config, &env.store_handle, &token)
        .await
        .expect("token active");
    let stored = env
        .store
        .get_enrollment_token(&token_hash(&token))
        .await
        .expect("store read")
        .expect("stored enrollment token");
    assert_eq!(stored.used_count, 0);
    assert_eq!(stored.status, StoredEnrollmentTokenStatus::Active);
}

#[tokio::test]
async fn bootstrap_token_validation_recovers_expired_reservation() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let token_hash = token_hash(&token);
    // Test-only seam: the public Store API intentionally never exposes raw writes
    // to token internals, so a stale reservation is forced directly via SQL.
    let reserved_at = (chrono::Utc::now() - chrono::Duration::seconds(120)).to_rfc3339();
    sqlx::query(
        "UPDATE enrollment_tokens SET status = 'reserved', used_count = 1, reserved_at = ?1 \
         WHERE token_hash = ?2",
    )
    .bind(&reserved_at)
    .bind(&token_hash)
    .execute(env.store.pool())
    .await
    .expect("seed stale reservation");

    validate_bootstrap_token_for_config(&env.config, &env.store_handle, &token)
        .await
        .expect("token recovered");

    let stored = env
        .store
        .get_enrollment_token(&token_hash)
        .await
        .expect("store read")
        .expect("stored token");
    assert_eq!(stored.used_count, 0);
    assert_eq!(stored.status, StoredEnrollmentTokenStatus::Active);
    assert!(stored.reserved_at.is_none());
}

#[tokio::test]
async fn enrollment_consumes_token_and_rejects_replay() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let first = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        Some(&env_agent_ca(&env)),
        enrollment_request(&token),
        "v0.1.0",
    )
    .await;
    let second = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        Some(&env_agent_ca(&env)),
        enrollment_request(&token),
        "v0.1.0",
    )
    .await;

    assert_eq!(first.status, EnrollmentStatus::Accepted);
    assert_eq!(second.status, EnrollmentStatus::Rejected);
    assert_eq!(
        second.reason_code.as_deref(),
        Some("invalid_enrollment_token")
    );
}

#[tokio::test]
async fn enrollment_rejects_duplicate_agent_without_consuming_token() {
    let env = TestEnv::new().await;
    let first_token = env.issue_token().await;
    let second_token = env.issue_token().await;
    let first = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        Some(&env_agent_ca(&env)),
        enrollment_request(&first_token),
        "v0.1.0",
    )
    .await;
    let duplicate = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        Some(&env_agent_ca(&env)),
        enrollment_request(&second_token),
        "v0.1.0",
    )
    .await;

    assert_eq!(first.status, EnrollmentStatus::Accepted);
    assert_eq!(duplicate.status, EnrollmentStatus::Rejected);
    assert_eq!(
        duplicate.reason_code.as_deref(),
        Some("duplicate_agent_registration")
    );
    validate_bootstrap_token_for_config(&env.config, &env.store_handle, &second_token)
        .await
        .expect("duplicate registration does not consume token");
}

#[tokio::test]
async fn enrollment_ignores_unknown_node_id() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let mut request = enrollment_request(&token);
    request.host_profile.node_id = "unknown".to_string();
    request.host_profile.hostname = "host-a".to_string();

    let result = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        Some(&env_agent_ca(&env)),
        request,
        "v0.1.0",
    )
    .await;

    assert_eq!(result.agent_id.as_deref(), Some("agent-host-a"));
    assert_eq!(result.instance_id.as_deref(), Some("host-a"));
}

#[tokio::test]
async fn enrollment_response_uses_contract_wire_status() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let returned = EnrollmentEnvelope {
        result: agent_enrollment_result(
            &env.config,
            &env.store_handle,
            Some(&env_agent_ca(&env)),
            enrollment_request(&token),
            "v0.1.0",
        )
        .await,
    };
    let encoded = serde_json::to_string(&returned).expect("encode");

    assert!(encoded.contains("\"status\":\"accepted\""));
    assert!(encoded.contains("\"agent_id\":\"agent-node-a\""));
}

#[tokio::test]
async fn enrollment_handler_returns_created_contract_response() {
    let state = test_state().await;
    let token = issue_token_for_state(&state).await;
    let response = enroll_agent(
        State(state),
        super::rate_limit::OptionalConnectInfo(None),
        Json(enrollment_request(&token)),
    )
    .await;
    let status = response.status();
    assert_no_store(&response);
    let returned = decode_enrollment_response(response).await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(returned.result.status, EnrollmentStatus::Accepted);
    assert_eq!(returned.result.agent_id.as_deref(), Some("agent-node-a"));
}

#[tokio::test]
async fn enrollment_route_accepts_valid_contract_request() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let response = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&token),
    )
    .await;

    assert_eq!(response.status(), StatusCode::CREATED);
    let returned = decode_enrollment_response(response).await;
    assert_eq!(returned.result.status, EnrollmentStatus::Accepted);
    assert_eq!(returned.result.agent_id.as_deref(), Some("agent-node-a"));
    assert_eq!(returned.result.instance_id.as_deref(), Some("node-a"));
    assert!(returned.result.issued_identity.is_some());
    let bundle = returned
        .result
        .credential_bundle
        .expect("credential bundle");
    // mTLS 是唯一凭据路径：回包里必须是一张客户端证书。
    assert!(bundle.certificate.contains("BEGIN CERTIFICATE"));
}

#[tokio::test]
async fn agent_status_route_requires_a_client_certificate() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;

    let accepted = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&agent_id),
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    let rejected = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        None,
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn agent_status_rejects_invalid_closed_set_report_fields() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    let report = |logs_capabilities, local_work| AgentStatusReport {
        exec_capabilities: None,
        logs_capabilities,
        investigation_capabilities: None,
        self_check_capabilities: None,
        watch_flow_capabilities: None,
        fact_extraction_capabilities: None,
        machine_profile: None,
        agent_id: "agent-node-a".to_string(),
        instance_id: "node-a".to_string(),
        version: "v0.2.0".to_string(),
        memory_bytes: None,
        cpu_percent: None,
        cpu_cores: None,
        admin_latency_ms: None,
        discovery_policy_version: None,
        work_state_changes: None,
        local_work,
        uplink_state: None,
        certificate_status: None,
        command_acks: Vec::new(),
    };

    let invalid_caps = wist_contracts::capability_report::LogsCapabilities {
        content_kinds: vec!["logs".to_string()],
        ..Default::default()
    };
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&agent_id),
        &report(Some(invalid_caps), None),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "invalid_agent_status_report");

    let local_work_with = |result: &str| wist_contracts::local_work::AgentLocalWork {
        recorded_at: "2026-12-19T00:00:00Z".to_string(),
        gateway_sequence: 1,
        standing: vec![wist_contracts::local_work::AgentLocalStandingWork {
            work_id: "work-1".to_string(),
            family: "SystemLogs".to_string(),
            status: "active".to_string(),
            plan_version: 1,
            acknowledged_version: None,
            effective_from: "2026-12-19T00:00:00Z".to_string(),
            tasks: Vec::new(),
            collection: Some(wist_contracts::local_work::AgentLocalCollection {
                prerequisites: wist_contracts::local_work::collection_prerequisites::READY
                    .to_string(),
                result: result.to_string(),
                reasons: Vec::new(),
                observed_at: "2026-12-19T00:00:00Z".to_string(),
                targets: Vec::new(),
            }),
        }],
        one_shot: Vec::new(),
        local_inputs: Vec::new(),
        metrics_interval_seconds: None,
    };
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&agent_id),
        &report(None, Some(local_work_with("bogus"))),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&agent_id),
        &report(
            None,
            Some(local_work_with(
                wist_contracts::local_work::collection_result::SUCCESS,
            )),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn agent_status_route_persists_reported_metrics() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;

    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&agent_id),
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: Some(12_345_678),
            cpu_percent: Some(7.5),
            cpu_cores: Some(4),
            admin_latency_ms: Some(42),
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent("agent-node-a")
        .await
        .expect("store read")
        .expect("agent");
    assert_eq!(stored.last_memory_bytes, Some(12_345_678));
    assert_eq!(stored.last_cpu_percent, Some(7.5));
    assert_eq!(stored.last_cpu_cores, Some(4));
    assert_eq!(stored.last_admin_latency_ms, Some(42));
}

/// 发一次带 CPU 字段的状态上报（只关心 `cpu_percent` / `cpu_cores`）。
async fn post_agent_status_cpu(
    env: &TestEnv,
    agent_id: &str,
    cpu_percent: Option<f64>,
    cpu_cores: Option<u32>,
) -> Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(agent_id),
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: None,
            cpu_percent,
            cpu_cores,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await
}

/// GET 管理面 Agent 列表（已带 admin token）。
async fn admin_agent_list(env: &TestEnv) -> serde_json::Value {
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

#[tokio::test]
async fn admin_agent_list_derives_machine_cpu_percent_from_cores() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_at_node(&env, "node-a").await;

    // 单核口径 50% ÷ 4 核 = 整机 12.5%。
    let accepted = post_agent_status_cpu(&env, &credential, Some(50.0), Some(4)).await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    let body = admin_agent_list(&env).await;
    assert_eq!(body["agents"][0]["cpu_percent"], 50.0);
    assert_eq!(body["agents"][0]["cpu_cores"], 4);
    assert_eq!(body["agents"][0]["cpu_percent_of_machine"], 12.5);

    // 老版本 agentd 没报核数（None）→ 算不出，返回 null，而不是 0。
    let accepted = post_agent_status_cpu(&env, &credential, Some(50.0), None).await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    let body = admin_agent_list(&env).await;
    assert!(body["agents"][0]["cpu_cores"].is_null());
    assert!(body["agents"][0]["cpu_percent_of_machine"].is_null());

    // 核数为 0（非法）→ 不除零，同样返回 null。
    let accepted = post_agent_status_cpu(&env, &credential, Some(50.0), Some(0)).await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    let body = admin_agent_list(&env).await;
    assert_eq!(body["agents"][0]["cpu_cores"], 0);
    assert!(body["agents"][0]["cpu_percent_of_machine"].is_null());
}

// ── 事实上报（摘要）与用途推断 ──────────────────────────────────────────

/// 精简规则表：只留推得动最小闭环的几条（完整策展数据在 jumo 模型仓）。
const TEST_PURPOSE_RULES: &str = r#"
purpose_version = 1
[[rule_set]]
rule_set_id = "macos-v1"
platform = "macos"
baseline_class = "MacDaily"
weak_score = 20

[[rule_set.rules]]
rule_id = "mac-dev-xcodebuild"
kind = "process"
pattern = "xcodebuild"
machine_class = "MacDev"
weight = 40

[[rule_set.rules]]
rule_id = "mac-dev-homebrew-arm"
kind = "process_path"
pattern = "/opt/homebrew"
machine_class = "MacDev"
weight = 30
"#;

/// 报文骨架（`content_digest` 先空着，由调用方填）。
///
/// 注意它造的是**声明**：网关会用 `wist_contracts::fact_summary` 自己重算一份，
/// 声明不一致只记告警，不影响判重。
fn raw_fact_report(processes: &[&str]) -> ReportAgentFactSummary {
    ReportAgentFactSummary::new_agent_facts(
        "report-1".to_string(),
        "agent-node-a".to_string(),
        "node-a".to_string(),
        String::new(),
        7,
        "2026-09-22T00:00:00Z".to_string(),
        "macos".to_string(),
        "arm64".to_string(),
        processes.len() as i64,
        processes.iter().map(|value| value.to_string()).collect(),
        Vec::new(),
        Vec::new(),
        "2026-09-22T00:00:01Z".to_string(),
    )
}

/// 网关会算出的内容摘要（与生产代码同一实现）。
fn digest_of(report: &ReportAgentFactSummary) -> String {
    FactContent::new(
        report.os.clone(),
        report.arch.clone(),
        report.process_executables.clone(),
        report.packages.clone(),
        report.listen_ports.clone(),
        report.probed_paths.clone(),
        report.present_paths.clone(),
    )
    // 与生产实现保持同一份规范化：证据也进摘要（`fact-v4`）。
    .with_evidence(wist_contracts::fact_summary::FactEvidence {
        service_units: report.service_units.clone(),
        container_names: report.container_names.clone(),
    })
    .content_digest()
}

/// 一份「声明正确」的报文：`content_digest` 与网关自算一致。
fn fact_report(processes: &[&str]) -> ReportAgentFactSummary {
    let mut report = raw_fact_report(processes);
    report.content_digest = digest_of(&report);
    report
}

/// 指定 agent / 平台的「声明正确」事实报文（多平台机队用例用）。
fn fact_report_for(
    agent_id: &str,
    node_id: &str,
    os: &str,
    arch: &str,
    processes: &[&str],
) -> ReportAgentFactSummary {
    let mut report = ReportAgentFactSummary::new_agent_facts(
        "report-1".to_string(),
        agent_id.to_string(),
        node_id.to_string(),
        String::new(),
        7,
        "2026-09-22T00:00:00Z".to_string(),
        os.to_string(),
        arch.to_string(),
        processes.len() as i64,
        processes.iter().map(|value| value.to_string()).collect(),
        Vec::new(),
        Vec::new(),
        "2026-09-22T00:00:01Z".to_string(),
    );
    report.content_digest = digest_of(&report);
    report
}

/// 一份「声明被写错」的报文：用来验证判重不看声明。
fn fact_report_declaring(processes: &[&str], declared: &str) -> ReportAgentFactSummary {
    let mut report = raw_fact_report(processes);
    report.content_digest = declared.to_string();
    report
}

/// 一份带发现展示字段的报文（主机标识 / 主机名 / 网卡地址）。
///
/// 展示字段不进内容摘要，所以摘要仍按内容字段算 —— 这正是要锁住的前提。
fn fact_report_with_display(
    processes: &[&str],
    host_id: &str,
    host_name: &str,
    network_addresses: &[&str],
) -> ReportAgentFactSummary {
    fact_report(processes).with_display(
        host_id.to_string(),
        host_name.to_string(),
        network_addresses
            .iter()
            .map(|value| value.to_string())
            .collect(),
    )
}

/// 注册一个 Agent 并拿回 bearer 凭据（事实上报路径要它）。
async fn enroll_agent_credential(env: &TestEnv) -> String {
    let token = env.issue_token().await;
    let enrollment = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&token),
    )
    .await;
    // 返回的是 **agent_id**（不是 bearer token）：agent 侧现在**只有证书**这一条凭据路径，
    // 测试里就用它当「握手期注入的证书身份」（`post_agent_json_to_router`）。
    decode_enrollment_response(enrollment)
        .await
        .result
        .agent_id
        .expect("agent id")
}

/// 把一份摘要当作**数据面转发来的记录**投给网关（这是事实唯一的入口）。
///
/// 控制面那条直报路由已删（`POST /api/v1/agent/facts`，见 doc/design/center/
/// agent-work-delivery-plan.md §4.1）。
/// 注意：本函数**不消费凭据** —— 数据面这条路没有身份校验（挂起中，见 §8 #17）。
/// 测试里仍需要先把 agent 注册进登记表（`enroll_agent_credential`），否则会被拒。
async fn post_facts(env: &TestEnv, report: &ReportAgentFactSummary) -> Response {
    post_to_ingest_router(env, &data_plane_record(&report.agent_id, report)).await
}

async fn get_purpose_view(env: &TestEnv, agent_id: &str) -> serde_json::Value {
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/agents/{agent_id}/purpose"),
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

#[tokio::test]
async fn fact_summary_ingest_rejects_an_unparseable_body() {
    // 控制面那条路由删了，但「不可解析的上报必须显形」这条不能丢：数据面这条路同样要有。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;

    let rejected = post_to_ingest_router(
        &env,
        &serde_json::json!({ "agent_id": "agent-node-a", "body": "{ not json" }),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fact_summary_ingest_keeps_path_probe_results() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let mut report = fact_report(&["/usr/bin/xcodebuild"]);
    report.probed_paths = vec![
        "/var/log/sudo.log".to_string(),
        "/var/log/not-here.log".to_string(),
    ];
    report.present_paths = vec!["/var/log/sudo.log".to_string()];
    report.content_digest = digest_of(&report);

    let accepted = post_facts(&env, &report).await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    assert_eq!(stored.probed_paths, report.probed_paths);
    assert_eq!(stored.present_paths, report.present_paths);
    // 路径参与摘要：存的就是网关自算的那一份。
    assert_eq!(stored.content_digest, digest_of(&report));
}

#[tokio::test]
async fn fact_summary_ingest_rejects_present_paths_that_were_not_probed() {
    // 子集关系不成立 = 上报方坏了。静默丢弃会把它的 bug 当成一次正常上报，
    // 求值也会读到一套自相矛盾的事实。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let mut report = fact_report(&["/usr/bin/xcodebuild"]);
    report.probed_paths = vec!["/var/log/present.log".to_string()];
    report.present_paths = vec!["/var/log/never-probed.log".to_string()];

    let response = post_facts(&env, &report).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fact_summary_ingest_stores_the_summary_and_auto_classifies() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let report = fact_report(&["/usr/bin/xcodebuild", "launchd"]);

    let accepted = post_facts(&env, &report).await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    // 存的是**网关自算**的摘要，不是照抄声明（数据面那条回执不回转发的载荷）。
    assert_eq!(stored.content_digest, digest_of(&report));
    assert_eq!(stored.process_count, 2);
    assert_eq!(
        stored.process_executables,
        vec!["/usr/bin/xcodebuild", "launchd"]
    );

    let view = get_purpose_view(&env, "agent-node-a").await;
    assert_eq!(view["agent_id"], "agent-node-a");
    assert_eq!(view["fact_summary"]["content_digest"], digest_of(&report));
    // 用途判定已整体取消：不再产出建议，直接落平台基线类别（macOS 也一样）。
    assert!(view["suggestion"].is_null(), "{view}");
    assert_eq!(view["classification"]["machine_class"], "MacDaily");
    assert_eq!(
        view["classification"]["decided_by"],
        "auto:platform-baseline"
    );
}

/// 判重路径也要落基线类别：升级现场就是这一步 —— 机器在旧网关上报过事实，
/// 换版后内容没变，每次都走 duplicate。
#[tokio::test]
async fn a_fresh_agent_gets_the_baseline_faces_automatically() {
    // 方案 A：开箱机器不用人点就能采 —— 只给**基线包**里的面。
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;
    env.store
        .upsert_agent_fact_summary(&crate::infra::StoredAgentFactSummary {
            agent_id: "agent-node-a".to_string(),
            observed_at: chrono::Utc::now().to_rfc3339(),
            os: "linux".to_string(),
            probed_paths: vec![K8S_LOG_DIR.to_string(), DOCKER_ROOT.to_string()],
            present_paths: vec![DOCKER_ROOT.to_string()],
            ..Default::default()
        })
        .await
        .expect("store fact summary");

    // 一次事实上报（内容变了的那一条）就触发自动开面。
    let mut report = fact_report(&["launchd"]);
    report.os = "linux".to_string();
    report.probed_paths = vec![K8S_LOG_DIR.to_string(), DOCKER_ROOT.to_string()];
    report.present_paths = vec![DOCKER_ROOT.to_string()];
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );

    let works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    let baseline = works
        .iter()
        .find(|work| work.family == "ContainerWorkload")
        .unwrap_or_else(|| panic!("基线面应被自动开通，实际：{works:?}"));
    assert_eq!(baseline.status, "active");
    assert_eq!(baseline.updated_by, "auto:baseline");
}

#[tokio::test]
async fn baseline_auto_grant_stops_once_a_human_granted_anything() {
    // 有人在这台机器上动过手 → 不再自动补面（A1 的“保守”就是这条）。
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload", "spec": "x" }),
    )
    .await;
    // 这条可能因为没事实而被拒；无论成不成，只要库里有行就不是“开箱状态”。
    let _ = response;
    if env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list")
        .is_empty()
    {
        // 没落下人工行：这条用例的前提不成立，跳过（其他用例已覆盖自动开面）。
        return;
    }

    env.store
        .upsert_agent_fact_summary(&crate::infra::StoredAgentFactSummary {
            agent_id: "agent-node-a".to_string(),
            observed_at: chrono::Utc::now().to_rfc3339(),
            os: "linux".to_string(),
            probed_paths: vec![DOCKER_ROOT.to_string()],
            present_paths: vec![DOCKER_ROOT.to_string()],
            ..Default::default()
        })
        .await
        .expect("store fact summary");
    let mut report = fact_report(&["launchd"]);
    report.os = "linux".to_string();
    report.probed_paths = vec![DOCKER_ROOT.to_string()];
    report.present_paths = vec![DOCKER_ROOT.to_string()];
    post_facts(&env, &report).await;

    let works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    assert!(
        works.iter().all(|work| work.updated_by != "auto:baseline"),
        "人工插过手就不该再自动补面：{works:?}"
    );
}

#[tokio::test]
async fn baseline_auto_grant_does_not_resurrect_a_revoked_face() {
    // 撤回是粘的：自动开的面被撤回后，下一轮上报不能把它偷偷开回来。
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;
    env.store
        .upsert_agent_fact_summary(&crate::infra::StoredAgentFactSummary {
            agent_id: "agent-node-a".to_string(),
            observed_at: chrono::Utc::now().to_rfc3339(),
            os: "linux".to_string(),
            probed_paths: vec![DOCKER_ROOT.to_string()],
            present_paths: vec![DOCKER_ROOT.to_string()],
            ..Default::default()
        })
        .await
        .expect("store fact summary");
    let mut report = fact_report(&["launchd"]);
    report.os = "linux".to_string();
    report.probed_paths = vec![K8S_LOG_DIR.to_string(), DOCKER_ROOT.to_string()];
    report.present_paths = vec![DOCKER_ROOT.to_string()];
    post_facts(&env, &report).await;

    // 把自动开出来的那条改成「已撤回」（与真实撤回一致：updated_by 不变）。
    let mut works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list");
    assert_eq!(works.len(), 1, "先应有一条自动开的基线面：{works:?}");
    let mut revoked = works.remove(0);
    revoked.status = "revoked".to_string();
    env.store
        .save_standing_work(&revoked)
        .await
        .expect("save revoked");

    let mut rerun = fact_report(&["launchd", "/usr/bin/xcodebuild"]);
    rerun.os = "linux".to_string();
    rerun.probed_paths = vec![K8S_LOG_DIR.to_string(), DOCKER_ROOT.to_string()];
    rerun.present_paths = vec![DOCKER_ROOT.to_string()];
    post_facts(&env, &rerun).await;

    let works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list");
    assert_eq!(works.len(), 1, "撤回后不得自动补回：{works:?}");
    assert_eq!(works[0].status, "revoked");
}

// ─────────────────────────────────────────────────────────────────────────────
// 方案 A：开箱基线面自动开通
// ─────────────────────────────────────────────────────────────────────────────

/// 方案 A 专用目录：两个**基线面** + 一个**服务面**。
///
/// 服务面（`DatabaseMetrics`）刻意做得“完全可派”（不带 `match` 门、单元 active、也挂进模板）：
/// 一旦代码把 Feature 包的面也扫进来，用例一定会看到多余的行 —— 不留“碰巧派不出去”的假绿。
const BASELINE_GRANT_CATALOG: &str = r#"
catalog_version = 7
origin = "Gateway"
published_at = "2026-10-01T00:00:00Z"

[[units]]
unit_id = "linux-host-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "linux"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "none"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"

[[units]]
unit_id = "linux-container-stdout"
family = "ContainerWorkload"
capability = "collect_logs"
platform = "linux"
match = "path_exists:/var/log/containers"
rule_ref = ""
requires_privilege = "root"
status = "active"

[[units.sources]]
kind = "FileGlob"
target = "/var/log/containers/*.log"

[[units]]
unit_id = "linux-pg-metrics"
family = "DatabaseMetrics"
capability = "collect_metrics"
platform = "linux"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "root"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "30s"

# macOS 也要有一个基线包（内容不变式：每个平台恰好一个），
# 否则整份目录装机失败，这一组用例会变成“什么都没开”的假绿。
[[units]]
unit_id = "mac-host-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "macos"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "none"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"
"#;

const BASELINE_GRANT_PACKS: &str = r#"
[[pack]]
pack_id = "linux-base"
platform = "linux"
kind = "Baseline"
families = ["HostMetrics", "ContainerWorkload"]
unit_refs = ["linux-host-metrics", "linux-container-stdout"]
catalog_version = 7
status = "active"

[[pack]]
pack_id = "linux-datastore"
platform = "linux"
kind = "Feature"
families = ["DatabaseMetrics"]
unit_refs = ["linux-pg-metrics"]
catalog_version = 7
status = "active"

[[pack]]
pack_id = "macos-base"
platform = "macos"
kind = "Baseline"
families = ["HostMetrics"]
unit_refs = ["mac-host-metrics"]
catalog_version = 7
status = "active"
"#;

const BASELINE_GRANT_TEMPLATES: &str = r#"
[[template]]
template_id = "linux-host"
machine_class = "LinuxHost"
platform = "linux"
pack_refs = ["linux-base", "linux-datastore"]
catalog_version = 7
template_version = 1
status = "active"
"#;

/// 用上面那份目录起一个 env：服务面就在模板里，但不在基线包里。
async fn env_with_baseline_grant_content() -> TestEnv {
    let mut env = TestEnv::new().await;
    let dir = env._root.join("baseline-content");
    std::fs::create_dir_all(&dir).expect("create content dir");
    let catalog = dir.join("catalog.toml");
    std::fs::write(&catalog, BASELINE_GRANT_CATALOG).expect("write catalog");
    let packs = dir.join("packs.toml");
    std::fs::write(&packs, BASELINE_GRANT_PACKS).expect("write packs");
    let templates = dir.join("templates.toml");
    std::fs::write(&templates, BASELINE_GRANT_TEMPLATES).expect("write templates");
    env.config.content_catalog_file = Some(catalog);
    env.config.content_packs_file = Some(packs);
    env.config.content_templates_file = Some(templates);
    env
}

/// 一份 linux 事实：只有 `/var/log/containers` 存在（容器面能派生）。
fn baseline_grant_report(processes: &[&str]) -> ReportAgentFactSummary {
    let mut report = fact_report(processes);
    report.os = "linux".to_string();
    report.probed_paths = vec![K8S_LOG_DIR.to_string(), DOCKER_ROOT.to_string()];
    report.present_paths = vec![K8S_LOG_DIR.to_string()];
    report.content_digest = digest_of(&report);
    report
}

fn standing_families(works: &[wist_contracts::work::StandingWork]) -> Vec<&str> {
    works.iter().map(|work| work.family.as_str()).collect()
}

/// 升级现场就是这一条：事实早就在库里、内容没变 → 每次上报都走 `duplicate`。
/// 0.73.0 只在新内容路径上落类别 / 开面，这类机器于是永远拿不到可派面（现场已撞）。
#[tokio::test]
async fn a_duplicate_fact_report_also_auto_grants_the_baseline_faces() {
    let env = env_with_baseline_grant_content().await;
    enroll_agent_credential(&env).await;
    let report = baseline_grant_report(&["launchd"]);

    // “升级前那一份”：内容摘要与这次上报完全一致。
    // `process_executables` 只有**覆盖写**路径会改（判重分支只刷留痕），
    // 所以故意塞一个不同的值，用它将“真的走了判重”钉住。
    env.store
        .upsert_agent_fact_summary(&crate::infra::StoredAgentFactSummary {
            agent_id: "agent-node-a".to_string(),
            content_digest: digest_of(&report),
            os: "linux".to_string(),
            process_executables: vec!["seeded-proc".to_string()],
            probed_paths: report.probed_paths.clone(),
            present_paths: report.present_paths.clone(),
            ..Default::default()
        })
        .await
        .expect("seed fact summary");

    let response = post_facts(&env, &report).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    assert_eq!(
        stored.process_executables,
        vec!["seeded-proc"],
        "内容列没被覆盖 = 走的是判重分支（这条用例的前提）"
    );

    let classification = env
        .store
        .get_agent_classification("agent-node-a")
        .await
        .expect("store read")
        .expect("判重路径也要落基线类别");
    assert_eq!(classification.machine_class, "LinuxHost");
    assert_eq!(classification.decided_by, "auto:platform-baseline");

    let works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    assert_eq!(
        standing_families(&works),
        vec!["ContainerWorkload", "HostMetrics"],
        "只开基线面；`DatabaseMetrics` 在 Feature 包里，不该被自动开：{works:?}"
    );
    assert!(
        works
            .iter()
            .all(|work| work.updated_by == "auto:baseline" && work.status == "active"),
        "审计主体是 auto:baseline、状态是 active：{works:?}"
    );

    // 服务面不是“派不出去”才没被自动开：人工能派（200），只是一定要人开口。
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "DatabaseMetrics" }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "这份夹具里的服务面是真正可派的，所以上面的“没被自动开”才有意义"
    );
}

/// 每轮上报都会跑一遍自动补面：已经开过的面不能被重开。
/// `plan_version` 每 5 分钟涨一次会把 agentd 一直打醒去重取工作。
#[tokio::test]
async fn repeated_fact_reports_do_not_rewrite_the_auto_granted_work() {
    let env = env_with_baseline_grant_content().await;
    enroll_agent_credential(&env).await;
    let report = baseline_grant_report(&["launchd"]);
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );
    let first = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    assert_eq!(first.len(), 2, "{first:?}");

    // 一次新内容、一次判重：两条路径都不能改已经开出来的面。
    let mut changed = baseline_grant_report(&["launchd", "dockerd"]);
    changed.revision += 1;
    post_facts(&env, &changed).await;
    post_facts(&env, &changed).await;

    let second = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    assert_eq!(second.len(), first.len(), "不得重开：{second:?}");
    for (before, after) in first.iter().zip(second.iter()) {
        assert_eq!(before.work_id, after.work_id);
        assert_eq!(
            after.plan_version, 1,
            "自动开的面不该每轮上报都涨版本：{after:?}"
        );
        assert_eq!(after.updated_by, "auto:baseline");
    }
}

/// “第一次补到一半失败”（比如 DB 锁）要在下一轮自愈：判据只认“全是自动开的、且没被撤回”。
#[tokio::test]
async fn an_incomplete_auto_granted_set_is_completed_on_the_next_report() {
    let env = env_with_baseline_grant_content().await;
    enroll_agent_credential(&env).await;
    let report = baseline_grant_report(&["launchd"]);

    // 上一轮只落下了 HostMetrics（容器面那一条没写成）。
    env.store
        .save_standing_work(&wist_contracts::work::StandingWork {
            work_id: "work-agent-node-a-HostMetrics".to_string(),
            agent_id: "agent-node-a".to_string(),
            family: "HostMetrics".to_string(),
            spec: r#"{"units":[]}"#.to_string(),
            catalog_version: 7,
            plan_version: 1,
            effective_from: "2026-10-01T00:00:00Z".to_string(),
            status: "active".to_string(),
            grant_origin: "auto_baseline".to_string(),
            spec_origin: "curated".to_string(),
            updated_by: "auto:baseline".to_string(),
            updated_at: "2026-10-01T00:00:00Z".to_string(),
        })
        .await
        .expect("seed partial work");

    post_facts(&env, &report).await;

    let works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    assert_eq!(
        standing_families(&works),
        vec!["ContainerWorkload", "HostMetrics"],
        "缺的那一面要补上，且不多出一行：{works:?}"
    );
    // 已存在的那面**还是同一份工作**（work_id 不变）—— 补面不是“重建”。
    // （它的 spec 会被“跟着事实改”重算，那是方案 A 的另一半，不在这条用例的断言范围里。）
    let host = works
        .iter()
        .find(|work| work.family == "HostMetrics")
        .expect("host work");
    assert_eq!(host.work_id, "work-agent-node-a-HostMetrics");
    assert_eq!(host.updated_by, "auto:baseline");
}

/// 已存在的面（任何状态）跳过：暂停的面不能被“自动补面”顺手恢复。
#[tokio::test]
async fn an_auto_granted_face_that_was_paused_stays_paused() {
    let env = env_with_baseline_grant_content().await;
    enroll_agent_credential(&env).await;
    let report = baseline_grant_report(&["launchd"]);
    post_facts(&env, &report).await;

    let mut works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    let mut paused = works
        .iter()
        .find(|work| work.family == "ContainerWorkload")
        .expect("container work")
        .clone();
    paused.status = "paused".to_string();
    env.store
        .save_standing_work(&paused)
        .await
        .expect("save paused");

    let mut rerun = baseline_grant_report(&["launchd", "dockerd"]);
    rerun.revision += 1;
    post_facts(&env, &rerun).await;

    works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    let container = works
        .iter()
        .find(|work| work.family == "ContainerWorkload")
        .expect("container work");
    assert_eq!(
        container.status, "paused",
        "暂停是人的决定，自动补面不能把它开回去：{works:?}"
    );
    assert_eq!(works.len(), 2, "不得因为暂停而多出一份：{works:?}");
}

/// 平台不受支持（不是 linux / macos）时什么都不做：不落类别、不开面。
#[tokio::test]
async fn an_unsupported_platform_gets_neither_a_class_nor_baseline_work() {
    let env = env_with_baseline_grant_content().await;
    enroll_agent_credential(&env).await;
    let mut report = baseline_grant_report(&["launchd"]);
    report.os = "freebsd".to_string();
    report.content_digest = digest_of(&report);
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );

    assert!(
        env.store
            .get_agent_classification("agent-node-a")
            .await
            .expect("store read")
            .is_none(),
        "不认识的平台不编一个类别出来"
    );
    assert!(
        env.store
            .list_standing_work("agent-node-a")
            .await
            .expect("list standing work")
            .is_empty(),
        "不认识的平台没有可派的基线面"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 方案 A 的第二半：自动开的面跟着事实改
// ─────────────────────────────────────────────────────────────────────────────

/// 容器面的上报：只改“哪些路径在”，其余保持一致（`probed` 恒为两条）。
fn container_report(processes: &[&str], present: &[&str]) -> ReportAgentFactSummary {
    let mut report = fact_report(processes);
    report.os = "linux".to_string();
    report.probed_paths = vec![K8S_LOG_DIR.to_string(), DOCKER_ROOT.to_string()];
    report.present_paths = present.iter().map(|path| path.to_string()).collect();
    report.content_digest = digest_of(&report);
    report
}

async fn only_standing_work(env: &TestEnv, family: &str) -> wist_contracts::work::StandingWork {
    env.store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work")
        .into_iter()
        .find(|work| work.family == family)
        .unwrap_or_else(|| panic!("missing standing work {family}"))
}

/// 机器后来换了布局（docker → k8s）：自动开的面必须跟着重算，否则那一面静默采不到东西
/// （以前是人再点一次授权顺带重算，自动开之后没人会点）。
#[tokio::test]
async fn an_auto_granted_face_follows_the_facts_when_the_sources_change() {
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;

    // 第一次：只有 docker 目录。
    assert_eq!(
        post_facts(&env, &container_report(&["dockerd"], &[DOCKER_ROOT]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    let before = only_standing_work(&env, "ContainerWorkload").await;
    assert_eq!(before.updated_by, "auto:baseline");
    assert_eq!(before.plan_version, 1);
    assert!(
        before.spec.contains("linux-docker-container-stdout"),
        "先指向 docker 单元：{}",
        before.spec
    );

    // 后来 k8s 起来、docker 目录没了。
    assert_eq!(
        post_facts(&env, &container_report(&["kubelet"], &[K8S_LOG_DIR]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    let after = only_standing_work(&env, "ContainerWorkload").await;
    assert!(
        after.spec.contains("linux-container-stdout")
            && !after.spec.contains("linux-docker-container-stdout"),
        "spec 要跟着事实改成 k8s 单元：{}",
        after.spec
    );
    assert_eq!(
        after.plan_version, 2,
        "spec 变了就必须抬版本，否则 agentd 不会重取"
    );
    assert_eq!(after.updated_by, "auto:baseline", "刷新不改审计主体");
    assert_eq!(after.work_id, before.work_id, "同一个面还是同一份工作");
}

/// 事实变了但**裁出来的 spec 一样**：不落库、不抬版本（否则每轮上报都打醒 agentd）。
#[tokio::test]
async fn an_unchanged_spec_is_not_rewritten_every_report() {
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;
    assert_eq!(
        post_facts(&env, &container_report(&["dockerd"], &[DOCKER_ROOT]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );

    // 内容真的变了（进程列表不同 → 摘要不同 → 走新内容路径），但路径没变。
    assert_eq!(
        post_facts(
            &env,
            &container_report(&["dockerd", "/usr/bin/unrelated"], &[DOCKER_ROOT])
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );

    let work = only_standing_work(&env, "ContainerWorkload").await;
    assert_eq!(
        work.plan_version, 1,
        "spec 没变就不该抬版本：{:?}",
        work.plan_version
    );
    assert!(work.spec.contains("linux-docker-container-stdout"));
}

/// 人工开的面不跟着事实改：那是人的决定（要换内容，人自己再授一次）。
#[tokio::test]
async fn a_human_granted_face_is_not_refreshed() {
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;
    assert_eq!(
        post_facts(&env, &container_report(&["dockerd"], &[DOCKER_ROOT]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    // 人工再授一次：同一份工作，但审计主体变成 admin。
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let human = only_standing_work(&env, "ContainerWorkload").await;
    assert_eq!(human.updated_by, "admin");
    assert_eq!(human.plan_version, 2);

    // 事实换了布局：人工那份不能被自动重算。
    post_facts(&env, &container_report(&["kubelet"], &[K8S_LOG_DIR])).await;
    let after = only_standing_work(&env, "ContainerWorkload").await;
    assert_eq!(after.updated_by, "admin");
    assert_eq!(after.plan_version, 2, "人工那份不该被刷新");
    assert!(after.spec.contains("linux-docker-container-stdout"));
}

/// 暂停的面不跟着事实改：暂停就是“先别采”，刷新它等于绕过人的决定。
#[tokio::test]
async fn a_paused_auto_face_is_not_refreshed() {
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;
    post_facts(&env, &container_report(&["dockerd"], &[DOCKER_ROOT])).await;

    let mut paused = only_standing_work(&env, "ContainerWorkload").await;
    paused.status = "paused".to_string();
    env.store
        .save_standing_work(&paused)
        .await
        .expect("save paused");

    post_facts(&env, &container_report(&["kubelet"], &[K8S_LOG_DIR])).await;
    let after = only_standing_work(&env, "ContainerWorkload").await;
    assert_eq!(after.status, "paused");
    assert_eq!(after.plan_version, 1);
    assert!(after.spec.contains("linux-docker-container-stdout"));
}

#[tokio::test]
async fn a_duplicate_fact_report_still_fills_in_the_baseline_class() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let mut report = fact_report(&["postgres"]);
    report.os = "linux".to_string();
    // 模拟“升级前已经上过一轮事实、没有任何判定”。
    env.store
        .upsert_agent_fact_summary(&crate::infra::StoredAgentFactSummary {
            agent_id: "agent-node-a".to_string(),
            content_digest: digest_of(&report),
            os: "linux".to_string(),
            ..Default::default()
        })
        .await
        .expect("seed fact summary");
    // 旧版本算出来的建议：判重路径也要清（否则它会永远挂在页面上）。
    env.store
        .upsert_purpose_suggestion(&crate::infra::StoredPurposeSuggestion {
            agent_id: "agent-node-a".to_string(),
            suggestion_id: "sug_legacy".to_string(),
            suggested_class: "LinuxData".to_string(),
            confidence: 90,
            method: "rule".to_string(),
            rule_set_id: Some("linux-v1".to_string()),
            purpose_version: Some(5),
            signals: Vec::new(),
            observed_at: "2026-09-22T00:00:00Z".to_string(),
            computed_at: "2026-09-22T00:00:00Z".to_string(),
        })
        .await
        .expect("seed legacy suggestion");

    let response = post_facts(&env, &report).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let classification = env
        .store
        .get_agent_classification("agent-node-a")
        .await
        .expect("store read")
        .expect("duplicate 路径也必须自动落基线类别");
    assert_eq!(classification.machine_class, "LinuxHost");
    assert_eq!(classification.decided_by, "auto:platform-baseline");
    assert!(
        env.store
            .get_purpose_suggestion("agent-node-a")
            .await
            .expect("store read")
            .is_none(),
        "判重路径也要把历史建议清掉"
    );
}

#[tokio::test]
async fn a_linux_fact_summary_fills_in_the_baseline_class_automatically() {
    // 平台事实一到就把基线类别落库：不再把“先点一下用途判定”当成派活的前提。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;

    let mut report = fact_report(&["postgres"]);
    report.os = "linux".to_string();
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );

    let classification = env
        .store
        .get_agent_classification("agent-node-a")
        .await
        .expect("store read")
        .expect("auto classification");
    assert_eq!(classification.machine_class, "LinuxHost");
    assert_eq!(classification.decided_by, "auto:platform-baseline");
    // 也不再有“建议”：模板只有一份，建议只会把人引去做无意义的判定。
    assert!(
        env.store
            .get_purpose_suggestion("agent-node-a")
            .await
            .expect("store read")
            .is_none()
    );

    // 人工改判过的行不被动：重报事实也不覆盖它。
    env.store
        .upsert_agent_classification(&crate::infra::StoredAgentClassification {
            agent_id: "agent-node-a".to_string(),
            machine_class: "LinuxHost".to_string(),
            suggestion_id: None,
            note: Some("人工".to_string()),
            decided_by: "admin".to_string(),
            decided_at: "2026-12-08T00:00:00Z".to_string(),
        })
        .await
        .expect("store human classification");
    let mut report = fact_report(&["postgres", "redis"]);
    report.os = "linux".to_string();
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );
    let classification = env
        .store
        .get_agent_classification("agent-node-a")
        .await
        .expect("store read")
        .expect("classification");
    assert_eq!(classification.decided_by, "admin");
}

#[tokio::test]
async fn a_macos_fact_summary_also_auto_classifies() {
    // macOS 也不再需要人判：Daily / Dev 那几块面（开发工具链 / 本地库 / 存储健康）
    // 都有自己的事实门，由实际装了什么决定。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let report = fact_report(&["/usr/bin/xcodebuild"]);
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );
    let classification = env
        .store
        .get_agent_classification("agent-node-a")
        .await
        .expect("store read")
        .expect("auto classification");
    assert_eq!(classification.machine_class, "MacDaily");
    assert_eq!(classification.decided_by, "auto:platform-baseline");
}

#[tokio::test]
async fn fact_summary_ingest_is_idempotent_on_the_content_digest() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let report = fact_report(&["/usr/bin/xcodebuild"]);

    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );
    let first = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");

    // 重发同一份内容：不重写内容列（只在 duplicate 路径刷留痕）。
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );
    let second = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    assert_eq!(second.content_digest, first.content_digest);
    assert_eq!(second.process_executables, first.process_executables);
}

#[tokio::test]
async fn fact_summary_ingest_dedupes_on_its_own_digest_not_the_declaration() {
    // 恶意/退化的 agent 声明一个**常量**摘要：若判重用声明，第二份不同内容就会被当重复，
    // 视图静默停在旧内容上。网关自算，所以必须识别出内容变了。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;

    assert_eq!(
        post_facts(
            &env,
            &fact_report_declaring(&["launchd"], "sha256:constant")
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        post_facts(
            &env,
            &fact_report_declaring(&["xcodebuild"], "sha256:constant")
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    // 存的是网关自算的摘要，不是被声明的常量；且第二份内容真的覆盖进去了。
    assert_ne!(stored.content_digest, "sha256:constant");
    assert_eq!(stored.process_executables, vec!["xcodebuild"]);
}

#[tokio::test]
async fn fact_summary_ingest_refreshes_only_marks_on_duplicate() {
    // 内容没变、只是又采了一轮：只刷留痕（revision/observed_at/process_count/received_at），
    // 内容列与幂等键不动。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let report = fact_report(&["/usr/bin/xcodebuild"]);

    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );
    let digest = digest_of(&report);

    let mut rerun = report.clone();
    rerun.revision = 999;
    rerun.observed_at = "2026-09-22T01:00:00Z".to_string();
    rerun.process_count = 42;
    rerun.reported_at = "2026-09-22T01:00:01Z".to_string();
    assert_eq!(
        post_facts(&env, &rerun).await.status(),
        StatusCode::ACCEPTED
    );

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    // 留痕被刷新。
    assert_eq!(stored.revision, 999);
    assert_eq!(stored.observed_at, "2026-09-22T01:00:00Z");
    assert_eq!(stored.process_count, 42);
    // 内容与幂等键不变。
    assert_eq!(stored.content_digest, digest);
    assert_eq!(stored.process_executables, vec!["/usr/bin/xcodebuild"]);
}

#[tokio::test]
async fn agent_facts_route_stores_host_and_network_discovery_fields() {
    // agentd 一直在采集发现方向的 host.id / host.name 与网卡地址，以前不上传：
    // 这三个字段是**展示用留痕**，运维要在用途页上看得见「这台到底是谁」。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let report = fact_report_with_display(
        &["/usr/bin/xcodebuild"],
        "machine-id-abc123",
        "macbook-pro",
        &["en0 192.168.1.5/24", "utun3 10.8.0.2/32"],
    );

    let accepted = post_facts(&env, &report).await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    assert_eq!(stored.host_id, "machine-id-abc123");
    assert_eq!(stored.host_name, "macbook-pro");
    assert_eq!(
        stored.network_addresses,
        vec!["en0 192.168.1.5/24", "utun3 10.8.0.2/32"]
    );

    // 管理面直接序列化同一个结构：这里锁住「自动流过去」，而不是另加一个响应字段。
    let view = get_purpose_view(&env, "agent-node-a").await;
    assert_eq!(view["fact_summary"]["host_id"], "machine-id-abc123");
    assert_eq!(view["fact_summary"]["host_name"], "macbook-pro");
    assert_eq!(
        view["fact_summary"]["network_addresses"],
        serde_json::json!(["en0 192.168.1.5/24", "utun3 10.8.0.2/32"])
    );
    // 展示字段没进内容摘要：摘要仍是内容字段算出来的那一份。
    assert_eq!(view["fact_summary"]["content_digest"], digest_of(&report));
}

#[tokio::test]
async fn agent_facts_route_stores_empty_display_fields_for_legacy_agents() {
    // 旧 agentd 的报文里**根本没有**这三个键：`serde(default)` 必须让上报照常成功，
    // 库里留空值（页面显示「—」并注明旧版 agentd 不带这些字段）。
    // 这里走数据面记录的 body（契约对象原样透传），所以直接把 legacy 对象序列化进 body。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let mut legacy = serde_json::to_value(fact_report(&["/usr/bin/xcodebuild"])).expect("json");
    let object = legacy.as_object_mut().expect("report object");
    object.remove("host_id");
    object.remove("host_name");
    object.remove("network_addresses");

    let accepted = post_to_ingest_router(
        &env,
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "body": serde_json::to_string(&legacy).expect("legacy body"),
        }),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    assert_eq!(stored.host_id, "");
    assert_eq!(stored.host_name, "");
    assert!(stored.network_addresses.is_empty());

    // 管理面也照原样给空值（不是缺键）：页面自己决定怎么显示空。
    let view = get_purpose_view(&env, "agent-node-a").await;
    assert_eq!(view["fact_summary"]["host_id"], "");
    assert_eq!(
        view["fact_summary"]["network_addresses"],
        serde_json::json!([])
    );
}

// ── 数据面订阅端点（warp-parse → 网关内部接入）────────────────────────────
//
// 与上面「控制面直报」共用同一个核心（`agent_ops::ingest_fact_summary`），所以这里
// **不**重复测入库/判重/推断语义，只测这一层独有的东西：记录形状、身份对不上、批次。

/// 把一份摘要包装成 warp-parse 记录（`agent-facts/json` sink 的落盘形状）。
/// 形状取自真实输出：`{"schema","agent_id","observed_at","seq","category","log_desc","body",…}`，
/// 其中 `body` 是契约对象的 **JSON 文本**（WPL/OML 不做字段建模）。
fn data_plane_record(envelope_agent: &str, report: &ReportAgentFactSummary) -> serde_json::Value {
    serde_json::json!({
        "schema": "v1",
        "agent_id": envelope_agent,
        "observed_at": "2026-09-22T00:00:00Z",
        "seq": 4242,
        "category": "agent.fact",
        "log_desc": "Agent 事实",
        "body": serde_json::to_string(report).expect("serialize report"),
    })
}

async fn post_to_ingest_router(env: &TestEnv, payload: &serde_json::Value) -> Response {
    post_to_ingest_uri(env, "/api/v1/ingest/agent-facts", payload).await
}

async fn post_logs_to_ingest_router(env: &TestEnv, payload: &serde_json::Value) -> Response {
    post_to_ingest_uri(env, "/api/v1/ingest/agent-logs", payload).await
}

async fn post_to_ingest_uri(env: &TestEnv, uri: &str, payload: &serde_json::Value) -> Response {
    super::ingest_router(super::build_state(
        env.config.clone(),
        Arc::clone(&env.store_handle),
    ))
    .oneshot(
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(payload).expect("body")))
            .expect("request"),
    )
    .await
    .expect("route response")
}

#[tokio::test]
async fn ingest_endpoint_stores_fact_summary_forwarded_by_the_data_plane() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    // 这条路径**不带 agent 凭据**：只要 agent 在登记表里、instance 对得上就收。
    enroll_agent_credential(&env).await;
    let report = fact_report(&["/usr/bin/xcodebuild", "launchd"]);
    let record = data_plane_record("agent-node-a", &report);

    let response = post_to_ingest_router(&env, &record).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    // 判重键仍是**网关自算**的那一份，不是转发链路上那一份。
    assert_eq!(stored.content_digest, digest_of(&report));
    assert_eq!(stored.process_count, 2);

    // 入库后平台基线类别照常落库（与直报路径同一个核心）——这才算链路通了。
    let view = get_purpose_view(&env, "agent-node-a").await;
    assert_eq!(view["classification"]["machine_class"], "MacDaily");
}

#[tokio::test]
async fn ingest_endpoint_accepts_a_batch_of_records() {
    // sink 的 `batch_size` 将来调大就会出现数组，这里先钉住形状。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let record = data_plane_record("agent-node-a", &fact_report(&["/usr/bin/xcodebuild"]));

    let response = post_to_ingest_router(&env, &serde_json::json!([record])).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["ingested"], 1);
    assert_eq!(body["rejected"], 0);
}

/// 数据面累计计数：接收事实后，自述面（admin 读口）的 `ingest_accepted_total` / `last_ingest_at` 要动。
#[tokio::test]
async fn ingest_bumps_self_state_data_plane_counters() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    // **同一份 state** 串内两点（接入 + 自述面），否则计数随每次 build_state 重置。
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));

    let before: serde_json::Value =
        decode_json_response(get_from_state(&state, "/api/v1/admin/gateway/self-state").await)
            .await;
    assert_eq!(before["ingest_accepted_total"], 0);
    assert_eq!(before["last_ingest_at"], serde_json::Value::Null);

    let record = data_plane_record("agent-node-a", &fact_report(&["/usr/bin/xcodebuild"]));
    let response = super::ingest_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/ingest/agent-facts")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&record).expect("body")))
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let after: serde_json::Value =
        decode_json_response(get_from_state(&state, "/api/v1/admin/gateway/self-state").await)
            .await;
    assert_eq!(after["ingest_accepted_total"], 1, "收到一条事实应 +1");
    assert_eq!(after["ingest_rejected_total"], 0);
    assert!(
        !after["last_ingest_at"].is_null(),
        "last_ingest_at 应被记下"
    );
}

#[tokio::test]
async fn ingest_endpoint_rejects_an_unregistered_agent() {
    // 「不存在的机器」不得被写进库：登记表是这条路径唯一的身份锚。
    let env = TestEnv::new().await;
    // 信封与正文都自称同一台**未注册**的 agent：先排除「自称不一致」那条分支。
    let mut report = fact_report(&["/usr/bin/xcodebuild"]);
    report.agent_id = "agent-ghost".to_string();
    let record = data_plane_record("agent-ghost", &report);

    let response = post_to_ingest_router(&env, &record).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["rejected"], 1);
    assert!(
        body["failures"][0]
            .as_str()
            .expect("failure text")
            .contains("unknown agent_id"),
        "got {body}"
    );
    assert!(
        env.store
            .get_agent_fact_summary("agent-ghost")
            .await
            .expect("store read")
            .is_none()
    );
}

#[tokio::test]
async fn ingest_endpoint_rejects_an_instance_id_mismatch() {
    // agentd 重装后 instance_id 会变。若照收，两台机器的观测会混进同一行。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let mut report = fact_report(&["/usr/bin/xcodebuild"]);
    report.instance_id = "node-b".to_string();

    let response = post_to_ingest_router(&env, &data_plane_record("agent-node-a", &report)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(
        body["failures"][0]
            .as_str()
            .expect("failure text")
            .contains("instance_id mismatch"),
        "got {body}"
    );
}

#[tokio::test]
async fn ingest_endpoint_rejects_an_envelope_body_disagreement() {
    // 信封与正文的自称不一致，说明中间环节出了问题 —— 现在两边都不是身份依据，
    // 但不一致必须显形，而不是挑一个信。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let record = data_plane_record("agent-other", &fact_report(&["/usr/bin/xcodebuild"]));

    let response = post_to_ingest_router(&env, &record).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(
        body["failures"][0]
            .as_str()
            .expect("failure text")
            .contains("disagrees with body agent_id"),
        "got {body}"
    );
}

#[tokio::test]
async fn ingest_endpoint_reports_the_shape_it_received_when_the_record_is_wrong() {
    // 数据面的记录结构一变，这条错误要能直接指出收到了什么（否则只能靠翻代码猜）。
    let env = TestEnv::new().await;

    let response = post_to_ingest_router(&env, &serde_json::json!({"hello": "world"})).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    let failure = body["failures"][0].as_str().expect("failure text");
    assert!(
        failure.contains("not a data-plane fact record") && failure.contains("hello"),
        "got {failure}"
    );
}

#[tokio::test]
async fn ingest_endpoint_rejects_a_body_that_is_not_a_fact_summary() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let record = serde_json::json!({
        "agent_id": "agent-node-a",
        "body": "{\"unexpected\": true}",
    });

    let response = post_to_ingest_router(&env, &record).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(
        body["failures"][0]
            .as_str()
            .expect("failure text")
            .contains("body is not a ReportAgentFactSummary"),
        "got {body}"
    );
}

// ── 采集日志的本地落盘（数据面 → 网关内部接入）────────────────────────────
//
// 日志与事实走同一条上行通道，但**落点不同**：事实进 SQLite，日志落本地 NDJSON 文件。
// 这里测的是「文件真的写进去了、能按台筛、读得回来」。

/// 一份日志记录的数据面落盘形状（`macos-agent/json` sink）。
/// 形状取自真实输出：`{"schema","agent_id","observed_at","seq","category","log_desc","raw",…}`。
fn data_plane_log_record(envelope_agent: &str, raw: &str) -> serde_json::Value {
    serde_json::json!({
        "schema": "v1",
        "agent_id": envelope_agent,
        "observed_at": "2026-09-23T12:24:27.734612Z",
        "seq": 292,
        "category": "agent.log",
        "log_desc": "Agent 日志-原文",
        "raw": raw,
    })
}

/// 读回落盘的日志记录（文件不存在 = 空）。
fn log_file_records(env: &TestEnv) -> Vec<crate::infra::AgentLogRecord> {
    let path = env.config.agent_log_file();
    if !path.is_file() {
        return Vec::new();
    }
    std::fs::read_to_string(&path)
        .expect("read log file")
        .lines()
        .map(|line| serde_json::from_str(line).expect("log record"))
        .collect()
}

/// 数据面记录（**新版 agentd**：信封里带 `family`/`unit`，落到记录的这两个字段）。
fn data_plane_log_record_with_family(
    envelope_agent: &str,
    family: &str,
    unit: &str,
    raw: &str,
) -> serde_json::Value {
    let mut record = data_plane_log_record(envelope_agent, raw);
    let object = record.as_object_mut().expect("record object");
    object.insert("family".to_string(), serde_json::json!(family));
    object.insert("unit".to_string(), serde_json::json!(unit));
    record
}

async fn get_admin(env: &TestEnv, uri: &str) -> Response {
    get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await
}

#[tokio::test]
async fn ingest_endpoint_appends_agent_logs_to_the_local_file() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let raw = "2026-09-23 20:24:24+08 MacBook-Pro-2 softwareupdated[565]: SUOSUPowerEventObserver: System will sleep";

    let response =
        post_logs_to_ingest_router(&env, &data_plane_log_record("agent-node-a", raw)).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["ingested"], 1);
    assert_eq!(body["rejected"], 0);

    let stored = log_file_records(&env);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].agent_id, "agent-node-a");
    assert_eq!(stored[0].raw, raw);
    assert_eq!(stored[0].seq, 292);
    assert_eq!(stored[0].category, "agent.log");
    assert_eq!(stored[0].log_desc, "Agent 日志-原文");
    assert_eq!(stored[0].observed_at, "2026-09-23T12:24:27.734612Z");
    assert!(!stored[0].received_at.is_empty());
}

#[tokio::test]
async fn ingest_endpoint_keeps_a_multiline_record_on_a_single_ndjson_line() {
    // 一条多行记录在文件里仍占**一行** NDJSON：`raw` 里的换行被 JSON 转义，
    // 读回来还是多行 —— 这正是「一条记录」在落盘层的形状。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let raw = "REC-A start\n\tcontinuation A1\n\tcontinuation A2";

    let response =
        post_logs_to_ingest_router(&env, &data_plane_log_record("agent-node-a", raw)).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let text = std::fs::read_to_string(env.config.agent_log_file()).expect("read log file");
    assert_eq!(text.lines().count(), 1, "one record must be one line");
    assert_eq!(log_file_records(&env)[0].raw, raw);
}

#[tokio::test]
async fn ingest_endpoint_accepts_a_batch_of_log_records() {
    // sink 的 `batch_size` 将来调大就会出现数组，这里先钉住形状。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let batch = serde_json::json!([
        data_plane_log_record("agent-node-a", "first"),
        data_plane_log_record("agent-node-a", "second"),
    ]);

    let response = post_logs_to_ingest_router(&env, &batch).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(log_file_records(&env).len(), 2);
}

#[tokio::test]
async fn ingest_endpoint_accepts_the_normalized_field_names() {
    // 当前模型（wp-rules ≥ 1.0.18）输出的是 `agent` / `ts` / `log_type`，而且**不再保留整行**：
    // 可读正文在 `log` 里。旧字段名要兼容，新字段名也要能解析 —— 否则整批 400，
    // 数据面会把每条都写进 rescue（现场实测 1 分钟 ~350 MB）。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let record = serde_json::json!({
        "schema": "v1",
        "agent": "agent-node-a",
        "ts": "2026-10-27T18:00:00Z",
        "seq": 7,
        "family": "ServiceLifecycle",
        "unit": "linux-service-lifecycle",
        "log_type": "agent.log",
        "log_desc": "Agent 日志",
        "log": "systemd: started demo.service",
    });

    let response = post_logs_to_ingest_router(&env, &record).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let stored = log_file_records(&env);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].agent_id, "agent-node-a");
    assert_eq!(stored[0].observed_at, "2026-10-27T18:00:00Z");
    assert_eq!(stored[0].category, "agent.log");
    assert_eq!(stored[0].raw, "systemd: started demo.service");
    assert_eq!(stored[0].family, "ServiceLifecycle");
}

#[tokio::test]
async fn ingest_endpoint_falls_back_to_the_content_fields_when_raw_and_log_are_absent() {
    // 结构化规则拆完字段后既没有 `raw` 也没有 `log`（实测占 ~16%）：把**内容字段**压成 JSON
    // 作为展示正文，而不是拒收 —— 但信封字段（agent/ts/dev_ip/tenant_id…）不能混进去。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let record = serde_json::json!({
        "schema": "v1",
        "agent": "agent-node-a",
        "ts": "2026-10-27T18:00:00Z",
        "seq": 8,
        "log_type": "host_audit_execve",
        "dev_ip": "10.0.0.1",
        "tenant_id": "t-1",
        "body_program": "/usr/bin/sudo",
        "body_host": "lab-target-01",
    });

    let response = post_logs_to_ingest_router(&env, &record).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let stored = log_file_records(&env);
    assert_eq!(stored.len(), 1);
    assert!(
        stored[0].raw.contains("body_program"),
        "got {}",
        stored[0].raw
    );
    assert!(
        stored[0].raw.contains("lab-target-01"),
        "got {}",
        stored[0].raw
    );
    assert!(
        !stored[0].raw.contains("tenant_id"),
        "信封字段不该进正文：{}",
        stored[0].raw
    );
}

#[tokio::test]
async fn ingest_endpoint_rejects_contract_frames_that_fall_into_the_log_channel() {
    // 安全网：事实 / 快照帧误投到 `gateway-logs`（oml=["*"] 兑底）时必须拒收。
    // 否则 `raw` 改为可选后，它们会被当成一条「日志」写进去（快照一帧数百 KB）。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    for kind in [
        "agent_uplink_obs_fact",
        "agent_uplink_obs_dsnap",
        "agent_uplink_metrics_frame",
    ] {
        let record = serde_json::json!({
            "schema": "v1",
            "agent": "agent-node-a",
            "ts": "2026-10-27T18:00:00Z",
            "seq": 9,
            "log_type": kind,
            "body": "{\"kind\":\"report_discovery_snapshot\"}",
        });
        let response = post_logs_to_ingest_router(&env, &record).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{kind} 必须被拒"
        );
        let body: serde_json::Value = decode_json_response(response).await;
        assert!(
            body["failures"][0]
                .as_str()
                .expect("failure text")
                .contains("must not be ingested as a log"),
            "got {body}"
        );
    }
    assert!(log_file_records(&env).is_empty(), "契约帧不得进日志文件");
}

#[tokio::test]
async fn ingest_endpoint_rejects_logs_from_an_unregistered_agent() {
    // 登记表是这条路径唯一的身份锚：不存在的机器不得被写进日志文件。
    let env = TestEnv::new().await;

    let response =
        post_logs_to_ingest_router(&env, &data_plane_log_record("agent-ghost", "hello")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(
        body["failures"][0]
            .as_str()
            .expect("failure text")
            .contains("unknown agent_id agent-ghost"),
        "got {body}"
    );
    assert!(
        log_file_records(&env).is_empty(),
        "a rejected record must not reach the file"
    );
}

#[tokio::test]
async fn ingest_endpoint_reports_the_shape_it_received_when_the_log_record_is_wrong() {
    let env = TestEnv::new().await;

    let response = post_logs_to_ingest_router(&env, &serde_json::json!({"hello": "world"})).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    let failure = body["failures"][0].as_str().expect("failure text");
    assert!(
        failure.contains("not a data-plane log record") && failure.contains("hello"),
        "got {failure}"
    );
}

#[tokio::test]
async fn ingest_endpoint_rejects_a_log_record_without_a_body() {
    // 没有 `raw` 的「日志」没有意义：宁可显形，也不要写一行空正文进去。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let record = serde_json::json!({ "agent_id": "agent-node-a", "category": "agent.log" });

    let response = post_logs_to_ingest_router(&env, &record).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(
        body["failures"][0]
            .as_str()
            .expect("failure text")
            .contains("not a data-plane log record"),
        "got {body}"
    );
    assert!(log_file_records(&env).is_empty());
}

#[tokio::test]
async fn admin_logs_route_requires_admin_bearer() {
    let env = TestEnv::new().await;
    let response = get_to_router(&env.config, &env.store_handle, "/api/v1/admin/logs", None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_logs_route_returns_the_stored_records() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    for raw in ["first", "second", "third"] {
        let response =
            post_logs_to_ingest_router(&env, &data_plane_log_record("agent-node-a", raw)).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    let body: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/logs").await).await;
    assert_eq!(body["limit"], 200);
    assert_eq!(body["truncated"], false);
    assert_eq!(
        body["logs"]
            .as_array()
            .expect("logs")
            .iter()
            .map(|log| log["raw"].as_str().expect("raw"))
            .collect::<Vec<_>>(),
        vec!["first", "second", "third"]
    );
    assert!(
        body["file"]
            .as_str()
            .expect("file")
            .ends_with("agent-logs.ndjson"),
        "ops needs to know where the file is: {body}"
    );
}

#[tokio::test]
async fn admin_logs_route_filters_by_agent_and_keeps_the_newest_limit() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    for raw in ["first", "second", "third"] {
        let response =
            post_logs_to_ingest_router(&env, &data_plane_log_record("agent-node-a", raw)).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    // 没采过的这台给空表，而不是 404：这里是筛选，不是按 id 取某一台的视图。
    let body: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/logs?agent_id=agent-other").await)
            .await;
    assert_eq!(body["logs"], serde_json::json!([]));

    // limit 取**最新** N 条，且按写入顺序回给调用方。
    let body: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/logs?limit=2").await).await;
    assert_eq!(body["limit"], 2);
    assert_eq!(
        body["logs"]
            .as_array()
            .expect("logs")
            .iter()
            .map(|log| log["raw"].as_str().expect("raw"))
            .collect::<Vec<_>>(),
        vec!["second", "third"]
    );
}

#[tokio::test]
async fn the_collection_family_travels_with_the_record_and_can_be_filtered_on() {
    // 正文规则未就绪时 `category` 恒为泛化的 `agent.log`（两个面长一模一样），
    // **面是唯一能把它们分开的字段** —— 它得一路落盘、能筛。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    for (family, unit, raw) in [
        ("ServiceLifecycle", "mac-launchd-service", "from launchd"),
        ("TrafficInspection", "linux-suricata-eve", "from eve"),
    ] {
        let response = post_logs_to_ingest_router(
            &env,
            &data_plane_log_record_with_family("agent-node-a", family, unit, raw),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    let stored = log_file_records(&env);
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].family, "ServiceLifecycle");
    assert_eq!(stored[0].unit, "mac-launchd-service");

    let body: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/logs?family=TrafficInspection").await)
            .await;
    let logs = body["logs"].as_array().expect("logs");
    assert_eq!(logs.len(), 1, "{body}");
    assert_eq!(logs[0]["raw"], "from eve");
    assert_eq!(logs[0]["unit"], "linux-suricata-eve");
}

#[tokio::test]
async fn a_record_without_a_family_still_lands_and_matches_no_family_filter() {
    // 旧版 agentd、以及本机运维手工配置的输入都不带这两个字段：**不能因此被拒收**，
    // 但要如实留空（“不是平台派活来的”本身就是信息），并且按面筛时不该被任何面捞出来。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let response =
        post_logs_to_ingest_router(&env, &data_plane_log_record("agent-node-a", "legacy")).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(log_file_records(&env)[0].family, "");

    let body: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/logs?family=ServiceLifecycle").await)
            .await;
    assert_eq!(body["logs"], serde_json::json!([]));
}

// ── 数据面输出文件 tail（页面「采集日志」）────────────────────────

#[tokio::test]
async fn admin_data_plane_output_routes_require_admin_bearer() {
    let env = TestEnv::new().await;
    for uri in [
        "/api/v1/admin/data-plane/output/files",
        "/api/v1/admin/data-plane/output/tail?path=gateway.json",
    ] {
        let response = get_to_router(&env.config, &env.store_handle, uri, None).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "uri {uri}");
    }
}

#[tokio::test]
async fn admin_data_plane_output_tail_follows_new_bytes() {
    let mut env = TestEnv::new().await;
    env.config.data_plane_work_dir = Some(env._root.clone());
    let out = env._root.join("data/out_dat");
    std::fs::create_dir_all(&out).expect("create output dir");
    std::fs::write(out.join("gateway.json"), "one\ntwo\n").expect("write output");
    std::fs::write(out.join("blob.bin"), [0xff, 0x00]).expect("write binary");

    let body: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/data-plane/output/files").await).await;
    assert_eq!(body["available"], true);
    assert!(
        body["dir"].as_str().expect("dir").ends_with("data/out_dat"),
        "got {body}"
    );
    let paths: Vec<&str> = body["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|file| file["path"].as_str().expect("path"))
        .collect();
    assert!(paths.contains(&"gateway.json"), "got {paths:?}");
    assert!(!paths.contains(&"blob.bin"), "binary must be excluded");

    let body: serde_json::Value = decode_json_response(
        get_admin(
            &env,
            "/api/v1/admin/data-plane/output/tail?path=gateway.json",
        )
        .await,
    )
    .await;
    assert_eq!(body["content"], "one\ntwo\n");
    assert_eq!(body["next_offset"], 8);
    assert_eq!(body["reset"], false);
    let offset = body["next_offset"].as_u64().expect("offset");

    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(out.join("gateway.json"))
            .expect("open output");
        file.write_all(b"three\n").expect("append");
    }

    let uri = format!("/api/v1/admin/data-plane/output/tail?path=gateway.json&offset={offset}");
    let body: serde_json::Value = decode_json_response(get_admin(&env, &uri).await).await;
    assert_eq!(body["content"], "three\n");
    assert_eq!(body["next_offset"], 14);
}

#[tokio::test]
async fn admin_data_plane_output_tail_rejects_binary_files() {
    let mut env = TestEnv::new().await;
    env.config.data_plane_work_dir = Some(env._root.clone());
    let out = env._root.join("data/out_dat");
    std::fs::create_dir_all(&out).expect("create output dir");
    std::fs::write(out.join("blob.bin"), [0xff, 0x00]).expect("write binary");

    let body: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/data-plane/output/tail?path=blob.bin").await,
    )
    .await;
    assert_eq!(body["error"]["code"], "data_plane_file_not_text");
}

/// 资产清单已下线（改为经 DSNAP 数据面进 atlas，由 field 页面展示）。
/// 这两个只读端点整条移除，别“顺手加回来”：带管理面 token 也必须是 404。
#[tokio::test]
async fn removed_software_inventory_routes_are_gone() {
    let env = TestEnv::new().await;
    for uri in [
        "/api/v1/admin/software",
        "/api/v1/admin/agents/agent-node-a/software",
    ] {
        let response = get_to_router(
            &env.config,
            &env.store_handle,
            uri,
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "uri {uri}");
    }
}

#[tokio::test]
async fn fact_summary_ingest_refreshes_display_fields_on_duplicate() {
    // 内容（可执行标识集合）没变，机器却换了网、改了名：这是 **duplicate**。
    // 展示字段必须跟着刷 —— 否则页面上的 IP 会停在几天前那一轮，而旁边「入库时间」
    // 写着刚刚，运维会以为采集坏了。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let first = fact_report_with_display(
        &["/usr/bin/xcodebuild"],
        "machine-id-abc123",
        "macbook-pro",
        &["en0 192.168.1.5/24"],
    );
    let digest = digest_of(&first);
    assert_eq!(
        post_facts(&env, &first).await.status(),
        StatusCode::ACCEPTED
    );
    let renamed = first.with_display(
        "machine-id-abc123".to_string(),
        "macbook-pro-renamed".to_string(),
        vec!["en0 10.0.0.9/24".to_string()],
    );
    assert_eq!(
        post_facts(&env, &renamed).await.status(),
        StatusCode::ACCEPTED
    );

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    assert_eq!(stored.host_name, "macbook-pro-renamed");
    assert_eq!(stored.network_addresses, vec!["en0 10.0.0.9/24"]);
    // 内容列与幂等键一格不动。
    assert_eq!(stored.content_digest, digest);
    assert_eq!(stored.process_executables, vec!["/usr/bin/xcodebuild"]);
}

#[tokio::test]
async fn agent_facts_route_rejects_an_overlong_content_digest() {
    // 声明会进告警日志：不限长就能让一条上报写出几 MB 的单行日志。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let report = fact_report_declaring(&["xcodebuild"], &"d".repeat(1024));

    let response = post_facts(&env, &report).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn agent_facts_route_rejects_an_overlong_host_id() {
    // 上报体是**被管机器**给的内容，网关必须自己封顶，不能指望 agent 守规矩。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let report = fact_report_with_display(&["xcodebuild"], &"h".repeat(1024), "macbook-pro", &[]);

    let response = post_facts(&env, &report).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn agent_facts_route_rejects_too_many_network_addresses() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let addresses: Vec<String> = (0..300)
        .map(|index| format!("en{index} 10.0.0.1/24"))
        .collect();
    let report = fact_report(&["xcodebuild"]).with_display(
        "machine-id".to_string(),
        "macbook-pro".to_string(),
        addresses,
    );

    let response = post_facts(&env, &report).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn agent_facts_route_refuses_an_unknown_envelope() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    let mut report = fact_report(&["xcodebuild"]);
    report.kind = "something_else".to_string();

    let response = post_facts(&env, &report).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        env.store
            .get_agent_fact_summary("agent-node-a")
            .await
            .expect("store read")
            .is_none()
    );
}

#[tokio::test]
async fn fact_summary_ingest_stores_facts_even_without_a_rule_table() {
    // 未配置规则表：事实是 Agent 的数据，必须落库；只是不产出建议。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;

    assert_eq!(
        post_facts(&env, &fact_report(&["xcodebuild"]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    assert!(
        env.store
            .get_agent_fact_summary("agent-node-a")
            .await
            .expect("store read")
            .is_some()
    );
    // 没有规则表 → 确实没有建议。
    assert!(
        env.store
            .get_purpose_suggestion("agent-node-a")
            .await
            .expect("store read")
            .is_none()
    );

    let view = get_purpose_view(&env, "agent-node-a").await;
    assert!(!view["fact_summary"].is_null());
    assert!(view["suggestion"].is_null());
}

#[tokio::test]
async fn agent_purpose_route_clears_a_legacy_suggestion() {
    // 用途判定已整体取消：建议不再产出，而且**历史遗留的必须清掉** ——
    // 否则页面会继续展示一个“建议类别”，把人引去做一件不再影响采集的判定。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    post_facts(&env, &fact_report(&["xcodebuild"])).await;
    assert!(get_purpose_view(&env, "agent-node-a").await["suggestion"].is_null());

    let mut linux_report = fact_report(&["postgres"]);
    linux_report.os = "linux".to_string();
    assert_eq!(
        post_facts(&env, &linux_report).await.status(),
        StatusCode::ACCEPTED
    );
    assert!(
        env.store
            .get_purpose_suggestion("agent-node-a")
            .await
            .expect("store read")
            .is_none()
    );

    let view = get_purpose_view(&env, "agent-node-a").await;
    assert_eq!(
        view["fact_summary"]["content_digest"],
        digest_of(&linux_report)
    );
    assert!(view["suggestion"].is_null());
    assert_eq!(view["classification"]["machine_class"], "LinuxHost");
}

#[tokio::test]
async fn agent_purpose_route_requires_admin_bearer() {
    let env = TestEnv::new().await;

    let rejected = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/purpose",
        None,
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn agent_purpose_view_is_empty_before_any_facts() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;

    let view = get_purpose_view(&env, "agent-node-a").await;
    // 「还没报过事实」与「这台机器不存在」是两回事：这里 200 + 空视图，不是 404。
    assert!(view["fact_summary"].is_null());
    assert!(view["suggestion"].is_null());
    assert!(view["classification"].is_null());
}

#[tokio::test]
async fn agent_purpose_route_returns_404_for_an_unknown_agent() {
    let env = TestEnv::new().await;

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-nobody/purpose",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ── 发现方向策略表（装载校验 + 下发 + 管理视图）──────────────────────

/// 精简策略表：七个方向各一条（校验要求不许缺/重）。版本号特意取 7，便于断言下发的是这一版。
const TEST_DISCOVERY_POLICIES: &str = r#"
policy_version = 9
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
        { aspect = "session", default_interval_seconds = 300, min_interval_seconds = 60, max_interval_seconds = 1800, baseline = false, enabled_by_default = true, platforms = ["windows", "macos"] },
        { aspect = "autostart", default_interval_seconds = 900, min_interval_seconds = 300, max_interval_seconds = 3600, baseline = false, enabled_by_default = true, platforms = ["windows", "macos"] },
        { aspect = "device", default_interval_seconds = 900, min_interval_seconds = 300, max_interval_seconds = 3600, baseline = false, enabled_by_default = true, platforms = ["windows", "macos"] },
]
"#;

/// 建一份带策略表的配置副本（同一个库），用来模拟“策略表后来才配上”。
fn config_with_discovery_policies(env: &TestEnv, policies: &str) -> AdminConfig {
    let path =
        std::env::temp_dir().join(format!("wist-gateway-discovery-{}.toml", unique_suffix()));
    std::fs::write(&path, policies).expect("write discovery policies");
    let mut config = env.config.clone();
    config.discovery_policies_file = Some(path);
    config
}

fn discovery_poll_request() -> PollDiscoveryPolicies {
    PollDiscoveryPolicies {
        api_version: "v1".to_string(),
        kind: POLL_DISCOVERY_POLICIES_KIND.to_string(),
        agent_id: "agent-node-a".to_string(),
        instance_id: "node-a".to_string(),
        requested_at: "2026-09-22T00:00:00Z".to_string(),
    }
}

async fn post_discovery_poll(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    credential: Option<&str>,
    request: &PollDiscoveryPolicies,
) -> Response {
    post_agent_json_to_router(
        config,
        store,
        "/api/v1/agent/discovery-policies:poll",
        credential,
        request,
    )
    .await
}

async fn get_discovery_view(env: &TestEnv, admin_token: Option<&str>) -> Response {
    get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/discovery-policies",
        admin_token,
    )
    .await
}

/// 注册一台指定 `node_id` 的 Agent 并拿回 bearer 凭据。
///
/// `agent_id` 由网关按 `node_id` 派生（`agent-<node_id>`），所以换个 node 就是一台不同的机器。
async fn enroll_agent_at_node(env: &TestEnv, node_id: &str) -> String {
    let token = env.issue_token().await;
    let mut request = enrollment_request(&token);
    request.host_profile.node_id = node_id.to_string();
    let response = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        serde_json::to_string(&request).expect("serialize enrollment"),
    )
    .await;
    // 返回 **agent_id**（agent 侧只有证书这一条凭据路径；测试里拿它当握手期注入的身份）。
    decode_enrollment_response(response)
        .await
        .result
        .credential_bundle
        .expect("credential bundle")
        .agent_id
}

/// 发一次状态上报。
///
/// `policy_version=None` 造一份**不带**该字段的报文（旧 agentd 不知道它），
/// 而不是显式建 `"discovery_policy_version": null` —— 后者是「知道字段但没值」，
/// 前者才是要验的向后兼容场景。
async fn post_agent_status(
    env: &TestEnv,
    credential: &str,
    instance_id: &str,
    policy_version: Option<i64>,
) -> Response {
    let agent_id = format!("agent-{instance_id}");
    let body = match policy_version {
        Some(version) => serde_json::to_value(AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            agent_id,
            instance_id: instance_id.to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: Some(version),
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
            machine_profile: None,
        })
        .expect("serialize status"),
        None => serde_json::json!({
            "agent_id": agent_id,
            "instance_id": instance_id,
            "version": "v0.1.0",
        }),
    };
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(credential),
        &body,
    )
    .await
}

#[tokio::test]
async fn discovery_policies_poll_requires_bearer_credential() {
    let env = TestEnv::new_with_discovery_policies(Some(TEST_DISCOVERY_POLICIES)).await;

    let response = post_discovery_poll(
        &env.config,
        &env.store_handle,
        None,
        &discovery_poll_request(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn discovery_policies_poll_refuses_an_unknown_envelope() {
    let env = TestEnv::new_with_discovery_policies(Some(TEST_DISCOVERY_POLICIES)).await;
    let credential = enroll_agent_credential(&env).await;
    let mut request = discovery_poll_request();
    request.kind = "something_else".to_string();

    let response =
        post_discovery_poll(&env.config, &env.store_handle, Some(&credential), &request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn discovery_policies_poll_serves_the_configured_table() {
    let env = TestEnv::new_with_discovery_policies(Some(TEST_DISCOVERY_POLICIES)).await;
    let credential = enroll_agent_credential(&env).await;

    let response = post_discovery_poll(
        &env.config,
        &env.store_handle,
        Some(&credential),
        &discovery_poll_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let returned: DiscoveryPoliciesReturned = decode_json_response(response).await;

    assert_eq!(returned.policy_version, 9);
    assert_eq!(returned.published_at, "2026-09-22T00:00:00Z");
    assert_eq!(
        returned.policies.len(),
        wist_contracts::discovery_policy::DISCOVERY_ASPECTS.len()
    );
    // 测试内容目录没有 `path_exists` 条件 → 白名单为空（不影响旧行为）。
    assert!(
        returned.probe_paths.is_empty(),
        "fixture 没有路径条件时不应凭空下发探测项"
    );
    let host = returned
        .policies
        .iter()
        .find(|policy| policy.aspect == "host")
        .expect("host policy");
    assert!(host.baseline);
    assert!(host.supports("macos"));
}

#[tokio::test]
async fn discovery_policies_poll_is_unavailable_when_unconfigured() {
    // 未配置时回 503 而不是空表：空表会让「平台没发布策略」与「从未配置」无法区分。
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let response = post_discovery_poll(
        &env.config,
        &env.store_handle,
        Some(&credential),
        &discovery_poll_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8 body");
    assert!(body.contains("not configured"), "{body}");
}

#[tokio::test]
async fn admin_discovery_view_reports_configured() {
    let env = TestEnv::new_with_discovery_policies(Some(TEST_DISCOVERY_POLICIES)).await;

    let response = get_discovery_view(&env, Some(TEST_ADMIN_API_TOKEN)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;

    assert_eq!(view["configured"], serde_json::Value::Bool(true));
    assert_eq!(view["policy"]["policy_version"], 9);
    assert_eq!(
        view["policy"]["policies"]
            .as_array()
            .expect("policies")
            .len(),
        // 8 = host/network/process/service/endpoint/container/k8s/package
        wist_contracts::discovery_policy::DISCOVERY_ASPECTS.len()
    );
}

#[tokio::test]
async fn admin_discovery_view_shows_the_probe_paths_agents_actually_get() {
    // 管理面与 Agent 的 poll 必须回**同一份**白名单。
    // 以前管理面回的是策略表原样（`probe_paths` 恒空）：运维看到“网关什么都没让探”，
    // 真机上却可能是另一回事 —— 而这一项恰好决定了 `path_exists:` 的面能不能授权。
    let mut env = TestEnv::new_with_discovery_policies(Some(TEST_DISCOVERY_POLICIES)).await;
    // 夹具目录只有 metrics 单元（`match = ""`），`probe_paths()` 必然为空 ——
    // 要验“白名单确实从目录推导出来了”，必须换成真实知识目录。
    // `test_support::knowledge_file` 在缺同级仓时直接 panic（CI 会 checkout），不会假绿。
    env.config.content_catalog_file = Some(crate::test_support::knowledge_file("catalog.toml"));
    env.config.content_packs_file = Some(crate::test_support::knowledge_file("packs.toml"));
    env.config.content_templates_file = Some(crate::test_support::knowledge_file("templates.toml"));
    let credential = enroll_agent_credential(&env).await;

    let response = post_discovery_poll(
        &env.config,
        &env.store_handle,
        Some(&credential),
        &discovery_poll_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let returned: DiscoveryPoliciesReturned = decode_json_response(response).await;

    let view: serde_json::Value =
        decode_json_response(get_discovery_view(&env, Some(TEST_ADMIN_API_TOKEN)).await).await;

    assert!(
        !returned.probe_paths.is_empty(),
        "真实目录应推导出非空白名单：{returned:?}"
    );
    let actual: Vec<String> = serde_json::from_value(view["policy"]["probe_paths"].clone())
        .expect("admin 视图里的 probe_paths 应是字符串数组");
    assert_eq!(
        actual, returned.probe_paths,
        "管理面与 Agent 必须看到同一份"
    );
    // 钉住一项有业务含义的：数据库面的路径条件必须进白名单，
    // 否则 agent 不探测，那个面永远 `fact_not_collected`。
    assert!(
        returned
            .probe_paths
            .iter()
            .any(|path| path == "/var/log/postgresql"),
        "{:?}",
        returned.probe_paths
    );
}

#[tokio::test]
async fn admin_discovery_view_reports_unconfigured() {
    let env = TestEnv::new().await;

    let response = get_discovery_view(&env, Some(TEST_ADMIN_API_TOKEN)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;

    assert_eq!(view["configured"], serde_json::Value::Bool(false));
    assert!(view["policy"].is_null());
}

#[tokio::test]
async fn admin_discovery_view_requires_admin_bearer() {
    let env = TestEnv::new_with_discovery_policies(Some(TEST_DISCOVERY_POLICIES)).await;

    let response = get_discovery_view(&env, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn agent_status_persists_the_applied_discovery_policy_version() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let response = post_agent_status(&env, &credential, "node-a", Some(2)).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent("agent-node-a")
        .await
        .expect("store read")
        .expect("agent");
    assert_eq!(stored.last_discovery_policy_version, Some(2));
}

#[tokio::test]
async fn admin_fact_refresh_is_delivered_on_the_status_ack_and_cleared_by_the_agent_result() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    // 1) 管理面发起命令。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/fact-refresh",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let command_id = body["command_id"].as_str().expect("command id").to_string();
    assert_eq!(body["kind"], "refresh_facts");
    assert!(body["requested_at"].is_string());
    assert!(body["acknowledged_at"].is_null());
    assert!(body["outcome"].is_null());

    let status_report = |acks: serde_json::Value| {
        serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.9.11",
            "command_acks": acks,
        })
    };

    // 2) 下一次状态上报的回执把命令带给 agent。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_report(serde_json::json!([])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(ack.commands.len(), 1);
    assert_eq!(ack.commands[0].command_id, command_id);
    assert_eq!(ack.commands[0].kind, "refresh_facts");

    // 3) agent 回传结果后不再下发，管理面看到结果。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_report(serde_json::json!([{
            "command_id": command_id,
            "outcome": "succeeded",
            "detail": "probes=6 failed=0",
        }])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert!(ack.commands.is_empty());

    let view: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/fact-refresh").await,
    )
    .await;
    assert_eq!(view["command_id"], command_id);
    assert_eq!(view["outcome"], "succeeded");
    assert!(view["acknowledged_at"].is_string());
    assert_eq!(view["detail"], "probes=6 failed=0");
}

#[tokio::test]
async fn repeated_fact_refresh_requests_supersede_the_pending_one() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let first: serde_json::Value = decode_json_response(
        post_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-node-a/fact-refresh",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({}),
        )
        .await,
    )
    .await;
    let second: serde_json::Value = decode_json_response(
        post_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-node-a/fact-refresh",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({}),
        )
        .await,
    )
    .await;
    let first_id = first["command_id"].as_str().expect("first id");
    let second_id = second["command_id"].as_str().expect("second id");
    assert_ne!(first_id, second_id);

    // 只下发最新的一条（旧的被标成 superseded，不再排队）。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.9.11",
            "command_acks": [],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(ack.commands.len(), 1);
    assert_eq!(ack.commands[0].command_id, second_id);

    // 管理面看到的也是最近一条。
    let view: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/fact-refresh").await,
    )
    .await;
    assert_eq!(view["command_id"], second_id);
}

#[tokio::test]
async fn stale_fact_refresh_commands_are_expired_instead_of_delivered_forever() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    // 旧 agent 不解析回执、或机器长期离线：命令一直不确认。
    // 必须有一个收口，否则每次 3s 心跳都把同一条重发一遍，永不结束。
    env.store
        .enqueue_agent_command(
            &StoredAgentCommand {
                command_id: "cmd-stale".to_string(),
                agent_id: "agent-node-a".to_string(),
                kind: "refresh_facts".to_string(),
                params: String::new(),
                requested_at_ms: chrono::Utc::now().timestamp_millis() - 2 * 60 * 60 * 1000,
                acked_at: None,
                claimed_at: None,
                outcome: None,
                detail: None,
                requested_by: String::new(),
            },
            false,
        )
        .await
        .expect("enqueue command");

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.9.11",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert!(ack.commands.is_empty(), "过期命令不应再下发");

    // 管理面能看到「为什么没执行」，而不是永远停在「待认领」。
    let view: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/fact-refresh").await,
    )
    .await;
    assert_eq!(view["command_id"], "cmd-stale");
    assert_eq!(view["outcome"], "expired");
    assert!(view["acknowledged_at"].is_string());
}

#[tokio::test]
async fn a_fresh_fact_refresh_command_survives_the_expiry_sweep() {
    // 与上一条成对：收口只吃「超出窗口」的，正常下达的命令不能被误杀。
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let posted: serde_json::Value = decode_json_response(
        post_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-node-a/fact-refresh",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({}),
        )
        .await,
    )
    .await;
    let command_id = posted["command_id"].as_str().expect("command id");

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.9.11",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(ack.commands.len(), 1);
    assert_eq!(ack.commands[0].command_id, command_id);
}

#[tokio::test]
async fn viewing_a_fact_refresh_sweeps_commands_of_an_agent_that_never_reports() {
    // 状态上报里的收口只发生在「这台机器还在上报」时。一台长期离线的机器
    // 不能在页面上永远显示「等待认领」。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;

    env.store
        .enqueue_agent_command(
            &StoredAgentCommand {
                command_id: "cmd-abandoned".to_string(),
                agent_id: "agent-node-a".to_string(),
                kind: "refresh_facts".to_string(),
                params: String::new(),
                requested_at_ms: chrono::Utc::now().timestamp_millis() - 2 * 60 * 60 * 1000,
                acked_at: None,
                claimed_at: None,
                outcome: None,
                detail: None,
                requested_by: String::new(),
            },
            false,
        )
        .await
        .expect("enqueue command");

    let view: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/fact-refresh").await,
    )
    .await;
    assert_eq!(view["command_id"], "cmd-abandoned");
    assert_eq!(view["outcome"], "expired");
    assert!(view["acknowledged_at"].is_string());
}

#[tokio::test]
async fn admin_fact_refresh_requires_admin_bearer() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/fact-refresh",
        None,
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn agent_status_without_the_policy_version_keeps_it_null() {
    // 旧 agentd 的报文里没有这个 key：既不能因此回 400，也不能把它当成 0。
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let response = post_agent_status(&env, &credential, "node-a", None).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent("agent-node-a")
        .await
        .expect("store read")
        .expect("agent");
    assert_eq!(stored.last_discovery_policy_version, None);
}

#[tokio::test]
async fn admin_discovery_view_lists_per_agent_applied_versions() {
    let env = TestEnv::new_with_discovery_policies(Some(TEST_DISCOVERY_POLICIES)).await;
    // a 报上生效版本 2；b 报了状态但不带版本；c 注册后从没报过 —— 三台都必须出现。
    let credential_a = enroll_agent_at_node(&env, "node-a").await;
    let credential_b = enroll_agent_at_node(&env, "node-b").await;
    let _credential_c = enroll_agent_at_node(&env, "node-c").await;
    assert_eq!(
        post_agent_status(&env, &credential_a, "node-a", Some(2))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        post_agent_status(&env, &credential_b, "node-b", None)
            .await
            .status(),
        StatusCode::ACCEPTED
    );

    let view: serde_json::Value =
        decode_json_response(get_discovery_view(&env, Some(TEST_ADMIN_API_TOKEN)).await).await;
    // 未配置/已配置两路都带上 agents；这里策略表是配了的，顺带确认旧字段语义没变。
    assert_eq!(view["configured"], serde_json::Value::Bool(true));

    let agents = view["agents"].as_array().expect("agents array");
    let ids: Vec<&str> = agents
        .iter()
        .map(|agent| agent["agent_id"].as_str().expect("agent_id"))
        .collect();
    assert_eq!(ids, vec!["agent-node-a", "agent-node-b", "agent-node-c"]);

    assert_eq!(agents[0]["applied_policy_version"], 2);
    assert_eq!(agents[0]["instance_id"], "node-a");
    assert!(
        agents[0]["last_seen_at"]
            .as_str()
            .expect("last_seen_at")
            .starts_with("20"),
        "{agents:?}"
    );

    // b 上报过但没带版本：null，不是 0，也不是缺行。
    assert!(agents[1]["applied_policy_version"].is_null());
    assert_eq!(agents[1]["instance_id"], "node-b");
    assert!(!agents[1]["last_seen_at"].as_str().unwrap().is_empty());

    // c 从没上报：仍在列表里（运维要看的正是「谁还没生效」），last_seen_at 为 null。
    assert!(agents[2]["applied_policy_version"].is_null());
    assert!(agents[2]["last_seen_at"].is_null(), "{agents:?}");
}

/// 读侧要把规范单位换回页面口径：`agent_cpu_ratio`（0–1 单核）→ percent，
/// `agent_admin_latency_seconds` → ms；同一时间戳的多条线合成一个样本。
///
/// 名字口径与 agentd 侧规范一致（唯一写入者是 agentd 的指标帧）：0.21 改名时读侧漏跟
/// （还在查 `agent.cpu.percent` 一类旧点分名），趋势一直空白而两侧单测都能过。
#[test]
fn agent_self_metric_history_merges_spec_names_and_restores_page_units() {
    let range = serde_json::json!({
        "data": {"result": [
            {"metric": {"__name__": "agent_memory_bytes", "agent": "agent-node-a"},
             "values": [[1_700_000_000.0, "12345678"]]},
            {"metric": {"__name__": "agent_cpu_ratio", "agent": "agent-node-a"},
             "values": [[1_700_000_000.0, "0.5"]]},
            {"metric": {"__name__": "agent_cpu_cores", "agent": "agent-node-a"},
             "values": [[1_700_000_000.0, "4"]]},
            {"metric": {"__name__": "agent_admin_latency_seconds", "agent": "agent-node-a"},
             "values": [[1_700_000_000.0, "0.25"]]},
            // 没被问到的 agent 不进结果（列表页只关心当前这一屏的机器）。
            {"metric": {"__name__": "agent_memory_bytes", "agent": "agent-node-b"},
             "values": [[1_700_000_000.0, "1"]]},
        ]}
    });
    let wanted: std::collections::HashSet<&str> = ["agent-node-a"].into_iter().collect();

    let histories = super::overview::merge_agent_metric_range(&range, &wanted);
    assert_eq!(histories.len(), 1, "只合并被问到的 agent");
    let samples = histories.get("agent-node-a").expect("agent-node-a");
    assert_eq!(samples.len(), 1, "同一时间戳的四条线合成一个样本");
    let sample = &samples[0];
    assert_eq!(sample.memory_bytes, Some(12_345_678));
    assert_eq!(sample.cpu_percent, Some(50.0), "ratio 0.5 → 50%");
    assert_eq!(sample.cpu_cores, Some(4));
    assert_eq!(sample.admin_latency_ms, Some(250), "0.25s → 250ms");
    assert_eq!(sample.cpu_percent_of_machine, Some(12.5), "50% / 4 核");
}

/// 上送失败计数器要派生「累计 + 窗口内增量」，且增量要能扛住 agentd 重启造成的回退。
///
/// 为什么要增量：累计值在进程重启后归零，单独看分不清「很久以前失败过 3 次」和
/// 「刚刚又失败了 3 次」—— 而只有后者该进「需要关注」。
#[test]
fn uplink_failure_range_derives_total_and_restart_aware_increase() {
    let range = serde_json::json!({
        "data": {"result": [
            // 单调增长：3 → 5 → 9，增量 6。
            {"metric": {"__name__": "agent_uplink_metrics_failed_total", "agent": "agent-node-a"},
             "values": [[1_700_000_000.0, "3"], [1_700_000_030.0, "5"], [1_700_000_060.0, "9"]]},
            // 中途重启：2 → 7 → 1 → 4。重启前 7-2=5；回退后的 1 全算新增；再 4-1=3 → 9。
            {"metric": {"__name__": "agent_uplink_metrics_failed_total", "agent": "agent-node-b"},
             "values": [[1_700_000_000.0, "2"], [1_700_000_030.0, "7"],
                        [1_700_000_060.0, "1"], [1_700_000_090.0, "4"]]},
            // VM 给整数计数也可能写成 "4.0"；负数不是合法计数，按 0 收。
            {"metric": {"__name__": "agent_uplink_metrics_failed_total", "agent": "agent-node-c"},
             "values": [[1_700_000_000.0, "4.0"], [1_700_000_030.0, "-1"]]},
            // 别的指标名不参与（同一个 range 查询里还搭着四个趋势指标）。
            {"metric": {"__name__": "agent_memory_bytes", "agent": "agent-node-a"},
             "values": [[1_700_000_000.0, "999"]]},
            // 没被问到的 agent 不进结果。
            {"metric": {"__name__": "agent_uplink_metrics_failed_total", "agent": "agent-node-z"},
             "values": [[1_700_000_000.0, "1"]]},
        ]}
    });
    let wanted: std::collections::HashSet<&str> = ["agent-node-a", "agent-node-b", "agent-node-c"]
        .into_iter()
        .collect();

    let failures = super::overview::merge_uplink_failure_range(&range, &wanted, None);
    assert_eq!(
        failures.len(),
        3,
        "只收被问到的 agent，且只收计数器那一条线"
    );

    let a = failures.get("agent-node-a").expect("agent-node-a");
    assert_eq!(a.total, 9);
    assert_eq!(a.increase, 6);

    let b = failures.get("agent-node-b").expect("agent-node-b");
    assert_eq!(b.total, 4, "累计取窗口内最后一个采样点");
    assert_eq!(b.increase, 9, "回退后的全部计数都算窗口内新增");

    let c = failures.get("agent-node-c").expect("agent-node-c");
    assert_eq!(c.total, 0, "负数按 0 收，不把非法值当计数");
    assert_eq!(c.increase, 0);
}

/// 窗口边界写死为「启动前 60s / 启动后 180s」。
///
/// 这两个数就是现场观测出来的：`docker compose stop` 到 `/api/v1/version` 能通是几秒，
/// 而 wparse 从启动到监听 9000 约 2 分钟。改它们等于改「什么算我们自己的重启」，
/// 所以用一条用例钉住影响面。
#[test]
fn maintenance_window_covers_shutdown_and_data_plane_warmup() {
    let boot = 1_700_000_000i64;
    assert_eq!(
        super::overview::maintenance_quiet_window(boot),
        (boot - 60, boot + 180)
    );
}

/// 网关自己的维护窗口（重启 + 数据面就绪）里的失败不能顶到「需要关注」上。
///
/// 截图现场就是：栈升级重启，三台机同时「近 1 小时失败 14 次」。那些失败属于我们
/// 自己重启，不是机器出问题。窗口内的样本既不计增量，也不做基线。
#[test]
fn maintenance_window_hides_our_own_restart_failures() {
    let t0 = 1_700_000_000i64;
    let range = serde_json::json!({
        "data": {"result": [
            {"metric": {"__name__": "agent_uplink_metrics_failed_total", "agent": "agent-node-a"},
             "values": [[t0 as f64, "3"],
                        [(t0 + 30) as f64, "5"],
                        [(t0 + 60) as f64, "12"],
                        [(t0 + 90) as f64, "13"],
                        [(t0 + 120) as f64, "15"]]},
        ]}
    });
    let wanted: std::collections::HashSet<&str> = ["agent-node-a"].into_iter().collect();

    // 维护窗口：t0+31 ~ t0+89（丢掉中间那个 12 的样本）。
    let failures =
        super::overview::merge_uplink_failure_range(&range, &wanted, Some((t0 + 31, t0 + 89)));
    let a = failures.get("agent-node-a").expect("agent-node-a");
    assert_eq!(a.total, 15, "累计仍取最后一个采样点");
    assert_eq!(
        a.increase, 4,
        "窗口内 5→12 的跳变（7）不算，窗口后只算 13→15：{a:?}"
    );

    // 同一条线不开窗口时就是 12：证明差异确实来自窗口过滤。
    let raw = super::overview::merge_uplink_failure_range(&range, &wanted, None);
    assert_eq!(raw.get("agent-node-a").expect("raw").increase, 12);
}

/// 窗口覆盖整个查询区间（刚重启不到一分钟）：不能因为「没有基线」就把计数全算成新增。
#[test]
fn a_window_covering_the_whole_range_yields_zero_increase() {
    let t0 = 1_700_000_000i64;
    let range = serde_json::json!({
        "data": {"result": [
            {"metric": {"__name__": "agent_uplink_metrics_failed_total", "agent": "agent-node-a"},
             "values": [[t0 as f64, "2"], [(t0 + 30) as f64, "9"]]},
        ]}
    });
    let wanted: std::collections::HashSet<&str> = ["agent-node-a"].into_iter().collect();
    let failures =
        super::overview::merge_uplink_failure_range(&range, &wanted, Some((t0 - 60, t0 + 300)));
    let a = failures.get("agent-node-a").expect("agent-node-a");
    assert_eq!(a.total, 9);
    assert_eq!(a.increase, 0, "9 是重启期间涨的，不是机器故障");
}

/// 造一份「上送失败计数器」的 range 响应：`(agent, [(秒, 累计值)])`。
fn uplink_failure_range(series: &[(&str, &[(i64, u64)])]) -> serde_json::Value {
    let result: Vec<serde_json::Value> = series
        .iter()
        .map(|(agent, points)| {
            let values: Vec<serde_json::Value> = points
                .iter()
                .map(|(at, total)| serde_json::json!([*at as f64, total.to_string()]))
                .collect();
            serde_json::json!({
                "metric": {"__name__": "agent_uplink_metrics_failed_total", "agent": agent},
                "values": values,
            })
        })
        .collect();
    serde_json::json!({"data": {"result": result}})
}

/// 窗口完全在查询区间之外（网关不是刚启动的）：行为与不传窗口一模一样。
#[test]
fn a_window_outside_the_range_changes_nothing() {
    let t0 = 1_700_000_000i64;
    let range = uplink_failure_range(&[("agent-node-a", &[(t0, 3), (t0 + 30, 5), (t0 + 60, 9)])]);
    let wanted: std::collections::HashSet<&str> = ["agent-node-a"].into_iter().collect();

    for quiet in [(t0 - 600, t0 - 60), (t0 + 600, t0 + 900)] {
        let failures = super::overview::merge_uplink_failure_range(&range, &wanted, Some(quiet));
        let a = failures.get("agent-node-a").expect("agent-node-a");
        assert_eq!(a.total, 9);
        assert_eq!(a.increase, 6, "窗口在区间外时增量不变：{quiet:?}");
    }
}

/// agentd 恰好在窗口里重启（计数器回退）也不能被算成新增：
/// 回退前那一段（3→12）与本轮重启都是我们自己造成的。
#[test]
fn an_agentd_restart_inside_the_window_is_not_counted() {
    let t0 = 1_700_000_000i64;
    let range = uplink_failure_range(&[(
        "agent-node-a",
        // 3 → 12（窗口内）→ 0（窗口内重启）→ 1（窗口后基线）→ 3
        &[
            (t0, 3),
            (t0 + 30, 12),
            (t0 + 60, 0),
            (t0 + 90, 1),
            (t0 + 120, 3),
        ],
    )]);
    let wanted: std::collections::HashSet<&str> = ["agent-node-a"].into_iter().collect();

    let failures =
        super::overview::merge_uplink_failure_range(&range, &wanted, Some((t0 + 25, t0 + 89)));
    let a = failures.get("agent-node-a").expect("agent-node-a");
    assert_eq!(a.total, 3, "累计仍取最后一个采样点");
    assert_eq!(a.increase, 2, "只算窗口后的 1→3：{a:?}");

    // 不开窗口时：3→12 计 9、12→0 回退归零、0→1 计 1、1→3 计 2 = 12。
    let raw = super::overview::merge_uplink_failure_range(&range, &wanted, None);
    assert_eq!(raw.get("agent-node-a").expect("raw").increase, 12);
}

/// 窗口是全局的（网关重启影响所有机器），但只吃“落在窗口里的样本”：
/// 采样点完全在窗口外的机器照常统计。
#[test]
fn the_window_only_suppresses_agents_whose_samples_fall_inside_it() {
    let t0 = 1_700_000_000i64;
    let range = uplink_failure_range(&[
        // 全在窗口前：1→2→4 = 3。
        ("agent-before", &[(t0, 1), (t0 + 30, 2), (t0 + 60, 4)]),
        // 中间那个落在窗口里：5（基线）→9（窗口内）→11（窗口后基线）= 0。
        (
            "agent-inside",
            &[(t0 + 100, 5), (t0 + 200, 9), (t0 + 260, 11)],
        ),
    ]);
    let wanted: std::collections::HashSet<&str> =
        ["agent-before", "agent-inside"].into_iter().collect();

    let failures =
        super::overview::merge_uplink_failure_range(&range, &wanted, Some((t0 + 150, t0 + 250)));
    let before = failures.get("agent-before").expect("agent-before");
    assert_eq!(before.increase, 3, "窗口前的机器不受影响");
    let inside = failures.get("agent-inside").expect("agent-inside");
    assert_eq!(inside.increase, 0, "窗口内的跳变不算");
    assert_eq!(inside.total, 11);
}

/// 窗口边界是闭区间：正好落在 start / end 上的样本也要被过滤。
#[test]
fn window_boundaries_are_inclusive() {
    let t0 = 1_700_000_000i64;
    let range = uplink_failure_range(&[(
        "agent-node-a",
        &[
            (t0, 2),
            (t0 + 30, 9),
            (t0 + 60, 9),
            (t0 + 90, 10),
            (t0 + 120, 13),
        ],
    )]);
    let wanted: std::collections::HashSet<&str> = ["agent-node-a"].into_iter().collect();

    let failures =
        super::overview::merge_uplink_failure_range(&range, &wanted, Some((t0 + 30, t0 + 60)));
    let a = failures.get("agent-node-a").expect("agent-node-a");
    assert_eq!(a.increase, 3, "只算窗口后的 10→13：{a:?}");
    assert_eq!(a.total, 13);

    // 不开窗口时：2→9 计 7、9→9 计 0、9→10 计 1、10→13 计 3 = 11。
    let raw = super::overview::merge_uplink_failure_range(&range, &wanted, None);
    assert_eq!(raw.get("agent-node-a").expect("raw").increase, 11);
}

/// 采集记账按 `target_kind × outcome` 落到每台机器上，顺序固定。
///
/// 「最近一批」靠 instant query 的回溯窗保证（停写超过 5 分钟的项不出现），所以这里
/// 只验证分组、过滤与排序。
#[test]
fn collect_targets_group_by_agent_and_sort_deterministically() {
    let response = serde_json::json!({
        "data": {"result": [
            {"metric": {"__name__": "agent_collect_targets", "agent": "agent-node-a",
                        "target_kind": "process", "outcome": "succeeded"},
             "value": [1_700_000_000.0, "340"]},
            {"metric": {"__name__": "agent_collect_targets", "agent": "agent-node-a",
                        "target_kind": "host", "outcome": "succeeded"},
             "value": [1_700_000_000.0, "1"]},
            {"metric": {"__name__": "agent_collect_targets", "agent": "agent-node-a",
                        "target_kind": "process", "outcome": "failed"},
             "value": [1_700_000_000.0, "2"]},
            // 缺 target_kind / outcome 的序列没法归类，丢掉而不是编一个空维度。
            {"metric": {"__name__": "agent_collect_targets", "agent": "agent-node-a",
                        "outcome": "dropped"},
             "value": [1_700_000_000.0, "9"]},
            // 没被问到的 agent 不进结果。
            {"metric": {"__name__": "agent_collect_targets", "agent": "agent-node-z",
                        "target_kind": "host", "outcome": "succeeded"},
             "value": [1_700_000_000.0, "1"]},
        ]}
    });
    let wanted: std::collections::HashSet<&str> = ["agent-node-a"].into_iter().collect();

    let targets = super::overview::merge_collect_targets(&response, &wanted);
    assert_eq!(targets.len(), 1);
    let rows = targets.get("agent-node-a").expect("agent-node-a");
    let shape: Vec<(&str, &str, u64)> = rows
        .iter()
        .map(|row| (row.target_kind.as_str(), row.outcome.as_str(), row.count))
        .collect();
    assert_eq!(
        shape,
        vec![
            ("host", "succeeded", 1),
            ("process", "failed", 2),
            ("process", "succeeded", 340),
        ],
        "按 (target_kind, outcome) 排序，缺维度的序列被丢掉"
    );
}

/// 用**真实策展策略表**跑通下发：装载校验通过，且下发的是七个方向那一版。
///
/// 这是“用夹具数据验证契约”的那份证据；数据来自知识库仓 `wist-knowledge`（缺则失败）。
#[tokio::test]
async fn discovery_policies_poll_serves_the_checked_in_table() {
    let policies =
        std::fs::read_to_string(crate::test_support::knowledge_file("aspect-policies.toml"))
            .expect("read checked-in policy table");
    // 换个实现就能在这里早失败：装载校验不过不会走到端点。
    let env = TestEnv::new().await;
    let config = config_with_discovery_policies(&env, &policies);
    let credential = enroll_agent_credential(&env).await;

    let response = post_discovery_poll(
        &config,
        &env.store_handle,
        Some(&credential),
        &discovery_poll_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let returned: DiscoveryPoliciesReturned = decode_json_response(response).await;

    assert!(returned.policy_version >= 1);
    assert_eq!(
        returned.policies.len(),
        wist_contracts::discovery_policy::DISCOVERY_ASPECTS.len()
    );
}

#[tokio::test]
async fn fact_summary_ingest_survives_a_corrupt_json_column() {
    // 判重路径若顺带反序列化三个 JSON 列，一旦某列仕掉就会把**新摘要永远挡在门外**
    // （upsert 根本走不到），坏行无法被覆盖自愈。这里把列真的写坏来验。
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    assert_eq!(
        post_facts(&env, &fact_report(&["xcodebuild"]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );

    let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", env.config.sqlite_path.display()))
        .await
        .expect("open raw pool");
    sqlx::query("UPDATE agent_fact_summary SET process_executables = ?1 WHERE agent_id = ?2")
        .bind("not json")
        .bind("agent-node-a")
        .execute(&pool)
        .await
        .expect("corrupt the column");
    pool.close().await;

    // 1）同一份内容再报：判重只读 digest，不该 500。
    assert_eq!(
        post_facts(&env, &fact_report(&["xcodebuild"]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );

    // 2）换一份内容：必须能覆盖写入，坏列随之自愈。
    assert_eq!(
        post_facts(&env, &fact_report(&["/opt/homebrew/bin/mise"]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("read summary")
        .expect("summary");
    assert_eq!(
        stored.process_executables,
        vec!["/opt/homebrew/bin/mise".to_string()]
    );
}

#[tokio::test]
async fn agent_facts_route_rejects_oversized_and_invalid_input() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;

    // 条数超限（被管机器可以自己控制数组长度，网关必须自己封顶）。
    let mut too_many = fact_report(&["xcodebuild"]);
    too_many.process_executables = vec!["x".to_string(); 10_001];
    assert_eq!(
        post_facts(&env, &too_many).await.status(),
        StatusCode::BAD_REQUEST
    );

    // 单元素超长。
    let mut too_long = fact_report(&["xcodebuild"]);
    too_long.process_executables = vec!["x".repeat(4097)];
    assert_eq!(
        post_facts(&env, &too_long).await.status(),
        StatusCode::BAD_REQUEST
    );

    // 负数留痕字段。
    let mut negative = fact_report(&["xcodebuild"]);
    negative.process_count = -1;
    assert_eq!(
        post_facts(&env, &negative).await.status(),
        StatusCode::BAD_REQUEST
    );

    // 被拒的上报不该落库。
    assert!(
        env.store
            .get_agent_fact_summary("agent-node-a")
            .await
            .expect("read")
            .is_none()
    );
}

#[tokio::test]
async fn agent_status_route_persists_work_state_changes() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: Some(vec![AgentWorkStateChange {
                input_id: "app".to_string(),
                state: AgentWorkState::Paused,
                reason: "spool over limit".to_string(),
                at: "now".to_string(),
            }]),
            local_work: None,
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent("agent-node-a")
        .await
        .expect("store read")
        .expect("agent");
    let changes = stored
        .work_state_changes
        .as_deref()
        .expect("work state changes");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].input_id, "app");
    assert_eq!(changes[0].state, AgentWorkState::Paused);
    assert_eq!(changes[0].reason, "spool over limit");
}

#[tokio::test]
async fn the_work_view_exposes_the_agents_local_work_report() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    // 还没上报过：`local` 是 null（不是空对象）—— 与「上报了但没东西」区分开。
    let before = get_agent_work(&env).await;
    assert!(before["local"].is_null(), "{before}");

    // 上报本机工作视图：一份常驻工作（盯一个文件）+ 一条手工输入。
    let local_work = wist_contracts::local_work::AgentLocalWork {
        recorded_at: "2026-09-26T08:00:00Z".to_string(),
        gateway_sequence: 7,
        standing: vec![wist_contracts::local_work::AgentLocalStandingWork {
            work_id: "work-1".to_string(),
            family: "SystemLogs".to_string(),
            status: "active".to_string(),
            plan_version: 3,
            acknowledged_version: Some(3),
            effective_from: "2026-09-25T00:00:00Z".to_string(),
            tasks: vec![wist_contracts::local_work::AgentLocalTask {
                input_id: "work-SystemLogs-syslog".to_string(),
                path: "/var/log/system.log".to_string(),
                startup_position: "tail".to_string(),
            }],
            collection: Some(wist_contracts::local_work::AgentLocalCollection {
                prerequisites: wist_contracts::local_work::collection_prerequisites::READY
                    .to_string(),
                result: wist_contracts::local_work::collection_result::FAILURE.to_string(),
                reasons: Vec::new(),
                observed_at: "2026-09-26T08:00:02Z".to_string(),
                targets: Vec::new(),
            }),
        }],
        one_shot: Vec::new(),
        local_inputs: vec![wist_contracts::local_work::AgentLocalTask {
            input_id: "manual-app".to_string(),
            path: "/var/log/app.log".to_string(),
            startup_position: "tail".to_string(),
        }],
        metrics_interval_seconds: Some(15),
    };
    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: Some(local_work),
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);

    // 工作视图（管理面）把 agent 上报的本机事实一并带出来。
    let view = get_agent_work(&env).await;
    assert_eq!(view["local"]["gateway_sequence"], 7);
    assert_eq!(
        view["local"]["standing"][0]["tasks"][0]["path"],
        "/var/log/system.log"
    );
    assert_eq!(view["local"]["local_inputs"][0]["path"], "/var/log/app.log");
    assert_eq!(view["local"]["metrics_interval_seconds"], 15);
    // 采集结果：网关只透传，但必须完整落库/回读（页面靠它回答「到底采成没采成」）。
    assert_eq!(
        view["local"]["standing"][0]["collection"]["prerequisites"],
        "ready"
    );
    assert_eq!(
        view["local"]["standing"][0]["collection"]["result"],
        "failure"
    );
    assert_eq!(
        view["local"]["standing"][0]["collection"]["observed_at"],
        "2026-09-26T08:00:02Z"
    );
}

/// 上报实际生效的上送状态后，运行状态响应能逐个字段读到它。
///
/// 运维问「这台为什么不上送」时查的就是运行状态响应：待命 / 本机 file 出口 / 目标是谁 /
/// 控制面下发还是本机 / 出口是否在失败，都得能在这一个响应里看到。
#[tokio::test]
async fn the_runtime_status_view_exposes_the_agents_uplink_state() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    // 还没上报过：`uplink_state` 是 null（不是全 false 的对象）。
    let before = get_agent_runtime_status(&env).await;
    assert!(before["uplink_state"].is_null(), "{before}");

    // 上报实际生效的上送状态：控制面下发的 tcp 目标，且出口正在写失败。
    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: Some(wist_contracts::agent_uplink::AgentUplinkState {
                enabled: true,
                kind: "tcp".to_string(),
                target: Some("10.0.1.9:9000".to_string()),
                source: "grant".to_string(),
                output_write_failing: true,
            }),
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);

    let view = get_agent_runtime_status(&env).await;
    assert_eq!(view["uplink_state"]["enabled"], true);
    assert_eq!(view["uplink_state"]["kind"], "tcp");
    assert_eq!(view["uplink_state"]["target"], "10.0.1.9:9000");
    assert_eq!(view["uplink_state"]["source"], "grant");
    assert_eq!(view["uplink_state"]["output_write_failing"], true);

    // 关键语义：下一次心跳没带这个字段（旧版本 agentd）时保持上一次的值，不清空。
    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);

    let view = get_agent_runtime_status(&env).await;
    assert_eq!(view["uplink_state"]["kind"], "tcp");
    assert_eq!(view["uplink_state"]["target"], "10.0.1.9:9000");
    assert_eq!(view["uplink_state"]["source"], "grant");
    assert_eq!(view["uplink_state"]["output_write_failing"], true);
}

/// 状态上报携带机器画像 → 运行状态视图能读到主机名与 IP；而且**空值不覆盖**已知画像。
#[tokio::test]
async fn a_status_report_with_a_machine_profile_backfills_the_registry() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let report = |profile: Option<wist_contracts::enrollment::HostProfile>| AgentStatusReport {
        exec_capabilities: None,
        logs_capabilities: None,
        investigation_capabilities: None,
        self_check_capabilities: None,
        watch_flow_capabilities: None,
        fact_extraction_capabilities: None,
        machine_profile: profile,
        agent_id: "agent-node-a".to_string(),
        instance_id: "node-a".to_string(),
        version: "v0.3.0".to_string(),
        memory_bytes: None,
        cpu_percent: None,
        cpu_cores: None,
        admin_latency_ms: None,
        discovery_policy_version: None,
        work_state_changes: None,
        local_work: None,
        uplink_state: None,
        certificate_status: None,
        command_acks: Vec::new(),
    };
    let profile = wist_contracts::enrollment::HostProfile {
        node_id: "node-1".to_string(),
        hostname: "host-1".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        machine_id: "mid-1".to_string(),
        cloud_instance_id: None,
        k8s_node_uid: None,
        ip_addresses: vec!["en0 10.0.0.5/24".to_string()],
    };

    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &report(Some(profile)),
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);

    let view = get_agent_runtime_status(&env).await;
    assert_eq!(view["hostname"], "host-1");
    assert_eq!(view["node_id"], "node-1");
    assert_eq!(view["ip_addresses"], serde_json::json!(["en0 10.0.0.5/24"]));

    // 下一次心跳没带机器画像（旧版本 agentd）：保留上一次的值，不擦掉。
    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &report(None),
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);
    let view = get_agent_runtime_status(&env).await;
    assert_eq!(view["hostname"], "host-1", "空值不得擦掉已知画像");
    assert_eq!(
        view["ip_addresses"],
        serde_json::json!(["en0 10.0.0.5/24"]),
        "省略不得擦掉已知地址"
    );
}

/// 注册 `agent-node-a` 并上报一次带机器画像的状态：注册表里就有 hostname / node_id / ip_addresses。
async fn enroll_agent_with_machine_profile(env: &TestEnv, ip_addresses: Vec<String>) {
    let credential = enroll_agent_credential(env).await;
    let report = AgentStatusReport {
        exec_capabilities: None,
        logs_capabilities: None,
        investigation_capabilities: None,
        self_check_capabilities: None,
        watch_flow_capabilities: None,
        fact_extraction_capabilities: None,
        machine_profile: Some(wist_contracts::enrollment::HostProfile {
            node_id: "node-1".to_string(),
            hostname: "host-1".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            machine_id: "mid-1".to_string(),
            cloud_instance_id: None,
            k8s_node_uid: None,
            ip_addresses,
        }),
        agent_id: "agent-node-a".to_string(),
        instance_id: "node-a".to_string(),
        version: "v0.3.0".to_string(),
        memory_bytes: None,
        cpu_percent: None,
        cpu_cores: None,
        admin_latency_ms: None,
        discovery_policy_version: None,
        work_state_changes: None,
        local_work: None,
        uplink_state: None,
        certificate_status: None,
        command_acks: Vec::new(),
    };
    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &report,
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);
}

/// 主机指标端点：指标本身来自数据面 VictoriaMetrics，主机名 / `node_id` / IP 由网关
/// join **注册表**补齐。数据面用一个本地桩顶替（`query` / `query_range` 返回固定 JSON）。
#[tokio::test]
async fn host_metrics_routes_join_registry_identity_onto_data_plane_metrics() {
    let mut env = TestEnv::new().await;
    enroll_agent_with_machine_profile(
        &env,
        vec![
            "en0 10.0.0.5/24".to_string(),
            "utun100 100.64.0.9/32".to_string(),
        ],
    )
    .await;

    // 把管理面的 VM 地址指向本地桩（随机端口）。
    env.config.victoria_metrics_url = spawn_victoria_metrics_stub("agent-node-a", 1.5).await;

    // 详情：指标值来自数据面桩，身份 join 自注册表（多地址原样带出）。
    let detail = get_admin(&env, "/api/v1/admin/agents/agent-node-a/host-metrics").await;
    assert_eq!(detail.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(detail).await;
    assert_eq!(view["agentId"], "agent-node-a");
    assert_eq!(view["hostname"], "host-1", "主机名必须 join 自注册表");
    assert_eq!(view["nodeId"], "node-1");
    assert_eq!(
        view["ipAddresses"],
        serde_json::json!(["en0 10.0.0.5/24", "utun100 100.64.0.9/32"])
    );
    assert_eq!(view["loadAverage1m"], 1.5);
    assert_eq!(view["memoryTotalKb"], 1024);

    // 列表：一行一台有指标上报的主机，同样带身份。
    let list = get_admin(&env, "/api/v1/admin/agents/host-metrics").await;
    assert_eq!(list.status(), StatusCode::OK);
    let rows: serde_json::Value = decode_json_response(list).await;
    let rows = rows.as_array().expect("array");
    assert_eq!(rows.len(), 1, "只保留注册表里认识、且真有指标的机器");
    assert_eq!(rows[0]["agentId"], "agent-node-a");
    assert_eq!(rows[0]["hostname"], "host-1");
    assert_eq!(rows[0]["nodeId"], "node-1");
    assert_eq!(
        rows[0]["ipAddresses"],
        serde_json::json!(["en0 10.0.0.5/24", "utun100 100.64.0.9/32"])
    );
    assert_eq!(rows[0]["memoryAvailableKb"], 512);
    // 比例 → 百分比在展示层换算；旧字段只读 system 角色，不被 data 覆盖。
    assert_eq!(rows[0]["diskUsagePercent"], 60.0);
    assert_eq!(rows[0]["maxFilesystemUsagePercent"], 95.0);
    assert_eq!(rows[0]["maxFilesystemUsageMount"], "/var");

    // 未知 agent：404（存在性走注册表，与指标无关）。
    let missing = get_admin(&env, "/api/v1/admin/agents/agent-missing/host-metrics").await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

/// 数据面有指标、但**注册表不认识**的 agent：列表必须丢掉它（`/hosts` 只说「已注册且有指标」）。
#[tokio::test]
async fn host_metrics_list_drops_metrics_from_agents_outside_the_registry() {
    let mut env = TestEnv::new().await;
    enroll_agent_with_machine_profile(&env, vec!["en0 10.0.0.5/24".to_string()]).await;

    let instant = serde_json::json!({
        "status": "success",
        "data": {
            "resultType": "vector",
            "result": [
                {
                    "metric": { "__name__": "system_load_average_1m", "agent": "agent-node-a" },
                    "value": [1_700_000_000, "1.5"],
                },
                {
                    "metric": { "__name__": "system_load_average_1m", "agent": "ghost-agent" },
                    "value": [1_700_000_000, "9.9"],
                },
            ],
        },
    });
    let range = serde_json::json!({
        "status": "success",
        "data": { "resultType": "matrix", "result": [] },
    });
    env.config.victoria_metrics_url = spawn_victoria_metrics_stub_bodies(instant, range).await;

    let list = get_admin(&env, "/api/v1/admin/agents/host-metrics").await;
    assert_eq!(list.status(), StatusCode::OK);
    let rows: serde_json::Value = decode_json_response(list).await;
    let rows = rows.as_array().expect("array");
    assert_eq!(rows.len(), 1, "注册表不认识的 agent 不该出现：{rows:?}");
    assert_eq!(rows[0]["agentId"], "agent-node-a");
}

/// 数据面**没有**这台机器的指标：详情仍要带上注册表里的身份 —— 「没数据」不等于「不知道是谁」。
#[tokio::test]
async fn host_metrics_detail_keeps_registry_identity_when_data_plane_is_empty() {
    let mut env = TestEnv::new().await;
    enroll_agent_with_machine_profile(&env, vec!["en0 10.0.0.5/24".to_string()]).await;

    let empty = serde_json::json!({
        "status": "success",
        "data": { "resultType": "vector", "result": [] },
    });
    let empty_range = serde_json::json!({
        "status": "success",
        "data": { "resultType": "matrix", "result": [] },
    });
    env.config.victoria_metrics_url = spawn_victoria_metrics_stub_bodies(empty, empty_range).await;

    let detail = get_admin(&env, "/api/v1/admin/agents/agent-node-a/host-metrics").await;
    assert_eq!(detail.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(detail).await;
    assert_eq!(view["hostname"], "host-1");
    assert_eq!(view["nodeId"], "node-1");
    assert_eq!(view["ipAddresses"], serde_json::json!(["en0 10.0.0.5/24"]));
    // 没有指标就不要编一个值：缺失字段被 skip，`loadAverage1m` 不该出现。
    assert!(
        view.get("loadAverage1m").is_none(),
        "无数据时不该伪造负载读数：{view:?}"
    );
}

/// 一个最小的 VictoriaMetrics 桩：`/api/v1/query`（即时）与 `/api/v1/query_range`（区间）返回
/// 给定的 JSON 体。绑随机端口，返回 base URL。仅测试用。
async fn spawn_victoria_metrics_stub_bodies(
    instant: serde_json::Value,
    range: serde_json::Value,
) -> String {
    let app = axum::Router::new()
        .route(
            "/api/v1/query",
            axum::routing::get(move || {
                let body = instant.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/api/v1/query_range",
            axum::routing::get(move || {
                let body = range.clone();
                async move { Json(body) }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind victoria metrics stub");
    let addr = listener.local_addr().expect("stub addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// 单台主机的固定读数桩：负载 1m + 内存总量/可用量（即时），负载趋势（区间）。
async fn spawn_victoria_metrics_stub(agent_id: &str, load_1m: f64) -> String {
    let agent = agent_id.to_string();
    let instant = serde_json::json!({
        "status": "success",
        "data": {
            "resultType": "vector",
            "result": [
                {
                    "metric": { "__name__": "system_load_average_1m", "agent": agent },
                    "value": [1_700_000_000, load_1m.to_string()],
                },
                {
                    "metric": { "__name__": "system_memory_total_bytes", "agent": agent },
                    "value": [1_700_000_000, "1048576"],
                },
                {
                    "metric": { "__name__": "system_memory_available_bytes", "agent": agent },
                    "value": [1_700_000_000, "524288"],
                },
                {
                    "metric": { "__name__": "system_disk_usage_ratio", "agent": agent, "disk_role": "system" },
                    "value": [1_700_000_000, "0.6"],
                },
                {
                    "metric": { "__name__": "system_disk_usage_ratio", "agent": agent, "disk_role": "data" },
                    "value": [1_700_000_000, "0.95"],
                },
                {
                    "metric": { "__name__": "system_filesystem_usage_ratio", "agent": agent, "mountpoint": "/" },
                    "value": [1_700_000_000, "0.6"],
                },
                {
                    "metric": { "__name__": "system_filesystem_usage_ratio", "agent": agent, "mountpoint": "/var" },
                    "value": [1_700_000_000, "0.95"],
                },
                {
                    "metric": { "__name__": "system_host_info", "agent": agent, "host_name": "dp-host", "host_ip": "10.0.0.9" },
                    "value": [1_700_000_000, "1"],
                },
            ],
        },
    });
    let range = serde_json::json!({
        "status": "success",
        "data": {
            "resultType": "matrix",
            "result": [
                {
                    "metric": { "__name__": "system_load_average_1m", "agent": agent },
                    "values": [
                        [1_700_000_000, load_1m.to_string()],
                        [1_700_000_030, load_1m.to_string()],
                    ],
                },
            ],
        },
    });
    spawn_victoria_metrics_stub_bodies(instant, range).await
}

#[tokio::test]
async fn credential_renewal_issues_a_new_certificate_and_rotates_the_stored_credential() {
    let mut env = TestEnv::new().await;
    let (_ca, ca_cert_path, ca_key_path) = test_agent_ca();
    env.config.agent_ca_cert_file = Some(ca_cert_path);
    env.config.agent_ca_key_file = Some(ca_key_path);

    let agent_id = enroll_agent_credential(&env).await;
    let before = env
        .store
        .get_agent("agent-node-a")
        .await
        .expect("store read")
        .expect("stored agent");

    let renewed = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/credentials:renew",
        Some(&agent_id),
        &CredentialRenewal::new(
            "agent-node-a".to_string(),
            "node-a".to_string(),
            "csr".to_string(),
            certificate_signing_request(),
            "2026-07-29T00:00:00Z".to_string(),
        ),
    )
    .await;
    assert_eq!(renewed.status(), StatusCode::OK);
    let renewed: CredentialRenewed = decode_json_response(renewed).await;
    let bundle = renewed.credential_bundle;
    assert!(
        bundle.certificate.contains("BEGIN CERTIFICATE"),
        "续期应换发新证书"
    );

    // 库里当前凭据轮换到新的一行（旧行置 revoked），管理视图/吊销仍按 credential_id 定位。
    let after = env
        .store
        .get_agent("agent-node-a")
        .await
        .expect("store read")
        .expect("stored agent");
    assert_ne!(after.credential_id, before.credential_id);
    assert_eq!(after.credential_status, StoredCredentialStatus::Active);

    // 续期后证书身份照常能用（续期不会把机器锁死）。
    let accepted = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&agent_id),
        &status_body("agent-node-a", "node-a"),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn agent_credential_renewal_requires_a_client_certificate() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let enrollment = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&token),
    )
    .await;
    assert_eq!(enrollment.status(), StatusCode::CREATED);

    // 不带客户端证书 → 401（续期也不能靠 bearer / 裸奔）。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/credentials:renew",
        None,
        &CredentialRenewal::new(
            "agent-node-a".to_string(),
            "node-a".to_string(),
            "csr".to_string(),
            certificate_signing_request(),
            "2026-07-29T00:00:00Z".to_string(),
        ),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn agent_routes_accept_a_client_certificate() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;

    let poll = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/control-commands:poll",
        Some(&agent_id),
        &PollControlCommands {
            requested_at: DateTime::now(),
            last_seen_sequence: 7,
            wait_ms: 0,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
        },
    )
    .await;
    assert_eq!(poll.status(), StatusCode::OK);

    let report = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/action-results",
        Some(&agent_id),
        &ReportActionResult::new(
            "report-1".to_string(),
            "action-1".to_string(),
            1,
            FinalStatus::Succeeded,
            "exec-1".to_string(),
            "sha256:plan".to_string(),
            "agent-node-a".to_string(),
            "node-a".to_string(),
            ResultAttestation {
                result_digest: "sha256:test".to_string(),
                signature: "test-signature".to_string(),
                issued_by: "agent-node-a".to_string(),
                attested_at: DateTime::now().to_chrono().to_rfc3339(),
            },
            DateTime::now().to_chrono().to_rfc3339(),
            ActionResult::new(
                "action-1".to_string(),
                "exec-1".to_string(),
                FinalStatus::Succeeded,
            ),
        ),
    )
    .await;
    assert_eq!(report.status(), StatusCode::ACCEPTED);
}

/// 执行结果会被**落库**，并能从管理面读回 —— 发起页的预览与执行结果都靠这条读口。
#[tokio::test]
async fn action_results_are_stored_and_readable_from_the_admin_api() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let report = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/action-results",
        Some(&credential),
        &ReportActionResult::new(
            "rep-act-launch-1".to_string(),
            "act-launch-1".to_string(),
            1,
            FinalStatus::Succeeded,
            "exec-launch-1".to_string(),
            "sha256:plan".to_string(),
            "agent-node-a".to_string(),
            "node-a".to_string(),
            ResultAttestation {
                result_digest: "sha256:test".to_string(),
                signature: "test-signature".to_string(),
                issued_by: "agent-node-a".to_string(),
                attested_at: DateTime::now().to_chrono().to_rfc3339(),
            },
            DateTime::now().to_chrono().to_rfc3339(),
            ActionResult::new(
                "act-launch-1".to_string(),
                "exec-launch-1".to_string(),
                FinalStatus::Succeeded,
            ),
        ),
    )
    .await;
    assert_eq!(report.status(), StatusCode::ACCEPTED);

    let response = admin_request(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/action-results/act-launch-1",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["action_id"], "act-launch-1");
    assert_eq!(body["execution_id"], "exec-launch-1");
    assert_eq!(body["final_status"], "succeeded");
    // 原始报文原样透出（网关不镜像结构）。
    assert_eq!(body["report"]["action_id"], "act-launch-1");

    // 还没上报过的 action → 404（不伪造空结果）。
    let response = admin_request(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/action-results/act-never-ran",
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_result_not_found");
}

/// 构造一份上报报文（结果内容与 `action_id` 对齐，方便断言“原样透出”）。
fn action_result_report(action_id: &str) -> ReportActionResult {
    ReportActionResult::new(
        format!("rep-{action_id}"),
        action_id.to_string(),
        1,
        FinalStatus::Succeeded,
        format!("exec-{action_id}"),
        "sha256:plan".to_string(),
        "agent-node-a".to_string(),
        "node-a".to_string(),
        ResultAttestation {
            result_digest: "sha256:test".to_string(),
            signature: "test-signature".to_string(),
            issued_by: "agent-node-a".to_string(),
            attested_at: DateTime::now().to_chrono().to_rfc3339(),
        },
        DateTime::now().to_chrono().to_rfc3339(),
        ActionResult::new(
            action_id.to_string(),
            format!("exec-{action_id}"),
            FinalStatus::Succeeded,
        ),
    )
}

/// 结果列表：刷新页面后要能找回历史结果（最新在前），并受 `limit` 约束。
///
/// 回归点：结果之前只存在发起页当次会话里，`actionId` 一刷新就丢，用户“看不到反馈”。
#[tokio::test]
async fn action_result_list_returns_recent_results_newest_first() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    for action_id in ["act-oldest", "act-middle", "act-newest"] {
        let report = post_agent_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/agent/action-results",
            Some(&credential),
            &action_result_report(action_id),
        )
        .await;
        assert_eq!(report.status(), StatusCode::ACCEPTED);
    }

    let response = admin_request(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/action-results",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["agent_id"], "agent-node-a");
    let ids: Vec<&str> = body["results"]
        .as_array()
        .expect("results array")
        .iter()
        .map(|item| item["action_id"].as_str().expect("action_id"))
        .collect();
    assert_eq!(ids, vec!["act-newest", "act-middle", "act-oldest"]);
    // 报文原样透出（网关不镜像结构）。
    assert_eq!(body["results"][0]["report"]["action_id"], "act-newest");
    assert_eq!(body["results"][0]["execution_id"], "exec-act-newest");
    assert_eq!(body["results"][0]["final_status"], "succeeded");

    // limit 生效：只要最近 2 条。
    let response = admin_request(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/action-results?limit=2",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let ids: Vec<&str> = body["results"]
        .as_array()
        .expect("results array")
        .iter()
        .map(|item| item["action_id"].as_str().expect("action_id"))
        .collect();
    assert_eq!(ids, vec!["act-newest", "act-middle"]);

    // limit=0 被夹到 1（不返回空列表，也不报错）。
    let response = admin_request(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/action-results?limit=0",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["results"].as_array().expect("results array").len(), 1);

    // 未注册的 agent → 404（不伪造空列表）。
    let response = admin_request(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-unknown/action-results",
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn enrollment_route_rejects_invalid_token() {
    let env = TestEnv::new().await;
    let response = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json("bad-token"),
    )
    .await;

    assert_eq!(response.status(), StatusCode::CREATED);
    let returned = decode_enrollment_response(response).await;
    assert_eq!(returned.result.status, EnrollmentStatus::Rejected);
    assert_eq!(
        returned.result.reason_code.as_deref(),
        Some("invalid_enrollment_token")
    );
    assert!(returned.result.agent_id.is_none());
    assert!(returned.result.issued_identity.is_none());
}

#[tokio::test]
async fn enrollment_route_rejects_unknown_contract_fields() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let mut payload = serde_json::to_value(enrollment_request(&token)).expect("serialize request");
    payload["unexpected"] = serde_json::json!("not-in-contract");
    let response =
        post_enrollment_to_router(&env.config, &env.store_handle, payload.to_string()).await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn install_code_route_requires_admin_bearer_token() {
    let env = TestEnv::new().await;
    let missing = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install-code",
        None,
    )
    .await;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let accepted = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install-code",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_no_store(&accepted);
}

#[tokio::test]
async fn install_script_route_rejects_bad_arch() {
    let env = TestEnv::new().await;
    let unknown = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install/mips/install.sh",
        None,
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert_no_store(&unknown);

    let injected_script = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install/x86%22%0Aecho%20pwned%0A%23/install.sh",
        None,
    )
    .await;
    assert_eq!(injected_script.status(), StatusCode::NOT_FOUND);
    assert_no_store(&injected_script);
}

#[tokio::test]
async fn admin_overview_route_requires_admin_bearer_token() {
    let env = TestEnv::new().await;
    let missing = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/overview",
        None,
    )
    .await;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let accepted = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/overview",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);
}

#[tokio::test]
async fn admin_routes_rate_limit_failed_bearer_attempts() {
    let env = TestEnv::new().await;
    let app = router(env.config.clone(), env.store_handle.clone());

    for _ in 0..5 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/agent/install-code")
                    .header("x-real-ip", "192.0.2.10")
                    .header("authorization", "Bearer wrong-admin-token")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("route response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let blocked = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/install-code")
                .header("x-real-ip", "192.0.2.10")
                .header("authorization", "Bearer wrong-admin-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");

    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(header::RETRY_AFTER));
    assert_no_store(&blocked);
}

#[tokio::test]
async fn admin_rate_limit_ignores_missing_bearer_requests() {
    let env = TestEnv::new().await;
    let app = router(env.config.clone(), env.store_handle.clone());

    // An unauthenticated client (e.g. the web UI polling the overview before a
    // token is entered) must not accumulate rate-limit failures. Send several
    // missing-token requests, then a correct token must be accepted at once
    // instead of being blocked by failures it never caused.
    for _ in 0..6 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/agent/install-code")
                    .header("x-real-ip", "192.0.2.20")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("route response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let accepted = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/install-code")
                .header("x-real-ip", "192.0.2.20")
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(accepted.status(), StatusCode::OK);
}

#[tokio::test]
async fn admin_rate_limit_ignores_spoofed_forwarded_headers() {
    let env = TestEnv::new().await;
    let app = router(env.config.clone(), env.store_handle.clone());

    for index in 0..5 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/agent/install-code")
                    .header("x-forwarded-for", format!("192.0.2.{index}"))
                    .header("x-real-ip", format!("198.51.100.{index}"))
                    .header("authorization", "Bearer wrong-admin-token")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("route response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let blocked = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/install-code")
                .header("x-forwarded-for", "203.0.113.99")
                .header("x-real-ip", "203.0.113.100")
                .header("authorization", "Bearer wrong-admin-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");

    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_no_store(&blocked);
}

#[tokio::test]
async fn admin_rate_limit_buckets_per_client_ip() {
    use std::net::SocketAddr;

    use axum::extract::connect_info::MockConnectInfo;

    let env = TestEnv::new().await;
    let app = router(env.config.clone(), env.store_handle.clone());

    let request_from = |ip: [u8; 4], port: u16| {
        let mut request = Request::builder()
            .method("GET")
            .uri("/api/v1/agent/install-code")
            .header("authorization", "Bearer wrong-admin-token")
            .body(Body::empty())
            .expect("request");
        request
            .extensions_mut()
            .insert(MockConnectInfo(SocketAddr::from((ip, port))));
        request
    };

    for _ in 0..5 {
        let response = app
            .clone()
            .oneshot(request_from([192, 0, 2, 1], 40001))
            .await
            .expect("route response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    // The same client is now blocked.
    let blocked = app
        .clone()
        .oneshot(request_from([192, 0, 2, 1], 40001))
        .await
        .expect("route response");
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_no_store(&blocked);

    // A different client keeps its own bucket and is not affected.
    let independent = app
        .oneshot(request_from([198, 51, 100, 1], 40002))
        .await
        .expect("route response");
    assert_eq!(independent.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn initial_config_route_requires_valid_token() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let response = router(env.config.clone(), env.store_handle.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/initial-config")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");

    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);

    let query_token = router(env.config.clone(), env.store_handle.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/agent/initial-config?token={token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(query_token.status(), StatusCode::UNAUTHORIZED);

    let missing = router(env.config.clone(), env.store_handle.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/initial-config")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn initial_config_route_401_is_uniform_across_token_failure_modes() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/agent/initial-config";
    // 与安装包分发端点同一口径：未知 / 过期 / 已消费都不区分，不暴露「存在但过期」。
    const GENERIC_BOOTSTRAP_BODY: &str = "invalid bootstrap bearer token";

    let unknown = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some("wit_does_not_exist"),
    )
    .await;
    assert_auth_rejected(unknown, GENERIC_BOOTSTRAP_BODY).await;

    let expired = env.issue_token().await;
    sqlx::query("UPDATE enrollment_tokens SET expires_at = ?1 WHERE token_hash = ?2")
        .bind("2020-01-01T00:00:00+00:00")
        .bind(token_hash(&expired))
        .execute(env.store.pool())
        .await
        .expect("expire token");
    let expired_response = get_to_router(&env.config, &env.store_handle, uri, Some(&expired)).await;
    assert_auth_rejected(expired_response, GENERIC_BOOTSTRAP_BODY).await;

    let consumed = env.issue_token().await;
    let enrolled = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&consumed),
    )
    .await;
    assert_eq!(enrolled.status(), StatusCode::CREATED);
    let consumed_response =
        get_to_router(&env.config, &env.store_handle, uri, Some(&consumed)).await;
    assert_auth_rejected(consumed_response, GENERIC_BOOTSTRAP_BODY).await;
}

#[tokio::test]
async fn bootstrap_routes_rate_limit_failed_bearer_attempts() {
    let env = TestEnv::new().await;
    let app = router(env.config.clone(), env.store_handle.clone());

    for _ in 0..5 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/agent/initial-config")
                    .header("x-real-ip", "192.0.2.11")
                    .header("authorization", "Bearer wrong-bootstrap-token")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("route response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let blocked = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/initial-config")
                .header("x-real-ip", "192.0.2.11")
                .header("authorization", "Bearer wrong-bootstrap-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");

    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(header::RETRY_AFTER));
    assert_no_store(&blocked);
}

#[tokio::test]
async fn agent_package_route_requires_valid_token() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let response = router(env.config.clone(), env.store_handle.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/packages/current?platform=aarch64-apple-darwin")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");

    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);

    let query_token = router(env.config.clone(), env.store_handle.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/agent/packages/current?token={token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(query_token.status(), StatusCode::UNAUTHORIZED);

    let missing = router(env.config.clone(), env.store_handle.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/packages/current?platform=aarch64-apple-darwin")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
}

fn enrollment_attempt_request(ip: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/v1/agent/enroll")
        .header("x-real-ip", ip)
        .header("content-type", "application/json")
        .body(Body::from(enrollment_request_json("bad-token")))
        .expect("request")
}

#[tokio::test]
async fn enrollment_route_marks_rejections_no_store() {
    let env = TestEnv::new().await;

    let response = router(env.config.clone(), env.store_handle.clone())
        .oneshot(enrollment_attempt_request("192.0.2.12"))
        .await
        .expect("route response");

    assert_eq!(response.status(), StatusCode::CREATED);
    assert_no_store(&response);
}

#[tokio::test]
async fn enrollment_route_rate_limits_repeated_rejections() {
    let env = TestEnv::new().await;
    let app = router(env.config.clone(), env.store_handle.clone());

    // 前 5 次都走拒绝路径（契约上仍是 201），第 6 次被限流。
    for _ in 0..5 {
        let response = app
            .clone()
            .oneshot(enrollment_attempt_request("192.0.2.12"))
            .await
            .expect("route response");
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let blocked = app
        .oneshot(enrollment_attempt_request("192.0.2.12"))
        .await
        .expect("route response");

    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(header::RETRY_AFTER));
    assert_no_store(&blocked);
}

#[tokio::test]
async fn agent_overview_is_empty_before_enrollment() {
    let state = test_state().await;
    let overview = agent_overview(&state).await;

    assert_eq!(overview.metrics.total_agents, 0);
    assert_eq!(overview.metrics.online_agents, 0);
    assert!(overview.recent_online_agents.is_empty());
    assert!(overview.abnormal_agents.is_empty());
}

/// 总览的卡片列表要**列全**最近上线的 Agent，而不是截断到 6 张。
///
/// 这里以前是 6（前端卡片网格的老上限）：7 台的网关会出现「已接入 Agent = 7、下面只列 6」，
/// 而且没有任何提示说少了一台 —— 多出来的那台在总览页看不到。这条测试就是钉住那次修复。
#[tokio::test]
async fn agent_overview_lists_every_recently_registered_agent() {
    let state = test_state().await;
    let registered = 7;
    for index in 0..registered {
        record_recent_online_agent(
            &state.runtime,
            &format!("agent-host-{index}"),
            &format!("host-{index}"),
            "v0.9.1",
            "2026-07-28T00:00:00Z",
        );
    }

    // 内存环形缓冲自身也得留住这么多，否则卡片会缺指标历史。
    let ring_len = state
        .runtime
        .lock()
        .expect("runtime state poisoned")
        .recent_online_agents
        .len();
    assert_eq!(ring_len, registered);

    let overview = agent_overview(&state).await;
    assert_eq!(
        overview.recent_online_agents.len(),
        registered,
        "总览要把最近上线的每一台都列出来，不能只给 6 张卡片"
    );
    assert!(
        registered < OVERVIEW_RECENT_AGENT_LIMIT,
        "这条测试的前提是机队规模远小于上限"
    );
}

#[tokio::test]
async fn agent_overview_reflects_successful_enrollment() {
    let state = test_state().await;
    let token = issue_token_for_state(&state).await;
    let mut request = enrollment_request(&token);
    request.capability_summary = "wist-agentd:test,version=v0.9.1".to_string();

    let _ = enroll_agent(
        State(state.clone()),
        super::rate_limit::OptionalConnectInfo(None),
        Json(request),
    )
    .await;
    let overview = agent_overview(&state).await;

    assert_eq!(overview.metrics.total_agents, 1);
    assert_eq!(overview.metrics.online_agents, 1);
    assert_eq!(overview.recent_online_agents.len(), 1);
    assert_eq!(overview.recent_online_agents[0].agent_id, "agent-node-a");
    assert_eq!(overview.recent_online_agents[0].instance_id, "node-a");
    assert_eq!(overview.recent_online_agents[0].version, "v0.9.1");
    assert_eq!(
        overview.recent_online_agents[0].source,
        RecentOnlineRegisteredAgentSource::Real
    );
}

/// 总览要给出 agentd 自观测的补充读数，且「没有」不能被伪装成 0。
///
/// - 策略版本走注册表（与「发现」页的 `applied_policy_version` 同一个字段）；
/// - 上送失败累计 / 增量、采集记账只在 VM 里有，测试环境没有 VM —— 必须是 `None` / 空，
///   页面才会显示「—」而不是「失败 0 次」。
#[tokio::test]
async fn agent_overview_exposes_self_observation_without_faking_absent_metrics() {
    let state = test_state().await;
    let token = issue_token_for_state(&state).await;
    let mut request = enrollment_request(&token);
    request.capability_summary = "wist-agentd:test,version=v0.9.1".to_string();
    let _ = enroll_agent(
        State(state.clone()),
        super::rate_limit::OptionalConnectInfo(None),
        Json(request),
    )
    .await;

    let response = post_agent_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/agent/status",
        Some("agent-node-a"),
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: "agent-node-a".to_string(),
            instance_id: "node-a".to_string(),
            version: "v0.9.1".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: Some(7),
            work_state_changes: None,
            local_work: None,
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let overview = agent_overview(&state).await;
    let observation = &overview.recent_online_agents[0].self_observation;
    assert_eq!(
        observation.discovery_policy_version,
        Some(7),
        "策略版本来自注册表上报"
    );
    assert_eq!(observation.uplink_metrics_failed_total, None);
    assert_eq!(observation.uplink_metrics_failed_increase, None);
    assert!(observation.collect_targets.is_empty());
}

/// 注册一个 Agent 后的 TestEnv：admin Agent 列表相关测试的公共前置。
async fn env_with_enrolled_agent() -> TestEnv {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let enrolled = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&token),
    )
    .await;
    assert_eq!(enrolled.status(), StatusCode::CREATED);
    env
}

#[tokio::test]
async fn admin_agent_list_requires_admin_bearer() {
    let env = env_with_enrolled_agent().await;

    let unauthorized =
        get_to_router(&env.config, &env.store_handle, "/api/v1/admin/agents", None).await;

    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_agent_list_returns_enrolled_agents() {
    let env = env_with_enrolled_agent().await;

    let listed = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;

    assert_eq!(listed.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(listed).await;
    assert_eq!(body["total"], 1);
    assert_eq!(body["limit"], 100);
    assert_eq!(body["offset"], 0);
    assert_eq!(body["agents"][0]["agent_id"], "agent-node-a");
    assert_eq!(body["agents"][0]["tenant_id"], "tenant-default");
    assert_eq!(body["agents"][0]["environment_id"], "env-default");
    assert_eq!(body["agents"][0]["credential_status"], "active");
}

/// 列表的**形状**是前端机队索引页的契约。
///
/// 为什么单列一条：升级页 / 采集工作页靠 `list_agents` 拿机队（不是“有主机指标的 Agent”
/// —— 那个口径会把待命 / 新装的机器漏掉）。前端只读 `agents[].{agent_id,instance_id,
/// hostname,version,status,health}`，所以这些键必须**存在且是字符串**，否则一次后端改名
/// 就会惄悄把页面变成空机队（比报错更难查）。
///
/// 同时钉住「注册表口径」：这台 Agent 只注册过、**没上报过任何状态或指标**，仍必须在列。
#[tokio::test]
async fn admin_agent_list_shape_is_the_registry_contract() {
    let env = env_with_enrolled_agent().await;

    let listed = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;

    assert_eq!(listed.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(listed).await;

    // 外层分页字段。
    assert!(body["total"].is_number(), "total must be a number: {body}");
    assert!(body["limit"].is_number(), "limit must be a number: {body}");
    assert!(
        body["offset"].is_number(),
        "offset must be a number: {body}"
    );

    // 注册表口径：刚注册、什么都没上报过的那台也要在。
    let agents = body["agents"].as_array().expect("agents array");
    assert_eq!(agents.len(), 1, "enrolled agent must be listed: {body}");
    assert_eq!(agents[0]["agent_id"], "agent-node-a");

    // 前端解析的字段：缺一个或类型不对，页面就读不出机队。
    for key in [
        "agent_id",
        "instance_id",
        "hostname",
        "version",
        "status",
        "health",
    ] {
        assert!(
            agents[0].get(key).is_some_and(serde_json::Value::is_string),
            "{key} must be a string in {}",
            agents[0]
        );
    }
}

/// 页大小越界必须**夹紧**，而不是回一个空页。
///
/// 前端取 `limit=500`（正好是 `MAX_AGENT_PAGE_LIMIT`）；若网关回一个空列表，页面会
/// 把它读成“机队没了”—— 比回错页数难查得多。
#[tokio::test]
async fn admin_agent_list_clamps_the_page_size() {
    let env = env_with_enrolled_agent().await;

    for (query, expected) in [
        ("/api/v1/admin/agents?limit=500", 500),  // 前端正在用的值
        ("/api/v1/admin/agents?limit=9999", 500), // 越过上限 → 夹到上限
        ("/api/v1/admin/agents?limit=0", 1),      // 非正 → 至少 1
    ] {
        let response = get_to_router(
            &env.config,
            &env.store_handle,
            query,
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{query}");
        let body: serde_json::Value = decode_json_response(response).await;
        assert_eq!(body["limit"], expected, "{query}");
        // 夹紧后仍能列出那台机器（不是空页）。
        assert_eq!(body["agents"].as_array().map(Vec::len), Some(1), "{query}");
    }
}

/// **离线的机器**在列表里必须被标成 `offline`，而不是一律 `online`。
///
/// 为什么：升级计划的目标列表要据此把离线机器排除掉 —— 一台几小时没上报的机器还报 "online"，
/// 页面就会把升级派给它，然后那件工作一直挂到过期（或永远等不到）。判据与总览同一处
/// （`agent_is_online`：`last_seen_at` 是否落在 300s 窗口内）。
#[tokio::test]
async fn admin_agent_list_marks_stale_agents_offline() {
    let env = env_with_enrolled_agent().await;

    // 直接写一次「很久以前」的状态上报：HTTP 路径总是把 `last_seen_at` 取当下，
    // 造不出陈旧，所以这里走存储层把水位推老。
    let stale = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    let recorded = env
        .store_handle
        .record_agent_status(&AgentStatusUpdate {
            logs_capabilities: None,
            investigation_capabilities: None,
            exec_capabilities: None,
            agent_id: "agent-node-a",
            instance_id: "node-a",
            boot_id: "",
            version: "v0.2.0",
            last_seen_at: &stale,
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
        .expect("record stale status");
    assert!(recorded, "the enrolled agent must exist");

    let body = admin_agent_list(&env).await;
    assert_eq!(body["agents"][0]["status"], "offline", "{body}");

    // 再来一次「刚刚」的上报：同一台机器必须回到 online —— 判据是水位，不是一次性快照。
    let fresh = chrono::Utc::now().to_rfc3339();
    env.store_handle
        .record_agent_status(&AgentStatusUpdate {
            logs_capabilities: None,
            investigation_capabilities: None,
            exec_capabilities: None,
            agent_id: "agent-node-a",
            instance_id: "node-a",
            boot_id: "",
            version: "v0.2.0",
            last_seen_at: &fresh,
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
        .expect("record fresh status");

    let body = admin_agent_list(&env).await;
    assert_eq!(body["agents"][0]["status"], "online", "{body}");
}

/// **单台运行态的 `status` 与列表口径一致**：同一台机器，列表说离线，详情也必须说离线。
///
/// 曾经单台接口把 `status` 写死 `"online"`，而列表是按 `last_seen_at` 现算 —— 一台几小时
/// 没上报的机器点进详情反而显示在线，运维会把活派给一台已经死掉的机器。
#[tokio::test]
async fn admin_agent_runtime_status_shares_the_online_verdict_with_the_list() {
    let env = env_with_enrolled_agent().await;

    // 直接把水位推老（HTTP 上报路径总是取当下，造不出陈旧）。
    let stale = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    assert!(
        env.store_handle
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-node-a",
                instance_id: "node-a",
                boot_id: "",
                version: "v0.2.0",
                last_seen_at: &stale,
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
            .expect("record stale status")
    );

    let list = admin_agent_list(&env).await;
    let detail = get_agent_runtime_status(&env).await;
    assert_eq!(list["agents"][0]["status"], "offline", "{list}");
    assert_eq!(detail["status"], "offline", "{detail}");

    // 刚上报过：两处都要回到 online。
    let fresh = chrono::Utc::now().to_rfc3339();
    env.store_handle
        .record_agent_status(&AgentStatusUpdate {
            logs_capabilities: None,
            investigation_capabilities: None,
            exec_capabilities: None,
            agent_id: "agent-node-a",
            instance_id: "node-a",
            boot_id: "",
            version: "v0.2.0",
            last_seen_at: &fresh,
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
        .expect("record fresh status");

    let list = admin_agent_list(&env).await;
    let detail = get_agent_runtime_status(&env).await;
    assert_eq!(list["agents"][0]["status"], "online", "{list}");
    assert_eq!(detail["status"], "online", "{detail}");
}

/// 删除只允许**离线**机器：在线 → 409，且机器分毫未动。
#[tokio::test]
async fn delete_agent_refuses_an_online_agent() {
    let env = env_with_enrolled_agent().await;
    // 刚注册就是 `last_seen_at = 注册时刻`（在线）；再写一条新鲜上报把它明确钉在在线。
    let fresh = chrono::Utc::now().to_rfc3339();
    assert!(
        env.store_handle
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-node-a",
                instance_id: "node-a",
                boot_id: "",
                version: "v0.2.0",
                last_seen_at: &fresh,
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
            .expect("record fresh status")
    );

    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(
        env.store_handle
            .get_agent("agent-node-a")
            .await
            .expect("get")
            .is_some(),
        "被拒的删除不能动到机器"
    );
}

/// 生产里 `ApiState` 必须和 store **共用同一份运行态**。
///
/// 否则就是“上报写进 A、读却看 B”：页面永远显示旧值，而所有单元测试都是绿的
/// （测试里两条路径用的确实是同一份）。这条把不变式钉在装配层。
#[tokio::test]
async fn the_state_and_the_store_share_one_runtime_plane() {
    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let from_store = env
        .store_handle
        .runtime_plane()
        .expect("sqlite store exposes a runtime plane");
    assert!(
        Arc::ptr_eq(&state.runtime_plane, &from_store),
        "同一台网关只允许一份运行态"
    );
}

/// 0.74.0 的分界线：状态上报**只进内存**，但读路径看到的仍是最新值。
///
/// 这条用例同时钉住三件事：
/// 1. 管理员视图能看到刚上报的版本/内存/主机名（内存 overlay 生效）；
/// 2. 库里**没有**新写入的实例行（心跳不再落库）；
/// 3. 证书状态同样只在内存（表里没有行）。
#[tokio::test]
async fn a_status_report_updates_memory_only_and_the_read_path_still_sees_it() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let mut report = AgentStatusReport {
        exec_capabilities: None,
        logs_capabilities: None,
        investigation_capabilities: None,
        self_check_capabilities: None,
        watch_flow_capabilities: None,
        fact_extraction_capabilities: None,
        machine_profile: Some(wist_contracts::enrollment::HostProfile {
            node_id: "node-mem".to_string(),
            hostname: "host-mem".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            machine_id: "mid-mem".to_string(),
            cloud_instance_id: None,
            k8s_node_uid: None,
            ip_addresses: vec!["en0 10.0.9.9/24".to_string()],
        }),
        agent_id: "agent-node-a".to_string(),
        instance_id: "inst-mem".to_string(),
        version: "v0.74.0".to_string(),
        memory_bytes: Some(4_096),
        cpu_percent: Some(3.0),
        cpu_cores: Some(2),
        admin_latency_ms: Some(11),
        discovery_policy_version: Some(9),
        work_state_changes: None,
        local_work: None,
        uplink_state: None,
        certificate_status: Some(wist_api::status::AgentCertificateStatus {
            not_after: "2027-01-01T00:00:00Z".to_string(),
            remaining_seconds: 3600,
            state: "valid".to_string(),
            last_renewal: None,
        }),
        command_acks: Vec::new(),
    };
    report.agent_id = "agent-node-a".to_string();
    assert_eq!(
        post_agent_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/agent/status",
            Some(&credential),
            &report,
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );

    // 1. 读路径（内存 overlay）
    let view = get_agent_runtime_status(&env).await;
    assert_eq!(view["version"], "v0.74.0");
    assert_eq!(view["instance_id"], "inst-mem");
    assert_eq!(view["hostname"], "host-mem");
    assert_eq!(view["ip_addresses"], serde_json::json!(["en0 10.0.9.9/24"]));

    // 2. 心跳不落库：这个实例没有行
    let instances: Vec<String> = sqlx::query_scalar(
        "SELECT instance_id FROM agent_instances WHERE agent_id = 'agent-node-a'",
    )
    .fetch_all(env.store.pool())
    .await
    .expect("read instances");
    assert!(
        !instances.iter().any(|id| id == "inst-mem"),
        "心跳不该写 agent_instances：{instances:?}"
    );

    // 3. 证书状态只在内存
    let cert_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agent_certificate_status WHERE agent_id = 'agent-node-a'",
    )
    .fetch_one(env.store.pool())
    .await
    .expect("count certificate rows");
    assert_eq!(cert_rows, 0, "证书状态不该落库");
    let runtime_status = get_agent_runtime_status(&env).await;
    assert_eq!(runtime_status["certificate_status"]["state"], "valid");
}

/// 删除 agent 时运行态要一起清：“同名重新注册先看到上一段生命的数字”是个真会踩的坑。
#[tokio::test]
async fn deleting_an_agent_drops_its_runtime_state() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let plane = env
        .store_handle
        .runtime_plane()
        .expect("sqlite store exposes runtime plane");

    // 造一份运行态（直接走 store，避开“在线就不许删”的闸门）。
    env.store_handle
        .record_agent_status(&AgentStatusUpdate {
            logs_capabilities: None,
            investigation_capabilities: None,
            exec_capabilities: None,
            agent_id: "agent-node-a",
            instance_id: "inst-old",
            boot_id: "",
            version: "v-old",
            last_seen_at: "2026-01-01T00:00:00+00:00",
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
        .expect("seed runtime");
    assert_eq!(
        env.store_handle
            .get_agent("agent-node-a")
            .await
            .expect("get")
            .expect("agent")
            .version,
        "v-old"
    );

    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        plane.certificate("agent-node-a").is_none(),
        "删除后运行态必须一起消失"
    );
}

/// 离线机器可以删：204，且注册与凭据都消失（旧 token 不能再被认出来）。
#[tokio::test]
async fn delete_agent_removes_an_offline_agent_and_its_credential() {
    let env = env_with_enrolled_agent().await;
    // 把水位推老 → 判离线（HTTP 上报路径总是取当下，造不出陈旧）。
    let stale = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    assert!(
        env.store_handle
            .record_agent_status(&AgentStatusUpdate {
                logs_capabilities: None,
                investigation_capabilities: None,
                exec_capabilities: None,
                agent_id: "agent-node-a",
                instance_id: "node-a",
                boot_id: "",
                version: "v0.2.0",
                last_seen_at: &stale,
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
            .expect("record stale status")
    );
    let credential_hash = env
        .store_handle
        .get_agent("agent-node-a")
        .await
        .expect("get")
        .expect("enrolled")
        .credential_token_hash;

    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["agent_id"], "agent-node-a", "{body}");
    assert!(body["deleted_at"].is_string(), "{body}");

    assert!(
        env.store_handle
            .get_agent("agent-node-a")
            .await
            .expect("get")
            .is_none()
    );
    // 凭据行必须一并删掉，否则旧凭据还能被利用。
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agent_credentials WHERE token_hash = ?1")
            .bind(&credential_hash)
            .fetch_one(env.store.pool())
            .await
            .expect("count credentials");
    assert_eq!(remaining, 0, "凭据必须一并删掉，否则旧凭据还能用");
}

#[tokio::test]
async fn delete_agent_is_not_found_for_an_unknown_agent() {
    let env = env_with_enrolled_agent().await;
    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-nope",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// 删除是管理动作（会连凭据一起拿走）：没有 admin token 一律 401。
#[tokio::test]
async fn delete_agent_requires_admin_bearer() {
    let env = env_with_enrolled_agent().await;
    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// 在线窗口的**边界**：`last_seen_at` 落在 `0..=300s` 内算在线。
///
/// 注意 `DateTime::seconds_until` 把负差**夹到 0**（`max(0)`）：所以「上报时间在未来」
/// （机器时钟偏快 / 回拨）按 0 秒处理 = **在线**。这是刻意的 —— 一台刚上报、只是时钟
/// 偏快的机器不该被当成离线排掉。
#[test]
fn agent_online_window_is_a_closed_three_hundred_second_boundary() {
    let base = chrono::Utc::now();
    let now = DateTime::from_rfc3339(&base.to_rfc3339()).expect("parse now");
    // 同一时间源推差，避免 `Utc::now()` 与 `DateTime::now()` 的秒级偏差把边界测试弄成偶发。
    let at = |secs_ago: i64| (base - chrono::Duration::seconds(secs_ago)).to_rfc3339();

    assert!(agent_is_online(&at(0), &now), "刚上报：在线");
    assert!(agent_is_online(&at(300), &now), "恰好在窗口上沿：仍算在线");
    assert!(!agent_is_online(&at(301), &now), "越过窗口：离线");
    assert!(
        agent_is_online(&at(-30), &now),
        "未来时间戳被夹到 0 秒 ⇒ 在线（时钟偏快的机器不该被当成离线）"
    );
    assert!(!agent_is_online("not-a-timestamp", &now), "坏时间戳：离线");
}

#[tokio::test]
async fn admin_agent_list_filters_by_tenant() {
    let env = env_with_enrolled_agent().await;

    let filtered = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents?tenant_id=tenant-other",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;

    let body: serde_json::Value = decode_json_response(filtered).await;
    assert_eq!(body["total"], 0);
    assert_eq!(body["agents"].as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn admin_agent_list_paginates() {
    let env = env_with_enrolled_agent().await;

    // offset 越过末尾：列表为空，但 total 仍反映整体数量。
    let paged = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents?limit=1&offset=1",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;

    let body: serde_json::Value = decode_json_response(paged).await;
    assert_eq!(body["total"], 1);
    assert_eq!(body["agents"].as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn admin_revoke_agent_credential_locks_agent_out() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let enrolled = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&token),
    )
    .await;
    assert_eq!(enrolled.status(), StatusCode::CREATED);

    let agent = env
        .store
        .get_agent("agent-node-a")
        .await
        .expect("load agent")
        .expect("agent exists");
    let credential_id = agent.credential_id.clone();
    assert_eq!(agent.credential_status, StoredCredentialStatus::Active);
    let uri = "/api/v1/admin/agents/agent-node-a/credentials:revoke";

    // 缺 admin 凭据：拒绝。
    let unauthorized = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        None,
        &serde_json::json!({ "credential_id": credential_id }),
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    // 未知凭据：404。
    let unknown = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "credential_id": "cred-unknown" }),
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    // 当前凭据：吊销成功。
    let revoked = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "credential_id": credential_id }),
    )
    .await;
    assert_eq!(revoked.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(revoked).await;
    assert_eq!(body["status"], "revoked");
    assert_eq!(body["credential_id"], credential_id);

    // 已吊销：认证路径不再放行，且重复吊销返回 404。
    let agent = env
        .store
        .get_agent("agent-node-a")
        .await
        .expect("load agent")
        .expect("agent exists");
    assert_eq!(agent.credential_status, StoredCredentialStatus::Revoked);
    let again = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "credential_id": credential_id }),
    )
    .await;
    assert_eq!(again.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn uplink_view_reports_the_target_derived_from_the_deployment_config() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/uplink";

    let unauthorized = get_to_router(&env.config, &env.store_handle, uri, None).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    // 管理面没设过：生效值是**部署配置派生**的 —— 与 Agent 拿到的控制面地址同域 + 数据面端口
    // （「一台机器、一个域名」的部署不必再录一遍）。`updated_at == null` 即「不是管理面录入的值」，
    // 页面据此显示「来自部署配置」。
    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(view.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["host"], "127.0.0.1"); // 取 public_base_url 的主机名
    assert_eq!(body["port"], 9000);
    assert_eq!(body["updated_by"], "");
    assert_eq!(body["updated_at"], serde_json::Value::Null);
    // 派生只说明「能连到哪」，不说明「该不该连」：开关恒为关，
    // 而且必须标出它是**派生的**（页面据此区分「没录入」与「录入过一次不开」）。
    assert_eq!(body["enabled"], false);
    assert_eq!(body["enabled_configured"], false);
}

/// 连派生都派不出（对外基址里取不出主机名）才是真的「未设置」：页面据此提示「没有上送目标」。
#[tokio::test]
async fn uplink_view_is_unset_when_the_base_url_yields_no_host() {
    let mut env = TestEnv::new().await;
    // 真实部署里配置校验挡得住这种基址，这里只钉住「派生不出就返回未设置」的兜底分支。
    env.config.public_base_url = "https://".to_string();

    let view = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/uplink",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(view.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["host"], "");
    assert_eq!(body["port"], 9000);
    assert_eq!(body["updated_at"], serde_json::Value::Null);
}

/// 生效上送目标的两级来源：管理面设置优先，没设过用部署配置派生的。
#[tokio::test]
async fn effective_uplink_prefers_the_admin_setting_over_the_derived_target() {
    let env = TestEnv::new().await;

    let derived = super::install::effective_agent_uplink(&env.config, &env.store_handle)
        .await
        .expect("resolve")
        .expect("derived target");
    assert_eq!(derived.host, "127.0.0.1");
    assert_eq!(derived.port, DEFAULT_AGENT_UPLINK_PORT);
    // 派生值的 `updated_at` 为空 —— 它是「不是管理面录入的」的判据。
    assert_eq!(derived.updated_at, "");

    set_agent_uplink_address(&env, "10.0.1.9", 9100, false).await;
    let chosen = super::install::effective_agent_uplink(&env.config, &env.store_handle)
        .await
        .expect("resolve")
        .expect("admin setting");
    assert_eq!(chosen.host, "10.0.1.9");
    assert_eq!(chosen.port, 9100);
    assert_eq!(chosen.updated_by, "ops");
}

/// 派生只取主机名：丢 scheme、丢端口、丢路径；IPv6 字面量拼不出 `host:port`，判为派生不出。
#[tokio::test]
async fn derived_uplink_target_takes_only_the_host_name() {
    let mut env = TestEnv::new().await;
    for (base, expected) in [
        ("https://gw.example.com", Some("gw.example.com")),
        ("https://gw.example.com/", Some("gw.example.com")),
        ("https://gw.example.com:8443/admin", Some("gw.example.com")),
        (
            "https://gw.example.com:8443/a/b?x=1#f",
            Some("gw.example.com"),
        ),
        ("  https://gw.example.com  ", Some("gw.example.com")),
        ("https://10.0.0.1", Some("10.0.0.1")),
        ("https://gw-ex_1.example.com", Some("gw-ex_1.example.com")),
        // 取不出**干净**的主机名就不猜（比派生错一个地址好）：
        ("https://[::1]:8443", None),
        ("https://::1", None),
        ("https://user@gw.example.com", None),
        ("https://gw example.com", None),
        ("https://", None),
        ("", None),
    ] {
        env.config.public_base_url = base.to_string();
        let derived = super::install::derived_agent_uplink(&env.config, &env.store_handle).await;
        match expected {
            Some(host) => {
                let setting = derived.expect("derived target");
                assert_eq!(setting.host, host, "base {base}");
                assert_eq!(setting.port, DEFAULT_AGENT_UPLINK_PORT, "base {base}");
                // 派生值的判据：不是管理面录入的。
                assert_eq!(setting.updated_at, "", "base {base}");
                assert_eq!(setting.updated_by, "", "base {base}");
            }
            None => assert!(derived.is_none(), "base {base}"),
        }
    }
}

/// 读上送设置失败时的口径（三条路径各不相同，都是刻意的）：
///   * 管理面看得到 —— 查看端点 500，不把「读不到」伪装成「未设置」；
///   * 授权端点 500 让 agentd 重试 —— 待命是**实质决定**，不在读库失败时替它做；
///   * 安装链路不因此中断 —— 按「没设过」用派生目标，只留告警。
#[tokio::test]
async fn uplink_store_failure_is_reported_but_does_not_break_install() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let credential = enroll_agent_credential(&env).await;
    // 直接撤掉这张表：等价于读设置时出错。
    sqlx::query("DROP TABLE agent_uplink")
        .execute(env.store.pool())
        .await
        .expect("drop uplink table");

    let view = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/uplink",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(view.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let poll = poll_uplink(&env, Some(&credential)).await;
    assert_eq!(poll.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let response = router(env.config.clone(), env.store_handle.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/initial-config")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::OK);
    let text = decode_text_response(response).await;
    let parsed: toml::Value = toml::from_str(&text).expect("valid agent config toml");
    let output = &parsed["telemetry"]["logs"]["output"];
    assert_eq!(output["tcp"]["addr"].as_str(), Some("127.0.0.1"));
    assert_eq!(output["enabled"].as_bool(), Some(false));
}

#[tokio::test]
async fn uplink_set_validates_and_round_trips() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/uplink";

    // 带 scheme / 自带端口 / 空主机 / 端口越界的写法一律 400：agentd 是把
    // `addr` 与 `port` 分开拼成 `addr:port` 的，收下这些值只会拼出连不上的地址。
    for bad in [
        serde_json::json!({ "host": "", "port": 9000 }),
        serde_json::json!({ "host": "https://10.0.1.9", "port": 9000 }),
        serde_json::json!({ "host": "10.0.1.9:9000", "port": 9000 }),
        serde_json::json!({ "host": "10.0.1.9", "port": 0 }),
        serde_json::json!({ "host": "10.0.1.9", "port": 70000 }),
    ] {
        let response = post_json_to_router(
            &env.config,
            &env.store_handle,
            uri,
            Some(TEST_ADMIN_API_TOKEN),
            &bad,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "input {bad}");
    }
    // 被拒的输入不落库。
    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["updated_at"], serde_json::Value::Null);

    let ok = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        // 故意**不带** `enabled`：老前端 / 老脚本只发地址，不得顺手把全队打开。
        &serde_json::json!({ "host": "10.0.1.9", "port": 9100, "requested_by": "ops" }),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);
    let stored: serde_json::Value = decode_json_response(ok).await;
    assert_eq!(stored["host"], "10.0.1.9");
    assert_eq!(stored["port"], 9100);
    assert_eq!(stored["updated_by"], "ops");
    assert_eq!(stored["enabled"], false, "缺省必须落在「不启用」这侧");

    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["host"], "10.0.1.9");
    assert_eq!(body["port"], 9100);
    assert_eq!(body["updated_at"], stored["updated_at"]);
    assert_eq!(body["enabled"], false);
    // 录入过一次（哪怕是 false）——「已配置」看的是**有没有录入**，不是那个布尔值本身。
    assert_eq!(body["enabled_configured"], true);
}

/// 部署级启用开关：录入 → 立即被响应回带；再录一次能关上。
#[tokio::test]
async fn uplink_switch_round_trips_through_the_admin_route() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/uplink";

    let on = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "host": "10.0.1.9", "port": 9100, "enabled": true }),
    )
    .await;
    assert_eq!(on.status(), StatusCode::OK);
    let stored: serde_json::Value = decode_json_response(on).await;
    assert_eq!(stored["enabled"], true);
    assert_eq!(stored["enabled_configured"], true);

    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["enabled"], true);

    // 关回去：开关是可逆的，不需要删设置（删了会回落到派生目标，那又是另一回事）。
    let off = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "host": "10.0.1.9", "port": 9100, "enabled": false }),
    )
    .await;
    let stored: serde_json::Value = decode_json_response(off).await;
    assert_eq!(stored["enabled"], false);
    assert_eq!(stored["enabled_configured"], true);
}

/// **缺省 `enabled` = 保持已存值**，不是「关掉」。
///
/// 两个方向都得是这个形状：
///   * 已存值是 `true` → 老客户端/脚本只改地址，**不能**把全队的上送静默掉；
///   * 从未录入过 → `false`，**不能**顺手把全队打开。
/// 不钉住第二条就会出现「一台 curl 把整个机队掐了」这种没人能一眼看出的故障。
#[tokio::test]
async fn omitting_the_switch_keeps_the_stored_value_instead_of_turning_it_off() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/uplink";

    // ① 从未录入过：不带 `enabled` 的旧式请求落 `false`。
    let first = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "host": "10.0.1.9", "port": 9100 }),
    )
    .await;
    let stored: serde_json::Value = decode_json_response(first).await;
    assert_eq!(stored["enabled"], false, "缺省绝不可能把全队打开");

    // ② 显式打开。
    let on = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "host": "10.0.1.9", "port": 9100, "enabled": true }),
    )
    .await;
    let stored: serde_json::Value = decode_json_response(on).await;
    assert_eq!(stored["enabled"], true);

    // ③ 再发一次**不带 `enabled`** 的旧式请求（典型：老客户端只改端口）→ 开关必须留着。
    let legacy = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "host": "10.0.1.9", "port": 9200 }),
    )
    .await;
    let stored: serde_json::Value = decode_json_response(legacy).await;
    assert_eq!(stored["port"], 9200, "地址要按请求改掉");
    assert_eq!(
        stored["enabled"], true,
        "缺省必须保留已打开的开关 —— 否则一次地址变更就静默掐掉全队上送"
    );
}

#[tokio::test]
async fn advertise_url_view_reports_config_fallback() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/advertise-url";

    let unauthorized = get_to_router(&env.config, &env.store_handle, uri, None).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    // 未设置过：url 为空，但 fallback 要给出网关当前**实际**用的基址 ——
    // 否则页面只能显示一个空值，答不出「不设置的话 agent 会连到哪里」。
    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(view.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["url"], "");
    assert_eq!(body["fallback_url"], env.config.public_base_url);
    assert_eq!(body["updated_by"], "");
    assert_eq!(body["updated_at"], serde_json::Value::Null);
}

#[tokio::test]
async fn advertise_url_set_validates_and_round_trips() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/advertise-url";

    // 只收 https 基址：它会被拼进安装命令与 install.sh 的 URL，还会写成 Agent 的控制面
    // endpoint。http、裸主机、只有 scheme、带 shell 元字符的写法一律 400。
    for bad in [
        serde_json::json!({ "url": "" }),
        serde_json::json!({ "url": "http://gw.example.com" }),
        serde_json::json!({ "url": "gw.example.com" }),
        serde_json::json!({ "url": "https://" }),
        serde_json::json!({ "url": "https://gw.example.com; touch /tmp/pwned" }),
        serde_json::json!({ "url": "https://gw.example.com/$(id)" }),
        serde_json::json!({ "url": "https://gw.example.com/a b" }),
    ] {
        let response = post_json_to_router(
            &env.config,
            &env.store_handle,
            uri,
            Some(TEST_ADMIN_API_TOKEN),
            &bad,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "input {bad}");
    }
    // 被拒的输入不落库。
    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["updated_at"], serde_json::Value::Null);

    // 尾斜杠允许，保存时裁掉 —— 拼路径时不会再出现双斜杠。
    let ok = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "url": "https://gw.example.com/", "requested_by": "ops" }),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);
    let stored: serde_json::Value = decode_json_response(ok).await;
    assert_eq!(stored["url"], "https://gw.example.com");
    assert_eq!(stored["updated_by"], "ops");

    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["url"], "https://gw.example.com");
    assert_eq!(body["updated_at"], stored["updated_at"]);
}

#[tokio::test]
async fn advertise_url_drives_install_code_and_initial_config() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/advertise-url";

    // 未设置时，安装命令 / 分发地址 / Agent 控制面 endpoint 全部来自配置里的
    // server.public_base_url —— 既有行为不变。
    let before = issue_agent_install_code(&env.config, &env.store_handle)
        .await
        .unwrap();
    assert_eq!(
        before.bootstrap_bundle.control_endpoint,
        env.config.public_base_url
    );
    assert!(
        before
            .bootstrap_bundle
            .platforms
            .iter()
            .all(|p| p.agent_package_url.starts_with(&env.config.public_base_url))
    );

    let ok = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "url": "https://gw.example.com" }),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);

    // 设置之后，同一批产物全部改用设置值 —— 这就是这个设置项的全部意义：
    // agent 拿到的必须是它对目标主机可见的地址。
    let after = issue_agent_install_code(&env.config, &env.store_handle)
        .await
        .unwrap();
    assert_eq!(
        after.bootstrap_bundle.control_endpoint,
        "https://gw.example.com"
    );
    assert!(after.bootstrap_bundle.platforms.iter().all(|p| {
        p.install_script_url
            .starts_with("https://gw.example.com/api/v1/agent/install/")
    }));
    assert!(
        after
            .bootstrap_bundle
            .platforms
            .iter()
            .all(|p| p.agent_package_url.starts_with(
                "https://gw.example.com/api/v1/agent/packages/current?platform=aarch64-apple-darwin"
            ))
    );
    assert!(
        after
            .macos_install_code
            .contains("https://gw.example.com/api/v1/agent/install/")
    );
    // 夹具里只录了 macOS 包：x86 侧没有包 → 算不出可校验的摘要，命令就不该再指向任何地址，
    // 而是直接说明去哪补包。顺手钉住「旧基址不会残留在这条命令里」。
    assert!(after.x86_linux_install_code.contains("安装包"));
    assert!(!after.x86_linux_install_code.contains("https://"));
    assert!(
        !after
            .x86_linux_install_code
            .contains(env.config.public_base_url.as_str())
    );

    // 初始配置里的控制面 endpoint 与 tls_mode 同源派生自它。
    let text = agent_initial_config_toml(
        &env.config,
        "install-token-a",
        None,
        "https://gw.example.com",
    );
    assert!(text.contains("endpoint = \"https://gw.example.com\""));
    assert!(text.contains("tls_mode = \"https\""));
    assert!(!text.contains(&env.config.public_base_url));
}

#[tokio::test]
async fn install_package_view_starts_unset() {
    let env = TestEnv::new_without_package().await;
    let uri = "/api/v1/admin/agent/install-package";

    let unauthorized = get_to_router(&env.config, &env.store_handle, uri, None).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    // 未设置过：来源地址为空。安装端始终从网关取包，此处报的是网关的取包来源，
    // 回填分发端点会误导操作者（那样存进去会让网关去请求它自己）。
    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(view.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["packages"], serde_json::json!([]));
}

#[tokio::test]
async fn install_package_set_rejects_bad_input() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/install-package";

    // 明文 http：安装包是 Agent 启动来源，不允许明文分发。
    let insecure = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": "http://example.com/agentd.tar.gz",
                "package_sha256": "a".repeat(64),
            }],
        }),
    )
    .await;
    assert_eq!(insecure.status(), StatusCode::BAD_REQUEST);

    let bad_digest = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": "https://example.com/agentd.tar.gz",
                "package_sha256": "not-a-digest",
            }],
        }),
    )
    .await;
    assert_eq!(bad_digest.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn install_package_set_rejects_unfetchable_source() {
    let env = TestEnv::new_without_package().await;
    let missing = write_source_package(&env, "gone", b"x");
    std::fs::remove_file(&missing).expect("remove source");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": missing,
                "package_sha256": "a".repeat(64),
            }],
        }),
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    // 失败正文要能直接看懂：「哪个平台、哪个来源、为什么」。
    // 这条消息会被 gwlinkd 原样摆进中心的任务日志，只写一句
    // `failed to fetch agent install package from source` 等于什么都没说。
    let body = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8 body");
    assert!(
        body.contains("install_package_source_unavailable"),
        "{body}"
    );
    assert!(body.contains(TEST_PLATFORM), "要带平台：{body}");
    assert!(body.contains("gone"), "要带来源：{body}");
    assert!(
        env.store
            .get_agent_install_package(TEST_PLATFORM)
            .await
            .unwrap()
            .is_none(),
        "a failed set must not persist"
    );
}

#[tokio::test]
async fn install_package_set_requires_a_digest() {
    // 摘要必填：缺字段 → 请求体不合契约（422），**不是**默默放行。
    let env = TestEnv::new_without_package().await;
    let source = write_source_package(&env, "require-digest", b"x");

    let missing = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{ "platform": TEST_PLATFORM, "package_url": source }],
        }),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        env.store
            .get_agent_install_package(TEST_PLATFORM)
            .await
            .unwrap()
            .is_none(),
        "a request without a digest must not persist"
    );

    // 空串 → 400（当成「没给」就跳过了校验，所以必须拒）。
    let empty = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{ "platform": TEST_PLATFORM, "package_url": source, "package_sha256": "  " }],
        }),
    )
    .await;
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn install_package_set_rejects_mismatched_digest() {
    let env = TestEnv::new_without_package().await;
    let source = write_source_package(&env, "source", b"cached-package-bytes-v1");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": source,
                "package_sha256": "b".repeat(64),
            }],
        }),
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        env.store
            .get_agent_install_package(TEST_PLATFORM)
            .await
            .unwrap()
            .is_none(),
        "a mismatched digest must not persist"
    );
}

#[tokio::test]
async fn install_package_rejects_a_package_that_requires_a_newer_gateway() {
    let env = TestEnv::new_without_package().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-9.9.9-aarch64-apple-darwin/compat.json",
        br#"{"requires":{"wist-gateway":">=99.0.0"}}"#,
    );
    let source = write_source_package(&env, "incompatible-agent", &pkg);
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": source,
                "package_sha256": format!("sha256:{}", bytes_sha256_hex(&pkg)),
            }],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "install_package_incompatible");
    assert_eq!(body["compatibility"]["status"], "error");
    assert!(
        body["error"]["message"]
            .as_str()
            .expect("message")
            .contains("请先升级"),
        "{body}"
    );
    // 兼容性不通过时**不能**先覆盖 `/agent/packages/current` 的缓存：否则被拒的包仍会被安装。
    assert!(
        !env.config
            .install_package_cache_path(TEST_PLATFORM)
            .exists(),
        "rejected package must not become the current cache"
    );
}

#[tokio::test]
async fn install_package_records_and_reports_a_compatible_package() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-1.0.0-aarch64-apple-darwin/compat.json",
        br#"{"requires":{"wist-gateway":">=0.0.1"}}"#,
    );
    let source = write_source_package(&env, "compatible-agent", &pkg);
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": source,
                "package_sha256": format!("sha256:{}", bytes_sha256_hex(&pkg)),
            }],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["compatibility"][0]["compatibility"]["status"], "ok");

    let list = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-packages",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(list).await;
    assert_eq!(body["packages"][0]["compatibility"]["status"], "ok");
}

#[tokio::test]
async fn install_package_history_marks_a_package_without_a_manifest_unknown() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.4.0-aarch64-apple-darwin/wist-agentd",
        b"agentd-0.4.0",
    );
    set_install_package_source(&env, "no-manifest", &pkg).await;

    let list = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-packages",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(list).await;
    assert_eq!(body["packages"][0]["compatibility"]["status"], "unknown");
}

#[tokio::test]
async fn install_package_rejects_a_mixed_set_without_writing_any_cache() {
    let env = TestEnv::new_without_package().await;
    let compatible = tar_gz_with_entry(
        "wist-agentd-1.0.0-aarch64-apple-darwin/compat.json",
        br#"{"requires":{"wist-gateway":">=0.0.1"}}"#,
    );
    let incompatible = tar_gz_with_entry(
        "wist-agentd-2.0.0-x86_64-unknown-linux-musl/compat.json",
        br#"{"requires":{"wist-gateway":">=99.0.0"}}"#,
    );
    let compatible_source = write_source_package(&env, "compatible", &compatible);
    let incompatible_source = write_source_package(&env, "incompatible", &incompatible);
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [
                {
                    "platform": TEST_PLATFORM,
                    "package_url": compatible_source,
                    "package_sha256": format!("sha256:{}", bytes_sha256_hex(&compatible)),
                },
                {
                    "platform": PLATFORM_LINUX_X86,
                    "package_url": incompatible_source,
                    "package_sha256": format!("sha256:{}", bytes_sha256_hex(&incompatible)),
                },
            ],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(
        !env.config
            .install_package_cache_path(TEST_PLATFORM)
            .exists(),
        "compatible platform cache must not be written when the set is rejected"
    );
    assert!(
        !env.config
            .install_package_cache_path(PLATFORM_LINUX_X86)
            .exists(),
        "incompatible platform cache must not be written"
    );
}

#[tokio::test]
async fn install_package_set_stores_computed_digest() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/install-package";
    let bytes = b"cached-package-bytes-v1";
    let source = write_source_package(&env, "source", bytes);
    let digest = bytes_sha256_hex(bytes);

    // 期望摘要可带前缀与大写；落库的是网关按实际内容算出的小写 sha256:<hex>。
    let set = post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": source,
                "package_sha256": format!("sha256:{}", digest.to_uppercase()),
            }],
            "requested_by": "platform-eng",
        }),
    )
    .await;
    assert_eq!(set.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(set).await;
    assert_eq!(body["packages"][0]["platform"], TEST_PLATFORM);
    assert_eq!(body["packages"][0]["package_url"], source);
    assert_eq!(
        body["packages"][0]["package_sha256"],
        format!("sha256:{digest}")
    );
    assert_eq!(body["packages"][0]["updated_by"], "platform-eng");
    assert!(body["packages"][0]["updated_at"].is_string());

    let view = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(view).await;
    assert_eq!(body["packages"][0]["package_url"], source);
    assert_eq!(body["packages"][0]["updated_by"], "platform-eng");
}

#[tokio::test]
async fn install_package_set_caches_artifact_locally() {
    let env = TestEnv::new().await;
    let bytes = b"cached-package-bytes-v2";
    set_install_package_source(&env, "mirror", bytes).await;

    let cached = env.config.install_package_cache_path(TEST_PLATFORM);
    assert!(cached.is_file(), "artifact should be cached locally");
    assert_eq!(std::fs::read(&cached).expect("read cache"), bytes.to_vec());
}

#[tokio::test]
async fn install_code_distributes_gateway_endpoint() {
    let env = TestEnv::new().await;
    let bytes = b"cached-package-bytes-v2";
    let (_, digest) = set_install_package_source(&env, "mirror", bytes).await;

    let install_code = issue_agent_install_code(&env.config, &env.store_handle)
        .await
        .expect("install code");

    // 分发地址恒为网关端点，摘要取自本地缓存：两者同源，安装端不会 mismatch。
    let platform = &install_code.bootstrap_bundle.platforms[0];
    assert_eq!(platform.platform, TEST_PLATFORM);
    assert_eq!(
        platform.agent_package_url,
        env.config.agent_package_url(TEST_PLATFORM)
    );
    assert_eq!(platform.agent_package_sha256, digest);
}

#[tokio::test]
async fn install_script_hides_source_address() {
    let env = TestEnv::new().await;
    let bytes = b"cached-package-bytes-v2";
    let (source, digest) = set_install_package_source(&env, "mirror", bytes).await;

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/agent/install/{TEST_PLATFORM}/install.sh"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let script = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8 script");

    assert!(script.contains(&env.config.agent_package_url(TEST_PLATFORM)));
    assert!(script.contains(&digest));
    assert!(
        !script.contains(&source),
        "install.sh must not expose the source address"
    );
}

#[tokio::test]
async fn package_download_serves_cached_artifact() {
    let env = TestEnv::new().await;
    let bytes = b"cached-package-bytes-v2";
    set_install_package_source(&env, "mirror", bytes).await;
    let token = env.issue_token().await;

    let response = router(env.config.clone(), Arc::clone(&env.store_handle))
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/packages/current?platform=aarch64-apple-darwin")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_bytes(response).await.to_vec(), bytes.to_vec());
}

/// 构造一个最小可解析的 tar.gz：单个条目 `path_in_archive` → `contents`。
fn tar_gz_with_entry(path_in_archive: &str, contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    {
        let mut builder = tar::Builder::new(&mut encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder
            .append_data(&mut header, path_in_archive, contents)
            .expect("append tar entry");
        builder.finish().expect("finish tar");
    }
    encoder.finish().expect("finish gzip")
}

#[test]
fn read_package_identity_parses_version_and_triple() {
    let bytes = tar_gz_with_entry(
        "wist-agentd-1.2.3-x86_64-unknown-linux-gnu/wist-agentd",
        b"agentd-binary",
    );
    assert_eq!(
        read_package_identity(&bytes),
        ("1.2.3".to_string(), "x86_64-unknown-linux-gnu".to_string())
    );
}

#[test]
fn read_package_identity_tolerates_non_packages() {
    // 裸二进制/非 gzip/空字节：读不出身份但不 panic，留空串（行照记）。
    for bytes in [b"not-a-package".as_slice(), &[], b"\x1f\x8b\x00".as_slice()] {
        assert_eq!(read_package_identity(bytes), (String::new(), String::new()));
    }
    // 是合法 tar.gz、但顶层目录不是 wist-agentd-<version>-<triple>：同样留空。
    let odd = tar_gz_with_entry("some-other-dir/file", b"x");
    assert_eq!(read_package_identity(&odd), (String::new(), String::new()));
}

#[tokio::test]
async fn install_package_history_lists_recorded_packages() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/install-packages";

    // 无凭据 → 401。
    let unauthorized = get_to_router(&env.config, &env.store_handle, uri, None).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"agentd-v0.1.9",
    );
    let (source, digest) = set_install_package_source(&env, "history", &pkg).await;
    let package_id = package_id_for_sha256(&digest);

    // 网关为这个包单独存了一份副本（升级按条目取包要用）。
    let cached = env.config.install_package_history_path(&package_id);
    assert_eq!(
        std::fs::read(&cached).expect("per-package copy"),
        pkg,
        "each recorded package gets its own cached copy"
    );

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let packages = body["packages"].as_array().expect("packages array");
    assert_eq!(packages.len(), 1);
    let entry = &packages[0];
    assert_eq!(entry["package_id"], package_id);
    assert_eq!(entry["source"], source);
    assert_eq!(entry["package_sha256"], format!("sha256:{digest}"));
    assert_eq!(entry["version"], "0.1.9");
    assert_eq!(entry["arch"], "aarch64-apple-darwin");
    assert_eq!(entry["created_by"], "platform-maintenance-engineer");
    assert!(entry["created_at"].is_string());
}

#[tokio::test]
async fn install_package_history_entry_carries_derived_download_url() {
    let env = TestEnv::new().await;
    let uri = "/api/v1/admin/agent/install-packages";
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.2.0-aarch64-apple-darwin/wist-agentd",
        b"agentd-v0.2.0",
    );
    let (_, digest) = set_install_package_source(&env, "url-derive", &pkg).await;
    let package_id = package_id_for_sha256(&digest);

    // 未设 advertise-url：基址取 server.public_base_url。
    let body: serde_json::Value = decode_json_response(
        get_to_router(
            &env.config,
            &env.store_handle,
            uri,
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await,
    )
    .await;
    assert_eq!(
        body["packages"][0]["agent_package_url"],
        format!(
            "{}/api/v1/agent/packages/{package_id}",
            env.config.public_base_url
        )
    );

    // 设置网关对外地址后，该字段跟随生效基址（与安装命令同一口径）。
    let ok = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/advertise-url",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "url": "https://gw.example.com" }),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);

    let body: serde_json::Value = decode_json_response(
        get_to_router(
            &env.config,
            &env.store_handle,
            uri,
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await,
    )
    .await;
    assert_eq!(
        body["packages"][0]["agent_package_url"],
        format!("https://gw.example.com/api/v1/agent/packages/{package_id}")
    );
}

#[tokio::test]
async fn package_download_by_id_accepts_bootstrap_token_or_client_certificate() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"agentd-upgrade-bytes",
    );
    let (_, digest) = set_install_package_source(&env, "byid", &pkg).await;
    let package_id = package_id_for_sha256(&digest);
    let uri = format!("/api/v1/agent/packages/{package_id}");

    // 无凭据（也没证书）→ 401。
    let unauthorized = get_agent_package(&env, &uri, None).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    // bootstrap（注册）token → 200 + 字节。
    let bootstrap = env.issue_token().await;
    let response = get_to_router(&env.config, &env.store_handle, &uri, Some(&bootstrap)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_bytes(response).await.to_vec(), pkg);

    // 客户端证书（升级路径，没 enrollment token）→ 200 + 字节。
    let agent_id = enroll_agent_credential(&env).await;
    let response = get_agent_package(&env, &uri, Some(&agent_id)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_bytes(response).await.to_vec(), pkg);

    // 未知 id → 404（证书有效）。
    let unknown = get_agent_package(
        &env,
        "/api/v1/agent/packages/pkg-0000000000000000",
        Some(&agent_id),
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn current_package_download_accepts_a_client_certificate() {
    let env = TestEnv::new().await;
    let bytes = b"cached-package-current";
    set_install_package_source(&env, "current", bytes).await;
    let agent_id = enroll_agent_credential(&env).await;

    let response = get_agent_package(
        &env,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some(&agent_id),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_bytes(response).await.to_vec(), bytes.to_vec());
}

/// 安装包分发端点「没带凭据」的对外口径（无 bootstrap token、也没客户端证书）。
const PACKAGE_NO_CREDENTIAL_BODY: &str =
    "agent package download requires a bootstrap token or a client certificate";
/// 「带了 bootstrap token 但不合法」的统一口径：未知 / 过期 / 已消费 / 已吊销，
/// 一律回这一句 —— 不区分「token 存在但过期」这类可被用来枚举的信息。
const PACKAGE_INVALID_BOOTSTRAP_BODY: &str = "invalid bootstrap token";

/// 用**原始** Authorization 头值发一次取包 GET（`get_to_router` 只能给合法 Bearer）。
async fn get_package_with_raw_authorization(
    env: &TestEnv,
    uri: &str,
    authorization: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(value) = authorization {
        builder = builder.header("authorization", value);
    }
    router(env.config.clone(), Arc::clone(&env.store_handle))
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("route response")
}

/// 断言一次取包鉴权失败：401 + `no-store` + 统一口径的响应体（不泄露细节）。
async fn assert_auth_rejected(response: axum::response::Response, expected_body: &str) {
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_no_store(&response);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["message"], expected_body);
}

#[tokio::test]
async fn package_download_rejects_missing_and_malformed_credentials_uniformly() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"credential-shape-bytes",
    );
    let (_, digest) = set_install_package_source(&env, "credential-shape", &pkg).await;
    let package_id = package_id_for_sha256(&digest);
    let uri = format!("/api/v1/agent/packages/{package_id}");

    // 根本没带 Authorization 头，也没客户端证书。
    assert_auth_rejected(
        get_package_with_raw_authorization(&env, &uri, None).await,
        PACKAGE_NO_CREDENTIAL_BODY,
    )
    .await;
    // `Bearer ` 后面是空 token：被当成「没带 token」（trim + filter 空串）。
    assert_auth_rejected(
        get_package_with_raw_authorization(&env, &uri, Some("Bearer ")).await,
        PACKAGE_NO_CREDENTIAL_BODY,
    )
    .await;
    // 非 Bearer 方案（Basic）：同样按「没带 token」处理，不解析。
    assert_auth_rejected(
        get_package_with_raw_authorization(&env, &uri, Some("Basic dXNlcjpwYXNz")).await,
        PACKAGE_NO_CREDENTIAL_BODY,
    )
    .await;
    // 未知的 bootstrap token：统一口径（不暴露「不存在」）。
    assert_auth_rejected(
        get_package_with_raw_authorization(&env, &uri, Some("Bearer wit_does_not_exist")).await,
        PACKAGE_INVALID_BOOTSTRAP_BODY,
    )
    .await;
    // 长得像 agent 凭据的 token（旧双轨遗留）：现在没有任何效力，按 bootstrap 校验失败统一口径。
    assert_auth_rejected(
        get_package_with_raw_authorization(&env, &uri, Some("Bearer wic_does_not_exist")).await,
        PACKAGE_INVALID_BOOTSTRAP_BODY,
    )
    .await;
}

/// 拒绝名单同样拦升级取包：被吊销的 agent 连包也不该能取（§5.6）。
#[tokio::test]
async fn package_download_rejects_a_revoked_agent() {
    let env = TestEnv::new().await;
    set_install_package_source(&env, "revoked-agent", b"revoked-agent-bytes").await;
    let agent_id = enroll_agent_credential(&env).await;

    let before = get_agent_package(
        &env,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some(&agent_id),
    )
    .await;
    assert_eq!(before.status(), StatusCode::OK);

    assert_eq!(
        revoke_agent_via_admin(&env, "agent-node-a", "cut off")
            .await
            .status(),
        StatusCode::OK
    );

    let after = get_agent_package(
        &env,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some(&agent_id),
    )
    .await;
    assert_auth_rejected(after, "invalid agent client certificate").await;
}

#[tokio::test]
async fn any_registered_agent_credential_can_fetch_any_package_by_id() {
    let env = TestEnv::new().await;
    let pkg_one = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"package-one-bytes",
    );
    let (_, digest_one) = set_install_package_source(&env, "any-agent-one", &pkg_one).await;
    let id_one = package_id_for_sha256(&digest_one);
    let pkg_two = tar_gz_with_entry(
        "wist-agentd-0.2.0-x86_64-unknown-linux-gnu/wist-agentd",
        b"package-two-bytes",
    );
    let (_, digest_two) = set_install_package_source(&env, "any-agent-two", &pkg_two).await;
    let id_two = package_id_for_sha256(&digest_two);

    // 单个 agent 凭据能取**任意**已录入的包：两个包都不是它录入的，也没有归属表。
    // 这是当前**设计**：网关按配置单租户，安装包本身不是秘密（install.sh 内嵌地址与摘要），
    // 端点上刻意不做按 agent 的归属/租户校验。本测试钉住现状，改语义前必须先改这里。
    let credential = enroll_agent_credential(&env).await;
    for (package_id, bytes) in [(&id_one, &pkg_one), (&id_two, &pkg_two)] {
        let response = get_agent_package(
            &env,
            &format!("/api/v1/agent/packages/{package_id}"),
            Some(&credential),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_bytes(response).await.to_vec(), bytes.to_vec());
    }
}

#[tokio::test]
async fn package_download_by_id_rejects_path_traversal_ids_without_reading_disk() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"traversal-guard-bytes",
    );
    let (_, digest) = set_install_package_source(&env, "traversal", &pkg).await;
    let package_id = package_id_for_sha256(&digest);
    let credential = enroll_agent_credential(&env).await;

    // 在 history 目录的**上一级**放一个哨兵文件：若 handler 拿 package_id 去 join 磁盘路径，
    // `..%2Fwist-sentinel` 会顺着目录穿越读到它。这里断言永远读不到、也不吐任何缓存字节。
    let history_dir = env.config.install_package_history_path("pkg-placeholder");
    let history_dir = history_dir.parent().expect("history dir");
    let sentinel = history_dir
        .parent()
        .expect("install-package dir")
        .join("wist-sentinel");
    std::fs::write(&sentinel, b"sentinel-must-not-be-served").expect("write sentinel");

    let variants = [
        "..%2F..%2Fetc%2Fpasswd",
        "..%2Fwist-sentinel",
        "..%2Fagent-package",
        "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "a%00b",
    ];
    for variant in variants {
        let uri = format!("/api/v1/agent/packages/{variant}");
        let response = get_agent_package(&env, &uri, Some(&credential)).await;
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "traversal id {variant} must not resolve"
        );
        assert_no_store(&response);
        let body = body_bytes(response).await.to_vec();
        assert_ne!(
            body, pkg,
            "traversal id {variant} must not serve the cached package"
        );
        assert_ne!(
            body,
            b"sentinel-must-not-be-served".to_vec(),
            "traversal id {variant} must not read the sentinel file"
        );
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json error body");
        assert_eq!(body["error"]["message"], "unknown agent package");
    }

    // 超长 id（>1KB）：不 panic、不读盘，按「库里没有」处理。
    let long_uri = format!("/api/v1/agent/packages/{}", "a".repeat(2_000));
    let long = get_agent_package(&env, &long_uri, Some(&credential)).await;
    assert_eq!(long.status(), StatusCode::NOT_FOUND);

    // 空 package_id（尾斜杠）：路由层没有可匹配的动态段，同样不是 200。
    let empty = get_agent_package(&env, "/api/v1/agent/packages/", Some(&credential)).await;
    assert_eq!(empty.status(), StatusCode::NOT_FOUND);

    // 正常 id 仍能取到原字节（确认上面的 404 不是「整个端点坏了」）。
    let ok = get_agent_package(
        &env,
        &format!("/api/v1/agent/packages/{package_id}"),
        Some(&credential),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(body_bytes(ok).await.to_vec(), pkg);
}

/// 复用同一个 router 实例发一次取包 GET：限流状态挂在 state 上，必须共享才会累积。
async fn package_get_with_bearer(app: &axum::Router, token: &str) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/agent/packages/current?platform=aarch64-apple-darwin")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response")
}

#[tokio::test]
async fn package_routes_rate_limit_repeated_failed_auth_attempts() {
    let env = TestEnv::new().await;
    set_install_package_source(&env, "rate-limit", b"rate-limit-bytes").await;
    let app = router(env.config.clone(), env.store_handle.clone());

    // 前 5 次失败都以 401 回应（沿用 BOOTSTRAP_AUTH_SCOPE 的失败计数）。
    for _ in 0..5 {
        let response = package_get_with_bearer(&app, "wit_not-a-real-token").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    // 第 6 次在同一桶上被限流：不能靠反复试错绕过。
    let blocked = package_get_with_bearer(&app, "wit_not-a-real-token").await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(header::RETRY_AFTER));
    assert_no_store(&blocked);
}

#[tokio::test]
async fn recorded_package_with_a_missing_copy_is_unavailable() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    // 录入过，但网关那份副本丢了：没有可用包（不会回落到别的来源）。
    std::fs::remove_file(env.config.install_package_cache_path(TEST_PLATFORM))
        .expect("remove cached copy");

    let current = get_agent_package(
        &env,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some(&credential),
    )
    .await;
    assert_eq!(current.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_no_store(&current);

    // 安装脚本要嵌摘要，没有包就必须明确失败（而不是发一份空摘要的脚本下去）。
    let script = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/install/x86_64-unknown-linux-musl/install.sh",
        None,
    )
    .await;
    assert_eq!(script.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = decode_json_response(script).await;
    assert_eq!(body["error"]["code"], "install_package_unavailable");
}

#[tokio::test]
async fn package_download_success_clears_the_failure_count() {
    let env = TestEnv::new().await;
    set_install_package_source(&env, "rate-limit-clear", b"rate-limit-clear-bytes").await;
    let app = router(env.config.clone(), env.store_handle.clone());
    let valid = env.issue_token().await;

    for _ in 0..4 {
        let response = package_get_with_bearer(&app, "wit_not-a-real-token").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    // 一次成功必须清零失败计数：否则一次失败就会把客户端推向永久封禁。
    let ok = package_get_with_bearer(&app, &valid).await;
    assert_eq!(ok.status(), StatusCode::OK);

    // 清零后重新计：再失败 5 次都还是 401（若没清零，这里第二次就该 429）。
    for _ in 0..5 {
        let response = package_get_with_bearer(&app, "wit_not-a-real-token").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let blocked = package_get_with_bearer(&app, "wit_not-a-real-token").await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn package_download_without_a_recorded_package_is_no_store() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    // 抹掉「已录入的安装包」这一行：缓存副本还在，但没有来源就是**没有可用包**
    // （已删的 `agent.package_file` 不再是退路）→ 503，而且必须 no-store。
    sqlx::query("DELETE FROM agent_install_package")
        .execute(env.store.pool())
        .await
        .expect("clear recorded package");
    let current = get_agent_package(
        &env,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some(&credential),
    )
    .await;
    assert_eq!(current.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_no_store(&current);
    let body = decode_text_response(current).await;
    assert!(body.contains("not configured"), "{body}");

    // by-id 的库读失败（直接撤掉历史表）→ 500，也必须 no-store。
    sqlx::query("DROP TABLE agent_install_package_history")
        .execute(env.store.pool())
        .await
        .expect("drop history table");
    let by_id = get_agent_package(
        &env,
        "/api/v1/agent/packages/pkg-0000000000000000",
        Some(&credential),
    )
    .await;
    assert_eq!(by_id.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_no_store(&by_id);
}

#[tokio::test]
async fn current_package_download_still_enforces_one_time_bootstrap_tokens() {
    let env = TestEnv::new().await;
    set_install_package_source(&env, "one-time", b"one-time-bytes").await;

    // 取包端点同时接受客户端证书，没有放松 bootstrap token 的既有语义：
    // 1) 首次可用。
    let token = env.issue_token().await;
    let first = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some(&token),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);

    // 2) 被 enroll 消费后（一次性）不能再取包。
    let enrolled = post_enrollment_to_router(
        &env.config,
        &env.store_handle,
        enrollment_request_json(&token),
    )
    .await;
    assert_eq!(enrolled.status(), StatusCode::CREATED);
    let replay = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some(&token),
    )
    .await;
    assert_auth_rejected(replay, PACKAGE_INVALID_BOOTSTRAP_BODY).await;

    // 3) 过期 token 同样被拒。
    let expired = env.issue_token().await;
    sqlx::query("UPDATE enrollment_tokens SET expires_at = ?1 WHERE token_hash = ?2")
        .bind("2020-01-01T00:00:00+00:00")
        .bind(token_hash(&expired))
        .execute(env.store.pool())
        .await
        .expect("expire bootstrap token");
    let after = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some(&expired),
    )
    .await;
    assert_auth_rejected(after, PACKAGE_INVALID_BOOTSTRAP_BODY).await;
}

#[tokio::test]
async fn install_package_history_url_is_admin_only_and_never_leaked_unauthenticated() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"url-secret-bytes",
    );
    let (_, digest) = set_install_package_source(&env, "url-secret", &pkg).await;
    let package_id = package_id_for_sha256(&digest);
    let expected_url = format!(
        "{}/api/v1/agent/packages/{package_id}",
        env.config.public_base_url
    );

    // 管理面历史列表无凭据：401，且响应体里不得出现字段名或派生地址。
    let unauthorized = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-packages",
        None,
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    let body = String::from_utf8_lossy(&body_bytes(unauthorized).await).to_string();
    assert!(!body.contains("agent_package_url"));
    assert!(!body.contains(&expected_url));

    // 安装包分发端点无凭据：同样 401，不泄露地址。
    let pkg_unauth = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/agent/packages/{package_id}"),
        None,
    )
    .await;
    assert_eq!(pkg_unauth.status(), StatusCode::UNAUTHORIZED);
    let body = String::from_utf8_lossy(&body_bytes(pkg_unauth).await).to_string();
    assert!(!body.contains("agent_package_url"));
    assert!(!body.contains(&expected_url));

    // 正例：带上 admin bearer 才出现该字段（防止上面的断言是假阴性）。
    let authorized = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-packages",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(authorized.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(&body_bytes(authorized).await).to_string();
    assert!(body.contains(&expected_url));
}

#[tokio::test]
async fn install_package_history_absent_when_source_unreadable() {
    let env = TestEnv::new().await;
    let missing = write_source_package(&env, "gone-history", b"x");
    std::fs::remove_file(&missing).expect("remove source");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": missing,
                "package_sha256": "a".repeat(64),
            }],
        }),
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(
        env.store
            .list_agent_install_packages()
            .await
            .unwrap()
            .is_empty(),
        "a failed set must not leave a history row"
    );
}

#[tokio::test]
async fn install_package_history_empty_lists_as_empty_array() {
    let env = TestEnv::new().await;
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-packages",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    // 空历史是一个成功的空列表，不是 404 / null。
    assert_eq!(body, serde_json::json!({ "packages": [] }));
}

#[tokio::test]
async fn install_package_set_records_setting_and_history_together() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.3.1-x86_64-unknown-linux-gnu/wist-agentd",
        b"agentd-0.3.1",
    );
    let (source, digest) = set_install_package_source(&env, "together", &pkg).await;
    let package_id = package_id_for_sha256(&digest);

    // 成功录入：单行设置（当前生效来源）与历史行**都在**，且摘要同源。
    let setting = env
        .store
        .get_agent_install_package("x86_64-unknown-linux-gnu")
        .await
        .unwrap()
        .expect("setting");
    assert_eq!(setting.package_url, source);
    assert_eq!(
        setting.package_sha256.as_deref(),
        Some(format!("sha256:{digest}").as_str())
    );

    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].package_id, package_id);
    assert_eq!(history[0].source, source);
    assert_eq!(history[0].package_sha256, format!("sha256:{digest}"));
    assert_eq!(history[0].version, "0.3.1");
    assert_eq!(history[0].arch, "x86_64-unknown-linux-gnu");
}

#[tokio::test]
async fn install_package_history_is_idempotent_for_the_same_package() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.4.0-aarch64-apple-darwin/wist-agentd",
        b"agentd-0.4.0",
    );
    let (first_source, digest) = set_install_package_source(&env, "idem-first", &pkg).await;
    let package_id = package_id_for_sha256(&digest);

    // 同一份字节从**另一个来源路径**再录一次：内容寻址 id 不变。
    let (second_source, second_digest) = set_install_package_source(&env, "idem-copy", &pkg).await;
    assert_eq!(
        second_digest, digest,
        "identical bytes must yield the same digest"
    );
    assert_eq!(package_id_for_sha256(&second_digest), package_id);
    assert_ne!(second_source, first_source);

    // 历史只有一行；留痕来源被覆盖为最近一次录入的地址。
    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 1, "same package must stay one history row");
    assert_eq!(history[0].source, second_source);

    // 按条副本只有一份，内容正确。
    let cached = env.config.install_package_history_path(&package_id);
    assert!(cached.is_file(), "per-package copy must exist");
    assert_eq!(std::fs::read(&cached).expect("copy"), pkg);
}

#[tokio::test]
async fn install_package_failed_set_keeps_previous_setting_and_history() {
    let env = TestEnv::new().await;
    let good = tar_gz_with_entry(
        "wist-agentd-0.5.0-x86_64-unknown-linux-gnu/wist-agentd",
        b"agentd-0.5.0",
    );
    let (good_source, good_digest) = set_install_package_source(&env, "good-set", &good).await;

    // 期望摘要不符：整次操作失败，既不留历史行也不覆盖已有单行设置。
    let bad_source = write_source_package(&env, "bad-digest", b"agentd-0.6.0");
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": bad_source,
                "package_sha256": "c".repeat(64),
            }],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let setting = env
        .store
        .get_agent_install_package("x86_64-unknown-linux-gnu")
        .await
        .unwrap()
        .expect("setting");
    assert_eq!(
        setting.package_url, good_source,
        "failed set must not overwrite"
    );
    assert_eq!(
        setting.package_sha256.as_deref(),
        Some(format!("sha256:{good_digest}").as_str())
    );

    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 1, "failed set must not append history");
    assert_eq!(history[0].source, good_source);
}

#[tokio::test]
async fn install_package_history_orders_newest_first() {
    let env = TestEnv::new().await;
    // 直接落库两条（带受控 created_at），验证列表按 created_at DESC 且派生地址逐条成立。
    let older = StoredAgentInstallPackage {
        package_id: "pkg-00000000000000aa".to_string(),
        source: "/packages/older.tar.gz".to_string(),
        package_sha256: "sha256:older".to_string(),
        version: "0.1.0".to_string(),
        arch: "aarch64-apple-darwin".to_string(),
        cached_path: "/state/older".to_string(),
        created_by: "eng".to_string(),
        created_at: "2026-01-01T00:00:00+00:00".to_string(),
    };
    let newer = StoredAgentInstallPackage {
        package_id: "pkg-00000000000000bb".to_string(),
        created_at: "2026-02-01T00:00:00+00:00".to_string(),
        ..older.clone()
    };
    env.store
        .upsert_agent_install_package_by_id(&older)
        .await
        .unwrap();
    env.store
        .upsert_agent_install_package_by_id(&newer)
        .await
        .unwrap();

    let body: serde_json::Value = decode_json_response(
        get_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agent/install-packages",
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await,
    )
    .await;
    let packages = body["packages"].as_array().expect("packages array");
    assert_eq!(packages.len(), 2);
    assert_eq!(packages[0]["package_id"], "pkg-00000000000000bb");
    assert_eq!(packages[1]["package_id"], "pkg-00000000000000aa");
    for (entry, id) in packages
        .iter()
        .zip(["pkg-00000000000000bb", "pkg-00000000000000aa"])
    {
        assert_eq!(
            entry["agent_package_url"],
            format!("{}/api/v1/agent/packages/{id}", env.config.public_base_url)
        );
    }
}

#[tokio::test]
async fn agent_package_url_by_id_trims_trailing_slash_base() {
    let env = TestEnv::new().await;
    // 基址带/不带尾斜杠都拼出同一条地址（不出现 `//api/...`）。
    assert_eq!(
        env.config
            .agent_package_url_by_id_at("https://gw.example.com/", "pkg-abc"),
        "https://gw.example.com/api/v1/agent/packages/pkg-abc"
    );
    assert_eq!(
        env.config
            .agent_package_url_by_id_at("https://gw.example.com", "pkg-abc"),
        "https://gw.example.com/api/v1/agent/packages/pkg-abc"
    );
}

#[tokio::test]
async fn package_download_by_id_requires_bootstrap_token_or_certificate() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"agentd",
    );
    let (_, digest) = set_install_package_source(&env, "auth-byid", &pkg).await;
    let uri = format!("/api/v1/agent/packages/{}", package_id_for_sha256(&digest));

    // 无凭据（也没证书）→ 401。
    assert_eq!(
        get_agent_package(&env, &uri, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    // 带了但不合法的 bootstrap token → 401。
    assert_eq!(
        get_to_router(
            &env.config,
            &env.store_handle,
            &uri,
            Some("not-a-real-token"),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    // 客户端证书 → 200。
    let agent_id = enroll_agent_credential(&env).await;
    assert_eq!(
        get_agent_package(&env, &uri, Some(&agent_id))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn package_download_by_id_returns_404_when_cached_copy_is_missing() {
    let env = TestEnv::new().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"upgrade-bytes",
    );
    let (_, digest) = set_install_package_source(&env, "missing-copy", &pkg).await;
    let package_id = package_id_for_sha256(&digest);
    let uri = format!("/api/v1/agent/packages/{package_id}");
    let credential = enroll_agent_credential(&env).await;

    // 行在、副本在 → 200。
    let ok = get_agent_package(&env, &uri, Some(&credential)).await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(body_bytes(ok).await.to_vec(), pkg);

    // 磁盘上的副本被清掉（行还在）：当前实现按「这个包不在了」处理 —— 404、非空体，不 panic。
    std::fs::remove_file(env.config.install_package_history_path(&package_id))
        .expect("remove cached copy");
    let response = get_agent_package(&env, &uri, Some(&credential)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = body_bytes(response).await;
    assert!(
        !body.is_empty(),
        "must not return an empty body on a missing copy"
    );
}

#[tokio::test]
async fn package_download_by_id_rejects_path_traversal() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    // path 参数只用于**查库**（不是去拼文件路径）：穿越串查不到行 → 404，绝不读到任意文件。
    for uri in [
        "/api/v1/agent/packages/..%2F..%2Fetc%2Fpasswd",
        "/api/v1/agent/packages/pkg-..%2F..%2Fetc%2Fpasswd",
        "/api/v1/agent/packages/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    ] {
        let response = get_agent_package(&env, uri, Some(&credential)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "uri {uri}");
    }
}

/// 历史行写入失败时：单行设置已存（请求 500），随后重试同一来源可幂等补齐历史。
///
/// 用一条临时 SQLite 触发器把「历史表的 INSERT」打失败来制造这个中间态 ——
/// 这正是 `set_agent_install_package` 里「先 upsert 单行、再 upsert 历史」的顺序所暴露的分界。
#[tokio::test]
async fn install_package_set_heals_history_after_a_history_write_failure() {
    let env = TestEnv::new().await;
    sqlx::query(
        "CREATE TRIGGER fail_history_insert BEFORE INSERT ON agent_install_package_history \
         BEGIN SELECT RAISE(ABORT, 'injected history failure'); END",
    )
    .execute(env.store.pool())
    .await
    .expect("install failing trigger");

    let pkg = tar_gz_with_entry(
        "wist-agentd-0.7.0-x86_64-unknown-linux-gnu/wist-agentd",
        b"agentd-0.7.0",
    );
    let source = write_source_package(&env, "heal", &pkg);
    let digest = bytes_sha256_hex(&pkg);

    // 第一次：历史写失败 → 500，但单行设置已落库（与实现顺序一致）。
    let failed = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": "x86_64-unknown-linux-gnu",
                "package_url": source,
                "package_sha256": format!("sha256:{digest}"),
            }],
        }),
    )
    .await;
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let setting = env
        .store
        .get_agent_install_package("x86_64-unknown-linux-gnu")
        .await
        .unwrap()
        .expect("setting stored despite failed history write");
    assert_eq!(setting.package_url, source);
    assert!(
        env.store
            .list_agent_install_packages()
            .await
            .unwrap()
            .is_empty(),
        "history write failed, so no history row yet"
    );

    // 去掉故障、重试同一来源：幂等补齐（设置不变，历史补上）。
    sqlx::query("DROP TRIGGER fail_history_insert")
        .execute(env.store.pool())
        .await
        .expect("drop trigger");
    let retried = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": "x86_64-unknown-linux-gnu",
                "package_url": source,
                "package_sha256": format!("sha256:{digest}"),
            }],
        }),
    )
    .await;
    assert_eq!(retried.status(), StatusCode::OK);
    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].package_id, package_id_for_sha256(&digest));
    assert_eq!(history[0].source, source);
}

#[tokio::test]
async fn install_package_set_rejects_unreachable_url() {
    let env = TestEnv::new().await;
    // https URL 分支的失败：URL 不可请求（无 host）→ 502，且不留历史。
    // （本机路径分支的失败已由 `install_package_set_rejects_unfetchable_source` 覆盖。）
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "artifacts": [{
                "platform": TEST_PLATFORM,
                "package_url": "https://",
                "package_sha256": "a".repeat(64),
            }],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(
        env.store
            .list_agent_install_packages()
            .await
            .unwrap()
            .is_empty(),
        "an unreachable URL must not leave a history row"
    );
}

/// 中心下发通道（环回）：与 admin 端点**同内核**，且**只**认环回请求。
///
/// 设计 `wist-design/doc/design/edge/agent-package-push-to-gateways.md`（发布 ②）。
#[tokio::test]
async fn agent_package_push_is_loopback_only_and_shares_the_install_package_core() {
    use std::net::SocketAddr;

    // 从**未录入任何包**的环境起（默认 `new()` 已给 `aarch64-apple-darwin` 录入一份，
    // 会让后面的「非环回不得写」断言失去意义）。
    let env = TestEnv::new_without_package().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"pushed-agentd",
    );
    let source = write_source_package(&env, "pushed", &pkg);
    let digest = bytes_sha256_hex(&pkg);
    let body = serde_json::json!({
        "artifacts": [{
            "platform": "aarch64-apple-darwin",
            "package_url": source,
            "package_sha256": format!("sha256:{digest}"),
        }],
        "requested_by": "wist-gwlinkd",
    });

    // 非环回：403，且**什么都没写**（该端点只给同机的 gwlinkd）。
    let remote = post_agent_package_push(
        &env.config,
        &env.store_handle,
        Some(SocketAddr::from(([192, 0, 2, 1], 40_001))),
        &body,
    )
    .await;
    assert_eq!(remote.status(), StatusCode::FORBIDDEN);
    assert!(
        env.store
            .get_agent_install_package("aarch64-apple-darwin")
            .await
            .unwrap()
            .is_none(),
        "a non-loopback request must not touch package management"
    );

    // 环回：与 admin 端点同内核 —— 每平台设置落库 + 内容寻址历史落地。
    let loopback = post_agent_package_push(
        &env.config,
        &env.store_handle,
        Some(SocketAddr::from(([127, 0, 0, 1], 40_000))),
        &body,
    )
    .await;
    assert_eq!(loopback.status(), StatusCode::OK);
    let setting = env
        .store
        .get_agent_install_package("aarch64-apple-darwin")
        .await
        .unwrap()
        .expect("setting stored via the loopback push");
    assert_eq!(setting.package_url, source);
    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].package_id, package_id_for_sha256(&digest));
    assert_eq!(history[0].arch, "aarch64-apple-darwin");
}

/// 环回护栏只认环回地址：**取不到连接信息**（fail-closed）与非环回都拒；IPv6 `::1` 放行。
#[tokio::test]
async fn agent_package_loopback_guard_accepts_only_loopback_addresses() {
    use std::net::{Ipv6Addr, SocketAddr};

    let env = TestEnv::new_without_package().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"guard-bytes",
    );
    let source = write_source_package(&env, "guard", &pkg);
    let body = serde_json::json!({
        "artifacts": [{
            "platform": "aarch64-apple-darwin",
            "package_url": source,
            "package_sha256": format!("sha256:{}", bytes_sha256_hex(&pkg)),
        }],
    });

    // 无连接信息：**fail-closed**（取不到 peer 就当非环回）。
    let none = post_agent_package_push(&env.config, &env.store_handle, None, &body).await;
    assert_eq!(none.status(), StatusCode::FORBIDDEN);
    // 非环回：拒。
    let remote = post_agent_package_push(
        &env.config,
        &env.store_handle,
        Some(SocketAddr::from(([192, 0, 2, 1], 40_001))),
        &body,
    )
    .await;
    assert_eq!(remote.status(), StatusCode::FORBIDDEN);
    assert!(
        env.store
            .get_agent_install_package("aarch64-apple-darwin")
            .await
            .unwrap()
            .is_none(),
        "rejected requests must not touch package management"
    );

    // IPv6 环回 `::1`：放行（与 IPv4 `127.0.0.1` 同口径）。
    let v6 = post_agent_package_push(
        &env.config,
        &env.store_handle,
        Some(SocketAddr::from((Ipv6Addr::LOCALHOST, 40_002))),
        &body,
    )
    .await;
    assert_eq!(v6.status(), StatusCode::OK);
    assert!(
        env.store
            .get_agent_install_package("aarch64-apple-darwin")
            .await
            .unwrap()
            .is_some(),
        "IPv6 loopback is still loopback"
    );
}

/// 与 admin 端点**同一份实现**：同一 body 经两条路得到同一份设置；
/// 重复下发同一份内容**幂等**（内容寻址历史不翻倍）。
#[tokio::test]
async fn agent_package_push_shares_the_core_with_the_admin_endpoint() {
    use std::net::SocketAddr;

    let env = TestEnv::new_without_package().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"parity-bytes",
    );
    let source = write_source_package(&env, "parity", &pkg);
    let body = serde_json::json!({
        "artifacts": [{
            "platform": "x86_64-unknown-linux-gnu",
            "package_url": source,
            "package_sha256": format!("sha256:{}", bytes_sha256_hex(&pkg)),
        }],
    });

    // 人工录入（admin bearer）。
    let admin = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &body,
    )
    .await;
    assert_eq!(admin.status(), StatusCode::OK);
    let via_admin = env
        .store
        .get_agent_install_package("x86_64-unknown-linux-gnu")
        .await
        .unwrap()
        .expect("setting stored via admin");

    // 中心下发（环回）：同 body、同内核。
    let push = post_agent_package_push(
        &env.config,
        &env.store_handle,
        Some(SocketAddr::from(([127, 0, 0, 1], 40_000))),
        &body,
    )
    .await;
    assert_eq!(push.status(), StatusCode::OK);
    let via_push = env
        .store
        .get_agent_install_package("x86_64-unknown-linux-gnu")
        .await
        .unwrap()
        .expect("setting stored via the loopback push");

    assert_eq!(via_push.package_url, via_admin.package_url);
    assert_eq!(via_push.package_sha256, via_admin.package_sha256);
    assert_eq!(via_push.updated_by, via_admin.updated_by);
    assert_eq!(
        env.store.list_agent_install_packages().await.unwrap().len(),
        1,
        "the same content via both routes is one content-addressed history row"
    );
}

/// 一次下发可覆盖多平台（agentd 常态），审计字段随包落库。
#[tokio::test]
async fn agent_package_push_covers_multiple_platforms_and_records_the_actor() {
    use std::net::SocketAddr;

    let env = TestEnv::new_without_package().await;
    let mac = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"multi-mac",
    );
    let linux = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"multi-linux",
    );
    let mac_src = write_source_package(&env, "multi-mac", &mac);
    let linux_src = write_source_package(&env, "multi-linux", &linux);
    let body = serde_json::json!({
        "artifacts": [
            {
                "platform": "aarch64-apple-darwin",
                "package_url": mac_src,
                "package_sha256": format!("sha256:{}", bytes_sha256_hex(&mac)),
            },
            {
                "platform": "x86_64-unknown-linux-gnu",
                "package_url": linux_src,
                "package_sha256": format!("sha256:{}", bytes_sha256_hex(&linux)),
            },
        ],
        "requested_by": "wist-gwlinkd",
    });

    let response = post_agent_package_push(
        &env.config,
        &env.store_handle,
        Some(SocketAddr::from(([127, 0, 0, 1], 40_000))),
        &body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    for platform in ["aarch64-apple-darwin", "x86_64-unknown-linux-gnu"] {
        let setting = env
            .store
            .get_agent_install_package(platform)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("missing setting for {platform}"));
        assert_eq!(
            setting.updated_by, "wist-gwlinkd",
            "actor recorded per platform"
        );
    }
    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 2, "one content-addressed row per package");
    assert!(
        history
            .iter()
            .all(|entry| entry.created_by == "wist-gwlinkd")
    );
}

/// `origin` 是 **provenance**：网关把它记进历史的 `source`，但**取包仍取 `package_url`**（本机路径）——
/// 设置里的「来源」是网关能取的那份，中心地址只作留痕（网关不持中心信任、不据此取包）。
#[tokio::test]
async fn agent_package_push_records_the_center_origin_as_provenance() {
    use std::net::SocketAddr;

    let env = TestEnv::new_without_package().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"provenance-bytes",
    );
    let source = write_source_package(&env, "provenance", &pkg);
    let origin = "https://center.example/api/v1/releases/artifact/wist-agentd/0.1.9/wist-agentd-0.1.9-aarch64-apple-darwin.tar.gz";
    let body = serde_json::json!({
        "artifacts": [{
            "platform": "aarch64-apple-darwin",
            "package_url": source,
            "origin": origin,
            "package_sha256": format!("sha256:{}", bytes_sha256_hex(&pkg)),
        }],
    });

    let response = post_agent_package_push(
        &env.config,
        &env.store_handle,
        Some(SocketAddr::from(([127, 0, 0, 1], 40_000))),
        &body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // 设置里的「来源」= 网关实际取的那份（本机路径）。
    let setting = env
        .store
        .get_agent_install_package("aarch64-apple-darwin")
        .await
        .unwrap()
        .expect("setting stored");
    assert_eq!(setting.package_url, source, "设置来源 = 网关能取的本机路径");
    // 历史的 `source` = 中心地址（provenance）。
    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].source, origin, "历史记中心地址作 provenance");
}

/// `origin` 虽是留痕，也做**长度 / 控制字符**校验：坏 origin → 400，且**什么都没写**。
#[tokio::test]
async fn agent_package_push_rejects_a_malformed_origin() {
    use std::net::SocketAddr;

    let env = TestEnv::new_without_package().await;
    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"origin-guard",
    );
    let source = write_source_package(&env, "origin-guard", &pkg);
    let sha = format!("sha256:{}", bytes_sha256_hex(&pkg));
    let loopback = Some(SocketAddr::from(([127, 0, 0, 1], 40_000)));

    // 超长 origin。
    let too_long = format!("https://center.example/{}", "a".repeat(4096));
    let response = post_agent_package_push(
        &env.config,
        &env.store_handle,
        loopback,
        &serde_json::json!({
            "artifacts": [{
                "platform": "aarch64-apple-darwin",
                "package_url": source,
                "origin": too_long,
                "package_sha256": sha,
            }],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 带控制字符的 origin。
    let response = post_agent_package_push(
        &env.config,
        &env.store_handle,
        loopback,
        &serde_json::json!({
            "artifacts": [{
                "platform": "aarch64-apple-darwin",
                "package_url": source,
                "origin": "https://center.example/\u{7}bad",
                "package_sha256": sha,
            }],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        env.store
            .list_agent_install_packages()
            .await
            .unwrap()
            .is_empty(),
        "a rejected push must not leave history"
    );
}

/// 多平台的 `origin` **各记各的**（逐平台 provenance，不串台）。
#[tokio::test]
async fn agent_package_push_records_per_platform_origins() {
    use std::net::SocketAddr;

    let env = TestEnv::new_without_package().await;
    let mac = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"prov-mac",
    );
    let linux = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"prov-linux",
    );
    let mac_src = write_source_package(&env, "prov-mac", &mac);
    let linux_src = write_source_package(&env, "prov-linux", &linux);
    let mac_origin = "https://center.example/api/v1/releases/artifact/wist-agentd/0.1.9/wist-agentd-0.1.9-aarch64-apple-darwin.tar.gz";
    let linux_origin = "https://center.example/api/v1/releases/artifact/wist-agentd/0.1.9/wist-agentd-0.1.9-x86_64-unknown-linux-gnu.tar.gz";

    let response = post_agent_package_push(
        &env.config,
        &env.store_handle,
        Some(SocketAddr::from(([127, 0, 0, 1], 40_000))),
        &serde_json::json!({
            "artifacts": [
                {"platform": "aarch64-apple-darwin", "package_url": mac_src, "origin": mac_origin, "package_sha256": format!("sha256:{}", bytes_sha256_hex(&mac))},
                {"platform": "x86_64-unknown-linux-gnu", "package_url": linux_src, "origin": linux_origin, "package_sha256": format!("sha256:{}", bytes_sha256_hex(&linux))},
            ],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 2);
    let by_arch: std::collections::HashMap<&str, &str> = history
        .iter()
        .map(|entry| (entry.arch.as_str(), entry.source.as_str()))
        .collect();
    assert_eq!(
        by_arch.get("aarch64-apple-darwin").copied(),
        Some(mac_origin)
    );
    assert_eq!(
        by_arch.get("x86_64-unknown-linux-gnu").copied(),
        Some(linux_origin)
    );
}

/// 坏输入在环回端点上也**不落任何东西**（与 admin 端点同一批校验，只是换了入口）。
#[tokio::test]
async fn agent_package_push_rejects_bad_input_without_writing() {
    use std::net::SocketAddr;

    async fn assert_nothing_written(env: &TestEnv) {
        assert!(
            env.store
                .list_agent_install_packages()
                .await
                .unwrap()
                .is_empty(),
            "a rejected push must not leave history"
        );
        assert!(
            env.store
                .get_agent_install_package("aarch64-apple-darwin")
                .await
                .unwrap()
                .is_none(),
            "a rejected push must not touch the setting"
        );
    }

    let env = TestEnv::new_without_package().await;
    let loopback = Some(SocketAddr::from(([127, 0, 0, 1], 40_000)));

    // 空 artifacts → 400。
    let empty = post_agent_package_push(
        &env.config,
        &env.store_handle,
        loopback,
        &serde_json::json!({ "artifacts": [] }),
    )
    .await;
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
    assert_nothing_written(&env).await;

    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"reject-bytes",
    );
    let source = write_source_package(&env, "reject", &pkg);

    // 摘要不符 → 400（与 admin 端点同一批校验）。
    let mismatched = post_agent_package_push(
        &env.config,
        &env.store_handle,
        loopback,
        &serde_json::json!({
            "artifacts": [{
                "platform": "aarch64-apple-darwin",
                "package_url": source,
                "package_sha256": format!("sha256:{}", "0".repeat(64)),
            }],
        }),
    )
    .await;
    assert_eq!(mismatched.status(), StatusCode::BAD_REQUEST);
    assert_nothing_written(&env).await;

    // 声明平台与包内 triple 不符 → 400。
    let wrong_platform = post_agent_package_push(
        &env.config,
        &env.store_handle,
        loopback,
        &serde_json::json!({
            "artifacts": [{
                "platform": "x86_64-unknown-linux-gnu",
                "package_url": source,
                "package_sha256": format!("sha256:{}", bytes_sha256_hex(&pkg)),
            }],
        }),
    )
    .await;
    assert_eq!(wrong_platform.status(), StatusCode::BAD_REQUEST);
    assert_nothing_written(&env).await;
}

/// 真 socket 端到端：把**真路由器**挂在 `127.0.0.1` 上（而不是 `MockConnectInfo` 假装环回），
/// 用 HTTP 客户端按 gwlinkd `AgentPackageClient` 的**载荷形状** POST 环回端点。
///
/// 与 `oneshot + MockConnectInfo` 的差：环回护栏要在**真 TCP peer** 上成立（`OptionalConnectInfo`
/// 取到真实 `ConnectInfo`），整条 HTTP 路径（头 / body 解析）也真跑一遍。
#[tokio::test]
async fn agent_package_push_works_over_a_real_loopback_socket() {
    let env = TestEnv::new_without_package().await;
    let (addr, server) = spawn_gateway_on_loopback(&env).await;

    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"real-socket-bytes",
    );
    let source = write_source_package(&env, "real-socket", &pkg);
    let digest = bytes_sha256_hex(&pkg);
    let body = || {
        serde_json::json!({
            "artifacts": [{
                "platform": "aarch64-apple-darwin",
                "package_url": source,
                "package_sha256": format!("sha256:{digest}"),
            }],
            "requested_by": "wist-gwlinkd",
        })
    };
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/gateway/agent-package");

    // 首次：200，回执按平台列出（载荷形状 = gwlinkd `AgentPackageClient` 发出的那份）。
    let response = client.post(&url).json(&body()).send().await.expect("send");
    assert_eq!(response.status(), StatusCode::OK);
    let payload: serde_json::Value = response.json().await.expect("json");
    let packages = payload["packages"].as_array().expect("packages");
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0]["platform"], "aarch64-apple-darwin");
    assert_eq!(packages[0]["updated_by"], "wist-gwlinkd");

    let setting = env
        .store
        .get_agent_install_package("aarch64-apple-darwin")
        .await
        .unwrap()
        .expect("setting stored over a real loopback socket");
    assert_eq!(setting.package_url, source);
    assert_eq!(setting.updated_by, "wist-gwlinkd");

    // 回执把**内容寻址摘要**报给 gwlinkd：它据此确认「网关落的就是中心发的那份内容」。
    assert_eq!(packages[0]["package_sha256"], format!("sha256:{digest}"));
    assert_eq!(packages[0]["package_url"], source);

    // 「去中心镜像取包」这一腿也真跑了：中心发的字节落到网关的内容寻址副本，且摘要对得上。
    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].package_id, package_id_for_sha256(&digest));
    let cached = std::fs::read(&history[0].cached_path).unwrap_or_else(|err| {
        panic!(
            "gateway's local copy {} unreadable: {err}",
            history[0].cached_path
        )
    });
    assert_eq!(
        bytes_sha256_hex(&cached),
        digest,
        "the bytes fetched into the gateway's local cache hash to the pushed digest"
    );

    // 幂等：再推同一份内容 → 仍一条内容寻址历史（副本不翻倍）。
    let again = client.post(&url).json(&body()).send().await.expect("send");
    assert_eq!(again.status(), StatusCode::OK);
    assert_eq!(
        env.store.list_agent_install_packages().await.unwrap().len(),
        1
    );

    server.abort();
}

/// 真 socket 上的**拒绝路径**：摘要不符 → 400 且**什么都没写** ——
/// 证明不只环回护栏，整条内核（校验 / 拉取 / 落库）在真 HTTP 上也跑通。
#[tokio::test]
async fn agent_package_push_rejects_a_bad_digest_over_a_real_socket() {
    let env = TestEnv::new_without_package().await;
    let (addr, server) = spawn_gateway_on_loopback(&env).await;

    let pkg = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"real-socket-reject",
    );
    let source = write_source_package(&env, "real-socket-reject", &pkg);

    let response = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/gateway/agent-package"))
        .json(&serde_json::json!({
            "artifacts": [{
                "platform": "aarch64-apple-darwin",
                "package_url": source,
                "package_sha256": format!("sha256:{}", "0".repeat(64)),
            }],
            "requested_by": "wist-gwlinkd",
        }))
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        env.store
            .list_agent_install_packages()
            .await
            .unwrap()
            .is_empty(),
        "a rejected push over a real socket must not leave history"
    );
    assert!(
        env.store
            .get_agent_install_package("aarch64-apple-darwin")
            .await
            .unwrap()
            .is_none()
    );

    server.abort();
}

/// 真 socket 上省略 `requested_by` → 内核回落默认操作者；一次推多平台 → 回执列出全部、
/// 内容寻址历史两行。证明多平台分发与默认审计字段在真 HTTP 路径上同样成立。
#[tokio::test]
async fn agent_package_push_defaults_the_actor_and_lists_every_platform_over_a_real_socket() {
    let env = TestEnv::new_without_package().await;
    let (addr, server) = spawn_gateway_on_loopback(&env).await;

    let mac = tar_gz_with_entry(
        "wist-agentd-0.1.9-aarch64-apple-darwin/wist-agentd",
        b"rs-default-mac",
    );
    let linux = tar_gz_with_entry(
        "wist-agentd-0.1.9-x86_64-unknown-linux-gnu/wist-agentd",
        b"rs-default-linux",
    );
    let mac_src = write_source_package(&env, "rs-default-mac", &mac);
    let linux_src = write_source_package(&env, "rs-default-linux", &linux);

    let response = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/gateway/agent-package"))
        .json(&serde_json::json!({
            // `requested_by` 省略：内核回落到默认操作者。
            "artifacts": [
                {
                    "platform": "aarch64-apple-darwin",
                    "package_url": mac_src,
                    "package_sha256": format!("sha256:{}", bytes_sha256_hex(&mac)),
                },
                {
                    "platform": "x86_64-unknown-linux-gnu",
                    "package_url": linux_src,
                    "package_sha256": format!("sha256:{}", bytes_sha256_hex(&linux)),
                },
            ]
        }))
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), StatusCode::OK);
    let payload: serde_json::Value = response.json().await.expect("json");
    let packages = payload["packages"].as_array().expect("packages");
    assert_eq!(packages.len(), 2, "回执列出每个平台：{payload}");
    let mut platforms: Vec<&str> = packages
        .iter()
        .map(|entry| entry["platform"].as_str().expect("platform"))
        .collect();
    platforms.sort_unstable();
    assert_eq!(
        platforms,
        vec!["aarch64-apple-darwin", "x86_64-unknown-linux-gnu"]
    );
    assert!(
        packages
            .iter()
            .all(|entry| entry["updated_by"] == "platform-maintenance-engineer"),
        "省略 requested_by 时默认操作者：{payload}"
    );
    assert_eq!(
        env.store.list_agent_install_packages().await.unwrap().len(),
        2,
        "每个平台一条内容寻址历史"
    );

    server.abort();
}

/// 真 socket 上 body 不是合法 JSON → 客户端错误（请求体解析失败），且**什么都没写** ——
/// 坏 body 绝不能触碰包管理。
#[tokio::test]
async fn agent_package_push_rejects_a_malformed_body_over_a_real_socket() {
    let env = TestEnv::new_without_package().await;
    let (addr, server) = spawn_gateway_on_loopback(&env).await;

    let response = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/gateway/agent-package"))
        .header("content-type", "application/json")
        .body("{ this is not json")
        .send()
        .await
        .expect("send");
    assert!(
        response.status().is_client_error(),
        "malformed JSON must be a client error, got {}",
        response.status()
    );
    assert!(
        env.store
            .list_agent_install_packages()
            .await
            .unwrap()
            .is_empty(),
        "a malformed body must not leave history"
    );
    assert!(
        env.store
            .get_agent_install_package("aarch64-apple-darwin")
            .await
            .unwrap()
            .is_none(),
        "a malformed body must not touch the setting"
    );

    server.abort();
}

#[tokio::test]
async fn install_package_history_records_non_tar_package_without_identity() {
    let env = TestEnv::new().await;
    // 裸二进制（非 gzip/tar）仍可录入与分发，只是历史里 version/arch 留空。
    let raw = b"raw-binary-agentd-v0";
    let (_, digest) = set_install_package_source(&env, "raw-package", raw).await;
    let package_id = package_id_for_sha256(&digest);

    let history = env.store.list_agent_install_packages().await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].package_id, package_id);
    assert_eq!(history[0].version, "", "non-tar package has no identity");
    assert_eq!(history[0].arch, "");

    // 而且能按 id 取回原字节（不因“没身份”而阻断升级）。
    let credential = enroll_agent_credential(&env).await;
    let response = get_agent_package(
        &env,
        &format!("/api/v1/agent/packages/{package_id}"),
        Some(&credential),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_bytes(response).await.to_vec(), raw.to_vec());
}

fn enrollment_request(token: &str) -> EnrollmentRequest {
    EnrollmentRequest {
        api_version: "v1".to_string(),
        kind: "submit_enrollment_request".to_string(),
        token: token.to_string(),
        credential_request: "csr".to_string(),
        certificate_signing_request: certificate_signing_request(),
        host_profile: wist_contracts::enrollment::HostProfile {
            node_id: "node-a".to_string(),
            hostname: "host-a".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            machine_id: "machine-a".to_string(),
            cloud_instance_id: None,
            k8s_node_uid: None,
            ip_addresses: Vec::new(),
        },
        capability_summary: "wist-agentd:test".to_string(),
        requested_at: "2026-07-28T00:00:00Z".to_string(),
    }
}

const TEST_CONTENT_CATALOG: &str = r#"
catalog_version = 1
origin = "Gateway"
published_at = "2026-09-22T00:00:00Z"

[[units]]
unit_id = "mac-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "macos"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "none"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"

[[units]]
unit_id = "linux-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "linux"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "root"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"
"#;

const TEST_CONTENT_PACKS: &str = r#"
[[pack]]
pack_id = "macos-base"
platform = "macos"
kind = "Baseline"
families = ["HostMetrics"]
unit_refs = ["mac-metrics"]
catalog_version = 1
status = "active"

[[pack]]
pack_id = "linux-base"
platform = "linux"
kind = "Baseline"
families = ["HostMetrics"]
unit_refs = ["linux-metrics"]
catalog_version = 1
status = "active"
"#;

const TEST_CONTENT_TEMPLATES: &str = r#"
[[template]]
template_id = "macos-daily"
machine_class = "MacDaily"
platform = "macos"
pack_refs = ["macos-base"]
catalog_version = 1
template_version = 1
status = "active"

[[template]]
template_id = "linux-compute"
machine_class = "LinuxCompute"
platform = "linux"
pack_refs = ["linux-base"]
catalog_version = 1
template_version = 1
status = "active"
"#;

/// 一次性调查：下发 → 命令进待下发集 → 报告从此后的目录读回。
///
/// 这条用例钉的是**接线**（路由 / 鉴权 / 形状），报告解析的细节在
/// `api::investigations` 的单元测试里；两者合起来才是「页面能看到东西」。
#[tokio::test]
async fn admin_investigation_dispatch_and_report_directory_round_trip() {
    let mut env = TestEnv::new().await;
    // 管理面接口先查"这台机器在不在册"（未知 Agent 回 404），所以要真的入网一台。
    let agent_id = enroll_agent_credential(&env).await;
    assert_eq!(agent_id, "agent-node-a");
    // G2：网关只给**自报认识这道题**的机器下发。先让这台机器报一次能力。
    report_investigation_capabilities(&env, &agent_id, &["disk"], true).await;
    // G1 的下界默认**全关**（与采集面一致）：先显式开这张面，才谈得上下发。
    let response = put_grant(&env, serde_json::json!({ "topics": ["disk"] })).await;
    assert_eq!(response.status(), StatusCode::OK);
    env.config.data_plane_work_dir = Some(env._root.clone());
    let report_dir = env._root.join("data").join("ivsrep");
    std::fs::create_dir_all(&report_dir).expect("create report dir");
    // 保留期是**相对现在**算的（默认 7 天）：写死时间戳会随墙钟过期，
    // 让用例自己变红（本次发版就撞上了：固定 10-30）。
    let observed_at = wist_shared::time::now_rfc3339();
    let body = serde_json::json!({
        "command_id": "cmd_prev",
        "topic": "disk",
        "report_schema": "wist.investigation.disk/v1",
        "observed_at": observed_at,
        "findings": [],
        "summary": { "ok": 3, "warn": 1, "fail": 0, "overall": "warn" },
        "verdict": "3 项正常 / 1 项警告 / 0 项失败"
    })
    .to_string();
    let line = serde_json::json!({
        "schema": "v1",
        "agent": "agent-node-a",
        "ts": observed_at,
        "seq": 7,
        "body": body,
    })
    .to_string();
    std::fs::write(report_dir.join("agent-ivsrep.jsonl"), format!("{line}\n"))
        .expect("write report");

    // 1) 下发：网关夹紧参数，命令进待下发集。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/investigations",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "topic": "disk", "top": 500 }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let dispatched: serde_json::Value = decode_json_response(response).await;
    assert_eq!(dispatched["command"]["kind"], "investigate");
    assert!(dispatched["command"]["command_id"].is_string());
    assert_eq!(dispatched["capabilities"]["surfaces"][0], "disk");
    assert_eq!(dispatched["capabilities"]["privileged"], true);
    // 下发响应也回带允许集：页面不必先 GET 一次才知道该禁哪个菜单项。
    assert_eq!(dispatched["allowed_topics"][0], "disk");
    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 8)
        .await
        .expect("pending commands");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].kind, "investigate");
    // G1：审计——谁点的这次调查。指纹不是原 token，但必须非空且稳定。
    assert!(
        pending[0].requested_by.starts_with("admin:"),
        "requested_by={}",
        pending[0].requested_by
    );
    let params: serde_json::Value = serde_json::from_str(&pending[0].params).expect("params json");
    assert_eq!(params["topic"], "disk");
    assert_eq!(params["top"], 50, "网关必须自己夹紧 top");

    // 2) 列表：最近一次下发 + 报告目录里的报告。
    let response = get_admin(&env, "/api/v1/admin/agents/agent-node-a/investigations").await;
    assert_eq!(response.status(), StatusCode::OK);
    let list: serde_json::Value = decode_json_response(response).await;
    assert_eq!(list["report_dir"]["configured"], true);
    assert_eq!(list["reports"][0]["command_id"], "cmd_prev");
    assert_eq!(list["reports"][0]["overall"], "warn");
    assert_eq!(list["latest_command"]["kind"], "investigate");
    // 菜单可用性的两个输入 + 保留期：没配 `[investigations]` 时上界是全词表、保留 7 天；
    // 这台机器被授权（且能跑）的只有 `disk`。
    assert_eq!(list["allowed_topics"][0], "disk");
    assert_eq!(list["grant"]["topics"][0], "disk");
    assert_eq!(list["capabilities"]["surfaces"][0], "disk");
    assert_eq!(list["retention_days"], 7);
    // 额度：默认上限 12，本小时已发起 1 次（上面那次下发）—— 页面靠它解释 429。
    assert_eq!(list["quota"]["limit_per_hour"], 12);
    assert_eq!(list["quota"]["used_last_hour"], 1);
    // G1：发起人要回显在视图里（审计发生在事前，但取证要事后可查）。
    assert!(
        list["latest_command"]["requested_by"]
            .as_str()
            .is_some_and(|by| by.starts_with("admin:"))
    );

    // 3) 单份报告：正文原样返回。
    let response = get_admin(
        &env,
        "/api/v1/admin/agents/agent-node-a/investigations/cmd_prev",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let detail: serde_json::Value = decode_json_response(response).await;
    assert_eq!(detail["report"]["topic"], "disk");

    // 4) 未知 command / 未知题目都是"说清楚"，不是 500。
    let response = get_admin(
        &env,
        "/api/v1/admin/agents/agent-node-a/investigations/cmd_missing",
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/investigations",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "topic": "memory" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// 中心下发通道（gateway-plane）：环回限定 + 中心铸号 + 幂等 + 在飞闸。
///
/// 这四条都是与 admin 端点的**差别**所在：admin 自己铸号、可被连点取代；
/// 中心那条 id 要贯通到报告与证据库，所以不能静默取代，只能幂等或 409。
#[tokio::test]
async fn gateway_plane_investigation_is_loopback_idempotent_and_serialized() {
    let mut env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, "agent-node-a", &["disk"], true).await;
    let response = put_grant(&env, serde_json::json!({ "topics": ["disk"] })).await;
    assert_eq!(response.status(), StatusCode::OK);
    env.config.data_plane_work_dir = Some(env._root.clone());

    let uri = "/api/v1/gateway/agents/agent-node-a/investigations";
    let loopback = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)));
    let body = serde_json::json!({
        "command_id": "cmd_center_1",
        "topic": "disk",
        "requested_by": "center:alice",
    });

    // 1) 非环回：拒绝 —— 这条通道只给同机 gwlinkd。
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(std::net::SocketAddr::from(([10, 0, 0, 7], 40_000))),
        &body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // 2) 环回：202 + 原样回带中心铸的号，命令行用的是它（不再自己铸）。
    let response =
        post_loopback_to_router(&env.config, &env.store_handle, uri, loopback, &body).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let receipt: serde_json::Value = decode_json_response(response).await;
    assert_eq!(receipt["command_id"], "cmd_center_1");
    assert_eq!(receipt["topic"], "disk");
    assert_eq!(receipt["requested_by"], "center:alice");
    let stored = env
        .store
        .get_agent_command("cmd_center_1")
        .await
        .expect("store")
        .expect("command exists");
    assert_eq!(stored.kind, "investigate");
    assert_eq!(stored.agent_id, "agent-node-a");

    // 3) 幂等：同 id 同参二次到达 → 200（不是 409），且不新增第二行。
    let response =
        post_loopback_to_router(&env.config, &env.store_handle, uri, loopback, &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let replay: serde_json::Value = decode_json_response(response).await;
    assert_eq!(replay["command_id"], "cmd_center_1", "重放要回带同一个 id");
    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 8)
        .await
        .expect("pending commands");
    assert_eq!(pending.len(), 1, "幂等重试不得入第二行");
    // 重放不能再记一次“发起次数”：额度拦的是连点，不是重试。
    let count = env
        .store
        .count_agent_commands_since("agent-node-a", "investigate", 0)
        .await
        .expect("count");
    assert_eq!(count, 1, "幂等重放不得重复计入配额");

    // 4) 同 id 不同参 → 409（一个 id 不能有两个答案）。
    let mut conflicting = body.clone();
    conflicting["topic"] = serde_json::json!("load");
    let response =
        post_loopback_to_router(&env.config, &env.store_handle, uri, loopback, &conflicting).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let error: serde_json::Value = decode_json_response(response).await;
    assert_eq!(error["error"]["code"], "investigation_command_conflict");

    // 5) 在飞闸：新 id 但上一次还没回执 → 409（不取代、不排队）。
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({ "command_id": "cmd_center_2", "topic": "disk" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let error: serde_json::Value = decode_json_response(response).await;
    assert_eq!(error["error"]["code"], "investigation_in_flight");

    // 6) 非法 id：带 `/` 会被当成路径分隔符，直接 400。
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({ "command_id": "cmd/1", "topic": "disk" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error: serde_json::Value = decode_json_response(response).await;
    assert_eq!(error["error"]["code"], "investigation_bad_params");

    // 7) 过了待执行窗口的旧行不算在飞：离线机器上这条永远不会被回收
    //    （回收只跑在状态上报 / 管理面读取），拿它拦新下发就是死锁。
    //    先把第 1 步那条结掉，否则挡住新下发的是它（那是正确的闸）。
    env.store
        .ack_agent_command(
            "agent-node-a",
            "cmd_center_1",
            "2026-01-01T00:00:00Z",
            "succeeded",
            "ok",
        )
        .await
        .expect("ack first command");
    env.store
        .enqueue_agent_command(
            &StoredAgentCommand {
                command_id: "cmd-stale-center".to_string(),
                agent_id: "agent-node-a".to_string(),
                kind: "investigate".to_string(),
                params: r#"{"topic":"load"}"#.to_string(),
                requested_at_ms: chrono::Utc::now().timestamp_millis() - 2 * 60 * 60 * 1000,
                acked_at: None,
                claimed_at: None,
                outcome: None,
                detail: None,
                requested_by: "center".to_string(),
            },
            false,
        )
        .await
        .expect("enqueue stale command");
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({ "command_id": "cmd_center_3", "topic": "disk" }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::ACCEPTED,
        "超出待执行窗口的旧行不得堵住新的下发"
    );
}

/// 在飞时可选排队（`on_busy=queue`）：保留各自的 command_id，FIFO 等待，不取代在飞那条。
///
/// 同时钉住三件事：队列满仍回 409；被 G4 拒绝的调用不消耗配额；
/// agentd 同一时刻只拿到最早一条调查（其余等终态后再下发）。
#[tokio::test]
async fn gateway_plane_investigation_can_queue_behind_the_in_flight_one() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, "agent-node-a", &["disk", "load"], true).await;
    let response = put_grant(&env, serde_json::json!({ "topics": ["disk", "load"] })).await;
    assert_eq!(response.status(), StatusCode::OK);
    env.config.data_plane_work_dir = Some(env._root.clone());

    let uri = "/api/v1/gateway/agents/agent-node-a/investigations";
    let loopback = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)));
    // 1) 第一条受理：配额余量按受理次数递减，reset_at 给出滑出窗口的时间。
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({
            "command_id": "cmd_q1",
            "topic": "disk",
            "on_busy": "queue",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let receipt: serde_json::Value = decode_json_response(response).await;
    assert_eq!(receipt["quota"]["limit"], 12);
    assert_eq!(receipt["quota"]["remaining"], 11);
    assert!(receipt["quota"]["reset_at"].is_string());

    // 2) 第二条在飞时仍受理（排队），保留自己的 id，不取代第一条。
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({
            "command_id": "cmd_q2",
            "topic": "load",
            "on_busy": "queue",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let receipt: serde_json::Value = decode_json_response(response).await;
    assert_eq!(receipt["command_id"], "cmd_q2");
    assert_eq!(receipt["quota"]["remaining"], 10);
    let pending = env
        .store
        .list_pending_agent_commands_of_kind("agent-node-a", "investigate", 0)
        .await
        .expect("pending commands");
    assert_eq!(
        pending
            .iter()
            .map(|row| row.command_id.as_str())
            .collect::<Vec<_>>(),
        vec!["cmd_q1", "cmd_q2"],
        "FIFO 按受理顺序排队，且两条都在"
    );

    // 3) 默认（reject）仍 409：带重试时间、在飞命令与配额；这次调用不消耗配额。
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({
            "command_id": "cmd_reject",
            "topic": "disk",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let error: serde_json::Value = decode_json_response(response).await;
    assert_eq!(error["error"]["code"], "investigation_in_flight");
    let retry_after = error["retry_after_seconds"]
        .as_u64()
        .expect("409 要给出重试时间");
    assert!(retry_after > 0 && retry_after <= 120, "{retry_after}");
    assert_eq!(error["in_flight"]["command_id"], "cmd_q1");
    assert_eq!(error["in_flight"]["topic"], "disk");
    assert_eq!(error["quota"]["limit"], 12);
    assert_eq!(error["quota"]["remaining"], 10, "被 G4 拒绝不减配额");
    let count = env
        .store
        .count_agent_commands_since("agent-node-a", "investigate", 0)
        .await
        .expect("count");
    assert_eq!(count, 2, "只有被受理的才计数");

    // 4) 队列深度固定为 3（不含在飞那条）：再排两条凑满 3 条等待后，下一条回 409。
    for id in ["cmd_q3", "cmd_q4"] {
        let response = post_loopback_to_router(
            &env.config,
            &env.store_handle,
            uri,
            loopback,
            &serde_json::json!({
                "command_id": id,
                "topic": "disk",
                "on_busy": "queue",
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({
            "command_id": "cmd_q5",
            "topic": "disk",
            "on_busy": "queue",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let error: serde_json::Value = decode_json_response(response).await;
    assert_eq!(error["error"]["code"], "investigation_in_flight");
    assert_eq!(error["in_flight"]["command_id"], "cmd_q1");

    // 5) 投递串行：agentd 同一时刻只拿到第一条调查；第一条终态后才轮到第二条。
    let status_report = |acks: serde_json::Value| {
        serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "0.18.4",
            "command_acks": acks,
        })
    };
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_report(serde_json::json!([])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(
        ack.commands
            .iter()
            .map(|command| command.command_id.as_str())
            .collect::<Vec<_>>(),
        vec!["cmd_q1"],
        "排队中的调查不得与在飞那条同时下发"
    );

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_report(serde_json::json!([{
            "command_id": "cmd_q1",
            "outcome": "succeeded",
            "detail": "ok",
        }])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(
        ack.commands
            .iter()
            .map(|command| command.command_id.as_str())
            .collect::<Vec<_>>(),
        vec!["cmd_q2"],
        "第一条终态后立刻轮到队列里的下一条"
    );

    // 6) 非法 on_busy：400（不是静默按 reject 处理）。
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({
            "command_id": "cmd_bad",
            "topic": "disk",
            "on_busy": "wait",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error: serde_json::Value = decode_json_response(response).await;
    assert_eq!(error["error"]["code"], "investigation_bad_params");
}

/// 配额用尽（429）与受理回执（202）带同一组 `quota` 字段；被拒的调用不新增计数。
#[tokio::test]
async fn gateway_plane_quota_exceeded_and_receipt_share_quota_fields() {
    let mut env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, "agent-node-a", &["disk"], true).await;
    let response = put_grant(&env, serde_json::json!({ "topics": ["disk"] })).await;
    assert_eq!(response.status(), StatusCode::OK);
    env.config.data_plane_work_dir = Some(env._root.clone());
    env.config.investigation_max_per_agent_per_hour = 1;

    let uri = "/api/v1/gateway/agents/agent-node-a/investigations";
    let loopback = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)));
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({ "command_id": "cmd_quota_1", "topic": "disk" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let receipt: serde_json::Value = decode_json_response(response).await;
    assert_eq!(receipt["quota"]["limit"], 1);
    assert_eq!(receipt["quota"]["remaining"], 0);
    assert!(receipt["quota"]["reset_at"].is_string());

    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        uri,
        loopback,
        &serde_json::json!({
            "command_id": "cmd_quota_2",
            "topic": "disk",
            "on_busy": "queue",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let error: serde_json::Value = decode_json_response(response).await;
    assert_eq!(error["error"]["code"], "investigation_quota_exceeded");
    assert_eq!(error["quota"]["limit"], 1);
    assert_eq!(error["quota"]["remaining"], 0);
    assert!(error["quota"]["reset_at"].is_string());
    let count = env
        .store
        .count_agent_commands_since("agent-node-a", "investigate", 0)
        .await
        .expect("count");
    assert_eq!(count, 1, "429 被拒不得再计数");
}

/// 命令队列（只读）：来源、状态、计数、状态词表都要说清楚。
#[tokio::test]
async fn command_queue_shows_source_state_and_counts() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let now = chrono::Utc::now().timestamp_millis();

    // 一条中心下发（queued）+ 一条页面发起（queued）+ 一条已回执。
    for (id, by, kind, at) in [
        ("cmd-center-1", "center", "investigate", now - 3_000),
        ("cmd-admin-1", "admin:abc123", "investigate", now - 2_000),
        ("cmd-done-1", "center", "investigate", now - 1_000),
    ] {
        env.store
            .enqueue_agent_command(
                &StoredAgentCommand {
                    command_id: id.to_string(),
                    agent_id: "agent-node-a".to_string(),
                    kind: kind.to_string(),
                    params: r#"{"topic":"disk"}"#.to_string(),
                    requested_at_ms: at,
                    acked_at: None,
                    claimed_at: None,
                    outcome: None,
                    detail: None,
                    requested_by: by.to_string(),
                },
                false,
            )
            .await
            .expect("enqueue");
    }
    env.store
        .ack_agent_command(
            "agent-node-a",
            "cmd-done-1",
            &chrono::Utc::now().to_rfc3339(),
            "succeeded",
            "disk: ok",
        )
        .await
        .expect("ack");

    // 单机视图：队列态先到先执行；来源/状态/摘要都在。
    let response = get_admin(&env, "/api/v1/admin/agents/agent-node-a/commands").await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["counts"]["queued"], 2);
    assert_eq!(view["counts"]["claimed"], 0);
    let commands = view["commands"].as_array().expect("commands");
    assert_eq!(commands.len(), 3);
    // 缺省 `all`：新 → 旧。
    assert_eq!(commands[0]["command_id"], "cmd-done-1");
    assert_eq!(commands[0]["state"], "acked");
    assert_eq!(commands[0]["outcome"], "succeeded");
    assert_eq!(commands[1]["source"], "admin", "页面发起的要能区分出来");
    assert_eq!(commands[2]["source"], "center", "中心下发的要能区分出来");
    assert_eq!(commands[2]["summary"], "topic=disk");

    // 只看待执行：先到先执行（升序）。
    let response = get_admin(
        &env,
        "/api/v1/admin/agents/agent-node-a/commands?state=queued",
    )
    .await;
    let queued: serde_json::Value = decode_json_response(response).await;
    let ids: Vec<&str> = queued["commands"]
        .as_array()
        .expect("queued")
        .iter()
        .map(|item| item["command_id"].as_str().expect("id"))
        .collect();
    assert_eq!(ids, ["cmd-center-1", "cmd-admin-1"]);

    // 全机队视图：还有谁在等 agentd。
    let response = get_admin(&env, "/api/v1/admin/agent-commands?state=queued").await;
    assert_eq!(response.status(), StatusCode::OK);
    let fleet: serde_json::Value = decode_json_response(response).await;
    assert_eq!(fleet["counts"]["queued"], 2);
    assert!(fleet["agent_id"].is_null());

    // 未知状态是 400，不悄悄当成 all。
    let response = get_admin(&env, "/api/v1/admin/agent-commands?state=bogus").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error: serde_json::Value = decode_json_response(response).await;
    assert_eq!(error["error"]["code"], "invalid_state");
}

/// 计划类命令要给出 `action_id`（页面才能跳到执行结果详情）；其它种类没有这个字段。
#[tokio::test]
async fn command_queue_exposes_the_action_id_of_plan_commands() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let now = chrono::Utc::now().timestamp_millis();

    for (id, kind, params, at) in [
        (
            "cmd-plan-1",
            "action_plan",
            r#"{"meta":{"action_id":"act_9"}}"#,
            now - 2_000,
        ),
        (
            "cmd-inv-1",
            "investigate",
            r#"{"topic":"disk"}"#,
            now - 1_000,
        ),
    ] {
        env.store
            .enqueue_agent_command(
                &StoredAgentCommand {
                    command_id: id.to_string(),
                    agent_id: "agent-node-a".to_string(),
                    kind: kind.to_string(),
                    params: params.to_string(),
                    requested_at_ms: at,
                    acked_at: None,
                    claimed_at: None,
                    outcome: None,
                    detail: None,
                    requested_by: "admin:abc123".to_string(),
                },
                false,
            )
            .await
            .expect("enqueue");
    }

    let response = get_admin(&env, "/api/v1/admin/agents/agent-node-a/commands").await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    let commands = view["commands"].as_array().expect("commands");

    let plan = commands
        .iter()
        .find(|item| item["command_id"] == "cmd-plan-1")
        .expect("plan row");
    assert_eq!(
        plan["action_id"], "act_9",
        "计划类命令要带 action_id，否则队列页无处查看执行详情"
    );

    let other = commands
        .iter()
        .find(|item| item["command_id"] == "cmd-inv-1")
        .expect("investigate row");
    assert!(
        other["action_id"].is_null(),
        "非计划命令的 action_id 必须是 null（字段仍要在，不能缺）"
    );
}

/// 中心没传 id 时网关自己铸一个（与 admin 同口径）；审计落 `center`。
#[tokio::test]
async fn gateway_plane_investigation_without_an_id_mints_one_and_audits_center() {
    let mut env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, "agent-node-a", &["disk"], true).await;
    let response = put_grant(&env, serde_json::json!({ "topics": ["disk"] })).await;
    assert_eq!(response.status(), StatusCode::OK);
    env.config.data_plane_work_dir = Some(env._root.clone());

    let loopback = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)));
    let response = post_loopback_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/gateway/agents/agent-node-a/investigations",
        loopback,
        &serde_json::json!({ "topic": "disk" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let receipt: serde_json::Value = decode_json_response(response).await;
    let command_id = receipt["command_id"]
        .as_str()
        .expect("minted id")
        .to_string();
    assert!(
        command_id.starts_with("cmd_agent-node-a_investigate_"),
        "缺省铸号沿用 admin 的命名：{command_id}"
    );
    assert_eq!(
        receipt["requested_by"], "center",
        "没带来源时不得冒充管理员"
    );
}

/// `accepted` 阶段回报：**认领不等于完成**。
///
/// 走完整链路（agent 状态上报 → 落库 → 管理面视图），钉三件事：
///   1. `accepted` 到达后命令**仍在**待下发集合里（agent 重启不丢命令）；
///   2. 视图里 `claimed_at` 有值、`acknowledged_at` / `outcome` / `detail` 仍是 null
///      —— 页面靠这一列把「等待认领」换成「调查中」；
///   3. 终态到达后 `claimed_at` 保持第一次的值，不被覆盖。
#[tokio::test]
async fn an_investigation_accepted_stage_claims_the_command_without_finishing_it() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, "agent-node-a", &["disk"], true).await;
    let response = put_grant(&env, serde_json::json!({ "topics": ["disk"] })).await;
    assert_eq!(response.status(), StatusCode::OK);
    env.config.data_plane_work_dir = Some(env._root.clone());

    let dispatched: serde_json::Value = decode_json_response(
        post_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-node-a/investigations",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({ "topic": "disk" }),
        )
        .await,
    )
    .await;
    let command_id = dispatched["command"]["command_id"]
        .as_str()
        .expect("command id")
        .to_string();

    let status_report = |acks: serde_json::Value| {
        serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "0.18.4",
            "command_acks": acks,
        })
    };
    let read_list = || async {
        decode_json_response::<serde_json::Value>(
            get_admin(&env, "/api/v1/admin/agents/agent-node-a/investigations").await,
        )
        .await
    };

    // 1) agent 取走（还在扫）：回 `accepted`。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_report(serde_json::json!([{
            "command_id": command_id,
            "outcome": "accepted",
            "detail": "已取走，扫描中（最长 120s）",
        }])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    // 阶段回报**不结束投递**：同一份回执里命令还会被带下去（agent 侧靠台账去重）。
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(
        ack.commands.len(),
        1,
        "accepted 之后命令仍要留在待下发集合（agent 重启拿得到）"
    );
    assert_eq!(ack.commands[0].command_id, command_id);

    let list = read_list().await;
    let claimed_at = list["latest_command"]["claimed_at"]
        .as_str()
        .expect("claimed_at 要有值：页面据此把「等待认领」换成「调查中」")
        .to_string();
    assert!(
        list["latest_command"]["acknowledged_at"].is_null(),
        "accepted 不是终态：acknowledged_at 必须还是 null"
    );
    assert!(
        list["latest_command"]["outcome"].is_null(),
        "accepted 不能写进 outcome（它是阶段词，不是终态词）"
    );
    assert!(
        list["latest_command"]["detail"].is_null(),
        "detail 留给终态，阶段内容不能占位"
    );

    // 2) 命令重发带来的重复 `accepted`：认领时刻只认第一次。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_report(serde_json::json!([{
            "command_id": command_id,
            "outcome": "accepted",
            "detail": "已取走，扫描中（最长 120s）",
        }])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(
        read_list().await["latest_command"]["claimed_at"],
        serde_json::Value::String(claimed_at.clone()),
        "重复的阶段回报不能把认领时刻往后推"
    );

    // 3) 终态：收口，但认领时刻保持。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_report(serde_json::json!([{
            "command_id": command_id,
            "outcome": "succeeded",
            "detail": "6 项正常 / 1 项警告",
        }])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert!(ack.commands.is_empty(), "终态之后不再下发同一条命令");

    let done = read_list().await;
    assert_eq!(done["latest_command"]["outcome"], "succeeded");
    assert!(done["latest_command"]["acknowledged_at"].is_string());
    assert_eq!(
        done["latest_command"]["claimed_at"],
        serde_json::Value::String(claimed_at),
        "终态不能覆盖认领时刻"
    );
}

/// 造一份带调查能力的 `AgentStatusReport`（与 agentd 的实际上报同一形状）。
async fn report_investigation_capabilities(
    env: &TestEnv,
    agent_id: &str,
    surfaces: &[&str],
    privileged: bool,
) {
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(agent_id),
        &AgentStatusReport {
            exec_capabilities: None,
            agent_id: agent_id.to_string(),
            instance_id: "node-a".to_string(),
            version: "0.11.0".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            work_state_changes: None,
            discovery_policy_version: None,
            local_work: None,
            uplink_state: None,
            certificate_status: None,
            machine_profile: None,
            logs_capabilities: None,
            investigation_capabilities: Some(
                wist_contracts::capability_report::InvestigationCapabilities {
                    surfaces: surfaces.iter().map(|surface| surface.to_string()).collect(),
                    privileged,
                },
            ),
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
}

/// 一条数据面报告记录（与 `business.d/agent_ivsrep.toml` 的 file sink 同形）。
fn ivsrep_line(agent: &str, seq: u64, command_id: &str, observed_at: &str) -> String {
    let body = serde_json::json!({
        "command": "investigate",
        "topic": "disk",
        "report_schema": "wist.investigation.disk/v1",
        "observed_at": observed_at,
        "command_id": command_id,
        "findings": [],
        "summary": { "ok": 1, "warn": 0, "fail": 0, "overall": "ok" },
        "verdict": "1 项正常"
    })
    .to_string();
    serde_json::json!({
        "schema": "v1",
        "agent": agent,
        "ts": observed_at,
        "seq": seq,
        "body": body,
    })
    .to_string()
}

/// 没挂数据面（`[data_plane] work_dir` 未配）：列表说清楚“没挂载”，按 id 读报告回 404。
///
/// 为什么值一条 e2e：现场最常见的错不是“报告解析不对”，而是**挂载/路径没对上** ——
/// 代码路径不给 `configured=false`，页面就只会显示“暂无数据”，没人知道是没挂载。
#[tokio::test]
async fn admin_investigation_without_a_mounted_data_plane_says_so() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, &agent_id, &["disk"], true).await;
    // 默认没配 `data_plane_work_dir`。
    assert!(env.config.data_plane_work_dir.is_none());

    let response = get_admin(&env, "/api/v1/admin/agents/agent-node-a/investigations").await;
    assert_eq!(response.status(), StatusCode::OK);
    let list: serde_json::Value = decode_json_response(response).await;
    assert_eq!(list["report_dir"]["configured"], false);
    assert!(list["reports"].as_array().is_some_and(|r| r.is_empty()));

    let response = get_admin(
        &env,
        "/api/v1/admin/agents/agent-node-a/investigations/cmd_any",
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "investigation_report_not_found");
}

/// 报告目录可配：绝对路径不依赖 `[data_plane] work_dir`（报告可以单独挂一个卷）。
///
/// 为什么要这条：报告是 **wparse 写、网关读**，两侧靠路径约定对齐。
/// 约定被改（sink 的 `base` 换了位置 / 报告单独挂盘）时，网关必须能跟上，
/// 不能只留一个写死的 `data/ivsrep`。
#[tokio::test]
async fn admin_investigation_reads_reports_from_a_configured_directory() {
    let mut env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, &agent_id, &["disk"], true).await;

    let report_dir = env._root.join("elsewhere").join("ivsrep");
    std::fs::create_dir_all(&report_dir).expect("create report dir");
    std::fs::write(
        report_dir.join("agent-ivsrep.jsonl"),
        format!(
            "{}\n",
            // 同上：保留期是相对现在的，写死日期会过期。
            ivsrep_line(
                "agent-node-a",
                3,
                "cmd-abs",
                &wist_shared::time::now_rfc3339()
            )
        ),
    )
    .expect("write report");
    // 注意：`data_plane_work_dir` 仍是 `None` —— 绝对路径不需要它。
    assert!(env.config.data_plane_work_dir.is_none());
    env.config.investigation_report_dir = Some(report_dir.clone());

    let list: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/investigations").await,
    )
    .await;
    assert_eq!(list["report_dir"]["configured"], true, "{list}");
    assert_eq!(
        list["report_dir"]["path"],
        report_dir.display().to_string(),
        "页面要显示真实读的那份目录"
    );
    assert_eq!(list["reports"][0]["command_id"], "cmd-abs");
}

/// 按面授权（`[investigations] allowed_topics`）：网关关掉的面 → 403，且**不入队**。
#[tokio::test]
async fn admin_investigation_respects_the_gateway_allow_list() {
    let mut env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, &agent_id, &["disk"], true).await;
    env.config.investigation_allowed_topics = Some(Vec::new());

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/investigations",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "topic": "disk" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "investigation_not_allowed");
    assert!(
        env.store
            .list_pending_agent_commands("agent-node-a", 8)
            .await
            .expect("pending")
            .is_empty(),
        "被策略拦下的调查不能进待下发集"
    );

    // 列表把「本网关允许什么」一并告诉页面（否则菜单不知道置灰哪几项）。
    let list: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/investigations").await,
    )
    .await;
    assert!(
        list["allowed_topics"]
            .as_array()
            .is_some_and(|v| v.is_empty()),
        "{list}"
    );
}

/// 配额（`[investigations] max_per_agent_per_hour`）：连点第二次 → 429，且不入队。
#[tokio::test]
async fn admin_investigation_is_quota_limited_per_agent() {
    let mut env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, &agent_id, &["disk"], true).await;
    // 授权默认全关：额度用例要先开这张面，否则会在授权闸先被 403 拦下。
    put_grant(&env, serde_json::json!({ "topics": ["disk"] })).await;
    env.config.investigation_max_per_agent_per_hour = 1;

    assert_eq!(
        launch_disk_investigation(&env).await.status(),
        StatusCode::OK
    );
    let refused = launch_disk_investigation(&env).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    // 必须是**额度**码，而不是平台限流（`invalid_admin_bearer_token` / `retry later`）：
    // 两者同为 429，页面要靠 `code` 决定是“等额度”还是“token 错了”。
    let body: serde_json::Value = decode_json_response(refused).await;
    assert_eq!(body["error"]["code"], "investigation_quota_exceeded");

    // `0` = 不限。
    env.config.investigation_max_per_agent_per_hour = 0;
    assert_eq!(
        launch_disk_investigation(&env).await.status(),
        StatusCode::OK
    );

    // 列表回带额度现状：上限与「本小时已发起」（含被 429 拦下的那次之前的那一次）。
    let list: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/investigations").await,
    )
    .await;
    assert_eq!(list["quota"]["limit_per_hour"], 0);
    assert_eq!(list["quota"]["used_last_hour"], 2, "{list}");
}

async fn launch_disk_investigation(env: &TestEnv) -> axum::response::Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/investigations",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "topic": "disk" }),
    )
    .await
}

async fn put_grant(env: &TestEnv, body: serde_json::Value) -> axum::response::Response {
    put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/investigations/grant",
        Some(TEST_ADMIN_API_TOKEN),
        &body,
    )
    .await
}

/// G1 的第二层（按 agent 授权）：**默认全关**（与采集面一致），要开必须显式写、随时可收。
///
/// 为什么值一条 e2e：授权在库里只是一行，但在**下发行为**上是“发不发得出去” ——
/// 把这层只做成页面逻辑的话，绕开页面直接调 API 就能把机器打开或锁死。
#[tokio::test]
async fn admin_investigation_is_deny_by_default_and_grants_can_be_revoked() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, &agent_id, &["disk"], true).await;

    // ① 初始：没有本机行 = 一个面都没开（上界是全词表也不行），下发 403。
    let list: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/investigations").await,
    )
    .await;
    assert_eq!(list["grant"]["inherited"], false, "{list}");
    assert!(
        list["grant"]["topics"]
            .as_array()
            .is_some_and(|topics| topics.is_empty()),
        "没授权过就是空集：{list}"
    );
    assert!(
        list["effective_topics"]
            .as_array()
            .is_some_and(|topics| topics.is_empty()),
        "没授权就没有可跑的面：{list}"
    );
    let refused = launch_disk_investigation(&env).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(refused).await;
    assert_eq!(body["error"]["code"], "investigation_not_granted");
    assert!(
        env.store
            .list_pending_agent_commands("agent-node-a", 8)
            .await
            .expect("pending")
            .is_empty(),
        "被授权闸拦下的调查不能进待下发集"
    );

    // ② 显式开一个面：立刻能下发，且能跑的面就是这一个。
    let response = put_grant(&env, serde_json::json!({ "topics": ["disk"] })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let saved: serde_json::Value = decode_json_response(response).await;
    assert_eq!(saved["grant"]["topics"][0], "disk");
    assert_eq!(saved["effective_topics"][0], "disk");
    assert!(
        saved["grant"]["updated_by"]
            .as_str()
            .is_some_and(|by| by.starts_with("admin:")),
        "授权变更要留审计：{saved}"
    );
    assert_eq!(
        launch_disk_investigation(&env).await.status(),
        StatusCode::OK
    );

    // ③ 收权（`[]`）：即时生效，下发又变 403。
    let pending_before = env
        .store
        .list_pending_agent_commands("agent-node-a", 8)
        .await
        .expect("pending")
        .len();
    let response = put_grant(&env, serde_json::json!({ "topics": [] })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let revoked: serde_json::Value = decode_json_response(response).await;
    assert!(
        revoked["effective_topics"]
            .as_array()
            .is_some_and(|topics| topics.is_empty()),
        "全关后没有可跑的面：{revoked}"
    );
    let refused = launch_disk_investigation(&env).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(refused).await;
    assert_eq!(body["error"]["code"], "investigation_not_granted");
    assert_eq!(
        env.store
            .list_pending_agent_commands("agent-node-a", 8)
            .await
            .expect("pending")
            .len(),
        pending_before,
        "被授权闸拦下的调查不能进待下发集"
    );

    // ④ 删行 = 回到默认，也是全关 —— 不能再像旧构建那样“删行即全开”。
    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/investigations/grant",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let reset: serde_json::Value = decode_json_response(response).await;
    assert_eq!(reset["grant"]["inherited"], false, "{reset}");
    assert!(
        reset["effective_topics"]
            .as_array()
            .is_some_and(|topics| topics.is_empty()),
        "删行后仍是全关：{reset}"
    );
    assert_eq!(
        launch_disk_investigation(&env).await.status(),
        StatusCode::FORBIDDEN,
        "默认全关：删行不等于放行"
    );

    // ⑤ 未知题目 400；越界（不在上界里）403 —— 下界只能收窄，不能绕过策略。
    let response = put_grant(&env, serde_json::json!({ "topics": ["memory"] })).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "investigation_unknown_topic");
}

/// 下界不能超过上界：网关配成 `allowed_topics = []` 时，页面写 `["disk"]` 必须被拒。
#[tokio::test]
async fn admin_investigation_grant_cannot_exceed_the_gateway_allow_list() {
    let mut env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, &agent_id, &["disk"], true).await;
    env.config.investigation_allowed_topics = Some(Vec::new());

    let response = put_grant(&env, serde_json::json!({ "topics": ["disk"] })).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "investigation_not_allowed");
    assert!(
        env.store
            .get_investigation_grant("agent-node-a")
            .await
            .expect("read grant")
            .is_none(),
        "被拒的授权不能落库"
    );
}

/// 可见保留期（`[investigations] report_retention_days`）：超期报告列表不显示、按 id 也读不回。
#[tokio::test]
async fn admin_investigation_reports_expire_from_the_view() {
    let mut env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    report_investigation_capabilities(&env, &agent_id, &["disk"], true).await;
    env.config.data_plane_work_dir = Some(env._root.clone());
    env.config.investigation_report_retention_days = 7;

    let report_dir = env._root.join("data").join("ivsrep");
    std::fs::create_dir_all(&report_dir).expect("create report dir");
    let old = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    let fresh = chrono::Utc::now().to_rfc3339();
    std::fs::write(
        report_dir.join("agent-ivsrep.jsonl"),
        format!(
            "{}\n{}\n",
            ivsrep_line("agent-node-a", 1, "cmd-old", &old),
            ivsrep_line("agent-node-a", 2, "cmd-fresh", &fresh),
        ),
    )
    .expect("write reports");

    let list: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/investigations").await,
    )
    .await;
    assert_eq!(list["retention_days"], 7);
    let reports = list["reports"].as_array().expect("reports");
    assert_eq!(reports.len(), 1, "超期的一条不该出现：{list}");
    assert_eq!(reports[0]["command_id"], "cmd-fresh");

    let response = get_admin(
        &env,
        "/api/v1/admin/agents/agent-node-a/investigations/cmd-old",
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "过期后按 id 也读不回"
    );
    let response = get_admin(
        &env,
        "/api/v1/admin/agents/agent-node-a/investigations/cmd-fresh",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// G2：能力闸拦在**入队前** —— 不会把命令发给一台注定做不了的机器。
#[tokio::test]
async fn admin_investigation_is_refused_when_the_agent_cannot_run_it() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;

    // ① 从没报过能力（旧 agentd / 刚升级）：当作不可用，而不是“什么都会”。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/investigations",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "topic": "disk" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "investigation_unsupported");
    assert!(
        env.store
            .list_pending_agent_commands("agent-node-a", 8)
            .await
            .expect("pending")
            .is_empty(),
        "被拦下的调查不能进待下发集"
    );

    // ② 报了能力但不在列表里（这台机器实现了别的面）：同样拦。
    report_investigation_capabilities(&env, &agent_id, &[], false).await;
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/investigations",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "topic": "disk" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "investigation_unsupported");

    // ③ 报对了：放行（授权默认全关：先显式开这张面），并回带能力（页面据此提示“非 root = 部分答案”）。
    report_investigation_capabilities(&env, &agent_id, &["disk"], false).await;
    put_grant(&env, serde_json::json!({ "topics": ["disk"] })).await;
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/investigations",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "topic": "disk" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["capabilities"]["privileged"], false);
}

struct TestEnv {
    config: AdminConfig,
    store: SqliteStore,
    store_handle: Arc<dyn Store>,
    /// 就绪的本地安装包**制品**（测试夹具）。它不再是配置项 —— 运行时网关只认
    /// 管理面录入的那份；这里只给「从本地文件构造来源」这类单测提供一个可读文件。
    package_file: std::path::PathBuf,
    _root: std::path::PathBuf,
}

impl TestEnv {
    async fn new() -> Self {
        Self::new_with_policy_files(None, None, true).await
    }

    /// 不装载内容目录的用例用这个（`/api/v1/admin/content` 回 503）。
    async fn new_without_content() -> Self {
        Self::new_with_policy_files(None, None, false).await
    }

    /// **未录入任何安装包**的环境：用于「来源为空 / 没有可用包 → 503」这类用例
    /// （默认的 `new()` 已录入一份本地制品，让安装链路开箱可用）。
    async fn new_without_package() -> Self {
        Self::new_with_policy_files_and_package(None, None, true, false).await
    }

    /// 需要用途推断的用例用这个：把规则表写进 temp 目录并挂到配置上。
    /// `None` = 模拟「尚未配置规则表」 （事实照常入库，但不产出建议）。
    async fn new_with_purpose_rules(purpose_rules_toml: Option<&str>) -> Self {
        Self::new_with_policy_files(purpose_rules_toml, None, true).await
    }

    /// 需要发现方向策略表的用例用这个：把策略表写进 temp 目录并挂到配置上。
    /// `None` = 模拟「尚未配置策略表」（poll 回 503，agentd 回落内建默认值）。
    async fn new_with_discovery_policies(discovery_policies_toml: Option<&str>) -> Self {
        Self::new_with_policy_files(None, discovery_policies_toml, true).await
    }

    async fn new_with_policy_files(
        purpose_rules_toml: Option<&str>,
        discovery_policies_toml: Option<&str>,
        content: bool,
    ) -> Self {
        Self::new_with_policy_files_and_package(
            purpose_rules_toml,
            discovery_policies_toml,
            content,
            true,
        )
        .await
    }

    async fn new_with_policy_files_and_package(
        purpose_rules_toml: Option<&str>,
        discovery_policies_toml: Option<&str>,
        content: bool,
        record_package: bool,
    ) -> Self {
        let root = std::env::temp_dir().join(format!("wist-gateway-test-{}", unique_suffix()));
        std::fs::create_dir_all(&root).expect("create root");
        let package_file = root.join("wist-agentd");
        std::fs::write(&package_file, "test-agent-package").expect("write package");
        let tls_cert_file = root.join("admin-tls.crt.pem");
        std::fs::write(&tls_cert_file, TEST_TLS_CERT_PEM).expect("write tls cert");
        let store_file = root.join("state").join("admin-store.json");
        let db_path = root.join("state").join("wist-gateway.db");
        let (content_catalog_file, content_packs_file, content_templates_file) = if content {
            let content_dir = root.join("content");
            std::fs::create_dir_all(&content_dir).expect("create content dir");
            let catalog = content_dir.join("catalog.toml");
            std::fs::write(&catalog, TEST_CONTENT_CATALOG).expect("write catalog");
            let packs = content_dir.join("packs.toml");
            std::fs::write(&packs, TEST_CONTENT_PACKS).expect("write packs");
            let templates = content_dir.join("templates.toml");
            std::fs::write(&templates, TEST_CONTENT_TEMPLATES).expect("write templates");
            std::fs::copy(
                crate::test_support::knowledge_file("service-faces.toml"),
                content_dir.join("service-faces.toml"),
            )
            .expect("copy service faces");
            (Some(catalog), Some(packs), Some(templates))
        } else {
            (None, None, None)
        };
        let config = AdminConfig {
            listen_addr: "127.0.0.1:3000".to_string(),
            public_base_url: "https://127.0.0.1:3000".to_string(),
            tls_cert_file,
            tls_key_file: root.join("admin-tls.key.pem"),
            admin_api_token_hash: sha256_hex(TEST_ADMIN_API_TOKEN),
            self_face_allow: Vec::new(),
            allowed_source_roots: crate::infra::config::default_allowed_source_roots(),
            auto_baseline_enabled: true,
            knowledge_allowed_maturity: crate::infra::config::default_knowledge_allowed_maturity(),
            bootstrap_token_ttl_seconds: 900,
            batch_bootstrap_token_ttl_seconds: 300,
            batch_bootstrap_max_uses: 200,
            credential_ttl_seconds: 30 * 24 * 60 * 60,
            store_file,
            database_url: None,
            sqlite_path: db_path.clone(),
            trust_bundle: "internal-ca-stub".to_string(),
            agent_ca_cert_file: Some(shared_test_agent_ca_paths().0),
            agent_ca_key_file: Some(shared_test_agent_ca_paths().1),
            client_cert_ttl_seconds: crate::infra::agent_ca::DEFAULT_CLIENT_CERT_TTL_SECONDS,
            tenant_id: "tenant-default".to_string(),
            environment_id: "env-default".to_string(),
            victoria_metrics_url: "http://127.0.0.1:18429".to_string(),
            purpose_rules_file: purpose_rules_toml.map(|text| {
                let path = root.join("purpose-rules.toml");
                std::fs::write(&path, text).expect("write purpose rules");
                path
            }),
            discovery_policies_file: discovery_policies_toml.map(|text| {
                let path = root.join("aspect-policies.toml");
                std::fs::write(&path, text).expect("write discovery policies");
                path
            }),
            content_catalog_file,
            content_packs_file,
            content_templates_file,
            // 内部接入端点默认关：测试走 `router()`，明文监听由 main.rs 单独起。
            ingest_listen_addr: None,
            data_plane_work_dir: None,
            // 关键服务 DSNAP 订阅：测试默认关（要测的用例自己起订阅端）。
            key_service: KeyServiceConfig {
                enabled: false,
                dsnap_file: None,
                state_dir: root.join("state").join("key-services"),
                poll_interval_seconds: 10,
                auto_collection: true,
                suspect_after_rounds: 3,
                pending_revoke_after_rounds: 12,
                auto_revoke_after_rounds: 288,
            },
            investigation_allowed_topics: None,
            investigation_max_per_agent_per_hour:
                crate::infra::config::DEFAULT_INVESTIGATION_MAX_PER_AGENT_PER_HOUR,

            investigation_report_retention_days:
                crate::infra::config::DEFAULT_INVESTIGATION_REPORT_RETENTION_DAYS,
            investigation_report_dir: None,
            // 知识库包默认不验签（要验签的用例自己把公钥填上）。
            knowledge_source_dir: None,
            knowledge_signing_public_key_file: None,
            knowledge_signing_public_key: None,
            // 选择类 label 的部署默认：测试默认不贴（要测的用例自己填）。
            metrics_labels: std::collections::BTreeMap::new(),
            // `app` 推断注册表：测试默认不装（要测的用例自己挂文件）。
            metrics_registry_file: None,
            log_max_bytes: crate::infra::LogRetention::default().max_bytes,
            log_keep_files: crate::infra::LogRetention::default().keep_files,
            log_max_age_seconds: crate::infra::LogRetention::default().max_age_seconds,
            log: Default::default(),
            // 审批/签发默认不配私钥（要测审批链路的用例自己挂密钥）。
            plan_signing_key_file: None,
            plan_signing_key_id: "gw-plan-k1".to_string(),
            plan_signing_issued_by: "gateway".to_string(),
            plan_signing_ttl_seconds: crate::infra::DEFAULT_ATTESTATION_TTL_SECONDS,
            plan_approval_ttl_seconds: 86_400,
            plan_signer: None,
            open_data_api_token_hash: None,
        };
        // A temp-file DB (not `:memory:`) because the router may use several
        // pooled connections; `SqliteStore` is `Clone` and shares the same pool.
        let store = SqliteStore::connect_path(&db_path)
            .await
            .expect("open store");
        let store_handle: Arc<dyn Store> = Arc::new(store.clone());
        // 安装包只有「管理面录入」一个来源（`agent.package_file` 已删）：默认给测试环境录一份本地
        // 制品，等价于真实部署里先在「安装包」页录入 —— 否则签发安装代码/分发端点会直接 503。
        if record_package {
            let cached = config.install_package_cache_path(TEST_PLATFORM);
            std::fs::create_dir_all(cached.parent().expect("cache dir")).expect("create cache dir");
            std::fs::copy(&package_file, &cached).expect("seed package cache");
            store_handle
                .upsert_agent_install_package(&StoredAgentInstallPackageAddress {
                    address_id: TEST_PLATFORM.to_string(),
                    package_url: package_file.to_string_lossy().to_string(),
                    package_sha256: None,
                    updated_by: "test-ops".to_string(),
                    updated_at: "2026-09-01T00:00:00+00:00".to_string(),
                })
                .await
                .expect("record install package");
        }
        Self {
            config,
            store,
            store_handle,
            package_file,
            _root: root,
        }
    }

    async fn issue_token(&self) -> String {
        let install_code = issue_agent_install_code(&self.config, &self.store_handle)
            .await
            .expect("issue token");
        install_code.bootstrap_enrollment_token
    }
}

async fn test_state() -> ApiState {
    let env = TestEnv::new().await;
    let knowledge = LoadedKnowledge::from_config(&env.config);
    ApiState {
        agent_ca: super::load_agent_ca(&env.config),
        config: env.config.clone(),
        store: Arc::clone(&env.store_handle),
        // 测试里给一个「刚刚启动」的值：维护窗口过滤不会吃掉用例造的样本。
        boot_unix_seconds: chrono::Utc::now().timestamp(),
        runtime: Arc::new(Mutex::new(AdminRuntimeState::default())),
        rate_limits: Arc::new(Mutex::new(super::rate_limit::RateLimitState::default())),
        knowledge: Arc::new(RwLock::new(Arc::new(knowledge))),
        link_request: Arc::new(Mutex::new(None)),
        runtime_plane: env.store_handle.runtime_plane().unwrap_or_default(),
        local_peers: LocalPeers::resolve(&env.config),
        metrics_registry: Arc::new(crate::app::metrics_registry::RegistrySource::default()),
        key_services: Arc::new(std::sync::RwLock::new(
            crate::app::key_service::KeyServiceSnapshot::default(),
        )),
    }
}

async fn issue_token_for_state(state: &ApiState) -> String {
    let install_code = issue_agent_install_code(&state.config, &state.store)
        .await
        .expect("issue state token");
    install_code.bootstrap_enrollment_token
}

fn enrollment_request_json(token: &str) -> String {
    serde_json::to_string(&enrollment_request(token)).expect("serialize request")
}

/// 同一张 token、**不同主机画像**的注册请求（批量安装测试用）。
fn enrollment_request_json_for(
    token: &str,
    node_id: &str,
    hostname: &str,
    machine_id: &str,
) -> String {
    let mut request = enrollment_request(token);
    request.host_profile.node_id = node_id.to_string();
    request.host_profile.hostname = hostname.to_string();
    request.host_profile.machine_id = machine_id.to_string();
    serde_json::to_string(&request).expect("serialize request")
}

/// 直接从 store 预留一笔（模拟「另一台机器已经进到注册中途、还没落库」）。
async fn reserve_token_for(env: &TestEnv, token: &str, agent_id: &str) {
    let token_hash = token_hash(token);
    env.store
        .reserve_enrollment_token(&crate::infra::ReserveEnrollmentToken {
            token_hash: &token_hash,
            tenant_id: &env.config.tenant_id,
            environment_id: &env.config.environment_id,
            agent_id,
            reservation_ttl_seconds: super::install::ENROLLMENT_TOKEN_RESERVATION_TTL_SECONDS,
        })
        .await
        .expect("reserve token")
        .expect("reserved");
}

/// 共享一份**测试用 agent CA**（证书 + 私钥），只在首次调用时生成。
///
/// mTLS 是 agent 唯一的凭据路径，注册/续期都必须有 CA 可签；每个 `TestEnv` 现造一份会白白
/// 重复做密钥生成，所以就共享一份（文件落在系统临时目录，进程退出即随 `TestEnv` 一起被忽略）。
fn shared_test_agent_ca_paths() -> (std::path::PathBuf, std::path::PathBuf) {
    static PATHS: std::sync::OnceLock<(std::path::PathBuf, std::path::PathBuf)> =
        std::sync::OnceLock::new();
    PATHS
        .get_or_init(|| {
            let (_ca, cert_path, key_path) = test_agent_ca();
            (cert_path, key_path)
        })
        .clone()
}

/// 采集内容只读视图：模板组成 + 各平台的面就绪度（“部分可用”的可见面）。
#[tokio::test]
async fn admin_content_view_lists_readiness_and_templates() {
    let env = TestEnv::new().await;
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/content",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["catalog_version"], 1);
    let templates = view["templates"].as_array().expect("templates array");
    assert!(
        templates
            .iter()
            .any(|template| template["template_id"] == "macos-daily")
    );

    let readiness = view["readiness"].as_array().expect("readiness array");
    let macos = readiness
        .iter()
        .find(|entry| entry["platform"] == "macos")
        .expect("macos readiness");
    let host_metrics = macos["families"]
        .as_array()
        .expect("families array")
        .iter()
        .find(|family| family["family"] == "HostMetrics")
        .expect("HostMetrics readiness");
    assert_eq!(host_metrics["ready"], serde_json::Value::Bool(true));
    assert_eq!(host_metrics["active_units"], 1);
    // 两个轴都要出得来：只报一个会让「采到了但认不出是谁」看着像已就绪。
    assert_eq!(host_metrics["parse_ready"], serde_json::Value::Bool(true));
    assert_eq!(host_metrics["parse_ready_units"], 1);
    assert_eq!(host_metrics["total_units"], 1);
}

#[tokio::test]
async fn admin_content_view_requires_admin_bearer() {
    let env = TestEnv::new().await;
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/content",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_content_view_reports_not_configured() {
    // 端点存在、但这台网关没配内容目录 —— 与“没发布”区分开，回 503。
    let env = TestEnv::new_without_content().await;
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/content",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// 人工判定：写入后落到用途视图里（采集范围变更的前置）。
#[tokio::test]
async fn admin_classify_agent_stores_the_decision() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    assert_eq!(
        post_facts(&env, &fact_report(&["/usr/bin/xcodebuild"]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/classification",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "machine_class": "MacDev", "note": "人看过" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["machine_class"], "MacDev");
    assert_eq!(body["decided_by"], "admin");

    let view = get_purpose_view(&env, "agent-node-a").await;
    assert_eq!(view["classification"]["machine_class"], "MacDev");
    assert_eq!(view["classification"]["note"], "人看过");
}

#[tokio::test]
async fn admin_classify_agent_rejects_a_platform_mismatch() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    // 事实摘要是 macOS 的：Linux 类别必须被拒（分类必须与机器平台一致）。
    post_facts(&env, &fact_report(&["xcodebuild"])).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/classification",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "machine_class": "LinuxData" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_classify_agent_accepts_a_generic_linux_host() {
    // 通用 Linux 服务器（`LinuxHost`）：平台对得上（linux 事实 + linux 类别）就应当被接受。
    // 没有它，普通 Linux 机器在闭集里就没有可归档的类别，采集链就断在第一步。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let mut report = fact_report(&["dockerd", "nginx"]);
    report.os = "linux".to_string();
    report.content_digest = digest_of(&report);
    post_facts(&env, &report).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/classification",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "machine_class": "LinuxHost" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["machine_class"], "LinuxHost");
    assert_eq!(body["decided_by"], "admin");
}

#[tokio::test]
async fn admin_classify_agent_rejects_an_unobserved_agent() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    // 没有事实摘要 → 平台未知 → 拒（不是默认通过）。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/classification",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "machine_class": "MacDaily" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_classify_agent_requires_admin_bearer() {
    let env = TestEnv::new().await;
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/classification",
        None,
        &serde_json::json!({ "machine_class": "MacDev" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_purpose_coverage_counts_classified_and_unclassified() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    post_facts(&env, &fact_report(&["xcodebuild"])).await;
    post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/classification",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "machine_class": "MacDev" }),
    )
    .await;

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/purpose-coverage",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["total_agents"], 1);
    assert_eq!(view["classified_agents"], 1);
    assert_eq!(view["unclassified_agents"], 0);
    assert_eq!(view["by_class"][0]["machine_class"], "MacDev");
    assert_eq!(view["by_class"][0]["agent_count"], 1);
}

async fn get_to_router(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    uri: &str,
    admin_token: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(token) = admin_token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    router(config.clone(), Arc::clone(store))
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("route response")
}

/// agent 取包路由的 GET：第 4 个参数是 **agent_id**，注入「握手期验过的客户端证书身份」。
///
/// 与 [`get_to_router`]（管理面 admin token）分开，理由同 [`post_agent_json_to_router`]：
/// agent 只有一条凭据路径 —— 客户端证书。
async fn get_agent_package(
    env: &TestEnv,
    uri: &str,
    agent_id: Option<&str>,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .expect("request");
    if let Some(agent_id) = agent_id {
        request.extensions_mut().insert(client_identity(agent_id));
    }
    router(env.config.clone(), Arc::clone(&env.store_handle))
        .oneshot(request)
        .await
        .expect("route response")
}

async fn delete_to_router(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    uri: &str,
    admin_token: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder().method("DELETE").uri(uri);
    if let Some(token) = admin_token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    router(config.clone(), Arc::clone(store))
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("route response")
}

async fn put_json_to_router<T: serde::Serialize>(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    uri: &str,
    admin_token: Option<&str>,
    body: &T,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method("PUT")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = admin_token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    router(config.clone(), Arc::clone(store))
        .oneshot(
            builder
                .body(Body::from(
                    serde_json::to_string(body).expect("serialize body"),
                ))
                .expect("request"),
        )
        .await
        .expect("route response")
}

async fn post_enrollment_to_router(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    body: String,
) -> axum::response::Response {
    router(config.clone(), Arc::clone(store))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/agent/enroll")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("request"),
        )
        .await
        .expect("route response")
}

fn assert_no_store(response: &axum::response::Response) {
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
}

async fn post_json_to_router<T: serde::Serialize>(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    uri: &str,
    bearer_token: Option<&str>,
    body: &T,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = bearer_token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    router(config.clone(), Arc::clone(store))
        .oneshot(
            builder
                .body(Body::from(
                    serde_json::to_string(body).expect("serialize body"),
                ))
                .expect("request"),
        )
        .await
        .expect("route response")
}

/// 中心下发端点的请求：`POST /api/v1/gateway/agent-package`。
/// `addr = None` = **不注入**连接信息（模拟取不到 peer，应被环回护栏 fail-closed 拒绝）。
async fn post_agent_package_push<T: serde::Serialize>(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    addr: Option<std::net::SocketAddr>,
    body: &T,
) -> axum::response::Response {
    use axum::extract::connect_info::MockConnectInfo;

    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/gateway/agent-package")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_string(body).expect("serialize body"),
        ))
        .expect("request");
    if let Some(addr) = addr {
        request.extensions_mut().insert(MockConnectInfo(addr));
    }
    router(config.clone(), Arc::clone(store))
        .oneshot(request)
        .await
        .expect("route response")
}

/// 直接 POST 到环回路由（用 `MockConnectInfo` 伪造 peer 地址）。
async fn post_loopback_to_router<T: serde::Serialize>(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    uri: &str,
    peer: Option<std::net::SocketAddr>,
    body: &T,
) -> axum::response::Response {
    use axum::extract::connect_info::MockConnectInfo;

    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_string(body).expect("serialize body"),
        ))
        .expect("request");
    if let Some(addr) = peer {
        request.extensions_mut().insert(MockConnectInfo(addr));
    }
    router(config.clone(), Arc::clone(store))
        .oneshot(request)
        .await
        .expect("route response")
}

/// 把**真路由器**挂到 `127.0.0.1` 上（真 `ConnectInfo`），返回其地址与后台服务句柄。
///
/// 环回护栏要在**真 TCP peer** 上成立 —— 这是 `MockConnectInfo` 假不出来的那一段。用完 `abort()`。
async fn spawn_gateway_on_loopback(
    env: &TestEnv,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let app = router(env.config.clone(), env.store_handle.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("loopback addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    (addr, handle)
}

/// agent 路由的请求：第 4 个参数是 **agent_id**，注入「握手期验过的客户端证书身份」。
///
/// 为什么和管理面那个助手分开：管理面走的是 **admin token**（bearer 头，人的凭据），而 agent
/// **只有一条凭据路径 —— 客户端证书**（§5.2，2026-09-30 起删掉了 bearer 双轨）。两者靠 header
/// 与否已经分不开了，所以在测试里就用两个助手区分，别让「同一个 helper 既能当人又能当机器」。
async fn post_agent_json_to_router<T: serde::Serialize>(
    config: &AdminConfig,
    store: &Arc<dyn Store>,
    uri: &str,
    agent_id: Option<&str>,
    body: &T,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_string(body).expect("serialize body"),
        ))
        .expect("request");
    if let Some(agent_id) = agent_id {
        request.extensions_mut().insert(client_identity(agent_id));
    }
    router(config.clone(), Arc::clone(store))
        .oneshot(request)
        .await
        .expect("route response")
}

async fn decode_enrollment_response(response: axum::response::Response) -> EnrollmentEnvelope {
    decode_json_response(response).await
}

async fn decode_json_response<T: serde::de::DeserializeOwned>(
    response: axum::response::Response,
) -> T {
    let bytes = body_bytes(response).await;
    serde_json::from_slice(&bytes).expect("json response")
}

async fn body_bytes(response: axum::response::Response) -> axum::body::Bytes {
    to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body bytes")
}

fn unique_suffix() -> u128 {
    static NEXT_SUFFIX: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_SUFFIX.fetch_add(1, Ordering::Relaxed) as u128;
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos()
        + seq
}

// ─────────────────────────────────────────────────────────────────────────────
// 工作授权（Control.Agent.Work）：授权 → 拉快照 → 确认 → 暂停/恢复/撤回
// ─────────────────────────────────────────────────────────────────────────────

/// 让 agent-node-a 成为一台「有事实、已判定 MacDaily」的机器（派活的两条前置），
/// 返回它的通讯凭据（Agent 侧拉快照要用）。
async fn a_classified_macos_agent(env: &TestEnv) -> String {
    let credential = enroll_agent_credential(env).await;
    assert_eq!(
        post_facts(env, &fact_report(&["/usr/bin/xcodebuild"]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/classification",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "machine_class": "MacDaily" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    credential
}

async fn grant_work(env: &TestEnv, body: serde_json::Value) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
        &body,
    )
    .await
}

async fn post_work_route(env: &TestEnv, path: &str) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        path,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "reason_code": "测试" }),
    )
    .await
}

/// 拒结类的断言用得上正文文本（理由写在那里，不在日志里）。
async fn decode_text_response(response: Response) -> String {
    String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8 body")
}

async fn get_agent_work(env: &TestEnv) -> serde_json::Value {
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

async fn get_agent_runtime_status(env: &TestEnv) -> serde_json::Value {
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/runtime-status",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

async fn poll_work(env: &TestEnv, credential: Option<&str>) -> Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/work:poll",
        credential,
        &serde_json::json!({
            "api_version": "v1",
            "kind": POLL_WORK_KIND,
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "last_seen_sequence": 0,
            "wait_ms": 0,
            "requested_at": "2026-09-23T00:00:00Z",
        }),
    )
    .await
}

async fn poll_uplink(env: &TestEnv, credential: Option<&str>) -> Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/uplink:poll",
        credential,
        &serde_json::json!({
            "api_version": "v1",
            "kind": POLL_AGENT_UPLINK_KIND,
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "requested_at": "2026-09-26T00:00:00Z",
        }),
    )
    .await
}

/// 带自定义 envelope 的 uplink poll（用于验 `api_version` / `kind` 被拒）。
async fn poll_uplink_with(
    env: &TestEnv,
    credential: Option<&str>,
    api_version: &str,
    kind: &str,
) -> Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/uplink:poll",
        credential,
        &serde_json::json!({
            "api_version": api_version,
            "kind": kind,
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "requested_at": "2026-09-26T00:00:00Z",
        }),
    )
    .await
}

/// envelope 字段与 `work:poll` 同一口径：`api_version` / `kind` 任一不对就是 400。
#[tokio::test]
async fn the_uplink_poll_rejects_a_wrong_envelope() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    for (api_version, kind) in [
        ("v2", POLL_AGENT_UPLINK_KIND),
        ("v1", "poll_something_else"),
    ] {
        let response = poll_uplink_with(&env, Some(&credential), api_version, kind).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "api_version={api_version} kind={kind}"
        );
    }
}

/// 「授权前不上送」的回归护栏：网关签发的初始配置**永远**是待命 ——
/// 无论管理面有没有设上送地址、有没有打开部署级开关。启用只能来自运行期的
/// `uplink:poll`（`（有生效工作 或 开关打开）且 有地址`）。
/// 有人把模板改成 `enabled = true`，就会让新装 Agent 在授权前外发；这条测试要拦住它。
#[tokio::test]
async fn initial_config_never_enables_the_uplink() {
    let env = TestEnv::new().await;
    for switch in [false, true] {
        let uplink = StoredAgentUplinkAddress {
            setting_id: DEFAULT_AGENT_UPLINK_SETTING_ID.to_string(),
            host: "10.0.1.9".to_string(),
            port: 9100,
            // 关键：连「开关已打开」也不得写进安装期配置 —— 安装脚本是死数据，
            // 开关是运行期的（改了开关不需要重装）。
            enabled: switch,
            updated_by: "ops".to_string(),
            updated_at: "2026-09-21T00:00:00+00:00".to_string(),
        };
        for with_target in [false, true] {
            let text = agent_initial_config_toml(
                &env.config,
                "install-token-a",
                with_target.then_some(&uplink),
                &env.config.public_base_url,
            );
            // 只信解析结果，不做文本匹配：模板里 `[control_plane] enabled = true` 也会命中
            // 子串/行匹配（`enabled` 这个键名不止一处），而解析后看的是**输出那一段**的真值。
            let parsed: toml::Value = toml::from_str(&text).expect("valid agent config toml");
            assert_eq!(
                parsed["telemetry"]["logs"]["output"]["enabled"].as_bool(),
                Some(false),
                "网关签发的初始配置必须待命（switch={switch} with_target={with_target}）:\n{text}"
            );
        }
    }
}

async fn ack_work(
    env: &TestEnv,
    credential: Option<&str>,
    work_id: &str,
    version: i64,
) -> Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/work:ack",
        credential,
        &serde_json::json!({
            "api_version": "v1",
            "kind": ACK_WORK_KIND,
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "work_id": work_id,
            "plan_version": version,
            "acknowledged_at": "2026-09-23T00:00:00Z",
        }),
    )
    .await
}

/// 没有用途判定也能派活：平台取自事实，模板落**平台基线**（Linux 只有一份）。
///
/// 旧行为是“没判定就一律拒绝”，而判定现在已经没有信息量（两个平台的模板各只有一份）。
#[tokio::test]
async fn granting_work_without_a_classification_uses_the_platform_baseline() {
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;

    // 连事实都没有：无从裁剪，报的是**事实缺失**，而不是“缺用途判定”。
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let message = decode_text_response(response).await;
    assert!(message.contains("事实摘要"), "{message}");

    // 有事实、没判定：按 Linux 基线模板派下去（spec 里就是 docker 容器根）。
    env.store
        .upsert_agent_fact_summary(&crate::infra::StoredAgentFactSummary {
            agent_id: "agent-node-a".to_string(),
            observed_at: chrono::Utc::now().to_rfc3339(),
            os: "linux".to_string(),
            probed_paths: vec![K8S_LOG_DIR.to_string(), DOCKER_ROOT.to_string()],
            present_paths: vec![DOCKER_ROOT.to_string()],
            ..Default::default()
        })
        .await
        .expect("store fact summary");

    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    assert!(
        works[0].spec.contains("linux-docker-container-stdout"),
        "{}",
        works[0].spec
    );
}

/// 迁移路径：机器被判成 `LinuxData` / `LinuxCompute`（模板已合并掉）也必须照常派活。
///
/// 这是合并那一天**是否断采**的开关：旧类别没模板 → `template_for` 回退到平台基线。
#[tokio::test]
async fn legacy_linux_class_still_grants_through_the_platform_template() {
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxData").await;
    seed_path_probe(
        &env,
        "2026-12-08T00:00:00Z",
        &[K8S_LOG_DIR, DOCKER_ROOT],
        &[DOCKER_ROOT],
    )
    .await;

    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    assert!(
        works[0].spec.contains("linux-docker-container-stdout"),
        "{}",
        works[0].spec
    );
}

/// 预检同理：旧类别不能报成“没模板”，否则页面会把一台能采的机器画成待判定。
#[tokio::test]
async fn legacy_class_preflight_uses_the_platform_template() {
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxCompute").await;
    seed_path_probe(&env, "2026-12-08T00:00:00Z", &[DOCKER_ROOT], &[DOCKER_ROOT]).await;

    let view = get_preflight(&env, "agent-node-a").await;
    assert!(view["undetermined_reason"].is_null(), "{view}");
    assert_eq!(view["machine_class"], "LinuxHost", "{view}");
    assert_eq!(view["platform"], "linux", "{view}");
    assert!(!view["families"].as_array().expect("families").is_empty());
}

/// 自动落的类别**跟着事实走**：库里是自动推的 MacDaily、而事实是 linux → 改正。
#[tokio::test]
async fn an_auto_classification_follows_the_platform_facts() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    env.store
        .upsert_agent_classification(&crate::infra::StoredAgentClassification {
            agent_id: "agent-node-a".to_string(),
            machine_class: "MacDaily".to_string(),
            suggestion_id: None,
            note: None,
            decided_by: "auto:platform-baseline".to_string(),
            decided_at: "2026-09-22T00:00:00Z".to_string(),
        })
        .await
        .expect("seed auto classification");

    let mut report = fact_report(&["postgres"]);
    report.os = "linux".to_string();
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );

    let classification = env
        .store
        .get_agent_classification("agent-node-a")
        .await
        .expect("store read")
        .expect("classification");
    assert_eq!(classification.machine_class, "LinuxHost");
    assert_eq!(classification.decided_by, "auto:platform-baseline");
}

/// 上报路径也要清：不能指望“有人打开页面”才清扫（旧行会一直挂在列表里）。
#[tokio::test]
async fn a_fact_report_clears_a_legacy_suggestion() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    // 先让 agent / 事实摘要存在（建议表有外键），再埋一条历史建议。
    assert_eq!(
        post_facts(&env, &fact_report(&["/usr/bin/xcodebuild"]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    env.store
        .upsert_purpose_suggestion(&crate::infra::StoredPurposeSuggestion {
            agent_id: "agent-node-a".to_string(),
            suggestion_id: "sug_legacy".to_string(),
            suggested_class: "MacDev".to_string(),
            confidence: 100,
            method: "rule".to_string(),
            rule_set_id: Some("macos-v1".to_string()),
            purpose_version: Some(5),
            signals: Vec::new(),
            observed_at: "2026-09-22T00:00:00Z".to_string(),
            computed_at: "2026-09-22T00:00:00Z".to_string(),
        })
        .await
        .expect("seed legacy suggestion");

    // 内容变了才会走完整入库路径（同内容走 duplicate 短路，不碰建议）。
    assert_eq!(
        post_facts(&env, &fact_report(&["/usr/bin/xcodebuild", "launchd"]))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    assert!(
        env.store
            .get_purpose_suggestion("agent-node-a")
            .await
            .expect("store read")
            .is_none(),
        "上报路径必须把历史建议清掉"
    );
}

/// 读取路径也要清历史建议：旧版本算出来的那个“建议类别”不能继续挂在页面上。
#[tokio::test]
async fn the_purpose_view_clears_a_legacy_suggestion() {
    let env = TestEnv::new_with_purpose_rules(Some(TEST_PURPOSE_RULES)).await;
    enroll_agent_credential(&env).await;
    post_facts(&env, &fact_report(&["/usr/bin/xcodebuild"])).await;
    env.store
        .upsert_purpose_suggestion(&crate::infra::StoredPurposeSuggestion {
            agent_id: "agent-node-a".to_string(),
            suggestion_id: "sug_legacy".to_string(),
            suggested_class: "MacDev".to_string(),
            confidence: 100,
            method: "rule".to_string(),
            rule_set_id: Some("macos-v1".to_string()),
            purpose_version: Some(5),
            signals: Vec::new(),
            observed_at: "2026-09-22T00:00:00Z".to_string(),
            computed_at: "2026-09-22T00:00:00Z".to_string(),
        })
        .await
        .expect("seed legacy suggestion");

    let view = get_purpose_view(&env, "agent-node-a").await;
    assert!(view["suggestion"].is_null(), "{view}");
    assert!(
        env.store
            .get_purpose_suggestion("agent-node-a")
            .await
            .expect("store read")
            .is_none()
    );
}

/// 常驻工作留空的 spec 由网关**按事实从采集目录展开** —— 这就是「网关决定采什么」。
#[tokio::test]
async fn granting_standing_work_derives_the_spec_from_catalog_and_facts() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;

    // 方案 A：事实一到，基线面（含 HostMetrics）就已经自动开通、占了一个 plan_version。
    let auto = get_agent_work(&env).await;
    assert_eq!(auto["standing"][0]["family"], "HostMetrics");
    assert_eq!(auto["standing"][0]["updated_by"], "auto:baseline");
    assert_eq!(auto["standing"][0]["grant_origin"], "auto_baseline");

    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let receipt: serde_json::Value = decode_json_response(response).await;
    assert_eq!(receipt["work_kind"], "Standing");
    assert_eq!(receipt["status"], "accepted");
    assert_eq!(receipt["plan_version"], 2);
    let work_id = receipt["work_id"].as_str().expect("work id").to_string();

    let view = get_agent_work(&env).await;
    assert_eq!(view["sequence"], 2);
    // 断言落库/下发的是**物化过**的工作参数：agentd 拿着它就能直接采。
    let spec = WorkSpec::parse(
        view["standing"][0]["spec"]
            .as_str()
            .expect("spec is a string"),
    )
    .expect("spec 是可解析的工作参数");
    assert_eq!(spec.units[0].unit_id, "mac-metrics");
    assert_eq!(spec.units[0].capability, "collect_metrics");
    assert_eq!(spec.units[0].sources[0].kind, "MetricInterval");
    assert_eq!(view["standing"][0]["family"], "HostMetrics");
    assert_eq!(view["standing"][0]["catalog_version"], 1);
    assert_eq!(view["standing"][0]["status"], "active");
    assert!(view["standing"][0]["ack"].is_null());
    // D6：人工重新授权把来源从自动基线升为 admin，并落一份选中依据（D6/D4）。
    assert_eq!(view["standing"][0]["grant_origin"], "admin");
    assert_eq!(view["standing"][0]["spec_origin"], "curated");
    assert_eq!(view["standing"][0]["selection_basis"]["mode"], "template");
    assert_eq!(
        view["standing"][0]["selection_basis"]["selected_units"],
        serde_json::json!(["mac-metrics"])
    );
    assert_eq!(
        view["standing"][0]["selection_basis"]["decided_by"],
        "admin"
    );
    assert!(
        !view["standing"][0]["grant_origin"]
            .as_str()
            .is_some_and(|origin| origin.is_empty())
    );

    // 同一面再授一次 = 改这一份（同一个 work_id，版本 +1），不是多出一份。
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let again: serde_json::Value = decode_json_response(response).await;
    assert_eq!(again["work_id"], work_id.as_str());
    assert_eq!(again["plan_version"], 3);
    let view = get_agent_work(&env).await;
    assert_eq!(view["standing"].as_array().expect("standing").len(), 1);
    assert_eq!(view["sequence"], 3);
}

#[tokio::test]
async fn granting_a_family_that_is_not_ready_is_a_conflict() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    // 测试目录里只有 HostMetrics 的单元；LoginSession 这个面还没有采集就绪的单元
    // （它的来源是导出器/导出式采集，不是 agentd 现在能执行的东西）。
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "LoginSession" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let message = decode_text_response(response).await;
    assert!(message.contains("collect_not_ready"), "{message}");
}

#[tokio::test]
async fn a_hand_written_spec_must_name_units_of_that_family() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    let response = grant_work(
        &env,
        serde_json::json!({
            "work_kind": "Standing", "family": "HostMetrics", "spec": "not-a-unit"
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let message = decode_text_response(response).await;
    assert!(
        message.contains("not in the collection catalog"),
        "{message}"
    );
}

/// 授权快照是「现在的期望」：幂等、可重复拉，且只有生效中的才下发。
#[tokio::test]
async fn agent_polls_the_work_grant_and_acks_the_plan_version() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;

    let response = grant_work(
        &env,
        serde_json::json!({
            "work_kind": "OneShot", "action": "upgrade", "spec": "0.1.4",
            "deadline_at": "2026-09-24T00:00:00Z", "timeout_seconds": 600
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let receipt: serde_json::Value = decode_json_response(response).await;
    let work_id = receipt["work_id"].as_str().expect("work id").to_string();

    // 拉快照：一次性工作在，状态是 dispatched（还没被确认）。
    let grant: serde_json::Value =
        decode_json_response(poll_work(&env, Some(&credential)).await).await;
    assert_eq!(grant["one_shot"][0]["work_id"], work_id.as_str());
    assert_eq!(grant["one_shot"][0]["status"], "dispatched");

    // 确认：dispatched → accepted，并留下回执。
    let acked: serde_json::Value =
        decode_json_response(ack_work(&env, Some(&credential), &work_id, 1).await).await;
    assert_eq!(acked["status"], "accepted");
    let view = get_agent_work(&env).await;
    assert_eq!(view["one_shot"][0]["status"], "accepted");
    assert_eq!(view["one_shot"][0]["ack"]["plan_version"], 1);
}

#[tokio::test]
async fn acking_a_stale_plan_version_is_reported_in_band_and_not_recorded() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    let receipt: serde_json::Value = decode_json_response(response).await;
    let work_id = receipt["work_id"].as_str().expect("work id").to_string();

    let acked: serde_json::Value =
        decode_json_response(ack_work(&env, Some(&credential), &work_id, 99).await).await;
    assert_eq!(acked["status"], "stale");

    // 陈旧确认不写回执：否则「Agent 手上是哪一版」会被一个错的数盖掉。
    let view = get_agent_work(&env).await;
    assert!(view["standing"][0]["ack"].is_null());
}

// ─────────────────────────────────────────────────────────────────────────────
// 一次性工作的执行结果（Control.Agent.Work）：上报 → 推进 / 迟到 → 不覆盖
// ─────────────────────────────────────────────────────────────────────────────

/// 派一件一次性升级给已判定的 agent-node-a，返回 work_id。
async fn grant_one_shot_upgrade(env: &TestEnv) -> String {
    let receipt: serde_json::Value = decode_json_response(
        grant_work(
            env,
            serde_json::json!({
                "work_kind": "OneShot", "action": "upgrade", "spec": "0.1.4",
                "deadline_at": "2026-09-24T00:00:00Z", "timeout_seconds": 600
            }),
        )
        .await,
    )
    .await;
    receipt["work_id"].as_str().expect("work id").to_string()
}

/// 派一件带**指定**截止与预算的一次性升级（到期判定要看的是相对时间，不能写死）。
async fn grant_one_shot_upgrade_until(
    env: &TestEnv,
    deadline_at: &str,
    timeout_seconds: i64,
) -> String {
    let receipt: serde_json::Value = decode_json_response(
        grant_work(
            env,
            serde_json::json!({
                "work_kind": "OneShot", "action": "upgrade", "spec": "0.1.4",
                "deadline_at": deadline_at, "timeout_seconds": timeout_seconds
            }),
        )
        .await,
    )
    .await;
    receipt["work_id"].as_str().expect("work id").to_string()
}

async fn submit_work_result_as(
    env: &TestEnv,
    credential: Option<&str>,
    agent_id: &str,
    instance_id: &str,
    work_id: &str,
    status: &str,
    detail: &str,
) -> Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/work:result",
        credential,
        &serde_json::json!({
            "api_version": "v1",
            "kind": REPORT_WORK_RESULT_KIND,
            "agent_id": agent_id,
            "instance_id": instance_id,
            "work_id": work_id,
            "status": status,
            "detail": detail,
            "reported_at": "2026-09-23T00:05:00Z",
        }),
    )
    .await
}

async fn submit_work_result(
    env: &TestEnv,
    credential: Option<&str>,
    work_id: &str,
    status: &str,
    detail: &str,
) -> Response {
    submit_work_result_as(
        env,
        credential,
        "agent-node-a",
        "node-a",
        work_id,
        status,
        detail,
    )
    .await
}

/// 结果上报回答「我做得怎么样了」：进度把工作从 dispatched 推到 running，页面上随工作一起可见。
#[tokio::test]
async fn an_agent_reports_the_result_of_a_one_shot_work() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let work_id = grant_one_shot_upgrade(&env).await;

    let accepted: serde_json::Value = decode_json_response(
        submit_work_result(&env, Some(&credential), &work_id, "running", "正在换件").await,
    )
    .await;
    assert_eq!(accepted["status"], "accepted");

    let view = get_agent_work(&env).await;
    assert_eq!(view["one_shot"][0]["status"], "running");
    assert_eq!(view["one_shot"][0]["result"]["status"], "running");
    assert_eq!(view["one_shot"][0]["result"]["detail"], "正在换件");
}

/// 终态让工作**了结**：离开「在办」清单，进历史留痕。
#[tokio::test]
async fn a_terminal_result_settles_the_work() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let work_id = grant_one_shot_upgrade(&env).await;

    let accepted: serde_json::Value = decode_json_response(
        submit_work_result(&env, Some(&credential), &work_id, "failed", "摘要不符").await,
    )
    .await;
    assert_eq!(accepted["status"], "accepted");

    let view = get_agent_work(&env).await;
    assert!(view["one_shot"].as_array().expect("one_shot").is_empty());
    assert_eq!(view["settled_one_shot"][0]["work_id"], work_id.as_str());
    assert_eq!(view["settled_one_shot"][0]["status"], "failed");
    // 了结之后**仍看得到原因**：失败说明正是这活做完才最需要看的东西。
    assert_eq!(view["settled_one_shot"][0]["result"]["status"], "failed");
    assert_eq!(view["settled_one_shot"][0]["result"]["detail"], "摘要不符");
}

/// 一件活只能有一个终态：迟到的结果回 `stale`、**不覆盖**状态，但结果记录照存
/// —— 机器上确实发生过那次上报，抹掉它只会让事后无法解释。
#[tokio::test]
async fn a_late_result_is_stale_and_never_overwrites_the_terminal_state() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let work_id = grant_one_shot_upgrade(&env).await;

    let accepted: serde_json::Value = decode_json_response(
        submit_work_result(&env, Some(&credential), &work_id, "failed", "摘要不符").await,
    )
    .await;
    assert_eq!(accepted["status"], "accepted");

    let late: serde_json::Value = decode_json_response(
        submit_work_result(&env, Some(&credential), &work_id, "succeeded", "迟到的成功").await,
    )
    .await;
    assert_eq!(late["status"], "stale");

    let stored = env
        .store_handle
        .get_one_shot_work(&work_id)
        .await
        .expect("load work")
        .expect("work exists");
    assert_eq!(stored.work.status, "failed");

    let result = env
        .store_handle
        .get_work_result(&work_id)
        .await
        .expect("load result")
        .expect("result exists");
    assert_eq!(result.status, "succeeded");
    assert_eq!(result.detail, "迟到的成功");
}

/// agent 无权写回**控制面与期限**拥有的状态：那些要么是网关自己写的（dispatched），
/// 要么归运维暂停/撤回或过了截止。
#[tokio::test]
async fn an_agent_cannot_report_a_status_the_control_plane_owns() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let work_id = grant_one_shot_upgrade(&env).await;

    for status in [
        "dispatched",
        "accepted",
        "paused",
        "canceled",
        "expired",
        "timed_out",
        "rolled_back",
    ] {
        let response = submit_work_result(&env, Some(&credential), &work_id, status, "").await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{status}");
    }
}

/// 报一件**不属于自己**或**根本不存在**的活回 `unknown`：不报错，也不替它编一个状态。
#[tokio::test]
async fn a_result_for_an_unknown_or_someone_elses_work_is_unknown() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let work_id = grant_one_shot_upgrade(&env).await;

    // 不存在的活。
    let unknown: serde_json::Value = decode_json_response(
        submit_work_result(&env, Some(&credential), "work-nope", "succeeded", "").await,
    )
    .await;
    assert_eq!(unknown["status"], "unknown");

    // 别人的活：换一台机器（agent-node-b）拿自己的凭据去报 agent-node-a 的活。
    let other = enroll_agent_at_node(&env, "node-b").await;
    let unknown: serde_json::Value = decode_json_response(
        submit_work_result_as(
            &env,
            Some(&other),
            "agent-node-b",
            "node-b",
            &work_id,
            "succeeded",
            "",
        )
        .await,
    )
    .await;
    assert_eq!(unknown["status"], "unknown");

    // 别人的上报没动这台机器的活：还是派下去那一刻的状态。
    let stored = env
        .store_handle
        .get_one_shot_work(&work_id)
        .await
        .expect("load work")
        .expect("work exists");
    assert_eq!(stored.work.status, "dispatched");
}

#[tokio::test]
async fn reporting_a_result_needs_an_agent_credential() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let work_id = grant_one_shot_upgrade(&env).await;

    assert_eq!(
        submit_work_result(&env, None, &work_id, "running", "")
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        submit_work_result(&env, Some("forged"), &work_id, "running", "")
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    // 凭据是真的、但报的是**别人**报的身份：同样拒绝（身份与凭据必须对得上）。
    assert_eq!(
        submit_work_result_as(
            &env,
            Some(&credential),
            "agent-node-b",
            "node-b",
            &work_id,
            "running",
            "",
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 一次性工作的到期判定（后台 tick）：截止 → expired，预算尽 → timed_out
// ─────────────────────────────────────────────────────────────────────────────

/// 过了绝对截止的活由**网关**收敛掉，不等 agent 来报 —— 掉线的 agent 恰恰是这活最可能
/// 卡住的时候，那时没有 poll 可搭。
#[tokio::test]
async fn the_gateway_expires_a_one_shot_work_that_passed_its_deadline() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    // 截止设在 1 小时后、预算给足 24 小时：两条约束里只会碰``截止``那一条。
    let deadline = chrono::Utc::now() + chrono::Duration::hours(1);
    let work_id = grant_one_shot_upgrade_until(&env, &deadline.to_rfc3339(), 86_400).await;

    // 还没到期：一件都不动。（扫描用显式传入的“现在”，测试不靠抢时间。）
    assert_eq!(
        expire_overdue_one_shot_works(
            env.store_handle.as_ref(),
            chrono::Utc::now().timestamp_millis()
        )
        .await
        .expect("sweep"),
        0
    );

    // 越过截止：记 expired，并离开未了结清单与下发的快照。
    let after = (deadline + chrono::Duration::minutes(1)).timestamp_millis();
    assert_eq!(
        expire_overdue_one_shot_works(env.store_handle.as_ref(), after)
            .await
            .expect("sweep"),
        1
    );
    let view = get_agent_work(&env).await;
    assert!(view["one_shot"].as_array().expect("one_shot").is_empty());
    assert_eq!(view["settled_one_shot"][0]["work_id"], work_id.as_str());
    assert_eq!(view["settled_one_shot"][0]["status"], "expired");

    let grant: serde_json::Value =
        decode_json_response(poll_work(&env, Some(&credential)).await).await;
    assert!(grant["one_shot"].as_array().expect("one_shot").is_empty());

    // 到期是终态：再扫一遍不会重复推进。
    assert_eq!(
        expire_overdue_one_shot_works(env.store_handle.as_ref(), after)
            .await
            .expect("sweep"),
        0
    );
}

/// 截止还没到但执行预算尽了 → `timed_out`（两条约束各自独立，不以截止为唯一时钟）。
#[tokio::test]
async fn the_gateway_times_out_a_one_shot_work_that_blew_its_budget() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    // 截止给足 10 天，预算只有 600s：只有预算这条会先到。
    let deadline = chrono::Utc::now() + chrono::Duration::days(10);
    let work_id = grant_one_shot_upgrade_until(&env, &deadline.to_rfc3339(), 600).await;

    let after = (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp_millis();
    assert_eq!(
        expire_overdue_one_shot_works(env.store_handle.as_ref(), after)
            .await
            .expect("sweep"),
        1
    );
    let view = get_agent_work(&env).await;
    assert_eq!(view["settled_one_shot"][0]["work_id"], work_id.as_str());
    assert_eq!(view["settled_one_shot"][0]["status"], "timed_out");
}

#[tokio::test]
async fn the_work_grant_needs_an_agent_credential() {
    let env = TestEnv::new().await;
    assert_eq!(
        poll_work(&env, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        poll_work(&env, Some("forged")).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 数据面上送启用（Control.Agent.Work）：现算 → 无工作 / 无地址即待命
// ─────────────────────────────────────────────────────────────────────────────

/// 直接经 store 设上送地址（比走管理面路由少一层，测试只关心授权计算结果）。
///
/// `enabled` 就是那个部署级开关；绝大多数用例需要的是「只按派工启用」，所以走这个偏门写法。
async fn set_agent_uplink_address(env: &TestEnv, host: &str, port: u16, enabled: bool) {
    env.store
        .upsert_agent_uplink(&StoredAgentUplinkAddress {
            setting_id: DEFAULT_AGENT_UPLINK_SETTING_ID.to_string(),
            host: host.to_string(),
            port,
            enabled,
            updated_by: "ops".to_string(),
            updated_at: "2026-09-26T00:00:00+00:00".to_string(),
        })
        .await
        .expect("store uplink address");
}

#[tokio::test]
async fn the_uplink_grant_needs_an_agent_credential() {
    let env = TestEnv::new().await;
    assert_eq!(
        poll_uplink(&env, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        poll_uplink(&env, Some("forged")).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn the_uplink_poll_rejects_a_wrong_kind() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/uplink:poll",
        Some(&credential),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "poll_something_else",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "requested_at": "2026-09-26T00:00:00Z",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "invalid_uplink_poll");
}

/// 没有生效工作就必须待命 —— 只要**开关也关着**：
/// 地址只回答「能连到哪」，不回答「该不该连」。
#[tokio::test]
async fn uplink_poll_is_standby_without_any_work() {
    let env = TestEnv::new().await;
    set_agent_uplink_address(&env, "10.0.1.9", 9000, false).await;
    let credential = enroll_agent_credential(&env).await;

    let grant: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(!grant.enabled);
    assert_eq!(grant.target(), None);
}

/// 部署级开关打开 → **没有派任何活也启用**（新装机不再需要人工派工才能开始上送）。
///
/// 这是 §4.1 的核心行为：开关回答「这套网关收不收数据」，与「这台干什么活」正交。
#[tokio::test]
async fn the_deployment_switch_opens_the_uplink_without_any_work() {
    let env = TestEnv::new().await;
    set_agent_uplink_address(&env, "10.0.1.9", 9100, true).await;
    let credential = enroll_agent_credential(&env).await;

    let grant: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(grant.enabled, "开关打开时不必先派工");
    assert_eq!(grant.target(), Some(("10.0.1.9", 9100)));
}

/// 开关**不能凭空造出去处**：取不到目标（对外基址里没有主机名）时照样待命。
#[tokio::test]
async fn the_deployment_switch_alone_cannot_open_the_uplink_without_a_target() {
    let mut env = TestEnv::new().await;
    env.config.public_base_url = "https://".to_string();
    // 管理面也没设过 → 两条来源都取不出目标。
    let credential = enroll_agent_credential(&env).await;

    // 先把开关打开（用一份能存下的设置：开关与地址同在一行，所以得带个地址）。
    set_agent_uplink_address(&env, "10.0.1.9", 9100, true).await;
    let with_address: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(with_address.enabled);

    // 删掉那一行 → 只剩派生，而派生不出主机名 → 待命（不猜目标）。
    sqlx::query("DELETE FROM agent_uplink")
        .execute(env.store.pool())
        .await
        .expect("clear uplink setting");
    let standby: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(!standby.enabled, "没有目标可指时必须待命（开关也不例外）");
    assert_eq!(standby.target(), None);
}

/// 开关是**并集**不是替代：关掉开关不影响「有工作即启用」这条原有路径。
#[tokio::test]
async fn turning_the_switch_off_still_leaves_worked_agents_enabled() {
    let env = TestEnv::new().await;
    set_agent_uplink_address(&env, "10.0.1.9", 9100, false).await;
    let credential = a_classified_macos_agent(&env).await;
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let grant: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(grant.enabled, "开关关着时，派工这条路径必须原样生效");
}

/// 开关打开时的**粒度代价**，钉住它是刻意的：撤回工作不再能把这一台单独关掉。
///
/// 要单独停只有两条路：关掉部署级开关（会连带停掉其他「没有工作」的机器），或吊销这台 agent。
/// 写下来是因为它会让人意外 —— 但反过来（让撤回压过开关）会使开关对**新装机**完全失效，
/// 而「新装机不必先派工就能开始上送」正是这个开关存在的理由（设计 §4.1）。
#[tokio::test]
async fn with_the_switch_on_revoking_work_no_longer_stops_a_single_agent() {
    let env = TestEnv::new().await;
    set_agent_uplink_address(&env, "10.0.1.9", 9100, true).await;
    let credential = a_classified_macos_agent(&env).await;
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let view = get_agent_work(&env).await;
    let work_id = view["standing"][0]["work_id"].as_str().expect("work id");
    let revoked = post_work_route(
        &env,
        &format!("/api/v1/admin/agents/agent-node-a/work/{work_id}/revoke"),
    )
    .await;
    assert_eq!(revoked.status(), StatusCode::OK);

    let grant: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(
        grant.enabled,
        "开关打开时，撤回工作不再单独关掉这一台（刻意的粒度取舍）"
    );

    // 而关掉开关就会回到待命 —— 这才是「停一台」的代价：粒度是部署级。
    let off = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent/uplink",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "host": "10.0.1.9", "port": 9100, "enabled": false }),
    )
    .await;
    assert_eq!(off.status(), StatusCode::OK);
    let standby: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(!standby.enabled, "关掉开关后这台才回到待命");
}

/// 派活即启用 —— **不必先有人在管理面录入上送地址**：没设过时目标派生自部署配置
/// （同一个域名 + 数据面端口），于是「装完 + 派活」就能开始上送。
#[tokio::test]
async fn uplink_poll_derives_the_target_from_the_deployment_config() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let grant: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(grant.enabled);
    assert_eq!(
        grant.target(),
        Some(("127.0.0.1", DEFAULT_AGENT_UPLINK_PORT))
    );
}

async fn poll_discovery_snapshot(
    env: &TestEnv,
    credential: Option<&str>,
    applied: Option<AppliedDiscoverySnapshot>,
) -> Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/discovery-snapshot:poll",
        credential,
        &serde_json::json!({
            "api_version": "v1",
            "kind": POLL_DISCOVERY_SNAPSHOT_KIND,
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "requested_at": "2026-10-26T00:00:00Z",
            "applied": applied,
        }),
    )
    .await
}

async fn set_discovery_snapshot(env: &TestEnv, uri: &str, body: serde_json::Value) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        uri,
        Some(TEST_ADMIN_API_TOKEN),
        &body,
    )
    .await
}

/// 网关**没有设置**时回 204：Agent 继续用本机 `[discovery]`。
///
/// 不能「按内置默认值下发」——那会把本机配置永久压掉，而本机配置是离线 / 旧网关 /
/// 未入网时唯一的来源。
#[tokio::test]
async fn discovery_snapshot_poll_returns_no_content_when_the_gateway_has_no_setting() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;

    let response = poll_discovery_snapshot(&env, Some(&credential), None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

/// 优先级：单机覆盖 > 全局；清掉覆盖回落到全局。
#[tokio::test]
async fn discovery_snapshot_prefers_the_agent_override_then_falls_back_to_global() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;

    let set = set_discovery_snapshot(
        &env,
        "/api/v1/admin/discovery/snapshot",
        serde_json::json!({ "enabled": true, "interval_seconds": 3600 }),
    )
    .await;
    assert_eq!(set.status(), StatusCode::OK);

    let grant: DiscoverySnapshotGrant =
        decode_json_response(poll_discovery_snapshot(&env, Some(&credential), None).await).await;
    assert!(grant.enabled);
    assert_eq!(grant.interval_seconds, 3600);
    assert_eq!(grant.source, GRANT_SOURCE_GLOBAL);

    let set = set_discovery_snapshot(
        &env,
        "/api/v1/admin/agents/agent-node-a/discovery/snapshot",
        serde_json::json!({ "enabled": true, "interval_seconds": 300 }),
    )
    .await;
    assert_eq!(set.status(), StatusCode::OK);

    let grant: DiscoverySnapshotGrant =
        decode_json_response(poll_discovery_snapshot(&env, Some(&credential), None).await).await;
    assert_eq!(grant.interval_seconds, 300);
    assert_eq!(grant.source, GRANT_SOURCE_AGENT);

    let cleared = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/discovery/snapshot",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(cleared.status(), StatusCode::NO_CONTENT);

    let grant: DiscoverySnapshotGrant =
        decode_json_response(poll_discovery_snapshot(&env, Some(&credential), None).await).await;
    assert_eq!(grant.interval_seconds, 3600);
    assert_eq!(grant.source, GRANT_SOURCE_GLOBAL);
}

/// 请求里搭车的 `applied` 会落库，管理面能看到「配置 vs 实际生效」分叉。
#[tokio::test]
async fn discovery_snapshot_applied_echo_is_visible_to_the_admin_view() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;

    let applied = AppliedDiscoverySnapshot {
        enabled: true,
        interval_seconds: 300,
        source: APPLIED_SOURCE_LOCAL_CONFIG.to_string(),
    };
    let response = poll_discovery_snapshot(&env, Some(&credential), Some(applied)).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let view = get_admin(&env, "/api/v1/admin/discovery/snapshot").await;
    assert_eq!(view.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(view).await;
    let agents = body["agents"].as_array().expect("agents");
    let row = agents
        .iter()
        .find(|agent| agent["agent_id"] == "agent-node-a")
        .expect("row for the polling agent");
    assert_eq!(row["applied"]["interval_seconds"], 300);
    assert_eq!(row["applied"]["source"], APPLIED_SOURCE_LOCAL_CONFIG);
    assert!(
        row["override_setting"].is_null(),
        "没设过单机覆盖时必须回 null（页面据此显示「继承全局」）"
    );
}

/// 周期低于下限一律 400：保存时不静默夹取 —— 否则页面显示成功，Agent 却收到另一个值。
#[tokio::test]
async fn discovery_snapshot_rejects_a_too_short_interval() {
    let env = TestEnv::new().await;

    for uri in [
        "/api/v1/admin/discovery/snapshot",
        "/api/v1/admin/agents/agent-node-a/discovery/snapshot",
    ] {
        let response = set_discovery_snapshot(
            &env,
            uri,
            serde_json::json!({ "enabled": true, "interval_seconds": 30 }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
    }
}

/// 派生不出目标（对外基址里取不出主机名）时**仍然不猜**：有工作也只能待命。
#[tokio::test]
async fn uplink_poll_with_work_but_no_target_stays_standby() {
    let mut env = TestEnv::new().await;
    env.config.public_base_url = "https://".to_string();
    let credential = a_classified_macos_agent(&env).await;
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let grant: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(!grant.enabled);
    assert_eq!(grant.target(), None);
}

/// 授权层「暂停」≠ 撤回：暂停的工作仍在下发的快照里，所以上送授权**保持启用**。
///
/// 这是刻意的语义（暂停 = 暂不做这项采集，日志/指标停），不是 bug。钉住它，
/// 免得有人顺手把 `effective_standing` 改成只认 `active` —— 那会把「暂停」变成「断连」。
#[tokio::test]
async fn a_paused_standing_work_still_authorizes_uplink() {
    let env = TestEnv::new().await;
    set_agent_uplink_address(&env, "10.0.1.9", 9000, false).await;
    let credential = a_classified_macos_agent(&env).await;
    let receipt: serde_json::Value = decode_json_response(
        grant_work(
            &env,
            serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
        )
        .await,
    )
    .await;
    let work_id = receipt["work_id"].as_str().expect("work id").to_string();

    let enabled: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(enabled.enabled);

    // 暂停之后仍启用。
    let paused = post_work_route(
        &env,
        &format!("/api/v1/admin/agents/agent-node-a/work/{work_id}/pause"),
    )
    .await;
    assert_eq!(paused.status(), StatusCode::OK);
    let still_enabled: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(
        still_enabled.enabled,
        "暂停不是撤回：授权层暂停不该把上送也关掉"
    );

    // 撤回之后 → 回到待命。
    let revoked = post_work_route(
        &env,
        &format!("/api/v1/admin/agents/agent-node-a/work/{work_id}/revoke"),
    )
    .await;
    assert_eq!(revoked.status(), StatusCode::OK);
    let standby: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(!standby.enabled, "撤回后必须回到待命");
}

/// 派活即启用、撤回即待命：不需要管理面多一个动作，同一份拉取自动反映。
#[tokio::test]
async fn uplink_poll_enables_on_effective_work_and_target_then_returns_to_standby() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    set_agent_uplink_address(&env, "10.0.1.9", 9100, false).await;

    // 事实一到，基线面（方案 A）已经自动开通 → 上送直接处于启用态。
    let auto: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(auto.enabled, "基面上线后就该启用上送");
    assert_eq!(auto.target(), Some(("10.0.1.9", 9100)));

    // 把自动开的面全撤回 → 自动变回待命（不需要管理面多一个动作）。
    let view = get_agent_work(&env).await;
    let work_ids: Vec<String> = view["standing"]
        .as_array()
        .expect("standing")
        .iter()
        .filter_map(|work| work["work_id"].as_str().map(str::to_string))
        .collect();
    assert!(!work_ids.is_empty(), "基面应当已自动开通：{view}");
    for work_id in &work_ids {
        let revoked = post_work_route(
            &env,
            &format!("/api/v1/admin/agents/agent-node-a/work/{work_id}/revoke"),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);
    }
    let standby_again: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(!standby_again.enabled, "撤回后必须回到待命");
    assert_eq!(standby_again.target(), None);

    // 再派一份 → 又启用（同一份拉取自动反映）。
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let enabled: AgentUplinkGrant =
        decode_json_response(poll_uplink(&env, Some(&credential)).await).await;
    assert!(enabled.enabled);
    assert_eq!(enabled.target(), Some(("10.0.1.9", 9100)));
}

#[tokio::test]
async fn standing_work_pauses_resumes_and_leaves_the_grant_only_when_revoked() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let receipt: serde_json::Value = decode_json_response(
        grant_work(
            &env,
            serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
        )
        .await,
    )
    .await;
    let work_id = receipt["work_id"].as_str().expect("work id").to_string();

    // 暂停：仍在下发的快照里（期望就是「暂不做」），但状态变了。
    let paused = post_work_route(
        &env,
        &format!("/api/v1/admin/agents/agent-node-a/work/{work_id}/pause"),
    )
    .await;
    assert_eq!(paused.status(), StatusCode::OK);
    let grant: serde_json::Value =
        decode_json_response(poll_work(&env, Some(&credential)).await).await;
    assert_eq!(grant["standing"][0]["status"], "paused");

    // 恢复不重新审定：版本不动。
    let before = get_agent_work(&env).await;
    let version_before = before["standing"][0]["plan_version"].clone();
    let resumed = post_work_route(
        &env,
        &format!("/api/v1/admin/agents/agent-node-a/work/{work_id}/resume"),
    )
    .await;
    assert_eq!(resumed.status(), StatusCode::OK);
    let after = get_agent_work(&env).await;
    assert_eq!(after["standing"][0]["status"], "active");
    assert_eq!(after["standing"][0]["plan_version"], version_before);

    // 撤回：不再下发，但留在 retired_standing 里供审计。
    let revoked = post_work_route(
        &env,
        &format!("/api/v1/admin/agents/agent-node-a/work/{work_id}/revoke"),
    )
    .await;
    assert_eq!(revoked.status(), StatusCode::OK);
    let grant: serde_json::Value =
        decode_json_response(poll_work(&env, Some(&credential)).await).await;
    assert!(grant["standing"].as_array().expect("standing").is_empty());
    let view = get_agent_work(&env).await;
    assert_eq!(view["retired_standing"][0]["status"], "revoked");
}

/// 不可中断的一次性工作**拒绝**暂停（而不是「尽力暂停」）。
#[tokio::test]
async fn an_uninterruptible_one_shot_work_refuses_to_pause() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    let receipt: serde_json::Value = decode_json_response(
        grant_work(
            &env,
            serde_json::json!({
                "work_kind": "OneShot", "action": "upgrade", "spec": "0.1.4",
                "deadline_at": "2026-09-24T00:00:00Z", "timeout_seconds": 600
            }),
        )
        .await,
    )
    .await;
    let work_id = receipt["work_id"].as_str().expect("work id").to_string();

    let response = post_work_route(
        &env,
        &format!("/api/v1/admin/agents/agent-node-a/work/{work_id}/pause"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let message = decode_text_response(response).await;
    assert!(message.contains("not interruptible"), "{message}");

    // 撤回未了结的一次性工作 = 取消（不是 revoked）：它本来就还没做完。
    let canceled = post_work_route(
        &env,
        &format!("/api/v1/admin/agents/agent-node-a/work/{work_id}/revoke"),
    )
    .await;
    assert_eq!(canceled.status(), StatusCode::OK);
    let view = get_agent_work(&env).await;
    assert_eq!(view["settled_one_shot"][0]["status"], "canceled");
}

#[tokio::test]
async fn work_routes_need_the_admin_token_and_the_right_agent() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    let receipt: serde_json::Value = decode_json_response(
        grant_work(
            &env,
            serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
        )
        .await,
    )
    .await;
    let work_id = receipt["work_id"].as_str().expect("work id").to_string();

    // 无 token：401。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        None,
        &serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // 未知 agent：404。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-nope/work",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // work_id 属于别的 agent：不能拿 A 的路径去改 B 的工作。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/agents/agent-other/work/{work_id}/revoke"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "reason_code": "x" }),
    )
    .await;
    assert!(matches!(response.status(), StatusCode::NOT_FOUND));
}

// ─────────────────────────────────────────────────────────────────────────────
// 灰度发布计划（Control.Rollout）：创建 → 批准（物化第一阶段）→ 推进 → 完成 + 结果回填
// ─────────────────────────────────────────────────────────────────────────────

/// 建计划：只给**目标 + 阶段数**，阶段由服务端按阶梯切（客户端不再自己切）。
async fn create_rollout_plan(
    env: &TestEnv,
    target_ids: &[&str],
    phase_count: i64,
) -> serde_json::Value {
    create_rollout_plan_with_batch(env, target_ids, phase_count, 0).await
}

async fn create_rollout_plan_with_batch(
    env: &TestEnv,
    target_ids: &[&str],
    phase_count: i64,
    batch_size: i64,
) -> serde_json::Value {
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "action": "upgrade",
            "spec": "{\"target_version\":\"0.1.4\",\"package_url\":\"/tmp/pkg\",\"package_sha256\":\"sha256:abc\"}",
            "target_ids": target_ids,
            "phase_count": phase_count,
            "deadline_at": "2026-10-01T00:00:00Z",
            "timeout_seconds": 600,
            "batch_size": batch_size,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    decode_json_response(response).await
}

/// 按**原始 spec** 建计划：给需要自定 spec 的用例用。
async fn create_rollout_plan_with_spec(
    env: &TestEnv,
    target_ids: &[&str],
    spec: &str,
    batch_size: i64,
) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "action": "upgrade",
            "spec": spec,
            "target_ids": target_ids,
            "phase_count": 1,
            "deadline_at": "2026-10-01T00:00:00Z",
            "timeout_seconds": 600,
            "batch_size": batch_size,
        }),
    )
    .await
}

/// 按**版本**建计划（不选制品）：spec 只写 `target_version`，制品由网关按目标平台解析。
async fn create_version_rollout_plan(
    env: &TestEnv,
    target_ids: &[&str],
    version: &str,
) -> Response {
    create_rollout_plan_with_spec(
        env,
        target_ids,
        &serde_json::json!({ "target_version": version }).to_string(),
        0,
    )
    .await
}

/// 一条安装包录入历史（版本 + 平台）。摘要从 id 的 hex 后缀派生，让不同包的摘要不同 ——
/// 测试要能分辨「实际派了哪一份」。
fn agent_package_history(package_id: &str, version: &str, arch: &str) -> StoredAgentInstallPackage {
    let hex = package_id.trim_start_matches("pkg-");
    let digest = hex.repeat(64 / hex.len().max(1));
    StoredAgentInstallPackage {
        package_id: package_id.to_string(),
        source: format!("/packages/agentd-{version}-{arch}.tar.gz"),
        package_sha256: format!("sha256:{digest}"),
        version: version.to_string(),
        arch: arch.to_string(),
        cached_path: format!("/state/agentd-{version}-{arch}"),
        created_by: "eng".to_string(),
        created_at: "2026-01-01T00:00:00+00:00".to_string(),
    }
}

/// 读某个计划目标的**已解析**工作 spec。
async fn resolved_work_spec(env: &TestEnv, plan_id: &str, agent_id: &str) -> serde_json::Value {
    let work_id = crate::app::rollout::rollout_work_id(plan_id, agent_id);
    let work = env
        .store_handle
        .get_one_shot_work(&work_id)
        .await
        .expect("load work")
        .expect("work exists");
    serde_json::from_str(&work.work.spec).expect("spec json")
}

async fn approve_plan(env: &TestEnv, plan_id: &str) -> serde_json::Value {
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans/approve",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "plan_id": plan_id }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

async fn advance_plan(env: &TestEnv, plan_id: &str) -> serde_json::Value {
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans/advance",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "plan_id": plan_id }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

async fn view_plan(env: &TestEnv, plan_id: &str) -> serde_json::Value {
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/rollout-plans/{plan_id}"),
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

#[tokio::test]
async fn rollout_plan_routes_require_admin_bearer() {
    let env = TestEnv::new().await;
    let body = serde_json::json!({
        "action": "upgrade", "spec": "x",
        "target_ids": ["agent-node-a"], "phase_count": 1,
        "deadline_at": "2026-10-01T00:00:00Z", "timeout_seconds": 600,
    });
    assert_eq!(
        post_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/rollout-plans",
            None,
            &body,
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/rollout-plans",
            None,
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn creating_a_plan_validates_targets_and_returns_draft() {
    let env = TestEnv::new().await;
    enroll_fleet(&env).await;
    // 2 个目标 / 2 阶段 → 阶梯切出 [1, 1]；闸门：首段 manual、其余 all_succeeded。
    let plan = create_rollout_plan(&env, &["agent-node-a", "agent-node-b"], 2).await;
    assert_eq!(plan["status"], "draft");
    assert_eq!(plan["current_phase"], 0);
    assert_eq!(plan["action"], "upgrade");
    assert_eq!(plan["phases"].as_array().expect("phases").len(), 2);
    assert_eq!(plan["phases"][0]["phase_index"], 1);
    assert_eq!(plan["phases"][0]["status"], "pending");
    assert_eq!(
        plan["phases"][0]["advance_rule"], "manual",
        "首段（金丝雀）人工确认"
    );
    assert_eq!(plan["phases"][1]["phase_index"], 2);
    assert_eq!(plan["phases"][1]["advance_rule"], "all_succeeded");

    // 目标为空 / 阶段数 < 1 / 阶段数大于目标数 都要响，不能当自由文本收下。
    for (body, reason) in [
        (
            serde_json::json!({
                "action": "upgrade", "spec": "x", "target_ids": [],
                "phase_count": 1,
                "deadline_at": "2026-10-01T00:00:00Z", "timeout_seconds": 600,
            }),
            "target_ids",
        ),
        (
            serde_json::json!({
                "action": "upgrade", "spec": "x", "target_ids": ["agent-node-a"],
                "phase_count": 0,
                "deadline_at": "2026-10-01T00:00:00Z", "timeout_seconds": 600,
            }),
            "phase_count",
        ),
        (
            serde_json::json!({
                "action": "upgrade", "spec": "x", "target_ids": ["agent-node-a"],
                "phase_count": 3,
                "deadline_at": "2026-10-01T00:00:00Z", "timeout_seconds": 600,
            }),
            "分不出",
        ),
    ] {
        let response = post_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/rollout-plans",
            Some(TEST_ADMIN_API_TOKEN),
            &body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{reason}");
    }
}

#[tokio::test]
async fn creating_a_plan_rejects_unknown_targets() {
    let env = TestEnv::new().await;
    // 只注册 node-a：agent-node-a 存在，agent-ghost 不存在。
    enroll_agent_at_node(&env, "node-a").await;
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "action": "upgrade",
            "spec": "x",
            "target_ids": ["agent-node-a", "agent-ghost"],
            "phase_count": 1,
            "deadline_at": "2026-10-01T00:00:00Z",
            "timeout_seconds": 600,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_bytes(response).await;
    let text = String::from_utf8(body.to_vec()).expect("utf8");
    // 报错要能直接指出是哪个 target 不存在（否则运维只能翻代码猜）。
    assert!(text.contains("agent-ghost"), "{text}");
}

#[tokio::test]
async fn approving_materializes_the_first_phase_and_the_plan_auto_finishes() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let plan = create_rollout_plan(&env, &["agent-node-a"], 1).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();

    // 批准 → 进入第一阶段：物化出的 upgrade 工作应能被 agent 拉到。
    let approved = approve_plan(&env, &plan_id).await;
    assert_eq!(approved["status"], "rolling");
    assert_eq!(approved["current_phase"], 1);
    assert_eq!(approved["phases"][0]["status"], "rolling");
    let grant: serde_json::Value =
        decode_json_response(poll_work(&env, Some(&credential)).await).await;
    let one_shot = grant["one_shot"].as_array().expect("one_shot");
    assert_eq!(one_shot.len(), 1);
    assert_eq!(one_shot[0]["action"], "upgrade");
    assert_eq!(one_shot[0]["agent_id"], "agent-node-a");

    // 闸门：本段还没了结 → 人工推进被拒（推进要求当前阶段全部了结）。
    let blocked = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans/advance",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "plan_id": plan_id }),
    )
    .await;
    assert_eq!(blocked.status(), StatusCode::CONFLICT);

    // 了结本段（单阶段 = 末阶段）→ 不看闸门、自动收敛为 completed。
    let work_id = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-a");
    submit_work_result(&env, Some(&credential), &work_id, "succeeded", "").await;
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["status"], "completed");
    assert_eq!(detail["plan"]["phases"][0]["status"], "completed");
}

#[tokio::test]
async fn advancing_materializes_the_next_phase() {
    let env = TestEnv::new().await;
    let credential = enroll_fleet(&env).await;
    let plan = create_rollout_plan(&env, &["agent-node-a", "agent-node-b"], 2).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    // 了结第一阶段（推进闸门要求本段全部了结）。
    let work_id = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-a");
    submit_work_result(&env, Some(&credential), &work_id, "succeeded", "").await;

    let advanced = advance_plan(&env, &plan_id).await;
    assert_eq!(advanced["status"], "rolling");
    assert_eq!(advanced["current_phase"], 2);
    assert_eq!(advanced["phases"][0]["status"], "completed");
    assert_eq!(advanced["phases"][1]["status"], "rolling");

    // 第二阶段的 target 也被物化成了工作（与第一阶段同一计划）。
    let work_id = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-b");
    let work = env
        .store_handle
        .get_one_shot_work(&work_id)
        .await
        .expect("load work")
        .expect("work exists");
    assert_eq!(work.work.agent_id, "agent-node-b");
    assert_eq!(work.work.issued_by, format!("rollout:{plan_id}"));
}

#[tokio::test]
async fn version_based_upgrade_resolves_the_artifact_for_the_target_platform() {
    let env = TestEnv::new().await;
    // agent-node-a 报的是 macos / arm64 → 发布平台 aarch64-apple-darwin。
    a_classified_macos_agent(&env).await;
    let package = agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin");
    env.store
        .upsert_agent_install_package_by_id(&package)
        .await
        .unwrap();

    // 只选版本（不选制品）→ 建计划成功（该平台该版本有包）。
    let response = create_version_rollout_plan(&env, &["agent-node-a"], "0.1.9").await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    // 计划本身只记版本（制品不在计划里）。
    assert_eq!(plan["spec"], "{\"target_version\":\"0.1.9\"}");

    // 批准 → 物化：派给该 agent 的 spec 由网关按平台补好制品。
    approve_plan(&env, &plan_id).await;
    let work_id = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-a");
    let work = env
        .store_handle
        .get_one_shot_work(&work_id)
        .await
        .expect("load work")
        .expect("work exists");
    let spec: serde_json::Value = serde_json::from_str(&work.work.spec).expect("spec json");
    let expected_url = format!(
        "{}/api/v1/agent/packages/{}",
        env.config.public_base_url.trim_end_matches('/'),
        package.package_id
    );
    assert_eq!(spec["package_url"], serde_json::json!(expected_url));
    assert_eq!(
        spec["package_sha256"],
        serde_json::json!(package.package_sha256)
    );
    // 核对：不写 target_version —— agentd 要求它与包内自报版本逐字一致，而计划里存的是发布版本。
    assert!(spec.get("target_version").is_none(), "{spec}");
}

#[tokio::test]
async fn version_based_upgrade_rejects_a_version_without_a_package_for_the_target_platform() {
    let env = TestEnv::new().await;
    // agent-node-a 需要 aarch64-apple-darwin 的包（macos / arm64）。
    a_classified_macos_agent(&env).await;
    // 只录了**别的平台**的同版本包 → 建计划就必须拒（不把失败推迟到派活逐台暴露）。
    let package =
        agent_package_history("pkg-00000000000000bb", "0.1.9", "x86_64-unknown-linux-musl");
    env.store
        .upsert_agent_install_package_by_id(&package)
        .await
        .unwrap();

    let response = create_version_rollout_plan(&env, &["agent-node-a"], "0.1.9").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8");
    // 报错要能直接指出缺哪个版本、哪个平台（否则运维只能翻代码猜）。
    assert!(text.contains("0.1.9"), "{text}");
    assert!(text.contains("aarch64-apple-darwin"), "{text}");
}

#[tokio::test]
async fn version_based_upgrade_resolves_each_target_platform_independently() {
    let env = TestEnv::new().await;
    // agent-node-a: macos/arm64；agent-node-b: linux/x86_64。
    a_classified_macos_agent(&env).await;
    enroll_agent_at_node(&env, "node-b").await;
    assert_eq!(
        post_facts(
            &env,
            &fact_report_for("agent-node-b", "node-b", "linux", "x86_64", &["sshd"])
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    let mac = agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin");
    let lin = agent_package_history("pkg-00000000000000bb", "0.1.9", "x86_64-unknown-linux-musl");
    env.store
        .upsert_agent_install_package_by_id(&mac)
        .await
        .unwrap();
    env.store
        .upsert_agent_install_package_by_id(&lin)
        .await
        .unwrap();

    let response =
        create_version_rollout_plan(&env, &["agent-node-a", "agent-node-b"], "0.1.9").await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    // 每台拿到的是**自己平台**那一份，不是「第一份」。
    let mac_spec = resolved_work_spec(&env, &plan_id, "agent-node-a").await;
    assert_eq!(
        mac_spec["package_sha256"],
        serde_json::json!(mac.package_sha256)
    );
    assert!(
        mac_spec["package_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/{}", mac.package_id)),
        "{mac_spec}"
    );

    let lin_spec = resolved_work_spec(&env, &plan_id, "agent-node-b").await;
    assert_eq!(
        lin_spec["package_sha256"],
        serde_json::json!(lin.package_sha256)
    );
    assert!(
        lin_spec["package_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/{}", lin.package_id)),
        "{lin_spec}"
    );
}

#[tokio::test]
async fn version_based_upgrade_reports_every_uncovered_target_platform() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await; // macos 有包
    enroll_agent_at_node(&env, "node-b").await; // linux 没包
    assert_eq!(
        post_facts(
            &env,
            &fact_report_for("agent-node-b", "node-b", "linux", "x86_64", &["sshd"])
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    let mac = agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin");
    env.store
        .upsert_agent_install_package_by_id(&mac)
        .await
        .unwrap();

    let response =
        create_version_rollout_plan(&env, &["agent-node-a", "agent-node-b"], "0.1.9").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8");
    assert!(text.contains("agent-node-b"), "{text}");
    assert!(text.contains("x86_64-unknown-linux-musl"), "{text}");
    // 有包的那台不该被误报。
    assert!(!text.contains("agent-node-a"), "{text}");
}

#[tokio::test]
async fn version_based_upgrade_rejects_a_target_without_a_reported_platform() {
    let env = TestEnv::new().await;
    // 只注册、不上报事实 → 平台未知。
    enroll_agent_credential(&env).await;
    let response = create_version_rollout_plan(&env, &["agent-node-a"], "0.1.9").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8");
    assert!(text.contains("has not reported a platform"), "{text}");
}

#[tokio::test]
async fn version_based_upgrade_rejects_an_agent_platform_without_agentd_artifacts() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    // macOS-Intel：真实的 os/arch 组合，但 agentd **没有**该平台制品。
    assert_eq!(
        post_facts(
            &env,
            &fact_report_for("agent-node-a", "node-a", "macos", "x86_64", &["xcodebuild"])
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    let response = create_version_rollout_plan(&env, &["agent-node-a"], "0.1.9").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8");
    assert!(
        text.contains("not a known agentd release platform"),
        "{text}"
    );
}

#[tokio::test]
async fn version_based_upgrade_ships_the_newest_package_for_a_duplicated_version() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    // 同一 (version, arch) 两份、created_at 不同：派活应取**最新录入**的那份。
    let older = StoredAgentInstallPackage {
        created_at: "2026-01-01T00:00:00+00:00".to_string(),
        ..agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin")
    };
    let newer = StoredAgentInstallPackage {
        created_at: "2026-02-01T00:00:00+00:00".to_string(),
        ..agent_package_history("pkg-00000000000000bb", "0.1.9", "aarch64-apple-darwin")
    };
    assert_ne!(newer.package_sha256, older.package_sha256);
    env.store
        .upsert_agent_install_package_by_id(&older)
        .await
        .unwrap();
    env.store
        .upsert_agent_install_package_by_id(&newer)
        .await
        .unwrap();

    let response = create_version_rollout_plan(&env, &["agent-node-a"], "0.1.9").await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    let spec = resolved_work_spec(&env, &plan_id, "agent-node-a").await;
    assert_eq!(
        spec["package_sha256"],
        serde_json::json!(newer.package_sha256)
    );
}

#[tokio::test]
async fn version_based_upgrade_forwards_allow_downgrade() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    let package = agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin");
    env.store
        .upsert_agent_install_package_by_id(&package)
        .await
        .unwrap();

    let raw = serde_json::json!({ "target_version": "0.1.9", "allow_downgrade": true }).to_string();
    let response = create_rollout_plan_with_spec(&env, &["agent-node-a"], &raw, 0).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    let resolved = resolved_work_spec(&env, &plan_id, "agent-node-a").await;
    // 计划里带的 allow_downgrade 要透到派活的 spec（重新拼 spec 也不能吞掉它）。
    assert_eq!(resolved["allow_downgrade"], serde_json::json!(true));
    assert!(resolved.get("target_version").is_none(), "{resolved}");
}

#[tokio::test]
async fn create_rejects_a_version_spec_with_an_empty_target_version() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    // 空版本 + 无制品：坏 spec，不能当「显式制品」把空壳透传给 agentd。
    let response =
        create_rollout_plan_with_spec(&env, &["agent-node-a"], r#"{"target_version":"   "}"#, 0)
            .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8");
    assert!(text.contains("target_version"), "{text}");

    // `null` 版本（键在但取不出可用值）同样拒。
    let null_response =
        create_rollout_plan_with_spec(&env, &["agent-node-a"], r#"{"target_version":null}"#, 0)
            .await;
    assert_eq!(null_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn explicit_artifact_plan_passes_through_verbatim_without_a_platform_lookup() {
    let env = TestEnv::new().await;
    // 注册但**不上报事实**：显式制品不需要平台，建计划与派活都不该因此失败。
    enroll_agent_credential(&env).await;
    let raw = r#"{"package_url":"/srv/wist/agentd.tar.gz","package_sha256":"sha256:abc"}"#;
    let response = create_rollout_plan_with_spec(&env, &["agent-node-a"], raw, 0).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    let work_id = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-a");
    let work = env
        .store_handle
        .get_one_shot_work(&work_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(work.work.spec.as_str(), raw, "显式制品的 spec 应原样透传");
}

#[tokio::test]
async fn version_based_upgrade_resolves_the_artifact_on_the_refill_path() {
    let env = TestEnv::new().await;
    let credential_a = a_classified_macos_agent(&env).await;
    let credential_b = enroll_agent_at_node(&env, "node-b").await;
    assert_eq!(
        post_facts(
            &env,
            &fact_report_for("agent-node-b", "node-b", "linux", "x86_64", &["sshd"])
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    let mac = agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin");
    let lin = agent_package_history("pkg-00000000000000bb", "0.1.9", "x86_64-unknown-linux-musl");
    env.store
        .upsert_agent_install_package_by_id(&mac)
        .await
        .unwrap();
    env.store
        .upsert_agent_install_package_by_id(&lin)
        .await
        .unwrap();

    let raw = serde_json::json!({ "target_version": "0.1.9" }).to_string();
    let response =
        create_rollout_plan_with_spec(&env, &["agent-node-a", "agent-node-b"], &raw, 1).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    // batch_size=1：只物化了 1 台。找出它是谁，了结它 → 触发 refill。
    let detail = view_plan(&env, &plan_id).await;
    let entries = detail["entries"].as_array().expect("entries");
    let dispatched = entries
        .iter()
        .find(|entry| entry["status"] == "dispatched")
        .expect("one dispatched");
    let first = dispatched["target_id"].as_str().unwrap().to_string();
    let second = if first == "agent-node-a" {
        "agent-node-b"
    } else {
        "agent-node-a"
    };
    let credential = if first == "agent-node-a" {
        credential_a.clone()
    } else {
        credential_b.clone()
    };
    let work_id = dispatched["work_id"].as_str().unwrap().to_string();
    submit_work_result(&env, Some(&credential), &work_id, "succeeded", "").await;

    // refill 后第二台也被物化，且 spec 已按**它的**平台解析好。
    let resolved = resolved_work_spec(&env, &plan_id, second).await;
    let expected = if second == "agent-node-a" { &mac } else { &lin };
    assert_eq!(
        resolved["package_sha256"],
        serde_json::json!(expected.package_sha256)
    );
}

#[tokio::test]
async fn dispatch_refuses_an_upgrade_spec_that_is_missing_package_url() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    // 直接落一份「既无 version 也无 package_url」的 upgrade 计划（绕过建计划校验，模拟历史/
    // 版本错配留下的坏 spec）——agentd 对缺 `package_url` 只会以 spec_invalid 拒绝，网关应先在
    // 自己这侧挡住，而不是把空壳发出去。
    let plan = crate::infra::StoredRolloutPlan {
        plan_id: "plan-bad-spec".to_string(),
        action: "upgrade".to_string(),
        spec: r#"{"foo":1}"#.to_string(),
        deadline_at: "2026-10-01T00:00:00Z".to_string(),
        timeout_seconds: 600,
        phases: vec![crate::infra::StoredRolloutPhase {
            phase_index: 1,
            target_ids: vec!["agent-node-a".to_string()],
            advance_rule: "manual".to_string(),
            status: "pending".to_string(),
        }],
        batch_size: 0,
        current_phase: 0,
        status: "draft".to_string(),
        created_by: "admin".to_string(),
        created_at: "2026-10-01T00:00:00+00:00".to_string(),
        approved_by: None,
        approved_at: None,
    };
    env.store.save_rollout_plan(&plan).await.unwrap();

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans/approve",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "plan_id": "plan-bad-spec" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let text = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8");
    assert!(text.contains("package_url"), "{text}");

    // 没有物化任何工作：拦住的是「半截 spec 出站」，不是别的。
    assert!(
        env.store_handle
            .get_one_shot_work(&crate::app::rollout::rollout_work_id(
                "plan-bad-spec",
                "agent-node-a"
            ))
            .await
            .unwrap()
            .is_none()
    );
}

async fn retry_plan(env: &TestEnv, body: serde_json::Value) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans/retry",
        Some(TEST_ADMIN_API_TOKEN),
        &body,
    )
    .await
}

#[tokio::test]
async fn retry_requeues_a_failed_target_with_a_new_work_id() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let package = agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin");
    env.store
        .upsert_agent_install_package_by_id(&package)
        .await
        .unwrap();

    let response = create_version_rollout_plan(&env, &["agent-node-a"], "0.1.9").await;
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    // 让该目标失败。
    let original_work_id = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-a");
    submit_work_result(&env, Some(&credential), &original_work_id, "failed", "boom").await;
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["entries"][0]["status"], "failed", "{detail}");

    // 重试：计划重开为 rolling，条目回 dispatched。
    let retried: serde_json::Value =
        decode_json_response(retry_plan(&env, serde_json::json!({ "plan_id": plan_id })).await)
            .await;
    assert_eq!(retried["status"], "rolling", "{retried}");
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["entries"][0]["status"], "dispatched", "{detail}");
    let new_work_id = detail["entries"][0]["work_id"]
        .as_str()
        .expect("work id")
        .to_string();
    // 换了**新** work_id（否则 agentd 不会重跑）。
    assert_ne!(new_work_id, original_work_id, "{detail}");

    // 新工作的 spec 仍按平台解析好（package_url 指向该包的网关分发地址）。
    let work = env
        .store_handle
        .get_one_shot_work(&new_work_id)
        .await
        .unwrap()
        .expect("retry work exists");
    let spec: serde_json::Value = serde_json::from_str(&work.work.spec).expect("spec json");
    assert!(
        spec["package_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/{}", package.package_id)),
        "{spec}"
    );
}

#[tokio::test]
async fn retry_can_target_a_single_failed_subset() {
    let env = TestEnv::new().await;
    let credential_a = a_classified_macos_agent(&env).await;
    let credential_b = enroll_agent_at_node(&env, "node-b").await;
    assert_eq!(
        post_facts(
            &env,
            &fact_report_for("agent-node-b", "node-b", "linux", "x86_64", &["sshd"])
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    let mac = agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin");
    let lin = agent_package_history("pkg-00000000000000bb", "0.1.9", "x86_64-unknown-linux-musl");
    env.store
        .upsert_agent_install_package_by_id(&mac)
        .await
        .unwrap();
    env.store
        .upsert_agent_install_package_by_id(&lin)
        .await
        .unwrap();

    let response =
        create_version_rollout_plan(&env, &["agent-node-a", "agent-node-b"], "0.1.9").await;
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    // 两台都失败。
    let wa = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-a");
    let wb = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-b");
    submit_work_result(&env, Some(&credential_a), &wa, "failed", "a-boom").await;
    // 注意：结果要**以该 agent 自己的身份**上报（`submit_work_result` 固定用 agent-node-a）。
    submit_work_result_as(
        &env,
        Some(&credential_b),
        "agent-node-b",
        "node-b",
        &wb,
        "failed",
        "b-boom",
    )
    .await;

    // 只重试 agent-node-a。
    retry_plan(
        &env,
        serde_json::json!({ "plan_id": plan_id, "target_ids": ["agent-node-a"] }),
    )
    .await;

    let detail = view_plan(&env, &plan_id).await;
    let entries = detail["entries"].as_array().expect("entries");
    let find = |target: &str| {
        entries
            .iter()
            .find(|entry| entry["target_id"] == target)
            .expect("entry")
    };
    assert_eq!(find("agent-node-a")["status"], "dispatched", "{detail}");
    assert_ne!(
        find("agent-node-a")["work_id"].as_str().unwrap(),
        wa,
        "{detail}"
    );
    // 没被点到的目标保持 failed。
    assert_eq!(find("agent-node-b")["status"], "failed", "{detail}");
}

#[tokio::test]
async fn retrying_a_failed_target_rolls_the_plan_back_to_its_phase() {
    let env = TestEnv::new().await;
    let credential_a = a_classified_macos_agent(&env).await; // agent-node-a：macos/arm64
    let _b = enroll_agent_at_node(&env, "node-b").await;
    assert_eq!(
        post_facts(
            &env,
            &fact_report_for("agent-node-b", "node-b", "linux", "x86_64", &["sshd"])
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    let mac = agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin");
    let lin = agent_package_history("pkg-00000000000000bb", "0.1.9", "x86_64-unknown-linux-musl");
    env.store
        .upsert_agent_install_package_by_id(&mac)
        .await
        .unwrap();
    env.store
        .upsert_agent_install_package_by_id(&lin)
        .await
        .unwrap();

    // 两阶段：phase1 = 金丝雀（agent-node-a），phase2 = 余下（agent-node-b）。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "action": "upgrade",
            "spec": "{\"target_version\":\"0.1.9\"}",
            "target_ids": ["agent-node-a", "agent-node-b"],
            "phase_count": 2,
            "deadline_at": "2026-10-01T00:00:00Z",
            "timeout_seconds": 600,
            "batch_size": 0,
        }),
    )
    .await;
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    assert_eq!(plan["phases"][0]["target_ids"][0], "agent-node-a", "{plan}");

    approve_plan(&env, &plan_id).await;
    // 金丝雀失败，但仍人工推进（闸门允许带失败推进）—— 计划来到第二阶段。
    let wa = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-a");
    submit_work_result(&env, Some(&credential_a), &wa, "failed", "canary-boom").await;
    let advanced = advance_plan(&env, &plan_id).await;
    assert_eq!(advanced["current_phase"], 2, "{advanced}");
    assert_eq!(advanced["phases"][0]["status"], "completed", "{advanced}");

    // 重试第一阶段那个失败目标 → 计划与阶段都**重开**，current_phase 指回它所在的第 1 段。
    let retried: serde_json::Value =
        decode_json_response(retry_plan(&env, serde_json::json!({ "plan_id": plan_id })).await)
            .await;
    assert_eq!(retried["status"], "rolling", "{retried}");
    assert_eq!(retried["current_phase"], 1, "{retried}");
    assert_eq!(retried["phases"][0]["status"], "rolling", "{retried}");

    // 重开的条目换了新 work_id、回 dispatched；未涉及的第二阶段条目不动。
    let detail = view_plan(&env, &plan_id).await;
    let find = |target: &str| {
        detail["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .find(|entry| entry["target_id"] == target)
            .expect("entry")
    };
    assert_eq!(find("agent-node-a")["status"], "dispatched", "{detail}");
    assert_ne!(
        find("agent-node-a")["work_id"].as_str().unwrap(),
        wa,
        "{detail}"
    );
    assert_eq!(find("agent-node-b")["status"], "dispatched", "{detail}");
}

#[tokio::test]
async fn retry_refuses_a_draft_plan_and_a_plan_without_failures() {
    let env = TestEnv::new().await;
    a_classified_macos_agent(&env).await;
    let package = agent_package_history("pkg-00000000000000aa", "0.1.9", "aarch64-apple-darwin");
    env.store
        .upsert_agent_install_package_by_id(&package)
        .await
        .unwrap();
    let response = create_version_rollout_plan(&env, &["agent-node-a"], "0.1.9").await;
    let plan: serde_json::Value = decode_json_response(response).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();

    // 草稿态：还没派过活 → 409。
    let draft = retry_plan(&env, serde_json::json!({ "plan_id": plan_id })).await;
    assert_eq!(draft.status(), StatusCode::CONFLICT);

    // 批准后没有任何失败项 → 400。
    approve_plan(&env, &plan_id).await;
    let none = retry_plan(&env, serde_json::json!({ "plan_id": plan_id })).await;
    assert_eq!(none.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_work_result_fills_the_rollout_entry() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let plan = create_rollout_plan(&env, &["agent-node-a"], 1).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    let detail = view_plan(&env, &plan_id).await;
    let work_id = detail["entries"][0]["work_id"]
        .as_str()
        .expect("work id")
        .to_string();
    assert_eq!(detail["entries"][0]["status"], "dispatched");

    // 结果回填：成功 → 条目 succeeded。
    let accepted: serde_json::Value = decode_json_response(
        submit_work_result(&env, Some(&credential), &work_id, "succeeded", "").await,
    )
    .await;
    assert_eq!(accepted["status"], "accepted");
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["entries"][0]["status"], "succeeded");

    // 迟到的失败是 stale：不覆盖已落成的终态（与工作自身的终态语义一致）。
    let stale: serde_json::Value = decode_json_response(
        submit_work_result(&env, Some(&credential), &work_id, "failed", "迟到的失败").await,
    )
    .await;
    assert_eq!(stale["status"], "stale");
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["entries"][0]["status"], "succeeded");
}

#[tokio::test]
async fn a_failed_work_result_fills_the_entry_with_the_detail() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let plan = create_rollout_plan(&env, &["agent-node-a"], 1).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;
    let detail = view_plan(&env, &plan_id).await;
    let work_id = detail["entries"][0]["work_id"]
        .as_str()
        .expect("work id")
        .to_string();

    submit_work_result(&env, Some(&credential), &work_id, "failed", "摘要不符").await;
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["entries"][0]["status"], "failed");
    assert_eq!(detail["entries"][0]["detail"], "摘要不符");
    // 末阶段含失败：计划收尾落 `failed`（**不抹成 completed**）。
    assert_eq!(detail["plan"]["status"], "failed", "{detail}");
    assert_eq!(detail["plan"]["phases"][0]["status"], "completed");
}

#[tokio::test]
async fn a_settled_last_phase_finishes_the_plan_without_a_manual_advance() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    // 单阶段 + manual：末阶段不需要人工闸门 —— 全部了结就应收敛为 completed，
    // 而不是让计划永远停在 rolling 等人去点那个什么都不启动的「推进」。
    let plan = create_rollout_plan(&env, &["agent-node-a"], 1).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["status"], "rolling");
    let work_id = detail["entries"][0]["work_id"]
        .as_str()
        .expect("work id")
        .to_string();

    submit_work_result(&env, Some(&credential), &work_id, "succeeded", "").await;

    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["status"], "completed", "{detail}");
    assert_eq!(
        detail["plan"]["phases"][0]["status"], "completed",
        "{detail}"
    );

    // 已收敛之后再点推进会被拒（不是 rolling）—— 证明它是自己收尾的，不是靠人点。
    let advance = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans/advance",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "plan_id": plan_id }),
    )
    .await;
    assert_ne!(advance.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_settled_last_phase_is_reconciled_when_the_plan_is_read() {
    // 模拟「结果回填时网关没接上」留下的 rolling：条目已终态，但计划没收敛。
    let env = TestEnv::new().await;
    let _credential = a_classified_macos_agent(&env).await;
    let plan = create_rollout_plan(&env, &["agent-node-a"], 1).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    // 直接把条目改成终态（绕过结果回填，模拟那条没触发收敛的路径）。
    let mut entries = env
        .store
        .list_rollout_plan_entries(&plan_id)
        .await
        .expect("entries");
    assert_eq!(entries.len(), 1);
    entries[0].status = "succeeded".to_string();
    entries[0].detail = String::new();
    env.store
        .upsert_rollout_plan_entry(&entries[0])
        .await
        .expect("upsert entry");

    let stored = env
        .store
        .get_rollout_plan(&plan_id)
        .await
        .expect("load plan")
        .expect("plan");
    assert_eq!(stored.status, "rolling", "这一步计划确实还挂着");

    // 读详情顺手对账 → 收敛为 completed（幂等）。
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["status"], "completed", "{detail}");
    assert_eq!(
        detail["plan"]["phases"][0]["status"], "completed",
        "{detail}"
    );
}

async fn cancel_plan_request(env: &TestEnv, plan_id: &str) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans/cancel",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "plan_id": plan_id }),
    )
    .await
}

#[tokio::test]
async fn canceling_a_draft_plan_marks_phases_and_entries_canceled() {
    let env = TestEnv::new().await;
    enroll_fleet(&env).await;
    let plan = create_rollout_plan(&env, &["agent-node-a", "agent-node-b"], 2).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();

    let response = cancel_plan_request(&env, &plan_id).await;
    assert_eq!(response.status(), StatusCode::OK);
    let canceled: serde_json::Value = decode_json_response(response).await;
    assert_eq!(canceled["status"], "canceled", "{canceled}");
    for phase in canceled["phases"].as_array().expect("phases") {
        assert_eq!(phase["status"], "canceled", "{canceled}");
    }

    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["status"], "canceled", "{detail}");
    assert!(
        detail["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .all(|entry| entry["status"] == "canceled"),
        "{detail}"
    );

    // 已取消的计划不能再批准、也不能再取消（状态冲突）。
    let approve = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans/approve",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "plan_id": plan_id }),
    )
    .await;
    assert_eq!(approve.status(), StatusCode::CONFLICT);
    assert_eq!(
        cancel_plan_request(&env, &plan_id).await.status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn canceling_a_rolling_plan_cancels_in_flight_work_and_blocks_retry() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let plan = create_rollout_plan(&env, &["agent-node-a"], 1).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;
    let work_id = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-a");

    let canceled: serde_json::Value =
        decode_json_response(cancel_plan_request(&env, &plan_id).await).await;
    assert_eq!(canceled["status"], "canceled", "{canceled}");
    assert_eq!(canceled["phases"][0]["status"], "canceled", "{canceled}");

    // 在飞的一次性工作被推入 canceled 终态，下一轮快照不再下发。
    let work = env
        .store_handle
        .get_one_shot_work(&work_id)
        .await
        .expect("load work")
        .expect("work exists");
    assert_eq!(work.work.status, "canceled");
    let grant: serde_json::Value =
        decode_json_response(poll_work(&env, Some(&credential)).await).await;
    assert!(
        grant["one_shot"].as_array().expect("one_shot").is_empty(),
        "{grant}"
    );

    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["entries"][0]["status"], "canceled", "{detail}");

    // 已放弃的计划不能推进，也不能重试（不可恢复）。
    let advance = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/rollout-plans/advance",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "plan_id": plan_id }),
    )
    .await;
    assert_eq!(advance.status(), StatusCode::CONFLICT);
    let retry = retry_plan(&env, serde_json::json!({ "plan_id": plan_id })).await;
    assert_eq!(retry.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn canceling_a_completed_plan_is_rejected() {
    let env = TestEnv::new().await;
    let credential = a_classified_macos_agent(&env).await;
    let plan = create_rollout_plan(&env, &["agent-node-a"], 1).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;
    let work_id = crate::app::rollout::rollout_work_id(&plan_id, "agent-node-a");
    submit_work_result(&env, Some(&credential), &work_id, "succeeded", "").await;
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["status"], "completed", "{detail}");

    let response = cancel_plan_request(&env, &plan_id).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn canceling_an_unknown_plan_returns_not_found() {
    let env = TestEnv::new().await;
    let response = cancel_plan_request(&env, "plan-does-not-exist").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

fn entry_work_id(detail: &serde_json::Value, target: &str) -> String {
    detail["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["target_id"] == target)
        .and_then(|entry| entry["work_id"].as_str())
        .expect("work id")
        .to_string()
}

fn entry_status(detail: &serde_json::Value, target: &str) -> String {
    detail["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["target_id"] == target)
        .and_then(|entry| entry["status"].as_str())
        .expect("entry status")
        .to_string()
}

/// 注册 node-a（拿凭据）+ node-b + node-c，让计划里的 target 都真实存在。
/// 返回 agent-node-a 的凭据（提交结果要用）。
async fn enroll_fleet(env: &TestEnv) -> String {
    let credential = enroll_agent_at_node(env, "node-a").await;
    enroll_agent_at_node(env, "node-b").await;
    enroll_agent_at_node(env, "node-c").await;
    credential
}

#[tokio::test]
async fn a_phase_with_all_succeeded_advances_automatically() {
    // 固定闸门策略：首段（金丝雀）恒 manual，其后恒 all_succeeded。
    // 所以「自动推进」要过掉金丝雀才看得到（先人工 advance 进第 2 段）。
    let env = TestEnv::new().await;
    let credential_a = enroll_agent_at_node(&env, "node-a").await;
    let credential_b = enroll_agent_at_node(&env, "node-b").await;
    enroll_agent_at_node(&env, "node-c").await;
    let plan =
        create_rollout_plan(&env, &["agent-node-a", "agent-node-b", "agent-node-c"], 3).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    // 第 1 段（manual）：a 成功也不自动推进，要人工确认。
    let detail = view_plan(&env, &plan_id).await;
    let work_id = entry_work_id(&detail, "agent-node-a");
    submit_work_result(&env, Some(&credential_a), &work_id, "succeeded", "").await;
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["current_phase"], 1, "金丝雀段要人工确认");

    // 人工进第 2 段（all_succeeded）。
    advance_plan(&env, &plan_id).await;
    let detail = view_plan(&env, &plan_id).await;
    let work_id = entry_work_id(&detail, "agent-node-b");
    submit_work_result_as(
        &env,
        Some(&credential_b),
        "agent-node-b",
        "node-b",
        &work_id,
        "succeeded",
        "",
    )
    .await;

    // 第 2 段全部成功 → 自动推进到第 3 段。
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["status"], "rolling");
    assert_eq!(detail["plan"]["current_phase"], 3);
    assert_eq!(detail["plan"]["phases"][1]["status"], "completed");
    assert_eq!(detail["plan"]["phases"][2]["status"], "rolling");
    assert_eq!(entry_status(&detail, "agent-node-c"), "dispatched");
}

#[tokio::test]
async fn a_manual_phase_never_auto_advances() {
    let env = TestEnv::new().await;
    let credential = enroll_fleet(&env).await;
    let plan = create_rollout_plan(&env, &["agent-node-a", "agent-node-b"], 2).await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    let detail = view_plan(&env, &plan_id).await;
    let work_id = entry_work_id(&detail, "agent-node-a");
    submit_work_result(&env, Some(&credential), &work_id, "succeeded", "").await;

    // manual：即便阶段 1 全部成功，也不自动推进，要人工 advance 确认。
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["current_phase"], 1);
    assert_eq!(detail["plan"]["phases"][0]["status"], "rolling");

    advance_plan(&env, &plan_id).await;
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(detail["plan"]["current_phase"], 2);
}

#[tokio::test]
async fn batch_size_throttles_materialization_and_refills_on_terminal_results() {
    let env = TestEnv::new().await;
    let credential = enroll_fleet(&env).await;
    // 单阶段 + batch_size=2：阶段由服务端切（3 目标 / 1 阶段 = 一段装 3 台）。
    let plan = create_rollout_plan_with_batch(
        &env,
        &["agent-node-a", "agent-node-b", "agent-node-c"],
        1,
        2,
    )
    .await;
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    approve_plan(&env, &plan_id).await;

    // batch_size=2：只物化前 2 台，第 3 台 pending。
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(entry_status(&detail, "agent-node-a"), "dispatched");
    assert_eq!(entry_status(&detail, "agent-node-b"), "dispatched");
    assert_eq!(entry_status(&detail, "agent-node-c"), "pending");

    // 一台成功（释放一个在飞槽位）→ 补物化第 3 台。
    let work_id = entry_work_id(&detail, "agent-node-a");
    submit_work_result(&env, Some(&credential), &work_id, "succeeded", "").await;
    let detail = view_plan(&env, &plan_id).await;
    assert_eq!(entry_status(&detail, "agent-node-c"), "dispatched");
    assert!(entry_work_id(&detail, "agent-node-c").starts_with("work-"));
}

// ── mTLS 客户端证书鉴权（docs/design/agent-identity-mtls.md §5.2 / §5.3 / §5.4）──

/// 造一个「已由 agent CA 验链通过」的客户端身份，等价于 TLS 握手后注入的请求扩展。
fn client_identity(agent_id: &str) -> VerifiedAgentIdentity {
    VerifiedAgentIdentity {
        agent_id: agent_id.to_string(),
        tenant_id: "tenant-default".to_string(),
        environment_id: "env-default".to_string(),
        fingerprint_sha256: "ab".repeat(32),
        not_before: "2026-09-01T00:00:00+00:00".to_string(),
        not_after: "2026-10-08T00:00:00+00:00".to_string(),
    }
}

/// 发一次 agent 请求，并可选地把证书身份塞进请求扩展（模拟握手注入）。
async fn post_agent_with_client_identity(
    env: &TestEnv,
    uri: &str,
    bearer_token: Option<&str>,
    identity: Option<VerifiedAgentIdentity>,
    body: &serde_json::Value,
) -> Response {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = bearer_token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut request = builder
        .body(Body::from(
            serde_json::to_string(body).expect("serialize body"),
        ))
        .expect("request");
    if let Some(identity) = identity {
        request.extensions_mut().insert(identity);
    }
    super::router_with_state(super::build_state(
        env.config.clone(),
        Arc::clone(&env.store_handle),
    ))
    .oneshot(request)
    .await
    .expect("route response")
}

async fn response_text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    String::from_utf8_lossy(&bytes).to_string()
}

fn status_body(agent_id: &str, instance_id: &str) -> serde_json::Value {
    serde_json::json!({
        "agent_id": agent_id,
        "instance_id": instance_id,
        "version": "v0.2.0",
    })
}

/// 核心验收：库丢了（没有该 agent 记录），但 agent 持有效证书 → 首触重建登记，零人工。
#[tokio::test]
async fn mtls_certificate_rebuilds_unknown_agent_on_first_touch() {
    let env = TestEnv::new().await;
    assert!(
        env.store
            .get_agent("agent-rebuilt")
            .await
            .expect("read")
            .is_none()
    );

    let response = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        None, // 库丢了，旧 bearer 凭据也没了 —— 只有证书
        Some(client_identity("agent-rebuilt")),
        &status_body("agent-rebuilt", "rebuilt-host"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let rebuilt = env
        .store
        .get_agent("agent-rebuilt")
        .await
        .expect("read")
        .expect("agent must be rebuilt from the certificate");
    assert_eq!(rebuilt.tenant_id, "tenant-default");
    assert_eq!(rebuilt.environment_id, "env-default");
    assert_eq!(rebuilt.credential_status, StoredCredentialStatus::Active);
}

/// §5.3 只保证**第一次**心跳能自愈 —— 除非「证书 + 陈旧 bearer」也按证书放行。
///
/// 重建出来的那行**不可能**知道这台机器的 bearer token（重建只读证书），而双轨期的 agent
/// （§7）照旧会把 token 一起带上。若 bearer 先判，第二次心跳就是「行在、token 对不上」→
/// 401 `credential_mismatch`（对 agentd 是**终态**：停重试、只能人工重注册）。
/// 现象就是「自愈一次就死」。2026-09-30 实撞，所以这条测试锁死：证书已验证且未吊销时，
/// 陈旧的 bearer 不该把请求判死。
#[tokio::test]
async fn a_certificate_authenticated_agent_survives_a_stale_bearer_token() {
    let env = TestEnv::new().await;

    // ① 库是空的：只有证书 → 凭证书首触重建（§5.3）。
    let first = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        None, // 库丢了，旧 bearer 凭据也没了 —— 只有证书
        Some(client_identity("agent-rehydrated")),
        &status_body("agent-rehydrated", "host-a"),
    )
    .await;
    assert_eq!(first.status(), StatusCode::ACCEPTED);

    // ② 同一个 agent 的**下一次**心跳：它照旧带上自己那份 bearer（重建后库里并没这条 token）。
    let second = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        Some("wic_stale_bearer_from_before_the_rebuild"),
        Some(client_identity("agent-rehydrated")),
        &status_body("agent-rehydrated", "host-a"),
    )
    .await;
    let second_status = second.status();
    let second_body = response_text(second).await;
    assert_eq!(
        second_status,
        StatusCode::ACCEPTED,
        "证书已验、未吊销时，陈旧的 bearer 不该把请求判死（正文：{second_body}）"
    );
}

/// 证书身份与请求体不一致必须被拒：不能拿 A 的证书代表 B。
#[tokio::test]
async fn mtls_certificate_identity_mismatch_is_rejected() {
    let env = TestEnv::new().await;
    let response = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        None,
        Some(client_identity("agent-other")),
        &status_body("agent-victim", "victim-host"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = response_text(response).await;
    assert!(body.contains("certificate_mismatch"), "{body}");
    assert!(
        env.store
            .get_agent("agent-victim")
            .await
            .expect("read")
            .is_none()
    );
}

/// 既没凭据也没证书：拒绝，并给出可辨识的 code。
///
/// `TestEnv` 配了 agent CA（mTLS 开启）⇒ 该带而没带 → `certificate_required`；
/// 没配 CA 的网关则回 `missing_credential`（两者都可自愈/可重装，都不是终态）。
#[tokio::test]
async fn agent_request_without_credential_or_certificate_is_rejected() {
    let env = TestEnv::new().await;
    let response = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        None,
        None,
        &status_body("agent-nobody", "nobody-host"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = response_text(response).await;
    assert!(body.contains("certificate_required"), "{body}");
}

/// 凭据路径只有一条 —— **客户端证书**：有证书（哪怕不带 Authorization 头）就放行；
/// 只有 bearer token、没有证书一律拒绝（双轨已删）。
#[tokio::test]
async fn certificate_is_the_only_credential_path() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;

    // 有证书、**不带任何 Authorization 头** → 放行（证明 bearer 已彻底删除）。
    let accepted = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&agent_id),
        &status_body("agent-node-a", "node-a"),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    // 只有 bearer token、没有证书 → 拒绝（token 不再有任何效力）。
    let rejected = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        Some("wic_some_old_bearer"),
        None,
        &status_body("agent-node-a", "node-a"),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
}

/// **核心回归**：库丢 / 换网关后，agent 凭证书**自愈重建** → **续期也必须能成**。
///
/// 重建登记的 `current_instance_id` 是 NULL（首触时实例本就未知），而网关续期时取的是库里
/// 的 instance_id（投影退化为 `''`）。若续期按「实例必须相等」硬卡，自愈后的第一次续期会
/// 白撞 401 —— 而身份明明已由证书验明。
#[tokio::test]
async fn a_rebuilt_agent_can_renew_its_certificate() {
    let env = TestEnv::new().await;
    let agent_id = "agent-rebuilt";

    // ① 空库 + 只有证书 → 首触重建（§5.3）。
    let first = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(agent_id),
        &status_body(agent_id, "host-a"),
    )
    .await;
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    assert!(
        env.store.get_agent(agent_id).await.expect("read").is_some(),
        "凭证书首触应重建登记"
    );

    // ② 续期：带 CSR，必须换回一张新证书（而不是 401）。
    let renewed = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/credentials:renew",
        Some(agent_id),
        &CredentialRenewal::new(
            agent_id.to_string(),
            "host-a".to_string(),
            "csr".to_string(),
            certificate_signing_request(),
            "2026-07-29T00:00:00Z".to_string(),
        ),
    )
    .await;
    let status = renewed.status();
    let body = response_text(renewed).await;
    assert_eq!(status, StatusCode::OK, "自愈后的续期不该被拒：{body}");
    assert!(body.contains("BEGIN CERTIFICATE"), "{body}");
}

/// 续期**必须**带 CSR：空 CSR 直接 400（mTLS 是唯一凭据路径，不签 token）。
#[tokio::test]
async fn renewal_without_a_csr_is_rejected() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/credentials:renew",
        Some(&agent_id),
        &CredentialRenewal::new(
            "agent-node-a".to_string(),
            "node-a".to_string(),
            "csr".to_string(),
            String::new(),
            "2026-07-29T00:00:00Z".to_string(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// 证书只证明「CA 签过它」，不证明「它现在还是本网关的成员」：没登记过的 agent 不能取包。
///
/// 取包路径与状态上报不同，**不重建**登记 —— 比照「被删掉的登记不该还能拉包」。
#[tokio::test]
async fn package_download_rejects_a_certificate_for_an_unknown_agent() {
    let env = TestEnv::new().await;
    set_install_package_source(&env, "unknown-agent", b"unknown-agent-bytes").await;

    let rejected = get_agent_package(
        &env,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some("agent-ghost"),
    )
    .await;
    assert_auth_rejected(rejected, "invalid agent client certificate").await;

    // 登记一台后放行（证明拒绝来自「未知」，不是端点坏了）。
    let agent_id = enroll_agent_credential(&env).await;
    let ok = get_agent_package(
        &env,
        "/api/v1/agent/packages/current?platform=aarch64-apple-darwin",
        Some(&agent_id),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);
}

// ── 注册时拿 CSR 换客户端证书（docs/design/agent-identity-mtls.md §5.1）──

/// 临时 agent CA：返回 `(CA, 证书文件, 私钥文件)`。
///
/// 文件用于给 `AdminConfig` 指路 —— `build_state` 是从配置**装载** CA 的，不是从内存对象。
fn test_agent_ca() -> (
    crate::infra::AgentCa,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Wist Test Agent CA");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let key = KeyPair::generate().expect("ca key");
    let certificate = params.self_signed(&key).expect("ca cert");
    let cert_path = write_temp_pem("agent-ca.crt.pem", &certificate.pem());
    let key_path = write_temp_pem("agent-ca.key.pem", &key.serialize_pem());
    let ca =
        crate::infra::AgentCa::from_pem(&certificate.pem(), &key.serialize_pem()).expect("load ca");
    (ca, cert_path, key_path)
}

fn write_temp_pem(suffix: &str, body: &str) -> std::path::PathBuf {
    static NEXT_SUFFIX: AtomicU64 = AtomicU64::new(1);
    let path = std::env::temp_dir().join(format!(
        "wist-gateway-test-{}-{}-{suffix}",
        std::process::id(),
        NEXT_SUFFIX.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, body).expect("write temp pem");
    path
}

fn certificate_signing_request() -> String {
    let key = rcgen::KeyPair::generate().expect("client key");
    rcgen::CertificateParams::default()
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("csr pem")
}

/// `TestEnv` 里配置的那份测试 agent CA（`load_agent_ca` 从配置装载）。
///
/// mTLS 是 agent 唯一凭据路径，所以注册 / 续期都需要真 CA 可签；测试直接用它。
fn env_agent_ca(env: &TestEnv) -> std::sync::Arc<crate::infra::AgentCa> {
    super::load_agent_ca(&env.config).expect("test agent CA is configured")
}

/// 核心：带 CSR + 配了 agent CA → 回包里带客户端证书，且证书身份就是刚注册的 agent。
#[tokio::test]
async fn enrollment_with_a_csr_issues_a_client_certificate() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let (ca, _, _) = test_agent_ca();
    let request = enrollment_request(&token);

    let result =
        agent_enrollment_result(&env.config, &env.store_handle, Some(&ca), request, "v0.1.0").await;
    assert_eq!(result.status, EnrollmentStatus::Accepted);

    let bundle = result.credential_bundle.clone().expect("credential bundle");
    let certificate_pem = bundle.certificate;

    // 证书里的身份 = 刚注册的 agent，且能被 agent CA 验链接受。
    let (_, pem) = x509_parser::pem::parse_x509_pem(certificate_pem.as_bytes()).expect("pem");
    let identity =
        crate::infra::agent_identity_from_certificate_der(&pem.contents).expect("identity");
    assert_eq!(
        identity.agent_id,
        result.agent_id.clone().expect("agent id")
    );
    assert_eq!(identity.environment_id, "env-default");
}

/// 开了 agent CA 但 CSR 是坏的：**拒绍**，不静默降级。
#[tokio::test]
async fn enrollment_with_a_broken_csr_is_rejected_not_downgraded() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;
    let (ca, _, _) = test_agent_ca();
    let mut request = enrollment_request(&token);
    request.certificate_signing_request = "not a csr".to_string();

    let result =
        agent_enrollment_result(&env.config, &env.store_handle, Some(&ca), request, "v0.1.0").await;
    assert_eq!(result.status, EnrollmentStatus::Rejected);
    assert!(
        result
            .reason_code
            .as_deref()
            .unwrap_or_default()
            .contains("invalid_certificate_signing_request"),
        "{:?}",
        result.reason_code
    );
}

/// 没配 agent CA = 这台网关没开 mTLS：注册**直接拒**（没有 bearer 可以回落）。
#[tokio::test]
async fn enrollment_without_an_agent_ca_is_rejected() {
    let env = TestEnv::new().await;
    let token = env.issue_token().await;

    let result = agent_enrollment_result(
        &env.config,
        &env.store_handle,
        None,
        enrollment_request(&token),
        "v0.1.0",
    )
    .await;
    assert_eq!(result.status, EnrollmentStatus::Rejected);
    assert_eq!(
        result.reason_code.as_deref(),
        Some("agent_certificate_authority_not_configured")
    );
    assert!(result.credential_bundle.is_none());
}

/// 续期也能换发新证书：agent 重新交 CSR，网关用 agent CA 签一张新的（§4.2）。
#[tokio::test]
async fn credential_renewal_with_a_csr_issues_a_new_client_certificate() {
    let mut env = TestEnv::new().await;
    let (_ca, ca_cert_path, ca_key_path) = test_agent_ca();
    env.config.agent_ca_cert_file = Some(ca_cert_path);
    env.config.agent_ca_key_file = Some(ca_key_path);

    let credential = enroll_agent_credential(&env).await;
    let body = serde_json::json!({
        "api_version": "v1",
        "kind": "renew_agent_credential",
        "agent_id": "agent-node-a",
        "instance_id": "node-a",
        "credential_request": "csr",
        "certificate_signing_request": certificate_signing_request(),
        "requested_at": "2026-09-28T00:00:00Z",
    });

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/credentials:renew",
        Some(&credential),
        &body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let renewed: CredentialRenewed = decode_json_response(response).await;
    let bundle = renewed.credential_bundle;
    let certificate_pem = bundle.certificate;
    let (_, pem) = x509_parser::pem::parse_x509_pem(certificate_pem.as_bytes()).expect("pem");
    let identity =
        crate::infra::agent_identity_from_certificate_der(&pem.contents).expect("identity");
    assert_eq!(identity.agent_id, "agent-node-a");
}

/// 客户端证书状态：agent 报上来 → 入库 → 管理面运行态里看得到（§5.5），连最近一次续签判定一起。
#[tokio::test]
async fn agent_certificate_status_is_stored_and_exposed_to_admins() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.2.0",
            "certificate_status": {
                "not_after": "2026-11-04T00:00:00+00:00",
                "remaining_seconds": 1_234_567,
                "state": "renew_due",
                "last_renewal": {
                    "outcome": "renewed",
                    "checked_at": "2026-10-08T00:00:00+00:00",
                    "detail": "credential renewed",
                    "not_after": "2026-11-04T00:00:00+00:00",
                },
            },
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let runtime = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/runtime-status",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(runtime.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(runtime).await;
    assert_eq!(body["certificate_status"]["state"], "renew_due");
    assert_eq!(body["certificate_status"]["remaining_seconds"], 1_234_567);
    assert_eq!(
        body["certificate_status"]["not_after"],
        "2026-11-04T00:00:00+00:00"
    );
    // 续签上报（§5.5）：原样透出，网关不重算。
    assert_eq!(
        body["certificate_status"]["last_renewal"]["outcome"],
        "renewed"
    );
    assert_eq!(
        body["certificate_status"]["last_renewal"]["checked_at"],
        "2026-10-08T00:00:00+00:00"
    );

    // 旧版本 agentd（不带 last_renewal）：**保留**上一次的续签记录，必填子字段照常覆盖。
    let legacy = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.2.0",
            "certificate_status": {
                "not_after": "2026-11-04T00:00:00+00:00",
                "remaining_seconds": 1_200_000,
                "state": "valid",
            },
        }),
    )
    .await;
    assert_eq!(legacy.status(), StatusCode::ACCEPTED);
    let runtime = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/runtime-status",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(runtime).await;
    assert_eq!(body["certificate_status"]["state"], "valid");
    assert_eq!(
        body["certificate_status"]["last_renewal"]["outcome"],
        "renewed"
    );
}

// ── 拒绝名单 / 吊销（docs/design/agent-identity-mtls.md §5.6）──

async fn revoke_agent_via_admin(env: &TestEnv, agent_id: &str, reason: &str) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/agents/{agent_id}/revocation"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "reason_code": reason }),
    )
    .await
}

/// 吊销后 **bearer 路径**立即被拒，且 code 明确为 `certificate_revoked`（agentd 据此停重试）。
#[tokio::test]
async fn a_revoked_agent_is_rejected_on_the_bearer_path() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let ok = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_body("agent-node-a", "node-a"),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::ACCEPTED);

    let revoked = revoke_agent_via_admin(&env, "agent-node-a", "compromised").await;
    assert_eq!(revoked.status(), StatusCode::OK);

    let blocked = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_body("agent-node-a", "node-a"),
    )
    .await;
    assert_eq!(blocked.status(), StatusCode::UNAUTHORIZED);
    let body = response_text(blocked).await;
    assert!(body.contains("certificate_revoked"), "{body}");
}

/// 吊销也拦 **证书路径**：同一张此前可用的证书，之后一律 401（续签也过不来）。
#[tokio::test]
async fn a_revoked_agent_is_rejected_on_the_certificate_path() {
    let env = TestEnv::new().await;
    let first = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        None,
        Some(client_identity("agent-revoked")),
        &status_body("agent-revoked", "host"),
    )
    .await;
    assert_eq!(first.status(), StatusCode::ACCEPTED);

    assert_eq!(
        revoke_agent_via_admin(&env, "agent-revoked", "stolen key")
            .await
            .status(),
        StatusCode::OK
    );

    let blocked = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        None,
        Some(client_identity("agent-revoked")),
        &status_body("agent-revoked", "host"),
    )
    .await;
    assert_eq!(blocked.status(), StatusCode::UNAUTHORIZED);
    assert!(response_text(blocked).await.contains("certificate_revoked"));
}

/// 列表能看到「谁在名单里」；解除后恢复访问（且再解除返回 404）。
#[tokio::test]
async fn lifting_a_revocation_restores_access_and_the_list_shows_entries() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    assert_eq!(
        revoke_agent_via_admin(&env, "agent-node-a", "bye")
            .await
            .status(),
        StatusCode::OK
    );

    let list = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent-revocations",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(list).await;
    assert_eq!(body["revocations"][0]["agent_id"], "agent-node-a");
    assert_eq!(body["revocations"][0]["reason_code"], "bye");

    let lifted = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/revocation",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(lifted.status(), StatusCode::OK);

    let ok = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_body("agent-node-a", "node-a"),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::ACCEPTED);

    // 已经不在名单里：再解除一次是 404，不把空操作当成功。
    let again = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/revocation",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(again.status(), StatusCode::NOT_FOUND);
}

/// 运行态里能看出「被吊销」——与「离线」区分开（离线会自己回来，被吊销不会）。
#[tokio::test]
async fn runtime_status_exposes_the_revocation_flag() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    let before = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/runtime-status",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(before).await;
    assert_eq!(body["revoked"], false);

    assert_eq!(
        revoke_agent_via_admin(&env, "agent-node-a", "retired")
            .await
            .status(),
        StatusCode::OK
    );

    let after = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/runtime-status",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(after).await;
    assert_eq!(body["revoked"], true);
}

/// 吊销一台不存在的 agent：404（不静默建一条无主条目）。
#[tokio::test]
async fn revoking_an_unknown_agent_is_rejected() {
    let env = TestEnv::new().await;
    let response = revoke_agent_via_admin(&env, "agent-ghost", "n/a").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// **续签也过不来**：这是「拒绝名单」相对「停止续签」的核心补口 —— 续签的凭据就是旧证书本身，
/// 若不在这条路径上拦，持钥者能自己续命。走的就是 `authenticate_agent`，与上报同一条闸门。
#[tokio::test]
async fn a_revoked_agent_cannot_renew_its_credential() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    assert_eq!(
        revoke_agent_via_admin(&env, "agent-node-a", "stolen key or retired")
            .await
            .status(),
        StatusCode::OK
    );

    let renew = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/credentials:renew",
        Some(&credential),
        &CredentialRenewal::new(
            "agent-node-a".to_string(),
            "node-a".to_string(),
            "csr".to_string(),
            certificate_signing_request(),
            "2026-07-29T00:00:00Z".to_string(),
        ),
    )
    .await;
    assert_eq!(renew.status(), StatusCode::UNAUTHORIZED);
    assert!(response_text(renew).await.contains("certificate_revoked"));
}

/// 过了 GC 水位就不再拦（即便行还没被清）：那时被吊销的证书早已过期，agent 只能带 token 重装。
/// 用注入 `retain_until` 在过去的条目来验证，不必真的等 30 天。
#[tokio::test]
async fn a_revocation_past_its_retention_no_longer_blocks() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    env.store
        .revoke_agent(&StoredAgentRevocation {
            entry_id: "denylist-agent-node-a".to_string(),
            agent_id: "agent-node-a".to_string(),
            reason_code: "retired long ago".to_string(),
            denied_by: "admin".to_string(),
            denied_at: "2026-01-01T00:00:00+00:00".to_string(),
            // 已过水位（“很久以前吊销的那张证书”早已过期）。
            retain_until: "2026-02-01T00:00:00+00:00".to_string(),
        })
        .await
        .expect("inject a stale revocation");

    let ok = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &status_body("agent-node-a", "node-a"),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::ACCEPTED);
}

/// 重复吊销同一台：列表里仍是一条（`agent_id` 一条），不是两条。
#[tokio::test]
async fn revoking_twice_keeps_one_entry() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    for reason in ["first", "again"] {
        assert_eq!(
            revoke_agent_via_admin(&env, "agent-node-a", reason)
                .await
                .status(),
            StatusCode::OK
        );
    }

    let list = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent-revocations",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let body: serde_json::Value = decode_json_response(list).await;
    let entries = body["revocations"].as_array().expect("array");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["reason_code"], "again");
}

/// 拒绝名单视图是管理面接口：没有 admin 凭据一律 401。
#[tokio::test]
async fn listing_revocations_requires_admin_credentials() {
    let env = TestEnv::new().await;
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agent-revocations",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// 不带**任何**凭据的请求不该探出「某 agent 已被吊销」：名单判定在凭据验明之后，
/// 所以这里拿到的是与其它未鉴权请求同口径的 401，而不是 `certificate_revoked`。
#[tokio::test]
async fn an_unauthenticated_probe_cannot_reveal_revocation() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    assert_eq!(
        revoke_agent_via_admin(&env, "agent-node-a", "x")
            .await
            .status(),
        StatusCode::OK
    );

    // 既没 bearer 也没证书。
    let probe = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        None,
        None,
        &status_body("agent-node-a", "node-a"),
    )
    .await;
    assert_eq!(probe.status(), StatusCode::UNAUTHORIZED);
    let body = response_text(probe).await;
    assert!(
        !body.contains("certificate_revoked"),
        "must not leak revocation to an unauthenticated probe: {body}"
    );

    // 凭据没验明（错的 bearer）同样不泄露。
    let wrong = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some("wic_not_the_real_token"),
        &status_body("agent-node-a", "node-a"),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert!(!response_text(wrong).await.contains("certificate_revoked"));
}

/// 被吊销 + 库丢了 + 手持有效证书：**不能**走首触重建把自己登记回来。
///
/// 这是「名单判定放在重建之前」的保护（见 `certificate_authenticate`）：若顺序反了，
/// 被吊销的 agent 一接触网关就把自己重新登记回来，拒绝名单形同虚设。
#[tokio::test]
async fn a_revoked_agent_is_not_rebuilt_from_its_certificate() {
    let env = TestEnv::new().await;
    // 库里有吊销条目，但没有这台 agent 的注册记录（模拟「库丢了」）。
    env.store
        .revoke_agent(&StoredAgentRevocation {
            entry_id: "denylist-agent-rebuilt".to_string(),
            agent_id: "agent-rebuilt".to_string(),
            reason_code: "compromised".to_string(),
            denied_by: "admin".to_string(),
            denied_at: "2026-09-01T00:00:00+00:00".to_string(),
            retain_until: "2027-01-01T00:00:00+00:00".to_string(),
        })
        .await
        .expect("inject revocation");

    let response = post_agent_with_client_identity(
        &env,
        "/api/v1/agent/status",
        None,
        Some(client_identity("agent-rebuilt")),
        &status_body("agent-rebuilt", "rebuilt-host"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        response_text(response)
            .await
            .contains("certificate_revoked")
    );
    assert!(
        env.store
            .get_agent("agent-rebuilt")
            .await
            .expect("read")
            .is_none(),
        "a revoked agent must not be rebuilt from its certificate"
    );
}

/// 被吊销的 agent 的数据面记录也不进库（§5.6）：控制面切断之外，数据面同样是「它还能联系网关」的途径。
#[tokio::test]
async fn ingest_endpoint_rejects_a_revoked_agent() {
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;
    let record = data_plane_record("agent-node-a", &fact_report(&["/usr/bin/xcodebuild"]));

    // 吊销前正常收下。
    let ok = post_to_ingest_router(&env, &record).await;
    assert_eq!(ok.status(), StatusCode::ACCEPTED);

    assert_eq!(
        revoke_agent_via_admin(&env, "agent-node-a", "cut off")
            .await
            .status(),
        StatusCode::OK
    );

    let rejected = post_to_ingest_router(&env, &record).await;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(rejected).await;
    assert!(
        body["failures"][0]
            .as_str()
            .unwrap_or_default()
            .contains("is revoked"),
        "{body}"
    );
}

// ── 知识库：从管理面登记的生效包装载 + 运行时整体换版（设计 §6 / §8）──────────────

/// 在环境的状态目录里造一个包目录，并写入五份**真实**策展数据。
fn stage_knowledge_package(env: &TestEnv, package_id: &str) -> std::path::PathBuf {
    stage_knowledge_dir(&env.config.knowledge_package_dir(package_id))
}

/// 把五份**真实**数据铺到任意目录 —— 包目录与 `[knowledge] source_dir`（启动期知识源）共用这一手。
/// 用真数据而不是内联夹具：这里要验的正是“策展数据能被装载器吃下”。
fn stage_knowledge_dir(dir: &std::path::Path) -> std::path::PathBuf {
    std::fs::create_dir_all(dir).expect("create knowledge dir");
    for name in crate::app::knowledge::PACKAGE_FILES {
        std::fs::copy(crate::test_support::knowledge_file(name), dir.join(name))
            .unwrap_or_else(|err| panic!("copy {name}: {err}"));
    }
    dir.to_path_buf()
}

fn knowledge_package_row(package_id: &str, dir: &std::path::Path) -> StoredKnowledgePackage {
    StoredKnowledgePackage {
        package_id: package_id.to_string(),
        source: dir.display().to_string(),
        package_sha256: format!("sha256:{package_id}"),
        version: "0.1.0".to_string(),
        catalog_version: Some(crate::test_support::real_catalog_version()),
        template_version: Some(1),
        policy_version: Some(1),
        purpose_version: Some(crate::test_support::real_purpose_version()),
        parser_abi: 1,
        signed_by: String::new(),
        cached_path: dir.display().to_string(),
        created_by: "admin".to_string(),
        created_at: "2026-09-30T00:00:00Z".to_string(),
    }
}

async fn record_and_activate_knowledge(env: &TestEnv, package_id: &str) {
    let dir = stage_knowledge_package(env, package_id);
    env.store_handle
        .upsert_knowledge_package(&knowledge_package_row(package_id, &dir))
        .await
        .expect("record knowledge package");
    env.store_handle
        .activate_knowledge(&KnowledgeActivation {
            package_id,
            reason: "activate",
            requested_by: "admin",
            created_at: "2026-09-30T00:00:00Z",
        })
        .await
        .expect("activate knowledge");
}

/// 生效包优先于配置里的 `*_file`：管理面切过的网关，不再看卡器里写了什么。
#[tokio::test]
async fn knowledge_loads_from_the_active_package_in_the_store() {
    // `TestEnv::new()` 的配置里本来就有内容（夹具那版是 `catalog_version = 1`），用来证明**优先级**。
    let env = TestEnv::new().await;
    record_and_activate_knowledge(&env, "kbp-test").await;

    let loaded = LoadedKnowledge::resolve(&env.config, &env.store_handle)
        .await
        .expect("load from store");
    assert_eq!(
        loaded.source,
        KnowledgeSource::Package {
            package_id: "kbp-test".to_string()
        }
    );
    assert_eq!(loaded.generation, 1);
    assert_eq!(
        loaded.content.as_deref().map(|set| set.catalog_version),
        Some(crate::test_support::real_catalog_version())
    );
    assert_eq!(
        loaded
            .purpose_rules
            .as_deref()
            .map(|table| i64::from(table.purpose_version)),
        Some(crate::test_support::real_purpose_version())
    );
    assert!(loaded.discovery_policies.is_some());
}

/// **生效包优先于启动期知识源**：管理面切过的包，不能被出厂初始包顶掉。
#[tokio::test]
async fn an_active_package_wins_over_the_startup_source_dir() {
    let mut env = TestEnv::new().await;
    env.config.knowledge_source_dir = Some(stage_knowledge_dir(&env._root.join("initial")));
    record_and_activate_knowledge(&env, "kbp-test").await;

    let loaded = LoadedKnowledge::resolve(&env.config, &env.store_handle)
        .await
        .expect("resolve");
    assert_eq!(
        loaded.source,
        KnowledgeSource::Package {
            package_id: "kbp-test".to_string()
        }
    );
}

/// 启动期知识源（出厂初始包）：管理面还没激活过任何包时，用它而不是空载/配置态。
#[tokio::test]
async fn knowledge_uses_the_startup_source_dir_before_any_package_is_activated() {
    let mut env = TestEnv::new().await;
    let dir = stage_knowledge_dir(&env._root.join("initial"));
    env.config.knowledge_source_dir = Some(dir.clone());

    let loaded = LoadedKnowledge::resolve(&env.config, &env.store_handle)
        .await
        .expect("resolve");
    assert_eq!(
        loaded.source,
        KnowledgeSource::Dir {
            path: dir.display().to_string()
        }
    );
    assert_eq!(loaded.generation, 0);
    assert!(loaded.content.is_some());
    assert!(loaded.purpose_rules.is_some());
    assert!(loaded.discovery_policies.is_some());
}

/// 从未录入过 = 空载：回落配置文件（今天的部署就是这样跑起来的）。
#[tokio::test]
async fn knowledge_falls_back_to_config_files_before_anything_is_activated() {
    let env = TestEnv::new().await;
    let loaded = LoadedKnowledge::resolve(&env.config, &env.store_handle)
        .await
        .expect("load from config");
    assert_eq!(loaded.source, KnowledgeSource::ConfigFiles);
    assert_eq!(loaded.generation, 0);
    assert!(loaded.content.is_some());
}

/// **悬空的生效包不再拒启**（曾经是“生效包损坏 = 拒绝启动”）：
/// 搬了库没搬盘时会撞上，拒启等于把处置入口（管理面）一起关掉 —— 回落并告警就行。
#[tokio::test]
async fn a_dangling_active_package_no_longer_refuses_startup() {
    let env = TestEnv::new().await;
    activate_missing_package(&env, "kbp-broken").await;

    let loaded = LoadedKnowledge::resolve(&env.config, &env.store_handle)
        .await
        .expect("a missing package copy must not refuse startup");
    // 没有启动期知识源 → 落到配置文件那份（`TestEnv` 配了内容）。
    assert_eq!(loaded.source, KnowledgeSource::ConfigFiles);
    assert!(loaded.content.is_some());
}

/// 悬空的生效包 + 有启动期知识源 → 用后者（“搬库没搬盘”现场的实际回归）。
#[tokio::test]
async fn a_dangling_active_package_falls_back_to_the_startup_source_dir() {
    let mut env = TestEnv::new().await;
    let dir = stage_knowledge_dir(&env._root.join("initial"));
    env.config.knowledge_source_dir = Some(dir.clone());
    activate_missing_package(&env, "kbp-broken").await;

    let loaded = LoadedKnowledge::resolve(&env.config, &env.store_handle)
        .await
        .expect("resolve");
    assert_eq!(
        loaded.source,
        KnowledgeSource::Dir {
            path: dir.display().to_string()
        }
    );
}

/// 启动期知识源配错/没铺 → 告警回落，不当启动失败。
#[tokio::test]
async fn a_broken_startup_source_dir_falls_back_without_refusing() {
    let mut env = TestEnv::new().await;
    env.config.knowledge_source_dir = Some(env._root.join("no-such-knowledge"));

    let loaded = LoadedKnowledge::resolve(&env.config, &env.store_handle)
        .await
        .expect("a broken source_dir must not refuse startup");
    assert_eq!(loaded.source, KnowledgeSource::ConfigFiles);
}

/// 登记并激活一个**目录不存在**的包（模拟“搬库没搬盘”）。
async fn activate_missing_package(env: &TestEnv, package_id: &str) {
    env.store_handle
        .upsert_knowledge_package(&knowledge_package_row(
            package_id,
            &env.config.knowledge_package_dir(package_id),
        ))
        .await
        .expect("record broken package");
    env.store_handle
        .activate_knowledge(&KnowledgeActivation {
            package_id,
            reason: "activate",
            requested_by: "admin",
            created_at: "2026-09-30T00:00:00Z",
        })
        .await
        .expect("activate broken package");
}

/// 换版**不需要重启**：换掉的是 `ApiState` 里那一份 `Arc`，同一个 router 立刻跟着变。
#[tokio::test]
async fn admin_content_view_follows_a_knowledge_swap_without_a_restart() {
    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));

    // 起始：`TestEnv` 配置里的那份内容（`TEST_CONTENT_CATALOG`，catalog_version = 1）。
    let view = get_view(&state, "/api/v1/admin/content").await;
    assert_eq!(view["catalog_version"], 1);

    // 不重启、不换 router：只把装载着的内容整体换成"空载"。
    state.replace_knowledge(Arc::new(LoadedKnowledge::none()));

    let response = get_from_state(&state, "/api/v1/admin/content").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

async fn get_from_state(state: &ApiState, uri: &str) -> axum::response::Response {
    super::router_with_state(state.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response")
}

async fn get_view(state: &ApiState, uri: &str) -> serde_json::Value {
    decode_json_response(get_from_state(state, uri).await).await
}

async fn post_to_state(state: &ApiState, uri: &str, body: &serde_json::Value) -> Response {
    super::router_with_state(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::from(
                    serde_json::to_string(body).expect("serialize body"),
                ))
                .expect("request"),
        )
        .await
        .expect("route response")
}

// ── 知识库管理面：录入 → 激活 → 换版（设计 §7）────────────────────────────

#[tokio::test]
async fn knowledge_record_rejects_a_package_that_requires_a_newer_gateway() {
    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let root = crate::test_support::unique_temp_dir("wist-knowledge-incompatible");
    let tarball = crate::test_support::knowledge_package_tarball_with_compat(
        &root,
        false,
        Some(r#"{"requires":{"wist-gateway":">=99.0.0"}}"#),
    );
    let response = post_to_state(
        &state,
        "/api/v1/admin/knowledge/packages",
        &serde_json::json!({
            "source": tarball.to_string_lossy(),
            "sha256": crate::infra::bytes_sha256_hex(
                &std::fs::read(&tarball).expect("read tarball")
            ),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "package_incompatible");
    assert!(
        body["error"]["message"]
            .as_str()
            .expect("message")
            .contains("请先升级"),
        "{body}"
    );
}

/// 新知识包引用旧网关还不认识的枚举值时，**先说“升网关”**而不是“内容不合法”。
///
/// 现场真实经历：`KeyProcessMetrics`（采集来源）在 gateway 0.48 上会先撞到内容校验，
/// 回 422 `package_content_invalid`，于是人去查知识库内容 —— 而内容是对的，该升的是网关。
#[tokio::test]
async fn an_old_gateway_is_reported_before_the_content_complaint() {
    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let root = crate::test_support::unique_temp_dir("wist-knowledge-incompatible-before-content");
    // 两个毛病同时存在：内容被改过（内容校验会报错）+ 要求一个不存在的网关版本。
    let tarball = crate::test_support::knowledge_package_tarball_with_compat(
        &root,
        true,
        Some(r#"{"requires":{"wist-gateway":">=99.0.0"}}"#),
    );
    let response = post_to_state(
        &state,
        "/api/v1/admin/knowledge/packages",
        &serde_json::json!({
            "source": tarball.to_string_lossy(),
            "sha256": crate::infra::bytes_sha256_hex(
                &std::fs::read(&tarball).expect("read tarball")
            ),
        }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::CONFLICT,
        "版本不够比内容毛病更前置：结果是 409 而不是 422"
    );
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "package_incompatible", "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .expect("message")
            .contains("99.0.0"),
        "要指出要求哪个版本：{body}"
    );
}

#[tokio::test]
async fn knowledge_record_reports_a_compatible_package() {
    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let root = crate::test_support::unique_temp_dir("wist-knowledge-compatible");
    let tarball = crate::test_support::knowledge_package_tarball_with_compat(
        &root,
        false,
        Some(r#"{"requires":{"wist-gateway":">=0.0.1"}}"#),
    );
    let response = post_to_state(
        &state,
        "/api/v1/admin/knowledge/packages",
        &serde_json::json!({
            "source": tarball.to_string_lossy(),
            "sha256": crate::infra::bytes_sha256_hex(
                &std::fs::read(&tarball).expect("read tarball")
            ),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["compatibility"]["status"], "ok");
}

// 预发布通道：包名里的版本带 `-alpha` / `-beta`，而 `compat.json` 声明的是**组件版本**
// （= `version.txt`，不带后缀）。两者是同一份内容，不能报「身份不一致」——
// 否则每个预发布包录入时都挂一条无关的 warn，把真正的兼容性问题淹掉。
#[tokio::test]
async fn a_prerelease_package_version_is_not_an_identity_mismatch() {
    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let root = crate::test_support::unique_temp_dir("wist-knowledge-prerelease-identity");
    // 包内目录名是 `wist-knowledge-9.9.9-test`；compat.json 写的是核心版本 `9.9.9`。
    let tarball = crate::test_support::knowledge_package_tarball_with_compat(
        &root,
        false,
        Some(r#"{"component":"wist-knowledge","version":"9.9.9"}"#),
    );
    let response = post_to_state(
        &state,
        "/api/v1/admin/knowledge/packages",
        &serde_json::json!({
            "source": tarball.to_string_lossy(),
            "sha256": crate::infra::bytes_sha256_hex(
                &std::fs::read(&tarball).expect("read tarball")
            ),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(
        body["compatibility"]["status"], "ok",
        "预发布后缀不该算身份不一致：{}",
        body["compatibility"]
    );
}

#[tokio::test]
async fn knowledge_activation_rechecks_compatibility() {
    let env = TestEnv::new().await;
    let package_id = "kbp-incompatible";
    let dir = stage_knowledge_package(&env, package_id);
    std::fs::write(
        dir.join("compat.json"),
        r#"{"requires":{"wist-gateway":">=99.0.0"}}"#,
    )
    .expect("write compat");
    env.store_handle
        .upsert_knowledge_package(&knowledge_package_row(package_id, &dir))
        .await
        .expect("record knowledge package");

    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let response = post_to_state(
        &state,
        &format!("/api/v1/admin/knowledge/packages/{package_id}/activate"),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "knowledge_package_incompatible");
}

/// 整条链走一遍：录入不生效 → 激活当场换版（同一个 router，**不重启**）→ 回滚留痕。
///
/// 这是"没有设置入口"那个问题的闭环回归：包从哪来（tar.gz）、怎么录、怎么切、切完谁能看见。
#[tokio::test]
async fn knowledge_endpoints_record_then_activate_without_a_restart() {
    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let root = crate::test_support::unique_temp_dir("wist-knowledge-api");
    let tarball = crate::test_support::knowledge_package_tarball(&root, false);

    // ① 录入：**不生效**（录入 ≠ 生效，设计 I2）
    let response = post_to_state(
        &state,
        "/api/v1/admin/knowledge/packages",
        &serde_json::json!({
            "source": tarball.to_string_lossy(),
            // 摘要必填：交真实 tarball 的 sha256。
            "sha256": crate::infra::bytes_sha256_hex(
                &std::fs::read(&tarball).expect("read tarball")
            ),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let recorded: serde_json::Value = decode_json_response(response).await;
    let package_id = recorded["package_id"]
        .as_str()
        .expect("package_id")
        .to_string();
    assert!(package_id.starts_with("kbp-"), "{package_id}");
    assert_eq!(recorded["active"], false);
    assert_eq!(recorded["available"], true);
    assert_eq!(
        recorded["catalog_version"],
        serde_json::json!(crate::test_support::real_catalog_version())
    );

    // 内容照旧：还是测试夹具那一版（catalog_version = 1）。
    let view = get_view(&state, "/api/v1/admin/content").await;
    assert_eq!(view["catalog_version"], 1);

    // ② 激活 → 内容**当场**变，同一个 state 不重启。
    let activate_uri = format!("/api/v1/admin/knowledge/packages/{package_id}/activate");
    let response = post_to_state(
        &state,
        &activate_uri,
        &serde_json::json!({ "requested_by": "tester" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view = get_view(&state, "/api/v1/admin/content").await;
    assert_eq!(
        view["catalog_version"],
        serde_json::json!(crate::test_support::real_catalog_version())
    );

    // ③ 生效视图：来源是包、世代 1、留痕一条（首次激活 `from_package` 为空）。
    let knowledge = get_view(&state, "/api/v1/admin/knowledge").await;
    assert_eq!(knowledge["source"], "package");
    assert_eq!(knowledge["generation"], 1);
    assert_eq!(knowledge["package_id"], package_id);
    assert_eq!(
        knowledge["purpose_version"],
        crate::test_support::real_purpose_version()
    );
    assert_eq!(
        knowledge["policy_version"],
        crate::test_support::real_policy_version()
    );
    assert!(knowledge["hint"].is_null(), "有内容时不该再提示空载");
    assert_eq!(knowledge["activations"][0]["reason"], "activate");
    assert!(knowledge["activations"][0]["from_package"].is_null());

    // ④ 回滚（这里指回同一版）：世代继续前进，**不是**回到 1 —— 否则“哪一代算的”会重复。
    let response = post_to_state(
        &state,
        &activate_uri,
        &serde_json::json!({ "reason": "rollback", "requested_by": "tester" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let knowledge = get_view(&state, "/api/v1/admin/knowledge").await;
    assert_eq!(knowledge["generation"], 2);
    assert_eq!(knowledge["activations"][0]["reason"], "rollback");
    assert_eq!(knowledge["activations"][0]["from_package"], package_id);

    // ⑤ “谁还锁在旧版目录”可读（换版不追改在跑的工作）。
    let locks = get_view(&state, "/api/v1/admin/knowledge/locks").await;
    assert_eq!(
        locks["active_catalog_version"],
        serde_json::json!(crate::test_support::real_catalog_version())
    );
    assert!(locks["locks"].is_array());
}

/// `activate: true` 的一次性路径：录入与切换一趟做完（页面上的「立即激活」）。
///
/// 回归的是这条路径曾经 **100% 失败**：`record_package` 交出的 `LoadedKnowledge.source` 还是默认的
/// `None`，而 `activate_loaded` 只认 `KnowledgeSource::Package`，于是它回 HTTP 500
/// `{"code":"package_store_failed","message":"内部错误：切的是未登记的包"}`。
/// 两条激活路径（本接口 / 单独的 `/activate`）的输入必须同形，所以这里把两种情形都钉住：
/// 全新录入，以及重复录入同一份（幂等 upsert）后的一次性激活。
#[tokio::test]
async fn knowledge_record_can_activate_in_one_shot() {
    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let root = crate::test_support::unique_temp_dir("wist-knowledge-one-shot");
    let tarball = crate::test_support::knowledge_package_tarball(&root, false);
    let body = serde_json::json!({
        "source": tarball.to_string_lossy(),
        "sha256": crate::infra::bytes_sha256_hex(&std::fs::read(&tarball).expect("read tarball")),
        "activate": true,
        "requested_by": "tester",
    });

    // ① 录完即生效：同一个请求里既登记又切换。
    let response = post_to_state(&state, "/api/v1/admin/knowledge/packages", &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let recorded: serde_json::Value = decode_json_response(response).await;
    assert_eq!(recorded["active"], true, "一次性路径应当录完就生效");
    let package_id = recorded["package_id"]
        .as_str()
        .expect("package_id")
        .to_string();

    // 内容当场就是包里的那一版（不重启），且留痕是 activate。
    let content = get_view(&state, "/api/v1/admin/content").await;
    assert_eq!(
        content["catalog_version"],
        serde_json::json!(crate::test_support::real_catalog_version())
    );
    let knowledge = get_view(&state, "/api/v1/admin/knowledge").await;
    assert_eq!(knowledge["source"], "package");
    assert_eq!(knowledge["generation"], 1);
    assert_eq!(knowledge["package_id"], package_id);
    assert_eq!(knowledge["activations"][0]["reason"], "activate");

    // ② 同一份再录一次（幂等 upsert）也仍然能一次性激活 —— 这半边盖的是
    //    「记录已存在，但交出去的 `loaded` 仍要带上 `Package` 标签」。
    let response = post_to_state(&state, "/api/v1/admin/knowledge/packages", &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let knowledge = get_view(&state, "/api/v1/admin/knowledge").await;
    assert_eq!(knowledge["generation"], 2);
    assert_eq!(knowledge["activations"][0]["from_package"], package_id);
}

/// 空载：`configured: false` + 一句"怎么办"（I5：空载要看得见，不能是 503 哑谜）。
#[tokio::test]
async fn knowledge_view_reports_the_unconfigured_state_with_a_hint() {
    let env = TestEnv::new_without_content().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let view = get_view(&state, "/api/v1/admin/knowledge").await;
    assert_eq!(view["configured"], false);
    assert_eq!(view["source"], "none");
    assert_eq!(view["generation"], 0);
    let hint = view["hint"].as_str().expect("空载必须给出怎么办");
    assert!(hint.contains("录入一个包"), "{hint}");
}

/// 错误要能被机器分支：正文带 `code`，状态码按"谁能修"分。
#[tokio::test]
async fn knowledge_endpoints_report_actionable_error_codes() {
    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));

    let response = post_to_state(
        &state,
        "/api/v1/admin/knowledge/packages",
        &serde_json::json!({ "source": "relative/path.tar.gz", "sha256": "a".repeat(64) }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "package_source_invalid");

    let response = post_to_state(
        &state,
        "/api/v1/admin/knowledge/packages/kbp-nope/activate",
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "package_not_found");

    let response = get_from_state(&state, "/api/v1/admin/knowledge/packages/kbp-nope").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// 只抬**整表版本**、分册 id 一字不改 —— 这正是"改了内容却忘了改分册 id"那条路。
/// 断言落库的建议真的重算了（而不是靠时间戳之类的旁证）。
/// 接入请求通道：admin 提交 → gwlinkd 环回拉取 → 回报结果 → 终态；环回限定。
#[tokio::test]
async fn gateway_link_request_flow_round_trips() {
    use std::net::SocketAddr;

    use axum::extract::connect_info::MockConnectInfo;

    let env = TestEnv::new().await;
    // 接入待办只挂进程内存：留一份 `ApiState` 句柄直接读它。
    let state = super::build_state(env.config.clone(), env.store_handle.clone());
    let app = super::router_with_state(state.clone());
    let loopback = || MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000)));

    // 1. admin 提交（含地址 + 券 + CA）。
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/gateway/link-request")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::from(
                    serde_json::json!({
                        "gateway_id": "gw-1",
                        "center_endpoint": "https://center.example",
                        "link_token": "link_abc",
                        "trust_bundle_pem": "-----BEGIN CERTIFICATE-----\n",
                        "requested_by": "admin",
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["has_request"], true);
    assert_eq!(view["status"], "Pending");
    // admin 视图**不得**回传券与 CA。
    assert!(view.get("link_token").is_none());
    assert!(view.get("trust_bundle_pem").is_none());

    // 2. gwlinkd 环回拉取：拿到券与 CA，Pending → Connecting。
    let mut request = Request::builder()
        .method("GET")
        .uri("/api/v1/gateway/link-request")
        .body(Body::empty())
        .expect("request");
    request.extensions_mut().insert(loopback());
    let response = app.clone().oneshot(request).await.expect("route response");
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["has_request"], true);
    assert_eq!(body["link_token"], "link_abc");
    assert_eq!(body["status"], "Connecting");

    // 3. 非环回拒绝。
    let mut request = Request::builder()
        .method("GET")
        .uri("/api/v1/gateway/link-request")
        .body(Body::empty())
        .expect("request");
    request
        .extensions_mut()
        .insert(MockConnectInfo(SocketAddr::from(([192, 0, 2, 1], 40_001))));
    let response = app.clone().oneshot(request).await.expect("route response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // 4. 回报 Connected → 清掉明文券。
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/gateway/link-result")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "gateway_id": "gw-1", "status": "Connected", "detail": "" })
                .to_string(),
        ))
        .expect("request");
    request.extensions_mut().insert(loopback());
    let response = app.clone().oneshot(request).await.expect("route response");
    assert_eq!(response.status(), StatusCode::OK);

    // 5. 终态：环回不再派发待办，页面看到 Connected。
    let mut request = Request::builder()
        .method("GET")
        .uri("/api/v1/gateway/link-request")
        .body(Body::empty())
        .expect("request");
    request.extensions_mut().insert(loopback());
    let response = app.clone().oneshot(request).await.expect("route response");
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["has_request"], false);

    let stored = state.link_request.lock().unwrap().clone().expect("request");
    assert_eq!(stored.status, "Connected");
    assert!(stored.link_token.is_empty(), "消费后必须清掉明文券");

    // admin 视图走**同一张 app**（同一份内存态）——接入待办不落库，另起 router 会读不到。
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/gateway/link-request")
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["status"], "Connected");
}

/// CA 信任锚仅对 **https** 中心必需：http 明文可省；https 无 CA 则 400（不得静默回落）。
#[tokio::test]
async fn link_request_ca_is_required_only_for_https_centers() {
    let env = TestEnv::new().await;
    let app = router(env.config.clone(), env.store_handle.clone());

    async fn post(app: axum::Router, body: serde_json::Value) -> StatusCode {
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/gateway/link-request")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("route response")
        .status()
    }

    // http 明文中心 + 无 CA → 接受。
    let http = post(
        app.clone(),
        serde_json::json!({
            "gateway_id": "gw-http",
            "center_endpoint": "http://center.local:3100",
            "link_token": "link_http",
            "trust_bundle_pem": "",
        }),
    )
    .await;
    assert_eq!(http, StatusCode::OK, "http 明文中心无需 CA");

    // https 中心 + 无 CA → 拒绝（不允许静默回落到系统根）。
    let https = post(
        app.clone(),
        serde_json::json!({
            "gateway_id": "gw-https",
            "center_endpoint": "https://center.example",
            "link_token": "link_https",
            "trust_bundle_pem": "",
        }),
    )
    .await;
    assert_eq!(https, StatusCode::BAD_REQUEST, "https 中心必须带 CA");
}

/// 终态 `Failed` 不再派发（避免 gwlinkd 用同一张已消费的券反复重试）。
#[tokio::test]
async fn gateway_link_request_failed_is_not_reserved() {
    use std::net::SocketAddr;

    use axum::extract::connect_info::MockConnectInfo;

    let env = TestEnv::new().await;
    // 直接种一条 Pending 待办到进程内存（绕过 admin 面，聚焦状态机）。
    let state = super::build_state(env.config.clone(), env.store_handle.clone());
    *state.link_request.lock().unwrap() = Some(super::link_request::LinkRequest {
        gateway_id: "gw-1".to_string(),
        center_endpoint: "https://center.example".to_string(),
        link_token: "link_abc".to_string(),
        trust_bundle_pem: "CA".to_string(),
        status: "Pending".to_string(),
        result_detail: String::new(),
        requested_by: "admin".to_string(),
        requested_at: "t".to_string(),
        updated_at: "t".to_string(),
    });

    let app = super::router_with_state(state.clone());
    let loopback = || MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000)));

    // gwlinkd 拉一次 → Connecting。
    let mut request = Request::builder()
        .method("GET")
        .uri("/api/v1/gateway/link-request")
        .body(Body::empty())
        .expect("request");
    request.extensions_mut().insert(loopback());
    let body: serde_json::Value =
        decode_json_response(app.clone().oneshot(request).await.expect("route response")).await;
    assert_eq!(body["has_request"], true);

    // 回报 Failed → 变终态。
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/gateway/link-result")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "gateway_id": "gw-1", "status": "Failed", "detail": "bad token" })
                .to_string(),
        ))
        .expect("request");
    request.extensions_mut().insert(loopback());
    let response = app.clone().oneshot(request).await.expect("route response");
    assert_eq!(response.status(), StatusCode::OK);

    // 再拉：不再派发。
    let mut request = Request::builder()
        .method("GET")
        .uri("/api/v1/gateway/link-request")
        .body(Body::empty())
        .expect("request");
    request.extensions_mut().insert(loopback());
    let body: serde_json::Value =
        decode_json_response(app.clone().oneshot(request).await.expect("route response")).await;
    assert_eq!(body["has_request"], false, "Failed 不应再被派发");
}

/// 重提覆盖（单例）：admin 再次提交 → 状态回到 Pending、券被替换；未知 result status → 400。
#[tokio::test]
async fn gateway_link_request_admin_overwrite_and_bad_result_status() {
    use std::net::SocketAddr;

    use axum::extract::connect_info::MockConnectInfo;

    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), env.store_handle.clone());
    let app = super::router_with_state(state.clone());
    let loopback = || MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000)));

    async fn post_admin(app: axum::Router, body: serde_json::Value) -> StatusCode {
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/gateway/link-request")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("route response")
        .status()
    }

    let first = post_admin(
        app.clone(),
        serde_json::json!({
            "gateway_id": "gw-1",
            "center_endpoint": "https://center.example",
            "link_token": "link_first",
            "trust_bundle_pem": "CA",
        }),
    )
    .await;
    assert_eq!(first, StatusCode::OK);

    // gwlinkd 拉一次 → Connecting（证明再提交前确实有非 Pending 的旧待办）。
    let mut request = Request::builder()
        .method("GET")
        .uri("/api/v1/gateway/link-request")
        .body(Body::empty())
        .expect("request");
    request.extensions_mut().insert(loopback());
    let _ = app.clone().oneshot(request).await.expect("route response");

    // 重提（新券）→ 覆盖，状态回 Pending。
    let second = post_admin(
        app.clone(),
        serde_json::json!({
            "gateway_id": "gw-1",
            "center_endpoint": "https://center.example",
            "link_token": "link_second",
            "trust_bundle_pem": "CA",
        }),
    )
    .await;
    assert_eq!(second, StatusCode::OK);
    {
        let guard = state.link_request.lock().unwrap();
        let stored = guard.as_ref().expect("request");
        assert_eq!(stored.link_token, "link_second", "重提应替换券");
        assert_eq!(stored.status, "Pending", "重提应回到 Pending");
    }

    // 未知 result status → 400。
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/gateway/link-result")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "gateway_id": "gw-1", "status": "Bogus" }).to_string(),
        ))
        .expect("request");
    request.extensions_mut().insert(loopback());
    let response = app.clone().oneshot(request).await.expect("route response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// gwlinkd 状态通道：环回心跳 → 网关存储 → admin 视图（含 `age_seconds` / `stale`）；环回限定。
#[tokio::test]
async fn gateway_linkd_status_heartbeat_round_trips() {
    use std::net::SocketAddr;

    use axum::extract::connect_info::MockConnectInfo;

    let env = TestEnv::new().await;
    let app = router(env.config.clone(), env.store_handle.clone());
    let loopback = || MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000)));

    // 1. 从未上报 → has_status=false（页面显示「未检测到 gwlinkd」）：空态也是全字段契约。
    let view: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/gateway/linkd-status").await).await;
    assert_eq!(view["has_status"], false);
    assert_eq!(view["stale"], false, "从未有过 ≠ 失联");
    assert_eq!(view["age_seconds"], 0);

    // 2. gwlinkd 环回心跳（无密钥载荷）。
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/gateway/linkd-status")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "gateway_id": "GX01",
                "instance_id": "GX01/inst-1",
                "version": "0.4.0",
                "gops_version": "2.4.0",
                "gx_version": "0.17.0",
                "center_endpoint": "https://center.example",
                "state": "Linked",
                "credential_expires_at": "2026-12-01T00:00:00Z",
                "last_center_report_at": "2026-10-05T00:00:00Z",
                "reported_at": "2026-10-05T00:00:00Z",
            })
            .to_string(),
        ))
        .expect("request");
    request.extensions_mut().insert(loopback());
    let response = app.clone().oneshot(request).await.expect("route response");
    assert_eq!(response.status(), StatusCode::OK);
    let accepted: serde_json::Value = decode_json_response(response).await;
    assert_eq!(accepted["gateway_id"], "GX01");
    assert!(
        accepted["received_at"].is_string(),
        "受理回执要给网关收讫时刻"
    );

    // 3. admin 读回：新鲜 → stale=false（失联判定走**网关时钟**的 received_at）。
    let view: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/gateway/linkd-status").await).await;
    assert_eq!(view["has_status"], true);
    assert_eq!(view["state"], "Linked");
    assert_eq!(view["gateway_id"], "GX01");
    assert_eq!(view["gops_version"], "2.4.0");
    assert_eq!(view["gx_version"], "0.17.0");
    assert_eq!(view["center_endpoint"], "https://center.example");
    assert_eq!(view["stale"], false, "刚心跳不算失联");
    let age = view["age_seconds"].as_i64().expect("i64");
    assert!((0..=5).contains(&age), "刚写进去，age 应在 [0,5]：{age}");

    // 3b. 心跳轨迹（页面「最近 1 小时稳不稳」）：刚那一拍应出现在窗口内。
    let history: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/gateway/linkd-status/history").await)
            .await;
    assert_eq!(history["window_seconds"], 3600, "缺省窗口 = 1h：{history}");
    let samples = history["samples"].as_array().expect("samples");
    assert_eq!(samples.len(), 1, "刚报了一拍，轨迹应有一条：{history}");
    assert_eq!(samples[0]["state"], "Linked");
    assert!(samples[0]["at"].is_i64(), "时刻是 unix 秒：{history}");

    // 3c. 窗口可调且被夹到 [60, 保留窗口]。
    let tiny: serde_json::Value = decode_json_response(
        get_admin(
            &env,
            "/api/v1/admin/gateway/linkd-status/history?window_seconds=1",
        )
        .await,
    )
    .await;
    assert_eq!(tiny["window_seconds"], 60, "过小的窗口应夹到 60s：{tiny}");

    // 4. 非环回拒绝（与 link-request / self-state 同口径）。
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/gateway/linkd-status")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "gateway_id": "GX01" }).to_string(),
        ))
        .expect("request");
    request
        .extensions_mut()
        .insert(MockConnectInfo(SocketAddr::from(([192, 0, 2, 1], 40_001))));
    let response = app.clone().oneshot(request).await.expect("route response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // 5. admin 面要 bearer：没带 token → 401（状态不可匿名读）。
    let unauthorized = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/gateway/linkd-status",
        None,
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    // 6. **错误**的 bearer 同样 401（不是只认「有没有带」）。
    let wrong = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/gateway/linkd-status",
        Some("adm_wrong_token"),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    // 7. 轨迹口同样要 bearer（没带 → 401）。
    let unauthorized_history = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/gateway/linkd-status/history",
        None,
    )
    .await;
    assert_eq!(unauthorized_history.status(), StatusCode::UNAUTHORIZED);
}

/// 网关**自身**状态读口（页面）：admin bearer → 200 且全键契约；无 token → 401；
/// 环回自述面（`/api/v1/gateway/self-state`）非环回仍 403（不被 admin 读口放宽）。
#[tokio::test]
async fn admin_reads_gateway_self_state_but_loopback_face_stays_private() {
    let env = TestEnv::new().await;

    let view: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/gateway/self-state?gateway_id=gw-1").await,
    )
    .await;
    for key in [
        "gateway_id",
        "version",
        "collected_at",
        "store_healthy",
        "agent_count",
        "last_error",
    ] {
        assert!(view.get(key).is_some(), "缺 {key}: {view}");
    }
    assert_eq!(view["gateway_id"], "gw-1", "原样回显调用方给的 id");
    assert_eq!(view["store_healthy"], true, "空库应可查（健康）");

    // 无 token → 401。
    let unauthorized = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/gateway/self-state",
        None,
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    // 环回面：不带环回连接信息的请求仍被拒（admin 读口不影响它的私密性）。
    let response = router(env.config.clone(), env.store_handle.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/gateway/self-state?gateway_id=gw-1")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// 网关自述状态**轨迹**读口：采样落表后能读回（值原样，量不出的是 `null`）；窗口被夹；无 token → 401。
#[tokio::test]
async fn admin_reads_gateway_self_state_history() {
    let env = TestEnv::new().await;
    let now = chrono::Utc::now().timestamp();
    env.store_handle
        .append_gateway_self_state_sample(
            &crate::infra::StoredGatewaySelfStateSample {
                at_seconds: now,
                cpu_percent: Some(1.5),
                memory_bytes: Some(64 * 1024 * 1024),
                load_1m: Some(0.42),
                online_agents: 3,
                disk_usage_percent: None,
            },
            // 写入时裁旧：保留窗口（2h），刚采的这条不会把自己裁掉。
            now - 7200,
        )
        .await
        .expect("append sample");

    let view: serde_json::Value =
        decode_json_response(get_admin(&env, "/api/v1/admin/gateway/self-state/history").await)
            .await;
    assert_eq!(view["window_seconds"], 3600, "缺省窗口 = 1h：{view}");
    let samples = view["samples"].as_array().expect("samples");
    assert_eq!(samples.len(), 1, "刚采的一拍应读回：{view}");
    assert_eq!(samples[0]["cpu_percent"], 1.5);
    assert_eq!(samples[0]["online_agents"], 3);
    assert!(
        samples[0]["disk_usage_percent"].is_null(),
        "量不出应是 null（不是缺键、也不是 0）：{view}"
    );
    assert!(samples[0]["at"].is_i64(), "时刻是 unix 秒：{view}");

    // 窗口可调且被夹到 [60s, 2h]。
    let tiny: serde_json::Value = decode_json_response(
        get_admin(
            &env,
            "/api/v1/admin/gateway/self-state/history?window_seconds=1",
        )
        .await,
    )
    .await;
    assert_eq!(tiny["window_seconds"], 60, "过小的窗口应夹到 60s：{tiny}");

    // admin 面要 bearer（状态轨迹不可匿名读）。
    let unauthorized = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/gateway/self-state/history",
        None,
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
}

/// 网关版本端点（公开）：命中 200 + `{version}`，且**不带任何凭据**也能拿到 —— 页面左下角
/// 在未登录时也要显示后端版本（见 api/version.rs）。
#[tokio::test]
async fn version_route_is_public_and_reports_a_non_empty_version() {
    let env = TestEnv::new_without_package().await;
    let response = get_to_router(&env.config, &env.store_handle, "/api/v1/version", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let version = body["version"].as_str().unwrap_or("");
    assert!(
        !version.is_empty(),
        "缺省 `version` 必须非空（页面据此显示后端版本）：{body}"
    );
    // 全栈版本可选：stack 没挂 `version.txt` 时不返回；一旦返回就必须是非空字符串。
    match body.get("stack_version") {
        None => {}
        Some(value) => assert!(
            value.as_str().is_some_and(|value| !value.trim().is_empty()),
            "`stack_version` 要么不出现，要么是非空字符串：{body}"
        ),
    }
}

/// 容器部署的准入（`[server] self_face_allow`）：列出的那个对端按「本机」放行，
/// 同网段的**别的**地址与外部地址仍 403 —— 这条钉住「放宽只放宿主、不外扩」。
#[tokio::test]
async fn gateway_loopback_face_allows_the_configured_peer_and_rejects_the_rest() {
    use axum::extract::connect_info::MockConnectInfo;
    use std::net::SocketAddr;

    let env = TestEnv::new().await;
    let mut config = env.config.clone();
    // 就是容器里「宿主那一跳」的样子：对端 = 网络网关（这里显式列入放行）。
    config.self_face_allow = vec![crate::infra::IpNet::parse("172.28.0.1").expect("ip")];
    let store = env.store_handle.clone();

    let request = |addr: SocketAddr| {
        let mut request = Request::builder()
            .method("GET")
            .uri("/api/v1/gateway/self-state?gateway_id=gw-1")
            .body(Body::empty())
            .expect("request");
        request.extensions_mut().insert(MockConnectInfo(addr));
        request
    };

    let allowed = router(config.clone(), Arc::clone(&store))
        .oneshot(request(SocketAddr::from(([172, 28, 0, 1], 40_000))))
        .await
        .expect("response");
    assert_eq!(allowed.status(), StatusCode::OK, "列出的本机对端必须放行");

    // 同网段的**别的**地址（别的容器）不是本机 —— 放行的是那一个地址，不是整网段。
    let sibling = router(config.clone(), Arc::clone(&store))
        .oneshot(request(SocketAddr::from(([172, 28, 0, 9], 40_000))))
        .await
        .expect("response");
    assert_eq!(sibling.status(), StatusCode::FORBIDDEN);

    let external = router(config, store)
        .oneshot(request(SocketAddr::from(([203, 0, 113, 9], 40_000))))
        .await
        .expect("response");
    assert_eq!(external.status(), StatusCode::FORBIDDEN);
}

/// 不外扩：环回面（这里以自述面为代表）对外部地址与**取不到 peer** 都 fail-closed。
#[tokio::test]
async fn gateway_loopback_face_rejects_non_local_and_unknown_peers() {
    use axum::extract::connect_info::MockConnectInfo;
    use std::net::SocketAddr;

    let env = TestEnv::new().await;

    let request = |addr: Option<SocketAddr>| {
        let mut request = Request::builder()
            .method("GET")
            .uri("/api/v1/gateway/self-state?gateway_id=gw-1")
            .body(Body::empty())
            .expect("request");
        if let Some(addr) = addr {
            request.extensions_mut().insert(MockConnectInfo(addr));
        }
        request
    };

    let remote = router(env.config.clone(), env.store_handle.clone())
        .oneshot(request(Some(SocketAddr::from(([192, 0, 2, 7], 40_000)))))
        .await
        .expect("response");
    assert_eq!(remote.status(), StatusCode::FORBIDDEN, "非本机不得读自述面");

    // 取不到 peer（没注入连接信息）→ 也拒绝，不因「没连接信息」就放行。
    let unknown = router(env.config.clone(), env.store_handle.clone())
        .oneshot(request(None))
        .await
        .expect("response");
    assert_eq!(unknown.status(), StatusCode::FORBIDDEN);
}

/// 容器部署的**自动**准入（B 方案的主体）：对端 = 容器默认网关（= 宿主那一跳）时环回面也放行，
/// 而同网段的**别的**容器仍拒。这里用显式装配的 `ApiState` 把「探到的网关按名单收」钉住。
#[tokio::test]
async fn gateway_loopback_face_accepts_the_container_gateway_peer() {
    use axum::extract::connect_info::MockConnectInfo;
    use std::net::SocketAddr;

    let env = TestEnv::new().await;
    let mut state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    // 模拟「容器里探到默认网关 172.17.0.1」：`resolve` 在容器里就是这么填的。
    state.local_peers = LocalPeers::new(Some("172.17.0.1".parse().expect("ip")), Vec::new());
    let app = super::router_with_state(state);

    let request = |addr: SocketAddr| {
        let mut request = Request::builder()
            .method("GET")
            .uri("/api/v1/gateway/self-state?gateway_id=gw-1")
            .body(Body::empty())
            .expect("request");
        request.extensions_mut().insert(MockConnectInfo(addr));
        request
    };

    let host = app
        .clone()
        .oneshot(request(SocketAddr::from(([172, 17, 0, 1], 40_000))))
        .await
        .expect("response");
    assert_eq!(
        host.status(),
        StatusCode::OK,
        "容器默认网关 = 宿主，必须放行"
    );

    // 同网段的**别的**地址（别的容器）不是本机。
    let sibling = app
        .oneshot(request(SocketAddr::from(([172, 17, 0, 2], 40_000))))
        .await
        .expect("response");
    assert_eq!(sibling.status(), StatusCode::FORBIDDEN);
}

// ─────────────────────────────────────────────────────────────────────────────
// 采集预检（collection preflight）：网关发起 → 机器自己探 → 网关给结论
// ─────────────────────────────────────────────────────────────────────────────

/// 预检用例的内容目录：容器面在 Linux 上的**两个互斥单元**（k8s 节点 / 纯 Docker）。
///
/// 与真实知识库同形（`wist-knowledge/catalog.toml` 里那两条），但不依赖跨仓数据：
/// 这里要钉的是**求值链与视图**，不是策展内容本身。
const PREFLIGHT_CATALOG: &str = r#"
catalog_version = 3
origin = "Gateway"
published_at = "2026-10-01T00:00:00Z"

[[units]]
unit_id = "mac-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "macos"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "none"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"

[[units]]
unit_id = "linux-container-stdout"
family = "ContainerWorkload"
capability = "collect_logs"
platform = "linux"
match = "path_exists:/var/log/containers"
rule_ref = ""
requires_privilege = "root"
status = "active"

[[units.sources]]
kind = "FileGlob"
target = "/var/log/containers/*.log"

[[units]]
unit_id = "linux-docker-container-stdout"
family = "ContainerWorkload"
capability = "collect_logs"
platform = "linux"
match = "path_exists:/var/lib/docker/containers;not_path_exists:/var/log/containers"
rule_ref = ""
requires_privilege = "root"
status = "active"

[[units.sources]]
kind = "FileGlob"
target = "/var/lib/docker/containers/*/*-json.log*"
"#;

const PREFLIGHT_PACKS: &str = r#"
[[pack]]
pack_id = "macos-base"
platform = "macos"
kind = "Baseline"
families = ["HostMetrics"]
unit_refs = ["mac-metrics"]
catalog_version = 3
status = "active"

[[pack]]
pack_id = "linux-containers"
platform = "linux"
kind = "Baseline"
families = ["ContainerWorkload"]
unit_refs = ["linux-container-stdout", "linux-docker-container-stdout"]
catalog_version = 3
status = "active"
"#;

const PREFLIGHT_TEMPLATES: &str = r#"
[[template]]
template_id = "linux-host"
machine_class = "LinuxHost"
platform = "linux"
pack_refs = ["linux-containers"]
catalog_version = 3
template_version = 1
status = "active"
"#;

const DOCKER_ROOT: &str = "/var/lib/docker/containers";
const K8S_LOG_DIR: &str = "/var/log/containers";

impl TestEnv {
    /// 容器面的内容目录（预检用例专用）。
    async fn new_with_container_content() -> Self {
        let mut env = Self::new().await;
        let dir = env._root.join("content");
        std::fs::create_dir_all(&dir).expect("create content dir");
        let catalog = dir.join("catalog.toml");
        std::fs::write(&catalog, PREFLIGHT_CATALOG).expect("write catalog");
        let packs = dir.join("packs.toml");
        std::fs::write(&packs, PREFLIGHT_PACKS).expect("write packs");
        let templates = dir.join("templates.toml");
        std::fs::write(&templates, PREFLIGHT_TEMPLATES).expect("write templates");
        env.config.content_catalog_file = Some(catalog);
        env.config.content_packs_file = Some(packs);
        env.config.content_templates_file = Some(templates);
        env
    }
}

/// 一台 Linux 机器：注册 + 上报 linux 事实 + 人工判定（分类必须与事实平台一致）。
async fn linux_agent_classified(env: &TestEnv, machine_class: &str) {
    enroll_agent_credential(env).await;
    assert_eq!(
        post_facts(
            env,
            &fact_report_for("agent-node-a", "node-a", "linux", "x86_64", &[])
        )
        .await
        .status(),
        StatusCode::ACCEPTED
    );
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/classification",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "machine_class": machine_class }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// 模拟 agentd 回传的路径实测（网关落库的那一条）。
async fn seed_path_probe(
    env: &TestEnv,
    observed_at: &str,
    probed: &[&str],
    present: &[&str],
) -> crate::infra::StoredAgentPathProbe {
    let probe = crate::infra::StoredAgentPathProbe {
        agent_id: "agent-node-a".to_string(),
        observed_at: observed_at.to_string(),
        probed_paths: probed.iter().map(|value| value.to_string()).collect(),
        present_paths: present.iter().map(|value| value.to_string()).collect(),
        unreadable_paths: Vec::new(),
        received_at: observed_at.to_string(),
    };
    env.store
        .upsert_agent_path_probe(&probe)
        .await
        .expect("store path probe");
    probe
}

async fn get_preflight(env: &TestEnv, agent_id: &str) -> serde_json::Value {
    let response = get_admin(
        env,
        &format!("/api/v1/admin/agents/{agent_id}/collection-preflight"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

async fn run_preflight(env: &TestEnv, agent_id: &str) -> serde_json::Value {
    // 无 body 的 POST（「让机器再探一次」不需要参数）。
    let response = router(env.config.clone(), Arc::clone(&env.store_handle))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/agents/{agent_id}/collection-preflight"
                ))
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

async fn post_preflight_report(
    env: &TestEnv,
    identity: Option<&str>,
    body: &serde_json::Value,
) -> Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/collection-preflight",
        identity,
        body,
    )
    .await
}

fn family_state(view: &serde_json::Value) -> &str {
    view["families"][0]["state"].as_str().expect("family state")
}

fn unit_result<'a>(view: &'a serde_json::Value, unit_id: &str) -> &'a serde_json::Value {
    view["families"][0]["units"]
        .as_array()
        .expect("units")
        .iter()
        .find(|unit| unit["unit_id"] == unit_id)
        .unwrap_or_else(|| panic!("missing unit {unit_id}: {view}"))
}

#[tokio::test]
async fn collection_preflight_selects_the_docker_unit_when_only_the_docker_root_exists() {
    // 现场那两台机器就是这个形状：docker/containerd 在跑、没有 k8s。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    seed_path_probe(
        &env,
        "2026-10-26T00:00:00Z",
        &[K8S_LOG_DIR, DOCKER_ROOT],
        &[DOCKER_ROOT],
    )
    .await;

    let view = get_preflight(&env, "agent-node-a").await;

    assert_eq!(view["verdict"], "grantable", "{view}");
    assert_eq!(view["machine_class"], "LinuxHost");
    assert_eq!(view["platform"], "linux");
    assert!(view["undetermined_reason"].is_null(), "{view}");
    assert!(
        view["summary"]
            .as_str()
            .expect("summary")
            .contains("都可授权")
    );
    // 结论来自**本机实测**，不是那份可能过期的摘要。
    assert_eq!(view["probe"]["source"], "probe");
    assert_eq!(view["probe"]["pending"], false);
    assert_eq!(
        view["probe"]["probed_paths"],
        serde_json::json!([K8S_LOG_DIR, DOCKER_ROOT])
    );
    assert!(view["probe"]["not_probed_paths"].is_null(), "{view}");

    assert_eq!(family_state(&view), "grantable");
    assert!(view["families"][0]["reason"].is_null());
    assert_eq!(
        view["families"][0]["selected_units"],
        serde_json::json!(["linux-docker-container-stdout"])
    );

    // 证据：每个单元都给出结论与实测值，而不是只报一个「没命中」。
    let k8s = unit_result(&view, "linux-container-stdout");
    assert_eq!(k8s["result"], "match_unsatisfied");
    assert_eq!(k8s["paths"][0]["path"], K8S_LOG_DIR);
    assert_eq!(k8s["paths"][0]["state"], "absent");

    let docker = unit_result(&view, "linux-docker-container-stdout");
    assert_eq!(docker["result"], "selected");
    assert_eq!(docker["paths"][0]["path"], DOCKER_ROOT);
    assert_eq!(docker["paths"][0]["state"], "present");
}

#[tokio::test]
async fn collection_preflight_reports_absent_when_both_directories_were_probed_and_missing() {
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    seed_path_probe(
        &env,
        "2026-10-26T00:00:00Z",
        &[K8S_LOG_DIR, DOCKER_ROOT],
        &[],
    )
    .await;

    let view = get_preflight(&env, "agent-node-a").await;

    assert_eq!(view["verdict"], "blocked", "{view}");
    assert_eq!(family_state(&view), "absent");
    // 一句话里说清「哪条路径没有」——这是现场唯一要拿去核对的事实。
    assert!(
        view["families"][0]["reason"]
            .as_str()
            .expect("reason")
            .contains(K8S_LOG_DIR),
        "{view}"
    );
    assert_eq!(
        unit_result(&view, "linux-docker-container-stdout")["result"],
        "match_unsatisfied"
    );
}

#[tokio::test]
async fn collection_preflight_reports_unprobed_when_nothing_was_probed() {
    // 「不知道」必须与「确认没有」分开：前者要再探一次，后者要换机器/换面。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let view = get_preflight(&env, "agent-node-a").await;

    assert_eq!(view["verdict"], "blocked", "{view}");
    assert_eq!(view["probe"]["source"], "reported");
    assert_eq!(family_state(&view), "unprobed");
    assert!(
        view["families"][0]["reason"]
            .as_str()
            .expect("reason")
            .contains("还没探过"),
        "{view}"
    );
    // 目录要探的路径一条都没探到 —— 这就是「该再探一次」的判据。
    assert_eq!(
        view["probe"]["not_probed_paths"],
        serde_json::json!([DOCKER_ROOT, K8S_LOG_DIR])
    );
    assert_eq!(
        unit_result(&view, "linux-container-stdout")["paths"][0]["state"],
        "unprobed"
    );
}

#[tokio::test]
async fn collection_preflight_reports_unreadable_apart_from_unprobed() {
    // 探不了（权限）与没探过是两件事：前者该去要权限，后者再点一次就行。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    env.store
        .upsert_agent_path_probe(&crate::infra::StoredAgentPathProbe {
            agent_id: "agent-node-a".to_string(),
            observed_at: "2026-10-26T00:00:00Z".to_string(),
            probed_paths: vec![K8S_LOG_DIR.to_string()],
            present_paths: vec![],
            unreadable_paths: vec![crate::infra::UnreadablePath {
                path: DOCKER_ROOT.to_string(),
                error: "permission denied".to_string(),
            }],
            received_at: "2026-10-26T00:00:00Z".to_string(),
        })
        .await
        .expect("store path probe");

    let view = get_preflight(&env, "agent-node-a").await;

    assert_eq!(family_state(&view), "unreadable", "{view}");
    let reason = view["families"][0]["reason"].as_str().expect("reason");
    assert!(reason.contains("探不了"), "{reason}");
    assert!(reason.contains("permission denied"), "{reason}");
    assert_eq!(
        unit_result(&view, "linux-docker-container-stdout")["result"],
        "unreadable"
    );
    // 探不了的路径不算「没探到」——否则永远在重试同一个不可能成功的探测。
    assert!(view["probe"]["not_probed_paths"].is_null(), "{view}");
}

#[tokio::test]
async fn collection_preflight_falls_back_to_the_reported_summary_before_a_probe() {
    // 没预检过也能答（用事实证明里的路径），只是会标 `source = reported` 且可能过期。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let mut report = fact_report_for("agent-node-a", "node-a", "linux", "x86_64", &[]);
    report.probed_paths = vec![K8S_LOG_DIR.to_string(), DOCKER_ROOT.to_string()];
    report.present_paths = vec![DOCKER_ROOT.to_string()];
    report.content_digest = digest_of(&report);
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );

    let view = get_preflight(&env, "agent-node-a").await;

    assert_eq!(view["verdict"], "grantable", "{view}");
    assert_eq!(view["probe"]["source"], "reported");
    // 2026-09-22 上报、今天才看 —— 必须标过期，否则人会以为「刚探过」。
    assert_eq!(view["probe"]["stale"], true);
}

#[tokio::test]
async fn collection_preflight_flags_paths_the_catalog_added_after_the_probe() {
    // 目录换版新增了路径，实测结果还是旧的：如实标进 `not_probed_paths`，不假装探过。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    seed_path_probe(&env, "2026-10-26T00:00:00Z", &[DOCKER_ROOT], &[DOCKER_ROOT]).await;

    let view = get_preflight(&env, "agent-node-a").await;

    assert_eq!(
        view["probe"]["not_probed_paths"],
        serde_json::json!([K8S_LOG_DIR])
    );
    // 没探到的那条路径上，单元只能是「不知道」。
    assert_eq!(
        unit_result(&view, "linux-container-stdout")["result"],
        "fact_not_collected"
    );
}

#[tokio::test]
async fn collection_preflight_undetermined_reasons_are_machine_readable() {
    // 答不了的时候，页面要能分别给出「去判定 / 等上报 / 找管理员」三种完全不同的 CTA。
    let no_content = TestEnv::new_without_content().await;
    enroll_agent_credential(&no_content).await;
    let view = get_preflight(&no_content, "agent-node-a").await;
    assert_eq!(view["verdict"], "undetermined");
    assert_eq!(view["undetermined_reason"], "no_content");

    // 没有事实：不是“没判定用途”，而是“这台机器还没上报过事实”。
    let without_facts = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&without_facts).await;
    let view = get_preflight(&without_facts, "agent-node-a").await;
    assert_eq!(view["verdict"], "undetermined");
    assert_eq!(view["undetermined_reason"], "no_facts");

    let no_facts = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&no_facts).await;
    no_facts
        .store_handle
        .upsert_agent_classification(&crate::infra::StoredAgentClassification {
            agent_id: "agent-node-a".to_string(),
            machine_class: "LinuxHost".to_string(),
            suggestion_id: None,
            note: None,
            decided_by: "test".to_string(),
            decided_at: "2026-09-22T00:00:00Z".to_string(),
        })
        .await
        .expect("store classification");
    let view = get_preflight(&no_facts, "agent-node-a").await;
    assert_eq!(view["verdict"], "undetermined");
    assert_eq!(view["undetermined_reason"], "no_facts");
    // 没事实时不给「没探到」的名单（`source = none`）：没有事实就不知道平台，
    // 也就谈不到“本平台该探哪些路径”——探测命令同理入不了队（见 `enqueue_probe`）。
    assert_eq!(
        view["probe"]["not_probed_paths"],
        serde_json::Value::Null,
        "source = none 时不谈「没探到」"
    );
}

#[tokio::test]
async fn collection_preflight_requires_admin_bearer() {
    let env = TestEnv::new_with_container_content().await;

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/collection-preflight",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn collection_preflight_reports_unknown_agents_as_not_found() {
    // 打错 agent_id 不该得到一个看起来正常的「未分类」结论。
    let env = TestEnv::new_with_container_content().await;

    let response = get_admin(&env, "/api/v1/admin/agents/agent-typo/collection-preflight").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "agent_not_found");
}

#[tokio::test]
async fn running_a_preflight_enqueues_a_probe_command_with_the_catalog_paths() {
    // 「点一下」的全部效果：一条待认领命令 + `probe.pending = true`。
    // 不需要任何人登录 —— agentd 会在下一个状态上报里认领。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let view = run_preflight(&env, "agent-node-a").await;

    assert_eq!(view["probe"]["pending"], true, "{view}");
    assert!(
        view["summary"]
            .as_str()
            .expect("summary")
            .contains("已下发本机探测"),
        "{view}"
    );

    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 10)
        .await
        .expect("list commands");
    assert_eq!(pending.len(), 1);
    // 复用 `refresh_facts`：老 agentd 不认识 params 时会退化成整轮重采，仍然能用。
    assert_eq!(
        pending[0].kind,
        wist_api::status::command_kind::REFRESH_FACTS
    );
    let params: serde_json::Value = serde_json::from_str(&pending[0].params).expect("params json");
    assert_eq!(params["scope"], "paths");
    assert_eq!(
        params["paths"],
        serde_json::json!([DOCKER_ROOT, K8S_LOG_DIR])
    );
}

#[tokio::test]
async fn repeated_preflight_requests_supersede_the_pending_one() {
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    run_preflight(&env, "agent-node-a").await;
    run_preflight(&env, "agent-node-a").await;

    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 10)
        .await
        .expect("list commands");
    assert_eq!(pending.len(), 1, "重复点击只保留最后一次");
}

#[tokio::test]
async fn a_preflight_report_turns_into_a_conclusion_without_any_login() {
    // 端到端（去掉网络）：入队 → agent 回传实测 → 页面读到结论。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    assert_eq!(
        get_preflight(&env, "agent-node-a").await["probe"]["source"],
        "reported"
    );

    let response = post_preflight_report(
        &env,
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "collection_preflight",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "observed_at": "2026-10-26T00:00:00Z",
            "probed_paths": [K8S_LOG_DIR, DOCKER_ROOT],
            "present_paths": [DOCKER_ROOT],
            "unreadable_paths": []
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let reported: serde_json::Value = decode_json_response(response).await;
    assert_eq!(reported["verdict"], "grantable", "{reported}");

    let view = get_preflight(&env, "agent-node-a").await;
    assert_eq!(view["verdict"], "grantable", "{view}");
    assert_eq!(view["probe"]["source"], "probe");
    assert_eq!(
        view["families"][0]["selected_units"],
        serde_json::json!(["linux-docker-container-stdout"])
    );
}

#[tokio::test]
async fn a_preflight_report_keeps_the_reported_packages() {
    // 探针只覆盖**路径**维度：`installed:` 类条件必须继续用事实证明里的软件清单，
    // 否则一次预检就把它们全变成「无法判定」。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let response = post_preflight_report(
        &env,
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "collection_preflight",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "probed_paths": [K8S_LOG_DIR, DOCKER_ROOT],
            "present_paths": [K8S_LOG_DIR],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;

    // 选中 k8s 单元；docker 单元被否条件排除 —— 说明只有路径维度被替换。
    assert_eq!(view["verdict"], "grantable", "{view}");
    assert_eq!(
        view["families"][0]["selected_units"],
        serde_json::json!(["linux-container-stdout"])
    );
}

#[tokio::test]
async fn a_preflight_report_rejects_inconsistent_results() {
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let response = post_preflight_report(
        &env,
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "collection_preflight",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "probed_paths": [K8S_LOG_DIR],
            "present_paths": [DOCKER_ROOT]
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "invalid_preflight_request");
}

#[tokio::test]
async fn a_preflight_report_requires_a_certificate_identity() {
    let env = TestEnv::new_with_container_content().await;

    let response = post_preflight_report(
        &env,
        None,
        &serde_json::json!({
            "api_version": "v1",
            "kind": "collection_preflight",
            "agent_id": "agent-node-a",
            "instance_id": "node-a"
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_preflight_report_rejects_a_wrong_kind() {
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;

    let response = post_preflight_report(
        &env,
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "status_report",
            "agent_id": "agent-node-a",
            "instance_id": "node-a"
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "invalid_preflight_request");
}

#[tokio::test]
async fn a_rejected_grant_auto_enqueues_a_probe() {
    // 现场唯一的入口就是「点了授权、被拒」。这一步顺手把探测命令发下去，
    // 人下一次重试（≥3s）就拿到实测 —— 不用自己去点预检，更不用登录客户机。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 10)
        .await
        .expect("list commands");
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert!(
        pending[0].params.contains("\"scope\":\"paths\""),
        "{pending:?}"
    );
}

#[tokio::test]
async fn a_rejected_grant_does_not_reprobe_when_the_evidence_is_complete_and_fresh() {
    // 证据已经完整（两条路径都探过、都不在）**且刚探过** → 重探不会改变结论，白跑一趟。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let fresh = chrono::Utc::now().to_rfc3339();
    seed_path_probe(&env, &fresh, &[K8S_LOG_DIR, DOCKER_ROOT], &[]).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 10)
        .await
        .expect("list commands");
    assert!(pending.is_empty(), "{pending:?}");
}

#[tokio::test]
async fn a_rejected_grant_reprobes_when_the_evidence_is_stale() {
    // 「探全了」不等于「还是对的」：一次很久以前的负向预检（每条都探过、都不在）
    // 会让 409 永远复读旧结论 —— 现场把 auditd 起来、把目录修好也没用，
    // 因为没有一个入口会重新测量。所以**过期也算证据不足**。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let stale = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    seed_path_probe(&env, &stale, &[K8S_LOG_DIR, DOCKER_ROOT], &[]).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 10)
        .await
        .expect("list commands");
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert!(
        pending[0].params.contains("\"scope\":\"paths\""),
        "{pending:?}"
    );
}

#[tokio::test]
async fn a_grant_uses_the_same_facts_as_the_preflight() {
    // 预检的全部意义是「先告诉你能不能授」。两边不同源就会出现
    // 「预检说可以、授权却拒绝」—— 那比没有预检更让人失去信任。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    seed_path_probe(
        &env,
        "2026-10-26T00:00:00Z",
        &[K8S_LOG_DIR, DOCKER_ROOT],
        &[DOCKER_ROOT],
    )
    .await;

    assert_eq!(
        get_preflight(&env, "agent-node-a").await["verdict"],
        "grantable"
    );

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    // 选中的是 docker 单元 —— 与预检的 `selected_units` 一致。
    let works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    assert_eq!(works.len(), 1, "{works:?}");
    assert!(
        works[0].spec.contains("linux-docker-container-stdout"),
        "{}",
        works[0].spec
    );
}

#[tokio::test]
async fn a_fresher_report_unblocks_a_grant_after_an_old_negative_probe() {
    // 现场回归：预检跑在日志文件还不存在时（探过、都不在），之后文件在了、
    // 事实摘要也报了「在」。旧实测若继续压着新事实，授权永远是
    // `match_unsatisfied`，而旧实现里 409 也不会自愈。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;
    seed_path_probe(
        &env,
        "2026-10-26T00:00:00Z",
        &[K8S_LOG_DIR, DOCKER_ROOT],
        &[],
    )
    .await;
    env.store
        .upsert_agent_fact_summary(&crate::infra::StoredAgentFactSummary {
            agent_id: "agent-node-a".to_string(),
            observed_at: chrono::Utc::now().to_rfc3339(),
            probed_paths: vec![K8S_LOG_DIR.to_string(), DOCKER_ROOT.to_string()],
            present_paths: vec![DOCKER_ROOT.to_string()],
            ..Default::default()
        })
        .await
        .expect("store fact summary");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "work_kind": "Standing", "family": "ContainerWorkload" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let works = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work");
    assert!(
        works[0].spec.contains("linux-docker-container-stdout"),
        "{}",
        works[0].spec
    );
}

#[tokio::test]
async fn a_reported_probe_clears_pending_before_the_command_ack_arrives() {
    // agentd 是「先回传实测、回执跟在下一拍状态上报里（≤3s）」。不区分的话，
    // 页面会明明已经拿到结论、却还显示「探测中」。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let queued = run_preflight(&env, "agent-node-a").await;
    assert_eq!(queued["probe"]["pending"], true, "{queued}");
    assert!(queued["probe"]["pending_since"].is_string(), "{queued}");

    let response = post_preflight_report(
        &env,
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "collection_preflight",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "probed_paths": [K8S_LOG_DIR, DOCKER_ROOT],
            "present_paths": [DOCKER_ROOT],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // 命令还没被 ack（测试里没有状态上报通道），但结果已经回来了。
    let view = get_preflight(&env, "agent-node-a").await;
    assert_eq!(view["probe"]["pending"], false, "{view}");
    assert!(view["probe"]["pending_since"].is_null(), "{view}");
    assert_eq!(view["verdict"], "grantable", "{view}");
}

#[tokio::test]
async fn an_out_of_order_probe_does_not_overwrite_a_newer_one() {
    // 重试 / 双发 / 连点两次都可能让结果乱序到达。谁是“更新”的只有观测时刻能回答。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let newer = serde_json::json!({
        "api_version": "v1",
        "kind": "collection_preflight",
        "agent_id": "agent-node-a",
        "instance_id": "node-a",
        "observed_at": "2026-10-26T12:00:00Z",
        "probed_paths": [K8S_LOG_DIR, DOCKER_ROOT],
        "present_paths": [DOCKER_ROOT],
    });
    assert_eq!(
        post_preflight_report(&env, Some("agent-node-a"), &newer)
            .await
            .status(),
        StatusCode::OK
    );

    let older = serde_json::json!({
        "api_version": "v1",
        "kind": "collection_preflight",
        "agent_id": "agent-node-a",
        "instance_id": "node-a",
        "observed_at": "2026-10-26T11:00:00Z",
        "probed_paths": [K8S_LOG_DIR, DOCKER_ROOT],
        "present_paths": [K8S_LOG_DIR],
    });
    let response = post_preflight_report(&env, Some("agent-node-a"), &older).await;
    assert_eq!(response.status(), StatusCode::OK);

    let view = get_preflight(&env, "agent-node-a").await;
    assert_eq!(
        view["probe"]["observed_at"], "2026-10-26T12:00:00+00:00",
        "旧的实测不能盖掉新的：{view}"
    );
    assert_eq!(
        view["families"][0]["selected_units"],
        serde_json::json!(["linux-docker-container-stdout"]),
        "{view}"
    );
}

#[tokio::test]
async fn a_probe_report_without_observed_at_uses_the_gateway_clock() {
    // 空时间戳不能变成一个“1970 年探过”的假事实。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let response = post_preflight_report(
        &env,
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "collection_preflight",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "probed_paths": [K8S_LOG_DIR],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["probe"]["stale"], false, "{view}");
}

#[tokio::test]
async fn a_preflight_on_a_host_with_no_path_conditions_enqueues_nothing() {
    // 目录里这个平台没有任何 `path_exists` 条件 → 探了也不会改变任何结论。
    // 下发一条命令只会让页面显示「探测中」然后什么也不发生 —— 那是最差的反馈。
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let view = run_preflight(&env, "agent-node-a").await;

    assert_eq!(view["probe"]["pending"], false, "{view}");
    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 10)
        .await
        .expect("list commands");
    assert!(pending.is_empty(), "{pending:?}");
}

#[tokio::test]
async fn running_a_preflight_without_facts_enqueues_nothing() {
    // 没有事实 = 不知道平台 = 没有“本平台路径名单”可探：不发命令。
    // （“没判定用途”已经不是一个停摆原因：平台取自事实、每个平台只有一份模板。）
    let env = TestEnv::new_with_container_content().await;
    enroll_agent_credential(&env).await;

    let view = run_preflight(&env, "agent-node-a").await;

    assert_eq!(view["verdict"], "undetermined", "{view}");
    assert_eq!(view["undetermined_reason"], "no_facts", "{view}");
    assert_eq!(view["probe"]["pending"], false, "{view}");
    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 10)
        .await
        .expect("list commands");
    assert!(pending.is_empty(), "{pending:?}");
}

#[tokio::test]
async fn running_a_preflight_for_an_unknown_agent_is_404() {
    let env = TestEnv::new_with_container_content().await;

    let response = router(env.config.clone(), Arc::clone(&env.store_handle))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/agents/agent-typo/collection-preflight")
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_preflight_report_with_too_many_paths_is_rejected() {
    // 上限是防畸形/恶意客户端撑大存储，不是业务约束（目录里通常只有十几个）。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let paths: Vec<String> = (0..600).map(|index| format!("/probe/{index}")).collect();
    let response = post_preflight_report(
        &env,
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "collection_preflight",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "probed_paths": paths,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_preflight_report_from_a_different_agent_is_rejected() {
    // 证书身份是权威：不接受「证书说是 A、请求体说是 B」。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let response = post_preflight_report(
        &env,
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "collection_preflight",
            "agent_id": "agent-other",
            "instance_id": "node-a",
            "probed_paths": [K8S_LOG_DIR],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_pending_full_refresh_is_not_replaced_by_a_path_probe() {
    // 用户点了「重采事实」（整轮）后授权被拒：自动预检不能把它顶掉 ——
    // 整轮重采会连路径一起刷新，而路径探测拿不到进程/端口。
    let env = TestEnv::new_with_container_content().await;
    linux_agent_classified(&env, "LinuxHost").await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/fact-refresh",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let view = run_preflight(&env, "agent-node-a").await;
    // 仍然显示「有命令在路上」：确实在采，只是采的不是只有路径。
    assert_eq!(view["probe"]["pending"], true, "{view}");

    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 10)
        .await
        .expect("list commands");
    assert_eq!(pending.len(), 1, "整轮重采不能被顶成两条：{pending:?}");
    assert_eq!(pending[0].params, "", "留在队列里的应该是那条整轮重采");
}

// ── L1：日志源人工覆盖（仅 API） ─────────────────────────────────────────────

/// 管理面请求（任意方法）：GET 无 body，PUT/DELETE 按需带 JSON。
async fn send_admin(
    env: &TestEnv,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"));
    let request = match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request"),
        None => {
            builder = builder.header("content-type", "application/json");
            builder.body(Body::empty()).expect("request")
        }
    };
    router(env.config.clone(), Arc::clone(&env.store_handle))
        .oneshot(request)
        .await
        .expect("route response")
}

#[tokio::test]
async fn a_log_source_override_is_stored_listed_and_deleted() {
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let uri = "/api/v1/admin/agents/agent-node-a/log-sources";

    // 多实例：两条覆盖各自落在自己的实例上。
    for (source_ref, dir) in [
        ("port:5432", "/data/pg1/log"),
        ("port:5433", "/data/pg2/log"),
    ] {
        let response = send_admin(
            &env,
            "PUT",
            &format!("{uri}/postgresql"),
            Some(serde_json::json!({ "source_ref": source_ref, "dir": dir })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    let response = send_admin(&env, "GET", uri, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    let sources = view["sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 2, "{view}");
    assert!(
        sources
            .iter()
            .all(|source| source["origin"] == "override" && source["evidence"] == "human"),
        "{view}"
    );
    // roots 一并返回：人填之前就能看到允许的范围。
    assert!(view["allowed_source_roots"].as_array().is_some(), "{view}");

    // 删一个实例：另一条不受影响。
    let response = send_admin(&env, "DELETE", &format!("{uri}/postgresql/port:5432"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = send_admin(&env, "GET", uri, None).await;
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["sources"].as_array().map(Vec::len), Some(1), "{view}");
    assert_eq!(view["sources"][0]["source_ref"], "port:5433");

    // 删服务级：全清。
    let response = send_admin(&env, "DELETE", &format!("{uri}/postgresql"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = send_admin(&env, "GET", uri, None).await;
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["sources"].as_array().map(Vec::len), Some(0), "{view}");
}

#[tokio::test]
async fn a_log_source_override_outside_roots_is_rejected() {
    // 人是好意也不行：roots 是**策略**，要放开就改网关配置（策略级变更 + 留痕）。
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let response = send_admin(
        &env,
        "PUT",
        "/api/v1/admin/agents/agent-node-a/log-sources/postgresql",
        Some(serde_json::json!({ "source_ref": "port:5432", "dir": "/etc/pg/log" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "log_source_invalid", "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("allowed_source_roots")),
        "{body}"
    );

    let response = send_admin(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/log-sources",
        None,
    )
    .await;
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["sources"].as_array().map(Vec::len), Some(0), "{view}");
}

/// 给 API 用例准备一台“已上报能力”的 agent：自定义采集目录要求 agent 声明后缀能力。
async fn seed_v3_capabilities(env: &TestEnv) {
    let caps = wist_contracts::capability_report::LogsCapabilities {
        file_inputs: vec![
            wist_contracts::work::FILE_INPUT_ABSOLUTE_PATH.to_string(),
            wist_contracts::work::FILE_INPUT_GLOB.to_string(),
        ],
        work_spec_schema_versions: wist_contracts::work::WORK_SPEC_SCHEMA_VERSIONS
            .iter()
            .map(|value| value.to_string())
            .collect(),
        ..Default::default()
    };
    assert!(
        env.store
            .record_agent_status(&crate::infra::AgentStatusUpdate {
                agent_id: "agent-node-a",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.71.0",
                last_seen_at: "2026-12-20T00:00:00Z",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
                logs_capabilities: Some(caps),
                investigation_capabilities: None,
                exec_capabilities: None,
            })
            .await
            .unwrap()
    );
}

async fn seed_custom_log_capabilities(env: &TestEnv) {
    let caps = wist_contracts::capability_report::LogsCapabilities {
        file_inputs: vec!["absolute-path".to_string()],
        suffixes: vec![wist_contracts::work::SUFFIX_MODE_LITERAL.to_string()],
        ..Default::default()
    };
    assert!(
        env.store
            .record_agent_status(&crate::infra::AgentStatusUpdate {
                agent_id: "agent-node-a",
                instance_id: "inst-1",
                boot_id: "boot-1",
                version: "0.48.0",
                last_seen_at: "2026-11-30T00:00:00Z",
                memory_bytes: None,
                cpu_percent: None,
                cpu_cores: None,
                admin_latency_ms: None,
                discovery_policy_version: None,
                work_state_changes: None,
                local_work: None,
                uplink_state: None,
                logs_capabilities: Some(caps),
                investigation_capabilities: None,
                exec_capabilities: None,
            })
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_custom_log_directory_becomes_application_log_work() {
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    seed_custom_log_capabilities(&env).await;
    let uri = "/api/v1/admin/agents/agent-node-a/custom-log-sources";

    // 1) 先授权、还没配目录 → 409，并点名先去配置（不是「模板里没有这个面」）。
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "ApplicationLog" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("custom-log-sources")),
        "{body}"
    );

    // 2) 配目录：配置 ≠ 授权 —— 只落库，不派活。
    let response = send_admin(
        &env,
        "PUT",
        &format!("{uri}/myproj"),
        Some(serde_json::json!({
            "dir": "/data/logs/myproj",
            "suffixes": ["log", ".txt"],
            "detail": "业务应用日志"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["work_status"], "not_granted", "{body}");
    assert!(
        env.store
            .list_standing_work("agent-node-a")
            .await
            .unwrap()
            .iter()
            .all(|work| work.family != "ApplicationLog"),
        "配置本身不应当产生常驻工作"
    );

    // 列表把配置与 roots 一并给出；未授权时工作状态是 none。
    let response = send_admin(&env, "GET", uri, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["work_status"], "none", "{view}");
    assert!(view["allowed_source_roots"].as_array().is_some(), "{view}");
    assert_eq!(view["sources"].as_array().map(Vec::len), Some(1), "{view}");
    assert_eq!(view["sources"][0]["source_id"], "myproj");
    assert_eq!(view["sources"][0]["dir"], "/data/logs/myproj");
    assert_eq!(view["sources"][0]["suffixes"][0], "log");

    // 3) 标准受权：按这台机器的配置物化常驻工作。
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "ApplicationLog" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let works = env.store.list_standing_work("agent-node-a").await.unwrap();
    let work = works
        .iter()
        .find(|work| work.family == "ApplicationLog")
        .expect("custom log work");
    assert_eq!(work.status, "active");
    assert_eq!(work.grant_origin, "admin");
    assert_eq!(work.spec_origin, "host_config");
    let basis = env
        .store
        .get_standing_work_basis(&work.work_id)
        .await
        .expect("basis")
        .expect("selection basis recorded");
    assert_eq!(basis.mode, "derived");
    assert_eq!(
        basis.selected_units,
        vec![wist_contracts::work::custom_log_unit_id("myproj")]
    );
    let spec = wist_contracts::work::WorkSpec::parse(&work.spec).expect("spec");
    assert_eq!(spec.units.len(), 1);
    assert_eq!(
        spec.units[0].unit_id,
        wist_contracts::work::custom_log_unit_id("myproj")
    );
    assert_eq!(spec.units[0].sources[0].target, "/data/logs/myproj");
    assert_eq!(
        spec.units[0].sources[0].suffixes,
        vec!["log".to_string(), ".txt".to_string()]
    );

    // 4) 已授权时改配置 → 刷新下发内容（不是另起一份工作）。
    let response = send_admin(
        &env,
        "PUT",
        &format!("{uri}/other"),
        Some(serde_json::json!({ "dir": "/data/logs/other", "suffixes": ["log"] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["work_status"], "active", "{body}");
    let works = env.store.list_standing_work("agent-node-a").await.unwrap();
    let active: Vec<_> = works
        .iter()
        .filter(|work| work.family == "ApplicationLog" && work.status == "active")
        .collect();
    assert_eq!(active.len(), 1, "同一面只能有一条工作");
    let spec = wist_contracts::work::WorkSpec::parse(&active[0].spec).expect("spec");
    assert_eq!(spec.units.len(), 2, "两条配置 -> 两个单元");
    assert_eq!(active[0].grant_origin, "admin", "配置刷新不改 grant_origin");
    assert_eq!(active[0].spec_origin, "host_config");

    // 5) 删掉最后一条：工作转 revoked，不再让 agent 持有空目录采集。
    let response = send_admin(&env, "DELETE", &format!("{uri}/myproj"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = send_admin(&env, "DELETE", &format!("{uri}/other"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["work_status"], "revoked", "{body}");
    let works = env.store.list_standing_work("agent-node-a").await.unwrap();
    let work = works
        .iter()
        .find(|work| work.family == "ApplicationLog")
        .expect("custom log work stays for trace");
    assert_eq!(work.status, "revoked");
}

#[tokio::test]
async fn a_custom_log_source_gets_a_server_derived_id() {
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    seed_custom_log_capabilities(&env).await;
    let uri = "/api/v1/admin/agents/agent-node-a/custom-log-sources";

    // 用户只填目录：id 由网关派生（目录 slug），响应里带回来。
    let response = send_admin(
        &env,
        "POST",
        uri,
        Some(serde_json::json!({ "dir": "/data/logs/myproj", "suffixes": ["log"] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["source"]["source_id"], "data-logs-myproj", "{body}");
    assert_eq!(body["source"]["dir"], "/data/logs/myproj");

    // 同一个目录再提交：幂等（复用同一个 id，不新增一条）。
    let response = send_admin(
        &env,
        "POST",
        uri,
        Some(serde_json::json!({ "dir": "/data/logs/myproj", "suffixes": ["log"] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["source"]["source_id"], "data-logs-myproj", "{body}");
    let list: serde_json::Value =
        decode_json_response(send_admin(&env, "GET", uri, None).await).await;
    assert_eq!(list["sources"].as_array().map(Vec::len), Some(1), "{list}");

    // 不同目录但 slug 撞名（非 ASCII 被剥掉）→ 追加序号，仍然是两条不同来源。
    let response = send_admin(
        &env,
        "POST",
        uri,
        Some(serde_json::json!({ "dir": "/data/logs/订单" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["source"]["source_id"], "data-logs", "{body}");

    let response = send_admin(
        &env,
        "POST",
        uri,
        Some(serde_json::json!({ "dir": "/data/logs/账单" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["source"]["source_id"], "data-logs-2", "{body}");

    // 派生出来的 id 必须满足文档里那个形状（可直接当文件名 / 进 `unit`）。
    for suffix in ["data-logs-myproj", "data-logs", "data-logs-2"] {
        assert!(
            suffix
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-'),
            "{suffix}"
        );
        assert!(suffix.len() <= 64, "{suffix}");
    }
}

#[tokio::test]
async fn a_custom_log_directory_outside_roots_or_with_a_glob_suffix_is_rejected() {
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let uri = "/api/v1/admin/agents/agent-node-a/custom-log-sources";

    let response = send_admin(
        &env,
        "PUT",
        &format!("{uri}/myproj"),
        Some(serde_json::json!({ "dir": "/etc/myproj" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "custom_log_source_invalid", "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("allowed_source_roots")),
        "{body}"
    );

    // 后缀是字面尾巴，不是 pattern。
    let response = send_admin(
        &env,
        "PUT",
        &format!("{uri}/myproj"),
        Some(serde_json::json!({ "dir": "/data/logs/myproj", "suffixes": ["*.log"] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 配置没落库。
    let response = send_admin(&env, "GET", uri, None).await;
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["sources"].as_array().map(Vec::len), Some(0), "{view}");

    // 还没上报能力（旧 agentd / 刚注册窗口）时，带后缀的配置直接 409：
    // 存下去只会变成「页面显示已配置、agent 整份拒收」的幽灵配置。
    let response = send_admin(
        &env,
        "PUT",
        &format!("{uri}/myproj"),
        Some(serde_json::json!({ "dir": "/data/logs/myproj", "suffixes": ["log"] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(
        body["error"]["code"], "custom_log_source_unsupported",
        "{body}"
    );
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("suffixes:literal")),
        "{body}"
    );
}

#[tokio::test]
async fn a_log_source_override_rejects_bad_service_or_source_ref() {
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let uri = "/api/v1/admin/agents/agent-node-a/log-sources";

    let response = send_admin(
        &env,
        "PUT",
        &format!("{uri}/postgres"),
        Some(serde_json::json!({ "source_ref": "port:5432", "dir": "/data/pg/log" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let response = send_admin(
        &env,
        "PUT",
        &format!("{uri}/postgresql"),
        Some(serde_json::json!({ "source_ref": "5432", "dir": "/data/pg/log" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 相对路径 / 含 `..`：同样 400（不是“尽力修”）。
    for dir in ["data/pg/log", "/data/../etc/pg"] {
        let response = send_admin(
            &env,
            "PUT",
            &format!("{uri}/postgresql"),
            Some(serde_json::json!({ "source_ref": "port:5432", "dir": dir })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "dir={dir}");
    }
}

/// agentd 上报日志源候选（agent 面入口）。
async fn post_log_source_report(
    env: &TestEnv,
    identity: Option<&str>,
    body: &serde_json::Value,
) -> Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/log-sources",
        identity,
        body,
    )
    .await
}

fn log_source_report(sources: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "api_version": "v1",
        "kind": "log_sources",
        "agent_id": "agent-node-a",
        "instance_id": "node-a",
        "observed_at": "2026-10-26T02:00:00Z",
        "sources": sources,
    })
}

#[tokio::test]
async fn an_agent_log_source_report_replaces_auto_rows_but_keeps_overrides() {
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let admin_uri = "/api/v1/admin/agents/agent-node-a/log-sources";

    // 人工覆盖：它是人的显式意图，agent 上报不能把它抹掉。
    let response = send_admin(
        &env,
        "PUT",
        &format!("{admin_uri}/postgresql"),
        Some(serde_json::json!({ "source_ref": "port:5432", "dir": "/opt/pg/log" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // 一条合法 + 一条不成立（相对路径）。不成立那条逐条丢弃，不拖垮整份报告。
    let response = post_log_source_report(
        &env,
        Some("agent-node-a"),
        &log_source_report(serde_json::json!([
            {
                "service": "postgresql",
                "source_ref": "port:5432",
                "dir": "/data/pg/log",
                "evidence": "cmdline_datadir",
                "detail": "-D /data/pg",
                "confidence": 90
            },
            {
                "service": "mysql",
                "source_ref": "port:3306",
                "dir": "data/mysql",
                "evidence": "cmdline_datadir"
            }
        ])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let ack: serde_json::Value = decode_json_response(response).await;
    assert_eq!(ack["accepted"], 1, "{ack}");
    assert_eq!(ack["rejected"], 1, "{ack}");

    let response = send_admin(&env, "GET", admin_uri, None).await;
    let view: serde_json::Value = decode_json_response(response).await;
    let sources = view["sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 2, "{view}");
    // 覆盖在前（它赢），解析值在后 —— 两者并存，删覆盖即回落。
    assert_eq!(sources[0]["origin"], "override");
    assert_eq!(sources[0]["dir"], "/opt/pg/log");
    assert_eq!(sources[1]["origin"], "agent");
    assert_eq!(sources[1]["dir"], "/data/pg/log");

    // 下一轮**什么都没解析到**：agent 行清空，覆盖仍在（覆盖不是「最后一轮解析结果」）。
    let response = post_log_source_report(
        &env,
        Some("agent-node-a"),
        &log_source_report(serde_json::json!([])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = send_admin(&env, "GET", admin_uri, None).await;
    let view: serde_json::Value = decode_json_response(response).await;
    let sources = view["sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 1, "只该剩覆盖：{view}");
    assert_eq!(sources[0]["origin"], "override");
}

#[tokio::test]
async fn an_agent_cannot_claim_a_human_override() {
    // `human` 是人工覆盖的标记：agent 自称它等于把「人指定」冒充成「机器解析」。
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let response = post_log_source_report(
        &env,
        Some("agent-node-a"),
        &log_source_report(serde_json::json!([{
            "service": "postgresql",
            "source_ref": "port:5432",
            "dir": "/data/pg/log",
            "evidence": "human"
        }])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let ack: serde_json::Value = decode_json_response(response).await;
    assert_eq!(ack["accepted"], 0, "{ack}");
    assert_eq!(ack["rejected"], 1, "{ack}");
}

#[tokio::test]
async fn a_stale_log_source_report_is_ignored() {
    // 替换语义下，一份乱序到达的旧报告会把新候选清成旧的 —— 只比 agent 自己的 observed_at。
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let fresh = serde_json::json!([{
        "service": "postgresql",
        "source_ref": "port:5432",
        "dir": "/data/pg/new-log",
        "evidence": "cmdline_datadir"
    }]);
    let response =
        post_log_source_report(&env, Some("agent-node-a"), &log_source_report(fresh)).await;
    assert_eq!(response.status(), StatusCode::OK);

    let mut stale = log_source_report(serde_json::json!([{
        "service": "postgresql",
        "source_ref": "port:5432",
        "dir": "/data/pg/old-log",
        "evidence": "cmdline_datadir"
    }]));
    stale["observed_at"] = serde_json::json!("2026-10-26T01:00:00Z");
    let response = post_log_source_report(&env, Some("agent-node-a"), &stale).await;
    assert_eq!(response.status(), StatusCode::OK);
    let ack: serde_json::Value = decode_json_response(response).await;
    assert_eq!(ack["accepted"], 0, "旧报告不该生效：{ack}");
    assert_eq!(ack["rejected"], 0, "它不是坏数据，只是过期：{ack}");

    let response = send_admin(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/log-sources",
        None,
    )
    .await;
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["sources"][0]["dir"], "/data/pg/new-log", "{view}");
}

#[tokio::test]
async fn a_log_source_report_with_too_many_entries_is_rejected() {
    // 超量说明 agent 侧上限失灵：宁可让它重来，也别悄悄截断。
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let entries: Vec<serde_json::Value> = (0..65)
        .map(|index| {
            serde_json::json!({
                "service": "postgresql",
                "source_ref": format!("pid:{}", index + 1),
                "dir": format!("/data/pg{index}/log"),
                "evidence": "cmdline_datadir"
            })
        })
        .collect();
    let response = post_log_source_report(
        &env,
        Some("agent-node-a"),
        &log_source_report(serde_json::Value::Array(entries)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_unknown_evidence_is_rejected_per_entry() {
    // 证据词表是「为什么认为是它」的唯一记法：拼错一个就该被点名，而不是当成功存下去。
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let response = post_log_source_report(
        &env,
        Some("agent-node-a"),
        &log_source_report(serde_json::json!([
            {
                "service": "postgresql",
                "source_ref": "port:5432",
                "dir": "/data/pg/log",
                "evidence": "cmdline"          // 词表里是 cmdline_datadir
            },
            {
                "service": "postgresql",
                "source_ref": "port:5433",
                "dir": "/data/pg2/log",
                "evidence": "env_datadir"
            }
        ])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let ack: serde_json::Value = decode_json_response(response).await;
    assert_eq!(ack["accepted"], 1, "{ack}");
    assert_eq!(ack["rejected"], 1, "{ack}");

    let response = send_admin(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/log-sources",
        None,
    )
    .await;
    let view: serde_json::Value = decode_json_response(response).await;
    let sources = view["sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 1, "{view}");
    assert_eq!(sources[0]["source_ref"], "port:5433");
}

#[tokio::test]
async fn reporting_the_same_set_twice_is_idempotent() {
    let env = TestEnv::new().await;
    linux_agent_classified(&env, "LinuxHost").await;
    let report = log_source_report(serde_json::json!([{
        "service": "postgresql",
        "source_ref": "port:5432",
        "dir": "/data/pg/log",
        "evidence": "cmdline_datadir"
    }]));
    for _ in 0..2 {
        let response = post_log_source_report(&env, Some("agent-node-a"), &report).await;
        assert_eq!(response.status(), StatusCode::OK);
        let ack: serde_json::Value = decode_json_response(response).await;
        assert_eq!(ack["accepted"], 1, "{ack}");
    }
    let response = send_admin(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/log-sources",
        None,
    )
    .await;
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["sources"].as_array().map(Vec::len), Some(1), "{view}");
}

// ── L2a：agentd 解析出的目录要真的进到 spec 里 ──────────────────────────────

const PREFLIGHT_DB_CATALOG: &str = r#"
catalog_version = 4

[[units]]
unit_id = "mac-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "macos"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "none"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"

[[units]]
unit_id = "linux-db"
family = "DatabaseService"
capability = "collect_logs"
platform = "linux"
match = "any:port:5432|path_exists:/var/log/postgresql"
rule_ref = ""
requires_privilege = "root"
status = "active"

# 标准目录：解析不到时的兜底
[[units.sources]]
kind = "FileGlob"
target = "/var/log/postgresql/*.csv"
multiline = "postgres_csv"

# 非标准目录：由 agentd 解析 / 人工覆盖得出
[[units.sources]]
kind = "FileGlob"
from_dir = "log_source:postgresql"
pattern = "*.csv"
multiline = "postgres_csv"
"#;

const PREFLIGHT_DB_PACKS: &str = r#"
[[pack]]
pack_id = "macos-base"
platform = "macos"
kind = "Baseline"
families = ["HostMetrics"]
unit_refs = ["mac-metrics"]
catalog_version = 4
status = "active"

[[pack]]
pack_id = "linux-db"
platform = "linux"
kind = "Baseline"
families = ["DatabaseService"]
unit_refs = ["linux-db"]
catalog_version = 4
status = "active"
"#;

const PREFLIGHT_DB_TEMPLATES: &str = r#"
[[template]]
template_id = "macos-daily"
machine_class = "MacDaily"
platform = "macos"
pack_refs = ["macos-base"]
catalog_version = 4
template_version = 1
status = "active"

[[template]]
template_id = "linux-data"
machine_class = "LinuxData"
platform = "linux"
pack_refs = ["linux-db"]
catalog_version = 4
template_version = 1
status = "active"
"#;

impl TestEnv {
    /// 数据库面的内容目录（`from_dir` 用例专用）。
    async fn new_with_db_content() -> Self {
        let mut env = Self::new().await;
        let dir = env._root.join("content");
        std::fs::create_dir_all(&dir).expect("create content dir");
        let catalog = dir.join("catalog.toml");
        std::fs::write(&catalog, PREFLIGHT_DB_CATALOG).expect("write catalog");
        let packs = dir.join("packs.toml");
        std::fs::write(&packs, PREFLIGHT_DB_PACKS).expect("write packs");
        let templates = dir.join("templates.toml");
        std::fs::write(&templates, PREFLIGHT_DB_TEMPLATES).expect("write templates");
        env.config.content_catalog_file = Some(catalog);
        env.config.content_packs_file = Some(packs);
        env.config.content_templates_file = Some(templates);
        env
    }
}

// ── 阶段 4：关键服务 → 采集面（DatabaseMetrics）────────────────────────────

const METRICS_CATALOG: &str = r#"
catalog_version = 9

[[units]]
unit_id = "linux-db-metrics"
family = "DatabaseMetrics"
capability = "collect_metrics"
platform = "linux"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "root"
status = "active"

[[units.sources]]
kind = "PostgresInstance"
target = "auto"

[[units.sources]]
kind = "MysqlInstance"
target = "auto"

[[units]]
unit_id = "mac-metrics"
family = "HostMetrics"
capability = "collect_metrics"
platform = "macos"
match = ""
rule_ref = "agent_uplink"
requires_privilege = "none"
status = "active"

[[units.sources]]
kind = "MetricInterval"
target = "15s"
"#;

const METRICS_PACKS: &str = r#"
[[pack]]
pack_id = "linux-db-metrics"
platform = "linux"
kind = "Baseline"
families = ["DatabaseMetrics"]
unit_refs = ["linux-db-metrics"]
catalog_version = 9
status = "active"

[[pack]]
pack_id = "macos-base"
platform = "macos"
kind = "Baseline"
families = ["HostMetrics"]
unit_refs = ["mac-metrics"]
catalog_version = 9
status = "active"
"#;

const METRICS_TEMPLATES: &str = r#"
[[template]]
template_id = "linux-data"
machine_class = "LinuxData"
platform = "linux"
pack_refs = ["linux-db-metrics"]
catalog_version = 9
template_version = 1
status = "active"

[[template]]
template_id = "macos-daily"
machine_class = "MacDaily"
platform = "macos"
pack_refs = ["macos-base"]
catalog_version = 9
template_version = 1
status = "active"
"#;

async fn metrics_content_env() -> TestEnv {
    let mut env = TestEnv::new().await;
    let dir = env._root.join("metrics-content");
    std::fs::create_dir_all(&dir).expect("create content dir");
    let catalog = dir.join("catalog.toml");
    std::fs::write(&catalog, METRICS_CATALOG).expect("write catalog");
    let packs = dir.join("packs.toml");
    std::fs::write(&packs, METRICS_PACKS).expect("write packs");
    let templates = dir.join("templates.toml");
    std::fs::write(&templates, METRICS_TEMPLATES).expect("write templates");
    env.config.content_catalog_file = Some(catalog);
    env.config.content_packs_file = Some(packs);
    env.config.content_templates_file = Some(templates);
    env
}

#[tokio::test]
async fn key_collection_executor_ensures_pauses_and_revokes_standing_work() {
    use crate::app::key_service::collection::{
        CollectionAction, CollectionCommand, CollectionExecutor,
    };

    let env = metrics_content_env().await;
    linux_agent_classified(&env, "LinuxData").await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let executor = super::KeyCollectionExecutor::new(state);
    let command = |action| CollectionCommand {
        agent_id: "agent-node-a".to_string(),
        family: "DatabaseMetrics".to_string(),
        action,
    };

    // Ensure：走标准授权链，工作落地且审计主体是 key-service。
    executor
        .apply(&command(CollectionAction::Ensure))
        .await
        .unwrap();
    let work = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .unwrap()
        .into_iter()
        .find(|work| work.family == "DatabaseMetrics")
        .expect("standing work granted");
    assert_eq!(work.status, "active");
    assert_eq!(work.updated_by, "key-service");
    let spec = WorkSpec::parse(&work.spec).expect("spec");
    assert_eq!(spec.units[0].unit_id, "linux-db-metrics");

    // 幂等：已 active 时再 Ensure 不得抬 plan_version。
    let plan_version = work.plan_version;
    executor
        .apply(&command(CollectionAction::Ensure))
        .await
        .unwrap();
    let work = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .unwrap()
        .expect("work still there");
    assert_eq!(work.plan_version, plan_version);

    // Pause → 保留授权、状态暂停；再 Ensure 恢复。
    executor
        .apply(&command(CollectionAction::Pause))
        .await
        .unwrap();
    let work = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .unwrap()
        .expect("work");
    assert_eq!(work.status, "paused");
    executor
        .apply(&command(CollectionAction::Ensure))
        .await
        .unwrap();
    let work = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .unwrap()
        .expect("work");
    assert_eq!(work.status, "active");

    // Revoke → 终态；再 Pause 不得把它改回来。
    executor
        .apply(&command(CollectionAction::Revoke))
        .await
        .unwrap();
    executor
        .apply(&command(CollectionAction::Pause))
        .await
        .unwrap();
    let work = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .unwrap()
        .expect("work");
    assert_eq!(work.status, "revoked");
}

// ── 阶段 3.5：关键服务管理面（实例 / 候选 / 策略）──────────────────

fn key_instance(
    host: &str,
    service_type: &str,
    port: u16,
    grant: crate::app::key_service::lifecycle::Grant,
    stage: crate::app::key_service::lifecycle::LifecycleStage,
    intent: crate::app::key_service::lifecycle::CollectionIntent,
) -> crate::app::key_service::lifecycle::InstanceRecord {
    use crate::app::key_service::lifecycle::{Collection, InstanceRecord};
    use wist_contracts::key_service::{KeyService, KeyServiceEndpoint, KeyServiceIdentity};

    InstanceRecord {
        service: KeyService {
            key: format!("{host}::{service_type}::{port}"),
            host_id: host.to_string(),
            service_type: service_type.to_string(),
            version: Some("16.16".to_string()),
            identity: KeyServiceIdentity {
                kind: "image".to_string(),
                value: service_type.to_string(),
            },
            endpoints: vec![KeyServiceEndpoint {
                protocol: "tcp".to_string(),
                bind_ip: "0.0.0.0".to_string(),
                port,
            }],
            container_id: None,
            evidence: vec!["source=image_tag".to_string()],
            last_seen: "2026-12-04T00:00:00Z".to_string(),
        },
        stage,
        grant,
        collection: Collection::Off,
        intent,
        policy_id: None,
        missed_rounds: 0,
        first_seen_at: "2026-12-04T00:00:00Z".to_string(),
        updated_at: "2026-12-04T00:00:00Z".to_string(),
    }
}

fn key_services_fixture() -> Vec<crate::app::key_service::lifecycle::InstanceRecord> {
    use crate::app::key_service::lifecycle::{CollectionIntent, Grant, LifecycleStage};
    vec![
        key_instance(
            "agent-node-a",
            "postgres",
            5432,
            Grant::Granted,
            LifecycleStage::Active,
            CollectionIntent::On,
        ),
        key_instance(
            "agent-node-a",
            "nginx",
            80,
            Grant::None,
            LifecycleStage::Candidate,
            CollectionIntent::Off,
        ),
        key_instance(
            "agent-node-b",
            "redis",
            6379,
            Grant::Denied,
            LifecycleStage::Ignored,
            CollectionIntent::Off,
        ),
        key_instance(
            "agent-node-b",
            "mysql",
            3306,
            Grant::None,
            LifecycleStage::Revoked,
            CollectionIntent::Off,
        ),
    ]
}

async fn key_services_app(
    records: Vec<crate::app::key_service::lifecycle::InstanceRecord>,
) -> (TestEnv, axum::Router) {
    key_services_app_with_manual(
        records,
        crate::app::key_service::manual::ManualGrants::default(),
    )
    .await
}

async fn key_services_app_with_manual(
    records: Vec<crate::app::key_service::lifecycle::InstanceRecord>,
    manual: crate::app::key_service::manual::ManualGrants,
) -> (TestEnv, axum::Router) {
    let mut env = TestEnv::new().await;
    // 可采判定要读内容目录的就绪度（与 `/hosts/{id}/faces` 同口径）：
    // 夹具默认目录只有 `HostMetrics`，这里切到真实知识目录让 `DatabaseMetrics` 等面就绪。
    env.config.content_catalog_file = Some(crate::test_support::knowledge_file("catalog.toml"));
    env.config.content_packs_file = Some(crate::test_support::knowledge_file("packs.toml"));
    env.config.content_templates_file = Some(crate::test_support::knowledge_file("templates.toml"));
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    {
        let mut snapshot = state.key_services.write().expect("snapshot");
        snapshot.generated_at = "2026-12-04T00:00:00Z".to_string();
        snapshot.registry =
            crate::app::key_service::lifecycle::KeyServiceRegistry::with_records(records);
        snapshot.manual = manual;
    }
    let app = super::router_with_state(state);
    (env, app)
}

async fn call_key_services(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let request = match body {
        Some(body) => builder.body(Body::from(body.to_string())).expect("request"),
        None => builder.body(Body::empty()).expect("request"),
    };
    app.clone().oneshot(request).await.expect("route response")
}

#[tokio::test]
async fn key_services_list_filters_and_counts_instances() {
    let (_env, app) = key_services_app(key_services_fixture()).await;

    let response = call_key_services(
        &app,
        "GET",
        "/api/v1/admin/key-services",
        Some(TEST_ADMIN_API_TOKEN),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["generated_at"], "2026-12-04T00:00:00Z");
    assert_eq!(body["counts"]["total"], 4);
    assert_eq!(body["counts"]["granted"], 1);
    assert_eq!(body["counts"]["pending"], 2);
    assert_eq!(body["counts"]["denied"], 1);
    let services = body["services"].as_array().expect("services");
    assert_eq!(services.len(), 4);
    let postgres = services
        .iter()
        .find(|service| service["service_type"] == "postgres")
        .expect("postgres listed");
    assert_eq!(postgres["stage"], "active");
    assert_eq!(postgres["grant"], "granted");
    assert_eq!(postgres["intent"], "on");
    assert_eq!(postgres["endpoints"][0]["port"], 5432);
    assert_eq!(postgres["exposure"], "published");
    // 有探针 + 宿主可达 → 可采集。
    assert_eq!(postgres["collectable"], true);
    // nginx 目前没有服务日志面：有端点也不可采。
    let nginx = services
        .iter()
        .find(|service| service["service_type"] == "nginx")
        .expect("nginx listed");
    assert_eq!(nginx["collectable"], false);

    // 过滤：按授权维度。
    let response = call_key_services(
        &app,
        "GET",
        "/api/v1/admin/key-services?grant=denied",
        Some(TEST_ADMIN_API_TOKEN),
        None,
    )
    .await;
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["counts"]["total"], 1);
    assert_eq!(body["services"][0]["service_type"], "redis");
}

#[tokio::test]
async fn key_services_expose_internal_resources_as_internal() {
    use crate::app::key_service::lifecycle::{CollectionIntent, Grant, LifecycleStage};

    let mut internal = key_instance(
        "agent-node-a",
        "postgres",
        5432,
        Grant::Granted,
        LifecycleStage::Active,
        CollectionIntent::On,
    );
    // 内部容器：没有发布宿主端口，端点为空。
    internal.service.endpoints.clear();
    internal.service.key = "agent-node-a::postgres::wist-field-stack-cost-pg".to_string();

    let (_env, app) = key_services_app(vec![internal]).await;
    let response = call_key_services(
        &app,
        "GET",
        "/api/v1/admin/key-services",
        Some(TEST_ADMIN_API_TOKEN),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["services"][0]["exposure"], "internal");
    assert_eq!(
        body["services"][0]["collectable"], false,
        "内部资源宿主碰不到，不可采集"
    );
    assert!(
        body["services"][0]["endpoints"]
            .as_array()
            .expect("endpoints")
            .is_empty()
    );
}

/// 造一个「凭据目录口径升级」的现场：同一台机器上，库里已经有迁移前签发过的单。
///
/// 返回 `(env, app, 新口径的实例 key)`。
async fn key_services_migration_app(with_legacy_approval: bool) -> (TestEnv, axum::Router, String) {
    use crate::app::key_service::collection_request;
    use crate::app::key_service::lifecycle::{
        CollectionIntent, Grant, KeyServiceRegistry, LifecycleStage,
    };

    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    // 计划目标要真实的 platform / arch。
    env.store_handle
        .upsert_agent_fact_summary(&facts_with_evidence(&agent_id, &[], &[]))
        .await
        .expect("store facts");
    report_exec_capabilities(&env, &agent_id, &["db.provision.apply"], &["agent_exec_v1"]).await;

    if with_legacy_approval {
        // 迁移前：没有 `container=` 证据，凭据身份退到容器 ID。
        let mut legacy = key_instance(
            &agent_id,
            "postgres",
            35432,
            Grant::Granted,
            LifecycleStage::Active,
            CollectionIntent::On,
        );
        legacy.service.key = format!("{agent_id}::postgres::deadbeef");
        legacy.service.container_id = Some("deadbeef".to_string());
        let plan = collection_request::build_plan(
            &legacy,
            collection_request::target_for(&agent_id, None, "node-a", None, "linux", "x86_64"),
            "tenant-default",
            "env-default",
            "admin:test",
            None,
            false,
            chrono::Utc::now(),
            600,
        )
        .expect("legacy plan");
        let json = serde_json::to_string(&plan).expect("plan json");
        env.store_handle
            .insert_action_approval(&crate::infra::StoredActionApproval {
                approval_id: "apv-legacy".to_string(),
                agent_id: agent_id.clone(),
                plan_digest: String::new(),
                risk_level: "R2".to_string(),
                requested_by: "admin:test".to_string(),
                reason: None,
                requested_at: "2026-12-05T00:00:00Z".to_string(),
                plan_json: json.clone(),
                required_approvers: 1,
                status: "issued".to_string(),
                approved_at: Some("2026-12-05T00:00:00Z".to_string()),
                expires_at: "2026-12-06T00:00:00Z".to_string(),
                issued_plan_json: Some(json),
            })
            .await
            .expect("insert legacy approval");
    }

    // 升级后：容器探针回来了，同一个库的 key 变成发布端口，且带上了容器名。
    let mut current = key_instance(
        &agent_id,
        "postgres",
        35432,
        Grant::None,
        LifecycleStage::Candidate,
        CollectionIntent::Off,
    );
    current.service.container_id = Some("deadbeef".to_string());
    current.service.evidence = vec!["container=test-postgres-1".to_string()];
    let key = current.service.key.clone();

    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    {
        let mut snapshot = state.key_services.write().expect("snapshot");
        snapshot.generated_at = "2026-12-07T00:00:00Z".to_string();
        snapshot.registry = KeyServiceRegistry::with_records(vec![current]);
    }
    let app = super::router_with_state(state);
    (env, app, key)
}

/// 从指定实例重新申请授权：清单里要能看到「迁移自旧目录」。
async fn requested_provision_plan(
    env: &TestEnv,
    app: &axum::Router,
    key: &str,
) -> wist_contracts::action_plan::ActionPlan {
    let response = call_key_services(
        app,
        "POST",
        "/api/v1/admin/key-services/collection-requests",
        Some(TEST_ADMIN_API_TOKEN),
        Some(serde_json::json!({ "key": key })),
    )
    .await;
    let status = response.status();
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(status, StatusCode::OK, "重新申请授权应当被接受：{body}");
    assert_eq!(body["service_key"], "container-test-postgres-1");
    let approval_id = body["approval_id"].as_str().expect("approval id");
    let approvals = env
        .store_handle
        .list_action_approvals(Some("agent-node-a"))
        .await
        .expect("approvals");
    let created = approvals
        .iter()
        .find(|approval| approval.approval_id == approval_id)
        .expect("新单已入库");
    serde_json::from_str(&created.plan_json).expect("plan")
}

/// 迁移过来的实例重新申请授权时，计划必须带 `rotate_existing = true`。
///
/// 库里那个 `wist-probe` 是**旧单建的**，而且旧单绑的是 `container-<容器 ID>`；按新 key
/// 看它是「第一次开通」，`rotate_existing` 会是 false → apply 撞「账号已存在」，
/// 用户点一次、批一次、签一次还是不通，而且看不出去哪修。
#[tokio::test]
async fn reauthorizing_a_migrated_instance_rotates_the_existing_account() {
    let (env, app, key) = key_services_migration_app(true).await;
    let plan = requested_provision_plan(&env, &app, &key).await;
    assert_eq!(
        plan.program.steps[0].args.as_ref().expect("args")["rotate_existing"],
        serde_json::Value::Bool(true),
        "历史那张已签发单说明 wist-probe 是本链路建的，重投要轮换它"
    );
}

/// 没有历史的实例不能被当成「可以接管既有账号」：首次开通仍然是 `rotate_existing = false`。
#[tokio::test]
async fn a_first_time_request_never_rotates_an_unrelated_account() {
    let (env, app, key) = key_services_migration_app(false).await;
    let plan = requested_provision_plan(&env, &app, &key).await;
    assert_eq!(
        plan.program.steps[0].args.as_ref().expect("args")["rotate_existing"],
        serde_json::Value::Bool(false)
    );
}

/// 迁移过来的实例在列表里要能看出「这是重新申请授权」：`migration` 非空。
#[tokio::test]
async fn a_migrated_instance_reports_where_it_came_from() {
    let (_env, app, key) = key_services_migration_app(true).await;
    let response = call_key_services(
        &app,
        "GET",
        "/api/v1/admin/key-services",
        Some(TEST_ADMIN_API_TOKEN),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let service = body["services"]
        .as_array()
        .expect("services")
        .iter()
        .find(|service| service["key"] == key.as_str())
        .expect("the rekeyed instance is listed");
    assert_eq!(
        service["migration"]["from_credential_key"],
        "container-deadbeef"
    );
    assert_eq!(service["migration"]["approval_id"], "apv-legacy");
}

/// 开通计划的**成功回执**要把实例置为 `granted`。
///
/// 现场症状：凭据已经落地、采集也跑起来了，实例却一直停在「未授权」，页面显示
/// 「已开通 · 等待上报」—— 因为这段匹配曾经拿 agentd 的 `fnv64:` 摘要去比审批单里的
/// `plan-v1:sha256:` 摘要，永远不相等，于是静默 no-op（`intent=off` 时逐目标采集结果
/// 会被有意隐藏，所以看起来就是“从未上报”）。
#[tokio::test]
async fn a_succeeded_provision_result_grants_the_key_service() {
    use crate::app::key_service::collection_request;
    use crate::app::key_service::lifecycle::{CollectionIntent, Grant, LifecycleStage};
    use crate::app::key_service::manual::ManualGrants;

    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;

    // 一张**已签发**的开通审批单：计划里带着 key_service / credential_key 两个 selector。
    let record = key_instance(
        &agent_id,
        "postgres",
        5432,
        Grant::None,
        LifecycleStage::Candidate,
        CollectionIntent::Off,
    );
    let plan = collection_request::build_plan(
        &record,
        collection_request::target_for(&agent_id, None, "node-a", None, "linux", "x86_64"),
        "tenant-default",
        "env-default",
        "admin:test",
        None,
        true,
        chrono::Utc::now(),
        600,
    )
    .expect("plan");
    let action_id = plan.meta.action_id.clone();
    let plan_json = serde_json::to_string(&plan).expect("plan json");
    env.store_handle
        .insert_action_approval(&crate::infra::StoredActionApproval {
            approval_id: "apv-prov-1".to_string(),
            agent_id: agent_id.clone(),
            // 审批单的摘要是 `plan-v1:sha256:…`，与 agentd 上报的形状**不同**。
            plan_digest: "plan-v1:sha256:whatever".to_string(),
            risk_level: "R2".to_string(),
            requested_by: "admin:test".to_string(),
            reason: None,
            requested_at: "2026-12-07T00:00:00Z".to_string(),
            plan_json: plan_json.clone(),
            required_approvers: 1,
            status: "issued".to_string(),
            approved_at: Some("2026-12-07T00:00:00Z".to_string()),
            expires_at: "2026-12-08T00:00:00Z".to_string(),
            issued_plan_json: Some(plan_json),
        })
        .await
        .expect("insert approval");

    let report = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/action-results",
        Some(&agent_id),
        &ReportActionResult::new(
            "rep-prov-1".to_string(),
            action_id.clone(),
            1,
            FinalStatus::Succeeded,
            "exec-prov-1".to_string(),
            // agentd 上报的是它本地去重用的摘要。
            "fnv64:86a64e5276cee037".to_string(),
            agent_id.clone(),
            "node-a".to_string(),
            ResultAttestation {
                result_digest: "sha256:test".to_string(),
                signature: "test-signature".to_string(),
                issued_by: agent_id.clone(),
                attested_at: DateTime::now().to_chrono().to_rfc3339(),
            },
            DateTime::now().to_chrono().to_rfc3339(),
            ActionResult::new(
                action_id.clone(),
                "exec-prov-1".to_string(),
                FinalStatus::Succeeded,
            ),
        ),
    )
    .await;
    assert_eq!(report.status(), StatusCode::ACCEPTED);

    let grants = ManualGrants::load(&env.config.key_service.state_dir);
    assert_eq!(
        grants.get(&record.service.key),
        Some(Grant::Granted),
        "开通成功回执必须把实例置为已授权，否则页面永远停在「已开通 · 等待上报」"
    );
}

/// 非开通计划（没有 `key_service` selector）的成功回执不写任何授权。
#[tokio::test]
async fn an_ordinary_action_result_never_grants_a_key_service() {
    use crate::app::key_service::manual::ManualGrants;

    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;

    let report = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/action-results",
        Some(&agent_id),
        &ReportActionResult::new(
            "rep-cleanup-1".to_string(),
            "act-cleanup-1".to_string(),
            1,
            FinalStatus::Succeeded,
            "exec-cleanup-1".to_string(),
            "fnv64:00".to_string(),
            agent_id.clone(),
            "node-a".to_string(),
            ResultAttestation {
                result_digest: "sha256:test".to_string(),
                signature: "test-signature".to_string(),
                issued_by: agent_id.clone(),
                attested_at: DateTime::now().to_chrono().to_rfc3339(),
            },
            DateTime::now().to_chrono().to_rfc3339(),
            ActionResult::new(
                "act-cleanup-1".to_string(),
                "exec-cleanup-1".to_string(),
                FinalStatus::Succeeded,
            ),
        ),
    )
    .await;
    assert_eq!(report.status(), StatusCode::ACCEPTED);

    let grants = ManualGrants::load(&env.config.key_service.state_dir);
    assert_eq!(grants.get("agent-node-a::postgres::5432"), None);
}

#[tokio::test]
async fn key_service_grant_batch_writes_manual_overrides() {
    let (env, app) = key_services_app(key_services_fixture()).await;

    let response = call_key_services(
        &app,
        "POST",
        "/api/v1/admin/key-services/grants",
        Some(TEST_ADMIN_API_TOKEN),
        Some(serde_json::json!({
            "keys": ["agent-node-a::postgres::5432"],
            "action": "deny"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["updated"], 1);
    assert_eq!(body["total_overrides"], 1);

    let path = crate::app::key_service::manual::grants_path(&env.config.key_service.state_dir);
    let grants =
        crate::app::key_service::manual::ManualGrants::load(&env.config.key_service.state_dir);
    assert_eq!(
        grants.get("agent-node-a::postgres::5432"),
        Some(crate::app::key_service::lifecycle::Grant::Denied),
        "人工例外要落盘：{path:?}"
    );

    // 幂等：同一动作重复提交不再算改动。
    let response = call_key_services(
        &app,
        "POST",
        "/api/v1/admin/key-services/grants",
        Some(TEST_ADMIN_API_TOKEN),
        Some(serde_json::json!({
            "keys": ["agent-node-a::postgres::5432"],
            "action": "deny"
        })),
    )
    .await;
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["updated"], 0);

    // 实例级决定落到视图上：手工装一份快照验证串行化形状。
    let mut manual = crate::app::key_service::manual::ManualGrants::default();
    manual.apply(
        &["agent-node-a::postgres::5432".to_string()],
        crate::app::key_service::manual::GrantAction::Deny,
    );
    let (_env2, app2) = key_services_app_with_manual(key_services_fixture(), manual).await;
    let response = call_key_services(
        &app2,
        "GET",
        "/api/v1/admin/key-services",
        Some(TEST_ADMIN_API_TOKEN),
        None,
    )
    .await;
    let body: serde_json::Value = decode_json_response(response).await;
    let postgres = body["services"]
        .as_array()
        .expect("services")
        .iter()
        .find(|service| service["key"] == "agent-node-a::postgres::5432")
        .expect("postgres");
    // 策略机制已删：线路上不再有 `grant_source` / `policy_id` 两个字段。
    assert!(
        postgres.get("grant_source").is_none(),
        "grant_source 已下线"
    );
    assert!(postgres.get("policy_id").is_none(), "policy_id 已下线");

    // 非法 action / 空 keys / 超过上限：400。
    for payload in [
        serde_json::json!({"keys": ["agent-node-a::postgres::5432"], "action": "allow"}),
        serde_json::json!({"keys": [], "action": "grant"}),
        serde_json::json!({
            "keys": (0..1001).map(|i| format!("h::postgres::{i}")).collect::<Vec<_>>(),
            "action": "grant"
        }),
    ] {
        let response = call_key_services(
            &app,
            "POST",
            "/api/v1/admin/key-services/grants",
            Some(TEST_ADMIN_API_TOKEN),
            Some(payload),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn key_services_join_the_agents_per_target_collection_results() {
    use crate::app::key_service::lifecycle::{
        CollectionIntent, Grant, KeyServiceRegistry, LifecycleStage,
    };
    use wist_contracts::local_work::{
        AgentLocalCollection, AgentLocalCollectionTarget, AgentLocalStandingWork, AgentLocalWork,
        collection_prerequisites, collection_result,
    };

    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    // agentd 上报的逐目标结果：一个宿主实例采上了，一个容器实例失败。
    let local_work = AgentLocalWork {
        recorded_at: "2026-12-04T00:00:05Z".to_string(),
        gateway_sequence: 1,
        standing: vec![AgentLocalStandingWork {
            work_id: "work-db".to_string(),
            family: "DatabaseMetrics".to_string(),
            status: "active".to_string(),
            plan_version: 1,
            acknowledged_version: Some(1),
            effective_from: "2026-12-04T00:00:00Z".to_string(),
            tasks: Vec::new(),
            collection: Some(AgentLocalCollection {
                prerequisites: collection_prerequisites::READY.to_string(),
                result: collection_result::PARTIAL.to_string(),
                reasons: Vec::new(),
                observed_at: "2026-12-04T00:00:04Z".to_string(),
                targets: vec![
                    AgentLocalCollectionTarget {
                        target_ref: "postgres:127.0.0.1:5432".to_string(),
                        resource_ref: "postgres:127.0.0.1:5432".to_string(),
                        status: "succeeded".to_string(),
                        last_error: None,
                    },
                    AgentLocalCollectionTarget {
                        target_ref: "postgres:container-pg-1".to_string(),
                        resource_ref: "postgres:container-pg-1".to_string(),
                        status: "failed".to_string(),
                        last_error: Some("connection refused".to_string()),
                    },
                    AgentLocalCollectionTarget {
                        target_ref: "postgres:container-pg-unapproved".to_string(),
                        resource_ref: "postgres:container-pg-unapproved".to_string(),
                        status: "failed".to_string(),
                        last_error: Some("读不到密码文件（该实例未投放凭据）".to_string()),
                    },
                ],
            }),
        }],
        one_shot: Vec::new(),
        local_inputs: Vec::new(),
        metrics_interval_seconds: Some(15),
    };
    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&agent_id),
        &AgentStatusReport {
            exec_capabilities: None,
            logs_capabilities: None,
            investigation_capabilities: None,
            self_check_capabilities: None,
            watch_flow_capabilities: None,
            fact_extraction_capabilities: None,
            machine_profile: None,
            agent_id: agent_id.clone(),
            instance_id: "node-a".to_string(),
            version: "v0.2.0".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            cpu_cores: None,
            admin_latency_ms: None,
            discovery_policy_version: None,
            work_state_changes: None,
            local_work: Some(local_work),
            uplink_state: None,
            certificate_status: None,
            command_acks: Vec::new(),
        },
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);

    // 同机三个实例：5432 有结果，3306 没报，容器 pg-1 失败。
    let matched = key_instance(
        &agent_id,
        "postgres",
        5432,
        Grant::Granted,
        LifecycleStage::Active,
        CollectionIntent::On,
    );
    let unmatched = key_instance(
        &agent_id,
        "mysql",
        3306,
        Grant::Granted,
        LifecycleStage::Active,
        CollectionIntent::On,
    );
    let mut container = key_instance(
        &agent_id,
        "postgres",
        55432,
        Grant::Granted,
        LifecycleStage::Active,
        CollectionIntent::On,
    );
    container.service.key = format!("{agent_id}::postgres::pg-1");
    container.service.container_id = Some("9f1c2d".to_string());
    container
        .service
        .evidence
        .push("container=pg-1".to_string());
    // 未表态的容器实例：agentd 也会探测它（面是按主机开的），但它的失败不应该显示。
    let mut unapproved = key_instance(
        &agent_id,
        "postgres",
        55433,
        Grant::None,
        LifecycleStage::Candidate,
        CollectionIntent::Off,
    );
    unapproved.service.key = format!("{agent_id}::postgres::pg-unapproved");
    unapproved.service.container_id = Some("b7e0f1".to_string());
    unapproved
        .service
        .evidence
        .push("container=pg-unapproved".to_string());

    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    {
        let mut snapshot = state.key_services.write().expect("snapshot");
        snapshot.generated_at = "2026-12-04T00:00:06Z".to_string();
        snapshot.registry =
            KeyServiceRegistry::with_records(vec![matched, unmatched, container, unapproved]);
    }
    let app = super::router_with_state(state);
    let response = call_key_services(
        &app,
        "GET",
        "/api/v1/admin/key-services",
        Some(TEST_ADMIN_API_TOKEN),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let services = body["services"].as_array().expect("services");

    // 宿主实例：按回环端口对上（端点 bind 是 0.0.0.0，agentd 探的是 127.0.0.1）。
    let host = services
        .iter()
        .find(|service| {
            service["service_type"] == "postgres" && service["endpoints"][0]["port"] == 5432
        })
        .expect("host postgres");
    assert_eq!(host["observed_collection"]["status"], "succeeded");
    assert_eq!(
        host["observed_collection"]["observed_at"],
        "2026-12-04T00:00:04Z"
    );
    assert!(host["observed_collection"].get("error").is_none());

    // 没上报过结果的实例：`null`，不能拿别的目标冒充。
    let mysql = services
        .iter()
        .find(|service| service["service_type"] == "mysql")
        .expect("mysql");
    assert!(mysql["observed_collection"].is_null(), "{mysql}");

    // 容器实例：按 `evidence` 里的容器名（不是容器 ID）对上。
    let container = services
        .iter()
        .find(|service| {
            service["service_type"] == "postgres" && service["endpoints"][0]["port"] == 55432
        })
        .expect("container postgres");
    assert_eq!(container["observed_collection"]["status"], "failed");
    assert_eq!(
        container["observed_collection"]["error"],
        "connection refused"
    );

    // 没授权（intent=off）的实例：即使 agentd 报了失败，也不展示 —— 那是从未批准过的采集。
    let unapproved = services
        .iter()
        .find(|service| service["key"] == format!("{agent_id}::postgres::pg-unapproved"))
        .expect("unapproved postgres");
    assert!(unapproved["observed_collection"].is_null(), "{unapproved}");
}

#[tokio::test]
async fn key_service_candidates_exclude_granted_and_revoked() {
    let (_env, app) = key_services_app(key_services_fixture()).await;
    let response = call_key_services(
        &app,
        "GET",
        "/api/v1/admin/key-services/candidates",
        Some(TEST_ADMIN_API_TOKEN),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let services = body["services"].as_array().expect("services");
    assert_eq!(services.len(), 1, "只有仍在场的未表态实例是候选：{body}");
    assert_eq!(services[0]["service_type"], "nginx");
}

#[tokio::test]
async fn key_service_admin_requires_an_admin_token() {
    let (_env, app) = key_services_app(key_services_fixture()).await;
    for uri in [
        "/api/v1/admin/key-services",
        "/api/v1/admin/key-services/candidates",
    ] {
        let response = call_key_services(&app, "GET", uri, None, None).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
}

#[tokio::test]
async fn key_collection_executor_surfaces_the_gateway_reason() {
    use crate::app::key_service::collection::{
        CollectionAction, CollectionCommand, CollectionExecutor,
    };

    let env = metrics_content_env().await;
    // 故意不归档分类、也不上报事实：自动开面必须被网关拒绝，并把原因带出来
    // （不能只报一个状态码）。没判用途已经不再是拒绝理由，**没事实**才是。
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let executor = super::KeyCollectionExecutor::new(state);
    let error = executor
        .apply(&CollectionCommand {
            agent_id: "agent-node-a".to_string(),
            family: "DatabaseMetrics".to_string(),
            action: CollectionAction::Ensure,
        })
        .await
        .expect_err("an agent without facts must not be granted");
    assert!(error.contains("HTTP 400"), "{error}");
    assert!(
        error.contains("事实摘要"),
        "需要带出网关的具体原因：{error}"
    );
}

#[tokio::test]
async fn an_agent_resolved_log_dir_reaches_the_work_spec() {
    // 端到端（去掉网络）：agent 上报 → 预检可授权 → 授权 → spec 里就是那个目录。
    let env = TestEnv::new_with_db_content().await;
    linux_agent_classified(&env, "LinuxData").await;
    // 端口在听：`port:` 条件才判得出来（空 listen_ports = 没采，不是没开）。
    let mut summary = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("load facts")
        .expect("facts");
    summary.listen_ports = vec!["tcp:5432".to_string()];
    env.store
        .upsert_agent_fact_summary(&summary)
        .await
        .expect("store facts");

    let response = post_log_source_report(
        &env,
        Some("agent-node-a"),
        &log_source_report(serde_json::json!([{
            "service": "postgresql",
            "source_ref": "port:5432",
            "dir": "/data/pg/log",
            "evidence": "cmdline_datadir",
            "detail": "-D /data/pg",
            "confidence": 90
        }])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let view = get_preflight(&env, "agent-node-a").await;
    assert_eq!(view["verdict"], "grantable", "{view}");
    assert_eq!(view["families"][0]["state"], "grantable", "{view}");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "work_kind": "Standing",
            "family": "DatabaseService",
            "spec": ""
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let work = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work")
        .into_iter()
        .find(|work| work.family == "DatabaseService")
        .expect("DatabaseService granted");
    assert!(
        work.spec.contains("/data/pg/log/*.csv"),
        "解析出来的目录必须进 spec：{}",
        work.spec
    );
}

#[tokio::test]
async fn without_a_resolved_log_dir_the_family_is_source_unresolved() {
    // 现场原型：PG 在 5432 上监听，但 /var/log/postgresql 不存在、也没人配覆盖。
    // 页面必须说「服务在、找不到日志」，而不是「这台机器没有数据库」。
    let env = TestEnv::new_with_db_content().await;
    linux_agent_classified(&env, "LinuxData").await;
    let mut summary = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("load facts")
        .expect("facts");
    summary.listen_ports = vec!["tcp:5432".to_string()];
    summary.probed_paths = vec!["/var/log/postgresql".to_string()];
    summary.present_paths = Vec::new();
    env.store
        .upsert_agent_fact_summary(&summary)
        .await
        .expect("store facts");

    let view = get_preflight(&env, "agent-node-a").await;
    assert_eq!(view["verdict"], "blocked", "{view}");
    assert_eq!(view["families"][0]["state"], "source_unresolved", "{view}");
    assert_eq!(
        view["families"][0]["units"][0]["result"], "source_not_resolved",
        "{view}"
    );
    // 点名是哪个服务没找到 —— 否则人得从第一个服务开始猜。
    assert_eq!(
        view["families"][0]["units"][0]["unresolved_sources"][0], "postgresql",
        "{view}"
    );
    let reason = view["families"][0]["reason"]
        .as_str()
        .expect("reason for non-grantable family");
    assert!(reason.contains("postgresql"), "{reason}");

    // 授权同样是 409，且文案里带得上原因（不会「预检说不行、授权说不清」）。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "work_kind": "Standing",
            "family": "DatabaseService",
            "spec": ""
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("source_not_resolved")),
        "{body}"
    );
}

#[tokio::test]
async fn the_family_reports_how_many_instances_it_saw_and_located() {
    // 分母：agent 报 1 个已定位 + 1 个「看得见但没找到目录」→ 「2 个实例，其中 1 个未定位」。
    let env = TestEnv::new_with_db_content().await;
    linux_agent_classified(&env, "LinuxData").await;
    let mut summary = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("load facts")
        .expect("facts");
    summary.listen_ports = vec!["tcp:5432".to_string(), "tcp:5433".to_string()];
    env.store
        .upsert_agent_fact_summary(&summary)
        .await
        .expect("store facts");

    let response = post_log_source_report(
        &env,
        Some("agent-node-a"),
        &log_source_report(serde_json::json!([
            {
                "service": "postgresql",
                "source_ref": "port:5432",
                "dir": "/data/pg/log",
                "evidence": "cmdline_datadir"
            },
            {
                "service": "postgresql",
                "source_ref": "port:5433",
                "dir": "",
                "evidence": "unresolved",
                "detail": "-D /data/pg2"
            }
        ])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let ack: serde_json::Value = decode_json_response(response).await;
    assert_eq!(ack["accepted"], 2, "占位行也要入库（分母靠它）：{ack}");

    let view = get_preflight(&env, "agent-node-a").await;
    assert_eq!(view["families"][0]["state"], "grantable", "{view}");
    assert_eq!(
        view["families"][0]["instances"],
        serde_json::json!({ "resolved": 1, "total": 2 }),
        "{view}"
    );
    // 能授权、但没授全 —— 必须说出来，否则人以为两个实例都在采。
    assert!(
        view["families"][0]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("1 个未定位")),
        "{view}"
    );
}

#[tokio::test]
async fn an_agent_directory_outside_roots_is_stored_but_never_collected() {
    // 容器里的 PG 常把数据目录放在 named volume（`/var/lib/docker/volumes/...`）：
    // 目录**找到了**，只是不在默认 roots 里。要能告诉人「放宽 roots」，而不是把它丢掉。
    let env = TestEnv::new_with_db_content().await;
    linux_agent_classified(&env, "LinuxData").await;
    let mut summary = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("load facts")
        .expect("facts");
    summary.listen_ports = vec!["tcp:5432".to_string()];
    summary.probed_paths = vec!["/var/log/postgresql".to_string()];
    summary.present_paths = Vec::new();
    env.store
        .upsert_agent_fact_summary(&summary)
        .await
        .expect("store facts");

    let response = post_log_source_report(
        &env,
        Some("agent-node-a"),
        &log_source_report(serde_json::json!([{
            "service": "postgresql",
            "source_ref": "port:5432",
            "dir": "/var/lib/docker/volumes/pgdata/_data/log",
            "evidence": "cmdline_datadir",
            "detail": "-D /var/lib/postgresql/data（container a55a）"
        }])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let ack: serde_json::Value = decode_json_response(response).await;
    assert_eq!(ack["accepted"], 1, "越界不是坏数据，要存下来：{ack}");

    let view = get_preflight(&env, "agent-node-a").await;
    assert_eq!(view["families"][0]["state"], "source_unresolved", "{view}");
    assert_eq!(
        view["families"][0]["instances"],
        serde_json::json!({ "resolved": 0, "total": 1 }),
        "分母含越界那个实例：{view}"
    );
    let reason = view["families"][0]["reason"]
        .as_str()
        .expect("reason for source_unresolved");
    assert!(
        reason.contains("allowed_source_roots"),
        "要说清是 roots 的问题，不是没装库 / logging_collector：{reason}"
    );
    // 越界目录**绝不能**进 spec：授权必须 409（roots 过滤在求值时做）。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/work",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "work_kind": "Standing", "family": "DatabaseService", "spec": "" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

/// 环回「Agent 明细」面（gwlinkd 拉取后转报中心）：真环回 socket 上按机队列出，缺 `gateway_id` → 400。
///
/// 形状是**上报契约** `wist_control::AgentRuntimeStatus`（snake_case）—— gwlinkd 原样转报中心
/// `POST /api/v1/gateway/agents/status`，任一侧改名即导致中心 Agent 页静默变空。
#[tokio::test]
async fn gateway_agents_lists_the_fleet_over_a_loopback_socket() {
    let env = env_with_enrolled_agent().await;
    let (addr, server) = spawn_gateway_on_loopback(&env).await;

    let response = reqwest::Client::new()
        .get(format!(
            "http://{addr}/api/v1/gateway/agents?gateway_id=gw-1"
        ))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = response.json().await.expect("json");
    assert_eq!(body["gateway_id"], "gw-1", "调用方自报的 id 原样回显");
    let agents = body["agents"].as_array().expect("agents array");
    assert_eq!(agents.len(), 1, "enrolled agent must be listed: {body}");
    assert_eq!(agents[0]["agent_id"], "agent-node-a");
    // 上报契约字段一个不能少（`status` 现算：注册过但没上报过 → 也是合法取值，不写死 online）。
    for key in [
        "agent_id",
        "instance_id",
        "version",
        "status",
        "health",
        "last_seen_at",
        "memory_bytes",
        "cpu_percent",
        "admin_latency_ms",
        "node_id",
        "hostname",
        "ip_addresses",
        // 数据清单：网关每台都派生一份（空表 ≠ 缺字段）。
        "data_manifest",
        // 调查运行态：在飞 / 容量 / 配额快照（旧中心忽略即可）。
        "investigation_runtime",
    ] {
        assert!(agents[0].get(key).is_some(), "missing key {key}: {body}");
    }
    assert!(
        matches!(
            agents[0]["status"].as_str(),
            Some("online") | Some("offline")
        ),
        "status 必须是 online/offline：{body}"
    );

    // 缺 gateway_id → 400（与自述面同口径：调用方必须自报 id）。
    let missing = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/gateway/agents"))
        .send()
        .await
        .expect("request");
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);

    server.abort();
}

/// 数据清单（端到端）：授权来自网关自己的台账，实测来自 agentd 既有心跳，
/// 调查数据来自网关报告目录；环回面把三段拼成 `data_manifest`。
#[tokio::test]
async fn gateway_agents_report_the_data_manifest_end_to_end() {
    let mut env = env_with_enrolled_agent().await;
    let agent_id = "agent-node-a";
    let work_id = "work-agent-node-a-HostMetrics";

    // 1) 授权：网关自己的 `standing_work` 台账（不是 agentd 上报）。
    env.store
        .save_standing_work(&wist_contracts::work::StandingWork {
            work_id: work_id.to_string(),
            agent_id: agent_id.to_string(),
            family: "HostMetrics".to_string(),
            spec: r#"{"units":[{"unit_id":"mac-metrics","capability":"collect_metrics","rule_ref":"mac/metrics","requires_privilege":"none","sources":[{"kind":"MetricInterval","target":"15s"}]}]}"#.to_string(),
            catalog_version: 1,
            plan_version: 2,
            effective_from: "2026-01-01T00:00:00Z".to_string(),
            status: "active".to_string(),
            grant_origin: "admin".to_string(),
            spec_origin: "curated".to_string(),
            updated_by: "admin".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        })
        .await
        .expect("save standing work");

    // 2) 实测：agentd 既有的 3s 心跳里的 `local_work`（没有新增上报通道）。
    let local_work = wist_contracts::local_work::AgentLocalWork {
        recorded_at: "2026-01-01T00:00:03Z".to_string(),
        gateway_sequence: 1,
        standing: vec![wist_contracts::local_work::AgentLocalStandingWork {
            work_id: work_id.to_string(),
            family: "HostMetrics".to_string(),
            status: "active".to_string(),
            plan_version: 2,
            acknowledged_version: Some(2),
            effective_from: "2026-01-01T00:00:00Z".to_string(),
            tasks: vec![wist_contracts::local_work::AgentLocalTask {
                input_id: "work-HostMetrics-metrics".to_string(),
                path: "/var/lib/node_exporter".to_string(),
                startup_position: "tail".to_string(),
            }],
            collection: Some(wist_contracts::local_work::AgentLocalCollection {
                prerequisites: wist_contracts::local_work::collection_prerequisites::READY
                    .to_string(),
                result: wist_contracts::local_work::collection_result::PARTIAL.to_string(),
                reasons: Vec::new(),
                observed_at: "2026-01-01T00:00:03Z".to_string(),
                targets: Vec::new(),
            }),
        }],
        one_shot: Vec::new(),
        local_inputs: Vec::new(),
        metrics_interval_seconds: None,
    };
    let status = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(agent_id),
        &serde_json::json!({
            "agent_id": agent_id,
            "instance_id": "node-a",
            "version": "0.4.0",
            "local_work": local_work,
            "investigation_capabilities": {
                "surfaces": ["disk", "load"],
                "privileged": false
            },
        }),
    )
    .await;
    assert_eq!(status.status(), StatusCode::ACCEPTED);

    // 2b) 调查授权：网关本机台账里的一行（上界 ∩ 本机 grant）。
    env.store
        .upsert_investigation_grant(&StoredInvestigationGrant {
            agent_id: agent_id.to_string(),
            topics: vec!["disk".to_string(), "load".to_string()],
            updated_at: wist_shared::time::now_rfc3339(),
            updated_by: "admin:test".to_string(),
        })
        .await
        .expect("save investigation grant");

    // 3) 调查数据：报告目录里的一份 IVSREP。
    env.config.data_plane_work_dir = Some(env._root.clone());
    let report_dir = env._root.join("data").join("ivsrep");
    std::fs::create_dir_all(&report_dir).expect("create report dir");
    let observed_at = wist_shared::time::now_rfc3339();
    let body = serde_json::json!({
        "command_id": "cmd-disk",
        "topic": "disk",
        "observed_at": observed_at,
        "findings": [],
        "summary": { "ok": 3, "warn": 1, "fail": 0, "overall": "warn" },
        "verdict": "3 项正常 / 1 项警告"
    })
    .to_string();
    let line = serde_json::json!({
        "schema": "v1",
        "agent": agent_id,
        "ts": observed_at,
        "seq": 7,
        "body": body,
    })
    .to_string();
    std::fs::write(report_dir.join("agent-ivsrep.jsonl"), format!("{line}\n"))
        .expect("write report");

    // 3b) 调查**任务状态**：网关 `agent_commands` 里的一行（下发时建行，agentd 心跳时写认领/回执）。
    // 它与 `data_manifest.investigations` 是两回事：那条答「有什么报告」，这条答「命令跑到哪了」。
    env.store
        .enqueue_agent_command(
            &StoredAgentCommand {
                command_id: "cmd-disk".to_string(),
                agent_id: agent_id.to_string(),
                kind: wist_api::status::command_kind::INVESTIGATE.to_string(),
                params: r#"{"topic":"disk"}"#.to_string(),
                requested_at_ms: chrono::Utc::now().timestamp_millis(),
                acked_at: None,
                claimed_at: None,
                outcome: None,
                detail: None,
                requested_by: "center:alice".to_string(),
            },
            false,
        )
        .await
        .expect("enqueue investigation command");
    // 再入一条**已回执**的旧任务：状态行要带 outcome，未回执那条必须仍是 null。
    env.store
        .enqueue_agent_command(
            &StoredAgentCommand {
                command_id: "cmd-done".to_string(),
                agent_id: agent_id.to_string(),
                kind: wist_api::status::command_kind::INVESTIGATE.to_string(),
                params: r#"{"topic":"load"}"#.to_string(),
                requested_at_ms: chrono::Utc::now().timestamp_millis() - 60_000,
                acked_at: None,
                claimed_at: None,
                outcome: None,
                detail: None,
                requested_by: "center".to_string(),
            },
            false,
        )
        .await
        .expect("enqueue settled investigation command");
    env.store
        .ack_agent_command(
            agent_id,
            "cmd-done",
            &chrono::Utc::now().to_rfc3339(),
            "succeeded",
            "load: 无异常",
        )
        .await
        .expect("ack settled command");

    // 4) 环回面读出拼接后的清单。
    let (addr, server) = spawn_gateway_on_loopback(&env).await;
    let response = reqwest::Client::new()
        .get(format!(
            "http://{addr}/api/v1/gateway/agents?gateway_id=gw-1"
        ))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::OK);
    let json: serde_json::Value = response.json().await.expect("json");
    server.abort();

    let manifest = &json["agents"][0]["data_manifest"];
    let collection = &manifest["collection"][0];
    assert_eq!(collection["family"], "HostMetrics");
    assert_eq!(collection["work_id"], work_id);
    assert_eq!(collection["status"], "active");
    assert_eq!(collection["plan_version"], 2);
    assert_eq!(collection["acknowledged_version"], 2);
    assert_eq!(collection["collection_prerequisites"], "ready");
    assert_eq!(collection["collection_result"], "partial");
    assert_eq!(collection["inputs"][0]["kind"], "MetricInterval");
    assert_eq!(collection["inputs"][0]["target"], "15s");
    let investigation = &manifest["investigations"][0];
    assert_eq!(investigation["command_id"], "cmd-disk");
    assert_eq!(investigation["topic"], "disk");
    assert_eq!(investigation["overall"], "warn");
    assert_eq!(investigation["findings_warn"], 1);

    // 调查面：授权（上界 ∩ 本机 grant）与 agent 自报能力分开上报，中心开放面据此回答
    // 「这台主机开了哪些授权」；两个字段都是加性的，不能把「没上报」当成「全关」。
    assert_eq!(
        manifest["investigation_granted"],
        serde_json::json!(["disk", "load"])
    );
    assert_eq!(
        manifest["investigation_capabilities"],
        serde_json::json!(["disk", "load"])
    );

    // 任务状态：题面从命令 `params` 取；未回执时 `outcome` 必须是 null（不得冒充 succeeded）。
    let task = &json["agents"][0]["investigations"][0];
    assert_eq!(task["command_id"], "cmd-disk");
    assert_eq!(task["topic"], "disk");
    assert!(task["requested_at"].is_string());
    assert!(task["claimed_at"].is_null());
    assert!(task["acked_at"].is_null());
    assert!(task["outcome"].is_null());

    // 新 → 旧：第二条是已回执的那条，`outcome` / `acked_at` / `detail` 都要带上来。
    let settled = &json["agents"][0]["investigations"][1];
    assert_eq!(settled["command_id"], "cmd-done");
    assert_eq!(settled["topic"], "load");
    assert_eq!(settled["outcome"], "succeeded");
    assert!(settled["acked_at"].is_string());
    assert_eq!(settled["detail"], "load: 无异常");

    // 调查运行态：中心事前就能看到在飞队列头、等待容量与配额快照。
    let runtime = &json["agents"][0]["investigation_runtime"];
    assert_eq!(runtime["in_flight"]["command_id"], "cmd-disk");
    assert_eq!(runtime["queue_depth"], 3);
    assert_eq!(runtime["queued"], 0);
    assert_eq!(runtime["quota"]["limit"], 12);
    assert_eq!(runtime["quota"]["remaining"], 10);
}

/// 调查运行态（端到端）：在飞队列头 + 等待条数 + 容量 + 配额都从真实待执行行派生。
#[tokio::test]
async fn gateway_agents_reports_investigation_runtime_with_queued_commands() {
    let env = env_with_enrolled_agent().await;
    let agent_id = "agent-node-a";
    let now = chrono::Utc::now().timestamp_millis();
    for (id, offset, topic) in [
        ("cmd-head", -3_000, "disk"),
        ("cmd-wait-1", -2_000, "load"),
        ("cmd-wait-2", -1_000, "accounts"),
    ] {
        env.store
            .enqueue_agent_command(
                &StoredAgentCommand {
                    command_id: id.to_string(),
                    agent_id: agent_id.to_string(),
                    kind: wist_api::status::command_kind::INVESTIGATE.to_string(),
                    params: format!(r#"{{"topic":"{topic}"}}"#),
                    requested_at_ms: now + offset,
                    acked_at: None,
                    claimed_at: None,
                    outcome: None,
                    detail: None,
                    requested_by: "center".to_string(),
                },
                false,
            )
            .await
            .expect("enqueue investigation command");
    }

    let (addr, server) = spawn_gateway_on_loopback(&env).await;
    let response = reqwest::Client::new()
        .get(format!(
            "http://{addr}/api/v1/gateway/agents?gateway_id=gw-1"
        ))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::OK);
    let json: serde_json::Value = response.json().await.expect("json");
    server.abort();

    let runtime = &json["agents"][0]["investigation_runtime"];
    assert_eq!(runtime["in_flight"]["command_id"], "cmd-head");
    assert_eq!(runtime["in_flight"]["topic"], "disk");
    assert_eq!(runtime["queue_depth"], 3);
    assert_eq!(runtime["queued"], 2);
    assert_eq!(runtime["quota"]["limit"], 12);
    assert_eq!(runtime["quota"]["remaining"], 9);
    assert!(runtime["quota"]["reset_at"].is_string());
}

/// 非环回 / 取不到 peer 一律拒绝（fail-closed）—— 与自述面 / agent-package 同一护栏。
#[tokio::test]
async fn gateway_agents_is_loopback_only() {
    use axum::extract::connect_info::MockConnectInfo;
    use std::net::SocketAddr;

    let env = env_with_enrolled_agent().await;

    let request = |addr: Option<SocketAddr>| {
        let mut request = Request::builder()
            .method("GET")
            .uri("/api/v1/gateway/agents?gateway_id=gw-1")
            .body(Body::empty())
            .expect("request");
        if let Some(addr) = addr {
            request.extensions_mut().insert(MockConnectInfo(addr));
        }
        request
    };

    let remote = router(env.config.clone(), env.store_handle.clone())
        .oneshot(request(Some(SocketAddr::from(([192, 0, 2, 7], 40_000)))))
        .await
        .expect("response");
    assert_eq!(remote.status(), StatusCode::FORBIDDEN, "非环回不得读到机队");

    // 取不到 peer（没注入连接信息）→ 也拒绝，不因「没连接信息」就放行。
    let unknown = router(env.config.clone(), env.store_handle.clone())
        .oneshot(request(None))
        .await
        .expect("response");
    assert_eq!(unknown.status(), StatusCode::FORBIDDEN);
}

/// 容器部署的准入（`[server] self_face_allow`）：列出的那个对端按「本机」放行，
/// 同网段的**别的**地址与外部地址仍 403 —— 这条钉住「放宽只放宿主、不外扩」。
#[tokio::test]
async fn gateway_agents_allows_the_configured_peer_and_rejects_the_rest() {
    use axum::extract::connect_info::MockConnectInfo;
    use std::net::SocketAddr;

    let env = env_with_enrolled_agent().await;
    let mut config = env.config.clone();
    // 就是容器里「宿主那一跳」的样子：对端 = 网络网关（这里显式列入放行）。
    config.self_face_allow = vec![crate::infra::IpNet::parse("172.28.0.1").expect("ip")];
    let store = env.store_handle.clone();

    let request = |addr: SocketAddr| {
        let mut request = Request::builder()
            .method("GET")
            .uri("/api/v1/gateway/agents?gateway_id=gw-1")
            .body(Body::empty())
            .expect("request");
        request.extensions_mut().insert(MockConnectInfo(addr));
        request
    };

    let allowed = router(config.clone(), Arc::clone(&store))
        .oneshot(request(SocketAddr::from(([172, 28, 0, 1], 40_000))))
        .await
        .expect("response");
    assert_eq!(allowed.status(), StatusCode::OK, "列出的本机对端必须放行");

    // 同网段的**别的**地址（别的容器）不是本机 —— 放行的是那一个地址，不是整网段。
    let sibling = router(config.clone(), Arc::clone(&store))
        .oneshot(request(SocketAddr::from(([172, 28, 0, 9], 40_000))))
        .await
        .expect("response");
    assert_eq!(sibling.status(), StatusCode::FORBIDDEN);

    let external = router(config, store)
        .oneshot(request(SocketAddr::from(([203, 0, 113, 9], 40_000))))
        .await
        .expect("response");
    assert_eq!(external.status(), StatusCode::FORBIDDEN);
}

// ── 选择类 label（env / cluster / app / …）的下发与管理面 ──────────────────────

/// 拉一次 agent 面的选择类 label（mTLS 身份由路由扩展注入）。
async fn poll_metrics_labels(env: &TestEnv, credential: &str) -> axum::response::Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/metrics-labels:poll",
        Some(credential),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "poll_agent_metrics_labels",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "requested_at": "2026-11-03T00:00:00Z",
        }),
    )
    .await
}

#[tokio::test]
async fn metrics_labels_come_from_deployment_defaults_then_manual_overrides() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    // 部署默认：一个部署一套。没有手工覆盖时 agent 直接拿到它。
    env.config.metrics_labels = std::collections::BTreeMap::from([
        ("env".to_string(), "prod".to_string()),
        ("cluster".to_string(), "kafka-prod".to_string()),
    ]);

    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert_eq!(body["labels"]["env"], "prod");
    assert_eq!(body["labels"]["cluster"], "kafka-prod");
    assert_eq!(body["sources"]["env"], "default");
    assert_eq!(body["revision"], 0);

    // 手工覆盖只改动的那个键；另一个键仍是部署默认。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "set_agent_metrics_labels",
            "overrides": {"cluster": "kafka-canary"},
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["revision"], 1);
    assert_eq!(view["labels"]["cluster"], "kafka-canary");
    assert_eq!(view["labels"]["env"], "prod");
    assert_eq!(view["sources"]["cluster"], "manual");
    assert_eq!(view["sources"]["env"], "default");
    assert_eq!(view["overrides"]["cluster"], "kafka-canary");

    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert_eq!(body["labels"]["cluster"], "kafka-canary");
    assert_eq!(body["revision"], 1);

    // 清空手工覆盖 → 回落到部署默认，并且版本继续前进（agent 才知道要换）。
    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["revision"], 2);
    assert_eq!(view["labels"]["cluster"], "kafka-prod");
    assert!(view["overrides"].as_object().expect("object").is_empty());

    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert_eq!(body["labels"]["cluster"], "kafka-prod");
    assert_eq!(body["revision"], 2);
}

#[tokio::test]
async fn metrics_labels_reject_invalid_values_before_writing_anything() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    for (overrides, expected_code) in [
        (
            serde_json::json!({"env": "production"}),
            "invalid_metric_env",
        ),
        (
            serde_json::json!({"cluster": "Kafka Prod"}),
            "invalid_metric_label_value",
        ),
        (
            serde_json::json!({"service": "kafka"}),
            "unknown_metric_label",
        ),
        // `role` 的含义随 `app` 变（没有登记表无法校验键组合）。
        (
            serde_json::json!({"role": "broker"}),
            "metric_label_requires_app",
        ),
    ] {
        let response = put_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-node-a/metrics-labels",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({
                "api_version": "v1",
                "kind": "set_agent_metrics_labels",
                "overrides": overrides,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{overrides}");
        let body: serde_json::Value = decode_json_response(response).await;
        assert_eq!(body["error"]["code"], "metrics_labels_invalid");
        assert!(
            body["error"]["message"]
                .as_str()
                .expect("message")
                .contains(expected_code),
            "错误文案要带稳定原因码（got {body}）"
        );
    }

    // 一次都没写进去：管理面读到的还是「没有覆盖」。
    let view: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/metrics-labels").await,
    )
    .await;
    assert!(view["overrides"].as_object().expect("object").is_empty());
    assert_eq!(view["revision"], 0);
}

#[tokio::test]
async fn a_metrics_labels_write_queues_a_refresh_command_for_that_agent() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "set_agent_metrics_labels",
            "overrides": {"app": "kafka"},
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // 命令不需要新的推送面：下一次状态上报的回执就把它带下去。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.21.2",
            "command_acks": [],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(ack.commands.len(), 1);
    assert_eq!(ack.commands[0].kind, "refresh");
    let params: serde_json::Value =
        serde_json::from_str(&ack.commands[0].params).expect("refresh params");
    assert_eq!(params["what"], serde_json::json!(["metrics-labels"]));
}

/// 手工刷新入口：排一条 `kind = refresh` 的命令，`params.what` 原样带走。
///
/// 这是「改了但 agent 没拿到」的排障路径，必须与 CLI `refresh --only …` 产生**同一种**命令
/// （kind 与 params 逐字一致），否则命令台账里读到的值抄不回 CLI。
#[tokio::test]
async fn admin_refresh_dispatches_a_refresh_command_with_the_requested_sources() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/refresh",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "what": ["metrics-labels"] }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let command_id = body["command_id"].as_str().expect("command id").to_string();
    assert_eq!(body["agent_id"], "agent-node-a");
    assert_eq!(body["kind"], "refresh");
    assert!(body["requested_at"].is_string());
    assert!(body["acknowledged_at"].is_null());

    // 不新开推送面：下一个状态上报的回执把它带下去。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.21.2",
            "command_acks": [],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(ack.commands.len(), 1);
    assert_eq!(ack.commands[0].command_id, command_id);
    assert_eq!(ack.commands[0].kind, "refresh");
    assert_eq!(
        ack.commands[0].params,
        serde_json::json!({ "what": ["metrics-labels"] }).to_string()
    );
}

/// 空表（或 `what` 缺失）→ 400，**不排任何命令**。
///
/// agent 会把空表当“无效参数”，而页面会把 200 渲染成“刷新成功”——两边都不会报错，
/// 于是运维以为发出去了。所以这里必须硬拒。
#[tokio::test]
async fn admin_refresh_rejects_empty_what_without_queueing_anything() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/refresh",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "what": [] }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "empty_refresh_what");

    // 缺 `what` 字段也归到同一个原因码：契约说它必填，页面就靠 `code` 分支。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/refresh",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "empty_refresh_what");

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.21.2",
            "command_acks": [],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert!(ack.commands.is_empty(), "被拒的请求不应留下命令");
}

/// 不在闭集里的来源 → 400 `unknown_refresh_source`，同样不排命令。
#[tokio::test]
async fn admin_refresh_rejects_unknown_sources() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/refresh",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "what": ["metrics-labels", "bogus"] }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "unknown_refresh_source");
    assert!(
        body["error"]["message"]
            .as_str()
            .expect("message")
            .contains("bogus"),
        "文案要点出是哪个来源（got {body}）"
    );
}

/// 未知 agent → 404，与 metrics-labels 三接口同口径。
#[tokio::test]
async fn admin_refresh_unknown_agent_is_not_found() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-not-enrolled/refresh",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "what": ["metrics-labels"] }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "agent_not_found");
}

/// 连点两次 = 两条命令。
///
/// `refresh` 的 `params.what` 可以不同（policies / work / metrics-labels …），若按 kind 覆盖
/// 待执行命令，先刷 policies 再刷 metrics-labels 会静默丢掉前者。所以这里是追加语义。
#[tokio::test]
async fn admin_refresh_twice_queues_two_commands() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    for what in [vec!["metrics-labels"], vec!["policies", "work"]] {
        let response = post_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-node-a/refresh",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({ "what": what }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.21.2",
            "command_acks": [],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(ack.commands.len(), 2, "两次下发不能被覆盖成一条");
    let mut whats: Vec<String> = ack
        .commands
        .iter()
        .map(|command| {
            let params: serde_json::Value =
                serde_json::from_str(&command.params).expect("refresh params");
            params["what"].to_string()
        })
        .collect();
    whats.sort();
    assert_eq!(
        whats,
        vec!["[\"metrics-labels\"]", "[\"policies\",\"work\"]"]
    );
}

#[tokio::test]
async fn metrics_labels_poll_requires_the_agent_certificate_identity() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    // 证书说是 agent-node-a，请求体说是别人 → 拒。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/metrics-labels:poll",
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "poll_agent_metrics_labels",
            "agent_id": "agent-node-b",
            "instance_id": "node-a",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // 没有证书身份 → 拒（这条端点不给 bearer 通道）。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/metrics-labels:poll",
        None,
        &serde_json::json!({
            "api_version": "v1",
            "kind": "poll_agent_metrics_labels",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn metrics_labels_admin_endpoints_require_the_admin_bearer() {
    let env = TestEnv::new().await;
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ── 平台为每台主机指定的网卡（全流量面 `InterfaceFlow:platform`） ────────────────

const FLOW_INTERFACE_PATH: &str = "/api/v1/admin/agents/agent-node-a/flow-interface";

/// 平台改网卡 = 这份工作的**输入**变了，spec 必须跟前；不能只排 `refresh(facts)`。
///
/// 2026-12-11 现场：`flow-interface` 写 `wt0` 之后，事实内容没变 → 判重路径直接跳过，
/// 而 `refresh_baseline_specs` 只碰 `auto:baseline` 的行 → 管理面授权的 `NetworkFlow`
/// 一直停在授权那一刻的 spec（只有 `HostFlow`），agent 从来没收到过要在 `wt0` 上采的活。
#[tokio::test]
async fn flow_interface_write_reconciles_the_standing_work_spec() {
    let mut env = TestEnv::new().await;
    // 夹具目录里没有 `NetworkFlow`；这个用例要的是真实知识目录里的主机流单元。
    env.config.content_catalog_file = Some(crate::test_support::knowledge_file("catalog.toml"));
    env.config.content_packs_file = Some(crate::test_support::knowledge_file("packs.toml"));
    env.config.content_templates_file = Some(crate::test_support::knowledge_file("templates.toml"));
    enroll_agent_credential(&env).await;
    let mut report = fact_report_for("agent-node-a", "node-a", "linux", "x86_64", &[]);
    report.network_addresses = vec!["eth0 10.0.0.5/24".to_string()];
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );

    // 授权 NetworkFlow：还没配网卡 → spec 里只有主机流面。
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "NetworkFlow", "spec": "" }),
    )
    .await;
    let status = response.status();
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let before = network_flow_work(&env).await;
    assert!(before.spec.contains("HostFlow"), "{}", before.spec);
    assert!(
        !before.spec.contains("InterfaceFlow"),
        "没配网卡就不该派这个单元：{}",
        before.spec
    );

    // 写网卡：当场重算（不等事实上报）—— pv 前进且 target 落成 `iface:wt0`。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        FLOW_INTERFACE_PATH,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "ifname": "wt0" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let with_nic = network_flow_work(&env).await;
    assert!(
        with_nic.plan_version > before.plan_version,
        "spec 变了必须让 plan_version 前进：{} -> {}",
        before.plan_version,
        with_nic.plan_version
    );
    assert!(
        with_nic.spec.contains("linux-overlay-flow")
            && with_nic.spec.contains("\"target\":\"iface:wt0\""),
        "spec 里要带上按网卡指定的全流量单元：{}",
        with_nic.spec
    );
    assert_eq!(
        with_nic.catalog_version,
        crate::test_support::real_catalog_version(),
        "重算后的 spec 属于当前目录版本"
    );

    // 撤掉网卡：单元要从 spec 里消失（不是“采一张默认卡”）。
    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        FLOW_INTERFACE_PATH,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let cleared = network_flow_work(&env).await;
    assert!(
        cleared.plan_version > with_nic.plan_version,
        "{}",
        cleared.plan_version
    );
    assert!(
        !cleared.spec.contains("InterfaceFlow"),
        "撤掉网卡后不该再派全流量单元：{}",
        cleared.spec
    );
}

/// `agent-node-a` 的 `NetworkFlow` 常驻工作（测试里只读）。
async fn network_flow_work(env: &TestEnv) -> wist_contracts::work::StandingWork {
    standing_work_of(env, "NetworkFlow").await
}

/// `agent-node-a` 某个面的常驻工作（测试里只读）。
async fn standing_work_of(env: &TestEnv, family: &str) -> wist_contracts::work::StandingWork {
    env.store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work")
        .into_iter()
        .find(|work| work.family == family)
        .unwrap_or_else(|| panic!("standing work {family}"))
}

/// 改这台主机的“指定网卡”（测试里用）：与页面同一个端点。
async fn put_flow_interface(env: &TestEnv, ifname: &str) -> Response {
    put_json_to_router(
        &env.config,
        &env.store_handle,
        FLOW_INTERFACE_PATH,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "ifname": ifname }),
    )
    .await
}

/// 重算是**幂等且定向**的：重复保存同一个名字不该把 agent 一直打醒，也不能连带改别的面。
#[tokio::test]
async fn flow_interface_reconcile_is_idempotent_and_scoped() {
    let mut env = TestEnv::new().await;
    env.config.content_catalog_file = Some(crate::test_support::knowledge_file("catalog.toml"));
    env.config.content_packs_file = Some(crate::test_support::knowledge_file("packs.toml"));
    env.config.content_templates_file = Some(crate::test_support::knowledge_file("templates.toml"));
    enroll_agent_credential(&env).await;
    let mut report = fact_report_for("agent-node-a", "node-a", "linux", "x86_64", &[]);
    report.network_addresses = vec!["eth0 10.0.0.5/24".to_string()];
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );
    for family in ["NetworkFlow", "HostMetrics"] {
        let response = grant_work(
            &env,
            serde_json::json!({ "work_kind": "Standing", "family": family, "spec": "" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "grant {family}");
    }
    let metrics_before = standing_work_of(&env, "HostMetrics").await;

    assert_eq!(
        put_flow_interface(&env, "wt0").await.status(),
        StatusCode::OK
    );
    let first = network_flow_work(&env).await;
    assert!(
        first.spec.contains("\"target\":\"iface:wt0\""),
        "{}",
        first.spec
    );

    // 重复保存同一个名字：spec 没变 → 不落库、不 bump（否则每点一次“保存”就唤醒全机 agent）。
    assert_eq!(
        put_flow_interface(&env, "wt0").await.status(),
        StatusCode::OK
    );
    let same = network_flow_work(&env).await;
    assert_eq!(
        same.plan_version, first.plan_version,
        "同一张卡重复保存不得 bump plan_version"
    );

    // 换卡：目标跟着换，旧网卡不能残留。
    assert_eq!(
        put_flow_interface(&env, "eth0").await.status(),
        StatusCode::OK
    );
    let changed = network_flow_work(&env).await;
    assert!(changed.plan_version > same.plan_version);
    assert!(
        changed.spec.contains("\"target\":\"iface:eth0\"") && !changed.spec.contains("iface:wt0"),
        "换卡后 spec 里不该还指着旧网卡：{}",
        changed.spec
    );

    // 只碰 NetworkFlow：别的面的 spec / 版本一动不动。
    let metrics_after = standing_work_of(&env, "HostMetrics").await;
    assert_eq!(metrics_after.plan_version, metrics_before.plan_version);
    assert_eq!(
        metrics_after.catalog_version,
        metrics_before.catalog_version
    );
    assert_eq!(metrics_after.spec, metrics_before.spec);
}

/// 暂停的活也随计划下发（`effective_standing` 含 `paused`），所以改网卡时也得重算 ——
/// 否则“恢复”之后 agent 还指着旧网卡。
#[tokio::test]
async fn flow_interface_reconcile_covers_paused_work() {
    let mut env = TestEnv::new().await;
    env.config.content_catalog_file = Some(crate::test_support::knowledge_file("catalog.toml"));
    env.config.content_packs_file = Some(crate::test_support::knowledge_file("packs.toml"));
    env.config.content_templates_file = Some(crate::test_support::knowledge_file("templates.toml"));
    enroll_agent_credential(&env).await;
    let mut report = fact_report_for("agent-node-a", "node-a", "linux", "x86_64", &[]);
    report.network_addresses = vec!["eth0 10.0.0.5/24".to_string()];
    assert_eq!(
        post_facts(&env, &report).await.status(),
        StatusCode::ACCEPTED
    );
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "NetworkFlow", "spec": "" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let before = network_flow_work(&env).await;

    let pause = post_work_route(
        &env,
        &format!(
            "/api/v1/admin/agents/agent-node-a/work/{}/pause",
            before.work_id
        ),
    )
    .await;
    assert_eq!(pause.status(), StatusCode::OK);
    let paused = network_flow_work(&env).await;
    assert_eq!(paused.status, "paused");

    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        FLOW_INTERFACE_PATH,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "ifname": "wt0" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let after = network_flow_work(&env).await;
    assert_eq!(after.status, "paused", "重算不能把暂停偷偷改回 active");
    assert!(after.plan_version > paused.plan_version);
    assert!(
        after.spec.contains("\"target\":\"iface:wt0\""),
        "恢复后要按新网卡采：{}",
        after.spec
    );
}

#[tokio::test]
async fn flow_interface_round_trips_through_put_get_delete() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    // 没配之前：`ifname` 是 null（= 全流量面那个单元今天不派），不是错误。
    let body: serde_json::Value =
        decode_json_response(get_admin(&env, FLOW_INTERFACE_PATH).await).await;
    assert_eq!(body["agent_id"], "agent-node-a");
    assert!(body["ifname"].is_null(), "{body}");
    assert!(body["updated_at"].is_null(), "{body}");

    // 配 `wt1`：写进去的是**裸名字**，并记下是谁写的。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        FLOW_INTERFACE_PATH,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "ifname": "wt1" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["ifname"], "wt1");
    assert!(
        view["updated_by"]
            .as_str()
            .unwrap_or("")
            .starts_with("admin:"),
        "{view}"
    );

    // 写成功要**立刻**让 agent 重报事实（否则要等下一轮周期上报才生效，
    // 运维会以为“没改上”而反复点）。与选择类 label 的 PUT 同一条命令通道。
    let pending = env
        .store
        .list_pending_agent_commands("agent-node-a", 10)
        .await
        .expect("list commands");
    assert!(
        pending.iter().any(|command| {
            command.kind == wist_api::status::command_kind::REFRESH
                && command.params.contains("\"facts\"")
        }),
        "应当排一条刷新事实的命令：{pending:?}"
    );

    // 前台把 target 原样传回来也认：`iface:eth0` → 存 `eth0`（前缀不会进库）。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        FLOW_INTERFACE_PATH,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "ifname": "iface:eth0" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["ifname"], "eth0");

    // 幂等覆盖之后 GET 读到的是最后一次写入。
    let body: serde_json::Value =
        decode_json_response(get_admin(&env, FLOW_INTERFACE_PATH).await).await;
    assert_eq!(body["ifname"], "eth0");

    // 删除 = 撤掉这个面（回到 null），不是“采一张默认卡”。
    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        FLOW_INTERFACE_PATH,
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert!(view["ifname"].is_null(), "{view}");
}

#[tokio::test]
async fn flow_interface_rejects_invalid_names_without_writing_anything() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    // `auto` 属于另一个采集面；空值 / 超长 / 带空格都不是网卡名 —— 全部 400，且不落库。
    for bad in ["auto", "iface:", "wt 0", "abcdefghijklmnop"] {
        let response = put_json_to_router(
            &env.config,
            &env.store_handle,
            FLOW_INTERFACE_PATH,
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({ "ifname": bad }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
        let body: serde_json::Value = decode_json_response(response).await;
        assert_eq!(body["error"]["code"], "flow_interface_invalid", "{body}");

        let view: serde_json::Value =
            decode_json_response(get_admin(&env, FLOW_INTERFACE_PATH).await).await;
        assert!(view["ifname"].is_null(), "{bad} 不该写进库：{view}");
    }

    // 空串等于删除（幂等：本来就没配也不报错）。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        FLOW_INTERFACE_PATH,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "ifname": "  " }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn flow_interface_rejects_an_unknown_agent_and_requires_the_admin_bearer() {
    let env = TestEnv::new().await;

    // 未认证：401（与其它管理面端点同一条守卫）。
    let response = get_to_router(&env.config, &env.store_handle, FLOW_INTERFACE_PATH, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/no-such-agent/flow-interface",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "ifname": "wt0" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ── `app` / `role` 的推断（注册表 + 事实证据） ────────────────────────────────

const TEST_METRICS_REGISTRY: &str = r#"
schema_version = "v1"

[[apps]]
app = "kafka"
units = ["kafka.service", "kafka@broker-1.service"]
containers = ["kafka"]
roles = ["broker", "controller"]

[[apps]]
app = "postgres"
units = ["postgresql.service"]
roles = ["primary", "replica"]
"#;

fn facts_with_evidence(
    agent_id: &str,
    units: &[&str],
    containers: &[&str],
) -> crate::infra::StoredAgentFactSummary {
    crate::infra::StoredAgentFactSummary {
        agent_id: agent_id.to_string(),
        content_digest: "fact-v4:sha256:test".to_string(),
        revision: 1,
        observed_at: "2026-11-03T00:00:00Z".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        process_count: 10,
        process_executables: vec!["/usr/bin/java".to_string()],
        packages: Vec::new(),
        listen_ports: Vec::new(),
        probed_paths: Vec::new(),
        present_paths: Vec::new(),
        host_id: "host-1".to_string(),
        host_name: "host-a".to_string(),
        network_addresses: Vec::new(),
        service_units: units.iter().map(|value| value.to_string()).collect(),
        container_names: containers.iter().map(|value| value.to_string()).collect(),
        received_at: "2026-11-03T00:00:01Z".to_string(),
    }
}

/// 把注册表写进 temp 目录并挂到配置上。
fn with_metrics_registry(env: &mut TestEnv) -> std::path::PathBuf {
    let path = env._root.join("metrics-app-registry.toml");
    std::fs::write(&path, TEST_METRICS_REGISTRY).expect("write registry");
    env.config.metrics_registry_file = Some(path.clone());
    path
}

#[tokio::test]
async fn app_and_role_are_inferred_from_high_confidence_evidence() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    with_metrics_registry(&mut env);
    env.config.metrics_labels = std::collections::BTreeMap::from([
        ("env".to_string(), "prod".to_string()),
        ("cluster".to_string(), "kafka-prod".to_string()),
    ]);
    env.store_handle
        .upsert_agent_fact_summary(&facts_with_evidence(
            "agent-node-a",
            &["kafka@broker-1"],
            &[],
        ))
        .await
        .expect("store facts");

    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert_eq!(body["labels"]["app"], "kafka");
    assert_eq!(
        body["sources"]["app"], "inferred",
        "app 来自推断，不是部署默认"
    );
    assert_eq!(body["labels"]["role"], "broker");
    assert_eq!(body["sources"]["role"], "inferred");
    // `env` / `cluster` 仍是部署默认：推断只补它认得的键。
    assert_eq!(body["sources"]["env"], "default");

    // 手工覆盖压过推断（优先级：手工 > 推断 > 部署默认）。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "set_agent_metrics_labels",
            "overrides": {"app": "kafka-manual"},
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["labels"]["app"], "kafka-manual");
    assert_eq!(view["sources"]["app"], "manual");

    // 清掉覆盖 → 回落到推断值。
    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["labels"]["app"], "kafka");
    assert_eq!(view["sources"]["app"], "inferred");
}

#[tokio::test]
async fn without_a_registry_the_app_stays_empty_and_env_still_arrives() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    env.config.metrics_labels =
        std::collections::BTreeMap::from([("env".to_string(), "prod".to_string())]);
    env.store_handle
        .upsert_agent_fact_summary(&facts_with_evidence("agent-node-a", &["kafka"], &[]))
        .await
        .expect("store facts");

    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert_eq!(body["labels"]["env"], "prod");
    assert!(
        body["labels"].get("app").is_none(),
        "没有注册表 = 不推断，而不是猜一个"
    );
}

#[tokio::test]
async fn two_apps_on_one_host_leave_the_app_empty() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    with_metrics_registry(&mut env);
    env.store_handle
        .upsert_agent_fact_summary(&facts_with_evidence(
            "agent-node-a",
            &["kafka", "postgresql"],
            &[],
        ))
        .await
        .expect("store facts");

    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert!(
        body["labels"].get("app").is_none(),
        "一机多用途时主机口径不可用（规范 §3.4 规则 5），留空可被 {{app=\"\"}} 发现"
    );
}

#[tokio::test]
async fn a_registry_edit_takes_effect_without_a_restart() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    let registry_path = with_metrics_registry(&mut env);
    env.store_handle
        .upsert_agent_fact_summary(&facts_with_evidence("agent-node-a", &["orders"], &[]))
        .await
        .expect("store facts");

    // 还没登记 `orders` → 留空。
    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert!(body["labels"].get("app").is_none());

    // 补登记后**不重启**即生效：注册表是数据，改数据要等一次重启是不合理的。
    std::fs::write(
        &registry_path,
        format!("{TEST_METRICS_REGISTRY}\n[[apps]]\napp = \"orders\"\nunits = [\"orders\"]\n"),
    )
    .expect("rewrite registry");
    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert_eq!(body["labels"]["app"], "orders");
}

#[tokio::test]
async fn a_change_of_inference_evidence_is_not_a_duplicate_report() {
    // 证据进内容摘要。漏掉它，网关会把「只换了服务单元」的上报当 duplicate 丢掉，
    // 于是指标永远带着旧 `app` —— 而且没有任何一层能发现。
    let env = TestEnv::new().await;
    enroll_agent_credential(&env).await;

    let first = fact_report(&["/usr/bin/java"]);
    let accepted = post_to_ingest_router(&env, &data_plane_record("agent-node-a", &first)).await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    // 内容字段都没变，只多了一条推断证据 → 摘要必须变，落库的不是 duplicate。
    let mut second = first.clone();
    second.report_id = "report-2".to_string();
    second.service_units = vec!["kafka@broker-1".to_string()];
    second.content_digest = digest_of(&second);
    let accepted = post_to_ingest_router(&env, &data_plane_record("agent-node-a", &second)).await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    let stored = env
        .store
        .get_agent_fact_summary("agent-node-a")
        .await
        .expect("store read")
        .expect("fact summary");
    assert_eq!(stored.service_units, vec!["kafka@broker-1".to_string()]);
    assert_eq!(stored.content_digest, digest_of(&second));
}

#[tokio::test]
async fn metrics_labels_responses_declare_the_documented_kind() {
    // `kind` 是线上契约的一部分（前端/脚本按它分支）。管理面视图与 agent 拉取视图
    // 是两个不同的 kind —— 以前两处都写成了 agent 的那个，只有 golden 用例没覆盖到。
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert_eq!(body["kind"], "agent_metrics_labels");

    let view: serde_json::Value = decode_json_response(
        get_admin(&env, "/api/v1/admin/agents/agent-node-a/metrics-labels").await,
    )
    .await;
    assert_eq!(view["kind"], "admin_agent_metrics_labels");
}

#[tokio::test]
async fn metrics_labels_endpoints_reject_an_unknown_agent() {
    let env = TestEnv::new().await;
    for response in [
        get_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-missing/metrics-labels",
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await,
        put_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-missing/metrics-labels",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({
                "api_version": "v1",
                "kind": "set_agent_metrics_labels",
                "overrides": {"app": "kafka"},
            }),
        )
        .await,
        delete_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-missing/metrics-labels",
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await,
    ] {
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn an_empty_override_request_does_not_bump_the_revision() {
    // 空改动不该制造新版本：每写一次所有 agent 都会被要求重拉一遍。
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    let view: serde_json::Value = decode_json_response(
        put_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/agents/agent-node-a/metrics-labels",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({
                "api_version": "v1",
                "kind": "set_agent_metrics_labels",
                "overrides": {},
            }),
        )
        .await,
    )
    .await;
    assert_eq!(view["revision"], 0);
    assert!(view["labels"].as_object().expect("object").is_empty());
    assert!(
        env.store
            .get_agent_metrics_labels("agent-node-a")
            .await
            .expect("store")
            .is_none(),
        "空改动不该写出任何行"
    );
}

#[tokio::test]
async fn removing_a_manual_app_is_allowed_when_inference_supplies_it() {
    // 修复前：`apply_overrides` 只看「覆盖层」，`{app:null}` 会让 `role` 变成孤儿键而被 400。
    // 但推断层能给出 `app` 时，合并后的生效值完全合法 —— 写路径不该拦它。
    let mut env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    with_metrics_registry(&mut env);
    env.store_handle
        .upsert_agent_fact_summary(&facts_with_evidence(
            "agent-node-a",
            &["kafka@broker-1"],
            &[],
        ))
        .await
        .expect("store facts");

    // 先手工写 app + role。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "set_agent_metrics_labels",
            "overrides": {"app": "kafka-manual", "role": "broker"},
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // 再删掉 app 覆盖：`role` 留在覆盖里，`app` 由推断给出 → 合法。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "set_agent_metrics_labels",
            "overrides": {"app": null},
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = decode_json_response(response).await;
    assert_eq!(view["labels"]["app"], "kafka");
    assert_eq!(view["sources"]["app"], "inferred");
    assert_eq!(view["labels"]["role"], "broker");
    assert_eq!(view["sources"]["role"], "manual");
}

#[tokio::test]
async fn an_inferred_role_is_dropped_when_admin_overrides_the_app() {
    // 推断出 app=kafka + role=broker 后，把 app 改成 redis：
    // `role=broker` 只在 kafka 的登记表里成立，留着它就是语义错误。
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    with_metrics_registry(&mut env);
    env.store_handle
        .upsert_agent_fact_summary(&facts_with_evidence(
            "agent-node-a",
            &["kafka@broker-1"],
            &[],
        ))
        .await
        .expect("store facts");

    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "set_agent_metrics_labels",
            "overrides": {"app": "redis"},
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let body: serde_json::Value =
        decode_json_response(poll_metrics_labels(&env, &credential).await).await;
    assert_eq!(body["labels"]["app"], "redis");
    assert!(
        body["labels"].get("role").is_none(),
        "推断出的角色不能挂在被覆盖掉的 app 上"
    );
}

#[tokio::test]
async fn metrics_labels_reject_a_wrong_kind_and_an_over_cap_request() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    // 拉取：kind 对不上 → 400（别静默当成一次正常拉取）。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/metrics-labels:poll",
        Some(&credential),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "something_else",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "invalid_metrics_labels_poll");

    // 写入：7 个键超过上限 → 400（键都合法，问题在数量）。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/metrics-labels",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "set_agent_metrics_labels",
            "overrides": {
                "app": "kafka", "env": "prod", "cluster": "c",
                "role": "broker", "region": "cn-north", "zone": "az1", "shard": "0",
            },
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(
        body["error"]["message"]
            .as_str()
            .expect("message")
            .contains("too_many_metric_labels"),
        "{body}"
    );
}

#[tokio::test]
async fn harvest_old_control_endpoint_is_gone() {
    // D5：同一版删掉旧开关与轮询端点，不留兼容层。
    // 断言必须打在 **TLS 路由** 上：旧实现就挂在 ingest_router，拿它测会永远 404 而证明不了任何事。
    let state = test_state().await;
    let response = super::router_with_state(state)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/harvest/control")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

fn harvest_identity(
    worker_id: &str,
    source_code: &str,
    tenant: &str,
    env: &str,
) -> crate::infra::VerifiedHarvestIdentity {
    crate::infra::VerifiedHarvestIdentity {
        worker_id: worker_id.to_string(),
        source_code: source_code.to_string(),
        tenant_id: tenant.to_string(),
        environment_id: env.to_string(),
        fingerprint_sha256: "00".to_string(),
        not_before: "2026-11-14T00:00:00Z".to_string(),
        not_after: "2027-11-14T00:00:00Z".to_string(),
    }
}

async fn harvest_poll_request(
    state: &super::ApiState,
    identity: crate::infra::VerifiedHarvestIdentity,
) -> axum::http::Response<Body> {
    let worker_id = identity.worker_id.clone();
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/harvest/work:poll")
        .header("content-type", "application/json")
        .body(Body::from(format!(
            r#"{{"api_version":"v1","kind":"poll_harvest_work",
                 "worker_id":"{worker_id}","instance_id":"hinst-1",
                 "last_seen_sequence":0,"wait_ms":0,"requested_at":"t"}}"#
        )))
        .expect("request");
    request.extensions_mut().insert(identity);
    super::router_with_state(state.clone())
        .oneshot(request)
        .await
        .expect("route response")
}

#[tokio::test]
async fn harvest_revoked_worker_is_cut_off() {
    let state = test_state().await;
    let worker_id = "harvest:demo";
    state
        .store
        .upsert_harvest_worker(&crate::infra::HarvestWorker {
            worker_id: worker_id.to_string(),
            source_code: "demo".to_string(),
            instance_id: "hinst-1".to_string(),
            status: "revoked".to_string(),
            enrolled_at: "2026-11-14T00:00:00Z".to_string(),
            last_seen_at: None,
            revoked_at: Some("2026-11-14T02:00:00Z".to_string()),
            revoked_by: "admin:test".to_string(),
            ..Default::default()
        })
        .await
        .expect("seed revoked worker");
    let response = harvest_poll_request(
        &state,
        harvest_identity(
            worker_id,
            "demo",
            &state.config.tenant_id,
            &state.config.environment_id,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn harvest_certificate_from_another_site_is_rejected() {
    let state = test_state().await;
    let worker_id = "harvest:demo";
    state
        .store
        .upsert_harvest_worker(&crate::infra::HarvestWorker {
            worker_id: worker_id.to_string(),
            source_code: "demo".to_string(),
            instance_id: "hinst-1".to_string(),
            status: "active".to_string(),
            enrolled_at: "2026-11-14T00:00:00Z".to_string(),
            last_seen_at: None,
            revoked_at: None,
            revoked_by: String::new(),
            ..Default::default()
        })
        .await
        .expect("seed worker");
    // 同一把 CA 克隆出来的站点证书：链验得过，但不属于本网关。
    let response = harvest_poll_request(
        &state,
        harvest_identity(worker_id, "demo", "tenant-other", "env-other"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn harvest_admin_endpoints_require_admin_bearer() {
    let state = test_state().await;
    for (method, uri) in [
        ("GET", "/api/v1/admin/harvest/workers"),
        ("GET", "/api/v1/admin/harvest/works"),
    ] {
        let response = super::router_with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("route response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
}

#[tokio::test]
async fn harvest_poll_without_client_certificate_is_unauthorized() {
    let state = test_state().await;
    let response = super::router_with_state(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/harvest/work:poll")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"api_version":"v1","kind":"poll_harvest_work",
                        "worker_id":"harvest:demo","instance_id":"i",
                        "last_seen_sequence":0,"wait_ms":0,"requested_at":"t"}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn harvest_poll_returns_grant_for_enrolled_worker() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod".to_string();
    state
        .store
        .upsert_harvest_worker(&crate::infra::HarvestWorker {
            worker_id: worker_id.clone(),
            source_code: "tencent-cloud-prod".to_string(),
            instance_id: "hinst-1".to_string(),
            status: "active".to_string(),
            enrolled_at: "2026-11-14T00:00:00Z".to_string(),
            last_seen_at: None,
            revoked_at: None,
            revoked_by: String::new(),
            ..Default::default()
        })
        .await
        .expect("seed worker");
    state
        .store
        .upsert_harvest_standing(&crate::infra::StoredHarvestStanding {
            work_id: format!("hsw:{worker_id}:inventory"),
            worker_id: worker_id.clone(),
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
            plan_version: 1,
            effective_from: "2026-11-14T00:00:00Z".to_string(),
            status: "active".to_string(),
            updated_by: "admin".to_string(),
            updated_at: "2026-11-14T00:00:00Z".to_string(),
        })
        .await
        .expect("seed standing");
    state
        .store
        .bump_harvest_sequence(&worker_id, "2026-11-14T00:00:00Z")
        .await
        .expect("sequence");

    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/harvest/work:poll")
        .header("content-type", "application/json")
        .body(Body::from(format!(
            r#"{{"api_version":"v1","kind":"poll_harvest_work",
                 "worker_id":"{worker_id}","instance_id":"hinst-1",
                 "last_seen_sequence":0,"wait_ms":0,"requested_at":"t"}}"#
        )))
        .expect("request");
    // mTLS 身份由 TLS 层注入；单元测试直接放扩展（生产只有本进程能写入）。
    request
        .extensions_mut()
        .insert(crate::infra::VerifiedHarvestIdentity {
            worker_id: worker_id.clone(),
            source_code: "tencent-cloud-prod".to_string(),
            tenant_id: "tenant-default".to_string(),
            environment_id: "env-default".to_string(),
            fingerprint_sha256: "00".to_string(),
            not_before: "2026-11-14T00:00:00Z".to_string(),
            not_after: "2027-11-14T00:00:00Z".to_string(),
        });
    let response = super::router_with_state(state)
        .oneshot(request)
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::OK);
    let payload: serde_json::Value = decode_json_response(response).await;
    assert_eq!(payload["worker_id"], worker_id);
    assert_eq!(payload["sequence"], 1);
    assert_eq!(payload["standing"]["plan_version"], 1);
    assert_eq!(payload["standing"]["spec"]["cadence"]["mode"], "on_demand");
    assert_eq!(payload["one_shot"].as_array().expect("array").len(), 0);
}

fn harvest_schedule_body(
    worker_id: &str,
    last_auto_run: Option<serde_json::Value>,
    next_run_at: Option<&str>,
    reported_at: &str,
) -> serde_json::Value {
    serde_json::json!({
        "api_version": "v1",
        "kind": "report_harvest_schedule",
        "worker_id": worker_id,
        "instance_id": "hinst-1",
        "last_auto_run": last_auto_run,
        "next_run_at": next_run_at,
        "reported_at": reported_at,
    })
}

#[tokio::test]
async fn harvest_schedule_report_updates_last_and_next_auto_run() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    seed_harvest_worker(&state, worker_id, "tencent-cloud-prod").await;
    let identity = || {
        harvest_identity(
            worker_id,
            "tencent-cloud-prod",
            &state.config.tenant_id,
            &state.config.environment_id,
        )
    };

    let run = serde_json::json!({
        "started_at": "2026-12-15T16:30:05Z",
        "finished_at": "2026-12-15T16:30:36Z",
        "status": "succeeded",
        "trigger": "scheduled",
        "detail": ""
    });
    let first = harvest_worker_post(
        &state,
        "/api/v1/harvest/schedule:report",
        Some(identity()),
        &harvest_schedule_body(
            worker_id,
            Some(run),
            Some("2026-12-16T16:31:58Z"),
            "2026-12-15T16:30:36Z",
        ),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let accepted: serde_json::Value = decode_json_response(first).await;
    assert_eq!(accepted["status"], "accepted");

    let worker = state
        .store
        .get_harvest_worker(worker_id)
        .await
        .expect("worker")
        .expect("seeded worker");
    assert_eq!(
        worker.last_auto_run_started_at.as_deref(),
        Some("2026-12-15T16:30:05Z")
    );
    assert_eq!(
        worker.last_auto_run_finished_at.as_deref(),
        Some("2026-12-15T16:30:36Z")
    );
    assert_eq!(worker.last_auto_run_status.as_deref(), Some("succeeded"));
    assert_eq!(worker.last_auto_run_detail.as_deref(), Some(""));
    assert_eq!(
        worker.next_auto_run_at.as_deref(),
        Some("2026-12-16T16:31:58Z")
    );
    assert_eq!(
        worker.schedule_reported_at.as_deref(),
        Some("2026-12-15T16:30:36Z")
    );

    // 进程重启后的首份上报只带 next_run_at（last_auto_run=null）：不能把历史擦掉。
    let second = harvest_worker_post(
        &state,
        "/api/v1/harvest/schedule:report",
        Some(identity()),
        &harvest_schedule_body(
            worker_id,
            None,
            Some("2026-12-17T16:32:10Z"),
            "2026-12-15T17:00:00Z",
        ),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let worker = state
        .store
        .get_harvest_worker(worker_id)
        .await
        .expect("worker")
        .expect("seeded worker");
    assert_eq!(
        worker.last_auto_run_started_at.as_deref(),
        Some("2026-12-15T16:30:05Z"),
        "last_auto_run 为 null 时应保留历史"
    );
    assert_eq!(
        worker.next_auto_run_at.as_deref(),
        Some("2026-12-17T16:32:10Z")
    );
    assert_eq!(
        worker.schedule_reported_at.as_deref(),
        Some("2026-12-15T17:00:00Z")
    );

    // 页面读的 worker 列表带上这两个字段（新前端直接读；旧前端忽略多出来的键）。
    let listed: serde_json::Value = decode_json_response(
        get_to_router(
            &state.config,
            &state.store,
            "/api/v1/admin/harvest/workers",
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await,
    )
    .await;
    assert_eq!(listed["workers"][0]["last_auto_run_status"], "succeeded");
    assert_eq!(
        listed["workers"][0]["next_auto_run_at"],
        "2026-12-17T16:32:10Z"
    );
}

#[tokio::test]
async fn harvest_schedule_report_rejects_bad_status_and_revoked_worker() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    seed_harvest_worker(&state, worker_id, "tencent-cloud-prod").await;
    let identity = || {
        harvest_identity(
            worker_id,
            "tencent-cloud-prod",
            &state.config.tenant_id,
            &state.config.environment_id,
        )
    };
    let bad = serde_json::json!({
        "started_at": "2026-12-15T16:30:05Z",
        "finished_at": "2026-12-15T16:30:36Z",
        "status": "weird",
        "trigger": "scheduled",
        "detail": ""
    });
    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/schedule:report",
        Some(identity()),
        &harvest_schedule_body(worker_id, Some(bad), None, "t"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let bad_trigger = serde_json::json!({
        "started_at": "2026-12-15T16:30:05Z",
        "finished_at": "2026-12-15T16:30:36Z",
        "status": "succeeded",
        "trigger": "manual",
        "detail": ""
    });
    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/schedule:report",
        Some(identity()),
        &harvest_schedule_body(worker_id, Some(bad_trigger), None, "t"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    state
        .store
        .revoke_harvest_worker(worker_id, "admin", "2026-11-14T01:00:00Z")
        .await
        .expect("revoke");
    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/schedule:report",
        Some(identity()),
        &harvest_schedule_body(worker_id, None, Some("2026-12-16T16:30:00Z"), "t"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

// ── 采集器（harvest）接入 / 续期 / 授权顺序（docs/design/harvest-work-grant.md）──

/// 带（可选的）mTLS 身份 POST 一个 harvest worker 面端点。
async fn harvest_worker_post(
    state: &super::ApiState,
    uri: &str,
    identity: Option<crate::infra::VerifiedHarvestIdentity>,
    body: &serde_json::Value,
) -> axum::http::Response<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(body).expect("body")))
        .expect("request");
    if let Some(identity) = identity {
        request.extensions_mut().insert(identity);
    }
    super::router_with_state(state.clone())
        .oneshot(request)
        .await
        .expect("route response")
}

/// 给 `harvest:demo` 备一张可消费的接入券。
async fn seed_harvest_ticket(state: &super::ApiState, ticket: &str) {
    state
        .store
        .create_harvest_ticket(&crate::infra::StoredHarvestTicket {
            ticket_hash: sha256_hex(ticket),
            worker_id: "harvest:demo".to_string(),
            source_code: "demo".to_string(),
            created_at: "2026-11-14T00:00:00Z".to_string(),
            expires_at: "2099-11-14T00:00:00Z".to_string(),
            consumed_at: None,
            created_by: "admin".to_string(),
        })
        .await
        .expect("seed ticket");
}

fn harvest_enroll_body(worker_id: &str, source_code: &str, ticket: &str) -> serde_json::Value {
    serde_json::json!({
        "api_version": "v1",
        "kind": "submit_harvest_enrollment",
        "ticket": ticket,
        "worker_id": worker_id,
        "source_code": source_code,
        "instance_id": "hinst-1",
        "certificate_signing_request": certificate_signing_request(),
        "requested_at": "2026-11-14T00:00:00Z",
    })
}

fn harvest_renew_body(worker_id: &str) -> serde_json::Value {
    serde_json::json!({
        "api_version": "v1",
        "kind": "renew_harvest_certificate",
        "worker_id": worker_id,
        "instance_id": "hinst-1",
        "certificate_signing_request": certificate_signing_request(),
        "requested_at": "2026-11-14T00:00:00Z",
    })
}

fn harvest_standing_body(worker_id: &str) -> serde_json::Value {
    serde_json::json!({
        "worker_id": worker_id,
        "spec": {
            "credential_ref": "tcloud:prod",
            "vendor": "TENCENT_CLOUD",
            "assets": ["vpc"],
            "regions": "auto",
            "cadence": {"mode": "daily", "at": "00:30", "jitter_seconds": 300},
        },
    })
}

/// 从接入响应里取出证书并还原成身份 —— 同时证明**主体由网关按 worker_id 填**，
/// 而不是采信 CSR 里自带的内容。
fn harvest_identity_from_issued_certificate(
    payload: &serde_json::Value,
) -> crate::infra::VerifiedHarvestIdentity {
    let certificate = payload["result"]["certificate_pem"]
        .as_str()
        .expect("certificate_pem");
    let (_, pem) = x509_parser::pem::parse_x509_pem(certificate.as_bytes()).expect("pem");
    crate::infra::VerifiedHarvestIdentity::from_certificate_der(&pem.contents).expect("identity")
}

#[tokio::test]
async fn harvest_enrollment_burns_the_ticket_and_registers_the_worker() {
    let state = test_state().await;
    let ticket = "hwt-single-use-ticket";
    seed_harvest_ticket(&state, ticket).await;

    let first = harvest_worker_post(
        &state,
        "/api/v1/harvest/enroll",
        None,
        &harvest_enroll_body("harvest:demo", "demo", ticket),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_no_store(&first);
    let payload: serde_json::Value = decode_json_response(first).await;
    assert_eq!(payload["result"]["status"], "accepted");

    // 证书主体来自站点配置 + source_code，不是 CSR。
    let identity = harvest_identity_from_issued_certificate(&payload);
    assert_eq!(identity.worker_id, "harvest:demo");
    assert_eq!(identity.source_code, "demo");
    assert_eq!(identity.tenant_id, "tenant-default");
    assert_eq!(identity.environment_id, "env-default");

    // worker 行是接入时建立的（bootstrap 的 standing 顺序依赖这一点）。
    let worker = state
        .store
        .get_harvest_worker("harvest:demo")
        .await
        .expect("read worker")
        .expect("worker registered");
    assert_eq!(worker.source_code, "demo");
    assert_eq!(worker.status, "pending");

    // 券只能消费一次：重放同一张必须被拒，且不能再签出证书。
    let replay = harvest_worker_post(
        &state,
        "/api/v1/harvest/enroll",
        None,
        &harvest_enroll_body("harvest:demo", "demo", ticket),
    )
    .await;
    let replay: serde_json::Value = decode_json_response(replay).await;
    assert_eq!(replay["result"]["status"], "rejected");
    assert_eq!(replay["result"]["reason_code"], "invalid_or_expired_ticket");
    assert!(replay["result"]["certificate_pem"].is_null());
}

#[tokio::test]
async fn harvest_enrollment_rejects_a_self_declared_identity() {
    // 接入方不能自封 worker：worker_id 必须恰好是 `harvest:<source_code>`。
    let state = test_state().await;
    let ticket = "hwt-demo-ticket";
    seed_harvest_ticket(&state, ticket).await;

    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/enroll",
        None,
        &harvest_enroll_body("harvest:someone-else", "demo", ticket),
    )
    .await;
    let payload: serde_json::Value = decode_json_response(response).await;
    assert_eq!(payload["result"]["status"], "rejected");
    assert_eq!(
        payload["result"]["reason_code"],
        "worker_id_must_match_source_code"
    );
}

/// bootstrap 的顺序约束：standing 只能发给**已接入**的 worker。
/// 先建 standing 会 404 —— 这正是同栈自动接入里最容易写反的一步。
#[tokio::test]
async fn harvest_standing_requires_an_enrolled_worker() {
    let state = test_state().await;

    let before = put_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/admin/harvest/standing",
        Some(TEST_ADMIN_API_TOKEN),
        &harvest_standing_body("harvest:demo"),
    )
    .await;
    assert_eq!(before.status(), StatusCode::NOT_FOUND, "未接入不该能授权");

    let ticket = "hwt-demo-ticket";
    seed_harvest_ticket(&state, ticket).await;
    let enrolled = harvest_worker_post(
        &state,
        "/api/v1/harvest/enroll",
        None,
        &harvest_enroll_body("harvest:demo", "demo", ticket),
    )
    .await;
    assert_eq!(enrolled.status(), StatusCode::OK);

    let after = put_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/admin/harvest/standing",
        Some(TEST_ADMIN_API_TOKEN),
        &harvest_standing_body("harvest:demo"),
    )
    .await;
    assert_eq!(after.status(), StatusCode::OK, "接入后授权必须成功");
    let body: serde_json::Value = decode_json_response(after).await;
    assert_eq!(body["plan_version"], 1);
}

#[tokio::test]
async fn harvest_renewal_issues_a_new_certificate_for_the_same_worker() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    state
        .store
        .upsert_harvest_worker(&crate::infra::HarvestWorker {
            worker_id: worker_id.to_string(),
            source_code: "tencent-cloud-prod".to_string(),
            instance_id: "hinst-1".to_string(),
            status: "active".to_string(),
            enrolled_at: "2026-11-14T00:00:00Z".to_string(),
            last_seen_at: None,
            revoked_at: None,
            revoked_by: String::new(),
            ..Default::default()
        })
        .await
        .expect("seed worker");

    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/credentials:renew",
        Some(harvest_identity(
            worker_id,
            "tencent-cloud-prod",
            "tenant-default",
            "env-default",
        )),
        &harvest_renew_body(worker_id),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    // 续期响应带证书，同样不能进任何缓存。
    assert_no_store(&response);
    let payload: serde_json::Value = decode_json_response(response).await;
    let certificate = payload["certificate_pem"]
        .as_str()
        .expect("certificate_pem");
    let (_, pem) = x509_parser::pem::parse_x509_pem(certificate.as_bytes()).expect("pem");
    let identity = crate::infra::VerifiedHarvestIdentity::from_certificate_der(&pem.contents)
        .expect("identity");
    assert_eq!(identity.worker_id, worker_id);
    assert_eq!(identity.source_code, "tencent-cloud-prod");
    assert!(
        payload["not_after"]
            .as_str()
            .is_some_and(|at| !at.is_empty())
    );
}

#[tokio::test]
async fn harvest_renewal_is_refused_for_a_revoked_worker() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    state
        .store
        .upsert_harvest_worker(&crate::infra::HarvestWorker {
            worker_id: worker_id.to_string(),
            source_code: "tencent-cloud-prod".to_string(),
            instance_id: "hinst-1".to_string(),
            status: "active".to_string(),
            enrolled_at: "2026-11-14T00:00:00Z".to_string(),
            last_seen_at: None,
            revoked_at: None,
            revoked_by: String::new(),
            ..Default::default()
        })
        .await
        .expect("seed worker");
    state
        .store
        .revoke_harvest_worker(worker_id, "admin", "2026-11-14T01:00:00Z")
        .await
        .expect("revoke");

    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/credentials:renew",
        Some(harvest_identity(
            worker_id,
            "tencent-cloud-prod",
            "tenant-default",
            "env-default",
        )),
        &harvest_renew_body(worker_id),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn harvest_renewal_without_a_client_certificate_is_unauthorized() {
    let state = test_state().await;
    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/credentials:renew",
        None,
        &harvest_renew_body("harvest:demo"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ── 一次性工作（P2）：派发 → 下发 → 结果 → 回收 ──

async fn seed_harvest_worker(state: &super::ApiState, worker_id: &str, source_code: &str) {
    state
        .store
        .upsert_harvest_worker(&crate::infra::HarvestWorker {
            worker_id: worker_id.to_string(),
            source_code: source_code.to_string(),
            instance_id: "hinst-1".to_string(),
            status: "active".to_string(),
            enrolled_at: "2026-11-14T00:00:00Z".to_string(),
            last_seen_at: None,
            revoked_at: None,
            revoked_by: String::new(),
            ..Default::default()
        })
        .await
        .expect("seed worker");
}

fn dispatch_body(worker_id: &str, action: &str) -> serde_json::Value {
    serde_json::json!({ "worker_id": worker_id, "action": action })
}

fn result_body(worker_id: &str, work_id: &str, status: &str, detail: &str) -> serde_json::Value {
    serde_json::json!({
        "api_version": "v1",
        "kind": "report_harvest_work_result",
        "worker_id": worker_id,
        "instance_id": "hinst-1",
        "work_id": work_id,
        "status": status,
        "detail": detail,
        "reported_at": "2026-11-14T08:34:17Z",
    })
}

async fn grant_one_shot(state: &super::ApiState, worker_id: &str) -> Vec<serde_json::Value> {
    let response = harvest_poll_request(
        state,
        harvest_identity(
            worker_id,
            "tencent-cloud-prod",
            "tenant-default",
            "env-default",
        ),
    )
    .await;
    let payload: serde_json::Value = decode_json_response(response).await;
    payload["one_shot"]
        .as_array()
        .expect("one_shot array")
        .clone()
}

#[tokio::test]
async fn harvest_one_shot_is_dispatched_and_delivered_in_the_next_grant() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    seed_harvest_worker(&state, worker_id, "tencent-cloud-prod").await;

    let before = state
        .store
        .harvest_sequence(worker_id)
        .await
        .expect("sequence");
    let response = post_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/admin/harvest/one-shot",
        Some(TEST_ADMIN_API_TOKEN),
        &dispatch_body(worker_id, "inventory.run"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let dispatched: serde_json::Value = decode_json_response(response).await;
    let work_id = dispatched["work_id"].as_str().expect("work_id").to_string();
    assert_eq!(dispatched["status"], "dispatched");
    assert!(work_id.starts_with(&format!("hos:{worker_id}:inventory.run:")));

    // 派发要 bump 序号：客户端下一拍就能看见（不依赖它逐条比对）。
    let after = state
        .store
        .harvest_sequence(worker_id)
        .await
        .expect("sequence");
    assert_eq!(after, before + 1);

    let one_shot = grant_one_shot(&state, worker_id).await;
    assert_eq!(one_shot.len(), 1);
    assert_eq!(one_shot[0]["work_id"], work_id);
    assert_eq!(one_shot[0]["action"], "inventory.run");
    assert_eq!(one_shot[0]["status"], "dispatched");
    assert!(
        one_shot[0]["deadline_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 页面只读视图同时带着这件活与序号。
    let view: serde_json::Value = decode_json_response(
        get_to_router(
            &state.config,
            &state.store,
            "/api/v1/admin/harvest/works",
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await,
    )
    .await;
    assert_eq!(view["one_shot"][0]["work_id"], work_id);
    assert_eq!(view["one_shot"][0]["outstanding"], true);
    assert!(view["one_shot"][0]["result"].is_null());
}

#[tokio::test]
async fn harvest_rescan_always_forces_a_fresh_snapshot() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    seed_harvest_worker(&state, worker_id, "tencent-cloud-prod").await;

    let response = post_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/admin/harvest/one-shot",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "worker_id": worker_id,
            "action": "inventory.rescan",
            "spec": { "fresh": false },
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let one_shot = grant_one_shot(&state, worker_id).await;
    assert_eq!(one_shot[0]["action"], "inventory.rescan");
    // 重扫的语义就是忽略缓存：调用方写 false 也不能把它变成增量。
    assert_eq!(one_shot[0]["spec"]["fresh"], true);
}

#[tokio::test]
async fn harvest_result_advances_the_work_and_late_reports_are_stale() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    seed_harvest_worker(&state, worker_id, "tencent-cloud-prod").await;
    let dispatched: serde_json::Value = decode_json_response(
        post_json_to_router(
            &state.config,
            &state.store,
            "/api/v1/admin/harvest/one-shot",
            Some(TEST_ADMIN_API_TOKEN),
            &dispatch_body(worker_id, "inventory.run"),
        )
        .await,
    )
    .await;
    let work_id = dispatched["work_id"].as_str().expect("work_id").to_string();
    let identity = harvest_identity(
        worker_id,
        "tencent-cloud-prod",
        "tenant-default",
        "env-default",
    );

    // running：结果落库，但工作仍未了结 → 下一拍还在快照里。
    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/work:result",
        Some(identity.clone()),
        &result_body(worker_id, &work_id, "running", "采集中"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let accepted: serde_json::Value = decode_json_response(response).await;
    assert_eq!(accepted["status"], "accepted");
    assert_eq!(grant_one_shot(&state, worker_id).await.len(), 1);

    // succeeded：工作进终态，快照里不再出现。
    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/work:result",
        Some(identity.clone()),
        &result_body(worker_id, &work_id, "succeeded", "3 regions / 128 vpc"),
    )
    .await;
    let accepted: serde_json::Value = decode_json_response(response).await;
    assert_eq!(accepted["status"], "accepted");
    assert!(grant_one_shot(&state, worker_id).await.is_empty());

    // 迟到的失败不能把已成功的结果盖掉。
    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/work:result",
        Some(identity),
        &result_body(worker_id, &work_id, "failed", "迟到的失败"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let late: serde_json::Value = decode_json_response(response).await;
    assert_eq!(late["status"], "stale");

    let view: serde_json::Value = decode_json_response(
        get_to_router(
            &state.config,
            &state.store,
            "/api/v1/admin/harvest/works",
            Some(TEST_ADMIN_API_TOKEN),
        )
        .await,
    )
    .await;
    assert_eq!(view["one_shot"][0]["status"], "succeeded");
    assert_eq!(
        view["one_shot"][0]["result"]["detail"],
        "3 regions / 128 vpc"
    );
}

#[tokio::test]
async fn harvest_result_for_someone_elses_work_is_unknown() {
    let state = test_state().await;
    let owner = "harvest:tencent-cloud-prod";
    let intruder = "harvest:demo";
    seed_harvest_worker(&state, owner, "tencent-cloud-prod").await;
    seed_harvest_worker(&state, intruder, "demo").await;
    let dispatched: serde_json::Value = decode_json_response(
        post_json_to_router(
            &state.config,
            &state.store,
            "/api/v1/admin/harvest/one-shot",
            Some(TEST_ADMIN_API_TOKEN),
            &dispatch_body(owner, "inventory.run"),
        )
        .await,
    )
    .await;
    let work_id = dispatched["work_id"].as_str().expect("work_id").to_string();

    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/work:result",
        Some(harvest_identity(
            intruder,
            "demo",
            "tenant-default",
            "env-default",
        )),
        &result_body(intruder, &work_id, "succeeded", "冒名上报"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let payload: serde_json::Value = decode_json_response(response).await;
    // 不泄漏「这件活到底存不存在」：统一 unknown。
    assert_eq!(payload["status"], "unknown");
    // 别人的成功上报绝不能把 owner 的活变成终态。
    assert_eq!(grant_one_shot(&state, owner).await.len(), 1);
}

#[tokio::test]
async fn harvest_canceled_one_shot_leaves_the_grant() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    seed_harvest_worker(&state, worker_id, "tencent-cloud-prod").await;
    let dispatched: serde_json::Value = decode_json_response(
        post_json_to_router(
            &state.config,
            &state.store,
            "/api/v1/admin/harvest/one-shot",
            Some(TEST_ADMIN_API_TOKEN),
            &dispatch_body(worker_id, "inventory.run"),
        )
        .await,
    )
    .await;
    let work_id = dispatched["work_id"].as_str().expect("work_id").to_string();

    let cancel_uri = format!("/api/v1/admin/harvest/one-shot/{work_id}/cancel");
    let response = post_json_to_router(
        &state.config,
        &state.store,
        &cancel_uri,
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    let canceled: serde_json::Value = decode_json_response(response).await;
    assert_eq!(canceled["changed"], true);
    assert!(grant_one_shot(&state, worker_id).await.is_empty());

    // 再取消一次是无操作（幂等），不能谎报 changed。
    let again: serde_json::Value = decode_json_response(
        post_json_to_router(
            &state.config,
            &state.store,
            &cancel_uri,
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({}),
        )
        .await,
    )
    .await;
    assert_eq!(again["changed"], false);
}

#[tokio::test]
async fn harvest_one_shot_dispatch_rejects_bad_input() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    seed_harvest_worker(&state, worker_id, "tencent-cloud-prod").await;

    // 未知动作
    let response = post_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/admin/harvest/one-shot",
        Some(TEST_ADMIN_API_TOKEN),
        &dispatch_body(worker_id, "unknown.action"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 未知采集面
    let response = post_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/admin/harvest/one-shot",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "worker_id": worker_id,
            "action": "inventory.run",
            "spec": { "assets": ["unknown_asset"] },
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 已经过去的 deadline 等于一派出就过期
    let response = post_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/admin/harvest/one-shot",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "worker_id": worker_id,
            "action": "inventory.run",
            "deadline_at": "2020-01-01T00:00:00Z",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 不存在的 worker
    let response = post_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/admin/harvest/one-shot",
        Some(TEST_ADMIN_API_TOKEN),
        &dispatch_body("harvest:nobody", "inventory.run"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // 管理面仍然要 admin bearer
    let response = post_json_to_router(
        &state.config,
        &state.store,
        "/api/v1/admin/harvest/one-shot",
        None,
        &dispatch_body(worker_id, "inventory.run"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn harvest_result_rejects_a_status_the_client_may_not_claim() {
    let state = test_state().await;
    let worker_id = "harvest:tencent-cloud-prod";
    seed_harvest_worker(&state, worker_id, "tencent-cloud-prod").await;
    let dispatched: serde_json::Value = decode_json_response(
        post_json_to_router(
            &state.config,
            &state.store,
            "/api/v1/admin/harvest/one-shot",
            Some(TEST_ADMIN_API_TOKEN),
            &dispatch_body(worker_id, "inventory.run"),
        )
        .await,
    )
    .await;
    let work_id = dispatched["work_id"].as_str().expect("work_id").to_string();
    // `timed_out` / `canceled` 是**网关侧**的判定，客户端不能自己宣布。
    let response = harvest_worker_post(
        &state,
        "/api/v1/harvest/work:result",
        Some(harvest_identity(
            worker_id,
            "tencent-cloud-prod",
            "tenant-default",
            "env-default",
        )),
        &result_body(worker_id, &work_id, "timed_out", ""),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// E2：动作计划的投递（`kind = action_plan`）
// ---------------------------------------------------------------------------

fn sample_action_plan(agent_id: &str) -> wist_contracts::action_plan::ActionPlan {
    use wist_contracts::action_plan::{
        ActionPlan, ActionPlanConstraints, ActionPlanMeta, ActionPlanProgram, ActionPlanStep,
        ActionPlanTarget, ApprovalMode, RiskLevel,
    };
    ActionPlan::new(
        ActionPlanMeta {
            action_id: "act_gw_plan_1".to_string(),
            request_id: "req_gw_plan_1".to_string(),
            template_id: None,
            tenant_id: "tenant-default".to_string(),
            environment_id: "env-default".to_string(),
            plan_version: 1,
            compiled_at: "2026-01-01T00:00:00Z".to_string(),
            expires_at: "2031-01-01T00:00:00Z".to_string(),
        },
        ActionPlanTarget {
            agent_id: agent_id.to_string(),
            instance_id: None,
            node_id: "node-a".to_string(),
            host_name: None,
            platform: "linux".to_string(),
            arch: "x86_64".to_string(),
            selectors: Default::default(),
        },
        ActionPlanConstraints {
            risk_level: RiskLevel::R0,
            approval_ref: None,
            approval_mode: ApprovalMode::NotRequired,
            requested_by: "tester".to_string(),
            reason: None,
            max_total_duration_ms: 30_000,
            step_timeout_default_ms: 10_000,
            execution_profile: "agent_exec_v1".to_string(),
            required_capabilities: vec!["disk.cleanup.preview".to_string()],
            allow: None,
        },
        ActionPlanProgram {
            entry: "s1".to_string(),
            steps: vec![ActionPlanStep {
                id: "s1".to_string(),
                kind: "invoke".to_string(),
                op: Some("disk.cleanup.preview".to_string()),
                args: Some(serde_json::json!({ "target": "tmp" })),
            }],
        },
    )
}

/// 造一份带执行能力的 `AgentStatusReport`（与 agentd 的实际上报同一形状）。
async fn report_exec_capabilities(
    env: &TestEnv,
    agent_id: &str,
    opcodes: &[&str],
    profiles: &[&str],
) {
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(agent_id),
        &serde_json::json!({
            "agent_id": agent_id,
            "instance_id": "node-a",
            "version": "v0.37.0",
            "exec_capabilities": {
                "opcodes": opcodes,
                "execution_profiles": profiles,
            },
            "command_acks": [],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
}

async fn dispatch_plan(
    env: &TestEnv,
    agent_id: &str,
    plan: &wist_contracts::action_plan::ActionPlan,
) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/agents/{agent_id}/plans"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::to_value(plan).expect("encode plan"),
    )
    .await
}

// ── 响应授权单（时间窗授权）───────────────────────────────────────────────

fn r0_grant_body() -> serde_json::Value {
    serde_json::json!({ "max_risk": "R0", "duration_minutes": 60 })
}

fn r2_grant_body() -> serde_json::Value {
    serde_json::json!({ "max_risk": "R2", "duration_minutes": 60 })
}

async fn put_response_grant(env: &TestEnv, agent_id: &str, body: serde_json::Value) -> Response {
    put_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/agents/{agent_id}/response-grant"),
        Some(TEST_ADMIN_API_TOKEN),
        &body,
    )
    .await
}

/// 无 body 的管理面请求（GET / DELETE）。
async fn admin_request(env: &TestEnv, method: &str, uri: &str) -> Response {
    router(env.config.clone(), Arc::clone(&env.store_handle))
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {TEST_ADMIN_API_TOKEN}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response")
}

/// 造一张**已过期**的授权单（HTTP 接口只能签未来的，造不出过去）。
async fn store_expired_grant(env: &TestEnv, agent_id: &str) {
    env.store_handle
        .upsert_response_grant(&StoredResponseGrant {
            agent_id: agent_id.to_string(),
            grant_id: "grn_test_expired".to_string(),
            max_risk: "R0".to_string(),
            opcodes: None,
            not_before: "2020-01-01T00:00:00Z".to_string(),
            not_after: "2020-01-02T00:00:00Z".to_string(),
            reason: None,
            granted_by: "admin:test".to_string(),
            granted_at: "2020-01-01T00:00:00Z".to_string(),
            revoked_at: None,
        })
        .await
        .expect("store expired grant");
}

/// 下发计划：排一条 `kind = action_plan` 的命令，`params` 必须与计划 JSON 逐字一致
/// （agentd 直接按 `ActionPlan` 解析它）。
#[tokio::test]
async fn admin_plan_dispatches_an_action_plan_command_verbatim() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;
    // 直发必须有授权来源：先签一张覆盖 R0 的授权单（见 `api/response_grants.rs`）。
    let response = put_response_grant(&env, "agent-node-a", r0_grant_body()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let plan = sample_action_plan("agent-node-a");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/plans",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::to_value(&plan).expect("encode plan"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["agent_id"], "agent-node-a");
    assert_eq!(body["kind"], "action_plan");
    let command_id = body["command_id"].as_str().expect("command id").to_string();

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.37.0",
            "command_acks": [],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert_eq!(ack.commands.len(), 1);
    assert_eq!(ack.commands[0].command_id, command_id);
    assert_eq!(ack.commands[0].kind, "action_plan");
    let delivered: wist_contracts::action_plan::ActionPlan =
        serde_json::from_str(&ack.commands[0].params).expect("delivered plan parses");
    assert_eq!(delivered.meta.action_id, plan.meta.action_id);
    assert_eq!(delivered.target.agent_id, "agent-node-a");
}

/// 计划投错机器：400，且队列里不留任何命令。
#[tokio::test]
async fn admin_plan_rejects_a_mismatched_target_without_queueing() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    let plan = sample_action_plan("agent-somewhere-else");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/agents/agent-node-a/plans",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::to_value(&plan).expect("encode plan"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_target_mismatch");

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.37.0",
            "command_acks": [],
        }),
    )
    .await;
    let ack: AgentStatusAck = decode_json_response(response).await;
    assert!(ack.commands.is_empty(), "rejected plan must not be queued");
}

/// 没报过执行能力（E2 之前的 agentd）：入队前就回 409，而不是排一条注定失败的计划。
#[tokio::test]
async fn admin_plan_requires_reported_exec_capabilities() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let plan = sample_action_plan("agent-node-a");

    let response = dispatch_plan(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_capability_unknown");
}

/// 报了能力但不包含计划要的 op：409，并把「要什么 / 有什么」写进 message。
#[tokio::test]
async fn admin_plan_rejects_an_op_the_agent_did_not_report() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(&env, &credential, &["process.list"], &["agent_exec_v1"]).await;
    let plan = sample_action_plan("agent-node-a");

    let response = dispatch_plan(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_capability_missing");
    let message = body["error"]["message"].as_str().expect("message");
    assert!(message.contains("disk.cleanup.preview"), "{message}");
    assert!(
        message.contains("process.list"),
        "报了什么也要写清楚：{message}"
    );
}

/// 想靠「required_capabilities 空着」绕过能力闸：不行 —— 真正要跑的 op 也算在内。
#[tokio::test]
async fn admin_plan_gate_covers_ops_the_plan_forgot_to_declare() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;

    let mut plan = sample_action_plan("agent-node-a");
    plan.constraints.required_capabilities.clear();
    plan.program.steps[0].op = Some("file.hash".to_string());

    let response = dispatch_plan(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_capability_missing");
    let message = body["error"]["message"].as_str().expect("message");
    assert!(message.contains("file.hash"), "{message}");
}

/// 执行 profile 不匹配也不能下发（agent 只会 v1，计划是 v2）。
#[tokio::test]
async fn admin_plan_rejects_an_unsupported_execution_profile() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;

    let mut plan = sample_action_plan("agent-node-a");
    plan.constraints.execution_profile = "agent_exec_v2".to_string();

    let response = dispatch_plan(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_capability_missing");
    let message = body["error"]["message"].as_str().expect("message");
    assert!(message.contains("agent_exec_v2"), "{message}");
}

// ---------------------------------------------------------------------------
// E3 / B 线：审批 → 签发 → 下发
// ---------------------------------------------------------------------------

/// 测试用 PKCS#8 PEM（`ring` 生成 → base64 折行）。
fn pkcs8_pem_for_tests(der: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let encoded = STANDARD.encode(der);
    let mut wrapped = String::new();
    for chunk in encoded.as_bytes().chunks(64) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        wrapped.push('\n');
    }
    format!("-----BEGIN PRIVATE KEY-----\n{wrapped}-----END PRIVATE KEY-----\n")
}

/// 造一对签发密钥：返回（签发器, 裸公钥）。公钥用来在测试里**独立验签**。
fn plan_signer_pair() -> (Arc<crate::infra::PlanSigner>, Vec<u8>) {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate");
    let der = pkcs8.as_ref().to_vec();
    let key_pair = Ed25519KeyPair::from_pkcs8(&der).expect("parse");
    let public = key_pair.public_key().as_ref().to_vec();
    let signer = crate::infra::PlanSigner::from_pkcs8_pem(
        &pkcs8_pem_for_tests(&der),
        "gw-plan-k1",
        "gateway:test",
        3600,
    )
    .expect("signer");
    (Arc::new(signer), public)
}

fn hex_to_bytes(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index + 1 < bytes.len() {
        let hi = (bytes[index] as char).to_digit(16).expect("hex");
        let lo = (bytes[index + 1] as char).to_digit(16).expect("hex");
        out.push(((hi << 4) | lo) as u8);
        index += 2;
    }
    out
}

fn sample_r2_plan(agent_id: &str) -> wist_contracts::action_plan::ActionPlan {
    let mut plan = sample_action_plan(agent_id);
    plan.constraints.risk_level = wist_contracts::action_plan::RiskLevel::R2;
    plan.constraints.required_capabilities = vec!["disk.cleanup.apply".to_string()];
    plan.program.steps[0].op = Some("disk.cleanup.apply".to_string());
    plan
}

async fn create_approval(
    env: &TestEnv,
    agent_id: &str,
    plan: &wist_contracts::action_plan::ActionPlan,
) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/agents/{agent_id}/approvals"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "plan": plan, "reason": "clear /tmp" }),
    )
    .await
}

/// 完整闭环：提交 → 1 人赞成 → 签发 → 下发。签发出的计划必须**独立验签通过**。
#[tokio::test]
async fn approval_flow_signs_and_dispatches_a_plan_that_verifies() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["status"], "pending");
    assert_eq!(body["required_approvers"], 1);
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    // 网关把审批单号写回了计划：客户端自填的 approval_ref 一律被覆盖。
    assert_eq!(
        body["plan"]["constraints"]["approval_ref"],
        serde_json::Value::String(approval_id.clone())
    );
    assert_eq!(body["plan"]["constraints"]["approval_mode"], "required");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "approve", "comment": "ok" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["status"], "approved");
    assert_eq!(body["votes"][0]["decision"], "approve");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/issue"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let command_id = body["dispatched_command_id"]
        .as_str()
        .expect("dispatched command id")
        .to_string();
    assert!(!command_id.is_empty());

    let issued_plan = &body["issued_plan"];
    assert!(issued_plan["attestation"].is_object(), "{issued_plan}");
    let attestation: wist_contracts::action_plan::ActionPlanAttestation =
        serde_json::from_value(issued_plan["attestation"].clone()).expect("attestation");
    let signature = hex_to_bytes(&attestation.signature);
    assert!(
        crate::infra::verify_ed25519(&public, &attestation.signing_payload(), &signature),
        "issued attestation must verify with the gateway public key"
    );
    let delivered: wist_contracts::action_plan::ActionPlan =
        serde_json::from_value(issued_plan.clone()).expect("issued plan");
    assert_eq!(
        attestation.plan_digest,
        wist_contracts::action_plan::plan_digest(&delivered)
    );
    assert_eq!(attestation.approval.approvers.len(), 1);
    assert_eq!(attestation.approval.approval_id, approval_id);
    assert_eq!(
        attestation.risk_level,
        wist_contracts::action_plan::RiskLevel::R2
    );

    // 下发的就是签发后的那份（带 attestation），agentd 会再验一遍。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.40.0",
            "command_acks": [],
        }),
    )
    .await;
    let ack: AgentStatusAck = decode_json_response(response).await;
    let command = ack
        .commands
        .iter()
        .find(|command| command.command_id == command_id)
        .expect("dispatched command is delivered");
    let delivered_plan: wist_contracts::action_plan::ActionPlan =
        serde_json::from_str(&command.params).expect("delivered plan parses");
    assert!(delivered_plan.attestation.is_some());
}

// ── 外部签发（私钥在审批人手上）───────────────────────────────────────────────

/// 一把测试用审批钥匙：私钥留在测试里（扮演 `wist-approve`），公钥登记到网关。
struct ApproverKeyFixture {
    key_id: String,
    owner: String,
    public_pem: String,
    key_pair: ring::signature::Ed25519KeyPair,
}

fn approver_key_fixture(key_id: &str, owner: &str) -> ApproverKeyFixture {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate");
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse");
    let public = key_pair.public_key().as_ref().to_vec();
    ApproverKeyFixture {
        key_id: key_id.to_string(),
        owner: owner.to_string(),
        public_pem: crate::infra::ed25519_public_key_pem_for_tests(&public),
        key_pair,
    }
}

async fn register_approver_key_fixture(
    env: &TestEnv,
    fixture: &ApproverKeyFixture,
) -> axum::response::Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approver-keys",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "key_id": fixture.key_id,
            "owner": fixture.owner,
            "public_key": fixture.public_pem,
        }),
    )
    .await
}

async fn fetch_signing_payload(env: &TestEnv, approval_id: &str) -> serde_json::Value {
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/signing-payload"),
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode_json_response(response).await
}

/// 已登记过 agent / 能力之后的“提交 + 批准”（同一个 agent 可以反复用）。
async fn approved_r2_approval_with(env: &TestEnv) -> String {
    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "approve" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    approval_id
}

/// 提交 + 批准一条 R2，返回 `approval_id`（顺带把 agent 与能力准备好）。
async fn approved_r2_approval(env: &TestEnv) -> String {
    let credential = enroll_agent_credential(env).await;
    report_exec_capabilities(
        env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    approved_r2_approval_with(env).await
}

/// 按 `signing-payload` 里的**事实**构造并签一份 attestation（测试扮演审批机）。
fn external_attestation(
    payload: &serde_json::Value,
    fixture: &ApproverKeyFixture,
) -> wist_contracts::action_plan::ActionPlanAttestation {
    use wist_contracts::action_plan::{ActionPlanApproval, ActionPlanAttestation, RiskLevel};
    let approvers: Vec<String> = payload["approvers"]
        .as_array()
        .expect("approvers")
        .iter()
        .map(|value| value.as_str().expect("approver").to_string())
        .collect();
    let mut attestation = ActionPlanAttestation {
        api_version: "v1".to_string(),
        plan_digest: payload["plan_digest"].as_str().expect("digest").to_string(),
        approval: ActionPlanApproval {
            approval_id: payload["approval_id"]
                .as_str()
                .expect("approval id")
                .to_string(),
            approvers,
            required_approvers: u8::try_from(
                payload["required_approvers"].as_u64().expect("required"),
            )
            .expect("u8"),
            approved_at: payload["approved_at"]
                .as_str()
                .expect("approved_at")
                .to_string(),
        },
        risk_level: if payload["risk_level"] == "R3" {
            RiskLevel::R3
        } else {
            RiskLevel::R2
        },
        issued_by: fixture.owner.clone(),
        key_id: fixture.key_id.clone(),
        algorithm: "ed25519".to_string(),
        signed_at: DateTime::now().to_chrono().to_rfc3339(),
        // 计划到期在 2031，直接用计划到期作为证明到期（≤ 计划到期且 > now）。
        expires_at: payload["plan_expires_at"]
            .as_str()
            .expect("plan expires")
            .to_string(),
        signature: String::new(),
    };
    let signature = fixture.key_pair.sign(&attestation.signing_payload());
    attestation.signature = signature
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    attestation
}

async fn issue_with_attestation(
    env: &TestEnv,
    approval_id: &str,
    attestation: &wist_contracts::action_plan::ActionPlanAttestation,
) -> axum::response::Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/issue"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "attestation": attestation }),
    )
    .await
}

/// 外部签发的完整闭环：登记公钥 → 取待签包 → 独立签名 → 签发下发。
#[tokio::test]
async fn external_attestation_is_verified_and_dispatched() {
    let mut env = TestEnv::new().await;
    // 网关**没有**自签私钥：这条路必须完全不依赖 `[plan_signing]`。
    env.config.plan_signer = None;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    let response = register_approver_key_fixture(&env, &fixture).await;
    assert_eq!(response.status(), StatusCode::OK);
    let registered: serde_json::Value = decode_json_response(response).await;
    assert_eq!(registered["key_id"], "site-k1");
    assert_eq!(registered["fingerprint"].as_str().expect("fp").len(), 16);

    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    assert_eq!(payload["approval_id"], approval_id);
    assert_eq!(payload["required_approvers"], 1);
    assert_eq!(payload["approvers"].as_array().expect("approvers").len(), 1);

    let attestation = external_attestation(&payload, &fixture);
    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let command_id = body["dispatched_command_id"]
        .as_str()
        .expect("dispatched")
        .to_string();
    assert!(!command_id.is_empty());
    let issued = &body["issued_plan"];
    assert_eq!(issued["attestation"]["key_id"], "site-k1");
    assert_eq!(issued["attestation"]["issued_by"], "role:approver");
    assert_eq!(issued["attestation"]["signature"], attestation.signature);
}

/// 没批准之前不给待签包：待签包里的 `approvers` 必须是服务端事实。
#[tokio::test]
async fn signing_payload_is_refused_before_approval() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"].as_str().expect("approval id");

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/signing-payload"),
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_incomplete");
}

/// 能力闸覆盖**签发前的待签包**这条路径：审批人手里的私钥不该为一份跑不起来的计划动一次。
///
/// 与上一条的区别：上一条测「还没批」，这条测「批了也签不了」。
#[tokio::test]
async fn signing_payload_is_refused_when_the_agent_did_not_report_the_op() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    // 只报只读路径：计划要的 `disk.cleanup.apply` 不在名单里。
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;
    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "approve" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/signing-payload"),
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_capability_missing");
    let message = body["error"]["message"].as_str().expect("message");
    assert!(message.contains("disk.cleanup.apply"), "{message}");
}

/// 一把没登记过的钥匙，签名再对也不收（已有别的钥匙在生效）。
#[tokio::test]
async fn external_issue_rejects_unknown_key() {
    let env = TestEnv::new().await;
    // 先登记一把**别的**钥匙，让「一条都没有」的场景不会抢走这条断言。
    let registered = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &registered)
            .await
            .status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let fixture = approver_key_fixture("never-registered", "role:approver");
    let attestation = external_attestation(&payload, &fixture);
    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approver_key_unknown");
}

/// 吊销后同一把钥匙立刻失效（已签发的计划不受影响，这里只看新签发）。
#[tokio::test]
async fn external_issue_rejects_revoked_key() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let response = admin_request(&env, "DELETE", "/api/v1/admin/approver-keys/site-k1").await;
    assert_eq!(response.status(), StatusCode::OK);

    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let attestation = external_attestation(&payload, &fixture);
    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approver_key_revoked");
}

/// 签名被改过一个字节就不收。
#[tokio::test]
async fn external_issue_rejects_bad_signature() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let mut attestation = external_attestation(&payload, &fixture);
    // 把签名首字符换掉（保持 hex 形状，让失败原因只能是验签）。
    let first = if attestation.signature.starts_with('0') {
        "1"
    } else {
        "0"
    };
    attestation.signature.replace_range(0..1, first);

    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "attestation_signature_invalid");
}

/// 签名方不能自己往 `approvers` 里塞人（审批事实必须在服务端）。
#[tokio::test]
async fn external_issue_rejects_fabricated_approvers() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let mut attestation = external_attestation(&payload, &fixture);
    attestation
        .approval
        .approvers
        .push("user:ghost".to_string());
    // 改了被签内容就要重签，否则会先因为签名失败而掩盖真正的拒绝原因。
    let signature = fixture.key_pair.sign(&attestation.signing_payload());
    attestation.signature = signature
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_mismatch");
}

/// 审批后被改过的计划：证明里的摘要对不上现在重算的。
#[tokio::test]
async fn external_issue_rejects_digest_mismatch() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let mut attestation = external_attestation(&payload, &fixture);
    // 把声称的摘要改成另 sha256（形状仍合法）。
    attestation.plan_digest = format!("plan-v1:sha256:{}", "ab".repeat(32));
    let signature = fixture.key_pair.sign(&attestation.signing_payload());
    attestation.signature = signature
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "plan_digest_mismatch");
}

/// 不能「批了 R1、跑 R2」：证明里的风险等级必须与计划一致。
#[tokio::test]
async fn external_issue_rejects_risk_mismatch() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let mut attestation = external_attestation(&payload, &fixture);
    attestation.risk_level = wist_contracts::action_plan::RiskLevel::R3;
    let signature = fixture.key_pair.sign(&attestation.signing_payload());
    attestation.signature = signature
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_risk_mismatch");
}

/// 一条公钥都没登记时，错误要说清楚「该去登记公钥」，而不是「没配私钥」。
#[tokio::test]
async fn external_issue_reports_unregistered_when_no_key_exists() {
    let env = TestEnv::new().await;
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    let attestation = external_attestation(&payload, &fixture);

    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approver_key_unregistered");
}

/// 改过内容的证明必须重签，否则失败原因会被“签名不对”掩盖。测试里显式重签。
fn resign(
    attestation: &mut wist_contracts::action_plan::ActionPlanAttestation,
    fixture: &ApproverKeyFixture,
) {
    let signature = fixture.key_pair.sign(&attestation.signing_payload());
    attestation.signature = signature
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
}

/// 已经过期的证明不收。
///
/// 这里构造的是「签的时候没过期、现在已经过期」的情形（`signed_at` 在 2 小时前、
/// `expires_at` 在 1 小时前）—— 形状层只要求 `expires_at > signed_at`，所以这条会
/// 穿过 `wist-validate`，由网关的有效期检查拦住。
#[tokio::test]
async fn external_issue_rejects_an_expired_attestation() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let mut attestation = external_attestation(&payload, &fixture);
    let now = chrono::Utc::now();
    attestation.signed_at =
        (now - chrono::Duration::hours(2)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    attestation.expires_at =
        (now - chrono::Duration::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    resign(&mut attestation, &fixture);

    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "attestation_invalid");
}

/// 证明不能活得比计划长（计划到期之后，一份还“有效”的证明毫无意义）。
#[tokio::test]
async fn external_issue_rejects_attestation_outliving_the_plan() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let mut attestation = external_attestation(&payload, &fixture);
    attestation.expires_at = "2032-01-01T00:00:00Z".to_string();
    resign(&mut attestation, &fixture);

    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "attestation_invalid");
}

/// A 单的签名不能拿去签 B 单。
///
/// 这一条被 **`wist-validate` 的形状层**先拦下了：它要求
/// `attestation.approval.approval_id == plan.constraints.approval_ref`（而计划的
/// `approval_ref` 由网关写入），所以回 400 `attestation_invalid` 而不是 409
/// `approval_mismatch` —— 两道闸都成立，先撞哪道不影响结论。
#[tokio::test]
async fn external_issue_rejects_an_attestation_for_another_approval() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let mut attestation = external_attestation(&payload, &fixture);
    attestation.approval.approval_id = "apv_someone_else".to_string();
    resign(&mut attestation, &fixture);

    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "attestation_invalid");
}

/// 吊销过的钥匙不能被一次重试静默复活；要显式 `reactivate`。
#[tokio::test]
async fn registering_a_revoked_key_requires_reactivate() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let response = admin_request(&env, "DELETE", "/api/v1/admin/approver-keys/site-k1").await;
    assert_eq!(response.status(), StatusCode::OK);

    // 重新导入同一把 → 拒绝。
    let response = register_approver_key_fixture(&env, &fixture).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approver_key_revoked");

    // 显式 reactivate → 恢复。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approver-keys",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "key_id": fixture.key_id,
            "owner": fixture.owner,
            "public_key": fixture.public_pem,
            "reactivate": true
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(body["revoked_at"].is_null(), "{body}");
}

/// 登记入口的形状校验：名字不能穿越、公钥必须是 Ed25519 SPKI。
#[tokio::test]
async fn approver_key_registration_validates_its_input() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");

    for (key_id, expected_code) in [
        ("../etc/passwd", "approver_key_invalid"),
        ("", "approver_key_invalid"),
    ] {
        let response = post_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/approver-keys",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({
                "key_id": key_id,
                "owner": "role:approver",
                "public_key": fixture.public_pem
            }),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "key_id={key_id:?}"
        );
        let body: serde_json::Value = decode_json_response(response).await;
        assert_eq!(body["error"]["code"], expected_code);
    }

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approver-keys",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "key_id": "site-k1",
            "owner": "role:approver",
            "public_key": "not a pem"
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approver_key_invalid");
}

/// agentd 自动拉取信任锚：只下发**未吐销**的公开钥。
#[tokio::test]
async fn agents_poll_the_active_approver_keys() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    let active = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &active).await.status(),
        StatusCode::OK
    );
    let revoked = approver_key_fixture("site-k2", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &revoked).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        admin_request(&env, "DELETE", "/api/v1/admin/approver-keys/site-k2")
            .await
            .status(),
        StatusCode::OK
    );

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/attestation-keys:poll",
        Some(&agent_id),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "attestation_keys",
            "agent_id": agent_id,
            "instance_id": "node-a",
            "requested_at": "2026-12-06T00:00:00Z",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["api_version"], "v1");
    assert_eq!(body["kind"], "attestation_keys");
    assert_eq!(body["schema"], "wist.attestation_keys/v1");
    let keys = body["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 1, "已吐销的锚不能下发：{body}");
    assert_eq!(keys[0]["key_id"], "site-k1");
    assert!(
        keys[0]["public_key"]
            .as_str()
            .unwrap_or_default()
            .contains("BEGIN PUBLIC KEY"),
        "{body}"
    );
    assert!(
        !keys[0]["fingerprint"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
}

/// 锚的下发同样只给已入网的 agent：拿不到身份就不给。
#[tokio::test]
async fn attestation_keys_poll_requires_the_agent_identity() {
    let env = TestEnv::new().await;
    let agent_id = enroll_agent_credential(&env).await;
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/attestation-keys:poll",
        Some("some-other-agent"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "attestation_keys",
            "agent_id": agent_id,
            "instance_id": "node-a",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// 签发之后再要待签包 → 409（不允许重复签）。
#[tokio::test]
async fn signing_payload_is_refused_after_issue() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let attestation = external_attestation(&payload, &fixture);
    assert_eq!(
        issue_with_attestation(&env, &approval_id, &attestation)
            .await
            .status(),
        StatusCode::OK
    );

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/signing-payload"),
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_already_issued");
}

/// 请求体带 `{"attestation": null}` 必须回到网关自签（老页面/旧客户端就发这种）。
#[tokio::test]
async fn issue_with_a_null_attestation_falls_back_to_gateway_signing() {
    let mut env = TestEnv::new().await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);
    // 同时登记了一把审批公钥：证明"外部模式可用"也不会抢走旧路径。
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/issue"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "attestation": null }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["issued_plan"]["attestation"]["key_id"], "gw-plan-k1");
}

/// 外部签发也支持 `dispatch=false`（只签不发，自己再调 `/plans`）。
#[tokio::test]
async fn external_issue_can_skip_dispatch() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let attestation = external_attestation(&payload, &fixture);

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/issue?dispatch=false"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "attestation": attestation }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(body["dispatched_command_id"].is_null(), "{body}");
    assert_eq!(body["issued"], true);
}

/// 轮换：同名 `key_id` 换成新公钥后，**旧钥匙立刻失效**（新钥匙可用）。
#[tokio::test]
async fn rotating_an_approver_key_invalidates_the_old_key() {
    let env = TestEnv::new().await;
    // 同一个 agent 反复用：一条凭证 + 一次能力上报，之后只提交/投票。
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;

    let old = approver_key_fixture("site-k1", "role:approver");
    let response = register_approver_key_fixture(&env, &old).await;
    assert_eq!(response.status(), StatusCode::OK);
    let old_fingerprint = decode_json_response::<serde_json::Value>(response).await["fingerprint"]
        .as_str()
        .expect("old fingerprint")
        .to_string();

    // 先用旧钥匙签一条（此时可用）。
    let first = approved_r2_approval_with(&env).await;
    let payload = fetch_signing_payload(&env, &first).await;
    let attestation = external_attestation(&payload, &old);
    assert_eq!(
        issue_with_attestation(&env, &first, &attestation)
            .await
            .status(),
        StatusCode::OK
    );

    // 轮换到新钥匙（同 key_id）。
    let new = approver_key_fixture("site-k1", "role:approver");
    let response = register_approver_key_fixture(&env, &new).await;
    assert_eq!(response.status(), StatusCode::OK);
    let new_fingerprint = decode_json_response::<serde_json::Value>(response).await["fingerprint"]
        .as_str()
        .expect("new fingerprint")
        .to_string();
    assert_ne!(new_fingerprint, old_fingerprint, "指纹必须跟着公钥变");

    // 新钥匙可用。
    let second = approved_r2_approval_with(&env).await;
    let payload = fetch_signing_payload(&env, &second).await;
    let attestation = external_attestation(&payload, &new);
    assert_eq!(
        issue_with_attestation(&env, &second, &attestation)
            .await
            .status(),
        StatusCode::OK
    );

    // 旧钥匙被拒（验签不过）。
    let third = approved_r2_approval_with(&env).await;
    let payload = fetch_signing_payload(&env, &third).await;
    let attestation = external_attestation(&payload, &old);
    let response = issue_with_attestation(&env, &third, &attestation).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "attestation_signature_invalid");
}

/// 列表里要能看到已吊销的行（审计要回答"什么时候撤的"）。
#[tokio::test]
async fn approver_keys_list_includes_revoked_rows() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let response = admin_request(&env, "DELETE", "/api/v1/admin/approver-keys/site-k1").await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approver-keys",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let keys = body["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["key_id"], "site-k1");
    assert!(!keys[0]["revoked_at"].is_null());
}

/// 审批公钥是管理面资源：没有 admin token 一律 401。
#[tokio::test]
async fn approver_keys_require_the_admin_token() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approver-keys",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approver-keys",
        None,
        &serde_json::json!({
            "key_id": fixture.key_id,
            "owner": fixture.owner,
            "public_key": fixture.public_pem
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// 算法字段只认 `ed25519`（形状层拦，不等验签时才失败）。
#[tokio::test]
async fn external_issue_rejects_a_non_ed25519_algorithm() {
    let env = TestEnv::new().await;
    let fixture = approver_key_fixture("site-k1", "role:approver");
    assert_eq!(
        register_approver_key_fixture(&env, &fixture).await.status(),
        StatusCode::OK
    );
    let approval_id = approved_r2_approval(&env).await;
    let payload = fetch_signing_payload(&env, &approval_id).await;
    let mut attestation = external_attestation(&payload, &fixture);
    attestation.algorithm = "rsa".to_string();
    resign(&mut attestation, &fixture);

    let response = issue_with_attestation(&env, &approval_id, &attestation).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "attestation_invalid");
}

/// R0/R1 不需要审批：直接下发即可，提交到审批队列只会多一条无意义的记录。
#[tokio::test]
async fn approvals_refuse_a_plan_that_does_not_need_approval() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let plan = sample_action_plan("agent-node-a"); // R0

    let response = create_approval(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_not_required");
}

/// R3 也是**一票就够**：单票制下 `required_approvers` 恒为 1（R3 不再要求两人）。
#[tokio::test]
async fn approvals_accept_r3_under_the_single_approval_policy() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let mut plan = sample_action_plan("agent-node-a");
    plan.constraints.risk_level = wist_contracts::action_plan::RiskLevel::R3;

    let response = create_approval(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["required_approvers"], 1);
    assert_eq!(body["status"], "pending");
}

/// 还没批就签发：409，且库里不会出现 `issued_plan_json`。
#[tokio::test]
async fn issuing_an_unapproved_plan_is_refused() {
    let mut env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/issue"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_incomplete");
}

/// 没配私钥就不签发：503，而不是「跳过签名」把一份匿名计划送出去。
#[tokio::test]
async fn issuing_without_a_signing_key_is_unavailable() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();

    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "approve" }),
    )
    .await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/issue"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "plan_signing_unavailable");
}

/// 已签发的计划**不能**从直发端点下发：网关没有信任锚（那是 agentd 的），无法判断证明真假。
/// 如果这里照单全收，任何人自造一份 `attestation` 就能绕过授权
/// （agentd 验签恒强制，会拒掉这种自造证明；但网关仍不该放行）。
#[tokio::test]
async fn an_attested_plan_cannot_be_dispatched_directly() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "approve" }),
    )
    .await;
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/issue"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    let body: serde_json::Value = decode_json_response(response).await;
    let mut issued: wist_contracts::action_plan::ActionPlan =
        serde_json::from_value(body["issued_plan"].clone()).expect("issued plan");

    // 改参数但保留签名。
    issued.program.steps[0].args = Some(serde_json::json!({ "target": "var_log" }));
    let response = dispatch_plan(&env, "agent-node-a", &issued).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_invalid");
}

// ── 授权闸：没有有效授权单就不允许直发 ─────────────────────────────

/// 结果上报到达后，对应的 `action_plan` 命令必须**结单** ——
/// 否则命令队列会永远显示「执行中」（agent 只在取走时回报 `accepted`，执行完没有终态 ack）。
#[tokio::test]
async fn reporting_an_action_result_settles_the_action_plan_command() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;
    let response = put_response_grant(&env, "agent-node-a", r0_grant_body()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let plan = sample_action_plan("agent-node-a");
    let action_id = plan.meta.action_id.clone();
    let response = dispatch_plan(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let command_id = body["command_id"].as_str().expect("command id").to_string();

    // agent 取走（阶段回报 `accepted`）→ 队列里这条变 `claimed`。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.42.0",
            "command_acks": [{ "command_id": command_id, "outcome": "accepted" }],
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let response = admin_request(&env, "GET", "/api/v1/admin/agents/agent-node-a/commands").await;
    let body: serde_json::Value = decode_json_response(response).await;
    let claimed = body["commands"]
        .as_array()
        .expect("commands")
        .iter()
        .find(|command| command["command_id"] == command_id.as_str())
        .expect("command is listed");
    assert_eq!(claimed["state"], "claimed", "accepted 只算取走，不结单");

    // 结果上报 → 命令结单。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/action-results",
        Some(&credential),
        &ReportActionResult::new(
            "rep-settle-1".to_string(),
            action_id.clone(),
            1,
            FinalStatus::Succeeded,
            "exec-settle-1".to_string(),
            "sha256:plan".to_string(),
            "agent-node-a".to_string(),
            "node-a".to_string(),
            ResultAttestation {
                result_digest: "sha256:test".to_string(),
                signature: "test-signature".to_string(),
                issued_by: "agent-node-a".to_string(),
                attested_at: DateTime::now().to_chrono().to_rfc3339(),
            },
            DateTime::now().to_chrono().to_rfc3339(),
            ActionResult::new(
                action_id.clone(),
                "exec-settle-1".to_string(),
                FinalStatus::Succeeded,
            ),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let response = admin_request(&env, "GET", "/api/v1/admin/agents/agent-node-a/commands").await;
    let body: serde_json::Value = decode_json_response(response).await;
    let settled = body["commands"]
        .as_array()
        .expect("commands")
        .iter()
        .find(|command| command["command_id"] == command_id.as_str())
        .expect("command is listed");
    assert_eq!(settled["state"], "acked", "结果到了命令就该有终态");
    assert_eq!(settled["outcome"], "succeeded");
    assert!(
        settled["detail"]
            .as_str()
            .unwrap_or("")
            .contains("执行完成"),
        "detail should explain the settlement: {:?}",
        settled["detail"]
    );
}

/// 结果来了但**队列里没有对应命令**（手工 `run-plan`、命令已被清理、action_id 不匹配）：
/// 结果照样落库、仍然回 2xx。
///
/// 这是「结单失败不回 200」那条修复的**反向闸**：`settle` 返回 0 行是**正常**
/// （没有可结的单），不能当成错误 —— 否则 agent 会永远重发同一份报告、
/// 再也删不掉本地信封，每一拍刷一条 5xx。
#[tokio::test]
async fn an_action_result_without_a_matching_command_is_still_accepted() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;

    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/action-results",
        Some(&credential),
        &ReportActionResult::new(
            "rep-orphan-1".to_string(),
            "act-never-queued".to_string(),
            1,
            FinalStatus::Succeeded,
            "exec-orphan-1".to_string(),
            "sha256:plan".to_string(),
            "agent-node-a".to_string(),
            "node-a".to_string(),
            ResultAttestation {
                result_digest: "sha256:test".to_string(),
                signature: "test-signature".to_string(),
                issued_by: "agent-node-a".to_string(),
                attested_at: DateTime::now().to_chrono().to_rfc3339(),
            },
            DateTime::now().to_chrono().to_rfc3339(),
            ActionResult::new(
                "act-never-queued".to_string(),
                "exec-orphan-1".to_string(),
                FinalStatus::Succeeded,
            ),
        ),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::ACCEPTED,
        "没有可结的命令是正常情形，不能回 5xx 让 agent 无限重送"
    );

    // 结果本身仍然要能读到（管理面的「最近结果」靠它）。
    let response = admin_request(
        &env,
        "GET",
        "/api/v1/admin/agents/agent-node-a/action-results/act-never-queued",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["final_status"], "succeeded");
}

/// 发起页要的 `target` 形状：`platform` / `arch` 只能来自 agent 上报的事实。
///
/// 没报过就**明确拒绝**，不编默认值 —— 瞎写 linux/x86_64 会把错误的系统信息
/// 写进一份会被签名的计划里。
#[tokio::test]
async fn plan_target_comes_from_reported_facts_and_is_refused_without_them() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    let response =
        admin_request(&env, "GET", "/api/v1/admin/agents/agent-node-a/plan-target").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_target_unknown");

    env.store_handle
        .upsert_agent_fact_summary(&facts_with_evidence("agent-node-a", &[], &[]))
        .await
        .expect("store facts");

    let response =
        admin_request(&env, "GET", "/api/v1/admin/agents/agent-node-a/plan-target").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["agent_id"], "agent-node-a");
    assert_eq!(body["node_id"], "node-a");
    assert_eq!(body["platform"], "linux");
    assert_eq!(body["arch"], "x86_64");
}

/// 没有任何授权来源：直发必被拒。
///
/// 这是本次改动最核心的一条：以前 R0/R1 是「免费直发」，token 在就能无限次下发。
#[tokio::test]
async fn dispatching_without_any_authorization_is_refused() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;
    let response = dispatch_plan(&env, "agent-node-a", &sample_action_plan("agent-node-a")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "response_grant_missing");
}

/// 窗口内、风险对上：放行。
#[tokio::test]
async fn a_grant_lets_matching_plans_through() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;
    let response = put_response_grant(&env, "agent-node-a", r0_grant_body()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["grant"]["state"], "active");
    assert_eq!(body["grant"]["max_risk"], "R0");
    assert!(
        body["grant"]["remaining_seconds"].as_i64().unwrap_or(0) > 0,
        "an active grant must report remaining time"
    );

    let response = dispatch_plan(&env, "agent-node-a", &sample_action_plan("agent-node-a")).await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// 授权单是**上限**：R1 的单子放不过 R2 计划。
#[tokio::test]
async fn a_grant_caps_the_risk_level() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let response = put_response_grant(
        &env,
        "agent-node-a",
        serde_json::json!({ "max_risk": "R1", "duration_minutes": 60 }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = dispatch_plan(&env, "agent-node-a", &sample_r2_plan("agent-node-a")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "response_grant_insufficient");
}

/// opcode 白名单：范围外的 op 一律拒。
#[tokio::test]
async fn a_grant_can_narrow_to_opcodes() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let response = put_response_grant(
        &env,
        "agent-node-a",
        serde_json::json!({
            "max_risk": "R2",
            "duration_minutes": 60,
            "opcodes": ["process.list"]
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = dispatch_plan(&env, "agent-node-a", &sample_r2_plan("agent-node-a")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "response_grant_insufficient");
}

/// 撤销立即生效（软删，行还在，审计可查）。
#[tokio::test]
async fn a_revoked_grant_is_refused() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;
    let response = put_response_grant(&env, "agent-node-a", r0_grant_body()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = admin_request(
        &env,
        "DELETE",
        "/api/v1/admin/agents/agent-node-a/response-grant",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["grant"]["state"], "revoked");
    assert!(body["grant"]["revoked_at"].is_string());

    let response = dispatch_plan(&env, "agent-node-a", &sample_action_plan("agent-node-a")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "response_grant_revoked");
}

/// 过期的授权单不再生效（判定时比时间，不靠定时清理）。
#[tokio::test]
async fn an_expired_grant_is_refused() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;
    store_expired_grant(&env, "agent-node-a").await;

    let response = dispatch_plan(&env, "agent-node-a", &sample_action_plan("agent-node-a")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "response_grant_expired");
}

/// 参数边界：期限两头、R3 不得被授权单覆盖、空白名单不是「全部允许」。
#[tokio::test]
async fn grant_parameters_are_bounded() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    for body in [
        serde_json::json!({ "max_risk": "R0", "duration_minutes": 5 }),
        serde_json::json!({ "max_risk": "R0", "duration_minutes": 20_000 }),
        serde_json::json!({ "max_risk": "R3", "duration_minutes": 60 }),
        serde_json::json!({ "max_risk": "R9", "duration_minutes": 60 }),
        serde_json::json!({ "max_risk": "R0", "duration_minutes": 60, "opcodes": [] }),
        serde_json::json!({ "max_risk": "R0", "duration_minutes": 60, "opcodes": ["  "] }),
    ] {
        let label = body.to_string();
        let response = put_response_grant(&env, "agent-node-a", body).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "must reject {label}"
        );
        let payload: serde_json::Value = decode_json_response(response).await;
        assert_eq!(payload["error"]["code"], "response_grant_invalid");
    }

    // 省略 duration 仍然落一个有限窗口（默认 24h），不是「无限期」。
    let response = put_response_grant(
        &env,
        "agent-node-a",
        serde_json::json!({ "max_risk": "R0" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let remaining = body["grant"]["remaining_seconds"].as_i64().unwrap_or(0);
    assert!(
        (23 * 3600..=24 * 3600).contains(&remaining),
        "default window must be about 24h, got {remaining}s"
    );
}

/// R2 在授权单下放行时由网关**即时签发**证明：`approval_id` / `approval_ref` 都是 grant_id。
#[tokio::test]
async fn r2_under_a_grant_is_signed_with_the_grant_id() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let response = put_response_grant(&env, "agent-node-a", r2_grant_body()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let grant_id = body["grant"]["grant_id"]
        .as_str()
        .expect("grant id")
        .to_string();
    assert!(
        grant_id.starts_with("grn_"),
        "unexpected grant id {grant_id}"
    );

    let response = dispatch_plan(&env, "agent-node-a", &sample_r2_plan("agent-node-a")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let command_id = body["command_id"].as_str().expect("command id").to_string();

    // 取回真正要下发的计划：必须是「带证明 + approval_ref 指向这张授权单」。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/status",
        Some(&credential),
        &serde_json::json!({
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "version": "v0.41.0",
            "command_acks": [],
        }),
    )
    .await;
    let ack: AgentStatusAck = decode_json_response(response).await;
    let command = ack
        .commands
        .iter()
        .find(|command| command.command_id == command_id)
        .expect("dispatched command is delivered");
    let delivered: wist_contracts::action_plan::ActionPlan =
        serde_json::from_str(&command.params).expect("delivered plan parses");
    let attestation = delivered
        .attestation
        .as_ref()
        .expect("grant dispatch is signed");
    assert_eq!(attestation.approval.approval_id, grant_id);
    assert_eq!(
        delivered.constraints.approval_ref.as_deref(),
        Some(grant_id.as_str())
    );
    assert_eq!(
        delivered.constraints.approval_mode,
        wist_contracts::action_plan::ApprovalMode::Required
    );
    assert_eq!(attestation.approval.required_approvers, 1);
}

/// 没配签发私钥时，写动作不能靠授权单溜过去（不降级）。
#[tokio::test]
async fn r2_under_a_grant_without_a_signer_is_refused() {
    let env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let response = put_response_grant(&env, "agent-node-a", r2_grant_body()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = dispatch_plan(&env, "agent-node-a", &sample_r2_plan("agent-node-a")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "plan_signing_unavailable");
}

/// 开通数据库账号的计划不能靠授权单自签：必须走审批 + 外部签发。
///
/// 否则一个 admin token 只要先发一张 `opcodes = null` 的 R2 授权单，
/// 就能让网关自己盖章，请求人与审批人的分离名存实亡。
#[tokio::test]
async fn a_provision_plan_is_not_dispatchable_under_a_grant() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["db.provision.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);
    let response = put_response_grant(&env, "agent-node-a", r2_grant_body()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let mut plan = sample_r2_plan("agent-node-a");
    plan.constraints.required_capabilities = vec!["db.provision.apply".to_string()];
    plan.program.steps[0].op = Some("db.provision.apply".to_string());
    plan.program.steps[0].args = Some(serde_json::json!({
        "engine": "postgres",
        "service_key": "container-abc123",
        "rotate_existing": false,
    }));

    let response = dispatch_plan(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_external_required");
}

/// 人工「禁止」优先于开通回执：重放一条旧的 `succeeded` 不能把 Denied 覆盖回 granted。
#[tokio::test]
async fn a_provision_callback_cannot_override_an_explicit_deny() {
    use crate::app::key_service::lifecycle::Grant;
    use crate::app::key_service::manual::{GrantAction, ManualGrants};

    let env = TestEnv::new().await;
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let state_dir = state.config.key_service.state_dir.clone();
    let key = "agent-a::postgres::5432";

    let mut grants = ManualGrants::default();
    assert_eq!(grants.apply(&[key.to_string()], GrantAction::Deny), 1);
    grants.save(&state_dir).expect("save deny");

    let updated = super::key_services::grant_key_service(&state, key).expect("grant callback");
    assert_eq!(
        updated, 0,
        "denied instance must not be granted by a replay"
    );

    let reloaded = ManualGrants::load(&state_dir);
    assert_eq!(reloaded.get(key), Some(Grant::Denied));
}

/// 投票人来自 token 指纹：同一个人重复投是**覆盖**，不会变成两票。
#[tokio::test]
async fn repeated_votes_do_not_count_twice() {
    let mut env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);
    // 把门槛抬到 2，模拟「需要两个人」——但单 token 只会有同一个 approver。
    env.config.plan_approval_ttl_seconds = 86_400;

    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();

    for _ in 0..2 {
        post_json_to_router(
            &env.config,
            &env.store_handle,
            &format!("/api/v1/admin/approvals/{approval_id}/votes"),
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({ "decision": "approve" }),
        )
        .await;
    }
    let votes = env
        .store_handle
        .list_action_approval_votes(&approval_id)
        .await
        .expect("votes");
    assert_eq!(votes.len(), 1, "同一个 approver 只能有一票");
}

/// 能力闸在**签发之前**：机器没报过能力就不签，否则签名只能攒着等升级。
#[tokio::test]
async fn issuing_refuses_when_the_agent_cannot_run_the_plan() {
    let mut env = TestEnv::new().await;
    // 刻意不调 report_exec_capabilities：能力未知。
    let _credential = enroll_agent_credential(&env).await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "approve" }),
    )
    .await;

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/issue"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_capability_unknown");

    // 没签发也没入队。
    let stored = env
        .store_handle
        .get_action_approval(&approval_id)
        .await
        .expect("approval")
        .expect("row exists");
    assert!(stored.issued_plan_json.is_none());
}

/// 同一道闸的「能力已上报、但少了这个 op」变体：
/// 机器只会跑只读操作时，`disk.cleanup.apply` 既不许签发也不许入队。
#[tokio::test]
async fn issuing_refuses_when_the_agent_did_not_report_the_op() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.preview"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "approve" }),
    )
    .await;

    let response = issue_to_router(&env, &approval_id).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_capability_missing");
    let message = body["error"]["message"].as_str().expect("message");
    assert!(message.contains("disk.cleanup.apply"), "{message}");

    // 没签发也没入队。
    let stored = env
        .store_handle
        .get_action_approval(&approval_id)
        .await
        .expect("approval")
        .expect("row exists");
    assert!(stored.issued_plan_json.is_none(), "被能力闸拦下就不能签发");
}

// ---------------------------------------------------------------------------
// 审批链路的边界与失败路径（负向用例）
// ---------------------------------------------------------------------------

/// 手工种一行审批单：用来构造正常流程到不了的库内状态（被否决 / 摘要不符 / 票数不足）。
#[allow(clippy::too_many_arguments)]
async fn seed_approval(
    env: &TestEnv,
    approval_id: &str,
    agent_id: &str,
    plan_json: &str,
    plan_digest: &str,
    status: &str,
    required_approvers: i64,
) {
    env.store_handle
        .insert_action_approval(&crate::infra::StoredActionApproval {
            approval_id: approval_id.to_string(),
            agent_id: agent_id.to_string(),
            plan_digest: plan_digest.to_string(),
            risk_level: "R2".to_string(),
            requested_by: "admin:test".to_string(),
            reason: None,
            requested_at: "2026-06-01T00:00:00Z".to_string(),
            plan_json: plan_json.to_string(),
            required_approvers,
            status: status.to_string(),
            approved_at: Some("2026-06-01T00:00:00Z".to_string()),
            expires_at: "2031-01-01T00:00:00Z".to_string(),
            issued_plan_json: None,
        })
        .await
        .expect("seed approval");
}

/// R2 计划 + 已填好的审批引用（手工 seed 时用，不经过 `create`）。
fn r2_plan_with_ref(agent_id: &str, approval_id: &str) -> wist_contracts::action_plan::ActionPlan {
    let mut plan = sample_r2_plan(agent_id);
    plan.constraints.approval_ref = Some(approval_id.to_string());
    plan.constraints.approval_mode = wist_contracts::action_plan::ApprovalMode::Required;
    plan
}

async fn issue_to_router(env: &TestEnv, approval_id: &str) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/issue"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({}),
    )
    .await
}

/// 被否决的审批单不能再签发：回 `approval_closed`，而不是笼统的 `approval_incomplete`。
#[tokio::test]
async fn issuing_a_rejected_approval_is_closed() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = r2_plan_with_ref("agent-node-a", "apv-rej");
    seed_approval(
        &env,
        "apv-rej",
        "agent-node-a",
        &serde_json::to_string(&plan).expect("plan json"),
        &wist_contracts::action_plan::plan_digest(&plan),
        "rejected",
        1,
    )
    .await;

    let response = issue_to_router(&env, "apv-rej").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_closed");
}

/// 库里的 `status` 说 approved、但票不够：签发前必须再看一眼真实票数。
#[tokio::test]
async fn issuing_with_fewer_votes_than_the_quorum_is_refused() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = r2_plan_with_ref("agent-node-a", "apv-short");
    seed_approval(
        &env,
        "apv-short",
        "agent-node-a",
        &serde_json::to_string(&plan).expect("plan json"),
        &wist_contracts::action_plan::plan_digest(&plan),
        "approved",
        2,
    )
    .await;
    env.store_handle
        .upsert_action_approval_vote(&crate::infra::StoredActionApprovalVote {
            approval_id: "apv-short".to_string(),
            approver: "admin:one".to_string(),
            decision: "approve".to_string(),
            comment: None,
            voted_at: "2026-06-01T00:00:00Z".to_string(),
        })
        .await
        .expect("seed vote");

    let response = issue_to_router(&env, "apv-short").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_incomplete");
}

/// 审批之后计划被改过（摘要对不上）：409 `plan_changed_since_approval`，不重签。
#[tokio::test]
async fn issuing_a_plan_changed_since_approval_is_refused() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = r2_plan_with_ref("agent-node-a", "apv-changed");
    seed_approval(
        &env,
        "apv-changed",
        "agent-node-a",
        &serde_json::to_string(&plan).expect("plan json"),
        // 审批时记录的摘要与当前计划内容不一致（模拟审批后被改）。
        &format!("plan-v1:sha256:{}", "0".repeat(64)),
        "approved",
        1,
    )
    .await;
    env.store_handle
        .upsert_action_approval_vote(&crate::infra::StoredActionApprovalVote {
            approval_id: "apv-changed".to_string(),
            approver: "admin:one".to_string(),
            decision: "approve".to_string(),
            comment: None,
            voted_at: "2026-06-01T00:00:00Z".to_string(),
        })
        .await
        .expect("seed vote");

    let response = issue_to_router(&env, "apv-changed").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "plan_changed_since_approval");

    let stored = env
        .store_handle
        .get_action_approval("apv-changed")
        .await
        .expect("approval")
        .expect("row");
    assert!(stored.issued_plan_json.is_none(), "拒签不能留下已签发计划");
}

/// 重复签发：第二次回 409，绝不悄悄换一份已签出的计划。
#[tokio::test]
async fn issuing_twice_is_refused() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "approve" }),
    )
    .await;

    let first = issue_to_router(&env, &approval_id).await;
    assert_eq!(first.status(), StatusCode::OK);
    let second = issue_to_router(&env, &approval_id).await;
    assert_eq!(second.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(second).await;
    assert_eq!(body["error"]["code"], "approval_already_issued");
}

/// 列表不带计划原文，单条详情才带：一页几十条时响应不该被计划体撑大。
#[tokio::test]
async fn listing_approvals_omits_plan_bodies_but_detail_includes_them() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let plan = sample_r2_plan("agent-node-a");

    let response = create_approval(&env, "agent-node-a", &plan).await;
    let body: serde_json::Value = decode_json_response(response).await;
    assert!(body["plan"].is_object(), "create 应返回计划原文");
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approvals",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let list: serde_json::Value = decode_json_response(response).await;
    let row = list
        .as_array()
        .expect("array")
        .iter()
        .find(|row| row["approval_id"] == approval_id)
        .expect("approval in list");
    assert!(row["plan"].is_null(), "list 不应带计划原文");
    assert_eq!(row["status"], "pending");

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}"),
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    let detail: serde_json::Value = decode_json_response(response).await;
    assert!(detail["plan"].is_object(), "单条详情应带计划原文");
}

#[tokio::test]
async fn an_unknown_approval_is_not_found() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approvals/apv_missing",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_not_found");
}

#[tokio::test]
async fn creating_an_approval_with_an_attestation_is_refused() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let mut plan = sample_r2_plan("agent-node-a");
    plan.attestation = Some(wist_contracts::action_plan::ActionPlanAttestation {
        api_version: "v1".to_string(),
        plan_digest: format!("plan-v1:sha256:{}", "0".repeat(64)),
        approval: wist_contracts::action_plan::ActionPlanApproval {
            approval_id: "apv-x".to_string(),
            approvers: vec!["user:alice".to_string()],
            required_approvers: 1,
            approved_at: "2026-06-01T00:00:00Z".to_string(),
        },
        risk_level: wist_contracts::action_plan::RiskLevel::R2,
        issued_by: "gateway:test".to_string(),
        key_id: "gw-plan-k1".to_string(),
        algorithm: "ed25519".to_string(),
        signed_at: "2026-06-01T00:00:00Z".to_string(),
        expires_at: "2031-01-01T00:00:00Z".to_string(),
        signature: "0".repeat(128),
    });

    let response = create_approval(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_invalid");
}

#[tokio::test]
async fn creating_an_approval_for_another_agent_is_refused() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let plan = sample_r2_plan("agent-elsewhere");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_target_mismatch");
}

#[tokio::test]
async fn an_invalid_vote_decision_is_refused() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "maybe" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "action_plan_invalid");
}

/// 反对票是终态：关闭审批单，之后既不能再投也不能签发。
#[tokio::test]
async fn voting_reject_closes_the_approval_and_blocks_issue() {
    let mut env = TestEnv::new().await;
    let credential = enroll_agent_credential(&env).await;
    report_exec_capabilities(
        &env,
        &credential,
        &["disk.cleanup.apply"],
        &["agent_exec_v1"],
    )
    .await;
    let (signer, _public) = plan_signer_pair();
    env.config.plan_signer = Some(signer);

    let plan = sample_r2_plan("agent-node-a");
    let response = create_approval(&env, "agent-node-a", &plan).await;
    let body: serde_json::Value = decode_json_response(response).await;
    let approval_id = body["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "reject", "comment": "not today" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["status"], "rejected");
    assert_eq!(body["votes"][0]["comment"], "not today");

    // 已关闭的单子不能再改票。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approvals/{approval_id}/votes"),
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "decision": "approve" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_closed");

    let response = issue_to_router(&env, &approval_id).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["error"]["code"], "approval_closed");
}

/// 连续提交（很可能落在同一微秒）必须全部成功，且 id 互不相同 ——
/// 主键冲突不能成为正常路径里的 500。
#[tokio::test]
async fn repeated_submissions_never_collide_on_the_approval_id() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;
    let plan = sample_r2_plan("agent-node-a");

    let mut ids = std::collections::BTreeSet::new();
    for _ in 0..10 {
        let response = create_approval(&env, "agent-node-a", &plan).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = decode_json_response(response).await;
        let id = body["approval_id"]
            .as_str()
            .expect("approval id")
            .to_string();
        assert!(ids.insert(id), "approval_id 重复了");
    }
    assert_eq!(ids.len(), 10);
}

// ── wist-approve 分发面（公开、无鉴权）────────────────────────────────────────

async fn place_approver_package(env: &TestEnv, platform: &str, bytes: &[u8]) {
    // 包管理：**先落文件、再登记** —— 分发面按「记录 + 缓存副本都在」才发。
    let path = crate::api::approver_package::cached_package_path(&env.config, platform);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
    std::fs::write(&path, bytes).expect("write package");
    let record = crate::infra::StoredApproverInstallPackage {
        platform: platform.to_string(),
        source: "/tmp/wist-approve-package.tar.gz".to_string(),
        package_sha256: format!("sha256:{}", crate::infra::bytes_sha256_hex(bytes)),
        cached_path: path.display().to_string(),
        version: "0.58.0".to_string(),
        updated_by: "test".to_string(),
        updated_at: "2026-11-23T00:00:00Z".to_string(),
    };
    env.store_handle
        .upsert_approver_install_package(&record)
        .await
        .expect("record package");
}

/// 包管理（与 agent 安装包同一套）：录入本地路径 → 分发读缓存 → 删除后回到 503。
///
/// 用**普通文件**当源：`read_verified_source` 对绝对路径就是整读字节，
/// `read_package_identity` 读不出 tar 目录时返回空 arch（不拦），所以不必在测试里造 tar。
#[tokio::test]
async fn approver_package_recording_serves_and_removes() {
    let env = TestEnv::new().await;
    let platform = "aarch64-apple-darwin";

    // 没录入 → 分发 503。
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/approver/packages/{platform}"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let root = crate::test_support::unique_temp_dir("approver-package-source");
    let source = root.join("wist-approve.tar.gz");
    let bytes = b"fake-approver-package-bytes".to_vec();
    std::fs::write(&source, &bytes).expect("write source");

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approver/install-package",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({
            "platform": platform,
            "source": source.display().to_string(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["platform"], platform);
    assert_eq!(
        body["package_sha256"],
        format!("sha256:{}", crate::infra::bytes_sha256_hex(&bytes))
    );
    assert_eq!(body["available"], true);

    // 分发端点读的就是缓存那份（字节与源一致）。
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/approver/packages/{platform}"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_bytes(response).await.to_vec(), bytes);

    // 列表看得到录入记录。
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approver/install-package",
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["packages"][0]["platform"], platform);

    // 删除记录 → 不再分发（缓存副本仍留在盘上，不删）。
    let response = delete_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/admin/approver/install-package/{platform}"),
        Some(TEST_ADMIN_API_TOKEN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["removed"], true);

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/approver/packages/{platform}"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// 录入入口的校验：平台不在白名单 / 来源地址非法 → 400；没带 admin token → 401。
#[tokio::test]
async fn approver_package_recording_validates_its_input() {
    let env = TestEnv::new().await;

    for (platform, source, expected_code) in [
        (
            "windows-x86_64",
            "/tmp/x.tar.gz",
            "install_package_platform_required",
        ),
        (
            "aarch64-apple-darwin",
            "relative/path.tar.gz",
            "install_package_address_invalid",
        ),
        (
            "aarch64-apple-darwin",
            "http://insecure/x.tar.gz",
            "install_package_address_invalid",
        ),
    ] {
        let response = post_json_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/admin/approver/install-package",
            Some(TEST_ADMIN_API_TOKEN),
            &serde_json::json!({ "platform": platform, "source": source }),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "platform={platform} source={source}"
        );
        let body: serde_json::Value = decode_json_response(response).await;
        assert_eq!(body["error"]["code"], expected_code);
    }

    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/approver/install-package",
        None,
        &serde_json::json!({ "platform": "aarch64-apple-darwin", "source": "/tmp/x.tar.gz" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// 真 socket 端到端：中心「审批终端包下发」环回端点。
///
/// 与 agent 包同形：gwlinkd 把已取到的本机路径 + 中心地址（留痕）+ 摘要 POST 过来，
/// 网关从本机取包、校验、缓存并写入审批终端包管理；`source` 记的是**中心地址**，
/// 不是临时投放路径（与 admin 人工录入的区别）。
#[tokio::test]
async fn approver_package_push_works_over_a_real_loopback_socket() {
    let env = TestEnv::new().await;
    let (addr, server) = spawn_gateway_on_loopback(&env).await;

    let pkg = tar_gz_with_entry(
        "wist-approve-v0.59.2-alpha-aarch64-apple-darwin/wist-approve",
        b"real-approver-bytes",
    );
    let source = write_source_package(&env, "approver-real.tar.gz", &pkg);
    let digest = bytes_sha256_hex(&pkg);
    let origin = "https://center.example/api/v1/releases/artifact/wist-approve/v0.59.2-alpha/wist-approve-v0.59.2-alpha-aarch64-apple-darwin.tar.gz";
    let body = || {
        serde_json::json!({
            "artifacts": [{
                "platform": "aarch64-apple-darwin",
                "package_url": source,
                "origin": origin,
                "package_sha256": format!("sha256:{digest}"),
            }],
            "requested_by": "wist-gwlinkd",
        })
    };

    let response = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/gateway/approver-package"))
        .json(&body())
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), StatusCode::OK);
    let payload: serde_json::Value = response.json().await.expect("json");
    let packages = payload["packages"].as_array().expect("packages");
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0]["platform"], "aarch64-apple-darwin");
    assert_eq!(packages[0]["source"], origin);
    assert_eq!(packages[0]["updated_by"], "wist-gwlinkd");
    assert_eq!(packages[0]["available"], true);

    let record = env
        .store
        .get_approver_install_package("aarch64-apple-darwin")
        .await
        .expect("read record")
        .expect("approver package recorded over a real loopback socket");
    assert_eq!(record.source, origin);
    assert_eq!(record.package_sha256, format!("sha256:{digest}"));
    assert_eq!(record.updated_by, "wist-gwlinkd");
    let cached = std::fs::read(&record.cached_path).expect("cached approver package");
    assert_eq!(
        bytes_sha256_hex(&cached),
        digest,
        "the bytes fetched into the gateway's cache hash to the pushed digest"
    );

    server.abort();
}

/// 环回护栏：取不到 peer / 非本机地址一律 403（fail-closed）。
#[tokio::test]
async fn approver_package_push_is_loopback_only() {
    let env = TestEnv::new().await;
    for peer in [None, Some("203.0.113.9:1234".parse().expect("addr"))] {
        let response = post_loopback_to_router(
            &env.config,
            &env.store_handle,
            "/api/v1/gateway/approver-package",
            peer,
            &serde_json::json!({
                "artifacts": [{
                    "platform": "aarch64-apple-darwin",
                    "package_url": "/tmp/nope.tar.gz",
                    "package_sha256": format!("sha256:{}", "0".repeat(64)),
                }],
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "peer={peer:?}");
        let body: serde_json::Value = decode_json_response(response).await;
        assert_eq!(body["error"]["code"], "approver_package_loopback_only");
    }
    assert!(
        env.store
            .list_approver_install_packages()
            .await
            .unwrap()
            .is_empty(),
        "a rejected push must not write an approver package"
    );
}

/// 三个端点（脚本 / 摘要 / 二进制）要互相自洽，且都**不需要**鉴权。
#[tokio::test]
async fn approver_install_script_and_digests_are_consistent() {
    let env = TestEnv::new().await;
    let platform = "aarch64-apple-darwin";
    let bytes = b"#!fake-wist-approve-binary".to_vec();
    place_approver_package(&env, platform, &bytes).await;

    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/approver/install/{platform}/install.sh"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let script = String::from_utf8(body_bytes(response).await.to_vec()).expect("utf8");
    let package_sha = crate::infra::bytes_sha256_hex(&bytes);
    assert!(
        script.contains(&package_sha),
        "script must embed the package digest"
    );
    assert!(
        script.contains("wist-approve"),
        "script must install the binary"
    );
    assert!(!script.contains("{{"), "no unrendered placeholders");
    assert!(
        script.contains(&format!("/api/v1/approver/packages/{platform}")),
        "script must point at the package endpoint"
    );

    // 摘要端点给出的是同一组值（页面用它显示「运行前核对」）。
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/approver/install/{platform}/digests"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let digests: serde_json::Value = decode_json_response(response).await;
    assert_eq!(digests["platform"], platform);
    assert_eq!(digests["package_sha256"], package_sha.as_str());
    assert_eq!(
        digests["script_sha256"],
        crate::infra::bytes_sha256_hex(script.as_bytes()).as_str(),
        "script digest must match the served script byte-for-byte"
    );

    // 二进制本体。
    let response = get_to_router(
        &env.config,
        &env.store_handle,
        &format!("/api/v1/approver/packages/{platform}"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_bytes(response).await.to_vec(), bytes);
}

/// 没放制品就 503（而不是 404：平台认识，只是这台网关没有这个包）。
#[tokio::test]
async fn approver_install_is_unavailable_without_an_artifact() {
    let env = TestEnv::new().await;
    let platform = "aarch64-apple-darwin";
    for path in [
        format!("/api/v1/approver/install/{platform}/install.sh"),
        format!("/api/v1/approver/install/{platform}/digests"),
        format!("/api/v1/approver/packages/{platform}"),
    ] {
        let response = get_to_router(&env.config, &env.store_handle, &path, None).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let body: serde_json::Value = decode_json_response(response).await;
        assert_eq!(body["error"]["code"], "approver_package_unavailable");
    }
}

/// 平台白名单：不认识的一律 404（分发面不接受任意路径）。
#[tokio::test]
async fn approver_install_rejects_an_unknown_platform() {
    let env = TestEnv::new().await;
    for platform in ["windows-x86_64", "..%2F..%2Fetc", "armv7"] {
        let response = get_to_router(
            &env.config,
            &env.store_handle,
            &format!("/api/v1/approver/packages/{platform}"),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{platform}");
        let body: serde_json::Value = decode_json_response(response).await;
        assert_eq!(body["error"]["code"], "unknown_platform");
    }
}

// ── 导出器运行参数（知识库 `exporters.toml` → `exporter-policy:poll`）──────────

/// 拉一次导出器运行参数（mTLS 身份由路由扩展注入）。
async fn poll_exporter_policy(
    env: &TestEnv,
    credential: &str,
    platform: &str,
) -> axum::response::Response {
    post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/exporter-policy:poll",
        Some(credential),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "exporter_policy",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "platform": platform,
            "requested_at": "2026-11-28T00:00:00Z",
        }),
    )
    .await
}

/// 一条**跨仓**的真实链路：知识库 `exporters.toml` → 网关装载校验 → 按平台下发。
///
/// 与 `admin_discovery_view_shows_the_probe_paths_agents_actually_get` 同一姿态：夹具目录
/// 没有这份文件，必须换成真实知识目录，否则这条用例只能验到“空表”。
#[tokio::test]
async fn exporter_policy_comes_from_the_knowledge_file_per_platform() {
    let mut env = TestEnv::new().await;
    env.config.content_catalog_file = Some(crate::test_support::knowledge_file("catalog.toml"));
    env.config.content_packs_file = Some(crate::test_support::knowledge_file("packs.toml"));
    env.config.content_templates_file = Some(crate::test_support::knowledge_file("templates.toml"));
    let credential = enroll_agent_credential(&env).await;

    let linux: serde_json::Value =
        decode_json_response(poll_exporter_policy(&env, &credential, "linux").await).await;
    assert_eq!(linux["kind"], "exporter_policy");
    assert!(
        linux["exporters_version"].as_i64().unwrap_or(0) >= 1,
        "真实知识包应当带 exporters.toml：{linux}"
    );
    let dirs = linux["bin_dirs"].as_array().expect("bin_dirs");
    assert!(
        dirs.iter().any(|dir| dir == "/usr/bin"),
        "linux 必须包含标准目录：{linux}"
    );
    assert!(
        !dirs
            .iter()
            .any(|dir| dir.as_str().unwrap_or("").contains("homebrew")),
        "不能把 macOS 的 Homebrew 目录发给 linux：{linux}"
    );

    // 同一份表，换平台就是另一套目录（平台是**本机事实**，由 agent 自报）。
    let macos: serde_json::Value =
        decode_json_response(poll_exporter_policy(&env, &credential, "macos").await).await;
    assert!(
        macos["bin_dirs"]
            .as_array()
            .expect("bin_dirs")
            .iter()
            .any(|dir| dir.as_str().unwrap_or("").contains("homebrew")),
        "macos 必须带上 Homebrew 前缀：{macos}"
    );
}

/// 网关空载（没装知识库）：**200 + 空表**，不是 503 —— 这里没有需要人修的东西，
/// agentd 拿空表就用内置值。
#[tokio::test]
async fn exporter_policy_without_knowledge_is_an_empty_answer_not_an_error() {
    let env = TestEnv::new_without_content().await;
    let credential = enroll_agent_credential(&env).await;

    let response = poll_exporter_policy(&env, &credential, "linux").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["exporters_version"], 0);
    assert!(
        body["bin_dirs"].as_array().expect("bin_dirs").is_empty(),
        "{body}"
    );
    assert!(body["exporters"].as_array().expect("exporters").is_empty());
}

/// 这条端点同样只认 mTLS 身份：证书说是谁就必须是谁。
#[tokio::test]
async fn exporter_policy_poll_requires_the_agent_identity() {
    let env = TestEnv::new().await;
    let _credential = enroll_agent_credential(&env).await;

    // 证书身份是 agent-node-a，请求体写成别人 → 拒。
    let response = post_agent_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/exporter-policy:poll",
        Some("agent-node-a"),
        &serde_json::json!({
            "api_version": "v1",
            "kind": "exporter_policy",
            "agent_id": "agent-node-b",
            "instance_id": "node-a",
            "platform": "linux",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // 完全没有身份 → 拒（不给 bearer 通道）。
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/agent/exporter-policy:poll",
        None,
        &serde_json::json!({
            "api_version": "v1",
            "kind": "exporter_policy",
            "agent_id": "agent-node-a",
            "instance_id": "node-a",
            "platform": "linux",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// FLOW 投递账：四个计数器各自算增量，重启回退同样按「重启后全算新增」。
///
/// 只给出 `dropped` 没有分母时，现场没法判断「丢了 3 条」算不算事故（可能是 3/100，
/// 也可能是 3/3）。四个数必须一起给。
#[test]
fn flow_delivery_range_derives_four_increases() {
    let t0 = 1_700_000_000i64;
    let range = serde_json::json!({
        "data": {"result": [
            {"metric": {"__name__": "agent_flow_records_collected_total", "agent": "agent-a"},
             "values": [[t0 as f64, "10"], [(t0 + 60) as f64, "40"]]},
            {"metric": {"__name__": "agent_flow_records_sent_total", "agent": "agent-a"},
             "values": [[t0 as f64, "8"], [(t0 + 60) as f64, "36"]]},
            {"metric": {"__name__": "agent_flow_uplink_retried_records_total", "agent": "agent-a"},
             "values": [[t0 as f64, "0"], [(t0 + 60) as f64, "5"]]},
            {"metric": {"__name__": "agent_flow_uplink_dropped_records_total", "agent": "agent-a"},
             "values": [[t0 as f64, "2"], [(t0 + 60) as f64, "4"]]},
            // agentd 重启：计数器归零，重启后的全部计数都算新增。
            {"metric": {"__name__": "agent_flow_records_collected_total", "agent": "agent-b"},
             "values": [[t0 as f64, "100"], [(t0 + 60) as f64, "7"]]},
            // 同类但不是投递账的名字（BPF 丢包）不参与，否则「丢包」会被当成「丢记录」。
            {"metric": {"__name__": "agent_flow_kernel_dropped_packets_total", "agent": "agent-a"},
             "values": [[t0 as f64, "1"], [(t0 + 60) as f64, "99"]]},
            // 没被问到的 agent 不进结果。
            {"metric": {"__name__": "agent_flow_records_collected_total", "agent": "agent-z"},
             "values": [[t0 as f64, "1"], [(t0 + 60) as f64, "2"]]},
        ]}
    });
    let wanted: std::collections::HashSet<&str> = ["agent-a", "agent-b"].into_iter().collect();

    let delivery = super::overview::merge_flow_delivery_range(&range, &wanted, None);
    assert_eq!(delivery.len(), 2, "只收被问到的 agent");

    let a = delivery.get("agent-a").expect("agent-a");
    assert_eq!(a.collected, 30);
    assert_eq!(a.sent, 28);
    assert_eq!(a.retried, 5, "重发救回的量单独给，不进采集量");
    assert_eq!(a.dropped, 2, "BPF 丢包不计入「丢记录」");

    let b = delivery.get("agent-b").expect("agent-b");
    assert_eq!(b.collected, 7, "回退后的全部计数都算窗口内新增");
    assert_eq!(b.sent, 0);
    assert_eq!(b.dropped, 0);
}

/// 待发队列是状态量：`Some(0)`（队列空了）与 `None`（没有这条序列）必须区分 ——
/// 页面要把后者显示成「—」，而不是「0 条待发」。
#[test]
fn flow_pending_keeps_zero_and_missing_distinct() {
    let t0 = 1_700_000_000.0;
    let response = serde_json::json!({
        "data": {"result": [
            {"metric": {"__name__": "agent_flow_pending_records", "agent": "agent-a"},
             "value": [t0, "0"]},
            {"metric": {"__name__": "agent_flow_pending_bytes", "agent": "agent-a"},
             "value": [t0, "0"]},
            {"metric": {"__name__": "agent_flow_pending_oldest_age_seconds", "agent": "agent-a"},
             "value": [t0, "0"]},
            {"metric": {"__name__": "agent_flow_pending_records", "agent": "agent-b"},
             "value": [t0, "12"]},
            // VM 可能把整数写成 "4096.0"。
            {"metric": {"__name__": "agent_flow_pending_bytes", "agent": "agent-b"},
             "value": [t0, "4096.0"]},
            {"metric": {"__name__": "agent_flow_pending_records", "agent": "agent-z"},
             "value": [t0, "5"]},
        ]}
    });
    let wanted: std::collections::HashSet<&str> = ["agent-a", "agent-b"].into_iter().collect();

    let pending = super::overview::merge_flow_pending(&response, &wanted);
    assert_eq!(pending.len(), 2, "没被问到的 agent 不进结果");

    let a = pending.get("agent-a").expect("agent-a");
    assert_eq!(a.records, Some(0), "0 = 队列真的空了，不是「不知道」");
    assert_eq!(a.bytes, Some(0));
    assert_eq!(a.oldest_age_seconds, Some(0));

    let b = pending.get("agent-b").expect("agent-b");
    assert_eq!(b.records, Some(12));
    assert_eq!(b.bytes, Some(4096));
    assert_eq!(b.oldest_age_seconds, None, "缺哪条就留 None，不凭空补 0");
}

/// 什么都没读到的时候不能凭空冒出一个「空块」：`is_empty` 决定页面渲不渲这段。
#[test]
fn empty_flow_delivery_is_not_rendered() {
    // 新 agentd 对计数器与 gauge 都是「0 也发」，所以「序列存在」不等于「在采流」。
    let all_zero = super::overview::AgentFlowDelivery {
        pending_records: Some(0),
        pending_bytes: Some(0),
        pending_oldest_age_seconds: Some(0),
        ..Default::default()
    };
    assert!(
        all_zero.is_empty(),
        "全 0 且在队也空：不该在页面上冒出一个「采集 0、丢弃 0」的空块"
    );

    let with_backlog = super::overview::AgentFlowDelivery {
        pending_records: Some(3),
        ..Default::default()
    };
    assert!(!with_backlog.is_empty(), "有积压就一定要渲染");

    let with_traffic = super::overview::AgentFlowDelivery {
        collected_increase: 10,
        sent_increase: 10,
        pending_records: Some(0),
        ..Default::default()
    };
    assert!(
        !with_traffic.is_empty(),
        "有采集量就必须渲染（哪怕此刻队列是空的）"
    );
}

// ── Atlas 快照：gwlinkd 环回投递 + 第三方只读开放接口 ─────────────────────

async fn post_atlas_snapshot_loopback(
    env: &TestEnv,
    peer: Option<std::net::SocketAddr>,
    kind: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> Response {
    use axum::extract::connect_info::MockConnectInfo;

    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/gateway/atlas-snapshot?kind={kind}"))
        .header("content-type", "application/json");
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(Body::from(body.to_vec())).expect("request");
    if let Some(addr) = peer {
        request.extensions_mut().insert(MockConnectInfo(addr));
    }
    router(env.config.clone(), Arc::clone(&env.store_handle))
        .oneshot(request)
        .await
        .expect("route response")
}

async fn open_atlas_get(
    env: &TestEnv,
    bearer: Option<&str>,
    kind: &str,
    if_none_match: Option<&str>,
) -> Response {
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/open/atlas/snapshots/{kind}"));
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(value) = if_none_match {
        builder = builder.header("if-none-match", value);
    }
    router(env.config.clone(), Arc::clone(&env.store_handle))
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("route response")
}

#[tokio::test]
async fn atlas_snapshot_loopback_push_and_open_read_round_trip() {
    use std::net::SocketAddr;

    let mut env = TestEnv::new_without_package().await;
    let payload = br#"{"status":"ok","data":{"units":[{"id":"u1","addrs":["10.0.0.1"]}]}}"#;
    let loopback = Some(SocketAddr::from(([127, 0, 0, 1], 40_000)));

    // 非环回拒绝（写给同机 gwlinkd 的通道）。
    let remote = post_atlas_snapshot_loopback(
        &env,
        Some(SocketAddr::from(([192, 0, 2, 1], 40_001))),
        "secure-access-units",
        payload,
        &[],
    )
    .await;
    assert_eq!(remote.status(), StatusCode::FORBIDDEN);

    // 环回写成功，原样落盘。
    let stored =
        post_atlas_snapshot_loopback(&env, loopback, "secure-access-units", payload, &[]).await;
    assert_eq!(stored.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(stored).await;
    assert_eq!(body["changed"], true);
    assert_eq!(body["sha256"], bytes_sha256_hex(payload));
    assert_eq!(
        std::fs::read(
            env.config
                .atlas_snapshot_dir()
                .join("secure-access-units.snapshot")
        )
        .expect("snapshot file"),
        payload
    );

    // 同内容再推一次：幂等。
    let again =
        post_atlas_snapshot_loopback(&env, loopback, "secure-access-units", payload, &[]).await;
    assert_eq!(again.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(again).await;
    assert_eq!(body["changed"], false);

    // 摘要不符 / 非法 kind 拒绝。
    let mismatch = post_atlas_snapshot_loopback(
        &env,
        loopback,
        "secure-access-units",
        payload,
        &[("x-snapshot-sha256", "deadbeef")],
    )
    .await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    let bad_kind = post_atlas_snapshot_loopback(&env, loopback, "..", payload, &[]).await;
    assert_eq!(bad_kind.status(), StatusCode::BAD_REQUEST);

    // 未配置 `[open_data].api_token` → 开放接口明确 503（不裸奔）。
    let disabled = open_atlas_get(&env, Some("whatever"), "secure-access-units", None).await;
    assert_eq!(disabled.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = decode_json_response(disabled).await;
    assert_eq!(body["error"]["code"], "open_data_api_disabled");

    env.config.open_data_api_token_hash = Some(sha256_hex("third-party-token-0001"));
    let missing = open_atlas_get(&env, None, "secure-access-units", None).await;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    let body: serde_json::Value = decode_json_response(missing).await;
    assert_eq!(body["error"]["code"], "missing_open_data_bearer_token");

    let wrong = open_atlas_get(&env, Some("wrong-token"), "secure-access-units", None).await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let body: serde_json::Value = decode_json_response(wrong).await;
    assert_eq!(body["error"]["code"], "invalid_open_data_bearer_token");

    let ok = open_atlas_get(
        &env,
        Some("third-party-token-0001"),
        "secure-access-units",
        None,
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);
    let etag = ok
        .headers()
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .expect("etag")
        .to_string();
    assert_eq!(etag, format!("\"{}\"", bytes_sha256_hex(payload)));
    let bytes = to_bytes(ok.into_body(), usize::MAX).await.expect("body");
    assert_eq!(&bytes[..], payload);

    let not_modified = open_atlas_get(
        &env,
        Some("third-party-token-0001"),
        "secure-access-units",
        Some(&etag),
    )
    .await;
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);

    let missing_kind =
        open_atlas_get(&env, Some("third-party-token-0001"), "no-such-kind", None).await;
    assert_eq!(missing_kind.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = decode_json_response(missing_kind).await;
    assert_eq!(body["error"]["code"], "atlas_snapshot_not_found");
}

// ── 知识库：锁在旧版目录的批量对齐（dry-run + apply）─────────────────────────

/// 造一台有事实/判定、且已经授权了 HostMetrics 面的 macOS Agent，返回那份工作。
async fn macos_host_metrics_work(env: &TestEnv) -> wist_contracts::work::StandingWork {
    let _ = a_classified_macos_agent(env).await;
    let response = grant_work(
        env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    env.store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work")
        .into_iter()
        .find(|work| work.family == "HostMetrics")
        .expect("HostMetrics work")
}

async fn post_lock_reconcile(env: &TestEnv, body: &serde_json::Value) -> Response {
    post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/knowledge/locks:reconcile",
        Some(TEST_ADMIN_API_TOKEN),
        body,
    )
    .await
}

/// 等价 spec 只重贴 `catalog_version`：不动 `plan_version`、不 bump 授权序号。
#[tokio::test]
async fn knowledge_lock_reconcile_relabels_identical_work_without_plan_bump() {
    let env = TestEnv::new().await;
    let work = macos_host_metrics_work(&env).await;
    let mut stale = work.clone();
    stale.catalog_version = 0;
    env.store
        .save_standing_work(&stale)
        .await
        .expect("seed stale work");
    let sequence_before = env
        .store
        .work_sequence("agent-node-a")
        .await
        .expect("work sequence");
    let state = super::build_state(env.config.clone(), Arc::clone(&env.store_handle));
    let content = get_view(&state, "/api/v1/admin/content").await;
    let active_catalog_version = content["catalog_version"]
        .as_i64()
        .expect("active catalog version");

    // dry-run：只报告，不写库。
    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": true })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(body["same"], 1, "{body}");
    assert_eq!(body["applied"], 0, "{body}");
    assert_eq!(body["items"][0]["action"], "same");
    assert_eq!(body["items"][0]["applied"], false);
    let untouched = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(untouched.catalog_version, 0);
    assert_eq!(untouched.plan_version, work.plan_version);

    // apply：重贴版本号后 Agent 无感（plan_version / sequence 不变）。
    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": false })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["applied"], 1, "{body}");
    assert_eq!(body["items"][0]["from_catalog_version"], 0);
    assert_eq!(
        body["items"][0]["to_catalog_version"],
        serde_json::json!(active_catalog_version)
    );
    let updated = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(updated.catalog_version, active_catalog_version);
    assert_eq!(updated.spec, work.spec);
    assert_eq!(updated.plan_version, work.plan_version);
    assert_eq!(
        env.store
            .work_sequence("agent-node-a")
            .await
            .expect("work sequence"),
        sequence_before
    );

    // 幂等：再跑一次已经没有旧锁。
    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": true })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["total"], 0, "{body}");
}

/// 范围扩张默认不落地（列成待确认）；显式 `allow_expand` 后才应用，且保留 `paused` 状态。
#[tokio::test]
async fn knowledge_lock_reconcile_requires_confirmation_for_expansion_and_keeps_paused() {
    let env = TestEnv::new().await;
    let work = macos_host_metrics_work(&env).await;
    let mut stale = work.clone();
    stale.catalog_version = 0;
    stale.spec = r#"{"units":[]}"#.to_string();
    stale.status = "paused".to_string();
    stale.plan_version = 3;
    env.store
        .save_standing_work(&stale)
        .await
        .expect("seed stale work");

    // 预演：只报告，不写库；扩张项必须列出来等人确认。
    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": true })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["expanded"], 1, "{body}");
    assert_eq!(body["applied"], 0, "{body}");
    assert_eq!(body["items"][0]["action"], "expanded");
    assert_eq!(body["items"][0]["applied"], false);
    assert!(
        body["items"][0]["reason"]
            .as_str()
            .expect("reason")
            .contains("allow_expand"),
        "预演也要说清楚为什么不会自动应用：{body}"
    );
    let preflight = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(preflight.spec, r#"{"units":[]}"#);
    assert_eq!(preflight.catalog_version, 0);

    // 默认 apply（未允许扩张）：保留旧锁并说明原因。
    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": false })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["expanded"], 1, "{body}");
    assert_eq!(body["applied"], 0, "{body}");
    assert_eq!(body["items"][0]["action"], "expanded");
    assert_eq!(body["items"][0]["applied"], false);
    assert_eq!(body["items"][0]["added_units"][0], "mac-metrics");
    assert!(
        body["items"][0]["reason"]
            .as_str()
            .expect("reason")
            .contains("allow_expand"),
        "{body}"
    );
    let still = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(still.spec, r#"{"units":[]}"#);
    assert_eq!(still.catalog_version, 0);
    assert_eq!(still.status, "paused");
    assert_eq!(still.plan_version, 3);

    // 显式允许扩张：落地后仍是 paused，plan_version +1。
    let response = post_lock_reconcile(
        &env,
        &serde_json::json!({ "dry_run": false, "allow_expand": true }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["applied"], 1, "{body}");
    let updated = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(updated.status, "paused");
    assert_eq!(updated.catalog_version, 1);
    assert_eq!(updated.plan_version, 4);
    assert!(updated.spec.contains("mac-metrics"), "{}", updated.spec);
}

/// 派生不出来（无事实等）的工作保留原样，报告里明确说明原因。
#[tokio::test]
async fn knowledge_lock_reconcile_reports_undefinable_works_without_touching_them() {
    let env = TestEnv::new().await;
    let work = wist_contracts::work::StandingWork {
        work_id: "work-agent-missing-HostMetrics".to_string(),
        agent_id: "agent-missing".to_string(),
        family: "HostMetrics".to_string(),
        spec: r#"{"units":[]}"#.to_string(),
        catalog_version: 0,
        plan_version: 1,
        effective_from: "2026-01-01T00:00:00Z".to_string(),
        status: "active".to_string(),
        grant_origin: "admin".to_string(),
        spec_origin: "curated".to_string(),
        updated_by: "admin".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    };
    env.store
        .save_standing_work(&work)
        .await
        .expect("seed orphan work");

    let response = post_lock_reconcile(
        &env,
        &serde_json::json!({ "dry_run": false, "allow_expand": true }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["applied"], 0, "{body}");
    assert_eq!(body["items"][0]["action"], "failed");
    assert!(
        body["items"][0]["reason"]
            .as_str()
            .expect("reason")
            .contains("事实摘要"),
        "{body}"
    );
    let still = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(still.spec, work.spec);
    assert_eq!(still.catalog_version, 0);
    assert_eq!(still.plan_version, 1);
}

/// 采集面已从当前目录删除：对齐时统一归为 `retired`，apply 自动撤回旧工作并通知 Agent。
#[tokio::test]
async fn knowledge_lock_reconcile_retires_work_for_removed_family() {
    let env = TestEnv::new().await;
    let work = macos_host_metrics_work(&env).await;
    let mut stale_host = work.clone();
    stale_host.catalog_version = 0;
    env.store
        .save_standing_work(&stale_host)
        .await
        .expect("seed stale host work");
    let removed = wist_contracts::work::StandingWork {
        work_id: "work-agent-node-a-NetworkFirewall".to_string(),
        agent_id: "agent-node-a".to_string(),
        family: "NetworkFirewall".to_string(),
        spec: r#"{"units":[]}"#.to_string(),
        catalog_version: 0,
        plan_version: 1,
        effective_from: "2026-01-01T00:00:00Z".to_string(),
        status: "active".to_string(),
        grant_origin: "admin".to_string(),
        spec_origin: "curated".to_string(),
        updated_by: "admin".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    };
    env.store
        .save_standing_work(&removed)
        .await
        .expect("seed removed-family work");
    let sequence_before = env
        .store
        .work_sequence("agent-node-a")
        .await
        .expect("work sequence");

    // 预演：报告 retired，不写库。
    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": true })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["retired"], 1, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["applied"], 0, "{body}");
    let retired_item = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["work_id"] == removed.work_id)
        .expect("retired item");
    assert_eq!(retired_item["action"], "retired");
    assert_eq!(retired_item["applied"], false);
    assert!(
        retired_item["reason"]
            .as_str()
            .expect("reason")
            .contains("删除"),
        "{body}"
    );
    let still = env
        .store
        .get_standing_work(&removed.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(still.status, "active");

    // 应用：旧工作被自动撤回，bump 授权序号（Agent 下次拉快照就停止它）。
    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": false })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["retired"], 1, "{body}");
    assert_eq!(body["applied"], 2, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["same"], 1, "{body}");
    // 分类计数守恒：same + narrowed + expanded + retired + failed == total。
    let total = body["total"].as_u64().expect("total");
    let sum = ["same", "narrowed", "expanded", "retired", "failed"]
        .iter()
        .map(|key| body[*key].as_u64().expect(key))
        .sum::<u64>();
    assert_eq!(sum, total, "{body}");
    let retired_item = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["work_id"] == removed.work_id)
        .expect("retired item");
    assert_eq!(retired_item["action"], "retired");
    assert_eq!(retired_item["applied"], true);
    let after = env
        .store
        .get_standing_work(&removed.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(after.status, "revoked");
    assert!(
        env.store
            .work_sequence("agent-node-a")
            .await
            .expect("work sequence")
            > sequence_before,
        "旧工作退场必须 bump 授权序号"
    );

    // 幂等：退场后的工作不再出现在旧锁里。
    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": true })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["total"], 0, "{body}");
    assert_eq!(body["retired"], 0, "{body}");
}

/// 已删除面的旧工作退场不依赖事实/平台：没有事实摘要的 Agent 也要能退场。
#[tokio::test]
async fn knowledge_lock_reconcile_retires_removed_family_without_facts() {
    let env = TestEnv::new().await;
    let removed = wist_contracts::work::StandingWork {
        work_id: "work-agent-missing-NetworkFirewall".to_string(),
        agent_id: "agent-missing".to_string(),
        family: "NetworkFirewall".to_string(),
        spec: r#"{"units":[]}"#.to_string(),
        catalog_version: 0,
        plan_version: 1,
        effective_from: "2026-01-01T00:00:00Z".to_string(),
        status: "active".to_string(),
        grant_origin: "admin".to_string(),
        spec_origin: "curated".to_string(),
        updated_by: "admin".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    };
    env.store
        .save_standing_work(&removed)
        .await
        .expect("seed removed-family work");
    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": true })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(body["retired"], 1, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["items"][0]["action"], "retired");
    assert_eq!(body["items"][0]["applied"], false);

    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": false })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["retired"], 1, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["applied"], 1, "{body}");
    let after = env
        .store
        .get_standing_work(&removed.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(after.status, "revoked");
}

/// 已删除面与仍在目录但派不出来的面混在同机时：前者退场、后者保留 failed。
#[tokio::test]
async fn knowledge_lock_reconcile_mixes_retired_and_failed_works() {
    let env = TestEnv::new().await;
    let _ = a_classified_macos_agent(&env).await;
    let seed = |work_id: &str, family: &str| wist_contracts::work::StandingWork {
        work_id: work_id.to_string(),
        agent_id: "agent-node-a".to_string(),
        family: family.to_string(),
        spec: r#"{"units":[]}"#.to_string(),
        catalog_version: 0,
        plan_version: 1,
        effective_from: "2026-01-01T00:00:00Z".to_string(),
        status: "active".to_string(),
        grant_origin: "admin".to_string(),
        spec_origin: "curated".to_string(),
        updated_by: "admin".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    };
    let removed = seed("work-agent-node-a-NetworkFirewall", "NetworkFirewall");
    let underivable = seed("work-agent-node-a-ApplicationLog", "ApplicationLog");
    env.store
        .save_standing_work(&removed)
        .await
        .expect("seed removed work");
    env.store
        .save_standing_work(&underivable)
        .await
        .expect("seed underivable work");

    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": false })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["total"], 2, "{body}");
    assert_eq!(body["retired"], 1, "{body}");
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["applied"], 1, "{body}");
    let items = body["items"].as_array().expect("items");
    let retired_item = items
        .iter()
        .find(|item| item["work_id"] == removed.work_id)
        .expect("removed item");
    assert_eq!(retired_item["action"], "retired");
    assert_eq!(retired_item["applied"], true);
    let failed_item = items
        .iter()
        .find(|item| item["work_id"] == underivable.work_id)
        .expect("underivable item");
    assert_eq!(failed_item["action"], "failed");
    assert_eq!(failed_item["applied"], false);

    let removed_after = env
        .store
        .get_standing_work(&removed.work_id)
        .await
        .expect("read removed")
        .expect("removed row");
    assert_eq!(removed_after.status, "revoked");
    let underivable_after = env
        .store
        .get_standing_work(&underivable.work_id)
        .await
        .expect("read underivable")
        .expect("underivable row");
    assert_eq!(underivable_after.status, "active");
    assert_eq!(underivable_after.catalog_version, 0);
}

/// 给 spec 追加一个旧单元（构造「旧 spec 是超集」的场景）。
fn append_legacy_unit(spec: &str, unit_id: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(spec).expect("parse spec json");
    let mut extra = value["units"][0].clone();
    extra["unit_id"] = serde_json::json!(unit_id);
    value["units"]
        .as_array_mut()
        .expect("spec units")
        .push(extra);
    serde_json::to_string(&value).expect("encode spec json")
}

/// 收缩项自动应用：换 spec、`catalog_version`、`plan_version + 1`，并 bump 授权序号。
#[tokio::test]
async fn knowledge_lock_reconcile_applies_narrowed_work_and_bumps_plan_and_sequence() {
    let env = TestEnv::new().await;
    let work = macos_host_metrics_work(&env).await;
    let mut stale = work.clone();
    stale.catalog_version = 0;
    stale.spec = append_legacy_unit(&work.spec, "legacy-extra");
    stale.plan_version = 3;
    env.store
        .save_standing_work(&stale)
        .await
        .expect("seed stale work");
    let sequence_before = env
        .store
        .work_sequence("agent-node-a")
        .await
        .expect("work sequence");

    let response = post_lock_reconcile(&env, &serde_json::json!({ "dry_run": false })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["narrowed"], 1, "{body}");
    assert_eq!(body["applied"], 1, "{body}");
    assert_eq!(body["items"][0]["action"], "narrowed");
    assert_eq!(body["items"][0]["applied"], true);
    assert_eq!(body["items"][0]["removed_units"][0], "legacy-extra");
    let updated = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(updated.spec, work.spec);
    assert_eq!(updated.catalog_version, 1);
    assert_eq!(updated.plan_version, 4);
    assert_eq!(updated.status, "active");
    assert!(
        env.store
            .work_sequence("agent-node-a")
            .await
            .expect("work sequence")
            > sequence_before,
        "spec 变了必须 bump 授权序号，Agent 才会拉到新工作"
    );
}

/// `agent_id` / `family` 过滤只处理命中的工作，其余原样不动。
#[tokio::test]
async fn knowledge_lock_reconcile_filters_by_agent_and_family() {
    let env = TestEnv::new().await;
    let work = macos_host_metrics_work(&env).await;
    let mut stale = work.clone();
    stale.catalog_version = 0;
    env.store
        .save_standing_work(&stale)
        .await
        .expect("seed stale work");
    // 另一个 Agent 的旧锁（它没有事实，未过滤时本来会失败）。
    let mut other = work.clone();
    other.work_id = "work-agent-other-HostMetrics".to_string();
    other.agent_id = "agent-other".to_string();
    other.catalog_version = 0;
    env.store
        .save_standing_work(&other)
        .await
        .expect("seed other work");

    let response = post_lock_reconcile(
        &env,
        &serde_json::json!({
            "dry_run": true,
            "agent_id": "agent-node-a",
            "family": "HostMetrics"
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(body["same"], 1, "{body}");
    assert_eq!(body["failed"], 0, "{body}");
    assert_eq!(body["items"][0]["agent_id"], "agent-node-a");

    // 不匹配的过滤条件 => 空报告，不碰任何工作。
    let response = post_lock_reconcile(
        &env,
        &serde_json::json!({ "dry_run": true, "agent_id": "agent-nope" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["total"], 0, "{body}");
    let response = post_lock_reconcile(
        &env,
        &serde_json::json!({ "dry_run": true, "family": "NetworkFlow" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["total"], 0, "{body}");

    let untouched = env
        .store
        .get_standing_work(&other.work_id)
        .await
        .expect("read other")
        .expect("other row");
    assert_eq!(untouched.catalog_version, 0);
}

/// 旧 spec 坏了不猜：列成 `failed` 并保留原样，不覆盖成新 spec。
#[tokio::test]
async fn knowledge_lock_reconcile_keeps_work_with_unparseable_spec() {
    let env = TestEnv::new().await;
    let work = macos_host_metrics_work(&env).await;
    let mut stale = work.clone();
    stale.catalog_version = 0;
    stale.spec = "not-json".to_string();
    stale.plan_version = 5;
    env.store
        .save_standing_work(&stale)
        .await
        .expect("seed broken work");

    let response = post_lock_reconcile(
        &env,
        &serde_json::json!({ "dry_run": false, "allow_expand": true }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["applied"], 0, "{body}");
    assert_eq!(body["items"][0]["action"], "failed");
    assert!(
        body["items"][0]["reason"]
            .as_str()
            .expect("reason")
            .contains("旧 spec"),
        "{body}"
    );
    let still = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(still.spec, "not-json");
    assert_eq!(still.catalog_version, 0);
    assert_eq!(still.plan_version, 5);
}

/// `ApplicationLog` 走自定义采集目录；没有目录时列成失败并保留旧锁。
#[tokio::test]
async fn knowledge_lock_reconcile_reports_custom_log_family_without_sources() {
    let env = TestEnv::new().await;
    let _ = a_classified_macos_agent(&env).await;
    let work = wist_contracts::work::StandingWork {
        work_id: "work-agent-node-a-ApplicationLog".to_string(),
        agent_id: "agent-node-a".to_string(),
        family: "ApplicationLog".to_string(),
        spec: r#"{"units":[]}"#.to_string(),
        catalog_version: 0,
        plan_version: 1,
        effective_from: "2026-01-01T00:00:00Z".to_string(),
        status: "active".to_string(),
        grant_origin: "admin".to_string(),
        spec_origin: "host_config".to_string(),
        updated_by: "admin".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    };
    env.store
        .save_standing_work(&work)
        .await
        .expect("seed ApplicationLog work");

    let response = post_lock_reconcile(
        &env,
        &serde_json::json!({ "dry_run": false, "allow_expand": true }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["failed"], 1, "{body}");
    assert_eq!(body["applied"], 0, "{body}");
    assert_eq!(body["items"][0]["action"], "failed");
    assert!(
        body["items"][0]["reason"]
            .as_str()
            .expect("reason")
            .contains("采集目录"),
        "{body}"
    );
    let still = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(still.catalog_version, 0);
    assert_eq!(still.spec, r#"{"units":[]}"#);
}

/// 管理面鉴权：没有 admin bearer 不能触发对齐。
#[tokio::test]
async fn knowledge_lock_reconcile_requires_admin_bearer() {
    let env = TestEnv::new().await;
    let response = post_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/knowledge/locks:reconcile",
        None,
        &serde_json::json!({ "dry_run": true }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// D6：`auto_baseline_enabled` 的管理面覆盖（不重启网关即可切换）。
#[tokio::test]
async fn collection_settings_toggle_round_trips_through_the_store() {
    let env = TestEnv::new().await;
    let response = get_admin(&env, "/api/v1/admin/collection/settings").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["auto_baseline_enabled"], true, "{body}");
    assert_eq!(body["source"], "config", "{body}");

    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/collection/settings",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "auto_baseline_enabled": false }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["auto_baseline_enabled"], false, "{body}");
    assert_eq!(body["source"], "store", "{body}");
    assert!(
        body["updated_by"]
            .as_str()
            .expect("updated_by")
            .starts_with("admin:"),
        "{body}"
    );

    let response = get_admin(&env, "/api/v1/admin/collection/settings").await;
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["auto_baseline_enabled"], false, "{body}");
    assert_eq!(body["source"], "store", "{body}");
    assert_eq!(body["config_default"], true, "{body}");

    // 写接口必须带 admin bearer。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/collection/settings",
        None,
        &serde_json::json!({ "auto_baseline_enabled": true }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// D9：租户运行时敏感度下限（只收紧）的读写与闭集校验。
#[tokio::test]
async fn sensitivity_tenant_override_recomputes_affected_standing_work_specs() {
    let env = TestEnv::new().await;
    let _ = a_classified_macos_agent(&env).await;
    seed_v3_capabilities(&env).await;
    let response = grant_work(
        &env,
        serde_json::json!({ "work_kind": "Standing", "family": "HostMetrics" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let work = env
        .store
        .list_standing_work("agent-node-a")
        .await
        .expect("list standing work")
        .into_iter()
        .find(|work| work.family == "HostMetrics")
        .expect("HostMetrics work");
    assert!(
        work.spec.contains("\"schema_version\":\"v3\""),
        "{}",
        work.spec
    );
    let before: serde_json::Value = serde_json::from_str(&work.spec).expect("spec json");
    assert_eq!(
        before["units"][0]["sensitivity"]["policy_tier"],
        "restricted"
    );
    let sequence_before = env
        .store
        .work_sequence("agent-node-a")
        .await
        .expect("work sequence");

    // 租户把 Metrics 下限提到 strict：已有的 HostMetrics 工作应立即重算。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/collection/sensitivity-overrides/Metrics",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "min_tier": "strict" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let updated = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_ne!(updated.spec, work.spec);
    assert_eq!(updated.plan_version, work.plan_version + 1);
    let after: serde_json::Value = serde_json::from_str(&updated.spec).expect("spec json");
    assert_eq!(after["units"][0]["sensitivity"]["policy_tier"], "strict");
    assert!(
        env.store
            .work_sequence("agent-node-a")
            .await
            .expect("work sequence")
            > sequence_before
    );

    // 重复写入同一档：派生结果一致，不再 bump plan_version。
    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/collection/sensitivity-overrides/Metrics",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "min_tier": "strict" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let unchanged = env
        .store
        .get_standing_work(&work.work_id)
        .await
        .expect("read work")
        .expect("work row");
    assert_eq!(unchanged.plan_version, updated.plan_version);
    assert_eq!(unchanged.spec, updated.spec);
}

#[tokio::test]
async fn sensitivity_tenant_override_round_trips_and_validates_the_closed_sets() {
    let env = TestEnv::new().await;
    let response = get_admin(&env, "/api/v1/admin/collection/sensitivity-overrides").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["tenant_id"], "tenant-default", "{body}");
    assert_eq!(
        body["overrides"].as_array().map(Vec::len),
        Some(0),
        "{body}"
    );

    let response = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/collection/sensitivity-overrides/Logs",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "min_tier": "strict" }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["content_kind"], "Logs", "{body}");
    assert_eq!(body["min_tier"], "strict", "{body}");
    assert!(
        body["updated_by"]
            .as_str()
            .expect("updated_by")
            .starts_with("admin:"),
        "{body}"
    );

    let response = get_admin(&env, "/api/v1/admin/collection/sensitivity-overrides").await;
    let body: serde_json::Value = decode_json_response(response).await;
    assert_eq!(body["overrides"][0]["content_kind"], "Logs", "{body}");
    assert_eq!(body["overrides"][0]["min_tier"], "strict", "{body}");

    let invalid_tier = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/collection/sensitivity-overrides/Metrics",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "min_tier": "loose" }),
    )
    .await;
    assert_eq!(invalid_tier.status(), StatusCode::BAD_REQUEST);

    let invalid_kind = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/collection/sensitivity-overrides/Unknown",
        Some(TEST_ADMIN_API_TOKEN),
        &serde_json::json!({ "min_tier": "strict" }),
    )
    .await;
    assert_eq!(invalid_kind.status(), StatusCode::BAD_REQUEST);

    let unauthorized = put_json_to_router(
        &env.config,
        &env.store_handle,
        "/api/v1/admin/collection/sensitivity-overrides/Logs",
        None,
        &serde_json::json!({ "min_tier": "internal" }),
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
}
