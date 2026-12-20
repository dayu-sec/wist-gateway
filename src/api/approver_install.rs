//! `wist-approve` 的**分发面**：`/api/v1/approver/…`。
//!
//! 为什么由网关分发，而不是只发 GitHub Release：
//!
//! * 审批人是**客户内部的人**，他们能访问的是自己那台网关，而不是 GitHub/TCR；
//! * 隔离站点根本没有外网 —— 网关是唯一必然可达的地址；
//! * 与 agent 安装脚本同一形态：`curl -fsSLk … | sh` 落地，摘要内嵌、TLS 只当传输层。
//!
//! 三条刻意的约束：
//!
//! 1. **公开、无鉴权**。二进制与脚本都不含任何凭据；真正需要管控的是 token 与私钥，
//!    它们**不**随包分发（token 按人签发、私钥由审批人自己生成）。
//! 2. **路径固定、不做目录遍历**。平台只认白名单；文件名是常量。
//! 3. **每次现算摘要**。脚本里内嵌的 sha256 必须和当前这份文件一致 —— 否则装机时校验失败，
//!    而不是装上一个来路不明的东西。

use axum::{
    extract::{Path, State},
    http::header,
    response::{IntoResponse, Response},
};

use crate::api::ApiState;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::api::install::{effective_advertise_base, supported_approver_platform};
use crate::infra::{AdminConfig, bytes_sha256_hex};

const INSTALL_SCRIPT_TEMPLATE: &str = include_str!("approver-install.sh");
const NO_STORE: &str = "no-store";

fn unknown_platform_response() -> Response {
    ApiError::not_found(
        codes::UNKNOWN_PLATFORM,
        "unknown approver platform (expected a target triple such as aarch64-apple-darwin)",
    )
    .into_response()
}

fn package_unavailable(platform: &str) -> Response {
    ApiError::handled(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        codes::APPROVER_PACKAGE_UNAVAILABLE,
        format!("wist-approve package for platform {platform} is not available on this gateway"),
    )
    .with_no_store()
    .into_response()
}

/// 读安装包（**原包 tar.gz**）：只有「管理面录入过 + 缓存副本还在」才算有包。
///
/// `Err` 包一层 `Box`：`axum::http::Response` 有 128 字节，直接当 `Err` 会踩
/// `clippy::result_large_err`，而这个函数在热路径上并不会真失败到需要优化 ——
/// 只是把错误路径的开销挪到堆上，`Ok` 路径不受影响。
async fn read_package(state: &ApiState, platform: &str) -> Result<Vec<u8>, Box<Response>> {
    let Some(path) =
        super::approver_package::effective_package_path(&state.config, &state.store, platform)
            .await
    else {
        log::warn!(
            "approver install package for {platform} is not recorded or its cached copy is gone"
        );
        return Err(Box::new(package_unavailable(platform)));
    };
    match std::fs::read(&path) {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            log::warn!(
                "approver install package unreadable for {platform} at {}: {err}",
                path.display()
            );
            Err(Box::new(package_unavailable(platform)))
        }
    }
}

/// `GET /api/v1/approver/packages/{platform}` —— 安装包本体（tar.gz，由 install.sh 解包）。
pub async fn download_approver_package(
    State(state): State<ApiState>,
    Path(platform): Path<String>,
) -> Response {
    let Ok(platform) = supported_approver_platform(&platform) else {
        return unknown_platform_response();
    };
    let bytes = match read_package(&state, platform).await {
        Ok(package) => package,
        Err(response) => return *response,
    };
    (
        [
            (header::CONTENT_TYPE, "application/gzip"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"wist-approve-package.tar.gz\"",
            ),
            // 同一个包不常变；缓存几分钟能省掉重复下载，又不会把新包挡在缓存后面。
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        bytes,
    )
        .into_response()
}

/// `GET /api/v1/approver/install/{platform}/digests` —— 供页面显示「运行前该核对的值」。
///
/// 脚本本身也是用 `curl -k` 下来的（TLS 只当传输层），所以真正的完整性锚是
/// **脚本摘要由人核对**、**二进制摘要由脚本核对**。这个端点把两个值都给出来。
#[derive(serde::Serialize)]
struct ApproverDigests {
    platform: String,
    package_sha256: String,
    script_sha256: String,
}

pub async fn get_approver_digests(
    State(state): State<ApiState>,
    Path(platform): Path<String>,
) -> Response {
    let Ok(platform) = supported_approver_platform(&platform) else {
        return unknown_platform_response();
    };
    let bytes = match read_package(&state, platform).await {
        Ok(package) => package,
        Err(response) => return *response,
    };
    let base = effective_advertise_base(&state.config, &state.store).await;
    let script = render_install_script(&state.config, platform, &bytes, &base);
    let digests = ApproverDigests {
        platform: platform.to_string(),
        package_sha256: bytes_sha256_hex(&bytes),
        script_sha256: bytes_sha256_hex(script.as_bytes()),
    };
    ([(header::CACHE_CONTROL, NO_STORE)], axum::Json(digests)).into_response()
}

/// `GET /api/v1/approver/install/{platform}/install.sh`
pub async fn get_approver_install_script(
    State(state): State<ApiState>,
    Path(platform): Path<String>,
) -> Response {
    let Ok(platform) = supported_approver_platform(&platform) else {
        return unknown_platform_response();
    };
    let bytes = match read_package(&state, platform).await {
        Ok(package) => package,
        Err(response) => return *response,
    };
    let base = effective_advertise_base(&state.config, &state.store).await;
    let script = render_install_script(&state.config, platform, &bytes, &base);
    (
        [
            (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            (header::CACHE_CONTROL, NO_STORE),
        ],
        script,
    )
        .into_response()
}

fn render_install_script(
    config: &AdminConfig,
    platform: &str,
    package: &[u8],
    base: &str,
) -> String {
    INSTALL_SCRIPT_TEMPLATE
        .replace("{{PLATFORM}}", platform)
        .replace(
            "{{PACKAGE_URL}}",
            &format!(
                "{}/api/v1/approver/packages/{platform}",
                base.trim_end_matches('/')
            ),
        )
        .replace("{{PACKAGE_SHA256}}", &bytes_sha256_hex(package))
        .replace("{{BASE_URL}}", base.trim_end_matches('/'))
        // CA 是公开信息；用 `--ca-file` 校验管理面 TLS，与 agent 侧同一个信任锚。
        .replace("{{TRUST_BUNDLE}}", &config.trust_bundle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 安装脚本的平台判定必须覆盖白名单里的**每一个** triple。
    ///
    /// 白名单是 `supported_approver_platform`（与 agent 包共用三平台，不含 Windows），脚本里的 `case` 是**第二份**
    /// 平行的平台表 —— 两份一旦不同步，症状是「路由认得、脚本却说不认识」直接中止，
    /// 而不是一个能看懂的报错。刚发布时就撞过一次同类型的错：白名单是 musl、CI 与脚本写 gnu。
    #[test]
    fn install_script_handles_every_whitelisted_platform() {
        use crate::api::install_package::{
            PLATFORM_LINUX_ARM, PLATFORM_LINUX_X86, PLATFORM_MACOS_ARM,
        };
        for platform in [PLATFORM_LINUX_X86, PLATFORM_LINUX_ARM, PLATFORM_MACOS_ARM] {
            assert!(
                supported_approver_platform(platform).is_ok(),
                "{platform} 必须仍在白名单里"
            );
            assert!(
                INSTALL_SCRIPT_TEMPLATE.contains(&format!("{platform}) EXPECT=")),
                "install.sh 缺对 {platform} 的平台判定（白名单加了、脚本没跟）"
            );
        }
    }

    #[test]
    fn template_has_no_unrendered_placeholders() {
        let rendered = INSTALL_SCRIPT_TEMPLATE
            .replace("{{PLATFORM}}", "aarch64-apple-darwin")
            .replace("{{PACKAGE_URL}}", "https://gw/api/v1/approver/packages/x")
            .replace("{{PACKAGE_SHA256}}", "00")
            .replace("{{BASE_URL}}", "https://gw")
            .replace("{{TRUST_BUNDLE}}", "-----BEGIN CERTIFICATE-----");
        assert!(
            !rendered.contains("{{"),
            "install.sh 模板里还有未替换的占位符：{rendered}"
        );
        assert!(rendered.contains("wist-approve"), "must install the binary");
        assert!(
            rendered.contains("gateway-ca.crt.pem"),
            "must drop the gateway CA for --ca-file"
        );
        // 二进制装 `$HOME/bin`（`~/bin` 通常已在 PATH 上）；`$HOME/.wist` 只放 CA / token / 私钥。
        // 早先默认装 `$HOME/.wist/bin`，装完直接 `wist-approve` 就是 command not found。
        assert!(
            rendered.contains("BIN_DIR=\"$HOME/bin\""),
            "默认安装目录必须是 $HOME/bin"
        );
        assert!(
            rendered.contains("CONF_DIR=\"${WIST_CONF_DIR:-$HOME/.wist}\""),
            "CA / 私钥目录必须是 $HOME/.wist"
        );
        assert!(
            !rendered.contains("$PREFIX"),
            "旧的 $PREFIX 变量必须清干净（残留会让路径与提示文案不一致）"
        );
        // 安装即带来源：脚本写得进 gateway + ca_file，装完不靠用户手敲参数。
        assert!(
            rendered.contains("gateway = \"https://gw\""),
            "install.sh 必须把网关地址写进 config.toml"
        );
        assert!(
            rendered.contains("ca_file = "),
            "install.sh 必须把 CA 路径写进 config.toml"
        );
        assert!(
            rendered.contains("approver.token"),
            "要告诉用户 token 放哪里（凭据不随包）"
        );
    }

    /// 两件都是**必选件**：缺任何一个都要在落盘前中止，不留半截安装。
    #[test]
    fn install_script_requires_both_binaries() {
        let script = INSTALL_SCRIPT_TEMPLATE;
        for name in ["wist-approve", "wist-approve-svc"] {
            assert!(
                script.contains(&format!("-name {name}")),
                "必须从包里取 {name}"
            );
            assert!(
                script.contains(&format!("安装包里没有 {name}")),
                "缺 {name} 时必须明确中止"
            );
        }
        assert!(
            !script.contains("HAVE_SVC"),
            "svc 是必选件，不该再有「可选」分支"
        );
        // 先校验两件再落盘：任意一个 cp 都必须排在两个「安装包里没有 …」检查之后。
        let cli_check = script.find("安装包里没有 wist-approve").expect("cli check");
        let svc_check = script
            .find("安装包里没有 wist-approve-svc")
            .expect("svc check");
        for copy in ["cp \"$CLI_BIN\"", "cp \"$SVC_BIN\""] {
            let at = script.find(copy).expect("copy command");
            assert!(
                at > cli_check && at > svc_check,
                "{copy} 不能出现在两件都校验通过之前"
            );
        }
    }
}
