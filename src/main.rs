// @jumo generated
// @jumo hash=46ea6f5515c8cd4b

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use orion_error::{conversion::ToStructError, prelude::*};
use wist_error::AppReason;

use axum::{
    Router,
    extract::{Request, State, connect_info::ConnectInfo},
    middleware::{Next, from_fn_with_state},
    response::Response,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use wist_gateway::infra::{Store as _, VerifiedAgentIdentity, VerifiedHarvestIdentity};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run_main().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            // 打印完整因果链（含 source）：配置 / 库 / TLS 的具体原因都在链上。
            // 日志在**读到配置之后**才初始化；配置本身读不了时它还没起来 —— 退到 stderr，
            // 别让启动失败静默。
            let chain = err.display_chain();
            if log::log_enabled!(log::Level::Error) {
                log::error!("wist-gateway failed: {chain}");
            } else {
                eprintln!("wist-gateway failed: {chain}");
            }
            std::process::ExitCode::FAILURE
        }
    }
}

/// 进程主体：`init-config` 子命令 + 网关服务。错误统一在 [`main`] 打印因果链后退非零。
async fn run_main() -> Result<(), wist_gateway::AppError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("init-config") {
        return init_config_command(args.get(1).map(String::as_str));
    }
    let config = wist_gateway::infra::AdminConfig::load_from_env().conv_err()?;
    // 运行日志在**读到配置之后**初始化：级别 / 格式 / 落点由 `[log]` 段决定（`RUST_LOG` 优先）。
    wist_log::init(
        &config.log_section(),
        &wist_log::Identity::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
    );
    // NOTE(hand-added): 签发器是否加载成功，是运维最常问的一个问题（“我配了私钥，它生效了吗”）。
    // 只打 key_id 与是否就绪，不输出任何私钥内容。
    log::info!(
        "event=PlanSigning configured={} key_id={}",
        config.plan_signer.is_some(),
        config.plan_signing_key_id
    );
    // 部署模式在安装时确定并写入配置文件；启动日志里显式打一行，便于现场核对。
    log::info!(
        "event=DeploymentMode mode={}",
        config.deployment_mode.as_str()
    );

    // 单实例闸门：**一个操作系统上只允许一个网关**。放在打开库之前 —— 真正的破坏是两个实例
    // 同时写一份 SQLite，而不是端口被占（端口可以配成不同的）。
    // 锁跟进程走：进程死了（含 kill -9）内核就放锁，不留需要人清理的脏状态。
    let instance_lock = match wist_gateway::infra::InstanceLock::acquire() {
        Ok(lock) => lock,
        Err(err) => {
            // 拒绝启动是给**运维**看的一句话：不要让它套上 `Error: "…"` 那层 Debug 引号与转义，
            // 原文打出来再退。（这里还没开库、没占端口，没有要清理的东西。）
            log::error!("wist-gateway 拒绝启动：{err}");
            std::process::exit(1);
        }
    };
    log::info!(
        "wist-gateway single-instance lock: {}",
        instance_lock.path().display()
    );

    let addr = config.listen_addr.clone();
    let ingest_addr = config.ingest_listen_addr.clone();
    let store = build_store(&config).await?;
    // 配了 agent CA = 启用 mTLS（客户端证书验证）。双轨期没配就保持原来的「只要服务端证书」。
    let mtls_enabled = config.agent_ca_files().is_some();
    let tls_config = if let Some((agent_ca_file, _)) = config.agent_ca_files() {
        let agent_ca_pem = std::fs::read_to_string(agent_ca_file).source_err(
            AppReason::system_error(),
            format!("read agent CA certificate {}", agent_ca_file.display()),
        )?;
        wist_gateway::infra::load_agent_mtls_server_config(
            &config.tls_cert_file,
            &config.tls_key_file,
            &agent_ca_pem,
        )
        .map_err(|err| AppReason::system_error().to_err().with_detail(err))?
    } else {
        wist_gateway::infra::load_admin_tls_config(&config)
            .map_err(|err| AppReason::system_error().to_err().with_detail(err))?
    };
    // 两个监听共用一份状态：知识库内容、会话运行态与限流器都只能有一份。
    //
    // 知识库在这里（async 上下文）按优先级解析：管理面生效包 → `[knowledge] source_dir`（出厂
    // 初始包）→ 配置里的 `*_file` → 空载。任何一层不可用都只告警回落，**不拒启** ——
    // 拒启会把处置入口（管理面）一起关掉；而“空载”由下面这行 source 日志兜住，不再静默。
    let knowledge = wist_gateway::app::knowledge::LoadedKnowledge::resolve(&config, &store)
        .await
        .source_raw_err(AppReason::system_error(), "load knowledge content")?;
    log::info!("knowledge source = {}", knowledge.source.describe());
    let state = wist_gateway::api::build_state_with_knowledge(config, store, knowledge);
    // 环回面的「本机」集合：解析错（如容器里探测不到默认网关）时这是第一现场 —— 那条路
    // 一旦不对，gwlinkd 的心跳 / 接入（以及 agent 机队明细上报）会全线 403。
    log::info!("event=LocalHostPeers {}", state.local_peers.describe());

    // 一次性工作的到期判定：过了截止的标 expired、预算尽的标 timed_out。
    // 与 agent 在不在线无关 —— 掉线的 agent 恰恰是活最容易卡住的时候。
    wist_gateway::api::spawn_one_shot_expiry_tick(state.store.clone());

    // 拒绝名单的周期 GC：条目只活到被吊销证书自然过期（§5.6），到点清掉。
    // 为什么不在启动扫一次就完：网关可能连续跑数周不重启，那只会在重启时扫。
    wist_gateway::api::spawn_revocation_gc_tick(state.store.clone());

    // 网关（容器）自述状态的周期自采：供「网关状态」页的「网关（容器）」tab 画趋势。
    // 为什么不用 center 推的 `gateway_*`：那是 center 的 VM，网关这台 VM 里没有它。
    wist_gateway::api::spawn_self_state_sample_tick(state.clone());

    // 升级前的安装包历史行没记录 compat 清单：后台回填一次，别让第一个打开
    // 「新建升级计划」的人等几秒读完全部归档。
    wist_gateway::api::spawn_install_package_compat_backfill(state.clone());

    // 采集日志历史分卷的周期清理：轮转只在**写入**时发生，网关空闲（没有新日志）时也要清。
    wist_gateway::api::spawn_agent_log_prune_tick(
        state.config.agent_log_file(),
        state.config.agent_log_retention(),
    );

    // 关键服务链路第一段：只读数据面落下的 `agent-dsnap.jsonl`，按 agent 归并最新快照，
    // 再跑实例授权与快增慢减状态机。未配置（没挂数据面输出目录）时 `enabled = false`，这里直接不启。
    if let Some(dsnap_file) = state.config.key_service.dsnap_file.clone() {
        let service_faces = state.knowledge().service_faces.clone().unwrap_or_else(|| {
            std::sync::Arc::new(wist_gateway::app::service_faces::ServiceFacesTable::default())
        });
        wist_gateway::app::key_service::spawn_subscriber(
            wist_gateway::app::key_service::SubscriberConfig {
                enabled: state.config.key_service.enabled,
                dsnap_file,
                state_dir: state.config.key_service.state_dir.clone(),
                poll_interval: std::time::Duration::from_secs(
                    state.config.key_service.poll_interval_seconds,
                ),
                thresholds: wist_gateway::app::key_service::lifecycle::Thresholds {
                    suspect_after: state.config.key_service.suspect_after_rounds,
                    pending_revoke_after: state.config.key_service.pending_revoke_after_rounds,
                    auto_revoke_after: state.config.key_service.auto_revoke_after_rounds,
                },
                auto_collection: state.config.key_service.auto_collection,
                service_faces,
            },
            Some(std::sync::Arc::new(
                wist_gateway::api::KeyCollectionExecutor::new(state.clone()),
            )),
            Some(state.key_services.clone()),
        );
    } else {
        log::info!("key-service dsnap subscriber unavailable (no dsnap file resolved)");
    }

    if let Some(ingest_addr) = ingest_addr {
        // 数据面（warp-parse）订阅端的**内部**接入端点：明文 HTTP，默认只绑环回。
        // 为什么不能复用下面的 HTTPS 监听：数据面的 sink 连接器没有 TLS 参数（见 api/ingest.rs）。
        let ingest_listener = TcpListener::bind(&ingest_addr)
            .await
            .source_err(AppReason::system_error(), "bind ingest listen address")?;
        log::info!("wist-gateway ingest listening on http://{ingest_addr} (data plane only)");
        let ingest_app = wist_gateway::api::ingest_router(state.clone());
        tokio::spawn(async move {
            if let Err(err) = axum::serve(ingest_listener, ingest_app).await {
                // 内部端点挂了不让整个网关跟着退：控制面还能用，只是不再订阅数据面。
                log::error!("ingest listener stopped: {err}");
            }
        });
    } else {
        log::info!("wist-gateway ingest endpoint disabled ([ingest] listen_addr is empty)");
    }

    let listener = TcpListener::bind(&addr)
        .await
        .source_err(AppReason::system_error(), "bind listen address")?;
    log::info!("wist-gateway listening on https://{addr}");
    serve_tls(
        listener,
        wist_gateway::api::router_with_state(state),
        tls_config,
        mtls_enabled,
    )
    .await?;
    Ok(())
}

/// 打开持久化后端（当前实现：SQLite），并在库为空时一次性导入旧版 JSON 存储。
async fn build_store(
    config: &wist_gateway::infra::AdminConfig,
) -> Result<Arc<dyn wist_gateway::infra::Store>, wist_gateway::AppError> {
    let store = match config.database_url.as_deref() {
        Some(database_url) => wist_gateway::infra::SqliteStore::connect(database_url)
            .await
            .conv_err()?,
        None => wist_gateway::infra::SqliteStore::connect_path(&config.sqlite_path)
            .await
            .conv_err()?,
    };
    match store.import_legacy_json(&config.store_file).await {
        Ok(true) => log::info!(
            "imported legacy store {} into the database",
            config.store_file.display()
        ),
        Ok(false) => {}
        // 导入失败不阻断启动：库本身可用，旧注册表可由 Agent 重新注册恢复。
        Err(err) => log::warn!(
            "failed to import legacy store {}: {err}",
            config.store_file.display()
        ),
    }
    // 网关自签形态（`[plan_signing]`）下，agentd 强制验签 —— 这把公钥必须出现在 agentd 的
    // 信任锚里（登记为审批公钥后自动下发）。没登记时自签的 R2/R3 会在机器上被
    // `unknown_signing_key` 拒掉，而日志里只有机器侧的一行，很难联想到网关这边
    // 「配了私钥却没登记公钥」。启动时先说一声。
    if config.plan_signer.is_some() {
        match store.list_approver_keys().await {
            Ok(keys)
                if !keys
                    .iter()
                    .any(|key| key.key_id == config.plan_signing_key_id && key.is_active()) =>
            {
                log::warn!(
                    "event=PlanSigningKeyNotDistributed key_id={} detail=\"自签公钥没有登记为审批公钥：agentd 强制验签，自签的 R2/R3 会被 unknown_signing_key 拒绝；在 /api/v1/admin/approver-keys 登记这把公钥即可自动下发\"",
                    config.plan_signing_key_id
                );
            }
            Ok(_) => {}
            Err(err) => {
                log::warn!("failed to check whether the plan signing key is registered: {err}")
            }
        }
    }
    Ok(Arc::new(store))
}

/// Generate a wist-gateway.toml with a freshly random admin API token, so a newly
/// initialized admin never runs with a predictable or shared default token.
fn init_config_command(out_arg: Option<&str>) -> Result<(), wist_gateway::AppError> {
    let token = wist_gateway::infra::new_admin_token().map_err(|err| {
        AppReason::system_error()
            .to_err()
            .with_detail(format!("failed to generate admin api token: {err}"))
    })?;
    let out_path = out_arg
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(wist_gateway::infra::default_config_path()));
    let parent = out_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let state_dir = parent.join("state");
    // `state/` 是 TLS 证书与库的落点，启动前就要在——即使 init-config 不再生成任何密钥。
    std::fs::create_dir_all(&state_dir).source_err(
        AppReason::system_error(),
        format!("create state dir {}", state_dir.display()),
    )?;
    let existed = out_path.exists();
    std::fs::write(&out_path, wist_gateway::infra::default_config_text(&token)).source_err(
        AppReason::system_error(),
        format!("write config {}", out_path.display()),
    )?;
    if existed {
        println!("overwrote existing config: {}", out_path.display());
    } else {
        println!("generated admin config: {}", out_path.display());
    }
    println!("admin api token: {}", token);
    println!(
        "note: create a TLS certificate/key pair at {}/admin-tls.crt.pem and {}/admin-tls.key.pem before starting",
        state_dir.display(),
        state_dir.display(),
    );
    Ok(())
}

async fn serve_tls(
    listener: TcpListener,
    app: Router,
    tls_config: rustls::ServerConfig,
    mtls_enabled: bool,
) -> Result<(), wist_gateway::AppError> {
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    loop {
        let (stream, peer_addr) = listener
            .accept()
            .await
            .source_err(AppReason::system_error(), "accept TLS connection")?;
        let acceptor = acceptor.clone();
        let service = app.clone();
        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(stream) => stream,
                Err(err) => {
                    log::warn!("failed TLS handshake from {peer_addr}: {err}");
                    return;
                }
            };
            // mTLS 开启时，从**已完成握手**的连接里取已验的客户端证书并解出身份。
            // 同一把 CA 签两种叶：agent（`/agent/`）与 harvest worker（`/harvest/`）。
            // 链验过了但认不出身份（缺 URI SAN / 段非法）就不当作已认证 ——
            // 交给应用层回 401，而不是静默当成未认证放行。
            let (client_identity, harvest_identity) = if mtls_enabled {
                match wist_gateway::infra::peer_leaf_certificate_der(tls_stream.get_ref().1) {
                    Some(der) => {
                        let agent = VerifiedAgentIdentity::from_certificate_der(&der).ok();
                        let harvest = VerifiedHarvestIdentity::from_certificate_der(&der).ok();
                        if agent.is_none() && harvest.is_none() {
                            log::warn!(
                                "mTLS client certificate from {peer_addr} has no usable agent/harvest identity"
                            );
                        }
                        (agent, harvest)
                    }
                    None => (None, None),
                }
            } else {
                (None, None)
            };
            let io = TokioIo::new(tls_stream);
            // Inject the real peer address so rate limiting can bucket per client and
            // cannot be bypassed with spoofed x-real-ip / x-forwarded-for headers.
            let context = ConnectionContext {
                peer: peer_addr,
                client_identity,
                harvest_identity,
            };
            let service = service.layer(from_fn_with_state(context, inject_connection_context));
            let service = TowerToHyperService::new(service);
            let builder = Builder::new(TokioExecutor::new());
            if let Err(err) = builder.serve_connection(io, service).await {
                log::warn!("failed to serve HTTPS connection from {peer_addr}: {err}");
            }
        });
    }
}

/// 每条连接注入请求扩展的东西：对端地址（限流）与 mTLS 证书身份（鉴权）。
///
/// `client_identity` 只能由本进程在握手后写入 —— 它走 `request.extensions_mut()`，
/// 客户端无法通过 HTTP 头伪造。
#[derive(Clone)]
struct ConnectionContext {
    peer: SocketAddr,
    client_identity: Option<VerifiedAgentIdentity>,
    harvest_identity: Option<VerifiedHarvestIdentity>,
}

async fn inject_connection_context(
    State(context): State<ConnectionContext>,
    mut request: Request,
    next: Next,
) -> Response {
    request
        .extensions_mut()
        .insert(ConnectInfo::<SocketAddr>(context.peer));
    if let Some(identity) = context.client_identity {
        request.extensions_mut().insert(identity);
    }
    if let Some(identity) = context.harvest_identity {
        request.extensions_mut().insert(identity);
    }
    next.run(request).await
}

// NOTE(hand-added): 本文件为 `// @jumo generated`，重新生成控制面代码时需回补本测试模块。
// 为什么不放在 `api/tests.rs`：环回护栏（`client.ip().is_loopback()`）赖以判定的 `ConnectInfo`
// 在**生产**里由本文件的 `inject_connection_context` 注入（自定义 hyper 服务路径），而 lib 侧的
// 真 socket 测试走的是 axum 内建的 `into_make_service_with_connect_info` —— 二者是不同的注入机制。
// 这里钉住生产那一份：一旦注入被漏掉，护栏会 fail-closed，把全部环回写口（含发布 ② 的
// `POST /api/v1/gateway/agent-package`）静默变成 403。
#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::{
        Router,
        body::{Body, to_bytes},
        extract::connect_info::ConnectInfo,
        http::{Request, StatusCode},
        middleware::from_fn_with_state,
        routing::get,
    };
    use tower::ServiceExt;

    use super::{ConnectionContext, inject_connection_context};

    /// `init-config` 不再生成任何密钥，但 `state/` 仍必须建（TLS 证书与库的落点），
    /// 且模板里不得再出现已移除的 `signing_key_file`。
    #[test]
    fn init_config_creates_state_dir_and_omits_signing_key() {
        let dir = std::env::temp_dir().join(format!("wist-gateway-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        let path = dir.join("wist-gateway.toml");

        super::init_config_command(Some(path.to_str().expect("path"))).expect("init config");

        assert!(path.exists(), "配置必须写出来");
        assert!(dir.join("state").is_dir(), "state/ 必须被创建");
        let text = std::fs::read_to_string(&path).expect("read config");
        assert!(!text.contains("signing_key_file"), "{text}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 探针：读的就是环回护栏赖以判定的 `ConnectInfo`（取不到就 500，等于护栏 fail-closed 失效）。
    async fn peer_kind(ConnectInfo(peer): ConnectInfo<SocketAddr>) -> &'static str {
        if peer.ip().is_loopback() {
            "loopback"
        } else {
            "remote"
        }
    }

    async fn probe_verdict(peer: &str) -> String {
        let app = Router::new()
            .route("/probe", get(peer_kind))
            .layer(from_fn_with_state(
                ConnectionContext {
                    peer: peer.parse().expect("peer addr"),
                    client_identity: None,
                    harvest_identity: None,
                },
                inject_connection_context,
            ));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/probe")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("route response");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        String::from_utf8(bytes.to_vec()).expect("utf8")
    }

    /// 生产注入层必须把**真实对端**喂给环回护栏：环回放行、远端拒绝。
    #[tokio::test]
    async fn inject_connection_context_feeds_the_loopback_guard() {
        assert_eq!(probe_verdict("127.0.0.1:4000").await, "loopback");
        assert_eq!(probe_verdict("192.0.2.1:4001").await, "remote");
    }
}
