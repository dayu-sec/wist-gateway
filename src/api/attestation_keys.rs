//! `POST /api/v1/agent/attestation-keys:poll`：下发**审批人签发公钥**（计划验签的信任锚）。
//!
//! ## 为什么需要它
//!
//! `db.provision.apply` 这类 R2 计划**必须**由审批人私钥外签，agentd 只信本地信任锚。
//! 锚原来只写在 `agentd.toml` 里，意味着每台机器都要人肉 `scp + vim + 重启`（换钥匙更麻烦）。
//! 这个端点让「网关登记过的审批公钥」自动落到 agent 本地目录，**验签本身仍然只读本地文件**。
//!
//! ## 安全边界（与 `plan-anchor-distribution.md` 一致）
//!
//! - 只下发**公开信息**（SPKI PEM），不涉及私钥；
//! - 只有通过 agent 身份认证（mTLS）的请求能拿到；
//! - 只下发**未吊销**的锚：吊销后下一次拉取就会从 agent 本地目录里消失；
//! - 被控网关本来就能通过升级通道下发任意二进制（同一威胁模型），这条通道**不降低**现有安全等级；
//!   它只是把「运维面手工铺」换成「登记一次、自动铺」。
//!
//! ## 为什么是独立端点
//!
//! 与其它 `:poll` 相同：已有报文两侧都是 `deny_unknown_fields`，加字段会让旧 agentd
//! 整份解析失败。旧 agentd 从不调它；新 agentd 遇旧网关得 404 后继续用本地已有锚。

use axum::{
    Json,
    extract::{Extension, State},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use wist_contracts::API_VERSION_V1;

use crate::api::ApiState;
use crate::api::agent_ops::authenticate_agent;
use crate::api::codes;
use crate::api::error::ApiError;
use crate::infra::VerifiedAgentIdentity;

/// 与 agentd 约定的 `kind`（agentd 侧同名常量在 `control/attestation_keys.rs`）。
const POLL_KIND: &str = "attestation_keys";

/// 一次最多下发几把锚。轮换期并存两把是常态；32 已经宽得离谱，超出只会让报文无谓变大。
const MAX_KEYS: usize = 32;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollAttestationKeys {
    pub api_version: String,
    pub kind: String,
    pub agent_id: String,
    pub instance_id: String,
    /// 只是回声：与其它 `:poll` 端点保持一致（client 时间在这条路径上没有语义）。
    #[serde(default)]
    #[allow(dead_code)]
    pub requested_at: String,
}

#[derive(Debug, Serialize)]
pub struct AttestationKeyView {
    /// 与计划签发证明里的 `key_id` 对应，也是 agent 侧文件名。
    pub key_id: String,
    /// Ed25519 **SPKI PEM**（公开信息）。
    pub public_key: String,
    /// DER 的 sha256 前 16 位（人工核对用）。
    pub fingerprint: String,
}

#[derive(Debug, Serialize)]
pub struct AttestationKeysReturned {
    pub api_version: String,
    pub kind: String,
    /// **生效中**的锚（已吊销的不下发 —— agent 会把本地对应文件删掉）。
    pub keys: Vec<AttestationKeyView>,
    pub returned_at: String,
}

pub async fn poll_attestation_keys(
    State(state): State<ApiState>,
    client_identity: Option<Extension<VerifiedAgentIdentity>>,
    Json(input): Json<PollAttestationKeys>,
) -> Response {
    if input.api_version != API_VERSION_V1 || input.kind != POLL_KIND {
        return ApiError::bad_request(
            codes::INVALID_ATTESTATION_KEYS_POLL,
            "invalid attestation keys poll",
        )
        .into_response();
    }
    if let Err(response) = authenticate_agent(
        &state,
        &input.agent_id,
        &input.instance_id,
        client_identity.as_ref().map(|identity| &identity.0),
    )
    .await
    {
        return response;
    }

    let mut keys = match state.store.list_approver_keys().await {
        Ok(keys) => keys,
        Err(err) => {
            return ApiError::internal(
                codes::APPROVER_KEY_STORE_FAILED,
                "failed to list approver keys",
                err,
            )
            .into_response();
        }
    };
    keys.retain(|key| key.is_active());
    // 稳定顺序：agentd 侧按文件名落盘，顺序不影响语义，但可让两侧日志可比对。
    keys.sort_by(|left, right| left.key_id.cmp(&right.key_id));
    keys.truncate(MAX_KEYS);

    Json(AttestationKeysReturned {
        api_version: API_VERSION_V1.to_string(),
        kind: POLL_KIND.to_string(),
        keys: keys
            .into_iter()
            .map(|key| AttestationKeyView {
                key_id: key.key_id,
                public_key: key.public_key,
                fingerprint: key.fingerprint,
            })
            .collect(),
        returned_at: chrono::Utc::now().to_rfc3339(),
    })
    .into_response()
}
