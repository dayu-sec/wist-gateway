//! 关键服务驱动的采集面执行器（阶段 4）。
//!
//! 把 [`crate::app::key_service::collection::CollectionCommand`] 落到既有的
//! **常驻工作（StandingWork）** 授权链路上 —— 不另造一套采集配置：
//!
//! | 命令 | 落地 |
//! |---|---|
//! | `Ensure` | 面已 `active` → 什么都不做；否则走标准授权（`grant_work` 同一实现） |
//! | `Pause`  | `active` → `paused`（保留授权，慢减期用） |
//! | `Revoke` | → `revoked` |
//!
//! ## 为什么复用 `grant_standing_work_as`
//!
//! 授权要做的事（分类/平台 → 就绪度闸门 → 按事实展开 spec → plan_version → 落库 →
//! 推序列）已经有一份经过现场验证的实现。自动开面若另写一条，两条路对「同一个面
//! 能不能授权」迟早会给出不同答案，而现场只会看到「有时候能开、有时候不能」。
//!
//! ## 幂等
//!
//! `Ensure` 先查当前状态：已经是 `active` 就不再调授权（否则每次轮询都会
//! `plan_version + 1`，Agent 被无谓地反复重下发）。`Pause` / `Revoke` 同样只在
//! 状态真的需要变化时才落库。

use async_trait::async_trait;

use crate::api::ApiState;
use crate::api::admin_ops::{GrantWorkRequest, grant_standing_work_as};
use crate::app::key_service::collection::{
    CollectionAction, CollectionCommand, CollectionExecutor,
};

/// 自动开面时的审计主体：与人工点击（`admin`）区分开。
const ACTOR: &str = "key-service";

pub struct KeyCollectionExecutor {
    state: ApiState,
}

impl KeyCollectionExecutor {
    pub fn new(state: ApiState) -> Self {
        Self { state }
    }

    async fn ensure(&self, agent_id: &str, family: &str) -> Result<(), String> {
        if self
            .standing_work(agent_id, family)
            .await?
            .is_some_and(|work| work.status == "active")
        {
            return Ok(());
        }
        let response = grant_standing_work_as(
            &self.state,
            agent_id,
            &GrantWorkRequest {
                work_kind: "Standing".to_string(),
                family: Some(family.to_string()),
                action: None,
                spec: String::new(),
                plan_version: None,
                scheduled_at: None,
                deadline_at: None,
                timeout_seconds: None,
            },
            ACTOR,
        )
        .await;
        if response.status().is_success() {
            return Ok(());
        }
        // 把错误正文带回去：只记一个状态码，现场看不出是「没分类」「面未就绪」还是缺内容。
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 8 * 1024)
            .await
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
            .unwrap_or_default();
        if body.is_empty() {
            Err(format!("grant {family}: HTTP {status}"))
        } else {
            Err(format!("grant {family}: HTTP {status}: {body}"))
        }
    }

    async fn set_status(&self, agent_id: &str, family: &str, status: &str) -> Result<(), String> {
        let Some(mut work) = self.standing_work(agent_id, family).await? else {
            // 从没授权过：`Pause` / `Revoke` 无事可做。
            return Ok(());
        };
        // `revoked` 是终点：不再被别的状态覆盖（重新出现会走 `Ensure` 重新授权）。
        if work.status == status || work.status == "revoked" {
            return Ok(());
        }
        let now = chrono::Utc::now().to_rfc3339();
        work.status = status.to_string();
        work.updated_by = ACTOR.to_string();
        work.updated_at = now.clone();
        self.state
            .store
            .save_standing_work(&work)
            .await
            .map_err(|err| format!("save standing work {family}: {err}"))?;
        // 唤醒 Agent 重新拉一遍期望（与人工暂停/撤销走同一条序列）。
        self.state
            .store
            .next_work_sequence(agent_id, &now)
            .await
            .map_err(|err| format!("bump work sequence: {err}"))?;
        Ok(())
    }

    async fn standing_work(
        &self,
        agent_id: &str,
        family: &str,
    ) -> Result<Option<wist_contracts::work::StandingWork>, String> {
        let works = self
            .state
            .store
            .list_standing_work(agent_id)
            .await
            .map_err(|err| format!("list standing work {agent_id}: {err}"))?;
        Ok(works.into_iter().find(|work| work.family == family))
    }
}

#[async_trait]
impl CollectionExecutor for KeyCollectionExecutor {
    async fn apply(&self, command: &CollectionCommand) -> Result<(), String> {
        match command.action {
            CollectionAction::Ensure => self.ensure(&command.agent_id, &command.family).await,
            CollectionAction::Pause => {
                self.set_status(&command.agent_id, &command.family, "paused")
                    .await
            }
            CollectionAction::Revoke => {
                self.set_status(&command.agent_id, &command.family, "revoked")
                    .await
            }
        }
    }
}
