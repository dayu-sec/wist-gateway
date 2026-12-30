-- 端点安全基线：基线内容包、生效指针与切换留痕（B2）。
--
-- 设计：`wist-agentd/docs/design/endpoint-security-baseline-design.md`
-- 实施：`wist-agentd/docs/design/endpoint-security-baseline-development-plan.md`
--
-- 形态与 knowledge_package / knowledge_active / knowledge_activation_log 同构：
-- 录入 ≠ 生效；激活指针单例 + 世代号；切换/回滚一条留痕流。

CREATE TABLE IF NOT EXISTS baseline_package (
  -- 内容寻址：blp-<sha256 前 16 位>。
  package_id       TEXT PRIMARY KEY,
  -- 原始录入（/abs/path 或 https://…）。只作留痕，不作为取包来源。
  source           TEXT NOT NULL,
  -- 网关据自己缓存的那份字节算出的摘要，统一 `sha256:<64 hex>`。
  package_sha256   TEXT NOT NULL,
  -- 包内 baseline.json 的 package_version（跟 wist-baseline version.txt）。
  package_version  TEXT NOT NULL DEFAULT '',
  -- baseline.json 完整 JSON 文本（视图与后续 agent poll 直接从它取条目/artifact）。
  manifest_json    TEXT NOT NULL,
  -- 验签公钥指纹（baseline 强制验签，不会为空）。
  signed_by        TEXT NOT NULL DEFAULT '',
  -- 网关自己存的那份解包目录（<state>/baselines/packages/<package_id>/）。
  cached_path      TEXT NOT NULL,
  created_by       TEXT NOT NULL DEFAULT '',
  created_at       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_baseline_package_created
  ON baseline_package (created_at DESC);

-- 生效指针（单例）：当前生效包 + 单调递增的世代号。
CREATE TABLE IF NOT EXISTS baseline_active (
  setting_id   TEXT PRIMARY KEY,
  package_id   TEXT NOT NULL,
  generation   INTEGER NOT NULL,
  activated_by TEXT NOT NULL DEFAULT '',
  activated_at TEXT NOT NULL
);

-- 切换留痕：回滚也是切换。
CREATE TABLE IF NOT EXISTS baseline_activation_log (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  from_package TEXT,
  to_package   TEXT NOT NULL,
  generation   INTEGER NOT NULL,
  -- activate | rollback
  reason       TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL DEFAULT '',
  created_at   TEXT NOT NULL
);

-- Agent 上报的基线最终状态（B3 使用；每个 agent × baseline 最新一条）。
CREATE TABLE IF NOT EXISTS agent_baseline_status (
  agent_id       TEXT NOT NULL,
  baseline_id    TEXT NOT NULL,
  version        TEXT NOT NULL DEFAULT '',
  state          TEXT NOT NULL DEFAULT '',
  reason         TEXT,
  steps_json     TEXT NOT NULL DEFAULT '{}',
  observed_json  TEXT NOT NULL DEFAULT '{}',
  tool_version   TEXT,
  applied_at     TEXT,
  observed_at    TEXT,
  backup_ref     TEXT,
  updated_at     TEXT NOT NULL,
  PRIMARY KEY (agent_id, baseline_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_baseline_status_baseline
  ON agent_baseline_status (baseline_id, state);

-- Agent 基线状态变化 / 漂移 / 失败历史（B3 使用；仅变化时写入）。
CREATE TABLE IF NOT EXISTS agent_baseline_event (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id     TEXT NOT NULL,
  baseline_id  TEXT NOT NULL,
  version      TEXT NOT NULL DEFAULT '',
  state        TEXT NOT NULL,
  reason       TEXT,
  steps_json   TEXT NOT NULL DEFAULT '{}',
  observed_json TEXT NOT NULL DEFAULT '{}',
  observed_at  TEXT,
  received_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_baseline_event_agent
  ON agent_baseline_event (agent_id, baseline_id, id DESC);
