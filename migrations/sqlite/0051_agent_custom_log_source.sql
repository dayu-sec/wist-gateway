-- 一台机器上「自定义采集目录」的配置（一条 = 一个目录）。
--
-- 为什么单独一张表、而不是加进 `agent_log_source`：
--
--   * 语义不同：`agent_log_source` 回答「某个**已知服务**的日志目录在哪」（候选 + 人工覆盖，
--     目录会随解析变化）；这里回答「这台机器上**额外**要采哪个目录」，目录本身就是策展对象。
--   * 载体不同：那张表的 `service` 是封闭词表（postgresql / mysql / …）；自定义目录没有服务，
--     一个主机可以有好几条（不同业务 / 不同应用）。
--   * 报文不能加字段：`WorkSpecSource` 是 `deny_unknown_fields`，加字段会让旧 agentd
--     整份拒收 —— 所以配置走独立端点 + 独立表，只在派活时物化成 `suffixes` 等字段。
--
-- 一行 = 一个 `(agent_id, source_id)`。`source_id` 是人给的稳定标识：
-- 同一 id 再写即覆盖（幂等），删掉即从下一条工作参数里消失。

CREATE TABLE IF NOT EXISTS agent_custom_log_source (
  agent_id  TEXT NOT NULL,
  -- 人给的稳定标识（`[a-z0-9][a-z0-9-]{0,63}`），同一台机器内唯一。
  source_id TEXT NOT NULL,
  -- 采集**目录**（绝对路径，必须落在网关的 allowed_source_roots 内）。
  dir       TEXT NOT NULL,
  -- 文件名后缀白名单（JSON 数组；空数组 = 不按后缀筛）。
  suffixes_json TEXT NOT NULL,
  -- 读法（none / indented / mysql_slow / postgres_csv / container_cri）。
  multiline TEXT NOT NULL,
  -- 排除的绝对路径 glob（JSON 数组）。
  exclude_globs_json TEXT NOT NULL,
  -- 噪音行子串（JSON 数组）。
  drop_if_contains_json TEXT NOT NULL,
  -- 人给的备注（为什么是这个目录），排障时值钱。
  detail    TEXT NOT NULL,
  -- 最后一次写入的操作者（审计 / 排障）。
  updated_by TEXT NOT NULL,
  -- 网关写入时刻。
  updated_at TEXT NOT NULL,
  PRIMARY KEY (agent_id, source_id)
);

-- 派活时永远按「这台机器的全部自定义目录」读。
CREATE INDEX IF NOT EXISTS idx_agent_custom_log_source_agent
  ON agent_custom_log_source (agent_id);
