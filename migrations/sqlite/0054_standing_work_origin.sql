-- 常驻工作的授权来源 / 内容规格来源（D6）与选中依据持久化（D6/D4）。
--
-- 为什么加列而不是继续从 `updated_by` 猜：
--   * 暂停 / 恢复 / 撤回会改写 `updated_by`，但**不该**改写原始授权来源；
--   * 四条授权路径（人工 / 关键服务 / 自动基线 / 模板）必须可机检、可筛选；
--   * 配置刷新（自定义采集目录）只改 `spec_origin = host_config`，不改 `grant_origin`。
--
-- 旧数据回填：`updated_by` 是旧记录里唯一的来源线索（`auto:baseline` / `key-service` / 其它 = admin）；
-- 旧 `ApplicationLog` 工作全部由自定义目录物化（D8 前没有 curated 单元），记 `host_config`。

ALTER TABLE standing_work ADD COLUMN grant_origin TEXT NOT NULL DEFAULT 'admin';
ALTER TABLE standing_work ADD COLUMN spec_origin TEXT NOT NULL DEFAULT 'curated';

UPDATE standing_work
SET grant_origin = CASE updated_by
    WHEN 'auto:baseline' THEN 'auto_baseline'
    WHEN 'key-service' THEN 'key_service'
    WHEN 'template' THEN 'template'
    ELSE 'admin'
END;

UPDATE standing_work
SET spec_origin = CASE
    WHEN family = 'ApplicationLog' THEN 'host_config'
    ELSE 'curated'
END;

-- 选中依据（SelectionBasis）：G1 授权 / 重新授权时落一份 JSON 快照，供审计与页面查询。
-- 与 work 分表：它是“为什么”的审计记录，不随 WorkGrant 下发给 agentd。
CREATE TABLE IF NOT EXISTS standing_work_selection_basis (
  work_id    TEXT PRIMARY KEY,
  basis_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
