-- 采集运行时设置（D6）：`auto_baseline_enabled` 的租户/部署级运行时覆盖。
--
-- 为什么单独一张表：启动配置 `[collection] auto_baseline_enabled` 仍是默认值，
-- 但管理面要能在不重启网关的情况下开关自动基线（D6：关闭只停新建/重算，不撤回已有）。
-- 单例行，`setting_id` 固定为 `default`；没有行 = 回落到启动配置。

CREATE TABLE IF NOT EXISTS collection_settings (
  setting_id            TEXT PRIMARY KEY,
  auto_baseline_enabled INTEGER NOT NULL,
  updated_by            TEXT NOT NULL,
  updated_at            TEXT NOT NULL
);
