-- 暴露面等级设置（单例；管理面录入）
--
-- 网关在发起 `exposure` 调查时把网络暴露等级注入参数，agentd 据此在报告
-- `exposure.reachability` 上写 `network_exposure_level` 与映射后的 `threat_level`
-- （0 internet/high、1 office/medium、2 restricted/low、3 isolated/none）。
--
-- 由管理面「节点配置」页 / `PUT /api/v1/admin/exposure/settings` 写入单例行；
-- `DELETE` 清除设置回到未配置（报告 threat_level = unknown）。

CREATE TABLE IF NOT EXISTS exposure_settings (
  -- 单例设置的固定 id（DEFAULT_EXPOSURE_SETTINGS_ID）。
  setting_id    TEXT PRIMARY KEY,
  -- 网络暴露等级：0 互联网暴露 / 1 办公网暴露 / 2 受限内网 / 3 隔离。
  network_level INTEGER NOT NULL CHECK (network_level BETWEEN 0 AND 3),
  -- 最后修改人（取自网关管理面审计 actor）。
  updated_by    TEXT NOT NULL DEFAULT '',
  updated_at    TEXT NOT NULL
);
