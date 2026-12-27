-- 办公灯塔运行态开关（单例；管理面「节点配置」页录入）。
--
-- 控制本网关集成办公灯塔（wist-light-ctrl）是否参与暴露面实测：
-- 关闭后由中心按网关上报的运行态决定不再入队许可、并拒绝该灯塔拉取。
--
-- 缺省（无行）= 开启；切换不需要重启。

CREATE TABLE IF NOT EXISTS light_settings (
  setting_id  TEXT PRIMARY KEY,
  enabled     INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  updated_by  TEXT NOT NULL DEFAULT '',
  updated_at  TEXT NOT NULL
);
