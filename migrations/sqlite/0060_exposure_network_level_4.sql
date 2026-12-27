-- 暴露面网络暴露等级扩充为 0..=4：
--   0 互联网暴露(high) / 1 办公网暴露(medium) / 2 开发网(low)
--   / 3 生产网(low) / 4 机密网(none)。
--
-- SQLite 不能直接修改列的 CHECK 约束：重建表并原样迁移已有设置行。
CREATE TABLE exposure_settings_new (
  setting_id    TEXT PRIMARY KEY,
  network_level INTEGER NOT NULL CHECK (network_level BETWEEN 0 AND 4),
  updated_by    TEXT NOT NULL DEFAULT '',
  updated_at    TEXT NOT NULL
);

INSERT INTO exposure_settings_new (setting_id, network_level, updated_by, updated_at)
SELECT setting_id, network_level, updated_by, updated_at
FROM exposure_settings;

DROP TABLE exposure_settings;

ALTER TABLE exposure_settings_new RENAME TO exposure_settings;
