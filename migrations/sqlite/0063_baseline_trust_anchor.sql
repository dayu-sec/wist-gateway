-- 端点安全基线：验签公钥（信任锚）。
--
-- 不落在网关配置文件里：由管理面录入（贴 wist-baseline 的 keys/baseline-signing.pub.pem），
-- 或由中心经 gwlinkd 环回同步。单例一行（anchor_id = 'default'）：轮换 = 覆盖；
-- 历史包用 `baseline_package.signed_by` 记录当时那把钥匙的指纹。

CREATE TABLE IF NOT EXISTS baseline_trust_anchor (
  anchor_id   TEXT PRIMARY KEY,
  -- Ed25519 SPKI PEM（公开信息）。
  public_key  TEXT NOT NULL,
  -- 裸公钥 sha256 前 16 位 hex（页面 / CLI 核对的指纹）。
  fingerprint TEXT NOT NULL,
  -- 来源：admin（管理面录入）| center（中心经 gwlinkd 同步）。
  source      TEXT NOT NULL DEFAULT '',
  -- 中心 origin / 人工备注（留痕，不参与验签）。
  source_ref  TEXT NOT NULL DEFAULT '',
  added_by    TEXT NOT NULL DEFAULT '',
  added_at    TEXT NOT NULL
);
