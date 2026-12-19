-- 租户运行时敏感度策略覆盖（D9）：按内容形态设置策略档下限（只收紧）。
--
-- 生效值是 `tighter(面/单元派生档, min_tier)`：无论管理员把下限设成什么，
-- 都不会让数据比面/单元声明更宽；`min_tier = open` 即取消额外收紧。
-- 每次写入保留 updated_by / updated_at 作审计。

CREATE TABLE IF NOT EXISTS sensitivity_tenant_override (
  content_kind TEXT PRIMARY KEY,
  min_tier     TEXT NOT NULL,
  updated_by   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);
