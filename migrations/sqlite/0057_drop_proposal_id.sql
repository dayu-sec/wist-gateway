-- 删除恒空的 `proposal_id`（D6：`WorkProposal` 本期不接线，标记 deprecated 保留一版后删除）。
--
-- 两张工作表都有这一列（常驻采集工作 `standing_work` 与云资产采集 `harvest_standing_work`）；
-- 它们一直恒为 NULL，没有生产者。授权溯源改由 `grant_origin` + `SelectionBasis` 承担。
--
-- 为什么要显式 DROP 而不是只改建表语句：sqlx 迁移只在**新库**上重跑；
-- 已有库里的旧列不会因为删掉 0009/0042 里的列定义就消失（旧迁移文件本身必须保留）。
ALTER TABLE standing_work DROP COLUMN proposal_id;
ALTER TABLE harvest_standing_work DROP COLUMN proposal_id;
