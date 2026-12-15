-- 采集器上报的**常驻调度最近状态**（页面「云资产采集」显示上次 / 下次自动采集）。
--
-- 为什么放 `harvest_worker` 上：一个 worker 只有一条常驻 standing（family = inventory），
-- 页面也是按 worker 一行展示，不需要再开一张 join 表。
--
-- 为什么需要上报而不是网关自己算：`next_run_at` 含客户端采样的抖动（jitter），
-- 且 `last_auto_run` 是采集器本地的实际执行结果（定时 / 重试），网关看不到。
-- 上报走独立端点（`/api/v1/harvest/schedule:report`），不改 v1 既有 `deny_unknown_fields` 报文。

ALTER TABLE harvest_worker ADD COLUMN last_auto_run_started_at TEXT;
ALTER TABLE harvest_worker ADD COLUMN last_auto_run_finished_at TEXT;
ALTER TABLE harvest_worker ADD COLUMN last_auto_run_status TEXT;
ALTER TABLE harvest_worker ADD COLUMN last_auto_run_detail TEXT;
ALTER TABLE harvest_worker ADD COLUMN next_auto_run_at TEXT;
ALTER TABLE harvest_worker ADD COLUMN schedule_reported_at TEXT;
