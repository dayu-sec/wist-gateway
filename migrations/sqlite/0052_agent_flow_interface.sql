-- 平台为**这台主机**指定的网卡（采集目录里 `InterfaceFlow` 的 `target = "platform"` 的落实值）。
--
-- 为什么按主机存、而不是写在采集目录里：
--
--   * 网卡名是**每台主机的局部事实**（NetBird 的覆盖网接口可能是 `wt0` / `wt1` / `enp1s0`），
--     而目录（产品内容）是全网一份。目录写死一个名字，等于把某台机器的局部事实当成了
--     全网事实 —— 换台机器就静默采不到（或更糟：采到一张不该采的卡）。
--   * **没有站点级默认**：要采哪张卡，就按这台主机指定。没配 = 这个单元今天不派。
--   * `WorkSpecSource` 是 `deny_unknown_fields`，加字段会让旧 agentd 整份拒收 ——
--     所以配置走独立端点 + 独立表，只在派活时物化成 `target = "iface:<name>"`。
--
-- 一行 = 一台主机。删除行 = 撤掉这个面的授权（下一次派活就不带那个单元）。

CREATE TABLE IF NOT EXISTS agent_flow_interface (
  agent_id   TEXT PRIMARY KEY,
  -- 网卡名（1..=15 字节，`[A-Za-z0-9_.@-]`；写入时按契约 `parse_interface_flow_target` 校验）。
  ifname     TEXT NOT NULL,
  -- 最后一次写入的操作者（审计 / 排障）。
  updated_by TEXT NOT NULL,
  -- 网关写入时刻。
  updated_at TEXT NOT NULL
);
