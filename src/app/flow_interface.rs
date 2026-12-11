//! 平台为**每台主机**指定的网卡（全流量面 `InterfaceFlow:platform` 的落实值）。
//!
//! ## 为什么名字放在这里，而不放在采集目录里
//!
//! 采集目录（产品内容）是**全网一份**，而网卡名是**每台主机的局部事实**：
//! NetBird 的覆盖网接口可能是 `wt0`、`wt1`、`enp1s0`……目录里写死一个名字，
//! 换台机器就静默采不到（更糟的是采到一张不该采的卡）。
//!
//! 所以目录只声明能力（`target = "platform"`），具体名字按主机存一份，
//! **派活前**替换成 `iface:<name>`（`app::log_source::resolve_unit_sources`）。
//! 没配 = 这个单元今天不派（页面上是「待配置」，不是「失败」）。
//!
//! ## 为什么没有站点级默认
//!
//! 站点里每台主机的网卡不同，一个站点级默认值只会变成“配了但只在恰好同名的那台生效”，
//! 其余机器静默不采 —— 那比没有默认更难排查。要采哪张卡，就按那台主机指定。

use wist_contracts::work::{InterfaceFlowTargetError, parse_interface_flow_target};

use crate::infra::store::{Store, StoreResult};

/// 校验并规范化前台/API 传来的网卡名。
///
/// 存库永远是**裸名字**（不带 `iface:` 前缀）；前台图省事传 `iface:wt0` 也认，
/// 但校验永远走契约里的同一个解析器 —— 不在这里另写一套字符白名单。
pub fn normalize_ifname(input: &str) -> Result<String, InterfaceFlowTargetError> {
    let trimmed = input.trim();
    if trimmed.starts_with("iface:") {
        parse_interface_flow_target(trimmed).map(str::to_string)
    } else {
        parse_interface_flow_target(&format!("iface:{trimmed}")).map(str::to_string)
    }
}

/// 读这台主机配置的网卡；没配返回 `None`。
///
/// 读出来再解一次：写入口已校验，这里防的是「历史数据 / 直接改库」绕过去。
pub async fn effective_ifname(store: &dyn Store, agent_id: &str) -> StoreResult<Option<String>> {
    let row = store.get_agent_flow_interface(agent_id).await?;
    Ok(row.and_then(|row| normalize_ifname(&row.ifname).ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_accepts_a_bare_name_and_the_prefixed_form() {
        assert_eq!(normalize_ifname("wt0").unwrap(), "wt0");
        assert_eq!(normalize_ifname("  wt0 ").unwrap(), "wt0");
        // 前台可能把 target 原样传回来（`iface:wt0`）：剥掉前缀后是同一个结果。
        assert_eq!(normalize_ifname("iface:wt0").unwrap(), "wt0");
        assert_eq!(normalize_ifname("eth0.100").unwrap(), "eth0.100");
    }

    #[test]
    fn normalize_rejects_what_the_contract_rejects() {
        for input in [
            "",
            "   ",
            "iface:",
            "iface:auto",
            "wt 0",
            "abcdefghijklmnop",
        ] {
            assert!(normalize_ifname(input).is_err(), "{input:?}");
        }
        // 16 字节超 `IFNAMSIZ - 1`；15 字节可以。
        assert!(normalize_ifname("abcdefghijklmno").is_ok());
    }
}
