//! Linux net-class inventory (`/sys/class/net`) and attribute translation.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::dispatch::net::netlink_uapi::{
    ARPHRD_ETHER, ARPHRD_LOOPBACK, IFF_BROADCAST, IFF_DEBUG, IFF_DORMANT, IFF_DYNAMIC, IFF_ECHO,
    IFF_LOOPBACK, IFF_LOWER_UP, IFF_MASTER, IFF_MULTICAST, IFF_NOARP, IFF_NOTRAILERS,
    IFF_POINTOPOINT, IFF_PORTSEL, IFF_PROMISC, IFF_RUNNING, IFF_SLAVE, IFF_UP,
};
use crate::kernel_services::fs::sysfs::net_devices_snapshot;
pub use crate::kernel_services::fs::sysfs::{
    NetDeviceInfo, NetDeviceType, NetLinkFlags, NetOperState,
};

use super::catalog::{Device, DeviceKind};

/// Maximum network interfaces published under `/sys/class/net`.
pub(super) const MAX_NET_DEVICES: usize = 8;

/// Linux `type` attribute number for a neutral device type.
pub(super) fn device_type_number(device_type: NetDeviceType) -> u16 {
    match device_type {
        NetDeviceType::Loopback => ARPHRD_LOOPBACK,
        NetDeviceType::Ethernet => ARPHRD_ETHER,
        NetDeviceType::Other(value) => value,
    }
}

/// Linux `flags` attribute value for neutral link flags.
pub(super) fn link_flags_number(flags: NetLinkFlags) -> u32 {
    let mut bits = 0u32;
    if flags.contains(NetLinkFlags::UP) {
        bits |= IFF_UP;
    }
    if flags.contains(NetLinkFlags::BROADCAST) {
        bits |= IFF_BROADCAST;
    }
    if flags.contains(NetLinkFlags::DEBUG) {
        bits |= IFF_DEBUG;
    }
    if flags.contains(NetLinkFlags::LOOPBACK) {
        bits |= IFF_LOOPBACK;
    }
    if flags.contains(NetLinkFlags::POINTOPOINT) {
        bits |= IFF_POINTOPOINT;
    }
    if flags.contains(NetLinkFlags::NOTRAILERS) {
        bits |= IFF_NOTRAILERS;
    }
    if flags.contains(NetLinkFlags::RUNNING) {
        bits |= IFF_RUNNING;
    }
    if flags.contains(NetLinkFlags::NOARP) {
        bits |= IFF_NOARP;
    }
    if flags.contains(NetLinkFlags::PROMISC) {
        bits |= IFF_PROMISC;
    }
    if flags.contains(NetLinkFlags::MASTER) {
        bits |= IFF_MASTER;
    }
    if flags.contains(NetLinkFlags::SLAVE) {
        bits |= IFF_SLAVE;
    }
    if flags.contains(NetLinkFlags::MULTICAST) {
        bits |= IFF_MULTICAST;
    }
    if flags.contains(NetLinkFlags::PORTSEL) {
        bits |= IFF_PORTSEL;
    }
    if flags.contains(NetLinkFlags::DYNAMIC) {
        bits |= IFF_DYNAMIC;
    }
    if flags.contains(NetLinkFlags::LOWER_UP) {
        bits |= IFF_LOWER_UP;
    }
    if flags.contains(NetLinkFlags::DORMANT) {
        bits |= IFF_DORMANT;
    }
    if flags.contains(NetLinkFlags::ECHO) {
        bits |= IFF_ECHO;
    }
    bits
}

/// Linux `operstate` attribute text for a neutral operational state.
pub(super) fn operstate_name(state: NetOperState) -> &'static str {
    match state {
        NetOperState::NotPresent => "notpresent",
        NetOperState::Down => "down",
        NetOperState::LowerLayerDown => "lowerlayerdown",
        NetOperState::Testing => "testing",
        NetOperState::Dormant => "dormant",
        NetOperState::Up => "up",
        NetOperState::Unknown => "unknown",
    }
}

/// Devices published by the net class, sorted by interface name.
pub(super) fn devices() -> Vec<Device> {
    let mut infos = net_devices_snapshot().unwrap_or_else(lab_devices);
    infos.truncate(MAX_NET_DEVICES);
    infos.sort_by(|left, right| left.name.cmp(&right.name));
    infos
        .into_iter()
        .map(|info| Device {
            name: info.name.clone(),
            kind: DeviceKind::Net {
                info: Arc::new(info),
            },
        })
        .collect()
}

fn lab_devices() -> Vec<NetDeviceInfo> {
    let mut eth0 = NetDeviceInfo::new("eth0", 2, NetDeviceType::Ethernet, "00:00:00:00:00:00");
    eth0.addr_len = 6;
    eth0.flags = NetLinkFlags::UP | NetLinkFlags::BROADCAST | NetLinkFlags::RUNNING;
    eth0.mtu = 1500;
    eth0.operstate = NetOperState::Up;
    eth0.carrier = 1;
    eth0.speed = Some(10000);
    let mut lo = NetDeviceInfo::new("lo", 1, NetDeviceType::Loopback, "00:00:00:00:00:00");
    lo.addr_len = 6;
    lo.flags = NetLinkFlags::UP | NetLinkFlags::LOOPBACK | NetLinkFlags::RUNNING;
    lo.mtu = 65536;
    lo.operstate = NetOperState::Unknown;
    lo.carrier = 1;
    alloc::vec![eth0, lo]
}
