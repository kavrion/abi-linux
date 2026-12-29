//! Linux net-class inventory (`/sys/class/net`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub use crate::kernel_services::fs::sysfs::NetDeviceInfo;
use crate::kernel_services::fs::sysfs::net_devices_snapshot;

use super::catalog::{Device, DeviceKind};

/// Maximum network interfaces published under `/sys/class/net`.
pub(super) const MAX_NET_DEVICES: usize = 8;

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
    let mut eth0 = NetDeviceInfo::new("eth0", 2, 1, "00:00:00:00:00:00");
    eth0.flags = 0x43;
    eth0.mtu = 1500;
    eth0.operstate = String::from("up");
    eth0.carrier = 1;
    eth0.speed = Some(10000);
    let mut lo = NetDeviceInfo::new("lo", 1, 772, "00:00:00:00:00:00");
    lo.flags = 0x49;
    lo.mtu = 65536;
    lo.operstate = String::from("unknown");
    lo.carrier = 1;
    alloc::vec![eth0, lo]
}
