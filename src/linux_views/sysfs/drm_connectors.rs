//! Linux DRM connector inventory (`/sys/class/drm/card0-<Type>-<id>`).

use alloc::sync::Arc;
use alloc::vec::Vec;

pub use crate::kernel_services::fs::sysfs::DrmConnectorInfo;
use crate::kernel_services::fs::sysfs::drm_connectors_snapshot;

use super::catalog::{Device, DeviceKind};

/// Connector devices appended to the `drm` class inventory.
pub(super) fn devices() -> Vec<Device> {
    let Some(infos) = drm_connectors_snapshot() else {
        return Vec::new();
    };
    infos
        .into_iter()
        .map(|info| Device {
            name: info.name.clone(),
            kind: DeviceKind::DrmConnector {
                info: Arc::new(info),
            },
        })
        .collect()
}
