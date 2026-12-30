//! Linux DRM connector inventory (`/sys/class/drm/card0-<Type>-<id>`).
//!
//! Neutral connector snapshots arrive from `kernel-fs`; this Linux view owns
//! the class directory name and the `status`/`dpms` attribute vocabulary.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub use crate::kernel_services::fs::sysfs::DrmConnectorInfo;
use crate::kernel_services::fs::sysfs::drm_connectors_snapshot;
use crate::kernel_services::fs::sysfs::{DrmConnectionState, DrmConnectorType, DrmDpms};

use super::catalog::{Device, DeviceKind};

/// Linux connector type name used in the DRM class directory name.
pub(super) fn type_name(kind: DrmConnectorType) -> &'static str {
    match kind {
        DrmConnectorType::Unknown => "Unknown",
        DrmConnectorType::Vga => "VGA",
        DrmConnectorType::DviI => "DVI-I",
        DrmConnectorType::DviD => "DVI-D",
        DrmConnectorType::DviA => "DVI-A",
        DrmConnectorType::Composite => "Composite",
        DrmConnectorType::SVideo => "SVIDEO",
        DrmConnectorType::Lvds => "LVDS",
        DrmConnectorType::Component => "Component",
        DrmConnectorType::NinePinDin => "9PinDIN",
        DrmConnectorType::DisplayPort => "DisplayPort",
        DrmConnectorType::HdmiA => "HDMI-A",
        DrmConnectorType::HdmiB => "HDMI-B",
        DrmConnectorType::Tv => "TV",
        DrmConnectorType::Edp => "eDP",
        DrmConnectorType::Virtual => "Virtual",
        DrmConnectorType::Dsi => "DSI",
        DrmConnectorType::Dpi => "DPI",
        DrmConnectorType::Writeback => "Writeback",
        DrmConnectorType::Spi => "SPI",
        DrmConnectorType::Usb => "USB",
    }
}

/// Linux `status` attribute value.
pub(super) fn status_name(state: DrmConnectionState) -> &'static str {
    match state {
        DrmConnectionState::Connected => "connected",
        DrmConnectionState::Disconnected => "disconnected",
        DrmConnectionState::Unknown => "unknown",
    }
}

/// Linux `dpms` attribute value.
pub(super) fn dpms_name(dpms: DrmDpms) -> &'static str {
    match dpms {
        DrmDpms::On => "On",
        DrmDpms::Standby => "Standby",
        DrmDpms::Suspend => "Suspend",
        DrmDpms::Off => "Off",
    }
}

fn connector_name(info: &DrmConnectorInfo) -> String {
    format!(
        "card0-{}-{}",
        type_name(info.connector_type),
        info.connector_type_id
    )
}

/// Connector devices appended to the `drm` class inventory.
pub(super) fn devices() -> Vec<Device> {
    let Some(infos) = drm_connectors_snapshot() else {
        return Vec::new();
    };
    infos
        .into_iter()
        .map(|info| Device {
            name: connector_name(&info),
            kind: DeviceKind::DrmConnector {
                info: Arc::new(info),
            },
        })
        .collect()
}
