//! Linux sysfs view installed into the neutral `kernel-fs` shell.
//!
//! The neutral crate owns only the mount container and the hook contracts
//! (input, net, DRM, VT, uevent). This module builds the Linux device model:
//! `/sys/class`, `/sys/devices/virtual`, `/sys/dev/{char,block}`, `/sys/block`,
//! `/sys/bus`, `/sys/devices/system/cpu`, attributes and writable `uevent`
//! nodes.

use alloc::sync::Arc;

use kernel_core::KernelResult;

use crate::kernel_services::fs::mount::MountFlags;
pub use crate::kernel_services::fs::sysfs::{
    DrmConnectorInfo, INPUT_ABS_COUNT, INPUT_KEY_WORDS, InputAbsInfo, InputDeviceInfo,
    NetDeviceInfo, Uevent, UeventAction, VtActiveHook, clear_drm_connectors_hook,
    clear_input_devices_hook, clear_net_devices_hook, clear_uevent_hook, clear_vt_active_hook,
    set_drm_connectors_hook, set_input_devices_hook, set_net_devices_hook, set_uevent_hook,
    set_vt_active_hook,
};
use crate::kernel_services::fs::vfs::{FileSystem, InodeRef};

mod attr;
mod catalog;
mod drm_connectors;
mod input;
mod net;
mod node;
mod vt;

#[cfg(test)]
mod uevent {
    pub(super) use super::TEST_LOCK;
    pub use crate::kernel_services::fs::sysfs::uevent::{Uevent, UeventAction};
}

#[cfg(test)]
use crate::kernel_services::fs::sysfs::uevent::parse;

#[cfg(test)]
pub(super) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod desktop_tests;
#[cfg(test)]
mod input_tests;
#[cfg(test)]
mod net_tests;
#[cfg(test)]
mod replay_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tpm_tests;
#[cfg(test)]
mod uevent_tests;

/// Linux sysfs view driver.
#[derive(Clone, Copy, Debug, Default)]
pub struct SysFs;

impl SysFs {
    pub const fn new() -> Self {
        Self
    }
}

impl FileSystem for SysFs {
    fn name(&self) -> &'static str {
        "sysfs"
    }

    fn mount(&self, _source: &str, _flags: MountFlags) -> KernelResult<InodeRef> {
        Ok(linux_root())
    }
}

/// Root inode of the Linux sysfs tree.
pub fn linux_root() -> InodeRef {
    Arc::new(node::SysNode::root())
}

/// Install the Linux sysfs view into the neutral mount container.
pub fn install() {
    crate::kernel_services::fs::sysfs::set_root_hook(linux_root);
}

/// Remove the Linux sysfs view from the neutral mount container.
pub fn uninstall() {
    crate::kernel_services::fs::sysfs::clear_root_hook();
}
