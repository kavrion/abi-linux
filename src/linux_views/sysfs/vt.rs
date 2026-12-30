//! Active VT name adapter for the Linux sysfs view.

use alloc::format;
use alloc::string::String;

/// Active VT name reported by the installed hook, defaulting to `tty1`.
pub(super) fn active_tty() -> String {
    let active = crate::kernel_services::fs::sysfs::vt_active().unwrap_or(1);
    format!("tty{active}")
}
