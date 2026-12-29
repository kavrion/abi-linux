//! Active VT name adapter for the Linux sysfs view.

use alloc::string::String;

/// Active VT name reported by the installed hook, defaulting to `tty1`.
pub(super) fn active_tty() -> String {
    crate::kernel_services::fs::sysfs::vt_active_tty().unwrap_or_else(|| String::from("tty1"))
}
