//! Linux cgroup v2 view installed into the neutral `kernel-fs` shell.
//!
//! This module owns the unified hierarchy attribute inventory (`cgroup.*`,
//! `memory.*`, `pids.*`, `cpu.*`), controller tokens, per-node limits and
//! synthetic inode tree. Neutral process/event/CPU callbacks live in
//! `kernel-fs` and are consulted through the shared hook contract.

mod attr;
mod inode;
mod state;

#[cfg(test)]
mod tests;

#[cfg(test)]
use self::attr::Attr;
#[cfg(test)]
use self::inode::{DIR_MODE, FILE_MODE};
#[cfg(test)]
use self::state::ROOT_INO;

pub use self::attr::CONTROLLERS;
pub use self::inode::{Cgroup2Fs, Cgroup2Mount, CgroupHandle};
pub use crate::kernel_services::fs::cgroup2::{
    CgroupEvent, CgroupEventHook, CgroupEventKind, CpuStatHook, CpuTimes, CurrentPid,
    PidCgroupHook, PidExists, clear_cpu_stat_hook, clear_event_hook, clear_pid_cgroup_hook,
    clear_process_hooks, set_cpu_stat_hook, set_event_hook, set_pid_cgroup_hook, set_process_hooks,
};

/// Root inode of the Linux cgroup v2 hierarchy.
pub fn linux_root() -> crate::kernel_services::fs::vfs::InodeRef {
    inode::linux_root()
}

/// Install the Linux cgroup v2 view into the neutral mount container.
pub fn install() {
    crate::kernel_services::fs::cgroup2::set_root_hook(linux_root);
}

/// Remove the Linux cgroup v2 view from the neutral mount container.
pub fn uninstall() {
    crate::kernel_services::fs::cgroup2::clear_root_hook();
}
