//! Linux virtual filesystem view providers for the optional Linux profile.
//!
//! The trusted `kernel-fs` and `kernel-services` crates keep generic VFS
//! mechanics and neutral hooks. This module owns the Linux-specific view
//! contracts and installs them when the Linux personality is selected:
//!
//! - `/proc` backend and text formatters (`proc`);
//! - Linux `/dev/kmsg` and `/proc/kmsg` log view (`kmsg`);
//! - Linux `devpts` numbering and `dev_t` encoding (`devpts`);
//! - Linux `/proc/sys/kernel/ostype` identity (`identity`);
//! - Linux uAPI constants and view paths (`uapi`).

use kernel_core::sync::Once;

pub mod cgroup2;
pub mod devfs;
pub mod devpts;
pub mod kmsg;
pub mod proc;
pub mod sysfs;
pub mod uapi;

#[cfg(test)]
mod tests;

static INSTALL: Once = Once::new();

/// Install every Linux view contract into the neutral kernel services.
///
/// Idempotent. Called from the composition root when the `abi-linux`
/// personality is active, before the first user task runs.
pub fn install() {
    INSTALL.call_once(|| {
        crate::kernel_services::proc_backend::install();
        proc::set_proc_identity(proc::ProcIdentity {
            ostype: crate::identity::SYSNAME,
            osrelease: crate::identity::OS_RELEASE,
            version: crate::identity::VERSION_SYSCTL,
            version_line: crate::identity::VERSION_LINE,
        });
        proc::set_task_comm_limit(uapi::TASK_COMM_MAX);
        proc::set_pid_max(uapi::PID_MAX);
        devfs::install();
        devpts::install();
        sysfs::install();
        cgroup2::install();
        proc::install();
        kmsg::install();
    });
}
