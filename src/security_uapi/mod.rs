//! Linux security UAPI contracts hosted by the Linux ABI personality.
//!
//! The neutral service core exposes semantic policy flags and opaque file
//! privilege payloads; this module owns the Linux wire formats: securebits bit
//! layout, `security.capability` (`vfs_cap_data` revisions 1/2/3) parsing and
//! the Linux exec credential transformation.

pub mod file_caps;
pub mod securebits;

/// Install the Linux file-capability and exec-policy hooks in the services.
pub(crate) fn install_hooks() {
    use crate::kernel_services::process::{set_exec_policy_hook, set_file_privilege_reader};

    set_file_privilege_reader(file_caps::read_file_privilege);
    set_exec_policy_hook(file_caps::apply_exec_credentials);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_hooks_registers_exec_policy_and_privilege_reader() {
        install_hooks();
        assert!(crate::kernel_services::process::exec_policy_hook_registered());
        assert!(crate::kernel_services::process::file_privilege_reader_registered());
    }
}
