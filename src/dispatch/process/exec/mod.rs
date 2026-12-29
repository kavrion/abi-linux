//! Linux execution-format hooks installed into the neutral exec service.
//!
//! The service crate owns path resolution, address-space replacement and the
//! generic stack builder. This module supplies the Linux x86_64 contract:
//! `#!` script interpretation, ELF64 image parsing/interpreter paths, and the
//! `AT_*` auxiliary vector profile for the initial stack.

mod auxv;
mod linux_elf;
#[cfg(test)]
mod tests;

use crate::kernel_services::exec;

/// Install every Linux exec-format hook into `kernel-services`.
pub(super) fn install_hooks() {
    exec::set_script_invocation_hook(super::exec_format::linux_script_invocation);
    exec::set_image_format_hook(linux_elf::FORMAT);
    exec::set_auxv_profile_hook(auxv::profile);
    crate::security_uapi::install_hooks();
}
