//! Linux execution-format hooks installed into the neutral exec service.
//!
//! The service crate owns path resolution, address-space replacement and the
//! generic stack builder. This module supplies the Linux x86_64 contract:
//! `#!` script interpretation, ELF64 image parsing/interpreter paths, and the
//! `AT_*` auxiliary vector profile for the initial stack.

pub(super) mod auxv;
pub(crate) mod linux_elf;
#[cfg(test)]
mod tests;

use alloc::string::String;
use alloc::vec::Vec;

use crate::kernel_services::exec;
use crate::kernel_services::process::{VmaKind, set_exec_map_policy};
use kernel_core::KernelResult;

/// Linux mapping policy: anonymous private mappings may request W+X for
/// libffi/ctypes/JITs while shared, file and device mappings stay W^X.
fn linux_write_execute_policy(kind: VmaKind, shared: bool) -> bool {
    kind == VmaKind::Anon && !shared
}

/// Linux script hook wrapper that refreshes the pending auxv identity for the
/// interpreter image before the service recursively builds its stack.
fn linux_script_invocation(
    data: &[u8],
    script_global: &str,
    fs_root: &str,
    argv: &[String],
    depth: u8,
) -> KernelResult<Option<(String, Vec<String>)>> {
    let invocation =
        super::exec_format::linux_script_invocation(data, script_global, fs_root, argv, depth)?;
    if let Some((interpreter, _)) = &invocation {
        super::refresh_exec_auxv_for_interpreter(fs_root, interpreter);
    }
    Ok(invocation)
}

/// Install every Linux exec-format hook into `kernel-services`.
pub(super) fn install_hooks() {
    exec::set_script_invocation_hook(linux_script_invocation);
    exec::set_image_format_hook(linux_elf::FORMAT);
    exec::set_auxv_profile_hook(auxv::profile);
    set_exec_map_policy(linux_write_execute_policy);
    super::priority::install_hooks();
    crate::kernel_services::process::set_default_umask(0o022);
    crate::security_uapi::install_hooks();
}
