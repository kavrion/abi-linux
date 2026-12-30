//! Namespace syscalls: `unshare(2)`, `setns(2)` and UTS name setters.

use abi_linux::Errno;
use abi_linux::ErrnoExt;

const CLONE_NEWNS: u32 = 0x0002_0000;
const CLONE_NEWUTS: u32 = 0x0400_0000;
const CLONE_NEWPID: u32 = 0x2000_0000;

/// `unshare(flags)`: `CLONE_NEWNS` and `CLONE_NEWUTS` are modelled;
/// `CLONE_NEWPID` is accepted as a namespace-creation request but the kernel
/// keeps a single flat PID space.
///
/// Arch's `arch-chroot` wraps its offline chroot helper in
/// `unshare --fork --pid`; accepting the request after the `CAP_SYS_ADMIN`
/// check lets that standard tool run without pretending to implement PID
/// isolation. Flags that request user, net, ipc, cgroup or time namespaces
/// (or any other unsupported bit) are rejected with `EINVAL` instead of being
/// silently ignored. All supported requests require `CAP_SYS_ADMIN`.
pub(super) fn sys_unshare(flags: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    if flags & !(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWPID) != 0 {
        return Errno::EINVAL.as_i64();
    }
    if flags == 0 {
        return 0;
    }
    if let Err(error) = crate::kernel_services::vfs::permissions::require_sys_admin() {
        return error.as_errno().as_i64();
    }
    if flags & CLONE_NEWNS != 0
        && let Err(error) = crate::kernel_services::vfs::unshare_current()
    {
        return error.as_errno().as_i64();
    }
    if flags & CLONE_NEWUTS != 0
        && let Err(error) = crate::kernel_services::process::uts::unshare_current()
    {
        return error.as_errno().as_i64();
    }
    0
}

/// `setns(fd, nstype)`: join a mount or UTS namespace through a namespace fd.
///
/// `nstype` must be 0, `CLONE_NEWNS` or `CLONE_NEWUTS`; other namespace types
/// return `EINVAL`. A descriptor that is not a matching namespace descriptor
/// returns `EINVAL` (closed descriptors keep `EBADF`), never silently
/// succeeding.
pub(super) fn sys_setns(fd: u64, nstype: u64) -> i64 {
    let fd = fd as u32 as i32;
    if fd < 0 {
        return Errno::EBADF.as_i64();
    }
    let kind = match nstype as u32 {
        0 => crate::kernel_services::fd::NamespaceKind::Any,
        value if value == CLONE_NEWNS => crate::kernel_services::fd::NamespaceKind::Mount,
        value if value == CLONE_NEWUTS => crate::kernel_services::fd::NamespaceKind::Uts,
        _ => return Errno::EINVAL.as_i64(),
    };
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    match crate::kernel_services::fd::fd_setns(slot, fd as u64, kind) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `sethostname(name, len)`: replace the calling UTS namespace hostname.
///
/// `len` is the Linux `int` argument: negative values and values above
/// `__NEW_UTS_LEN` (64) return `EINVAL`. The value is copied from user memory
/// before checking `CAP_SYS_ADMIN`, so bad pointers always report `EFAULT`.
pub(super) fn sys_sethostname(ptr: u64, len: u64) -> i64 {
    set_uts_name(ptr, len, false)
}

/// `setdomainname(name, len)`: replace the calling UTS namespace domain name.
pub(super) fn sys_setdomainname(ptr: u64, len: u64) -> i64 {
    set_uts_name(ptr, len, true)
}

fn set_uts_name(ptr: u64, len: u64, domain: bool) -> i64 {
    let len = len as u32 as i32;
    if len < 0 || len as usize > crate::kernel_services::process::uts::UTS_NAME_MAX {
        return Errno::EINVAL.as_i64();
    }
    if let Err(error) = crate::kernel_services::vfs::permissions::require_sys_admin() {
        return error.as_errno().as_i64();
    }
    let len = len as usize;
    let bytes = if len == 0 {
        None
    } else {
        match super::user::user_slice(ptr, len) {
            Some(bytes) => Some(bytes),
            None => return Errno::EFAULT.as_i64(),
        }
    };
    let bytes = bytes.as_deref().unwrap_or(&[]);
    let result = if domain {
        crate::kernel_services::process::uts::set_current_domainname(bytes)
    } else {
        crate::kernel_services::process::uts::set_current_hostname(bytes)
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
mod tests;
