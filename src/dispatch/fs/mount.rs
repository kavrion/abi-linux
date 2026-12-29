//! Classic mount/unmount syscalls and Linux mount-flag decoding.
//!
//! `mount(2)`, `umount2(2)` and `mount_setattr(2)` receive Linux flag words
//! (`MS_*`, `MNT_*`, `MOUNT_ATTR_*`). This module validates and translates
//! those Linux UAPI values into the neutral `MountRequest`/`UmountRequest`
//! operations, `MountFlags` bits and `kavrion_abi::mount` attribute masks used
//! by `kernel-services`.

use abi_linux::Errno;
use abi_linux::ErrnoExt;
use alloc::string::String;

use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::fs::mount::{MountFlags, MountPropagation};
use crate::kernel_services::fs::path::MAX_PATH_LEN;
use crate::kernel_services::vfs::{MountRequest, UmountRequest};

use super::super::user::user_cstr;
use super::path::{resolve_user_path, resolve_user_path_nofollow};

const MAX_MOUNT_DATA: usize = 4096;

/// Linux `mount(2)` read-only flag.
pub(crate) const MS_RDONLY: u32 = 0x0000_0001;
/// Linux `mount(2)` ignore-set-ID flag.
pub(crate) const MS_NOSUID: u32 = 0x0000_0002;
/// Linux `mount(2)` disallow-device-nodes flag.
pub(crate) const MS_NODEV: u32 = 0x0000_0004;
/// Linux `mount(2)` disallow-execution flag.
pub(crate) const MS_NOEXEC: u32 = 0x0000_0008;
/// Linux `mount(2)` synchronous I/O flag.
pub(crate) const MS_SYNCHRONOUS: u32 = 0x0000_0010;
/// Linux `mount(2)` remount flag.
pub(crate) const MS_REMOUNT: u32 = 0x0000_0020;
/// Linux `mount(2)` mandatory-locking flag.
pub(crate) const MS_MANDLOCK: u32 = 0x0000_0040;
/// Linux `mount(2)` no-symlink-follow flag.
pub(crate) const MS_NOSYMFOLLOW: u32 = 0x0000_0100;
/// Linux `mount(2)` never-update-atime flag.
pub(crate) const MS_NOATIME: u32 = 0x0000_0400;
/// Linux `mount(2)` no-directory-atime flag.
pub(crate) const MS_NODIRATIME: u32 = 0x0000_0800;
/// Linux `mount(2)` bind-mount flag.
pub(crate) const MS_BIND: u32 = 0x0000_1000;
/// Linux `mount(2)` move-mount flag.
pub(crate) const MS_MOVE: u32 = 0x0000_2000;
/// Linux `mount(2)` recursive qualifier.
pub(crate) const MS_REC: u32 = 0x0000_4000;
/// Linux `mount(2)` unbindable propagation flag.
pub(crate) const MS_UNBINDABLE: u32 = 0x0002_0000;
/// Linux `mount(2)` private propagation flag.
pub(crate) const MS_PRIVATE: u32 = 0x0004_0000;
/// Linux `mount(2)` slave propagation flag.
pub(crate) const MS_SLAVE: u32 = 0x0008_0000;
/// Linux `mount(2)` shared propagation flag.
pub(crate) const MS_SHARED: u32 = 0x0010_0000;
/// Linux `mount(2)` relative-atime flag.
pub(crate) const MS_RELATIME: u32 = 0x0020_0000;

const MS_PROPAGATION: u32 = MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED;

/// Linux `umount2(2)` forced-unmount flag.
pub(crate) const MNT_FORCE: u32 = 0x0000_0001;
/// Linux `umount2(2)` lazy-detach flag.
pub(crate) const MNT_DETACH: u32 = 0x0000_0002;
/// Linux `umount2(2)` do-not-follow-final-symlink flag.
pub(crate) const UMOUNT_NOFOLLOW: u32 = 0x0000_0008;

/// Translate the Linux `MS_*` flag word into neutral per-mount flags.
///
/// Unknown bits are ignored so drivers can accept forward-compatible flag
/// words without leaking the Linux bit layout into services.
pub(crate) fn mount_flags_from_linux(flags: u32) -> MountFlags {
    let mut mount_flags = MountFlags::empty();
    for (bit, flag) in [
        (MS_RDONLY, MountFlags::RDONLY),
        (MS_NOSUID, MountFlags::NOSUID),
        (MS_NODEV, MountFlags::NODEV),
        (MS_NOEXEC, MountFlags::NOEXEC),
        (MS_SYNCHRONOUS, MountFlags::SYNCHRONOUS),
        (MS_MANDLOCK, MountFlags::MANDLOCK),
        (MS_NOATIME, MountFlags::NOATIME),
        (MS_NODIRATIME, MountFlags::NODIRATIME),
        (MS_RELATIME, MountFlags::RELATIME),
        (MS_NOSYMFOLLOW, MountFlags::NOSYMFOLLOW),
    ] {
        if flags & bit != 0 {
            mount_flags |= flag;
        }
    }
    mount_flags
}

/// Decode a classic Linux `mount(2)` flag word into a neutral request.
pub(crate) fn mount_request_from_linux(
    flags: u32,
    fstype: Option<&str>,
) -> KernelResult<MountRequest> {
    if flags & MS_MOVE != 0 && flags & (MS_REMOUNT | MS_BIND) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if flags & MS_REMOUNT != 0 {
        return Ok(MountRequest::Remount {
            merge: flags & MS_BIND != 0,
        });
    }
    if flags & MS_MOVE != 0 {
        return Ok(MountRequest::Move);
    }
    if flags & MS_BIND != 0 {
        return Ok(MountRequest::Bind {
            recursive: flags & MS_REC != 0,
        });
    }
    let propagation = flags & MS_PROPAGATION;
    if propagation != 0 {
        let mut kind = None;
        for (bit, mode) in [
            (MS_SHARED, MountPropagation::Shared),
            (MS_SLAVE, MountPropagation::Slave),
            (MS_PRIVATE, MountPropagation::Private),
            (MS_UNBINDABLE, MountPropagation::Unbindable),
        ] {
            if propagation & bit != 0 {
                if kind.is_some() {
                    return Err(KernelError::InvalidArgument);
                }
                kind = Some(mode);
            }
        }
        if let Some(mode) = kind {
            return Ok(MountRequest::Propagation(mode));
        }
    }
    if fstype.is_none() {
        return Err(KernelError::InvalidArgument);
    }
    Ok(MountRequest::Mount)
}

/// Decode Linux `umount2(2)` flags into a neutral unmount request.
pub(crate) fn umount_request_from_linux(flags: u32) -> KernelResult<UmountRequest> {
    let known = MNT_FORCE | MNT_DETACH | UMOUNT_NOFOLLOW;
    if flags & !known != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if flags & MNT_DETACH != 0 {
        Ok(UmountRequest::Detach)
    } else {
        Ok(UmountRequest::Normal)
    }
}

/// Translate Linux `MOUNT_ATTR_*` bits into neutral mount attribute bits.
///
/// Unknown bits are rejected with `InvalidArgument`; semantic combinations
/// (mutually exclusive atime bits, identifier maps) are validated by the
/// neutral attribute layer.
pub(crate) fn neutral_mount_attrs_from_linux(attrs: u32) -> KernelResult<u32> {
    use abi_linux::mount::{
        MOUNT_ATTR_IDMAP, MOUNT_ATTR_NOATIME, MOUNT_ATTR_NODEV, MOUNT_ATTR_NODIRATIME,
        MOUNT_ATTR_NOEXEC, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NOSYMFOLLOW, MOUNT_ATTR_RDONLY,
        MOUNT_ATTR_STRICTATIME,
    };
    let known = MOUNT_ATTR_RDONLY
        | MOUNT_ATTR_NOSUID
        | MOUNT_ATTR_NODEV
        | MOUNT_ATTR_NOEXEC
        | MOUNT_ATTR_NOATIME
        | MOUNT_ATTR_STRICTATIME
        | MOUNT_ATTR_NODIRATIME
        | MOUNT_ATTR_IDMAP
        | MOUNT_ATTR_NOSYMFOLLOW;
    if attrs & !known != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let mut neutral = 0u32;
    for (linux, neutral_bit) in [
        (MOUNT_ATTR_RDONLY, kavrion_abi::mount::RDONLY),
        (MOUNT_ATTR_NOSUID, kavrion_abi::mount::NOSUID),
        (MOUNT_ATTR_NODEV, kavrion_abi::mount::NODEV),
        (MOUNT_ATTR_NOEXEC, kavrion_abi::mount::NOEXEC),
        (MOUNT_ATTR_NOATIME, kavrion_abi::mount::NOATIME),
        (MOUNT_ATTR_STRICTATIME, kavrion_abi::mount::STRICTATIME),
        (MOUNT_ATTR_NODIRATIME, kavrion_abi::mount::NODIRATIME),
        (MOUNT_ATTR_IDMAP, kavrion_abi::mount::IDMAP),
        (MOUNT_ATTR_NOSYMFOLLOW, kavrion_abi::mount::NOSYMFOLLOW),
    ] {
        if attrs & linux != 0 {
            neutral |= neutral_bit;
        }
    }
    Ok(neutral)
}

/// Validate the Linux propagation bit mask accepted by `mount_setattr(2)`.
pub(crate) fn validate_linux_propagation(value: u64) -> KernelResult<()> {
    let kinds = u64::from(MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED);
    let allowed = kinds | u64::from(MS_REC);
    if value == 0 {
        return Ok(());
    }
    if value & !allowed != 0 || (value & kinds).count_ones() != 1 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// `mount(source, target, fstype, flags, data)`: attach or reconfigure mounts.
///
/// A null `source` becomes an empty string. A null `fstype` selects the
/// operation identified by the flags; a null `data` becomes an empty string
/// and any other value is copied with [`user_cstr`] before the neutral mount
/// service validates the target and selects the driver.
pub(crate) fn sys_mount(
    source_ptr: u64,
    target_ptr: u64,
    fstype_ptr: u64,
    flags: u64,
    data_ptr: u64,
) -> i64 {
    let source = if source_ptr == 0 {
        String::new()
    } else {
        match user_cstr(source_ptr, MAX_PATH_LEN) {
            Ok(source) => source,
            Err(errno) => return errno.as_i64(),
        }
    };
    let target = match user_cstr(target_ptr, MAX_PATH_LEN) {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    let fstype = if fstype_ptr == 0 {
        None
    } else {
        match user_cstr(fstype_ptr, MAX_PATH_LEN) {
            Ok(fstype) => Some(fstype),
            Err(errno) => return errno.as_i64(),
        }
    };
    let data = if data_ptr == 0 {
        String::new()
    } else {
        match user_cstr(data_ptr, MAX_MOUNT_DATA) {
            Ok(data) => data,
            Err(errno) => return errno.as_i64(),
        }
    };
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    // Target and bind/move sources are paths in the caller's logical root
    // (chroot + cwd). Keep filesystem label / device sources untouched.
    let target = match resolve_user_path(&target) {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    let source = if flags & (MS_BIND | MS_MOVE) != 0 && !source.is_empty() {
        match resolve_user_path(&source) {
            Ok(source) => source,
            Err(errno) => return errno.as_i64(),
        }
    } else {
        source
    };
    let request = match mount_request_from_linux(flags, fstype.as_deref()) {
        Ok(request) => request,
        Err(error) => return error.as_errno().as_i64(),
    };
    let mount_flags = mount_flags_from_linux(flags);
    match crate::kernel_services::vfs::mount_with_request(
        &target,
        &source,
        fstype.as_deref(),
        request,
        mount_flags,
        &data,
    ) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `umount2(target, flags)`: detach the mount at `target`.
///
/// The target is resolved in the caller's logical root (chroot + cwd).
/// Detached unmount removes the mount and any nested mounts; forced unmount
/// is accepted as a normal unmount and the no-follow flag disables final
/// symlink following. Unknown flags are `EINVAL`; the root `/` stays busy.
pub(crate) fn sys_umount2(target_ptr: u64, flags: u64) -> i64 {
    let target = match user_cstr(target_ptr, MAX_PATH_LEN) {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let target = if flags & UMOUNT_NOFOLLOW != 0 {
        resolve_user_path_nofollow(&target)
    } else {
        resolve_user_path(&target)
    };
    let target = match target {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    if flags & MNT_DETACH != 0
        && target == crate::kernel_services::process::current_fs_root().as_str()
    {
        return 0;
    }
    let request = match umount_request_from_linux(flags) {
        Ok(request) => request,
        Err(error) => return error.as_errno().as_i64(),
    };
    match crate::kernel_services::vfs::umount_with_request(&target, request) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
#[path = "mount_tests.rs"]
mod tests;
