//! New mount API syscalls: `fsopen`, `fsconfig`, `fsmount` and `move_mount`.
//!
//! Only tmpfs is supported. The implementation keeps the mount context in an
//! `FdObject::FsContext` descriptor, realizes a detached tmpfs root in
//! `fsmount`, and attaches it to the visible VFS from `move_mount`.
//!
//! `open_tree`, `fspick` and `mount_setattr` are intentionally left as
//! `-ENOSYS`: systemd's `mount_new_api_supported()` treats `ENOSYS` as "not
//! supported" and falls back to classic mounts, while any other error would
//! make the probe claim support.

use abi_linux::ErrnoExt;
use alloc::string::String;

use abi_linux::Errno;
use abi_linux::mount::{
    AT_EMPTY_PATH, AT_RECURSIVE, AT_SYMLINK_NOFOLLOW, FSMOUNT_CLOEXEC, FSOPEN_CLOEXEC,
    MOVE_MOUNT_F_AUTOMOUNTS, MOVE_MOUNT_F_EMPTY_PATH, MOVE_MOUNT_F_SYMLINKS,
    MOVE_MOUNT_T_AUTOMOUNTS, MOVE_MOUNT_T_EMPTY_PATH, MOVE_MOUNT_T_SYMLINKS, MountAttr,
    OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, fsconfig as fsconfig_abi,
};
use kernel_core::KernelError;

use crate::kernel_services::fd::FsConfigCommand;

use super::fs::mount::{neutral_mount_attrs_from_linux, validate_linux_propagation};
use super::fs::{decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow};
use super::user::{read_user, user_cstr, user_slice};

const MAX_FS_NAME: usize = 256;
const MAX_KEY_LEN: usize = 256;
const MAX_VALUE_LEN: usize = 4096;
const MAX_BINARY_LEN: u64 = 64 * 1024;
const MAX_PATH_LEN: usize = crate::kernel_services::fs::path::MAX_PATH_LEN;

const MOVE_MOUNT_SUPPORTED: u32 = MOVE_MOUNT_F_SYMLINKS
    | MOVE_MOUNT_F_AUTOMOUNTS
    | MOVE_MOUNT_F_EMPTY_PATH
    | MOVE_MOUNT_T_SYMLINKS
    | MOVE_MOUNT_T_AUTOMOUNTS
    | MOVE_MOUNT_T_EMPTY_PATH;

fn current_slot() -> usize {
    crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0)
}

fn errno_result(result: kernel_core::KernelResult<()>) -> i64 {
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fsopen(fs_name, flags)`: return a context descriptor for a filesystem.
///
/// Only `"tmpfs"` is accepted; other filesystems return `-ENODEV`. The only
/// defined flag is `FSOPEN_CLOEXEC`.
pub(super) fn sys_fsopen(name_ptr: u64, flags: u64) -> i64 {
    let fsopen_flags = u64::from(FSOPEN_CLOEXEC);
    if flags & !fsopen_flags != 0 {
        return Errno::EINVAL.as_i64();
    }
    let name = match user_cstr(name_ptr, MAX_FS_NAME) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    let slot = current_slot();
    match crate::kernel_services::fd::fd_fsopen(slot, &name, flags & fsopen_flags != 0) {
        Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

fn fsconfig_command(
    slot: usize,
    fd: u64,
    cmd: u32,
    key_ptr: u64,
    value_ptr: u64,
    aux: u64,
) -> Result<(), Errno> {
    let key = |ptr: u64| user_cstr(ptr, MAX_KEY_LEN);
    let value = |ptr: u64| user_cstr(ptr, MAX_VALUE_LEN);
    let call = |command: FsConfigCommand<'_>| -> Result<(), Errno> {
        crate::kernel_services::fd::fd_fsconfig(slot, fd, command)
            .map_err(|error: KernelError| error.as_errno())
    };

    match cmd {
        fsconfig_abi::SET_FLAG => {
            let key = key(key_ptr)?;
            if value_ptr != 0 {
                let _ = value(value_ptr)?;
            }
            call(FsConfigCommand::SetFlag { key: &key })
        }
        fsconfig_abi::SET_STRING => {
            let key = key(key_ptr)?;
            let value = value(value_ptr)?;
            call(FsConfigCommand::SetString {
                key: &key,
                value: &value,
            })
        }
        fsconfig_abi::SET_BINARY => {
            let key = key(key_ptr)?;
            if aux > MAX_BINARY_LEN {
                return Err(Errno::E2BIG);
            }
            if aux > 0 {
                let len = usize::try_from(aux).map_err(|_| Errno::EINVAL)?;
                if user_slice(value_ptr, len).is_none() {
                    return Err(Errno::EFAULT);
                }
            }
            call(FsConfigCommand::SetBinary { key: &key })
        }
        fsconfig_abi::SET_PATH => {
            let key = key(key_ptr)?;
            let value = value(value_ptr)?;
            call(FsConfigCommand::SetPath {
                key: &key,
                value: &value,
            })
        }
        fsconfig_abi::SET_PATH_EMPTY => {
            let key = key(key_ptr)?;
            let value = if value_ptr == 0 {
                String::new()
            } else {
                value(value_ptr)?
            };
            call(FsConfigCommand::SetPath {
                key: &key,
                value: &value,
            })
        }
        fsconfig_abi::SET_FD => {
            // Compatibility with the compressed command table used by early
            // documentation: value 5 with no key/value/aux is a legacy
            // CMD_CREATE. The Linux ABI always passes a key for SET_FD.
            if key_ptr == 0 && value_ptr == 0 && aux == 0 {
                call(FsConfigCommand::Create)
            } else {
                let key = key(key_ptr)?;
                if value_ptr != 0 {
                    let _ = value(value_ptr)?;
                }
                call(FsConfigCommand::SetFd { key: &key })
            }
        }
        fsconfig_abi::CMD_CREATE => {
            if key_ptr != 0 || value_ptr != 0 || aux != 0 {
                return Err(Errno::EINVAL);
            }
            call(FsConfigCommand::Create)
        }
        fsconfig_abi::CMD_RECONFIGURE => {
            if key_ptr != 0 || value_ptr != 0 || aux != 0 {
                return Err(Errno::EINVAL);
            }
            call(FsConfigCommand::Reconfigure)
        }
        fsconfig_abi::CMD_CREATE_EXCL => {
            if key_ptr != 0 || value_ptr != 0 || aux != 0 {
                return Err(Errno::EINVAL);
            }
            call(FsConfigCommand::CreateExclusive)
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `fsconfig(fd, cmd, key, value, aux)`: configure a filesystem context.
pub(super) fn sys_fsconfig(fd: u64, cmd: u64, key_ptr: u64, value_ptr: u64, aux: u64) -> i64 {
    let slot = current_slot();
    if let Err(error) = crate::kernel_services::fd::fd_fs_check_context(slot, fd) {
        return error.as_errno().as_i64();
    }
    let cmd = match u32::try_from(cmd) {
        Ok(cmd) => cmd,
        Err(_) => return Errno::EINVAL.as_i64(),
    };
    match fsconfig_command(slot, fd, cmd, key_ptr, value_ptr, aux) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// Decode a 64-bit Linux `MOUNT_ATTR_*` mask into neutral attribute bits.
fn linux_mount_attr_mask(value: u64) -> Result<u32, Errno> {
    let attrs = u32::try_from(value).map_err(|_| Errno::EINVAL)?;
    neutral_mount_attrs_from_linux(attrs).map_err(|error| error.as_errno())
}

/// `fsmount(fs_fd, flags, ms_flags)`: create a detached mount descriptor.
///
/// `ms_flags` carries `MOUNT_ATTR_*` bits, not the classic `MS_*` bits. The
/// only defined descriptor flag is `FSMOUNT_CLOEXEC`.
pub(super) fn sys_fsmount(fs_fd: u64, flags: u64, ms_flags: u64) -> i64 {
    let fsmount_flags = u64::from(FSMOUNT_CLOEXEC);
    if flags & !fsmount_flags != 0 {
        return Errno::EINVAL.as_i64();
    }
    let neutral_attrs = match linux_mount_attr_mask(ms_flags) {
        Ok(attrs) => attrs,
        Err(errno) => return errno.as_i64(),
    };
    let slot = current_slot();
    match crate::kernel_services::fd::fd_fsmount(
        slot,
        fs_fd,
        flags & fsmount_flags != 0,
        neutral_attrs,
    ) {
        Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

fn move_target_path(
    slot: usize,
    to_dfd: i64,
    to_path_ptr: u64,
    flags: u32,
) -> Result<String, Errno> {
    if to_path_ptr == 0 {
        if flags & MOVE_MOUNT_T_EMPTY_PATH == 0 {
            return Err(Errno::EFAULT);
        }
        return empty_target_path(slot, to_dfd);
    }
    let path = user_cstr(to_path_ptr, MAX_PATH_LEN)?;
    if path.is_empty() {
        if flags & MOVE_MOUNT_T_EMPTY_PATH == 0 {
            return Err(Errno::ENOENT);
        }
        return empty_target_path(slot, to_dfd);
    }
    resolve_dirfd(to_dfd, &path)
}

fn empty_target_path(slot: usize, to_dfd: i64) -> Result<String, Errno> {
    if to_dfd < 0 {
        return Err(Errno::EBADF);
    }
    let fd = u64::try_from(to_dfd).map_err(|_| Errno::EBADF)?;
    let path = match crate::kernel_services::fd::fd_dir_path(slot, fd) {
        Ok(Some(path)) => path,
        Ok(None) => return Err(Errno::EINVAL),
        Err(error) => return Err(error.as_errno()),
    };
    if path.is_empty() {
        return Err(Errno::EINVAL);
    }
    Ok(path)
}

/// `move_mount(from_dfd, from_path, to_dfd, to_path, flags)`: attach or move
/// a mount.
///
/// The supported source is a mount descriptor returned by `fsmount(2)` with
/// an empty `from_path` and `MOVE_MOUNT_F_EMPTY_PATH`; path-based moves
/// between existing mount points are also supported. The destination must
/// exist and be a directory. The mount descriptor is consumed on success, so
/// a second move returns `EINVAL`.
pub(super) fn sys_move_mount(
    from_dfd: u64,
    from_path_ptr: u64,
    to_dfd: u64,
    to_path_ptr: u64,
    flags: u64,
) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    if flags & !MOVE_MOUNT_SUPPORTED != 0 {
        // Includes MOVE_MOUNT_BENEATH (returns EINVAL so systemd falls back
        // to unmount + plain move) and unknown bits.
        return Errno::EINVAL.as_i64();
    }
    let from_dfd = decode_dirfd(from_dfd);
    let to_dfd = decode_dirfd(to_dfd);
    let slot = current_slot();

    let from_path = if from_path_ptr == 0 {
        if flags & MOVE_MOUNT_F_EMPTY_PATH == 0 {
            return Errno::EFAULT.as_i64();
        }
        String::new()
    } else {
        match user_cstr(from_path_ptr, MAX_PATH_LEN) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    };

    if from_path.is_empty() {
        if flags & MOVE_MOUNT_F_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        if from_dfd < 0 {
            return Errno::EBADF.as_i64();
        }
        let Ok(fd) = u64::try_from(from_dfd) else {
            return Errno::EBADF.as_i64();
        };
        // Validate the source descriptor before reading the target path so a
        // bad mount fd reports EBADF/EINVAL even with an invalid target.
        if let Err(error) = crate::kernel_services::fd::fd_mount_fd_path(slot, fd) {
            return error.as_errno().as_i64();
        }
        let target = match move_target_path(slot, to_dfd, to_path_ptr, flags) {
            Ok(target) => target,
            Err(errno) => return errno.as_i64(),
        };
        return errno_result(crate::kernel_services::fd::fd_move_mount_to(
            slot, fd, &target,
        ));
    }

    let source = match resolve_dirfd(from_dfd, &from_path) {
        Ok(source) => source,
        Err(errno) => return errno.as_i64(),
    };
    let target = match move_target_path(slot, to_dfd, to_path_ptr, flags) {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    errno_result(crate::kernel_services::vfs::move_mount_path(
        &source, &target,
    ))
}

fn empty_fd_path(slot: usize, dirfd: i64) -> Result<String, Errno> {
    if dirfd < 0 {
        return Err(Errno::EBADF);
    }
    let fd = u64::try_from(dirfd).map_err(|_| Errno::EBADF)?;
    match crate::kernel_services::fd::fd_recorded_path(slot, fd) {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(Errno::EINVAL),
        Err(error) => Err(error.as_errno()),
    }
}

/// `open_tree(dfd, path, flags)`: reference or clone a mount subtree.
///
/// `OPEN_TREE_CLONE` produces a detached tree descriptor that `move_mount(2)`
/// can attach; without it the descriptor references the existing mount at the
/// path. `AT_RECURSIVE`, `AT_EMPTY_PATH`, `AT_SYMLINK_NOFOLLOW` and
/// `OPEN_TREE_CLOEXEC` are accepted; unknown flags return `EINVAL`.
pub(super) fn sys_open_tree(dfd: u64, path_ptr: u64, flags: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let known =
        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;
    if flags & !known != 0 {
        return Errno::EINVAL.as_i64();
    }
    let clone = flags & OPEN_TREE_CLONE != 0;
    let recursive = flags & AT_RECURSIVE != 0;
    let cloexec = flags & OPEN_TREE_CLOEXEC != 0;
    let slot = current_slot();
    let dirfd = decode_dirfd(dfd);
    let path = match user_cstr(path_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let target = if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        match empty_fd_path(slot, dirfd) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    } else if flags & AT_SYMLINK_NOFOLLOW != 0 {
        match resolve_dirfd_nofollow(dirfd, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    } else {
        match resolve_dirfd(dirfd, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    };
    if clone && let Err(error) = crate::kernel_services::vfs::permissions::require_sys_admin() {
        return error.as_errno().as_i64();
    }
    // File bind mounts are implemented by the legacy mount(2) path; report
    // unsupported here so libmount falls back instead of cloning the whole
    // covering mount and failing to attach it onto a non-directory.
    let metadata = match crate::kernel_services::vfs::stat_path(&target) {
        Ok(metadata) => metadata,
        Err(error) => return error.as_errno().as_i64(),
    };
    if metadata.mode & crate::kernel_services::fs::vfs::S_IFMT
        != crate::kernel_services::fs::vfs::S_IFDIR
    {
        return Errno::ENOSYS.as_i64();
    }
    match crate::kernel_services::vfs::open_tree_current(&target, clone, recursive) {
        Ok(crate::kernel_services::fs::mount::OpenTree::Detached(tree)) => {
            match crate::kernel_services::fd::fd_open_tree_detached(slot, tree, cloexec) {
                Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Ok(crate::kernel_services::fs::mount::OpenTree::Reference(mount)) => {
            match crate::kernel_services::fd::fd_open_tree_reference(slot, mount, target, cloexec) {
                Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fspick(2)`: unsupported; reports `EOPNOTSUPP` honestly so callers fall
/// back instead of assuming filesystem context picking is implemented.
pub(super) fn sys_fspick(_dfd: u64, _path: u64, _flags: u64) -> i64 {
    Errno::EOPNOTSUPP.as_i64()
}

/// `mount_setattr(dfd, path, flags, uattr, usize)`: apply mount attributes.
///
/// Supports `AT_RECURSIVE`, `AT_EMPTY_PATH` and `AT_SYMLINK_NOFOLLOW` with
/// `attr_set`/`attr_clr`; `propagation` and `userns_fd` are rejected until
/// shared-subtree propagation and user namespaces exist.
pub(super) fn sys_mount_setattr(dfd: u64, path_ptr: u64, flags: u64, uattr: u64, size: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let known = AT_EMPTY_PATH | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW;
    if flags & !known != 0 {
        return Errno::EINVAL.as_i64();
    }
    let Ok(size) = usize::try_from(size) else {
        return Errno::EINVAL.as_i64();
    };
    if size < core::mem::size_of::<MountAttr>() || size > 4096 {
        return Errno::EINVAL.as_i64();
    }
    if uattr == 0 {
        return Errno::EFAULT.as_i64();
    }
    let attr = match read_user::<MountAttr>(uattr) {
        Ok(attr) => attr,
        Err(errno) => return errno.as_i64(),
    };
    // systemd passes a negative sentinel in `userns_fd` when IDMAP is not
    // requested; Linux only consumes the field together with
    // MOUNT_ATTR_IDMAP, which this kernel rejects as unsupported.
    if let Err(error) = validate_linux_propagation(attr.propagation) {
        return error.as_errno().as_i64();
    }
    if attr.userns_fd != 0 && attr.attr_set & u64::from(abi_linux::mount::MOUNT_ATTR_IDMAP) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let attr_set = match linux_mount_attr_mask(attr.attr_set) {
        Ok(attrs) => attrs,
        Err(errno) => return errno.as_i64(),
    };
    let attr_clr = match linux_mount_attr_mask(attr.attr_clr) {
        Ok(attrs) => attrs,
        Err(errno) => return errno.as_i64(),
    };
    let recursive = flags & AT_RECURSIVE != 0;
    let slot = current_slot();
    let dirfd = decode_dirfd(dfd);
    let path = match user_cstr(path_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 && dirfd >= 0 {
        let fd = match u64::try_from(dirfd) {
            Ok(fd) => fd,
            Err(_) => return Errno::EBADF.as_i64(),
        };
        match crate::kernel_services::fd::fd_is_mount_object(slot, fd) {
            Ok(true) => {
                return match crate::kernel_services::fd::fd_mount_setattr(
                    slot, fd, attr_set, attr_clr, recursive,
                ) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            Ok(false) => {}
            Err(error) => return error.as_errno().as_i64(),
        }
    }
    let target = if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        match empty_fd_path(slot, dirfd) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    } else if flags & AT_SYMLINK_NOFOLLOW != 0 {
        match resolve_dirfd_nofollow(dirfd, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    } else {
        match resolve_dirfd(dirfd, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    };
    match crate::kernel_services::vfs::set_mount_attrs(&target, attr_set, attr_clr, recursive) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
#[path = "fs/mount_api_tests.rs"]
mod tests;
