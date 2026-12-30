//! Linking, renaming, permission, ownership, time and file-size mutations.

use abi_linux::ErrnoExt;
use alloc::string::String;

use crate::kernel_services::fs::path::MAX_PATH_LEN;
use crate::kernel_services::vfs::permissions::{TimeChange, check_utimes};
use abi_linux::Errno;
use abi_linux::flags::OpenFlags;
use abi_linux::structs::Timespec;
use abi_linux::types::{Mode, at};
use kernel_core::KernelError;

use super::super::user::user_cstr;
use super::path::{
    decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow, resolve_user_path,
    resolve_user_path_nofollow,
};

fn read_path(ptr: u64) -> Result<String, Errno> {
    user_cstr(ptr, MAX_PATH_LEN)
}

/// Wall-clock time from the boot epoch plus calibrated monotonic uptime.
fn current_timespec() -> Timespec {
    let monotonic = kernel_core::arch::monotonic_nanos();
    let seconds = kernel_core::time::realtime_seconds(
        kernel_core::time::realtime_epoch(),
        monotonic / 1_000_000_000,
    );
    let nanos = (monotonic % 1_000_000_000) as i64;
    Timespec::new(seconds, nanos)
}

/// `symlinkat(target, newdirfd, linkpath)`.
pub(crate) fn sys_symlinkat(target_ptr: u64, newdirfd: u64, link_ptr: u64) -> i64 {
    let target = match read_path(target_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let link = match read_path(link_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(decode_dirfd(newdirfd), &link) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::symlink(&target, &absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `linkat(olddirfd, oldpath, newdirfd, newpath, flags)`.
///
/// Symlink following is only supported through the default path walk; the
/// `AT_SYMLINK_FOLLOW` flag does not change the result yet.
pub(crate) fn sys_linkat(
    olddirfd: u64,
    old_ptr: u64,
    newdirfd: u64,
    new_ptr: u64,
    flags: u64,
) -> i64 {
    if flags & !u64::from(at::SYMLINK_FOLLOW as u32) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let old = match read_path(old_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new = match read_path(new_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let old_absolute = match resolve_dirfd(decode_dirfd(olddirfd), &old) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new_absolute = match resolve_dirfd_nofollow(decode_dirfd(newdirfd), &new) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::link(&old_absolute, &new_absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `renameat(olddirfd, oldpath, newdirfd, newpath)`.
pub(crate) fn sys_renameat(olddirfd: u64, old_ptr: u64, newdirfd: u64, new_ptr: u64) -> i64 {
    let old = match read_path(old_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new = match read_path(new_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let old_absolute = match resolve_dirfd_nofollow(decode_dirfd(olddirfd), &old) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new_absolute = match resolve_dirfd_nofollow(decode_dirfd(newdirfd), &new) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::rename(&old_absolute, &new_absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `RENAME_NOREPLACE`: fail with `EEXIST` when the destination exists.
const RENAME_NOREPLACE: u64 = 0x1;

/// `renameat2(olddirfd, oldpath, newdirfd, newpath, flags)`.
///
/// Only flags `0` and `RENAME_NOREPLACE` are supported through the regular
/// VFS rename; exchange, whiteout and unknown bits are rejected with `EINVAL`
/// so a caller cannot mistake an unsupported flag for a completed rename.
pub(crate) fn sys_renameat2(
    olddirfd: u64,
    old_ptr: u64,
    newdirfd: u64,
    new_ptr: u64,
    flags: u64,
) -> i64 {
    if flags & !RENAME_NOREPLACE != 0 {
        return Errno::EINVAL.as_i64();
    }
    let old = match read_path(old_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new = match read_path(new_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let old_absolute = match resolve_dirfd_nofollow(decode_dirfd(olddirfd), &old) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new_absolute = match resolve_dirfd_nofollow(decode_dirfd(newdirfd), &new) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if flags & RENAME_NOREPLACE != 0 {
        match crate::kernel_services::vfs::lstat_path(&new_absolute) {
            Ok(_) => return Errno::EEXIST.as_i64(),
            Err(KernelError::NotFound) => {}
            Err(error) => return error.as_errno().as_i64(),
        }
    }
    match crate::kernel_services::vfs::rename(&old_absolute, &new_absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rename(old, new)`.
pub(crate) fn sys_rename(old_ptr: u64, new_ptr: u64) -> i64 {
    sys_renameat(
        at::FDCWD as i64 as u64,
        old_ptr,
        at::FDCWD as i64 as u64,
        new_ptr,
    )
}

/// `chmod(path, mode)`.
pub(crate) fn sys_chmod(ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let mode = Mode::new((mode as u32) & 0o7777);
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::chmod(&absolute, mode) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchmod(fd, mode)`.
pub(crate) fn sys_fchmod(fd: u64, mode: u64) -> i64 {
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    let inode = match crate::kernel_services::vfs::fd_inode(slot, fd) {
        Ok(inode) => inode,
        Err(error) => return error.as_errno().as_i64(),
    };
    if let Err(error) = crate::kernel_services::vfs::check_chmod_inode(&*inode) {
        return error.as_errno().as_i64();
    }
    match inode.set_mode(Mode::new((mode as u32) & 0o7777)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchmodat(dirfd, path, mode)`.
pub(crate) fn sys_fchmodat(dirfd: u64, ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::chmod(&absolute, Mode::new((mode as u32) & 0o7777)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchmodat2(dirfd, path, mode, flags)`.
///
/// systemd's `fchmod_opath` uses `AT_EMPTY_PATH` to change the mode of an
/// already-open descriptor (for example the temporary `/etc/group` file that
/// `systemd-sysusers` creates). `AT_SYMLINK_NOFOLLOW` keeps the final symlink
/// unresolved; unknown flags are `EINVAL`.
pub(crate) fn sys_fchmodat2(dirfd: u64, ptr: u64, mode: u64, flags: u64) -> i64 {
    const AT_SYMLINK_NOFOLLOW: u64 = at::SYMLINK_NOFOLLOW as u64;
    const AT_EMPTY_PATH: u64 = at::EMPTY_PATH as u64;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let mode = Mode::new((mode as u32) & 0o7777);
    if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let fd = decode_dirfd(dirfd);
        if fd < 0 {
            return Errno::EBADF.as_i64();
        }
        let slot = crate::kernel_services::process::current_resource_slot()
            .or_else(crate::kernel_services::process::current_index)
            .unwrap_or(0);
        let inode = match crate::kernel_services::vfs::fd_inode(slot, fd as u64) {
            Ok(inode) => inode,
            Err(error) => return error.as_errno().as_i64(),
        };
        if let Err(error) = crate::kernel_services::vfs::check_chmod_inode(&*inode) {
            return error.as_errno().as_i64();
        }
        return match inode.set_mode(mode) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let absolute = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        resolve_dirfd_nofollow(decode_dirfd(dirfd), &path)
    } else {
        resolve_dirfd(decode_dirfd(dirfd), &path)
    };
    let absolute = match absolute {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let result = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        // Linux has no lchmod: fchmodat2 with AT_SYMLINK_NOFOLLOW on a
        // symbolic link fails with EOPNOTSUPP, while regular entries update.
        use crate::kernel_services::fs::vfs::{S_IFLNK, S_IFMT};
        match crate::kernel_services::vfs::lstat_path(&absolute) {
            Ok(meta) if meta.mode & S_IFMT == S_IFLNK => Err(KernelError::OperationNotSupported),
            Ok(_) => crate::kernel_services::vfs::chmod_nofollow(&absolute, mode),
            Err(error) => Err(error),
        }
    } else {
        crate::kernel_services::vfs::chmod(&absolute, mode)
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

fn owner_ids(uid: u64, gid: u64) -> (Option<u32>, Option<u32>) {
    let uid = uid as u32;
    let gid = gid as u32;
    (
        (uid != u32::MAX).then_some(uid),
        (gid != u32::MAX).then_some(gid),
    )
}

fn apply_owner(inode: &dyn crate::kernel_services::fs::vfs::Inode, uid: u64, gid: u64) -> i64 {
    let (uid, gid) = owner_ids(uid, gid);
    let current_uid = inode.uid();
    let current_gid = inode.gid();
    let new_uid = uid.unwrap_or(current_uid);
    let new_gid = gid.unwrap_or(current_gid);
    let changed_uid = (new_uid != current_uid).then_some(new_uid);
    let changed_gid = (new_gid != current_gid).then_some(new_gid);
    if let Err(error) =
        crate::kernel_services::vfs::check_chown_inode(inode, changed_uid, changed_gid)
    {
        return error.as_errno().as_i64();
    }
    match inode.set_owner(new_uid, new_gid) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `chown(path, uid, gid)` and `lchown`.
pub(crate) fn sys_chown(ptr: u64, uid: u64, gid: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::target_for_mutation(&absolute) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `lchown(path, uid, gid)`: change ownership without following a final symlink.
pub(crate) fn sys_lchown(ptr: u64, uid: u64, gid: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path_nofollow(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::target_for_mutation_nofollow(&absolute) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchown(fd, uid, gid)`.
pub(crate) fn sys_fchown(fd: u64, uid: u64, gid: u64) -> i64 {
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    match crate::kernel_services::vfs::fd_inode(slot, fd) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchownat(dirfd, path, uid, gid, flags)`.
pub(crate) fn sys_fchownat(dirfd: u64, ptr: u64, uid: u64, gid: u64, flags: u64) -> i64 {
    const AT_SYMLINK_NOFOLLOW: u64 = at::SYMLINK_NOFOLLOW as u64;
    const AT_EMPTY_PATH: u64 = at::EMPTY_PATH as u64;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let fd = decode_dirfd(dirfd);
        if fd < 0 {
            return Errno::EBADF.as_i64();
        }
        let slot = crate::kernel_services::process::current_resource_slot()
            .or_else(crate::kernel_services::process::current_index)
            .unwrap_or(0);
        return match crate::kernel_services::vfs::fd_inode(slot, fd as u64) {
            Ok(inode) => apply_owner(&*inode, uid, gid),
            Err(error) => error.as_errno().as_i64(),
        };
    }
    if flags & AT_SYMLINK_NOFOLLOW != 0 {
        let absolute = match resolve_dirfd_nofollow(decode_dirfd(dirfd), &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        };
        return match crate::kernel_services::vfs::target_for_mutation_nofollow(&absolute) {
            Ok(inode) => apply_owner(&*inode, uid, gid),
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let absolute = match resolve_dirfd(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::target_for_mutation(&absolute) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

fn set_times_fd(
    slot: usize,
    fd: u64,
    atime: Option<Timespec>,
    mtime: Option<Timespec>,
    change: TimeChange,
    allow_opath: bool,
) -> i64 {
    let inode = match crate::kernel_services::vfs::fd_inode(slot, fd) {
        Ok(inode) => inode,
        Err(error) => return error.as_errno().as_i64(),
    };
    let flags = match crate::kernel_services::fd::fd_status_flags(slot, fd) {
        Ok(flags) => flags,
        Err(error) => return error.as_errno().as_i64(),
    };
    if flags & OpenFlags::PATH.bits() != 0 && !allow_opath {
        return Errno::EBADF.as_i64();
    }
    if let Err(error) = check_utimes(inode.as_ref(), change) {
        return error.as_errno().as_i64();
    }
    match inode.set_times(atime, mtime) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `utimensat(dirfd, path, times, flags)`.
pub(crate) fn sys_utimensat(dirfd: u64, ptr: u64, times_ptr: u64, flags: u64) -> i64 {
    const AT_SYMLINK_NOFOLLOW: u64 = at::SYMLINK_NOFOLLOW as u64;
    const AT_EMPTY_PATH: u64 = at::EMPTY_PATH as u64;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    const UTIME_NOW: i64 = (1 << 30) - 1;
    const UTIME_OMIT: i64 = (1 << 30) - 2;
    let (atime, mtime, change) = if times_ptr == 0 {
        let now = current_timespec();
        (Some(now), Some(now), TimeChange::Current)
    } else {
        let raw_atime = match super::super::user::read_user::<Timespec>(times_ptr) {
            Ok(time) => time,
            Err(errno) => return errno.as_i64(),
        };
        let raw_mtime = match super::super::user::read_user::<Timespec>(times_ptr + 16) {
            Ok(time) => time,
            Err(errno) => return errno.as_i64(),
        };
        let change = if raw_atime.tv_nsec == UTIME_OMIT && raw_mtime.tv_nsec == UTIME_OMIT {
            TimeChange::Omit
        } else if raw_atime.tv_nsec == UTIME_NOW && raw_mtime.tv_nsec == UTIME_NOW {
            TimeChange::Current
        } else {
            TimeChange::Explicit
        };
        let now = current_timespec();
        let convert = |time: Timespec| match time.tv_nsec {
            UTIME_OMIT => None,
            UTIME_NOW => Some(now),
            _ => Some(time),
        };
        (convert(raw_atime), convert(raw_mtime), change)
    };
    // `futimens` reaches the kernel as `utimensat(fd, NULL, times, 0)`.
    if ptr == 0 {
        if flags != 0 {
            return Errno::EINVAL.as_i64();
        }
        let fd = decode_dirfd(dirfd);
        if fd < 0 {
            return Errno::EBADF.as_i64();
        }
        let slot = crate::kernel_services::process::current_resource_slot()
            .or_else(crate::kernel_services::process::current_index)
            .unwrap_or(0);
        return set_times_fd(slot, fd as u64, atime, mtime, change, false);
    }
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let fd = decode_dirfd(dirfd);
        if fd < 0 {
            return Errno::EBADF.as_i64();
        }
        let slot = crate::kernel_services::process::current_resource_slot()
            .or_else(crate::kernel_services::process::current_index)
            .unwrap_or(0);
        return set_times_fd(slot, fd as u64, atime, mtime, change, true);
    }
    let absolute = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        resolve_dirfd_nofollow(decode_dirfd(dirfd), &path)
    } else {
        resolve_dirfd(decode_dirfd(dirfd), &path)
    };
    let absolute = match absolute {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let result = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        crate::kernel_services::vfs::permissions::set_times_nofollow_with_policy(
            &absolute, atime, mtime, change,
        )
    } else {
        crate::kernel_services::vfs::permissions::set_times_with_policy(
            &absolute, atime, mtime, change,
        )
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mkdir(path, mode)`.
pub(crate) fn sys_mkdir(ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::mkdir(&absolute, super::masked_mode(mode as u32)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mkdirat(dirfd, path, mode)`.
pub(crate) fn sys_mkdirat(dirfd: u64, ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::mkdir(&absolute, super::masked_mode(mode as u32)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mknod(path, mode, dev)`: crea un fichero regular o una FIFO.
///
/// `mode` lleva el tipo (`S_IFREG`/`S_IFIFO`) y los permisos; el driver
/// rechaza dispositivos y sockets con `EOPNOTSUPP` y cualquier otro tipo con
/// `EINVAL`. `dev` se propaga al inodo pero tmpfs no crea nodos de dispositivo.
/// La ruta relativa se resuelve contra el cwd del proceso.
pub(crate) fn sys_mknod(ptr: u64, mode: u64, dev: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let (major, minor) = crate::linux_views::uapi::decode_dev(dev);
    let neutral_dev = crate::kernel_services::fs::vfs::device_number(major, minor);
    match crate::kernel_services::vfs::mknod(
        &absolute,
        super::masked_mknod_mode(mode as u32),
        neutral_dev,
    ) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mknodat(dirfd, path, mode, dev)`: `mknod` relativo a un descriptor.
///
/// Comparte la resolución `*at` con el resto de syscalls ([`resolve_dirfd`]);
/// una ruta absoluta ignora `dirfd`, `AT_FDCWD` usa el cwd y un descriptor
/// real exige un directorio abierto.
pub(crate) fn sys_mknodat(dirfd: u64, ptr: u64, mode: u64, dev: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let (major, minor) = crate::linux_views::uapi::decode_dev(dev);
    let neutral_dev = crate::kernel_services::fs::vfs::device_number(major, minor);
    match crate::kernel_services::vfs::mknod(
        &absolute,
        super::masked_mknod_mode(mode as u32),
        neutral_dev,
    ) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rmdir(path)`.
pub(crate) fn sys_rmdir(ptr: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path_nofollow(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::rmdir(&absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `sync()`: flush every mounted filesystem to stable storage.
///
/// Each mount root's [`crate::kernel_services::fs::vfs::Inode::sync`] flushes its block cache
/// and issues the device barrier (ext4) or host flush (9P). Errors are
/// best-effort because Linux `sync(2)` has no error return.
pub(crate) fn sys_sync() -> i64 {
    for mount in crate::kernel_services::vfs::mount_table() {
        let _ = mount.root().sync();
    }
    0
}

/// `ftruncate(fd, length)`: resize a regular file.
///
/// Negative lengths (as signed `off_t`) are `EINVAL`; the descriptor must be a
/// real file (not `O_PATH`). `memfd_create` files use this path.
pub(crate) fn sys_ftruncate(fd: u64, length: u64) -> i64 {
    if length > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    if length
        > crate::kernel_services::process::resource_limit_for_slot(
            slot,
            crate::kernel_services::process::Resource::FileSize,
        )
    {
        return Errno::EFBIG.as_i64();
    }
    match crate::kernel_services::fd::fd_truncate(slot, fd, length) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `truncate(path, length)`: resize a regular file by path.
pub(crate) fn sys_truncate(ptr: u64, length: u64) -> i64 {
    if length > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    if length
        > crate::kernel_services::process::resource_limit_for_slot(
            slot,
            crate::kernel_services::process::Resource::FileSize,
        )
    {
        return Errno::EFBIG.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::truncate_path(&absolute, length) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fallocate(fd, mode, offset, len)`: reserve space for a regular file.
///
/// The ABI uses signed `loff_t` values: negative arguments and a non-positive
/// length are `EINVAL`. Only mode 0 and `FALLOC_FL_KEEP_SIZE` are accepted;
/// other modes report `EOPNOTSUPP`.
pub(crate) fn sys_fallocate(fd: u64, mode: u64, offset: u64, len: u64) -> i64 {
    const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
    let Ok(mode) = u32::try_from(mode) else {
        return Errno::EINVAL.as_i64();
    };
    if mode & !FALLOC_FL_KEEP_SIZE != 0 {
        return Errno::EOPNOTSUPP.as_i64();
    }
    let keep_size = mode & FALLOC_FL_KEEP_SIZE != 0;
    let Ok(offset) = i64::try_from(offset) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(len) = i64::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if offset < 0 || len <= 0 {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    match crate::kernel_services::fd::fd_fallocate(slot, fd, keep_size, offset as u64, len as u64) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::dispatch;
    use crate::kernel_services::process::test_support;
    use crate::kernel_services::process::{CapabilitySets, Credentials};
    use crate::kernel_services::vfs::{self, TEST_LOCK};
    use abi_linux::structs::Timespec;
    use abi_linux::syscall::nr;
    use kernel_core::task::TaskState;

    const PAGE_BASE: usize = 0x0090_0000;

    fn unmap_page(page: u64) {
        use core::ffi::c_void;
        unsafe extern "C" {
            fn munmap(addr: *mut c_void, len: usize) -> i32;
        }
        // SAFETY: the caller mapped this page via `scratch_page`.
        let _ = unsafe { munmap(page as *mut c_void, 0x1000) };
    }

    fn scratch_page() -> u64 {
        use core::ffi::c_void;
        unsafe extern "C" {
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut c_void;
        }
        static PAGE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        let current = PAGE.load(core::sync::atomic::Ordering::Relaxed);
        if current != 0 {
            return current;
        }
        // SAFETY: test-only fixed anonymous mapping in the low user window.
        let ptr = unsafe {
            mmap(
                PAGE_BASE as *mut c_void,
                0x1000,
                1 | 2,
                0x02 | 0x20 | 0x10_0000,
                -1,
                0,
            )
        };
        assert_ne!(ptr as isize, -1);
        PAGE.store(ptr as u64, core::sync::atomic::Ordering::Relaxed);
        ptr as u64
    }

    fn write_bytes(page: u64, offset: usize, bytes: &[u8]) {
        // SAFETY: offset stays inside the mapped scratch page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (page + offset as u64) as *mut u8,
                bytes.len(),
            );
        }
    }

    fn write_times(page: u64, offset: usize, atime: Timespec, mtime: Timespec) {
        write_bytes(page, offset, &atime.tv_sec.to_le_bytes());
        write_bytes(page, offset + 8, &atime.tv_nsec.to_le_bytes());
        write_bytes(page, offset + 16, &mtime.tv_sec.to_le_bytes());
        write_bytes(page, offset + 24, &mtime.tv_nsec.to_le_bytes());
    }

    fn nonroot() -> Credentials {
        let mut creds = Credentials::root();
        creds.uid = 1000;
        creds.euid = 1000;
        creds.suid = 1000;
        creds.gid = 1000;
        creds.egid = 1000;
        creds.sgid = 1000;
        creds.fsuid = 1000;
        creds.fsgid = 1000;
        creds.caps = CapabilitySets::empty();
        creds.caps.bounding = CapabilitySets::ALL_KNOWN;
        creds
    }

    fn setup() {
        crate::dispatch::install_kernel_hooks();
        vfs::init().unwrap();
        vfs::fd_close_all(0);
        test_support::clear();
        vfs::reset_namespaces();
        test_support::install(0, 100, TaskState::Running);
        test_support::set_current(0);
        test_support::set_credentials(0, Credentials::root());
        vfs::fd_init(0).unwrap();
        let _ = vfs::unlink("/utime-file");
    }

    fn cleanup() {
        test_support::set_credentials(0, Credentials::root());
        let _ = vfs::unlink("/utime-file");
        vfs::reset_namespaces();
        test_support::clear();
        vfs::fd_close_all(0);
        let _ = vfs::fd_init(0);
    }

    #[test]
    fn utimensat_and_futimens_enforce_permissions_and_reject_o_path() {
        let _vfs_lock = TEST_LOCK.lock();
        let _table_lock = test_support::TABLE_TEST_LOCK.lock();
        setup();
        const UTIME_NOW: i64 = (1 << 30) - 1;
        const UTIME_OMIT: i64 = (1 << 30) - 2;
        let page = scratch_page();
        let path_ptr = page;
        let empty_ptr = page + 0x040;
        let times_ptr = page + 0x080;
        write_bytes(page, 0x000, b"/utime-file\0");
        write_bytes(page, 0x040, b"\0");
        let at_fdcwd = at::FDCWD as i64 as u64;
        let at_empty_path = at::EMPTY_PATH as u64;

        let fd = vfs::open(
            "/utime-file",
            OpenFlags::CREAT | OpenFlags::RDWR,
            Mode::new(0o600),
        )
        .unwrap();
        vfs::close(fd).unwrap();
        let base = Timespec::new(10, 20);
        vfs::set_times("/utime-file", Some(base), Some(base)).unwrap();

        test_support::set_credentials(0, nonroot());
        let explicit = Timespec::new(12345, 67890);
        write_times(page, 0x080, explicit, explicit);
        assert_eq!(
            dispatch(nr::UTIMENSAT, at_fdcwd, path_ptr, times_ptr, 0, 0, 0,),
            Errno::EPERM.as_i64()
        );
        assert_eq!(vfs::stat_path("/utime-file").unwrap().mtime, base);

        let now = Timespec::new(0, UTIME_NOW);
        write_times(page, 0x080, now, now);
        assert_eq!(
            dispatch(nr::UTIMENSAT, at_fdcwd, path_ptr, times_ptr, 0, 0, 0,),
            Errno::EACCES.as_i64()
        );
        let omit = Timespec::new(0, UTIME_OMIT);
        write_times(page, 0x080, omit, omit);
        assert_eq!(
            dispatch(nr::UTIMENSAT, at_fdcwd, path_ptr, times_ptr, 0, 0, 0,),
            0
        );
        write_times(page, 0x080, now, omit);
        assert_eq!(
            dispatch(nr::UTIMENSAT, at_fdcwd, path_ptr, times_ptr, 0, 0, 0,),
            Errno::EPERM.as_i64()
        );

        test_support::set_credentials(0, Credentials::root());
        vfs::chmod("/utime-file", Mode::new(0o666)).unwrap();
        test_support::set_credentials(0, nonroot());
        write_times(page, 0x080, explicit, explicit);
        assert_eq!(
            dispatch(nr::UTIMENSAT, at_fdcwd, path_ptr, times_ptr, 0, 0, 0,),
            Errno::EPERM.as_i64()
        );
        write_times(page, 0x080, now, now);
        assert_eq!(
            dispatch(nr::UTIMENSAT, at_fdcwd, path_ptr, times_ptr, 0, 0, 0,),
            0
        );

        test_support::set_credentials(0, Credentials::root());
        vfs::chown("/utime-file", 1000, 1000).unwrap();
        vfs::chmod("/utime-file", Mode::new(0o400)).unwrap();
        test_support::set_credentials(0, nonroot());
        let owned = Timespec::new(2222, 3333);
        write_times(page, 0x080, owned, owned);
        assert_eq!(
            dispatch(nr::UTIMENSAT, at_fdcwd, path_ptr, times_ptr, 0, 0, 0,),
            0
        );
        assert_eq!(vfs::stat_path("/utime-file").unwrap().mtime, owned);

        test_support::set_credentials(0, Credentials::root());
        let opath = vfs::open("/utime-file", OpenFlags::PATH, Mode::new(0)).unwrap();
        assert_eq!(
            dispatch(nr::UTIMENSAT, opath, 0, 0, 0, 0, 0),
            Errno::EBADF.as_i64()
        );
        assert_eq!(
            dispatch(nr::UTIMENSAT, opath, empty_ptr, 0, at_empty_path, 0, 0,),
            0
        );
        vfs::close(opath).unwrap();
        let writable = vfs::open("/utime-file", OpenFlags::RDWR, Mode::new(0)).unwrap();
        test_support::set_credentials(0, nonroot());
        assert_eq!(dispatch(nr::UTIMENSAT, writable, 0, 0, 0, 0, 0), 0);
        vfs::close(writable).unwrap();
        unmap_page(page);
        cleanup();
    }
}
