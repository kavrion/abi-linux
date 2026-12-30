//! Path resolution, mount, open and readlink syscalls.

use abi_linux::ErrnoExt;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::kernel_services::fs::path::{MAX_PATH_LEN, resolve_at};
use crate::kernel_services::fs::vfs::{S_IFDIR, S_IFLNK, S_IFMT};
use abi_linux::Errno;
use abi_linux::caps::CAP_SYS_CHROOT;
use abi_linux::flags::{LINUX_O_EMPTYPATH, OpenFlags, open_flags_from_linux, open_flags_to_linux};
use abi_linux::types::at;
use kernel_core::sync::Once;
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::pty::DevPathPolicy;
use crate::kernel_services::vfs::{MagicPathResolution, NamespaceTarget};

use super::super::user::{user_cstr, user_slice_mut};

static PATH_HOOKS: Once = Once::new();

fn pop_path_component(current: &mut String, root: &str) {
    if current == root || current == "/" {
        return;
    }
    if let Some(position) = current.rfind('/') {
        if position == 0 {
            current.truncate(1);
        } else {
            current.truncate(position);
        }
    }
    if !is_inside_root(root, current) {
        *current = String::from(root);
    }
}

/// Check raw path components for symlinks on `nosymfollow` mounts.
pub(crate) fn violates_nosymfollow(raw: &str, base: &str, root: &str) -> bool {
    if !crate::kernel_services::vfs::has_nosymfollow_mount() {
        return false;
    }
    let mut current = if raw.starts_with('/') {
        String::from(root)
    } else {
        String::from(base)
    };
    if current.is_empty() {
        current = String::from("/");
    }
    for component in raw.split('/') {
        match component {
            "" | "." => continue,
            ".." => {
                pop_path_component(&mut current, root);
                continue;
            }
            _ => {}
        }
        if current == "/" {
            current = format!("/{component}");
        } else {
            current.push('/');
            current.push_str(component);
        }
        if let Ok(meta) = crate::kernel_services::vfs::lstat_path(&current)
            && meta.mode & S_IFMT == S_IFLNK
            && crate::kernel_services::vfs::mount_nosymfollow_for_path(&current)
        {
            return true;
        }
    }
    false
}

/// Decode a Linux `dirfd` argument.
///
/// glibc passes `AT_FDCWD` (-100) as a 32-bit value in a 64-bit register, so
/// the upper half is zero. Linux syscalls receive an `int`; emulate the same
/// sign extension before comparing or using the low 32 bits as an fd.
pub(crate) fn decode_dirfd(value: u64) -> i64 {
    ensure_hooks();
    i64::from(value as u32 as i32)
}

/// Resolve a user path against the current working directory and root.
///
/// With the default root `/` this keeps the historical lexical behavior, so
/// early-boot callers and host tests never need a mounted VFS. Inside a
/// `chroot` the path is anchored at the process root with
/// [`crate::kernel_services::vfs::resolve_root_path`] and the canonical global path is
/// returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinuxNamespaceMagic {
    Current,
    Pid(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinuxNamespaceKind {
    Mount,
    Uts,
}

const LINUX_PTY_MASTERS: &[&str] = &["/dev/ptmx", "/dev/pts/ptmx"];
const LINUX_PTY_SLAVES: &str = "/dev/pts/";
const LINUX_CONTROLLING_TTY: &str = "/dev/tty";
const LINUX_STDIO_ALIASES: &[(&str, u64)] =
    &[("/dev/stdin", 0), ("/dev/stdout", 1), ("/dev/stderr", 2)];
const LINUX_FD_ALIAS_PREFIX: &str = "/dev/fd/";

const LINUX_DEV_PATH_POLICY: DevPathPolicy = DevPathPolicy {
    pty_masters: LINUX_PTY_MASTERS,
    pty_slaves: Some(LINUX_PTY_SLAVES),
    controlling_tty: Some(LINUX_CONTROLLING_TTY),
    stdio_aliases: LINUX_STDIO_ALIASES,
    fd_alias_prefix: Some(LINUX_FD_ALIAS_PREFIX),
    extra_fd_alias: Some(parse_linux_proc_fd_alias),
};

fn parse_linux_proc_ns(path: &str) -> Option<(LinuxNamespaceMagic, LinuxNamespaceKind)> {
    let position = path.rfind("/proc/")?;
    let rest = &path[position + 6..];
    let mut parts = rest.split('/');
    let pid = parts.next()?;
    if parts.next()? != "ns" {
        return None;
    }
    let kind = match parts.next()? {
        "mnt" => LinuxNamespaceKind::Mount,
        "uts" => LinuxNamespaceKind::Uts,
        _ => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    let magic = if pid == "self" || pid == "thread-self" {
        LinuxNamespaceMagic::Current
    } else {
        let pid = pid.parse::<u64>().ok()?;
        if pid == 0 {
            return None;
        }
        LinuxNamespaceMagic::Pid(pid)
    };
    Some((magic, kind))
}

fn linux_magic_path(path: &str) -> Option<KernelResult<MagicPathResolution>> {
    let (magic, kind) = parse_linux_proc_ns(path)?;
    let target = match magic {
        LinuxNamespaceMagic::Current => match kind {
            LinuxNamespaceKind::Mount => {
                NamespaceTarget::Mount(crate::kernel_services::vfs::current_reference())
            }
            LinuxNamespaceKind::Uts => {
                NamespaceTarget::Uts(crate::kernel_services::process::uts::current_reference())
            }
        },
        LinuxNamespaceMagic::Pid(pid) => {
            let Some(info) = crate::kernel_services::process::process_info(pid) else {
                return Some(Err(KernelError::NotFound));
            };
            match kind {
                LinuxNamespaceKind::Mount => NamespaceTarget::Mount(
                    crate::kernel_services::vfs::reference_for_slot(info.slot),
                ),
                LinuxNamespaceKind::Uts => NamespaceTarget::Uts(
                    crate::kernel_services::process::uts::reference_for_slot(info.slot),
                ),
            }
        }
    };
    let kind_name = match kind {
        LinuxNamespaceKind::Mount => "mnt",
        LinuxNamespaceKind::Uts => "uts",
    };
    let link = format!("{kind_name}:[{}]", target.id()).into_bytes();
    Some(Ok(MagicPathResolution { target, link }))
}

fn parse_linux_proc_fd_alias(logical: &str, current_pid: u64) -> Option<u64> {
    let rest = logical.strip_prefix("/proc/")?;
    let mut parts = rest.split('/');
    let pid = parts.next()?;
    if parts.next()? != "fd" {
        return None;
    }
    let number = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let current = match pid {
        "self" | "thread-self" => true,
        _ => pid.parse::<u64>().ok()? == current_pid,
    };
    if !current || number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse::<u64>().ok()
}

pub(super) fn install_hooks() {
    crate::kernel_services::vfs::set_magic_path_hook(linux_magic_path);
    crate::kernel_services::pty::set_dev_path_policy(LINUX_DEV_PATH_POLICY);
}

pub(super) fn ensure_hooks() {
    PATH_HOOKS.call_once(install_hooks);
}

/// Return the global magic path for `/proc/self/fd/N`-style opens.
///
/// The procfs `fd` entries are ordinary symlinks whose target text is a
/// display string such as `pipe:[3]`; opening them must duplicate the live
/// descriptor instead of following that text. `resolve_root_path` therefore
/// preserves a synthetic magic path and `fd_open` performs the duplication.
fn magic_proc_fd_path(root: &str, cwd: &str, path: &str) -> Option<String> {
    ensure_hooks();
    let logical_cwd = if root == "/" {
        String::from(cwd)
    } else {
        crate::kernel_services::vfs::root_relative_global(root, cwd).ok()?
    };
    let logical = if path.starts_with('/') {
        crate::kernel_services::fs::path::normalize(path).ok()?
    } else {
        crate::kernel_services::fs::path::resolve_at(&logical_cwd, path).ok()?
    };
    let fd = crate::kernel_services::fd::parse_proc_fd_path(
        &logical,
        crate::kernel_services::process::current_pid(),
    )?;
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    if !crate::kernel_services::fd::fd_is_open(slot, fd) {
        return None;
    }
    let prefix = if root == "/" { "" } else { root };
    Some(format!("{prefix}{logical}"))
}

fn proc_fd_recorded_target(root: &str, cwd: &str, path: &str) -> Option<String> {
    ensure_hooks();
    let logical_cwd = if root == "/" {
        String::from(cwd)
    } else {
        crate::kernel_services::vfs::root_relative_global(root, cwd).ok()?
    };
    let logical = if path.starts_with('/') {
        crate::kernel_services::fs::path::normalize(path).ok()?
    } else {
        crate::kernel_services::fs::path::resolve_at(&logical_cwd, path).ok()?
    };
    let fd = crate::kernel_services::fd::parse_proc_fd_path(
        &logical,
        crate::kernel_services::process::current_pid(),
    )?;
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    crate::kernel_services::fd::fd_recorded_path(slot, fd)
        .ok()
        .flatten()
}

fn resolve_path_with(path: &str, follow_final: bool) -> KernelResult<String> {
    ensure_hooks();
    let cwd = crate::kernel_services::process::current_cwd();
    let root = crate::kernel_services::process::current_fs_root();
    if follow_final {
        if let Some(target) = proc_fd_recorded_target(root.as_str(), cwd.as_str(), path) {
            return Ok(target);
        }
        if let Some(magic) = magic_proc_fd_path(root.as_str(), cwd.as_str(), path) {
            return Ok(magic);
        }
    }
    if violates_nosymfollow(path, cwd.as_str(), root.as_str()) {
        return Err(KernelError::SymlinkLoop);
    }
    if root.as_str() == "/" {
        return resolve_at(cwd.as_str(), path);
    }
    crate::kernel_services::vfs::resolve_root_path(root.as_str(), cwd.as_str(), path, follow_final)
}

/// Resolve a user path against the current working directory.
///
/// The final symlink is followed; use the `_nofollow` variant for
/// `lstat`/`readlink`/`unlink`-style operations. Host tests exercise the
/// lexical `/` behavior through this entry point.
#[cfg(test)]
pub(crate) fn resolve_path(path: &str) -> KernelResult<String> {
    resolve_path_with(path, true)
}

/// [`resolve_path`] with the syscall error mapping.
pub(crate) fn resolve_user_path(path: &str) -> Result<String, Errno> {
    resolve_user_path_with(path, true)
}

/// Root-aware path resolution that keeps a final symlink unresolved.
pub(crate) fn resolve_user_path_nofollow(path: &str) -> Result<String, Errno> {
    resolve_user_path_with(path, false)
}

fn resolve_user_path_with(path: &str, follow_final: bool) -> Result<String, Errno> {
    resolve_path_with(path, follow_final).map_err(KernelError::as_errno)
}

/// True when `base` is `root` or a path below it.
fn is_inside_root(root: &str, base: &str) -> bool {
    if root == "/" {
        return true;
    }
    base == root || (base.starts_with(root) && base.as_bytes().get(root.len()) == Some(&b'/'))
}

/// Resolve a `*at` path against `dirfd`.
///
/// An absolute path is normalized and does not inspect `dirfd`, matching
/// Linux even when the descriptor is invalid. An empty path is `ENOENT`; the
/// `AT_EMPTY_PATH` callers handle that flag before reaching here. `AT_FDCWD`
/// resolves against the current working directory, and a real descriptor
/// requires an open directory whose recorded absolute path becomes the base
/// of the resolution. Inside a chroot the base is translated back into the
/// logical root; a descriptor opened before the chroot keeps its global base,
/// like Linux.
pub(crate) fn resolve_dirfd(dirfd: i64, path: &str) -> Result<String, Errno> {
    resolve_dirfd_with(dirfd, path, true)
}

/// [`resolve_dirfd`] that keeps a final symlink unresolved.
pub(crate) fn resolve_dirfd_nofollow(dirfd: i64, path: &str) -> Result<String, Errno> {
    resolve_dirfd_with(dirfd, path, false)
}

fn resolve_dirfd_with(dirfd: i64, path: &str, follow_final: bool) -> Result<String, Errno> {
    ensure_hooks();
    let dirfd = i64::from(dirfd as u32 as i32);
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    let root = crate::kernel_services::process::current_fs_root();
    let cwd = crate::kernel_services::process::current_cwd();
    if path.starts_with('/') {
        if violates_nosymfollow(path, root.as_str(), root.as_str()) {
            return Err(Errno::ELOOP);
        }
        if follow_final {
            if let Some(target) = proc_fd_recorded_target(root.as_str(), cwd.as_str(), path) {
                return Ok(target);
            }
            if let Some(magic) = magic_proc_fd_path(root.as_str(), cwd.as_str(), path) {
                return Ok(magic);
            }
        }
        if root.as_str() == "/" {
            return crate::kernel_services::fs::path::normalize(path)
                .map_err(KernelError::as_errno);
        }
        return crate::kernel_services::vfs::resolve_root_path(
            root.as_str(),
            cwd.as_str(),
            path,
            follow_final,
        )
        .map_err(KernelError::as_errno);
    }
    if dirfd == i64::from(at::FDCWD) {
        return resolve_user_path_with(path, follow_final);
    }
    let fd = u64::try_from(dirfd).map_err(|_| Errno::EBADF)?;
    // Threads share the descriptor table of their group leader.
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    let base = crate::kernel_services::fd::fd_dir_path(slot, fd)
        .map_err(KernelError::as_errno)?
        .ok_or(Errno::EINVAL)?;
    if violates_nosymfollow(path, &base, root.as_str()) {
        return Err(Errno::ELOOP);
    }
    if root.as_str() == "/" || !is_inside_root(root.as_str(), &base) {
        return crate::kernel_services::fs::path::resolve_at(&base, path)
            .map_err(KernelError::as_errno);
    }
    crate::kernel_services::vfs::resolve_root_path(root.as_str(), &base, path, follow_final)
        .map_err(KernelError::as_errno)
}

/// `getcwd(buf, size)`: copy the absolute cwd plus a NUL into `buf`.
///
/// The cwd is stored internally as a canonical global path including the
/// process root prefix; `getcwd` exposes it relative to the logical root so a
/// chroot sees `/` instead of the host mount path. On success returns the
/// pathname length including the terminating NUL, matching the Linux ABI
/// (glibc stores that return value in an `int` and rejects truncation).
pub(crate) fn sys_getcwd(ptr: u64, size: u64) -> i64 {
    let cwd = crate::kernel_services::process::current_cwd();
    let root = crate::kernel_services::process::current_fs_root();
    let logical = crate::kernel_services::vfs::root_relative_global(root.as_str(), cwd.as_str())
        .unwrap_or_else(|_| alloc::string::String::from("/"));
    let bytes = logical.as_bytes();
    let needed = match bytes.len().checked_add(1) {
        Some(needed) => needed,
        None => return Errno::ERANGE.as_i64(),
    };
    let Ok(size) = usize::try_from(size) else {
        return Errno::ERANGE.as_i64();
    };
    if size < needed {
        return Errno::ERANGE.as_i64();
    }
    let Some(mut buffer) = user_slice_mut(ptr, needed) else {
        return Errno::EFAULT.as_i64();
    };
    {
        let slice = buffer.as_mut_slice();
        slice[..bytes.len()].copy_from_slice(bytes);
        slice[bytes.len()] = 0;
    }
    if let Err(error) = buffer.commit() {
        return error.as_errno().as_i64();
    }
    i64::try_from(needed).unwrap_or(i64::MAX)
}

/// `chdir(path)`: resolve against the cwd, require a directory and store it.
pub(crate) fn sys_chdir(ptr: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::stat_path(&absolute) {
        Ok(metadata) if metadata.mode & S_IFMT == S_IFDIR => {}
        Ok(_) => return Errno::ENOTDIR.as_i64(),
        Err(error) => return error.as_errno().as_i64(),
    }
    match crate::kernel_services::process::set_current_cwd(&absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `chroot(path)`: set the logical filesystem root and cwd of the process.
///
/// The path is resolved inside the current root, so a chroot can never climb
/// out of the existing one. The final component is followed and must be a
/// directory. The canonical global path is stored as the new root and the cwd
/// moves to it, so relative lookups start at the new `/`. Missing paths are
/// `ENOENT`, non-directories `ENOTDIR` and a process table that cannot store
/// the value reports `EPERM`.
pub(crate) fn sys_chroot(ptr: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if !crate::kernel_services::process::current_credentials_or_root()
        .has_cap_effective(CAP_SYS_CHROOT)
    {
        return Errno::EPERM.as_i64();
    }
    let root = crate::kernel_services::process::current_fs_root();
    let cwd = crate::kernel_services::process::current_cwd();
    let absolute = match crate::kernel_services::vfs::resolve_root_path(
        root.as_str(),
        cwd.as_str(),
        &path,
        true,
    ) {
        Ok(path) => path,
        Err(KernelError::PermissionDenied) => return Errno::EPERM.as_i64(),
        Err(error) => return error.as_errno().as_i64(),
    };
    match crate::kernel_services::vfs::stat_path(&absolute) {
        Ok(metadata) if metadata.mode & S_IFMT == S_IFDIR => {}
        Ok(_) => return Errno::ENOTDIR.as_i64(),
        Err(error) => return error.as_errno().as_i64(),
    }
    if absolute.len() > crate::kernel_services::process::CWD_MAX {
        return Errno::ENAMETOOLONG.as_i64();
    }
    if let Err(error) = crate::kernel_services::process::set_current_fs_root(&absolute) {
        return match error {
            KernelError::WouldBlock => Errno::EPERM.as_i64(),
            other => other.as_errno().as_i64(),
        };
    }
    if let Err(error) = crate::kernel_services::process::set_current_cwd(&absolute) {
        return match error {
            KernelError::WouldBlock => Errno::EPERM.as_i64(),
            other => other.as_errno().as_i64(),
        };
    }
    0
}

/// `pivot_root(new_root, put_old)`: change the root to `new_root`.
///
/// The kernel models process roots as global path prefixes over a per-process
/// mount namespace. Both arguments are resolved inside the current logical
/// root, must be directories, `put_old` must lie at or below `new_root`, and
/// `new_root` must have a mount covering it. The process root and cwd move to
/// `new_root`, matching the observable effect needed by service namespace
/// setup. The old root mount is not re-attached at `put_old` in this model.
pub(crate) fn sys_pivot_root(new_root_ptr: u64, put_old_ptr: u64) -> i64 {
    let new_root_arg = match user_cstr(new_root_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let put_old_arg = match user_cstr(put_old_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(error) = crate::kernel_services::vfs::permissions::require_sys_admin() {
        return error.as_errno().as_i64();
    }
    let root = crate::kernel_services::process::current_fs_root();
    let cwd = crate::kernel_services::process::current_cwd();
    let new_root = match crate::kernel_services::vfs::resolve_root_path(
        root.as_str(),
        cwd.as_str(),
        &new_root_arg,
        true,
    ) {
        Ok(path) => path,
        Err(error) => return error.as_errno().as_i64(),
    };
    let put_old = match crate::kernel_services::vfs::resolve_root_path(
        root.as_str(),
        cwd.as_str(),
        &put_old_arg,
        true,
    ) {
        Ok(path) => path,
        Err(error) => return error.as_errno().as_i64(),
    };
    for path in [new_root.as_str(), put_old.as_str()] {
        match crate::kernel_services::vfs::stat_path(path) {
            Ok(metadata) if metadata.mode & S_IFMT == S_IFDIR => {}
            Ok(_) => return Errno::ENOTDIR.as_i64(),
            Err(error) => return error.as_errno().as_i64(),
        }
    }
    if put_old != new_root && !is_inside_root(&new_root, &put_old) {
        return Errno::EINVAL.as_i64();
    }
    if new_root == root.as_str() {
        return Errno::EINVAL.as_i64();
    }
    if new_root.len() > crate::kernel_services::process::CWD_MAX {
        return Errno::ENAMETOOLONG.as_i64();
    }
    if let Err(error) = crate::kernel_services::process::set_current_fs_root(&new_root) {
        return error.as_errno().as_i64();
    }
    if let Err(error) = crate::kernel_services::process::set_current_cwd(&new_root) {
        return error.as_errno().as_i64();
    }
    0
}

/// `unlink(path)`: remove a file, resolving relative paths against the cwd.
///
/// On the overlay demo a lower-only file becomes a whiteout in the upper
/// layer, so subsequent lookups return `ENOENT`.
pub(crate) fn sys_unlink(ptr: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path_nofollow(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::vfs::unlink(&absolute) {
        Ok(()) => {
            crate::kernel_services::net::forget_unix_path(&path);
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `unlinkat(dirfd, path, flags)`: `AT_REMOVEDIR` selects `rmdir`.
///
/// Resolution is shared through [`resolve_dirfd`]. Any flag other than
/// `AT_REMOVEDIR` returns `EINVAL`.
pub(crate) fn sys_unlinkat(dirfd: u64, ptr: u64, flags: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let removedir = at::REMOVEDIR as u32;
    if flags & !removedir != 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(dirfd, &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let result = if flags & removedir != 0 {
        crate::kernel_services::vfs::rmdir(&absolute)
    } else {
        crate::kernel_services::vfs::unlink(&absolute)
    };
    match result {
        Ok(()) => {
            if flags & removedir == 0 {
                crate::kernel_services::net::forget_unix_path(&path);
            }
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Resolve the path of `readlink`/`readlinkat` and return the link payload.
///
/// Resolution is shared through [`resolve_dirfd`], so a real directory
/// descriptor resolves relative names against its recorded path.
pub(crate) fn readlink_at(dirfd: i64, path: &str) -> KernelResult<Vec<u8>> {
    let dirfd = i64::from(dirfd as u32 as i32);
    // Linux allows readlinkat(fd, "", ...) to read the target of an O_PATH
    // descriptor referring to a symlink; systemd-tmpfiles relies on it after
    // opening a link with O_PATH|O_NOFOLLOW.
    if path.is_empty() {
        if dirfd == i64::from(at::FDCWD) || dirfd < 0 {
            return Err(KernelError::NotFound);
        }
        let fd = u64::try_from(dirfd).map_err(|_| KernelError::BadHandle)?;
        let slot = crate::kernel_services::process::current_resource_slot()
            .or_else(crate::kernel_services::process::current_index)
            .unwrap_or(0);
        let inode = crate::kernel_services::vfs::fd_inode(slot, fd)?;
        return crate::kernel_services::vfs::readlink_inode(inode.as_ref());
    }
    let absolute = resolve_dirfd_nofollow(dirfd, path).map_err(KernelError::from)?;
    crate::kernel_services::vfs::readlink(&absolute)
}

/// `readlink(path, buf, bufsize)`: copy a symlink target without a NUL.
///
/// `bufsize == 0` is `EINVAL`. The returned byte count is the number of target
/// bytes copied, capped at `bufsize`; no terminating NUL is written.
pub(crate) fn sys_readlink(ptr: u64, buf: u64, bufsize: u64) -> i64 {
    sys_readlinkat(at::FDCWD as i64 as u64, ptr, buf, bufsize)
}

/// `readlinkat(dirfd, path, buf, bufsize)`.
pub(crate) fn sys_readlinkat(dirfd: u64, ptr: u64, buf: u64, bufsize: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    let Ok(bufsize) = usize::try_from(bufsize) else {
        return Errno::EINVAL.as_i64();
    };
    if bufsize == 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let target = match readlink_at(dirfd, &path) {
        Ok(target) => target,
        Err(error) => return error.as_errno().as_i64(),
    };
    let count = target.len().min(bufsize);
    if count == 0 {
        return 0;
    }
    let Some(mut buffer) = user_slice_mut(buf, count) else {
        return Errno::EFAULT.as_i64();
    };
    buffer.as_mut_slice().copy_from_slice(&target[..count]);
    if let Err(error) = buffer.commit() {
        return error.as_errno().as_i64();
    }
    match i64::try_from(count) {
        Ok(count) => count,
        Err(_) => Errno::EOVERFLOW.as_i64(),
    }
}

/// `creat(path, mode)`: create or truncate a write-only file.
///
/// Linux implements `creat` as `open(path, O_CREAT|O_WRONLY|O_TRUNC, mode)`;
/// routing through [`sys_openat`] applies the same validation and umask.
pub(crate) fn sys_creat(ptr: u64, mode: u64) -> i64 {
    let flags = OpenFlags::CREAT | OpenFlags::WRONLY | OpenFlags::TRUNC;
    sys_openat(
        at::FDCWD as i64,
        ptr,
        u64::from(open_flags_to_linux(flags)),
        mode,
    )
}

/// `openat(dirfd, path, flags, mode)`.
///
/// Absolute paths ignore `dirfd`, `AT_FDCWD` resolves against the cwd and a
/// real directory descriptor resolves relative names against its recorded
/// path. Flags and the access mode are validated before the path is copied.
/// The mode is masked by the process umask before reaching the VFS.
pub(crate) fn sys_openat(dirfd: i64, ptr: u64, flags: u64, mode: u64) -> i64 {
    let dirfd = i64::from(dirfd as u32 as i32);
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(mode) = u32::try_from(mode) else {
        return Errno::EINVAL.as_i64();
    };
    let mode = super::masked_mode(mode);
    let empty_path_allowed = flags & LINUX_O_EMPTYPATH != 0;
    let flags = match open_flags_from_linux(flags & !LINUX_O_EMPTYPATH) {
        Some(flags) => flags,
        None => return Errno::EINVAL.as_i64(),
    };
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() {
        if !empty_path_allowed {
            return Errno::ENOENT.as_i64();
        }
        if flags.contains(OpenFlags::CREAT) || flags.contains(OpenFlags::TMPFILE) {
            return Errno::ENOENT.as_i64();
        }
        let Ok(fd) = u64::try_from(dirfd) else {
            return Errno::EBADF.as_i64();
        };
        let slot = crate::kernel_services::process::current_resource_slot()
            .or_else(crate::kernel_services::process::current_index)
            .unwrap_or(0);
        return match crate::kernel_services::fd::fd_reopen(slot, fd, flags, mode) {
            Ok(new_fd) => i64::try_from(new_fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let resolved = if flags.contains(OpenFlags::NOFOLLOW) {
        resolve_dirfd_nofollow(dirfd, &path)
    } else {
        resolve_dirfd(dirfd, &path)
    };
    let absolute = match resolved {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    // O_NOFOLLOW and nodev enforcement happen atomically inside the VFS walk
    // and open path; no lstat precheck is performed here.
    match crate::kernel_services::vfs::open(&absolute, flags, mode) {
        Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_services::process::Credentials;
    use crate::kernel_services::process::test_support::{self, TABLE_TEST_LOCK};
    use crate::kernel_services::vfs::{self, TEST_LOCK};
    use kernel_core::task::TaskState;

    #[test]
    fn linux_magic_parser_recognizes_namespace_paths() {
        assert_eq!(
            parse_linux_proc_ns("/proc/self/ns/mnt"),
            Some((LinuxNamespaceMagic::Current, LinuxNamespaceKind::Mount))
        );
        assert_eq!(
            parse_linux_proc_ns("/mnt/proc/thread-self/ns/uts"),
            Some((LinuxNamespaceMagic::Current, LinuxNamespaceKind::Uts))
        );
        assert_eq!(
            parse_linux_proc_ns("/proc/101/ns/mnt"),
            Some((LinuxNamespaceMagic::Pid(101), LinuxNamespaceKind::Mount))
        );
        assert_eq!(parse_linux_proc_ns("/proc/0/ns/mnt"), None);
        assert_eq!(parse_linux_proc_ns("/proc/self/ns/net"), None);
        assert_eq!(parse_linux_proc_ns("/proc/self/ns/mnt/extra"), None);
        assert_eq!(parse_linux_proc_ns("/proc/self/fd/3"), None);
    }

    #[test]
    fn linux_proc_fd_alias_parser_handles_current_process() {
        assert_eq!(parse_linux_proc_fd_alias("/proc/self/fd/3", 100), Some(3));
        assert_eq!(
            parse_linux_proc_fd_alias("/proc/thread-self/fd/4", 100),
            Some(4)
        );
        assert_eq!(parse_linux_proc_fd_alias("/proc/100/fd/5", 100), Some(5));
        assert_eq!(parse_linux_proc_fd_alias("/proc/101/fd/5", 100), None);
        assert_eq!(parse_linux_proc_fd_alias("/proc/self/fd/x", 100), None);
        assert_eq!(parse_linux_proc_fd_alias("/proc/self/fd/", 100), None);
        assert_eq!(parse_linux_proc_fd_alias("/proc/self/fd/1/2", 100), None);
        assert_eq!(parse_linux_proc_fd_alias("/dev/fd/1", 100), None);
    }

    #[test]
    fn linux_dev_policy_installs_path_aliases() {
        let _lock = TEST_LOCK.lock();
        install_hooks();
        assert_eq!(
            crate::kernel_services::pty::classify_path("/dev/ptmx"),
            Some(crate::kernel_services::pty::PtyPath::Master)
        );
        assert_eq!(
            crate::kernel_services::pty::classify_path("/dev/pts/ptmx"),
            Some(crate::kernel_services::pty::PtyPath::Master)
        );
        assert_eq!(
            crate::kernel_services::pty::classify_path("/dev/pts/12"),
            Some(crate::kernel_services::pty::PtyPath::Slave(12))
        );
        assert_eq!(
            crate::kernel_services::pty::parse_fd_alias("/dev/stdin", 100),
            Some(0)
        );
        assert_eq!(
            crate::kernel_services::pty::parse_fd_alias("/dev/fd/7", 100),
            Some(7)
        );
        assert_eq!(
            crate::kernel_services::pty::parse_fd_alias("/proc/self/fd/8", 100),
            Some(8)
        );
        assert!(crate::kernel_services::pty::is_controlling_tty("/dev/tty"));
    }

    #[test]
    fn installed_magic_hook_resolves_and_formats_namespace_entries() {
        let _lock = TEST_LOCK.lock();
        let _table = TABLE_TEST_LOCK.lock();
        install_hooks();
        vfs::init().unwrap();
        vfs::fd_close_all(0);
        test_support::clear();
        vfs::reset_namespaces();
        crate::kernel_services::process::uts::reset_namespaces();
        test_support::install(0, 100, TaskState::Running);
        test_support::install(1, 101, TaskState::Running);
        test_support::set_credentials(0, Credentials::root());
        test_support::set_current(0);
        vfs::fd_init(0).unwrap();

        let mnt = vfs::readlink("/proc/101/ns/mnt").unwrap();
        assert!(mnt.starts_with(b"mnt:["));
        let uts = vfs::readlink("/proc/self/ns/uts").unwrap();
        assert!(uts.starts_with(b"uts:["));
        let meta = vfs::stat_path("/proc/self/ns/mnt").unwrap();
        assert_eq!(
            meta.mode & crate::kernel_services::fs::vfs::S_IFMT,
            crate::kernel_services::fs::vfs::S_IFLNK
        );
        assert_eq!(
            meta.size,
            vfs::readlink("/proc/self/ns/mnt").unwrap().len() as u64
        );
        match vfs::namespace_magic_ref("/proc/99999/ns/mnt") {
            Some(Err(error)) => assert_eq!(error, KernelError::NotFound),
            _ => panic!("missing pid must report NotFound"),
        }
        assert!(vfs::namespace_magic_ref("/proc/self/fd/3").is_none());
        assert_eq!(
            magic_proc_fd_path("/", "/", "/dev/stdin"),
            Some(String::from("/dev/stdin"))
        );
        assert_eq!(
            magic_proc_fd_path("/", "/", "/proc/self/fd/0"),
            Some(String::from("/proc/self/fd/0"))
        );
        assert_eq!(
            magic_proc_fd_path("/", "/", "/proc/thread-self/fd/0"),
            Some(String::from("/proc/thread-self/fd/0"))
        );
        let current_pid = crate::kernel_services::process::current_pid();
        let pid_path = format!("/proc/{current_pid}/fd/0");
        assert_eq!(magic_proc_fd_path("/", "/", &pid_path), Some(pid_path));
        assert_eq!(magic_proc_fd_path("/", "/", "/proc/self/fd/99"), None);

        vfs::reset_namespaces();
        crate::kernel_services::process::uts::reset_namespaces();
        test_support::clear();
        vfs::fd_close_all(0);
        let _ = vfs::fd_init(0);
    }
}
