//! Classic mount/unmount syscalls and Linux mount-flag decoding.
//!
//! `mount(2)`, `umount2(2)` and `mount_setattr(2)` receive Linux flag words
//! (`MS_*`, `MNT_*`, `MOUNT_ATTR_*`). This module validates and translates
//! those Linux UAPI values into the neutral `MountRequest`/`UmountRequest`
//! operations, `MountFlags` bits and `kavrion_abi::mount` attribute masks used
//! by `kernel-services`.

use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::types::Mode;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::console::Console;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::fd::{FsContextHook, FsContextOption, FsContextSupport};
use crate::kernel_services::fs::mount::{MountFlags, MountPropagation};
use crate::kernel_services::fs::path::MAX_PATH_LEN;
use crate::kernel_services::fs::vfs::FileSystem;
use crate::kernel_services::fs::vfs::{S_IFBLK, S_IFCHR, S_IFMT, S_IFSOCK, Vfs};
use crate::kernel_services::fs::{
    Cgroup2Fs, CpioEntrySpec, CpioFs, DevFs, DevPtsFs, OverlayFs, ProcFs, SysFs, Tmpfs,
    TmpfsMountOptions,
};
use crate::kernel_services::vfs::{self, MountRequest, UmountRequest, permissions};

use super::super::user::user_cstr;
use super::path::{resolve_user_path, resolve_user_path_nofollow};

const MAX_MOUNT_DATA: usize = 4096;

/// Resolve a mount source/target path, expanding `/proc/self/fd/N` magic
/// links to the descriptor's recorded pathname (Linux bind-mounts over a
/// pinned file descriptor this way, for example systemd's machine-id setup).
fn resolve_mount_path(path: &str) -> Result<String, Errno> {
    let resolved = resolve_user_path(path)?;
    let root = crate::kernel_services::process::current_fs_root();
    let logical = crate::kernel_services::vfs::root_relative_global(root.as_str(), &resolved)
        .unwrap_or_else(|_| resolved.clone());
    if let Some(target_fd) = crate::kernel_services::fd::parse_proc_fd_path(
        &logical,
        crate::kernel_services::process::current_pid(),
    ) {
        let slot = crate::kernel_services::process::current_resource_slot()
            .or_else(crate::kernel_services::process::current_index)
            .unwrap_or(0);
        if !crate::kernel_services::fd::fd_is_open(slot, target_fd) {
            return Err(Errno::EBADF);
        }
        return match crate::kernel_services::fd::fd_recorded_path(slot, target_fd) {
            Ok(Some(recorded)) => Ok(recorded),
            Ok(None) => Err(Errno::ENOENT),
            Err(error) => Err(error.as_errno()),
        };
    }
    Ok(resolved)
}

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
    let target = match resolve_mount_path(&target) {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    let source = if flags & (MS_BIND | MS_MOVE) != 0 && !source.is_empty() {
        match resolve_mount_path(&source) {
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
    let data = if fstype.as_deref() == Some("tmpfs")
        && !data
            .split(',')
            .any(|token| token.trim_start().starts_with("mode="))
    {
        if data.is_empty() {
            String::from("mode=1777")
        } else {
            format!("mode=1777,{data}")
        }
    } else {
        data
    };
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

/// Visible target of the most recently mounted Linux cgroup v2 hierarchy.
static CGROUP_MOUNT_TARGET: SpinLock<Option<String>> = SpinLock::new(None);

#[derive(Debug)]
struct LinuxOverlayOptions {
    lower: String,
    upper: String,
    work: String,
}

/// Translate Linux tmpfs textual mount data into typed neutral options.
fn parse_linux_tmpfs_options(data: &str) -> KernelResult<TmpfsMountOptions> {
    let mut options = TmpfsMountOptions::default();
    for raw in data.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        let Some((key, value)) = token.split_once('=') else {
            if matches!(token, "mode" | "size" | "uid" | "gid" | "nr_inodes") {
                return Err(KernelError::InvalidArgument);
            }
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "mode" => options.mode = Some(parse_octal_mode(value)?),
            "size" => {
                if let Some(percent) = value.strip_suffix('%') {
                    options.size = None;
                    options.size_percent = Some(parse_percent(percent)?);
                } else {
                    options.size_percent = None;
                    options.size = Some(parse_size(value)?);
                }
            }
            "uid" => options.uid = Some(parse_decimal_u32(value)?),
            "gid" => options.gid = Some(parse_decimal_u32(value)?),
            "nr_inodes" => options.nr_inodes = Some(parse_positive_count(value)?),
            _ => {}
        }
    }
    Ok(options)
}

fn parse_octal_mode(value: &str) -> KernelResult<Mode> {
    if value.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mut mode: u32 = 0;
    for byte in value.bytes() {
        if !(b'0'..=b'7').contains(&byte) {
            return Err(KernelError::InvalidArgument);
        }
        mode = mode
            .checked_mul(8)
            .and_then(|current| current.checked_add(u32::from(byte - b'0')))
            .ok_or(KernelError::InvalidArgument)?;
        if mode > 0o7777 {
            return Err(KernelError::InvalidArgument);
        }
    }
    Ok(Mode::new(mode))
}

fn parse_size(value: &str) -> KernelResult<u64> {
    if value.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let bytes = value.as_bytes();
    let (digits, multiplier) = match bytes[bytes.len() - 1] {
        b'K' | b'k' => (&value[..value.len() - 1], 1024u64),
        b'M' | b'm' => (&value[..value.len() - 1], 1024u64 * 1024),
        b'G' | b'g' => (&value[..value.len() - 1], 1024u64 * 1024 * 1024),
        _ => (value, 1u64),
    };
    let amount = parse_decimal_u64(digits)?;
    amount
        .checked_mul(multiplier)
        .ok_or(KernelError::InvalidArgument)
}

fn parse_decimal_u64(value: &str) -> KernelResult<u64> {
    if value.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mut amount: u64 = 0;
    for byte in value.bytes() {
        if !byte.is_ascii_digit() {
            return Err(KernelError::InvalidArgument);
        }
        amount = amount
            .checked_mul(10)
            .and_then(|current| current.checked_add(u64::from(byte - b'0')))
            .ok_or(KernelError::InvalidArgument)?;
    }
    Ok(amount)
}

fn parse_decimal_u32(value: &str) -> KernelResult<u32> {
    u32::try_from(parse_decimal_u64(value)?).map_err(|_| KernelError::InvalidArgument)
}

fn parse_percent(value: &str) -> KernelResult<u8> {
    let amount = parse_decimal_u64(value)?;
    if !(1..=100).contains(&amount) {
        return Err(KernelError::InvalidArgument);
    }
    u8::try_from(amount).map_err(|_| KernelError::InvalidArgument)
}

fn parse_positive_count(value: &str) -> KernelResult<u64> {
    let amount = parse_size(value)?;
    if amount == 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(amount)
}

fn parse_linux_overlay_options(data: &str) -> KernelResult<LinuxOverlayOptions> {
    let mut lower = None;
    let mut upper = None;
    let mut work = None;
    for item in data.split(',') {
        if item.is_empty() {
            continue;
        }
        let (key, value) = item.split_once('=').ok_or(KernelError::InvalidArgument)?;
        if value.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        match key {
            "lowerdir" => {
                if value.contains(':') {
                    return Err(KernelError::NotSupported);
                }
                lower = Some(String::from(value));
            }
            "upperdir" => upper = Some(String::from(value)),
            "workdir" => work = Some(String::from(value)),
            _ => return Err(KernelError::NotSupported),
        }
    }
    Ok(LinuxOverlayOptions {
        lower: lower.ok_or(KernelError::InvalidArgument)?,
        upper: upper.ok_or(KernelError::InvalidArgument)?,
        work: work.ok_or(KernelError::InvalidArgument)?,
    })
}

fn is_linux_tmpfs_option(key: &str) -> bool {
    matches!(
        key,
        "source"
            | "size"
            | "nr_blocks"
            | "nr_inodes"
            | "mode"
            | "uid"
            | "gid"
            | "mpol"
            | "huge"
            | "inode64"
            | "inode32"
            | "noswap"
            | "ro"
            | "rw"
            | "relatime"
            | "noatime"
            | "nodiratime"
            | "strictatime"
            | "lazytime"
            | "nosuid"
            | "suid"
            | "nodev"
            | "dev"
            | "noexec"
            | "exec"
            | "nosymfollow"
            | "sync"
            | "dirsync"
            | "mand"
            | "silent"
            | "loud"
            | "quota"
            | "usrquota"
            | "grpquota"
            | "usrquota_works"
            | "casefold"
            | "xattr"
            | "user_xattr"
    )
}

fn apply_linux_flag_option(flags: &mut MountFlags, key: &str) {
    match key {
        "ro" => *flags |= MountFlags::RDONLY,
        "rw" => *flags = flags.without(MountFlags::RDONLY),
        "nosuid" => *flags |= MountFlags::NOSUID,
        "suid" => *flags = flags.without(MountFlags::NOSUID),
        "nodev" => *flags |= MountFlags::NODEV,
        "dev" => *flags = flags.without(MountFlags::NODEV),
        "noexec" => *flags |= MountFlags::NOEXEC,
        "exec" => *flags = flags.without(MountFlags::NOEXEC),
        "noatime" => {
            *flags = flags
                .without(MountFlags::RELATIME)
                .without(MountFlags::NOATIME);
            *flags |= MountFlags::NOATIME;
        }
        "nodiratime" => *flags |= MountFlags::NODIRATIME,
        "relatime" => {
            *flags = flags
                .without(MountFlags::NOATIME)
                .without(MountFlags::NODIRATIME);
            *flags |= MountFlags::RELATIME;
        }
        "strictatime" => {
            *flags = flags
                .without(MountFlags::RELATIME)
                .without(MountFlags::NOATIME)
                .without(MountFlags::NODIRATIME);
        }
        "sync" => *flags |= MountFlags::SYNCHRONOUS,
        "mand" => *flags |= MountFlags::MANDLOCK,
        _ => {}
    }
}

fn linux_tmpfs_option(
    option: FsContextOption<'_>,
    options: &mut TmpfsMountOptions,
    flags: &mut MountFlags,
) -> KernelResult<()> {
    match option {
        FsContextOption::Flag(key) => {
            if key.is_empty() || !is_linux_tmpfs_option(key) {
                return Err(KernelError::InvalidArgument);
            }
            apply_linux_flag_option(flags, key);
            Ok(())
        }
        FsContextOption::String(key, value) => {
            if key.is_empty() || !is_linux_tmpfs_option(key) {
                return Err(KernelError::InvalidArgument);
            }
            match key {
                "mode" => options.mode = Some(parse_octal_mode(value)?),
                "size" => {
                    if let Some(percent) = value.strip_suffix('%') {
                        options.size = None;
                        options.size_percent = Some(parse_percent(percent)?);
                    } else {
                        options.size_percent = None;
                        options.size = Some(parse_size(value)?);
                    }
                }
                "uid" => options.uid = Some(parse_decimal_u32(value)?),
                "gid" => options.gid = Some(parse_decimal_u32(value)?),
                "nr_inodes" => options.nr_inodes = Some(parse_positive_count(value)?),
                _ => {}
            }
            Ok(())
        }
        FsContextOption::Binary(key) | FsContextOption::Path(key, _) | FsContextOption::Fd(key) => {
            if key.is_empty() || !is_linux_tmpfs_option(key) {
                return Err(KernelError::InvalidArgument);
            }
            Ok(())
        }
    }
}

fn linux_fs_context_apply_flag(key: &str, flags: &mut MountFlags) -> KernelResult<()> {
    if key.is_empty() || !is_proc_option(key) {
        return Err(KernelError::InvalidArgument);
    }
    apply_linux_flag_option(flags, key);
    Ok(())
}

fn linux_fs_context_mount_name(fstype: &str) -> Option<&'static str> {
    match fstype {
        "proc" => Some("proc"),
        "sysfs" => Some("sysfs"),
        _ => None,
    }
}

fn create_file(vfs: &Vfs, path: &str, mode: u32, contents: &[u8]) -> KernelResult<()> {
    let inode = vfs.create(path, Mode::new(mode))?;
    if !contents.is_empty() {
        inode.write(0, contents)?;
    }
    Ok(())
}

fn linux_root_layout(vfs: &mut Vfs) -> KernelResult<()> {
    for directory in [
        "/etc", "/tmp", "/run", "/bin", "/overlay", "/persist", "/usr", "/lib", "/lib64", "/host",
    ] {
        vfs.mkdir(directory, Mode::new(0o755))?;
    }
    vfs.mkdir("/dev", Mode::new(0o755))?;
    vfs.mount_fs("/dev", &DevFs::new(), "devtmpfs", MountFlags::empty())?;
    vfs.mkdir("/mnt", Mode::new(0o555))?;
    create_file(vfs, "/hello.txt", 0o644, b"hello from tmpfs\n")?;
    create_file(vfs, "/motd", 0o644, b"welcome to kavrion\n")?;
    for directory in ["/sys", "/sys/fs", "/sys/fs/cgroup"] {
        vfs.mkdir(directory, Mode::new(0o755))?;
    }
    vfs.mkdir("/proc", Mode::new(0o555))?;
    const APPLETS: [&str; 36] = [
        "busybox", "ls", "cat", "sh", "pwd", "true", "false", "mkdir", "rmdir", "rm", "mv", "cp",
        "ln", "sleep", "mount", "umount", "ps", "kill", "grep", "sed", "wc", "head", "tail",
        "sort", "uniq", "env", "id", "df", "du", "find", "tar", "chmod", "chown", "readlink",
        "stat", "touch",
    ];
    for name in APPLETS {
        create_bootstrap_file(vfs, &format!("/bin/{name}"), 0o755)?;
    }
    create_bootstrap_file(vfs, "/bin/echo", 0o755)?;
    match setup_linux_cpio(vfs) {
        Ok(()) => crate::kernel_services::console::EARLY_CONSOLE.write_str("kernel: cpio ok\n"),
        Err(_) => crate::kernel_services::console::EARLY_CONSOLE.write_str("kernel: cpio error\n"),
    }
    match setup_linux_overlay(vfs) {
        Ok(()) => crate::kernel_services::console::EARLY_CONSOLE.write_str("kernel: overlay ok\n"),
        Err(_) => {
            crate::kernel_services::console::EARLY_CONSOLE.write_str("kernel: overlay error\n")
        }
    }
    Ok(())
}

fn setup_linux_cpio(vfs: &mut Vfs) -> KernelResult<()> {
    let bytes = crate::kernel_services::init::initramfs().ok_or(KernelError::NotFound)?;
    let archive = crate::kernel_services::libs::cpio::CpioArchive::parse(bytes)
        .map_err(|_| KernelError::Corrupted)?;
    let mut entries = Vec::with_capacity(archive.len());
    for entry in archive.entries() {
        entries.push(CpioEntrySpec {
            name: entry.name,
            mode: entry.mode,
            data: entry.data,
        });
    }
    for (target, prefix) in [("/usr", "usr"), ("/lib", "lib"), ("/lib64", "lib64")] {
        let filesystem = CpioFs::new(prefix, &entries)?;
        vfs.mount_fs(target, &filesystem, "initramfs", MountFlags::RDONLY)?;
    }
    Ok(())
}

fn setup_linux_overlay(vfs: &mut Vfs) -> KernelResult<()> {
    let lower_fs = Tmpfs::new();
    let upper_fs = Tmpfs::new();
    let work_fs = Tmpfs::new();
    let lower = lower_fs.root();
    let upper = upper_fs.root();
    let work = work_fs.root();
    let hello = lower.create("hello.txt", Mode::new(0o644))?;
    hello.write(0, b"hello from overlay\n")?;
    let dir = lower.mkdir("dir", Mode::new(0o755))?;
    let a = dir.create("a", Mode::new(0o644))?;
    a.write(0, b"a\n")?;
    let overlay = OverlayFs::new(lower, upper, work)?;
    vfs.mount_fs("/overlay", &overlay, "overlay", MountFlags::empty())
}

fn create_bootstrap_file(vfs: &mut Vfs, path: &str, mode: u32) -> KernelResult<()> {
    let inode = vfs.create(path, Mode::new(mode))?;
    let _ = inode.write(0, &[])?;
    Ok(())
}

fn linux_virtual_mount(
    target: &str,
    source: &str,
    fstype: &str,
    mount_flags: MountFlags,
    data: &str,
) -> KernelResult<bool> {
    match fstype {
        "tmpfs" => {
            let options = parse_linux_tmpfs_options(data)?;
            let filesystem = Tmpfs::with_options(options);
            vfs::mount_filesystem(target, source, &filesystem, mount_flags, "")?;
            Ok(true)
        }
        "devtmpfs" => {
            vfs::mount_filesystem(target, source, &DevFs::new(), mount_flags, "")?;
            Ok(true)
        }
        "overlay" => {
            let options = parse_linux_overlay_options(data)?;
            let lower = vfs::inode_at(&options.lower)?;
            let upper = vfs::inode_at(&options.upper)?;
            let work = vfs::inode_at(&options.work)?;
            let overlay = OverlayFs::new(lower, upper, work)?;
            vfs::mount_filesystem(target, source, &overlay, mount_flags, "")?;
            Ok(true)
        }
        "proc" => {
            crate::kernel_services::proc_backend::install();
            vfs::mount_filesystem(target, source, &ProcFs::new(), mount_flags, data)?;
            Ok(true)
        }
        "sysfs" => {
            vfs::mount_filesystem(target, source, &SysFs::new(), mount_flags, data)?;
            Ok(true)
        }
        "devpts" => {
            vfs::mount_filesystem(
                target,
                source,
                &DevPtsFs::new(),
                mount_flags | MountFlags::NOSUID | MountFlags::NOEXEC,
                data,
            )?;
            Ok(true)
        }
        "cgroup2" => {
            crate::kernel_services::fs::cgroup2::set_process_hooks(
                crate::kernel_services::process::current_pid,
                |pid| {
                    pid == 1
                        || crate::kernel_services::process::process_info(pid).is_some_and(|info| {
                            !matches!(info.state, TaskState::Zombie | TaskState::Dead)
                        })
                },
            );
            let result = vfs::mount_filesystem(
                target,
                source,
                &Cgroup2Fs::new(),
                mount_flags | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
                data,
            );
            if result.is_ok() {
                *CGROUP_MOUNT_TARGET.lock() = Some(String::from(target));
                crate::kernel_services::fs::cgroup2::set_event_hook(cgroup_event_hook);
                crate::kernel_services::fs::cgroup2::set_pid_cgroup_hook(
                    crate::kernel_services::proc_backend::set_process_cgroup,
                );
            }
            result.map(|()| true)
        }
        _ => Ok(false),
    }
}

fn cgroup_event_hook(event: &crate::kernel_services::fs::cgroup2::CgroupEvent<'_>) {
    if matches!(
        event.kind,
        crate::kernel_services::fs::cgroup2::CgroupEventKind::Removed
    ) {
        return;
    }
    if !crate::kernel_services::fd::has_active_watches() {
        return;
    }
    let Some(base) = CGROUP_MOUNT_TARGET.lock().clone() else {
        return;
    };
    let dir = if event.path == "/" || event.path.is_empty() {
        base
    } else {
        format!("{base}{}", event.path)
    };
    let events_path = if dir == "/" {
        String::from("/cgroup.events")
    } else {
        format!("{dir}/cgroup.events")
    };
    crate::kernel_services::vfs::queue_pending_notify_path(events_path);
}

fn linux_unmount_cleanup(target: &str, detach: bool) {
    let Ok(target) = crate::kernel_services::fs::path::normalize(target) else {
        return;
    };
    let mut slot = CGROUP_MOUNT_TARGET.lock();
    let covered = match slot.as_deref() {
        Some(current) => {
            current == target
                || (detach && crate::kernel_services::fs::mount::path_covers(&target, current))
        }
        None => false,
    };
    if covered {
        *slot = None;
        crate::kernel_services::fs::cgroup2::clear_pid_cgroup_hook();
        crate::kernel_services::proc_backend::clear_process_cgroups();
    }
}

fn linux_capability_gate(cap: u32) -> KernelResult<()> {
    if crate::kernel_services::process::current_credentials_or_root().has_cap_effective(cap) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn linux_mount_authorization() -> KernelResult<()> {
    linux_capability_gate(abi_linux::caps::CAP_SYS_ADMIN)
}

fn linux_mknod_authorization(mode: u32) -> KernelResult<()> {
    let kind = mode & S_IFMT;
    if kind == S_IFCHR || kind == S_IFBLK {
        linux_capability_gate(abi_linux::caps::CAP_MKNOD)?;
    }
    Ok(())
}

fn linux_socket_node_mode() -> Mode {
    Mode::new(S_IFSOCK | (0o777 & !crate::kernel_services::process::current_umask()))
}

fn linux_fs_context_support(fstype: &str) -> FsContextSupport {
    match fstype {
        "proc" | "sysfs" => FsContextSupport::Supported,
        "ext4" | "ext3" | "ext2" | "vfat" | "fat" | "msdos" | "iso9660" | "iso" | "squashfs"
        | "overlay" | "devtmpfs" | "devpts" | "cgroup2" => FsContextSupport::Unsupported,
        _ => FsContextSupport::Unknown,
    }
}

fn is_proc_option(key: &str) -> bool {
    matches!(
        key,
        "hidepid"
            | "gid"
            | "subset"
            | "source"
            | "ro"
            | "rw"
            | "relatime"
            | "noatime"
            | "nodiratime"
            | "strictatime"
            | "lazytime"
            | "nosuid"
            | "suid"
            | "nodev"
            | "dev"
            | "noexec"
            | "exec"
            | "nosymfollow"
            | "sync"
            | "dirsync"
            | "silent"
            | "loud"
    )
}

fn validate_proc_value(key: &str, value: &str) -> KernelResult<()> {
    match key {
        "hidepid" => {
            if matches!(value, "0" | "1" | "2" | "invisible" | "off") {
                Ok(())
            } else {
                Err(KernelError::InvalidArgument)
            }
        }
        "gid" => value
            .parse::<u32>()
            .map(|_| ())
            .map_err(|_| KernelError::InvalidArgument),
        "subset" => {
            if value == "pid" {
                Ok(())
            } else {
                Err(KernelError::InvalidArgument)
            }
        }
        _ => Ok(()),
    }
}

fn linux_fs_context_validate(_fstype: &str, option: FsContextOption<'_>) -> KernelResult<()> {
    let key = match option {
        FsContextOption::Flag(key) | FsContextOption::Binary(key) | FsContextOption::Fd(key) => key,
        FsContextOption::String(key, value) | FsContextOption::Path(key, value) => {
            if key.is_empty() || !is_proc_option(key) {
                return Err(KernelError::InvalidArgument);
            }
            return validate_proc_value(key, value);
        }
    };
    if key.is_empty() || !is_proc_option(key) {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

fn linux_fs_context_realize(
    fstype: &str,
) -> KernelResult<crate::kernel_services::fs::vfs::InodeRef> {
    match fstype {
        "proc" => {
            crate::kernel_services::proc_backend::install();
            ProcFs::new().mount("", MountFlags::empty())
        }
        "sysfs" => SysFs::new().mount("", MountFlags::empty()),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Install Linux root layout, virtual filesystems, mount policy and fs context
/// hooks into the neutral kernel services.
pub(crate) fn install_hooks() {
    super::path::install_hooks();
    vfs::set_root_layout_hook(linux_root_layout);
    vfs::set_virtual_mount_hook(linux_virtual_mount);
    vfs::set_unmount_hook(linux_unmount_cleanup);
    permissions::set_capability_gate_hook(linux_capability_gate);
    permissions::set_mount_authorization_hook(linux_mount_authorization);
    permissions::set_mknod_authorization_hook(linux_mknod_authorization);
    vfs::set_socket_node_mode_hook(linux_socket_node_mode);
    super::fd_seals::install_hooks();
    crate::kernel_services::fs::tmpfs::set_mount_option_parser(parse_linux_tmpfs_options);
    crate::kernel_services::fd::set_fs_context_hook(FsContextHook {
        support: linux_fs_context_support,
        validate: linux_fs_context_validate,
        realize: linux_fs_context_realize,
        mount_name: linux_fs_context_mount_name,
        tmpfs_option: linux_tmpfs_option,
        apply_flag: linux_fs_context_apply_flag,
    });
}

#[cfg(test)]
#[path = "mount_tests.rs"]
mod tests;
