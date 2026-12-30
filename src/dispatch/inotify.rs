//! Inotify syscalls.
//!
//! The descriptor object and its watchers live in
//! [`crate::kernel_services::fd::inotify`]; this module validates the Linux ABI
//! flags, translates masks into the neutral service contract, copies the
//! pathname and resolves it with the shared `*at` rules (`AT_FDCWD`, a real
//! directory descriptor and the process chroot) before registering the watch.
//! It also registers the Linux event-record codec used when queued events are
//! serialized for `read(2)`.

use crate::kernel_services::fd::NotifyEvent;
use crate::kernel_services::fd::notify_mask::{self as neutral, NotifyMask};
use crate::kernel_services::fs::path::MAX_PATH_LEN;
use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::flags::OpenFlags;
use abi_linux::syscall::inotify as linux;

use super::fs::{resolve_user_path, resolve_user_path_nofollow};
use super::user::user_cstr;

/// `IN_NONBLOCK` shares the `O_NONBLOCK` value.
const IN_NONBLOCK: u64 = OpenFlags::NONBLOCK.bits() as u64;
/// `IN_CLOEXEC` shares the `O_CLOEXEC` value.
const IN_CLOEXEC: u64 = OpenFlags::CLOEXEC.bits() as u64;

/// Fixed Linux `inotify_event` header size.
const EVENT_HEADER_SIZE: usize = 16;

fn inotify_slot() -> usize {
    crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0)
}

/// Translate a Linux watch mask into the neutral service mask.
pub(super) fn linux_to_notify_mask(mask: u32) -> NotifyMask {
    let mut out = 0;
    if mask & linux::ACCESS != 0 {
        out |= neutral::ACCESS;
    }
    if mask & linux::MODIFY != 0 {
        out |= neutral::MODIFY;
    }
    if mask & linux::ATTRIB != 0 {
        out |= neutral::ATTRIB;
    }
    if mask & linux::CLOSE_WRITE != 0 {
        out |= neutral::CLOSE_WRITE;
    }
    if mask & linux::CLOSE_NOWRITE != 0 {
        out |= neutral::CLOSE_NOWRITE;
    }
    if mask & linux::OPEN != 0 {
        out |= neutral::OPEN;
    }
    if mask & linux::MOVED_FROM != 0 {
        out |= neutral::MOVED_FROM;
    }
    if mask & linux::MOVED_TO != 0 {
        out |= neutral::MOVED_TO;
    }
    if mask & linux::CREATE != 0 {
        out |= neutral::CREATE;
    }
    if mask & linux::DELETE != 0 {
        out |= neutral::DELETE;
    }
    if mask & linux::DELETE_SELF != 0 {
        out |= neutral::DELETE_SELF;
    }
    if mask & linux::MOVE_SELF != 0 {
        out |= neutral::MOVE_SELF;
    }
    if mask & linux::UNMOUNT != 0 {
        out |= neutral::UNMOUNT;
    }
    if mask & linux::Q_OVERFLOW != 0 {
        out |= neutral::OVERFLOW;
    }
    if mask & linux::IGNORED != 0 {
        out |= neutral::IGNORED;
    }
    if mask & linux::ONLYDIR != 0 {
        out |= neutral::ONLY_DIR;
    }
    if mask & linux::DONT_FOLLOW != 0 {
        out |= neutral::NO_FOLLOW;
    }
    if mask & linux::EXCL_UNLINK != 0 {
        out |= neutral::EXCLUDE_UNLINK;
    }
    if mask & linux::MASK_CREATE != 0 {
        out |= neutral::CREATE_ONLY;
    }
    if mask & linux::MASK_ADD != 0 {
        out |= neutral::MERGE;
    }
    if mask & linux::ISDIR != 0 {
        out |= neutral::IS_DIR;
    }
    if mask & linux::ONESHOT != 0 {
        out |= neutral::ONE_SHOT;
    }
    out
}

/// Translate a neutral event mask back into the Linux wire mask.
pub(super) fn notify_mask_to_linux(mask: NotifyMask) -> u32 {
    let mut out = 0;
    if mask & neutral::ACCESS != 0 {
        out |= linux::ACCESS;
    }
    if mask & neutral::MODIFY != 0 {
        out |= linux::MODIFY;
    }
    if mask & neutral::ATTRIB != 0 {
        out |= linux::ATTRIB;
    }
    if mask & neutral::CLOSE_WRITE != 0 {
        out |= linux::CLOSE_WRITE;
    }
    if mask & neutral::CLOSE_NOWRITE != 0 {
        out |= linux::CLOSE_NOWRITE;
    }
    if mask & neutral::OPEN != 0 {
        out |= linux::OPEN;
    }
    if mask & neutral::MOVED_FROM != 0 {
        out |= linux::MOVED_FROM;
    }
    if mask & neutral::MOVED_TO != 0 {
        out |= linux::MOVED_TO;
    }
    if mask & neutral::CREATE != 0 {
        out |= linux::CREATE;
    }
    if mask & neutral::DELETE != 0 {
        out |= linux::DELETE;
    }
    if mask & neutral::DELETE_SELF != 0 {
        out |= linux::DELETE_SELF;
    }
    if mask & neutral::MOVE_SELF != 0 {
        out |= linux::MOVE_SELF;
    }
    if mask & neutral::UNMOUNT != 0 {
        out |= linux::UNMOUNT;
    }
    if mask & neutral::OVERFLOW != 0 {
        out |= linux::Q_OVERFLOW;
    }
    if mask & neutral::IGNORED != 0 {
        out |= linux::IGNORED;
    }
    if mask & neutral::ONLY_DIR != 0 {
        out |= linux::ONLYDIR;
    }
    if mask & neutral::NO_FOLLOW != 0 {
        out |= linux::DONT_FOLLOW;
    }
    if mask & neutral::EXCLUDE_UNLINK != 0 {
        out |= linux::EXCL_UNLINK;
    }
    if mask & neutral::CREATE_ONLY != 0 {
        out |= linux::MASK_CREATE;
    }
    if mask & neutral::MERGE != 0 {
        out |= linux::MASK_ADD;
    }
    if mask & neutral::IS_DIR != 0 {
        out |= linux::ISDIR;
    }
    if mask & neutral::ONE_SHOT != 0 {
        out |= linux::ONESHOT;
    }
    out
}

fn padded_name_len(name: Option<&str>) -> usize {
    match name {
        Some(name) => (name.len() + 1 + 3) & !3,
        None => 0,
    }
}

/// Size of one Linux event record.
pub(super) fn notify_event_size(event: &NotifyEvent<'_>) -> usize {
    EVENT_HEADER_SIZE + padded_name_len(event.name)
}

/// Encode one neutral event as a Linux `inotify_event` record.
pub(super) fn notify_event_encode(event: &NotifyEvent<'_>, buffer: &mut [u8]) -> usize {
    let length = notify_event_size(event);
    if buffer.len() < length {
        return 0;
    }
    buffer[..length].fill(0);
    buffer[0..4].copy_from_slice(&event.wd.to_le_bytes());
    buffer[4..8].copy_from_slice(&notify_mask_to_linux(event.mask).to_le_bytes());
    buffer[8..12].copy_from_slice(&event.cookie.to_le_bytes());
    let name_length = padded_name_len(event.name);
    buffer[12..16].copy_from_slice(&(name_length as u32).to_le_bytes());
    if let Some(name) = event.name {
        buffer[16..16 + name.len()].copy_from_slice(name.as_bytes());
    }
    length
}

/// Install the Linux inotify event codec in the descriptor service.
pub(super) fn install_notify_codec() {
    crate::kernel_services::fd::set_notify_codec(notify_event_size, notify_event_encode);
}

/// `inotify_init()`: equivalent to `inotify_init1(0)`.
pub(super) fn sys_inotify_init() -> i64 {
    sys_inotify_init1(0)
}

/// `inotify_init1(flags)`.
///
/// Only `IN_NONBLOCK` and `IN_CLOEXEC` are accepted. A full descriptor table
/// is `EMFILE`.
pub(super) fn sys_inotify_init1(flags: u64) -> i64 {
    if flags & !(IN_NONBLOCK | IN_CLOEXEC) != 0 {
        return Errno::EINVAL.as_i64();
    }
    match crate::kernel_services::fd::fd_inotify_init(
        inotify_slot(),
        flags & IN_NONBLOCK != 0,
        flags & IN_CLOEXEC != 0,
    ) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `inotify_add_watch(fd, pathname, mask)`.
///
/// The mask must select at least one event. Watch-merging flags are handled by
/// the descriptor layer; `IN_ONLYDIR`, `IN_DONT_FOLLOW`, `IN_MASK_ADD`,
/// `IN_MASK_CREATE`, `IN_EXCL_UNLINK` and `IN_ONESHOT` are accepted.
pub(super) fn sys_inotify_add_watch(fd: u64, ptr: u64, mask: u64) -> i64 {
    let Ok(mask) = u32::try_from(mask) else {
        return Errno::EINVAL.as_i64();
    };
    if mask & linux::ALL_EVENTS == 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match if mask & linux::DONT_FOLLOW != 0 {
        resolve_user_path_nofollow(&path)
    } else {
        resolve_user_path(&path)
    } {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let neutral_mask = linux_to_notify_mask(mask);
    let slot = inotify_slot();
    let root = crate::kernel_services::process::current_fs_root();
    let logical = crate::kernel_services::vfs::root_relative_global(root.as_str(), &absolute)
        .unwrap_or_else(|_| absolute.clone());
    if let Some(target_fd) = crate::kernel_services::fd::parse_proc_fd_path(
        &logical,
        crate::kernel_services::process::current_pid(),
    ) {
        return match crate::kernel_services::fd::fd_inotify_add_watch_fd(
            slot,
            fd,
            target_fd,
            neutral_mask,
        ) {
            Ok(wd) => i64::from(wd),
            Err(error) => error.as_errno().as_i64(),
        };
    }
    match crate::kernel_services::fd::fd_inotify_add_watch(slot, fd, &absolute, neutral_mask) {
        Ok(wd) => i64::from(wd),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `inotify_rm_watch(fd, wd)`.
///
/// Removing a watch queues its `IN_IGNORED` event; an unknown `wd` is `EINVAL`
/// and a descriptor of another type is also `EINVAL`.
pub(super) fn sys_inotify_rm_watch(fd: u64, wd: u64) -> i64 {
    let Ok(wd) = i32::try_from(wd) else {
        return Errno::EINVAL.as_i64();
    };
    match crate::kernel_services::fd::fd_inotify_rm_watch(inotify_slot(), fd, wd) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}
