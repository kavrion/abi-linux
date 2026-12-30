//! Descriptor I/O syscalls.

use abi_linux::ErrnoExt;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, Ordering};

pub(crate) mod console;
mod drm;
mod input;
pub(crate) mod klog;
mod loop_device;

/// Install the Linux DRM/input hooks once before the first device I/O.
static DEVICE_HOOKS: AtomicBool = AtomicBool::new(false);

fn ensure_device_hooks() {
    if !DEVICE_HOOKS.load(Ordering::Acquire) && !DEVICE_HOOKS.swap(true, Ordering::AcqRel) {
        install_device_policy();
        input::install_hooks();
        drm::install_hooks();
    }
}

/// Linux DRM primary node name.
const DRM_CARD_NAME: &str = "dri/card0";
/// Linux DRM render node name.
const DRM_RENDER_NAME: &str = "dri/renderD128";

/// Install device numbering and lifecycle policy before devices are opened.
///
/// Boot composition should call this from
/// `dispatch::install_kernel_hooks()` so node numbers, DRM master/auth
/// lifecycle hooks and firmware paths exist before `drm::init()` and the
/// first `/dev/input/eventN` or `/dev/dri/*` open.
pub(crate) fn install_device_policy() {
    input::install_device_policy();
    crate::kernel_services::drm::set_node_config(Some(
        crate::kernel_services::drm::DrmNodeConfig {
            card_name: alloc::string::String::from(DRM_CARD_NAME),
            render_name: alloc::string::String::from(DRM_RENDER_NAME),
            card_major: drm::CARD_MAJOR,
            card_minor: drm::CARD_MINOR,
            render_minor: drm::RENDER_MINOR,
        },
    ));
    drm::install_device_policy();
    loop_device::install_device_policy();
}

use abi_linux::Errno;
use abi_linux::flags::{OpenFlags, status_flags_from_linux, status_flags_to_linux};
use abi_linux::types::seek;
use kernel_core::KernelError;

#[allow(unused_imports)]
pub(crate) use crate::kernel_services::console_io::{
    ConsoleReadOutcome, console_has_input, console_read, console_try_read,
};

use super::user::{
    read_user, read_user_u64, user_slice, user_slice_mut, validate_user_write, write_user,
};
use super::{
    F_ADD_SEALS, F_DUPFD, F_DUPFD_CLOEXEC, F_GET_SEALS, F_GETFD, F_GETFL, F_SETFD, F_SETFL,
    IOVEC_SIZE, MAX_IOV_COUNT, SENDFILE_CHUNK, SENDFILE_MAX,
};

/// Linux `MAX_RW_COUNT`: larger `read`/`write` counts are clamped instead of
/// overflowing the signed return value or rejecting the call.
const MAX_RW_COUNT: u64 = 0x7fff_f000;

/// Clamp a userspace byte count to [`MAX_RW_COUNT`].
fn clamp_rw_count(count: u64) -> u64 {
    if count > MAX_RW_COUNT {
        MAX_RW_COUNT
    } else {
        count
    }
}

/// `SIOCOUTQ` (`TIOCOUTQ`): bytes queued for transmission on a socket.
const SIOCOUTQ: u64 = 0x5411;
/// `FIONBIO`: set or clear `O_NONBLOCK` on any open file description.
const FIONBIO: u64 = 0x5421;
/// `FIONREAD` (`TIOCINQ`): bytes immediately readable from a pipe or socket.
const FIONREAD: u64 = 0x541B;
/// `DMA_BUF_IOCTL_SYNC`: validate and acknowledge dma-buf CPU access.
const DMA_BUF_IOCTL_SYNC: u64 = 0x4008_6200;
/// `enum dma_buf_sync` flags (Linux `uapi/linux/dma-buf.h`).
const DMA_BUF_SYNC_READ: u64 = 1;
const DMA_BUF_SYNC_WRITE: u64 = 2;
const DMA_BUF_SYNC_END: u64 = 4;
/// `DMA_BUF_SYNC_RW`: exactly one or both directions.
const DMA_BUF_SYNC_RW: u64 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
const DMA_BUF_SYNC_VALID_FLAGS: u64 = DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END;

/// `FICLONE`: clone the whole source file into the destination descriptor.
const FICLONE: u64 = 0x4004_9409;
/// `FICLONERANGE`: clone a byte range between regular files.
const FICLONERANGE: u64 = 0x4020_940d;

/// Linux x86_64 `struct file_clone_range` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FileCloneRange {
    src_fd: i64,
    src_offset: u64,
    src_length: u64,
    dest_offset: u64,
}

const _: () = {
    assert!(size_of::<FileCloneRange>() == 32);
    assert!(offset_of!(FileCloneRange, src_fd) == 0);
    assert!(offset_of!(FileCloneRange, src_offset) == 8);
    assert!(offset_of!(FileCloneRange, src_length) == 16);
    assert!(offset_of!(FileCloneRange, dest_offset) == 24);
};

/// `fcntl` POSIX record-lock commands.
const F_GETLK: u64 = 5;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
/// `struct flock` lock types on x86_64 Linux.
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;

/// Linux x86_64 `struct flock` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Flock {
    l_type: i16,
    l_whence: i16,
    l_start: i64,
    l_len: i64,
    l_pid: i32,
}

const _: () = {
    assert!(size_of::<Flock>() == 32);
    assert!(offset_of!(Flock, l_type) == 0);
    assert!(offset_of!(Flock, l_whence) == 2);
    assert!(offset_of!(Flock, l_start) == 8);
    assert!(offset_of!(Flock, l_len) == 16);
    assert!(offset_of!(Flock, l_pid) == 24);
};

/// Resource slot owning the shared descriptor table of the running thread.
fn pty_slot() -> usize {
    crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0)
}

/// Wake PTY readers, writers and pollers after a readiness transition.
///
/// Readiness changes while the descriptor object locks are held, so wake-ups
/// run only from the syscall layer once the transfer completed.
fn wake_pty_fd(fd: u64) {
    let slot = pty_slot();
    if let Some((pair, _)) = crate::kernel_services::fd::fd_pty(slot, fd) {
        crate::kernel_services::process::wake_pty_waiters(&pair);
    }
}

/// `read(fd, buf, len)` through the per-process descriptor table.
///
/// Console, files and redirections all take the same path; the descriptor
/// object decides whether the fd is readable, writable or a file.
pub(super) fn sys_read(fd: u64, ptr: u64, len: u64) -> i64 {
    ensure_device_hooks();
    let len = clamp_rw_count(len);
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len == 0 {
        return match crate::kernel_services::vfs::read(fd, &mut []) {
            Ok(_) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let Some(mut buffer) = user_slice_mut(ptr, len) else {
        return Errno::EFAULT.as_i64();
    };
    // devtmpfs `console`/`tty` nodes open as plain File objects whose inode
    // read callback cannot report WouldBlock (it maps an empty UART to 0,
    // which a getty interprets as EOF and loops). Route every console
    // descriptor through the blocking console path before the generic read.
    let resource_slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    if crate::kernel_services::fd::fd_console_readable(resource_slot, fd) {
        return match console_read(buffer.as_mut_slice()) {
            Ok(read) => match buffer.commit() {
                Ok(()) => read as i64,
                Err(error) => error.as_errno().as_i64(),
            },
            Err(KernelError::WouldBlock) => {
                if crate::kernel_services::fd::fd_is_nonblock(resource_slot, fd) == Some(true) {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                match crate::kernel_services::process::block_on_console_read(ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                }
            }
            Err(error) => error.as_errno().as_i64(),
        };
    }
    match crate::kernel_services::vfs::read(fd, buffer.as_mut_slice()) {
        Ok(read) => {
            if let Err(error) = buffer.commit() {
                return error.as_errno().as_i64();
            }
            wake_pty_fd(fd);
            read as i64
        }
        // A pipe with no buffered data and a live writer blocks (or is
        // EAGAIN when O_NONBLOCK was requested on the open end). The user
        // pointer is stored in Pending and retried with CR3 active after the
        // scheduler wakes the task; no user slice crosses the block.
        Err(KernelError::WouldBlock) => {
            if let Some(end) = crate::kernel_services::vfs::pipe_read_end(fd) {
                if end.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::kernel_services::process::block_on_pipe_read(end, ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            // An eventfd with a zero counter blocks a blocking descriptor and
            // returns EAGAIN when EFD_NONBLOCK/O_NONBLOCK is set. The user
            // pointer is retried with CR3 active after a write wakes the slot.
            if let Some(eventfd) = crate::kernel_services::vfs::eventfd(fd) {
                if eventfd.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::kernel_services::process::block_on_eventfd_read(
                    eventfd, ptr, len,
                ) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            // A signalfd read blocks until a masked signal is pending. The
            // read is retried with CR3 active after `kill`/`tgkill` wakes the
            // slot.
            if let Some(signalfd) = crate::kernel_services::fd::signalfd(fd) {
                if signalfd.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::kernel_services::process::block_on_signalfd_read(
                    signalfd, ptr, len,
                ) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            // An inotify read blocks until a watcher queues an event. The
            // user buffer is retried with CR3 active after the mutation hook
            // wakes the slot.
            let resource_slot = crate::kernel_services::process::current_resource_slot()
                .or_else(crate::kernel_services::process::current_index)
                .unwrap_or(0);
            if let Some(inotify) = crate::kernel_services::fd::fd_inotify_object(resource_slot, fd)
            {
                if inotify.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::kernel_services::process::block_on_inotify_read(
                    inotify, ptr, len,
                ) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            // A timerfd read blocks until the current expiration; the timer
            // hook wakes the slot at the stored tick deadline.
            if let Some(timerfd) = crate::kernel_services::fd::timerfd(fd) {
                if timerfd.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::kernel_services::process::block_on_timerfd_read(
                    timerfd, ptr, len,
                ) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            let resource_slot = crate::kernel_services::process::current_resource_slot()
                .or_else(crate::kernel_services::process::current_index)
                .unwrap_or(0);
            if crate::kernel_services::fd::fd_console_readable(resource_slot, fd) {
                if crate::kernel_services::fd::fd_is_nonblock(resource_slot, fd) == Some(true) {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::kernel_services::process::block_on_console_read(ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            let slot = pty_slot();
            // TCP/UDP sockets block, and AF_UNIX/netlink sockets honour the
            // stored O_NONBLOCK/SOCK_NONBLOCK bit. The user buffer is stored in
            // Pending::NetRead and retried with CR3 active; completion
            // overwrites rax.
            if let Ok(socket) = crate::kernel_services::fd::fd_socket(slot, fd) {
                if socket.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::kernel_services::process::block_on_net_read(
                    socket, ptr, len, None,
                ) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            let Some((pair, side)) = crate::kernel_services::fd::fd_pty(slot, fd) else {
                return Errno::EAGAIN.as_i64();
            };
            if crate::kernel_services::fd::fd_pty_nonblock(slot, fd).unwrap_or(true) {
                return Errno::EAGAIN.as_i64();
            }
            let Ok(len) = u64::try_from(len) else {
                return Errno::EINVAL.as_i64();
            };
            match crate::kernel_services::process::block_on_pty_read(pair, side, ptr, len) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `pread64(fd, buf, count, offset)`: positional read from a regular file.
///
/// The descriptor cursor is not modified. The offset must fit in a signed
/// `off_t`; a negative value is `EINVAL`. A zero `count` still validates the
/// descriptor (closed `EBADF`, stream `ESPIPE`) but never touches the user
/// buffer, matching the kernel's zero-length read paths.
pub(super) fn sys_pread64(fd: u64, ptr: u64, count: u64, offset: u64) -> i64 {
    let count = clamp_rw_count(count);
    let Ok(count) = usize::try_from(count) else {
        return Errno::EINVAL.as_i64();
    };
    if offset > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    if count == 0 {
        return match crate::kernel_services::fd::pread(fd, &mut [], offset) {
            Ok(_) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let Some(mut buffer) = user_slice_mut(ptr, count) else {
        return Errno::EFAULT.as_i64();
    };
    match crate::kernel_services::fd::pread(fd, buffer.as_mut_slice(), offset) {
        Ok(read) => {
            if let Err(error) = buffer.commit() {
                return error.as_errno().as_i64();
            }
            read as i64
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `write(fd, buf, len)` through the per-process descriptor table.
pub(super) fn sys_write(fd: u64, ptr: u64, len: u64) -> i64 {
    ensure_device_hooks();
    let len = clamp_rw_count(len);
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len == 0 {
        return match crate::kernel_services::vfs::write(fd, &[]) {
            Ok(_) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let Some(bytes) = user_slice(ptr, len) else {
        return Errno::EFAULT.as_i64();
    };
    match crate::kernel_services::vfs::write(fd, bytes.as_slice()) {
        Ok(written) => {
            wake_pty_fd(fd);
            written as i64
        }
        // A full pipe with live readers blocks (or is EAGAIN with
        // O_NONBLOCK); completion copies from the stored user pointer with
        // the writer address space active. `EPIPE` is returned by the fd
        // layer after queueing SIGPIPE.
        Err(KernelError::WouldBlock) => {
            if let Some(end) = crate::kernel_services::vfs::pipe_write_end(fd) {
                if end.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::kernel_services::process::block_on_pipe_write(end, ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            let slot = pty_slot();
            let Some((pair, side)) = crate::kernel_services::fd::fd_pty(slot, fd) else {
                return Errno::EAGAIN.as_i64();
            };
            if crate::kernel_services::fd::fd_pty_nonblock(slot, fd).unwrap_or(true) {
                return Errno::EAGAIN.as_i64();
            }
            let Ok(len) = u64::try_from(len) else {
                return Errno::EINVAL.as_i64();
            };
            match crate::kernel_services::process::block_on_pty_write(pair, side, ptr, len) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `pipe(pipefd)` / `pipe2(pipefd, flags)`.
///
/// Flags may only contain `O_CLOEXEC` and `O_NONBLOCK`; anything else is
/// `EINVAL`. The eight-byte user buffer is validated before any descriptor is
/// installed, and both ends are written as little-endian `i32` (read end
/// first). Descriptor installation uses the two lowest free slots of the
/// current process. Returns 0.
pub(super) fn sys_pipe2(ptr: u64, flags: u64) -> i64 {
    let allowed = u64::from(OpenFlags::CLOEXEC.bits() | OpenFlags::NONBLOCK.bits());
    if flags & !allowed != 0 {
        return Errno::EINVAL.as_i64();
    }
    if !validate_user_write(ptr, 8) {
        return Errno::EFAULT.as_i64();
    }
    let nonblock = flags & u64::from(OpenFlags::NONBLOCK.bits()) != 0;
    let cloexec = flags & u64::from(OpenFlags::CLOEXEC.bits()) != 0;
    let (read_fd, write_fd) = match crate::kernel_services::vfs::pipe(nonblock, cloexec) {
        Ok(fds) => fds,
        Err(error) => return error.as_errno().as_i64(),
    };
    let read_fd = match i32::try_from(read_fd) {
        Ok(fd) => fd,
        Err(_) => {
            let _ = crate::kernel_services::vfs::close(read_fd);
            let _ = crate::kernel_services::vfs::close(write_fd);
            return Errno::EOVERFLOW.as_i64();
        }
    };
    let write_fd = match i32::try_from(write_fd) {
        Ok(fd) => fd,
        Err(_) => {
            let _ = crate::kernel_services::vfs::close(read_fd as u64);
            let _ = crate::kernel_services::vfs::close(write_fd);
            return Errno::EOVERFLOW.as_i64();
        }
    };
    let Some(mut buffer) = user_slice_mut(ptr, 8) else {
        let _ = crate::kernel_services::vfs::close(read_fd as u64);
        let _ = crate::kernel_services::vfs::close(write_fd as u64);
        return Errno::EFAULT.as_i64();
    };
    buffer[0..4].copy_from_slice(&read_fd.to_le_bytes());
    buffer[4..8].copy_from_slice(&write_fd.to_le_bytes());
    if let Err(error) = buffer.commit() {
        let _ = crate::kernel_services::vfs::close(read_fd as u64);
        let _ = crate::kernel_services::vfs::close(write_fd as u64);
        return error.as_errno().as_i64();
    }
    0
}

/// `pipe(pipefd)`: `pipe2` without flags.
pub(super) fn sys_pipe(ptr: u64) -> i64 {
    sys_pipe2(ptr, 0)
}

/// `sendfile(out_fd, in_fd, offset, count)`: copy between two descriptors.
///
/// Both descriptors must be open in the current process; the object behind
/// them decides whether they read or write (console, file or redirection).
/// With a non-null `offset` the source is read at that
/// position, the descriptor cursor is restored afterwards and `*offset` is
/// updated; otherwise the descriptor cursor is used and advanced. `count` is
/// clamped to 1 MiB and transfers happen through a 4 KiB kernel buffer. A
/// short read or write ends the transfer; after a partial transfer the bytes
/// already copied are returned, otherwise the syscall returns `-errno`.
pub(super) fn sys_sendfile(out_fd: u64, in_fd: u64, offset_ptr: u64, count: u64) -> i64 {
    let mut offset = None;
    if offset_ptr != 0 {
        let Some(buffer) = user_slice(offset_ptr, size_of::<i64>()) else {
            return Errno::EFAULT.as_i64();
        };
        let mut raw = [0u8; 8];
        raw.copy_from_slice(buffer.as_slice());
        let value = i64::from_le_bytes(raw);
        if value < 0 {
            return Errno::EINVAL.as_i64();
        }
        offset = Some(value);
    }

    if !crate::kernel_services::vfs::is_open(in_fd) || !crate::kernel_services::vfs::is_open(out_fd)
    {
        return Errno::EBADF.as_i64();
    }

    let count = count.min(SENDFILE_MAX);
    if count == 0 {
        return 0;
    }

    let saved = if offset.is_some() {
        match crate::kernel_services::vfs::lseek(in_fd, 0, seek::CUR) {
            Ok(position) => match i64::try_from(position) {
                Ok(position) => Some(position),
                Err(_) => return Errno::EOVERFLOW.as_i64(),
            },
            Err(error) => return error.as_errno().as_i64(),
        }
    } else {
        None
    };

    let mut position = offset.unwrap_or_default();
    let mut total = 0u64;
    let mut error = None;
    let mut buffer = [0u8; SENDFILE_CHUNK];
    'transfer: while total < count {
        if offset.is_some() {
            match crate::kernel_services::vfs::lseek(in_fd, position, seek::SET) {
                Ok(_) => {}
                Err(failure) => {
                    error = Some(failure.as_errno());
                    break 'transfer;
                }
            }
        }
        let wanted = (count - total).min(SENDFILE_CHUNK as u64) as usize;
        let read = match crate::kernel_services::vfs::read(in_fd, &mut buffer[..wanted]) {
            Ok(read) => read,
            Err(failure) => {
                error = Some(failure.as_errno());
                break 'transfer;
            }
        };
        if read == 0 {
            break;
        }

        let mut written = 0;
        while written < read {
            let piece = &buffer[written..read];
            let progress = match crate::kernel_services::vfs::write(out_fd, piece) {
                Ok(0) => 0,
                Ok(progress) => progress,
                Err(failure) => {
                    total += written as u64;
                    position += written as i64;
                    error = Some(failure.as_errno());
                    break 'transfer;
                }
            };
            if progress == 0 {
                break;
            }
            written += progress;
        }
        total += written as u64;
        position += written as i64;
        if written < read {
            break;
        }
    }

    if let Some(saved) = saved {
        let _ = crate::kernel_services::vfs::lseek(in_fd, saved, seek::SET);
    }
    if offset.is_some() {
        match user_slice_mut(offset_ptr, size_of::<i64>()) {
            Some(mut buffer) => {
                buffer.copy_from_slice(&position.to_le_bytes());
                if let Err(error) = buffer.commit()
                    && total == 0
                {
                    return error.as_errno().as_i64();
                }
            }
            None if total == 0 => return Errno::EFAULT.as_i64(),
            None => {}
        }
    }
    if total > 0 {
        wake_pty_fd(in_fd);
        wake_pty_fd(out_fd);
    }
    match error {
        Some(errno) if total == 0 => errno.as_i64(),
        _ => total as i64,
    }
}

/// Build the `(base, len)` pair of one `struct iovec` in user memory.
///
/// Each field is read with [`read_user_u64`], so a null or out-of-window array
/// (or field) fails with `EFAULT`; the offset arithmetic is checked.
pub(super) fn read_iovec(array: u64, index: u64) -> Result<(u64, u64), Errno> {
    let offset = index
        .checked_mul(IOVEC_SIZE)
        .and_then(|offset| array.checked_add(offset))
        .ok_or(Errno::EFAULT)?;
    let base = read_user_u64(offset)?;
    let len = read_user_u64(offset.checked_add(8).ok_or(Errno::EFAULT)?)?;
    Ok((base, len))
}

/// Reject counts above `UIO_MAXIOV` and convert the rest to `usize`.
pub(super) fn iovec_count(count: u64) -> Result<usize, Errno> {
    if count > MAX_IOV_COUNT {
        return Err(Errno::EINVAL);
    }
    usize::try_from(count).map_err(|_| Errno::EINVAL)
}

/// Validate every non-empty iovec buffer before the first transfer.
///
/// Linux imports the whole vector first, so a bad later entry returns `EFAULT`
/// without a partial transfer.
pub(super) fn validate_iovecs(array: u64, count: usize, writable: bool) -> Result<(), Errno> {
    for index in 0..count {
        let (base, len) = read_iovec(array, index as u64)?;
        if len == 0 {
            continue;
        }
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        let valid = if writable {
            validate_user_write(base, len)
        } else {
            user_slice(base, len).is_some()
        };
        if !valid {
            return Err(Errno::EFAULT);
        }
    }
    Ok(())
}

/// `writev(fd, iov, iovcnt)`: scatter console or VFS output.
///
/// The vector is validated before any byte is written; a short write ends the
/// transfer and the result covers only the bytes actually written. The
/// descriptor object decides whether the fd is the console or a file.
pub(super) fn sys_writev(fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    ensure_device_hooks();
    let count = match iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
    }
    match crate::kernel_services::vfs::access(fd) {
        Some((_, true)) => {}
        _ => return Errno::EBADF.as_i64(),
    }
    if let Err(errno) = validate_iovecs(iov_ptr, count, false) {
        return errno.as_i64();
    }

    let mut total = 0u64;
    for index in 0..count {
        let (base, len) = match read_iovec(iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        if len == 0 {
            continue;
        }
        let Ok(len) = usize::try_from(len) else {
            return Errno::EINVAL.as_i64();
        };
        let Some(bytes) = user_slice(base, len) else {
            return Errno::EFAULT.as_i64();
        };
        let written = match crate::kernel_services::vfs::write(fd, bytes.as_slice()) {
            Ok(written) => written,
            Err(error) => return error.as_errno().as_i64(),
        };
        total = match total.checked_add(written as u64) {
            Some(total) => total,
            None => return Errno::EOVERFLOW.as_i64(),
        };
        if written < len {
            break;
        }
    }
    if total > 0 {
        wake_pty_fd(fd);
    }
    i64::try_from(total).unwrap_or(Errno::EOVERFLOW.as_i64())
}

/// `readv(fd, iov, iovcnt)`: gather console or VFS input.
///
/// A short read ends the transfer, so the result is 0 only when nothing was
/// read. Redirections are honoured because every descriptor goes through the
/// per-process table.
pub(super) fn sys_readv(fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    ensure_device_hooks();
    let count = match iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
    }
    match crate::kernel_services::vfs::access(fd) {
        Some((true, _)) => {}
        _ => return Errno::EBADF.as_i64(),
    }
    if let Err(errno) = validate_iovecs(iov_ptr, count, true) {
        return errno.as_i64();
    }

    let mut total = 0u64;
    for index in 0..count {
        let (base, len) = match read_iovec(iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        if len == 0 {
            continue;
        }
        let Ok(len) = usize::try_from(len) else {
            return Errno::EINVAL.as_i64();
        };
        let Some(mut buffer) = user_slice_mut(base, len) else {
            return Errno::EFAULT.as_i64();
        };
        let read = match crate::kernel_services::vfs::read(fd, buffer.as_mut_slice()) {
            Ok(read) => read,
            Err(error) => return error.as_errno().as_i64(),
        };
        if let Err(error) = buffer.commit() {
            return error.as_errno().as_i64();
        }
        total = match total.checked_add(read as u64) {
            Some(total) => total,
            None => return Errno::EOVERFLOW.as_i64(),
        };
        if read < len {
            break;
        }
    }
    if total > 0 {
        wake_pty_fd(fd);
    }
    i64::try_from(total).unwrap_or(Errno::EOVERFLOW.as_i64())
}

/// `fcntl(fd, cmd, arg)`: descriptor flags plus `F_DUPFD`/`F_DUPFD_CLOEXEC`.
///
/// `F_GETFD`/`F_SETFD` model the close-on-exec bit. `F_GETFL`/`F_SETFL` read
/// and update the `O_NONBLOCK` bit of pipe ends; console and file descriptors
/// keep the previous no-op behaviour.
pub(super) fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> i64 {
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let cloexec = cmd == F_DUPFD_CLOEXEC;
            match crate::kernel_services::vfs::dup_min(fd, arg, cloexec) {
                Ok(new_fd) => match i64::try_from(new_fd) {
                    Ok(new_fd) => new_fd,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                },
                Err(error) => error.as_errno().as_i64(),
            }
        }
        F_GETFD => match crate::kernel_services::vfs::get_cloexec(fd) {
            Ok(cloexec) => i64::from(cloexec),
            Err(error) => error.as_errno().as_i64(),
        },
        F_SETFD => match crate::kernel_services::vfs::set_cloexec(fd, arg & 1 != 0) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        F_GETFL => match crate::kernel_services::vfs::status_flags(fd) {
            Ok(flags) => i64::from(status_flags_to_linux(OpenFlags(flags))),
            Err(error) => error.as_errno().as_i64(),
        },
        F_SETFL => {
            let Ok(flags) = u32::try_from(arg) else {
                return Errno::EINVAL.as_i64();
            };
            let flags = status_flags_from_linux(flags);
            match crate::kernel_services::vfs::set_status_flags(fd, flags.bits()) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        F_ADD_SEALS => {
            let Ok(mask) = u32::try_from(arg) else {
                return Errno::EINVAL.as_i64();
            };
            let slot = crate::kernel_services::process::current_resource_slot()
                .or_else(crate::kernel_services::process::current_index)
                .unwrap_or(0);
            match crate::kernel_services::fd::fd_add_seals(slot, fd, mask) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        F_GET_SEALS => {
            let slot = crate::kernel_services::process::current_resource_slot()
                .or_else(crate::kernel_services::process::current_index)
                .unwrap_or(0);
            match crate::kernel_services::fd::fd_get_seals(slot, fd) {
                Ok(seals) => i64::from(seals),
                Err(error) => error.as_errno().as_i64(),
            }
        }
        F_GETLK | F_SETLK | F_SETLKW => match posix_lock(fd, cmd, arg) {
            Ok(()) => 0,
            Err(errno) => errno.as_i64(),
        },
        _ => Errno::EINVAL.as_i64(),
    }
}

/// Validate the `l_type` and `l_whence` fields of a `struct flock`.
///
/// `GETLK` only queries a read or write lock; `SETLK`/`SETLKW` also accept an
/// unlock request. `l_start`/`l_len` are not interpreted because the kernel
/// has no POSIX record-lock table yet.
fn validate_flock(request: &Flock, getlk: bool) -> Result<(), Errno> {
    let valid_type = match request.l_type {
        F_RDLCK | F_WRLCK => true,
        F_UNLCK => !getlk,
        _ => false,
    };
    if !valid_type {
        return Err(Errno::EINVAL);
    }
    let whence = i32::from(request.l_whence);
    if whence != seek::SET && whence != seek::CUR && whence != seek::END {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Apply the `F_GETLK`/`F_SETLK`/`F_SETLKW` fcntl commands.
///
/// POSIX record locks are owned by the calling process (`tgid`) and conflict
/// byte ranges against both POSIX and open-file-description locks. `F_SETLKW`
/// blocks through [`crate::kernel_services::process::block_on_record_lock`] until completion
/// acquires the range.
fn posix_lock(fd: u64, cmd: u64, arg: u64) -> Result<(), Errno> {
    if !crate::kernel_services::vfs::is_open(fd) {
        return Err(Errno::EBADF);
    }
    let request = read_user::<Flock>(arg)?;
    validate_flock(&request, cmd == F_GETLK)?;
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    let (key, _ofd_owner) =
        crate::kernel_services::vfs::fd_flock_target(slot, fd).map_err(|error| error.as_errno())?;
    let tgid = crate::kernel_services::process::current_tgid();
    let owner = crate::kernel_services::fd::posix_record_owner(tgid);
    let pid = i32::try_from(tgid).unwrap_or(i32::MAX);
    let whence = i32::from(request.l_whence);
    let target_offset = if whence == seek::CUR {
        crate::kernel_services::vfs::fd_lseek(slot, fd, 0, seek::CUR)
            .map_err(|error| error.as_errno())?
    } else {
        0
    };
    let target_size = if whence == seek::END {
        crate::kernel_services::vfs::fd_inode(slot, fd)
            .map_err(|error| error.as_errno())?
            .size()
    } else {
        0
    };
    let (start, end) = crate::kernel_services::fd::flock_range(
        whence,
        request.l_start,
        request.l_len,
        target_offset,
        target_size,
    )?;

    if cmd == F_GETLK {
        let reply = match crate::kernel_services::fd::record_query(
            key,
            owner,
            request.l_type == F_WRLCK,
            start,
            end,
        ) {
            Some(conflict) => Flock {
                l_type: if conflict.exclusive { F_WRLCK } else { F_RDLCK },
                l_whence: i16::try_from(seek::SET).map_err(|_| Errno::EINVAL)?,
                l_start: i64::try_from(conflict.start).unwrap_or(i64::MAX),
                l_len: if conflict.end == u64::MAX || conflict.end <= conflict.start {
                    0
                } else {
                    i64::try_from(conflict.end - conflict.start).unwrap_or(0)
                },
                l_pid: conflict.pid,
            },
            None => Flock {
                l_type: F_UNLCK,
                l_whence: i16::try_from(seek::SET).map_err(|_| Errno::EINVAL)?,
                l_start: 0,
                l_len: 0,
                l_pid: 0,
            },
        };
        if write_user(arg, reply) == 0 {
            return Ok(());
        }
        return Err(Errno::EFAULT);
    }
    if request.l_type == F_UNLCK {
        crate::kernel_services::fd::record_unlock(key, owner, start, end);
        return Ok(());
    }
    let exclusive = request.l_type == F_WRLCK;
    match crate::kernel_services::fd::record_try_lock(key, owner, pid, exclusive, start, end) {
        Ok(()) => Ok(()),
        Err(kernel_core::KernelError::WouldBlock) if cmd == F_SETLK => Err(Errno::EAGAIN),
        Err(kernel_core::KernelError::WouldBlock) => {
            crate::kernel_services::process::block_on_record_lock(
                key, owner, pid, exclusive, start, end,
            )
            .map_err(|error| error.as_errno())
        }
        Err(error) => Err(error.as_errno()),
    }
}

/// Linux block-device ioctl numbers handled by [`block_device_ioctl`].
const BLKROSET: u32 = 0x125d;
const BLKROGET: u32 = 0x125e;
const BLKRRPART: u32 = 0x125f;
const BLKGETSIZE: u32 = 0x1260;
const BLKFLSBUF: u32 = 0x1261;
const BLKSSZGET: u32 = 0x1268;
const BLKGETSIZE64: u32 = 0x8008_1272;
const BLKPBSZGET: u32 = 0x127b;

fn block_device_ioctl(
    device: &dyn crate::kernel_services::fs::block::BlockDevice,
    size: u64,
    request: u32,
    arg: u64,
) -> Result<(), Errno> {
    match request {
        BLKGETSIZE64 => {
            crate::kernel_services::user_mem::write_user(arg, size).map_err(Errno::from)
        }
        BLKGETSIZE => {
            let sectors = size / u64::from(crate::kernel_services::fs::block::BLOCK_SIZE);
            crate::kernel_services::user_mem::write_user(arg, sectors).map_err(Errno::from)
        }
        BLKSSZGET | BLKPBSZGET => {
            crate::kernel_services::user_mem::write_user(arg, device.block_size())
                .map_err(Errno::from)
        }
        BLKROGET => {
            let read_only = i32::from(!device.is_writable());
            crate::kernel_services::user_mem::write_user(arg, read_only).map_err(Errno::from)
        }
        BLKROSET => Ok(()),
        BLKFLSBUF => device.flush().map_err(Errno::from),
        BLKRRPART => device.reread_partitions().map_err(Errno::from),
        _ => device.ioctl(request, arg).map(|_| ()).map_err(Errno::from),
    }
}

/// `ioctl(fd, request, arg)` for PTYs, the console and `/dev/tty`.
///
/// PTY descriptors keep their own terminal state and implement the pty master
/// requests (`TIOCGPTN`, `TIOCSPTLCK`, `TIOCGPTPEER`) plus `TIOCSCTTY`. Console
/// descriptors and opened devtmpfs `console`/`tty` nodes keep sharing the
/// serial terminal state. A non-tty file returns `ENOTTY`; a closed descriptor
/// returns `EBADF`.
pub(super) fn sys_ioctl(fd: u64, request: u64, arg: u64) -> i64 {
    ensure_device_hooks();
    // `FIONBIO` applies to every descriptor kind (pipes, sockets, PTYs,
    // eventfds, character devices). Rust's std, glibc-based helpers and
    // zbus set non-blocking mode with this ioctl instead of `fcntl`.
    if request == FIONBIO {
        let enabled = match read_user::<i32>(arg) {
            Ok(value) => value != 0,
            Err(errno) => return errno.as_i64(),
        };
        let flags = if enabled {
            OpenFlags::NONBLOCK.bits()
        } else {
            0
        };
        return match crate::kernel_services::vfs::set_status_flags(fd, flags) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let slot = pty_slot();
    if request == DMA_BUF_IOCTL_SYNC {
        return match crate::kernel_services::fd::fd_is_dma_buf(slot, fd) {
            Some(true) => match read_user::<u64>(arg) {
                Ok(flags)
                    if flags & !DMA_BUF_SYNC_VALID_FLAGS == 0 && flags & DMA_BUF_SYNC_RW != 0 =>
                {
                    0
                }
                Ok(_) => Errno::EINVAL.as_i64(),
                Err(errno) => errno.as_i64(),
            },
            Some(false) => Errno::ENOTTY.as_i64(),
            None => Errno::EBADF.as_i64(),
        };
    }
    if request == FIONREAD {
        if !crate::kernel_services::fd::fd_is_open(slot, fd) {
            return Errno::EBADF.as_i64();
        }
        if let Some(end) = crate::kernel_services::fd::fd_pipe_read(slot, fd) {
            return write_user(arg, end.pipe_arc().buffered() as i32);
        }
        if crate::kernel_services::fd::fd_pipe_write(slot, fd).is_some() {
            return write_user(arg, 0i32);
        }
        if let Ok(inotify) = crate::kernel_services::fd::fd_inotify_state(slot, fd) {
            let bytes = match i32::try_from(inotify.queued_bytes()) {
                Ok(bytes) => bytes,
                Err(_) => return Errno::EOVERFLOW.as_i64(),
            };
            return write_user(arg, bytes);
        }
    }
    if let Some((pair, side)) = crate::kernel_services::fd::fd_pty(slot, fd) {
        let result = console::pty_ioctl(slot, &pair, side, request, arg);
        if result >= 0 {
            // Termios, flush, winsize and peer-open changes can alter readiness.
            crate::kernel_services::process::wake_pty_waiters(&pair);
        }
        return result;
    }
    // Socket descriptors answer the generic queue query used by dbus-broker
    // after sending a message carrying file descriptors. Our AF_UNIX model
    // copies descriptors into the receiving queue at send time, so the
    // sender's unsent-byte count is zero; returning ENOTTY here is fatal for
    // the broker's write dispatch.
    if crate::kernel_services::fd::fd_socket(slot, fd).is_ok() {
        return match request {
            SIOCOUTQ => write_user(arg, 0i32),
            _ => Errno::ENOTTY.as_i64(),
        };
    }
    // Dynamic character devices (for example /dev/dri/card0) receive the raw
    // request and argument and validate user pointers with the copy helpers
    // themselves. A non-character descriptor falls through to the terminal
    // path below.
    let Ok(request32) = u32::try_from(request) else {
        return Errno::ENOTTY.as_i64();
    };
    match crate::kernel_services::fd::fd_char_ioctl(slot, fd, request32, arg) {
        Ok(Some(result)) => return result,
        Ok(None) => {}
        Err(error) => return error.as_errno().as_i64(),
    }
    match crate::kernel_services::fd::fd_block_device(slot, fd) {
        Ok(Some((device, size))) => {
            return match block_device_ioctl(device.as_ref(), size, request32, arg) {
                Ok(()) => 0,
                Err(errno) => errno.as_i64(),
            };
        }
        Ok(None) => {}
        Err(error) => return error.as_errno().as_i64(),
    }
    if request == FICLONE || request == FICLONERANGE {
        let result = if request == FICLONE {
            let src_fd = u64::from(arg as u32);
            super::fs_extra::clone_file_range(slot, fd, src_fd, 0, 0, 0, true)
        } else {
            match read_user::<FileCloneRange>(arg) {
                Ok(range) => {
                    let src_fd = match u32::try_from(range.src_fd) {
                        Ok(value) => u64::from(value),
                        Err(_) => return Errno::EBADF.as_i64(),
                    };
                    super::fs_extra::clone_file_range(
                        slot,
                        fd,
                        src_fd,
                        range.src_offset,
                        range.src_length,
                        range.dest_offset,
                        false,
                    )
                }
                Err(errno) => return errno.as_i64(),
            }
        };
        return match result {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    match crate::kernel_services::vfs::is_tty(fd) {
        Some(true) => {}
        Some(false) => return Errno::ENOTTY.as_i64(),
        None => return Errno::EBADF.as_i64(),
    }
    console::console_ioctl(request, arg)
}

pub(super) fn sys_lseek(fd: u64, offset: u64, whence: u64) -> i64 {
    let Ok(whence) = i32::try_from(whence) else {
        return Errno::EINVAL.as_i64();
    };
    match crate::kernel_services::vfs::lseek(fd, offset as i64, whence) {
        Ok(offset) => i64::try_from(offset).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use crate::kernel_services::pty::PtySide;
    use abi_linux::types::Mode;
    use abi_linux::types::seek;

    use super::console::{
        O_NOCTTY, TCFLSH, TCGETS, TCSETS, TIOCGSID, TIOCGWINSZ, TIOCNOTTY, TIOCSCTTY, TIOCSWINSZ,
        TIOCVHANGUP, pty_open_peer,
    };
    use super::*;

    fn setup_console() {
        crate::dispatch::install_kernel_hooks();
        crate::kernel_services::vfs::init().unwrap();
        crate::kernel_services::vfs::fd_init(0).unwrap();
        crate::kernel_services::console::reset_console_state();
    }

    /// Map one page inside the modelled low user window for pointer copies.
    fn scratch_page() -> u64 {
        use core::ffi::c_void;
        use core::sync::atomic::{AtomicUsize, Ordering};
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
        const ADDR: usize = 0x0051_0000;
        static PAGE: AtomicUsize = AtomicUsize::new(0);
        let mapped = PAGE.load(Ordering::Relaxed);
        if mapped != 0 {
            return mapped as u64;
        }
        // SAFETY: test-only fixed anonymous mapping inside USER_BASE..USER_LIMIT.
        let ptr = unsafe {
            mmap(
                ADDR as *mut c_void,
                0x1000,
                1 | 2,
                0x02 | 0x20 | 0x10_0000,
                -1,
                0,
            )
        };
        assert_eq!(ptr as usize, ADDR);
        PAGE.store(ptr as usize, Ordering::Relaxed);
        ptr as u64
    }

    #[test]
    fn fionbio_toggles_nonblock_on_pipes_and_validates_arguments() {
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        setup_console();
        let page = scratch_page();
        let (read_fd, write_fd) = crate::kernel_services::fd::fd_pipe(0, false, false).unwrap();
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(1) };
        assert_eq!(sys_ioctl(write_fd, FIONBIO, page), 0);
        assert_eq!(
            crate::kernel_services::fd::fd_status_flags(0, write_fd).unwrap(),
            OpenFlags::WRONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        // The two pipe ends are separate open file descriptions: toggling the
        // write end does not change the read end.
        assert_eq!(
            crate::kernel_services::fd::fd_status_flags(0, read_fd).unwrap(),
            0
        );
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(0) };
        assert_eq!(sys_ioctl(write_fd, FIONBIO, page), 0);
        assert_eq!(
            crate::kernel_services::fd::fd_status_flags(0, write_fd).unwrap(),
            OpenFlags::WRONLY.bits()
        );
        assert_eq!(sys_ioctl(write_fd, FIONBIO, 0), Errno::EFAULT.as_i64());
        assert_eq!(sys_ioctl(999, FIONBIO, page), Errno::EBADF.as_i64());
        crate::kernel_services::fd::fd_close(0, read_fd).unwrap();
        crate::kernel_services::fd::fd_close(0, write_fd).unwrap();
    }

    #[test]
    fn nonblock_flags_cover_console_and_regular_files() {
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        setup_console();
        let page = scratch_page();
        // Console stdin (fd 0): FIONBIO and F_GETFL/F_SETFL share the flag.
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(1) };
        assert_eq!(sys_ioctl(0, FIONBIO, page), 0);
        assert_eq!(
            crate::kernel_services::fd::fd_status_flags(0, 0).unwrap(),
            OpenFlags::RDONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        assert_eq!(
            sys_fcntl(0, F_GETFL, 0) as u32,
            OpenFlags::RDONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        assert_eq!(sys_fcntl(0, F_SETFL, 0), 0);
        assert_eq!(
            crate::kernel_services::fd::fd_status_flags(0, 0).unwrap(),
            OpenFlags::RDONLY.bits()
        );
        // Regular file descriptors store O_NONBLOCK in F_GETFL too.
        let file = crate::kernel_services::fd::fd_open(
            0,
            "/hello.txt",
            OpenFlags::RDONLY,
            abi_linux::types::Mode::new(0),
        )
        .unwrap();
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(1) };
        assert_eq!(sys_ioctl(file, FIONBIO, page), 0);
        assert_eq!(
            sys_fcntl(file, F_GETFL, 0) as u32,
            OpenFlags::RDONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        assert_eq!(
            sys_fcntl(file, F_SETFL, u64::from(OpenFlags::NONBLOCK.bits())),
            0
        );
        assert_eq!(sys_fcntl(file, F_SETFL, 0), 0);
        assert_eq!(sys_fcntl(file, F_GETFL, 0) as u32, OpenFlags::RDONLY.bits());
        crate::kernel_services::fd::fd_close(0, file).unwrap();
        // Opening with O_NONBLOCK records the flag on the open file
        // description; systemd 263 opens the tty read side this way.
        let tty = crate::kernel_services::fd::fd_open(
            0,
            "/dev/console",
            OpenFlags::RDONLY | OpenFlags::NONBLOCK,
            abi_linux::types::Mode::new(0),
        )
        .unwrap();
        assert_eq!(
            sys_fcntl(tty, F_GETFL, 0) as u32,
            OpenFlags::RDONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        crate::kernel_services::fd::fd_close(0, tty).unwrap();
    }

    #[test]
    fn console_termios_and_winsize_ioctls_roundtrip_through_neutral_state() {
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        setup_console();
        let page = scratch_page();
        let mut cc = [0u8; 19];
        cc[super::console::VINTR] = 0x03;
        cc[super::console::VQUIT] = 0x1c;
        cc[super::console::VERASE] = 0x7f;
        cc[super::console::VKILL] = 0x15;
        cc[super::console::VEOF] = 0x04;
        cc[super::console::VTIME] = 0;
        cc[super::console::VMIN] = 1;
        cc[super::console::VSUSP] = 0x1a;
        let request = abi_linux::structs::Termios {
            c_iflag: super::console::ICRNL,
            c_oflag: super::console::OPOST | super::console::ONLCR,
            c_cflag: 0,
            c_lflag: super::console::ISIG | super::console::ICANON | super::console::ECHO,
            c_line: 0,
            c_cc: cc,
        };
        crate::kernel_services::user_mem::write_user(page, request).unwrap();
        assert_eq!(sys_ioctl(0, TCSETS, page), 0);
        assert_eq!(sys_ioctl(0, TCGETS, page), 0);
        let readback =
            crate::kernel_services::user_mem::read_user::<abi_linux::structs::Termios>(page)
                .unwrap();
        assert_eq!(readback.c_iflag, super::console::ICRNL);
        assert_eq!(
            readback.c_oflag,
            super::console::OPOST | super::console::ONLCR
        );
        assert_eq!(
            readback.c_lflag,
            super::console::ISIG | super::console::ICANON | super::console::ECHO
        );
        assert_eq!(readback.c_cc[super::console::VMIN], 1);
        assert_eq!(readback.c_cc[super::console::VSUSP], 0x1a);

        let window = abi_linux::structs::WinSize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        crate::kernel_services::user_mem::write_user(page, window).unwrap();
        assert_eq!(sys_ioctl(0, TIOCSWINSZ, page), 0);
        assert_eq!(sys_ioctl(0, TIOCGWINSZ, page), 0);
        let got = crate::kernel_services::user_mem::read_user::<abi_linux::structs::WinSize>(page)
            .unwrap();
        assert_eq!(got, window);
        crate::kernel_services::console::reset_console_state();
    }

    #[test]
    fn fionread_reports_buffered_pipe_bytes_and_validates_arguments() {
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        setup_console();
        let page = scratch_page();
        let (read_fd, write_fd) = crate::kernel_services::fd::fd_pipe(0, false, false).unwrap();
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(-1) };
        assert_eq!(sys_ioctl(read_fd, FIONREAD, page), 0);
        // SAFETY: `page` is the mapped test page.
        assert_eq!(unsafe { (page as *const i32).read_unaligned() }, 0);
        // SAFETY: safe byte slice borrowed only for this write call.
        assert_eq!(
            crate::kernel_services::fd::fd_write(0, write_fd, b"abcdef"),
            Ok(6)
        );
        assert_eq!(sys_ioctl(read_fd, FIONREAD, page), 0);
        // SAFETY: `page` is the mapped test page.
        assert_eq!(unsafe { (page as *const i32).read_unaligned() }, 6);
        assert_eq!(sys_ioctl(write_fd, FIONREAD, page), 0);
        // SAFETY: `page` is the mapped test page.
        assert_eq!(unsafe { (page as *const i32).read_unaligned() }, 0);
        assert_eq!(sys_ioctl(read_fd, FIONREAD, 0), Errno::EFAULT.as_i64());
        assert_eq!(sys_ioctl(999, FIONREAD, page), Errno::EBADF.as_i64());
        crate::kernel_services::fd::fd_close(0, read_fd).unwrap();
        crate::kernel_services::fd::fd_close(0, write_fd).unwrap();
    }

    #[test]
    fn fionread_reports_queued_inotify_event_bytes() {
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        setup_console();
        let page = scratch_page();
        let fd = crate::kernel_services::fd::fd_inotify_init(0, true, true).unwrap();
        let wd = crate::kernel_services::fd::fd_inotify_add_watch(0, fd, "/", 0x100).unwrap();
        // Removing a watch queues its 16-byte IN_IGNORED record.
        crate::kernel_services::fd::fd_inotify_rm_watch(0, fd, wd).unwrap();
        assert_eq!(sys_ioctl(fd, FIONREAD, page), 0);
        // SAFETY: `page` is the mapped test page.
        assert_eq!(
            unsafe { (page as *const i32).read_unaligned() },
            crate::kernel_services::fd::INOTIFY_EVENT_HEADER as i32
        );
        assert_eq!(sys_ioctl(fd, FIONREAD, 0), Errno::EFAULT.as_i64());
        crate::kernel_services::fd::fd_close(0, fd).unwrap();
    }

    fn lock_request(l_type: i16, l_whence: i16) -> Flock {
        Flock {
            l_type,
            l_whence,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        }
    }

    #[test]
    fn flock_layout_matches_linux_x86_64() {
        assert_eq!(size_of::<Flock>(), 32);
        assert_eq!(offset_of!(Flock, l_type), 0);
        assert_eq!(offset_of!(Flock, l_whence), 2);
        assert_eq!(offset_of!(Flock, l_start), 8);
        assert_eq!(offset_of!(Flock, l_len), 16);
        assert_eq!(offset_of!(Flock, l_pid), 24);
        assert_eq!((F_RDLCK, F_WRLCK, F_UNLCK), (0, 1, 2));
    }

    #[test]
    fn flock_validation_checks_type_and_whence() {
        let set = i16::try_from(seek::SET).unwrap();
        let cur = i16::try_from(seek::CUR).unwrap();
        let end = i16::try_from(seek::END).unwrap();
        assert_eq!(validate_flock(&lock_request(F_RDLCK, set), false), Ok(()));
        assert_eq!(validate_flock(&lock_request(F_WRLCK, cur), false), Ok(()));
        assert_eq!(validate_flock(&lock_request(F_UNLCK, end), false), Ok(()));
        assert_eq!(
            validate_flock(&lock_request(F_UNLCK, set), true),
            Err(Errno::EINVAL)
        );
        assert_eq!(validate_flock(&lock_request(F_RDLCK, set), true), Ok(()));
        assert_eq!(
            validate_flock(&lock_request(9, set), false),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            validate_flock(&lock_request(F_RDLCK, 9), false),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn fcntl_posix_locks_validate_descriptor_and_pointer() {
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        setup_console();

        assert_eq!(sys_fcntl(999, F_GETLK, 0), Errno::EBADF.as_i64());
        assert_eq!(sys_fcntl(999, F_SETLK, 0), Errno::EBADF.as_i64());
        assert_eq!(sys_fcntl(999, F_SETLKW, 0), Errno::EBADF.as_i64());
        assert_eq!(sys_fcntl(0, F_SETLK, 0), Errno::EFAULT.as_i64());
        assert_eq!(sys_fcntl(0, F_SETLKW, 0), Errno::EFAULT.as_i64());
        assert_eq!(sys_fcntl(0, F_GETLK, 0), Errno::EFAULT.as_i64());
    }

    #[test]
    fn console_supports_login_terminal_ioctls() {
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        setup_console();

        assert_eq!(sys_ioctl(0, TCFLSH, 0), 0);
        assert_eq!(sys_ioctl(0, TCFLSH, 1), 0);
        assert_eq!(sys_ioctl(0, TCFLSH, 2), 0);
        assert_eq!(sys_ioctl(0, TCFLSH, 3), Errno::EINVAL.as_i64());
        assert_eq!(sys_ioctl(0, TIOCVHANGUP, 0), 0);
        // No process table in host tests: TIOCSCTTY cannot authorize the
        // caller, while TIOCNOTTY keeps its early-boot no-op contract.
        assert_eq!(sys_ioctl(0, TIOCSCTTY, 0), Errno::EPERM.as_i64());
        assert_eq!(sys_ioctl(0, TIOCSCTTY, 1), Errno::EPERM.as_i64());
        assert_eq!(sys_ioctl(0, TIOCNOTTY, 0), 0);
        // TIOCGSID validates the output pointer.
        assert_eq!(sys_ioctl(0, TIOCGSID, 0), Errno::EFAULT.as_i64());

        crate::kernel_services::console::set_console_controlling_terminal(3, 4);
        assert_eq!(crate::kernel_services::console::console_pgrp(), 3);
        assert_eq!(crate::kernel_services::console::console_sid(), 4);
        crate::kernel_services::console::clear_console_controlling_terminal();
        assert_eq!(crate::kernel_services::console::console_sid(), 0);
    }

    #[test]
    fn tiocgptpeer_opens_matching_unlocked_slave() {
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        setup_console();
        crate::kernel_services::pty::reset_for_test();

        let master =
            crate::kernel_services::fd::fd_open(0, "/dev/ptmx", OpenFlags::RDWR, Mode::new(0))
                .unwrap();
        let (pair, side) = crate::kernel_services::fd::fd_pty(0, master).unwrap();
        assert_eq!(side, PtySide::Master);

        // Locked pairs refuse the peer, matching `/dev/pts/N` open.
        assert_eq!(
            pty_open_peer(0, &pair, side, u64::from(O_NOCTTY | OpenFlags::RDWR.bits())),
            Errno::EACCES.as_i64()
        );

        pair.set_locked(false);
        let slave = pty_open_peer(0, &pair, side, u64::from(O_NOCTTY | OpenFlags::RDWR.bits()));
        assert!(slave >= 0, "TIOCGPTPEER failed: {slave}");
        let (peer_pair, peer_side) = crate::kernel_services::fd::fd_pty(0, slave as u64).unwrap();
        assert!(Arc::ptr_eq(&pair, &peer_pair));
        assert_eq!(peer_side, PtySide::Slave);

        // O_CLOEXEC is recorded on the returned descriptor.
        let cloexec = pty_open_peer(
            0,
            &pair,
            side,
            u64::from(O_NOCTTY | OpenFlags::RDWR.bits() | OpenFlags::CLOEXEC.bits()),
        );
        assert!(cloexec >= 0);
        assert!(crate::kernel_services::fd::fd_get_cloexec(0, cloexec as u64).unwrap());

        // Invalid flags and the wrong endpoint fail without allocating.
        assert_eq!(pty_open_peer(0, &pair, side, 0o3), Errno::EINVAL.as_i64());
        assert_eq!(
            pty_open_peer(0, &pair, side, 0x8000),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            pty_open_peer(0, &pair, PtySide::Slave, 0),
            Errno::ENOTTY.as_i64()
        );

        crate::kernel_services::fd::fd_close(0, master).unwrap();
        crate::kernel_services::fd::fd_close(0, slave as u64).unwrap();
        crate::kernel_services::fd::fd_close(0, cloexec as u64).unwrap();
        crate::kernel_services::fd::fd_close_all(0);
        crate::kernel_services::vfs::fd_init(0).unwrap();
        crate::kernel_services::pty::reset_for_test();
    }
}
