//! `copy_file_range` and the `FICLONE`/`FICLONERANGE` copy fallback.

use abi_linux::ErrnoExt;
use alloc::vec::Vec;

use crate::kernel_services::fs::vfs::FileType;
use abi_linux::Errno;
use kernel_core::{KernelError, KernelResult};

use super::{
    O_PATH, active_slot, advance_offset, current_position, decode_fd, read_offset, set_position,
    write_offset,
};

/// Maximum bytes moved per `pread`/`pwrite` pair by `copy_file_range` and the
/// clone fallback. Large chunks amortize descriptor locking, page-cache
/// bypass and the ext4 inode/extent update to one call per megabyte; buffers
/// are heap-allocated for the exact request size and never live on the stack.
pub(crate) const COPY_CHUNK: usize = 1024 * 1024;

/// Heap buffer sized to `min(len, COPY_CHUNK)`; `None` on allocation failure.
fn copy_buffer(len: u64) -> Option<(Vec<u8>, usize)> {
    let chunk = usize::try_from(len.min(COPY_CHUNK as u64)).unwrap_or(COPY_CHUNK);
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(chunk).ok()?;
    buffer.resize(chunk, 0);
    Some((buffer, chunk))
}

fn classify_copy_fd(slot: usize, fd: u64, readable: bool) -> Result<(), Errno> {
    let inode = crate::kernel_services::fd::fd_inode(slot, fd).map_err(|error| error.as_errno())?;
    if inode.file_type() != FileType::File {
        return Err(Errno::EINVAL);
    }
    let flags =
        crate::kernel_services::fd::fd_status_flags(slot, fd).map_err(|error| error.as_errno())?;
    if flags & O_PATH as u32 != 0 {
        return Err(Errno::EBADF);
    }
    let access = flags & 0o3;
    if readable && access == 0o1 {
        return Err(Errno::EBADF);
    }
    if !readable && access == 0o0 {
        return Err(Errno::EBADF);
    }
    Ok(())
}

/// `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)`: copy bytes
/// between regular files through pread/pwrite.
pub(crate) fn sys_copy_file_range(
    fd_in_arg: u64,
    off_in: u64,
    fd_out_arg: u64,
    off_out: u64,
    len: u64,
    flags: u64,
) -> i64 {
    if flags != 0 {
        return Errno::EINVAL.as_i64();
    }
    let fd_in = match decode_fd(fd_in_arg) {
        Ok(fd) => fd,
        Err(errno) => return errno.as_i64(),
    };
    let fd_out = match decode_fd(fd_out_arg) {
        Ok(fd) => fd,
        Err(errno) => return errno.as_i64(),
    };
    let slot = active_slot();
    if let Err(errno) = classify_copy_fd(slot, fd_in, true) {
        return errno.as_i64();
    }
    if let Err(errno) = classify_copy_fd(slot, fd_out, false) {
        return errno.as_i64();
    }
    let in_offset = match read_offset(off_in) {
        Ok(offset) => offset,
        Err(errno) => return errno.as_i64(),
    };
    let out_offset = match read_offset(off_out) {
        Ok(offset) => offset,
        Err(errno) => return errno.as_i64(),
    };
    let mut in_pos = match in_offset {
        Some(position) => position,
        None => match current_position(slot, fd_in) {
            Ok(position) => position,
            Err(errno) => return errno.as_i64(),
        },
    };
    let mut out_pos = match out_offset {
        Some(position) => position,
        None => match current_position(slot, fd_out) {
            Ok(position) => position,
            Err(errno) => return errno.as_i64(),
        },
    };
    if len == 0 {
        return 0;
    }
    let Some((mut buffer, chunk)) = copy_buffer(len) else {
        return Errno::ENOMEM.as_i64();
    };
    let mut total = 0u64;
    let mut error = None;
    while total < len {
        let want = usize::try_from((len - total).min(chunk as u64)).unwrap_or(chunk);
        let read =
            match crate::kernel_services::fd::fd_pread(slot, fd_in, &mut buffer[..want], in_pos) {
                Ok(0) => break,
                Ok(read) => read,
                Err(failure) => {
                    if total == 0 {
                        error = Some(failure.as_errno());
                    }
                    break;
                }
            };
        let mut written = 0usize;
        while written < read {
            match crate::kernel_services::fd::fd_pwrite(
                slot,
                fd_out,
                &buffer[written..read],
                out_pos,
            ) {
                Ok(0) => break,
                Ok(count) => {
                    let Ok(next_out) = advance_offset(out_pos, count) else {
                        if total == 0 && written == 0 {
                            error = Some(Errno::EOVERFLOW);
                        }
                        break;
                    };
                    written += count;
                    out_pos = next_out;
                }
                Err(failure) => {
                    if total == 0 && written == 0 {
                        error = Some(failure.as_errno());
                    }
                    break;
                }
            }
        }
        if written > 0 {
            match advance_offset(in_pos, written) {
                Ok(next_in) => in_pos = next_in,
                Err(errno) => {
                    if total == 0 {
                        error = Some(errno);
                    }
                    total += written as u64;
                    break;
                }
            }
            total += written as u64;
        }
        if written < read {
            break;
        }
    }
    let mut offset_error = None;
    if total > 0 || error.is_none() {
        if off_in != 0 {
            if let Err(errno) = write_offset(off_in, in_pos) {
                offset_error = Some(errno);
            }
        } else if total > 0 && set_position(slot, fd_in, in_pos).is_err() {
            error = Some(Errno::EOVERFLOW);
        }
        if off_out != 0 {
            if let Err(errno) = write_offset(off_out, out_pos)
                && offset_error.is_none()
            {
                offset_error = Some(errno);
            }
        } else if total > 0 && set_position(slot, fd_out, out_pos).is_err() {
            error = Some(Errno::EOVERFLOW);
        }
    }
    if let Some(errno) = offset_error {
        return errno.as_i64();
    }
    match error {
        Some(errno) if total == 0 => errno.as_i64(),
        _ => match i64::try_from(total) {
            Ok(total) => total,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
    }
}

/// Classify a descriptor for `FICLONE`/`FICLONERANGE`.
///
/// Mirrors Linux `generic_file_rw_checks`: directories are `EISDIR`, any other
/// non-regular descriptor is `EINVAL`, and the access mode must include read
/// (source) or write (destination), otherwise `EBADF`.
fn classify_clone_fd(
    slot: usize,
    fd: u64,
    readable: bool,
) -> Result<crate::kernel_services::fs::vfs::InodeRef, Errno> {
    let inode = crate::kernel_services::fd::fd_inode(slot, fd).map_err(|error| error.as_errno())?;
    match inode.file_type() {
        FileType::File => {}
        FileType::Dir => return Err(Errno::EISDIR),
        _ => return Err(Errno::EINVAL),
    }
    let flags =
        crate::kernel_services::fd::fd_status_flags(slot, fd).map_err(|error| error.as_errno())?;
    if flags & O_PATH as u32 != 0 {
        return Err(Errno::EBADF);
    }
    let access = flags & 0o3;
    if readable {
        if access == 0o1 {
            return Err(Errno::EBADF);
        }
    } else if access == 0o0 {
        return Err(Errno::EBADF);
    }
    Ok(inode)
}

/// Clone a byte range between two regular files (`FICLONE`/`FICLONERANGE`).
///
/// The kernel ext4/tmpfs backends do not implement shared extents, so this
/// performs an independent byte copy with Linux-visible range semantics:
/// `whole_file` clones the complete source at offset 0 and resizes the
/// destination to the source size; otherwise `src_length == 0` means to EOF
/// and offsets are byte-granular. Both descriptors must be regular and opened
/// with the required access mode. Overlapping ranges in the same inode are
/// `EINVAL`, matching Linux reflink checks.
pub(crate) fn clone_file_range(
    slot: usize,
    dst_fd: u64,
    src_fd: u64,
    src_offset: u64,
    src_length: u64,
    dest_offset: u64,
    whole_file: bool,
) -> KernelResult<()> {
    if src_offset > i64::MAX as u64 || src_length > i64::MAX as u64 || dest_offset > i64::MAX as u64
    {
        return Err(KernelError::InvalidArgument);
    }
    let src_inode = classify_clone_fd(slot, src_fd, true).map_err(KernelError::from)?;
    let dst_inode = classify_clone_fd(slot, dst_fd, false).map_err(KernelError::from)?;
    let src_size = src_inode.size();
    let (len, truncate_to) = if whole_file {
        if src_size > i64::MAX as u64 {
            return Err(KernelError::FileTooLarge);
        }
        (src_size, Some(src_size))
    } else if src_length == 0 {
        if src_offset > src_size {
            return Err(KernelError::InvalidArgument);
        }
        (src_size - src_offset, None)
    } else {
        if src_offset >= src_size {
            return Err(KernelError::InvalidArgument);
        }
        let end = src_offset
            .checked_add(src_length)
            .ok_or(KernelError::InvalidArgument)?;
        if end > src_size {
            return Err(KernelError::InvalidArgument);
        }
        (src_length, None)
    };
    if len > 0 {
        let src_end = src_offset
            .checked_add(len)
            .ok_or(KernelError::InvalidArgument)?;
        let dst_end = dest_offset
            .checked_add(len)
            .ok_or(KernelError::InvalidArgument)?;
        if src_end > i64::MAX as u64 || dst_end > i64::MAX as u64 {
            return Err(KernelError::InvalidArgument);
        }
        let same_inode = match (src_inode.cache_id(), dst_inode.cache_id()) {
            (Some(src), Some(dst)) => src == dst,
            _ => core::ptr::eq(
                alloc::sync::Arc::as_ptr(&src_inode),
                alloc::sync::Arc::as_ptr(&dst_inode),
            ),
        };
        if same_inode && dest_offset < src_end && src_offset < dst_end {
            return Err(KernelError::InvalidArgument);
        }
        let (mut buffer, chunk) = copy_buffer(len).ok_or(KernelError::NoMemory)?;
        let mut copied = 0u64;
        let mut in_pos = src_offset;
        let mut out_pos = dest_offset;
        while copied < len {
            let want = usize::try_from((len - copied).min(chunk as u64))
                .map_err(|_| KernelError::InvalidArgument)?;
            let read =
                crate::kernel_services::fd::fd_pread(slot, src_fd, &mut buffer[..want], in_pos)
                    .map_err(|error| match error {
                        KernelError::NotSupported => KernelError::OperationNotSupported,
                        other => other,
                    })?;
            if read == 0 {
                return Err(KernelError::Io);
            }
            let mut written = 0usize;
            while written < read {
                let count = crate::kernel_services::fd::fd_pwrite(
                    slot,
                    dst_fd,
                    &buffer[written..read],
                    out_pos,
                )
                .map_err(|error| match error {
                    KernelError::NotSupported => KernelError::OperationNotSupported,
                    other => other,
                })?;
                if count == 0 {
                    return Err(KernelError::Io);
                }
                written += count;
                out_pos = out_pos
                    .checked_add(count as u64)
                    .ok_or(KernelError::InvalidArgument)?;
            }
            copied += read as u64;
            in_pos = in_pos
                .checked_add(read as u64)
                .ok_or(KernelError::InvalidArgument)?;
        }
    }
    if let Some(size) = truncate_to {
        crate::kernel_services::fd::fd_truncate(slot, dst_fd, size)?;
    }
    Ok(())
}
