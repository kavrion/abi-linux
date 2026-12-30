//! `select` and `pselect6` for terminals, files and descriptors.
//!
//! The neutral service stores descriptor interest as [`FdSet`] bitmaps and
//! resolves readiness through the descriptor service. This module owns the
//! Linux `fd_set`/`timeval`/`timespec` userspace layouts and copies; blocked
//! completions write the result bitmaps back through the installed hook.

use alloc::sync::Arc;

use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::structs::{Timespec, Timeval};
use kernel_core::arch::x86_64::timer;
use kernel_core::mem::Frame;
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::select::{FdSet, SelectState, deadline_from_nanos, validate_nfds};

use super::user::{read_user, user_slice, user_slice_mut, user_slice_mut_for};

/// Install the Linux `fd_set` writer used by blocked `select` completion.
pub(super) fn install_hooks() {
    crate::kernel_services::select::set_select_write_hook(write_select_sets_for_root);
}

/// Byte length of the Linux `fd_set` covering `nfds` descriptors.
fn set_bytes(nfds: usize) -> usize {
    nfds.div_ceil(8)
}

/// Decode a Linux `fd_set` byte buffer into the neutral bitmap.
fn decode_fd_set(bytes: &[u8], nfds: usize) -> FdSet {
    let mut set = FdSet::empty();
    for fd in 0..nfds {
        if fd / 8 < bytes.len() && bytes[fd / 8] & (1 << (fd % 8)) != 0 {
            let _ = set.insert(fd);
        }
    }
    set
}

/// Encode the neutral bitmap into a zeroed Linux `fd_set` buffer.
fn encode_fd_set(buffer: &mut [u8], set: &FdSet, nfds: usize) {
    buffer.fill(0);
    for fd in 0..nfds {
        if fd / 8 < buffer.len() && set.contains(fd) {
            buffer[fd / 8] |= 1 << (fd % 8);
        }
    }
}

/// Copy one user `fd_set`; a null pointer means an empty set.
fn read_fd_set(ptr: u64, nfds: usize) -> Result<FdSet, Errno> {
    if ptr == 0 || nfds == 0 {
        return Ok(FdSet::empty());
    }
    let len = set_bytes(nfds);
    let Some(bytes) = user_slice(ptr, len) else {
        return Err(Errno::EFAULT);
    };
    Ok(decode_fd_set(bytes.as_slice(), nfds))
}

/// Write one `fd_set` through the running address space.
fn write_fd_set(ptr: u64, nfds: usize, set: &FdSet) -> Result<(), Errno> {
    if ptr == 0 || nfds == 0 {
        return Ok(());
    }
    let len = set_bytes(nfds);
    let Some(mut buffer) = user_slice_mut(ptr, len) else {
        return Err(Errno::EFAULT);
    };
    encode_fd_set(buffer.as_mut_slice(), set, nfds);
    buffer.commit().map_err(Errno::from)
}

/// Write one `fd_set` through an explicit address-space root.
fn write_fd_set_for(root: Frame, ptr: u64, nfds: usize, set: &FdSet) -> Result<(), Errno> {
    if ptr == 0 || nfds == 0 {
        return Ok(());
    }
    let len = set_bytes(nfds);
    let Some(mut buffer) = user_slice_mut_for(root, ptr, len) else {
        return Err(Errno::EFAULT);
    };
    encode_fd_set(buffer.as_mut_slice(), set, nfds);
    buffer.commit().map_err(Errno::from)
}

/// Completion hook: write the three output sets for a blocked select.
fn write_select_sets_for_root(
    root: Frame,
    state: &SelectState,
    read_out: &FdSet,
    write_out: &FdSet,
    except_out: &FdSet,
) -> KernelResult<()> {
    let nfds = validate_nfds(state.nfds)?;
    write_fd_set_for(root, state.read_ptr, nfds, read_out).map_err(KernelError::from)?;
    write_fd_set_for(root, state.write_ptr, nfds, write_out).map_err(KernelError::from)?;
    write_fd_set_for(root, state.except_ptr, nfds, except_out).map_err(KernelError::from)?;
    Ok(())
}

/// Shared body of `select` and `pselect6`.
fn select_common(
    nfds: u64,
    read: u64,
    write: u64,
    except: u64,
    immediate: bool,
    deadline: Option<u64>,
) -> i64 {
    let nfds_usize = match validate_nfds(nfds) {
        Ok(nfds) => nfds,
        Err(error) => return error.as_errno().as_i64(),
    };
    let read_in = match read_fd_set(read, nfds_usize) {
        Ok(set) => set,
        Err(errno) => return errno.as_i64(),
    };
    let write_in = match read_fd_set(write, nfds_usize) {
        Ok(set) => set,
        Err(errno) => return errno.as_i64(),
    };
    let except_in = match read_fd_set(except, nfds_usize) {
        Ok(set) => set,
        Err(errno) => return errno.as_i64(),
    };
    let Some(slot) = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
    else {
        return Errno::EAGAIN.as_i64();
    };
    let state = SelectState::new(
        nfds, read_in, write_in, except_in, read, write, except, deadline,
    );
    // Probe once, drain network/input and probe again before blocking so
    // local responses complete without waiting for a timer tick.
    for pass in 0..2 {
        if pass == 1 {
            crate::kernel_services::net::poll();
            crate::kernel_services::input::poll();
        }
        let (ready, read_out, write_out, except_out) = match state.scan(slot) {
            Ok(value) => value,
            Err(error) => return error.as_errno().as_i64(),
        };
        let expired = deadline.is_some_and(|deadline| timer::ticks() >= deadline);
        if ready != 0 || immediate || expired {
            if let Err(errno) = write_fd_set(read, nfds_usize, &read_out) {
                return errno.as_i64();
            }
            if let Err(errno) = write_fd_set(write, nfds_usize, &write_out) {
                return errno.as_i64();
            }
            if let Err(errno) = write_fd_set(except, nfds_usize, &except_out) {
                return errno.as_i64();
            }
            return ready;
        }
    }
    match crate::kernel_services::process::block_on_select(Arc::new(state)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Validate a Linux `timeval` and convert it to nanoseconds.
fn timeval_nanos(tv: Timeval) -> Result<u128, Errno> {
    if tv.tv_sec < 0 || !(0..1_000_000).contains(&tv.tv_usec) {
        return Err(Errno::EINVAL);
    }
    Ok((tv.tv_sec as u128) * 1_000_000_000 + (tv.tv_usec as u128) * 1_000)
}

/// Validate a Linux `timespec` and convert it to nanoseconds.
fn timespec_nanos(ts: Timespec) -> Result<u128, Errno> {
    if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    Ok((ts.tv_sec as u128) * 1_000_000_000 + ts.tv_nsec as u128)
}

/// Decode a `struct timeval` select timeout.
fn select_deadline(ptr: u64) -> Result<(bool, Option<u64>), Errno> {
    if ptr == 0 {
        return Ok((false, None));
    }
    let tv = read_user::<Timeval>(ptr)?;
    Ok(deadline_from_nanos(timeval_nanos(tv)?))
}

/// Decode a `struct timespec` `pselect6` timeout.
fn pselect_deadline(ptr: u64) -> Result<(bool, Option<u64>), Errno> {
    if ptr == 0 {
        return Ok((false, None));
    }
    let ts = read_user::<Timespec>(ptr)?;
    Ok(deadline_from_nanos(timespec_nanos(ts)?))
}

/// `select(nfds, readfds, writefds, exceptfds, timeout)`.
pub(super) fn sys_select(nfds: u64, read: u64, write: u64, except: u64, timeout: u64) -> i64 {
    let (immediate, deadline) = match select_deadline(timeout) {
        Ok(value) => value,
        Err(error) => return error.as_i64(),
    };
    select_common(nfds, read, write, except, immediate, deadline)
}

/// `pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask)`.
pub(super) fn sys_pselect6(
    nfds: u64,
    read: u64,
    write: u64,
    except: u64,
    timeout: u64,
    _sigmask: u64,
) -> i64 {
    let (immediate, deadline) = match pselect_deadline(timeout) {
        Ok(value) => value,
        Err(error) => return error.as_i64(),
    };
    select_common(nfds, read, write, except, immediate, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_services::select::SELECT_FD_CAPACITY;

    #[test]
    fn deadline_from_nanos_marks_zero_as_immediate() {
        assert_eq!(deadline_from_nanos(0), (true, None));
        let (immediate, deadline) = deadline_from_nanos(1);
        assert!(!immediate);
        assert!(deadline.is_some());
    }

    #[test]
    fn validate_nfds_rejects_overflow_without_panicking() {
        assert_eq!(validate_nfds(0), Ok(0));
        assert_eq!(
            validate_nfds(SELECT_FD_CAPACITY as u64),
            Ok(SELECT_FD_CAPACITY)
        );
        assert_eq!(
            validate_nfds(SELECT_FD_CAPACITY as u64 + 1),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(validate_nfds(u64::MAX), Err(KernelError::InvalidArgument));
    }

    #[test]
    fn fd_set_layout_uses_little_endian_bit_order() {
        let mut set = FdSet::empty();
        assert!(set.insert(0));
        assert!(set.insert(9));
        assert!(set.insert(65));
        let mut buffer = [0xffu8; 16];
        encode_fd_set(&mut buffer, &set, 70);
        assert_eq!(buffer[0], 0x01);
        assert_eq!(buffer[1], 0x02);
        assert_eq!(buffer[8], 0x02);
        assert_eq!(buffer[9], 0x00);
        let decoded = decode_fd_set(&buffer, 70);
        assert_eq!(decoded, set);
        // Bits at or above nfds are ignored on input/output.
        buffer[1] = 0xff;
        let truncated = decode_fd_set(&buffer, 9);
        assert!(truncated.contains(0));
        assert!(truncated.contains(8));
        assert!(!truncated.contains(9));
        assert_eq!(set_bytes(0), 0);
        assert_eq!(set_bytes(1), 1);
        assert_eq!(set_bytes(9), 2);
        assert_eq!(set_bytes(1024), 128);
    }

    #[test]
    fn completion_hook_writes_linux_fd_sets_through_root() {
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
        const ADDR: usize = 0x0073_0000;
        static PAGE: AtomicUsize = AtomicUsize::new(0);
        let mapped = PAGE.load(Ordering::Relaxed);
        let base = if mapped != 0 {
            mapped as u64
        } else {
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
        };
        install_hooks();
        let mut read_set = FdSet::empty();
        assert!(read_set.insert(0));
        assert!(read_set.insert(9));
        assert!(read_set.insert(65));
        let write_set = FdSet::empty();
        let except_set = FdSet::empty();
        let state = SelectState::new(70, read_set, write_set, except_set, base, 0, 0, None);
        write_select_sets_for_root(Frame::default(), &state, &read_set, &write_set, &except_set)
            .unwrap();
        let bytes = crate::kernel_services::user_mem::user_slice(base, 9).unwrap();
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1], 0x02);
        assert_eq!(bytes[8], 0x02);
        assert_eq!(bytes[2..8], [0u8; 6]);
    }

    #[test]
    fn timeout_validation_matches_linux_ranges() {
        assert_eq!(
            timeval_nanos(Timeval {
                tv_sec: 1,
                tv_usec: 1
            }),
            Ok(1_000_001_000)
        );
        assert_eq!(
            timeval_nanos(Timeval {
                tv_sec: -1,
                tv_usec: 0
            }),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            timeval_nanos(Timeval {
                tv_sec: 0,
                tv_usec: 1_000_000
            }),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            timespec_nanos(Timespec {
                tv_sec: 1,
                tv_nsec: 1
            }),
            Ok(1_000_000_001)
        );
        assert_eq!(
            timespec_nanos(Timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000_000
            }),
            Err(Errno::EINVAL)
        );
    }
}
