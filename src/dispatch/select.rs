//! `select` and `pselect6` for terminals, files and descriptors.
//!
//! The legacy fd_set bitmaps are translated to the shared `fd_poll` readiness
//! queries in `crate::kernel_services::select`. When no descriptor is ready the caller
//! blocks through [`Pending::Select`](crate::kernel_services::process::Pending), so the
//! scheduler runs other tasks until a descriptor becomes ready, the timeout
//! expires or a signal interrupts the wait. Completion re-evaluates readiness
//! in the target address space before writing the output sets.

use abi_linux::ErrnoExt;
use alloc::sync::Arc;

use crate::kernel_services::select::{
    SelectState, pselect_deadline, read_set, select_deadline, validate_nfds,
};
use abi_linux::Errno;
use kernel_core::arch::x86_64::timer;

/// Shared body of `select` and `pselect6`.
fn select_common(
    nfds: u64,
    read: u64,
    write: u64,
    except: u64,
    immediate: bool,
    deadline: Option<u64>,
) -> i64 {
    if let Err(error) = validate_nfds(nfds) {
        return error.as_errno().as_i64();
    }
    let read_in = match read_set(read) {
        Ok(set) => set,
        Err(error) => return error.as_errno().as_i64(),
    };
    let write_in = match read_set(write) {
        Ok(set) => set,
        Err(error) => return error.as_errno().as_i64(),
    };
    let except_in = match read_set(except) {
        Ok(set) => set,
        Err(error) => return error.as_errno().as_i64(),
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
            return match state.write_sets(&read_out, &write_out, &except_out) {
                Ok(()) => ready,
                Err(error) => error.as_errno().as_i64(),
            };
        }
    }
    match crate::kernel_services::process::block_on_select(Arc::new(state)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `select(nfds, readfds, writefds, exceptfds, timeout)`.
pub(super) fn sys_select(nfds: u64, read: u64, write: u64, except: u64, timeout: u64) -> i64 {
    let (immediate, deadline) = match select_deadline(timeout) {
        Ok(value) => value,
        Err(error) => return error.as_errno().as_i64(),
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
        Err(error) => return error.as_errno().as_i64(),
    };
    select_common(nfds, read, write, except, immediate, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_services::fd::FD_MAX;
    use crate::kernel_services::select::deadline_from_nanos;
    use kernel_core::KernelError;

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
        assert_eq!(validate_nfds(FD_MAX as u64 * 8), Ok(FD_MAX * 8));
        assert_eq!(
            validate_nfds(FD_MAX as u64 * 8 + 1),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(validate_nfds(u64::MAX), Err(KernelError::InvalidArgument));
    }
}
