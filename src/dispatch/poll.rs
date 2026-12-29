//! `poll`, `ppoll` and the basic `epoll` family.
//!
//! Readiness lives in `fd::fd_poll`; buffer scanning and `epoll_event`
//! serialization come from `crate::kernel_services::poll_support`. This module
//! validates the user arguments, converts timeouts and blocks through
//! [`crate::kernel_services::process::Pending`] when nothing is ready.

use crate::kernel_services::fd::{
    EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, MAX_EPOLL_EVENTS, epoll_collect, fd_epoll_create,
    fd_epoll_ctl, fd_epoll_state,
};
use crate::kernel_services::poll_support::{
    EPOLL_EVENT_SIZE, MAX_POLL_FDS, poll_scan, write_epoll_events,
};
use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::flags::OpenFlags;
use abi_linux::structs::Timespec;
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::timer;

use super::tick_deadline_for;
use super::user::{read_user, read_user_u64, user_slice_mut};

/// `O_CLOEXEC` is the only accepted `epoll_create1` flag.
const EPOLL_CLOEXEC: u64 = OpenFlags::CLOEXEC.bits() as u64;

/// Descriptor table slot of the running process (slot 0 before `process::init`).
fn active_slot() -> usize {
    crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0)
}

/// Deadline and immediate flag for a `poll`/`epoll_wait` timeout in ms.
fn timeout_deadline(timeout_ms: i32) -> (bool, Option<u64>) {
    if timeout_ms < 0 {
        (false, None)
    } else if timeout_ms == 0 {
        (true, None)
    } else {
        let now_ns = monotonic_nanos();
        let deadline_ns = now_ns.saturating_add((timeout_ms as u64).saturating_mul(1_000_000));
        (
            false,
            Some(tick_deadline_for(now_ns, deadline_ns, timer::ticks())),
        )
    }
}

/// Deadline and immediate flag for a `ppoll`/`epoll_pwait` `timespec`.
fn timespec_deadline(ptr: u64) -> Result<(bool, Option<u64>), Errno> {
    if ptr == 0 {
        return Ok((false, None));
    }
    let timespec = read_user::<Timespec>(ptr)?;
    if timespec.tv_sec < 0 || !(0..1_000_000_000).contains(&timespec.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    let nanos = (timespec.tv_sec as u128) * 1_000_000_000 + timespec.tv_nsec as u128;
    if nanos == 0 {
        return Ok((true, None));
    }
    let delay = u64::try_from(nanos).unwrap_or(u64::MAX);
    let now_ns = monotonic_nanos();
    let deadline_ns = now_ns.saturating_add(delay);
    Ok((
        false,
        Some(tick_deadline_for(now_ns, deadline_ns, timer::ticks())),
    ))
}

/// Shared body of `poll` and `ppoll`.
///
/// Returns the syscall result and whether the caller actually blocked; the
/// latter lets `ppoll` keep its temporary signal mask installed only when the
/// scheduler will finish the operation later.
fn poll_common(fds: u64, nfds: u64, immediate: bool, deadline: Option<u64>) -> (i64, bool) {
    if nfds > MAX_POLL_FDS {
        return (Errno::EINVAL.as_i64(), false);
    }
    let Ok(nfds) = usize::try_from(nfds) else {
        return (Errno::EINVAL.as_i64(), false);
    };
    let slot = active_slot();
    let ready = match poll_scan(slot, fds, nfds) {
        Ok(ready) => ready,
        Err(error) => return (error.as_errno().as_i64(), false),
    };
    if ready > 0 || immediate || deadline.is_some_and(|deadline| timer::ticks() >= deadline) {
        return (ready, false);
    }
    match crate::kernel_services::process::block_on_poll(fds, nfds as u64, deadline) {
        Ok(()) => (0, true),
        Err(error) => (error.as_errno().as_i64(), false),
    }
}

/// `poll(fds, nfds, timeout)`: readiness with an optional tick deadline.
pub(super) fn sys_poll(fds: u64, nfds: u64, timeout: u64) -> i64 {
    let (immediate, deadline) = timeout_deadline(timeout as u32 as i32);
    poll_common(fds, nfds, immediate, deadline).0
}

/// `ppoll(fds, nfds, timeout, sigmask)`: `poll` with a `timespec` timeout.
pub(super) fn sys_ppoll(fds: u64, nfds: u64, timespec: u64, sigmask: u64) -> i64 {
    let (immediate, deadline) = match timespec_deadline(timespec) {
        Ok(timeout) => timeout,
        Err(errno) => return errno.as_i64(),
    };
    if sigmask == 0 {
        return poll_common(fds, nfds, immediate, deadline).0;
    }
    let mask = match read_user_u64(sigmask) {
        Ok(mask) => mask,
        Err(errno) => return errno.as_i64(),
    };
    match crate::kernel_services::process::begin_wait_sigmask(mask) {
        Ok(true) => return Errno::EINTR.as_i64(),
        Ok(false) => {}
        Err(error) => return error.as_errno().as_i64(),
    }
    let (result, blocked) = poll_common(fds, nfds, immediate, deadline);
    if !blocked {
        let _ = crate::kernel_services::process::end_wait_sigmask();
    }
    result
}

/// `epoll_create(size)`: legacy form of `epoll_create1(0)`.
pub(super) fn sys_epoll_create(size: u64) -> i64 {
    if size as u32 as i32 <= 0 {
        return Errno::EINVAL.as_i64();
    }
    sys_epoll_create1(0)
}

/// `epoll_create1(flags)`: create an epoll descriptor.
pub(super) fn sys_epoll_create1(flags: u64) -> i64 {
    if flags & !EPOLL_CLOEXEC != 0 {
        return Errno::EINVAL.as_i64();
    }
    match fd_epoll_create(active_slot(), flags & EPOLL_CLOEXEC != 0) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `epoll_ctl(epfd, op, fd, event)`: add, remove or modify an interest.
pub(super) fn sys_epoll_ctl(epfd: u64, op: u64, fd: u64, event_ptr: u64) -> i64 {
    if !matches!(op, EPOLL_CTL_ADD | EPOLL_CTL_DEL | EPOLL_CTL_MOD) {
        return Errno::EINVAL.as_i64();
    }
    let (events, data) = if op == EPOLL_CTL_DEL {
        (0, 0)
    } else {
        match read_user::<abi_linux::structs::EpollEvent>(event_ptr) {
            Ok(event) => (event.events, event.data),
            Err(errno) => return errno.as_i64(),
        }
    };
    match fd_epoll_ctl(active_slot(), epfd, op, fd, events, data) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Shared body of `epoll_wait` and `epoll_pwait`.
fn epoll_wait_common(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    immediate: bool,
    deadline: Option<u64>,
) -> i64 {
    if maxevents == 0 || maxevents > MAX_EPOLL_EVENTS as u64 {
        return Errno::EINVAL.as_i64();
    }
    let Ok(maxevents) = usize::try_from(maxevents) else {
        return Errno::EINVAL.as_i64();
    };
    let len = match maxevents.checked_mul(EPOLL_EVENT_SIZE as usize) {
        Some(len) => len,
        None => return Errno::EINVAL.as_i64(),
    };
    if user_slice_mut(events_ptr, len).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let slot = active_slot();
    let state = match fd_epoll_state(slot, epfd) {
        Ok(state) => state,
        Err(error) => return error.as_errno().as_i64(),
    };
    let ready = epoll_collect(slot, &state, maxevents);
    if !ready.is_empty() {
        return match write_epoll_events(events_ptr, maxevents, &ready) {
            Ok(count) => count as i64,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    if immediate || deadline.is_some_and(|deadline| timer::ticks() >= deadline) {
        return 0;
    }
    match crate::kernel_services::process::block_on_epoll(
        state,
        events_ptr,
        maxevents as u64,
        deadline,
    ) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `epoll_wait(epfd, events, maxevents, timeout)`.
pub(super) fn sys_epoll_wait(epfd: u64, events_ptr: u64, maxevents: u64, timeout: u64) -> i64 {
    let (immediate, deadline) = timeout_deadline(timeout as u32 as i32);
    epoll_wait_common(epfd, events_ptr, maxevents, immediate, deadline)
}

/// `epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)`.
pub(super) fn sys_epoll_pwait(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout: u64,
    _sigmask: u64,
    _sigsetsize: u64,
) -> i64 {
    let (immediate, deadline) = timeout_deadline(timeout as u32 as i32);
    epoll_wait_common(epfd, events_ptr, maxevents, immediate, deadline)
}

/// `epoll_pwait2(epfd, events, maxevents, timeout, sigmask, sigsetsize)`.
pub(super) fn sys_epoll_pwait2(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout: u64,
    _sigmask: u64,
    _sigsetsize: u64,
) -> i64 {
    if maxevents == 0 || maxevents > MAX_EPOLL_EVENTS as u64 {
        return Errno::EINVAL.as_i64();
    }
    let (immediate, deadline) = match timespec_deadline(timeout) {
        Ok(timeout) => timeout,
        Err(errno) => return errno.as_i64(),
    };
    epoll_wait_common(epfd, events_ptr, maxevents, immediate, deadline)
}
