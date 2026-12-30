//! `poll`, `ppoll` and the basic `epoll` family.
//!
//! The service exposes neutral readiness queries (`poll_request`/`Readiness`);
//! this module owns the Linux x86_64 `pollfd`/`epoll_event` layouts, event
//! bits, descriptor limit and user-buffer scanning. The pending-completion
//! hooks installed here decode/encode the same layouts under the target
//! address-space root.

use alloc::sync::Arc;
use core::mem::size_of;

use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::flags::OpenFlags;
use abi_linux::structs::{EpollEvent, PollFd, Timespec};
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::timer;
use kernel_core::mem::Frame;
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::fd::{
    EpollOp, Interest, SpecialPollProvider, epoll_collect, fd_epoll_create, fd_epoll_ctl,
    fd_epoll_state, fd_timerfd_object, set_special_poll_provider, validate_epoll_count,
};
use crate::kernel_services::poll_support::{PollRequest, Readiness, poll_request};

use super::tick_deadline_for;
use super::user::{
    read_user, read_user_u64, user_slice_for, user_slice_mut, user_slice_mut_for,
    validate_user_write,
};

/// Linux `poll` descriptor limit enforced by this personality.
pub(super) const MAX_POLL_FDS: u64 = 1024;
/// Size of one Linux x86_64 `struct pollfd`.
pub(super) const POLLFD_SIZE: usize = size_of::<PollFd>();
/// Size of one Linux packed `struct epoll_event`.
const EPOLL_EVENT_SIZE: usize = size_of::<EpollEvent>();

const _: () = assert!(POLLFD_SIZE == 8);
const _: () = assert!(EPOLL_EVENT_SIZE == 12);

/// Linux `poll` event bit: data may be read.
pub(super) const POLLIN: i16 = 0x0001;
/// Linux `poll` event bit: data may be written.
pub(super) const POLLOUT: i16 = 0x0004;
/// Linux `poll` event bit: error condition.
pub(super) const POLLERR: i16 = 0x0008;
/// Linux `poll` event bit: peer closed.
pub(super) const POLLHUP: i16 = 0x0010;
/// Linux `poll` event bit: descriptor is not open.
pub(super) const POLLNVAL: i16 = 0x0020;

/// `O_CLOEXEC` is the only accepted `epoll_create1` flag.
const EPOLL_CLOEXEC: u64 = OpenFlags::CLOEXEC.bits() as u64;

/// Linux `epoll_ctl` add operation.
const EPOLL_CTL_ADD: u64 = 1;
/// Linux `epoll_ctl` delete operation.
const EPOLL_CTL_DEL: u64 = 2;
/// Linux `epoll_ctl` modify operation.
const EPOLL_CTL_MOD: u64 = 3;
/// Linux epoll event bit: data may be read.
const EPOLLIN: u32 = 0x0001;
/// Linux epoll event bit: priority/OOB data.
const EPOLLPRI: u32 = 0x0002;
/// Linux epoll event bit: data may be written.
const EPOLLOUT: u32 = 0x0004;
/// Linux epoll event bit: error condition.
const EPOLLERR: u32 = 0x0008;
/// Linux epoll event bit: peer closed.
const EPOLLHUP: u32 = 0x0010;
/// Linux epoll event bit: normal read readiness synonym.
const EPOLLRDNORM: u32 = 0x0040;
/// Linux epoll event bit: normal write readiness synonym.
const EPOLLWRNORM: u32 = 0x0100;
/// Linux epoll event bit: peer closed the write half.
const EPOLLRDHUP: u32 = 0x2000;
/// Linux epoll event bit: edge-triggered registration.
const EPOLLET: u32 = 0x8000_0000;
/// Linux epoll event bit: one-shot registration.
const EPOLLONESHOT: u32 = 0x4000_0000;

/// Linux-compatible limit on events returned by one wait.
const MAX_EPOLL_EVENTS: u64 = 1024;

/// Paths of the Linux pollable virtual files handled by this personality.
fn is_mountinfo_path(path: &str) -> bool {
    path == "/proc/self/mountinfo" || path.ends_with("/proc/self/mountinfo")
}

fn is_hostname_sysctl_path(path: &str) -> bool {
    path == "/proc/sys/kernel/hostname" || path.ends_with("/proc/sys/kernel/hostname")
}

fn is_console_active_path(path: &str) -> bool {
    path == "/sys/class/tty/tty0/active"
        || path.ends_with("/sys/class/tty/tty0/active")
        || path.ends_with("/devices/virtual/tty/tty0/active")
        || path.ends_with("/tty0/active")
}

struct LinuxSpecialPollProvider;

impl SpecialPollProvider for LinuxSpecialPollProvider {
    fn handles(&self, path: &str) -> bool {
        is_mountinfo_path(path) || is_hostname_sysctl_path(path) || is_console_active_path(path)
    }

    fn open_state(&self, path: &str) -> u64 {
        if is_mountinfo_path(path) {
            crate::kernel_services::vfs::mount_generation()
        } else {
            0
        }
    }

    fn readiness(
        &self,
        path: &str,
        request: Readiness,
        state: &mut u64,
        consume: bool,
    ) -> Readiness {
        if is_mountinfo_path(path) {
            let generation = crate::kernel_services::vfs::mount_generation();
            if *state != generation {
                if consume {
                    *state = generation;
                }
                if request.contains(Readiness::READABLE) {
                    return Readiness::READABLE;
                }
            }
            Readiness::NONE
        } else {
            // The hostname sysctl and console-active attribute only need to
            // accept epoll registration; no spurious readiness is reported.
            Readiness::NONE
        }
    }
}

/// Translate Linux epoll registration bits into neutral interest flags.
fn interest_from_linux(events: u32) -> Interest {
    let mut interest = Interest::NONE;
    if events & (EPOLLIN | EPOLLRDNORM) != 0 {
        interest = interest.union(Interest::READABLE);
    }
    if events & (EPOLLOUT | EPOLLWRNORM) != 0 {
        interest = interest.union(Interest::WRITABLE);
    }
    if events & EPOLLPRI != 0 {
        interest = interest.union(Interest::PRIORITY);
    }
    if events & EPOLLERR != 0 {
        interest = interest.union(Interest::ERROR);
    }
    if events & (EPOLLHUP | EPOLLRDHUP) != 0 {
        interest = interest.union(Interest::HANGUP);
    }
    if events & EPOLLET != 0 {
        interest = interest.union(Interest::EDGE_TRIGGERED);
    }
    if events & EPOLLONESHOT != 0 {
        interest = interest.union(Interest::ONESHOT);
    }
    interest
}

/// Translate neutral readiness into Linux epoll event bits.
fn linux_epoll_events(readiness: Readiness) -> u32 {
    let mut events = 0u32;
    if readiness.contains(Readiness::READABLE) {
        events |= EPOLLIN;
    }
    if readiness.contains(Readiness::WRITABLE) {
        events |= EPOLLOUT;
    }
    if readiness.contains(Readiness::PRIORITY) {
        events |= EPOLLPRI;
    }
    if readiness.contains(Readiness::ERROR) {
        events |= EPOLLERR;
    }
    if readiness.contains(Readiness::HANGUP) {
        events |= EPOLLHUP;
    }
    events
}

fn epoll_op_from_linux(op: u64) -> Option<EpollOp> {
    match op {
        EPOLL_CTL_ADD => Some(EpollOp::Add),
        EPOLL_CTL_DEL => Some(EpollOp::Delete),
        EPOLL_CTL_MOD => Some(EpollOp::Modify),
        _ => None,
    }
}

/// Install the poll/epoll completion hooks for blocked operations.
pub(super) fn install_hooks() {
    set_special_poll_provider(Arc::new(LinuxSpecialPollProvider));
    crate::kernel_services::poll_support::set_poll_scan_hook(poll_scan_for_root);
    crate::kernel_services::poll_support::set_poll_deadline_hook(poll_deadline_for_root);
    crate::kernel_services::poll_support::set_ready_events_write_hook(write_epoll_events_for_root);
}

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
    let nanos_u = (timespec.tv_sec as u128) * 1_000_000_000 + timespec.tv_nsec as u128;
    if nanos_u == 0 {
        return Ok((true, None));
    }
    let delay = u64::try_from(nanos_u).unwrap_or(u64::MAX);
    let now_ns = monotonic_nanos();
    let deadline_ns = now_ns.saturating_add(delay);
    Ok((
        false,
        Some(tick_deadline_for(now_ns, deadline_ns, timer::ticks())),
    ))
}

/// Translate one neutral readiness snapshot into Linux `revents` bits.
fn linux_revents(readiness: Readiness, requested: i16) -> i16 {
    let mut revents = 0i16;
    if readiness.contains(Readiness::READABLE) && requested & POLLIN != 0 {
        revents |= POLLIN;
    }
    if readiness.contains(Readiness::WRITABLE) && requested & POLLOUT != 0 {
        revents |= POLLOUT;
    }
    if readiness.contains(Readiness::ERROR) {
        revents |= POLLERR;
    }
    if readiness.contains(Readiness::HANGUP) {
        revents |= POLLHUP;
    }
    if readiness.contains(Readiness::INVALID) {
        revents |= POLLNVAL;
    }
    revents
}

/// Query one descriptor and return the Linux `revents` word.
fn poll_entry_revents(slot: usize, fd: i32, events: i16) -> i16 {
    if fd < 0 {
        return 0;
    }
    let readiness = poll_request(
        slot,
        PollRequest {
            fd,
            readable: events & POLLIN != 0,
            writable: events & POLLOUT != 0,
        },
    );
    linux_revents(readiness, events)
}

/// Scan one already-validated `pollfd` byte buffer and write every `revents`.
fn scan_poll_buffer(slot: usize, buffer: &mut [u8]) -> KernelResult<i64> {
    let nfds = buffer.len() / POLLFD_SIZE;
    let mut ready = 0i64;
    for index in 0..nfds {
        let offset = index * POLLFD_SIZE;
        let fd = i32::from_le_bytes([
            buffer[offset],
            buffer[offset + 1],
            buffer[offset + 2],
            buffer[offset + 3],
        ]);
        let events = i16::from_le_bytes([buffer[offset + 4], buffer[offset + 5]]);
        let revents = poll_entry_revents(slot, fd, events);
        buffer[offset + 6..offset + 8].copy_from_slice(&revents.to_le_bytes());
        if revents != 0 {
            ready += 1;
        }
    }
    Ok(ready)
}

/// Validate the Linux poll descriptor limit and service count policy.
fn validate_poll_nfds(nfds: usize) -> KernelResult<()> {
    match u64::try_from(nfds) {
        Ok(count) if count <= MAX_POLL_FDS => {}
        _ => return Err(KernelError::InvalidArgument),
    }
    crate::kernel_services::poll_support::validate_poll_count(nfds)
}

/// Scan one `pollfd` array and write every `revents`.
///
/// Returns the number of descriptors with non-zero `revents`. Negative
/// descriptors are ignored and closed descriptors report `POLLNVAL`.
pub(super) fn poll_scan(slot: usize, fds_ptr: u64, nfds: usize) -> KernelResult<i64> {
    if nfds == 0 {
        return Ok(0);
    }
    validate_poll_nfds(nfds)?;
    let len = nfds
        .checked_mul(POLLFD_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    let Some(mut buffer) = user_slice_mut(fds_ptr, len) else {
        return Err(KernelError::Fault);
    };
    let ready = scan_poll_buffer(slot, buffer.as_mut_slice())?;
    buffer.commit()?;
    Ok(ready)
}

/// Completion hook: scan a poll array in the target address-space root.
fn poll_scan_for_root(root: Frame, slot: usize, fds_ptr: u64, nfds: usize) -> KernelResult<i64> {
    if nfds == 0 {
        return Ok(0);
    }
    validate_poll_nfds(nfds)?;
    let len = nfds
        .checked_mul(POLLFD_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    let Some(mut buffer) = user_slice_mut_for(root, fds_ptr, len) else {
        return Err(KernelError::Fault);
    };
    let ready = scan_poll_buffer(slot, buffer.as_mut_slice())?;
    buffer.commit()?;
    Ok(ready)
}

/// Completion hook: earliest timerfd deadline in a blocked poll array.
fn poll_deadline_for_root(root: Frame, slot: usize, fds_ptr: u64, nfds: u64) -> Option<u64> {
    let nfds = usize::try_from(nfds).ok()?.min(MAX_POLL_FDS as usize);
    if nfds == 0 {
        return None;
    }
    let len = nfds.checked_mul(POLLFD_SIZE)?;
    let buffer = user_slice_for(root, fds_ptr, len)?;
    let mut earliest = None;
    for chunk in buffer.as_chunks::<POLLFD_SIZE>().0 {
        let fd = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if fd < 0 {
            continue;
        }
        let Some(timerfd) = fd_timerfd_object(slot, fd as u64) else {
            continue;
        };
        let Some(deadline) = timerfd.next_tick_deadline() else {
            continue;
        };
        earliest = Some(earliest.map_or(deadline, |current: u64| current.min(deadline)));
    }
    earliest
}

/// Serialize ready events into an already validated byte buffer.
fn write_epoll_events_buffer(buffer: &mut [u8], events: &[(Readiness, u64)]) -> usize {
    let count = buffer.len() / EPOLL_EVENT_SIZE;
    let limit = events.len().min(count);
    for (index, (readiness, data)) in events.iter().take(limit).enumerate() {
        let offset = index * EPOLL_EVENT_SIZE;
        let event_events = linux_epoll_events(*readiness);
        buffer[offset..offset + 4].copy_from_slice(&event_events.to_le_bytes());
        buffer[offset + 4..offset + 12].copy_from_slice(&data.to_le_bytes());
    }
    limit
}

/// Write up to `maxevents` packed `epoll_event` records into user memory.
fn write_epoll_events(
    events_ptr: u64,
    maxevents: usize,
    events: &[(Readiness, u64)],
) -> KernelResult<usize> {
    if events.is_empty() || maxevents == 0 {
        return Ok(0);
    }
    let len = maxevents
        .checked_mul(EPOLL_EVENT_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    let Some(mut buffer) = user_slice_mut(events_ptr, len) else {
        return Err(KernelError::Fault);
    };
    let count = write_epoll_events_buffer(buffer.as_mut_slice(), events);
    buffer.commit()?;
    Ok(count)
}

/// Completion hook: serialize epoll events in the target root.
fn write_epoll_events_for_root(
    root: Frame,
    events_ptr: u64,
    maxevents: usize,
    events: &[(Readiness, u64)],
) -> KernelResult<usize> {
    if events.is_empty() || maxevents == 0 {
        return Ok(0);
    }
    let len = maxevents
        .checked_mul(EPOLL_EVENT_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    let Some(mut buffer) = user_slice_mut_for(root, events_ptr, len) else {
        return Err(KernelError::Fault);
    };
    let count = write_epoll_events_buffer(buffer.as_mut_slice(), events);
    buffer.commit()?;
    Ok(count)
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
    let Some(op) = epoll_op_from_linux(op) else {
        return Errno::EINVAL.as_i64();
    };
    let (interest, data) = if op == EpollOp::Delete {
        (Interest::NONE, 0)
    } else {
        match read_user::<EpollEvent>(event_ptr) {
            Ok(event) => (interest_from_linux(event.events), event.data),
            Err(errno) => return errno.as_i64(),
        }
    };
    match fd_epoll_ctl(active_slot(), epfd, op, fd, interest, data) {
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
    if maxevents == 0 || maxevents > MAX_EPOLL_EVENTS {
        return Errno::EINVAL.as_i64();
    }
    let Ok(maxevents) = usize::try_from(maxevents) else {
        return Errno::EINVAL.as_i64();
    };
    if validate_epoll_count(maxevents).is_err() {
        return Errno::EINVAL.as_i64();
    }
    let len = match maxevents.checked_mul(EPOLL_EVENT_SIZE) {
        Some(len) => len,
        None => return Errno::EINVAL.as_i64(),
    };
    if !validate_user_write(events_ptr, len) {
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
    if maxevents == 0 || maxevents > MAX_EPOLL_EVENTS {
        return Errno::EINVAL.as_i64();
    }
    let (immediate, deadline) = match timespec_deadline(timeout) {
        Ok(timeout) => timeout,
        Err(errno) => return errno.as_i64(),
    };
    epoll_wait_common(epfd, events_ptr, maxevents, immediate, deadline)
}

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pollfd_layout_and_event_bits_match_linux_x86_64() {
        assert_eq!(size_of::<PollFd>(), 8);
        assert_eq!(core::mem::offset_of!(PollFd, fd), 0);
        assert_eq!(core::mem::offset_of!(PollFd, events), 4);
        assert_eq!(core::mem::offset_of!(PollFd, revents), 6);
        assert_eq!(POLLFD_SIZE, 8);
        assert_eq!(EPOLL_EVENT_SIZE, 12);
        assert_eq!(MAX_POLL_FDS, 1024);
        assert_eq!(MAX_EPOLL_EVENTS, 1024);
        assert_eq!(EPOLLIN, 0x0001);
        assert_eq!(EPOLLOUT, 0x0004);
        assert_eq!(EPOLLERR, 0x0008);
        assert_eq!(EPOLLHUP, 0x0010);
        assert_eq!(POLLIN, 0x0001);
        assert_eq!(POLLOUT, 0x0004);
        assert_eq!(POLLERR, 0x0008);
        assert_eq!(POLLHUP, 0x0010);
        assert_eq!(POLLNVAL, 0x0020);
    }

    #[test]
    fn readiness_maps_to_linux_revents() {
        let ready = Readiness::READABLE.union(Readiness::WRITABLE);
        assert_eq!(linux_revents(ready, POLLIN), POLLIN);
        assert_eq!(linux_revents(ready, POLLOUT), POLLOUT);
        assert_eq!(linux_revents(ready, POLLIN | POLLOUT), POLLIN | POLLOUT);
        assert_eq!(linux_revents(ready, 0), 0);

        let invalid = Readiness::INVALID;
        assert_eq!(linux_revents(invalid, 0), POLLNVAL);
        let closed = Readiness::HANGUP.union(Readiness::ERROR);
        assert_eq!(linux_revents(closed, 0), POLLERR | POLLHUP);
    }

    #[test]
    fn epoll_event_serialization_is_packed_little_endian() {
        let mut buffer = [0u8; 2 * EPOLL_EVENT_SIZE];
        let ready = Readiness::READABLE.union(Readiness::ERROR);
        let count = write_epoll_events_buffer(&mut buffer, &[(ready, 0x0102_0304_0506_0708)]);
        assert_eq!(count, 1);
        assert_eq!(&buffer[0..4], &(EPOLLIN | EPOLLERR).to_le_bytes());
        assert_eq!(&buffer[4..12], &0x0102_0304_0506_0708u64.to_le_bytes());
    }

    #[test]
    fn linux_epoll_translation_roundtrips_interest_and_readiness() {
        let interest = interest_from_linux(
            EPOLLIN | EPOLLOUT | EPOLLPRI | EPOLLET | EPOLLONESHOT | EPOLLRDNORM,
        );
        assert!(interest.contains(Interest::READABLE));
        assert!(interest.contains(Interest::WRITABLE));
        assert!(interest.contains(Interest::PRIORITY));
        assert!(interest.contains(Interest::EDGE_TRIGGERED));
        assert!(interest.contains(Interest::ONESHOT));
        let ready = Readiness::READABLE
            .union(Readiness::WRITABLE)
            .union(Readiness::ERROR)
            .union(Readiness::HANGUP);
        assert_eq!(
            linux_epoll_events(ready),
            EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP
        );
        assert_eq!(epoll_op_from_linux(EPOLL_CTL_ADD), Some(EpollOp::Add));
        assert_eq!(epoll_op_from_linux(EPOLL_CTL_DEL), Some(EpollOp::Delete));
        assert_eq!(epoll_op_from_linux(EPOLL_CTL_MOD), Some(EpollOp::Modify));
        assert_eq!(epoll_op_from_linux(9), None);
    }

    #[test]
    fn poll_scan_and_root_hook_read_and_write_pollfd_array() {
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
        const ADDR: usize = 0x0072_0000;
        static PAGE: AtomicUsize = AtomicUsize::new(0);
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        crate::kernel_services::vfs::init().unwrap();
        crate::kernel_services::fd::fd_init(0).unwrap();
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
        let (read_fd, write_fd) = crate::kernel_services::fd::fd_pipe(0, false, false).unwrap();
        crate::kernel_services::fd::fd_write(0, write_fd, b"x").unwrap();
        let mut record = [0u8; POLLFD_SIZE];
        record[0..4].copy_from_slice(&(read_fd as i32).to_le_bytes());
        record[4..6].copy_from_slice(&POLLIN.to_le_bytes());
        let mut buffer =
            crate::kernel_services::user_mem::user_slice_mut(base, POLLFD_SIZE).unwrap();
        buffer.copy_from_slice(&record);
        buffer.commit().unwrap();

        assert_eq!(poll_scan(0, base, 1).unwrap(), 1);
        let bytes = crate::kernel_services::user_mem::user_slice(base, POLLFD_SIZE).unwrap();
        assert_eq!(i16::from_le_bytes([bytes[6], bytes[7]]), POLLIN);

        let mut buffer =
            crate::kernel_services::user_mem::user_slice_mut(base, POLLFD_SIZE).unwrap();
        buffer[6] = 0;
        buffer[7] = 0;
        buffer.commit().unwrap();
        assert_eq!(poll_scan_for_root(Frame::default(), 0, base, 1).unwrap(), 1);
        let bytes = crate::kernel_services::user_mem::user_slice(base, POLLFD_SIZE).unwrap();
        assert_eq!(i16::from_le_bytes([bytes[6], bytes[7]]), POLLIN);

        crate::kernel_services::fd::fd_close(0, read_fd).unwrap();
        crate::kernel_services::fd::fd_close(0, write_fd).unwrap();
        crate::kernel_services::fd::fd_close_all(0);
        crate::kernel_services::fd::fd_init(0).unwrap();
    }

    #[test]
    fn negative_descriptors_report_no_events() {
        assert_eq!(poll_entry_revents(0, -1, POLLIN | POLLOUT), 0);
    }
}
