//! Linux adapter over the neutral POSIX timer service.
//!
//! The Linux `sigaction`-style `sigevent` payload and the `itimerspec`
//! userspace layout/copies live here; the service receives a neutral
//! [`TimerCreateRequest`], nanosecond values and returns neutral timer state.

use core::mem::size_of;

use crate::structs::{Itimerspec, SigEvent};
use abi_linux::signal::{SIGALRM, SIGRTMAX, sigev};
use abi_linux::{Errno, ErrnoExt};

use crate::dispatch::user::{read_user, validate_user_write};
use crate::kernel_services::signals::{TimerCreateRequest, TimerNotification};
use crate::kernel_services::timer;

use super::super::signal::service_signal;
use super::{nanos_to_timespec, timespec_to_nanos};

/// Linux `TIMER_ABSTIME` flag of `timer_settime(2)`.
const TIMER_ABSTIME: u32 = 1;

/// Decode a Linux `timer_t` argument as a non-negative integer id.
fn decode_timer_id(value: u64) -> Result<i32, Errno> {
    let id = value as u32 as i32;
    if id < 0 { Err(Errno::EINVAL) } else { Ok(id) }
}

fn timer_signal(signo: i32) -> Result<u64, Errno> {
    if !(1..=SIGRTMAX).contains(&signo) {
        return Err(Errno::EINVAL);
    }
    service_signal(signo as u64).ok_or(Errno::EINVAL)
}

/// `timer_create(clockid, sev, timerid)`.
pub(in crate::dispatch) fn sys_timer_create(clockid: u64, sev: u64, timerid: u64) -> i64 {
    let event = if sev == 0 {
        SigEvent {
            sigev_value: 0,
            sigev_signo: SIGALRM,
            sigev_notify: sigev::SIGNAL,
            sigev_notify_thread_id: 0,
            __pad: [0; 5],
        }
    } else {
        match read_user::<SigEvent>(sev) {
            Ok(event) => event,
            Err(errno) => return errno.as_i64(),
        }
    };
    let notification = match event.sigev_notify {
        sigev::SIGNAL => match timer_signal(event.sigev_signo) {
            Ok(signal) => TimerNotification::Signal { signal },
            Err(errno) => return errno.as_i64(),
        },
        sigev::NONE => TimerNotification::None,
        sigev::THREAD => TimerNotification::Thread {
            tid: event.sigev_notify_thread_id,
        },
        sigev::THREAD_ID => match timer_signal(event.sigev_signo) {
            Ok(signal) => TimerNotification::ThreadId {
                signal,
                tid: event.sigev_notify_thread_id,
            },
            Err(errno) => return errno.as_i64(),
        },
        _ => return Errno::EINVAL.as_i64(),
    };
    if timer::clock_kind(clockid as i32).is_none() {
        return Errno::EINVAL.as_i64();
    }
    if !validate_user_write(timerid, size_of::<i32>()) {
        return Errno::EFAULT.as_i64();
    }
    let request = TimerCreateRequest {
        clockid,
        value: event.sigev_value,
        notification,
    };
    let id = match timer::create_timer(request) {
        Ok(id) => id,
        Err(error) => return error.as_errno().as_i64(),
    };
    let result = super::write_user_bytes(timerid, &id.to_le_bytes());
    if result != 0 {
        let _ = timer::delete_timer(id);
        return result;
    }
    0
}

/// `timer_settime(timerid, flags, new, old)`.
pub(in crate::dispatch) fn sys_timer_settime(
    timerid: u64,
    flags: u64,
    new_ptr: u64,
    old_ptr: u64,
) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    if flags & !TIMER_ABSTIME != 0 {
        return Errno::EINVAL.as_i64();
    }
    let id = match decode_timer_id(timerid) {
        Ok(id) => id,
        Err(errno) => return errno.as_i64(),
    };
    if new_ptr == 0 {
        return Errno::EFAULT.as_i64();
    }
    let new = match read_user::<Itimerspec>(new_ptr) {
        Ok(new) => new,
        Err(errno) => return errno.as_i64(),
    };
    let value_ns = match timespec_to_nanos(new.it_value) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    let interval_ns = match timespec_to_nanos(new.it_interval) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    if old_ptr != 0 && !validate_user_write(old_ptr, size_of::<Itimerspec>()) {
        return Errno::EFAULT.as_i64();
    }
    let update = match timer::set_timer_time(id, flags & TIMER_ABSTIME != 0, value_ns, interval_ns)
    {
        Ok(update) => update,
        Err(error) => return error.as_errno().as_i64(),
    };
    if old_ptr != 0 {
        return super::write_user_bytes(
            old_ptr,
            &super::itimerspec_bytes(Itimerspec {
                it_interval: nanos_to_timespec(update.old_interval_ns),
                it_value: nanos_to_timespec(update.old_value_ns),
            }),
        );
    }
    0
}

/// `timer_gettime(timerid, curr)`.
pub(in crate::dispatch) fn sys_timer_gettime(timerid: u64, curr_ptr: u64) -> i64 {
    let id = match decode_timer_id(timerid) {
        Ok(id) => id,
        Err(errno) => return errno.as_i64(),
    };
    let (value_ns, interval_ns) = match timer::timer_time(id) {
        Ok(time) => time,
        Err(error) => return error.as_errno().as_i64(),
    };
    super::write_user_bytes(
        curr_ptr,
        &super::itimerspec_bytes(Itimerspec {
            it_interval: nanos_to_timespec(interval_ns),
            it_value: nanos_to_timespec(value_ns),
        }),
    )
}

/// `timer_getoverrun(timerid)`.
pub(in crate::dispatch) fn sys_timer_getoverrun(timerid: u64) -> i64 {
    let id = match decode_timer_id(timerid) {
        Ok(id) => id,
        Err(errno) => return errno.as_i64(),
    };
    match timer::timer_overrun(id) {
        Ok(overrun) => i64::from(overrun),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `timer_delete(timerid)`.
pub(in crate::dispatch) fn sys_timer_delete(timerid: u64) -> i64 {
    let id = match decode_timer_id(timerid) {
        Ok(id) => id,
        Err(errno) => return errno.as_i64(),
    };
    match timer::delete_timer(id) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}
