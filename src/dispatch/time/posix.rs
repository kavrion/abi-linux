//! Linux adapter over the neutral POSIX timer service.
//!
//! The Linux `sigaction`-style `sigevent` payload is decoded here; the service
//! receives a neutral [`TimerCreateRequest`] and the boolean absolute-time flag
//! of `timer_settime`.

use crate::structs::SigEvent;
use abi_linux::signal::{SIGALRM, SIGRTMAX, sigev};
use abi_linux::{Errno, ErrnoExt};

use crate::dispatch::user::read_user;
use crate::kernel_services::signals::{TimerCreateRequest, TimerNotification};

use super::super::signal::service_signal;

/// Linux `TIMER_ABSTIME` flag of `timer_settime(2)`.
const TIMER_ABSTIME: u32 = 1;

fn as_i64(result: kernel_core::KernelResult<i64>) -> i64 {
    match result {
        Ok(value) => value,
        Err(error) => error.as_errno().as_i64(),
    }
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
    let request = TimerCreateRequest {
        clockid,
        value: event.sigev_value,
        notification,
    };
    as_i64(crate::kernel_services::timer::sys_timer_create(request, timerid).map(|()| 0))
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
    let absolute = flags & TIMER_ABSTIME != 0;
    as_i64(
        crate::kernel_services::timer::sys_timer_settime(timerid, absolute, new_ptr, old_ptr)
            .map(|()| 0),
    )
}

/// `timer_gettime(timerid, curr)`.
pub(in crate::dispatch) fn sys_timer_gettime(timerid: u64, curr_ptr: u64) -> i64 {
    as_i64(crate::kernel_services::timer::sys_timer_gettime(timerid, curr_ptr).map(|()| 0))
}

/// `timer_getoverrun(timerid)`.
pub(in crate::dispatch) fn sys_timer_getoverrun(timerid: u64) -> i64 {
    match crate::kernel_services::timer::sys_timer_getoverrun(timerid) {
        Ok(overrun) => i64::from(overrun),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `timer_delete(timerid)`.
pub(in crate::dispatch) fn sys_timer_delete(timerid: u64) -> i64 {
    as_i64(crate::kernel_services::timer::sys_timer_delete(timerid).map(|()| 0))
}
