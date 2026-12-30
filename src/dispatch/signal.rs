//! Signal-related syscalls.

use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::signal::{self as abi, SI_TKILL, SIGRTMAX, action as linux_action, sfd, sig};
use abi_linux::structs::Timespec;
use kernel_core::arch::monotonic_nanos;
use kernel_core::mem::Frame;

use crate::kernel_services::process::SignalWaitInfo;
use crate::kernel_services::signals::{
    self as service_signals, MaskOperation, SigAction, SignalOrigin, action as service_action,
};

use super::decode_pid;
use super::user::{
    read_user, read_user_u64, user_slice, user_slice_mut, user_slice_mut_for, validate_user_write,
};
use super::{KERNEL_SIGSET_SIZE, SIGACTION_SIZE};

/// `siginfo_t` size on x86_64.
const SIGINFO_SIZE: usize = 128;

/// Raw x86_64 `struct sigaction` layout used by the Linux ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LinuxSigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

/// Explicit Linux signal number (1..=64) to neutral KNA-1 event table.
///
/// Index `n - 1` holds the Linux signal number `n` and its neutral event
/// code. The table is exhaustive for every valid Linux signal, including
/// `SIGSTKFLT`, `SIGVTALRM`, `SIGPROF`, `SIGIO`, `SIGPWR`, `SIGSYS`, the
/// library-reserved realtime codes 32/33 and the realtime range 34..=64.
/// Signal `0` is handled separately as the existence-check sentinel.
#[rustfmt::skip]
const SERVICE_SIGNAL_TABLE: [(u64, u64); 64] = [
    (abi::SIGHUP as u64, service_signals::HANGUP), (abi::SIGINT as u64, service_signals::INTERRUPT), (abi::SIGQUIT as u64, service_signals::QUIT), (abi::SIGILL as u64, service_signals::ILLEGAL), (abi::SIGTRAP as u64, service_signals::TRAP), (abi::SIGABRT as u64, service_signals::ABORT), (abi::SIGBUS as u64, service_signals::BUS_ERROR), (abi::SIGFPE as u64, service_signals::FPU_ERROR), (abi::SIGKILL as u64, service_signals::KILL), (abi::SIGUSR1 as u64, service_signals::USER1), (abi::SIGSEGV as u64, service_signals::SEGV), (abi::SIGUSR2 as u64, service_signals::USER2), (abi::SIGPIPE as u64, service_signals::PIPE), (abi::SIGALRM as u64, service_signals::ALARM), (abi::SIGTERM as u64, service_signals::TERMINATE), (abi::SIGSTKFLT as u64, service_signals::STACK_FAULT),
    (abi::SIGCHLD as u64, service_signals::CHILD), (abi::SIGCONT as u64, service_signals::CONTINUE), (abi::SIGSTOP as u64, service_signals::STOP), (abi::SIGTSTP as u64, service_signals::TSTP), (abi::SIGTTIN as u64, service_signals::TTIN), (abi::SIGTTOU as u64, service_signals::TTOU), (abi::SIGURG as u64, service_signals::URGENT), (abi::SIGXCPU as u64, service_signals::CPU_LIMIT), (abi::SIGXFSZ as u64, service_signals::FILE_LIMIT), (abi::SIGVTALRM as u64, service_signals::VIRTUAL_ALARM), (abi::SIGPROF as u64, service_signals::PROFILING), (abi::SIGWINCH as u64, service_signals::WINDOW_CHANGE), (abi::SIGIO as u64, service_signals::ASYNC_IO), (abi::SIGPWR as u64, service_signals::POWER), (abi::SIGSYS as u64, service_signals::SYSCALL_TRAP), (service_signals::REALTIME_RESERVED_LOW, service_signals::REALTIME_RESERVED_LOW),
    (service_signals::REALTIME_RESERVED_HIGH, service_signals::REALTIME_RESERVED_HIGH), (abi::SIGRTMIN as u64, service_signals::REALTIME_MIN), (35, 35), (36, 36), (37, 37), (38, 38), (39, 39), (40, 40), (41, 41), (42, 42), (43, 43), (44, 44), (45, 45), (46, 46), (47, 47), (48, 48), (49, 49), (50, 50),
    (51, 51), (52, 52), (53, 53), (54, 54), (55, 55), (56, 56), (57, 57), (58, 58), (59, 59), (60, 60), (61, 61), (62, 62), (63, 63), (abi::SIGRTMAX as u64, service_signals::REALTIME_MAX),
];
/// Translate a Linux signal number into the neutral service event code.
///
/// Signal `0` is accepted as the existence-check sentinel and maps to `0`.
/// Every Linux signal `1..=64` maps through [`SERVICE_SIGNAL_TABLE`]; values
/// outside that range return `None`.
pub(super) fn service_signal(linux: u64) -> Option<u64> {
    if linux == 0 {
        return Some(0);
    }
    let index = usize::try_from(linux - 1).ok()?;
    SERVICE_SIGNAL_TABLE.get(index).map(|&(_, service)| service)
}

/// Translate a neutral service event code back into a Linux signal number.
///
/// Signal `0` maps to `0`; codes outside `1..=64` or absent from the table
/// return `None`.
pub(super) fn linux_signal(service: u64) -> Option<u64> {
    if service == 0 {
        return Some(0);
    }
    if !(1..=service_signals::REALTIME_MAX).contains(&service) {
        return None;
    }
    SERVICE_SIGNAL_TABLE
        .iter()
        .find(|&&(_, mapped)| mapped == service)
        .map(|&(linux, _)| linux)
}

/// Translate a neutral signal origin into the Linux `si_code` wire value.
///
/// Explicit queued notifications keep the opaque code supplied by the sender;
/// the remaining origins map to the Linux fixed negative codes.
pub(super) fn linux_si_code(origin: SignalOrigin) -> i32 {
    match origin {
        SignalOrigin::User => abi_linux::signal::SI_USER,
        SignalOrigin::Queued(code) => code,
        SignalOrigin::Timer => abi_linux::signal::SI_TIMER,
        SignalOrigin::ThreadDirected => abi_linux::signal::SI_TKILL,
    }
}

/// Translate Linux `sigaction` flags into the compact service flags.
///
/// Only known bits are kept; unknown Linux bits are ignored like the previous
/// raw-storage behavior did when consulting actions.
pub(super) fn translate_sa_flags(linux: u64) -> u64 {
    let linux = linux as u32;
    let mut service = 0u64;
    if linux & linux_action::SA_NOCLDSTOP != 0 {
        service |= service_action::NO_CHILD_STOP;
    }
    if linux & linux_action::SA_NOCLDWAIT != 0 {
        service |= service_action::NO_CHILD_WAIT;
    }
    if linux & linux_action::SA_SIGINFO != 0 {
        service |= service_action::DETAILED_INFO;
    }
    if linux & linux_action::SA_RESTORER != 0 {
        service |= service_action::RESTORER;
    }
    if linux & linux_action::SA_ONSTACK != 0 {
        service |= service_action::ON_STACK;
    }
    if linux & linux_action::SA_RESTART != 0 {
        service |= service_action::RESTART;
    }
    if linux & linux_action::SA_NODEFER != 0 {
        service |= service_action::NO_DEFER;
    }
    if linux & linux_action::SA_RESETHAND != 0 {
        service |= service_action::RESET_HANDLER;
    }
    service
}

/// Translate compact service action flags back into Linux `sigaction` flags.
pub(super) fn translate_sa_flags_to_linux(service: u64) -> u64 {
    let mut linux = 0u32;
    if service & service_action::NO_CHILD_STOP != 0 {
        linux |= linux_action::SA_NOCLDSTOP;
    }
    if service & service_action::NO_CHILD_WAIT != 0 {
        linux |= linux_action::SA_NOCLDWAIT;
    }
    if service & service_action::DETAILED_INFO != 0 {
        linux |= linux_action::SA_SIGINFO;
    }
    if service & service_action::RESTORER != 0 {
        linux |= linux_action::SA_RESTORER;
    }
    if service & service_action::ON_STACK != 0 {
        linux |= linux_action::SA_ONSTACK;
    }
    if service & service_action::RESTART != 0 {
        linux |= linux_action::SA_RESTART;
    }
    if service & service_action::NO_DEFER != 0 {
        linux |= linux_action::SA_NODEFER;
    }
    if service & service_action::RESET_HANDLER != 0 {
        linux |= linux_action::SA_RESETHAND;
    }
    u64::from(linux)
}

fn read_le_i32(bytes: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn put_i32(bytes: &mut [u8], offset: usize, value: i32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_user_bytes(ptr: u64, bytes: &[u8]) -> i64 {
    let Some(mut buffer) = user_slice_mut(ptr, bytes.len()) else {
        return Errno::EFAULT.as_i64();
    };
    buffer.copy_from_slice(bytes);
    match buffer.commit() {
        Ok(()) => 0,
        Err(error) => Errno::from(error).as_i64(),
    }
}

fn write_user_u64_value(ptr: u64, value: u64) -> i64 {
    write_user_bytes(ptr, &value.to_le_bytes())
}

fn linux_sigaction_bytes(action: LinuxSigAction) -> [u8; SIGACTION_SIZE] {
    let mut bytes = [0u8; SIGACTION_SIZE];
    put_u64(&mut bytes, 0, action.handler);
    put_u64(&mut bytes, 8, action.flags);
    put_u64(&mut bytes, 16, action.restorer);
    put_u64(&mut bytes, 24, action.mask);
    bytes
}

/// Serialize one neutral signal-wait payload as a 128-byte Linux `siginfo_t`.
///
/// Layout: `si_signo` at 0, `si_errno` at 4, `si_code` at 8 and the `_kill`/
/// `_rt` union at 16 (`si_pid`, `si_uid`, `si_value`).
pub(super) fn signal_wait_siginfo(info: SignalWaitInfo) -> [u8; SIGINFO_SIZE] {
    let mut bytes = [0u8; SIGINFO_SIZE];
    let linux = linux_signal(info.signal).unwrap_or(0);
    put_i32(&mut bytes, 0, i32::try_from(linux).unwrap_or(0));
    put_i32(&mut bytes, 4, 0);
    put_i32(&mut bytes, 8, linux_si_code(info.origin));
    put_u32(&mut bytes, 16, info.pid);
    put_u32(&mut bytes, 20, info.uid);
    put_u64(&mut bytes, 24, info.value);
    bytes
}

/// Write one `rt_sigtimedwait` info record into userspace through the hook.
pub(super) fn signal_wait_writer(root: Frame, info_ptr: u64, info: Option<SignalWaitInfo>) -> bool {
    if info_ptr == 0 {
        return true;
    }
    let bytes = match info {
        Some(info) => signal_wait_siginfo(info),
        None => [0u8; SIGINFO_SIZE],
    };
    let Some(mut buffer) = user_slice_mut_for(root, info_ptr, SIGINFO_SIZE) else {
        return false;
    };
    buffer.copy_from_slice(&bytes);
    buffer.commit().is_ok()
}

/// Encoded size of one Linux `struct signalfd_siginfo`.
fn signalfd_event_size() -> usize {
    core::mem::size_of::<crate::structs::SignalfdSiginfo>()
}

/// Encode one neutral signalfd event as a Linux `struct signalfd_siginfo`.
pub(super) fn signalfd_event_encode(
    event: &crate::kernel_services::fd::SignalfdEvent,
    buffer: &mut [u8],
) -> bool {
    let size = signalfd_event_size();
    if buffer.len() < size {
        return false;
    }
    buffer[..size].fill(0);
    let linux = linux_signal(event.signal).unwrap_or(0);
    put_u32(buffer, 0, u32::try_from(linux).unwrap_or(0));
    put_i32(buffer, 4, 0);
    put_i32(buffer, 8, linux_si_code(event.origin));
    put_u32(buffer, 12, event.pid);
    put_u32(buffer, 16, event.uid);
    put_i32(buffer, 20, -1);
    put_i32(buffer, 44, event.value as i32);
    put_u64(buffer, 48, event.value);
    true
}

/// Install the Linux signalfd record codec in the descriptor service.
pub(super) fn install_signalfd_codec() {
    crate::kernel_services::fd::set_signalfd_codec(signalfd_event_size, signalfd_event_encode);
}

/// Validate a `sigqueue` signal number and read the `siginfo_t` payload.
///
/// Returns the neutral service event code with the queued payload.
fn read_queued_signal(signal: u64, info_ptr: u64) -> Result<(u64, i32, u64), Errno> {
    let linux = match i32::try_from(signal) {
        Ok(value) if (1..=SIGRTMAX).contains(&value) => value as u64,
        _ => return Err(Errno::EINVAL),
    };
    let bytes = user_slice(info_ptr, SIGINFO_SIZE).ok_or(Errno::EFAULT)?;
    let bytes = bytes.as_slice();
    if read_le_i32(bytes, 0) != linux as i32 {
        return Err(Errno::EINVAL);
    }
    let code = read_le_i32(bytes, 8);
    if code >= 0 || code == SI_TKILL {
        return Err(Errno::EPERM);
    }
    let signal = service_signal(linux).ok_or(Errno::EINVAL)?;
    Ok((signal, code, read_le_u64(bytes, 24)))
}

fn record_queued_siginfo(target_pid: u64, signal: u64, code: i32, value: u64) -> Option<usize> {
    let target = crate::kernel_services::process::process_info(target_pid)?;
    let sender_pid =
        u32::try_from(crate::kernel_services::process::current_pid()).unwrap_or(u32::MAX);
    let sender_uid = crate::kernel_services::process::current_uid().unwrap_or_default();
    crate::kernel_services::fd::store_queued_siginfo(
        target.slot,
        signal,
        crate::kernel_services::fd::QueuedSiginfo {
            origin: SignalOrigin::Queued(code),
            pid: sender_pid,
            uid: sender_uid,
            value,
        },
    );
    Some(target.slot)
}

/// Refresh signalfd caches and wake poll/epoll waiters of a signal target.
pub(super) fn wake_signal_waiters(pid: i64, signal: u64) {
    if signal != 0
        && pid > 0
        && let Some(target) = crate::kernel_services::process::process_info(pid as u64)
    {
        crate::kernel_services::fd::notify_signalfd_signal(target.slot, signal);
    }
    crate::kernel_services::process::wake_poll_waiters();
}

/// Send `signal` with a user `siginfo_t` payload to process `pid`.
pub(super) fn queue_signal_info_to_pid(pid: i64, signal: u64, info_ptr: u64) -> i64 {
    let (signal, code, value) = match read_queued_signal(signal, info_ptr) {
        Ok(payload) => payload,
        Err(errno) => return errno.as_i64(),
    };
    if pid <= 0 {
        return Errno::ESRCH.as_i64();
    }
    match crate::kernel_services::process::send_signal(pid, signal) {
        Ok(()) => {
            if let Some(slot) = record_queued_siginfo(pid as u64, signal, code, value) {
                crate::kernel_services::fd::notify_signalfd_signal(slot, signal);
            }
            crate::kernel_services::process::wake_poll_waiters();
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rt_sigqueueinfo(pid, sig, info)`: queue a signal with a `siginfo_t`.
pub(super) fn sys_rt_sigqueueinfo(pid: u64, signal: u64, info: u64) -> i64 {
    queue_signal_info_to_pid(decode_pid(pid), signal, info)
}

/// `rt_tgsigqueueinfo(tgid, tid, sig, info)`: queue a signal to one thread.
pub(super) fn sys_rt_tgsigqueueinfo(tgid: u64, tid: u64, signal: u64, info: u64) -> i64 {
    let (signal, code, value) = match read_queued_signal(signal, info) {
        Ok(payload) => payload,
        Err(errno) => return errno.as_i64(),
    };
    let tgid = decode_pid(tgid);
    let tid = decode_pid(tid);
    if tgid <= 0 || tid <= 0 {
        return Errno::ESRCH.as_i64();
    }
    match crate::kernel_services::process::tgkill(tgid, tid, signal) {
        Ok(()) => {
            if let Some(slot) = record_queued_siginfo(tid as u64, signal, code, value) {
                crate::kernel_services::fd::notify_signalfd_signal(slot, signal);
            }
            crate::kernel_services::process::wake_poll_waiters();
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `signalfd4(fd, mask, sizemask, flags)`: create or update a signalfd.
///
/// `sizemask` must be the 8-byte kernel `sigset_t`; `flags` may only contain
/// `SFD_CLOEXEC` and `SFD_NONBLOCK`. `fd == -1` installs a new descriptor,
/// while an existing signalfd replaces its mask and ignores the flags.
pub(super) fn sys_signalfd4(fd: u64, mask_ptr: u64, sizemask: u64, flags: u64) -> i64 {
    if sizemask != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let allowed = u64::from(sfd::CLOEXEC) | u64::from(sfd::NONBLOCK);
    if flags & !allowed != 0 {
        return Errno::EINVAL.as_i64();
    }
    let nonblock = flags & u64::from(sfd::NONBLOCK) != 0;
    let cloexec = flags & u64::from(sfd::CLOEXEC) != 0;
    let mask = match read_user_u64(mask_ptr) {
        Ok(mask) => mask,
        Err(errno) => return errno.as_i64(),
    };
    let slot = crate::kernel_services::process::current_resource_slot()
        .or_else(crate::kernel_services::process::current_index)
        .unwrap_or(0);
    let fd = fd as u32 as i32;
    if fd == -1 {
        return match crate::kernel_services::fd::fd_signalfd(slot, mask, nonblock, cloexec) {
            Ok(fd) => match i64::try_from(fd) {
                Ok(fd) => fd,
                Err(_) => Errno::EOVERFLOW.as_i64(),
            },
            Err(error) => error.as_errno().as_i64(),
        };
    }
    if fd < 0 {
        return Errno::EBADF.as_i64();
    }
    let fd = fd as u64;
    match crate::kernel_services::fd::fd_signalfd_update(slot, fd, mask) {
        Ok(()) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Read the kernel `struct sigaction` at `ptr` (32 bytes).
///
/// Layout: handler at 0, flags at 8, restorer at 16 and mask at 24. Every field
/// is read with [`read_user_u64`], so a null or out-of-window pointer (or one
/// that crosses the window end) yields `EFAULT`.
fn read_sigaction(ptr: u64) -> Result<SigAction, Errno> {
    let flags = ptr.checked_add(8).ok_or(Errno::EFAULT)?;
    let restorer = ptr.checked_add(16).ok_or(Errno::EFAULT)?;
    let mask = ptr.checked_add(24).ok_or(Errno::EFAULT)?;
    Ok(SigAction {
        handler: read_user_u64(ptr)?,
        flags: translate_sa_flags(read_user_u64(flags)?),
        restorer: read_user_u64(restorer)?,
        mask: read_user_u64(mask)?,
    })
}

/// `rt_sigaction(sig, act, oldact, sigsetsize)`.
///
/// Every signal in `1..=64` stores the 32-byte kernel `struct sigaction`
/// (`handler`@0, `flags`@8, `restorer`@16, `mask`@24) and writes the previous
/// action to `oldact`. `SIGKILL` and `SIGSTOP` cannot be captured: a handler
/// above `SIG_IGN` is `EINVAL`. A wrong `sigsetsize` is `EINVAL`, bad pointers
/// are `EFAULT` and a missing process table is `EAGAIN`.
pub(super) fn sys_rt_sigaction(sig: u64, act: u64, oldact: u64, sigsetsize: u64) -> i64 {
    if sig == 0 || sig > SIGRTMAX as u64 || sigsetsize != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let Some(service_sig) = service_signal(sig) else {
        return Errno::EINVAL.as_i64();
    };
    let new_action = if act != 0 {
        match read_sigaction(act) {
            Ok(action) => Some(action),
            Err(errno) => return errno.as_i64(),
        }
    } else {
        None
    };
    if let Some(action) = new_action
        && matches!(service_sig, service_signals::KILL | service_signals::STOP)
        && action.handler > service_signals::IGNORE_ACTION
    {
        return Errno::EINVAL.as_i64();
    }
    if oldact != 0 && !validate_user_write(oldact, SIGACTION_SIZE) {
        return Errno::EFAULT.as_i64();
    }
    let previous = crate::kernel_services::process::signal_action(service_sig);
    if let Some(action) = new_action
        && let Err(error) = crate::kernel_services::process::set_signal_action(service_sig, action)
    {
        return error.as_errno().as_i64();
    }
    if oldact != 0 {
        let raw = LinuxSigAction {
            handler: previous.handler,
            flags: translate_sa_flags_to_linux(previous.flags),
            restorer: previous.restorer,
            mask: previous.mask,
        };
        return write_user_bytes(oldact, &linux_sigaction_bytes(raw));
    }
    0
}

/// `rt_sigprocmask(how, set, oldset, sigsetsize)`: update the blocked mask.
///
/// `how` is 0 (block), 1 (unblock) or 2 (set). `set` and `oldset` are 8-byte
/// `sigset_t` values. `SIGKILL` can never be blocked: its bit is cleared before
/// the mask is stored.
pub(super) fn sys_rt_sigprocmask(how: u64, set_ptr: u64, oldset: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let how = match how {
        value if value == sig::BLOCK as u64 => MaskOperation::Block,
        value if value == sig::UNBLOCK as u64 => MaskOperation::Unblock,
        value if value == sig::SETMASK as u64 => MaskOperation::Set,
        _ => return Errno::EINVAL.as_i64(),
    };

    let old = crate::kernel_services::process::current_sig_blocked();
    if set_ptr != 0 {
        let set = match read_user_u64(set_ptr) {
            Ok(set) => set,
            Err(errno) => return errno.as_i64(),
        };
        let mask = match crate::kernel_services::process::signal_mask_after(old, set, how) {
            Ok(mask) => mask,
            Err(error) => return error.as_errno().as_i64(),
        };
        if let Err(error) = crate::kernel_services::process::set_current_sig_blocked(mask) {
            return error.as_errno().as_i64();
        }
    }
    if oldset != 0 {
        return write_user_u64_value(oldset, old);
    }
    0
}

/// `rt_sigpending(set)`: report the pending-and-unblocked signal mask.
pub(super) fn sys_rt_sigpending(ptr: u64) -> i64 {
    write_user_u64_value(ptr, crate::kernel_services::process::current_sig_pending())
}

/// `sizeof(stack_t)` on x86_64 (`sp`, `flags`, padding, `size`).
const STACK_T_SIZE: usize = 24;
/// Minimum alternate signal stack size accepted on x86_64 (glibc default).
const MINSIGSTKSZ: u64 = 2048;
/// `SS_ONSTACK`: the process is currently executing on its alternate stack.
const SS_ONSTACK: u32 = 1;
/// `SS_DISABLE`: alternate stack disabled (`stack_t.ss_flags` on x86_64).
const SS_DISABLE: u32 = 2;

fn encode_stack_t(stack: &crate::kernel_services::process::AltStack) -> [u8; STACK_T_SIZE] {
    let mut bytes = [0u8; STACK_T_SIZE];
    bytes[0..8].copy_from_slice(&stack.sp.to_le_bytes());
    let flags = if stack.is_disabled() { SS_DISABLE } else { 0 };
    bytes[8..12].copy_from_slice(&(flags as i32).to_le_bytes());
    bytes[16..24].copy_from_slice(&stack.size.to_le_bytes());
    bytes
}

/// `sigaltstack(ss, old_ss)`: store or query the per-process alternate stack.
///
/// `ss` is a 24-byte `stack_t` (`ss_sp` at 0, `ss_flags` at 8, `ss_size` at
/// 16). `ss_flags` may be 0 (enabled, `ss_size >= MINSIGSTKSZ`) or
/// `SS_DISABLE` (disabled with zero sp/size). `old_ss`, when non-null, receives
/// the previous state before `ss` is applied. Signal delivery switches to the
/// alternate stack when `SA_ONSTACK` is set and the stack is enabled.
pub(super) fn sys_sigaltstack(ss_ptr: u64, old_ss_ptr: u64) -> i64 {
    let previous = match crate::kernel_services::process::current_altstack() {
        Ok(stack) => stack,
        Err(error) => return error.as_errno().as_i64(),
    };
    if old_ss_ptr != 0 && !validate_user_write(old_ss_ptr, STACK_T_SIZE) {
        return Errno::EFAULT.as_i64();
    }
    let new_stack = if ss_ptr == 0 {
        None
    } else {
        let Some(bytes) = user_slice(ss_ptr, STACK_T_SIZE) else {
            return Errno::EFAULT.as_i64();
        };
        let bytes = bytes.as_slice();
        let sp = read_le_u64(bytes, 0);
        let flags = read_le_i32(bytes, 8) as u32;
        let size = read_le_u64(bytes, 16);
        if flags & !(SS_ONSTACK | SS_DISABLE) != 0 || flags & SS_ONSTACK != 0 {
            return Errno::EINVAL.as_i64();
        }
        if flags & SS_DISABLE != 0 {
            Some(crate::kernel_services::process::AltStack::disabled())
        } else {
            if size < MINSIGSTKSZ {
                return Errno::ENOMEM.as_i64();
            }
            if sp == 0 || sp.checked_add(size).is_none() {
                return Errno::EINVAL.as_i64();
            }
            Some(crate::kernel_services::process::AltStack::new(sp, size))
        }
    };
    if old_ss_ptr != 0 {
        let result = write_user_bytes(old_ss_ptr, &encode_stack_t(&previous));
        if result != 0 {
            return result;
        }
    }
    if let Some(stack) = new_stack
        && let Err(error) = crate::kernel_services::process::set_current_altstack(stack)
    {
        return error.as_errno().as_i64();
    }
    0
}

/// `rt_sigtimedwait(set, info, timeout, sigsetsize)`.
///
/// Consumes the lowest pending signal selected by the 8-byte `sigset_t` without
/// running its handler, writes an optional 128-byte `siginfo_t`, and returns
/// the signal number. With no pending selection the process blocks in
/// `Pending::SignalWait`; an optional `timespec` is a relative timeout mapped
/// to an absolute monotonic deadline (`EAGAIN` on expiry) and a deliverable
/// signal outside the set interrupts with `EINTR`. A zero timeout returns
/// `EAGAIN` when the set only becomes pending later.
pub(super) fn sys_rt_sigtimedwait(
    set_ptr: u64,
    info_ptr: u64,
    timeout_ptr: u64,
    sigsetsize: u64,
) -> i64 {
    if sigsetsize != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let mask = match read_user_u64(set_ptr) {
        Ok(mask) => mask,
        Err(errno) => return errno.as_i64(),
    };
    if info_ptr != 0 && !validate_user_write(info_ptr, SIGINFO_SIZE) {
        return Errno::EFAULT.as_i64();
    }
    let deadline_ns = if timeout_ptr == 0 {
        None
    } else {
        let timespec = match read_user::<Timespec>(timeout_ptr) {
            Ok(timespec) => timespec,
            Err(errno) => return errno.as_i64(),
        };
        let duration = match super::time::timespec_to_nanos(timespec) {
            Ok(duration) => duration,
            Err(errno) => return errno.as_i64(),
        };
        Some(monotonic_nanos().saturating_add(duration))
    };
    match crate::kernel_services::process::begin_sigtimedwait(mask, info_ptr, deadline_ns) {
        Ok(crate::kernel_services::process::SigTimedWaitOutcome::Signal { slot, signal }) => {
            let queued = crate::kernel_services::fd::take_queued_siginfo(slot, signal);
            if info_ptr != 0 {
                let info = crate::kernel_services::process::signal_wait_info(signal, queued);
                let result = write_user_bytes(info_ptr, &signal_wait_siginfo(info));
                if result != 0 {
                    return result;
                }
            }
            linux_signal(signal).unwrap_or(0) as i64
        }
        Ok(crate::kernel_services::process::SigTimedWaitOutcome::Interrupted) => {
            Errno::EINTR.as_i64()
        }
        Ok(crate::kernel_services::process::SigTimedWaitOutcome::TimedOut) => {
            Errno::EAGAIN.as_i64()
        }
        Ok(crate::kernel_services::process::SigTimedWaitOutcome::Blocked) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rt_sigsuspend(mask, sigsetsize)`: block until a signal is delivered.
///
/// The mask atomically replaces the blocked set and the old set is remembered
/// for `rt_sigreturn`. If a deliverable signal is already pending the call
/// returns 0 without blocking and the syscall exit hook builds the signal
/// frame; otherwise the process becomes `Blocked` and the hook saves its frame
/// until `kill`/`tgkill` or a child exit wakes it. The result is always 0.
pub(super) fn sys_rt_sigsuspend(mask: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let new_mask = if mask == 0 {
        0
    } else {
        match read_user_u64(mask) {
            Ok(value) => value,
            Err(errno) => return errno.as_i64(),
        }
    };
    match crate::kernel_services::process::begin_sigsuspend(new_mask) {
        Ok(_) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rt_sigreturn()`: restore the context saved by [`crate::kernel_services::signals::deliver`].
///
/// The current frame is rebuilt from the user stack and the saved mask is
/// restored on the process. Returns the interrupted syscall result (`rax`) so
/// the dispatcher stores it in the rebuilt frame; a missing frame or a bad
/// magic is `EFAULT`.
pub(super) fn sys_rt_sigreturn() -> i64 {
    let Some(frame) = kernel_core::arch::x86_64::syscall::current_frame() else {
        return Errno::EFAULT.as_i64();
    };
    match crate::kernel_services::signals::sigreturn(frame) {
        Some((result, mask)) => {
            let _ = crate::kernel_services::process::set_current_sig_blocked(mask);
            super::time::complete_interrupted_sleep();
            result
        }
        None => Errno::EFAULT.as_i64(),
    }
}

/// `kill(pid, sig)`: queue `sig` for a PID or process group.
///
/// `sig == 0` only checks existence. `pid > 0` names a process, `pid == 0` the
/// caller's process group and `pid < 0` the group `-pid`; no match is `ESRCH`.
/// Signals in `1..=64` become pending, and a blocked destination that does not
/// block the signal becomes runnable.
pub(super) fn sys_kill(pid: u64, signal: u64) -> i64 {
    let signal = match i32::try_from(signal) {
        Ok(signal) if (0..=SIGRTMAX).contains(&signal) => signal as u64,
        _ => return Errno::EINVAL.as_i64(),
    };
    let Some(service_signal) = service_signal(signal) else {
        return Errno::EINVAL.as_i64();
    };
    match crate::kernel_services::process::send_signal(decode_pid(pid), service_signal) {
        Ok(()) => {
            if service_signal != 0 {
                wake_signal_waiters(decode_pid(pid), service_signal);
            }
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `tgkill(tgid, tid, sig)`: deliver to one thread of a thread group.
///
/// There are no real threads, so `tgid` and `tid` must be the same existing
/// PID; otherwise the call is `ESRCH`.
pub(super) fn sys_tgkill(tgid: u64, tid: u64, signal: u64) -> i64 {
    let signal = match i32::try_from(signal) {
        Ok(signal) if (0..=SIGRTMAX).contains(&signal) => signal as u64,
        _ => return Errno::EINVAL.as_i64(),
    };
    let Some(service_signal) = service_signal(signal) else {
        return Errno::EINVAL.as_i64();
    };
    match crate::kernel_services::process::tgkill(decode_pid(tgid), decode_pid(tid), service_signal)
    {
        Ok(()) => {
            if service_signal != 0 {
                wake_signal_waiters(decode_pid(tid), service_signal);
            }
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
#[rustfmt::skip]
mod translation_tests {
    use super::*;

    #[test]
    fn signal_table_is_exhaustive_and_roundtrips_every_linux_signal() {
        assert_eq!(SERVICE_SIGNAL_TABLE.len(), 64);
        for index in 0..64u64 {
            let linux = index + 1;
            let (table_linux, service) = SERVICE_SIGNAL_TABLE[index as usize];
            assert_eq!(table_linux, linux);
            assert_eq!(service_signal(linux), Some(service));
            assert_eq!(linux_signal(service), Some(linux));
        }
        let named = [
            (abi::SIGSTKFLT as u64, service_signals::STACK_FAULT), (abi::SIGVTALRM as u64, service_signals::VIRTUAL_ALARM),
            (abi::SIGPROF as u64, service_signals::PROFILING), (abi::SIGIO as u64, service_signals::ASYNC_IO),
            (abi::SIGPWR as u64, service_signals::POWER), (abi::SIGSYS as u64, service_signals::SYSCALL_TRAP),
            (abi::SIGRTMIN as u64, service_signals::REALTIME_MIN), (abi::SIGRTMAX as u64, service_signals::REALTIME_MAX),
            (32, service_signals::REALTIME_RESERVED_LOW), (33, service_signals::REALTIME_RESERVED_HIGH),
        ];
        for (linux, service) in named { assert_eq!(service_signal(linux), Some(service)); }
        assert_eq!(service_signal(0), Some(0));
        assert_eq!(linux_signal(0), Some(0));
        for invalid in [65u64, u64::MAX] {
            assert_eq!(service_signal(invalid), None);
            assert_eq!(linux_signal(invalid), None);
        }
    }

    #[test]
    fn signal_wait_and_signalfd_records_encode_linux_signal_numbers() {
        use crate::kernel_services::fd::SignalfdEvent;
        use crate::kernel_services::signals::SignalOrigin;
        let origin = SignalOrigin::Timer;
        for index in 0..64u64 {
            let (linux, service) = SERVICE_SIGNAL_TABLE[index as usize];
            let info = SignalWaitInfo { signal: service, origin, pid: 7, uid: 1000, value: 9 };
            let siginfo = signal_wait_siginfo(info);
            assert_eq!(i32::from_le_bytes(siginfo[0..4].try_into().unwrap()) as u64, linux);
            let event = SignalfdEvent { signal: service, origin, pid: 7, uid: 1000, value: 9 };
            let mut buffer = [0u8; 128];
            assert!(signalfd_event_encode(&event, &mut buffer));
            assert_eq!(u32::from_le_bytes(buffer[0..4].try_into().unwrap()) as u64, linux);
        }
        let event = SignalfdEvent { signal: 65, origin, pid: 0, uid: 0, value: 0 };
        let mut buffer = [0u8; 128];
        assert!(signalfd_event_encode(&event, &mut buffer));
        assert_eq!(u32::from_le_bytes(buffer[0..4].try_into().unwrap()), 0);
        let info = SignalWaitInfo { signal: 65, origin, pid: 0, uid: 0, value: 0 };
        assert_eq!(i32::from_le_bytes(signal_wait_siginfo(info)[0..4].try_into().unwrap()), 0);
    }
}

#[cfg(test)]
mod altstack_tests;
