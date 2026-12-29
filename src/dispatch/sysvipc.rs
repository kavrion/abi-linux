//! System V IPC message queues and semaphores (Linux x86_64 ABI).
//!
//! The Linux layouts, flag numbers and message/semaphore state live in this
//! module tree (`uapi`, `message`, `semaphore`). The neutral service keeps the
//! request types stored in `Pending` and invokes the installed completion
//! hooks with the target address space active.

mod message;
mod semaphore;
#[cfg(test)]
mod tests;
mod uapi;

use abi_linux::ErrnoExt;
use abi_linux::structs::Timespec;

use crate::kernel_services::sysvipc::Caller;
use crate::kernel_services::user_mem::read_user;

use uapi::parse_message_receive_flags;

/// Install the SysV IPC completion hooks in the neutral service.
pub(super) fn install_hooks() {
    crate::kernel_services::sysvipc::set_message_receive_hook(message::receive_hook);
    crate::kernel_services::sysvipc::set_semaphore_op_hook(semaphore::op_hook);
}

fn result(value: kernel_core::KernelResult<i64>) -> i64 {
    match value {
        Ok(value) => value,
        Err(error) => error.as_errno().as_i64(),
    }
}

fn as_i32(value: u64) -> i32 {
    value as u32 as i32
}

fn as_i64(value: u64) -> i64 {
    value as i64
}

fn current_caller() -> Caller {
    Caller {
        uid: crate::kernel_services::process::current_euid().unwrap_or(0),
        gid: crate::kernel_services::process::current_egid().unwrap_or(0),
        pid: i32::try_from(crate::kernel_services::process::current_pid()).unwrap_or(i32::MAX),
    }
}

/// `msgget(key, msgflg)`.
pub(crate) fn sys_msgget(key_arg: u64, flags_arg: u64) -> i64 {
    let key = as_i32(key_arg);
    let flags = as_i32(flags_arg);
    match message::msgget(key, flags, current_caller()) {
        Ok(id) => i64::from(id),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `msgsnd(msqid, msgp, msgsz, msgflg)`.
pub(crate) fn sys_msgsnd(msqid_arg: u64, msgp: u64, msgsz_arg: u64, msgflg_arg: u64) -> i64 {
    let msqid = as_i32(msqid_arg);
    let flags = as_i32(msgflg_arg);
    result(message::msgsnd(
        msqid,
        msgp,
        msgsz_arg,
        flags,
        current_caller(),
    ))
}

/// `msgrcv(msqid, msgp, msgsz, msgtyp, msgflg)`.
pub(crate) fn sys_msgrcv(
    msqid_arg: u64,
    msgp: u64,
    msgsz_arg: u64,
    msgtyp_arg: u64,
    msgflg_arg: u64,
) -> i64 {
    let msqid = as_i32(msqid_arg);
    let selector = as_i64(msgtyp_arg);
    let flags = as_i32(msgflg_arg);
    let flags = match parse_message_receive_flags(flags) {
        Ok(flags) => flags,
        Err(errno) => return errno.as_i64(),
    };
    let caller = current_caller();
    let root = crate::kernel_services::process::current_root().unwrap_or_default();
    match message::try_msg_recv(msqid, msgp, msgsz_arg, selector, flags, root, caller) {
        Ok(crate::kernel_services::sysvipc::MessageReceiveOutcome::Received(length)) => {
            length as i64
        }
        Ok(crate::kernel_services::sysvipc::MessageReceiveOutcome::WouldBlock) => {
            if flags.nonblock {
                return abi_linux::Errno::ENOMSG.as_i64();
            }
            match crate::kernel_services::process::block_on_msg_recv(
                msqid, msgp, msgsz_arg, selector, flags,
            ) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `msgctl(msqid, cmd, buf)`.
pub(crate) fn sys_msgctl(msqid_arg: u64, cmd_arg: u64, buf: u64) -> i64 {
    let msqid = as_i32(msqid_arg);
    let cmd = as_i32(cmd_arg);
    result(message::msgctl(msqid, cmd, buf, current_caller()))
}

/// `semget(key, nsems, semflg)`.
pub(crate) fn sys_semget(key_arg: u64, nsems_arg: u64, flags_arg: u64) -> i64 {
    let key = as_i32(key_arg);
    let nsems = as_i32(nsems_arg);
    let flags = as_i32(flags_arg);
    match semaphore::semget(key, nsems, flags, current_caller()) {
        Ok(id) => i64::from(id),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `semop(semid, sops, nsops)`.
pub(crate) fn sys_semop(semid_arg: u64, sops_ptr: u64, nsops_arg: u64) -> i64 {
    let semid = as_i32(semid_arg);
    result(semaphore::semop(
        semid,
        sops_ptr,
        nsops_arg,
        current_caller(),
    ))
}

/// `semtimedop(semid, sops, nsops, timeout)`.
pub(crate) fn sys_semtimedop(
    semid_arg: u64,
    sops_ptr: u64,
    nsops_arg: u64,
    timeout_ptr: u64,
) -> i64 {
    if timeout_ptr != 0 {
        let timeout = match read_user::<Timespec>(timeout_ptr) {
            Ok(timeout) => timeout,
            Err(error) => return error.as_errno().as_i64(),
        };
        if timeout.tv_sec < 0 || timeout.tv_nsec < 0 || timeout.tv_nsec >= 1_000_000_000 {
            return abi_linux::Errno::EINVAL.as_i64();
        }
    }
    sys_semop(semid_arg, sops_ptr, nsops_arg)
}

/// `semctl(semid, semnum, cmd, arg)`.
pub(crate) fn sys_semctl(semid_arg: u64, semnum_arg: u64, cmd_arg: u64, arg: u64) -> i64 {
    let semid = as_i32(semid_arg);
    let semnum = as_i32(semnum_arg);
    let cmd = as_i32(cmd_arg);
    result(semaphore::semctl(semid, semnum, cmd, arg, current_caller()))
}
