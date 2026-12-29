//! System V IPC message queues and semaphores.
//!
//! The neutral implementation lives in `crate::kernel_services::sysvipc`; this module
//! translates its `KernelResult` values into the Linux `-errno` convention and
//! re-exports the shared `Sembuf`/`Caller` types for the pending-syscall layer.

use abi_linux::ErrnoExt;

#[allow(unused_imports)]
pub(crate) use crate::kernel_services::sysvipc::{Caller, Sembuf, try_msg_recv, try_semop};

fn result(value: kernel_core::KernelResult<i64>) -> i64 {
    match value {
        Ok(value) => value,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `msgget(key, msgflg)`.
pub(crate) fn sys_msgget(key_arg: u64, flags_arg: u64) -> i64 {
    result(crate::kernel_services::sysvipc::sys_msgget(
        key_arg, flags_arg,
    ))
}

/// `msgsnd(msqid, msgp, msgsz, msgflg)`.
pub(crate) fn sys_msgsnd(msqid_arg: u64, msgp: u64, msgsz_arg: u64, msgflg_arg: u64) -> i64 {
    result(crate::kernel_services::sysvipc::sys_msgsnd(
        msqid_arg, msgp, msgsz_arg, msgflg_arg,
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
    result(crate::kernel_services::sysvipc::sys_msgrcv(
        msqid_arg, msgp, msgsz_arg, msgtyp_arg, msgflg_arg,
    ))
}

/// `msgctl(msqid, cmd, buf)`.
pub(crate) fn sys_msgctl(msqid_arg: u64, cmd_arg: u64, buf: u64) -> i64 {
    result(crate::kernel_services::sysvipc::sys_msgctl(
        msqid_arg, cmd_arg, buf,
    ))
}

/// `semget(key, nsems, semflg)`.
pub(crate) fn sys_semget(key_arg: u64, nsems_arg: u64, flags_arg: u64) -> i64 {
    result(crate::kernel_services::sysvipc::sys_semget(
        key_arg, nsems_arg, flags_arg,
    ))
}

/// `semop(semid, sops, nsops)`.
pub(crate) fn sys_semop(semid_arg: u64, sops_ptr: u64, nsops_arg: u64) -> i64 {
    result(crate::kernel_services::sysvipc::sys_semop(
        semid_arg, sops_ptr, nsops_arg,
    ))
}

/// `semtimedop(semid, sops, nsops, timeout)`.
pub(crate) fn sys_semtimedop(
    semid_arg: u64,
    sops_ptr: u64,
    nsops_arg: u64,
    timeout_ptr: u64,
) -> i64 {
    result(crate::kernel_services::sysvipc::sys_semtimedop(
        semid_arg,
        sops_ptr,
        nsops_arg,
        timeout_ptr,
    ))
}

/// `semctl(semid, semnum, cmd, arg)`.
pub(crate) fn sys_semctl(semid_arg: u64, semnum_arg: u64, cmd_arg: u64, arg: u64) -> i64 {
    result(crate::kernel_services::sysvipc::sys_semctl(
        semid_arg, semnum_arg, cmd_arg, arg,
    ))
}
