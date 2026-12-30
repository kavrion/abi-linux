//! `seccomp(2)` and dispatcher enforcement of classic BPF filters.

use abi_linux::ErrnoExt;
use alloc::vec::Vec;

use abi_linux::Errno;
use abi_linux::caps::CAP_SYS_ADMIN;
use abi_linux::seccomp::{
    BPF_MAXINSNS, SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_NEW_LISTENER,
    SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC, SECCOMP_FILTER_FLAG_TSYNC_ESRCH,
    SECCOMP_GET_ACTION_AVAIL, SECCOMP_GET_NOTIF_SIZES, SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG,
    SECCOMP_RET_TRAP, SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT, SockFprog,
};

use crate::seccomp::{self, SeccompResult};

use super::user::read_user;

fn current_instruction_pointer() -> u64 {
    kernel_core::arch::x86_64::syscall::current_frame()
        .and_then(kernel_core::arch::x86_64::syscall::read_frame)
        .map_or(0, |frame| frame.rip)
}

fn can_install() -> bool {
    crate::kernel_services::process::no_new_privs()
        || crate::kernel_services::process::current_credentials_or_root()
            .has_cap_effective(CAP_SYS_ADMIN)
}

/// Evaluate the installed filters before dispatching a syscall.
///
/// Returns `Some(value)` when the filter stack doesn't allow the call to run.
pub(crate) fn enforce(
    number: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
) -> Option<i64> {
    if !SeccompResult::filters_active() {
        return None;
    }
    let result = seccomp::evaluate_syscall(
        number as i32,
        [a1, a2, a3, a4, a5, a6],
        current_instruction_pointer(),
    );
    match result {
        SeccompResult::Allow | SeccompResult::Log => None,
        SeccompResult::Error(errno) => Some(-i64::from(errno)),
        SeccompResult::Trap => {
            seccomp::queue_sigsys_current(result);
            Some(Errno::ENOSYS.as_i64())
        }
        SeccompResult::KillThread => {
            seccomp::queue_sigsys_current(result);
            Some(Errno::ENOSYS.as_i64())
        }
        SeccompResult::KillProcess => {
            seccomp::queue_sigsys_current(result);
            Some(Errno::ENOSYS.as_i64())
        }
    }
}

fn supported_action(action: u32) -> bool {
    matches!(
        action & SECCOMP_RET_ACTION_FULL,
        SECCOMP_RET_KILL_PROCESS
            | SECCOMP_RET_KILL_THREAD
            | SECCOMP_RET_TRAP
            | SECCOMP_RET_ERRNO
            | SECCOMP_RET_LOG
            | SECCOMP_RET_ALLOW
    )
}

/// `seccomp(operation, flags, args)`.
pub(super) fn sys_seccomp(operation: u64, flags: u64, args_ptr: u64) -> i64 {
    let Ok(operation) = u32::try_from(operation) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    match operation {
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 {
                return Errno::EINVAL.as_i64();
            }
            if !can_install() {
                return Errno::EACCES.as_i64();
            }
            match seccomp::install_strict_filter() {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        SECCOMP_SET_MODE_FILTER => {
            let known = SECCOMP_FILTER_FLAG_TSYNC
                | SECCOMP_FILTER_FLAG_LOG
                | SECCOMP_FILTER_FLAG_SPEC_ALLOW
                | SECCOMP_FILTER_FLAG_NEW_LISTENER
                | SECCOMP_FILTER_FLAG_TSYNC_ESRCH;
            if flags & !known != 0 {
                return Errno::EINVAL.as_i64();
            }
            if flags & SECCOMP_FILTER_FLAG_NEW_LISTENER != 0 {
                return Errno::EOPNOTSUPP.as_i64();
            }
            if flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH != 0
                && flags & SECCOMP_FILTER_FLAG_TSYNC == 0
            {
                return Errno::EINVAL.as_i64();
            }
            if !can_install() {
                return Errno::EACCES.as_i64();
            }
            if args_ptr == 0 {
                return Errno::EFAULT.as_i64();
            }
            let program = match read_user::<SockFprog>(args_ptr) {
                Ok(program) => program,
                Err(errno) => return errno.as_i64(),
            };
            let len = usize::from(program.len);
            if len == 0 || len > BPF_MAXINSNS {
                return Errno::EINVAL.as_i64();
            }
            if program.filter == 0 {
                return Errno::EFAULT.as_i64();
            }
            let mut filter = Vec::new();
            if filter.try_reserve_exact(len).is_err() {
                return Errno::ENOMEM.as_i64();
            }
            for index in 0..len {
                let Some(ptr) = program.filter.checked_add((index * 8) as u64) else {
                    return Errno::EFAULT.as_i64();
                };
                let instruction = match read_user(ptr) {
                    Ok(instruction) => instruction,
                    Err(errno) => return errno.as_i64(),
                };
                filter.push(instruction);
            }
            if let Err(error) = seccomp::verify_filter(&filter) {
                return error.as_errno().as_i64();
            }
            let tsync = flags & SECCOMP_FILTER_FLAG_TSYNC != 0;
            match seccomp::install_filter(filter, tsync) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 {
                return Errno::EINVAL.as_i64();
            }
            if args_ptr == 0 {
                return Errno::EFAULT.as_i64();
            }
            let action = match read_user::<u32>(args_ptr) {
                Ok(action) => action,
                Err(errno) => return errno.as_i64(),
            };
            if supported_action(action) {
                0
            } else {
                Errno::EOPNOTSUPP.as_i64()
            }
        }
        SECCOMP_GET_NOTIF_SIZES => {
            if flags != 0 {
                return Errno::EINVAL.as_i64();
            }
            // User notifications are not implemented; report honestly.
            Errno::EOPNOTSUPP.as_i64()
        }
        _ => Errno::EINVAL.as_i64(),
    }
}

#[cfg(test)]
mod fast_path_tests {
    use super::*;
    use crate::kernel_services::process::test_support;
    use crate::seccomp::{SockFilter, install_filter, reset_all, verify_filter};
    use kernel_core::task::TaskState;

    #[test]
    fn enforce_returns_immediately_without_active_filters() {
        let _table_lock = test_support::TABLE_TEST_LOCK.lock();
        test_support::clear();
        reset_all();
        test_support::install(0, 100, TaskState::Running);
        test_support::set_current(0);

        assert!(!SeccompResult::filters_active());
        assert_eq!(enforce(39, 0, 0, 0, 0, 0, 0), None);

        let filter = alloc::vec![
            SockFilter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 0,
            },
            SockFilter {
                code: 0x15,
                jt: 0,
                jf: 1,
                k: 39,
            },
            SockFilter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ERRNO | 13,
            },
            SockFilter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ];
        assert_eq!(verify_filter(&filter), Ok(()));
        install_filter(filter, false).unwrap();
        assert!(SeccompResult::filters_active());
        assert_eq!(enforce(39, 0, 0, 0, 0, 0, 0), Some(-13));
        assert_eq!(enforce(1, 0, 0, 0, 0, 0, 0), None);

        reset_all();
        test_support::clear();
    }
}
