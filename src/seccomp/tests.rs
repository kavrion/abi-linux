//! Host tests for classic BPF verification, seccomp actions and filter state.

use alloc::vec::Vec;

use kernel_core::KernelError;
use kernel_core::task::TaskState;

use crate::kernel_services::process::{
    self, Credentials, ExecImage, apply_exec_credentials_current, no_new_privs, set_no_new_privs,
    test_support,
};
use crate::kernel_services::signals::SYSCALL_TRAP;

use super::*;

const SYS_READ: u32 = 0;
const SYS_WRITE: u32 = 1;
const SYS_RT_SIGRETURN: u32 = 15;
const SYS_GETPID: u32 = 39;
const SYS_EXIT: u32 = 60;
const SYS_GETTID: u32 = 186;

fn setup() {
    test_support::clear();
    reset_all();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_current(0);
    test_support::set_credentials(0, Credentials::root());
}

fn cleanup() {
    reset_all();
    test_support::clear();
}

fn load_nr() -> SockFilter {
    SockFilter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    }
}

fn jeq(k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter {
        code: 0x15,
        jt,
        jf,
        k,
    }
}

fn ret(k: u32) -> SockFilter {
    SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k,
    }
}

fn deny_nr_filter(nr: u32, action: u32) -> Vec<SockFilter> {
    alloc::vec![
        load_nr(),
        jeq(nr, 0, 1),
        ret(action),
        ret(SECCOMP_RET_ALLOW),
    ]
}

fn arch_filter() -> Vec<SockFilter> {
    alloc::vec![
        SockFilter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 4,
        },
        jeq(AUDIT_ARCH_X86_64, 1, 0),
        ret(SECCOMP_RET_KILL_PROCESS),
        ret(SECCOMP_RET_ALLOW),
    ]
}

#[test]
fn verifier_rejects_malformed_programs_and_accepts_valid_ones() {
    let valid = deny_nr_filter(39, SECCOMP_RET_ERRNO | 1);
    assert_eq!(verify_filter(&valid), Ok(()));

    assert_eq!(verify_filter(&[]), Err(KernelError::InvalidArgument));
    let too_long = alloc::vec![ret(SECCOMP_RET_ALLOW); BPF_MAXINSNS + 1];
    assert_eq!(verify_filter(&too_long), Err(KernelError::InvalidArgument));

    let bad_opcode = alloc::vec![
        SockFilter {
            code: 0xff,
            jt: 0,
            jf: 0,
            k: 0,
        },
        ret(SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_filter(&bad_opcode),
        Err(KernelError::InvalidArgument)
    );

    for offset in [1u32, 2, 64, 100] {
        let bad = alloc::vec![
            SockFilter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: offset,
            },
            ret(SECCOMP_RET_ALLOW),
        ];
        assert_eq!(
            verify_filter(&bad),
            Err(KernelError::InvalidArgument),
            "offset {offset}"
        );
    }
    let indirect = alloc::vec![
        SockFilter {
            code: 0x40,
            jt: 0,
            jf: 0,
            k: 0,
        },
        ret(SECCOMP_RET_ALLOW),
    ];
    assert_eq!(verify_filter(&indirect), Err(KernelError::InvalidArgument));

    let jump_out = alloc::vec![load_nr(), jeq(0, 5, 0), ret(SECCOMP_RET_ALLOW)];
    assert_eq!(verify_filter(&jump_out), Err(KernelError::InvalidArgument));
    let no_ret = alloc::vec![load_nr()];
    assert_eq!(verify_filter(&no_ret), Err(KernelError::InvalidArgument));
    let div_zero = alloc::vec![
        SockFilter {
            code: 0x34,
            jt: 0,
            jf: 0,
            k: 0,
        },
        ret(SECCOMP_RET_ALLOW),
    ];
    assert_eq!(verify_filter(&div_zero), Err(KernelError::InvalidArgument));
    for action in [SECCOMP_RET_TRACE, SECCOMP_RET_USER_NOTIF, 0x1234_0000] {
        let bad = alloc::vec![ret(action)];
        assert_eq!(
            verify_filter(&bad),
            Err(KernelError::InvalidArgument),
            "action {action:#x}"
        );
    }
    let bad_mem = alloc::vec![
        SockFilter {
            code: 0x02,
            jt: 0,
            jf: 0,
            k: 16,
        },
        ret(SECCOMP_RET_ALLOW),
    ];
    assert_eq!(verify_filter(&bad_mem), Err(KernelError::InvalidArgument));
}

#[test]
fn interpreter_evaluates_nr_arch_args_and_errno_data() {
    let filter = deny_nr_filter(SYS_GETPID, SECCOMP_RET_ERRNO | 13);
    assert_eq!(verify_filter(&filter), Ok(()));
    let mut data = SeccompData {
        nr: SYS_GETPID as i32,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: 0x1000,
        args: [0; 6],
    };
    assert_eq!(run_program(&filter, &data), SeccompResult::Error(13));
    data.nr = SYS_GETTID as i32;
    assert_eq!(run_program(&filter, &data), SeccompResult::Allow);

    let arg_filter = alloc::vec![
        SockFilter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 16,
        },
        jeq(0x1122_3344, 0, 1),
        ret(SECCOMP_RET_ALLOW),
        ret(SECCOMP_RET_ERRNO | 1),
    ];
    assert_eq!(verify_filter(&arg_filter), Ok(()));
    let mut data = SeccompData {
        nr: 0,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: 0,
        args: [0x1122_3344, 0, 0, 0, 0, 0],
    };
    assert_eq!(run_program(&arg_filter, &data), SeccompResult::Allow);
    data.args[0] = 0x1122_3355;
    assert_eq!(run_program(&arg_filter, &data), SeccompResult::Error(1));

    let arch = arch_filter();
    assert_eq!(verify_filter(&arch), Ok(()));
    let data = SeccompData {
        nr: 0,
        arch: 0xC000_00B7,
        instruction_pointer: 0,
        args: [0; 6],
    };
    assert_eq!(run_program(&arch, &data), SeccompResult::KillProcess);
    let data = SeccompData {
        arch: AUDIT_ARCH_X86_64,
        ..data
    };
    assert_eq!(run_program(&arch, &data), SeccompResult::Allow);
}

#[test]
fn installed_filters_evaluate_errno_log_and_allow_actions() {
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    setup();

    let filter = deny_nr_filter(SYS_GETPID, SECCOMP_RET_ERRNO | 1);
    assert_eq!(verify_filter(&filter), Ok(()));
    install_filter(filter, false).unwrap();
    assert_eq!(
        evaluate_syscall(SYS_GETPID as i32, [0; 6], 0),
        SeccompResult::Error(1)
    );
    assert_eq!(
        evaluate_syscall(SYS_GETTID as i32, [0; 6], 0),
        SeccompResult::Allow
    );

    reset(0);
    install_filter(alloc::vec![load_nr(), ret(SECCOMP_RET_LOG)], false).unwrap();
    assert_eq!(
        evaluate_syscall(SYS_GETTID as i32, [0; 6], 0),
        SeccompResult::Log
    );
    reset(0);
    install_filter(alloc::vec![load_nr(), ret(SECCOMP_RET_ALLOW)], false).unwrap();
    assert_eq!(
        evaluate_syscall(SYS_GETTID as i32, [0; 6], 0),
        SeccompResult::Allow
    );
    cleanup();
}

#[test]
fn lethal_and_trapping_verdicts_apply_to_the_calling_task() {
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    setup();

    assert_eq!(SYSCALL_TRAP, abi_linux::signal::SIGSYS as u64);
    let sigsys_bit = crate::kernel_services::signals::signal_bit(SYSCALL_TRAP);

    setup();
    test_support::install_thread(1, 101, 100, 0, TaskState::Runnable);
    test_support::set_current(0);
    install_filter(deny_nr_filter(SYS_GETPID, SECCOMP_RET_KILL_THREAD), false).unwrap();
    let verdict = evaluate_syscall(SYS_GETPID as i32, [0; 6], 0);
    assert_eq!(verdict, SeccompResult::KillThread);
    queue_sigsys_current(verdict);
    assert_eq!(test_support::state(0), Some(TaskState::Zombie));
    assert_eq!(test_support::state(1), Some(TaskState::Runnable));
    assert_eq!(test_support::sig_pending(0) & sigsys_bit, 0);

    setup();
    test_support::install_thread(1, 101, 100, 0, TaskState::Runnable);
    install_filter(deny_nr_filter(SYS_GETPID, SECCOMP_RET_KILL_PROCESS), false).unwrap();
    let verdict = evaluate_syscall(SYS_GETPID as i32, [0; 6], 0);
    assert_eq!(verdict, SeccompResult::KillProcess);
    queue_sigsys_current(verdict);
    assert_eq!(test_support::state(0), Some(TaskState::Zombie));
    assert_eq!(test_support::state(1), None);
    assert_eq!(test_support::sig_pending(0) & sigsys_bit, 0);

    setup();
    test_support::set_sig_blocked(0, sigsys_bit);
    install_filter(deny_nr_filter(SYS_GETPID, SECCOMP_RET_TRAP), false).unwrap();
    let verdict = evaluate_syscall(SYS_GETPID as i32, [0; 6], 0);
    assert_eq!(verdict, SeccompResult::Trap);
    queue_sigsys_current(verdict);
    assert_ne!(test_support::sig_pending(0) & sigsys_bit, 0);
    assert_ne!(test_support::state(0), Some(TaskState::Zombie));
    cleanup();
}

#[test]
fn no_new_privs_is_irreversible_and_strict_mode_only_allows_classic_calls() {
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    setup();

    assert!(!no_new_privs());
    set_no_new_privs().unwrap();
    assert!(no_new_privs());
    set_no_new_privs().unwrap();
    assert!(no_new_privs());

    let mut creds = process::Credentials::root();
    apply_exec_credentials_current(&mut creds, &process::ExecImage::default());
    assert!(no_new_privs());

    reset(0);
    install_strict_filter().unwrap();
    for nr in [SYS_READ, SYS_WRITE, SYS_RT_SIGRETURN, SYS_EXIT] {
        assert_eq!(evaluate_syscall(nr as i32, [0; 6], 0), SeccompResult::Allow);
    }
    let verdict = evaluate_syscall(SYS_GETPID as i32, [0; 6], 0);
    assert_eq!(verdict, SeccompResult::KillThread);
    queue_sigsys_current(verdict);
    let sigsys_bit = crate::kernel_services::signals::signal_bit(SYSCALL_TRAP);
    assert_eq!(test_support::sig_pending(0) & sigsys_bit, 0);
    assert_eq!(test_support::state(0), Some(TaskState::Zombie));
    cleanup();
}

#[test]
fn action_decoding_rejects_unsupported_actions() {
    assert_eq!(decode_action(SECCOMP_RET_ALLOW), SeccompResult::Allow);
    assert_eq!(decode_action(SECCOMP_RET_LOG), SeccompResult::Log);
    assert_eq!(decode_action(SECCOMP_RET_TRAP), SeccompResult::Trap);
    assert_eq!(
        decode_action(SECCOMP_RET_KILL_PROCESS),
        SeccompResult::KillProcess
    );
    assert_eq!(
        decode_action(SECCOMP_RET_KILL_THREAD),
        SeccompResult::KillThread
    );
    assert_eq!(
        decode_action(SECCOMP_RET_ERRNO | 7),
        SeccompResult::Error(7)
    );
    for action in [SECCOMP_RET_TRACE, SECCOMP_RET_USER_NOTIF, 0x1234_0000] {
        assert_eq!(decode_action(action), SeccompResult::KillProcess);
        assert_eq!(
            verify_filter(&[ret(action)]),
            Err(KernelError::InvalidArgument)
        );
    }
}

#[test]
fn tsync_synchronizes_all_threads_of_the_group() {
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    setup();
    test_support::install_thread(1, 101, 100, 0, TaskState::Runnable);
    test_support::set_current(1);
    let filter = deny_nr_filter(SYS_GETPID, SECCOMP_RET_ERRNO | 1);
    install_filter(filter, true).unwrap();
    assert_eq!(
        evaluate_syscall(SYS_GETPID as i32, [0; 6], 0),
        SeccompResult::Error(1)
    );
    test_support::set_current(0);
    assert_eq!(
        evaluate_syscall(SYS_GETPID as i32, [0; 6], 0),
        SeccompResult::Error(1)
    );
    cleanup();
}

#[test]
fn non_tsync_filter_only_applies_to_calling_thread() {
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    setup();
    test_support::install_thread(1, 101, 100, 0, TaskState::Runnable);
    test_support::set_current(1);
    let filter = deny_nr_filter(SYS_GETPID, SECCOMP_RET_ERRNO | 1);
    install_filter(filter, false).unwrap();
    assert_eq!(
        evaluate_syscall(SYS_GETPID as i32, [0; 6], 0),
        SeccompResult::Error(1)
    );
    test_support::set_current(0);
    assert_eq!(
        evaluate_syscall(SYS_GETPID as i32, [0; 6], 0),
        SeccompResult::Allow
    );
    cleanup();
}

#[test]
fn filters_inherit_across_fork_and_preserve_on_exec() {
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let filter = deny_nr_filter(SYS_GETPID, SECCOMP_RET_ERRNO | 1);
    install_filter(filter, false).unwrap();

    test_support::install_child(1, 101, 100, TaskState::Runnable);
    inherit(0, 1);
    test_support::set_current(1);
    assert_eq!(
        evaluate_syscall(SYS_GETPID as i32, [0; 6], 0),
        SeccompResult::Error(1)
    );

    let mut creds = Credentials::root();
    apply_exec_credentials_current(&mut creds, &ExecImage::default());
    assert_eq!(
        evaluate_syscall(SYS_GETPID as i32, [0; 6], 0),
        SeccompResult::Error(1)
    );

    reset(1);
    assert_eq!(
        evaluate_syscall(SYS_GETPID as i32, [0; 6], 0),
        SeccompResult::Allow
    );
    cleanup();
}
