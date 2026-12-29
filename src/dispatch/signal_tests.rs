//! Host tests for `rt_sigtimedwait`, `sigaltstack` and the signal-wait pending.

use abi_linux::Errno;
use abi_linux::syscall::nr;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::task::TaskState;

use crate::dispatch::dispatch;
use crate::kernel_services::process::test_support::{self, TABLE_TEST_LOCK};
use crate::kernel_services::process::{
    PENDING_TEST_LOCK, Pending, SigTimedWaitOutcome, begin_sigtimedwait, clear_pending,
    current_altstack, has_pending, pending, set_current_altstack, set_pending,
};
use crate::kernel_services::signals::{TERMINATE, USER1, signal_bit};

fn reset() {
    crate::dispatch::install_kernel_hooks();
    for slot in 0..crate::kernel_services::process::MAX_PROCESSES {
        clear_pending(slot);
    }
    test_support::clear();
}

#[test]
fn kernel_hooks_install_the_signal_frame_codec() {
    crate::dispatch::install_kernel_hooks();
    assert!(crate::kernel_services::signals::signal_frame_hooks_registered());
    assert_eq!(
        dispatch(nr::RT_SIGRETURN, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn sigtimedwait_validation_reports_einval_and_efault() {
    assert_eq!(
        dispatch(nr::RT_SIGTIMEDWAIT, 0, 0, 0, 4, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGTIMEDWAIT, 0, 0, 0, 8, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::RT_SIGTIMEDWAIT,
            kernel_core::arch::x86_64::syscall::USER_LIMIT,
            0,
            0,
            8,
            0,
            0
        ),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn sigtimedwait_consumes_pending_signal_even_when_blocked() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);
    let term = signal_bit(TERMINATE);
    test_support::set_sig_pending(0, term);
    // Block the signal like sigwait users do; the wait must still consume it.
    test_support::set_sig_blocked(0, term);

    assert_eq!(
        begin_sigtimedwait(term, 0, None),
        Ok(SigTimedWaitOutcome::Signal {
            slot: 0,
            signal: TERMINATE
        })
    );
    assert_eq!(test_support::sig_pending(0), 0);
    assert_eq!(test_support::state(0), Some(TaskState::Running));
    reset();
}

#[test]
fn sigtimedwait_prefers_selected_signal_over_other_pending_and_interrupts() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);
    let term = signal_bit(TERMINATE);
    let usr1 = signal_bit(USER1);

    // An unblocked deliverable signal outside the set interrupts with EINTR.
    test_support::set_sig_pending(0, usr1);
    assert_eq!(
        begin_sigtimedwait(term, 0, None),
        Ok(SigTimedWaitOutcome::Interrupted)
    );
    assert_eq!(test_support::sig_pending(0), usr1);

    // A selected signal wins even while another unblocked signal is pending.
    test_support::set_sig_pending(0, term | usr1);
    assert_eq!(
        begin_sigtimedwait(term, 0, None),
        Ok(SigTimedWaitOutcome::Signal {
            slot: 0,
            signal: TERMINATE
        })
    );
    assert_eq!(test_support::sig_pending(0), usr1);
    reset();
}

#[test]
fn sigtimedwait_zero_timeout_is_eagain_and_none_blocks_until_wake() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);
    let term = signal_bit(TERMINATE);
    assert_eq!(
        begin_sigtimedwait(term, 0, Some(0)),
        Ok(SigTimedWaitOutcome::TimedOut)
    );

    assert_eq!(
        begin_sigtimedwait(term, 0, None),
        Ok(SigTimedWaitOutcome::Blocked)
    );
    assert_eq!(test_support::state(0), Some(TaskState::Blocked));
    assert_eq!(
        pending(0),
        Some(Pending::SignalWait {
            mask: term,
            info_ptr: 0,
            deadline_ns: None,
        })
    );

    // Even a blocked signal selected by the wait wakes the sleeping process.
    test_support::set_sig_blocked(0, term);
    assert_eq!(test_support::send_signal_raw(1, TERMINATE), Ok(()));
    assert_eq!(test_support::state(0), Some(TaskState::Runnable));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(0, &mut frame));
    assert_eq!(frame.rax, TERMINATE);
    assert_eq!(test_support::state(0), Some(TaskState::Running));
    assert!(!has_pending(0));
    assert_eq!(test_support::sig_pending(0), 0);
    reset();
}

#[test]
fn sigtimedwait_completion_returns_eagain_on_expiry_and_eintr_on_other_signal() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    test_support::install(0, 1, TaskState::Blocked);
    test_support::set_abi_id(0, kavrion_abi::AbiId::LINUX);
    test_support::set_current(0);
    let term = signal_bit(TERMINATE);
    assert!(set_pending(
        0,
        Pending::SignalWait {
            mask: term,
            info_ptr: 0,
            deadline_ns: Some(0),
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(0, &mut frame));
    assert_eq!(frame.rax as i64, Errno::EAGAIN.as_i64());
    assert_eq!(test_support::state(0), Some(TaskState::Running));

    test_support::install(0, 1, TaskState::Blocked);
    test_support::set_abi_id(0, kavrion_abi::AbiId::LINUX);
    let usr1 = signal_bit(USER1);
    test_support::set_sig_pending(0, usr1);
    assert!(set_pending(
        0,
        Pending::SignalWait {
            mask: term,
            info_ptr: 0,
            deadline_ns: None,
        }
    ));
    assert!(test_support::complete(0, &mut frame));
    assert_eq!(frame.rax as i64, Errno::EINTR.as_i64());
    assert_eq!(test_support::state(0), Some(TaskState::Running));
    // The interrupting signal remains pending for normal delivery.
    assert_eq!(test_support::sig_pending(0), usr1);
    reset();
}

#[test]
fn sigaltstack_store_query_and_console_default() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    assert_eq!(
        dispatch(nr::SIGALTSTACK, 0, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);

    let initial = current_altstack().unwrap();
    assert!(initial.is_disabled());
    assert_eq!((initial.sp, initial.size), (0, 0));

    let stack = crate::kernel_services::process::AltStack::new(0x0040_2000, 16 * 1024);
    assert_eq!(set_current_altstack(stack), Ok(()));
    assert_eq!(current_altstack(), Ok(stack));
    reset();
}

#[test]
fn signal_and_action_flag_translation_follows_the_linux_contract() {
    use crate::kernel_services::signals::{self as service, action as service_action};
    use abi_linux::signal::{SIGKILL, SIGSYS, SIGTERM, SIGUSR1, action as linux};

    assert_eq!(super::signal::service_signal(0), Some(0));
    assert_eq!(super::signal::service_signal(65), None);
    assert_eq!(
        super::signal::service_signal(SIGTERM as u64),
        Some(service::TERMINATE)
    );
    assert_eq!(
        super::signal::service_signal(SIGKILL as u64),
        Some(service::KILL)
    );
    assert_eq!(
        super::signal::service_signal(SIGUSR1 as u64),
        Some(service::USER1)
    );
    assert_eq!(
        super::signal::service_signal(SIGSYS as u64),
        Some(service::SYSCALL_TRAP)
    );
    for linux in [
        abi_linux::signal::SIGHUP,
        abi_linux::signal::SIGINT,
        abi_linux::signal::SIGQUIT,
        abi_linux::signal::SIGILL,
        abi_linux::signal::SIGTRAP,
        abi_linux::signal::SIGABRT,
        abi_linux::signal::SIGBUS,
        abi_linux::signal::SIGFPE,
        abi_linux::signal::SIGKILL,
        abi_linux::signal::SIGUSR1,
        abi_linux::signal::SIGSEGV,
        abi_linux::signal::SIGUSR2,
        abi_linux::signal::SIGPIPE,
        abi_linux::signal::SIGALRM,
        abi_linux::signal::SIGTERM,
        abi_linux::signal::SIGCHLD,
        abi_linux::signal::SIGCONT,
        abi_linux::signal::SIGSTOP,
        abi_linux::signal::SIGTSTP,
        abi_linux::signal::SIGTTIN,
        abi_linux::signal::SIGTTOU,
        abi_linux::signal::SIGURG,
        abi_linux::signal::SIGXCPU,
        abi_linux::signal::SIGXFSZ,
        abi_linux::signal::SIGWINCH,
        abi_linux::signal::SIGSYS,
        abi_linux::signal::SIGRTMIN,
        abi_linux::signal::SIGRTMAX,
    ] {
        let service = super::signal::service_signal(linux as u64).expect("known signal");
        assert_eq!(super::signal::linux_signal(service), Some(linux as u64));
    }

    let linux_flags = u64::from(
        linux::SA_NOCLDSTOP
            | linux::SA_NOCLDWAIT
            | linux::SA_SIGINFO
            | linux::SA_RESTORER
            | linux::SA_ONSTACK
            | linux::SA_RESTART
            | linux::SA_NODEFER
            | linux::SA_RESETHAND,
    );
    let service_flags = service_action::NO_CHILD_STOP
        | service_action::NO_CHILD_WAIT
        | service_action::DETAILED_INFO
        | service_action::RESTORER
        | service_action::ON_STACK
        | service_action::RESTART
        | service_action::NO_DEFER
        | service_action::RESET_HANDLER;
    assert_eq!(
        super::signal::translate_sa_flags(linux_flags),
        service_flags
    );
    assert_eq!(
        super::signal::translate_sa_flags_to_linux(service_flags),
        linux_flags
    );
    assert_eq!(super::signal::translate_sa_flags(0x80), 0);
}

#[test]
fn neutral_signal_origins_map_to_linux_si_codes() {
    use crate::kernel_services::signals::SignalOrigin;
    use abi_linux::signal::{SI_QUEUE, SI_TIMER, SI_TKILL, SI_USER};

    assert_eq!(super::signal::linux_si_code(SignalOrigin::User), SI_USER);
    assert_eq!(super::signal::linux_si_code(SignalOrigin::Timer), SI_TIMER);
    assert_eq!(
        super::signal::linux_si_code(SignalOrigin::ThreadDirected),
        SI_TKILL
    );
    assert_eq!(
        super::signal::linux_si_code(SignalOrigin::Queued(SI_QUEUE)),
        SI_QUEUE
    );
    assert_eq!(super::signal::linux_si_code(SignalOrigin::Queued(-42)), -42);

    let info = crate::kernel_services::process::SignalWaitInfo {
        signal: crate::kernel_services::signals::TERMINATE,
        origin: SignalOrigin::Timer,
        pid: 3,
        uid: 1000,
        value: 9,
    };
    let record = super::signal::signal_wait_siginfo(info);
    assert_eq!(
        i32::from_le_bytes(record[8..12].try_into().unwrap()),
        SI_TIMER
    );

    let event = crate::kernel_services::fd::SignalfdEvent {
        signal: crate::kernel_services::signals::TERMINATE,
        origin: SignalOrigin::ThreadDirected,
        pid: 3,
        uid: 1000,
        value: 9,
    };
    let mut buffer = [0u8; 128];
    assert!(super::signal::signalfd_event_encode(&event, &mut buffer));
    assert_eq!(
        i32::from_le_bytes(buffer[8..12].try_into().unwrap()),
        SI_TKILL
    );
}
