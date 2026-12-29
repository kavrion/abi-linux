//! Linux time layout and interval-timer conformance checks.

use abi_linux::Errno;
use abi_linux::structs::{Itimerspec, Itimerval, Timespec, Timeval};

use super::*;

#[test]
fn timeval_itimerval_and_itimerspec_conversions_match_linux_layout() {
    let value = Timeval {
        tv_sec: 2,
        tv_usec: 250_000,
    };
    assert_eq!(timeval_to_nanos(value), Ok(2_250_000_000));
    assert_eq!(
        nanos_to_timeval(2_250_000_999),
        Timeval {
            tv_sec: 2,
            tv_usec: 250_000,
        }
    );
    assert_eq!(
        timeval_to_nanos(Timeval {
            tv_sec: -1,
            tv_usec: 0,
        }),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        timeval_to_nanos(Timeval {
            tv_sec: 0,
            tv_usec: 1_000_000,
        }),
        Err(Errno::EINVAL)
    );

    let itimerval = Itimerval {
        it_interval: Timeval::ZERO,
        it_value: value,
    };
    assert_eq!(core::mem::size_of_val(&itimerval), 32);
    assert_eq!(timeval_to_nanos(itimerval.it_value), Ok(2_250_000_000));

    let spec = Itimerspec {
        it_interval: Timespec::ZERO,
        it_value: Timespec::new(1, 500),
    };
    assert_eq!(core::mem::size_of_val(&spec), 32);
    assert_eq!(timespec_to_nanos(spec.it_value), Ok(1_000_000_500));
    assert!(super::valid_timespec(spec.it_value));
    assert!(!super::valid_timespec(Timespec::new(-1, 0)));
    assert!(!super::valid_timespec(Timespec::new(0, 1_000_000_000)));
}

#[test]
fn itimer_syscalls_validate_selector_and_pointers() {
    assert_eq!(sys_getitimer(1, 0), Errno::EINVAL.as_i64());
    assert_eq!(sys_setitimer(1, 0, 0), Errno::EINVAL.as_i64());
    assert_eq!(sys_getitimer(0, 0), Errno::EFAULT.as_i64());
    assert_eq!(sys_setitimer(0, 0, 0), Errno::EFAULT.as_i64());
}
