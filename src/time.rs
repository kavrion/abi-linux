//! Time ABI constants and helpers.

pub use crate::structs::{Itimerspec, Itimerval, Timeval};
pub use kavrion_abi::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
    NSEC_PER_SEC, NSEC_PER_SEC_U64, USEC_PER_SEC,
};
pub use kavrion_abi::types::Timespec;

/// `timerfd_create`/`timerfd_settime` flags.
pub mod tfd {
    /// Install the descriptor close-on-exec.
    pub const CLOEXEC: u32 = 0o2000000;
    /// Return `EAGAIN` instead of blocking before the next expiration.
    pub const NONBLOCK: u32 = 0o4000;
    /// `timerfd_settime`: `it_value` is an absolute clock value.
    pub const TIMER_ABSTIME: u32 = 1;
    /// `timerfd_settime`: cancel the timer when the realtime clock is set.
    pub const TIMER_CANCEL_ON_SET: u32 = 2;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timespec_from_nanos() {
        let t = Timespec::from_nanos(1_500_000_001);
        assert_eq!(t.tv_sec, 1);
        assert_eq!(t.tv_nsec, 500_000_001);
        assert_eq!(t.as_nanos(), 1_500_000_001);
    }
}
