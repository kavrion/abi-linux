//! Linux priority contract: nice values, the CFS weight table and hooks.
//!
//! The neutral process service stores priority levels in `0..PRIORITY_LEVELS`
//! (lower is heavier) and installs a neutral default weight mapping. This
//! module owns the Linux translation: `getpriority`/`setpriority` nice values
//! in `-20..=19`, the exact CFS fair-scheduler weight table, and the hook that
//! installs that table into the neutral scheduler policy.

use crate::kernel_services::process::{priority_for_pid, set_priority_for_pid};
use crate::kernel_services::sched::{
    DEFAULT_PRIORITY_LEVEL, PRIORITY_LEVELS, set_priority_weight_hook,
};

/// Scheduler weights for Linux nice values -20..=19, in nice order.
const CFS_WEIGHTS: [u32; 40] = [
    88761, 71755, 56483, 46273, 36291, // -20 .. -16
    29154, 23254, 18705, 14949, 11916, // -15 .. -11
    9548, 7620, 6100, 4904, 3906, // -10 .. -6
    3121, 2501, 1991, 1586, 1277, // -5 .. -1
    1024, 820, 655, 526, 423, // 0 .. 4
    335, 272, 215, 172, 137, // 5 .. 9
    110, 87, 70, 56, 45, // 10 .. 14
    36, 29, 23, 18, 15, // 15 .. 19
];

const fn priority_level_for_nice(nice: i8) -> u8 {
    let clamped = if nice < -20 {
        -20
    } else if nice > 19 {
        19
    } else {
        nice
    };
    (clamped + 20) as u8
}

fn weight_for_priority_level(level: u8) -> u32 {
    let level = level.min(PRIORITY_LEVELS - 1);
    CFS_WEIGHTS[usize::from(level)]
}

/// Linux CFS weight of `nice`, clamped to -20..=19.
#[cfg(test)]
pub(super) fn weight_for_nice(nice: i8) -> u32 {
    weight_for_priority_level(priority_level_for_nice(nice))
}

/// Linux nice value currently stored for `pid`.
pub(super) fn nice_for_pid(pid: u64) -> i8 {
    let level = priority_for_pid(pid).min(PRIORITY_LEVELS - 1);
    i8::try_from(i32::from(level) - i32::from(DEFAULT_PRIORITY_LEVEL)).unwrap_or(0)
}

/// Store a Linux nice value for `pid` in the neutral priority table.
pub(super) fn set_nice_for_pid(pid: u64, nice: i8) {
    set_priority_for_pid(pid, priority_level_for_nice(nice));
}

/// Install the Linux CFS weight table into the neutral scheduler policy.
pub(super) fn install_hooks() {
    set_priority_weight_hook(weight_for_priority_level);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_services::sched::{clear_priority_weight_hook, weight_for_priority};
    use kernel_core::sync::SpinLock;

    static TEST_LOCK: SpinLock<()> = SpinLock::new(());

    #[test]
    fn cfs_weight_table_matches_the_linux_values() {
        assert_eq!(weight_for_nice(-20), 88761);
        assert_eq!(weight_for_nice(-10), 9548);
        assert_eq!(weight_for_nice(-1), 1277);
        assert_eq!(weight_for_nice(0), 1024);
        assert_eq!(weight_for_nice(1), 820);
        assert_eq!(weight_for_nice(10), 110);
        assert_eq!(weight_for_nice(19), 15);
    }

    #[test]
    fn cfs_weights_decrease_and_clamp() {
        for nice in -20..19 {
            assert!(
                weight_for_nice(nice) > weight_for_nice(nice + 1),
                "weight must decrease at nice {nice}"
            );
        }
        assert_eq!(weight_for_nice(-128), weight_for_nice(-20));
        assert_eq!(weight_for_nice(127), weight_for_nice(19));
        assert_eq!(weight_for_nice(20), weight_for_nice(19));
    }

    #[test]
    fn hook_installs_the_linux_table_in_the_neutral_scheduler() {
        let _guard = TEST_LOCK.lock();
        clear_priority_weight_hook();
        install_hooks();
        assert_eq!(weight_for_priority(priority_level_for_nice(-20)), 88761);
        assert_eq!(weight_for_priority(priority_level_for_nice(-10)), 9548);
        assert_eq!(weight_for_priority(priority_level_for_nice(0)), 1024);
        assert_eq!(weight_for_priority(priority_level_for_nice(10)), 110);
        assert_eq!(weight_for_priority(priority_level_for_nice(19)), 15);
        assert_eq!(weight_for_priority(39), 15);
        clear_priority_weight_hook();
    }

    #[test]
    fn nice_and_priority_levels_roundtrip() {
        assert_eq!(nice_for_pid(4242), 0);
        for nice in [-20i8, -1, 0, 7, 19] {
            set_nice_for_pid(4242, nice);
            assert_eq!(nice_for_pid(4242), nice);
        }
        set_nice_for_pid(4242, 0);
        assert_eq!(nice_for_pid(4242), 0);
    }
}
