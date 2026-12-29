//! Linux x86_64 syscall entry policy.
//!
//! The trusted core exposes a neutral, configurable syscall entry layout and
//! generic `int 0x80` hook. This module installs the Linux compatibility
//! convention before user tasks run:
//!
//! - number in `rax`, arguments in `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`,
//!   result in `rax`;
//! - the Linux `FMASK` (`0x0025_7fd5`), clearing TF, IF, DF, IOPL, NT, RF,
//!   AC, ID and the arithmetic flags on hardware entry;
//! - the `int 0x80` personality hook used by the compatibility fixture
//!   (register arguments in `rbx`, `rcx`, `rdx`, `rsi`, `rdi`, `rbp` with
//!   Linux x86_64 syscall numbers, matching the existing `hello` fixture);
//! - the relaxed write/execute policy that permits user W+X leaves while the
//!   Linux adapter keeps its per-mapping rules (anonymous private only).

use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::{
    RegisterSlot, SyscallEntryLayout, clear_int80_hook, set_entry_layout, set_int80_hook,
};
use kernel_core::policy::{WriteExecutePolicy, set_write_execute_policy};

/// Linux x86_64 `MSR_FMASK` value.
///
/// `0x0025_7fd5` keeps the exact mask used by the compatible profile so
/// hardware entry semantics do not drift from the established Linux contract.
pub const LINUX_FMASK: u64 = 0x0025_7fd5;

/// Linux x86_64 syscall entry layout installed by [`install`].
pub const LINUX_ENTRY_LAYOUT: SyscallEntryLayout = SyscallEntryLayout {
    number: RegisterSlot::Rax,
    args: [
        RegisterSlot::Rdi,
        RegisterSlot::Rsi,
        RegisterSlot::Rdx,
        RegisterSlot::R10,
        RegisterSlot::R8,
        RegisterSlot::R9,
    ],
    result: RegisterSlot::Rax,
    fmask: LINUX_FMASK,
};

/// Install the Linux entry layout, `int 0x80` bridge and memory policy.
///
/// Called by the kernel composition when the `abi-linux` personality is
/// compiled and active, before `arch::init_syscall()` and before any ring-3
/// entry. The matching `dispatch::install_kernel_hooks()` still registers the
/// service hooks after process initialization.
pub fn install() {
    set_entry_layout(LINUX_ENTRY_LAYOUT);
    set_int80_hook(dispatch_int80);
    set_write_execute_policy(WriteExecutePolicy::AllowUser);
}

/// Remove every entry hook installed by [`install`].
///
/// Restores the neutral core layout and strict native write/execute policy and
/// clears the `int 0x80` hook. Intended for tests and profile teardown.
pub fn uninstall() {
    clear_int80_hook();
    set_entry_layout(SyscallEntryLayout::NEUTRAL);
    set_write_execute_policy(WriteExecutePolicy::Strict);
}

/// Linux `int 0x80` personality hook.
///
/// Reads the syscall number from `rax` and the legacy argument registers from
/// `rbx`, `rcx`, `rdx`, `rsi`, `rdi` and `rbp`, dispatches through the Linux
/// x86_64 table and stores the result in `rax`. Other registers are preserved
/// so the 32-bit compatibility fixture observes the Linux register contract.
pub fn dispatch_int80(frame: &mut InterruptFrame) {
    let number = frame.rax;
    let args = [
        frame.rbx, frame.rcx, frame.rdx, frame.rsi, frame.rdi, frame.rbp,
    ];
    let result =
        crate::dispatch::dispatch(number, args[0], args[1], args[2], args[3], args[4], args[5]);
    frame.rax = result as u64;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Errno;
    use kernel_core::arch::x86_64::syscall::entry_layout;
    use kernel_core::policy::write_execute_policy;
    use kernel_core::sync::SpinLock;

    static TEST_LOCK: SpinLock<()> = SpinLock::new(());

    #[test]
    fn linux_layout_matches_the_compatibility_contract() {
        assert_eq!(LINUX_FMASK, 0x0025_7fd5);
        assert_eq!(LINUX_ENTRY_LAYOUT.number, RegisterSlot::Rax);
        assert_eq!(
            LINUX_ENTRY_LAYOUT.args,
            [
                RegisterSlot::Rdi,
                RegisterSlot::Rsi,
                RegisterSlot::Rdx,
                RegisterSlot::R10,
                RegisterSlot::R8,
                RegisterSlot::R9,
            ]
        );
        assert_eq!(LINUX_ENTRY_LAYOUT.result, RegisterSlot::Rax);
        assert_eq!(LINUX_ENTRY_LAYOUT.fmask, LINUX_FMASK);
        let defined = 0x100 | 0x200 | 0x400 | 0x3000 | 0x4000 | 0x1_0000 | 0x4_0000 | 0x20_0000;
        assert_eq!(LINUX_FMASK & defined, defined);
        assert_ne!(LINUX_FMASK, SyscallEntryLayout::NEUTRAL.fmask);
    }

    #[test]
    fn install_and_uninstall_configure_the_core() {
        let _guard = TEST_LOCK.lock();
        let previous_layout = entry_layout();
        let previous_policy = write_execute_policy();
        install();
        assert_eq!(entry_layout(), LINUX_ENTRY_LAYOUT);
        assert_eq!(write_execute_policy(), WriteExecutePolicy::AllowUser);
        uninstall();
        assert_eq!(entry_layout(), SyscallEntryLayout::NEUTRAL);
        assert_eq!(write_execute_policy(), WriteExecutePolicy::Strict);
        set_entry_layout(previous_layout);
        set_write_execute_policy(previous_policy);
        // Clearing is harmless when no hook is installed.
        clear_int80_hook();
    }

    #[test]
    fn int80_hook_dispatches_linux_results_and_preserves_registers() {
        let _guard = TEST_LOCK.lock();
        let mut frame = InterruptFrame::zeroed();
        frame.rax = 9999;
        frame.rbx = 1;
        frame.rcx = 2;
        frame.rdx = 3;
        frame.rsi = 4;
        frame.rdi = 5;
        frame.rbp = 6;
        dispatch_int80(&mut frame);
        assert_eq!(frame.rax as i64, Errno::ENOSYS.as_i64());
        assert_eq!(frame.rbx, 1);
        assert_eq!(frame.rcx, 2);
        assert_eq!(frame.rdx, 3);
        assert_eq!(frame.rsi, 4);
        assert_eq!(frame.rdi, 5);
        assert_eq!(frame.rbp, 6);
    }
}
