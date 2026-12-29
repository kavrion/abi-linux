//! Linux x86_64 auxiliary-vector (`AT_*`) stack profile.
//!
//! The generic stack builder in `kernel-services` owns the `argc`/argv/envp
//! layout, string placement and alignment. This module owns the Linux tags,
//! the x86_64 feature bits, the kernel tick frequency and the pair layout for
//! static and biased initial stacks.

use crate::kernel_services::exec::stack::{AuxvInput, AuxvPair, AuxvProfile, StackKind};
use crate::kernel_services::libs::elf::PHDR_SIZE;

/// `AT_*` auxiliary-vector tags used by the Linux initial stack.
pub(super) const AT_NULL: u64 = 0;
pub(super) const AT_PHDR: u64 = 3;
pub(super) const AT_PHENT: u64 = 4;
pub(super) const AT_PHNUM: u64 = 5;
pub(super) const AT_PAGESZ: u64 = 6;
pub(super) const AT_BASE: u64 = 7;
pub(super) const AT_FLAGS: u64 = 8;
pub(super) const AT_ENTRY: u64 = 9;
pub(super) const AT_UID: u64 = 11;
pub(super) const AT_EUID: u64 = 12;
pub(super) const AT_GID: u64 = 13;
pub(super) const AT_EGID: u64 = 14;
pub(super) const AT_HWCAP: u64 = 16;
pub(super) const AT_CLKTCK: u64 = 17;
pub(super) const AT_SECURE: u64 = 23;
pub(super) const AT_RANDOM: u64 = 25;
pub(super) const AT_HWCAP2: u64 = 26;
pub(super) const AT_EXECFN: u64 = 31;

/// Conservative x86_64 feature bits: FPU, TSC, CMOV, FXSR, SSE and SSE2.
pub(super) const HWCAP_BASE: u64 = 0x0700_8011;
/// `sysconf(_SC_CLK_TCK)` for the Linux kernel tick.
pub(super) const CLKTCK: u64 = 100;
/// Number of dynamic auxv pairs including the trailing `AT_NULL`.
pub(super) const DYNAMIC_PAIRS: usize = 18;
/// Number of static auxv pairs (only the `AT_NULL` terminator).
pub(super) const STATIC_PAIRS: usize = 1;

/// Linux profile resolver registered in the neutral stack builder.
pub(super) fn profile(kind: StackKind) -> Option<AuxvProfile> {
    match kind {
        StackKind::Static => Some(AuxvProfile {
            pairs: STATIC_PAIRS,
            fill: fill_static,
        }),
        StackKind::Dynamic => Some(AuxvProfile {
            pairs: DYNAMIC_PAIRS,
            fill: fill_dynamic,
        }),
    }
}

/// Minimal static stack auxv: only the terminating `AT_NULL` pair.
fn fill_static(_input: &AuxvInput, out: &mut [AuxvPair]) {
    if let Some(pair) = out.first_mut() {
        *pair = AuxvPair {
            tag: AT_NULL,
            value: 0,
        };
    }
}

/// Full Linux auxiliary vector for dynamic and static-PIE images.
fn fill_dynamic(input: &AuxvInput, out: &mut [AuxvPair]) {
    let pairs = [
        (AT_PHDR, input.phdr),
        (AT_PHENT, PHDR_SIZE as u64),
        (AT_PHNUM, input.phnum),
        (AT_PAGESZ, input.page_size),
        (AT_BASE, input.base),
        (AT_FLAGS, 0),
        (AT_ENTRY, input.entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_HWCAP, HWCAP_BASE),
        (AT_HWCAP2, 0),
        (AT_SECURE, 0),
        (AT_RANDOM, input.random),
        (AT_EXECFN, input.execfn),
        (AT_CLKTCK, CLKTCK),
        (AT_NULL, 0),
    ];
    for (slot, (tag, value)) in out.iter_mut().zip(pairs) {
        *slot = AuxvPair { tag, value };
    }
}
