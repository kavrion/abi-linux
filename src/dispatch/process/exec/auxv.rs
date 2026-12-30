//! Linux x86_64 auxiliary-vector (`AT_*`) stack profile.
//!
//! The generic stack builder in `kernel-services` owns the `argc`/argv/envp
//! layout, string placement and alignment. This module owns the Linux tags,
//! the x86_64 feature bits, the kernel tick frequency, the credential identity
//! reported through `AT_UID`/`AT_EUID`/`AT_GID`/`AT_EGID`/`AT_SECURE` and the
//! pair layout for static and biased initial stacks.
//!
//! `execve` computes the post-exec credentials before building the initial
//! stack and publishes them through a per-CPU pending slot; the profile fills
//! both static and dynamic stacks from that snapshot.

use kernel_core::arch::x86_64::percpu::{self, MAX_CPUS};
use kernel_core::sync::SpinLock;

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
/// Number of static auxv pairs: `AT_PAGESZ`, the four credential IDs,
/// `AT_SECURE`, `AT_RANDOM` and the trailing `AT_NULL` terminator.
pub(super) const STATIC_PAIRS: usize = 8;

/// Post-exec credential identity supplied to the Linux initial stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExecIdentity {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub secure: bool,
}

impl ExecIdentity {
    /// Identity reported before any exec has published a snapshot.
    pub(crate) const DEFAULT: Self = Self {
        uid: 0,
        euid: 0,
        gid: 0,
        egid: 0,
        secure: false,
    };

    /// Build one identity snapshot.
    pub(crate) const fn new(uid: u32, euid: u32, gid: u32, egid: u32, secure: bool) -> Self {
        Self {
            uid,
            euid,
            gid,
            egid,
            secure,
        }
    }
}

#[derive(Clone, Copy)]
struct PendingSlot {
    active: bool,
    identity: ExecIdentity,
}

const EMPTY_SLOT: PendingSlot = PendingSlot {
    active: false,
    identity: ExecIdentity::DEFAULT,
};

/// Pending post-exec identities, one per CPU.
///
/// Syscall execution is not preempted on this kernel, so the CPU slot stays
/// stable from `execve` entry through stack construction. Using per-CPU slots
/// also avoids taking `PROCESSES` while the frame allocator lock is held by
/// the static image loader.
static PENDING: SpinLock<[PendingSlot; MAX_CPUS]> = SpinLock::new([EMPTY_SLOT; MAX_CPUS]);

fn current_cpu_slot() -> usize {
    percpu::current_index()
        .filter(|slot| *slot < MAX_CPUS)
        .unwrap_or(0)
}

/// RAII owner of the current CPU's pending exec identity.
pub(crate) struct PendingExecGuard {
    slot: usize,
}

impl Drop for PendingExecGuard {
    fn drop(&mut self) {
        let mut pending = PENDING.lock();
        pending[self.slot] = EMPTY_SLOT;
    }
}

/// Publish the post-exec identity for the stack built by the current exec.
pub(crate) fn begin_exec(identity: ExecIdentity) -> PendingExecGuard {
    let slot = current_cpu_slot();
    let mut pending = PENDING.lock();
    pending[slot] = PendingSlot {
        active: true,
        identity,
    };
    PendingExecGuard { slot }
}

/// Replace the pending identity after an interpreter path redirect.
pub(crate) fn refresh_exec(identity: ExecIdentity) {
    let slot = current_cpu_slot();
    let mut pending = PENDING.lock();
    if pending[slot].active {
        pending[slot].identity = identity;
    }
}

fn current_identity() -> ExecIdentity {
    let slot = current_cpu_slot();
    let pending = PENDING.lock();
    if pending[slot].active {
        pending[slot].identity
    } else {
        ExecIdentity::DEFAULT
    }
}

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

/// Minimal static stack auxv with page size, post-exec identity and
/// the in-frame `AT_RANDOM` pointer supplied by the stack builder.
fn fill_static(input: &AuxvInput, out: &mut [AuxvPair]) {
    let identity = current_identity();
    let pairs = [
        (AT_PAGESZ, input.page_size),
        (AT_UID, u64::from(identity.uid)),
        (AT_EUID, u64::from(identity.euid)),
        (AT_GID, u64::from(identity.gid)),
        (AT_EGID, u64::from(identity.egid)),
        (AT_SECURE, u64::from(identity.secure)),
        (AT_RANDOM, input.random),
        (AT_NULL, 0),
    ];
    for (slot, (tag, value)) in out.iter_mut().zip(pairs) {
        *slot = AuxvPair { tag, value };
    }
}

/// Full Linux auxiliary vector for dynamic and static-PIE images.
fn fill_dynamic(input: &AuxvInput, out: &mut [AuxvPair]) {
    let identity = current_identity();
    let pairs = [
        (AT_PHDR, input.phdr),
        (AT_PHENT, PHDR_SIZE as u64),
        (AT_PHNUM, input.phnum),
        (AT_PAGESZ, input.page_size),
        (AT_BASE, input.base),
        (AT_FLAGS, 0),
        (AT_ENTRY, input.entry),
        (AT_UID, u64::from(identity.uid)),
        (AT_EUID, u64::from(identity.euid)),
        (AT_GID, u64::from(identity.gid)),
        (AT_EGID, u64::from(identity.egid)),
        (AT_HWCAP, HWCAP_BASE),
        (AT_HWCAP2, 0),
        (AT_SECURE, u64::from(identity.secure)),
        (AT_RANDOM, input.random),
        (AT_EXECFN, input.execfn),
        (AT_CLKTCK, CLKTCK),
        (AT_NULL, 0),
    ];
    for (slot, (tag, value)) in out.iter_mut().zip(pairs) {
        *slot = AuxvPair { tag, value };
    }
}
