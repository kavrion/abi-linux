//! Linux `prctl` securebits wire layout and neutral policy mapping.
//!
//! Services store semantic privilege-policy flags with their own bit layout.
//! This module owns the Linux `SECBIT_*` numbers and converts both ways, so
//! `PR_GET_SECUREBITS`/`PR_SET_SECUREBITS` and `PR_SET_KEEPCAPS` keep their
//! exact Linux observable behavior.

use crate::kernel_services::process::PrivilegePolicy;

/// `SECBIT_NOROOT`: a zero effective UID no longer grants capability bypass.
pub const SECBIT_NOROOT: u32 = 1 << 0;
/// `SECBIT_NOROOT_LOCKED`: [`SECBIT_NOROOT`] cannot be cleared.
pub const SECBIT_NOROOT_LOCKED: u32 = 1 << 1;
/// `SECBIT_NO_SETUID_FIXUP`: identity changes do not fix up capabilities.
pub const SECBIT_NO_SETUID_FIXUP: u32 = 1 << 2;
/// `SECBIT_NO_SETUID_FIXUP_LOCKED`: [`SECBIT_NO_SETUID_FIXUP`] is locked.
pub const SECBIT_NO_SETUID_FIXUP_LOCKED: u32 = 1 << 3;
/// `SECBIT_KEEP_CAPS`: keep capabilities across a transition off UID 0.
pub const SECBIT_KEEP_CAPS: u32 = 1 << 4;
/// `SECBIT_KEEP_CAPS_LOCKED`: [`SECBIT_KEEP_CAPS`] is locked.
pub const SECBIT_KEEP_CAPS_LOCKED: u32 = 1 << 5;
/// `SECBIT_NO_CAP_AMBIENT_RAISE`: ambient capabilities cannot be raised.
pub const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 1 << 6;
/// `SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED`: the ambient-raise bit is locked.
pub const SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED: u32 = 1 << 7;

/// Every `SECBIT_*` bit the Linux contract defines.
pub const SECURE_ALL_BITS: u32 = SECBIT_NOROOT
    | SECBIT_NOROOT_LOCKED
    | SECBIT_NO_SETUID_FIXUP
    | SECBIT_NO_SETUID_FIXUP_LOCKED
    | SECBIT_KEEP_CAPS
    | SECBIT_KEEP_CAPS_LOCKED
    | SECBIT_NO_CAP_AMBIENT_RAISE
    | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;

/// Securebits that cannot be cleared once set.
pub const SECURE_ALL_LOCKS: u32 = SECBIT_NOROOT_LOCKED
    | SECBIT_NO_SETUID_FIXUP_LOCKED
    | SECBIT_KEEP_CAPS_LOCKED
    | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;

/// Convert Linux securebits bits into neutral policy flags.
pub const fn policy_from_securebits(bits: u32) -> PrivilegePolicy {
    let mut policy = PrivilegePolicy::NONE;
    if bits & SECBIT_NOROOT != 0 {
        policy.insert(PrivilegePolicy::NO_ROOT_BYPASS);
    }
    if bits & SECBIT_NOROOT_LOCKED != 0 {
        policy.insert(PrivilegePolicy::NO_ROOT_BYPASS_LOCKED);
    }
    if bits & SECBIT_NO_SETUID_FIXUP != 0 {
        policy.insert(PrivilegePolicy::FREEZE_ID_FIXUP);
    }
    if bits & SECBIT_NO_SETUID_FIXUP_LOCKED != 0 {
        policy.insert(PrivilegePolicy::FREEZE_ID_FIXUP_LOCKED);
    }
    if bits & SECBIT_KEEP_CAPS != 0 {
        policy.insert(PrivilegePolicy::RETAIN_CAPS_ON_ID_CHANGE);
    }
    if bits & SECBIT_KEEP_CAPS_LOCKED != 0 {
        policy.insert(PrivilegePolicy::RETAIN_CAPS_ON_ID_CHANGE_LOCKED);
    }
    if bits & SECBIT_NO_CAP_AMBIENT_RAISE != 0 {
        policy.insert(PrivilegePolicy::FORBID_AMBIENT_RAISE);
    }
    if bits & SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED != 0 {
        policy.insert(PrivilegePolicy::FORBID_AMBIENT_RAISE_LOCKED);
    }
    policy
}

/// Convert neutral policy flags into Linux securebits bits.
///
/// The separate `PR_SET_KEEPCAPS` flag is not part of the securebits word.
pub const fn securebits_from_policy(policy: PrivilegePolicy) -> u32 {
    let mut bits = 0u32;
    if policy.contains(PrivilegePolicy::NO_ROOT_BYPASS) {
        bits |= SECBIT_NOROOT;
    }
    if policy.contains(PrivilegePolicy::NO_ROOT_BYPASS_LOCKED) {
        bits |= SECBIT_NOROOT_LOCKED;
    }
    if policy.contains(PrivilegePolicy::FREEZE_ID_FIXUP) {
        bits |= SECBIT_NO_SETUID_FIXUP;
    }
    if policy.contains(PrivilegePolicy::FREEZE_ID_FIXUP_LOCKED) {
        bits |= SECBIT_NO_SETUID_FIXUP_LOCKED;
    }
    if policy.contains(PrivilegePolicy::RETAIN_CAPS_ON_ID_CHANGE) {
        bits |= SECBIT_KEEP_CAPS;
    }
    if policy.contains(PrivilegePolicy::RETAIN_CAPS_ON_ID_CHANGE_LOCKED) {
        bits |= SECBIT_KEEP_CAPS_LOCKED;
    }
    if policy.contains(PrivilegePolicy::FORBID_AMBIENT_RAISE) {
        bits |= SECBIT_NO_CAP_AMBIENT_RAISE;
    }
    if policy.contains(PrivilegePolicy::FORBID_AMBIENT_RAISE_LOCKED) {
        bits |= SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;
    }
    bits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn securebit_numbers_match_linux_uapi() {
        assert_eq!(SECBIT_NOROOT, 0x01);
        assert_eq!(SECBIT_NOROOT_LOCKED, 0x02);
        assert_eq!(SECBIT_NO_SETUID_FIXUP, 0x04);
        assert_eq!(SECBIT_NO_SETUID_FIXUP_LOCKED, 0x08);
        assert_eq!(SECBIT_KEEP_CAPS, 0x10);
        assert_eq!(SECBIT_KEEP_CAPS_LOCKED, 0x20);
        assert_eq!(SECBIT_NO_CAP_AMBIENT_RAISE, 0x40);
        assert_eq!(SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED, 0x80);
        assert_eq!(SECURE_ALL_BITS, 0xff);
        assert_eq!(SECURE_ALL_LOCKS, 0xaa);
    }

    #[test]
    fn every_securebit_pattern_roundtrips_through_the_neutral_policy() {
        for bits in 0u32..=0xff {
            let policy = policy_from_securebits(bits);
            assert_eq!(
                securebits_from_policy(policy),
                bits,
                "securebits 0x{bits:02x}"
            );
        }
    }

    #[test]
    fn neutral_keepcaps_flag_is_outside_the_securebits_word() {
        let mut policy = policy_from_securebits(SECBIT_NOROOT);
        policy.insert(PrivilegePolicy::KEEP_CAPS);
        assert_eq!(securebits_from_policy(policy), SECBIT_NOROOT);
        assert!(policy.contains(PrivilegePolicy::KEEP_CAPS));
    }
}
