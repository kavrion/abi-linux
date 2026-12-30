//! Linux IPv4 ping socket group-range policy.
//!
//! Unprivileged datagram `IPPROTO_ICMP` sockets are allowed either with
//! `CAP_NET_RAW` or when the caller's effective or supplementary GID falls in
//! `net.ipv4.ping_group_range`. The range defaults to `0..=2^31-1`, matching
//! the value Arch's systemd `50-default.conf` writes to
//! `/proc/sys/net/ipv4/ping_group_range`. `low > high` disables unprivileged
//! group access, matching Linux. The state lives here in the compatibility
//! adapter and is installed into the neutral service through a permission
//! hook; raw ICMP sockets stay on the neutral `CAP_NET_RAW` check.

use crate::caps::CAP_NET_RAW;
use crate::kernel_services::process::Credentials;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

/// Largest GID accepted by `net.ipv4.ping_group_range` (positive `gid_t`).
pub(crate) const PING_GROUP_RANGE_MAX: u32 = 0x7fff_ffff;
/// Default `net.ipv4.ping_group_range` (the Arch/systemd default).
pub(crate) const DEFAULT_PING_GROUP_RANGE: (u32, u32) = (0, PING_GROUP_RANGE_MAX);

static PING_GROUP_RANGE_STATE: SpinLock<(u32, u32)> = SpinLock::new(DEFAULT_PING_GROUP_RANGE);

#[cfg(test)]
pub(crate) static PING_GROUP_RANGE_TEST_LOCK: SpinLock<()> = SpinLock::new(());

/// Current `net.ipv4.ping_group_range`.
pub(crate) fn ping_group_range() -> (u32, u32) {
    *PING_GROUP_RANGE_STATE.lock()
}

/// Replace `net.ipv4.ping_group_range`.
///
/// Both endpoints must be in `0..=0x7fffffff`; `low > high` is valid and
/// disables unprivileged ping sockets, matching Linux.
pub(crate) fn set_ping_group_range(low: u32, high: u32) -> KernelResult<()> {
    if low > PING_GROUP_RANGE_MAX || high > PING_GROUP_RANGE_MAX {
        return Err(KernelError::InvalidArgument);
    }
    *PING_GROUP_RANGE_STATE.lock() = (low, high);
    Ok(())
}

/// Whether `gid` (effective or supplementary) falls in `low..=high`.
fn ping_group_in_range(egid: u32, groups: &[u32], low: u32, high: u32) -> bool {
    if low > high {
        return false;
    }
    core::iter::once(egid)
        .chain(groups.iter().copied())
        .any(|gid| (low..=high).contains(&gid))
}

/// Linux ping-socket permission: `CAP_NET_RAW` or a group in range.
fn ping_dgram_policy_hook(creds: &Credentials) -> bool {
    if creds.has_cap_effective(CAP_NET_RAW) {
        return true;
    }
    let (low, high) = ping_group_range();
    ping_group_in_range(creds.egid, creds.groups(), low, high)
}

/// Install the Linux ping permission hook and restore the default range.
pub(crate) fn install_hooks() {
    *PING_GROUP_RANGE_STATE.lock() = DEFAULT_PING_GROUP_RANGE;
    crate::kernel_services::net::set_dgram_ping_policy_hook(ping_dgram_policy_hook);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds_without_caps(egid: u32, groups: &[u32]) -> Credentials {
        let mut creds = Credentials::root();
        creds.uid = 1000;
        creds.euid = 1000;
        creds.gid = egid;
        creds.egid = egid;
        creds.caps.effective = 0;
        creds.caps.permitted = 0;
        creds.caps.bounding = 0;
        creds.set_groups(groups).unwrap();
        creds
    }

    #[test]
    fn group_range_covers_effective_and_supplementary_groups() {
        assert!(ping_group_in_range(1000, &[], 0, 0x7fff_ffff));
        assert!(!ping_group_in_range(1000, &[5, 6], 2000, 3000));
        assert!(ping_group_in_range(1000, &[2500], 2000, 3000));
        assert!(!ping_group_in_range(0, &[], 1, 0));
        assert!(ping_group_in_range(1000, &[], 1000, 1000));
    }

    #[test]
    fn range_update_controls_dgram_permission_and_disables_when_low_gt_high() {
        let _guard = PING_GROUP_RANGE_TEST_LOCK.lock();
        install_hooks();
        let member = creds_without_caps(1000, &[]);
        assert!(ping_dgram_policy_hook(&member));
        assert!(crate::kernel_services::net::ping_dgram_allowed(&member));

        set_ping_group_range(2000, 3000).unwrap();
        assert_eq!(ping_group_range(), (2000, 3000));
        assert!(!ping_dgram_policy_hook(&member));
        assert!(ping_dgram_policy_hook(&creds_without_caps(2500, &[])));
        assert!(crate::kernel_services::net::ping_dgram_allowed(
            &creds_without_caps(1000, &[2500])
        ));

        let mut privileged = creds_without_caps(1000, &[]);
        privileged.caps.effective = 1u64 << CAP_NET_RAW;
        assert!(ping_dgram_policy_hook(&privileged));

        set_ping_group_range(1, 0).unwrap();
        assert!(!ping_dgram_policy_hook(&member));
        assert!(!ping_dgram_policy_hook(&creds_without_caps(0, &[])));
        assert!(ping_dgram_policy_hook(&privileged));

        assert_eq!(
            set_ping_group_range(0, PING_GROUP_RANGE_MAX + 1),
            Err(KernelError::InvalidArgument)
        );
        assert!(!crate::kernel_services::net::ping_dgram_allowed(&member));
        set_ping_group_range(DEFAULT_PING_GROUP_RANGE.0, DEFAULT_PING_GROUP_RANGE.1).unwrap();
    }
}
