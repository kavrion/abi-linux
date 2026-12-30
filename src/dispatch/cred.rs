//! Identity syscalls: `setuid` family, groups and filesystem IDs.
//!
//! The transition rules live on [`Credentials`](crate::kernel_services::process::Credentials) so
//! they can be tested without the process table; this module only fetches and
//! stores the calling slot's credentials, decodes the Linux `-1` sentinels and
//! copies the supplementary group list through the validated user helpers.
//!
//! The group list is limited to [`MAX_GROUPS`] entries because the credential
//! struct is a fixed-size `Copy` value. A larger `setgroups` request fails with
//! `EINVAL` instead of truncating.

use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::caps::{CAP_SETGID, CAP_SETUID};
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::process::{
    Credentials, MAX_GROUPS, current_credentials, set_current_credentials,
};

use super::user::{user_slice, user_slice_mut, write_user};

/// Linux identity-transition policy for the neutral [`Credentials`] value.
///
/// Implementations only use the public credential fields and capability
/// helpers; the neutral service does not encode any ABI transition rules.
pub(crate) trait CredentialTransitions {
    fn apply_setuid(&mut self, uid: u32) -> KernelResult<()>;
    fn apply_setgid(&mut self, gid: u32) -> KernelResult<()>;
    fn apply_setreuid(&mut self, ruid: Option<u32>, euid: Option<u32>) -> KernelResult<()>;
    fn apply_setregid(&mut self, rgid: Option<u32>, egid: Option<u32>) -> KernelResult<()>;
    fn apply_setresuid(
        &mut self,
        ruid: Option<u32>,
        euid: Option<u32>,
        suid: Option<u32>,
    ) -> KernelResult<()>;
    fn apply_setresgid(
        &mut self,
        rgid: Option<u32>,
        egid: Option<u32>,
        sgid: Option<u32>,
    ) -> KernelResult<()>;
    fn apply_setfsuid(&mut self, uid: u32) -> u32;
    fn apply_setfsgid(&mut self, gid: u32) -> u32;
}

/// Recompute capability sets after a UID/GID transition.
fn fixup_caps_after_uid_change(creds: &mut Credentials, old: &Credentials) {
    if creds.policy.freezes_id_fixup() {
        return;
    }
    let keep = creds.policy.retains_caps_on_id_change();
    let left_root = (old.uid == 0 && creds.uid != 0) || (old.euid == 0 && creds.euid != 0);
    if left_root && !keep {
        creds.caps.permitted = 0;
        creds.caps.effective = 0;
    }
    if old.euid == 0 && creds.euid != 0 {
        creds.caps.effective = 0;
    } else if old.euid != 0 && creds.euid == 0 {
        creds.caps.effective = creds.caps.permitted;
    }
    if (old.euid == 0 && creds.euid != 0) || (old.fsuid == 0 && creds.fsuid != 0) {
        creds.caps.ambient = 0;
    }
}

/// Drop ambient when `fsuid` leaves zero.
fn fixup_caps_after_fsuid_change(creds: &mut Credentials, old_fsuid: u32) {
    if creds.policy.freezes_id_fixup() {
        return;
    }
    if old_fsuid == 0 && creds.fsuid != 0 {
        creds.caps.ambient = 0;
    }
}

impl CredentialTransitions for Credentials {
    fn apply_setuid(&mut self, uid: u32) -> KernelResult<()> {
        if uid == u32::MAX {
            return Err(KernelError::InvalidArgument);
        }
        let old = *self;
        if old.has_cap_effective(CAP_SETUID) {
            self.uid = uid;
            self.euid = uid;
            self.suid = uid;
        } else if uid == old.uid || uid == old.euid || uid == old.suid {
            self.euid = uid;
        } else {
            return Err(KernelError::NotPermitted);
        }
        self.fsuid = self.euid;
        fixup_caps_after_uid_change(self, &old);
        Ok(())
    }

    fn apply_setgid(&mut self, gid: u32) -> KernelResult<()> {
        if gid == u32::MAX {
            return Err(KernelError::InvalidArgument);
        }
        let old = *self;
        if old.has_cap_effective(CAP_SETGID) {
            self.gid = gid;
            self.egid = gid;
            self.sgid = gid;
        } else if gid == old.gid || gid == old.egid || gid == old.sgid {
            self.egid = gid;
        } else {
            return Err(KernelError::NotPermitted);
        }
        self.fsgid = self.egid;
        fixup_caps_after_uid_change(self, &old);
        Ok(())
    }

    fn apply_setreuid(&mut self, ruid: Option<u32>, euid: Option<u32>) -> KernelResult<()> {
        let old = *self;
        let privileged = old.has_cap_effective(CAP_SETUID);
        if let Some(id) = ruid
            && !privileged
            && id != old.uid
            && id != old.euid
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = euid
            && !privileged
            && id != old.uid
            && id != old.euid
            && id != old.suid
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = ruid {
            self.uid = id;
        }
        if let Some(id) = euid {
            self.euid = id;
        }
        if ruid.is_some() || euid.is_some_and(|id| id != old.uid) {
            self.suid = self.euid;
        }
        self.fsuid = self.euid;
        fixup_caps_after_uid_change(self, &old);
        Ok(())
    }

    fn apply_setregid(&mut self, rgid: Option<u32>, egid: Option<u32>) -> KernelResult<()> {
        let old = *self;
        let privileged = old.has_cap_effective(CAP_SETGID);
        if let Some(id) = rgid
            && !privileged
            && id != old.gid
            && id != old.egid
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = egid
            && !privileged
            && id != old.gid
            && id != old.egid
            && id != old.sgid
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = rgid {
            self.gid = id;
        }
        if let Some(id) = egid {
            self.egid = id;
        }
        if rgid.is_some() || egid.is_some_and(|id| id != old.gid) {
            self.sgid = self.egid;
        }
        self.fsgid = self.egid;
        fixup_caps_after_uid_change(self, &old);
        Ok(())
    }

    fn apply_setresuid(
        &mut self,
        ruid: Option<u32>,
        euid: Option<u32>,
        suid: Option<u32>,
    ) -> KernelResult<()> {
        let old = *self;
        if ruid.is_none() && euid.is_none() && suid.is_none() {
            return Ok(());
        }
        let privileged = old.has_cap_effective(CAP_SETUID);
        let outside = |id: Option<u32>| {
            id.is_some_and(|id| id != old.uid && id != old.euid && id != old.suid)
        };
        if !privileged && (outside(ruid) || outside(euid) || outside(suid)) {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = ruid {
            self.uid = id;
        }
        if let Some(id) = euid {
            self.euid = id;
        }
        if let Some(id) = suid {
            self.suid = id;
        }
        self.fsuid = self.euid;
        fixup_caps_after_uid_change(self, &old);
        Ok(())
    }

    fn apply_setresgid(
        &mut self,
        rgid: Option<u32>,
        egid: Option<u32>,
        sgid: Option<u32>,
    ) -> KernelResult<()> {
        let old = *self;
        if rgid.is_none() && egid.is_none() && sgid.is_none() {
            return Ok(());
        }
        let privileged = old.has_cap_effective(CAP_SETGID);
        let outside = |id: Option<u32>| {
            id.is_some_and(|id| id != old.gid && id != old.egid && id != old.sgid)
        };
        if !privileged && (outside(rgid) || outside(egid) || outside(sgid)) {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = rgid {
            self.gid = id;
        }
        if let Some(id) = egid {
            self.egid = id;
        }
        if let Some(id) = sgid {
            self.sgid = id;
        }
        self.fsgid = self.egid;
        fixup_caps_after_uid_change(self, &old);
        Ok(())
    }

    fn apply_setfsuid(&mut self, uid: u32) -> u32 {
        let old_fsuid = self.fsuid;
        if uid == u32::MAX {
            return old_fsuid;
        }
        let allowed = uid == self.uid
            || uid == self.euid
            || uid == self.suid
            || uid == self.fsuid
            || self.has_cap_effective(CAP_SETUID);
        if allowed && uid != self.fsuid {
            self.fsuid = uid;
            fixup_caps_after_fsuid_change(self, old_fsuid);
        }
        old_fsuid
    }

    fn apply_setfsgid(&mut self, gid: u32) -> u32 {
        let old_fsgid = self.fsgid;
        if gid == u32::MAX {
            return old_fsgid;
        }
        let allowed = gid == self.gid
            || gid == self.egid
            || gid == self.sgid
            || gid == self.fsgid
            || self.has_cap_effective(CAP_SETGID);
        if allowed && gid != self.fsgid {
            self.fsgid = gid;
        }
        old_fsgid
    }
}

/// `setuid(uid)`.
pub(super) fn sys_setuid(uid: u64) -> i64 {
    mutate(|creds| creds.apply_setuid(uid as u32))
}

/// `setgid(gid)`.
pub(super) fn sys_setgid(gid: u64) -> i64 {
    mutate(|creds| creds.apply_setgid(gid as u32))
}

/// `setreuid(ruid, euid)`.
pub(super) fn sys_setreuid(ruid: u64, euid: u64) -> i64 {
    mutate(|creds| creds.apply_setreuid(decode_id(ruid), decode_id(euid)))
}

/// `setregid(rgid, egid)`.
pub(super) fn sys_setregid(rgid: u64, egid: u64) -> i64 {
    mutate(|creds| creds.apply_setregid(decode_id(rgid), decode_id(egid)))
}

/// `setresuid(ruid, euid, suid)`.
pub(super) fn sys_setresuid(ruid: u64, euid: u64, suid: u64) -> i64 {
    mutate(|creds| creds.apply_setresuid(decode_id(ruid), decode_id(euid), decode_id(suid)))
}

/// `setresgid(rgid, egid, sgid)`.
pub(super) fn sys_setresgid(rgid: u64, egid: u64, sgid: u64) -> i64 {
    mutate(|creds| creds.apply_setresgid(decode_id(rgid), decode_id(egid), decode_id(sgid)))
}

/// `getresuid(ruid, euid, suid)`.
pub(super) fn sys_getresuid(ruid: u64, euid: u64, suid: u64) -> i64 {
    let creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match getresuid_in(&creds, ruid, euid, suid) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `getresgid(rgid, egid, sgid)`.
pub(super) fn sys_getresgid(rgid: u64, egid: u64, sgid: u64) -> i64 {
    let creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match getresgid_in(&creds, rgid, egid, sgid) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `setgroups(size, list)`.
pub(super) fn sys_setgroups(size: u64, list: u64) -> i64 {
    let mut creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match setgroups_in(&mut creds, size, list) {
        Ok(()) => match set_current_credentials(creds) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        Err(errno) => errno.as_i64(),
    }
}

/// `getgroups(size, list)`.
pub(super) fn sys_getgroups(size: u64, list: u64) -> i64 {
    let creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match getgroups_in(&creds, size, list) {
        Ok(count) => i64::from(count),
        Err(errno) => errno.as_i64(),
    }
}

/// `setfsuid(uid)`: always returns the previous filesystem UID.
pub(super) fn sys_setfsuid(uid: u64) -> i64 {
    let mut creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    let previous = creds.apply_setfsuid(uid as u32);
    match set_current_credentials(creds) {
        Ok(()) => i64::from(previous),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `setfsgid(gid)`: always returns the previous filesystem GID.
pub(super) fn sys_setfsgid(gid: u64) -> i64 {
    let mut creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    let previous = creds.apply_setfsgid(gid as u32);
    match set_current_credentials(creds) {
        Ok(()) => i64::from(previous),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Fetch the current credentials, apply a transition and store the result.
fn mutate(apply: impl FnOnce(&mut Credentials) -> KernelResult<()>) -> i64 {
    let mut creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match apply(&mut creds) {
        Ok(()) => match set_current_credentials(creds) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Decode a `setre*` ID argument; `-1` means "leave unchanged".
///
/// Linux takes a 32-bit `uid_t`/`gid_t`, so the upper register bits are
/// discarded: both `0xFFFF_FFFF` and `u64::MAX` decode to `None`.
const fn decode_id(value: u64) -> Option<u32> {
    let id = value as u32;
    if id == u32::MAX { None } else { Some(id) }
}

/// Write three resolved IDs, stopping at the first bad pointer (`EFAULT`).
fn getresuid_in(creds: &Credentials, ruid: u64, euid: u64, suid: u64) -> Result<(), Errno> {
    write_id(ruid, creds.uid)?;
    write_id(euid, creds.euid)?;
    write_id(suid, creds.suid)
}

/// Write the three resolved group IDs, stopping at the first bad pointer.
fn getresgid_in(creds: &Credentials, rgid: u64, egid: u64, sgid: u64) -> Result<(), Errno> {
    write_id(rgid, creds.gid)?;
    write_id(egid, creds.egid)?;
    write_id(sgid, creds.sgid)
}

/// Copy one `u32` into a validated user buffer.
fn write_id(ptr: u64, value: u32) -> Result<(), Errno> {
    if write_user(ptr, value) == 0 {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

/// Replace the supplementary groups after the `CAP_SETGID` and size checks.
fn setgroups_in(creds: &mut Credentials, size: u64, list: u64) -> Result<(), Errno> {
    if !creds.has_cap_effective(CAP_SETGID) {
        return Err(Errno::EPERM);
    }
    let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
    if size > MAX_GROUPS {
        return Err(Errno::EINVAL);
    }
    if size == 0 {
        return creds.set_groups(&[]).map_err(KernelError::as_errno);
    }
    let groups = read_group_list(size, list)?;
    creds
        .set_groups(&groups[..size])
        .map_err(KernelError::as_errno)
}

/// Copy `size` little-endian `u32` groups out of user memory.
fn read_group_list(size: usize, list: u64) -> Result<[u32; MAX_GROUPS], Errno> {
    let bytes = user_slice(list, size * 4).ok_or(Errno::EFAULT)?;
    let mut groups = [0u32; MAX_GROUPS];
    for (index, chunk) in bytes.as_slice().as_chunks::<4>().0.iter().enumerate() {
        groups[index] = u32::from_le_bytes(*chunk);
    }
    Ok(groups)
}

/// Answer `getgroups`: count when `size == 0`, then validate and copy.
fn getgroups_in(creds: &Credentials, size: u64, list: u64) -> Result<u32, Errno> {
    let count = creds.groups().len();
    if size == 0 {
        return u32::try_from(count).map_err(|_| Errno::EINVAL);
    }
    let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
    if size < count {
        return Err(Errno::EINVAL);
    }
    if count == 0 {
        return Ok(0);
    }
    let mut buffer = user_slice_mut(list, count * 4).ok_or(Errno::EFAULT)?;
    for (index, group) in creds.groups().iter().enumerate() {
        buffer.as_mut_slice()[index * 4..index * 4 + 4].copy_from_slice(&group.to_le_bytes());
    }
    buffer.commit().map_err(|_| Errno::EFAULT)?;
    u32::try_from(count).map_err(|_| Errno::EINVAL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi_linux::caps::{CAP_SETUID, CAP_SYS_ADMIN};

    fn nonroot() -> Credentials {
        let mut creds = Credentials::root();
        creds.uid = 1000;
        creds.euid = 1000;
        creds.suid = 1000;
        creds.gid = 1000;
        creds.egid = 1000;
        creds.sgid = 1000;
        creds.fsuid = 1000;
        creds.fsgid = 1000;
        creds.caps = crate::kernel_services::process::CapabilitySets::empty();
        creds
    }

    #[test]
    fn setgroups_requires_cap_setgid() {
        let mut creds = nonroot();
        assert_eq!(setgroups_in(&mut creds, 0, 0), Err(Errno::EPERM));
        assert_eq!(setgroups_in(&mut creds, 1, 0), Err(Errno::EPERM));
        creds.caps.raise_effective(CAP_SETUID);
        creds.caps.raise_effective(CAP_SYS_ADMIN);
        // CAP_SETUID and CAP_SYS_ADMIN do not replace CAP_SETGID.
        assert_eq!(setgroups_in(&mut creds, 0, 0), Err(Errno::EPERM));
    }

    #[test]
    fn setgroups_checks_the_size_and_the_list_pointer() {
        let mut creds = Credentials::root();
        let too_many = MAX_GROUPS as u64 + 1;
        assert_eq!(setgroups_in(&mut creds, too_many, 0), Err(Errno::EINVAL));
        assert_eq!(setgroups_in(&mut creds, 1, 0), Err(Errno::EFAULT));
        assert_eq!(setgroups_in(&mut creds, 0, 0), Ok(()));
        assert_eq!(creds.ngroups, 0);
    }

    #[test]
    fn getgroups_reports_the_count_and_validates_the_buffer() {
        let mut creds = Credentials::root();
        assert_eq!(creds.set_groups(&[10, 20]), Ok(()));
        assert_eq!(getgroups_in(&creds, 0, 0), Ok(2));
        assert_eq!(getgroups_in(&creds, 0, u64::MAX), Ok(2));
        assert_eq!(getgroups_in(&creds, 1, 0), Err(Errno::EINVAL));
        assert_eq!(getgroups_in(&creds, 2, 0), Err(Errno::EFAULT));
        let mut empty = Credentials::root();
        assert_eq!(empty.set_groups(&[]), Ok(()));
        assert_eq!(getgroups_in(&empty, 4, 0), Ok(0));
    }

    #[test]
    fn getresuid_reports_efault_for_bad_pointers() {
        let creds = Credentials::root();
        assert_eq!(getresuid_in(&creds, 0, 0, 0), Err(Errno::EFAULT));
        assert_eq!(getresgid_in(&creds, 0, 0, 0), Err(Errno::EFAULT));
    }

    #[test]
    fn setfsuid_returns_the_previous_id() {
        let mut creds = Credentials::root();
        assert_eq!(creds.apply_setfsuid(1000), 0);
        assert_eq!(creds.fsuid, 1000);
        assert_eq!(creds.apply_setfsuid(1000), 1000);
        // Unknown IDs do not change the filesystem ID.
        assert_eq!(creds.apply_setfsuid(u32::MAX), 1000);
        assert_eq!(creds.fsuid, 1000);
    }

    #[test]
    fn setfsuid_ignores_values_outside_the_allowed_set() {
        let mut creds = nonroot();
        creds.caps.ambient = 1 << CAP_SYS_ADMIN;
        assert_eq!(creds.apply_setfsuid(2000), 1000);
        assert_eq!(creds.fsuid, 1000);
        // Leaving zero clears ambient even when the new ID is allowed.
        creds.fsuid = 0;
        creds.uid = 0;
        creds.caps.ambient = 1 << CAP_SYS_ADMIN;
        assert_eq!(creds.apply_setfsuid(1000), 0);
        assert_eq!(creds.fsuid, 1000);
        assert_eq!(creds.caps.ambient, 0);
    }

    fn unprivileged() -> Credentials {
        let mut creds = Credentials::root();
        creds.uid = 1000;
        creds.euid = 1000;
        creds.suid = 1000;
        creds.gid = 1000;
        creds.egid = 1000;
        creds.sgid = 1000;
        creds.fsuid = 1000;
        creds.fsgid = 1000;
        creds.caps = crate::kernel_services::process::CapabilitySets::empty();
        creds
    }

    #[test]
    fn privileged_setuid_moves_real_effective_and_saved() {
        let mut creds = Credentials::root();
        assert_eq!(creds.apply_setuid(1000), Ok(()));
        assert_eq!(
            (creds.uid, creds.euid, creds.suid, creds.fsuid),
            (1000, 1000, 1000, 1000)
        );
        assert_eq!(
            (creds.gid, creds.egid, creds.sgid, creds.fsgid),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn unprivileged_setuid_only_matches_current_ids() {
        let mut creds = unprivileged();
        assert_eq!(creds.apply_setuid(1000), Ok(()));
        assert_eq!(creds.apply_setuid(2000), Err(KernelError::NotPermitted));
        assert_eq!((creds.uid, creds.euid, creds.suid), (1000, 1000, 1000));

        let mut creds = unprivileged();
        creds.suid = 2000;
        assert_eq!(creds.apply_setuid(2000), Ok(()));
        assert_eq!((creds.uid, creds.euid, creds.suid), (1000, 2000, 2000));
    }

    #[test]
    fn setreuid_uses_sentinels_and_updates_the_saved_id() {
        let mut creds = Credentials::root();
        assert_eq!(creds.apply_setreuid(Some(100), Some(200)), Ok(()));
        assert_eq!((creds.uid, creds.euid, creds.suid), (100, 200, 200));
        assert_eq!(creds.fsuid, 200);

        let mut creds = unprivileged();
        creds.suid = 0;
        assert_eq!(creds.apply_setreuid(Some(1000), None), Ok(()));
        assert_eq!((creds.uid, creds.euid, creds.suid), (1000, 1000, 1000));
    }

    #[test]
    fn setresuid_sentinel_leaves_ids_untouched() {
        let mut creds = Credentials::root();
        assert_eq!(creds.apply_setresuid(None, Some(1000), None), Ok(()));
        assert_eq!((creds.uid, creds.euid, creds.suid), (0, 1000, 0));
        assert_eq!(creds.fsuid, 1000);

        let mut creds = Credentials::root();
        assert_eq!(creds.apply_setresgid(None, Some(1000), Some(2000)), Ok(()));
        assert_eq!((creds.gid, creds.egid, creds.sgid), (0, 1000, 2000));
        assert_eq!(creds.fsgid, 1000);
    }

    #[test]
    fn setresuid_rejects_unprivileged_foreign_ids_without_partial_updates() {
        let mut creds = unprivileged();
        assert_eq!(
            creds.apply_setresuid(Some(2000), None, None),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            creds.apply_setresgid(None, Some(2000), None),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(creds, unprivileged());

        assert_eq!(creds.apply_setresuid(Some(1000), None, None), Ok(()));
        assert_eq!(creds.apply_setresgid(Some(1000), None, None), Ok(()));
    }

    #[test]
    fn setregid_updates_the_saved_group_and_filesystem_id() {
        let mut creds = Credentials::root();
        assert_eq!(creds.apply_setregid(Some(100), Some(200)), Ok(()));
        assert_eq!((creds.gid, creds.egid, creds.sgid), (100, 200, 200));
        assert_eq!(creds.fsgid, 200);
    }

    #[test]
    fn setuid_away_from_root_drops_permitted_and_effective() {
        let mut creds = Credentials::root();
        creds.caps.ambient = 1 << abi_linux::caps::CAP_CHOWN;
        assert_eq!(creds.apply_setuid(1000), Ok(()));
        assert_eq!(creds.caps.permitted, 0);
        assert_eq!(creds.caps.effective, 0);
        assert_eq!(creds.caps.ambient, 0);
    }

    #[test]
    fn keepcap_flags_preserve_permitted_but_clear_effective() {
        use crate::kernel_services::process::PrivilegePolicy;
        let mut creds = Credentials::root();
        creds.policy.insert(PrivilegePolicy::KEEP_CAPS);
        assert_eq!(creds.apply_setuid(1000), Ok(()));
        assert_eq!(
            creds.caps.permitted,
            crate::kernel_services::process::CapabilitySets::ALL_KNOWN
        );
        assert_eq!(creds.caps.effective, 0);

        let mut creds = Credentials::root();
        creds
            .policy
            .insert(PrivilegePolicy::RETAIN_CAPS_ON_ID_CHANGE);
        assert_eq!(creds.apply_setuid(1000), Ok(()));
        assert_eq!(
            creds.caps.permitted,
            crate::kernel_services::process::CapabilitySets::ALL_KNOWN
        );
        assert_eq!(creds.caps.effective, 0);
    }

    #[test]
    fn frozen_id_fixup_preserves_every_capability_set() {
        use crate::kernel_services::process::PrivilegePolicy;
        let mut creds = Credentials::root();
        creds.policy.insert(PrivilegePolicy::FREEZE_ID_FIXUP);
        creds.caps.ambient = 1 << abi_linux::caps::CAP_CHOWN;
        assert_eq!(creds.apply_setuid(1000), Ok(()));
        assert_eq!(
            creds.caps.permitted,
            crate::kernel_services::process::CapabilitySets::ALL_KNOWN
        );
        assert_eq!(
            creds.caps.effective,
            crate::kernel_services::process::CapabilitySets::ALL_KNOWN
        );
        assert_eq!(creds.caps.ambient, 1 << abi_linux::caps::CAP_CHOWN);
    }

    #[test]
    fn returning_to_root_promotes_permitted_into_effective() {
        let mut creds = unprivileged();
        creds.caps.permitted = (1 << abi_linux::caps::CAP_CHOWN) | (1 << CAP_SETUID);
        creds.caps.effective = 1 << CAP_SETUID;
        assert_eq!(creds.apply_setresuid(None, Some(0), None), Ok(()));
        assert_eq!(creds.euid, 0);
        assert_eq!(creds.fsuid, 0);
        assert_eq!(creds.caps.effective, creds.caps.permitted);
    }

    #[test]
    fn ambient_is_cleared_when_euid_or_fsuid_leave_root() {
        let mut creds = Credentials::root();
        creds.caps.ambient = 1 << abi_linux::caps::CAP_CHOWN;
        assert_eq!(creds.apply_setresuid(None, Some(1000), None), Ok(()));
        assert_eq!(creds.caps.ambient, 0);

        let mut creds = Credentials::root();
        creds.caps.ambient = 1 << abi_linux::caps::CAP_CHOWN;
        assert_eq!(creds.apply_setfsuid(1000), 0);
        assert_eq!(creds.fsuid, 1000);
        assert_eq!(creds.caps.ambient, 0);
    }

    #[test]
    fn setfsuid_returns_the_previous_id_and_respects_the_allowed_set() {
        let mut creds = Credentials::root();
        assert_eq!(creds.apply_setfsuid(1000), 0);
        assert_eq!(creds.fsuid, 1000);
        assert_eq!(creds.apply_setfsuid(1000), 1000);

        let mut creds = unprivileged();
        creds.suid = 0;
        assert_eq!(creds.apply_setfsuid(2000), 1000);
        assert_eq!(creds.fsuid, 1000);
        assert_eq!(creds.apply_setfsuid(2000), 1000);
        assert_eq!(creds.apply_setfsuid(0), 1000);
        assert_eq!(creds.fsuid, 0);
        assert_eq!(creds.apply_setfsuid(u32::MAX), 0);
        assert_eq!(creds.fsuid, 0);
    }

    #[test]
    fn gid_changes_do_not_touch_capabilities() {
        let mut creds = Credentials::root();
        creds.caps.effective = 1 << abi_linux::caps::CAP_SETGID;
        creds.caps.permitted = 1 << abi_linux::caps::CAP_SETGID;
        assert_eq!(creds.apply_setgid(1000), Ok(()));
        assert_eq!(creds.caps.effective, 1 << abi_linux::caps::CAP_SETGID);
        assert_eq!(creds.caps.permitted, 1 << abi_linux::caps::CAP_SETGID);
    }
}
