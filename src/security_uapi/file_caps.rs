//! Linux file capabilities (`security.capability`) and exec credential policy.
//!
//! `vfs_cap_data` is little-endian. Revision 1 carries 32-bit capability sets
//! (12 bytes), revision 2 carries 64-bit sets (20 bytes) and revision 3 adds
//! the user-namespace `rootid` (24 bytes). Only the `VFS_CAP_FLAGS_EFFECTIVE`
//! flag is defined; malformed sizes, revisions, flags or capability bits above
//! `CAP_LAST_CAP` are rejected.
//!
//! The service core treats the stored payload as opaque bytes. This module
//! registers the reader that validates the Linux format before an exec commits
//! and the policy hook that applies the Linux credential transformation.

use kernel_core::{KernelError, KernelResult};

use crate::caps::{linux_mask_to_neutral_mask_checked, neutral_mask_to_linux_mask};
use crate::kernel_services::fs::vfs::Inode;
use crate::kernel_services::process::{
    CapabilitySets, Credentials, ExecImage, ExecPolicy, FilePrivilege,
};

/// Linux extended attribute name carrying file capabilities.
pub const SECURITY_CAPABILITY: &str = "security.capability";
/// `VFS_CAP_REVISION_MASK`.
const VFS_CAP_REVISION_MASK: u32 = 0xFF00_0000;
/// `VFS_CAP_REVISION_SHIFT`.
const VFS_CAP_REVISION_SHIFT: u32 = 24;
/// `VFS_CAP_FLAGS_EFFECTIVE`.
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x0000_0001;
/// `VFS_CAP_FLAGS_MASK`.
const VFS_CAP_FLAGS_MASK: u32 = !VFS_CAP_REVISION_MASK;
/// Known neutral capability bits.
const KNOWN_CAPS: u64 = CapabilitySets::ALL_KNOWN;

/// Parsed `security.capability` extended attribute.
///
/// `permitted` and `inheritable` hold neutral KNA-1 capability masks; the
/// Linux wire words are translated through the explicit capability conversion
/// helpers in [`crate::caps`] at parse/encode boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCapability {
    pub permitted: u64,
    pub inheritable: u64,
    pub effective: bool,
    pub revision: u8,
    pub rootid: u32,
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn write_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

impl FileCapability {
    /// Parse a `security.capability` value.
    pub fn parse(data: &[u8]) -> KernelResult<Self> {
        if data.len() < 12 {
            return Err(KernelError::InvalidArgument);
        }
        let magic = read_u32(data, 0);
        let revision = (magic >> VFS_CAP_REVISION_SHIFT) as u8;
        let flags = magic & VFS_CAP_FLAGS_MASK;
        if flags & !VFS_CAP_FLAGS_EFFECTIVE != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let effective = flags & VFS_CAP_FLAGS_EFFECTIVE != 0;
        let (permitted_linux, inheritable_linux, rootid) = match revision {
            1 => {
                if data.len() != 12 {
                    return Err(KernelError::InvalidArgument);
                }
                (
                    u64::from(read_u32(data, 4)),
                    u64::from(read_u32(data, 8)),
                    0,
                )
            }
            2 => {
                if data.len() != 20 {
                    return Err(KernelError::InvalidArgument);
                }
                (
                    u64::from(read_u32(data, 4)) | (u64::from(read_u32(data, 12)) << 32),
                    u64::from(read_u32(data, 8)) | (u64::from(read_u32(data, 16)) << 32),
                    0,
                )
            }
            3 => {
                if data.len() != 24 {
                    return Err(KernelError::InvalidArgument);
                }
                (
                    u64::from(read_u32(data, 4)) | (u64::from(read_u32(data, 12)) << 32),
                    u64::from(read_u32(data, 8)) | (u64::from(read_u32(data, 16)) << 32),
                    read_u32(data, 20),
                )
            }
            _ => return Err(KernelError::InvalidArgument),
        };
        // Reject malformed capability words above CAP_LAST_CAP, then translate
        // the Linux wire masks into the neutral capability space.
        let permitted = linux_mask_to_neutral_mask_checked(permitted_linux)
            .ok_or(KernelError::InvalidArgument)?;
        let inheritable = linux_mask_to_neutral_mask_checked(inheritable_linux)
            .ok_or(KernelError::InvalidArgument)?;
        if permitted & !KNOWN_CAPS != 0 || inheritable & !KNOWN_CAPS != 0 {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            permitted,
            inheritable,
            effective,
            revision,
            rootid,
        })
    }

    /// Encode this capability in the revision-2 (20-byte) wire format.
    pub fn encode_v2(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        let magic = (2u32 << VFS_CAP_REVISION_SHIFT)
            | if self.effective {
                VFS_CAP_FLAGS_EFFECTIVE
            } else {
                0
            };
        let permitted = neutral_mask_to_linux_mask(self.permitted);
        let inheritable = neutral_mask_to_linux_mask(self.inheritable);
        write_u32(&mut out, 0, magic);
        write_u32(&mut out, 4, permitted as u32);
        write_u32(&mut out, 8, inheritable as u32);
        write_u32(&mut out, 12, (permitted >> 32) as u32);
        write_u32(&mut out, 16, (inheritable >> 32) as u32);
        out
    }

    /// Whether this capability applies in the initial user namespace.
    pub fn applies_in_initial_namespace(&self) -> bool {
        self.revision != 3 || self.rootid == 0
    }
}

/// Read and validate Linux file capabilities for `inode`.
///
/// The attribute may live on the filesystem itself (ext4) or in the kernel
/// managed xattr table for drivers that reject non-user attributes (tmpfs).
pub(super) fn read_file_privilege(
    inode: &dyn Inode,
    path: Option<&str>,
) -> KernelResult<Option<FilePrivilege>> {
    let Some(bytes) =
        crate::kernel_services::vfs::read_managed_xattr(inode, path, SECURITY_CAPABILITY)
    else {
        return Ok(None);
    };
    FileCapability::parse(&bytes)?;
    Ok(Some(FilePrivilege { data: bytes }))
}

/// Apply Linux exec credential rules (setuid/setgid + file capabilities).
///
/// `no_new_privs` and `MS_NOSUID` suppress setuid/setgid and file
/// capabilities. A setuid/setgid transition ignores file capabilities.
/// File capabilities compute:
///
/// ```text
/// P'(ambient)   = (file has capabilities) ? 0 : P(ambient)
/// P'(permitted) = (P(inheritable) & F(inheritable))
///               | (F(permitted) & P(bounding)) | P'(ambient)
/// P'(effective) = F(effective) ? P'(permitted) : P'(ambient)
/// ```
///
/// A privileged process (real or effective UID 0 without
/// [`PrivilegePolicy::NO_ROOT_BYPASS`]) ignores the file capability sets and
/// keeps `bounding | inheritable | ambient` in permitted; effective follows
/// `euid == 0` or the file effective bit. Ambient is cleared when a non-empty
/// file capability applies or on a setuid/setgid transition.
pub fn apply_exec_credentials_with_caps(
    creds: &mut Credentials,
    image: &ExecImage,
    file_caps: Option<FileCapability>,
    no_new_privs: bool,
) {
    let old = *creds;
    let suppressed = no_new_privs || image.nosuid;
    let mut ambient = old.caps.ambient;
    let mut setid_changed = false;
    let mut applied_caps: Option<FileCapability> = None;

    if !suppressed {
        if image.setuid && image.uid != creds.euid {
            creds.euid = image.uid;
            creds.fsuid = image.uid;
            creds.suid = image.uid;
            setid_changed = true;
        }
        if image.setgid && image.gid != creds.egid {
            creds.egid = image.gid;
            creds.fsgid = image.gid;
            creds.sgid = image.gid;
            setid_changed = true;
        }
        if !(image.setuid || image.setgid)
            && let Some(caps) = file_caps
            && (caps.permitted != 0 || caps.inheritable != 0)
            && caps.applies_in_initial_namespace()
        {
            applied_caps = Some(caps);
        }
    }

    if !suppressed && (image.setuid || image.setgid) {
        ambient = 0;
    }
    if applied_caps.is_some() {
        // A privileged file with capabilities always cancels ambient.
        ambient = 0;
    }
    if setid_changed && (old.euid == 0 && creds.euid != 0 || old.uid == 0 && creds.uid != 0) {
        ambient = 0;
    }
    if setid_changed && (old.fsuid == 0 && creds.fsuid != 0) {
        ambient = 0;
    }

    let root_privileged =
        (creds.uid == 0 || creds.euid == 0) && old.policy.identity_bypasses_caps();
    let file_effective = file_caps
        .filter(|_| applied_caps.is_some())
        .is_some_and(|caps| caps.effective);
    let (permitted, effective) = if let Some(caps) = applied_caps {
        if root_privileged {
            let permitted = (old.caps.bounding | old.caps.inheritable | ambient) & KNOWN_CAPS;
            let effective = if creds.euid == 0 || file_effective {
                permitted
            } else {
                ambient & KNOWN_CAPS
            };
            (permitted, effective)
        } else {
            let base =
                (old.caps.inheritable & caps.inheritable) | (caps.permitted & old.caps.bounding);
            let permitted = (base | ambient) & KNOWN_CAPS;
            let effective = if caps.effective {
                permitted
            } else {
                ambient & KNOWN_CAPS
            };
            (permitted, effective)
        }
    } else if root_privileged {
        let permitted = (old.caps.bounding | old.caps.inheritable | ambient) & KNOWN_CAPS;
        let effective = if creds.euid == 0 {
            permitted
        } else {
            ambient & KNOWN_CAPS
        };
        (permitted, effective)
    } else {
        (ambient & KNOWN_CAPS, ambient & KNOWN_CAPS)
    };

    creds.caps.permitted = permitted;
    creds.caps.effective = effective;
    creds.caps.inheritable = old.caps.inheritable & KNOWN_CAPS;
    creds.caps.ambient = ambient & KNOWN_CAPS;
    creds.policy.clear_exec_flags();
}

/// Apply the Linux exec credential policy for `image`.
///
/// The opaque privilege payload is parsed as a `security.capability` value;
/// validated payloads are stored by the xattr path, and a malformed payload is
/// ignored the same way an absent attribute would be.
pub fn apply_exec_credentials(
    creds: &mut Credentials,
    image: &ExecImage,
    no_new_privs: bool,
) -> ExecPolicy {
    let file_caps = image
        .file_privilege
        .as_ref()
        .and_then(|privilege| FileCapability::parse(&privilege.data).ok());
    apply_exec_credentials_with_caps(creds, image, file_caps, no_new_privs);
    ExecPolicy {
        privileged: image.has_privilege_markers(),
    }
}

/// Plan the Linux exec credential transition without committing it.
///
/// Returns the transformed credentials, the exec policy and whether the
/// transition is a secure exec (`AT_SECURE = 1`). A transition is secure when
/// it changes any real/effective/saved identity ID or raises a permitted or
/// effective capability. `no_new_privs` and `MS_NOSUID` suppress the set-id and
/// file-capability transitions, which leaves both unchanged and reports
/// `false`.
pub fn plan_exec_credentials(
    creds: &Credentials,
    image: &ExecImage,
    no_new_privs: bool,
) -> (Credentials, ExecPolicy, bool) {
    let old = *creds;
    let mut next = old;
    let policy = apply_exec_credentials(&mut next, image, no_new_privs);
    let secure = exec_is_secure(&old, &next);
    (next, policy, secure)
}

fn exec_is_secure(old: &Credentials, new: &Credentials) -> bool {
    let ids_changed = old.uid != new.uid
        || old.euid != new.euid
        || old.suid != new.suid
        || old.gid != new.gid
        || old.egid != new.egid
        || old.sgid != new.sgid
        || old.fsuid != new.fsuid
        || old.fsgid != new.fsgid;
    let caps_gained = (new.caps.permitted & !old.caps.permitted) != 0
        || (new.caps.effective & !old.caps.effective) != 0;
    ids_changed || caps_gained
}

#[cfg(test)]
mod tests;
