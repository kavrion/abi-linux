//! Linux DRM master/auth ownership and render-node permissions.
//!
//! Ownership is keyed by `(backend_key, file_id)` so it stays in the ABI
//! personality while the neutral DRM service only reports open/close
//! lifecycle events and VT-switch notifications. The first opener of a primary
//! node becomes master when the slot is free; render files never hold master.

use alloc::collections::BTreeMap;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::ioctl_numbers::*;
use crate::kernel_services::drm::file::DrmFile;
use crate::kernel_services::gfx_api::drm::DrmError;

/// Per-file auth magic exposed by `GET_MAGIC`.
pub(crate) const AUTH_MAGIC: u32 = 0x4b56_524e;

static MASTERS: SpinLock<BTreeMap<usize, u64>> = SpinLock::new(BTreeMap::new());

/// Open lifecycle hook: the first primary-node opener becomes master if free.
pub(crate) fn on_file_open(backend_key: usize, file_id: u64, render: bool) {
    if render {
        return;
    }
    let mut masters = MASTERS.lock();
    masters.entry(backend_key).or_insert(file_id);
}

/// Close lifecycle hook: closing the master file releases the slot.
pub(crate) fn on_file_close(backend_key: usize, file_id: u64, render: bool) {
    if render {
        return;
    }
    let mut masters = MASTERS.lock();
    if masters.get(&backend_key) == Some(&file_id) {
        masters.remove(&backend_key);
    }
}

/// Whether `file` currently holds master on its backend.
pub(crate) fn is_master(file: &DrmFile) -> bool {
    if file.is_render() {
        return false;
    }
    let masters = MASTERS.lock();
    masters.get(&file.backend_key()) == Some(&file.file_id())
}

/// Claim master for `file`; fails with `EACCES` if another file holds it.
pub(crate) fn acquire_master(file: &DrmFile) -> Result<(), DrmError> {
    if file.is_render() {
        return Err(DrmError::AccessDenied);
    }
    let backend_key = file.backend_key();
    let file_id = file.file_id();
    let mut masters = MASTERS.lock();
    match masters.get(&backend_key).copied() {
        Some(current) if current == file_id => Ok(()),
        Some(_) => Err(DrmError::AccessDenied),
        None => {
            masters.insert(backend_key, file_id);
            Ok(())
        }
    }
}

/// Release master held by `file`.
pub(crate) fn release_master(file: &DrmFile) -> Result<(), DrmError> {
    if file.is_render() {
        return Err(DrmError::AccessDenied);
    }
    let backend_key = file.backend_key();
    let file_id = file.file_id();
    let mut masters = MASTERS.lock();
    match masters.get(&backend_key).copied() {
        Some(current) if current == file_id => {
            masters.remove(&backend_key);
            Ok(())
        }
        _ => Err(DrmError::AccessDenied),
    }
}

/// Per-file auth magic reported by `GET_MAGIC`.
pub(crate) fn get_magic(_file: &DrmFile) -> u32 {
    AUTH_MAGIC
}

/// `AUTH_MAGIC` rules: only the current master may authenticate another
/// client.
///
/// Clients probe master state with `AUTH_MAGIC(magic=0)` and treat `EACCES`
/// as "not master" but every other result (including `EINVAL`) as "master",
/// so the owner check must happen before the zero-magic validation.
pub(crate) fn auth_magic(file: &DrmFile, magic: u32) -> Result<(), DrmError> {
    if !is_master(file) {
        return Err(DrmError::AccessDenied);
    }
    if magic == 0 {
        return Err(DrmError::InvalidArgument);
    }
    Ok(())
}

/// VT-switch hook: revoke master on every backend.
pub(crate) fn revoke_master() {
    MASTERS.lock().clear();
}

/// Map a `KernelError` for a missing-master check.
pub(crate) fn require_master(file: &DrmFile) -> KernelResult<()> {
    if is_master(file) {
        Ok(())
    } else {
        Err(KernelError::PermissionDenied)
    }
}

/// Requests permitted on a render node: core queries plus GEM/dumb/framebuffer
/// object management; modeset, master and auth ioctls return `EACCES`.
pub(crate) fn render_allowed(request: u32) -> bool {
    matches!(
        request,
        DRM_IOCTL_VERSION
            | DRM_IOCTL_GET_UNIQUE
            | DRM_IOCTL_GET_CAP
            | DRM_IOCTL_SET_CLIENT_CAP
            | DRM_IOCTL_GET_CLIENT_CAP
            | DRM_IOCTL_SET_CLIENT_NAME
            | DRM_IOCTL_GEM_CLOSE
            | DRM_IOCTL_GEM_OPEN
            | DRM_IOCTL_PRIME_HANDLE_TO_FD
            | DRM_IOCTL_PRIME_FD_TO_HANDLE
            | DRM_IOCTL_MODE_CREATE_DUMB
            | DRM_IOCTL_MODE_MAP_DUMB
            | DRM_IOCTL_MODE_DESTROY_DUMB
            | DRM_IOCTL_MODE_GETFB
            | DRM_IOCTL_MODE_ADDFB
            | DRM_IOCTL_MODE_RMFB
            | DRM_IOCTL_MODE_ADDFB2
            | DRM_IOCTL_MODE_GETFB2
            | DRM_IOCTL_MODE_CLOSEFB
            | DRM_IOCTL_SYNCOBJ_CREATE
            | DRM_IOCTL_SYNCOBJ_DESTROY
            | DRM_IOCTL_SYNCOBJ_WAIT
            | DRM_IOCTL_SYNCOBJ_RESET
            | DRM_IOCTL_SYNCOBJ_SIGNAL
            | DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT
            | DRM_IOCTL_SYNCOBJ_QUERY
            | DRM_IOCTL_SYNCOBJ_TRANSFER
            | DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL
    )
}
