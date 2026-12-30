//! DRM ioctl dispatcher for `/dev/dri/card0` and `/dev/dri/renderD128`.
//!
//! The descriptor layer routes `ioctl` on a dynamic character device here.
//! Every user pointer is validated by the syscall copy helpers before the
//! kernel touches it; the backend itself only sees plain `repr(C)` values and
//! caller-provided slices. Unsupported requests return `ENOTTY` so client
//! probes fail predictably, while recognised-but-unsupported operations such
//! as DRM leases return `EOPNOTSUPP`.
//!
//! The two-call array pattern (`GETRESOURCES`, `GETCONNECTOR`, `GETPLANE`,
//! `GETPROPERTY`, `GETPROPBLOB`, `OBJ_GETPROPERTIES`) caps every capacity at a
//! small compile-time limit so a hostile caller cannot force a large kernel
//! allocation.

mod atomic;
mod convert;
mod gem;
mod ioctl_numbers;
mod kms;
mod master;
mod props;
mod syncobj;
mod uapi;
mod user;
mod wire;

#[cfg(test)]
mod tests;

use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::drm::file::DrmFile;
use crate::kernel_services::drm::kernel_error;
#[allow(unused_imports)]
pub(crate) use convert::*;
pub(crate) use ioctl_numbers::*;
pub(crate) use uapi::*;
use user::{KernelUser, UserCopy, read_arg, write_arg};

/// Linux DRM major installed into the neutral service.
pub(crate) const CARD_MAJOR: u32 = 226;
/// Minor of the primary `card0` node.
pub(crate) const CARD_MINOR: u32 = 0;
/// Minor of the first render node (`renderD128`).
pub(crate) const RENDER_MINOR: u32 = 128;

/// Install the Linux device node numbers and neutral lifecycle/VT hooks.
pub(crate) fn install_device_policy() {
    crate::kernel_services::drm::set_node_numbers(CARD_MAJOR, CARD_MINOR, RENDER_MINOR);
    crate::kernel_services::drm::set_file_open_hook(master::on_file_open);
    crate::kernel_services::drm::set_file_close_hook(master::on_file_close);
    crate::kernel_services::drm::set_vt_switch_hook(master::revoke_master);
}

/// Install the Linux DRM ioctl dispatcher, event codec and mode-blob codec.
pub(crate) fn install_hooks() {
    install_device_policy();
    crate::kernel_services::drm::set_ioctl_hook(dispatch);
    crate::kernel_services::drm::events::set_event_codec(convert::event_codec());
    crate::kernel_services::drm::props::set_mode_codec(convert::mode_codec());
}

/// Dispatch one DRM ioctl with production user-memory copies.
pub fn dispatch(file: &DrmFile, request: u32, arg: u64) -> KernelResult<i64> {
    let mut user = KernelUser;
    dispatch_with(file, request, arg, &mut user)
}

/// Dispatch one DRM ioctl against an explicit user-copy backend.
pub fn dispatch_with<U: UserCopy>(
    file: &DrmFile,
    request: u32,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    if file.is_render() && !master::render_allowed(request) {
        return Err(KernelError::PermissionDenied);
    }
    match request {
        DRM_IOCTL_VERSION => gem::version(file, arg, user),
        DRM_IOCTL_GET_CAP => gem::get_cap(file, arg, user),
        DRM_IOCTL_GET_UNIQUE => gem::get_unique(file, arg, user),
        DRM_IOCTL_SET_UNIQUE => gem::set_unique(arg, user),
        DRM_IOCTL_SET_VERSION => gem::set_version(arg, user),
        DRM_IOCTL_GET_MAGIC => write_arg(
            user,
            arg,
            DrmAuth {
                magic: master::get_magic(file),
            },
        ),
        DRM_IOCTL_AUTH_MAGIC => {
            let auth = read_arg::<U, DrmAuth>(user, arg)?;
            master::auth_magic(file, auth.magic).map_err(kernel_error)?;
            Ok(0)
        }
        DRM_IOCTL_SET_MASTER => {
            master::acquire_master(file).map_err(kernel_error)?;
            Ok(0)
        }
        DRM_IOCTL_DROP_MASTER => {
            master::release_master(file).map_err(kernel_error)?;
            Ok(0)
        }
        DRM_IOCTL_SET_CLIENT_CAP => gem::set_client_cap(file, arg, user),
        DRM_IOCTL_GET_CLIENT_CAP => gem::get_client_cap(file, arg, user),
        DRM_IOCTL_SET_CLIENT_NAME => gem::set_client_name(file, arg, user),
        DRM_IOCTL_GEM_CLOSE => gem::gem_close(file, arg, user),
        DRM_IOCTL_GEM_FLINK => {
            master::require_master(file)?;
            gem::gem_flink(file, arg, user)
        }
        DRM_IOCTL_GEM_OPEN => gem::gem_open(file, arg, user),
        DRM_IOCTL_PRIME_HANDLE_TO_FD => gem::prime_handle_to_fd(file, arg, user),
        DRM_IOCTL_PRIME_FD_TO_HANDLE => gem::prime_fd_to_handle(file, arg, user),
        DRM_IOCTL_WAIT_VBLANK => kms::wait_vblank(file, arg, user),
        DRM_IOCTL_CRTC_GET_SEQUENCE => kms::crtc_get_sequence(file, arg, user),
        DRM_IOCTL_CRTC_QUEUE_SEQUENCE => kms::crtc_queue_sequence(file, arg, user),
        DRM_IOCTL_SYNCOBJ_CREATE => syncobj::create(file, arg, user),
        DRM_IOCTL_SYNCOBJ_DESTROY => syncobj::destroy(file, arg, user),
        DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD => syncobj::handle_to_fd(file, arg, user),
        DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE => syncobj::fd_to_handle(file, arg, user),
        DRM_IOCTL_SYNCOBJ_WAIT => syncobj::wait(file, arg, user),
        DRM_IOCTL_SYNCOBJ_RESET => syncobj::reset(file, arg, user),
        DRM_IOCTL_SYNCOBJ_SIGNAL => syncobj::signal(file, arg, user),
        DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT => syncobj::timeline_wait(file, arg, user),
        DRM_IOCTL_SYNCOBJ_QUERY => syncobj::query(file, arg, user),
        DRM_IOCTL_SYNCOBJ_TRANSFER => syncobj::transfer(file, arg, user),
        DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL => syncobj::timeline_signal(file, arg, user),
        DRM_IOCTL_SYNCOBJ_EVENTFD => syncobj::eventfd(file, arg, user),
        DRM_IOCTL_MODE_GETRESOURCES => kms::get_resources(file, arg, user),
        DRM_IOCTL_MODE_GETCRTC => kms::get_crtc(file, arg, user),
        DRM_IOCTL_MODE_SETCRTC => {
            master::require_master(file)?;
            kms::set_crtc(file, arg, user)
        }
        DRM_IOCTL_MODE_GETGAMMA => kms::get_gamma(file, arg, user),
        DRM_IOCTL_MODE_SETGAMMA => {
            master::require_master(file)?;
            kms::set_gamma(file, arg, user)
        }
        DRM_IOCTL_MODE_GETENCODER => kms::get_encoder(file, arg, user),
        DRM_IOCTL_MODE_GETCONNECTOR => kms::get_connector(file, arg, user),
        DRM_IOCTL_MODE_GETFB => kms::get_fb(file, arg, user),
        DRM_IOCTL_MODE_ADDFB => kms::add_fb(file, arg, user),
        DRM_IOCTL_MODE_RMFB => kms::remove_fb(file, arg, user),
        DRM_IOCTL_MODE_PAGE_FLIP => {
            master::require_master(file)?;
            kms::page_flip(file, arg, user)
        }
        DRM_IOCTL_MODE_DIRTYFB => {
            master::require_master(file)?;
            kms::dirty_fb(file, arg, user)
        }
        DRM_IOCTL_MODE_CREATE_DUMB => kms::create_dumb(file, arg, user),
        DRM_IOCTL_MODE_MAP_DUMB => kms::map_dumb(file, arg, user),
        DRM_IOCTL_MODE_DESTROY_DUMB => kms::destroy_dumb(file, arg, user),
        DRM_IOCTL_MODE_GETPLANERESOURCES => kms::get_plane_resources(arg, user),
        DRM_IOCTL_MODE_GETPLANE => kms::get_plane(file, arg, user),
        DRM_IOCTL_MODE_SETPLANE => {
            master::require_master(file)?;
            kms::set_plane(file, arg, user)
        }
        DRM_IOCTL_MODE_ADDFB2 => kms::add_fb2(file, arg, user),
        DRM_IOCTL_MODE_GETFB2 => kms::get_fb2(file, arg, user),
        DRM_IOCTL_MODE_GETPROPERTY => props::get_property(arg, user),
        DRM_IOCTL_MODE_GETPROPBLOB => props::get_property_blob(file, arg, user),
        DRM_IOCTL_MODE_CREATEPROPBLOB => props::create_property_blob(file, arg, user),
        DRM_IOCTL_MODE_DESTROYPROPBLOB => props::destroy_property_blob(file, arg, user),
        DRM_IOCTL_MODE_CLOSEFB => kms::close_fb(file, arg, user),
        DRM_IOCTL_MODE_CREATE_LEASE => kms::create_lease_unsupported(arg, user),
        DRM_IOCTL_MODE_LIST_LESSEES => kms::list_lessees(arg, user),
        DRM_IOCTL_MODE_GET_LEASE => kms::get_lease_unsupported(arg, user),
        DRM_IOCTL_MODE_REVOKE_LEASE => kms::revoke_lease_unsupported(arg, user),
        DRM_IOCTL_MODE_OBJ_GETPROPERTIES => props::object_get_properties(file, arg, user),
        DRM_IOCTL_MODE_OBJ_SETPROPERTY => {
            master::require_master(file)?;
            props::object_set_property(file, arg, user)
        }
        DRM_IOCTL_MODE_SETPROPERTY => {
            master::require_master(file)?;
            props::set_property(file, arg, user)
        }
        DRM_IOCTL_MODE_ATOMIC => {
            master::require_master(file)?;
            atomic::mode_atomic(file, arg, user)
        }
        _ => Err(KernelError::NotATerminal),
    }
}
