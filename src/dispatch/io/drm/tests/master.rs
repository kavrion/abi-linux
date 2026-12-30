//! DRM master and render-node permission ioctl tests.

use alloc::sync::Arc;

use super::super::ioctl_numbers::*;
use super::super::uapi::*;
use kernel_core::KernelError;

use super::super::dispatch_with;
use super::super::install_hooks;
use super::super::master;
use super::support::*;
use crate::kernel_services::drm::backend::DrmBackend;
use crate::kernel_services::drm::file::DrmFile;

#[test]
fn master_semantics_and_render_node_permissions() {
    install_hooks();
    let backend = Arc::new(DrmBackend::new());
    let first = DrmFile::new(backend.clone());
    let second = DrmFile::new(backend);
    let mut user = FakeUser::new();
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_DROP_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_DROP_MASTER, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );

    let backend = Arc::new(DrmBackend::new());
    let render = DrmFile::new_render(backend.clone());
    let card = DrmFile::new(backend);
    assert!(master::is_master(&card));
    assert!(!master::is_master(&render));
    let mut user = FakeUser::new();
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&render, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        dispatch_with(&render, DRM_IOCTL_MODE_GETRESOURCES, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        dispatch_with(&render, DRM_IOCTL_MODE_SETCRTC, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );
    let dumb = create_dumb(&render, 64, 64);
    assert!(dumb.handle != 0);
    let fb = add_fb2(&render, &dumb);
    assert!(fb != 0);
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmVersion {
            ..DrmVersion::default()
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&render, DRM_IOCTL_VERSION, arg, &mut user),
        Ok(0)
    );
}

#[test]
fn master_is_exclusive_and_released_when_the_file_closes() {
    install_hooks();
    let backend = Arc::new(DrmBackend::new());
    let first = DrmFile::new(backend.clone());
    let second = DrmFile::new(backend.clone());
    let mut user = FakeUser::new();
    let arg = user.ptr(0);

    assert!(master::is_master(&first));
    assert!(!master::is_master(&second));
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_DROP_MASTER, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_DROP_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Ok(0)
    );
    assert!(master::is_master(&second));
    drop(second);
    assert!(!master::is_master(&first));

    let replacement = DrmFile::new(backend);
    assert!(master::is_master(&replacement));
}

#[test]
fn auth_magic_tracks_master_state_like_linux() {
    install_hooks();
    let backend = Arc::new(DrmBackend::new());
    let master = DrmFile::new(backend.clone());
    let client = DrmFile::new(backend);
    let mut user = FakeUser::new();
    let arg = user.ptr(0);

    user.write_struct(0, DrmAuth { magic: 0 });
    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_GET_MAGIC, arg, &mut user),
        Ok(0)
    );
    let magic = user.read_struct::<DrmAuth>(0).magic;
    assert_eq!(magic, master::AUTH_MAGIC);

    // libdrm's drmIsMaster() calls AUTH_MAGIC with magic 0 and treats
    // -EACCES as "not master": only the master must reach the zero-magic
    // validation (EINVAL), every other file gets EACCES.
    user.write_struct(0, DrmAuth { magic: 0 });
    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        dispatch_with(&client, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );

    user.write_struct(0, DrmAuth { magic });
    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&client, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );

    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_DROP_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&client, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Ok(0)
    );
    user.write_struct(0, DrmAuth { magic: 0 });
    assert_eq!(
        dispatch_with(&client, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::PermissionDenied)
    );
}
