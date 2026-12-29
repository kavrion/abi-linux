//! Host tests for DRM ioctl dispatch with an in-memory user window.

use crate::kernel_services::gfx_api::drm::{
    BlobData, CapValue, Capability, DisplayFormat, DisplayMode, DrmError, DrmEvent, ObjectType,
};
use kernel_core::KernelError;

use super::*;
use crate::kernel_services::drm::kernel_error;
use support::*;

#[allow(unused_imports)]
use super::install_hooks;

mod atomic;
mod client;
mod desktop;
mod events;
mod gem;
mod kms;
mod master;
mod prime;
mod support;

#[test]
fn kernel_error_maps_every_drm_error() {
    assert_eq!(kernel_error(DrmError::NotFound), KernelError::NotFound);
    assert_eq!(kernel_error(DrmError::OutOfMemory), KernelError::NoMemory);
    assert_eq!(kernel_error(DrmError::Busy), KernelError::Busy);
    assert_eq!(
        kernel_error(DrmError::InvalidArgument),
        KernelError::InvalidArgument
    );
    assert_eq!(
        kernel_error(DrmError::NotSupported),
        KernelError::NotATerminal
    );
    assert_eq!(kernel_error(DrmError::NoSpace), KernelError::NoSpaceLeft);
    assert_eq!(
        kernel_error(DrmError::AccessDenied),
        KernelError::PermissionDenied
    );
    assert_eq!(
        kernel_error(DrmError::OperationNotSupported),
        KernelError::OperationNotSupported
    );
}

#[test]
fn wire_codecs_match_struct_sizes() {
    macro_rules! check {
        ($($ty:ty),* $(,)?) => {
            $(
                assert_eq!(
                    <$ty as user::Wire>::SIZE,
                    core::mem::size_of::<$ty>(),
                    stringify!($ty)
                );
            )*
        };
    }
    check!(
        u32,
        DrmVersion,
        DrmUnique,
        DrmAuth,
        DrmGetCap,
        DrmSetClientCap,
        DrmSetClientName,
        DrmGemClose,
        DrmGemFlink,
        DrmGemOpen,
        DrmPrimeHandle,
        DrmModeCardRes,
        DrmModeModeInfo,
        DrmModeCrtc,
        DrmModeGetEncoder,
        DrmModeGetConnector,
        DrmModeFbCmd,
        DrmModeFbCmd2,
        DumbBuffer,
        DrmModeMapDumb,
        DrmModeDestroyDumb,
        DrmModeCrtcPageFlip,
        DrmWaitVblankRequest,
        DrmWaitVblankReply,
        DrmModeFbDirtyCmd,
        DrmModeGetPlaneRes,
        DrmModeGetPlane,
        DrmModeSetPlane,
        DrmModeGetProperty,
        DrmModeGetBlob,
        DrmModeCreateBlob,
        DrmModeDestroyBlob,
        DrmModeObjGetProperties,
        DrmModeObjSetProperty,
        DrmModeConnectorSetProperty,
        DrmModeAtomic,
        DrmModeCloseFb,
        DrmCrtcGetSequence,
        DrmCrtcQueueSequence,
        DrmModeCreateLease,
        DrmModeListLessees,
        DrmModeGetLease,
        DrmModeRevokeLease,
    );
}

#[test]
fn device_policy_installs_linux_node_numbers() {
    install_hooks();
    let numbers = crate::kernel_services::drm::node_numbers();
    assert_eq!(numbers.card_major, 226);
    assert_eq!(numbers.card_minor, 0);
    assert_eq!(numbers.render_minor, 128);
}

#[test]
fn unsupported_requests_report_enotty() {
    let file = file();
    assert_eq!(
        dispatch(&file, 0xdead_beef, 0),
        Err(KernelError::NotATerminal)
    );
    assert_eq!(
        dispatch(&file, DRM_IOCTL_MODE_ATOMIC, 0),
        Err(KernelError::Fault)
    );
    assert_eq!(
        dispatch(&file, DRM_IOCTL_SET_CLIENT_CAP, 0),
        Err(KernelError::Fault)
    );
    assert_eq!(
        dispatch(&file, DRM_IOCTL_PRIME_HANDLE_TO_FD, 0),
        Err(KernelError::Fault)
    );
}

#[test]
fn null_user_pointers_report_efault() {
    let file = file();
    for request in [
        DRM_IOCTL_VERSION,
        DRM_IOCTL_GET_CAP,
        DRM_IOCTL_GET_UNIQUE,
        DRM_IOCTL_SET_UNIQUE,
        DRM_IOCTL_SET_CLIENT_CAP,
        DRM_IOCTL_GET_CLIENT_CAP,
        DRM_IOCTL_SET_CLIENT_NAME,
        DRM_IOCTL_GEM_CLOSE,
        DRM_IOCTL_GEM_FLINK,
        DRM_IOCTL_GEM_OPEN,
        DRM_IOCTL_PRIME_HANDLE_TO_FD,
        DRM_IOCTL_PRIME_FD_TO_HANDLE,
        DRM_IOCTL_MODE_GETRESOURCES,
        DRM_IOCTL_MODE_GETCRTC,
        DRM_IOCTL_MODE_SETCRTC,
        DRM_IOCTL_MODE_CREATE_DUMB,
        DRM_IOCTL_MODE_MAP_DUMB,
        DRM_IOCTL_MODE_ADDFB2,
        DRM_IOCTL_MODE_PAGE_FLIP,
        DRM_IOCTL_MODE_DIRTYFB,
        DRM_IOCTL_MODE_GETPROPERTY,
        DRM_IOCTL_MODE_GETPROPBLOB,
        DRM_IOCTL_MODE_CREATEPROPBLOB,
        DRM_IOCTL_MODE_DESTROYPROPBLOB,
        DRM_IOCTL_MODE_CLOSEFB,
        DRM_IOCTL_MODE_CREATE_LEASE,
        DRM_IOCTL_MODE_LIST_LESSEES,
        DRM_IOCTL_MODE_GET_LEASE,
        DRM_IOCTL_MODE_REVOKE_LEASE,
        DRM_IOCTL_CRTC_GET_SEQUENCE,
        DRM_IOCTL_MODE_GETPLANERESOURCES,
        DRM_IOCTL_MODE_GETPLANE,
        DRM_IOCTL_MODE_SETPLANE,
        DRM_IOCTL_MODE_OBJ_GETPROPERTIES,
        DRM_IOCTL_MODE_OBJ_SETPROPERTY,
        DRM_IOCTL_MODE_SETPROPERTY,
        DRM_IOCTL_MODE_ATOMIC,
        DRM_IOCTL_WAIT_VBLANK,
    ] {
        assert_eq!(
            dispatch(&file, request, 0),
            Err(KernelError::Fault),
            "{request:#x}"
        );
    }
}

#[test]
fn version_constants_and_sizes_match_the_uapi() {
    assert_eq!(DRM_IOCTL_VERSION, 0xc040_6400);
    assert_eq!(
        ioc_size(DRM_IOCTL_MODE_CREATE_DUMB),
        core::mem::size_of::<DumbBuffer>()
    );
    assert_eq!(ioc_size(DRM_IOCTL_MODE_PAGE_FLIP), 24);
    assert_eq!(DRM_IOCTL_MODE_GETPROPERTY, 0xc040_64aa);
    assert_eq!(DRM_IOCTL_MODE_ATOMIC, 0xc038_64bc);
}

#[test]
fn mode_blob_and_event_codecs_match_linux_layouts() {
    let mode = DisplayMode::new(1280, 720, 60);
    let bytes = encode_mode_info(&mode);
    assert_eq!(bytes.len(), 68);
    assert_eq!(decode_mode_info(&bytes), Some(mode));
    assert_eq!(decode_mode_info(&bytes[..67]), None);
    let uapi = mode_to_uapi(&mode);
    assert_eq!(uapi.geometry(), (1280, 720, 60));
    assert_eq!(uapi.name_bytes(), b"1280x720");
    assert_eq!(mode_from_uapi(&uapi), mode);

    let blob = BlobData::InFormats(alloc::vec![
        DisplayFormat::Xrgb8888,
        DisplayFormat::Argb8888
    ]);
    let encoded = encode_blob(&blob).unwrap();
    assert_eq!(encoded.len(), 56);
    assert_eq!(u32::from_le_bytes(encoded[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(encoded[8..12].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(encoded[12..16].try_into().unwrap()), 24);
    assert_eq!(u32::from_le_bytes(encoded[16..20].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(encoded[20..24].try_into().unwrap()), 32);
    assert_eq!(u64::from_le_bytes(encoded[32..40].try_into().unwrap()), 3);
    assert_eq!(u64::from_le_bytes(encoded[48..56].try_into().unwrap()), 0);

    let mut out = [0u8; DRM_EVENT_VBLANK_BYTES];
    assert!(encode_event(
        &DrmEvent::FlipComplete {
            user_data: 0x1122_3344_5566_7788,
            tv_sec: 7,
            tv_usec: 8,
            sequence: 9,
            crtc_id: 1,
        },
        &mut out
    ));
    assert_eq!(
        u32::from_le_bytes(out[0..4].try_into().unwrap()),
        DRM_EVENT_FLIP_COMPLETE
    );
    assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()), 32);
    assert_eq!(
        u64::from_le_bytes(out[8..16].try_into().unwrap()),
        0x1122_3344_5566_7788
    );
    assert_eq!(u32::from_le_bytes(out[16..20].try_into().unwrap()), 7);
    assert_eq!(u32::from_le_bytes(out[20..24].try_into().unwrap()), 8);
    assert_eq!(u32::from_le_bytes(out[24..28].try_into().unwrap()), 9);
    assert_eq!(u32::from_le_bytes(out[28..32].try_into().unwrap()), 1);
    assert!(!encode_event(
        &DrmEvent::CrtcSequence {
            user_data: 0,
            time_ns: 0,
            sequence: 0,
        },
        &mut [0u8; 31]
    ));
    assert!(encode_event(
        &DrmEvent::CrtcSequence {
            user_data: 0x55,
            time_ns: 0x0000_0001_0000_0002,
            sequence: 0x0000_0003_0000_0004,
        },
        &mut out
    ));
    assert_eq!(
        u32::from_le_bytes(out[0..4].try_into().unwrap()),
        DRM_EVENT_CRTC_SEQUENCE
    );
    assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()), 32);
    assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 0x55);
    assert_eq!(
        u64::from_le_bytes(out[16..24].try_into().unwrap()),
        0x0000_0001_0000_0002
    );
    assert_eq!(
        u64::from_le_bytes(out[24..32].try_into().unwrap()),
        0x0000_0003_0000_0004
    );
}

#[test]
fn capability_and_object_type_conversions_match_uapi() {
    let cases = [
        (Capability::DumbBuffer, DRM_CAP_DUMB_BUFFER),
        (Capability::VblankHighCrtc, DRM_CAP_VBLANK_HIGH_CRTC),
        (Capability::DumbPreferredDepth, DRM_CAP_DUMB_PREFERRED_DEPTH),
        (Capability::DumbPreferShadow, DRM_CAP_DUMB_PREFER_SHADOW),
        (Capability::Prime, DRM_CAP_PRIME),
        (Capability::TimestampMonotonic, DRM_CAP_TIMESTAMP_MONOTONIC),
        (Capability::AsyncPageFlip, DRM_CAP_ASYNC_PAGE_FLIP),
        (Capability::CursorWidth, DRM_CAP_CURSOR_WIDTH),
        (Capability::CursorHeight, DRM_CAP_CURSOR_HEIGHT),
        (Capability::AddFb2Modifiers, DRM_CAP_ADDFB2_MODIFIERS),
        (Capability::PageFlipTarget, DRM_CAP_PAGE_FLIP_TARGET),
        (Capability::CrtcInVblankEvent, DRM_CAP_CRTC_IN_VBLANK_EVENT),
        (Capability::Syncobj, DRM_CAP_SYNCOBJ),
        (Capability::SyncobjTimeline, DRM_CAP_SYNCOBJ_TIMELINE),
        (
            Capability::AtomicAsyncPageFlip,
            DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP,
        ),
    ];
    for (cap, raw) in cases {
        assert_eq!(capability_from_uapi(raw), Some(cap));
    }
    assert_eq!(capability_from_uapi(0xdead), None);
    assert_eq!(
        cap_value_to_uapi(
            Capability::Prime,
            CapValue::Prime {
                import: true,
                export: true
            }
        ),
        DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT
    );
    assert_eq!(
        cap_value_to_uapi(Capability::DumbPreferredDepth, CapValue::Count(24)),
        24
    );
    assert_eq!(
        cap_value_to_uapi(Capability::DumbBuffer, CapValue::Bool(true)),
        1
    );

    let object_cases = [
        (ObjectType::Any, DRM_MODE_OBJECT_ANY),
        (ObjectType::Crtc, DRM_MODE_OBJECT_CRTC),
        (ObjectType::Connector, DRM_MODE_OBJECT_CONNECTOR),
        (ObjectType::Encoder, DRM_MODE_OBJECT_ENCODER),
        (ObjectType::Mode, DRM_MODE_OBJECT_MODE),
        (ObjectType::Property, DRM_MODE_OBJECT_PROPERTY),
        (ObjectType::Fb, DRM_MODE_OBJECT_FB),
        (ObjectType::Blob, DRM_MODE_OBJECT_BLOB),
        (ObjectType::Plane, DRM_MODE_OBJECT_PLANE),
    ];
    for (kind, raw) in object_cases {
        assert_eq!(object_type_from_uapi(raw), Some(kind));
        assert_eq!(object_type_to_uapi(kind), Some(raw));
    }
    assert_eq!(object_type_from_uapi(0xdead), None);
    assert_eq!(
        format_from_uapi(DRM_FORMAT_XRGB8888),
        Some(DisplayFormat::Xrgb8888)
    );
    assert_eq!(format_to_uapi(DisplayFormat::Argb8888), DRM_FORMAT_ARGB8888);
    assert_eq!(format_from_uapi(0x3631_4752), None);
}
