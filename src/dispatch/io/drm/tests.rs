//! Host tests for DRM ioctl dispatch with an in-memory user window.

use crate::kernel_services::drm::props::{PropertyEnumName, PropertyFlags, PropertyKind, property};
use crate::kernel_services::gfx_api::drm::{
    BlobData, CapValue, Capability, DirtyFlags, DisplayFormat, DisplayMode, DrmError, DrmEvent,
    FramebufferFlags, ModeType, ObjectType, PageFlipFlags,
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
fn device_policy_installs_linux_node_config_and_publishes_nodes() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    crate::kernel_services::fs::devfs::reset_char_devices();
    super::super::install_device_policy();
    let config = crate::kernel_services::drm::node_config().expect("DRM node config");
    assert_eq!(config.card_name, "dri/card0");
    assert_eq!(config.render_name, "dri/renderD128");
    assert_eq!(config.card_major, CARD_MAJOR);
    assert_eq!(config.card_minor, CARD_MINOR);
    assert_eq!(config.render_minor, RENDER_MINOR);

    crate::kernel_services::drm::init().unwrap();
    let numbers = crate::kernel_services::fs::devfs::char_device_numbers();
    assert!(numbers.iter().any(|(name, major, minor)| {
        name == "dri/card0" && *major == CARD_MAJOR && *minor == CARD_MINOR
    }));
    assert!(numbers.iter().any(|(name, major, minor)| {
        name == "dri/renderD128" && *major == CARD_MAJOR && *minor == RENDER_MINOR
    }));

    crate::kernel_services::drm::set_node_config(None);
    crate::kernel_services::fs::devfs::reset_char_devices();
    crate::kernel_services::fs::sysfs::clear_drm_connectors_hook();
    crate::kernel_services::fs::sysfs::clear_vt_active_hook();
    crate::kernel_services::console::clear_vt_switch_hook();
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
    assert_eq!(uapi.type_, DRM_MODE_TYPE_PREFERRED | DRM_MODE_TYPE_DRIVER);
    assert_eq!(mode_from_uapi(&uapi), Some(mode));
    let mut unknown_mode_type = uapi;
    unknown_mode_type.type_ = 1 << 0;
    assert_eq!(mode_from_uapi(&unknown_mode_type), None);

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

#[test]
fn mode_page_flip_dirty_and_framebuffer_flags_translate_strictly() {
    assert_eq!(mode_type_from_uapi(0), Some(ModeType::EMPTY));
    assert_eq!(
        mode_type_from_uapi(DRM_MODE_TYPE_PREFERRED),
        Some(ModeType::PREFERRED)
    );
    assert_eq!(
        mode_type_from_uapi(DRM_MODE_TYPE_DRIVER),
        Some(ModeType::DRIVER)
    );
    let both = ModeType::PREFERRED.union(ModeType::DRIVER);
    assert_eq!(
        mode_type_from_uapi(DRM_MODE_TYPE_PREFERRED | DRM_MODE_TYPE_DRIVER),
        Some(both)
    );
    for unknown in [1, 1 << 1, 1 << 2, 1 << 4, 1 << 5, 1 << 7, 0x8000_0000] {
        assert_eq!(mode_type_from_uapi(unknown), None);
    }
    assert_eq!(mode_type_to_uapi(ModeType::EMPTY), 0);
    assert_eq!(
        mode_type_to_uapi(ModeType::PREFERRED),
        DRM_MODE_TYPE_PREFERRED
    );
    assert_eq!(mode_type_to_uapi(ModeType::DRIVER), DRM_MODE_TYPE_DRIVER);
    assert_eq!(
        mode_type_to_uapi(both),
        DRM_MODE_TYPE_PREFERRED | DRM_MODE_TYPE_DRIVER
    );

    let framebuffer_cases = [
        (0, FramebufferFlags::EMPTY),
        (DRM_MODE_FB_INTERLACED, FramebufferFlags::INTERLACED),
        (DRM_MODE_FB_MODIFIERS, FramebufferFlags::MODIFIERS),
        (
            DRM_MODE_FB_INTERLACED | DRM_MODE_FB_MODIFIERS,
            FramebufferFlags::INTERLACED.union(FramebufferFlags::MODIFIERS),
        ),
    ];
    for (raw, neutral) in framebuffer_cases {
        assert_eq!(framebuffer_flags_from_uapi(raw), Some(neutral));
        assert_eq!(framebuffer_flags_to_uapi(neutral), Some(raw));
    }
    assert_ne!(FramebufferFlags::INTERLACED.raw(), DRM_MODE_FB_INTERLACED);
    assert_ne!(FramebufferFlags::MODIFIERS.raw(), DRM_MODE_FB_MODIFIERS);
    for unknown in [0x4, 0x8, 0x10, 0x20, 0x40, 0x100, 0x8000_0000] {
        assert_eq!(framebuffer_flags_from_uapi(unknown), None);
    }
    assert_eq!(framebuffer_flags_to_uapi(FramebufferFlags(1)), None);
    assert_eq!(
        framebuffer_flags_to_uapi(FramebufferFlags::MODIFIERS.union(FramebufferFlags(1))),
        None
    );

    for raw in 0..=0x0f {
        let mut expected = PageFlipFlags::EMPTY;
        if raw & DRM_MODE_PAGE_FLIP_EVENT != 0 {
            expected = expected.union(PageFlipFlags::EVENT);
        }
        if raw & DRM_MODE_PAGE_FLIP_ASYNC != 0 {
            expected = expected.union(PageFlipFlags::ASYNC);
        }
        if raw & DRM_MODE_PAGE_FLIP_TARGET_ABSOLUTE != 0 {
            expected = expected.union(PageFlipFlags::TARGET_ABSOLUTE);
        }
        if raw & DRM_MODE_PAGE_FLIP_TARGET_RELATIVE != 0 {
            expected = expected.union(PageFlipFlags::TARGET_RELATIVE);
        }
        assert_eq!(page_flip_flags_from_uapi(raw), Some(expected));
        assert_eq!(page_flip_flags_to_uapi(expected), Some(raw));
    }
    assert_eq!(
        page_flip_flags_from_uapi(DRM_MODE_PAGE_FLIP_TARGET),
        Some(PageFlipFlags::TARGET)
    );
    assert_ne!(PageFlipFlags::EVENT.raw(), DRM_MODE_PAGE_FLIP_EVENT);
    assert_ne!(PageFlipFlags::ASYNC.raw(), DRM_MODE_PAGE_FLIP_ASYNC);
    assert_ne!(
        PageFlipFlags::TARGET_ABSOLUTE.raw(),
        DRM_MODE_PAGE_FLIP_TARGET_ABSOLUTE
    );
    assert_ne!(
        PageFlipFlags::TARGET_RELATIVE.raw(),
        DRM_MODE_PAGE_FLIP_TARGET_RELATIVE
    );
    assert_ne!(PageFlipFlags::TARGET.raw(), DRM_MODE_PAGE_FLIP_TARGET);
    assert_ne!(PageFlipFlags::ALL.raw(), DRM_MODE_PAGE_FLIP_FLAGS);
    for unknown in [0x10, 0x20, 0x40, 0x80, 0x100, 0x8000_0000] {
        assert_eq!(page_flip_flags_from_uapi(unknown), None);
    }
    assert_eq!(page_flip_flags_to_uapi(PageFlipFlags(1)), None);
    assert_eq!(
        page_flip_flags_to_uapi(PageFlipFlags::EVENT.union(PageFlipFlags(1))),
        None
    );

    for raw in 0..=0x03 {
        let mut expected = DirtyFlags::EMPTY;
        if raw & DRM_MODE_FB_DIRTY_ANNOTATE_COPY != 0 {
            expected = expected.union(DirtyFlags::ANNOTATE_COPY);
        }
        if raw & DRM_MODE_FB_DIRTY_ANNOTATE_FILL != 0 {
            expected = expected.union(DirtyFlags::ANNOTATE_FILL);
        }
        assert_eq!(dirty_flags_from_uapi(raw), Some(expected));
        assert_eq!(dirty_flags_to_uapi(expected), Some(raw));
    }
    assert_eq!(
        dirty_flags_from_uapi(DRM_MODE_FB_DIRTY_FLAGS),
        Some(DirtyFlags::ALL)
    );
    assert_ne!(
        DirtyFlags::ANNOTATE_COPY.raw(),
        DRM_MODE_FB_DIRTY_ANNOTATE_COPY
    );
    assert_ne!(
        DirtyFlags::ANNOTATE_FILL.raw(),
        DRM_MODE_FB_DIRTY_ANNOTATE_FILL
    );
    assert_ne!(DirtyFlags::ALL.raw(), DRM_MODE_FB_DIRTY_FLAGS);
    for unknown in [0x04, 0x08, 0x10, 0x80, 0x100, 0x8000_0000] {
        assert_eq!(dirty_flags_from_uapi(unknown), None);
    }
    assert_eq!(dirty_flags_to_uapi(DirtyFlags(1)), None);
}

#[test]
fn property_flags_names_and_enum_names_translate_to_linux_uapi() {
    let flag_cases = [
        (PropertyFlags::PENDING, DRM_MODE_PROP_PENDING),
        (PropertyFlags::RANGE, DRM_MODE_PROP_RANGE),
        (PropertyFlags::IMMUTABLE, DRM_MODE_PROP_IMMUTABLE),
        (PropertyFlags::ENUM, DRM_MODE_PROP_ENUM),
        (PropertyFlags::BLOB, DRM_MODE_PROP_BLOB),
        (PropertyFlags::BITMASK, DRM_MODE_PROP_BITMASK),
        (PropertyFlags::OBJECT, DRM_MODE_PROP_OBJECT),
        (PropertyFlags::SIGNED_RANGE, DRM_MODE_PROP_SIGNED_RANGE),
        (PropertyFlags::ATOMIC, DRM_MODE_PROP_ATOMIC),
    ];
    let mut linux_all = 0u32;
    for (neutral, linux) in flag_cases {
        assert_ne!(neutral.raw(), linux);
        assert_eq!(property_flags_to_uapi(neutral), Some(linux));
        assert_eq!(property_flags_from_uapi(linux), Some(neutral));
        linux_all |= linux;
    }
    assert_eq!(property_flags_to_uapi(PropertyFlags::ALL), Some(linux_all));
    assert_eq!(
        property_flags_from_uapi(linux_all),
        Some(PropertyFlags::ALL)
    );
    assert_eq!(property_flags_from_uapi(1 << 8), None);
    assert_eq!(property_flags_from_uapi(1 << 20), None);
    assert_eq!(property_flags_to_uapi(PropertyFlags(1)), None);
    assert_eq!(property_flags_to_uapi(PropertyFlags(1 << 7)), None);

    let names = [
        (PropertyKind::PowerState, "DPMS"),
        (PropertyKind::CrtcObject, "CRTC_ID"),
        (PropertyKind::CrtcActive, "ACTIVE"),
        (PropertyKind::ModeBlob, "MODE_ID"),
        (PropertyKind::PlaneKind, "type"),
        (PropertyKind::FramebufferObject, "FB_ID"),
        (PropertyKind::CrtcX, "CRTC_X"),
        (PropertyKind::CrtcY, "CRTC_Y"),
        (PropertyKind::CrtcWidth, "CRTC_W"),
        (PropertyKind::CrtcHeight, "CRTC_H"),
        (PropertyKind::SourceX, "SRC_X"),
        (PropertyKind::SourceY, "SRC_Y"),
        (PropertyKind::SourceWidth, "SRC_W"),
        (PropertyKind::SourceHeight, "SRC_H"),
        (PropertyKind::GammaLutSize, "GAMMA_LUT_SIZE"),
        (PropertyKind::DegammaLutSize, "DEGAMMA_LUT_SIZE"),
        (PropertyKind::GammaLut, "GAMMA_LUT"),
        (PropertyKind::DegammaLut, "DEGAMMA_LUT"),
        (PropertyKind::InputFormats, "IN_FORMATS"),
        (PropertyKind::Edid, "EDID"),
    ];
    for (kind, expected) in names {
        assert_eq!(property_name_to_uapi(kind), expected);
    }
    assert_eq!(
        property(0x100).map(|def| property_name_to_uapi(def.kind)),
        Some("DPMS")
    );
    assert_eq!(
        property(0x10a).map(|def| property_name_to_uapi(def.kind)),
        Some("SRC_X")
    );
    assert_eq!(
        property(0x113).map(|def| property_name_to_uapi(def.kind)),
        Some("EDID")
    );

    let enum_names = [
        (PropertyEnumName::PowerOn, "On"),
        (PropertyEnumName::PowerStandby, "Standby"),
        (PropertyEnumName::PowerSuspend, "Suspend"),
        (PropertyEnumName::PowerOff, "Off"),
        (PropertyEnumName::PlaneOverlay, "Overlay"),
        (PropertyEnumName::PlanePrimary, "Primary"),
        (PropertyEnumName::PlaneCursor, "Cursor"),
    ];
    for (name, expected) in enum_names {
        assert_eq!(property_enum_name_to_uapi(name), expected);
    }
}
