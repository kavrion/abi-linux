//! Layout and constant conformance tests for the Linux DRM uAPI.

use core::mem::{offset_of, size_of};

use super::*;

#[test]
fn core_struct_sizes_match_x86_64_linux() {
    assert_eq!(size_of::<DrmVersion>(), 64);
    assert_eq!(size_of::<DrmUnique>(), 16);
    assert_eq!(size_of::<DrmAuth>(), 4);
    assert_eq!(size_of::<DrmGetCap>(), 16);
    assert_eq!(size_of::<DrmSetClientCap>(), 16);
    assert_eq!(size_of::<DrmSetVersion>(), 16);
    assert_eq!(size_of::<DrmGemClose>(), 8);
    assert_eq!(size_of::<DrmGemFlink>(), 8);
    assert_eq!(size_of::<DrmGemOpen>(), 16);
}

#[test]
fn version_offsets_match_kernel_size_t_layout() {
    assert_eq!(offset_of!(DrmVersion, version_major), 0);
    assert_eq!(offset_of!(DrmVersion, version_minor), 4);
    assert_eq!(offset_of!(DrmVersion, version_patchlevel), 8);
    assert_eq!(offset_of!(DrmVersion, name_len), 16);
    assert_eq!(offset_of!(DrmVersion, name), 24);
    assert_eq!(offset_of!(DrmVersion, date_len), 32);
    assert_eq!(offset_of!(DrmVersion, date), 40);
    assert_eq!(offset_of!(DrmVersion, desc_len), 48);
    assert_eq!(offset_of!(DrmVersion, desc), 56);
    assert_eq!(offset_of!(DrmUnique, unique_len), 0);
    assert_eq!(offset_of!(DrmUnique, unique), 8);
    assert_eq!(offset_of!(DrmGemOpen, size), 8);
}

#[test]
fn mode_struct_sizes_match_x86_64_linux() {
    assert_eq!(size_of::<DrmModeCardRes>(), 64);
    assert_eq!(size_of::<DrmModeModeInfo>(), 68);
    assert_eq!(size_of::<DrmModeCrtc>(), 104);
    assert_eq!(size_of::<DrmModeGetEncoder>(), 20);
    assert_eq!(size_of::<DrmModeGetConnector>(), 80);
    assert_eq!(size_of::<DrmModeFbCmd>(), 28);
    assert_eq!(size_of::<DrmModeFbCmd2>(), 104);
    assert_eq!(size_of::<DumbBuffer>(), 32);
    assert_eq!(size_of::<DrmModeMapDumb>(), 16);
    assert_eq!(size_of::<DrmModeDestroyDumb>(), 4);
    assert_eq!(size_of::<DrmModeCrtcPageFlip>(), 24);
    assert_eq!(size_of::<DrmWaitVblankRequest>(), 16);
    assert_eq!(size_of::<DrmWaitVblankReply>(), 24);
}

#[test]
fn resources_offsets_match_uapi() {
    assert_eq!(offset_of!(DrmModeCardRes, fb_id_ptr), 0);
    assert_eq!(offset_of!(DrmModeCardRes, crtc_id_ptr), 8);
    assert_eq!(offset_of!(DrmModeCardRes, connector_id_ptr), 16);
    assert_eq!(offset_of!(DrmModeCardRes, encoder_id_ptr), 24);
    assert_eq!(offset_of!(DrmModeCardRes, count_fbs), 32);
    assert_eq!(offset_of!(DrmModeCardRes, count_crtcs), 36);
    assert_eq!(offset_of!(DrmModeCardRes, count_connectors), 40);
    assert_eq!(offset_of!(DrmModeCardRes, count_encoders), 44);
    assert_eq!(offset_of!(DrmModeCardRes, min_width), 48);
    assert_eq!(offset_of!(DrmModeCardRes, max_width), 52);
    assert_eq!(offset_of!(DrmModeCardRes, min_height), 56);
    assert_eq!(offset_of!(DrmModeCardRes, max_height), 60);
}

#[test]
fn mode_offsets_match_uapi() {
    assert_eq!(offset_of!(DrmModeModeInfo, clock), 0);
    assert_eq!(offset_of!(DrmModeModeInfo, hdisplay), 4);
    assert_eq!(offset_of!(DrmModeModeInfo, htotal), 10);
    assert_eq!(offset_of!(DrmModeModeInfo, vdisplay), 14);
    assert_eq!(offset_of!(DrmModeModeInfo, vtotal), 20);
    assert_eq!(offset_of!(DrmModeModeInfo, vrefresh), 24);
    assert_eq!(offset_of!(DrmModeModeInfo, flags), 28);
    assert_eq!(offset_of!(DrmModeModeInfo, type_), 32);
    assert_eq!(offset_of!(DrmModeModeInfo, name), 36);
    assert_eq!(offset_of!(DrmModeCrtc, set_connectors_ptr), 0);
    assert_eq!(offset_of!(DrmModeCrtc, count_connectors), 8);
    assert_eq!(offset_of!(DrmModeCrtc, crtc_id), 12);
    assert_eq!(offset_of!(DrmModeCrtc, fb_id), 16);
    assert_eq!(offset_of!(DrmModeCrtc, x), 20);
    assert_eq!(offset_of!(DrmModeCrtc, y), 24);
    assert_eq!(offset_of!(DrmModeCrtc, gamma_size), 28);
    assert_eq!(offset_of!(DrmModeCrtc, mode_valid), 32);
    assert_eq!(offset_of!(DrmModeCrtc, mode), 36);
}

#[test]
fn connector_encoder_framebuffer_and_page_flip_offsets_match_uapi() {
    assert_eq!(offset_of!(DrmModeGetEncoder, encoder_id), 0);
    assert_eq!(offset_of!(DrmModeGetEncoder, encoder_type), 4);
    assert_eq!(offset_of!(DrmModeGetEncoder, crtc_id), 8);
    assert_eq!(offset_of!(DrmModeGetEncoder, possible_crtcs), 12);
    assert_eq!(offset_of!(DrmModeGetEncoder, possible_clones), 16);
    assert_eq!(offset_of!(DrmModeGetConnector, encoders_ptr), 0);
    assert_eq!(offset_of!(DrmModeGetConnector, modes_ptr), 8);
    assert_eq!(offset_of!(DrmModeGetConnector, props_ptr), 16);
    assert_eq!(offset_of!(DrmModeGetConnector, prop_values_ptr), 24);
    assert_eq!(offset_of!(DrmModeGetConnector, count_modes), 32);
    assert_eq!(offset_of!(DrmModeGetConnector, count_props), 36);
    assert_eq!(offset_of!(DrmModeGetConnector, count_encoders), 40);
    assert_eq!(offset_of!(DrmModeGetConnector, encoder_id), 44);
    assert_eq!(offset_of!(DrmModeGetConnector, connector_id), 48);
    assert_eq!(offset_of!(DrmModeGetConnector, connector_type), 52);
    assert_eq!(offset_of!(DrmModeGetConnector, connector_type_id), 56);
    assert_eq!(offset_of!(DrmModeGetConnector, connection), 60);
    assert_eq!(offset_of!(DrmModeGetConnector, mm_width), 64);
    assert_eq!(offset_of!(DrmModeGetConnector, mm_height), 68);
    assert_eq!(offset_of!(DrmModeGetConnector, subpixel), 72);
    assert_eq!(offset_of!(DrmModeGetConnector, pad), 76);
    assert_eq!(offset_of!(DrmModeFbCmd, fb_id), 0);
    assert_eq!(offset_of!(DrmModeFbCmd, width), 4);
    assert_eq!(offset_of!(DrmModeFbCmd, height), 8);
    assert_eq!(offset_of!(DrmModeFbCmd, pitch), 12);
    assert_eq!(offset_of!(DrmModeFbCmd, bpp), 16);
    assert_eq!(offset_of!(DrmModeFbCmd, depth), 20);
    assert_eq!(offset_of!(DrmModeFbCmd, handle), 24);
    assert_eq!(offset_of!(DrmModeFbCmd2, fb_id), 0);
    assert_eq!(offset_of!(DrmModeFbCmd2, width), 4);
    assert_eq!(offset_of!(DrmModeFbCmd2, height), 8);
    assert_eq!(offset_of!(DrmModeFbCmd2, pixel_format), 12);
    assert_eq!(offset_of!(DrmModeFbCmd2, flags), 16);
    assert_eq!(offset_of!(DrmModeFbCmd2, handles), 20);
    assert_eq!(offset_of!(DrmModeFbCmd2, pitches), 36);
    assert_eq!(offset_of!(DrmModeFbCmd2, offsets), 52);
    assert_eq!(offset_of!(DrmModeFbCmd2, modifier), 72);
    assert_eq!(offset_of!(DumbBuffer, height), 0);
    assert_eq!(offset_of!(DumbBuffer, width), 4);
    assert_eq!(offset_of!(DumbBuffer, bpp), 8);
    assert_eq!(offset_of!(DumbBuffer, flags), 12);
    assert_eq!(offset_of!(DumbBuffer, handle), 16);
    assert_eq!(offset_of!(DumbBuffer, pitch), 20);
    assert_eq!(offset_of!(DumbBuffer, size), 24);
    assert_eq!(offset_of!(DrmModeMapDumb, handle), 0);
    assert_eq!(offset_of!(DrmModeMapDumb, pad), 4);
    assert_eq!(offset_of!(DrmModeMapDumb, offset), 8);
    assert_eq!(offset_of!(DrmModeCrtcPageFlip, crtc_id), 0);
    assert_eq!(offset_of!(DrmModeCrtcPageFlip, fb_id), 4);
    assert_eq!(offset_of!(DrmModeCrtcPageFlip, flags), 8);
    assert_eq!(offset_of!(DrmModeCrtcPageFlip, reserved), 12);
    assert_eq!(offset_of!(DrmModeCrtcPageFlip, user_data), 16);
    assert_eq!(offset_of!(DrmWaitVblankRequest, type_), 0);
    assert_eq!(offset_of!(DrmWaitVblankRequest, sequence), 4);
    assert_eq!(offset_of!(DrmWaitVblankRequest, signal), 8);
    assert_eq!(offset_of!(DrmWaitVblankReply, type_), 0);
    assert_eq!(offset_of!(DrmWaitVblankReply, sequence), 4);
    assert_eq!(offset_of!(DrmWaitVblankReply, tval_sec), 8);
    assert_eq!(offset_of!(DrmWaitVblankReply, tval_usec), 16);
    assert_eq!(size_of::<DrmModeCreateLease>(), 24);
    assert_eq!(size_of::<DrmModeListLessees>(), 16);
    assert_eq!(size_of::<DrmModeGetLease>(), 16);
    assert_eq!(size_of::<DrmModeRevokeLease>(), 4);
}

#[test]
fn extended_struct_sizes_and_offsets_match_x86_64_linux() {
    assert_eq!(size_of::<DrmPrimeHandle>(), 12);
    assert_eq!(offset_of!(DrmPrimeHandle, fd), 8);
    assert_eq!(size_of::<DrmSetClientName>(), 16);
    assert_eq!(size_of::<DrmModeFbDirtyCmd>(), 24);
    assert_eq!(offset_of!(DrmModeFbDirtyCmd, clips_ptr), 16);
    assert_eq!(size_of::<DrmClipRect>(), 8);
    assert_eq!(size_of::<DrmModePropertyEnum>(), 40);
    assert_eq!(size_of::<DrmModeGetProperty>(), 64);
    assert_eq!(offset_of!(DrmModeGetProperty, name), 24);
    assert_eq!(offset_of!(DrmModeGetProperty, count_values), 56);
    assert_eq!(offset_of!(DrmModeGetProperty, count_enum_blobs), 60);
    assert_eq!(size_of::<DrmModeConnectorSetProperty>(), 16);
    assert_eq!(size_of::<DrmModeGetBlob>(), 16);
    assert_eq!(size_of::<DrmModeCreateBlob>(), 16);
    assert_eq!(size_of::<DrmModeDestroyBlob>(), 4);
    assert_eq!(size_of::<DrmModeGetPlaneRes>(), 16);
    assert_eq!(size_of::<DrmModeGetPlane>(), 32);
    assert_eq!(offset_of!(DrmModeGetPlane, format_type_ptr), 24);
    assert_eq!(size_of::<DrmModeSetPlane>(), 48);
    assert_eq!(offset_of!(DrmModeSetPlane, src_h), 40);
    assert_eq!(offset_of!(DrmModeSetPlane, src_w), 44);
    assert_eq!(size_of::<DrmModeObjGetProperties>(), 32);
    assert_eq!(size_of::<DrmModeObjSetProperty>(), 24);
    assert_eq!(size_of::<DrmModeAtomic>(), 56);
    assert_eq!(offset_of!(DrmModeAtomic, objs_ptr), 8);
    assert_eq!(offset_of!(DrmModeAtomic, count_props_ptr), 16);
    assert_eq!(offset_of!(DrmModeAtomic, props_ptr), 24);
    assert_eq!(offset_of!(DrmModeAtomic, prop_values_ptr), 32);
    assert_eq!(offset_of!(DrmModeAtomic, reserved), 40);
    assert_eq!(offset_of!(DrmModeAtomic, user_data), 48);
    assert_eq!(size_of::<DrmEvent>(), 8);
    assert_eq!(size_of::<DrmEventVblank>(), DRM_EVENT_VBLANK_BYTES);
    assert_eq!(offset_of!(DrmEventVblank, user_data), 8);
    assert_eq!(offset_of!(DrmEventVblank, tv_sec), 16);
    assert_eq!(offset_of!(DrmEventVblank, tv_usec), 20);
    assert_eq!(offset_of!(DrmEventVblank, sequence), 24);
    assert_eq!(offset_of!(DrmEventVblank, crtc_id), 28);
    assert_eq!(size_of::<DrmEventCrtcSequence>(), 32);
    assert_eq!(offset_of!(DrmEventCrtcSequence, time_ns), 16);
    assert_eq!(offset_of!(DrmEventCrtcSequence, sequence), 24);
    assert_eq!(size_of::<DrmModeCrtcLut>(), 32);
    assert_eq!(size_of::<DrmSyncobjCreate>(), 8);
    assert_eq!(size_of::<DrmSyncobjDestroy>(), 8);
    assert_eq!(size_of::<DrmSyncobjHandle>(), 24);
    assert_eq!(offset_of!(DrmSyncobjHandle, fd), 8);
    assert_eq!(offset_of!(DrmSyncobjHandle, point), 16);
    assert_eq!(size_of::<DrmSyncobjTransfer>(), 32);
    assert_eq!(size_of::<DrmSyncobjWait>(), 40);
    assert_eq!(offset_of!(DrmSyncobjWait, timeout_nsec), 8);
    assert_eq!(offset_of!(DrmSyncobjWait, count_handles), 16);
    assert_eq!(offset_of!(DrmSyncobjWait, flags), 20);
    assert_eq!(offset_of!(DrmSyncobjWait, first_signaled), 24);
    assert_eq!(offset_of!(DrmSyncobjWait, deadline_nsec), 32);
    assert_eq!(size_of::<DrmSyncobjTimelineWait>(), 48);
    assert_eq!(offset_of!(DrmSyncobjTimelineWait, points), 8);
    assert_eq!(offset_of!(DrmSyncobjTimelineWait, timeout_nsec), 16);
    assert_eq!(offset_of!(DrmSyncobjTimelineWait, deadline_nsec), 40);
    assert_eq!(size_of::<DrmSyncobjArray>(), 16);
    assert_eq!(size_of::<DrmSyncobjTimelineArray>(), 24);
    assert_eq!(size_of::<DrmSyncobjEventfd>(), 24);
}

#[test]
fn constants_match_linux_headers() {
    assert_eq!(DRM_FORMAT_XRGB8888, 0x3432_5258);
    assert_eq!(DRM_FORMAT_ARGB8888, 0x3432_5241);
    assert_eq!(DRM_FORMAT_MOD_LINEAR, 0);
    assert_eq!(DRM_MODE_CONNECTOR_VIRTUAL, 15);
    assert_eq!(DRM_MODE_ENCODER_VIRTUAL, 5);
    assert_eq!(DRM_MODE_CONNECTED, 1);
    assert_eq!(DRM_MODE_PAGE_FLIP_EVENT, 0x01);
    assert_eq!(DRM_MODE_PAGE_FLIP_ASYNC, 0x02);
    assert_eq!(DRM_MODE_PAGE_FLIP_FLAGS, 0x0f);
    assert_eq!(DRM_CAP_DUMB_BUFFER, 0x1);
    assert_eq!(DRM_CAP_DUMB_PREFERRED_DEPTH, 0x3);
    assert_eq!(DRM_VBLANK_ABSOLUTE, 0x0);
    assert_eq!(DRM_VBLANK_RELATIVE, 0x1);
    assert_eq!(DRM_CLIENT_CAP_UNIVERSAL_PLANES, 2);
    assert_eq!(DRM_CLIENT_CAP_ATOMIC, 3);
    assert_eq!(DRM_MODE_PROP_RANGE, 2);
    assert_eq!(DRM_MODE_PROP_ENUM, 8);
    assert_eq!(DRM_MODE_PROP_BLOB, 16);
    assert_eq!(DRM_MODE_PROP_OBJECT, 0x40);
    assert_eq!(DRM_MODE_PROP_SIGNED_RANGE, 0x80);
    assert_eq!(DRM_MODE_PROP_ATOMIC, 0x8000_0000);
    assert_eq!(DRM_MODE_OBJECT_CRTC, 0xcccc_cccc);
    assert_eq!(DRM_MODE_OBJECT_CONNECTOR, 0xc0c0_c0c0);
    assert_eq!(DRM_MODE_OBJECT_FB, 0xfbfb_fbfb);
    assert_eq!(DRM_MODE_OBJECT_PLANE, 0xeeee_eeee);
    assert_eq!(DRM_MODE_ATOMIC_TEST_ONLY, 0x100);
    assert_eq!(DRM_MODE_ATOMIC_NONBLOCK, 0x200);
    assert_eq!(DRM_MODE_ATOMIC_ALLOW_MODESET, 0x400);
    assert_eq!(DRM_MODE_FB_INTERLACED, 0x1);
    assert_eq!(DRM_MODE_FB_MODIFIERS, 0x2);
    assert_eq!(DRM_MODE_DPMS_ON, 0);
    assert_eq!(DRM_MODE_DPMS_OFF, 3);
    assert_eq!(DRM_EVENT_FLIP_COMPLETE, 2);
    assert_eq!(DRM_EVENT_VBLANK_BYTES, 32);
    assert_eq!(DRM_SYNCOBJ_CREATE_SIGNALED, 1);
    assert_eq!(DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL, 1);
}
