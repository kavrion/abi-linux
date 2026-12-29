//! Conversions between the neutral DRM model and Linux `drm.h` uAPI values.

use alloc::vec::Vec;

use crate::kernel_services::gfx_api::drm::{
    BlobData, CapValue, Capability, ClientCapability, ConnectionState, ConnectorType,
    DisplayFormat, DisplayMode, DrmEvent, EncoderType, FormatModifier, FramebufferFlags, ModeType,
    ObjectType, PageFlipFlags,
};

use super::uapi::*;
use super::wire::Wire;
use crate::kernel_services::drm::events::DrmEventCodec;
use crate::kernel_services::drm::props::ModeCodec;
use crate::kernel_services::drm::props::PropertyFlags;

pub fn capability_from_uapi(value: u64) -> Option<Capability> {
    Some(match value {
        DRM_CAP_DUMB_BUFFER => Capability::DumbBuffer,
        DRM_CAP_VBLANK_HIGH_CRTC => Capability::VblankHighCrtc,
        DRM_CAP_DUMB_PREFERRED_DEPTH => Capability::DumbPreferredDepth,
        DRM_CAP_DUMB_PREFER_SHADOW => Capability::DumbPreferShadow,
        DRM_CAP_PRIME => Capability::Prime,
        DRM_CAP_TIMESTAMP_MONOTONIC => Capability::TimestampMonotonic,
        DRM_CAP_ASYNC_PAGE_FLIP => Capability::AsyncPageFlip,
        DRM_CAP_CURSOR_WIDTH => Capability::CursorWidth,
        DRM_CAP_CURSOR_HEIGHT => Capability::CursorHeight,
        DRM_CAP_ADDFB2_MODIFIERS => Capability::AddFb2Modifiers,
        DRM_CAP_PAGE_FLIP_TARGET => Capability::PageFlipTarget,
        DRM_CAP_CRTC_IN_VBLANK_EVENT => Capability::CrtcInVblankEvent,
        DRM_CAP_SYNCOBJ => Capability::Syncobj,
        DRM_CAP_SYNCOBJ_TIMELINE => Capability::SyncobjTimeline,
        DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP => Capability::AtomicAsyncPageFlip,
        _ => return None,
    })
}

pub fn cap_value_to_uapi(_capability: Capability, value: CapValue) -> u64 {
    match value {
        CapValue::Bool(flag) => u64::from(flag),
        CapValue::Count(count) => count,
        CapValue::Prime { import, export } => {
            let mut bits = 0;
            if import {
                bits |= DRM_PRIME_CAP_IMPORT;
            }
            if export {
                bits |= DRM_PRIME_CAP_EXPORT;
            }
            bits
        }
    }
}

pub fn client_capability_from_uapi(value: u64) -> Option<ClientCapability> {
    Some(match value {
        DRM_CLIENT_CAP_STEREO_3D => ClientCapability::Stereo3d,
        DRM_CLIENT_CAP_UNIVERSAL_PLANES => ClientCapability::UniversalPlanes,
        DRM_CLIENT_CAP_ATOMIC => ClientCapability::Atomic,
        DRM_CLIENT_CAP_ASPECT_RATIO => ClientCapability::AspectRatio,
        DRM_CLIENT_CAP_WRITEBACK_CONNECTORS => ClientCapability::WritebackConnectors,
        DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT => ClientCapability::CursorPlaneHotspot,
        DRM_CLIENT_CAP_PLANE_COLOR_PIPELINE => ClientCapability::PlaneColorPipeline,
        _ => return None,
    })
}

pub fn format_from_uapi(value: u32) -> Option<DisplayFormat> {
    match value {
        DRM_FORMAT_XRGB8888 => Some(DisplayFormat::Xrgb8888),
        DRM_FORMAT_ARGB8888 => Some(DisplayFormat::Argb8888),
        _ => None,
    }
}

pub fn format_to_uapi(format: DisplayFormat) -> u32 {
    match format {
        DisplayFormat::Xrgb8888 => DRM_FORMAT_XRGB8888,
        DisplayFormat::Argb8888 => DRM_FORMAT_ARGB8888,
    }
}

pub fn modifier_from_uapi(value: u64) -> FormatModifier {
    FormatModifier(value)
}

pub fn modifier_to_uapi(value: FormatModifier) -> u64 {
    if value == FormatModifier::LINEAR {
        DRM_FORMAT_MOD_LINEAR
    } else {
        value.0
    }
}

pub fn framebuffer_flags_from_uapi(value: u32) -> FramebufferFlags {
    FramebufferFlags(value)
}

pub fn page_flip_flags_from_uapi(value: u32) -> PageFlipFlags {
    PageFlipFlags(value)
}

pub fn object_type_from_uapi(value: u32) -> Option<ObjectType> {
    Some(match value {
        DRM_MODE_OBJECT_CRTC => ObjectType::Crtc,
        DRM_MODE_OBJECT_CONNECTOR => ObjectType::Connector,
        DRM_MODE_OBJECT_ENCODER => ObjectType::Encoder,
        DRM_MODE_OBJECT_MODE => ObjectType::Mode,
        DRM_MODE_OBJECT_PROPERTY => ObjectType::Property,
        DRM_MODE_OBJECT_FB => ObjectType::Fb,
        DRM_MODE_OBJECT_BLOB => ObjectType::Blob,
        DRM_MODE_OBJECT_PLANE => ObjectType::Plane,
        DRM_MODE_OBJECT_ANY => ObjectType::Any,
        _ => return None,
    })
}

pub fn object_type_to_uapi(kind: ObjectType) -> Option<u32> {
    Some(match kind {
        ObjectType::Any => DRM_MODE_OBJECT_ANY,
        ObjectType::Crtc => DRM_MODE_OBJECT_CRTC,
        ObjectType::Connector => DRM_MODE_OBJECT_CONNECTOR,
        ObjectType::Encoder => DRM_MODE_OBJECT_ENCODER,
        ObjectType::Mode => DRM_MODE_OBJECT_MODE,
        ObjectType::Property => DRM_MODE_OBJECT_PROPERTY,
        ObjectType::Fb => DRM_MODE_OBJECT_FB,
        ObjectType::Blob => DRM_MODE_OBJECT_BLOB,
        ObjectType::Plane => DRM_MODE_OBJECT_PLANE,
    })
}

pub fn property_flags_to_uapi(flags: PropertyFlags) -> u32 {
    let mut out = 0;
    if flags.contains(PropertyFlags::PENDING) {
        out |= DRM_MODE_PROP_PENDING;
    }
    if flags.contains(PropertyFlags::RANGE) {
        out |= DRM_MODE_PROP_RANGE;
    }
    if flags.contains(PropertyFlags::IMMUTABLE) {
        out |= DRM_MODE_PROP_IMMUTABLE;
    }
    if flags.contains(PropertyFlags::ENUM) {
        out |= DRM_MODE_PROP_ENUM;
    }
    if flags.contains(PropertyFlags::BLOB) {
        out |= DRM_MODE_PROP_BLOB;
    }
    if flags.contains(PropertyFlags::BITMASK) {
        out |= DRM_MODE_PROP_BITMASK;
    }
    if flags.contains(PropertyFlags::OBJECT) {
        out |= DRM_MODE_PROP_OBJECT;
    }
    if flags.contains(PropertyFlags::SIGNED_RANGE) {
        out |= DRM_MODE_PROP_SIGNED_RANGE;
    }
    if flags.contains(PropertyFlags::ATOMIC) {
        out |= DRM_MODE_PROP_ATOMIC;
    }
    out
}

pub fn connector_type_to_uapi(kind: ConnectorType) -> u32 {
    match kind {
        ConnectorType::Unknown => DRM_MODE_CONNECTOR_UNKNOWN,
        ConnectorType::Vga => DRM_MODE_CONNECTOR_VGA,
        ConnectorType::DviI => DRM_MODE_CONNECTOR_DVII,
        ConnectorType::DviD => DRM_MODE_CONNECTOR_DVID,
        ConnectorType::DviA => DRM_MODE_CONNECTOR_DVIA,
        ConnectorType::Composite => DRM_MODE_CONNECTOR_COMPOSITE,
        ConnectorType::SVideo => DRM_MODE_CONNECTOR_SVIDEO,
        ConnectorType::Lvds => DRM_MODE_CONNECTOR_LVDS,
        ConnectorType::Component => DRM_MODE_CONNECTOR_COMPONENT,
        ConnectorType::NinePinDin => DRM_MODE_CONNECTOR_9PINDIN,
        ConnectorType::DisplayPort => DRM_MODE_CONNECTOR_DISPLAYPORT,
        ConnectorType::HdmiA => DRM_MODE_CONNECTOR_HDMIA,
        ConnectorType::HdmiB => DRM_MODE_CONNECTOR_HDMIB,
        ConnectorType::Tv => DRM_MODE_CONNECTOR_TV,
        ConnectorType::Edp => DRM_MODE_CONNECTOR_EDP,
        ConnectorType::Virtual => DRM_MODE_CONNECTOR_VIRTUAL,
        ConnectorType::Dsi => DRM_MODE_CONNECTOR_DSI,
        ConnectorType::Dpi => DRM_MODE_CONNECTOR_DPI,
        ConnectorType::Writeback => DRM_MODE_CONNECTOR_WRITEBACK,
        ConnectorType::Spi => DRM_MODE_CONNECTOR_SPI,
        ConnectorType::Usb => DRM_MODE_CONNECTOR_USB,
    }
}

pub fn encoder_type_to_uapi(kind: EncoderType) -> u32 {
    match kind {
        EncoderType::None => DRM_MODE_ENCODER_NONE,
        EncoderType::Dac => DRM_MODE_ENCODER_DAC,
        EncoderType::Tmds => DRM_MODE_ENCODER_TMDS,
        EncoderType::Lvds => DRM_MODE_ENCODER_LVDS,
        EncoderType::Virtual => DRM_MODE_ENCODER_VIRTUAL,
        EncoderType::Dsi => DRM_MODE_ENCODER_DSI,
        EncoderType::Dpi => DRM_MODE_ENCODER_DPI,
        EncoderType::Other(value) => value,
    }
}

pub fn connection_to_uapi(state: ConnectionState) -> u32 {
    match state {
        ConnectionState::Connected => DRM_MODE_CONNECTED,
        ConnectionState::Disconnected => DRM_MODE_DISCONNECTED,
        ConnectionState::Unknown => DRM_MODE_UNKNOWNCONNECTION,
    }
}

pub fn mode_from_uapi(mode: &DrmModeModeInfo) -> DisplayMode {
    DisplayMode {
        clock: mode.clock,
        hdisplay: mode.hdisplay,
        hsync_start: mode.hsync_start,
        hsync_end: mode.hsync_end,
        htotal: mode.htotal,
        hskew: mode.hskew,
        vdisplay: mode.vdisplay,
        vsync_start: mode.vsync_start,
        vsync_end: mode.vsync_end,
        vtotal: mode.vtotal,
        vscan: mode.vscan,
        vrefresh: mode.vrefresh,
        flags: mode.flags,
        mode_type: ModeType(mode.type_),
        name: mode.name,
    }
}

pub fn mode_to_uapi(mode: &DisplayMode) -> DrmModeModeInfo {
    DrmModeModeInfo {
        clock: mode.clock,
        hdisplay: mode.hdisplay,
        hsync_start: mode.hsync_start,
        hsync_end: mode.hsync_end,
        htotal: mode.htotal,
        hskew: mode.hskew,
        vdisplay: mode.vdisplay,
        vsync_start: mode.vsync_start,
        vsync_end: mode.vsync_end,
        vtotal: mode.vtotal,
        vscan: mode.vscan,
        vrefresh: mode.vrefresh,
        flags: mode.flags,
        type_: mode.mode_type.raw(),
        name: mode.name,
    }
}

pub fn encode_mode_info(mode: &DisplayMode) -> Vec<u8> {
    let uapi = mode_to_uapi(mode);
    let mut bytes = [0u8; 68];
    uapi.encode(&mut bytes);
    bytes.to_vec()
}

pub fn decode_mode_info(data: &[u8]) -> Option<DisplayMode> {
    if data.len() < 68 {
        return None;
    }
    let uapi = DrmModeModeInfo::decode(&data[..68]);
    Some(mode_from_uapi(&uapi))
}

pub fn mode_codec() -> ModeCodec {
    fn encode(mode: &DisplayMode, out: &mut Vec<u8>) {
        out.extend_from_slice(&encode_mode_info(mode));
    }
    fn decode(data: &[u8]) -> Option<DisplayMode> {
        decode_mode_info(data)
    }
    ModeCodec { encode, decode }
}

pub fn encode_in_formats(formats: &[DisplayFormat]) -> Vec<u8> {
    let count = formats.len();
    let header = 24usize;
    let formats_offset = header as u32;
    let modifiers_offset = (header + count * 4) as u32;
    let modifier_count = usize::from(count > 0);
    let mut out = Vec::with_capacity(header + count * 4 + modifier_count * 24);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out.extend_from_slice(&formats_offset.to_le_bytes());
    out.extend_from_slice(&(modifier_count as u32).to_le_bytes());
    out.extend_from_slice(&modifiers_offset.to_le_bytes());
    for format in formats {
        out.extend_from_slice(&format_to_uapi(*format).to_le_bytes());
    }
    if modifier_count != 0 {
        let mask: u64 = if count >= 64 {
            u64::MAX
        } else {
            (1u64 << count) - 1
        };
        out.extend_from_slice(&mask.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&DRM_FORMAT_MOD_LINEAR.to_le_bytes());
    }
    out
}

pub fn encode_blob(blob: &BlobData) -> Option<Vec<u8>> {
    match blob {
        BlobData::Raw(bytes) => Some(bytes.clone()),
        BlobData::Mode(mode) => Some(encode_mode_info(mode)),
        BlobData::InFormats(formats) => Some(encode_in_formats(formats)),
    }
}

pub fn encode_event(event: &DrmEvent, out: &mut [u8]) -> bool {
    if out.len() < DRM_EVENT_VBLANK_BYTES {
        return false;
    }
    match event {
        DrmEvent::Vblank {
            user_data,
            tv_sec,
            tv_usec,
            sequence,
            crtc_id,
        } => {
            let record = DrmEventVblank {
                type_: DRM_EVENT_VBLANK,
                length: DRM_EVENT_VBLANK_BYTES as u32,
                user_data: *user_data,
                tv_sec: *tv_sec,
                tv_usec: *tv_usec,
                sequence: *sequence,
                crtc_id: *crtc_id,
            };
            record.encode(&mut out[..DRM_EVENT_VBLANK_BYTES]);
            true
        }
        DrmEvent::FlipComplete {
            user_data,
            tv_sec,
            tv_usec,
            sequence,
            crtc_id,
        } => {
            let record = DrmEventVblank {
                type_: DRM_EVENT_FLIP_COMPLETE,
                length: DRM_EVENT_VBLANK_BYTES as u32,
                user_data: *user_data,
                tv_sec: *tv_sec,
                tv_usec: *tv_usec,
                sequence: *sequence,
                crtc_id: *crtc_id,
            };
            record.encode(&mut out[..DRM_EVENT_VBLANK_BYTES]);
            true
        }
        DrmEvent::CrtcSequence {
            user_data,
            time_ns,
            sequence,
        } => {
            let record = DrmEventCrtcSequence {
                type_: DRM_EVENT_CRTC_SEQUENCE,
                length: DRM_EVENT_VBLANK_BYTES as u32,
                user_data: *user_data,
                time_ns: *time_ns,
                sequence: *sequence,
            };
            record.encode(&mut out[..DRM_EVENT_VBLANK_BYTES]);
            true
        }
    }
}

pub fn event_codec() -> DrmEventCodec {
    DrmEventCodec {
        event_size: DRM_EVENT_VBLANK_BYTES,
        encode: encode_event,
    }
}
