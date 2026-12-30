//! Conversions between the neutral DRM model and Linux `drm.h` uAPI values.

use alloc::vec::Vec;

use crate::kernel_services::gfx_api::drm::{
    BlobData, CapValue, Capability, ClientCapability, ConnectionState, ConnectorType, DirtyFlags,
    DisplayFormat, DisplayMode, DrmEvent, EncoderType, FormatModifier, FramebufferFlags, ModeType,
    ObjectType, PageFlipFlags,
};

use super::uapi::*;
use super::wire::Wire;
use crate::kernel_services::drm::events::DrmEventCodec;
use crate::kernel_services::drm::props::{
    ModeCodec, PropertyEnumName, PropertyFlags, PropertyKind,
};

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

pub fn framebuffer_flags_from_uapi(value: u32) -> Option<FramebufferFlags> {
    let known = DRM_MODE_FB_INTERLACED | DRM_MODE_FB_MODIFIERS;
    if value & !known != 0 {
        return None;
    }
    let mut flags = FramebufferFlags::EMPTY;
    if value & DRM_MODE_FB_INTERLACED != 0 {
        flags = flags.union(FramebufferFlags::INTERLACED);
    }
    if value & DRM_MODE_FB_MODIFIERS != 0 {
        flags = flags.union(FramebufferFlags::MODIFIERS);
    }
    Some(flags)
}

pub fn framebuffer_flags_to_uapi(flags: FramebufferFlags) -> Option<u32> {
    let known = FramebufferFlags::INTERLACED.union(FramebufferFlags::MODIFIERS);
    if flags.raw() & !known.raw() != 0 {
        return None;
    }
    let mut out = 0;
    if flags.contains(FramebufferFlags::INTERLACED) {
        out |= DRM_MODE_FB_INTERLACED;
    }
    if flags.contains(FramebufferFlags::MODIFIERS) {
        out |= DRM_MODE_FB_MODIFIERS;
    }
    Some(out)
}

pub fn page_flip_flags_from_uapi(value: u32) -> Option<PageFlipFlags> {
    if value & !DRM_MODE_PAGE_FLIP_FLAGS != 0 {
        return None;
    }
    let mut flags = PageFlipFlags::EMPTY;
    if value & DRM_MODE_PAGE_FLIP_EVENT != 0 {
        flags = flags.union(PageFlipFlags::EVENT);
    }
    if value & DRM_MODE_PAGE_FLIP_ASYNC != 0 {
        flags = flags.union(PageFlipFlags::ASYNC);
    }
    if value & DRM_MODE_PAGE_FLIP_TARGET_ABSOLUTE != 0 {
        flags = flags.union(PageFlipFlags::TARGET_ABSOLUTE);
    }
    if value & DRM_MODE_PAGE_FLIP_TARGET_RELATIVE != 0 {
        flags = flags.union(PageFlipFlags::TARGET_RELATIVE);
    }
    Some(flags)
}

#[allow(dead_code)]
pub fn page_flip_flags_to_uapi(flags: PageFlipFlags) -> Option<u32> {
    if flags.raw() & !PageFlipFlags::ALL.raw() != 0 {
        return None;
    }
    let mut out = 0;
    if flags.contains(PageFlipFlags::EVENT) {
        out |= DRM_MODE_PAGE_FLIP_EVENT;
    }
    if flags.contains(PageFlipFlags::ASYNC) {
        out |= DRM_MODE_PAGE_FLIP_ASYNC;
    }
    if flags.contains(PageFlipFlags::TARGET_ABSOLUTE) {
        out |= DRM_MODE_PAGE_FLIP_TARGET_ABSOLUTE;
    }
    if flags.contains(PageFlipFlags::TARGET_RELATIVE) {
        out |= DRM_MODE_PAGE_FLIP_TARGET_RELATIVE;
    }
    Some(out)
}

pub fn dirty_flags_from_uapi(value: u32) -> Option<DirtyFlags> {
    if value & !DRM_MODE_FB_DIRTY_FLAGS != 0 {
        return None;
    }
    let mut flags = DirtyFlags::EMPTY;
    if value & DRM_MODE_FB_DIRTY_ANNOTATE_COPY != 0 {
        flags = flags.union(DirtyFlags::ANNOTATE_COPY);
    }
    if value & DRM_MODE_FB_DIRTY_ANNOTATE_FILL != 0 {
        flags = flags.union(DirtyFlags::ANNOTATE_FILL);
    }
    Some(flags)
}

#[allow(dead_code)]
pub fn dirty_flags_to_uapi(flags: DirtyFlags) -> Option<u32> {
    if flags.raw() & !DirtyFlags::ALL.raw() != 0 {
        return None;
    }
    let mut out = 0;
    if flags.contains(DirtyFlags::ANNOTATE_COPY) {
        out |= DRM_MODE_FB_DIRTY_ANNOTATE_COPY;
    }
    if flags.contains(DirtyFlags::ANNOTATE_FILL) {
        out |= DRM_MODE_FB_DIRTY_ANNOTATE_FILL;
    }
    Some(out)
}

pub fn mode_type_from_uapi(value: u32) -> Option<ModeType> {
    let known = DRM_MODE_TYPE_PREFERRED | DRM_MODE_TYPE_DRIVER;
    if value & !known != 0 {
        return None;
    }
    Some(ModeType {
        preferred: value & DRM_MODE_TYPE_PREFERRED != 0,
        driver: value & DRM_MODE_TYPE_DRIVER != 0,
    })
}

pub fn mode_type_to_uapi(kind: ModeType) -> u32 {
    let mut out = 0;
    if kind.preferred {
        out |= DRM_MODE_TYPE_PREFERRED;
    }
    if kind.driver {
        out |= DRM_MODE_TYPE_DRIVER;
    }
    out
}

pub fn property_name_to_uapi(kind: PropertyKind) -> &'static str {
    match kind {
        PropertyKind::PowerState => "DPMS",
        PropertyKind::CrtcObject => "CRTC_ID",
        PropertyKind::CrtcActive => "ACTIVE",
        PropertyKind::ModeBlob => "MODE_ID",
        PropertyKind::PlaneKind => "type",
        PropertyKind::FramebufferObject => "FB_ID",
        PropertyKind::CrtcX => "CRTC_X",
        PropertyKind::CrtcY => "CRTC_Y",
        PropertyKind::CrtcWidth => "CRTC_W",
        PropertyKind::CrtcHeight => "CRTC_H",
        PropertyKind::SourceX => "SRC_X",
        PropertyKind::SourceY => "SRC_Y",
        PropertyKind::SourceWidth => "SRC_W",
        PropertyKind::SourceHeight => "SRC_H",
        PropertyKind::GammaLutSize => "GAMMA_LUT_SIZE",
        PropertyKind::DegammaLutSize => "DEGAMMA_LUT_SIZE",
        PropertyKind::GammaLut => "GAMMA_LUT",
        PropertyKind::DegammaLut => "DEGAMMA_LUT",
        PropertyKind::InputFormats => "IN_FORMATS",
        PropertyKind::Edid => "EDID",
    }
}

pub fn property_enum_name_to_uapi(name: PropertyEnumName) -> &'static str {
    match name {
        PropertyEnumName::PowerOn => "On",
        PropertyEnumName::PowerStandby => "Standby",
        PropertyEnumName::PowerSuspend => "Suspend",
        PropertyEnumName::PowerOff => "Off",
        PropertyEnumName::PlaneOverlay => "Overlay",
        PropertyEnumName::PlanePrimary => "Primary",
        PropertyEnumName::PlaneCursor => "Cursor",
    }
}

const DRM_MODE_PROP_FLAGS: u32 = DRM_MODE_PROP_PENDING
    | DRM_MODE_PROP_RANGE
    | DRM_MODE_PROP_IMMUTABLE
    | DRM_MODE_PROP_ENUM
    | DRM_MODE_PROP_BLOB
    | DRM_MODE_PROP_BITMASK
    | DRM_MODE_PROP_OBJECT
    | DRM_MODE_PROP_SIGNED_RANGE
    | DRM_MODE_PROP_ATOMIC;

const PROPERTY_FLAG_PAIRS: [(PropertyFlags, u32); 9] = [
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

pub fn property_flags_to_uapi(flags: PropertyFlags) -> Option<u32> {
    if flags.raw() & !PropertyFlags::ALL.raw() != 0 {
        return None;
    }
    let mut out = 0;
    for (neutral, uapi) in PROPERTY_FLAG_PAIRS {
        if flags.contains(neutral) {
            out |= uapi;
        }
    }
    Some(out)
}

#[allow(dead_code)]
pub fn property_flags_from_uapi(value: u32) -> Option<PropertyFlags> {
    if value & !DRM_MODE_PROP_FLAGS != 0 {
        return None;
    }
    let mut flags = PropertyFlags::EMPTY;
    for (neutral, uapi) in PROPERTY_FLAG_PAIRS {
        if value & uapi != 0 {
            flags = flags.union(neutral);
        }
    }
    Some(flags)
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

pub fn mode_from_uapi(mode: &DrmModeModeInfo) -> Option<DisplayMode> {
    Some(DisplayMode {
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
        mode_type: mode_type_from_uapi(mode.type_)?,
        name: mode.name,
    })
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
        type_: mode_type_to_uapi(mode.mode_type),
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
    mode_from_uapi(&uapi)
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
