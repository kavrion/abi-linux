//! KMS resource, framebuffer, dumb-buffer, plane and event ioctl handlers.

use alloc::vec;
use alloc::vec::Vec;

use super::convert::*;
use super::uapi::*;
use crate::kernel_services::gfx_api::drm::{
    ClipRect, DisplayMode, DumbBuffer as NeutralDumbBuffer, FormatModifier, FramebufferDesc,
    FramebufferDesc2, KmsMode, ObjectType, PageFlip, PlaneRequest, SequenceRequest, SetCrtcRequest,
    VblankKind, VblankRequest,
};
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::drm::props::{
    CURSOR_PLANE_ID, GAMMA_LUT_SIZE, PLANE_FORMATS, PRIMARY_PLANE_ID,
};

use super::user::{
    UserCopy, copy_out_modes, copy_out_u32_array, read_arg, read_bytes, read_u32_array, write_arg,
};
use crate::kernel_services::drm::file::DrmFile;
use crate::kernel_services::drm::kernel_error;

/// Maximum resource ids copied in one `GETRESOURCES` call.
const MAX_RESOURCE_IDS: usize = 64;
/// Maximum connector ids in one `GETCONNECTOR`/`SETCRTC` call.
const MAX_CONNECTOR_IDS: usize = 16;
/// Maximum connector properties copied in one `GETCONNECTOR` call.
const MAX_CONNECTOR_PROPS: usize = 16;
/// Maximum modes copied in one `GETCONNECTOR` call.
const MAX_CONNECTOR_MODES: usize = 32;
/// Maximum plane formats copied in one `GETPLANE` call.
const MAX_PLANE_FORMATS: usize = 16;

pub fn get_resources<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut card = read_arg::<U, DrmModeCardRes>(user, arg)?;
    let fb_capacity = usize::try_from(card.count_fbs)
        .unwrap_or(MAX_RESOURCE_IDS)
        .min(MAX_RESOURCE_IDS);
    let crtc_capacity = usize::try_from(card.count_crtcs)
        .unwrap_or(MAX_RESOURCE_IDS)
        .min(MAX_RESOURCE_IDS);
    let connector_capacity = usize::try_from(card.count_connectors)
        .unwrap_or(MAX_RESOURCE_IDS)
        .min(MAX_RESOURCE_IDS);
    let encoder_capacity = usize::try_from(card.count_encoders)
        .unwrap_or(MAX_RESOURCE_IDS)
        .min(MAX_RESOURCE_IDS);
    let mut fbs = vec![0u32; fb_capacity];
    let mut crtcs = vec![0u32; crtc_capacity];
    let mut connectors = vec![0u32; connector_capacity];
    let mut encoders = vec![0u32; encoder_capacity];
    let info = file.get_resources(&mut fbs, &mut crtcs, &mut connectors, &mut encoders);
    copy_out_u32_array(user, card.fb_id_ptr, card.count_fbs as usize, &fbs)?;
    copy_out_u32_array(user, card.crtc_id_ptr, card.count_crtcs as usize, &crtcs)?;
    copy_out_u32_array(
        user,
        card.connector_id_ptr,
        card.count_connectors as usize,
        &connectors,
    )?;
    copy_out_u32_array(
        user,
        card.encoder_id_ptr,
        card.count_encoders as usize,
        &encoders,
    )?;
    card.count_fbs = info.count_fbs;
    card.count_crtcs = info.count_crtcs;
    card.count_connectors = info.count_connectors;
    card.count_encoders = info.count_encoders;
    card.min_width = info.min_width;
    card.max_width = info.max_width;
    card.min_height = info.min_height;
    card.max_height = info.max_height;
    write_arg(user, arg, card)
}

pub fn get_crtc<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeCrtc>(user, arg)?;
    let state = file.get_crtc(request.crtc_id).map_err(kernel_error)?;
    request.crtc_id = state.id;
    request.fb_id = state.fb_id;
    request.x = state.x;
    request.y = state.y;
    request.gamma_size = GAMMA_LUT_SIZE;
    request.mode_valid = u32::from(state.mode.is_some());
    request.mode = state
        .mode
        .map(|mode| mode_to_uapi(&DisplayMode::from(mode)))
        .unwrap_or_default();
    write_arg(user, arg, request)
}

pub fn set_crtc<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeCrtc>(user, arg)?;
    let connectors = read_u32_array(
        user,
        request.set_connectors_ptr,
        request.count_connectors as usize,
        MAX_CONNECTOR_IDS,
    )?;
    let mode = if request.mode_valid != 0 {
        Some(KmsMode::from(
            mode_from_uapi(&request.mode).ok_or(KernelError::InvalidArgument)?,
        ))
    } else {
        None
    };
    let set = SetCrtcRequest {
        crtc_id: request.crtc_id,
        fb_id: request.fb_id,
        x: request.x,
        y: request.y,
        mode,
        connectors: &connectors,
    };
    file.set_crtc(&set).map_err(kernel_error)?;
    Ok(0)
}

pub fn get_gamma<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeCrtcLut>(user, arg)?;
    let ramp = file.gamma_ramp(request.crtc_id).map_err(kernel_error)?;
    let capacity = usize::try_from(request.gamma_size).unwrap_or(0);
    request.gamma_size = GAMMA_LUT_SIZE;
    if capacity > 0 {
        if request.red == 0 || request.green == 0 || request.blue == 0 {
            return Err(KernelError::Fault);
        }
        let count = capacity.min(GAMMA_LUT_SIZE as usize);
        let mut bytes = Vec::with_capacity(count * 2);
        for channel in 0..3 {
            bytes.clear();
            for index in 0..count {
                let value = ramp[index * 3 + channel];
                bytes.extend_from_slice(&value.to_le_bytes());
            }
            let pointer = match channel {
                0 => request.red,
                1 => request.green,
                _ => request.blue,
            };
            user.copy_out(pointer, &bytes)?;
        }
    }
    write_arg(user, arg, request)
}

pub fn set_gamma<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeCrtcLut>(user, arg)?;
    if request.gamma_size != GAMMA_LUT_SIZE {
        return Err(KernelError::InvalidArgument);
    }
    if request.red == 0 || request.green == 0 || request.blue == 0 {
        return Err(KernelError::Fault);
    }
    let size = usize::try_from(GAMMA_LUT_SIZE).map_err(|_| KernelError::InvalidArgument)? * 2;
    let mut bytes = vec![0u8; size];
    let mut ramp = vec![0u16; GAMMA_LUT_SIZE as usize * 3];
    for channel in 0..3 {
        let pointer = match channel {
            0 => request.red,
            1 => request.green,
            _ => request.blue,
        };
        user.copy_in(pointer, &mut bytes)?;
        for index in 0..GAMMA_LUT_SIZE as usize {
            let value = u16::from_le_bytes([bytes[index * 2], bytes[index * 2 + 1]]);
            ramp[index * 3 + channel] = value;
        }
    }
    file.set_gamma_ramp(request.crtc_id, ramp)
        .map_err(kernel_error)?;
    Ok(0)
}

pub fn get_encoder<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeGetEncoder>(user, arg)?;
    let encoder = file.get_encoder(request.encoder_id).map_err(kernel_error)?;
    request.encoder_id = encoder.id;
    request.encoder_type = encoder_type_to_uapi(encoder.encoder_type);
    request.crtc_id = encoder.crtc_id;
    request.possible_crtcs = encoder.possible_crtcs;
    request.possible_clones = encoder.possible_clones;
    write_arg(user, arg, request)
}

pub fn get_connector<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeGetConnector>(user, arg)?;
    let encoder_capacity = usize::try_from(request.count_encoders)
        .unwrap_or(MAX_CONNECTOR_IDS)
        .min(MAX_CONNECTOR_IDS);
    let mode_capacity = usize::try_from(request.count_modes)
        .unwrap_or(MAX_CONNECTOR_MODES)
        .min(MAX_CONNECTOR_MODES);
    let mut encoders = vec![0u32; encoder_capacity];
    let mut modes = vec![DisplayMode::default(); mode_capacity];
    let info = file
        .get_connector(request.connector_id, &mut encoders, &mut modes)
        .map_err(kernel_error)?;
    copy_out_u32_array(
        user,
        request.encoders_ptr,
        request.count_encoders as usize,
        &encoders,
    )?;
    let uapi_modes: Vec<DrmModeModeInfo> = modes.iter().map(mode_to_uapi).collect();
    copy_out_modes(
        user,
        request.modes_ptr,
        request.count_modes as usize,
        &uapi_modes,
    )?;
    let properties = file
        .object_properties(info.id, ObjectType::Connector)
        .map_err(kernel_error)
        .unwrap_or_default();
    let prop_ids: Vec<u32> = properties.iter().map(|(id, _)| *id).collect();
    let prop_values: Vec<u64> = properties.iter().map(|(_, value)| *value).collect();
    let prop_capacity = request.count_props as usize;
    if prop_capacity > 0 && prop_capacity <= MAX_CONNECTOR_PROPS {
        copy_out_u32_array(user, request.props_ptr, prop_capacity, &prop_ids)?;
        let capacity = prop_capacity.min(prop_values.len());
        let mut bytes = Vec::with_capacity(capacity * 8);
        for value in &prop_values[..capacity] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        if !bytes.is_empty() {
            user.copy_out(request.prop_values_ptr, &bytes)?;
        }
    } else if prop_capacity > MAX_CONNECTOR_PROPS {
        return Err(KernelError::InvalidArgument);
    }
    request.count_modes = info.mode_count;
    request.count_props = properties.len() as u32;
    request.count_encoders = info.encoder_count;
    request.encoder_id = info.encoder_id;
    request.connector_id = info.id;
    request.connector_type = connector_type_to_uapi(info.connector_type);
    request.connector_type_id = info.connector_type_id;
    request.connection = connection_to_uapi(info.connection);
    request.mm_width = info.mm_width;
    request.mm_height = info.mm_height;
    request.subpixel = info.subpixel;
    write_arg(user, arg, request)
}

pub fn create_dumb<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DumbBuffer>(user, arg)?;
    let dumb = file
        .create_dumb(NeutralDumbBuffer {
            height: request.height,
            width: request.width,
            bpp: request.bpp,
            flags: request.flags,
            handle: request.handle,
            pitch: request.pitch,
            size: request.size,
        })
        .map_err(kernel_error)?;
    request.height = dumb.height;
    request.width = dumb.width;
    request.bpp = dumb.bpp;
    request.flags = dumb.flags;
    request.handle = dumb.handle;
    request.pitch = dumb.pitch;
    request.size = dumb.size;
    write_arg(user, arg, request)
}

pub fn map_dumb<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeMapDumb>(user, arg)?;
    request.offset = file.map_dumb(request.handle).map_err(kernel_error)?;
    write_arg(user, arg, request)
}

pub fn destroy_dumb<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeDestroyDumb>(user, arg)?;
    file.destroy_dumb(request.handle).map_err(kernel_error)?;
    Ok(0)
}

pub fn add_fb2<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeFbCmd2>(user, arg)?;
    let format = format_from_uapi(request.pixel_format).ok_or(KernelError::InvalidArgument)?;
    let mut modifier = [FormatModifier::LINEAR; 4];
    for (slot, value) in modifier.iter_mut().zip(request.modifier.iter()) {
        *slot = modifier_from_uapi(*value);
    }
    let desc = FramebufferDesc2 {
        fb_id: request.fb_id,
        width: request.width,
        height: request.height,
        pixel_format: format,
        flags: framebuffer_flags_from_uapi(request.flags).ok_or(KernelError::InvalidArgument)?,
        handles: request.handles,
        pitches: request.pitches,
        offsets: request.offsets,
        modifier,
    };
    request.fb_id = file.add_fb2(desc).map_err(kernel_error)?;
    write_arg(user, arg, request)
}

pub fn get_fb2<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeFbCmd2>(user, arg)?;
    let fb = file.get_fb2(request.fb_id).map_err(kernel_error)?;
    let mut modifier = [0u64; 4];
    for (slot, value) in modifier.iter_mut().zip(fb.modifier.iter()) {
        *slot = modifier_to_uapi(*value);
    }
    request.fb_id = fb.fb_id;
    request.width = fb.width;
    request.height = fb.height;
    request.pixel_format = format_to_uapi(fb.pixel_format);
    request.flags = framebuffer_flags_to_uapi(fb.flags).ok_or(KernelError::InvalidArgument)?;
    request.handles = fb.handles;
    request.pitches = fb.pitches;
    request.offsets = fb.offsets;
    request.modifier = modifier;
    write_arg(user, arg, request)
}

pub fn add_fb<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeFbCmd>(user, arg)?;
    let fb = file
        .add_fb(FramebufferDesc {
            fb_id: request.fb_id,
            width: request.width,
            height: request.height,
            pitch: request.pitch,
            bpp: request.bpp,
            depth: request.depth,
            handle: request.handle,
        })
        .map_err(kernel_error)?;
    request.fb_id = fb;
    write_arg(user, arg, request)
}

pub fn get_fb<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeFbCmd>(user, arg)?;
    let fb = file.get_fb(request.fb_id).map_err(kernel_error)?;
    request.fb_id = fb.fb_id;
    request.width = fb.width;
    request.height = fb.height;
    request.pitch = fb.pitch;
    request.bpp = fb.bpp;
    request.depth = fb.depth;
    request.handle = fb.handle;
    write_arg(user, arg, request)
}

pub fn remove_fb<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let fb_id = read_arg::<U, u32>(user, arg)?;
    file.remove_fb(fb_id).map_err(kernel_error)?;
    Ok(0)
}

pub fn page_flip<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeCrtcPageFlip>(user, arg)?;
    if request.reserved != 0 {
        return Err(KernelError::InvalidArgument);
    }
    file.page_flip(PageFlip {
        crtc_id: request.crtc_id,
        fb_id: request.fb_id,
        flags: page_flip_flags_from_uapi(request.flags).ok_or(KernelError::InvalidArgument)?,
        user_data: request.user_data,
    })
    .map_err(kernel_error)?;
    Ok(0)
}

pub fn wait_vblank<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmWaitVblankRequest>(user, arg)?;
    let kind = if request.type_ & DRM_VBLANK_RELATIVE != 0 {
        VblankKind::Relative
    } else {
        VblankKind::Absolute
    };
    let flags = request.type_ & !DRM_VBLANK_RELATIVE;
    if flags & !DRM_VBLANK_EVENT != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let event = flags & DRM_VBLANK_EVENT != 0;
    let reply = file
        .wait_vblank(VblankRequest {
            kind,
            sequence: request.sequence,
            signal: request.signal,
            event,
        })
        .map_err(kernel_error)?;
    write_arg(
        user,
        arg,
        DrmWaitVblankReply {
            type_: request.type_,
            sequence: reply.sequence,
            tval_sec: reply.tval_sec,
            tval_usec: reply.tval_usec,
        },
    )
}

pub fn dirty_fb<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeFbDirtyCmd>(user, arg)?;
    if request.num_clips > DRM_MODE_FB_DIRTY_MAX_CLIPS {
        return Err(KernelError::InvalidArgument);
    }
    let mut clips = Vec::new();
    if request.num_clips > 0 {
        if request.clips_ptr == 0 {
            return Err(KernelError::Fault);
        }
        let bytes = (request.num_clips as usize)
            .checked_mul(core::mem::size_of::<DrmClipRect>())
            .ok_or(KernelError::InvalidArgument)?;
        let raw = read_bytes(user, request.clips_ptr, bytes)?;
        clips
            .try_reserve_exact(request.num_clips as usize)
            .map_err(|_| KernelError::NoMemory)?;
        for chunk in raw.as_chunks::<8>().0 {
            clips.push(ClipRect {
                x1: i16::from_le_bytes([chunk[0], chunk[1]]),
                y1: i16::from_le_bytes([chunk[2], chunk[3]]),
                x2: i16::from_le_bytes([chunk[4], chunk[5]]),
                y2: i16::from_le_bytes([chunk[6], chunk[7]]),
            });
        }
    }
    let flags = dirty_flags_from_uapi(request.flags).ok_or(KernelError::InvalidArgument)?;
    file.dirty_fb(request.fb_id, flags, &clips)
        .map_err(kernel_error)?;
    Ok(0)
}

pub fn get_plane_resources<U: UserCopy>(arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeGetPlaneRes>(user, arg)?;
    let ids = [PRIMARY_PLANE_ID, CURSOR_PLANE_ID];
    let capacity = request.count_planes as usize;
    copy_out_u32_array(user, request.plane_id_ptr, capacity, &ids)?;
    request.count_planes = ids.len() as u32;
    write_arg(user, arg, request)
}

pub fn get_plane<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeGetPlane>(user, arg)?;
    let info = file.plane_info(request.plane_id).map_err(kernel_error)?;
    let capacity = usize::try_from(request.count_format_types)
        .unwrap_or(PLANE_FORMATS.len())
        .min(MAX_PLANE_FORMATS);
    let formats: Vec<u32> = PLANE_FORMATS.iter().map(|f| format_to_uapi(*f)).collect();
    copy_out_u32_array(user, request.format_type_ptr, capacity, &formats)?;
    request.crtc_id = info.crtc_id;
    request.fb_id = info.fb_id;
    request.possible_crtcs = info.possible_crtcs;
    request.gamma_size = info.gamma_size;
    request.count_format_types = formats.len() as u32;
    write_arg(user, arg, request)
}

pub fn set_plane<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeSetPlane>(user, arg)?;
    file.set_plane(&PlaneRequest {
        plane_id: request.plane_id,
        crtc_id: request.crtc_id,
        fb_id: request.fb_id,
        flags: request.flags,
        crtc_x: request.crtc_x,
        crtc_y: request.crtc_y,
        crtc_w: request.crtc_w,
        crtc_h: request.crtc_h,
        src_x: request.src_x,
        src_y: request.src_y,
        src_h: request.src_h,
        src_w: request.src_w,
    })
    .map_err(kernel_error)?;
    Ok(0)
}

/// `MODE_CLOSEFB`: drop this file's framebuffer reference. The framebuffer
/// stays alive while scanout still uses it and is reclaimed afterwards.
pub fn close_fb<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeCloseFb>(user, arg)?;
    if request.pad != 0 {
        return Err(KernelError::InvalidArgument);
    }
    file.close_fb(request.fb_id).map_err(kernel_error)?;
    Ok(0)
}

/// `CRTC_QUEUE_SEQUENCE`: queue a sequence completion event (software flips
/// complete immediately, so the event is signaled at the current sequence).
pub fn crtc_queue_sequence<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmCrtcQueueSequence>(user, arg)?;
    let allowed = DRM_CRTC_SEQUENCE_RELATIVE | DRM_CRTC_SEQUENCE_NEXT_ON_MISS;
    if request.flags & !allowed != 0 {
        return Err(KernelError::InvalidArgument);
    }
    file.queue_sequence(&SequenceRequest {
        crtc_id: request.crtc_id,
        relative: request.flags & DRM_CRTC_SEQUENCE_RELATIVE != 0,
        next_on_miss: request.flags & DRM_CRTC_SEQUENCE_NEXT_ON_MISS != 0,
        sequence: request.sequence,
        user_data: request.user_data,
    })
    .map_err(kernel_error)?;
    Ok(0)
}

/// `CRTC_GET_SEQUENCE`: expose the CRTC active flag, vblank sequence and
/// monotonic timestamp in nanoseconds.
pub fn crtc_get_sequence<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmCrtcGetSequence>(user, arg)?;
    let (active, sequence, sequence_ns) =
        file.crtc_sequence(request.crtc_id).map_err(kernel_error)?;
    request.active = active;
    request.sequence = sequence;
    request.sequence_ns = sequence_ns;
    write_arg(user, arg, request)
}

/// `MODE_LIST_LESSEES`: leases are not issued, so the list is always empty.
pub fn list_lessees<U: UserCopy>(arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeListLessees>(user, arg)?;
    request.count_lessees = 0;
    write_arg(user, arg, request)
}

/// `MODE_CREATE_LEASE`: recognised but unsupported; Aquamarine treats
/// `EOPNOTSUPP` as a signal to reopen the primary node instead of leasing.
pub fn create_lease_unsupported<U: UserCopy>(arg: u64, user: &mut U) -> KernelResult<i64> {
    let _request = read_arg::<U, DrmModeCreateLease>(user, arg)?;
    Err(KernelError::OperationNotSupported)
}

/// `MODE_GET_LEASE`: no active lease can exist.
pub fn get_lease_unsupported<U: UserCopy>(arg: u64, user: &mut U) -> KernelResult<i64> {
    let _request = read_arg::<U, DrmModeGetLease>(user, arg)?;
    Err(KernelError::OperationNotSupported)
}

/// `MODE_REVOKE_LEASE`: no active lease can exist.
pub fn revoke_lease_unsupported<U: UserCopy>(arg: u64, user: &mut U) -> KernelResult<i64> {
    let _request = read_arg::<U, DrmModeRevokeLease>(user, arg)?;
    Err(KernelError::OperationNotSupported)
}
