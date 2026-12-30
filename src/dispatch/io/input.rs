#![allow(dead_code)]
//! Linux evdev uAPI translation over the neutral input service.
//!
//! This module owns the Linux `input_event` / `input_absinfo` layouts, the
//! `EVIOC*` request encodings and the ioctl parser. The service layer only
//! sees typed [`InputDeviceOps`] calls; user pointers are validated through
//! the shared user-memory copy helpers and errors are returned as neutral
//! [`KernelError`] values (the syscall helper converts them to `-errno`).

use alloc::vec;
use alloc::vec::Vec;

use crate::kernel_services::gfx_api::input::{EventType, InputEvent};
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::input::{
    AxisInfo, InputDeviceInfo, InputDeviceOps, InputEventCodec, TimestampClock, set_event_codec,
    set_ioctl_hook,
};

mod firmware;
mod hid;

#[cfg(test)]
mod tests;

mod uapi;
pub(crate) use uapi::*;

/// Translate a neutral event kind to the Linux `EV_*` type number.
fn event_type_from_kind(kind: EventType) -> u16 {
    match kind {
        EventType::Syn => EV_SYN,
        EventType::Key | EventType::Button => EV_KEY,
        EventType::Rel => EV_REL,
        EventType::Abs => EV_ABS,
        EventType::Msc => EV_MSC,
        EventType::Sw => EV_SW,
        EventType::Led => EV_LED,
        EventType::Snd => EV_SND,
        EventType::Rep => EV_REP,
        EventType::Ff => EV_FF,
        EventType::Other(value) => value,
    }
}

/// Translate a Linux `EV_*` type number to a neutral event kind.
fn kind_from_event_type(event_type: u16) -> Option<EventType> {
    match event_type {
        EV_SYN => Some(EventType::Syn),
        EV_KEY => Some(EventType::Key),
        EV_REL => Some(EventType::Rel),
        EV_ABS => Some(EventType::Abs),
        EV_MSC => Some(EventType::Msc),
        EV_SW => Some(EventType::Sw),
        EV_LED => Some(EventType::Led),
        EV_SND => Some(EventType::Snd),
        EV_REP => Some(EventType::Rep),
        EV_FF => Some(EventType::Ff),
        _ => None,
    }
}

/// Translate a neutral event code to the Linux code space at the ABI boundary.
fn event_code_to_linux(kind: EventType, code: u16) -> u16 {
    match kind {
        EventType::Key | EventType::Button => hid::neutral_key_to_linux(code),
        _ => code,
    }
}

/// Translate a Linux event code to the neutral hardware code space.
fn event_code_from_linux(event_type: u16, code: u16) -> u16 {
    if event_type == EV_KEY {
        hid::linux_key_to_neutral(code)
    } else {
        code
    }
}

/// Encode one neutral event into the Linux `input_event` layout.
pub fn encode_event(event: &InputEvent, clock: TimestampClock, out: &mut [u8]) -> bool {
    if out.len() < INPUT_EVENT_BYTES {
        return false;
    }
    let seconds = match clock {
        TimestampClock::Monotonic => event.sec,
        TimestampClock::Realtime => event
            .sec
            .saturating_add(kernel_core::time::realtime_epoch()),
    };
    let code = event_code_to_linux(event.kind, event.code);
    out[0..8].copy_from_slice(&seconds.to_le_bytes());
    out[8..16].copy_from_slice(&event.usec.to_le_bytes());
    out[16..18].copy_from_slice(&event_type_from_kind(event.kind).to_le_bytes());
    out[18..20].copy_from_slice(&code.to_le_bytes());
    out[20..24].copy_from_slice(&event.value.to_le_bytes());
    true
}

/// Decode one Linux `input_event` record into a neutral event.
pub fn decode_event(data: &[u8]) -> Option<InputEvent> {
    if data.len() < INPUT_EVENT_BYTES {
        return None;
    }
    let type_ = u16::from_le_bytes([data[16], data[17]]);
    let raw_code = u16::from_le_bytes([data[18], data[19]]);
    let value = i32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let code = event_code_from_linux(type_, raw_code);
    Some(InputEvent::raw(type_, code, value))
}

fn event_codec() -> InputEventCodec {
    InputEventCodec {
        record_size: INPUT_EVENT_BYTES,
        encode: encode_event,
        decode: decode_event,
    }
}

/// Install the Linux input node numbers and firmware path policy.
pub(crate) fn install_device_policy() {
    crate::kernel_services::input::set_node_numbers(
        crate::linux_views::uapi::INPUT_MAJOR,
        crate::linux_views::uapi::INPUT_MINOR_BASE,
    );
    firmware::install_linux_firmware_paths();
}

/// Install the Linux event codec and evdev ioctl hook in the service layer.
pub(crate) fn install_hooks() {
    install_device_policy();
    set_event_codec(event_codec());
    set_ioctl_hook(dispatch_ioctl);
}

fn encode_abs(info: AxisInfo) -> InputAbsInfoUapi {
    InputAbsInfoUapi {
        value: info.value,
        minimum: info.minimum,
        maximum: info.maximum,
        fuzz: info.fuzz,
        flat: info.flat,
        resolution: info.resolution,
    }
}

fn decode_abs(info: InputAbsInfoUapi) -> AxisInfo {
    AxisInfo {
        value: info.value,
        minimum: info.minimum,
        maximum: info.maximum,
        fuzz: info.fuzz,
        flat: info.flat,
        resolution: info.resolution,
    }
}

fn read_i32(arg: u64) -> KernelResult<i32> {
    crate::kernel_services::user_mem::read_user::<i32>(arg)
}

fn write_user_value<T: Copy>(arg: u64, value: T) -> KernelResult<i64> {
    crate::kernel_services::user_mem::write_user(arg, value).map(|()| 0)
}

fn write_bytes(arg: u64, data: &[u8]) -> KernelResult<i64> {
    if data.is_empty() {
        return Ok(0);
    }
    let mut target = crate::kernel_services::user_mem::user_slice_mut(arg, data.len())
        .ok_or(KernelError::Fault)?;
    target.copy_from_slice(data);
    target.commit()?;
    Ok(0)
}

fn require_dir(dir: u32, expected: u32) -> KernelResult<()> {
    if dir != expected {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

fn copy_string(
    source: &[u8],
    max_bytes: usize,
    dir: u32,
    size: usize,
    arg: u64,
) -> KernelResult<i64> {
    require_dir(dir, IOC_READ)?;
    if size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let len = size.min(STRING_IOCTL_MAX);
    let mut buffer = vec![0u8; len];
    let available = source.len().min(max_bytes.saturating_sub(1));
    let copy = available.min(len.saturating_sub(1));
    buffer[..copy].copy_from_slice(&source[..copy]);
    write_bytes(arg, &buffer)
}

/// Pack a dynamically-sized neutral bitmap into a zero-padded Linux uAPI
/// bitmap, truncating at the Linux type limit and request size.
fn copy_linux_bitmap(
    source: &[u8],
    linux_max_bytes: usize,
    dir: u32,
    size: usize,
    arg: u64,
) -> KernelResult<i64> {
    require_dir(dir, IOC_READ)?;
    if size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let len = size.min(linux_max_bytes);
    let mut buffer = vec![0u8; len];
    let copy = source.len().min(len);
    buffer[..copy].copy_from_slice(&source[..copy]);
    write_bytes(arg, &buffer)
}

/// Pack a neutral key/button bitmap into the Linux key bitmap, translating
/// each advertised neutral code at the ABI boundary and truncating to
/// `KEY_MAX` and the request size.
fn copy_key_bitmap(source: &[u8], dir: u32, size: usize, arg: u64) -> KernelResult<i64> {
    require_dir(dir, IOC_READ)?;
    if size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let len = size.min(KEY_BITS_BYTES);
    let mut buffer = vec![0u8; len];
    for (byte_index, byte) in source.iter().enumerate() {
        if *byte == 0 {
            continue;
        }
        for bit in 0u16..8 {
            if *byte & (1 << bit) == 0 {
                continue;
            }
            let Some(neutral) = byte_index
                .checked_mul(8)
                .and_then(|base| base.checked_add(usize::from(bit)))
                .and_then(|code| u16::try_from(code).ok())
            else {
                continue;
            };
            let linux = hid::neutral_key_to_linux(neutral);
            if linux > KEY_MAX {
                continue;
            }
            let index = usize::from(linux / 8);
            if let Some(target) = buffer.get_mut(index) {
                *target |= 1 << (linux % 8);
            }
        }
    }
    write_bytes(arg, &buffer)
}

fn zero_bitmap(dir: u32, size: usize, arg: u64) -> KernelResult<i64> {
    require_dir(dir, IOC_READ)?;
    if size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let len = size.min(KEY_BITS_BYTES);
    let buffer = vec![0u8; len];
    write_bytes(arg, &buffer)
}

fn encode_id(
    ids: &crate::kernel_services::drivers::virtio_input::VirtioInputDevIds,
) -> [u8; INPUT_ID_BYTES] {
    let mut out = [0u8; INPUT_ID_BYTES];
    out[0..2].copy_from_slice(&ids.bustype.to_le_bytes());
    out[2..4].copy_from_slice(&ids.vendor.to_le_bytes());
    out[4..6].copy_from_slice(&ids.product.to_le_bytes());
    out[6..8].copy_from_slice(&ids.version.to_le_bytes());
    out
}

fn linux_bitmap_bytes(kind: EventType) -> usize {
    match kind {
        EventType::Syn => EVENT_BITS_BYTES,
        EventType::Key | EventType::Button => KEY_BITS_BYTES,
        EventType::Rel => REL_BITS_BYTES,
        EventType::Abs => ABS_BITS_BYTES,
        EventType::Msc => MSC_BITS_BYTES,
        EventType::Sw => SW_BITS_BYTES,
        EventType::Led => LED_BITS_BYTES,
        EventType::Snd => SND_BITS_BYTES,
        EventType::Ff => FF_BITS_BYTES,
        _ => 0,
    }
}

fn bitmap_for(info: &InputDeviceInfo, event_type: u16) -> Option<(&[u8], usize)> {
    let kind = kind_from_event_type(event_type)?;
    let bytes = match kind {
        EventType::Key | EventType::Button => info.bitmap_for_kind(EventType::Key)?,
        other => info.bitmap_for_kind(other)?,
    };
    let max_bytes = linux_bitmap_bytes(kind);
    if max_bytes == 0 {
        return None;
    }
    Some((bytes, max_bytes))
}

/// Dispatch one evdev ioctl against a neutral input device.
pub(crate) fn dispatch_ioctl(
    device: &dyn InputDeviceOps,
    request: u32,
    arg: u64,
) -> KernelResult<i64> {
    let ioc_type = ((request >> 8) & 0xff) as u8;
    if ioc_type != EVDEV_IOC_TYPE {
        return Err(KernelError::NotATerminal);
    }
    // Flush any pending hardware events before reporting state.
    let _ = crate::kernel_services::input::poll();
    let dir = (request >> 30) & 3;
    let nr = (request & 0xff) as u8;
    let size = ((request >> 16) & 0x3fff) as usize;

    match nr {
        0x01 => {
            require_dir(dir, IOC_READ)?;
            if size != 4 {
                return Err(KernelError::InvalidArgument);
            }
            write_user_value(arg, EV_VERSION)
        }
        0x02 => {
            require_dir(dir, IOC_READ)?;
            if size != INPUT_ID_BYTES {
                return Err(KernelError::InvalidArgument);
            }
            let info = device.info()?;
            write_bytes(arg, &encode_id(&info.ids))
        }
        0x03 if dir == IOC_READ => {
            if size != 8 {
                return Err(KernelError::InvalidArgument);
            }
            let (delay, period) = device.repeat()?;
            let mut bytes = [0u8; 8];
            bytes[..4].copy_from_slice(&delay.to_le_bytes());
            bytes[4..8].copy_from_slice(&period.to_le_bytes());
            write_bytes(arg, &bytes)
        }
        0x03 if dir == IOC_WRITE => {
            if size != 8 {
                return Err(KernelError::InvalidArgument);
            }
            let mut bytes = [0u8; 8];
            let source =
                crate::kernel_services::user_mem::user_slice(arg, 8).ok_or(KernelError::Fault)?;
            bytes.copy_from_slice(source.as_slice());
            let delay = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let period = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            if period == 0 {
                return Err(KernelError::InvalidArgument);
            }
            device.set_repeat(delay, period)?;
            Ok(0)
        }
        0x0a => {
            require_dir(dir, IOC_READ)?;
            if size < 8 || !size.is_multiple_of(4) {
                return Err(KernelError::InvalidArgument);
            }
            let code_raw = read_i32(arg)?;
            let Ok(code) = u16::try_from(code_raw) else {
                return Err(KernelError::InvalidArgument);
            };
            let slots = size / 4 - 1;
            let mut values = Vec::with_capacity(slots.min(MT_SLOTS));
            for slot in 0..slots.min(MT_SLOTS) {
                values.push(device.multitouch_value(code, slot)?);
            }
            if slots > 0 && values.is_empty() {
                let _ = device.multitouch_value(code, 0)?;
            }
            let mut bytes = vec![0u8; size];
            bytes[..4].copy_from_slice(&code_raw.to_le_bytes());
            for (slot, value) in values.iter().enumerate() {
                let offset = 4 + slot * 4;
                bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            write_bytes(arg, &bytes)
        }
        0x80 => {
            require_dir(dir, IOC_WRITE)?;
            if size != FF_EFFECT_BYTES {
                return Err(KernelError::InvalidArgument);
            }
            let source = crate::kernel_services::user_mem::user_slice(arg, FF_EFFECT_BYTES)
                .ok_or(KernelError::Fault)?;
            let mut bytes = [0u8; FF_EFFECT_BYTES];
            bytes.copy_from_slice(source.as_slice());
            let id = i16::from_le_bytes([bytes[2], bytes[3]]);
            let slot = if id < 0 {
                device.force_feedback_upload(None, &bytes)?
            } else {
                device.force_feedback_upload(Some(u32::from(id as u16)), &bytes)?
            };
            let assigned = i16::try_from(slot).map_err(|_| KernelError::InvalidArgument)?;
            bytes[2..4].copy_from_slice(&assigned.to_le_bytes());
            write_bytes(arg, &bytes)
        }
        0x81 => {
            require_dir(dir, IOC_WRITE)?;
            if size != 4 {
                return Err(KernelError::InvalidArgument);
            }
            let id = read_i32(arg)?;
            if id >= 0 {
                device.force_feedback_erase(id as u32)?;
            } else {
                let _ = device.force_feedback_capacity()?;
            }
            Ok(0)
        }
        0x84 => {
            require_dir(dir, IOC_READ)?;
            if size != 4 {
                return Err(KernelError::InvalidArgument);
            }
            let count = i32::try_from(device.force_feedback_capacity()?)
                .map_err(|_| KernelError::Overflow)?;
            write_user_value(arg, count)
        }
        0x06 => {
            let info = device.info()?;
            copy_string(info.name.as_bytes(), NAME_MAX_BYTES, dir, size, arg)
        }
        0x07 => {
            let info = device.info()?;
            copy_string(info.phys.as_bytes(), PHYS_MAX_BYTES, dir, size, arg)
        }
        0x08 => {
            let info = device.info()?;
            copy_string(info.uniq.as_bytes(), UNIQ_MAX_BYTES, dir, size, arg)
        }
        0x09 => {
            let info = device.info()?;
            copy_linux_bitmap(info.prop_bits.as_bytes(), PROP_BITS_BYTES, dir, size, arg)
        }
        0x18 => {
            let source = device.key_state()?;
            copy_key_bitmap(source.as_bytes(), dir, size, arg)
        }
        0x19 => {
            let source = device.led_state()?;
            copy_linux_bitmap(source.as_bytes(), LED_BITS_BYTES, dir, size, arg)
        }
        0x1a => {
            let source = device.snd_state()?;
            copy_linux_bitmap(source.as_bytes(), SND_BITS_BYTES, dir, size, arg)
        }
        0x1b => {
            let source = device.sw_state()?;
            copy_linux_bitmap(source.as_bytes(), SW_BITS_BYTES, dir, size, arg)
        }
        0x20..=0x3f => {
            let event_type = u16::from(nr - 0x20);
            require_dir(dir, IOC_READ)?;
            if event_type > EV_MAX {
                return Err(KernelError::InvalidArgument);
            }
            let info = device.info()?;
            match bitmap_for(&info, event_type) {
                Some((bits, _)) if event_type == EV_KEY => copy_key_bitmap(bits, dir, size, arg),
                Some((bits, max_bytes)) => copy_linux_bitmap(bits, max_bytes, dir, size, arg),
                None => zero_bitmap(dir, size, arg),
            }
        }
        0x40..=0x7f => {
            let axis = usize::from(nr - 0x40);
            require_dir(dir, IOC_READ)?;
            if size != INPUT_ABSINFO_BYTES {
                return Err(KernelError::InvalidArgument);
            }
            let info = device.abs_info(axis)?;
            let encoded = encode_abs(info);
            let mut bytes = [0u8; INPUT_ABSINFO_BYTES];
            bytes[0..4].copy_from_slice(&encoded.value.to_le_bytes());
            bytes[4..8].copy_from_slice(&encoded.minimum.to_le_bytes());
            bytes[8..12].copy_from_slice(&encoded.maximum.to_le_bytes());
            bytes[12..16].copy_from_slice(&encoded.fuzz.to_le_bytes());
            bytes[16..20].copy_from_slice(&encoded.flat.to_le_bytes());
            bytes[20..24].copy_from_slice(&encoded.resolution.to_le_bytes());
            write_bytes(arg, &bytes)
        }
        0xc0..=0xff => {
            let axis = usize::from(nr - 0xc0);
            require_dir(dir, IOC_WRITE)?;
            if size != INPUT_ABSINFO_BYTES || axis >= ABS_CNT {
                return Err(KernelError::InvalidArgument);
            }
            let source = crate::kernel_services::user_mem::user_slice(arg, INPUT_ABSINFO_BYTES)
                .ok_or(KernelError::Fault)?;
            let mut bytes = [0u8; INPUT_ABSINFO_BYTES];
            bytes.copy_from_slice(source.as_slice());
            let field = |index: usize| {
                i32::from_le_bytes([
                    bytes[index * 4],
                    bytes[index * 4 + 1],
                    bytes[index * 4 + 2],
                    bytes[index * 4 + 3],
                ])
            };
            let incoming = decode_abs(InputAbsInfoUapi {
                value: field(0),
                minimum: field(1),
                maximum: field(2),
                fuzz: field(3),
                flat: field(4),
                resolution: field(5),
            });
            device.set_abs_info(axis, incoming)?;
            Ok(0)
        }
        0x90 => {
            require_dir(dir, IOC_WRITE)?;
            if size != 4 {
                return Err(KernelError::InvalidArgument);
            }
            if arg != 0 {
                device.grab()?;
            } else {
                device.ungrab()?;
            }
            Ok(0)
        }
        0xa0 => {
            require_dir(dir, IOC_WRITE)?;
            if size != 4 {
                return Err(KernelError::InvalidArgument);
            }
            let requested = read_i32(arg)?;
            let clock = match requested {
                CLOCK_REALTIME => TimestampClock::Realtime,
                CLOCK_MONOTONIC => TimestampClock::Monotonic,
                _ => return Err(KernelError::InvalidArgument),
            };
            device.set_clock(clock)?;
            Ok(0)
        }
        _ => Err(KernelError::NotATerminal),
    }
}
