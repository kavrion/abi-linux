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
    AbsInfo, InputDeviceOps, InputEventCodec, InputInfo, MT_SLOTS, TimestampClock, set_event_codec,
    set_ioctl_hook,
};

mod firmware;
mod hid;

#[cfg(test)]
mod tests;

/// Size of one Linux `input_event` on x86_64.
pub const INPUT_EVENT_BYTES: usize = 24;
/// Size of Linux `struct input_absinfo`.
pub const INPUT_ABSINFO_BYTES: usize = 24;
/// `EV_VERSION` reported by `EVIOCGVERSION`.
pub const EV_VERSION: i32 = 0x0001_0001;
/// Maximum FF effect payload bytes accepted by `EVIOCSFF`.
pub const FF_EFFECT_BYTES: usize = 48;
/// Maximum string/bitmap buffer processed by one ioctl request.
pub const STRING_IOCTL_MAX: usize = 256;
/// `EV_MAX` accepted by `EVIOCGBIT`.
pub const EV_MAX: u16 = 0x1f;
/// `CLOCK_REALTIME` selector for `EVIOCSCLOCKID`.
pub const CLOCK_REALTIME: i32 = 0;
/// `CLOCK_MONOTONIC` selector for `EVIOCSCLOCKID`.
pub const CLOCK_MONOTONIC: i32 = 1;
/// `_IOC_READ`.
const IOC_READ: u32 = 2;
/// `_IOC_WRITE`.
const IOC_WRITE: u32 = 1;
/// evdev ioctl type (`'E'`).
const EVDEV_IOC_TYPE: u8 = b'E';

/// Linux `EV_*` event type numbers.
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_MSC: u16 = 0x04;
pub const EV_SW: u16 = 0x05;
pub const EV_LED: u16 = 0x11;
pub const EV_SND: u16 = 0x12;
pub const EV_REP: u16 = 0x14;
pub const EV_FF: u16 = 0x15;

/// Encode `_IOC(dir, 'E', nr, size)` for x86_64 Linux.
pub const fn ev_ioc(dir: u32, nr: u8, size: usize) -> u32 {
    ((dir & 3) << 30)
        | ((EVDEV_IOC_TYPE as u32) << 8)
        | (nr as u32)
        | (((size as u32) & 0x3fff) << 16)
}

pub const EVIOCGVERSION: u32 = ev_ioc(IOC_READ, 0x01, 4);
pub const EVIOCGID: u32 = ev_ioc(IOC_READ, 0x02, 8);
pub const EVIOCGREP: u32 = ev_ioc(IOC_READ, 0x03, 8);
pub const EVIOCSREP: u32 = ev_ioc(IOC_WRITE, 0x03, 8);
pub const EVIOCGMTSLOTS: u32 = ev_ioc(IOC_READ, 0x0a, 8);
pub const EVIOCSFF: u32 = ev_ioc(IOC_WRITE, 0x80, FF_EFFECT_BYTES);
pub const EVIOCRMFF: u32 = ev_ioc(IOC_WRITE, 0x81, 4);
pub const EVIOCGEFFECTS: u32 = ev_ioc(IOC_READ, 0x84, 4);
pub const EVIOCGNAME_256: u32 = ev_ioc(IOC_READ, 0x06, 256);
pub const EVIOCGPHYS_256: u32 = ev_ioc(IOC_READ, 0x07, 256);
pub const EVIOCGUNIQ_256: u32 = ev_ioc(IOC_READ, 0x08, 256);
pub const EVIOCGPROP_32: u32 = ev_ioc(IOC_READ, 0x09, 32);
pub const EVIOCGKEY_96: u32 = ev_ioc(IOC_READ, 0x18, 96);
pub const EVIOCGLED_16: u32 = ev_ioc(IOC_READ, 0x19, 16);
pub const EVIOCGSND_16: u32 = ev_ioc(IOC_READ, 0x1a, 16);
pub const EVIOCGSW_16: u32 = ev_ioc(IOC_READ, 0x1b, 16);
pub const EVIOCGBIT_EV: u32 = ev_ioc(IOC_READ, 0x20, 4);
pub const EVIOCGBIT_KEY: u32 = ev_ioc(IOC_READ, 0x21, 96);
pub const EVIOCGBIT_REL: u32 = ev_ioc(IOC_READ, 0x22, 8);
pub const EVIOCGBIT_ABS: u32 = ev_ioc(IOC_READ, 0x23, 8);
pub const EVIOCGBIT_MSC: u32 = ev_ioc(IOC_READ, 0x24, 4);
pub const EVIOCGBIT_SW: u32 = ev_ioc(IOC_READ, 0x25, 4);
pub const EVIOCGBIT_LED: u32 = ev_ioc(IOC_READ, 0x31, 8);
pub const EVIOCGBIT_SND: u32 = ev_ioc(IOC_READ, 0x32, 4);
pub const EVIOCGABS_X: u32 = ev_ioc(IOC_READ, 0x40, 24);
pub const EVIOCSABS_X: u32 = ev_ioc(IOC_WRITE, 0xc0, 24);
pub const EVIOCGRAB: u32 = ev_ioc(IOC_WRITE, 0x90, 4);
/// Linux has no separate ungrab request: `EVIOCGRAB` with a zero argument.
pub const EVIOCUNGRAB: u32 = EVIOCGRAB;
pub const EVIOCSCLOCKID: u32 = ev_ioc(IOC_WRITE, 0xa0, 4);

/// x86_64 Linux `struct input_event` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputEventUapi {
    pub sec: i64,
    pub usec: i64,
    pub type_: u16,
    pub code: u16,
    pub value: i32,
}

/// x86_64 Linux `struct input_absinfo` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputAbsInfoUapi {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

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
    out[0..8].copy_from_slice(&seconds.to_le_bytes());
    out[8..16].copy_from_slice(&event.usec.to_le_bytes());
    out[16..18].copy_from_slice(&event_type_from_kind(event.kind).to_le_bytes());
    out[18..20].copy_from_slice(&event.code.to_le_bytes());
    out[20..24].copy_from_slice(&event.value.to_le_bytes());
    true
}

/// Decode one Linux `input_event` record into a neutral event.
pub fn decode_event(data: &[u8]) -> Option<InputEvent> {
    if data.len() < INPUT_EVENT_BYTES {
        return None;
    }
    let type_ = u16::from_le_bytes([data[16], data[17]]);
    let code = u16::from_le_bytes([data[18], data[19]]);
    let value = i32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    Some(InputEvent::raw(type_, code, value))
}

fn event_codec() -> InputEventCodec {
    InputEventCodec {
        record_size: INPUT_EVENT_BYTES,
        encode: encode_event,
        decode: decode_event,
    }
}

/// Install the Linux event codec and evdev ioctl hook in the service layer.
pub(crate) fn install_hooks() {
    set_event_codec(event_codec());
    set_ioctl_hook(dispatch_ioctl);
    firmware::install_linux_firmware_paths();
}

fn encode_abs(info: AbsInfo) -> InputAbsInfoUapi {
    InputAbsInfoUapi {
        value: info.value,
        minimum: info.minimum,
        maximum: info.maximum,
        fuzz: info.fuzz,
        flat: info.flat,
        resolution: info.resolution,
    }
}

fn decode_abs(info: InputAbsInfoUapi) -> AbsInfo {
    AbsInfo {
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
    let target = crate::kernel_services::user_mem::user_slice_mut(arg, data.len())
        .ok_or(KernelError::Fault)?;
    target.copy_from_slice(data);
    Ok(0)
}

fn require_dir(dir: u32, expected: u32) -> KernelResult<()> {
    if dir != expected {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

fn copy_string(source: &[u8], dir: u32, size: usize, arg: u64) -> KernelResult<i64> {
    require_dir(dir, IOC_READ)?;
    if size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let len = size.min(STRING_IOCTL_MAX);
    let mut buffer = vec![0u8; len];
    let copy = source.len().min(len.saturating_sub(1));
    buffer[..copy].copy_from_slice(&source[..copy]);
    write_bytes(arg, &buffer)
}

fn copy_bitmap(
    source: &[u8],
    source_len: usize,
    dir: u32,
    size: usize,
    arg: u64,
) -> KernelResult<i64> {
    require_dir(dir, IOC_READ)?;
    if size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let max_len = source.len();
    let len = size.min(max_len);
    let mut buffer = vec![0u8; len];
    let copy = source_len.min(source.len()).min(len);
    buffer[..copy].copy_from_slice(&source[..copy]);
    write_bytes(arg, &buffer)
}

fn zero_bitmap(dir: u32, size: usize, arg: u64) -> KernelResult<i64> {
    require_dir(dir, IOC_READ)?;
    if size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let len = size.min(96);
    let buffer = vec![0u8; len];
    write_bytes(arg, &buffer)
}

fn encode_id(ids: &crate::kernel_services::drivers::virtio_input::VirtioInputDevIds) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&ids.bustype.to_le_bytes());
    out[2..4].copy_from_slice(&ids.vendor.to_le_bytes());
    out[4..6].copy_from_slice(&ids.product.to_le_bytes());
    out[6..8].copy_from_slice(&ids.version.to_le_bytes());
    out
}

fn info_string(source: &[u8], len: usize) -> Vec<u8> {
    let copy = len.min(source.len());
    source[..copy].to_vec()
}

fn bitmap_for(info: &InputInfo, event_type: u16) -> Option<(&[u8], usize)> {
    let kind = kind_from_event_type(event_type)?;
    match kind {
        EventType::Key | EventType::Button => info.bitmap_for_kind(EventType::Key),
        other => info.bitmap_for_kind(other),
    }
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
            if size != 8 {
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
            bytes.copy_from_slice(source);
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
            bytes.copy_from_slice(source);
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
            let source = info_string(&info.name, info.name_len);
            copy_string(&source, dir, size, arg)
        }
        0x07 => {
            let info = device.info()?;
            let source = info_string(&info.phys, info.phys_len);
            copy_string(&source, dir, size, arg)
        }
        0x08 => {
            let info = device.info()?;
            let source = info_string(&info.uniq, info.uniq_len);
            copy_string(&source, dir, size, arg)
        }
        0x09 => {
            let info = device.info()?;
            copy_bitmap(&info.prop_bits, info.prop_bits_len, dir, size, arg)
        }
        0x18 => {
            let source = device.key_state()?;
            copy_bitmap(&source, source.len(), dir, size, arg)
        }
        0x19 => {
            let source = device.led_state()?;
            copy_bitmap(&source, source.len(), dir, size, arg)
        }
        0x1a => {
            let source = device.snd_state()?;
            copy_bitmap(&source, source.len(), dir, size, arg)
        }
        0x1b => {
            let source = device.sw_state()?;
            copy_bitmap(&source, source.len(), dir, size, arg)
        }
        0x20..=0x3f => {
            let event_type = u16::from(nr - 0x20);
            require_dir(dir, IOC_READ)?;
            if event_type > EV_MAX {
                return Err(KernelError::InvalidArgument);
            }
            let info = device.info()?;
            match bitmap_for(&info, event_type) {
                Some((bits, len)) => {
                    let copy_len = len.min(bits.len());
                    copy_bitmap(&bits[..copy_len], copy_len, dir, size, arg)
                }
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
            if size != INPUT_ABSINFO_BYTES || axis >= crate::kernel_services::input::ABS_CNT {
                return Err(KernelError::InvalidArgument);
            }
            let source = crate::kernel_services::user_mem::user_slice(arg, INPUT_ABSINFO_BYTES)
                .ok_or(KernelError::Fault)?;
            let mut bytes = [0u8; INPUT_ABSINFO_BYTES];
            bytes.copy_from_slice(source);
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
