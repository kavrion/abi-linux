//! Linux input-class inventory (`/sys/class/input/eventN`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::kernel_services::fs::sysfs::input_devices_snapshot;
pub use crate::kernel_services::fs::sysfs::{InputAbsInfo, InputBitmap, InputDeviceInfo};

use super::catalog::{Device, DeviceKind};

/// Linux input major.
pub(super) const INPUT_MAJOR: u32 = 13;
/// Minor of `event0`; device `slot` uses `INPUT_MINOR_BASE + slot`.
pub(super) const INPUT_MINOR_BASE: u32 = 64;
/// Maximum evdev nodes published under `/sys/class/input`.
pub(super) const MAX_INPUT_DEVICES: usize = 32;
/// Linux sysfs key capability bitmap width in 64-bit words (`KEY_CNT = 0x300`).
pub(super) const KEY_BITMAP_WORDS: usize = 12;
/// Linux sysfs force-feedback capability bitmap width in 64-bit words
/// (`FF_CNT = 0x80`).
pub(super) const FF_BITMAP_WORDS: usize = 2;
/// Linux absolute-axis metadata count (`ABS_CNT`).
pub(super) const ABS_AXIS_COUNT: usize = 64;

/// Devices published by the input class, sorted as `event0`, `event1`, ... .
pub(super) fn devices() -> Vec<Device> {
    let infos = input_devices_snapshot().unwrap_or_else(lab_devices);
    infos
        .into_iter()
        .take(MAX_INPUT_DEVICES)
        .enumerate()
        .map(|(slot, info)| {
            let minor = INPUT_MINOR_BASE.saturating_add(slot as u32);
            Device {
                name: format!("event{slot}"),
                kind: DeviceKind::Input {
                    major: INPUT_MAJOR,
                    minor,
                    devname: format!("input/event{slot}"),
                    info: Arc::new(info),
                },
            }
        })
        .collect()
}

fn lab_devices() -> Vec<InputDeviceInfo> {
    let zero_abs = alloc::vec![InputAbsInfo::default(); ABS_AXIS_COUNT];
    alloc::vec![
        InputDeviceInfo {
            name: String::from("Kavrion input"),
            phys: String::from("virtio-input/0"),
            uniq: String::new(),
            bustype: 0x0006,
            vendor: 0x0627,
            product: 0x0001,
            version: 0x0001,
            ev_bits: InputBitmap::from_words(alloc::vec![0x0002_0013]),
            key_bits: InputBitmap::from_words(alloc::vec![
                0xffff_ffff_ffff_fffe,
                0xffff_ffff_ffff_ffff,
            ]),
            rel_bits: InputBitmap::new(),
            abs_bits: InputBitmap::new(),
            msc_bits: InputBitmap::new(),
            sw_bits: InputBitmap::new(),
            led_bits: InputBitmap::new(),
            snd_bits: InputBitmap::new(),
            ff_bits: InputBitmap::new(),
            prop_bits: InputBitmap::new(),
            abs_info: zero_abs.clone(),
        },
        InputDeviceInfo {
            name: String::from("Kavrion pointer"),
            phys: String::from("virtio-input/1"),
            uniq: String::new(),
            bustype: 0x0006,
            vendor: 0x0627,
            product: 0x0002,
            version: 0x0001,
            ev_bits: InputBitmap::from_words(alloc::vec![0x0000_0007]),
            key_bits: InputBitmap::from_words(alloc::vec![0, 0, 0, 0, 0x001f_0000]),
            rel_bits: InputBitmap::from_words(alloc::vec![0x0000_0103]),
            abs_bits: InputBitmap::new(),
            msc_bits: InputBitmap::new(),
            sw_bits: InputBitmap::new(),
            led_bits: InputBitmap::new(),
            snd_bits: InputBitmap::new(),
            ff_bits: InputBitmap::new(),
            prop_bits: InputBitmap::from_words(alloc::vec![0x0000_0001]),
            abs_info: zero_abs,
        },
    ]
}
