//! Linux input-class inventory (`/sys/class/input/eventN`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::kernel_services::fs::sysfs::input_devices_snapshot;
pub use crate::kernel_services::fs::sysfs::{
    INPUT_ABS_COUNT, INPUT_KEY_WORDS, InputAbsInfo, InputDeviceInfo,
};

use super::catalog::{Device, DeviceKind};

/// Linux input major.
pub(super) const INPUT_MAJOR: u32 = 13;
/// Minor of `event0`; device `slot` uses `INPUT_MINOR_BASE + slot`.
pub(super) const INPUT_MINOR_BASE: u32 = 64;
/// Maximum evdev nodes published under `/sys/class/input`.
pub(super) const MAX_INPUT_DEVICES: usize = 32;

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
    const KEYBOARD_KEY_BITS: [u64; INPUT_KEY_WORDS] = [
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    const POINTER_KEY_BITS: [u64; INPUT_KEY_WORDS] = [0, 0, 0, 0, 0x001f_0000, 0, 0, 0, 0, 0, 0, 0];
    let zero_abs = [InputAbsInfo::default(); INPUT_ABS_COUNT];
    alloc::vec![
        InputDeviceInfo {
            name: String::from("Kavrion input"),
            phys: String::from("virtio-input/0"),
            uniq: String::new(),
            bustype: 0x0006,
            vendor: 0x0627,
            product: 0x0001,
            version: 0x0001,
            ev_bits: 0x0002_0013,
            key_bits: KEYBOARD_KEY_BITS,
            rel_bits: 0,
            abs_bits: 0,
            msc_bits: 0,
            sw_bits: 0,
            led_bits: 0,
            snd_bits: 0,
            ff_bits: 0,
            prop_bits: 0,
            abs_info: zero_abs,
        },
        InputDeviceInfo {
            name: String::from("Kavrion pointer"),
            phys: String::from("virtio-input/1"),
            uniq: String::new(),
            bustype: 0x0006,
            vendor: 0x0627,
            product: 0x0002,
            version: 0x0001,
            ev_bits: 0x0000_0007,
            key_bits: POINTER_KEY_BITS,
            rel_bits: 0x0000_0103,
            abs_bits: 0,
            msc_bits: 0,
            sw_bits: 0,
            led_bits: 0,
            snd_bits: 0,
            ff_bits: 0,
            prop_bits: 0x0000_0001,
            abs_info: zero_abs,
        },
    ]
}
