//! Linux HID usage -> evdev translation tables (compatibility personality).
//!
//! The neutral drivers decode HID reports into `kernel_gfx::input` kinds and
//! codes. This module keeps the Linux userspace contract: the legacy
//! `hid_keyboard` table and the HID consumer/pointer/axis mappings that are
//! only relevant when exporting Linux `input_event` records.

use super::{EV_ABS, EV_KEY, EV_REL};

/// Linux `BTN_LEFT` (mouse button 1).
pub const BTN_LEFT: u16 = 0x110;
/// Linux `BTN_TOUCH`.
pub const BTN_TOUCH: u16 = 0x14a;
/// Linux `REL_X`.
pub const REL_X: u16 = 0;
/// Linux `REL_Y`.
pub const REL_Y: u16 = 1;
/// Linux `REL_WHEEL`.
pub const REL_WHEEL: u16 = 8;
/// Linux `ABS_X`.
pub const ABS_X: u16 = 0;
/// Linux `ABS_Y`.
pub const ABS_Y: u16 = 1;
/// Linux `ABS_HAT0X`.
pub const ABS_HAT0X: u16 = 0x10;
/// Linux `ABS_HAT0Y`.
pub const ABS_HAT0Y: u16 = 0x11;
/// Linux `KEY_PLAYPAUSE`.
pub const KEY_PLAYPAUSE: u16 = 164;
/// Linux `KEY_NEXTSONG`.
pub const KEY_NEXTSONG: u16 = 163;
/// Linux `KEY_PREVIOUSSONG`.
pub const KEY_PREVIOUSSONG: u16 = 165;
/// Linux `KEY_VOLUMEUP`.
pub const KEY_VOLUMEUP: u16 = 115;
/// Linux `KEY_VOLUMEDOWN`.
pub const KEY_VOLUMEDOWN: u16 = 114;
/// Linux `KEY_MUTE`.
pub const KEY_MUTE: u16 = 113;

/// Linux `hid_keyboard` usage -> evdev key code table.
///
/// Index zero is `KEY_RESERVED`; indices 4..=0x77 cover the boot keyboard,
/// 0xe0..=0xe7 the modifiers. Unknown usages map to `None`.
pub const HID_KEYBOARD: [u16; 256] = [
    0, 0, 0, 0, 30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, //
    50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44, 2, 3, //
    4, 5, 6, 7, 8, 9, 10, 11, 28, 1, 14, 15, 57, 12, 13, 26, //
    27, 43, 43, 39, 40, 41, 51, 52, 53, 58, 59, 60, 61, 62, 63, 64, //
    65, 66, 67, 68, 87, 88, 99, 70, 119, 110, 102, 104, 111, 107, 109, 106, //
    105, 108, 103, 69, 98, 55, 74, 78, 96, 79, 80, 81, 75, 76, 77, 71, //
    72, 73, 82, 83, 86, 127, 116, 117, 183, 184, 185, 186, 187, 188, 189, 190, //
    191, 192, 193, 194, 134, 138, 130, 132, 128, 129, 131, 137, 133, 135, 136, 113, //
    115, 114, 0, 0, 0, 121, 0, 89, 93, 124, 92, 94, 95, 0, 0, 0, //
    122, 123, 90, 91, 85, 0, 0, 0, 0, 0, 0, 0, 111, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 179, 180, 0, 0, 0, 0, 0, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 111, 0, 0, 0, 0, 0, 0, 0, //
    29, 42, 56, 125, 97, 54, 100, 126, 164, 166, 165, 163, 161, 115, 114, 113, //
    150, 158, 159, 128, 136, 177, 178, 176, 142, 152, 173, 140, 0, 0, 0, 0, //
];

/// Translate one HID keyboard usage to its Linux evdev key code.
pub const fn keyboard_keycode(usage: u8) -> Option<u16> {
    let code = HID_KEYBOARD[usage as usize];
    if code == 0 { None } else { Some(code) }
}

/// Translate a neutral key code into the Linux evdev key code.
///
/// The neutral hardware code space currently shares Linux key numbering; this
/// single translation point keeps the personality contract explicit if the
/// neutral table ever diverges.
pub const fn neutral_key_to_linux(code: u16) -> u16 {
    code
}

/// Decode one HID usage to a Linux evdev `(type, code)` pair.
pub fn usage_to_evdev(usage_page: u16, usage: u16, relative: bool) -> Option<(u16, u16)> {
    match usage_page {
        0x07 => keyboard_keycode(usage as u8).map(|code| (EV_KEY, code)),
        0x09 => match usage {
            0 => None,
            1..=15 => Some((EV_KEY, BTN_LEFT + (usage - 1))),
            _ => None,
        },
        0x01 => match usage {
            0x30 => Some((
                if relative { EV_REL } else { EV_ABS },
                if relative { REL_X } else { ABS_X },
            )),
            0x31 => Some((
                if relative { EV_REL } else { EV_ABS },
                if relative { REL_Y } else { ABS_Y },
            )),
            0x38 => Some((EV_REL, REL_WHEEL)),
            0x39 => Some((EV_ABS, ABS_HAT0X)),
            _ => None,
        },
        0x0c => match usage {
            0x00cd => Some((EV_KEY, KEY_PLAYPAUSE)),
            0x00b5 => Some((EV_KEY, KEY_NEXTSONG)),
            0x00b6 => Some((EV_KEY, KEY_PREVIOUSSONG)),
            0x00e9 => Some((EV_KEY, KEY_VOLUMEUP)),
            0x00ea => Some((EV_KEY, KEY_VOLUMEDOWN)),
            0x00e2 => Some((EV_KEY, KEY_MUTE)),
            _ => None,
        },
        0x0d => match usage {
            0x42 => Some((EV_KEY, BTN_TOUCH)),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::io::input::{EventType, event_type_from_kind};

    #[test]
    fn linux_hid_keyboard_table_matches_neutral_driver_table() {
        use crate::kernel_services::drivers::input as neutral;
        for usage in 0u16..=255 {
            let usage_byte = usage as u8;
            let expected = neutral::hid_usage_to_keycode(usage_byte).map(neutral_key_to_linux);
            assert_eq!(
                keyboard_keycode(usage_byte),
                expected,
                "HID usage {usage:#04x}"
            );
        }
        assert_eq!(keyboard_keycode(4), Some(30));
        assert_eq!(keyboard_keycode(0x27), Some(11));
        assert_eq!(keyboard_keycode(0x28), Some(28));
        assert_eq!(keyboard_keycode(0xe0), Some(29));
        assert_eq!(keyboard_keycode(0xe7), Some(126));
        assert_eq!(keyboard_keycode(0), None);
    }

    #[test]
    fn linux_hid_usage_translation_matches_neutral_decoder() {
        use crate::kernel_services::drivers::usb::hid::{HidUsage, decode_hid_usage};
        let cases = [
            (0x07u16, 4u16, false),
            (0x07, 0xe7, false),
            (0x09, 1, false),
            (0x01, 0x30, true),
            (0x01, 0x31, false),
            (0x01, 0x38, true),
            (0x01, 0x39, false),
            (0x0c, 0xcd, false),
            (0x0d, 0x42, false),
        ];
        for (page, usage, relative) in cases {
            let neutral = decode_hid_usage(HidUsage::new(page, usage), relative);
            let linux = usage_to_evdev(page, usage, relative);
            match (neutral, linux) {
                (Some((kind, code)), Some((ty, lcode))) => {
                    assert_eq!(
                        event_type_from_kind(kind),
                        ty,
                        "page {page:#x} usage {usage:#x}"
                    );
                    let expected = if kind == EventType::Key {
                        neutral_key_to_linux(code)
                    } else {
                        code
                    };
                    assert_eq!(lcode, expected, "page {page:#x} usage {usage:#x}");
                }
                (None, None) => {}
                (neutral, linux) => panic!(
                    "page {page:#x} usage {usage:#x} mismatch: neutral={neutral:?} linux={linux:?}"
                ),
            }
        }
        assert_eq!(usage_to_evdev(0x0c, 0xcd, false), Some((EV_KEY, 164)));
        assert_eq!(usage_to_evdev(0x0d, 0x42, false), Some((EV_KEY, 0x14a)));
    }
}
