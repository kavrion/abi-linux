//! Linux HID usage -> evdev translation tables (compatibility personality).
//!
//! The neutral drivers decode HID reports into `kernel_gfx::input` kinds and
//! codes. This module keeps the Linux userspace contract: the legacy
//! `hid_keyboard` table and the HID consumer/pointer/axis mappings that are
//! only relevant when exporting Linux `input_event` records.

use super::{EV_ABS, EV_KEY, EV_REL};
use crate::kernel_services::drivers::input::extra_key;
use crate::kernel_services::gfx_api::input::{button, key};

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
/// The source of truth is the neutral driver table accessed through
/// `kernel_services::drivers::input::hid_usage_to_keycode`; this derived
/// constant applies the explicit [`neutral_key_to_linux`] translation at the
/// compatibility boundary. Index zero is `KEY_RESERVED`, indices 4..=0x77
/// cover the boot keyboard and 0xe0..=0xe7 the modifiers.
const fn build_hid_keyboard() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut usage = 0usize;
    while usage < 256 {
        table[usage] =
            match crate::kernel_services::drivers::input::hid_usage_to_keycode(usage as u8) {
                Some(code) => neutral_key_to_linux(code),
                None => 0,
            };
        usage += 1;
    }
    table
}

pub const HID_KEYBOARD: [u16; 256] = build_hid_keyboard();

/// Translate one HID keyboard usage to its Linux evdev key code.
pub const fn keyboard_keycode(usage: u8) -> Option<u16> {
    let code = HID_KEYBOARD[usage as usize];
    if code == 0 { None } else { Some(code) }
}

/// Explicit neutral KNA-1 key/button code -> Linux evdev code table.
///
/// Every key/button constant owned by `kernel_gfx::input` and the driver
/// `extra_key` codes is listed explicitly. Codes outside this modelled table
/// are preserved unchanged: the neutral hardware contract states that
/// unmodelled hardware protocol codes keep their numeric value.
#[rustfmt::skip]
const KEY_TRANSLATION: [(u16, u16); 106] = [
    (key::ESC, 1), (key::DIGIT_1, 2),
    (key::DIGIT_9, 10), (key::DIGIT_0, 11),
    (key::MINUS, 12), (key::EQUAL, 13),
    (key::BACKSPACE, 14), (key::TAB, 15),
    (key::Q, 16), (key::W, 17),
    (key::E, 18), (key::R, 19),
    (key::T, 20), (key::Y, 21),
    (key::U, 22), (key::I, 23),
    (key::O, 24), (key::P, 25),
    (key::LEFT_BRACKET, 26), (key::RIGHT_BRACKET, 27),
    (key::ENTER, 28), (key::CTRL_LEFT, 29),
    (key::A, 30), (key::S, 31),
    (key::D, 32), (key::F, 33),
    (key::G, 34), (key::H, 35),
    (key::J, 36), (key::K, 37),
    (key::L, 38), (key::SEMICOLON, 39),
    (key::APOSTROPHE, 40), (key::GRAVE, 41),
    (key::SHIFT_LEFT, 42), (key::BACKSLASH, 43),
    (key::Z, 44), (key::X, 45),
    (key::C, 46), (key::V, 47),
    (key::B, 48), (key::N, 49),
    (key::M, 50), (key::COMMA, 51),
    (key::DOT, 52), (key::SLASH, 53),
    (key::SHIFT_RIGHT, 54), (key::KP_MULTIPLY, 55),
    (key::ALT_LEFT, 56), (key::SPACE, 57),
    (key::CAPS_LOCK, 58), (key::F1, 59),
    (key::F2, 60), (key::F3, 61),
    (key::F4, 62), (key::F5, 63),
    (key::F6, 64), (key::F7, 65),
    (key::F8, 66), (key::F9, 67),
    (key::F10, 68), (key::NUM_LOCK, 69),
    (key::SCROLL_LOCK, 70), (key::KP_7, 71),
    (key::KP_8, 72), (key::KP_9, 73),
    (key::KP_MINUS, 74), (key::KP_4, 75),
    (key::KP_5, 76), (key::KP_6, 77),
    (key::KP_PLUS, 78), (key::KP_1, 79),
    (key::KP_2, 80), (key::KP_3, 81),
    (key::KP_0, 82), (key::KP_DOT, 83),
    (key::F11, 87), (key::F12, 88),
    (key::KP_ENTER, 96), (key::CTRL_RIGHT, 97),
    (key::KP_SLASH, 98), (key::ALT_RIGHT, 100),
    (key::HOME, 102), (key::UP, 103),
    (key::PAGE_UP, 104), (key::LEFT, 105),
    (key::RIGHT, 106), (key::END, 107),
    (key::DOWN, 108), (key::PAGE_DOWN, 109),
    (key::INSERT, 110), (key::DELETE, 111),
    (key::KEYBOARD_LAST, 0x7f), (button::LEFT, 0x110),
    (button::RIGHT, 0x111), (button::MIDDLE, 0x112),
    (button::TOUCH, 0x14a), (extra_key::META_LEFT, 125),
    (extra_key::META_RIGHT, 126), (extra_key::PAUSE, 119),
    (extra_key::MUTE, 113), (extra_key::VOLUME_DOWN, 114),
    (extra_key::VOLUME_UP, 115), (extra_key::NEXT_TRACK, 163),
    (extra_key::PLAY_PAUSE, 164), (extra_key::PREVIOUS_TRACK, 165),
];

/// Translate a neutral key/button code into the Linux evdev code.
///
/// Modelled codes are translated through [`KEY_TRANSLATION`]; unmodelled
/// hardware codes pass through unchanged as documented by the neutral
/// hardware code-space contract.
pub const fn neutral_key_to_linux(code: u16) -> u16 {
    let mut index = 0usize;
    while index < KEY_TRANSLATION.len() {
        if KEY_TRANSLATION[index].0 == code {
            return KEY_TRANSLATION[index].1;
        }
        index += 1;
    }
    code
}

/// Translate a Linux evdev key/button code into the neutral hardware code.
///
/// This is the explicit reverse boundary of [`neutral_key_to_linux`];
/// unmodelled hardware codes pass through unchanged.
pub const fn linux_key_to_neutral(code: u16) -> u16 {
    let mut index = 0usize;
    while index < KEY_TRANSLATION.len() {
        if KEY_TRANSLATION[index].1 == code {
            return KEY_TRANSLATION[index].0;
        }
        index += 1;
    }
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

    #[test]
    fn neutral_and_linux_key_translation_is_explicit_and_exhaustive() {
        use crate::kernel_services::gfx_api::input::{button, key};
        assert_eq!(neutral_key_to_linux(key::ESC), 1);
        assert_eq!(neutral_key_to_linux(key::ENTER), 28);
        assert_eq!(neutral_key_to_linux(key::A), 30);
        assert_eq!(neutral_key_to_linux(key::F12), 88);
        assert_eq!(neutral_key_to_linux(key::UP), 103);
        assert_eq!(neutral_key_to_linux(key::DELETE), 111);
        assert_eq!(neutral_key_to_linux(button::LEFT), 0x110);
        assert_eq!(neutral_key_to_linux(button::RIGHT), 0x111);
        assert_eq!(neutral_key_to_linux(button::MIDDLE), 0x112);
        assert_eq!(neutral_key_to_linux(button::TOUCH), 0x14a);
        assert_eq!(linux_key_to_neutral(30), key::A);
        assert_eq!(linux_key_to_neutral(0x14a), button::TOUCH);

        // Every modelled table entry roundtrips in both directions.
        for &(neutral, linux) in KEY_TRANSLATION.iter() {
            assert_eq!(neutral_key_to_linux(neutral), linux);
            assert_eq!(linux_key_to_neutral(linux), neutral);
        }
        // Both key and button ranges roundtrip for all protocol codes.
        for code in 0u16..=0x2ff {
            assert_eq!(linux_key_to_neutral(neutral_key_to_linux(code)), code);
            assert_eq!(neutral_key_to_linux(linux_key_to_neutral(code)), code);
        }
        // Unknown / unmodelled codes are preserved.
        for code in [0x300u16, 0x7fff, 0xffff] {
            assert_eq!(neutral_key_to_linux(code), code);
            assert_eq!(linux_key_to_neutral(code), code);
        }
        assert_eq!(HID_KEYBOARD[4], 30);
        assert_eq!(HID_KEYBOARD[0], 0);
        assert_eq!(HID_KEYBOARD[0xe0], 29);
        assert_eq!(HID_KEYBOARD[0xe7], 126);
    }

    #[test]
    fn event_type_translation_covers_all_discriminants_and_unknowns() {
        use crate::dispatch::io::input::{
            EV_ABS, EV_FF, EV_KEY, EV_LED, EV_MSC, EV_REL, EV_REP, EV_SND, EV_SW, EV_SYN,
            EventType, event_type_from_kind, kind_from_event_type,
        };
        let cases = [
            (EventType::Syn, EV_SYN, Some(EventType::Syn)),
            (EventType::Key, EV_KEY, Some(EventType::Key)),
            (EventType::Button, EV_KEY, Some(EventType::Key)),
            (EventType::Rel, EV_REL, Some(EventType::Rel)),
            (EventType::Abs, EV_ABS, Some(EventType::Abs)),
            (EventType::Msc, EV_MSC, Some(EventType::Msc)),
            (EventType::Sw, EV_SW, Some(EventType::Sw)),
            (EventType::Led, EV_LED, Some(EventType::Led)),
            (EventType::Snd, EV_SND, Some(EventType::Snd)),
            (EventType::Rep, EV_REP, Some(EventType::Rep)),
            (EventType::Ff, EV_FF, Some(EventType::Ff)),
        ];
        for (kind, raw, decoded) in cases {
            assert_eq!(event_type_from_kind(kind), raw, "{kind:?}");
            assert_eq!(kind_from_event_type(raw), decoded, "raw {raw:#x}");
        }
        assert_eq!(event_type_from_kind(EventType::Other(0x42)), 0x42);
        assert_eq!(kind_from_event_type(0x42), None);
        assert_eq!(kind_from_event_type(EV_ABS), Some(EventType::Abs));
    }
}
