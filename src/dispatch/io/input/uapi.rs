//! Linux x86_64 evdev ioctl numbers and wire structures.

/// Size of one Linux `input_event` on x86_64.
pub const INPUT_EVENT_BYTES: usize = 24;
/// Size of Linux `struct input_id`.
pub const INPUT_ID_BYTES: usize = 8;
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
/// Linux `KEY_MAX`.
pub const KEY_MAX: u16 = 0x2ff;
/// Linux `ABS_MAX`.
pub const ABS_MAX: u16 = 0x3f;
/// Linux `ABS_CNT`.
pub const ABS_CNT: usize = ABS_MAX as usize + 1;
/// Linux `EV_CNT`-based event-type bitmap bytes (`BITS_TO_LONGS(0x20) * 8`).
pub const EVENT_BITS_BYTES: usize = 8;
/// Linux key/button capability bitmap bytes (`KEY_CNT = 0x300`).
pub const KEY_BITS_BYTES: usize = 96;
/// Linux relative-axis bitmap bytes (`REL_CNT = 0x10`).
pub const REL_BITS_BYTES: usize = 8;
/// Linux absolute-axis bitmap bytes (`ABS_CNT = 0x40`).
pub const ABS_BITS_BYTES: usize = 8;
/// Linux misc bitmap bytes (`MSC_CNT = 0x08`).
pub const MSC_BITS_BYTES: usize = 8;
/// Linux switch bitmap bytes (`SW_CNT` word-rounded).
pub const SW_BITS_BYTES: usize = 8;
/// Linux LED bitmap bytes (`LED_CNT = 0x10`).
pub const LED_BITS_BYTES: usize = 8;
/// Linux sound bitmap bytes (`SND_CNT = 0x08`).
pub const SND_BITS_BYTES: usize = 8;
/// Linux force-feedback bitmap bytes (`FF_CNT = 0x80`).
pub const FF_BITS_BYTES: usize = 16;
/// Linux input property bitmap bytes (`INPUT_PROP_CNT = 0x20`).
pub const PROP_BITS_BYTES: usize = 8;
/// Linux input device name buffer bytes.
pub const NAME_MAX_BYTES: usize = 128;
/// Linux input device physical-location buffer bytes.
pub const PHYS_MAX_BYTES: usize = 64;
/// Linux input device unique-id buffer bytes.
pub const UNIQ_MAX_BYTES: usize = 64;
/// Linux evdev multitouch slot cap used by `EVIOCGMTSLOTS` responses.
pub const MT_SLOTS: usize = 10;
/// Linux `ABS_MT_FIRST`.
pub const MT_FIRST: u16 = 0x2f;
/// Linux `ABS_MT_LAST`.
pub const MT_LAST: u16 = 0x3d;
/// `CLOCK_REALTIME` selector for `EVIOCSCLOCKID`.
pub const CLOCK_REALTIME: i32 = 0;
/// `CLOCK_MONOTONIC` selector for `EVIOCSCLOCKID`.
pub const CLOCK_MONOTONIC: i32 = 1;
/// `_IOC_READ`.
pub const IOC_READ: u32 = 2;
/// `_IOC_WRITE`.
pub const IOC_WRITE: u32 = 1;
/// evdev ioctl type (`'E'`).
pub const EVDEV_IOC_TYPE: u8 = b'E';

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
