//! Conformance tests for Linux evdev uAPI structs and ioctl translation.

use alloc::vec;
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};

use crate::kernel_services::gfx_api::input::{EventType, InputEvent};
use kernel_core::{KernelError, KernelResult};

use super::*;
use crate::kernel_services::drivers::virtio_input::VirtioInputDevIds;
use crate::kernel_services::fs::char::CharDevice;
use crate::kernel_services::input::{
    AxisInfo, CapabilityBitmap, InputDeviceInfo, InputDeviceOps, TimestampClock,
};

const PAGE_ADDR: usize = 0x005B_0000;

fn scratch_page() -> u64 {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};
    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
    }
    static PAGE: AtomicUsize = AtomicUsize::new(0);
    let mapped = PAGE.load(Ordering::Relaxed);
    if mapped != 0 {
        return mapped as u64;
    }
    // SAFETY: test-only fixed anonymous mapping inside USER_BASE..USER_LIMIT.
    let ptr = unsafe {
        mmap(
            PAGE_ADDR as *mut c_void,
            0x1000,
            1 | 2,
            0x02 | 0x20 | 0x10_0000,
            -1,
            0,
        )
    };
    assert_eq!(ptr as usize, PAGE_ADDR);
    PAGE.store(ptr as usize, Ordering::Relaxed);
    ptr as u64
}

fn write_bytes(page: u64, offset: usize, bytes: &[u8]) {
    assert!(offset + bytes.len() <= 0x1000);
    // SAFETY: the test mapped PAGE_ADDR and stays within the page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (page + offset as u64) as *mut u8,
            bytes.len(),
        );
    }
}

fn read_bytes(page: u64, offset: usize, len: usize) -> Vec<u8> {
    assert!(offset + len <= 0x1000);
    let mut out = vec![0u8; len];
    // SAFETY: the test mapped PAGE_ADDR and stays within the page.
    unsafe {
        core::ptr::copy_nonoverlapping((page + offset as u64) as *const u8, out.as_mut_ptr(), len);
    }
    out
}

fn write_i32(page: u64, offset: usize, value: i32) {
    write_bytes(page, offset, &value.to_le_bytes());
}

fn read_i32(page: u64, offset: usize) -> i32 {
    i32::from_le_bytes(read_bytes(page, offset, 4).try_into().unwrap())
}

struct TestInput {
    state: kernel_core::sync::SpinLock<TestState>,
}

struct TestState {
    info: InputDeviceInfo,
    key: CapabilityBitmap,
    led: CapabilityBitmap,
    snd: CapabilityBitmap,
    sw: CapabilityBitmap,
    delay: u32,
    period: u32,
    clock: TimestampClock,
    grab: bool,
    mt: [[i32; 16]; MT_SLOTS],
    ff: [Option<Vec<u8>>; 4],
}

impl TestInput {
    fn disabled() -> Self {
        Self {
            state: kernel_core::sync::SpinLock::new(TestState {
                info: InputDeviceInfo::new(),
                key: CapabilityBitmap::new(),
                led: CapabilityBitmap::new(),
                snd: CapabilityBitmap::new(),
                sw: CapabilityBitmap::new(),
                delay: 250,
                period: 33,
                clock: TimestampClock::Monotonic,
                grab: false,
                mt: [[0; 16]; MT_SLOTS],
                ff: [const { None }; 4],
            }),
        }
    }

    fn rich() -> Self {
        let mut info = InputDeviceInfo::new();
        info.set_name(b"Test Kbd");
        info.set_phys(b"virtio-input/0");
        info.set_uniq(b"SER123");
        info.ids = VirtioInputDevIds {
            bustype: 0x0003,
            vendor: 0x0627,
            product: 0x0001,
            version: 0x0002,
        };
        info.prop_bits.set(0);
        info.key_bits.set(30);
        info.rel_bits.set(0);
        info.rel_bits.set(1);
        info.rel_bits.set(2);
        info.abs_bits.set(0);
        info.abs_bits.set(1);
        info.msc_bits.set(0);
        info.sw_bits.set(0);
        info.led_bits.set(0);
        info.led_bits.set(1);
        info.snd_bits.set(0);
        info.abs_info[0] = AxisInfo {
            value: 100,
            minimum: 0,
            maximum: 1000,
            fuzz: 1,
            flat: 2,
            resolution: 3,
        };
        info.abs_info[1] = AxisInfo {
            value: 250,
            minimum: 0,
            maximum: 500,
            fuzz: 0,
            flat: 0,
            resolution: 4,
        };
        info.rebuild_ev_bits();
        let mut state = TestState {
            info,
            key: CapabilityBitmap::new(),
            led: CapabilityBitmap::new(),
            snd: CapabilityBitmap::new(),
            sw: CapabilityBitmap::new(),
            delay: 250,
            period: 33,
            clock: TimestampClock::Monotonic,
            grab: false,
            mt: [[0; 16]; MT_SLOTS],
            ff: [const { None }; 4],
        };
        state.key.set(30);
        state.led.set(0);
        state.sw.set(0);
        state.sw.set(1);
        Self {
            state: kernel_core::sync::SpinLock::new(state),
        }
    }
}

impl InputDeviceOps for TestInput {
    fn info(&self) -> KernelResult<InputDeviceInfo> {
        Ok(self.state.lock().info.clone())
    }
    fn clock(&self) -> TimestampClock {
        self.state.lock().clock
    }
    fn set_clock(&self, clock: TimestampClock) -> KernelResult<()> {
        self.state.lock().clock = clock;
        Ok(())
    }
    fn key_state(&self) -> KernelResult<CapabilityBitmap> {
        Ok(self.state.lock().key.clone())
    }
    fn led_state(&self) -> KernelResult<CapabilityBitmap> {
        Ok(self.state.lock().led.clone())
    }
    fn snd_state(&self) -> KernelResult<CapabilityBitmap> {
        Ok(self.state.lock().snd.clone())
    }
    fn sw_state(&self) -> KernelResult<CapabilityBitmap> {
        Ok(self.state.lock().sw.clone())
    }
    fn abs_info(&self, axis: usize) -> KernelResult<AxisInfo> {
        let state = self.state.lock();
        if axis < ABS_CNT && state.info.supports_abs(axis) {
            state
                .info
                .abs_info
                .get(axis)
                .copied()
                .ok_or(KernelError::InvalidArgument)
        } else {
            Err(KernelError::InvalidArgument)
        }
    }
    fn set_abs_info(&self, axis: usize, info: AxisInfo) -> KernelResult<()> {
        let mut state = self.state.lock();
        if axis >= ABS_CNT || !state.info.supports_abs(axis) {
            return Err(KernelError::InvalidArgument);
        }
        let Some(current) = state.info.abs_info.get_mut(axis) else {
            return Err(KernelError::InvalidArgument);
        };
        let value = current.value;
        *current = AxisInfo { value, ..info };
        Ok(())
    }
    fn repeat(&self) -> KernelResult<(u32, u32)> {
        let state = self.state.lock();
        Ok((state.delay, state.period))
    }
    fn set_repeat(&self, delay_ms: u32, period_ms: u32) -> KernelResult<()> {
        if period_ms == 0 {
            return Err(KernelError::InvalidArgument);
        }
        let mut state = self.state.lock();
        state.delay = delay_ms;
        state.period = period_ms;
        Ok(())
    }
    fn multitouch_value(&self, code: u16, slot: usize) -> KernelResult<i32> {
        if !(MT_FIRST..=MT_LAST).contains(&code) {
            return Err(KernelError::InvalidArgument);
        }
        if slot >= MT_SLOTS {
            return Ok(0);
        }
        let state = self.state.lock();
        if code == MT_FIRST {
            return Ok(slot as i32);
        }
        Ok(state.mt[slot][usize::from(code - MT_FIRST)])
    }
    fn grab(&self) -> KernelResult<()> {
        let mut state = self.state.lock();
        if state.grab {
            return Err(KernelError::Busy);
        }
        state.grab = true;
        Ok(())
    }
    fn ungrab(&self) -> KernelResult<()> {
        let mut state = self.state.lock();
        if !state.grab {
            return Err(KernelError::InvalidArgument);
        }
        state.grab = false;
        Ok(())
    }
    fn force_feedback_capacity(&self) -> KernelResult<usize> {
        let state = self.state.lock();
        if state.info.supports_kind(EventType::Ff) {
            Ok(4)
        } else {
            Ok(0)
        }
    }
    fn force_feedback_upload(&self, id: Option<u32>, payload: &[u8]) -> KernelResult<u32> {
        let mut state = self.state.lock();
        if !state.info.supports_kind(EventType::Ff) {
            return Err(KernelError::InvalidArgument);
        }
        let slot = match id {
            Some(id) if (id as usize) < 4 => id as usize,
            Some(_) => return Err(KernelError::InvalidArgument),
            None => state
                .ff
                .iter()
                .position(|entry| entry.is_none())
                .ok_or(KernelError::NoSpaceLeft)?,
        };
        state.ff[slot] = Some(payload.to_vec());
        Ok(slot as u32)
    }
    fn force_feedback_erase(&self, id: u32) -> KernelResult<()> {
        let mut state = self.state.lock();
        if (id as usize) < 4 {
            state.ff[id as usize] = None;
        }
        Ok(())
    }
}

fn call(device: &dyn InputDeviceOps, request: u32, arg: u64) -> KernelResult<i64> {
    dispatch_ioctl(device, request, arg)
}

fn ioc(dir: u32, nr: u8, size: usize) -> u32 {
    ((dir & 3) << 30) | ((b'E' as u32) << 8) | u32::from(nr) | (((size as u32) & 0x3fff) << 16)
}

#[test]
fn input_event_and_absinfo_layouts_match_x86_64_linux() {
    assert_eq!(size_of::<InputEventUapi>(), INPUT_EVENT_BYTES);
    assert_eq!(offset_of!(InputEventUapi, sec), 0);
    assert_eq!(offset_of!(InputEventUapi, usec), 8);
    assert_eq!(offset_of!(InputEventUapi, type_), 16);
    assert_eq!(offset_of!(InputEventUapi, code), 18);
    assert_eq!(offset_of!(InputEventUapi, value), 20);
    assert_eq!(size_of::<InputAbsInfoUapi>(), INPUT_ABSINFO_BYTES);
    assert_eq!(offset_of!(InputAbsInfoUapi, value), 0);
    assert_eq!(offset_of!(InputAbsInfoUapi, minimum), 4);
    assert_eq!(offset_of!(InputAbsInfoUapi, maximum), 8);
    assert_eq!(offset_of!(InputAbsInfoUapi, fuzz), 12);
    assert_eq!(offset_of!(InputAbsInfoUapi, flat), 16);
    assert_eq!(offset_of!(InputAbsInfoUapi, resolution), 20);
}

#[test]
fn evdev_ioctl_numbers_match_x86_64_headers() {
    assert_eq!(EVIOCGVERSION, 0x8004_4501);
    assert_eq!(EVIOCGID, 0x8008_4502);
    assert_eq!(EVIOCGNAME_256, 0x8100_4506);
    assert_eq!(EVIOCGBIT_EV, 0x8004_4520);
    assert_eq!(EVIOCGBIT_KEY, 0x8060_4521);
    assert_eq!(EVIOCGKEY_96, 0x8060_4518);
    assert_eq!(EVIOCGABS_X, 0x8018_4540);
    assert_eq!(EVIOCSFF, 0x4030_4580);
    assert_eq!(EV_VERSION, 0x0001_0001);
    assert_eq!(INPUT_EVENT_BYTES, 24);
    assert_eq!(INPUT_ID_BYTES, 8);
    assert_eq!(KEY_MAX, 0x2ff);
    assert_eq!(ABS_CNT, 64);
    assert_eq!(KEY_BITS_BYTES, 96);
    assert_eq!(EVENT_BITS_BYTES, 8);
    assert_eq!(NAME_MAX_BYTES, 128);
    assert_eq!(PHYS_MAX_BYTES, 64);
    assert_eq!(UNIQ_MAX_BYTES, 64);
}

#[test]
fn encode_and_decode_match_the_linux_input_event_layout() {
    let event = InputEvent::new(EventType::Key, 30, -2).stamped(9, 500);
    let mut bytes = [0u8; INPUT_EVENT_BYTES];
    assert!(encode_event(&event, TimestampClock::Monotonic, &mut bytes));
    assert_eq!(i64::from_le_bytes(bytes[0..8].try_into().unwrap()), 9);
    assert_eq!(i64::from_le_bytes(bytes[8..16].try_into().unwrap()), 500);
    assert_eq!(bytes[16..18], 1u16.to_le_bytes());
    assert_eq!(bytes[18..20], 30u16.to_le_bytes());
    assert_eq!(bytes[20..24], (-2i32).to_le_bytes());
    assert_eq!(
        decode_event(&bytes),
        Some(InputEvent::new(EventType::Key, 30, -2))
    );

    let mut realtime = [0u8; INPUT_EVENT_BYTES];
    assert!(encode_event(
        &event,
        TimestampClock::Realtime,
        &mut realtime
    ));
    let expected = 9i64.saturating_add(kernel_core::time::realtime_epoch());
    assert_eq!(
        i64::from_le_bytes(realtime[0..8].try_into().unwrap()),
        expected
    );
    let button = InputEvent::new(
        EventType::Button,
        crate::kernel_services::gfx_api::input::button::LEFT,
        1,
    );
    let mut bytes = [0u8; INPUT_EVENT_BYTES];
    assert!(encode_event(&button, TimestampClock::Monotonic, &mut bytes));
    assert_eq!(u16::from_le_bytes([bytes[16], bytes[17]]), EV_KEY);
    assert_eq!(decode_event(&bytes[..23]), None);
    for (kind, raw) in [
        (EventType::Syn, EV_SYN),
        (EventType::Key, EV_KEY),
        (EventType::Button, EV_KEY),
        (EventType::Rel, EV_REL),
        (EventType::Abs, EV_ABS),
        (EventType::Msc, EV_MSC),
        (EventType::Sw, EV_SW),
        (EventType::Led, EV_LED),
        (EventType::Snd, EV_SND),
        (EventType::Rep, EV_REP),
        (EventType::Ff, EV_FF),
    ] {
        assert_eq!(event_type_from_kind(kind), raw);
    }
    for (raw, kind) in [
        (EV_SYN, EventType::Syn),
        (EV_KEY, EventType::Key),
        (EV_REL, EventType::Rel),
        (EV_ABS, EventType::Abs),
        (EV_MSC, EventType::Msc),
        (EV_SW, EventType::Sw),
        (EV_LED, EventType::Led),
        (EV_SND, EventType::Snd),
        (EV_REP, EventType::Rep),
        (EV_FF, EventType::Ff),
    ] {
        assert_eq!(kind_from_event_type(raw), Some(kind));
    }
}

#[test]
fn version_id_name_phys_uniq_and_props_roundtrip() {
    let page = scratch_page();
    let device = TestInput::rich();
    assert_eq!(call(&device, EVIOCGVERSION, page), Ok(0));
    assert_eq!(read_i32(page, 0), EV_VERSION);

    assert_eq!(call(&device, EVIOCGID, page), Ok(0));
    let id = read_bytes(page, 0, 8);
    assert_eq!(&id[0..2], &0x0003u16.to_le_bytes());
    assert_eq!(&id[2..4], &0x0627u16.to_le_bytes());
    assert_eq!(&id[4..6], &0x0001u16.to_le_bytes());
    assert_eq!(&id[6..8], &0x0002u16.to_le_bytes());

    assert_eq!(call(&device, EVIOCGNAME_256, page), Ok(0));
    assert_eq!(&read_bytes(page, 0, 10), b"Test Kbd\0\0");
    assert!(read_bytes(page, 10, 32).iter().all(|byte| *byte == 0));
    assert_eq!(call(&device, EVIOCGPHYS_256, page), Ok(0));
    assert_eq!(&read_bytes(page, 0, 16), b"virtio-input/0\0\0");
    assert_eq!(call(&device, EVIOCGUNIQ_256, page), Ok(0));
    assert_eq!(&read_bytes(page, 0, 7), b"SER123\0");
    assert_eq!(call(&device, EVIOCGPROP_32, page), Ok(0));
    assert_eq!(read_bytes(page, 0, 8), vec![0x01, 0, 0, 0, 0, 0, 0, 0]);

    assert_eq!(call(&device, ioc(2, 0x06, 8), page), Ok(0));
    assert_eq!(read_bytes(page, 0, 8), b"Test Kb\0");
    assert_eq!(
        call(&device, ioc(2, 0x06, 0), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        call(&device, ioc(1, 0x06, 256), page),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn neutral_bitmaps_pack_to_linux_limits_and_request_size() {
    let page = scratch_page();
    let device = TestInput::rich();
    write_bytes(page, 0, &[0xff; 96]);
    assert_eq!(call(&device, EVIOCGBIT_KEY, page), Ok(0));
    let key = read_bytes(page, 0, KEY_BITS_BYTES);
    assert_eq!(key[3] & 0x40, 0x40);
    assert!(key[4..].iter().all(|byte| *byte == 0));

    write_bytes(page, 0, &[0xff; 32]);
    assert_eq!(call(&device, EVIOCGBIT_REL, page), Ok(0));
    let rel = read_bytes(page, 0, 8);
    assert_eq!(rel[0], 0x07);
    assert!(rel[1..].iter().all(|byte| *byte == 0));

    write_bytes(page, 0, &[0xff; 32]);
    assert_eq!(call(&device, ioc(2, 0x22, 32), page), Ok(0));
    assert_eq!(read_bytes(page, 0, 8), vec![0x07, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(read_bytes(page, 8, 24), vec![0xff; 24]);

    {
        let mut state = device.state.lock();
        state.info.rel_bits.set(64);
        state.info.key_bits.set(KEY_MAX);
    }
    write_bytes(page, 0, &[0xff; 128]);
    assert_eq!(call(&device, ioc(2, 0x22, 128), page), Ok(0));
    assert_eq!(read_bytes(page, 0, 8), vec![0x07, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(read_bytes(page, 8, 120), vec![0xff; 120]);
    assert_eq!(call(&device, ioc(2, 0x21, 128), page), Ok(0));
    assert_eq!(read_bytes(page, 0, KEY_BITS_BYTES).len(), KEY_BITS_BYTES);
    let key = read_bytes(page, 0, KEY_BITS_BYTES);
    assert_eq!(key[3] & 0x40, 0x40);
    assert_eq!(
        key[usize::from(KEY_MAX) / 8] & (1 << (KEY_MAX % 8)),
        1 << (KEY_MAX % 8)
    );
    assert_eq!(read_bytes(page, KEY_BITS_BYTES, 32), vec![0xff; 32]);
}

#[test]
fn bitmaps_filter_by_type_and_request_size() {
    let page = scratch_page();
    let device = TestInput::rich();
    assert_eq!(call(&device, EVIOCGBIT_EV, page), Ok(0));
    let ev = read_bytes(page, 0, 4);
    assert_ne!(ev[0] & 0x01, 0);
    assert_ne!(ev[0] & 0x02, 0);
    assert_ne!(ev[0] & 0x04, 0);
    assert_ne!(ev[0] & 0x08, 0);
    assert_ne!(ev[0] & 0x10, 0);
    assert_ne!(ev[0] & 0x20, 0);
    assert_eq!(ev[2] & 0x06, 0x06);

    assert_eq!(call(&device, EVIOCGBIT_KEY, page), Ok(0));
    assert_eq!(read_bytes(page, 3, 1)[0] & 0x40, 0x40);
    assert_eq!(call(&device, ioc(2, 0x21, 8), page), Ok(0));
    assert_eq!(read_bytes(page, 0, 4), vec![0, 0, 0, 0x40]);
    for (request, expected) in [
        (EVIOCGBIT_REL, 0x07u8),
        (EVIOCGBIT_ABS, 0x03),
        (EVIOCGBIT_MSC, 0x01),
        (EVIOCGBIT_SW, 0x01),
        (EVIOCGBIT_LED, 0x03),
        (EVIOCGBIT_SND, 0x01),
    ] {
        assert_eq!(call(&device, request, page), Ok(0));
        assert_eq!(read_bytes(page, 0, 1), vec![expected]);
    }
    write_bytes(page, 0, &[0xff; 4]);
    assert_eq!(call(&device, ioc(2, 0x3e, 4), page), Ok(0));
    assert_eq!(read_bytes(page, 0, 4), vec![0, 0, 0, 0]);
    assert_eq!(
        call(&device, ioc(2, 0x21, 0), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        call(&device, ioc(1, 0x20, 4), page),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn state_bitmaps_and_abs_get_set_roundtrip() {
    let page = scratch_page();
    let device = TestInput::rich();
    assert_eq!(call(&device, EVIOCGKEY_96, page), Ok(0));
    assert_eq!(read_bytes(page, 3, 1)[0] & 0x40, 0x40);
    assert_eq!(call(&device, EVIOCGLED_16, page), Ok(0));
    assert_eq!(read_bytes(page, 0, 1), vec![0x01]);
    assert_eq!(call(&device, EVIOCGSW_16, page), Ok(0));
    assert_eq!(read_bytes(page, 0, 1), vec![0x03]);
    assert_eq!(call(&device, EVIOCGSND_16, page), Ok(0));
    assert_eq!(read_bytes(page, 0, 1), vec![0x00]);

    assert_eq!(call(&device, EVIOCGABS_X, page), Ok(0));
    let raw = read_bytes(page, 0, 24);
    assert_eq!(
        raw,
        [
            100i32.to_le_bytes(),
            0i32.to_le_bytes(),
            1000i32.to_le_bytes(),
            1i32.to_le_bytes(),
            2i32.to_le_bytes(),
            3i32.to_le_bytes(),
        ]
        .concat()
    );
    let mut bytes = [0u8; 24];
    bytes[0..4].copy_from_slice(&999i32.to_le_bytes());
    bytes[4..8].copy_from_slice(&10i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&900i32.to_le_bytes());
    bytes[12..16].copy_from_slice(&5i32.to_le_bytes());
    bytes[16..20].copy_from_slice(&6i32.to_le_bytes());
    bytes[20..24].copy_from_slice(&7i32.to_le_bytes());
    write_bytes(page, 0, &bytes);
    assert_eq!(call(&device, EVIOCSABS_X, page), Ok(0));
    assert_eq!(call(&device, EVIOCGABS_X, page), Ok(0));
    let raw = read_bytes(page, 0, 24);
    assert_eq!(i32::from_le_bytes(raw[0..4].try_into().unwrap()), 100);
    assert_eq!(i32::from_le_bytes(raw[4..8].try_into().unwrap()), 10);
    assert_eq!(i32::from_le_bytes(raw[8..12].try_into().unwrap()), 900);
    assert_eq!(i32::from_le_bytes(raw[12..16].try_into().unwrap()), 5);
    assert_eq!(i32::from_le_bytes(raw[16..20].try_into().unwrap()), 6);
    assert_eq!(i32::from_le_bytes(raw[20..24].try_into().unwrap()), 7);

    assert_eq!(
        call(&device, ioc(2, 0x45, 24), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        call(&device, ioc(1, 0xc5, 24), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        call(&device, ioc(2, 0x40, 8), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        call(&device, ioc(1, 0xc0, 8), page),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn grab_and_ungrab_follow_device_state() {
    let device = TestInput::rich();
    assert_eq!(call(&device, EVIOCGRAB, 1), Ok(0));
    assert_eq!(call(&device, EVIOCGRAB, 1), Err(KernelError::Busy));
    assert_eq!(call(&device, EVIOCGRAB, 0), Ok(0));
    assert_eq!(
        call(&device, EVIOCGRAB, 0),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn every_user_pointer_ioctl_rejects_null_and_out_of_range_pointers() {
    let device = TestInput::rich();
    let requests = [
        EVIOCGVERSION,
        EVIOCGID,
        EVIOCGNAME_256,
        EVIOCGPHYS_256,
        EVIOCGUNIQ_256,
        EVIOCGPROP_32,
        EVIOCGKEY_96,
        EVIOCGLED_16,
        EVIOCGSND_16,
        EVIOCGSW_16,
        EVIOCGBIT_EV,
        EVIOCGBIT_KEY,
        EVIOCGBIT_REL,
        EVIOCGBIT_ABS,
        EVIOCGBIT_MSC,
        EVIOCGBIT_SW,
        EVIOCGBIT_LED,
        EVIOCGBIT_SND,
        EVIOCGABS_X,
        EVIOCSABS_X,
        EVIOCSCLOCKID,
    ];
    for request in requests {
        assert_eq!(
            call(&device, request, 0),
            Err(KernelError::Fault),
            "null pointer {request:#x}"
        );
        assert_eq!(
            call(&device, request, 1),
            Err(KernelError::Fault),
            "bad pointer {request:#x}"
        );
    }
}

#[test]
fn malformed_requests_and_faults_are_rejected() {
    let page = scratch_page();
    let device = TestInput::rich();
    assert_eq!(call(&device, 0x1234, 0), Err(KernelError::NotATerminal));
    assert_eq!(
        call(&device, ioc(2, 0x01, 8), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        call(&device, ioc(2, 0x02, 4), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        call(&device, ioc(1, 0x90, 8), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        call(&device, ioc(1, 0xa0, 8), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        call(&device, ioc(2, 0x18, 0), page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(call(&device, EVIOCGNAME_256, 1), Err(KernelError::Fault));
    assert_eq!(call(&device, EVIOCGBIT_KEY, 1), Err(KernelError::Fault));
    assert_eq!(call(&device, EVIOCGABS_X, 1), Err(KernelError::Fault));
    assert_eq!(call(&device, EVIOCSABS_X, 1), Err(KernelError::Fault));
}

#[test]
fn repeat_settings_and_multitouch_slots_roundtrip() {
    let page = scratch_page();
    let device = TestInput::rich();
    assert_eq!(call(&device, EVIOCGREP, page), Ok(0));
    let rep = read_bytes(page, 0, 8);
    assert_eq!(u32::from_le_bytes(rep[0..4].try_into().unwrap()), 250);
    assert_eq!(u32::from_le_bytes(rep[4..8].try_into().unwrap()), 33);

    write_bytes(page, 0, &400u32.to_le_bytes());
    write_bytes(page, 4, &50u32.to_le_bytes());
    assert_eq!(call(&device, EVIOCSREP, page), Ok(0));
    write_bytes(page, 4, &0u32.to_le_bytes());
    assert_eq!(
        call(&device, EVIOCSREP, page),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(call(&device, EVIOCGREP, page), Ok(0));
    let rep = read_bytes(page, 0, 8);
    assert_eq!(u32::from_le_bytes(rep[0..4].try_into().unwrap()), 400);
    assert_eq!(u32::from_le_bytes(rep[4..8].try_into().unwrap()), 50);

    device.state.lock().mt[0][6] = 120;
    device.state.lock().mt[1][6] = 500;
    let size = 4 + 2 * 4;
    let request = ioc(2, 0x0a, size);
    write_i32(page, 0, 0x35);
    assert_eq!(call(&device, request, page), Ok(0));
    assert_eq!(read_i32(page, 0), 0x35);
    assert_eq!(read_i32(page, 4), 120);
    assert_eq!(read_i32(page, 8), 500);
    write_i32(page, 0, 0x00);
    assert_eq!(
        call(&device, request, page),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn force_feedback_effects_upload_and_erase() {
    let page = scratch_page();
    let device = TestInput::rich();
    {
        let mut state = device.state.lock();
        state.info.ff_bits.set(80);
        state.info.rebuild_ev_bits();
    }
    assert_eq!(call(&device, EVIOCGEFFECTS, page), Ok(0));
    assert_eq!(read_i32(page, 0), 4);
    let mut effect = [0u8; 48];
    effect[0] = 0x50;
    effect[2..4].copy_from_slice(&(-1i16).to_le_bytes());
    write_bytes(page, 0, &effect);
    assert_eq!(call(&device, EVIOCSFF, page), Ok(0));
    let bytes = read_bytes(page, 0, 48);
    let id = i16::from_le_bytes([bytes[2], bytes[3]]);
    assert!(id >= 0);
    write_i32(page, 16, i32::from(id));
    assert_eq!(call(&device, EVIOCRMFF, page + 16), Ok(0));
    let disabled = TestInput::disabled();
    assert_eq!(
        call(&disabled, EVIOCSFF, page),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn real_input_file_uses_hooks_codec_and_clock() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    crate::kernel_services::input::test_support::reset();
    install_hooks();
    let page = scratch_page();

    let mut info = InputDeviceInfo::new();
    info.set_name(b"Kbd");
    info.key_bits.set(30);
    info.rebuild_ev_bits();
    crate::kernel_services::input::test_support::install_info(info).unwrap();
    let file = crate::kernel_services::input::test_support::open_file(0).unwrap();

    assert_eq!(CharDevice::ioctl(&*file, EVIOCGVERSION, page), Ok(0));
    assert_eq!(read_i32(page, 0), EV_VERSION);
    write_i32(page, 0, CLOCK_REALTIME);
    assert_eq!(CharDevice::ioctl(&*file, EVIOCSCLOCKID, page), Ok(0));
    assert_eq!(file.clock(), TimestampClock::Realtime);
    write_i32(page, 0, CLOCK_MONOTONIC);
    assert_eq!(CharDevice::ioctl(&*file, EVIOCSCLOCKID, page), Ok(0));
    assert_eq!(file.clock(), TimestampClock::Monotonic);
    write_i32(page, 0, 2);
    assert_eq!(
        CharDevice::ioctl(&*file, EVIOCSCLOCKID, page),
        Err(KernelError::InvalidArgument)
    );

    // Open-file reads use the installed codec and the per-file clock.
    crate::kernel_services::input::test_support::push_to_file(
        0,
        file.id(),
        InputEvent::raw(1, 30, 1),
        7,
        123,
    )
    .unwrap();
    let mut bytes = [0u8; INPUT_EVENT_BYTES];
    assert_eq!(
        CharDevice::read(&*file, 0, &mut bytes),
        Ok(INPUT_EVENT_BYTES)
    );
    assert_eq!(i64::from_le_bytes(bytes[0..8].try_into().unwrap()), 7);
    assert_eq!(i64::from_le_bytes(bytes[8..16].try_into().unwrap()), 123);
    assert_eq!(u16::from_le_bytes([bytes[16], bytes[17]]), EV_KEY);
    assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 30);
    assert_eq!(i32::from_le_bytes(bytes[20..24].try_into().unwrap()), 1);

    // Realtime clock rendering adds the calibrated epoch to the stored time.
    write_i32(page, 0, CLOCK_REALTIME);
    assert_eq!(CharDevice::ioctl(&*file, EVIOCSCLOCKID, page), Ok(0));
    crate::kernel_services::input::test_support::push_to_file(
        0,
        file.id(),
        InputEvent::raw(1, 30, 0),
        7,
        123,
    )
    .unwrap();
    assert_eq!(
        CharDevice::read(&*file, 0, &mut bytes),
        Ok(INPUT_EVENT_BYTES)
    );
    let expected = 7i64.saturating_add(kernel_core::time::realtime_epoch());
    assert_eq!(
        i64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        expected
    );
    assert_eq!(i64::from_le_bytes(bytes[8..16].try_into().unwrap()), 123);

    // Output LED events written as Linux records update the live LED state.
    let mut record = [0u8; INPUT_EVENT_BYTES];
    record[16..18].copy_from_slice(&EV_LED.to_le_bytes());
    record[18..20].copy_from_slice(&0u16.to_le_bytes());
    record[20..24].copy_from_slice(&1i32.to_le_bytes());
    assert_eq!(CharDevice::write(&*file, 0, &record), Ok(INPUT_EVENT_BYTES));
    write_bytes(page, 0, &[0u8; 8]);
    assert_eq!(CharDevice::ioctl(&*file, EVIOCGLED_16, page), Ok(0));
    assert_eq!(read_bytes(page, 0, 1), vec![1]);

    assert_eq!(CharDevice::ioctl(&*file, EVIOCGRAB, 1), Ok(0));
    assert_eq!(
        CharDevice::ioctl(&*file, EVIOCGRAB, 1),
        Err(KernelError::Busy)
    );
    assert_eq!(CharDevice::ioctl(&*file, EVIOCGRAB, 0), Ok(0));
    assert_eq!(
        CharDevice::ioctl(&*file, EVIOCGRAB, 0),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(CharDevice::ioctl(&*file, EVIOCGRAB, 1), Ok(0));
    assert_eq!(
        crate::kernel_services::input::test_support::grab_owner(0),
        Some(file.id())
    );
    drop(file);
    assert_eq!(
        crate::kernel_services::input::test_support::grab_owner(0),
        None
    );
    crate::kernel_services::input::test_support::reset();
}

#[test]
fn device_policy_installs_linux_input_node_numbers() {
    install_hooks();
    let numbers = crate::kernel_services::input::node_numbers();
    assert_eq!(numbers.major, 13);
    assert_eq!(numbers.minor_base, 64);
    assert_eq!(crate::kernel_services::input::node_numbers_for(3), (13, 67));
}

#[test]
fn ioctl_hook_is_installed_and_routes_unknown_requests() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    install_hooks();
    assert!(crate::kernel_services::input::ioctl_hook_installed());
    assert!(crate::kernel_services::input::event_codec_installed());
    let device = TestInput::disabled();
    assert_eq!(
        call(&device, 0xdead_beef, 0),
        Err(KernelError::NotATerminal)
    );
}
