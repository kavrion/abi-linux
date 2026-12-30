//! Host tests for the dynamic input class and its registration hook.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::KernelError;

use super::input::*;
use super::*;
use crate::kernel_services::fs::vfs::{FileType, InodeRef, Vfs};

fn mounted() -> InodeRef {
    SysFs::new()
        .mount("sysfs", MountFlags::empty())
        .expect("sysfs mount")
}

fn lookup(root: &InodeRef, path: &str) -> InodeRef {
    let mut node = root.clone();
    for component in path.split('/').filter(|component| !component.is_empty()) {
        node = node.lookup(component).expect("lookup");
    }
    node
}

fn read_all(node: &InodeRef) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut offset = 0;
    loop {
        let mut chunk = [0u8; 64];
        let read = node.read(offset, &mut chunk).expect("read");
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read]);
        offset += read as u64;
    }
    bytes
}

fn names(node: &InodeRef) -> Vec<String> {
    node.readdir()
        .expect("readdir")
        .into_iter()
        .map(|entry| entry.name)
        .collect()
}

fn bitmap(words: &[u64]) -> InputBitmap {
    InputBitmap::from_words(words.to_vec())
}

fn test_devices() -> Vec<InputDeviceInfo> {
    let mut keyboard = InputDeviceInfo::new("QEMU Virtio Keyboard");
    keyboard.phys = String::from("virtio-input/0");
    keyboard.uniq = String::from("KBD-1");
    keyboard.bustype = 0x0006;
    keyboard.vendor = 0x0627;
    keyboard.product = 0x0001;
    keyboard.version = 0x0001;
    keyboard.ev_bits = bitmap(&[0x0002_0013]);
    keyboard.key_bits = bitmap(&[0xffff_ffff_ffff_fffe, 0x0000_0000_0000_0001]);
    keyboard.msc_bits = bitmap(&[0x5]);
    keyboard.led_bits = bitmap(&[0x2]);

    let mut mouse = InputDeviceInfo::new("QEMU Virtio Mouse");
    mouse.phys = String::from("virtio-input/1");
    mouse.bustype = 0x0006;
    mouse.vendor = 0x0627;
    mouse.product = 0x0002;
    mouse.version = 0x0001;
    mouse.ev_bits = bitmap(&[0x0000_0007]);
    mouse.key_bits = bitmap(&[0, 0, 0, 0, 0x001f_0000]);
    mouse.rel_bits = bitmap(&[0x0000_0103]);
    mouse.prop_bits = bitmap(&[0x0000_0001]);
    mouse.sw_bits = bitmap(&[0x1]);

    let mut tablet = InputDeviceInfo::new("QEMU Virtio Tablet");
    tablet.phys = String::from("virtio-input/2");
    tablet.bustype = 0x0018;
    tablet.vendor = 0x0627;
    tablet.product = 0x0003;
    tablet.version = 0x0100;
    tablet.ev_bits = bitmap(&[0x0000_000b]);
    tablet.key_bits = bitmap(&[0, 0, 0, 0, 0x0000_1000, 0x0000_0400]);
    tablet.abs_bits = bitmap(&[0x3]);
    tablet.msc_bits = bitmap(&[0x10]);
    tablet.snd_bits = bitmap(&[0x4]);
    tablet.prop_bits = bitmap(&[0x2]);
    tablet.abs_info = alloc::vec![InputAbsInfo::default(); ABS_AXIS_COUNT];
    tablet.abs_info[0] = InputAbsInfo {
        minimum: 0,
        maximum: 4095,
        fuzz: 1,
        flat: 2,
        resolution: 100,
    };
    alloc::vec![keyboard, mouse, tablet]
}

fn three_devices() -> Vec<InputDeviceInfo> {
    test_devices()
}

fn no_devices() -> Vec<InputDeviceInfo> {
    Vec::new()
}

fn ten_devices() -> Vec<InputDeviceInfo> {
    let mut devices = Vec::new();
    for index in 0..40u16 {
        let mut info = InputDeviceInfo::new("Extra input");
        info.product = index;
        devices.push(info);
    }
    devices
}

#[test]
fn dynamic_input_publishes_all_devices_and_capabilities() {
    set_input_devices_hook(three_devices);
    let root = mounted();
    let class = lookup(&root, "class/input");
    assert_eq!(names(&class), [".", "..", "event0", "event1", "event2"]);
    assert_eq!(
        read_all(&class.lookup("event2").expect("event2 link")),
        b"../../devices/virtual/input/event2"
    );

    let tablet = lookup(&root, "devices/virtual/input/event2");
    assert_eq!(tablet.file_type(), FileType::Dir);
    assert_eq!(read_all(&tablet.lookup("dev").unwrap()), b"13:66\n");
    assert_eq!(
        read_all(&tablet.lookup("uevent").unwrap()),
        b"MAJOR=13\nMINOR=66\nDEVNAME=input/event2\nNAME=\"QEMU Virtio Tablet\"\n"
    );
    assert_eq!(
        read_all(&tablet.lookup("subsystem").unwrap()),
        b"/sys/class/input"
    );
    assert_eq!(
        read_all(&tablet.lookup("name").unwrap()),
        b"QEMU Virtio Tablet\n"
    );
    assert_eq!(
        read_all(&tablet.lookup("phys").unwrap()),
        b"virtio-input/2\n"
    );
    assert_eq!(read_all(&tablet.lookup("uniq").unwrap()), b"\n");
    assert_eq!(read_all(&tablet.lookup("properties").unwrap()), b"2\n");

    let capabilities = tablet.lookup("capabilities").unwrap();
    assert_eq!(read_all(&capabilities.lookup("ev").unwrap()), b"b\n");
    assert_eq!(read_all(&capabilities.lookup("abs").unwrap()), b"3\n");
    assert_eq!(read_all(&capabilities.lookup("rel").unwrap()), b"0\n");
    assert_eq!(read_all(&capabilities.lookup("msc").unwrap()), b"10\n");
    assert_eq!(read_all(&capabilities.lookup("sw").unwrap()), b"0\n");
    assert_eq!(read_all(&capabilities.lookup("led").unwrap()), b"0\n");
    assert_eq!(read_all(&capabilities.lookup("snd").unwrap()), b"4\n");
    assert_eq!(
        read_all(&capabilities.lookup("key").unwrap()),
        b"0 0 0 0 0 0 400 1000 0 0 0 0\n"
    );

    let id = tablet.lookup("id").unwrap();
    assert_eq!(read_all(&id.lookup("bustype").unwrap()), b"0018\n");
    assert_eq!(read_all(&id.lookup("vendor").unwrap()), b"0627\n");
    assert_eq!(read_all(&id.lookup("product").unwrap()), b"0003\n");
    assert_eq!(read_all(&id.lookup("version").unwrap()), b"0100\n");

    let keyboard = lookup(&root, "devices/virtual/input/event0");
    assert_eq!(read_all(&keyboard.lookup("uniq").unwrap()), b"KBD-1\n");
    let keyboard_caps = keyboard.lookup("capabilities").unwrap();
    assert_eq!(read_all(&keyboard_caps.lookup("msc").unwrap()), b"5\n");
    assert_eq!(read_all(&keyboard_caps.lookup("led").unwrap()), b"2\n");
    assert_eq!(
        read_all(&keyboard_caps.lookup("key").unwrap()),
        b"0 0 0 0 0 0 0 0 0 0 1 fffffffffffffffe\n"
    );

    let mouse = lookup(&root, "devices/virtual/input/event1");
    assert_eq!(read_all(&mouse.lookup("dev").unwrap()), b"13:65\n");
    let mouse_caps = mouse.lookup("capabilities").unwrap();
    assert_eq!(read_all(&mouse_caps.lookup("sw").unwrap()), b"1\n");

    let chars = lookup(&root, "dev/char");
    let char_names = names(&chars);
    for expected in ["13:64", "13:65", "13:66"] {
        assert!(
            char_names.contains(&String::from(expected)),
            "missing {expected}"
        );
    }
    assert!(!char_names.contains(&String::from("13:67")));
    assert_eq!(
        read_all(&chars.lookup("13:66").unwrap()),
        b"../../devices/virtual/input/event2"
    );

    let virtual_input = lookup(&root, "devices/virtual/input");
    let virtual_names = names(&virtual_input);
    for expected in ["event0", "event1", "event2", "subsystem", "uevent"] {
        assert!(
            virtual_names.contains(&String::from(expected)),
            "missing {expected}"
        );
    }

    let mut vfs = Vfs::new();
    vfs.mount_fs("/sys", &SysFs::new(), "sysfs", MountFlags::empty())
        .unwrap();
    let through_class = vfs.resolve("/sys/class/input/event2/id/product").unwrap();
    assert_eq!(read_all(&through_class), b"0003\n");
    let through_char = vfs.resolve("/sys/dev/char/13:66/capabilities/abs").unwrap();
    assert_eq!(read_all(&through_char), b"3\n");
    clear_input_devices_hook();
}

#[test]
fn empty_hook_removes_input_nodes_and_clear_restores_fallback() {
    set_input_devices_hook(no_devices);
    let root = mounted();
    assert_eq!(names(&lookup(&root, "class/input")), [".", ".."]);
    assert_eq!(
        names(&lookup(&root, "devices/virtual/input")),
        [".", "..", "subsystem", "uevent"]
    );
    assert_eq!(
        lookup(&root, "devices/virtual/input")
            .lookup("event0")
            .err(),
        Some(KernelError::NotFound)
    );
    let chars = lookup(&root, "dev/char");
    let char_names = names(&chars);
    assert!(!char_names.contains(&String::from("13:64")));
    assert!(!char_names.contains(&String::from("13:65")));
    assert_eq!(chars.lookup("13:64").err(), Some(KernelError::NotFound));
    assert_eq!(
        lookup(&root, "class/input").lookup("event0").err(),
        Some(KernelError::NotFound)
    );

    clear_input_devices_hook();
    assert_eq!(
        names(&lookup(&root, "class/input")),
        [".", "..", "event0", "event1"]
    );
    assert_eq!(
        read_all(&lookup(&root, "devices/virtual/input/event0/name")),
        b"Kavrion input\n"
    );
    assert_eq!(
        read_all(&lookup(&root, "dev/char/13:65")),
        b"../../devices/virtual/input/event1"
    );
}

#[test]
fn input_capacity_is_bounded_to_32_nodes() {
    set_input_devices_hook(ten_devices);
    let root = mounted();
    let expected: Vec<String> = core::iter::once(String::from("."))
        .chain(core::iter::once(String::from("..")))
        .chain((0..MAX_INPUT_DEVICES).map(|slot| format!("event{slot}")))
        .collect();
    assert_eq!(names(&lookup(&root, "class/input")), expected);

    let chars = lookup(&root, "dev/char");
    let char_names = names(&chars);
    assert!(char_names.contains(&String::from("13:71")));
    assert!(char_names.contains(&String::from("13:95")));
    assert!(!char_names.contains(&String::from("13:96")));
    let event7 = lookup(&root, "devices/virtual/input/event7");
    assert_eq!(read_all(&event7.lookup("dev").unwrap()), b"13:71\n");
    assert_eq!(
        read_all(&lookup(&root, "devices/virtual/input/event7/id/product")),
        b"0007\n"
    );
    assert_eq!(
        lookup(&root, "devices/virtual/input")
            .lookup("event32")
            .err(),
        Some(KernelError::NotFound)
    );
    assert_eq!(
        read_all(&lookup(&root, "devices/virtual/drm/card0/device/vendor")),
        b"0x1af4\n"
    );
    clear_input_devices_hook();
}

fn wide_devices() -> Vec<InputDeviceInfo> {
    let mut info = InputDeviceInfo::new("Wide input");
    let mut key_bytes = [0u8; 96];
    key_bytes[0] = 0x01;
    key_bytes[95] = 0x80;
    info.key_bits = InputBitmap::from_bytes(&key_bytes);

    let mut ff_bytes = [0u8; 16];
    ff_bytes[0] = 0x03;
    ff_bytes[15] = 0x80;
    info.ff_bits = InputBitmap::from_bytes(&ff_bytes);

    info.abs_bits = InputBitmap::from_words(alloc::vec![0x8000_0000_0000_0000, 0xffff]);
    info.rel_bits = InputBitmap::from_words(alloc::vec![0x1, 0xdead]);
    info.led_bits = InputBitmap::from_words(alloc::vec![0x8000_0000_0000_0000]);
    info.snd_bits = InputBitmap::from_words(alloc::vec![0x5]);
    info.prop_bits = InputBitmap::from_words(alloc::vec![0x0001_0000, 0x1]);
    info.abs_info = alloc::vec![InputAbsInfo::default(); 65];
    info.abs_info[0] = InputAbsInfo {
        minimum: -100,
        maximum: 100,
        fuzz: 1,
        flat: 2,
        resolution: 3,
    };
    info.abs_info[64].maximum = 4096;
    alloc::vec![info]
}

#[test]
fn dynamic_input_renders_wide_bitmaps_with_linux_widths() {
    set_input_devices_hook(wide_devices);
    let snapshot =
        crate::kernel_services::fs::sysfs::input_devices_snapshot().expect("wide snapshot");
    assert_eq!(snapshot[0].abs_info.len(), 65);
    assert_eq!(snapshot[0].abs_info[64].maximum, 4096);
    assert_eq!(snapshot[0].ff_bits.len(), 2);
    assert_eq!(snapshot[0].key_bits.len(), 12);

    let root = mounted();
    let event = lookup(&root, "devices/virtual/input/event0");
    assert_eq!(read_all(&event.lookup("properties").unwrap()), b"10000\n");
    let caps = event.lookup("capabilities").unwrap();
    assert_eq!(
        read_all(&caps.lookup("key").unwrap()),
        b"8000000000000000 0 0 0 0 0 0 0 0 0 0 1\n"
    );
    assert_eq!(
        read_all(&caps.lookup("ff").unwrap()),
        b"8000000000000000 3\n"
    );
    assert_eq!(
        read_all(&caps.lookup("abs").unwrap()),
        b"8000000000000000\n"
    );
    assert_eq!(read_all(&caps.lookup("rel").unwrap()), b"1\n");
    assert_eq!(
        read_all(&caps.lookup("led").unwrap()),
        b"8000000000000000\n"
    );
    assert_eq!(read_all(&caps.lookup("snd").unwrap()), b"5\n");
    clear_input_devices_hook();
}

#[test]
fn neutral_input_snapshot_has_no_linux_fixed_layout() {
    let source = include_str!("../../../../fs/src/sysfs/input.rs");
    for token in [
        "KEY_CNT",
        "ABS_MAX",
        "KEY_MAX",
        "ABS_CNT",
        "INPUT_KEY_WORDS",
        "INPUT_ABS_COUNT",
        "[u64; 12]",
        "[InputAbsInfo; 64]",
        "evdev",
    ] {
        assert!(
            !source.contains(token),
            "neutral input snapshot leaked {token:?}"
        );
    }
}

#[test]
fn fallback_input_still_publishes_linux_bitmap_order() {
    let root = mounted();
    assert_eq!(
        read_all(&lookup(
            &root,
            "devices/virtual/input/event0/capabilities/ev"
        )),
        b"20013\n"
    );
    assert_eq!(
        read_all(&lookup(
            &root,
            "devices/virtual/input/event0/capabilities/key"
        )),
        b"0 0 0 0 0 0 0 0 0 0 ffffffffffffffff fffffffffffffffe\n"
    );
    assert_eq!(
        read_all(&lookup(
            &root,
            "devices/virtual/input/event0/capabilities/msc"
        )),
        b"0\n"
    );
}
