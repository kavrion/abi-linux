//! Uevent parser and write-hook tests for the Linux sysfs view.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::sync::Mutex;

use kernel_core::KernelError;

use super::*;
use crate::kernel_services::fs::vfs::{FileSystem, InodeRef};

const TTYS0_UUID: &str = "01234567-89ab-cdef-0123-456789abcdef";

#[derive(Debug, PartialEq, Eq)]
struct Captured {
    action: UeventAction,
    devpath: String,
    subsystem: String,
    devname: String,
    major: Option<u32>,
    minor: Option<u32>,
    ifindex: Option<u32>,
    uuid: Option<String>,
}

static EVENTS: Mutex<Vec<Captured>> = Mutex::new(Vec::new());

fn capture(event: &Uevent<'_>) {
    EVENTS.lock().expect("events lock").push(Captured {
        action: event.action,
        devpath: event.devpath.to_string(),
        subsystem: event.subsystem.to_string(),
        devname: event.devname.to_string(),
        major: event.major,
        minor: event.minor,
        ifindex: event.ifindex,
        uuid: event.uuid.map(String::from),
    });
}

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

#[test]
fn parser_accepts_actions_uuids_and_arguments() {
    let parsed = parse(b"add\n").expect("add");
    assert_eq!(parsed.action, UeventAction::Add);
    assert_eq!(parsed.uuid, None);

    let parsed = parse(b"change").expect("change");
    assert_eq!(parsed.action, UeventAction::Change);

    let text = format!("add {TTYS0_UUID}\n");
    let parsed = parse(text.as_bytes()).expect("add with uuid");
    assert_eq!(parsed.action, UeventAction::Add);
    assert_eq!(parsed.uuid, Some(TTYS0_UUID));

    let text = format!("change {TTYS0_UUID} SYNTH_ARG_X=1");
    let parsed = parse(text.as_bytes()).expect("change with args");
    assert_eq!(parsed.action, UeventAction::Change);
    assert_eq!(parsed.uuid, Some(TTYS0_UUID));

    for action in UeventAction::ALL {
        assert_eq!(UeventAction::parse(action.as_str()), Some(action));
        let parsed = parse(action.as_str().as_bytes()).expect("action");
        assert_eq!(parsed.action, action);
    }
}

#[test]
fn parser_rejects_malformed_writes() {
    for input in [
        b"".as_slice(),
        b"\n",
        b"bogus",
        b"ADD",
        b"add two newlines\n\n",
        b"add\0extra",
        b"add\nkey=value",
        b"add ",
        b"add 01234567-89ab-cdef-0123-456789abcdef extra",
        b"add 01234567-89ab-cdef-0123-456789abcde",
        b"add 01234567-89ab-cdef-0123-456789abcdeZ",
        b"add 01234567-89ab-cdef-0123-456789abcdef bad",
        b"add 01234567-89ab-cdef-0123-456789abcdef KEY=",
        b"change\t1",
    ] {
        assert_eq!(
            parse(input).err(),
            Some(KernelError::InvalidArgument),
            "input {input:?}"
        );
    }
}

#[test]
fn uevent_write_validates_and_emits_through_the_hook() {
    let _guard = TEST_LOCK.lock().expect("uevent test lock");
    clear_uevent_hook();
    EVENTS.lock().expect("events lock").clear();

    let root = mounted();
    let uevent = lookup(&root, "devices/virtual/tty/ttyS0/uevent");
    assert_eq!(uevent.mode().get() & 0o777, 0o644);
    let before = read_all(&uevent);

    set_uevent_hook(capture);
    let text = format!("change {TTYS0_UUID}\n");
    assert_eq!(
        uevent.write(0, text.as_bytes()).expect("uevent write"),
        text.len()
    );
    assert_eq!(read_all(&uevent), before, "uevent payload is read-only");

    let events = EVENTS.lock().expect("events lock");
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0],
        Captured {
            action: UeventAction::Change,
            devpath: String::from("/devices/virtual/tty/ttyS0"),
            subsystem: String::from("tty"),
            devname: String::from("ttyS0"),
            major: Some(4),
            minor: Some(64),
            ifindex: None,
            uuid: Some(String::from(TTYS0_UUID)),
        }
    );
    drop(events);

    let events_before = EVENTS.lock().expect("events lock").len();
    assert_eq!(uevent.write(0, b"remove").expect("remove write"), 6);
    let events = EVENTS.lock().expect("events lock");
    assert_eq!(events.len(), events_before + 1);
    assert_eq!(events.last().expect("event").action, UeventAction::Remove);
    assert_eq!(events.last().expect("event").uuid, None);
    drop(events);

    let count = EVENTS.lock().expect("events lock").len();
    assert_eq!(
        uevent.write(0, b"bogus").err(),
        Some(KernelError::InvalidArgument)
    );
    assert_eq!(
        uevent.write(0, b"").err(),
        Some(KernelError::InvalidArgument)
    );
    assert_eq!(
        EVENTS.lock().expect("events lock").len(),
        count,
        "invalid writes must not emit"
    );

    assert!(uevent.truncate(0).is_ok());
    clear_uevent_hook();
    assert!(uevent.write(0, b"add\n").is_ok());
    assert_eq!(
        EVENTS.lock().expect("events lock").len(),
        count,
        "no hook means no emission"
    );
}

#[test]
fn other_uevent_nodes_are_writable_too() {
    let _guard = TEST_LOCK.lock().expect("uevent test lock");
    let root = mounted();
    for (path, action, devpath, subsystem, devname, major, minor, ifindex) in [
        (
            "devices/virtual/net/eth0/uevent",
            "change",
            "/devices/virtual/net/eth0",
            "net",
            "eth0",
            None,
            None,
            Some(2),
        ),
        (
            "devices/virtual/block/vda/uevent",
            "add",
            "/devices/virtual/block/vda",
            "block",
            "vda",
            Some(253),
            Some(1),
            None,
        ),
        (
            "devices/virtual/input/event0/uevent",
            "add",
            "/devices/virtual/input/event0",
            "input",
            "input/event0",
            Some(13),
            Some(64),
            None,
        ),
        (
            "devices/virtual/input/event1/uevent",
            "add",
            "/devices/virtual/input/event1",
            "input",
            "input/event1",
            Some(13),
            Some(65),
            None,
        ),
    ] {
        let node = lookup(&root, path);
        set_uevent_hook(capture);
        EVENTS.lock().expect("events lock").clear();
        assert_eq!(
            node.write(0, action.as_bytes()).expect("write"),
            action.len()
        );
        let events = EVENTS.lock().expect("events lock");
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.action, UeventAction::parse(action).expect("action"));
        assert_eq!(event.devpath, devpath);
        assert_eq!(event.subsystem, subsystem);
        assert_eq!(event.devname, devname);
        assert_eq!(event.major, major);
        assert_eq!(event.minor, minor);
        assert_eq!(event.ifindex, ifindex);
        drop(events);
        clear_uevent_hook();
    }
}
