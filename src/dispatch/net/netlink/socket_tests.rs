//! Host tests for netlink socket options and datagram peek semantics.

use crate::dispatch::net::netlink::{
    KOBJECT_UEVENT_KERNEL_GROUP, NetlinkOption, NetlinkProtocol, NetlinkSocket, NetlinkSocketType,
    TEST_LOCK,
};

#[test]
fn netlink_boolean_options_roundtrip() {
    let _guard = TEST_LOCK.lock().unwrap();
    let socket = NetlinkSocket::new(NetlinkProtocol::Inventory, NetlinkSocketType::Raw);
    for option in [
        NetlinkOption::SourceInfo,
        NetlinkOption::BroadcastErrors,
        NetlinkOption::SuppressOverflow,
        NetlinkOption::CrossNamespace,
        NetlinkOption::CompactAck,
        NetlinkOption::ExtendedAck,
        NetlinkOption::StrictCheck,
    ] {
        assert!(!socket.option_flag(option).unwrap());
        socket.set_option_flag(option, true).unwrap();
        assert!(socket.option_flag(option).unwrap());
        socket.set_option_flag(option, false).unwrap();
        assert!(!socket.option_flag(option).unwrap());
    }
}

#[test]
fn peek_reports_full_length_without_consuming() {
    let socket = NetlinkSocket::new(NetlinkProtocol::DeviceEvents, NetlinkSocketType::Raw);
    assert!(socket.queue_kernel_message(KOBJECT_UEVENT_KERNEL_GROUP, b"hello".to_vec()));
    let mut small = [0u8; 2];
    let peeked = socket.peek_message(&mut small).unwrap();
    assert_eq!(peeked.len, 2);
    assert_eq!(peeked.datagram_len, 5);
    assert!(peeked.truncated);
    assert_eq!(&small, b"he");
    assert_eq!(socket.queued_messages(), 1);

    let mut full = [0u8; 8];
    let received = socket.recv_message(&mut full).unwrap();
    assert_eq!(received.len, 5);
    assert_eq!(received.datagram_len, 5);
    assert!(!received.truncated);
    assert_eq!(&full[..5], b"hello");
    assert!(!socket.readable());
}
