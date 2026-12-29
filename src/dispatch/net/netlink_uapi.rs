//! Linux netlink user ABI numbers, headers, message/attribute constants,
//! `sockaddr_nl` layout and option mapping.
//!
//! The neutral transport in `kernel-net` exposes a generic message socket with
//! protocol roles, neutral options and a neutral port/group address. This
//! module owns the Linux UAPI contract: protocol numbers, `AF_NETLINK`,
//! `sockaddr_nl` (12 bytes), `SOL_NETLINK` option identifiers, kobject-uevent
//! group masks, rtnetlink/generic message types, headers and attribute tables.
//! The wire codec and request dispatchers in [`super::netlink`] consume these
//! tables and are installed into the neutral transport through hooks.

#![allow(dead_code)]

use crate::kernel_services::net::{NetlinkOption, NetlinkSocketType};
use crate::kernel_services::net_api::netlink::NetlinkProtocol;
use abi_linux::Errno;

/// `AF_NETLINK`.
pub(crate) const AF_NETLINK: u16 = 16;
/// `sizeof(struct sockaddr_nl)`.
pub(crate) const SOCKADDR_NL_LEN: usize = 12;
/// `NETLINK_ROUTE`.
pub(crate) const NETLINK_ROUTE: u32 = 0;
/// `NETLINK_KOBJECT_UEVENT`.
pub(crate) const NETLINK_KOBJECT_UEVENT: u32 = 15;
/// `NETLINK_GENERIC`.
pub(crate) const NETLINK_GENERIC: u32 = 16;

/// `SOL_NETLINK` option level.
pub(crate) const SOL_NETLINK: u64 = 270;
/// `NETLINK_ADD_MEMBERSHIP`.
pub(crate) const NETLINK_ADD_MEMBERSHIP: u64 = 1;
/// `NETLINK_DROP_MEMBERSHIP`.
pub(crate) const NETLINK_DROP_MEMBERSHIP: u64 = 2;
/// `NETLINK_PKTINFO`.
pub(crate) const NETLINK_PKTINFO: u64 = 3;
/// `NETLINK_BROADCAST_ERROR`.
pub(crate) const NETLINK_BROADCAST_ERROR: u64 = 4;
/// `NETLINK_NO_ENOBUFS`.
pub(crate) const NETLINK_NO_ENOBUFS: u64 = 5;
/// `NETLINK_LISTEN_ALL_NSID`.
pub(crate) const NETLINK_LISTEN_ALL_NSID: u64 = 8;
/// `NETLINK_LIST_MEMBERSHIPS`.
pub(crate) const NETLINK_LIST_MEMBERSHIPS: u64 = 9;
/// `NETLINK_CAP_ACK`.
pub(crate) const NETLINK_CAP_ACK: u64 = 10;
/// `NETLINK_EXT_ACK`.
pub(crate) const NETLINK_EXT_ACK: u64 = 11;
/// `NETLINK_GET_STRICT_CHK`.
pub(crate) const NETLINK_GET_STRICT_CHK: u64 = 12;

/// Kernel kobject-uevent group mask (group 1).
pub(crate) const KOBJECT_UEVENT_KERNEL_GROUP: u32 = 1;
/// udev kobject-uevent group mask (group 2).
pub(crate) const KOBJECT_UEVENT_UDEV_GROUP: u32 = 2;
/// Accepted kobject-uevent group mask.
pub(crate) const KOBJECT_UEVENT_GROUPS: u32 =
    KOBJECT_UEVENT_KERNEL_GROUP | KOBJECT_UEVENT_UDEV_GROUP;

/// netlink message header length.
pub(crate) const NLMSG_HDRLEN: usize = 16;
/// netlink alignment granularity.
pub(crate) const NLMSG_ALIGNTO: usize = 4;
/// Fixed netlink attribute header length.
pub(crate) const NLA_HDRLEN: usize = 4;
/// netlink attribute alignment granularity.
pub(crate) const NLA_ALIGNTO: usize = 4;

pub(crate) const NLMSG_NOOP: u16 = 1;
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
pub(crate) const NLMSG_OVERRUN: u16 = 4;
pub(crate) const NLMSG_MIN_TYPE: u16 = 16;
/// `GENL_ID_CTRL` generic netlink controller family id.
pub(crate) const GENL_ID_CTRL: u16 = 16;
/// Length of `struct genlmsghdr` (`cmd`, `version`, reserved).
pub(crate) const GENL_HDRLEN: usize = 4;
/// Generic netlink controller commands/attributes used by the minimal handler.
pub(crate) const CTRL_CMD_GETFAMILY: u8 = 3;
pub(crate) const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub(crate) const CTRL_ATTR_FAMILY_NAME: u16 = 2;
pub(crate) const CTRL_ATTR_VERSION: u16 = 3;
pub(crate) const CTRL_ATTR_HDRSIZE: u16 = 4;
pub(crate) const CTRL_ATTR_MAXATTR: u16 = 5;

/// `NLA_F_NESTED`, `NLA_F_NET_BYTEORDER` and the attribute type mask.
pub(crate) const NLA_F_NESTED: u16 = 0x8000;
pub(crate) const NLA_F_NET_BYTEORDER: u16 = 0x4000;
pub(crate) const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | NLA_F_NET_BYTEORDER);

/// rtnetlink message types.
pub(crate) const RTM_NEWLINK: u16 = 16;
pub(crate) const RTM_DELLINK: u16 = 17;
pub(crate) const RTM_GETLINK: u16 = 18;
pub(crate) const RTM_SETLINK: u16 = 19;
pub(crate) const RTM_NEWADDR: u16 = 20;
pub(crate) const RTM_DELADDR: u16 = 21;
pub(crate) const RTM_GETADDR: u16 = 22;
pub(crate) const RTM_NEWROUTE: u16 = 24;
pub(crate) const RTM_DELROUTE: u16 = 25;
pub(crate) const RTM_GETROUTE: u16 = 26;
pub(crate) const RTM_NEWNEIGH: u16 = 28;
pub(crate) const RTM_DELNEIGH: u16 = 29;
pub(crate) const RTM_GETNEIGH: u16 = 30;
pub(crate) const RTM_NEWRULE: u16 = 32;
pub(crate) const RTM_DELRULE: u16 = 33;
pub(crate) const RTM_GETRULE: u16 = 34;

/// Address family numbers carried by rtnetlink messages.
pub(crate) const AF_UNSPEC: u8 = 0;
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 10;

/// Link-layer type numbers.
pub(crate) const ARPHRD_ETHER: u16 = 1;
pub(crate) const ARPHRD_LOOPBACK: u16 = 772;

/// Interface flag bits.
pub(crate) const IFF_UP: u32 = 0x1;
pub(crate) const IFF_BROADCAST: u32 = 0x2;
pub(crate) const IFF_DEBUG: u32 = 0x4;
pub(crate) const IFF_LOOPBACK: u32 = 0x8;
pub(crate) const IFF_POINTOPOINT: u32 = 0x10;
pub(crate) const IFF_NOTRAILERS: u32 = 0x20;
pub(crate) const IFF_RUNNING: u32 = 0x40;
pub(crate) const IFF_NOARP: u32 = 0x80;
pub(crate) const IFF_PROMISC: u32 = 0x100;
pub(crate) const IFF_MASTER: u32 = 0x400;
pub(crate) const IFF_SLAVE: u32 = 0x800;
pub(crate) const IFF_MULTICAST: u32 = 0x1000;
pub(crate) const IFF_PORTSEL: u32 = 0x2000;
pub(crate) const IFF_DYNAMIC: u32 = 0x8000;
pub(crate) const IFF_LOWER_UP: u32 = 0x10000;
pub(crate) const IFF_DORMANT: u32 = 0x20000;
pub(crate) const IFF_ECHO: u32 = 0x40000;

/// Flags of the default loopback interface.
pub(crate) const LOOPBACK_FLAGS: u32 = IFF_UP | IFF_LOOPBACK | IFF_RUNNING;
/// Flags a loopback `RTM_NEWLINK`/`RTM_SETLINK` request may change.
pub(crate) const LOOPBACK_CHANGE_MASK: u32 = IFF_UP | IFF_RUNNING;

pub(crate) const IF_OPER_UNKNOWN: u8 = 0;
pub(crate) const IF_OPER_NOTPRESENT: u8 = 1;
pub(crate) const IF_OPER_DOWN: u8 = 2;
pub(crate) const IF_OPER_LOWERLAYERDOWN: u8 = 3;
pub(crate) const IF_OPER_TESTING: u8 = 4;
pub(crate) const IF_OPER_DORMANT: u8 = 5;
pub(crate) const IF_OPER_UP: u8 = 6;

pub(crate) const RT_SCOPE_UNIVERSE: u8 = 0;
pub(crate) const RT_SCOPE_LINK: u8 = 253;
pub(crate) const RT_SCOPE_HOST: u8 = 254;
pub(crate) const RT_SCOPE_NOWHERE: u8 = 255;

/// rtnetlink multicast groups.
pub(crate) const RTNLGRP_LINK: u32 = 1;
pub(crate) const RTNLGRP_NOTIFY: u32 = 2;
pub(crate) const RTNLGRP_NEIGH: u32 = 3;
pub(crate) const RTNLGRP_TC: u32 = 4;
pub(crate) const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub(crate) const RTNLGRP_IPV4_ROUTE: u32 = 7;
pub(crate) const RTNLGRP_IPV4_RULE: u32 = 8;
pub(crate) const RTNLGRP_IPV6_IFADDR: u32 = 9;
pub(crate) const RTNLGRP_IPV6_ROUTE: u32 = 11;
pub(crate) const RTNLGRP_IPV6_RULE: u32 = 19;

/// Link attributes.
pub(crate) const IFLA_UNSPEC: u16 = 0;
pub(crate) const IFLA_ADDRESS: u16 = 1;
pub(crate) const IFLA_IFNAME: u16 = 3;
pub(crate) const IFLA_MTU: u16 = 4;
pub(crate) const IFLA_TXQLEN: u16 = 13;
pub(crate) const IFLA_OPERSTATE: u16 = 16;
pub(crate) const IFLA_LINKINFO: u16 = 18;
pub(crate) const IFLA_IFALIAS: u16 = 20;

pub(crate) const IFLA_INFO_UNSPEC: u16 = 0;
pub(crate) const IFLA_INFO_KIND: u16 = 1;

/// Address attributes.
pub(crate) const IFA_UNSPEC: u16 = 0;
pub(crate) const IFA_ADDRESS: u16 = 1;
pub(crate) const IFA_LOCAL: u16 = 2;
pub(crate) const IFA_LABEL: u16 = 3;
pub(crate) const IFA_BROADCAST: u16 = 4;
pub(crate) const IFA_CACHEINFO: u16 = 6;
pub(crate) const IFA_CACHEINFO_LEN: usize = 16;

/// Route table identifiers.
pub(crate) const RT_TABLE_UNSPEC: u32 = 0;
pub(crate) const RT_TABLE_DEFAULT: u32 = 253;
pub(crate) const RT_TABLE_MAIN: u32 = 254;
pub(crate) const RT_TABLE_LOCAL: u32 = 255;

/// Route protocol identifiers tracked by userspace network managers.
pub(crate) const RTPROT_UNSPEC: u8 = 0;
pub(crate) const RTPROT_REDIRECT: u8 = 1;
pub(crate) const RTPROT_KERNEL: u8 = 2;
pub(crate) const RTPROT_BOOT: u8 = 3;
pub(crate) const RTPROT_STATIC: u8 = 4;
pub(crate) const RTPROT_RA: u8 = 9;
pub(crate) const RTPROT_DHCP: u8 = 16;

/// Route types (`rtm_type`).
pub(crate) const RTN_UNSPEC: u8 = 0;
pub(crate) const RTN_UNICAST: u8 = 1;
pub(crate) const RTN_LOCAL: u8 = 2;
pub(crate) const RTN_BROADCAST: u8 = 3;
pub(crate) const RTN_ANYCAST: u8 = 4;
pub(crate) const RTN_MULTICAST: u8 = 5;
pub(crate) const RTN_BLACKHOLE: u8 = 6;
pub(crate) const RTN_UNREACHABLE: u8 = 7;
pub(crate) const RTN_PROHIBIT: u8 = 8;
pub(crate) const RTN_THROW: u8 = 9;

/// `rtm_flags` bits relevant to route lookups.
pub(crate) const RTM_F_CLONED: u32 = 0x200;
pub(crate) const RTM_F_LOOKUP_TABLE: u32 = 0x1000;

/// Route attributes (`rta_type`).
pub(crate) const RTA_UNSPEC: u16 = 0;
pub(crate) const RTA_DST: u16 = 1;
pub(crate) const RTA_SRC: u16 = 2;
pub(crate) const RTA_IIF: u16 = 3;
pub(crate) const RTA_OIF: u16 = 4;
pub(crate) const RTA_GATEWAY: u16 = 5;
pub(crate) const RTA_PRIORITY: u16 = 6;
pub(crate) const RTA_PREFSRC: u16 = 7;
pub(crate) const RTA_METRICS: u16 = 8;
pub(crate) const RTA_MULTIPATH: u16 = 9;
pub(crate) const RTA_CACHEINFO: u16 = 12;
pub(crate) const RTA_TABLE: u16 = 15;
pub(crate) const RTA_VIA: u16 = 18;
pub(crate) const RTA_PREF: u16 = 20;

/// Neighbor attributes (`nda_type`).
pub(crate) const NDA_UNSPEC: u16 = 0;
pub(crate) const NDA_DST: u16 = 1;
pub(crate) const NDA_LLADDR: u16 = 2;
pub(crate) const NDA_CACHEINFO: u16 = 3;
pub(crate) const NDA_CACHEINFO_LEN: usize = 12;

/// Neighbor cache states (`ndm_state`).
pub(crate) const NUD_INCOMPLETE: u16 = 0x01;
pub(crate) const NUD_REACHABLE: u16 = 0x02;
pub(crate) const NUD_STALE: u16 = 0x04;
pub(crate) const NUD_DELAY: u16 = 0x08;
pub(crate) const NUD_PROBE: u16 = 0x10;
pub(crate) const NUD_FAILED: u16 = 0x20;
pub(crate) const NUD_NOARP: u16 = 0x40;
pub(crate) const NUD_PERMANENT: u16 = 0x80;

/// Round a netlink message/attribute length to 4-byte alignment.
pub(crate) const fn align(len: usize) -> usize {
    (len + 3) & !3
}

/// Map a Linux `socket(AF_NETLINK, ..., protocol)` number to a neutral
/// protocol family role.
pub(crate) fn protocol_from_linux(protocol: u32) -> Option<NetlinkProtocol> {
    match protocol {
        NETLINK_ROUTE => Some(NetlinkProtocol::Inventory),
        NETLINK_KOBJECT_UEVENT => Some(NetlinkProtocol::DeviceEvents),
        NETLINK_GENERIC => Some(NetlinkProtocol::Control),
        _ => None,
    }
}

/// Map a neutral protocol family role back to its Linux protocol number.
pub(crate) fn protocol_to_linux(protocol: NetlinkProtocol) -> u32 {
    match protocol {
        NetlinkProtocol::Inventory => NETLINK_ROUTE,
        NetlinkProtocol::DeviceEvents => NETLINK_KOBJECT_UEVENT,
        NetlinkProtocol::Control => NETLINK_GENERIC,
    }
}

/// Decode the Linux socket type (`SOCK_RAW`/`SOCK_DGRAM`) for netlink.
pub(crate) fn socket_type_from_linux(kind: u64) -> Option<NetlinkSocketType> {
    match kind {
        3 => Some(NetlinkSocketType::Raw),
        2 => Some(NetlinkSocketType::Datagram),
        _ => None,
    }
}

/// Encode the neutral netlink socket mode as the Linux `SOCK_*` number.
pub(crate) fn socket_type_to_linux(kind: NetlinkSocketType) -> i32 {
    match kind {
        NetlinkSocketType::Raw => 3,
        NetlinkSocketType::Datagram => 2,
    }
}

/// Decode a boolean `SOL_NETLINK` option number.
pub(crate) fn option_from_linux(optname: u64) -> Option<NetlinkOption> {
    match optname {
        NETLINK_PKTINFO => Some(NetlinkOption::SourceInfo),
        NETLINK_BROADCAST_ERROR => Some(NetlinkOption::BroadcastErrors),
        NETLINK_NO_ENOBUFS => Some(NetlinkOption::SuppressOverflow),
        NETLINK_LISTEN_ALL_NSID => Some(NetlinkOption::CrossNamespace),
        NETLINK_CAP_ACK => Some(NetlinkOption::CompactAck),
        NETLINK_EXT_ACK => Some(NetlinkOption::ExtendedAck),
        NETLINK_GET_STRICT_CHK => Some(NetlinkOption::StrictCheck),
        _ => None,
    }
}

/// Decode a `sockaddr_nl` byte slice, validating the family.
pub(crate) fn decode_sockaddr_nl(bytes: &[u8]) -> Result<(u32, u32), Errno> {
    if bytes.len() < SOCKADDR_NL_LEN {
        return Err(Errno::EINVAL);
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if family != AF_NETLINK {
        return Err(Errno::EINVAL);
    }
    let pid = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let groups = u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    Ok((pid, groups))
}

/// Encode a `sockaddr_nl` with a zero pad field.
pub(crate) fn encode_sockaddr_nl(pid: u32, groups: u32) -> [u8; SOCKADDR_NL_LEN] {
    let mut bytes = [0u8; SOCKADDR_NL_LEN];
    bytes[0..2].copy_from_slice(&AF_NETLINK.to_ne_bytes());
    bytes[4..8].copy_from_slice(&pid.to_ne_bytes());
    bytes[8..12].copy_from_slice(&groups.to_ne_bytes());
    bytes
}

use core::sync::atomic::{AtomicBool, Ordering};

use kernel_core::KernelError;

static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Linux netlink wire error-code table for the protocol handlers.
pub(crate) fn linux_errno(error: &KernelError) -> i32 {
    match error {
        KernelError::NotPermitted => 1,
        KernelError::NotFound => 2,
        KernelError::NoSuchProcess => 3,
        KernelError::Interrupted => 4,
        KernelError::Io | KernelError::Corrupted => 5,
        KernelError::NoSuchDeviceOrAddress => 6,
        KernelError::ArgumentListTooLong => 7,
        KernelError::ExecFormatError => 8,
        KernelError::BadHandle => 9,
        KernelError::NoChildren => 10,
        KernelError::WouldBlock => 11,
        KernelError::NoMemory => 12,
        KernelError::PermissionDenied => 13,
        KernelError::Fault => 14,
        KernelError::Busy => 16,
        KernelError::AlreadyExists => 17,
        KernelError::CrossDeviceLink => 18,
        KernelError::DeviceNotFound => 19,
        KernelError::NotADirectory => 20,
        KernelError::IsADirectory => 21,
        KernelError::InvalidArgument => 22,
        KernelError::TooManyOpenFiles => 24,
        KernelError::NotATerminal => 25,
        KernelError::FileTooLarge => 27,
        KernelError::NoSpaceLeft => 28,
        KernelError::NotSeekable => 29,
        KernelError::ReadOnlyFilesystem => 30,
        KernelError::TooManyLinks => 31,
        KernelError::BrokenPipe => 32,
        KernelError::RangeError => 34,
        KernelError::ResourceDeadlock => 35,
        KernelError::NameTooLong => 36,
        KernelError::NotSupported => 38,
        KernelError::DirectoryNotEmpty => 39,
        KernelError::SymlinkLoop => 40,
        KernelError::NoMessage => 42,
        KernelError::NoData => 61,
        KernelError::ProtocolError => 71,
        KernelError::Overflow => 75,
        KernelError::NotASocket => 88,
        KernelError::DestinationAddressRequired => 89,
        KernelError::MessageTooLong => 90,
        KernelError::WrongProtocolType => 91,
        KernelError::NoProtocolOption => 92,
        KernelError::ProtocolNotSupported => 93,
        KernelError::SocketTypeNotSupported => 94,
        KernelError::OperationNotSupported => 95,
        KernelError::AddressFamilyNotSupported => 97,
        KernelError::AddressInUse => 98,
        KernelError::AddressNotAvailable => 99,
        KernelError::NetworkDown => 100,
        KernelError::NetworkUnreachable => 101,
        KernelError::ConnectionReset => 104,
        KernelError::NoBufferSpace => 105,
        KernelError::AlreadyConnected => 106,
        KernelError::NotConnected => 107,
        KernelError::Timeout => 110,
        KernelError::ConnectionRefused => 111,
        KernelError::HostUnreachable => 113,
    }
}

/// Install every Linux netlink hook (protocol handlers, group policy, route
/// encoders, uevent snapshot/sysfs hooks) in the neutral transport once.
pub(crate) fn install() {
    if !INSTALLED.swap(true, Ordering::Relaxed) {
        super::netlink::install();
    }
}

/// Compatibility name used at syscall entry points; installs every hook.
pub(crate) fn install_errno_mapper() {
    install();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_nl_layout_matches_linux() {
        let bytes = encode_sockaddr_nl(0x1122_3344, 0x5566_7788);
        assert_eq!(bytes.len(), 12);
        assert_eq!(&bytes[0..2], &AF_NETLINK.to_ne_bytes());
        assert_eq!(&bytes[2..4], &[0, 0]);
        assert_eq!(decode_sockaddr_nl(&bytes), Ok((0x1122_3344, 0x5566_7788)));

        let mut foreign = bytes;
        foreign[0..2].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(decode_sockaddr_nl(&foreign), Err(Errno::EINVAL));
        assert_eq!(decode_sockaddr_nl(&bytes[..11]), Err(Errno::EINVAL));
    }

    #[test]
    fn protocol_and_socket_type_numbers_map_to_neutral_roles() {
        assert_eq!(
            protocol_from_linux(NETLINK_ROUTE),
            Some(NetlinkProtocol::Inventory)
        );
        assert_eq!(
            protocol_from_linux(NETLINK_KOBJECT_UEVENT),
            Some(NetlinkProtocol::DeviceEvents)
        );
        assert_eq!(
            protocol_from_linux(NETLINK_GENERIC),
            Some(NetlinkProtocol::Control)
        );
        assert_eq!(protocol_from_linux(1), None);
        assert_eq!(protocol_to_linux(NetlinkProtocol::Inventory), 0);
        assert_eq!(protocol_to_linux(NetlinkProtocol::DeviceEvents), 15);
        assert_eq!(protocol_to_linux(NetlinkProtocol::Control), 16);
        assert_eq!(socket_type_from_linux(3), Some(NetlinkSocketType::Raw));
        assert_eq!(socket_type_from_linux(2), Some(NetlinkSocketType::Datagram));
        assert_eq!(socket_type_from_linux(1), None);
        assert_eq!(socket_type_to_linux(NetlinkSocketType::Raw), 3);
        assert_eq!(socket_type_to_linux(NetlinkSocketType::Datagram), 2);
    }

    #[test]
    fn sol_netlink_boolean_options_map_to_neutral_options() {
        assert_eq!(
            option_from_linux(NETLINK_PKTINFO),
            Some(NetlinkOption::SourceInfo)
        );
        assert_eq!(
            option_from_linux(NETLINK_BROADCAST_ERROR),
            Some(NetlinkOption::BroadcastErrors)
        );
        assert_eq!(
            option_from_linux(NETLINK_NO_ENOBUFS),
            Some(NetlinkOption::SuppressOverflow)
        );
        assert_eq!(
            option_from_linux(NETLINK_LISTEN_ALL_NSID),
            Some(NetlinkOption::CrossNamespace)
        );
        assert_eq!(
            option_from_linux(NETLINK_CAP_ACK),
            Some(NetlinkOption::CompactAck)
        );
        assert_eq!(
            option_from_linux(NETLINK_EXT_ACK),
            Some(NetlinkOption::ExtendedAck)
        );
        assert_eq!(
            option_from_linux(NETLINK_GET_STRICT_CHK),
            Some(NetlinkOption::StrictCheck)
        );
        assert_eq!(option_from_linux(NETLINK_ADD_MEMBERSHIP), None);
        assert_eq!(option_from_linux(99), None);
        assert_eq!(align(5), 8);
        assert_eq!(KOBJECT_UEVENT_GROUPS, 3);
    }

    #[test]
    fn wire_errno_table_matches_linux_values() {
        assert_eq!(linux_errno(&KernelError::NotFound), 2);
        assert_eq!(linux_errno(&KernelError::InvalidArgument), 22);
        assert_eq!(linux_errno(&KernelError::NoProtocolOption), 92);
        assert_eq!(linux_errno(&KernelError::OperationNotSupported), 95);
        assert_eq!(linux_errno(&KernelError::AddressInUse), 98);
        assert_eq!(linux_errno(&KernelError::NetworkUnreachable), 101);
        assert_eq!(linux_errno(&KernelError::Timeout), 110);
        assert_eq!(linux_errno(&KernelError::HostUnreachable), 113);
    }
}
