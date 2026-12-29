//! Linux rtnetlink numeric mappings for the neutral route inventory model.
//!
//! All Linux wire numbers (`AF_*`, `ARPHRD_*`, `IFF_*`, `IF_OPER_*`,
//! `RT_SCOPE_*`, `RTPROT_*`, `RTN_*`, `RT_TABLE_*`, `RTM_F_*`, `NUD_*`) live
//! in `netlink_uapi`; this module is the single translation boundary between
//! those wire codes and the neutral `kernel_net::network` model.

use crate::dispatch::net::netlink_uapi::{
    AF_INET, AF_INET6, ARPHRD_ETHER, ARPHRD_LOOPBACK, IF_OPER_DORMANT, IF_OPER_DOWN,
    IF_OPER_LOWERLAYERDOWN, IF_OPER_NOTPRESENT, IF_OPER_TESTING, IF_OPER_UNKNOWN, IF_OPER_UP,
    IFF_BROADCAST, IFF_DEBUG, IFF_DORMANT, IFF_DYNAMIC, IFF_ECHO, IFF_LOOPBACK, IFF_LOWER_UP,
    IFF_MASTER, IFF_MULTICAST, IFF_NOARP, IFF_NOTRAILERS, IFF_POINTOPOINT, IFF_PORTSEL,
    IFF_PROMISC, IFF_RUNNING, IFF_SLAVE, IFF_UP, NUD_DELAY, NUD_FAILED, NUD_INCOMPLETE, NUD_NOARP,
    NUD_PERMANENT, NUD_PROBE, NUD_REACHABLE, NUD_STALE, RT_SCOPE_HOST, RT_SCOPE_LINK,
    RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RT_TABLE_DEFAULT, RT_TABLE_LOCAL, RT_TABLE_MAIN,
    RT_TABLE_UNSPEC, RTM_F_CLONED, RTM_F_LOOKUP_TABLE, RTN_ANYCAST, RTN_BLACKHOLE, RTN_BROADCAST,
    RTN_LOCAL, RTN_MULTICAST, RTN_PROHIBIT, RTN_THROW, RTN_UNICAST, RTN_UNREACHABLE, RTN_UNSPEC,
    RTPROT_BOOT, RTPROT_DHCP, RTPROT_KERNEL, RTPROT_RA, RTPROT_REDIRECT, RTPROT_STATIC,
    RTPROT_UNSPEC,
};
use crate::kernel_services::net_api::netlink::route::{
    DeviceType, IpFamily, LinkFlags, NeighborState, OperState, RouteFlags, RouteKind,
    RouteProtocol, RouteScope, RouteTable,
};

pub(crate) fn family_to_wire(family: IpFamily) -> u8 {
    match family {
        IpFamily::V4 => AF_INET,
        IpFamily::V6 => AF_INET6,
    }
}

pub(crate) fn family_from_wire(family: u8) -> Option<IpFamily> {
    match family {
        AF_INET => Some(IpFamily::V4),
        AF_INET6 => Some(IpFamily::V6),
        _ => None,
    }
}

pub(crate) fn link_flags_to_wire(flags: LinkFlags) -> u32 {
    let mut bits = 0u32;
    if flags.contains(LinkFlags::UP) {
        bits |= IFF_UP;
    }
    if flags.contains(LinkFlags::BROADCAST) {
        bits |= IFF_BROADCAST;
    }
    if flags.contains(LinkFlags::DEBUG) {
        bits |= IFF_DEBUG;
    }
    if flags.contains(LinkFlags::LOOPBACK) {
        bits |= IFF_LOOPBACK;
    }
    if flags.contains(LinkFlags::POINTOPOINT) {
        bits |= IFF_POINTOPOINT;
    }
    if flags.contains(LinkFlags::NOTRAILERS) {
        bits |= IFF_NOTRAILERS;
    }
    if flags.contains(LinkFlags::RUNNING) {
        bits |= IFF_RUNNING;
    }
    if flags.contains(LinkFlags::NOARP) {
        bits |= IFF_NOARP;
    }
    if flags.contains(LinkFlags::PROMISC) {
        bits |= IFF_PROMISC;
    }
    if flags.contains(LinkFlags::MASTER) {
        bits |= IFF_MASTER;
    }
    if flags.contains(LinkFlags::SLAVE) {
        bits |= IFF_SLAVE;
    }
    if flags.contains(LinkFlags::MULTICAST) {
        bits |= IFF_MULTICAST;
    }
    if flags.contains(LinkFlags::PORTSEL) {
        bits |= IFF_PORTSEL;
    }
    if flags.contains(LinkFlags::DYNAMIC) {
        bits |= IFF_DYNAMIC;
    }
    if flags.contains(LinkFlags::LOWER_UP) {
        bits |= IFF_LOWER_UP;
    }
    if flags.contains(LinkFlags::DORMANT) {
        bits |= IFF_DORMANT;
    }
    if flags.contains(LinkFlags::ECHO) {
        bits |= IFF_ECHO;
    }
    bits
}

pub(crate) fn link_flags_from_wire(bits: u32) -> LinkFlags {
    let mut flags = LinkFlags::EMPTY;
    if bits & IFF_UP != 0 {
        flags |= LinkFlags::UP;
    }
    if bits & IFF_BROADCAST != 0 {
        flags |= LinkFlags::BROADCAST;
    }
    if bits & IFF_DEBUG != 0 {
        flags |= LinkFlags::DEBUG;
    }
    if bits & IFF_LOOPBACK != 0 {
        flags |= LinkFlags::LOOPBACK;
    }
    if bits & IFF_POINTOPOINT != 0 {
        flags |= LinkFlags::POINTOPOINT;
    }
    if bits & IFF_NOTRAILERS != 0 {
        flags |= LinkFlags::NOTRAILERS;
    }
    if bits & IFF_RUNNING != 0 {
        flags |= LinkFlags::RUNNING;
    }
    if bits & IFF_NOARP != 0 {
        flags |= LinkFlags::NOARP;
    }
    if bits & IFF_PROMISC != 0 {
        flags |= LinkFlags::PROMISC;
    }
    if bits & IFF_MASTER != 0 {
        flags |= LinkFlags::MASTER;
    }
    if bits & IFF_SLAVE != 0 {
        flags |= LinkFlags::SLAVE;
    }
    if bits & IFF_MULTICAST != 0 {
        flags |= LinkFlags::MULTICAST;
    }
    if bits & IFF_PORTSEL != 0 {
        flags |= LinkFlags::PORTSEL;
    }
    if bits & IFF_DYNAMIC != 0 {
        flags |= LinkFlags::DYNAMIC;
    }
    if bits & IFF_LOWER_UP != 0 {
        flags |= LinkFlags::LOWER_UP;
    }
    if bits & IFF_DORMANT != 0 {
        flags |= LinkFlags::DORMANT;
    }
    if bits & IFF_ECHO != 0 {
        flags |= LinkFlags::ECHO;
    }
    flags
}

pub(crate) fn device_type_to_wire(kind: DeviceType) -> u16 {
    match kind {
        DeviceType::Loopback => ARPHRD_LOOPBACK,
        DeviceType::Ethernet => ARPHRD_ETHER,
        DeviceType::Other(value) => value,
    }
}

pub(crate) fn device_type_from_wire(kind: u16) -> DeviceType {
    if kind == ARPHRD_LOOPBACK {
        DeviceType::Loopback
    } else if kind == ARPHRD_ETHER {
        DeviceType::Ethernet
    } else {
        DeviceType::Other(kind)
    }
}

pub(crate) fn operstate_to_wire(state: OperState) -> u8 {
    match state {
        OperState::Unknown => IF_OPER_UNKNOWN,
        OperState::NotPresent => IF_OPER_NOTPRESENT,
        OperState::Down => IF_OPER_DOWN,
        OperState::LowerLayerDown => IF_OPER_LOWERLAYERDOWN,
        OperState::Testing => IF_OPER_TESTING,
        OperState::Dormant => IF_OPER_DORMANT,
        OperState::Up => IF_OPER_UP,
    }
}

pub(crate) fn operstate_from_wire(state: u8) -> OperState {
    match state {
        IF_OPER_NOTPRESENT => OperState::NotPresent,
        IF_OPER_DOWN => OperState::Down,
        IF_OPER_LOWERLAYERDOWN => OperState::LowerLayerDown,
        IF_OPER_TESTING => OperState::Testing,
        IF_OPER_DORMANT => OperState::Dormant,
        IF_OPER_UP => OperState::Up,
        _ => OperState::Unknown,
    }
}

pub(crate) fn scope_to_wire(scope: RouteScope) -> u8 {
    match scope {
        RouteScope::Universe => RT_SCOPE_UNIVERSE,
        RouteScope::Link => RT_SCOPE_LINK,
        RouteScope::Host => RT_SCOPE_HOST,
        RouteScope::Nowhere => RT_SCOPE_NOWHERE,
        RouteScope::Other(value) => value,
    }
}

pub(crate) fn scope_from_wire(scope: u8) -> RouteScope {
    match scope {
        RT_SCOPE_UNIVERSE => RouteScope::Universe,
        RT_SCOPE_LINK => RouteScope::Link,
        RT_SCOPE_HOST => RouteScope::Host,
        RT_SCOPE_NOWHERE => RouteScope::Nowhere,
        other => RouteScope::Other(other),
    }
}

pub(crate) fn protocol_to_wire(protocol: RouteProtocol) -> u8 {
    match protocol {
        RouteProtocol::Unspec => RTPROT_UNSPEC,
        RouteProtocol::Redirect => RTPROT_REDIRECT,
        RouteProtocol::Kernel => RTPROT_KERNEL,
        RouteProtocol::Boot => RTPROT_BOOT,
        RouteProtocol::Static => RTPROT_STATIC,
        RouteProtocol::RouterAdvert => RTPROT_RA,
        RouteProtocol::Dhcp => RTPROT_DHCP,
        RouteProtocol::Other(value) => value,
    }
}

pub(crate) fn protocol_from_wire(protocol: u8) -> RouteProtocol {
    match protocol {
        RTPROT_UNSPEC => RouteProtocol::Unspec,
        RTPROT_REDIRECT => RouteProtocol::Redirect,
        RTPROT_KERNEL => RouteProtocol::Kernel,
        RTPROT_BOOT => RouteProtocol::Boot,
        RTPROT_STATIC => RouteProtocol::Static,
        RTPROT_RA => RouteProtocol::RouterAdvert,
        RTPROT_DHCP => RouteProtocol::Dhcp,
        other => RouteProtocol::Other(other),
    }
}

pub(crate) fn kind_to_wire(kind: RouteKind) -> u8 {
    match kind {
        RouteKind::Unspec => RTN_UNSPEC,
        RouteKind::Unicast => RTN_UNICAST,
        RouteKind::Local => RTN_LOCAL,
        RouteKind::Broadcast => RTN_BROADCAST,
        RouteKind::Anycast => RTN_ANYCAST,
        RouteKind::Multicast => RTN_MULTICAST,
        RouteKind::Blackhole => RTN_BLACKHOLE,
        RouteKind::Unreachable => RTN_UNREACHABLE,
        RouteKind::Prohibit => RTN_PROHIBIT,
        RouteKind::Throw => RTN_THROW,
        RouteKind::Other(value) => value,
    }
}

pub(crate) fn kind_from_wire(kind: u8) -> RouteKind {
    match kind {
        RTN_UNSPEC => RouteKind::Unspec,
        RTN_UNICAST => RouteKind::Unicast,
        RTN_LOCAL => RouteKind::Local,
        RTN_BROADCAST => RouteKind::Broadcast,
        RTN_ANYCAST => RouteKind::Anycast,
        RTN_MULTICAST => RouteKind::Multicast,
        RTN_BLACKHOLE => RouteKind::Blackhole,
        RTN_UNREACHABLE => RouteKind::Unreachable,
        RTN_PROHIBIT => RouteKind::Prohibit,
        RTN_THROW => RouteKind::Throw,
        other => RouteKind::Other(other),
    }
}

/// Decode a request `rtm_type`/`ndm_type`; zero selects unicast as in Linux.
pub(crate) fn request_kind_from_wire(kind: u8) -> RouteKind {
    if kind == RTN_UNSPEC {
        RouteKind::Unicast
    } else {
        kind_from_wire(kind)
    }
}

pub(crate) fn table_to_wire(table: RouteTable) -> u32 {
    match table {
        RouteTable::Unspec => RT_TABLE_UNSPEC,
        RouteTable::Default => RT_TABLE_DEFAULT,
        RouteTable::Main => RT_TABLE_MAIN,
        RouteTable::Local => RT_TABLE_LOCAL,
        RouteTable::Other(value) => value,
    }
}

pub(crate) fn table_from_wire(number: u32) -> RouteTable {
    match number {
        RT_TABLE_UNSPEC => RouteTable::Unspec,
        RT_TABLE_DEFAULT => RouteTable::Default,
        RT_TABLE_MAIN => RouteTable::Main,
        RT_TABLE_LOCAL => RouteTable::Local,
        value => RouteTable::Other(value),
    }
}

pub(crate) fn route_flags_to_wire(flags: RouteFlags) -> u32 {
    let mut bits = 0u32;
    if flags.contains(RouteFlags::CLONED) {
        bits |= RTM_F_CLONED;
    }
    if flags.contains(RouteFlags::LOOKUP_TABLE) {
        bits |= RTM_F_LOOKUP_TABLE;
    }
    bits
}

pub(crate) fn route_flags_from_wire(bits: u32) -> RouteFlags {
    let mut flags = RouteFlags::EMPTY;
    if bits & RTM_F_CLONED != 0 {
        flags |= RouteFlags::CLONED;
    }
    if bits & RTM_F_LOOKUP_TABLE != 0 {
        flags |= RouteFlags::LOOKUP_TABLE;
    }
    flags
}

pub(crate) fn neighbor_state_to_wire(state: NeighborState) -> u16 {
    let mut bits = 0u16;
    if state.contains(NeighborState::INCOMPLETE) {
        bits |= NUD_INCOMPLETE;
    }
    if state.contains(NeighborState::REACHABLE) {
        bits |= NUD_REACHABLE;
    }
    if state.contains(NeighborState::STALE) {
        bits |= NUD_STALE;
    }
    if state.contains(NeighborState::DELAY) {
        bits |= NUD_DELAY;
    }
    if state.contains(NeighborState::PROBE) {
        bits |= NUD_PROBE;
    }
    if state.contains(NeighborState::FAILED) {
        bits |= NUD_FAILED;
    }
    if state.contains(NeighborState::NOARP) {
        bits |= NUD_NOARP;
    }
    if state.contains(NeighborState::PERMANENT) {
        bits |= NUD_PERMANENT;
    }
    bits
}

pub(crate) fn neighbor_state_from_wire(bits: u16) -> NeighborState {
    let mut state = NeighborState::EMPTY;
    if bits & NUD_INCOMPLETE != 0 {
        state |= NeighborState::INCOMPLETE;
    }
    if bits & NUD_REACHABLE != 0 {
        state |= NeighborState::REACHABLE;
    }
    if bits & NUD_STALE != 0 {
        state |= NeighborState::STALE;
    }
    if bits & NUD_DELAY != 0 {
        state |= NeighborState::DELAY;
    }
    if bits & NUD_PROBE != 0 {
        state |= NeighborState::PROBE;
    }
    if bits & NUD_FAILED != 0 {
        state |= NeighborState::FAILED;
    }
    if bits & NUD_NOARP != 0 {
        state |= NeighborState::NOARP;
    }
    if bits & NUD_PERMANENT != 0 {
        state |= NeighborState::PERMANENT;
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::net::netlink_uapi::*;

    #[test]
    fn link_flags_translate_all_wire_bits() {
        let pairs = [
            (IFF_UP, LinkFlags::UP),
            (IFF_BROADCAST, LinkFlags::BROADCAST),
            (IFF_DEBUG, LinkFlags::DEBUG),
            (IFF_LOOPBACK, LinkFlags::LOOPBACK),
            (IFF_POINTOPOINT, LinkFlags::POINTOPOINT),
            (IFF_NOTRAILERS, LinkFlags::NOTRAILERS),
            (IFF_RUNNING, LinkFlags::RUNNING),
            (IFF_NOARP, LinkFlags::NOARP),
            (IFF_PROMISC, LinkFlags::PROMISC),
            (IFF_MASTER, LinkFlags::MASTER),
            (IFF_SLAVE, LinkFlags::SLAVE),
            (IFF_MULTICAST, LinkFlags::MULTICAST),
            (IFF_PORTSEL, LinkFlags::PORTSEL),
            (IFF_DYNAMIC, LinkFlags::DYNAMIC),
            (IFF_LOWER_UP, LinkFlags::LOWER_UP),
            (IFF_DORMANT, LinkFlags::DORMANT),
            (IFF_ECHO, LinkFlags::ECHO),
        ];
        let mut wire = 0;
        let mut neutral = LinkFlags::EMPTY;
        for (wire_bit, flag) in pairs {
            assert_eq!(link_flags_to_wire(flag), wire_bit);
            assert_eq!(link_flags_from_wire(wire_bit), flag);
            wire |= wire_bit;
            neutral |= flag;
        }
        assert_eq!(link_flags_to_wire(neutral), wire);
        assert_eq!(link_flags_from_wire(wire), neutral);
    }

    #[test]
    fn route_profile_enums_translate_roundtrip() {
        assert_eq!(
            family_from_wire(family_to_wire(IpFamily::V4)),
            Some(IpFamily::V4)
        );
        assert_eq!(
            family_from_wire(family_to_wire(IpFamily::V6)),
            Some(IpFamily::V6)
        );
        assert_eq!(family_from_wire(99), None);
        assert_eq!(
            device_type_to_wire(device_type_from_wire(ARPHRD_LOOPBACK)),
            ARPHRD_LOOPBACK
        );
        assert_eq!(
            device_type_to_wire(device_type_from_wire(ARPHRD_ETHER)),
            ARPHRD_ETHER
        );
        assert_eq!(device_type_to_wire(DeviceType::Other(7)), 7);
        assert_eq!(
            operstate_to_wire(operstate_from_wire(IF_OPER_UP)),
            IF_OPER_UP
        );
        assert_eq!(scope_to_wire(scope_from_wire(RT_SCOPE_LINK)), RT_SCOPE_LINK);
        assert_eq!(
            protocol_to_wire(protocol_from_wire(RTPROT_DHCP)),
            RTPROT_DHCP
        );
        assert_eq!(kind_to_wire(kind_from_wire(RTN_BLACKHOLE)), RTN_BLACKHOLE);
        assert_eq!(request_kind_from_wire(RTN_UNSPEC), RouteKind::Unicast);
        assert_eq!(table_to_wire(table_from_wire(RT_TABLE_MAIN)), RT_TABLE_MAIN);
        assert_eq!(
            route_flags_to_wire(route_flags_from_wire(RTM_F_CLONED)),
            RTM_F_CLONED
        );
        assert_eq!(
            neighbor_state_to_wire(neighbor_state_from_wire(NUD_PERMANENT)),
            NUD_PERMANENT
        );
    }
}
