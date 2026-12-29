//! Linux rtnetlink route/neighbor wire codec.

#![allow(dead_code, clippy::wrong_self_convention)]

use alloc::vec::Vec;

use crate::kernel_services::net_api::netlink::route::{
    IpFamily, RouteEntry, RouteIp, RouteNeighbor,
};
use kernel_core::{KernelError, KernelResult};

use super::super::wire::NlMsgFlags;
use super::linux::{
    family_to_wire, kind_to_wire, neighbor_state_to_wire, protocol_to_wire, route_flags_to_wire,
    scope_to_wire, table_to_wire,
};
use super::wire::{attr_payload, parse_attrs, push_attr, push_message};
use crate::dispatch::net::netlink_uapi::{
    NDA_CACHEINFO, NDA_CACHEINFO_LEN, NDA_DST, NDA_LLADDR, RT_TABLE_MAIN, RTA_DST, RTA_GATEWAY,
    RTA_OIF, RTA_PREFSRC, RTA_PRIORITY, RTA_TABLE,
};

/// `struct rtmsg` (12 bytes, little-endian on the wire).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RtMsg {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub protocol: u8,
    pub scope: u8,
    pub route_type: u8,
    pub flags: u32,
}

impl RtMsg {
    pub const LEN: usize = 12;

    pub fn parse(bytes: &[u8]) -> KernelResult<Self> {
        if bytes.len() < Self::LEN {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            family: bytes[0],
            dst_len: bytes[1],
            src_len: bytes[2],
            tos: bytes[3],
            table: bytes[4],
            protocol: bytes[5],
            scope: bytes[6],
            route_type: bytes[7],
            flags: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        })
    }

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = self.family;
        out[1] = self.dst_len;
        out[2] = self.src_len;
        out[3] = self.tos;
        out[4] = self.table;
        out[5] = self.protocol;
        out[6] = self.scope;
        out[7] = self.route_type;
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out
    }
}

/// `struct ndmsg` (12 bytes, little-endian on the wire).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NdMsg {
    pub family: u8,
    pub pad1: u8,
    pub pad2: u16,
    pub index: u32,
    pub state: u16,
    pub flags: u8,
    pub route_type: u8,
}

impl NdMsg {
    pub const LEN: usize = 12;

    pub fn parse(bytes: &[u8]) -> KernelResult<Self> {
        if bytes.len() < Self::LEN {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            family: bytes[0],
            pad1: bytes[1],
            pad2: u16::from_le_bytes([bytes[2], bytes[3]]),
            index: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            state: u16::from_le_bytes([bytes[8], bytes[9]]),
            flags: bytes[10],
            route_type: bytes[11],
        })
    }

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = self.family;
        out[1] = self.pad1;
        out[2..4].copy_from_slice(&self.pad2.to_le_bytes());
        out[4..8].copy_from_slice(&self.index.to_le_bytes());
        out[8..10].copy_from_slice(&self.state.to_le_bytes());
        out[10] = self.flags;
        out[11] = self.route_type;
        out
    }
}

fn push_u32_attr(out: &mut Vec<u8>, attr_type: u16, value: u32) {
    push_attr(out, attr_type, &value.to_le_bytes());
}

fn push_ip_attr(out: &mut Vec<u8>, attr_type: u16, address: RouteIp) {
    let (bytes, len) = address.octets();
    push_attr(out, attr_type, &bytes[..len]);
}

/// Decode a 32-bit attribute payload.
pub(crate) fn attr_u32(bytes: &[u8]) -> KernelResult<u32> {
    if bytes.len() < 4 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Decode an address attribute for `family`.
pub(crate) fn attr_ip(family: IpFamily, bytes: &[u8]) -> KernelResult<RouteIp> {
    RouteIp::from_bytes(family, bytes)
}

/// Parse route/neighbor attributes after a fixed header.
pub(crate) fn parse_payload_attrs(
    payload: &[u8],
    header_len: usize,
) -> KernelResult<Vec<(u16, &[u8])>> {
    if payload.len() < header_len {
        return Err(KernelError::InvalidArgument);
    }
    parse_attrs(&payload[header_len..])
}

/// Find one attribute payload by type.
pub(crate) fn find_attr<'a>(attrs: &[(u16, &'a [u8])], wanted: u16) -> Option<&'a [u8]> {
    attr_payload(attrs, wanted)
}

/// Append `RTM_NEWROUTE`/`RTM_DELROUTE` with standard route attributes.
pub(crate) fn push_route_message(
    out: &mut Vec<u8>,
    msg_type: u16,
    flags: NlMsgFlags,
    seq: u32,
    pid: u32,
    route: &RouteEntry,
) {
    let mut payload = Vec::new();
    let table = table_to_wire(route.table);
    let rtm = RtMsg {
        family: family_to_wire(route.family),
        dst_len: route.prefix_len,
        src_len: 0,
        tos: route.tos,
        table: u8::try_from(table).unwrap_or(RT_TABLE_MAIN as u8),
        protocol: protocol_to_wire(route.protocol),
        scope: scope_to_wire(route.scope),
        route_type: kind_to_wire(route.route_type),
        flags: route_flags_to_wire(route.flags),
    };
    payload.extend_from_slice(&rtm.to_bytes());
    if !route.destination.is_unspecified() {
        push_ip_attr(&mut payload, RTA_DST, route.destination);
    }
    if route.ifindex != 0 {
        push_u32_attr(&mut payload, RTA_OIF, route.ifindex);
    }
    if let Some(gateway) = route.gateway {
        push_ip_attr(&mut payload, RTA_GATEWAY, gateway);
    }
    if route.priority != 0 {
        push_u32_attr(&mut payload, RTA_PRIORITY, route.priority);
    }
    if let Some(prefsrc) = route.prefsrc {
        push_ip_attr(&mut payload, RTA_PREFSRC, prefsrc);
    }
    push_u32_attr(&mut payload, RTA_TABLE, table);
    push_message(out, msg_type, flags, seq, pid, &payload);
}

/// Append `RTM_NEWNEIGH`/`RTM_DELNEIGH` with standard neighbor attributes.
pub(crate) fn push_neighbor_message(
    out: &mut Vec<u8>,
    msg_type: u16,
    flags: NlMsgFlags,
    seq: u32,
    pid: u32,
    neighbor: &RouteNeighbor,
) {
    let mut payload = Vec::new();
    let ndm = NdMsg {
        family: family_to_wire(neighbor.family),
        pad1: 0,
        pad2: 0,
        index: neighbor.ifindex,
        state: neighbor_state_to_wire(neighbor.state),
        flags: neighbor.flags,
        route_type: kind_to_wire(neighbor.route_type),
    };
    payload.extend_from_slice(&ndm.to_bytes());
    push_ip_attr(&mut payload, NDA_DST, neighbor.destination);
    push_attr(&mut payload, NDA_LLADDR, &neighbor.link_address.octets());
    push_attr(&mut payload, NDA_CACHEINFO, &[0u8; NDA_CACHEINFO_LEN]);
    push_message(out, msg_type, flags, seq, pid, &payload);
}

/// Build a broadcast route notification datagram.
pub(crate) fn encode_route_event(msg_type: u16, route: &RouteEntry) -> Vec<u8> {
    let mut message = Vec::new();
    push_route_message(&mut message, msg_type, NlMsgFlags::empty(), 0, 0, route);
    message
}

/// Build a broadcast neighbor notification datagram.
pub(crate) fn encode_neighbor_event(msg_type: u16, neighbor: &RouteNeighbor) -> Vec<u8> {
    let mut message = Vec::new();
    push_neighbor_message(&mut message, msg_type, NlMsgFlags::empty(), 0, 0, neighbor);
    message
}
