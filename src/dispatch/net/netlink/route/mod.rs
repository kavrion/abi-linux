#![allow(unused_imports)]
//! Linux rtnetlink request dispatcher, event encoders and hook registration.
//!
//! The neutral route inventory and provider state remain in `kernel-net`; this
//! module owns the Linux wire codec and translates between rtnetlink messages
//! and the neutral inventory API.

pub(crate) mod linux;
mod request;
mod route_request;
mod route_wire;
mod wire;

use kernel_core::{KernelError, KernelResult};

use crate::dispatch::net::netlink_uapi::{
    RTM_DELADDR, RTM_DELLINK, RTM_DELNEIGH, RTM_DELROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWNEIGH,
    RTM_NEWROUTE, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV6_ROUTE,
    RTNLGRP_LINK, RTNLGRP_NEIGH,
};
use crate::kernel_services::net_api::netlink::broadcast_group_message;

pub(crate) use super::{
    NetlinkProtocol, NetlinkSocket, NetlinkSocketType, broadcast_uevent, install, wire_errno,
};
pub(crate) use crate::dispatch::net::netlink_uapi::*;
pub(crate) use crate::kernel_services::net_api::netlink::route::{
    DEFAULT_LOOPBACK_IFINDEX, DEFAULT_LOOPBACK_KIND, DEFAULT_LOOPBACK_MTU, DEFAULT_LOOPBACK_NAME,
    DEFAULT_LOOPBACK_TXQLEN, DeviceType, IpFamily, LinkFlags, NeighborState, OperState, RouteAddr,
    RouteEntry, RouteFlags, RouteIp, RouteKind, RouteLink, RouteNeighbor, RouteProtocol,
    RouteProvider, RouteScope, RouteSnapshot, RouteTable, apply_add_addr, apply_add_neighbor,
    apply_add_route, apply_del_addr, apply_del_neighbor, apply_del_route, apply_link_flags,
    broadcast_route_addr, broadcast_route_entry, broadcast_route_link, broadcast_route_neighbor,
    clear_route_provider, route_exists, route_snapshot, set_route_provider,
};
pub(crate) use route_wire::{
    NdMsg, RtMsg, attr_ip, attr_u32, encode_neighbor_event, encode_route_event, find_attr,
    parse_payload_attrs, push_neighbor_message, push_route_message,
};
pub(crate) use wire::{
    IfAddrMsg, IfInfoMsg, attr_payload, parse_attr_string, parse_attrs, parse_ipv4_attr, push_ack,
    push_addr_message, push_attr, push_done, push_errno, push_error_code, push_link_message,
    push_message,
};

/// Process one or more route requests from a kernel-bound datagram.
pub(crate) fn handle_request(
    socket: &crate::kernel_services::net_api::netlink::MessageSocket,
    sender_pid: u32,
    payload: &[u8],
) -> KernelResult<usize> {
    let patched = if payload.len() >= crate::dispatch::net::netlink_uapi::NLMSG_HDRLEN
        && payload[12..16] == [0, 0, 0, 0]
    {
        let mut copy = payload.to_vec();
        copy[12..16].copy_from_slice(&sender_pid.to_le_bytes());
        Some(copy)
    } else {
        None
    };
    let request = patched.as_deref().unwrap_or(payload);
    let replies = request::dispatch(request)?;
    if replies.is_empty() {
        return Ok(payload.len());
    }
    if socket.queue_kernel_reply(replies) {
        Ok(payload.len())
    } else {
        Err(KernelError::WouldBlock)
    }
}

pub(crate) fn broadcast_link(link: &RouteLink, added: bool) -> usize {
    let msg_type = if added { RTM_NEWLINK } else { RTM_DELLINK };
    let message = wire::encode_link_event(msg_type, link);
    broadcast_group_message(
        crate::kernel_services::net_api::netlink::MessageProtocol::Inventory,
        RTNLGRP_LINK,
        &message,
    )
}

pub(crate) fn broadcast_addr(addr: &RouteAddr, added: bool) -> usize {
    let group = match addr.address {
        crate::kernel_services::net_api::netlink::route::RouteIp::V4(_) => RTNLGRP_IPV4_IFADDR,
        crate::kernel_services::net_api::netlink::route::RouteIp::V6(_) => RTNLGRP_IPV6_IFADDR,
    };
    let fallback = if addr.label.is_empty() {
        let snapshot = route_snapshot();
        match snapshot.link_name(addr.ifindex) {
            Some(name) => alloc::string::String::from(name),
            None => alloc::string::String::new(),
        }
    } else {
        alloc::string::String::new()
    };
    let msg_type = if added { RTM_NEWADDR } else { RTM_DELADDR };
    let message = wire::encode_addr_event(msg_type, addr, &fallback);
    broadcast_group_message(
        crate::kernel_services::net_api::netlink::MessageProtocol::Inventory,
        group,
        &message,
    )
}

pub(crate) fn broadcast_entry(route: &RouteEntry, added: bool) -> usize {
    let group = match route.family {
        IpFamily::V4 => RTNLGRP_IPV4_ROUTE,
        IpFamily::V6 => RTNLGRP_IPV6_ROUTE,
    };
    let msg_type = if added { RTM_NEWROUTE } else { RTM_DELROUTE };
    let message = route_wire::encode_route_event(msg_type, route);
    broadcast_group_message(
        crate::kernel_services::net_api::netlink::MessageProtocol::Inventory,
        group,
        &message,
    )
}

pub(crate) fn broadcast_neighbor(neighbor: &RouteNeighbor, added: bool) -> usize {
    let msg_type = if added { RTM_NEWNEIGH } else { RTM_DELNEIGH };
    let message = route_wire::encode_neighbor_event(msg_type, neighbor);
    broadcast_group_message(
        crate::kernel_services::net_api::netlink::MessageProtocol::Inventory,
        RTNLGRP_NEIGH,
        &message,
    )
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod hotplug_tests;

#[cfg(test)]
mod link_tests;

#[cfg(test)]
mod provider_tests;

#[cfg(test)]
mod route_tests;
