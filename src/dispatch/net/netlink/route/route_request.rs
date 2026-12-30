//! rtnetlink route and neighbor request handling.

use alloc::vec::Vec;

use crate::kernel_services::net_api::addr::MacAddr;
use crate::kernel_services::net_api::netlink::route::{
    NeighborState, RouteEntry, RouteFlags, RouteIp, RouteNeighbor, apply_add_neighbor,
    apply_add_route, apply_del_neighbor, apply_del_route, route_exists, route_snapshot,
};
use kernel_core::{KernelError, KernelResult};

use crate::dispatch::net::netlink_uapi::{
    AF_INET, AF_INET6, AF_UNSPEC, NDA_DST, NDA_LLADDR, RTA_DST, RTA_GATEWAY, RTA_MULTIPATH,
    RTA_OIF, RTA_PREFSRC, RTA_PRIORITY, RTA_SRC, RTA_TABLE, RTA_VIA, RTM_F_CLONED, RTPROT_UNSPEC,
};

use super::super::wire::{NetlinkMessage, NlMsgFlags};
use super::linux::{
    family_from_wire, family_to_wire, kind_from_wire, neighbor_state_from_wire, protocol_from_wire,
    request_kind_from_wire, route_flags_from_wire, scope_from_wire, table_from_wire,
};
use super::route_wire::{
    NdMsg, RtMsg, attr_ip, attr_u32, find_attr, parse_payload_attrs, push_neighbor_message,
    push_route_message,
};
use super::wire::push_done;

const NLM_F_EXCL: u16 = 0x200;

type AttrList<'a> = Vec<(u16, &'a [u8])>;

pub(crate) fn route_request_payload<'a>(
    message: &NetlinkMessage<'a>,
) -> KernelResult<(RtMsg, AttrList<'a>)> {
    let rtm = RtMsg::parse(message.payload)?;
    let attrs = parse_payload_attrs(message.payload, RtMsg::LEN)?;
    Ok((rtm, attrs))
}

fn route_table_from_request(rtm: RtMsg, attrs: &[(u16, &[u8])]) -> KernelResult<super::RouteTable> {
    match find_attr(attrs, RTA_TABLE) {
        Some(bytes) => Ok(table_from_wire(attr_u32(bytes)?)),
        None if rtm.table == 0 => Ok(super::RouteTable::Main),
        None => Ok(table_from_wire(u32::from(rtm.table))),
    }
}

fn build_route_entry(rtm: RtMsg, attrs: &[(u16, &[u8])]) -> KernelResult<RouteEntry> {
    if rtm.family != AF_INET && rtm.family != AF_INET6 {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    let family = family_from_wire(rtm.family).ok_or(KernelError::AddressFamilyNotSupported)?;
    if rtm.src_len != 0 || find_attr(attrs, RTA_SRC).is_some() {
        return Err(KernelError::OperationNotSupported);
    }
    if find_attr(attrs, RTA_MULTIPATH).is_some() || find_attr(attrs, RTA_VIA).is_some() {
        return Err(KernelError::OperationNotSupported);
    }
    let destination = match find_attr(attrs, RTA_DST) {
        Some(bytes) => attr_ip(family, bytes)?,
        None => match family {
            super::IpFamily::V4 => {
                RouteIp::V4(crate::kernel_services::net_api::addr::Ipv4Addr::ANY)
            }
            super::IpFamily::V6 => RouteIp::V6([0u8; 16]),
        },
    };
    if rtm.dst_len > destination.prefix_limit() {
        return Err(KernelError::InvalidArgument);
    }
    let gateway = match find_attr(attrs, RTA_GATEWAY) {
        Some(bytes) => Some(attr_ip(family, bytes)?),
        None => None,
    };
    let prefsrc = match find_attr(attrs, RTA_PREFSRC) {
        Some(bytes) => Some(attr_ip(family, bytes)?),
        None => None,
    };
    let ifindex = match find_attr(attrs, RTA_OIF) {
        Some(bytes) => attr_u32(bytes)?,
        None => 0,
    };
    let priority = match find_attr(attrs, RTA_PRIORITY) {
        Some(bytes) => attr_u32(bytes)?,
        None => 0,
    };
    Ok(RouteEntry {
        family,
        destination,
        prefix_len: rtm.dst_len,
        tos: rtm.tos,
        table: route_table_from_request(rtm, attrs)?,
        protocol: protocol_from_wire(rtm.protocol),
        scope: scope_from_wire(rtm.scope),
        route_type: request_kind_from_wire(rtm.route_type),
        flags: route_flags_from_wire(rtm.flags),
        ifindex,
        gateway,
        priority,
        prefsrc,
    })
}

pub(crate) fn handle_get_route(
    message: &NetlinkMessage<'_>,
    flags: NlMsgFlags,
    replies: &mut Vec<u8>,
) -> KernelResult<()> {
    if flags.contains(NlMsgFlags::DUMP) {
        let (rtm, attrs) = if message.payload.is_empty() {
            (RtMsg::default(), Vec::new())
        } else {
            route_request_payload(message)?
        };
        let table_filter = if rtm.table != 0 {
            Some(table_from_wire(u32::from(rtm.table)))
        } else {
            match find_attr(&attrs, RTA_TABLE) {
                Some(bytes) => Some(table_from_wire(attr_u32(bytes)?)),
                None => None,
            }
        };
        let protocol_filter =
            (rtm.protocol != RTPROT_UNSPEC).then(|| protocol_from_wire(rtm.protocol));
        let kind_filter = (rtm.route_type != 0).then(|| kind_from_wire(rtm.route_type));
        let snapshot = route_snapshot();
        for route in &snapshot.routes {
            if rtm.family != AF_UNSPEC && family_to_wire(route.family) != rtm.family {
                continue;
            }
            if let Some(table) = table_filter
                && route.table != table
            {
                continue;
            }
            if let Some(protocol) = protocol_filter
                && route.protocol != protocol
            {
                continue;
            }
            if let Some(kind) = kind_filter
                && route.route_type != kind
            {
                continue;
            }
            push_route_message(
                replies,
                crate::dispatch::net::netlink_uapi::RTM_NEWROUTE,
                NlMsgFlags::MULTI,
                message.header.seq,
                message.header.pid,
                route,
            );
        }
        push_done(replies, &message.header);
        return Ok(());
    }
    let (rtm, attrs) = route_request_payload(message)?;
    if rtm.family != AF_INET && rtm.family != AF_INET6 {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    let family = family_from_wire(rtm.family).ok_or(KernelError::AddressFamilyNotSupported)?;
    let Some(dst_bytes) = find_attr(&attrs, RTA_DST) else {
        return Err(KernelError::InvalidArgument);
    };
    let destination = RouteIp::from_bytes(family, dst_bytes)?;
    let table_filter = if rtm.table != 0 {
        Some(table_from_wire(u32::from(rtm.table)))
    } else {
        match find_attr(&attrs, RTA_TABLE) {
            Some(bytes) => Some(table_from_wire(attr_u32(bytes)?)),
            None => None,
        }
    };
    let protocol_filter = (rtm.protocol != RTPROT_UNSPEC).then(|| protocol_from_wire(rtm.protocol));
    let oif = match find_attr(&attrs, RTA_OIF) {
        Some(bytes) => Some(attr_u32(bytes)?),
        None => None,
    };
    let snapshot = route_snapshot();
    let found = snapshot
        .routes
        .iter()
        .filter(|route| {
            route.family == family
                && route.prefix_matches(destination)
                && table_filter.is_none_or(|table| route.table == table)
                && oif.is_none_or(|ifindex| route.ifindex == ifindex)
                && protocol_filter.is_none_or(|protocol| route.protocol == protocol)
        })
        .max_by_key(|route| route.prefix_len);
    let Some(route) = found else {
        return Err(KernelError::NetworkUnreachable);
    };
    let mut reply_route = route.clone();
    reply_route.flags |= RouteFlags::CLONED;
    push_route_message(
        replies,
        crate::dispatch::net::netlink_uapi::RTM_NEWROUTE,
        NlMsgFlags::empty(),
        message.header.seq,
        message.header.pid,
        &reply_route,
    );
    Ok(())
}

pub(crate) fn handle_new_route(
    message: &NetlinkMessage<'_>,
    _flags: NlMsgFlags,
) -> KernelResult<()> {
    let (rtm, attrs) = route_request_payload(message)?;
    let route = build_route_entry(rtm, &attrs)?;
    let exclusive = message.header.flags & NLM_F_EXCL != 0;
    if exclusive && route_exists(&route) {
        return Err(KernelError::AlreadyExists);
    }
    apply_add_route(&route)
}

pub(crate) fn handle_del_route(message: &NetlinkMessage<'_>) -> KernelResult<()> {
    let (rtm, attrs) = route_request_payload(message)?;
    let route = build_route_entry(rtm, &attrs)?;
    apply_del_route(&route)
}

fn build_neighbor(message: &NetlinkMessage<'_>) -> KernelResult<RouteNeighbor> {
    let ndm = NdMsg::parse(message.payload)?;
    let attrs = parse_payload_attrs(message.payload, NdMsg::LEN)?;
    if ndm.family != AF_INET && ndm.family != AF_INET6 {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    let family = family_from_wire(ndm.family).ok_or(KernelError::AddressFamilyNotSupported)?;
    if ndm.index == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let Some(dst_bytes) = find_attr(&attrs, NDA_DST) else {
        return Err(KernelError::InvalidArgument);
    };
    let destination = attr_ip(family, dst_bytes)?;
    let link_address = match find_attr(&attrs, NDA_LLADDR) {
        Some(bytes) if bytes.len() == 6 => {
            let mut octets = [0u8; 6];
            octets.copy_from_slice(bytes);
            MacAddr::new(octets)
        }
        Some(_) => return Err(KernelError::InvalidArgument),
        None => MacAddr::ZERO,
    };
    Ok(RouteNeighbor {
        family,
        ifindex: ndm.index,
        state: if ndm.state == 0 {
            NeighborState::PERMANENT
        } else {
            neighbor_state_from_wire(ndm.state)
        },
        flags: ndm.flags,
        route_type: request_kind_from_wire(ndm.route_type),
        destination,
        link_address,
    })
}

pub(crate) fn handle_get_neighbor(
    message: &NetlinkMessage<'_>,
    flags: NlMsgFlags,
    replies: &mut Vec<u8>,
) -> KernelResult<()> {
    if flags.contains(NlMsgFlags::DUMP) {
        let filter = if message.payload.is_empty() {
            None
        } else {
            let ndm = NdMsg::parse(message.payload)?;
            let _ = parse_payload_attrs(message.payload, NdMsg::LEN)?;
            Some(ndm)
        };
        let snapshot = route_snapshot();
        for neighbor in &snapshot.neighbors {
            if let Some(ndm) = filter {
                if ndm.family != AF_UNSPEC && family_to_wire(neighbor.family) != ndm.family {
                    continue;
                }
                if ndm.index != 0 && neighbor.ifindex != ndm.index {
                    continue;
                }
                if ndm.state != 0
                    && !neighbor
                        .state
                        .intersects(neighbor_state_from_wire(ndm.state))
                {
                    continue;
                }
            }
            push_neighbor_message(
                replies,
                crate::dispatch::net::netlink_uapi::RTM_NEWNEIGH,
                NlMsgFlags::MULTI,
                message.header.seq,
                message.header.pid,
                neighbor,
            );
        }
        push_done(replies, &message.header);
        return Ok(());
    }
    let ndm = NdMsg::parse(message.payload)?;
    let attrs = parse_payload_attrs(message.payload, NdMsg::LEN)?;
    let wanted_dst = match find_attr(&attrs, NDA_DST) {
        Some(bytes) => {
            let family =
                family_from_wire(ndm.family).ok_or(KernelError::AddressFamilyNotSupported)?;
            Some(attr_ip(family, bytes)?)
        }
        None => None,
    };
    let snapshot = route_snapshot();
    let found = snapshot.neighbors.iter().find(|neighbor| {
        (ndm.family == AF_UNSPEC || family_to_wire(neighbor.family) == ndm.family)
            && (ndm.index == 0 || neighbor.ifindex == ndm.index)
            && wanted_dst.is_none_or(|dst| neighbor.destination == dst)
    });
    let Some(neighbor) = found else {
        return Err(KernelError::NotFound);
    };
    push_neighbor_message(
        replies,
        crate::dispatch::net::netlink_uapi::RTM_NEWNEIGH,
        NlMsgFlags::empty(),
        message.header.seq,
        message.header.pid,
        neighbor,
    );
    Ok(())
}

pub(crate) fn handle_new_neighbor(message: &NetlinkMessage<'_>) -> KernelResult<()> {
    let neighbor = build_neighbor(message)?;
    apply_add_neighbor(&neighbor)
}

pub(crate) fn handle_del_neighbor(message: &NetlinkMessage<'_>) -> KernelResult<()> {
    let neighbor = build_neighbor(message)?;
    apply_del_neighbor(&neighbor)
}
