//! Linux rtnetlink source wire codec: constants, fixed headers and message
//! encoders for links and addresses.

#![allow(dead_code, clippy::wrong_self_convention)]

use alloc::string::String;
use alloc::vec::Vec;

use crate::kernel_services::net_api::addr::Ipv4Addr;
use crate::kernel_services::net_api::netlink::route::{RouteAddr, RouteIp, RouteLink};
use kernel_core::{KernelError, KernelResult};

use crate::dispatch::net::netlink_uapi::{
    AF_UNSPEC, IFA_ADDRESS, IFA_BROADCAST, IFA_CACHEINFO, IFA_CACHEINFO_LEN, IFA_LABEL, IFA_LOCAL,
    IFLA_ADDRESS, IFLA_IFALIAS, IFLA_IFNAME, IFLA_INFO_KIND, IFLA_LINKINFO, IFLA_MTU,
    IFLA_OPERSTATE, IFLA_TXQLEN, NLA_F_NESTED, NLA_HDRLEN, NLA_TYPE_MASK, NLMSG_DONE, NLMSG_ERROR,
    NLMSG_HDRLEN, align, linux_errno,
};

use super::super::wire::{NlAttrHeader, NlMsgFlags, NlMsgHeader};
use super::linux::{family_to_wire, link_flags_to_wire, scope_to_wire};

/// `struct ifinfomsg` (16 bytes, little-endian on the wire).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IfInfoMsg {
    pub family: u8,
    pub pad: u8,
    pub link_type: u16,
    pub index: u32,
    pub flags: u32,
    pub change: u32,
}

impl IfInfoMsg {
    pub const LEN: usize = 16;

    pub fn parse(bytes: &[u8]) -> KernelResult<Self> {
        if bytes.len() < Self::LEN {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            family: bytes[0],
            pad: bytes[1],
            link_type: u16::from_le_bytes([bytes[2], bytes[3]]),
            index: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            flags: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            change: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        })
    }

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = self.family;
        out[1] = self.pad;
        out[2..4].copy_from_slice(&self.link_type.to_le_bytes());
        out[4..8].copy_from_slice(&self.index.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.change.to_le_bytes());
        out
    }

    pub fn write_to(&self, out: &mut [u8]) -> KernelResult<()> {
        if out.len() < Self::LEN {
            return Err(KernelError::InvalidArgument);
        }
        out[..Self::LEN].copy_from_slice(&self.to_bytes());
        Ok(())
    }
}

/// `struct ifaddrmsg` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IfAddrMsg {
    pub family: u8,
    pub prefix_len: u8,
    pub flags: u8,
    pub scope: u8,
    pub index: u32,
}

impl IfAddrMsg {
    pub const LEN: usize = 8;

    pub fn parse(bytes: &[u8]) -> KernelResult<Self> {
        if bytes.len() < Self::LEN {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            family: bytes[0],
            prefix_len: bytes[1],
            flags: bytes[2],
            scope: bytes[3],
            index: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = self.family;
        out[1] = self.prefix_len;
        out[2] = self.flags;
        out[3] = self.scope;
        out[4..8].copy_from_slice(&self.index.to_le_bytes());
        out
    }

    pub fn write_to(&self, out: &mut [u8]) -> KernelResult<()> {
        if out.len() < Self::LEN {
            return Err(KernelError::InvalidArgument);
        }
        out[..Self::LEN].copy_from_slice(&self.to_bytes());
        Ok(())
    }
}

/// Parse an attribute stream, validating every length and alignment.
pub(crate) fn parse_attrs(mut rest: &[u8]) -> KernelResult<Vec<(u16, &[u8])>> {
    let mut attrs = Vec::new();
    while !rest.is_empty() {
        let (header, payload) = NlAttrHeader::parse(rest)?;
        let aligned = header.aligned_len();
        if aligned > rest.len() {
            return Err(KernelError::InvalidArgument);
        }
        attrs.push((header.attr_type & NLA_TYPE_MASK, payload));
        rest = &rest[aligned..];
    }
    Ok(attrs)
}

/// Return the first payload for `wanted` from parsed attributes.
pub(crate) fn attr_payload<'a>(attrs: &[(u16, &'a [u8])], wanted: u16) -> Option<&'a [u8]> {
    attrs
        .iter()
        .find(|(attr_type, _)| *attr_type == wanted)
        .map(|(_, payload)| *payload)
}

/// Decode a NUL-terminated netlink string attribute.
pub(crate) fn parse_attr_string(bytes: &[u8]) -> KernelResult<String> {
    let end = match bytes.iter().position(|byte| *byte == 0) {
        Some(index) => index,
        None => bytes.len(),
    };
    let text = core::str::from_utf8(&bytes[..end]).map_err(|_| KernelError::InvalidArgument)?;
    Ok(String::from(text))
}

/// Append one aligned netlink attribute to `out`.
pub(crate) fn push_attr(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let Ok(length) = u16::try_from(NLA_HDRLEN + payload.len()) else {
        return;
    };
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&attr_type.to_le_bytes());
    out.extend_from_slice(payload);
    let aligned = align(usize::from(length));
    if aligned > usize::from(length) {
        out.resize(out.len() + (aligned - usize::from(length)), 0);
    }
}

fn push_u32_attr(out: &mut Vec<u8>, attr_type: u16, value: u32) {
    push_attr(out, attr_type, &value.to_le_bytes());
}

fn push_u8_attr(out: &mut Vec<u8>, attr_type: u16, value: u8) {
    push_attr(out, attr_type, &[value]);
}

fn push_string_attr(out: &mut Vec<u8>, attr_type: u16, text: &str) {
    let mut bytes = Vec::with_capacity(text.len() + 1);
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(0);
    push_attr(out, attr_type, &bytes);
}

/// Append one complete netlink message (header + payload + alignment pad).
pub(crate) fn push_message(
    out: &mut Vec<u8>,
    msg_type: u16,
    flags: NlMsgFlags,
    seq: u32,
    pid: u32,
    payload: &[u8],
) {
    let length = NLMSG_HDRLEN + payload.len();
    out.extend_from_slice(&(length as u32).to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&flags.bits().to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&pid.to_le_bytes());
    out.extend_from_slice(payload);
    let aligned = align(length);
    if aligned > length {
        out.resize(out.len() + (aligned - length), 0);
    }
}

fn header_bytes(header: &NlMsgHeader) -> [u8; NLMSG_HDRLEN] {
    let mut bytes = [0u8; NLMSG_HDRLEN];
    bytes[0..4].copy_from_slice(&header.len.to_le_bytes());
    bytes[4..6].copy_from_slice(&header.msg_type.to_le_bytes());
    bytes[6..8].copy_from_slice(&header.flags.to_le_bytes());
    bytes[8..12].copy_from_slice(&header.seq.to_le_bytes());
    bytes[12..16].copy_from_slice(&header.pid.to_le_bytes());
    bytes
}

/// Append `RTM_NEWLINK`/`RTM_DELLINK` with all standard link attributes.
pub(crate) fn push_link_message(
    out: &mut Vec<u8>,
    msg_type: u16,
    flags: NlMsgFlags,
    seq: u32,
    pid: u32,
    link: &RouteLink,
) {
    let mut payload = Vec::new();
    let ifi = IfInfoMsg {
        family: AF_UNSPEC,
        pad: 0,
        link_type: super::linux::device_type_to_wire(link.link_type),
        index: link.ifindex,
        flags: link_flags_to_wire(link.flags),
        change: link_flags_to_wire(link.change),
    };
    payload.extend_from_slice(&ifi.to_bytes());
    push_string_attr(&mut payload, IFLA_IFNAME, &link.name);
    push_u32_attr(&mut payload, IFLA_TXQLEN, link.txqlen);
    push_u8_attr(
        &mut payload,
        IFLA_OPERSTATE,
        super::linux::operstate_to_wire(link.operstate),
    );
    push_u32_attr(&mut payload, IFLA_MTU, link.mtu);
    push_attr(&mut payload, IFLA_ADDRESS, &link.address.octets());
    push_string_attr(&mut payload, IFLA_IFALIAS, &link.alias);
    if !link.kind.is_empty() {
        let mut linkinfo = Vec::new();
        push_string_attr(&mut linkinfo, IFLA_INFO_KIND, &link.kind);
        push_attr(&mut payload, IFLA_LINKINFO | NLA_F_NESTED, &linkinfo);
    }
    push_message(out, msg_type, flags, seq, pid, &payload);
}

/// Append `RTM_NEWADDR`/`RTM_DELADDR` with standard address attributes.
pub(crate) fn push_addr_message(
    out: &mut Vec<u8>,
    msg_type: u16,
    flags: NlMsgFlags,
    seq: u32,
    pid: u32,
    addr: &RouteAddr,
    link_name: &str,
) {
    let mut payload = Vec::new();
    let ifa = IfAddrMsg {
        family: family_to_wire(addr.address.family()),
        prefix_len: addr.prefix_len,
        flags: addr.flags,
        scope: scope_to_wire(addr.scope),
        index: addr.ifindex,
    };
    payload.extend_from_slice(&ifa.to_bytes());
    let (address_bytes, address_len) = addr.address.octets();
    let address = &address_bytes[..address_len];
    push_attr(&mut payload, IFA_ADDRESS, address);
    push_attr(&mut payload, IFA_LOCAL, address);
    let label = if addr.label.is_empty() {
        link_name
    } else {
        addr.label.as_str()
    };
    push_string_attr(&mut payload, IFA_LABEL, label);
    if let RouteIp::V4(_) = addr.address
        && let Some(broadcast) = addr.broadcast
    {
        push_attr(&mut payload, IFA_BROADCAST, &broadcast.octets());
    }
    push_attr(&mut payload, IFA_CACHEINFO, &[0u8; IFA_CACHEINFO_LEN]);
    push_message(out, msg_type, flags, seq, pid, &payload);
}

/// Append `NLMSG_ERROR` carrying `error` and the echoed request header.
pub(crate) fn push_error_code(out: &mut Vec<u8>, request: &NlMsgHeader, error: i32) {
    let mut payload = Vec::with_capacity(4 + NLMSG_HDRLEN);
    payload.extend_from_slice(&error.to_le_bytes());
    payload.extend_from_slice(&header_bytes(request));
    push_message(
        out,
        NLMSG_ERROR,
        NlMsgFlags::empty(),
        request.seq,
        request.pid,
        &payload,
    );
}

/// Append a success `NLMSG_ERROR` with `error = 0`.
pub(crate) fn push_ack(out: &mut Vec<u8>, request: &NlMsgHeader) {
    push_error_code(out, request, 0);
}

/// Append an `NLMSG_ERROR` with `-errno`.
pub(crate) fn push_errno(out: &mut Vec<u8>, request: &NlMsgHeader, error: KernelError) {
    push_error_code(out, request, -linux_errno(&error));
}

/// Append `NLMSG_DONE` with a zero 32-bit status payload.
pub(crate) fn push_done(out: &mut Vec<u8>, request: &NlMsgHeader) {
    push_message(
        out,
        NLMSG_DONE,
        NlMsgFlags::MULTI,
        request.seq,
        request.pid,
        &0i32.to_le_bytes(),
    );
}

/// Build a broadcast link notification datagram.
pub(crate) fn encode_link_event(msg_type: u16, link: &RouteLink) -> Vec<u8> {
    let mut message = Vec::new();
    push_link_message(&mut message, msg_type, NlMsgFlags::empty(), 0, 0, link);
    message
}

/// Build a broadcast address notification datagram.
pub(crate) fn encode_addr_event(msg_type: u16, addr: &RouteAddr, link_name: &str) -> Vec<u8> {
    let mut message = Vec::new();
    push_addr_message(
        &mut message,
        msg_type,
        NlMsgFlags::empty(),
        0,
        0,
        addr,
        link_name,
    );
    message
}

/// Parse an IPv4 broadcast attribute.
pub(crate) fn parse_ipv4_attr(bytes: &[u8]) -> KernelResult<Ipv4Addr> {
    if bytes.len() != 4 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
}
