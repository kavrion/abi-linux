//! Minimal `NETLINK_GENERIC` controller handling.
//!
//! NetworkManager opens two generic-netlink sockets unconditionally while
//! probing the platform. The kernel exposes no generic-netlink families, so
//! this handler only answers the controller family dump with an empty
//! `NLMSG_DONE` and returns honest errors for family lookups and unsupported
//! requests. The neutral transport still provides bind/autobind, memberships
//! and user-to-user delivery.

use alloc::vec::Vec;

use crate::kernel_services::net_api::netlink::MessageSocket;
use kernel_core::{KernelError, KernelResult};

use super::route::{parse_attrs, push_done, push_error_code};
use super::wire::{NetlinkMessage, NlMsgFlags};
use crate::dispatch::net::netlink_uapi::{
    CTRL_CMD_GETFAMILY, GENL_HDRLEN, GENL_ID_CTRL, NLMSG_HDRLEN, NLMSG_NOOP, align, linux_errno,
};

/// Validate and dispatch all messages in one generic-netlink datagram.
pub(crate) fn handle_request(
    socket: &MessageSocket,
    sender_pid: u32,
    payload: &[u8],
) -> KernelResult<usize> {
    let patched = if payload.len() >= NLMSG_HDRLEN && payload[12..16] == [0, 0, 0, 0] {
        let mut copy = payload.to_vec();
        copy[12..16].copy_from_slice(&sender_pid.to_le_bytes());
        Some(copy)
    } else {
        None
    };
    let request = patched.as_deref().unwrap_or(payload);
    let replies = dispatch(request)?;
    if replies.is_empty() {
        return Ok(payload.len());
    }
    if socket.queue_kernel_reply(replies) {
        Ok(payload.len())
    } else {
        Err(KernelError::WouldBlock)
    }
}

fn dispatch(payload: &[u8]) -> KernelResult<Vec<u8>> {
    if payload.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mut replies = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let rest = &payload[offset..];
        let message = NetlinkMessage::parse(rest)?;
        let length = message.header.len as usize;
        let aligned = align(length);
        if aligned > rest.len() {
            return Err(KernelError::InvalidArgument);
        }
        process_message(&message, &mut replies);
        offset += aligned;
    }
    Ok(replies)
}

fn process_message(message: &NetlinkMessage<'_>, replies: &mut Vec<u8>) {
    if message.header.msg_type == NLMSG_NOOP {
        return;
    }
    let flags = NlMsgFlags(message.header.flags);
    if message.header.msg_type == GENL_ID_CTRL && flags.contains(NlMsgFlags::DUMP) {
        if let Err(error) = validate_ctrl_payload(message.payload) {
            push_error_code(replies, &message.header, -linux_errno(&error));
            return;
        }
        push_done(replies, &message.header);
        return;
    }
    if flags.contains(NlMsgFlags::DUMP) {
        push_error_code(
            replies,
            &message.header,
            -linux_errno(&KernelError::OperationNotSupported),
        );
        return;
    }
    let error = if message.header.msg_type != GENL_ID_CTRL {
        KernelError::OperationNotSupported
    } else {
        match validate_ctrl_payload(message.payload) {
            Err(error) => error,
            Ok(()) => {
                if message.payload.first().copied() == Some(CTRL_CMD_GETFAMILY) {
                    KernelError::NotFound
                } else {
                    KernelError::OperationNotSupported
                }
            }
        }
    };
    push_error_code(replies, &message.header, -linux_errno(&error));
}

fn validate_ctrl_payload(payload: &[u8]) -> KernelResult<()> {
    if payload.len() < GENL_HDRLEN {
        return Err(KernelError::InvalidArgument);
    }
    let _attrs = parse_attrs(&payload[GENL_HDRLEN..])?;
    Ok(())
}
