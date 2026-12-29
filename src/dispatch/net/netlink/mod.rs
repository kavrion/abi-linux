//! Linux netlink protocol codec, request handlers and user adapter.
//!
//! This module owns the Linux-specific netlink contract moved out of the
//! neutral `kernel-net`/`kernel-services` layers: message headers, flags,
//! attribute parsing and encoding, rtnetlink/generic request handlers, route
//! event encoders and the kobject-uevent payload/snapshot adapter. It installs
//! its handlers into the neutral message transport through hooks when the
//! Linux personality activates.

#![allow(dead_code, unused_imports)]

pub(super) mod generic;
pub(super) mod route;
pub(super) mod uevent;
pub(super) mod wire;

pub(crate) use crate::dispatch::net::netlink_uapi::*;
pub(crate) use crate::kernel_services::net_api::netlink::route::{
    DEFAULT_LOOPBACK_IFINDEX, DEFAULT_LOOPBACK_KIND, DEFAULT_LOOPBACK_MTU, DEFAULT_LOOPBACK_NAME,
    DEFAULT_LOOPBACK_TXQLEN, RouteAddr, RouteBroadcastHooks, RouteEntry, RouteIp, RouteLink,
    RouteNeighbor, RouteProvider, RouteSnapshot, broadcast_route_addr, broadcast_route_entry,
    broadcast_route_link, broadcast_route_neighbor, clear_route_provider, route_snapshot,
    set_route_provider,
};
pub(crate) use crate::kernel_services::net_api::netlink::{
    MAX_QUEUED_BYTES, MAX_QUEUED_MESSAGES, MessageOption as NetlinkOption,
    MessageProtocol as NetlinkProtocol, MessageReceived as NetlinkReceived,
    MessageSocket as NetlinkSocket, MessageSocketType as NetlinkSocketType,
    broadcast_group_message,
};
pub(crate) use wire::{NetlinkMessage, NlAttrHeader, NlMsgFlags, NlMsgHeader};

#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

use core::sync::atomic::{AtomicBool, Ordering};

static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Install every Linux netlink hook into the neutral transport.
///
/// Idempotent. Called from the personality activation hooks and lazily at
/// syscall entry (socket/sendto/sendmsg) so host tests and runtime share the
/// same exact behavior.
pub(crate) fn install() {
    if INSTALLED.swap(true, Ordering::Relaxed) {
        return;
    }
    crate::kernel_services::net_api::netlink::set_request_handler(
        crate::kernel_services::net_api::netlink::MessageProtocol::Inventory,
        route::handle_request,
    );
    crate::kernel_services::net_api::netlink::set_request_handler(
        crate::kernel_services::net_api::netlink::MessageProtocol::Control,
        generic::handle_request,
    );
    crate::kernel_services::net_api::netlink::set_group_validator(|protocol, groups| {
        if protocol == crate::kernel_services::net_api::netlink::MessageProtocol::DeviceEvents {
            groups & !KOBJECT_UEVENT_GROUPS == 0
        } else {
            true
        }
    });
    crate::kernel_services::net_api::netlink::route::set_route_broadcast_hooks(
        RouteBroadcastHooks {
            link: route::broadcast_link,
            addr: route::broadcast_addr,
            entry: route::broadcast_entry,
            neighbor: route::broadcast_neighbor,
        },
    );
    uevent::install_hooks();
}

/// Public re-export for tests and dispatch entry points.
pub(crate) fn wire_errno(error: &kernel_core::KernelError) -> i32 {
    linux_errno(error)
}

/// Broadcast a kernel uevent payload to subscribers of the kernel group.
pub(crate) fn broadcast_uevent(message: &[u8]) -> usize {
    broadcast_group_message(
        crate::kernel_services::net_api::netlink::MessageProtocol::DeviceEvents,
        KOBJECT_UEVENT_KERNEL_GROUP,
        message,
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod socket_tests;

#[cfg(test)]
mod generic_tests;
