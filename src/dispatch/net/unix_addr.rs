//! Linux `sockaddr_un` wire codec for the local-socket ABI.
//!
//! The neutral socket service works with [`UnixAddr`] (`Path`/`Abstract`) and
//! a configured name limit. This module owns the Linux wire layout: `AF_UNIX`,
//! the 108-byte `sun_path` limit and the 110-byte `struct sockaddr_un` length,
//! and accepts pathnames with or without a trailing NUL (using all supplied
//! bytes in the latter case).

use alloc::string::String;

use crate::kernel_services::net_api::unix::{MAX_UNIX_PATH, UnixAddr};

use abi_linux::Errno;
use core::sync::atomic::{AtomicBool, Ordering};

/// `AF_UNIX` address family number.
pub(super) const AF_UNIX: u16 = 1;
/// `sizeof(sockaddr_un.sun_path)` on Linux.
pub(super) const UNIX_PATH_MAX: usize = 108;
/// `sizeof(struct sockaddr_un)`: two-byte family plus `sun_path`.
pub(super) const SOCKADDR_UN_LEN: usize = 2 + UNIX_PATH_MAX;
/// The neutral service limit must match the Linux wire size configured here.
const _: () = assert!(UNIX_PATH_MAX == MAX_UNIX_PATH);

/// Decode a Linux `sockaddr_un` byte slice into a neutral [`UnixAddr`].
pub(super) fn decode_addr(bytes: &[u8]) -> Result<UnixAddr, Errno> {
    if bytes.len() < 3 || bytes.len() > SOCKADDR_UN_LEN {
        return Err(Errno::EINVAL);
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if family != AF_UNIX {
        return Err(Errno::EAFNOSUPPORT);
    }
    if bytes[2] == 0 {
        return Ok(UnixAddr::Abstract(bytes[3..].to_vec()));
    }
    let path = &bytes[2..];
    let length = path
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(path.len());
    if length == 0 {
        return Err(Errno::EINVAL);
    }
    let path = core::str::from_utf8(&path[..length]).map_err(|_| Errno::EINVAL)?;
    Ok(UnixAddr::Path(String::from(path)))
}

/// Encode a neutral [`UnixAddr`] as Linux `sockaddr_un` bytes plus its length.
///
/// `None` is the unnamed address (`AF_UNIX` only, length 2). Over-long names
/// are truncated to the Linux ABI limit.
pub(super) fn encode_addr(addr: Option<&UnixAddr>) -> ([u8; SOCKADDR_UN_LEN], usize) {
    let mut bytes = [0u8; SOCKADDR_UN_LEN];
    bytes[0..2].copy_from_slice(&AF_UNIX.to_ne_bytes());
    match addr {
        None => (bytes, 2),
        Some(UnixAddr::Path(path)) => {
            let length = path.len().min(UNIX_PATH_MAX - 1);
            bytes[2..2 + length].copy_from_slice(&path.as_bytes()[..length]);
            (bytes, 2 + length + 1)
        }
        Some(UnixAddr::Abstract(name)) => {
            let length = name.len().min(UNIX_PATH_MAX - 1);
            bytes[3..3 + length].copy_from_slice(&name[..length]);
            (bytes, 3 + length)
        }
    }
}

static ENCODER_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Install the Linux `sockaddr_un` encoder in the neutral completion path.
pub(super) fn install_encoder() {
    if !ENCODER_INSTALLED.swap(true, Ordering::Relaxed) {
        crate::kernel_services::net_api::unix::set_unix_addr_encoder(encode_addr);
    }
}
