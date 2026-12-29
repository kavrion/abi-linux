//! Shared netlink wire header and attribute codec.
//!
//! Defines the fixed `nlmsghdr`/`nlattr` layouts, validation and length rules
//! that every Linux netlink family shares. Numeric constants live in
//! [`super::super::netlink_uapi`].

use kernel_core::{KernelError, KernelResult};

use super::super::netlink_uapi::{NLA_HDRLEN, NLMSG_HDRLEN};
use super::align;

/// `nlmsghdr` for the Linux ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NlMsgHeader {
    pub len: u32,
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

impl NlMsgHeader {
    pub const LEN: usize = NLMSG_HDRLEN;

    pub fn new(msg_type: u16, flags: NlMsgFlags, seq: u32, pid: u32) -> Self {
        Self {
            len: NLMSG_HDRLEN as u32,
            msg_type,
            flags: flags.bits(),
            seq,
            pid,
        }
    }

    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        if buf.len() < NLMSG_HDRLEN {
            return Err(KernelError::InvalidArgument);
        }
        if self.len < NLMSG_HDRLEN as u32 {
            return Err(KernelError::InvalidArgument);
        }
        buf[0..4].copy_from_slice(&self.len.to_le_bytes());
        buf[4..6].copy_from_slice(&self.msg_type.to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..12].copy_from_slice(&self.seq.to_le_bytes());
        buf[12..16].copy_from_slice(&self.pid.to_le_bytes());
        Ok(())
    }
}

/// `nlmsg_flags`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NlMsgFlags(pub u16);

impl NlMsgFlags {
    pub const REQUEST: Self = Self(0x01);
    pub const MULTI: Self = Self(0x02);
    pub const ACK: Self = Self(0x04);
    pub const ECHO: Self = Self(0x08);
    pub const DUMP_INTR: Self = Self(0x10);
    pub const DUMP_FILTERED: Self = Self(0x20);
    pub const ROOT: Self = Self(0x100);
    pub const MATCH: Self = Self(0x200);
    pub const DUMP: Self = Self(0x300);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl core::ops::BitOr for NlMsgFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// A validated netlink message view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NetlinkMessage<'a> {
    pub header: NlMsgHeader,
    pub payload: &'a [u8],
}

impl<'a> NetlinkMessage<'a> {
    pub fn parse(buf: &'a [u8]) -> KernelResult<Self> {
        if buf.len() < NLMSG_HDRLEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = NlMsgHeader {
            len: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            msg_type: u16::from_le_bytes([buf[4], buf[5]]),
            flags: u16::from_le_bytes([buf[6], buf[7]]),
            seq: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            pid: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
        };
        let total = header.len as usize;
        if total < NLMSG_HDRLEN || total > buf.len() {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            header,
            payload: &buf[NLMSG_HDRLEN..total],
        })
    }
}

/// `nlattr` header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NlAttrHeader {
    pub len: u16,
    pub attr_type: u16,
}

impl NlAttrHeader {
    pub const LEN: usize = NLA_HDRLEN;

    /// Parse an attribute header and its payload.
    pub fn parse(buf: &[u8]) -> KernelResult<(Self, &[u8])> {
        if buf.len() < NLA_HDRLEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = Self {
            len: u16::from_le_bytes([buf[0], buf[1]]),
            attr_type: u16::from_le_bytes([buf[2], buf[3]]),
        };
        let total = usize::from(header.len);
        if total < NLA_HDRLEN || total > buf.len() {
            return Err(KernelError::InvalidArgument);
        }
        Ok((header, &buf[NLA_HDRLEN..total]))
    }

    /// Length of this attribute including alignment padding.
    pub fn aligned_len(&self) -> usize {
        align(usize::from(self.len))
    }
}
