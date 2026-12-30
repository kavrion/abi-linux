//! Socket control-message ABI structures.
//!
//! These `repr(C)` structures cross the syscall boundary in `recvmsg(2)` and
//! `sendmsg(2)` ancillary data (`SCM_CREDENTIALS`).

use kavrion_abi::types::PeerCredentials;

/// Linux `struct ucred` carried by `SCM_CREDENTIALS` and `SO_PEERCRED`.
///
/// This is the dedicated Linux wire structure with a 12-byte `repr(C)`
/// layout. The neutral [`PeerCredentials`] model is a separate Rust type;
/// adapters convert explicitly through [`From`] or the byte helpers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ucred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

impl Ucred {
    /// Wire size of `struct ucred` on x86_64 Linux.
    pub const WIRE_LEN: usize = 12;

    /// Build a wire credential from its fields.
    pub const fn new(pid: i32, uid: u32, gid: u32) -> Self {
        Self { pid, uid, gid }
    }

    /// Convert the neutral model into the Linux wire representation.
    pub const fn from_peer(creds: PeerCredentials) -> Self {
        Self {
            pid: creds.pid,
            uid: creds.uid,
            gid: creds.gid,
        }
    }

    /// Convert the Linux wire representation into the neutral model.
    pub const fn into_peer(self) -> PeerCredentials {
        PeerCredentials {
            pid: self.pid,
            uid: self.uid,
            gid: self.gid,
        }
    }

    /// Encode the Linux `struct ucred` wire bytes (little-endian fields).
    pub fn to_le_bytes(self) -> [u8; Self::WIRE_LEN] {
        let mut bytes = [0u8; Self::WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.pid.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.uid.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.gid.to_le_bytes());
        bytes
    }

    /// Decode the Linux `struct ucred` wire bytes (little-endian fields).
    pub fn from_le_bytes(bytes: &[u8; Self::WIRE_LEN]) -> Self {
        Self {
            pid: i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            uid: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            gid: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        }
    }
}

impl From<PeerCredentials> for Ucred {
    fn from(creds: PeerCredentials) -> Self {
        Self::from_peer(creds)
    }
}

impl From<Ucred> for PeerCredentials {
    fn from(creds: Ucred) -> Self {
        creds.into_peer()
    }
}

/// `struct cmsghdr` (x86_64 Linux layout, 16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CmsgHdr {
    pub cmsg_len: usize,
    pub cmsg_level: i32,
    pub cmsg_type: i32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::any::TypeId;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn credential_control_layouts() {
        assert_eq!(size_of::<Ucred>(), 12);
        assert_eq!(size_of::<Ucred>(), Ucred::WIRE_LEN);
        assert_eq!(align_of::<Ucred>(), 4);
        assert_eq!(offset_of!(Ucred, pid), 0);
        assert_eq!(offset_of!(Ucred, uid), 4);
        assert_eq!(offset_of!(Ucred, gid), 8);

        assert_eq!(size_of::<CmsgHdr>(), 16);
        assert_eq!(align_of::<CmsgHdr>(), 8);
        assert_eq!(offset_of!(CmsgHdr, cmsg_len), 0);
        assert_eq!(offset_of!(CmsgHdr, cmsg_level), 8);
        assert_eq!(offset_of!(CmsgHdr, cmsg_type), 12);
    }

    #[test]
    fn ucred_is_a_dedicated_wire_type_and_roundtrips_neutral_credentials() {
        assert_ne!(TypeId::of::<Ucred>(), TypeId::of::<PeerCredentials>());

        let peer = PeerCredentials {
            pid: 0x1122_3344,
            uid: 0x5566_7788,
            gid: 0x1234_abcd,
        };
        let wire = Ucred::from(peer);
        assert_eq!(wire, Ucred::new(0x1122_3344, 0x5566_7788, 0x1234_abcd));
        assert_eq!(PeerCredentials::from(wire), peer);

        let bytes = wire.to_le_bytes();
        assert_eq!(
            bytes,
            [
                0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0xcd, 0xab, 0x34, 0x12
            ]
        );
        assert_eq!(Ucred::from_le_bytes(&bytes), wire);
    }
}
