//! Socket control-message ABI structures.
//!
//! These `repr(C)` structures cross the syscall boundary in `recvmsg(2)` and
//! `sendmsg(2)` ancillary data (`SCM_CREDENTIALS`).

/// `struct ucred` carried by `SCM_CREDENTIALS` control messages.
///
/// Alias of the neutral peer-credentials type: the Linux ABI reuses the same
/// layout and fields, so the adapter and core share one type.
pub use kavrion_abi::types::PeerCredentials as Ucred;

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
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn credential_control_layouts() {
        assert_eq!(size_of::<Ucred>(), 12);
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
}
