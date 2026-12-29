#![allow(dead_code)]
//! x86_64 Linux DRM ioctl numbers and `_IOC` encoding.

use core::mem::size_of;

use super::uapi::*;

/// `_IOC_NONE`.
pub const IOC_NONE: u32 = 0;
/// `_IOC_WRITE` (user to kernel).
pub const IOC_WRITE: u32 = 1;
/// `_IOC_READ` (kernel to user).
pub const IOC_READ: u32 = 2;
/// `_IOC_READ | _IOC_WRITE`.
pub const IOC_READ_WRITE: u32 = IOC_READ | IOC_WRITE;
/// `_IOC_SIZEBITS`.
pub const IOC_SIZE_BITS: u32 = 14;
/// `_IOC_SIZEMASK`.
pub const IOC_SIZE_MASK: u32 = (1 << IOC_SIZE_BITS) - 1;
/// `DRM_IOCTL_BASE` (`'d'`).
pub const DRM_IOCTL_BASE: u8 = b'd';

/// Encodes `_IOC(dir, 'd', nr, size)` for x86_64 Linux.
pub const fn ioc(dir: u32, nr: u8, size: usize) -> u32 {
    ((dir & IOC_READ_WRITE) << 30)
        | ((DRM_IOCTL_BASE as u32) << 8)
        | (nr as u32)
        | (((size as u32) & IOC_SIZE_MASK) << 16)
}

/// `_IO('d', nr)`.
pub const fn io(nr: u8) -> u32 {
    ioc(IOC_NONE, nr, 0)
}

/// `_IOR('d', nr, size)`.
pub const fn ior(nr: u8, size: usize) -> u32 {
    ioc(IOC_READ, nr, size)
}

/// `_IOW('d', nr, size)`.
pub const fn iow(nr: u8, size: usize) -> u32 {
    ioc(IOC_WRITE, nr, size)
}

/// `_IOWR('d', nr, size)`.
pub const fn iowr(nr: u8, size: usize) -> u32 {
    ioc(IOC_READ_WRITE, nr, size)
}

/// Direction bits of an encoded request.
pub const fn ioc_dir(request: u32) -> u32 {
    (request >> 30) & IOC_READ_WRITE
}

/// Ioctl type byte of an encoded request.
pub const fn ioc_type(request: u32) -> u8 {
    ((request >> 8) & 0xff) as u8
}

/// Ioctl number of an encoded request.
pub const fn ioc_nr(request: u32) -> u8 {
    (request & 0xff) as u8
}

/// Argument size of an encoded request.
pub const fn ioc_size(request: u32) -> usize {
    ((request >> 16) & IOC_SIZE_MASK) as usize
}

pub const DRM_IOCTL_VERSION: u32 = iowr(0x00, size_of::<DrmVersion>());
pub const DRM_IOCTL_GET_UNIQUE: u32 = iowr(0x01, size_of::<DrmUnique>());
pub const DRM_IOCTL_GET_MAGIC: u32 = ior(0x02, size_of::<DrmAuth>());
pub const DRM_IOCTL_SET_UNIQUE: u32 = iow(0x10, size_of::<DrmUnique>());
pub const DRM_IOCTL_DROP_UNIQUE: u32 = DRM_IOCTL_SET_UNIQUE;
pub const DRM_IOCTL_SET_VERSION: u32 = iowr(0x07, size_of::<DrmSetVersion>());
pub const DRM_IOCTL_GEM_CLOSE: u32 = iow(0x09, size_of::<DrmGemClose>());
pub const DRM_IOCTL_GEM_FLINK: u32 = iowr(0x0a, size_of::<DrmGemFlink>());
pub const DRM_IOCTL_GEM_OPEN: u32 = iowr(0x0b, size_of::<DrmGemOpen>());
pub const DRM_IOCTL_GET_CAP: u32 = iowr(0x0c, size_of::<DrmGetCap>());
pub const DRM_IOCTL_SET_CLIENT_CAP: u32 = iow(0x0d, size_of::<DrmSetClientCap>());
pub const DRM_IOCTL_GET_CLIENT_CAP: u32 = iowr(0xd3, size_of::<DrmSetClientCap>());
pub const DRM_IOCTL_AUTH_MAGIC: u32 = iow(0x11, size_of::<DrmAuth>());
pub const DRM_IOCTL_SET_MASTER: u32 = io(0x1e);
pub const DRM_IOCTL_DROP_MASTER: u32 = io(0x1f);
pub const DRM_IOCTL_WAIT_VBLANK: u32 = iowr(0x3a, size_of::<DrmWaitVblankReply>());
pub const DRM_IOCTL_CRTC_GET_SEQUENCE: u32 = iowr(0x3b, size_of::<DrmCrtcGetSequence>());
pub const DRM_IOCTL_CRTC_QUEUE_SEQUENCE: u32 = iowr(0x3c, size_of::<DrmCrtcQueueSequence>());
pub const DRM_IOCTL_PRIME_HANDLE_TO_FD: u32 = iowr(0x2d, size_of::<DrmPrimeHandle>());
pub const DRM_IOCTL_PRIME_FD_TO_HANDLE: u32 = iowr(0x2e, size_of::<DrmPrimeHandle>());
pub const DRM_IOCTL_SET_CLIENT_NAME: u32 = iowr(0xd1, size_of::<DrmSetClientName>());

pub const DRM_IOCTL_MODE_GETRESOURCES: u32 = iowr(0xA0, size_of::<DrmModeCardRes>());
pub const DRM_IOCTL_MODE_GETCRTC: u32 = iowr(0xA1, size_of::<DrmModeCrtc>());
pub const DRM_IOCTL_MODE_SETCRTC: u32 = iowr(0xA2, size_of::<DrmModeCrtc>());
pub const DRM_IOCTL_MODE_GETGAMMA: u32 = iowr(0xA4, size_of::<DrmModeCrtcLut>());
pub const DRM_IOCTL_MODE_SETGAMMA: u32 = iowr(0xA5, size_of::<DrmModeCrtcLut>());
pub const DRM_IOCTL_MODE_GETENCODER: u32 = iowr(0xA6, size_of::<DrmModeGetEncoder>());
pub const DRM_IOCTL_MODE_GETCONNECTOR: u32 = iowr(0xA7, size_of::<DrmModeGetConnector>());
pub const DRM_IOCTL_MODE_GETPROPERTY: u32 = iowr(0xAA, size_of::<DrmModeGetProperty>());
pub const DRM_IOCTL_MODE_SETPROPERTY: u32 = iowr(0xAB, size_of::<DrmModeConnectorSetProperty>());
pub const DRM_IOCTL_MODE_GETPROPBLOB: u32 = iowr(0xAC, size_of::<DrmModeGetBlob>());
pub const DRM_IOCTL_MODE_GETFB: u32 = iowr(0xAD, size_of::<DrmModeFbCmd>());
pub const DRM_IOCTL_MODE_ADDFB: u32 = iowr(0xAE, size_of::<DrmModeFbCmd>());
pub const DRM_IOCTL_MODE_RMFB: u32 = iowr(0xAF, size_of::<u32>());
pub const DRM_IOCTL_MODE_PAGE_FLIP: u32 = iowr(0xB0, size_of::<DrmModeCrtcPageFlip>());
pub const DRM_IOCTL_MODE_DIRTYFB: u32 = iowr(0xB1, size_of::<DrmModeFbDirtyCmd>());
pub const DRM_IOCTL_MODE_CREATE_DUMB: u32 = iowr(0xB2, size_of::<DumbBuffer>());
pub const DRM_IOCTL_MODE_MAP_DUMB: u32 = iowr(0xB3, size_of::<DrmModeMapDumb>());
pub const DRM_IOCTL_MODE_DESTROY_DUMB: u32 = iowr(0xB4, size_of::<DrmModeDestroyDumb>());
pub const DRM_IOCTL_MODE_GETPLANERESOURCES: u32 = iowr(0xB5, size_of::<DrmModeGetPlaneRes>());
pub const DRM_IOCTL_MODE_GETPLANE: u32 = iowr(0xB6, size_of::<DrmModeGetPlane>());
pub const DRM_IOCTL_MODE_SETPLANE: u32 = iowr(0xB7, size_of::<DrmModeSetPlane>());
pub const DRM_IOCTL_MODE_ADDFB2: u32 = iowr(0xB8, size_of::<DrmModeFbCmd2>());
pub const DRM_IOCTL_MODE_OBJ_GETPROPERTIES: u32 = iowr(0xB9, size_of::<DrmModeObjGetProperties>());
pub const DRM_IOCTL_MODE_OBJ_SETPROPERTY: u32 = iowr(0xBA, size_of::<DrmModeObjSetProperty>());
pub const DRM_IOCTL_MODE_ATOMIC: u32 = iowr(0xBC, size_of::<DrmModeAtomic>());
pub const DRM_IOCTL_MODE_CREATEPROPBLOB: u32 = iowr(0xBD, size_of::<DrmModeCreateBlob>());
pub const DRM_IOCTL_MODE_DESTROYPROPBLOB: u32 = iowr(0xBE, size_of::<DrmModeDestroyBlob>());
pub const DRM_IOCTL_SYNCOBJ_CREATE: u32 = iowr(0xBF, size_of::<DrmSyncobjCreate>());
pub const DRM_IOCTL_SYNCOBJ_DESTROY: u32 = iowr(0xC0, size_of::<DrmSyncobjDestroy>());
pub const DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD: u32 = iowr(0xC1, size_of::<DrmSyncobjHandle>());
pub const DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE: u32 = iowr(0xC2, size_of::<DrmSyncobjHandle>());
pub const DRM_IOCTL_SYNCOBJ_WAIT: u32 = iowr(0xC3, size_of::<DrmSyncobjWait>());
pub const DRM_IOCTL_SYNCOBJ_RESET: u32 = iowr(0xC4, size_of::<DrmSyncobjArray>());
pub const DRM_IOCTL_SYNCOBJ_SIGNAL: u32 = iowr(0xC5, size_of::<DrmSyncobjArray>());
pub const DRM_IOCTL_MODE_CREATE_LEASE: u32 = iowr(0xC6, size_of::<DrmModeCreateLease>());
pub const DRM_IOCTL_MODE_LIST_LESSEES: u32 = iowr(0xC7, size_of::<DrmModeListLessees>());
pub const DRM_IOCTL_MODE_GET_LEASE: u32 = iowr(0xC8, size_of::<DrmModeGetLease>());
pub const DRM_IOCTL_MODE_REVOKE_LEASE: u32 = iowr(0xC9, size_of::<DrmModeRevokeLease>());
pub const DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT: u32 = iowr(0xCA, size_of::<DrmSyncobjTimelineWait>());
pub const DRM_IOCTL_SYNCOBJ_QUERY: u32 = iowr(0xCB, size_of::<DrmSyncobjTimelineArray>());
pub const DRM_IOCTL_SYNCOBJ_TRANSFER: u32 = iowr(0xCC, size_of::<DrmSyncobjTransfer>());
pub const DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL: u32 = iowr(0xCD, size_of::<DrmSyncobjTimelineArray>());
pub const DRM_IOCTL_SYNCOBJ_EVENTFD: u32 = iowr(0xCF, size_of::<DrmSyncobjEventfd>());
pub const DRM_IOCTL_MODE_GETFB2: u32 = iowr(0xCE, size_of::<DrmModeFbCmd2>());
pub const DRM_IOCTL_MODE_CLOSEFB: u32 = iowr(0xD0, size_of::<DrmModeCloseFb>());

/// Requests implemented by the DRM translation layer.
pub const SUPPORTED_IOCTLS: &[u32] = &[
    DRM_IOCTL_VERSION,
    DRM_IOCTL_GET_UNIQUE,
    DRM_IOCTL_SET_UNIQUE,
    DRM_IOCTL_GET_MAGIC,
    DRM_IOCTL_AUTH_MAGIC,
    DRM_IOCTL_SET_MASTER,
    DRM_IOCTL_DROP_MASTER,
    DRM_IOCTL_GET_CAP,
    DRM_IOCTL_SET_CLIENT_CAP,
    DRM_IOCTL_GET_CLIENT_CAP,
    DRM_IOCTL_SET_CLIENT_NAME,
    DRM_IOCTL_GEM_CLOSE,
    DRM_IOCTL_GEM_FLINK,
    DRM_IOCTL_GEM_OPEN,
    DRM_IOCTL_WAIT_VBLANK,
    DRM_IOCTL_MODE_GETRESOURCES,
    DRM_IOCTL_MODE_GETCRTC,
    DRM_IOCTL_MODE_SETCRTC,
    DRM_IOCTL_MODE_GETENCODER,
    DRM_IOCTL_MODE_GETCONNECTOR,
    DRM_IOCTL_MODE_GETPROPERTY,
    DRM_IOCTL_MODE_SETPROPERTY,
    DRM_IOCTL_MODE_GETPROPBLOB,
    DRM_IOCTL_MODE_GETFB,
    DRM_IOCTL_MODE_ADDFB,
    DRM_IOCTL_MODE_RMFB,
    DRM_IOCTL_MODE_PAGE_FLIP,
    DRM_IOCTL_MODE_DIRTYFB,
    DRM_IOCTL_MODE_CREATE_DUMB,
    DRM_IOCTL_MODE_MAP_DUMB,
    DRM_IOCTL_MODE_DESTROY_DUMB,
    DRM_IOCTL_MODE_GETPLANERESOURCES,
    DRM_IOCTL_MODE_GETPLANE,
    DRM_IOCTL_MODE_SETPLANE,
    DRM_IOCTL_MODE_ADDFB2,
    DRM_IOCTL_MODE_OBJ_GETPROPERTIES,
    DRM_IOCTL_MODE_OBJ_SETPROPERTY,
    DRM_IOCTL_MODE_ATOMIC,
    DRM_IOCTL_MODE_CREATEPROPBLOB,
    DRM_IOCTL_MODE_DESTROYPROPBLOB,
    DRM_IOCTL_MODE_GETFB2,
    DRM_IOCTL_MODE_CLOSEFB,
    DRM_IOCTL_SYNCOBJ_CREATE,
    DRM_IOCTL_SYNCOBJ_DESTROY,
    DRM_IOCTL_SYNCOBJ_WAIT,
    DRM_IOCTL_SYNCOBJ_RESET,
    DRM_IOCTL_SYNCOBJ_SIGNAL,
    DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT,
    DRM_IOCTL_SYNCOBJ_QUERY,
    DRM_IOCTL_SYNCOBJ_TRANSFER,
    DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL,
    DRM_IOCTL_CRTC_GET_SEQUENCE,
    DRM_IOCTL_CRTC_QUEUE_SEQUENCE,
    DRM_IOCTL_MODE_GETGAMMA,
    DRM_IOCTL_MODE_SETGAMMA,
];

/// Returns true when the request is part of the supported dumb-scanout subset.
pub fn is_supported(request: u32) -> bool {
    SUPPORTED_IOCTLS.contains(&request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_x86_64_headers() {
        assert_eq!(DRM_IOCTL_VERSION, 0xc040_6400);
        assert_eq!(DRM_IOCTL_GET_UNIQUE, 0xc010_6401);
        assert_eq!(DRM_IOCTL_GET_MAGIC, 0x8004_6402);
        assert_eq!(DRM_IOCTL_SET_VERSION, 0xc010_6407);
        assert_eq!(DRM_IOCTL_GEM_CLOSE, 0x4008_6409);
        assert_eq!(DRM_IOCTL_GEM_FLINK, 0xc008_640a);
        assert_eq!(DRM_IOCTL_GEM_OPEN, 0xc010_640b);
        assert_eq!(DRM_IOCTL_GET_CAP, 0xc010_640c);
        assert_eq!(DRM_IOCTL_SET_CLIENT_CAP, 0x4010_640d);
        assert_eq!(DRM_IOCTL_SET_UNIQUE, 0x4010_6410);
        assert_eq!(DRM_IOCTL_AUTH_MAGIC, 0x4004_6411);
        assert_eq!(DRM_IOCTL_SET_MASTER, 0x0000_641e);
        assert_eq!(DRM_IOCTL_DROP_MASTER, 0x0000_641f);
        assert_eq!(DRM_IOCTL_WAIT_VBLANK, 0xc018_643a);
        assert_eq!(DRM_IOCTL_CRTC_GET_SEQUENCE, 0xc018_643b);
        assert_eq!(DRM_IOCTL_CRTC_QUEUE_SEQUENCE, 0xc018_643c);
        assert_eq!(DRM_IOCTL_SET_CLIENT_NAME, 0xc010_64d1);
        assert_eq!(DRM_IOCTL_GET_CLIENT_CAP, 0xc010_64d3);
        assert_eq!(DRM_IOCTL_MODE_GETRESOURCES, 0xc040_64a0);
        assert_eq!(DRM_IOCTL_MODE_GETCRTC, 0xc068_64a1);
        assert_eq!(DRM_IOCTL_MODE_SETCRTC, 0xc068_64a2);
        assert_eq!(DRM_IOCTL_MODE_GETENCODER, 0xc014_64a6);
        assert_eq!(DRM_IOCTL_MODE_GETCONNECTOR, 0xc050_64a7);
        assert_eq!(DRM_IOCTL_MODE_GETFB, 0xc01c_64ad);
        assert_eq!(DRM_IOCTL_MODE_ADDFB, 0xc01c_64ae);
        assert_eq!(DRM_IOCTL_MODE_RMFB, 0xc004_64af);
        assert_eq!(DRM_IOCTL_MODE_PAGE_FLIP, 0xc018_64b0);
        assert_eq!(DRM_IOCTL_MODE_CREATE_DUMB, 0xc020_64b2);
        assert_eq!(DRM_IOCTL_MODE_MAP_DUMB, 0xc010_64b3);
        assert_eq!(DRM_IOCTL_MODE_DESTROY_DUMB, 0xc004_64b4);
        assert_eq!(DRM_IOCTL_MODE_DIRTYFB, 0xc018_64b1);
        assert_eq!(DRM_IOCTL_MODE_GETPLANERESOURCES, 0xc010_64b5);
        assert_eq!(DRM_IOCTL_MODE_GETPLANE, 0xc020_64b6);
        assert_eq!(DRM_IOCTL_MODE_SETPLANE, 0xc030_64b7);
        assert_eq!(DRM_IOCTL_MODE_ADDFB2, 0xc068_64b8);
        assert_eq!(DRM_IOCTL_MODE_OBJ_GETPROPERTIES, 0xc020_64b9);
        assert_eq!(DRM_IOCTL_MODE_OBJ_SETPROPERTY, 0xc018_64ba);
        assert_eq!(DRM_IOCTL_MODE_ATOMIC, 0xc038_64bc);
        assert_eq!(DRM_IOCTL_MODE_CREATEPROPBLOB, 0xc010_64bd);
        assert_eq!(DRM_IOCTL_MODE_DESTROYPROPBLOB, 0xc004_64be);
        assert_eq!(DRM_IOCTL_MODE_GETPROPERTY, 0xc040_64aa);
        assert_eq!(DRM_IOCTL_MODE_SETPROPERTY, 0xc010_64ab);
        assert_eq!(DRM_IOCTL_MODE_GETPROPBLOB, 0xc010_64ac);
        assert_eq!(DRM_IOCTL_SYNCOBJ_CREATE, 0xc008_64bf);
        assert_eq!(DRM_IOCTL_SYNCOBJ_DESTROY, 0xc008_64c0);
        assert_eq!(DRM_IOCTL_SYNCOBJ_WAIT, 0xc028_64c3);
        assert_eq!(DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, 0xc030_64ca);
        assert_eq!(DRM_IOCTL_MODE_CREATE_LEASE, 0xc018_64c6);
        assert_eq!(DRM_IOCTL_MODE_LIST_LESSEES, 0xc010_64c7);
        assert_eq!(DRM_IOCTL_MODE_GET_LEASE, 0xc010_64c8);
        assert_eq!(DRM_IOCTL_MODE_REVOKE_LEASE, 0xc004_64c9);
        assert_eq!(DRM_IOCTL_MODE_GETFB2, 0xc068_64ce);
        assert_eq!(DRM_IOCTL_MODE_CLOSEFB, 0xc008_64d0);
        assert_eq!(DRM_IOCTL_PRIME_HANDLE_TO_FD, 0xc00c_642d);
        assert_eq!(DRM_IOCTL_PRIME_FD_TO_HANDLE, 0xc00c_642e);
    }

    #[test]
    fn supported_subset_is_explicit() {
        assert!(is_supported(DRM_IOCTL_MODE_ATOMIC));
        assert!(is_supported(DRM_IOCTL_SET_CLIENT_CAP));
        assert!(!is_supported(DRM_IOCTL_MODE_CREATE_LEASE));
        assert!(!is_supported(DRM_IOCTL_PRIME_HANDLE_TO_FD));
        assert!(is_supported(DRM_IOCTL_SYNCOBJ_CREATE));
        assert!(!is_supported(DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD));
        assert!(!is_supported(0));
    }
}
