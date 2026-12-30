//! Linux userspace flag types.
//!
//! Neutral open/access/xattr flags are re-exported from `kavrion-abi`; the
//! remaining flag domains are Linux-only and stay in this optional layer.

macro_rules! flags {
    ($name:ident, $ty:ty, [$($flag:ident = $value:expr),* $(,)?]) => {
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
        pub struct $name(pub $ty);

        impl $name {
            $(pub const $flag: Self = Self($value);)*

            pub const fn empty() -> Self {
                Self(0)
            }

            pub const fn bits(self) -> $ty {
                self.0
            }

            pub const fn contains(self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }

            pub const fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }

            pub const fn intersection(self, other: Self) -> Self {
                Self(self.0 & other.0)
            }
        }

        impl core::ops::BitOr for $name {
            type Output = Self;
            fn bitor(self, rhs: Self) -> Self {
                Self(self.0 | rhs.0)
            }
        }

        impl core::ops::BitOrAssign for $name {
            fn bitor_assign(&mut self, rhs: Self) {
                self.0 |= rhs.0;
            }
        }

        impl core::ops::BitAnd for $name {
            type Output = Self;
            fn bitand(self, rhs: Self) -> Self {
                Self(self.0 & rhs.0)
            }
        }
    };
}

pub use kavrion_abi::flags::{
    AccessMode, OpenFlags, XATTR_CREATE, XATTR_LIST_MAX, XATTR_NAME_MAX, XATTR_REPLACE,
    XATTR_SIZE_MAX, xattr,
};

/// Linux `open(2)` access-mode mask (`O_ACCMODE`).
pub const LINUX_O_ACCMODE: u32 = 0o3;
/// Linux `O_RDONLY` (access mode zero).
pub const LINUX_O_RDONLY: u32 = 0o0;
/// Linux `O_WRONLY`.
pub const LINUX_O_WRONLY: u32 = 0o1;
/// Linux `O_RDWR`.
pub const LINUX_O_RDWR: u32 = 0o2;
/// Linux `O_CREAT`.
pub const LINUX_O_CREAT: u32 = 0o100;
/// Linux `O_EXCL`.
pub const LINUX_O_EXCL: u32 = 0o200;
/// Linux `O_NOCTTY`.
pub const LINUX_O_NOCTTY: u32 = 0o400;
/// Linux `O_TRUNC`.
pub const LINUX_O_TRUNC: u32 = 0o1000;
/// Linux `O_APPEND`.
pub const LINUX_O_APPEND: u32 = 0o2000;
/// Linux `O_NONBLOCK`.
pub const LINUX_O_NONBLOCK: u32 = 0o4000;
/// Linux `O_DSYNC`.
pub const LINUX_O_DSYNC: u32 = 0o10000;
/// Linux `O_ASYNC` / `FASYNC`.
pub const LINUX_O_ASYNC: u32 = 0o20000;
/// Linux `O_DIRECT`.
pub const LINUX_O_DIRECT: u32 = 0o40000;
/// Linux `O_LARGEFILE`.
pub const LINUX_O_LARGEFILE: u32 = 0o100000;
/// Linux `O_DIRECTORY`.
pub const LINUX_O_DIRECTORY: u32 = 0o200000;
/// Linux `O_NOFOLLOW`.
pub const LINUX_O_NOFOLLOW: u32 = 0o400000;
/// Linux `O_NOATIME`.
pub const LINUX_O_NOATIME: u32 = 0o1000000;
/// Linux `O_CLOEXEC`.
pub const LINUX_O_CLOEXEC: u32 = 0o2000000;
/// Linux `O_SYNC` (`__O_SYNC | O_DSYNC`).
pub const LINUX_O_SYNC: u32 = 0o4010000;
/// Linux `O_PATH`.
pub const LINUX_O_PATH: u32 = 0o10000000;
/// Linux `O_TMPFILE` (`__O_TMPFILE | O_DIRECTORY`).
pub const LINUX_O_TMPFILE: u32 = 0o20200000;
/// Newer Linux `O_EMPTYPATH` flag (`1 << 26`): allow an empty path to reopen
/// the directory descriptor. Handled at the syscall boundary, not stored in
/// the neutral [`OpenFlags`] contract.
pub const LINUX_O_EMPTYPATH: u32 = 1 << 26;

/// Every Linux x86_64 open flag bit accepted by the compatibility layer.
pub const LINUX_OPEN_FLAGS_MASK: u32 = LINUX_O_ACCMODE
    | LINUX_O_CREAT
    | LINUX_O_EXCL
    | LINUX_O_NOCTTY
    | LINUX_O_TRUNC
    | LINUX_O_APPEND
    | LINUX_O_NONBLOCK
    | LINUX_O_DSYNC
    | LINUX_O_ASYNC
    | LINUX_O_DIRECT
    | LINUX_O_LARGEFILE
    | LINUX_O_DIRECTORY
    | LINUX_O_NOFOLLOW
    | LINUX_O_NOATIME
    | LINUX_O_CLOEXEC
    | LINUX_O_SYNC
    | LINUX_O_PATH
    | LINUX_O_TMPFILE;

/// Linux open flags that `fcntl(F_SETFL)` may change (other bits are ignored).
pub const LINUX_SETFL_STATUS_MASK: u32 =
    LINUX_O_APPEND | LINUX_O_ASYNC | LINUX_O_DIRECT | LINUX_O_NOATIME | LINUX_O_NONBLOCK;

const LINUX_O_SYNC_ONLY: u32 = LINUX_O_SYNC & !LINUX_O_DSYNC;
const LINUX_O_TMPFILE_ONLY: u32 = LINUX_O_TMPFILE & !LINUX_O_DIRECTORY;
const NEUTRAL_SYNC_ONLY: u32 = OpenFlags::SYNC.bits() & !OpenFlags::DSYNC.bits();
const NEUTRAL_TMPFILE_ONLY: u32 = OpenFlags::TMPFILE.bits() & !OpenFlags::DIRECTORY.bits();

/// Explicit Linux open flag bit -> neutral KNA-1 open flag bit table.
const OPEN_FLAG_TRANSLATION: [(u32, u32); 19] = [
    (LINUX_O_WRONLY, OpenFlags::WRONLY.bits()),
    (LINUX_O_RDWR, OpenFlags::RDWR.bits()),
    (LINUX_O_CREAT, OpenFlags::CREAT.bits()),
    (LINUX_O_EXCL, OpenFlags::EXCL.bits()),
    (LINUX_O_NOCTTY, OpenFlags::NOCTTY.bits()),
    (LINUX_O_TRUNC, OpenFlags::TRUNC.bits()),
    (LINUX_O_APPEND, OpenFlags::APPEND.bits()),
    (LINUX_O_NONBLOCK, OpenFlags::NONBLOCK.bits()),
    (LINUX_O_DSYNC, OpenFlags::DSYNC.bits()),
    (LINUX_O_ASYNC, OpenFlags::FASYNC.bits()),
    (LINUX_O_DIRECT, OpenFlags::DIRECT.bits()),
    (LINUX_O_LARGEFILE, OpenFlags::LARGEFILE.bits()),
    (LINUX_O_DIRECTORY, OpenFlags::DIRECTORY.bits()),
    (LINUX_O_NOFOLLOW, OpenFlags::NOFOLLOW.bits()),
    (LINUX_O_NOATIME, OpenFlags::NOATIME.bits()),
    (LINUX_O_CLOEXEC, OpenFlags::CLOEXEC.bits()),
    (LINUX_O_SYNC_ONLY, NEUTRAL_SYNC_ONLY),
    (LINUX_O_PATH, OpenFlags::PATH.bits()),
    (LINUX_O_TMPFILE_ONLY, NEUTRAL_TMPFILE_ONLY),
];

/// Translate Linux raw `open(2)`/`openat2(2)` flags into neutral [`OpenFlags`].
///
/// Unknown bits and the invalid access mode `3` return `None` (`EINVAL` at
/// the syscall boundary). Known bits include `O_NOCTTY`, `O_ASYNC`,
/// `O_LARGEFILE`, `O_NOATIME`, `O_SYNC` and the composite `O_TMPFILE` bits.
pub fn open_flags_from_linux(flags: u32) -> Option<OpenFlags> {
    if flags & !LINUX_OPEN_FLAGS_MASK != 0 {
        return None;
    }
    if flags & LINUX_O_ACCMODE == LINUX_O_ACCMODE {
        return None;
    }
    let mut neutral = 0u32;
    for &(linux_bit, neutral_bit) in &OPEN_FLAG_TRANSLATION {
        if flags & linux_bit != 0 {
            neutral |= neutral_bit;
        }
    }
    Some(OpenFlags(neutral))
}

/// Translate neutral [`OpenFlags`] back into Linux open flag bits.
///
/// Unknown neutral bits are truncated to the modelled KNA-1 flag contract.
pub fn open_flags_to_linux(flags: OpenFlags) -> u32 {
    let bits = flags.bits();
    let mut linux = 0u32;
    for &(linux_bit, neutral_bit) in &OPEN_FLAG_TRANSLATION {
        if bits & neutral_bit != 0 {
            linux |= linux_bit;
        }
    }
    linux & LINUX_OPEN_FLAGS_MASK
}

/// Translate Linux `fcntl(F_SETFL)` status flags into neutral [`OpenFlags`].
///
/// `F_SETFL` only consumes mutable status flags (`O_APPEND`, `O_ASYNC`,
/// `O_DIRECT`, `O_NOATIME`, `O_NONBLOCK`). Access-mode, creation, descriptor
/// and unknown bits are ignored, matching the Linux `setfl` masking policy
/// and the existing syscall acceptance behavior.
pub fn status_flags_from_linux(flags: u32) -> OpenFlags {
    let mut neutral = 0u32;
    for &(linux_bit, neutral_bit) in &OPEN_FLAG_TRANSLATION {
        if linux_bit & LINUX_SETFL_STATUS_MASK == linux_bit && flags & linux_bit != 0 {
            neutral |= neutral_bit;
        }
    }
    OpenFlags(neutral)
}

/// Translate neutral [`OpenFlags`] into the Linux `fcntl(F_GETFL)` format.
pub fn status_flags_to_linux(flags: OpenFlags) -> u32 {
    open_flags_to_linux(flags)
}

const ACCESS_MODE_TRANSLATION: [(u32, u32); 3] = [
    (AccessMode::READ.bits(), AccessMode::READ.bits()),
    (AccessMode::WRITE.bits(), AccessMode::WRITE.bits()),
    (AccessMode::EXEC.bits(), AccessMode::EXEC.bits()),
];

/// Translate Linux `access(2)` mode bits into neutral [`AccessMode`].
///
/// Bits outside `R_OK|W_OK|X_OK` (the low three bits) return `None`.
pub fn access_mode_from_linux(mode: u32) -> Option<AccessMode> {
    if mode & !0o7 != 0 {
        return None;
    }
    let mut neutral = 0u32;
    for &(linux_bit, neutral_bit) in &ACCESS_MODE_TRANSLATION {
        if mode & linux_bit != 0 {
            neutral |= neutral_bit;
        }
    }
    Some(AccessMode(neutral))
}

/// Translate neutral [`AccessMode`] into Linux `access(2)` mode bits.
///
/// Unknown neutral bits are truncated to `R_OK|W_OK|X_OK`.
pub fn access_mode_to_linux(mode: AccessMode) -> u32 {
    let bits = mode.bits();
    let mut linux = 0u32;
    for &(linux_bit, neutral_bit) in &ACCESS_MODE_TRANSLATION {
        if bits & neutral_bit != 0 {
            linux |= linux_bit;
        }
    }
    linux
}

flags!(
    MapFlags,
    u32,
    [
        SHARED = 0x01,
        PRIVATE = 0x02,
        FIXED = 0x10,
        ANONYMOUS = 0x20,
        GROWSDOWN = 0x0100,
        DENYWRITE = 0x0800,
        EXECUTABLE = 0x1000,
        LOCKED = 0x2000,
        NORESERVE = 0x4000,
        POPULATE = 0x8000,
        NONBLOCK = 0x10000,
        STACK = 0x20000,
        HUGETLB = 0x40000,
        SYNC = 0x80000,
        FIXED_NOREPLACE = 0x100000,
    ]
);

flags!(
    ProtFlags,
    u32,
    [
        NONE = 0,
        READ = 1,
        WRITE = 2,
        EXEC = 4,
        GROWSDOWN = 0x01000000,
        GROWSUP = 0x02000000,
    ]
);

flags!(
    CloneFlags,
    u64,
    [
        VM = 0x00000100,
        FS = 0x00000200,
        FILES = 0x00000400,
        SIGHAND = 0x00000800,
        PIDFD = 0x00001000,
        PTRACE = 0x00002000,
        VFORK = 0x00004000,
        PARENT = 0x00008000,
        THREAD = 0x00010000,
        NEWNS = 0x00020000,
        NEWUTS = 0x04000000,
        NEWIPC = 0x08000000,
        NEWUSER = 0x10000000,
        NEWPID = 0x20000000,
        NEWNET = 0x40000000,
        NEWCGROUP = 0x02000000,
        IO = 0x80000000,
        CLEAR_SIGHAND = 0x100000000,
        NEWTIME = 0x00000080,
    ]
);

flags!(
    StatxMask,
    u32,
    [
        TYPE = 0x001,
        MODE = 0x002,
        NLINK = 0x004,
        UID = 0x008,
        GID = 0x010,
        ATIME = 0x020,
        MTIME = 0x040,
        CTIME = 0x080,
        INO = 0x100,
        SIZE = 0x200,
        BLOCKS = 0x400,
        BASIC_STATS = 0x7ff,
        BTIME = 0x800,
        MNT_ID = 0x1000,
        DIOALIGN = 0x2000,
        MNT_ID_UNIQUE = 0x4000,
    ]
);

flags!(
    EpollFlags,
    u32,
    [
        IN = 0x0001,
        PRI = 0x0002,
        OUT = 0x0004,
        ERR = 0x0008,
        HUP = 0x0010,
        NVAL = 0x0020,
        RDNORM = 0x0040,
        RDBAND = 0x0080,
        WRNORM = 0x0100,
        WRBAND = 0x0200,
        MSG = 0x0400,
        RDHUP = 0x2000,
        EXCLUSIVE = 1 << 28,
        WAKEUP = 1 << 29,
        ONESHOT = 1 << 30,
        ET = 1 << 31,
    ]
);

flags!(
    FutexFlags,
    u32,
    [
        WAIT = 0,
        WAKE = 1,
        FD = 2,
        REQUEUE = 3,
        CMP_REQUEUE = 4,
        WAKE_OP = 5,
        LOCK_PI = 6,
        UNLOCK_PI = 7,
        TRYLOCK_PI = 8,
        WAIT_BITSET = 9,
        WAKE_BITSET = 10,
        WAIT_REQUEUE_PI = 11,
        CMP_REQUEUE_PI = 12,
        PRIVATE_FLAG = 128,
        CLOCK_REALTIME = 256,
    ]
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_union_and_contains() {
        let flags = OpenFlags::CREAT | OpenFlags::WRONLY | OpenFlags::TRUNC;
        assert!(flags.contains(OpenFlags::CREAT));
        assert!(flags.contains(OpenFlags::WRONLY));
        assert!(!flags.contains(OpenFlags::APPEND));
        assert_eq!(flags.bits(), 0o1 | 0o100 | 0o1000);
    }

    #[test]
    fn neutral_and_linux_flags_agree() {
        assert_eq!(
            OpenFlags::RDONLY.bits(),
            kavrion_abi::flags::OpenFlags::RDONLY.bits()
        );
        assert_eq!(AccessMode::READ.bits(), 4);
        assert_eq!(XATTR_CREATE, 1);
        assert_eq!(XATTR_REPLACE, 2);
        assert_eq!(xattr::CREATE, XATTR_CREATE);
    }

    #[test]
    fn clone_constants() {
        assert_eq!(CloneFlags::VM.bits(), 0x100);
        assert_eq!(CloneFlags::NEWNS.bits(), 0x0002_0000);
        assert_eq!(CloneFlags::NEWCGROUP.bits(), 0x0200_0000);
        assert_eq!(CloneFlags::NEWUTS.bits(), 0x0400_0000);
        assert_eq!(CloneFlags::NEWIPC.bits(), 0x0800_0000);
        assert_eq!(CloneFlags::NEWUSER.bits(), 0x1000_0000);
        assert_eq!(CloneFlags::NEWPID.bits(), 0x20000000);
        assert_eq!(CloneFlags::NEWNET.bits(), 0x4000_0000);
        assert_eq!(CloneFlags::NEWTIME.bits(), 0x0000_0080);
    }

    #[test]
    fn statx_mask_covers_the_linux_basic_stats() {
        assert_eq!(StatxMask::BASIC_STATS.bits(), 0x7ff);
        assert!(StatxMask::BASIC_STATS.contains(StatxMask::TYPE));
        assert!(StatxMask::BASIC_STATS.contains(StatxMask::SIZE));
        assert!(!StatxMask::BASIC_STATS.contains(StatxMask::BTIME));
    }

    #[test]
    fn xattr_constants_match_linux() {
        assert_eq!(XATTR_CREATE, 1);
        assert_eq!(XATTR_REPLACE, 2);
        assert_eq!(XATTR_NAME_MAX, 255);
        assert_eq!(XATTR_SIZE_MAX, 64 * 1024);
        assert_eq!(XATTR_LIST_MAX, 64 * 1024);
        assert_eq!(xattr::CREATE, XATTR_CREATE);
        assert_eq!(xattr::REPLACE, XATTR_REPLACE);
    }

    #[test]
    fn linux_open_flag_constants_match_the_uapi_values() {
        assert_eq!(LINUX_O_ACCMODE, 0o3);
        assert_eq!(LINUX_O_RDONLY, 0);
        assert_eq!(LINUX_O_WRONLY, 0o1);
        assert_eq!(LINUX_O_RDWR, 0o2);
        assert_eq!(LINUX_O_CREAT, 0o100);
        assert_eq!(LINUX_O_EXCL, 0o200);
        assert_eq!(LINUX_O_NOCTTY, 0o400);
        assert_eq!(LINUX_O_TRUNC, 0o1000);
        assert_eq!(LINUX_O_APPEND, 0o2000);
        assert_eq!(LINUX_O_NONBLOCK, 0o4000);
        assert_eq!(LINUX_O_DSYNC, 0o10000);
        assert_eq!(LINUX_O_ASYNC, 0o20000);
        assert_eq!(LINUX_O_DIRECT, 0o40000);
        assert_eq!(LINUX_O_LARGEFILE, 0o100000);
        assert_eq!(LINUX_O_DIRECTORY, 0o200000);
        assert_eq!(LINUX_O_NOFOLLOW, 0o400000);
        assert_eq!(LINUX_O_NOATIME, 0o1000000);
        assert_eq!(LINUX_O_CLOEXEC, 0o2000000);
        assert_eq!(LINUX_O_SYNC, 0o4010000);
        assert_eq!(LINUX_O_PATH, 0o10000000);
        assert_eq!(LINUX_O_TMPFILE, 0o20200000);
        assert_eq!(
            LINUX_OPEN_FLAGS_MASK,
            0o3 | 0o100
                | 0o200
                | 0o400
                | 0o1000
                | 0o2000
                | 0o4000
                | 0o10000
                | 0o20000
                | 0o40000
                | 0o100000
                | 0o200000
                | 0o400000
                | 0o1000000
                | 0o2000000
                | 0o4010000
                | 0o10000000
                | 0o20200000
        );
    }

    #[test]
    fn linux_open_flags_roundtrip_for_every_known_bit_and_combination() {
        let flags = [
            LINUX_O_RDONLY,
            LINUX_O_WRONLY,
            LINUX_O_RDWR,
            LINUX_O_CREAT,
            LINUX_O_EXCL,
            LINUX_O_NOCTTY,
            LINUX_O_TRUNC,
            LINUX_O_APPEND,
            LINUX_O_NONBLOCK,
            LINUX_O_DSYNC,
            LINUX_O_ASYNC,
            LINUX_O_DIRECT,
            LINUX_O_LARGEFILE,
            LINUX_O_DIRECTORY,
            LINUX_O_NOFOLLOW,
            LINUX_O_NOATIME,
            LINUX_O_CLOEXEC,
            LINUX_O_SYNC,
            LINUX_O_PATH,
            LINUX_O_TMPFILE,
        ];
        for linux in flags {
            let neutral = open_flags_from_linux(linux).expect("known Linux open flag");
            assert_eq!(open_flags_to_linux(neutral), linux, "{linux:#o}");
        }
        // Every individual bit in the known mask also roundtrips.
        for bit in 0..32u32 {
            let linux = 1u32 << bit;
            if linux & LINUX_OPEN_FLAGS_MASK == 0 {
                continue;
            }
            let neutral = open_flags_from_linux(linux).expect("known single bit");
            assert_eq!(open_flags_to_linux(neutral), linux, "bit {bit}");
        }
        let combined = LINUX_O_CREAT
            | LINUX_O_EXCL
            | LINUX_O_RDWR
            | LINUX_O_NONBLOCK
            | LINUX_O_CLOEXEC
            | LINUX_O_NOFOLLOW
            | LINUX_O_NOCTTY
            | LINUX_O_LARGEFILE
            | LINUX_O_NOATIME
            | LINUX_O_SYNC;
        let neutral = open_flags_from_linux(combined).expect("combined flags");
        assert_eq!(open_flags_to_linux(neutral), combined);
        assert!(neutral.contains(OpenFlags::CREAT));
        assert!(!neutral.contains(OpenFlags::WRONLY));
        assert!(neutral.contains(OpenFlags::NOCTTY));
        assert!(!neutral.contains(OpenFlags::FASYNC));
        assert!(neutral.contains(OpenFlags::LARGEFILE));
        assert!(neutral.contains(OpenFlags::SYNC));
        assert_eq!(
            open_flags_to_linux(OpenFlags::RDONLY | OpenFlags::PATH),
            LINUX_O_RDONLY | LINUX_O_PATH
        );
    }

    #[test]
    fn linux_open_flag_conversion_rejects_unknown_bits_and_invalid_access_modes() {
        assert_eq!(open_flags_from_linux(LINUX_O_ACCMODE), None);
        assert_eq!(open_flags_from_linux(LINUX_O_ACCMODE | LINUX_O_CREAT), None);
        for bit in 0..32u32 {
            let unknown = 1u32 << bit;
            if unknown & LINUX_OPEN_FLAGS_MASK == 0 {
                assert_eq!(open_flags_from_linux(unknown), None, "unknown bit {bit}");
            }
        }
        assert_eq!(open_flags_from_linux(0x8000_0000), None);
        assert_eq!(open_flags_from_linux(u32::MAX), None);
        // Unknown neutral bits are truncated on the way back to Linux.
        assert_eq!(open_flags_to_linux(OpenFlags(1 << 31)), 0);
        assert_eq!(
            open_flags_to_linux(OpenFlags(LINUX_O_CREAT | (1 << 31))),
            LINUX_O_CREAT
        );
    }

    #[test]
    fn fcntl_status_flags_translate_with_mask_and_truncation_policy() {
        assert_eq!(
            status_flags_from_linux(LINUX_O_NONBLOCK),
            OpenFlags::NONBLOCK
        );
        assert_eq!(
            status_flags_from_linux(LINUX_O_NONBLOCK | LINUX_O_APPEND | LINUX_O_ASYNC),
            OpenFlags::NONBLOCK | OpenFlags::APPEND | OpenFlags::FASYNC
        );
        // Access mode, creation and unknown bits are ignored by F_SETFL.
        assert_eq!(
            status_flags_from_linux(LINUX_O_RDWR | LINUX_O_CREAT | LINUX_O_CLOEXEC | 0x8000_0000),
            OpenFlags::empty()
        );
        assert_eq!(
            status_flags_from_linux(LINUX_O_ACCMODE | LINUX_O_NONBLOCK),
            OpenFlags::NONBLOCK
        );
        assert_eq!(
            status_flags_to_linux(OpenFlags::RDONLY | OpenFlags::NONBLOCK),
            LINUX_O_RDONLY | LINUX_O_NONBLOCK
        );
        assert_eq!(
            status_flags_to_linux(OpenFlags::WRONLY | OpenFlags::NONBLOCK),
            LINUX_O_WRONLY | LINUX_O_NONBLOCK
        );
        assert_eq!(
            status_flags_to_linux(OpenFlags::RDWR | OpenFlags::PATH),
            LINUX_O_RDWR | LINUX_O_PATH
        );
        assert_eq!(status_flags_to_linux(OpenFlags(1 << 31)), 0);
    }

    #[test]
    fn access_mode_conversion_is_exhaustive_and_rejects_unknown_bits() {
        for linux in 0..=0o7u32 {
            let neutral = access_mode_from_linux(linux).expect("valid access mode");
            assert_eq!(access_mode_to_linux(neutral), linux);
        }
        assert_eq!(access_mode_from_linux(0), Some(AccessMode::F_OK));
        assert_eq!(access_mode_from_linux(1), Some(AccessMode::EXEC));
        assert_eq!(access_mode_from_linux(2), Some(AccessMode::WRITE));
        assert_eq!(access_mode_from_linux(4), Some(AccessMode::READ));
        assert_eq!(
            access_mode_from_linux(0o7),
            Some(AccessMode::READ | AccessMode::WRITE | AccessMode::EXEC)
        );
        assert_eq!(access_mode_from_linux(0o10), None);
        assert_eq!(access_mode_from_linux(u32::MAX), None);
        assert_eq!(
            access_mode_to_linux(AccessMode::READ | AccessMode::EXEC),
            0o5
        );
        assert_eq!(access_mode_to_linux(AccessMode(0o10)), 0);
    }
}
