//! Linux mount API constants and `struct mount_attr`.
//!
//! Attribute bits are re-exported from the neutral VFS contract; the remaining
//! constants are Linux UAPI values owned by this optional layer.

pub use kavrion_abi::mount::{
    ATIME_MASK as MOUNT_ATTR_ATIME, IDMAP as MOUNT_ATTR_IDMAP, NOATIME as MOUNT_ATTR_NOATIME,
    NODEV as MOUNT_ATTR_NODEV, NODIRATIME as MOUNT_ATTR_NODIRATIME, NOEXEC as MOUNT_ATTR_NOEXEC,
    NOSUID as MOUNT_ATTR_NOSUID, NOSYMFOLLOW as MOUNT_ATTR_NOSYMFOLLOW,
    RDONLY as MOUNT_ATTR_RDONLY, RELATIME as MOUNT_ATTR_RELATIME,
    STRICTATIME as MOUNT_ATTR_STRICTATIME,
};

use crate::Errno;

const LINUX_MOUNT_ATTR_NON_ATIME: u32 = MOUNT_ATTR_RDONLY
    | MOUNT_ATTR_NOSUID
    | MOUNT_ATTR_NODEV
    | MOUNT_ATTR_NOEXEC
    | MOUNT_ATTR_NODIRATIME
    | MOUNT_ATTR_IDMAP
    | MOUNT_ATTR_NOSYMFOLLOW;

const NEUTRAL_MOUNT_ATTR_NON_ATIME: u32 = kavrion_abi::mount::RDONLY
    | kavrion_abi::mount::NOSUID
    | kavrion_abi::mount::NODEV
    | kavrion_abi::mount::NOEXEC
    | kavrion_abi::mount::NODIRATIME
    | kavrion_abi::mount::IDMAP
    | kavrion_abi::mount::NOSYMFOLLOW;

const MOUNT_ATTR_TRANSLATION: [(u32, u32); 7] = [
    (MOUNT_ATTR_RDONLY, kavrion_abi::mount::RDONLY),
    (MOUNT_ATTR_NOSUID, kavrion_abi::mount::NOSUID),
    (MOUNT_ATTR_NODEV, kavrion_abi::mount::NODEV),
    (MOUNT_ATTR_NOEXEC, kavrion_abi::mount::NOEXEC),
    (MOUNT_ATTR_NODIRATIME, kavrion_abi::mount::NODIRATIME),
    (MOUNT_ATTR_IDMAP, kavrion_abi::mount::IDMAP),
    (MOUNT_ATTR_NOSYMFOLLOW, kavrion_abi::mount::NOSYMFOLLOW),
];

/// Translate a Linux `MOUNT_ATTR_*` mask into neutral KNA-1 mount attributes.
///
/// The translation preserves the full Linux `MOUNT_ATTR__ATIME` mask
/// (`MOUNT_ATTR_ATIME = 0x70`): the neutral layer uses that mask to clear all
/// atime bits and reset a mount to `RELATIME`. `MOUNT_ATTR_RELATIME` is zero
/// in Linux, so it is selected by clearing the atime mask rather than by a
/// set bit. Unknown bits and the reserved atime bit `0x40` alone are rejected
/// with `EINVAL`; semantic set/clear validation remains the neutral VFS
/// validator's responsibility.
pub fn linux_mount_attrs_to_neutral(attrs: u32) -> Result<u32, Errno> {
    if attrs & !(LINUX_MOUNT_ATTR_NON_ATIME | MOUNT_ATTR_ATIME) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut neutral = 0u32;
    for &(linux_bit, neutral_bit) in &MOUNT_ATTR_TRANSLATION {
        if attrs & linux_bit != 0 {
            neutral |= neutral_bit;
        }
    }
    let atime = attrs & MOUNT_ATTR_ATIME;
    if atime == MOUNT_ATTR_ATIME {
        neutral |= kavrion_abi::mount::ATIME_MASK;
    } else {
        if atime & !(MOUNT_ATTR_NOATIME | MOUNT_ATTR_STRICTATIME) != 0 {
            return Err(Errno::EINVAL);
        }
        if atime & MOUNT_ATTR_NOATIME != 0 {
            neutral |= kavrion_abi::mount::NOATIME;
        }
        if atime & MOUNT_ATTR_STRICTATIME != 0 {
            neutral |= kavrion_abi::mount::STRICTATIME;
        }
    }
    Ok(neutral)
}

/// Translate neutral KNA-1 mount attributes into a Linux `MOUNT_ATTR_*` mask.
///
/// Unknown neutral bits and the reserved atime bit `0x40` alone are rejected
/// with `EINVAL`. `RELATIME` is zero on both sides; clearing
/// `MOUNT_ATTR_ATIME` is how the Linux mount API selects `RELATIME`.
pub fn neutral_mount_attrs_to_linux(attrs: u32) -> Result<u32, Errno> {
    if attrs & !(NEUTRAL_MOUNT_ATTR_NON_ATIME | kavrion_abi::mount::ATIME_MASK) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut linux = 0u32;
    for &(linux_bit, neutral_bit) in &MOUNT_ATTR_TRANSLATION {
        if attrs & neutral_bit != 0 {
            linux |= linux_bit;
        }
    }
    let atime = attrs & kavrion_abi::mount::ATIME_MASK;
    if atime == kavrion_abi::mount::ATIME_MASK {
        linux |= MOUNT_ATTR_ATIME;
    } else {
        if atime & !(MOUNT_ATTR_NOATIME | MOUNT_ATTR_STRICTATIME) != 0 {
            return Err(Errno::EINVAL);
        }
        if atime & MOUNT_ATTR_NOATIME != 0 {
            linux |= MOUNT_ATTR_NOATIME;
        }
        if atime & MOUNT_ATTR_STRICTATIME != 0 {
            linux |= MOUNT_ATTR_STRICTATIME;
        }
    }
    Ok(linux)
}

/// `fsopen(2)` flag: set close-on-exec on the context descriptor.
pub const FSOPEN_CLOEXEC: u32 = 0x0000_0001;

/// `fsmount(2)` flag: set close-on-exec on the mount descriptor.
pub const FSMOUNT_CLOEXEC: u32 = 0x0000_0001;

/// `open_tree(2)`: clone the mount subtree into a detached tree.
pub const OPEN_TREE_CLONE: u32 = 0x0000_0001;
/// `open_tree(2)`: close-on-exec flag (same value as `O_CLOEXEC`).
pub const OPEN_TREE_CLOEXEC: u32 = 0o2000000;
/// `open_tree(2)`/`mount_setattr(2)`: recurse into child mounts.
pub const AT_RECURSIVE: u32 = 0x0000_8000;
/// `open_tree(2)`/`mount_setattr(2)`: keep a final symlink unresolved.
pub const AT_SYMLINK_NOFOLLOW: u32 = 0x0000_0100;
/// `open_tree(2)`/`mount_setattr(2)`: resolve an empty path through the fd.
pub const AT_EMPTY_PATH: u32 = 0x0000_1000;

/// `struct mount_attr` used by `mount_setattr(2)` on x86_64 Linux.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MountAttr {
    pub attr_set: u64,
    pub attr_clr: u64,
    pub propagation: u64,
    pub userns_fd: u64,
}

/// `move_mount(2)`: follow symlinks in `from_path`.
pub const MOVE_MOUNT_F_SYMLINKS: u32 = 0x0000_0001;
/// `move_mount(2)`: follow automounts in `from_path`.
pub const MOVE_MOUNT_F_AUTOMOUNTS: u32 = 0x0000_0002;
/// `move_mount(2)`: allow an empty `from_path` and use `from_dfd`.
pub const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x0000_0004;
/// `move_mount(2)`: follow symlinks in `to_path`.
pub const MOVE_MOUNT_T_SYMLINKS: u32 = 0x0000_0010;
/// `move_mount(2)`: follow automounts in `to_path`.
pub const MOVE_MOUNT_T_AUTOMOUNTS: u32 = 0x0000_0020;
/// `move_mount(2)`: allow an empty `to_path` and use `to_dfd`.
pub const MOVE_MOUNT_T_EMPTY_PATH: u32 = 0x0000_0040;
/// `move_mount(2)`: set the mounting group instead of attaching the mount.
pub const MOVE_MOUNT_SET_GROUP: u32 = 0x0000_0100;
/// `move_mount(2)`: attach the mount beneath the current top mount.
pub const MOVE_MOUNT_BENEATH: u32 = 0x0000_0200;

/// `fsconfig(2)` commands (Linux `enum fsconfig_command`).
///
/// Note that `SET_PATH_EMPTY = 4`, `SET_FD = 5`, `CMD_CREATE = 6` and
/// `CMD_RECONFIGURE = 7`; the numbered gaps are part of the Linux ABI.
pub mod fsconfig {
    /// Set a boolean mount option: `key` is the option name.
    pub const SET_FLAG: u32 = 0;
    /// Set a string mount option: `key` and `value` are C strings.
    pub const SET_STRING: u32 = 1;
    /// Set a binary mount option: `value` points to `aux` bytes.
    pub const SET_BINARY: u32 = 2;
    /// Set an option whose value is an object referenced by path.
    pub const SET_PATH: u32 = 3;
    /// Like `SET_PATH` but an empty path with `AT_EMPTY_PATH` is allowed.
    pub const SET_PATH_EMPTY: u32 = 4;
    /// Set an option whose value is an object referenced by descriptor.
    pub const SET_FD: u32 = 5;
    /// Create the filesystem from the staged options.
    pub const CMD_CREATE: u32 = 6;
    /// Reconfigure an existing filesystem.
    pub const CMD_RECONFIGURE: u32 = 7;
    /// Create the filesystem, failing if it already exists.
    pub const CMD_CREATE_EXCL: u32 = 8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_attr_layout_matches_linux() {
        assert_eq!(core::mem::size_of::<MountAttr>(), 32);
        assert_eq!(core::mem::offset_of!(MountAttr, attr_set), 0);
        assert_eq!(core::mem::offset_of!(MountAttr, attr_clr), 8);
        assert_eq!(core::mem::offset_of!(MountAttr, propagation), 16);
        assert_eq!(core::mem::offset_of!(MountAttr, userns_fd), 24);
    }

    #[test]
    fn mount_attribute_bits_match_neutral_contract() {
        assert_eq!(MOUNT_ATTR_RDONLY, kavrion_abi::mount::RDONLY);
        assert_eq!(MOUNT_ATTR_ATIME, kavrion_abi::mount::ATIME_MASK);
        assert_eq!(MOUNT_ATTR_NOSYMFOLLOW, kavrion_abi::mount::NOSYMFOLLOW);
    }

    #[test]
    fn all_linux_mount_attr_bits_translate_explicitly_and_roundtrip() {
        assert_eq!(MOUNT_ATTR_RDONLY, 0x0000_0001);
        assert_eq!(MOUNT_ATTR_NOSUID, 0x0000_0002);
        assert_eq!(MOUNT_ATTR_NODEV, 0x0000_0004);
        assert_eq!(MOUNT_ATTR_NOEXEC, 0x0000_0008);
        assert_eq!(MOUNT_ATTR_NOATIME, 0x0000_0010);
        assert_eq!(MOUNT_ATTR_STRICTATIME, 0x0000_0020);
        assert_eq!(MOUNT_ATTR_ATIME, 0x0000_0070);
        assert_eq!(MOUNT_ATTR_RELATIME, 0x0000_0000);
        assert_eq!(MOUNT_ATTR_NODIRATIME, 0x0000_0080);
        assert_eq!(MOUNT_ATTR_IDMAP, 0x0010_0000);
        assert_eq!(MOUNT_ATTR_NOSYMFOLLOW, 0x0020_0000);

        let simple = [
            (MOUNT_ATTR_RDONLY, kavrion_abi::mount::RDONLY),
            (MOUNT_ATTR_NOSUID, kavrion_abi::mount::NOSUID),
            (MOUNT_ATTR_NODEV, kavrion_abi::mount::NODEV),
            (MOUNT_ATTR_NOEXEC, kavrion_abi::mount::NOEXEC),
            (MOUNT_ATTR_NOATIME, kavrion_abi::mount::NOATIME),
            (MOUNT_ATTR_STRICTATIME, kavrion_abi::mount::STRICTATIME),
            (MOUNT_ATTR_NODIRATIME, kavrion_abi::mount::NODIRATIME),
            (MOUNT_ATTR_IDMAP, kavrion_abi::mount::IDMAP),
            (MOUNT_ATTR_NOSYMFOLLOW, kavrion_abi::mount::NOSYMFOLLOW),
        ];
        for (linux, neutral) in simple {
            assert_eq!(linux_mount_attrs_to_neutral(linux), Ok(neutral));
            assert_eq!(neutral_mount_attrs_to_linux(neutral), Ok(linux));
        }
        // The atime mask clears all atime selectors; RELATIME is zero.
        assert_eq!(
            linux_mount_attrs_to_neutral(MOUNT_ATTR_ATIME),
            Ok(kavrion_abi::mount::ATIME_MASK)
        );
        assert_eq!(
            neutral_mount_attrs_to_linux(kavrion_abi::mount::ATIME_MASK),
            Ok(MOUNT_ATTR_ATIME)
        );
        assert_eq!(linux_mount_attrs_to_neutral(MOUNT_ATTR_RELATIME), Ok(0));
        assert_eq!(
            neutral_mount_attrs_to_linux(kavrion_abi::mount::RELATIME),
            Ok(0)
        );
        assert_eq!(
            linux_mount_attrs_to_neutral(MOUNT_ATTR_NOATIME | MOUNT_ATTR_STRICTATIME),
            Ok(kavrion_abi::mount::NOATIME | kavrion_abi::mount::STRICTATIME)
        );

        let combined = MOUNT_ATTR_RDONLY
            | MOUNT_ATTR_NOSUID
            | MOUNT_ATTR_NODEV
            | MOUNT_ATTR_NOEXEC
            | MOUNT_ATTR_NOATIME
            | MOUNT_ATTR_NODIRATIME
            | MOUNT_ATTR_NOSYMFOLLOW;
        let neutral = linux_mount_attrs_to_neutral(combined).expect("known attributes");
        assert_eq!(neutral_mount_attrs_to_linux(neutral), Ok(combined));
        let all = MOUNT_ATTR_RDONLY
            | MOUNT_ATTR_NOSUID
            | MOUNT_ATTR_NODEV
            | MOUNT_ATTR_NOEXEC
            | MOUNT_ATTR_ATIME
            | MOUNT_ATTR_NODIRATIME
            | MOUNT_ATTR_IDMAP
            | MOUNT_ATTR_NOSYMFOLLOW;
        let neutral_all = linux_mount_attrs_to_neutral(all).expect("all attributes");
        assert_eq!(neutral_mount_attrs_to_linux(neutral_all), Ok(all));
    }

    #[test]
    fn mount_attr_translation_rejects_unknown_and_reserved_atime_bits() {
        for unknown in [0x40u32, 0x100, 0x1000, 0x8000_0000] {
            assert_eq!(linux_mount_attrs_to_neutral(unknown), Err(Errno::EINVAL));
        }
        assert_eq!(
            linux_mount_attrs_to_neutral(MOUNT_ATTR_RDONLY | 0x40),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            neutral_mount_attrs_to_linux(kavrion_abi::mount::RDONLY | 0x40),
            Err(Errno::EINVAL)
        );
        for unknown in [0x40u32, 0x100, 0x1000, 0x8000_0000] {
            assert_eq!(neutral_mount_attrs_to_linux(unknown), Err(Errno::EINVAL));
        }
    }
}
