//! Linux x86_64 scalar types and syscall argument constants.
//!
//! The neutral scalar newtypes are re-exported from `kavrion-abi` so kernel
//! services and the Linux adapter share one type identity. Linux-specific
//! argument constants (`AT_*`, `W*`, `RENAME_*`, standard descriptors) live
//! here.

pub use kavrion_abi::types::{ClockId, Dev, Gid, Ino, Mode, Off, Pid, Size, Uid};

/// Linux seek reference points.
///
/// `SET`, `CUR` and `END` are shared with the neutral VFS contract; `DATA` and
/// `HOLE` are Linux-only and stay in this layer.
pub mod seek {
    pub use kavrion_abi::types::seek::{CUR, END, SET};

    /// Seek to the next data region (`SEEK_DATA`).
    pub const DATA: i32 = 3;
    /// Seek to the next hole (`SEEK_HOLE`).
    pub const HOLE: i32 = 4;
}

use crate::errno::Result;

/// A syscall returns either a non-negative value or `-errno`.
pub type SyscallResult<T = usize> = Result<T>;

/// Standard file descriptors.
pub const STDIN_FILENO: i32 = 0;
pub const STDOUT_FILENO: i32 = 1;
pub const STDERR_FILENO: i32 = 2;

/// `AT_*` constants used by *at syscalls.
pub mod at {
    pub const FDCWD: i32 = -100;
    pub const SYMLINK_NOFOLLOW: i32 = 0x100;
    pub const REMOVEDIR: i32 = 0x200;
    pub const SYMLINK_FOLLOW: i32 = 0x400;
    pub const EMPTY_PATH: i32 = 0x1000;
}

/// `W*` wait options.
pub mod wait {
    pub const NOHANG: i32 = 1;
    pub const UNTRACED: i32 = 2;
    pub const CONTINUED: i32 = 8;
}

/// `RENAME_*` flags.
pub mod rename {
    pub const NOREPLACE: u32 = 1;
    pub const EXCHANGE: u32 = 2;
    pub const WHITEOUT: u32 = 4;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newtypes_are_transparent() {
        assert_eq!(core::mem::size_of::<Pid>(), core::mem::size_of::<i32>());
        assert_eq!(Pid::new(7).get(), 7);
        assert_eq!(Uid::new(1000).get(), 1000);
    }

    #[test]
    fn at_constants_match_linux() {
        assert_eq!(at::FDCWD, -100);
        assert_eq!(at::EMPTY_PATH, 0x1000);
        assert_eq!(at::SYMLINK_NOFOLLOW, 0x100);
    }

    #[test]
    fn seek_constants_keep_neutral_and_linux_values() {
        assert_eq!(seek::SET, 0);
        assert_eq!(seek::CUR, 1);
        assert_eq!(seek::END, 2);
        assert_eq!(seek::DATA, 3);
        assert_eq!(seek::HOLE, 4);
    }
}
