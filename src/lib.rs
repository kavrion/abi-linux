//! abi-linux: optional Linux x86_64 userspace ABI personality for Kavrion.
//!
//! This crate is the only home of Linux-specific userspace contracts: syscall
//! numbers, `errno`, flags, `repr(C)` structures, signal/ioctl numbers and the
//! translation into the neutral [`kavrion_abi`] core primitives.
//!
//! The Linux contract builds with only `kavrion-abi`. The kernel adapter
//! (`dispatch/`) and its `kernel-core`/`kernel-services` dependencies are
//! enabled by the default `kernel-adapter` feature; userland disables them with
//! `default-features = false`.
//!
//! Design rules:
//! - Never break Linux userspace: add, do not change.
//! - All Linux-specific types stay here; the core only sees `kavrion-abi`.
//! - `convert` is the single audited bridge between `errno` and `KvError`.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), forbid(unsafe_code))]

extern crate alloc;
extern crate self as abi_linux;

#[cfg(feature = "kernel-adapter")]
pub use kernel_services;

pub mod caps;
pub mod convert;
#[cfg(feature = "kernel-adapter")]
pub mod dispatch;
pub mod errno;
pub mod flags;
pub mod identity;
pub mod mount;
pub mod personality;
pub mod quota;
pub mod seccomp;
pub mod signal;
#[cfg(feature = "kernel-adapter")]
pub mod signal_frame;
pub mod socket;
pub mod statfs;
pub mod structs;
pub mod syscall;
pub mod time;
pub mod types;

pub use convert::ErrnoExt;
pub use errno::{Errno, Result};
pub use personality::{LinuxPersonality, LinuxSyscallHandler};
pub use structs::CloneArgs;
pub use types::{Gid, Ino, Mode, Off, Pid, Size, SyscallResult, Uid};
