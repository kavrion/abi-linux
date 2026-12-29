//! abi-linux: optional Linux x86_64 userspace ABI personality for Kavrion.
//!
//! This crate is the only home of Linux-specific userspace contracts: syscall
//! numbers, `errno`, flags, `repr(C)` structures, signal/ioctl numbers and the
//! translation into the neutral [`kavrion_abi`] core primitives.
//!
//! The Linux contract builds with only `kavrion-abi`. The kernel adapter
//! (`dispatch/`, `linux_entry.rs`) and its `kernel-core`/`kernel-services`
//! dependencies are enabled by the default `kernel-adapter` feature. The
//! optional Linux userland runtime (`user_runtime/`) is enabled by the default
//! `user-runtime` feature; library/kernel consumers can disable either feature
//! with `default-features = false`.
//!
//! Design rules:
//! - Never break Linux userspace: add, do not change.
//! - All Linux-specific types stay here; the core only sees `kavrion-abi`.
//! - `convert` is the single audited bridge between `errno` and `KvError`.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(all(not(test), not(feature = "user-runtime")), forbid(unsafe_code))]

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
#[cfg(feature = "kernel-adapter")]
pub mod linux_entry;
#[cfg(feature = "kernel-adapter")]
pub mod linux_views;
pub mod mount;
pub mod personality;
pub mod quota;
pub mod seccomp;
#[cfg(feature = "kernel-adapter")]
pub mod security_uapi;
pub mod signal;
#[cfg(feature = "kernel-adapter")]
pub mod signal_frame;
pub mod socket;
pub mod statfs;
pub mod structs;
pub mod syscall;
pub mod time;
pub mod types;
#[cfg(feature = "user-runtime")]
pub mod user_runtime;

pub use convert::ErrnoExt;
pub use errno::{Errno, Result};
pub use personality::{LinuxPersonality, LinuxSyscallHandler};
pub use structs::CloneArgs;
pub use types::{Gid, Ino, Mode, Off, Pid, Size, SyscallResult, Uid};
