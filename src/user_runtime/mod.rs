//! Optional Linux userland runtime (feature `user-runtime`).
//!
//! This module hosts the Linux syscall wrappers and the minimal init/io
//! helpers previously shipped in the separate `kernel-user` crate. It is a
//! Linux-ABI runtime built on [`crate::syscall::nr`] and only compiles with the
//! `user-runtime` feature; the native KNA-1 userland lives in `repos/user`.
//!
//! On `x86_64-unknown-none` the raw wrappers execute the Linux `syscall`
//! instruction; host tests use stubs returning `-ENOSYS`. The only `unsafe`
//! code is the syscall instruction wrappers in [`rt`].

pub mod init;
pub mod io;
pub mod rt;
