//! Linux seccomp ABI and classic BPF filter engine.
//!
//! The wire contract in [`abi`] is always available. The filter engine needs
//! the `kernel-adapter` feature because it keeps per-slot state and applies
//! verdicts through `kernel-services`.

pub mod abi;
pub use abi::*;

#[cfg(feature = "kernel-adapter")]
mod engine;
#[cfg(feature = "kernel-adapter")]
pub use engine::{
    SeccompResult, decode_action, evaluate_syscall, inherit, install_filter, install_strict_filter,
    queue_sigsys_current, reset, reset_all, run_program, verify_filter,
};

#[cfg(all(test, feature = "kernel-adapter"))]
mod tests;
