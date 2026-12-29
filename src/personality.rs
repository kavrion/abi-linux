//! Optional Linux ABI personality adapter.
//!
//! The adapter wraps a kernel composition handler and exposes the Linux
//! x86_64 syscall contract to the neutral core personality registry.

use kavrion_abi::{
    ABI_CAP_COEXISTENT, ABI_CAP_HANDLE_TRANSFER, ABI_CAP_LINUX_COMPAT, AbiDescriptor, AbiId,
    AbiPersonality, KvError,
};

use crate::Errno;

/// Raw Linux syscall handler signature: `(number, a1..a6) -> rax`.
pub type LinuxSyscallHandler = fn(u64, u64, u64, u64, u64, u64, u64) -> i64;

/// Kernel-side Linux personality adapter.
#[derive(Clone, Copy)]
pub struct LinuxPersonality {
    handler: LinuxSyscallHandler,
}

impl LinuxPersonality {
    /// Wrap a Linux syscall dispatcher in an [`AbiPersonality`].
    pub const fn new(handler: LinuxSyscallHandler) -> Self {
        Self { handler }
    }

    /// Static descriptor for the Linux userspace personality.
    pub const fn descriptor() -> AbiDescriptor {
        AbiDescriptor {
            id: AbiId::LINUX,
            abi_major: 1,
            abi_minor: 0,
            runtime_major: 6,
            runtime_minor: 0,
            capabilities: ABI_CAP_LINUX_COMPAT | ABI_CAP_HANDLE_TRANSFER | ABI_CAP_COEXISTENT,
            name: "linux",
        }
    }

    /// Convert a neutral error into a Linux negative `errno` value.
    pub fn error_value(error: KvError) -> i64 {
        Errno::from(error).as_i64()
    }
}

impl AbiPersonality for LinuxPersonality {
    fn descriptor(&self) -> AbiDescriptor {
        Self::descriptor()
    }

    fn dispatch(&self, number: u64, args: [u64; 6]) -> i64 {
        (self.handler)(number, args[0], args[1], args[2], args[3], args[4], args[5])
    }

    fn error_value(&self, error: KvError) -> i64 {
        Self::error_value(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kavrion_abi::ABI_CAP_NATIVE;

    fn fake_dispatch(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
        nr as i64 + a1 as i64 + a2 as i64 + a3 as i64 + a4 as i64 + a5 as i64 + a6 as i64
    }

    #[test]
    fn descriptor_is_coexistent_and_not_native() {
        let descriptor = LinuxPersonality::descriptor();
        assert_eq!(descriptor.id, AbiId::LINUX);
        assert_eq!(descriptor.name, "linux");
        assert!(descriptor.has_capability(ABI_CAP_LINUX_COMPAT));
        assert!(descriptor.has_capability(ABI_CAP_COEXISTENT));
        assert!(!descriptor.has_capability(ABI_CAP_NATIVE));
        assert!(descriptor.has_capability(ABI_CAP_HANDLE_TRANSFER));
    }

    #[test]
    fn adapter_routes_raw_registers_and_errors() {
        let personality = LinuxPersonality::new(fake_dispatch);
        assert!(personality.matches(AbiId::LINUX));
        assert!(!personality.matches(AbiId::NATIVE));
        assert_eq!(personality.dispatch(1, [2, 3, 4, 5, 6, 7]), 28);
        assert_eq!(
            personality.error_value(KvError::NotFound),
            Errno::ENOENT.as_i64()
        );
        assert_eq!(LinuxPersonality::error_value(KvError::BadHandle), -9);
    }
}
