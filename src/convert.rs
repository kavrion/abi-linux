//! Bridge between Linux `errno` and the neutral `KvError` contract.
//!
//! Every kernel service returns `KvError`; only the `abi-linux` adapter maps
//! it to a Linux `errno` at the syscall boundary. The mapping is total for the
//! neutral error set and preserves the historical Linux behavior of the kernel.

use kavrion_abi::{KvError, KvResult};

use crate::Errno;

impl From<KvError> for Errno {
    fn from(error: KvError) -> Self {
        match error {
            KvError::NotPermitted => Self::EPERM,
            KvError::PermissionDenied => Self::EACCES,
            KvError::NotFound => Self::ENOENT,
            KvError::AlreadyExists => Self::EEXIST,
            KvError::Interrupted => Self::EINTR,
            KvError::Io | KvError::Corrupted => Self::EIO,
            KvError::BadHandle => Self::EBADF,
            KvError::NoMemory => Self::ENOMEM,
            KvError::InvalidArgument => Self::EINVAL,
            KvError::Busy => Self::EBUSY,
            KvError::WouldBlock => Self::EAGAIN,
            KvError::Timeout => Self::ETIMEDOUT,
            KvError::NotSupported => Self::ENOSYS,
            KvError::OperationNotSupported => Self::EOPNOTSUPP,
            KvError::Fault => Self::EFAULT,
            KvError::NoSuchProcess => Self::ESRCH,
            KvError::NoChildren => Self::ECHILD,
            KvError::ExecFormatError => Self::ENOEXEC,
            KvError::ArgumentListTooLong => Self::E2BIG,
            KvError::NoSuchDeviceOrAddress => Self::ENXIO,
            KvError::DeviceNotFound => Self::ENODEV,
            KvError::NotADirectory => Self::ENOTDIR,
            KvError::IsADirectory => Self::EISDIR,
            KvError::NotATerminal => Self::ENOTTY,
            KvError::TooManyOpenFiles => Self::EMFILE,
            KvError::FileTooLarge => Self::EFBIG,
            KvError::NoSpaceLeft => Self::ENOSPC,
            KvError::NotSeekable => Self::ESPIPE,
            KvError::ReadOnlyFilesystem => Self::EROFS,
            KvError::TooManyLinks => Self::EMLINK,
            KvError::NameTooLong => Self::ENAMETOOLONG,
            KvError::DirectoryNotEmpty => Self::ENOTEMPTY,
            KvError::SymlinkLoop => Self::ELOOP,
            KvError::NoMessage => Self::ENOMSG,
            KvError::NoData => Self::ENODATA,
            KvError::RangeError => Self::ERANGE,
            KvError::ResourceDeadlock => Self::EDEADLK,
            KvError::ProtocolError => Self::EPROTO,
            KvError::Overflow => Self::EOVERFLOW,
            KvError::NotASocket => Self::ENOTSOCK,
            KvError::DestinationAddressRequired => Self::EDESTADDRREQ,
            KvError::MessageTooLong => Self::EMSGSIZE,
            KvError::WrongProtocolType => Self::EPROTOTYPE,
            KvError::NoProtocolOption => Self::ENOPROTOOPT,
            KvError::ProtocolNotSupported => Self::EPROTONOSUPPORT,
            KvError::SocketTypeNotSupported => Self::ESOCKTNOSUPPORT,
            KvError::AddressFamilyNotSupported => Self::EAFNOSUPPORT,
            KvError::AddressInUse => Self::EADDRINUSE,
            KvError::AddressNotAvailable => Self::EADDRNOTAVAIL,
            KvError::NetworkDown => Self::ENETDOWN,
            KvError::NetworkUnreachable => Self::ENETUNREACH,
            KvError::ConnectionReset => Self::ECONNRESET,
            KvError::NoBufferSpace => Self::ENOBUFS,
            KvError::AlreadyConnected => Self::EISCONN,
            KvError::NotConnected => Self::ENOTCONN,
            KvError::ConnectionRefused => Self::ECONNREFUSED,
            KvError::HostUnreachable => Self::EHOSTUNREACH,
            KvError::CrossDeviceLink => Self::EXDEV,
            KvError::BrokenPipe => Self::EPIPE,
        }
    }
}

impl From<Errno> for KvError {
    fn from(errno: Errno) -> Self {
        match errno {
            Errno::EPERM => Self::NotPermitted,
            Errno::ENOENT => Self::NotFound,
            Errno::ESRCH => Self::NoSuchProcess,
            Errno::EINTR => Self::Interrupted,
            Errno::EIO => Self::Io,
            Errno::ENXIO => Self::NoSuchDeviceOrAddress,
            Errno::E2BIG => Self::ArgumentListTooLong,
            Errno::ENOEXEC => Self::ExecFormatError,
            Errno::EBADF => Self::BadHandle,
            Errno::ECHILD => Self::NoChildren,
            Errno::EAGAIN => Self::WouldBlock,
            Errno::ENOMEM => Self::NoMemory,
            Errno::EACCES => Self::PermissionDenied,
            Errno::EFAULT => Self::Fault,
            Errno::EBUSY => Self::Busy,
            Errno::EEXIST => Self::AlreadyExists,
            Errno::EXDEV => Self::CrossDeviceLink,
            Errno::ENODEV => Self::DeviceNotFound,
            Errno::ENOTDIR => Self::NotADirectory,
            Errno::EISDIR => Self::IsADirectory,
            Errno::EINVAL => Self::InvalidArgument,
            Errno::EMFILE => Self::TooManyOpenFiles,
            Errno::ENOTTY => Self::NotATerminal,
            Errno::EFBIG => Self::FileTooLarge,
            Errno::ENOSPC => Self::NoSpaceLeft,
            Errno::ESPIPE => Self::NotSeekable,
            Errno::EROFS => Self::ReadOnlyFilesystem,
            Errno::EMLINK => Self::TooManyLinks,
            Errno::EPIPE => Self::BrokenPipe,
            Errno::ERANGE => Self::RangeError,
            Errno::EDEADLK => Self::ResourceDeadlock,
            Errno::ENAMETOOLONG => Self::NameTooLong,
            Errno::ENOSYS => Self::NotSupported,
            Errno::ENOTEMPTY => Self::DirectoryNotEmpty,
            Errno::ELOOP => Self::SymlinkLoop,
            Errno::ENOMSG => Self::NoMessage,
            Errno::ENODATA => Self::NoData,
            Errno::EPROTO => Self::ProtocolError,
            Errno::EOVERFLOW => Self::Overflow,
            Errno::ENOTSOCK => Self::NotASocket,
            Errno::EDESTADDRREQ => Self::DestinationAddressRequired,
            Errno::EMSGSIZE => Self::MessageTooLong,
            Errno::EPROTOTYPE => Self::WrongProtocolType,
            Errno::ENOPROTOOPT => Self::NoProtocolOption,
            Errno::EPROTONOSUPPORT => Self::ProtocolNotSupported,
            Errno::ESOCKTNOSUPPORT => Self::SocketTypeNotSupported,
            Errno::EOPNOTSUPP => Self::OperationNotSupported,
            Errno::EPFNOSUPPORT => Self::ProtocolNotSupported,
            Errno::EAFNOSUPPORT => Self::AddressFamilyNotSupported,
            Errno::EADDRINUSE => Self::AddressInUse,
            Errno::EADDRNOTAVAIL => Self::AddressNotAvailable,
            Errno::ENETDOWN => Self::NetworkDown,
            Errno::ENETUNREACH => Self::NetworkUnreachable,
            Errno::ECONNRESET => Self::ConnectionReset,
            Errno::ENOBUFS => Self::NoBufferSpace,
            Errno::EISCONN => Self::AlreadyConnected,
            Errno::ENOTCONN => Self::NotConnected,
            Errno::ETIMEDOUT => Self::Timeout,
            Errno::ECONNREFUSED => Self::ConnectionRefused,
            Errno::EHOSTUNREACH => Self::HostUnreachable,
            Errno::ENFILE
            | Errno::ETXTBSY
            | Errno::EDOM
            | Errno::ENOLCK
            | Errno::EIDRM
            | Errno::ECHRNG
            | Errno::EL2NSYNC
            | Errno::EL3HLT
            | Errno::EL3RST
            | Errno::ELNRNG
            | Errno::EUNATCH
            | Errno::ENOCSI
            | Errno::EL2HLT
            | Errno::EBADE
            | Errno::EBADR
            | Errno::EXFULL
            | Errno::ENOANO
            | Errno::EBADRQC
            | Errno::EBADSLT
            | Errno::EBFONT
            | Errno::ENOSTR
            | Errno::ETIME
            | Errno::ENOSR
            | Errno::ENONET
            | Errno::ENOPKG
            | Errno::EREMOTE
            | Errno::ENOLINK
            | Errno::EADV
            | Errno::ESRMNT
            | Errno::ECOMM
            | Errno::EMULTIHOP
            | Errno::EDOTDOT
            | Errno::EBADMSG
            | Errno::ENOTUNIQ
            | Errno::EBADFD
            | Errno::EREMCHG
            | Errno::ELIBACC
            | Errno::ELIBBAD
            | Errno::ELIBSCN
            | Errno::ELIBMAX
            | Errno::ELIBEXEC
            | Errno::EILSEQ
            | Errno::ERESTART
            | Errno::ESTRPIPE
            | Errno::EUSERS
            | Errno::ENETRESET
            | Errno::ECONNABORTED
            | Errno::ESHUTDOWN
            | Errno::ETOOMANYREFS
            | Errno::EHOSTDOWN
            | Errno::EALREADY
            | Errno::EINPROGRESS
            | Errno::ESTALE
            | Errno::EUCLEAN
            | Errno::ENOTNAM
            | Errno::ENAVAIL
            | Errno::EISNAM
            | Errno::EREMOTEIO
            | Errno::EDQUOT
            | Errno::ENOMEDIUM
            | Errno::EMEDIUMTYPE
            | Errno::ECANCELED
            | Errno::ENOKEY
            | Errno::EKEYEXPIRED
            | Errno::EKEYREVOKED
            | Errno::EKEYREJECTED
            | Errno::EOWNERDEAD
            | Errno::ENOTRECOVERABLE
            | Errno::ERFKILL
            | Errno::EHWPOISON => Self::Io,
            Errno::ENOTBLK => Self::InvalidArgument,
        }
    }
}

/// Convenience methods for code converting neutral errors at the Linux
/// syscall boundary.
pub trait ErrnoExt {
    /// Convert this neutral error into its Linux `errno` representation.
    #[allow(clippy::wrong_self_convention)]
    fn as_errno(self) -> Errno;
}

impl ErrnoExt for KvError {
    fn as_errno(self) -> Errno {
        self.into()
    }
}

/// Convert any neutral result into a Linux `errno` result.
pub fn result<T>(value: KvResult<T>) -> crate::Result<T> {
    value.map_err(Errno::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const USED: &[Errno] = &[
        Errno::EPERM,
        Errno::ENOENT,
        Errno::ESRCH,
        Errno::EINTR,
        Errno::EIO,
        Errno::ENXIO,
        Errno::E2BIG,
        Errno::ENOEXEC,
        Errno::EBADF,
        Errno::ECHILD,
        Errno::EAGAIN,
        Errno::ENOMEM,
        Errno::EACCES,
        Errno::EFAULT,
        Errno::EBUSY,
        Errno::EEXIST,
        Errno::EXDEV,
        Errno::ENODEV,
        Errno::ENOTDIR,
        Errno::EISDIR,
        Errno::EINVAL,
        Errno::EMFILE,
        Errno::ENOTTY,
        Errno::EFBIG,
        Errno::ENOSPC,
        Errno::ESPIPE,
        Errno::EROFS,
        Errno::EMLINK,
        Errno::ERANGE,
        Errno::EDEADLK,
        Errno::ENAMETOOLONG,
        Errno::ENOSYS,
        Errno::ENOTEMPTY,
        Errno::ELOOP,
        Errno::ENOMSG,
        Errno::ENODATA,
        Errno::EPROTO,
        Errno::EOVERFLOW,
        Errno::ENOTSOCK,
        Errno::EDESTADDRREQ,
        Errno::EMSGSIZE,
        Errno::EPROTOTYPE,
        Errno::ENOPROTOOPT,
        Errno::EPROTONOSUPPORT,
        Errno::ESOCKTNOSUPPORT,
        Errno::EOPNOTSUPP,
        Errno::EPIPE,
        Errno::EAFNOSUPPORT,
        Errno::EADDRINUSE,
        Errno::EADDRNOTAVAIL,
        Errno::ENETDOWN,
        Errno::ENETUNREACH,
        Errno::ECONNRESET,
        Errno::ENOBUFS,
        Errno::EISCONN,
        Errno::ENOTCONN,
        Errno::ETIMEDOUT,
        Errno::ECONNREFUSED,
        Errno::EHOSTUNREACH,
    ];

    #[test]
    fn linux_errno_roundtrips_through_neutral_errors() {
        for errno in USED {
            let neutral = KvError::from(*errno);
            assert_eq!(Errno::from(neutral), *errno, "{errno:?} roundtrip");
        }
    }

    #[test]
    fn neutral_errors_have_linux_values() {
        assert_eq!(KvError::NotFound.as_errno(), Errno::ENOENT);
        assert_eq!(KvError::InvalidArgument.as_errno(), Errno::EINVAL);
        assert_eq!(KvError::NotSupported.as_errno(), Errno::ENOSYS);
        assert_eq!(KvError::OperationNotSupported.as_errno(), Errno::EOPNOTSUPP);
        assert_eq!(KvError::ReadOnlyFilesystem.as_errno(), Errno::EROFS);
        assert_eq!(result::<()>(Err(KvError::NoMemory)), Err(Errno::ENOMEM));
    }
}
