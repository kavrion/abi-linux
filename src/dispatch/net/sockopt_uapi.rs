//! Linux `setsockopt`/`getsockopt` numeric contract and neutral translation.
//!
//! All `SOL_SOCKET`/`SO_*`, `IPPROTO_*`, `IP_*`, `TCP_*` and timestamping
//! flag numbers live here. The dispatcher decodes Linux `(level, optname)`
//! pairs into neutral [`SocketOption`] values from `kernel-services`, reads or
//! serializes the Linux wire payload, and leaves storage/application to the
//! neutral option service.

use core::mem::size_of;
use core::time::Duration;

use crate::kernel_services::net::{
    SocketOption, SocketOptionKind, TimestampPrecision, TimestampingFlags,
};
use abi_linux::structs::Timeval;
use kernel_core::{KernelError, KernelResult};

/// `SOL_SOCKET` option level.
pub(super) const SOL_SOCKET: u64 = 1;
/// `SO_REUSEADDR`.
pub(super) const SO_REUSEADDR: u64 = 2;
/// `SO_TYPE` (read-only).
pub(super) const SO_TYPE: u64 = 3;
/// `SO_ERROR` (read-only).
pub(super) const SO_ERROR: u64 = 4;
/// `SO_SNDBUF`.
pub(super) const SO_SNDBUF: u64 = 7;
/// `SO_RCVBUF`.
pub(super) const SO_RCVBUF: u64 = 8;
/// `SO_KEEPALIVE`.
pub(super) const SO_KEEPALIVE: u64 = 9;
/// `SO_PRIORITY`.
pub(super) const SO_PRIORITY: u64 = 12;
/// `SO_PASSCRED`.
pub(super) const SO_PASSCRED: u64 = 16;
/// `SO_PEERCRED`.
pub(super) const SO_PEERCRED: u64 = 17;
/// `SO_RCVTIMEO`.
pub(super) const SO_RCVTIMEO: u64 = 20;
/// `SO_SNDTIMEO`.
pub(super) const SO_SNDTIMEO: u64 = 21;
/// `SO_BINDTODEVICE`.
pub(super) const SO_BINDTODEVICE: u64 = 25;
/// `SO_ATTACH_FILTER`.
pub(super) const SO_ATTACH_FILTER: u64 = 26;
/// `SO_DETACH_FILTER`.
pub(super) const SO_DETACH_FILTER: u64 = 27;
/// `SO_TIMESTAMP_OLD` (x86_64 `SO_TIMESTAMP`).
pub(super) const SO_TIMESTAMP_OLD: u64 = 29;
/// `SO_ACCEPTCONN` (read-only).
pub(super) const SO_ACCEPTCONN: u64 = 30;
/// `SO_SNDBUFFORCE`.
pub(super) const SO_SNDBUFFORCE: u64 = 32;
/// `SO_RCVBUFFORCE`.
pub(super) const SO_RCVBUFFORCE: u64 = 33;
/// `SO_TIMESTAMPNS_OLD` (x86_64 `SO_TIMESTAMPNS`).
pub(super) const SO_TIMESTAMPNS_OLD: u64 = 35;
/// `SO_TIMESTAMPING_OLD` (x86_64 `SO_TIMESTAMPING`).
pub(super) const SO_TIMESTAMPING_OLD: u64 = 37;
/// `SO_PROTOCOL` (read-only).
pub(super) const SO_PROTOCOL: u64 = 38;
/// `SO_DOMAIN` (read-only).
pub(super) const SO_DOMAIN: u64 = 39;
/// `SO_PEERGROUPS`.
pub(super) const SO_PEERGROUPS: u64 = 59;
/// `SO_TIMESTAMP_NEW`.
pub(super) const SO_TIMESTAMP_NEW: u64 = 63;
/// `SO_TIMESTAMPNS_NEW`.
pub(super) const SO_TIMESTAMPNS_NEW: u64 = 64;
/// `SO_TIMESTAMPING_NEW`.
pub(super) const SO_TIMESTAMPING_NEW: u64 = 65;
/// `SO_PASSPIDFD`.
pub(super) const SO_PASSPIDFD: u64 = 76;
/// `SO_PASSRIGHTS`.
pub(super) const SO_PASSRIGHTS: u64 = 83;
/// `SO_TIMESTAMP` alias on x86_64.
#[allow(dead_code)]
pub(super) const SO_TIMESTAMP: u64 = SO_TIMESTAMP_OLD;
/// `SO_TIMESTAMPNS` alias on x86_64.
#[allow(dead_code)]
pub(super) const SO_TIMESTAMPNS: u64 = SO_TIMESTAMPNS_OLD;
/// `SO_TIMESTAMPING` alias on x86_64.
#[allow(dead_code)]
pub(super) const SO_TIMESTAMPING: u64 = SO_TIMESTAMPING_OLD;

/// `IPPROTO_IP` option level.
pub(super) const IPPROTO_IP: u64 = 0;
/// `IP_TOS`.
pub(super) const IP_TOS: u64 = 1;
/// `IP_RETOPTS`.
pub(super) const IP_RETOPTS: u64 = 7;
/// `IP_PKTINFO`.
pub(super) const IP_PKTINFO: u64 = 8;
/// `IP_RECVERR`.
pub(super) const IP_RECVERR: u64 = 11;
/// `IP_RECVTTL`.
pub(super) const IP_RECVTTL: u64 = 12;
/// `IPPROTO_TCP` option level.
pub(super) const IPPROTO_TCP: u64 = 6;
/// `TCP_NODELAY`.
pub(super) const TCP_NODELAY: u64 = 1;
/// `TCP_KEEPIDLE`.
pub(super) const TCP_KEEPIDLE: u64 = 4;
/// `TCP_KEEPINTVL`.
pub(super) const TCP_KEEPINTVL: u64 = 5;
/// `TCP_KEEPCNT`.
pub(super) const TCP_KEEPCNT: u64 = 6;
/// `TCP_USER_TIMEOUT`.
pub(super) const TCP_USER_TIMEOUT: u64 = 18;

/// Largest device name accepted by `SO_BINDTODEVICE` (`IFNAMSIZ`).
pub(super) const IFNAMSIZ: usize = 16;

/// Size of an integer socket-option payload.
pub(super) const SOCKOPT_INT_LEN: u32 = size_of::<i32>() as u32;
/// Size of a `struct timeval` socket-option payload.
pub(super) const SOCKOPT_TIMEVAL_LEN: u32 = size_of::<Timeval>() as u32;
/// Size of the two-int timestamping payload returned by `getsockopt`.
pub(super) const SOCKOPT_TIMESTAMPING_LEN: u32 = 2 * SOCKOPT_INT_LEN;

/// `SOF_TIMESTAMPING_RX_SOFTWARE` (`net_tstamp.h` bit 3).
pub(super) const SOF_TIMESTAMPING_RX_SOFTWARE: u32 = 1 << 3;
/// `SOF_TIMESTAMPING_SOFTWARE` (`net_tstamp.h` bit 4).
pub(super) const SOF_TIMESTAMPING_SOFTWARE: u32 = 1 << 4;
/// Highest defined `SOF_TIMESTAMPING_*` bit (bit 18).
const SOF_TIMESTAMPING_MASK: u32 = (1 << 19) - 1;
const SOF_TIMESTAMPING_OPT_ID: u32 = 1 << 7;
const SOF_TIMESTAMPING_OPT_TSONLY: u32 = 1 << 11;
const SOF_TIMESTAMPING_OPT_STATS: u32 = 1 << 12;
const SOF_TIMESTAMPING_OPT_ID_TCP: u32 = 1 << 16;

/// Microseconds per second for Linux `timeval` validation.
const USEC_PER_SEC: i64 = 1_000_000;

/// Decode a Linux `struct timeval` socket timeout into a neutral duration.
pub(super) fn timeout_from_timeval(value: Timeval) -> KernelResult<Duration> {
    if value.tv_sec < 0 || !(0..USEC_PER_SEC).contains(&value.tv_usec) {
        return Err(KernelError::InvalidArgument);
    }
    let secs = u64::try_from(value.tv_sec).map_err(|_| KernelError::InvalidArgument)?;
    let micros = u32::try_from(value.tv_usec).map_err(|_| KernelError::InvalidArgument)?;
    Ok(Duration::new(secs, micros.saturating_mul(1_000)))
}

/// Encode a neutral socket timeout duration as a Linux `struct timeval`.
pub(super) fn timeout_to_timeval(duration: Duration) -> Timeval {
    Timeval {
        tv_sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        tv_usec: i64::from(duration.subsec_micros()),
    }
}

/// Decode one Linux `(level, optname)` pair into a neutral option.
pub(super) fn decode(level: u64, optname: u64, is_tcp: bool) -> KernelResult<SocketOption> {
    let option = match (level, optname) {
        (SOL_SOCKET, SO_REUSEADDR) => SocketOption::ReuseAddress,
        (SOL_SOCKET, SO_KEEPALIVE) => SocketOption::KeepAlive,
        (SOL_SOCKET, SO_RCVBUF) => SocketOption::ReceiveBuffer,
        (SOL_SOCKET, SO_SNDBUF) => SocketOption::SendBuffer,
        (SOL_SOCKET, SO_RCVBUFFORCE) => SocketOption::ReceiveBufferForce,
        (SOL_SOCKET, SO_SNDBUFFORCE) => SocketOption::SendBufferForce,
        (SOL_SOCKET, SO_RCVTIMEO) => SocketOption::ReceiveTimeout,
        (SOL_SOCKET, SO_SNDTIMEO) => SocketOption::SendTimeout,
        (SOL_SOCKET, SO_PASSCRED) => SocketOption::PassCredentials,
        (SOL_SOCKET, SO_PASSPIDFD) => SocketOption::PassPidDescriptor,
        (SOL_SOCKET, SO_PASSRIGHTS) => SocketOption::PassRights,
        (SOL_SOCKET, SO_PRIORITY) => SocketOption::Priority,
        (SOL_SOCKET, SO_BINDTODEVICE) => SocketOption::BindToDevice,
        (SOL_SOCKET, SO_TIMESTAMP_OLD) => SocketOption::ReceiveTimestamp {
            precision: TimestampPrecision::Microsecond,
            wide: false,
        },
        (SOL_SOCKET, SO_TIMESTAMP_NEW) => SocketOption::ReceiveTimestamp {
            precision: TimestampPrecision::Microsecond,
            wide: true,
        },
        (SOL_SOCKET, SO_TIMESTAMPNS_OLD) => SocketOption::ReceiveTimestamp {
            precision: TimestampPrecision::Nanosecond,
            wide: false,
        },
        (SOL_SOCKET, SO_TIMESTAMPNS_NEW) => SocketOption::ReceiveTimestamp {
            precision: TimestampPrecision::Nanosecond,
            wide: true,
        },
        (SOL_SOCKET, SO_TIMESTAMPING_OLD) => SocketOption::Timestamping { wide: false },
        (SOL_SOCKET, SO_TIMESTAMPING_NEW) => SocketOption::Timestamping { wide: true },
        (IPPROTO_TCP, TCP_NODELAY) if is_tcp => SocketOption::TcpNoDelay,
        (IPPROTO_TCP, TCP_KEEPIDLE) if is_tcp => SocketOption::TcpKeepIdle,
        (IPPROTO_TCP, TCP_KEEPINTVL) if is_tcp => SocketOption::TcpKeepInterval,
        (IPPROTO_TCP, TCP_KEEPCNT) if is_tcp => SocketOption::TcpKeepCount,
        (IPPROTO_TCP, TCP_USER_TIMEOUT) if is_tcp => SocketOption::TcpUserTimeout,
        (IPPROTO_IP, IP_TOS) => SocketOption::IpTypeOfService,
        (IPPROTO_IP, IP_RECVERR) => SocketOption::IpReceiveError,
        (IPPROTO_IP, IP_RECVTTL) => SocketOption::IpReceiveTtl,
        (IPPROTO_IP, IP_RETOPTS) => SocketOption::IpRecordOptions,
        (IPPROTO_IP, IP_PKTINFO) => SocketOption::IpPacketInfo,
        _ => return Err(KernelError::NoProtocolOption),
    };
    Ok(option)
}

/// Minimum byte length a `setsockopt` payload must provide for `kind`.
pub(super) const fn minimum_set_len(kind: SocketOptionKind) -> u32 {
    match kind {
        SocketOptionKind::Flag | SocketOptionKind::Integer => SOCKOPT_INT_LEN,
        SocketOptionKind::Timestamping => SOCKOPT_INT_LEN,
        SocketOptionKind::Timeout => SOCKOPT_TIMEVAL_LEN,
        SocketOptionKind::Device => 0,
    }
}

/// Validate Linux timestamping flags and wrap them as a neutral value.
pub(super) fn validate_timestamping(flags: i32) -> KernelResult<TimestampingFlags> {
    let bits = flags as u32;
    if bits & !SOF_TIMESTAMPING_MASK != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if bits & SOF_TIMESTAMPING_OPT_ID_TCP != 0 && bits & SOF_TIMESTAMPING_OPT_ID == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if bits & SOF_TIMESTAMPING_OPT_STATS != 0 && bits & SOF_TIMESTAMPING_OPT_TSONLY == 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(TimestampingFlags::from_bits(bits))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_option_numbers_map_to_neutral_options() {
        assert_eq!(
            decode(SOL_SOCKET, SO_REUSEADDR, false),
            Ok(SocketOption::ReuseAddress)
        );
        assert_eq!(
            decode(SOL_SOCKET, SO_RCVBUF, false),
            Ok(SocketOption::ReceiveBuffer)
        );
        assert_eq!(
            decode(SOL_SOCKET, SO_TIMESTAMP_NEW, false),
            Ok(SocketOption::ReceiveTimestamp {
                precision: TimestampPrecision::Microsecond,
                wide: true,
            })
        );
        assert_eq!(
            decode(SOL_SOCKET, SO_TIMESTAMPNS_OLD, false),
            Ok(SocketOption::ReceiveTimestamp {
                precision: TimestampPrecision::Nanosecond,
                wide: false,
            })
        );
        assert_eq!(
            decode(SOL_SOCKET, SO_TIMESTAMPING_OLD, false),
            Ok(SocketOption::Timestamping { wide: false })
        );
        assert_eq!(
            decode(IPPROTO_TCP, TCP_NODELAY, true),
            Ok(SocketOption::TcpNoDelay)
        );
        assert_eq!(
            decode(IPPROTO_TCP, TCP_NODELAY, false),
            Err(KernelError::NoProtocolOption)
        );
        assert_eq!(
            decode(IPPROTO_IP, IP_TOS, false),
            Ok(SocketOption::IpTypeOfService)
        );
        assert_eq!(decode(6, 99, true), Err(KernelError::NoProtocolOption));
        assert_eq!(
            decode(SOL_SOCKET, SO_TYPE, true),
            Err(KernelError::NoProtocolOption)
        );
    }

    #[test]
    fn timestamping_flags_validate_linux_bit_contract() {
        let flags = (SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE) as i32;
        assert_eq!(
            validate_timestamping(flags),
            Ok(TimestampingFlags::from_bits(flags as u32))
        );
        for bad in [
            1 << 19,
            -1,
            SOF_TIMESTAMPING_OPT_ID_TCP as i32,
            SOF_TIMESTAMPING_OPT_STATS as i32,
        ] {
            assert_eq!(
                validate_timestamping(bad),
                Err(KernelError::InvalidArgument)
            );
        }
        let id = (SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_ID_TCP) as i32;
        assert!(validate_timestamping(id).is_ok());
        let stats = (SOF_TIMESTAMPING_OPT_STATS | SOF_TIMESTAMPING_OPT_TSONLY) as i32;
        assert!(validate_timestamping(stats).is_ok());
    }

    #[test]
    fn timeout_timeval_conversion_validates_linux_ranges() {
        let timeout = Timeval {
            tv_sec: 3,
            tv_usec: 250_000,
        };
        let neutral = timeout_from_timeval(timeout).expect("valid timeout");
        assert_eq!(neutral, Duration::new(3, 250_000_000));
        assert_eq!(timeout_to_timeval(neutral), timeout);
        assert_eq!(
            timeout_from_timeval(Timeval {
                tv_sec: -1,
                tv_usec: 0,
            }),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            timeout_from_timeval(Timeval {
                tv_sec: 0,
                tv_usec: 1_000_000,
            }),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(timeout_to_timeval(Duration::ZERO), Timeval::ZERO);
    }

    #[test]
    fn set_lengths_are_derived_from_neutral_option_kinds() {
        assert_eq!(minimum_set_len(SocketOptionKind::Flag), 4);
        assert_eq!(minimum_set_len(SocketOptionKind::Integer), 4);
        assert_eq!(minimum_set_len(SocketOptionKind::Timeout), 16);
        assert_eq!(minimum_set_len(SocketOptionKind::Timestamping), 4);
        assert_eq!(SOCKOPT_TIMESTAMPING_LEN, 8);
        assert_eq!(IFNAMSIZ, 16);
    }
}
