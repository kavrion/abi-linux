//! Linux view contracts installed by the optional Linux personality.
//!
//! The neutral `kernel-fs` and `kernel-services` crates expose generic virtual
//! filesystem mechanics and hooks. Linux-specific constants, identity strings,
//! formatting and device numbering live here and are installed by
//! [`super::install`] when the Linux profile boots.

/// Linux task command length including the trailing NUL (`TASK_COMM_LEN`).
pub const TASK_COMM_LEN: usize = 16;
/// Maximum stored task command bytes (`TASK_COMM_LEN - 1`).
pub const TASK_COMM_MAX: usize = TASK_COMM_LEN - 1;
/// Linux default `/proc/sys/kernel/pid_max` upper bound.
pub const PID_MAX: u32 = 4_194_304;
/// Linux Unix98 PTY slave major.
pub const DEVPTS_MAJOR: u32 = 136;
/// Linux `/dev/ptmx` major/minor.
pub const PTMX_MAJOR: u32 = 5;
pub const PTMX_MINOR: u32 = 2;
/// Linux console and TTY majors.
pub const CONSOLE_MAJOR: u32 = 5;
pub const CONSOLE_MINOR: u32 = 1;
pub const TTY_MAJOR: u32 = 5;
pub const TTY_MINOR: u32 = 0;
pub const SERIAL_MAJOR: u32 = 4;
pub const SERIAL_MINOR: u32 = 64;
pub const VT_MAJOR: u32 = 4;
pub const VT_MINOR: u32 = 1;
/// Linux memory character devices.
pub const MEM_MAJOR: u32 = 1;
pub const NULL_MINOR: u32 = 3;
pub const ZERO_MINOR: u32 = 5;
pub const FULL_MINOR: u32 = 7;
pub const RANDOM_MINOR: u32 = 8;
pub const URANDOM_MINOR: u32 = 9;
/// Linux `/dev/kmsg` character device.
pub const KMSG_MAJOR: u32 = 1;
pub const KMSG_MINOR: u32 = 11;
/// Linux TPM character device.
pub const TPM_MAJOR: u32 = 10;
pub const TPM_MINOR: u32 = 224;
pub const TPM_DEVICE_NAME: &str = "tpm0";
/// Linux input evdev class contract.
pub const INPUT_MAJOR: u32 = 13;
pub const INPUT_MINOR_BASE: u32 = 64;
/// Linux DRM class contract.
pub const DRM_MAJOR: u32 = 226;
/// Linux view mount points.
pub const PROC_MOUNT: &str = "/proc";
pub const SYS_MOUNT: &str = "/sys";
pub const DEV_MOUNT: &str = "/dev";
pub const DEVPTS_MOUNT: &str = "/dev/pts";
pub const CGROUP2_MOUNT: &str = "/sys/fs/cgroup";

/// Encode `(major, minor)` in the Linux `dev_t` layout used by `st_rdev`.
pub const fn encode_dev(major: u32, minor: u32) -> u64 {
    let low_minor = (minor & 0xff) as u64;
    let major_bits = ((major & 0xfff) as u64) << 8;
    let high_minor = ((minor & !0xff) as u64) << 12;
    major_bits | low_minor | high_minor
}

/// Split a Linux `dev_t` value into `(major, minor)`.
pub const fn decode_dev(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) as u32;
    let minor = ((dev & 0xff) | ((dev >> 12) & 0xfff00)) as u32;
    (major, minor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_t_encoding_matches_linux_major_minor_packing() {
        assert_eq!(encode_dev(5, 2), (5 << 8) | 2);
        assert_eq!(encode_dev(136, 7), (136 << 8) | 7);
        assert_eq!(decode_dev(encode_dev(136, 7)), (136, 7));
        assert_eq!(decode_dev(encode_dev(226, 128)), (226, 128));
        assert_eq!(decode_dev(encode_dev(259, 300)), (259, 300));
    }

    #[test]
    fn linux_view_contract_constants_are_stable() {
        assert_eq!(TASK_COMM_LEN, 16);
        assert_eq!(TASK_COMM_MAX, 15);
        assert_eq!(PID_MAX, 4_194_304);
        assert_eq!((PTMX_MAJOR, PTMX_MINOR), (5, 2));
        assert_eq!(DEVPTS_MAJOR, 136);
        assert_eq!((KMSG_MAJOR, KMSG_MINOR), (1, 11));
        assert_eq!((TPM_MAJOR, TPM_MINOR), (10, 224));
    }
}
