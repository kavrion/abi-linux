//! Linux ABI identity strings.
//!
//! Kavrion product identity comes from the neutral `kavrion-abi` crate; this
//! module adds the `SYSNAME=Linux` value that glibc, systemd and Arch tools
//! require from `uname(2)`.

pub use kavrion_abi::identity::{
    MACHINE, OS_RELEASE, PRODUCT, PRODUCT_VERSION, RELEASE, VERSION, VERSION_LINE, VERSION_SYSCTL,
};

/// `uname(2)` sysname required by the Linux userspace ABI.
pub const SYSNAME: &str = "Linux";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_stays_linux_compatible_while_naming_kavrion() {
        assert_eq!(SYSNAME, "Linux");
        assert!(RELEASE.ends_with("-kavrion"));
        assert!(RELEASE.starts_with(PRODUCT_VERSION));
        assert!(VERSION.contains(PRODUCT));
        assert!(VERSION_LINE.starts_with("Kavrion version "));
        assert!(VERSION_LINE.contains(RELEASE));
        assert!(VERSION_LINE.contains(PRODUCT));
        assert_eq!(OS_RELEASE, RELEASE);
        assert_eq!(VERSION_SYSCTL, VERSION);
    }
}
