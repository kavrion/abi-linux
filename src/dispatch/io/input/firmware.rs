//! Linux firmware search-path policy installed by the compatibility hooks.
//!
//! `kernel-drivers::firmware` is neutral and has no default firmware root.
//! The Linux personality configures the standard search order
//! (`/lib/firmware/updates/<release>`, `/lib/firmware/updates`,
//! `/lib/firmware/<release>`, `/lib/firmware`) and the sysfs fallback root
//! when its hooks are installed.

use crate::kernel_services::drivers::firmware::{FirmwareDir, FirmwarePaths, set_firmware_paths};

/// Linux firmware root directory.
pub const LINUX_FIRMWARE_ROOT: &str = "/lib/firmware";
/// Linux firmware updates subdirectory.
pub const LINUX_FIRMWARE_UPDATES: &str = "updates";
/// Linux sysfs firmware fallback root.
pub const LINUX_FIRMWARE_SYSFS_ROOT: &str = "/sys/class/firmware";

/// Build the Linux firmware search policy.
pub fn linux_firmware_paths() -> FirmwarePaths {
    let mut paths = FirmwarePaths::empty();
    paths.push_root(LINUX_FIRMWARE_ROOT);
    paths.set_updates_dir(LINUX_FIRMWARE_UPDATES);
    paths.set_order(&[
        FirmwareDir::UpdatesRelease,
        FirmwareDir::Updates,
        FirmwareDir::Release,
        FirmwareDir::Base,
    ]);
    paths.set_sysfs_root(LINUX_FIRMWARE_SYSFS_ROOT);
    paths
}

/// Install the Linux firmware search policy into the neutral service.
pub fn install_linux_firmware_paths() {
    set_firmware_paths(linux_firmware_paths());
}

#[cfg(test)]
mod tests {
    use crate::dispatch::io::input::install_hooks;

    #[test]
    fn linux_firmware_policy_matches_the_linux_search_order() {
        use crate::kernel_services::drivers::firmware;
        use alloc::string::String;
        let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
        firmware::clear_firmware_paths();
        install_hooks();

        let mut paths: [String; firmware::MAX_FIRMWARE_PATHS] =
            core::array::from_fn(|_| String::new());
        let count =
            firmware::candidate_paths("iwlwifi-cc-a0-72.ucode", "0.1.0-kavrion", &mut paths)
                .unwrap();
        assert_eq!(count, 4);
        assert_eq!(
            paths[0],
            "/lib/firmware/updates/0.1.0-kavrion/iwlwifi-cc-a0-72.ucode"
        );
        assert_eq!(paths[1], "/lib/firmware/updates/iwlwifi-cc-a0-72.ucode");
        assert_eq!(
            paths[2],
            "/lib/firmware/0.1.0-kavrion/iwlwifi-cc-a0-72.ucode"
        );
        assert_eq!(paths[3], "/lib/firmware/iwlwifi-cc-a0-72.ucode");

        let count = firmware::candidate_paths("rtl_nic/rtl8168h-2.fw", "", &mut paths).unwrap();
        assert_eq!(count, 2);
        assert_eq!(paths[0], "/lib/firmware/updates/rtl_nic/rtl8168h-2.fw");
        assert_eq!(paths[1], "/lib/firmware/rtl_nic/rtl8168h-2.fw");

        assert_eq!(
            firmware::sysfs_loading_path("fw.bin").unwrap(),
            "/sys/class/firmware/fw.bin/loading"
        );
        assert_eq!(
            firmware::sysfs_data_path("fw.bin").unwrap(),
            "/sys/class/firmware/fw.bin/data"
        );
        let policy = firmware::firmware_paths();
        assert_eq!(policy.roots(), &[String::from("/lib/firmware")]);
        assert_eq!(policy.updates_dir(), Some("updates"));
        assert_eq!(policy.sysfs_root(), Some("/sys/class/firmware"));
        assert_eq!(
            policy.order(),
            &[
                firmware::FirmwareDir::UpdatesRelease,
                firmware::FirmwareDir::Updates,
                firmware::FirmwareDir::Release,
                firmware::FirmwareDir::Base,
            ]
        );
    }
}
