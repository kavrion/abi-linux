//! Tests for Linux view installation, identity and devpts conventions.

use kernel_core::sync::SpinLock;

use super::devpts::{ptmx_device_numbers, reset_slave_metadata, slave_device_numbers};
use crate::kernel_services::fs::MountFlags;
use crate::kernel_services::fs::devpts::DevPtsFs;
use crate::kernel_services::fs::vfs::FileSystem;

use super::*;

static TEST_LOCK: SpinLock<()> = SpinLock::new(());

#[test]
fn install_sets_linux_identity_and_devpts_conventions() {
    let _guard = TEST_LOCK.lock();
    install();
    // Earlier view tests may clear compatibility links or hook tables while
    // exercising teardown; reapply the install hooks explicitly.
    devfs::install();
    use super::proc;

    assert_eq!(proc::proc_ostype(), crate::identity::SYSNAME);
    assert_eq!(proc::proc_osrelease(), crate::identity::OS_RELEASE);
    assert_eq!(proc::proc_version_line(), crate::identity::VERSION_LINE);
    assert_eq!(proc::pid_max(), uapi::PID_MAX);
    assert_eq!(crate::identity::SYSNAME, "Linux");
    assert_eq!(proc::ProcFs::proc_ostype(), "Linux");

    let root = DevPtsFs::new()
        .mount("devpts", MountFlags::empty())
        .expect("devpts mount");
    let ptmx = root.lookup("ptmx").expect("ptmx");
    assert_eq!(
        ptmx.rdev(),
        crate::kernel_services::fs::vfs::device_number(5, 2)
    );
    assert_eq!(ptmx_device_numbers(), (5, 2));

    let slave = root.lookup("7").expect("slave 7");
    assert_eq!(
        slave.rdev(),
        crate::kernel_services::fs::vfs::device_number(136, 7)
    );
    assert_eq!(slave_device_numbers(7), (136, 7));
    assert_eq!(
        slave.mode().get() & 0o170000,
        crate::kernel_services::fs::vfs::S_IFCHR
    );

    reset_slave_metadata(7);

    let dev = crate::kernel_services::fs::DevFs::new()
        .mount("devtmpfs", MountFlags::empty())
        .expect("devtmpfs mount");
    let fd = dev.lookup("fd").expect("/dev/fd");
    let mut target = [0u8; 13];
    assert_eq!(fd.read(0, &mut target).expect("read link"), 13);
    assert_eq!(&target, b"/proc/self/fd");
    assert!(dev.lookup("stdin").is_ok());
    assert!(dev.lookup("stdout").is_ok());
    assert!(dev.lookup("stderr").is_ok());
}

#[test]
fn devpts_conventions_can_be_uninstalled_for_teardown() {
    let _guard = TEST_LOCK.lock();
    devpts::install();
    devpts::uninstall();
    assert_eq!(ptmx_device_numbers(), (0, 0));
    devpts::install();
}
