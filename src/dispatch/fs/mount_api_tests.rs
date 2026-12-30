use super::*;
use abi_linux::flags::OpenFlags;
use abi_linux::mount::{
    MOUNT_ATTR_NODEV, MOUNT_ATTR_NOEXEC, MOUNT_ATTR_NOSUID, MOVE_MOUNT_F_EMPTY_PATH,
    MOVE_MOUNT_T_EMPTY_PATH,
};
use abi_linux::syscall::nr;
use abi_linux::types::Mode;
use kernel_core::arch::x86_64::syscall::USER_LIMIT;

use crate::dispatch::dispatch;

const SLOT: usize = 0;

fn setup() {
    crate::kernel_services::vfs::init().unwrap();
    crate::kernel_services::vfs::fd_init(SLOT).unwrap();
}

fn cleanup() {
    crate::kernel_services::vfs::fd_close_all(SLOT);
    crate::kernel_services::vfs::fd_init(SLOT).unwrap();
}

fn open_dir(path: &str) -> u64 {
    crate::kernel_services::vfs::open(
        path,
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap()
}

#[test]
fn fsopen_syscall_validates_flags_and_pointer() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    setup();
    assert_eq!(
        dispatch(nr::FSOPEN, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSOPEN, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // Invalid flags are rejected before touching the name pointer.
    assert_eq!(
        dispatch(nr::FSOPEN, 0, 2, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // The fd-level helper covers ENODEV without fabricating user memory.
    assert_eq!(
        crate::kernel_services::fd::fd_fsopen(SLOT, "ramfs", false).unwrap_err(),
        KernelError::DeviceNotFound
    );
    cleanup();
}

#[test]
fn fsconfig_syscall_handles_errors_create_and_reconfigure() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    setup();
    let fs_fd = crate::kernel_services::fd::fd_fsopen(SLOT, "tmpfs", false).unwrap();

    // Invalid user pointers on a valid context.
    assert_eq!(
        dispatch(nr::FSCONFIG, fs_fd, 1, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSCONFIG, fs_fd, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::FSCONFIG,
            fs_fd,
            u64::from(fsconfig_abi::SET_STRING),
            USER_LIMIT,
            0,
            0,
            0,
        ),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSCONFIG, fs_fd, 99, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    // CMD_CREATE has no pointer arguments.
    assert_eq!(
        dispatch(
            nr::FSCONFIG,
            fs_fd,
            u64::from(fsconfig_abi::CMD_CREATE),
            0,
            0,
            0,
            0,
        ),
        0
    );
    // A repeated create is accepted (covers the legacy compressed
    // command number for CMD_RECONFIGURE).
    assert_eq!(
        dispatch(
            nr::FSCONFIG,
            fs_fd,
            u64::from(fsconfig_abi::CMD_CREATE),
            0,
            0,
            0,
            0,
        ),
        0
    );
    // CMD_RECONFIGURE works after create.
    assert_eq!(
        dispatch(
            nr::FSCONFIG,
            fs_fd,
            u64::from(fsconfig_abi::CMD_RECONFIGURE),
            0,
            0,
            0,
            0,
        ),
        0
    );

    // Legacy compressed numbering: 5 = create, 6 = reconfigure.
    let second = crate::kernel_services::fd::fd_fsopen(SLOT, "tmpfs", false).unwrap();
    assert_eq!(dispatch(nr::FSCONFIG, second, 5, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::FSCONFIG, second, 6, 0, 0, 0, 0), 0);
    crate::kernel_services::fd::fd_close(SLOT, second).unwrap();

    crate::kernel_services::fd::fd_close(SLOT, fs_fd).unwrap();
    assert_eq!(
        dispatch(
            nr::FSCONFIG,
            fs_fd,
            u64::from(fsconfig_abi::CMD_CREATE),
            0,
            0,
            0,
            0,
        ),
        Errno::EBADF.as_i64()
    );
    cleanup();
}

#[test]
fn fsmount_and_move_mount_roundtrip_through_dispatch() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    setup();
    let fs_fd = crate::kernel_services::fd::fd_fsopen(SLOT, "tmpfs", false).unwrap();
    assert_eq!(
        dispatch(
            nr::FSCONFIG,
            fs_fd,
            u64::from(fsconfig_abi::CMD_CREATE),
            0,
            0,
            0,
            0,
        ),
        0
    );

    // Invalid fs descriptor, flags and mount attributes.
    assert_eq!(
        dispatch(nr::FSMOUNT, 99, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSMOUNT, fs_fd, 2, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSMOUNT, fs_fd, 0, 0x100, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSMOUNT, fs_fd, 0, 1u64 << 40, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    let attrs = u64::from(MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC);
    let mfd = dispatch(
        nr::FSMOUNT,
        fs_fd,
        u64::from(FSMOUNT_CLOEXEC),
        attrs,
        0,
        0,
        0,
    );
    assert!(mfd >= 0);
    let mfd = mfd as u64;
    assert!(crate::kernel_services::fd::fd_get_cloexec(SLOT, mfd).unwrap());

    // MOVE_MOUNT error paths: invalid source flags, closed source fd,
    // missing target pointer and bad target pointer.
    assert_eq!(
        dispatch(nr::MOVE_MOUNT, mfd, 0, 0, 0, 0x800, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MOVE_MOUNT, 99, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::MOVE_MOUNT,
            99,
            0,
            0,
            0,
            u64::from(MOVE_MOUNT_F_EMPTY_PATH),
            0,
        ),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::MOVE_MOUNT,
            mfd,
            0,
            0,
            0,
            u64::from(MOVE_MOUNT_F_EMPTY_PATH),
            0,
        ),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::MOVE_MOUNT,
            mfd,
            0,
            0,
            USER_LIMIT,
            u64::from(MOVE_MOUNT_F_EMPTY_PATH),
            0,
        ),
        Errno::EFAULT.as_i64()
    );

    // Move the detached mount onto an existing directory referenced by
    // an fd with MOVE_MOUNT_T_EMPTY_PATH.
    let target_fd = open_dir("/tmp");
    let move_flags = u64::from(MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH);
    assert_eq!(
        dispatch(nr::MOVE_MOUNT, mfd, 0, target_fd, 0, move_flags, 0,),
        0
    );
    let mounts = crate::kernel_services::vfs::mount_table();
    let mount = mounts
        .iter()
        .find(|mount| mount.target() == "/tmp")
        .expect("mount attached at /tmp");
    assert!(
        mount
            .flags()
            .contains(crate::kernel_services::fs::MountFlags::NOSUID)
    );
    assert!(
        mount
            .flags()
            .contains(crate::kernel_services::fs::MountFlags::NODEV)
    );
    assert!(
        mount
            .flags()
            .contains(crate::kernel_services::fs::MountFlags::NOEXEC)
    );

    // Second move on the same consumed descriptor fails.
    assert_eq!(
        dispatch(nr::MOVE_MOUNT, mfd, 0, target_fd, 0, move_flags, 0,),
        Errno::EINVAL.as_i64()
    );

    // move_mount with a closed mount fd reports EBADF.
    crate::kernel_services::fd::fd_close(SLOT, mfd).unwrap();
    assert_eq!(
        dispatch(nr::MOVE_MOUNT, mfd, 0, target_fd, 0, move_flags, 0,),
        Errno::EBADF.as_i64()
    );

    crate::kernel_services::vfs::umount("/tmp").unwrap();
    crate::kernel_services::fd::fd_close(SLOT, target_fd).unwrap();
    crate::kernel_services::fd::fd_close(SLOT, fs_fd).unwrap();
    cleanup();
}

#[test]
fn new_mount_api_probes_report_honest_errors() {
    // open_tree validates flags and the path pointer; fspick is honestly
    // unsupported; mount_setattr rejects unknown flags.
    assert_eq!(
        dispatch(nr::OPEN_TREE, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::OPEN_TREE, 0, 0, 0x800, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSPICK, 0, 0, 0, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        dispatch(nr::MOUNT_SETATTR, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
}

fn write_page_bytes(page: u64, offset: usize, bytes: &[u8]) {
    // SAFETY: callers map the scratch page and keep offset inside it.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (page + offset as u64) as *mut u8,
            bytes.len(),
        );
    }
}

#[test]
fn path_based_move_mount_requires_cap_sys_admin() {
    use crate::kernel_services::process::test_support;
    use crate::kernel_services::process::{CapabilitySets, Credentials};
    use kernel_core::task::TaskState;

    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    crate::dispatch::install_kernel_hooks();
    test_support::clear();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_current(0);
    test_support::set_credentials(0, Credentials::root());
    setup();
    let _ = crate::kernel_services::vfs::umount("/tmp/move-src");
    let _ = crate::kernel_services::vfs::umount("/tmp/move-dst");
    let _ = crate::kernel_services::vfs::rmdir("/tmp/move-src");
    let _ = crate::kernel_services::vfs::rmdir("/tmp/move-dst");
    crate::kernel_services::vfs::mkdir("/tmp/move-src", Mode::new(0o755)).unwrap();
    crate::kernel_services::vfs::mkdir("/tmp/move-dst", Mode::new(0o755)).unwrap();
    crate::kernel_services::vfs::mount("/tmp/move-src", "tmpfs", "tmpfs", 0).unwrap();

    use core::ffi::c_void;
    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
    }
    // SAFETY: test-only fixed anonymous mapping in the low user window.
    let page = unsafe {
        mmap(
            0x0091_0000 as *mut c_void,
            0x1000,
            1 | 2,
            0x02 | 0x20 | 0x10_0000,
            -1,
            0,
        )
    };
    assert_ne!(page as isize, -1);
    let page = page as u64;
    write_page_bytes(page, 0, b"/tmp/move-src\0");
    write_page_bytes(page, 0x40, b"/tmp/move-dst\0");
    let at_fdcwd = abi_linux::types::at::FDCWD as i64 as u64;

    let mut unprivileged = Credentials::root();
    unprivileged.uid = 1000;
    unprivileged.euid = 1000;
    unprivileged.suid = 1000;
    unprivileged.gid = 1000;
    unprivileged.egid = 1000;
    unprivileged.sgid = 1000;
    unprivileged.fsuid = 1000;
    unprivileged.fsgid = 1000;
    unprivileged.caps = CapabilitySets::empty();
    unprivileged.caps.bounding = CapabilitySets::ALL_KNOWN;
    test_support::set_credentials(0, unprivileged);
    assert_eq!(
        dispatch(nr::MOVE_MOUNT, at_fdcwd, page, at_fdcwd, page + 0x40, 0, 0,),
        Errno::EPERM.as_i64()
    );
    let mounts = crate::kernel_services::vfs::mount_table();
    assert!(mounts.iter().any(|mount| mount.target() == "/tmp/move-src"));
    assert!(!mounts.iter().any(|mount| mount.target() == "/tmp/move-dst"));

    let mut privileged = unprivileged;
    privileged.caps.effective = 1u64 << kavrion_abi::caps::SYS_ADMIN;
    privileged.caps.permitted = privileged.caps.effective;
    test_support::set_credentials(0, privileged);
    assert_eq!(
        dispatch(nr::MOVE_MOUNT, at_fdcwd, page, at_fdcwd, page + 0x40, 0, 0,),
        0
    );
    assert!(
        crate::kernel_services::vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/tmp/move-dst")
    );
    test_support::set_credentials(0, Credentials::root());
    crate::kernel_services::vfs::umount("/tmp/move-dst").unwrap();
    let _ = crate::kernel_services::vfs::rmdir("/tmp/move-src");
    let _ = crate::kernel_services::vfs::rmdir("/tmp/move-dst");
    // SAFETY: `page` was mapped at the top of this test.
    let _ = unsafe { munmap(page as *mut c_void, 0x1000) };
    test_support::clear();
    cleanup();
}

#[test]
fn fsmount_carries_the_real_filesystem_name() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    crate::dispatch::install_kernel_hooks();
    setup();
    let _ = crate::kernel_services::vfs::umount("/mnt");
    let proc_fd = crate::kernel_services::fd::fd_fsopen(SLOT, "proc", false).unwrap();
    crate::kernel_services::fd::fd_fsconfig(SLOT, proc_fd, FsConfigCommand::Create).unwrap();
    let mfd = crate::kernel_services::fd::fd_fsmount(SLOT, proc_fd, false, 0).unwrap();
    crate::kernel_services::fd::fd_move_mount_to(SLOT, mfd, "/mnt").unwrap();
    let mount = crate::kernel_services::vfs::mount_table()
        .into_iter()
        .find(|mount| mount.target() == "/mnt")
        .expect("proc context mounted at /mnt");
    assert_eq!(mount.fs_name(), "proc");
    crate::kernel_services::vfs::umount("/mnt").unwrap();
    crate::kernel_services::fd::fd_close(SLOT, mfd).unwrap();
    crate::kernel_services::fd::fd_close(SLOT, proc_fd).unwrap();
    cleanup();
}

#[test]
fn linux_fs_context_hook_realizes_proc_and_sysfs_contexts() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    crate::dispatch::install_kernel_hooks();
    setup();
    let proc_fd = crate::kernel_services::fd::fd_fsopen(SLOT, "proc", false).unwrap();
    assert_eq!(
        crate::kernel_services::fd::fd_fsconfig(
            SLOT,
            proc_fd,
            FsConfigCommand::SetString {
                key: "hidepid",
                value: "invisible",
            }
        ),
        Ok(())
    );
    assert_eq!(
        crate::kernel_services::fd::fd_fsconfig(
            SLOT,
            proc_fd,
            FsConfigCommand::SetString {
                key: "hidepid",
                value: "bogus",
            }
        ),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        crate::kernel_services::fd::fd_fsconfig(SLOT, proc_fd, FsConfigCommand::Create),
        Ok(())
    );
    let sysfs_fd = crate::kernel_services::fd::fd_fsopen(SLOT, "sysfs", false).unwrap();
    assert_eq!(
        crate::kernel_services::fd::fd_fsconfig(SLOT, sysfs_fd, FsConfigCommand::Create),
        Ok(())
    );
    crate::kernel_services::fd::fd_close(SLOT, proc_fd).unwrap();
    crate::kernel_services::fd::fd_close(SLOT, sysfs_fd).unwrap();
    cleanup();
}
