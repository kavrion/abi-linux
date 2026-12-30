//! Service-layer integration tests for the Linux cgroup v2 view.

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::{Mode, seek};
use kernel_core::KernelError;

use crate::kernel_services::fs::MountFlags;
use crate::kernel_services::fs::vfs::{S_IFDIR, S_IFREG};
use crate::kernel_services::vfs::{
    TEST_LOCK, VFS, close, fd_init, init, lseek, mkdir, mount, open, read, rmdir, stat_path,
    umount, write,
};

fn setup() {
    init().unwrap();
    fd_init(0).unwrap();
}

#[test]
fn mount_cgroup2_exposes_controllers_and_creates_slices() {
    let _guard = TEST_LOCK.lock();
    crate::linux_views::install();
    setup();
    let _ = umount("/sys/fs/cgroup");
    let _ = umount("/sys");
    let _ = mkdir("/sys", Mode::new(0o555));
    let _ = mkdir("/sys/fs", Mode::new(0o755));
    let _ = mkdir("/sys/fs/cgroup", Mode::new(0o755));
    mount("/sys", "sysfs", "sysfs", 0).unwrap();

    mount(
        "/sys/fs/cgroup",
        "cgroup2",
        "cgroup2",
        (MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC).bits(),
    )
    .unwrap();
    assert_eq!(
        mkdir("/sys/fs/cgroup", Mode::new(0o755)).unwrap_err(),
        KernelError::AlreadyExists
    );
    assert_eq!(
        mkdir("/sys", Mode::new(0o755)).unwrap_err(),
        KernelError::AlreadyExists
    );
    let flags = VFS
        .lock()
        .mounts()
        .iter()
        .find(|point| point.target() == "/sys/fs/cgroup")
        .map(|point| point.flags())
        .unwrap();
    assert!(flags.contains(MountFlags::NOSUID));
    assert!(flags.contains(MountFlags::NODEV));
    assert!(flags.contains(MountFlags::NOEXEC));
    assert!(!flags.contains(MountFlags::RDONLY));

    let controllers = stat_path("/sys/fs/cgroup/cgroup.controllers").unwrap();
    assert_eq!(controllers.mode, S_IFREG | 0o644);
    let fd = open(
        "/sys/fs/cgroup/cgroup.controllers",
        OpenFlags::RDONLY,
        Mode::new(0o644),
    )
    .unwrap();
    let mut buffer = [0u8; 64];
    let count = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..count], b"cpuset cpu io memory pids\n");
    close(fd).unwrap();

    mkdir("/sys/fs/cgroup/system.slice", Mode::new(0o755)).unwrap();
    let slice = stat_path("/sys/fs/cgroup/system.slice").unwrap();
    assert_eq!(slice.mode, S_IFDIR | 0o755);
    assert_eq!(
        stat_path("/sys/fs/cgroup/system.slice/cgroup.procs")
            .unwrap()
            .mode,
        S_IFREG | 0o644
    );

    let fd = open(
        "/sys/fs/cgroup/cgroup.subtree_control",
        OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    let written = b"+cpu +memory +pids";
    assert_eq!(write(fd, written).unwrap(), written.len());
    assert_eq!(lseek(fd, 0, seek::SET).unwrap(), 0);
    let count = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..count], b"cpu memory pids\n");
    close(fd).unwrap();
    umount("/sys/fs/cgroup").unwrap();

    mount(
        "/sys/fs/cgroup",
        "cgroup2",
        "cgroup2",
        (MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC).bits(),
    )
    .unwrap();
    assert_eq!(
        mkdir("/sys/fs/cgroup/ro.slice", Mode::new(0o755)).unwrap_err(),
        KernelError::ReadOnlyFilesystem
    );
    umount("/sys/fs/cgroup").unwrap();
    umount("/sys").unwrap();
}

fn drain(slot: usize, fd: u64) -> alloc::vec::Vec<(i32, u32, u32, Option<alloc::string::String>)> {
    use crate::kernel_services::fd::INOTIFY_EVENT_HEADER;
    use alloc::string::String;

    let mut events = alloc::vec::Vec::new();
    loop {
        let mut buffer = [0u8; 512];
        let read = match crate::kernel_services::fd::fd_read(slot, fd, &mut buffer) {
            Ok(read) => read,
            Err(KernelError::WouldBlock) => break,
            Err(error) => panic!("read failed: {error:?}"),
        };
        let mut offset = 0;
        while offset < read {
            let wd = i32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap());
            let mask = u32::from_le_bytes(buffer[offset + 4..offset + 8].try_into().unwrap());
            let cookie = u32::from_le_bytes(buffer[offset + 8..offset + 12].try_into().unwrap());
            let len =
                u32::from_le_bytes(buffer[offset + 12..offset + 16].try_into().unwrap()) as usize;
            let name = if len == 0 {
                None
            } else {
                let bytes = &buffer[offset + 16..offset + 16 + len];
                let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(len);
                Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
            };
            events.push((wd, mask, cookie, name));
            offset += INOTIFY_EVENT_HEADER + len;
        }
    }
    events
}

#[test]
fn cgroup_events_modify_is_synthesized_and_rmdir_removes_watch() {
    use crate::kernel_services::fd::notify_mask::{EVENT_SET, MODIFY};
    use crate::kernel_services::fd::{fd_close, fd_inotify_add_watch, fd_inotify_init};
    use crate::syscall::inotify as linux;

    let _guard = TEST_LOCK.lock();
    crate::linux_views::install();
    crate::dispatch::install_kernel_hooks();
    setup();
    let _ = umount("/ino-cgroup");
    let _ = rmdir("/ino-cgroup");
    if stat_path("/ino-cgroup").is_err() {
        mkdir("/ino-cgroup", Mode::new(0o755)).unwrap();
    }
    mount("/ino-cgroup", "cgroup2", "cgroup2", 0).unwrap();
    mkdir("/ino-cgroup/sub", Mode::new(0o755)).unwrap();

    let fd = fd_inotify_init(0, true, false).unwrap();
    let wd = fd_inotify_add_watch(0, fd, "/ino-cgroup/sub/cgroup.events", MODIFY).unwrap();
    let freeze = open(
        "/ino-cgroup/sub/cgroup.freeze",
        OpenFlags::WRONLY,
        Mode::new(0o644),
    )
    .unwrap();
    assert_eq!(write(freeze, b"1").unwrap(), 1);
    close(freeze).unwrap();
    let events = drain(0, fd);
    assert!(events.iter().any(|(event_wd, mask, _, name)| {
        *event_wd == wd && *mask & linux::MODIFY != 0 && name.is_none()
    }));

    let dir_wd = fd_inotify_add_watch(0, fd, "/ino-cgroup/sub", EVENT_SET).unwrap();
    rmdir("/ino-cgroup/sub").unwrap();
    let events = drain(0, fd);
    assert!(events.iter().any(|(event_wd, mask, _, name)| {
        *event_wd == dir_wd
            && *mask & linux::DELETE_SELF != 0
            && *mask & linux::ISDIR != 0
            && name.is_none()
    }));
    assert!(
        events
            .iter()
            .any(|(event_wd, mask, _, _)| { *event_wd == dir_wd && *mask == linux::IGNORED })
    );

    fd_close(0, fd).unwrap();
    umount("/ino-cgroup").unwrap();
    let _ = rmdir("/ino-cgroup");
    crate::kernel_services::fd::fd_close_all(0);
    fd_init(0).unwrap();
}
