//! Conformance checks for the service-to-Linux poll readiness bridge.

use super::*;

#[test]
fn poll_request_bridges_semantic_readiness_for_closed_descriptors() {
    let readiness = poll_request(
        0,
        PollRequest {
            fd: crate::kernel_services::fd::FD_MAX as i32 - 1,
            readable: true,
            writable: true,
        },
    );
    assert!(readiness.contains(Readiness::INVALID));
    assert_eq!(
        poll_request(
            0,
            PollRequest {
                fd: -1,
                readable: true,
                writable: true,
            }
        ),
        Readiness::default()
    );
}

#[test]
fn linux_special_paths_accept_epoll_registration_without_false_readiness() {
    use crate::kernel_services::fd::{
        EpollOp, Interest, fd_close, fd_epoll_create, fd_epoll_ctl, fd_epoll_state,
    };
    use abi_linux::flags::OpenFlags;
    use abi_linux::types::Mode;

    let _vfs = crate::kernel_services::vfs::TEST_LOCK.lock();
    install_hooks();
    crate::kernel_services::vfs::init().unwrap();
    let _ = crate::kernel_services::vfs::umount("/proc");
    let _ = crate::kernel_services::vfs::mkdir("/proc", Mode::new(0o755));
    crate::kernel_services::vfs::mount("/proc", "tmpfs", "tmpfs", 0).unwrap();
    crate::kernel_services::vfs::mkdir("/proc/sys", Mode::new(0o755)).unwrap();
    crate::kernel_services::vfs::mkdir("/proc/sys/kernel", Mode::new(0o755)).unwrap();
    let fixture = crate::kernel_services::vfs::open(
        "/proc/sys/kernel/hostname",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o644),
    )
    .unwrap();
    crate::kernel_services::vfs::close(fixture).unwrap();
    crate::kernel_services::fd::fd_init(0).unwrap();
    let epfd = fd_epoll_create(0, false).unwrap();
    let hostname = crate::kernel_services::fd::fd_open(
        0,
        "/proc/sys/kernel/hostname",
        OpenFlags::RDONLY,
        Mode::new(0o644),
    )
    .unwrap();
    fd_epoll_ctl(0, epfd, EpollOp::Add, hostname, Interest::PRIORITY, 0x73).unwrap();
    let state = fd_epoll_state(0, epfd).unwrap();
    assert!(crate::kernel_services::fd::epoll_collect(0, &state, 4).is_empty());
    assert!(is_hostname_sysctl_path("/proc/sys/kernel/hostname"));
    assert!(is_console_active_path("/sys/class/tty/tty0/active"));
    assert!(LinuxSpecialPollProvider.handles("/sys/class/tty/tty0/active"));
    assert_eq!(
        LinuxSpecialPollProvider.readiness(
            "/sys/class/tty/tty0/active",
            Readiness::READABLE,
            &mut 0,
            true,
        ),
        Readiness::NONE
    );
    fd_close(0, hostname).unwrap();
    fd_close(0, epfd).unwrap();
    crate::kernel_services::fd::fd_close_all(0);
    crate::kernel_services::fd::fd_init(0).unwrap();
    crate::kernel_services::vfs::umount("/proc").unwrap();
}

#[test]
fn linux_mountinfo_reports_one_edge_per_mount_change() {
    use crate::kernel_services::fd::{
        EpollOp, Interest, Readiness as ServiceReadiness, fd_close, fd_epoll_create, fd_epoll_ctl,
        fd_open,
    };
    use abi_linux::flags::OpenFlags;
    use abi_linux::types::Mode;

    let _vfs = crate::kernel_services::vfs::TEST_LOCK.lock();
    install_hooks();
    crate::kernel_services::vfs::init().unwrap();
    let _ = crate::kernel_services::vfs::umount("/proc");
    let _ = crate::kernel_services::vfs::mkdir("/proc", Mode::new(0o755));
    crate::kernel_services::vfs::mount("/proc", "tmpfs", "tmpfs", 0).unwrap();
    crate::kernel_services::vfs::mkdir("/proc/self", Mode::new(0o755)).unwrap();
    let fixture = crate::kernel_services::vfs::open(
        "/proc/self/mountinfo",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o444),
    )
    .unwrap();
    crate::kernel_services::vfs::close(fixture).unwrap();
    crate::kernel_services::fd::fd_init(0).unwrap();
    let epfd = fd_epoll_create(0, false).unwrap();
    let mountinfo = fd_open(
        0,
        "/proc/self/mountinfo",
        OpenFlags::RDONLY,
        Mode::new(0o444),
    )
    .unwrap();
    fd_epoll_ctl(0, epfd, EpollOp::Add, mountinfo, Interest::READABLE, 0x42).unwrap();
    let state = crate::kernel_services::fd::fd_epoll_state(0, epfd).unwrap();
    assert!(crate::kernel_services::fd::epoll_collect(0, &state, 4).is_empty());

    crate::kernel_services::vfs::mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
    assert_eq!(
        crate::kernel_services::fd::epoll_collect(0, &state, 4),
        [(ServiceReadiness::READABLE, 0x42)]
    );
    assert!(crate::kernel_services::fd::epoll_collect(0, &state, 4).is_empty());

    crate::kernel_services::vfs::umount("/tmp").unwrap();
    assert_eq!(
        crate::kernel_services::fd::epoll_collect(0, &state, 4),
        [(ServiceReadiness::READABLE, 0x42)]
    );

    fd_close(0, mountinfo).unwrap();
    fd_close(0, epfd).unwrap();
    crate::kernel_services::fd::fd_close_all(0);
    crate::kernel_services::fd::fd_init(0).unwrap();
    crate::kernel_services::vfs::umount("/proc").unwrap();
}

#[test]
fn linux_nested_epoll_peek_does_not_consume_mountinfo_edge() {
    use crate::kernel_services::fd::{
        EpollOp, Interest, Readiness as ServiceReadiness, fd_close, fd_epoll_create, fd_epoll_ctl,
        fd_open, fd_poll,
    };
    use abi_linux::flags::OpenFlags;
    use abi_linux::types::Mode;

    let _vfs = crate::kernel_services::vfs::TEST_LOCK.lock();
    install_hooks();
    crate::kernel_services::vfs::init().unwrap();
    let _ = crate::kernel_services::vfs::umount("/proc");
    let _ = crate::kernel_services::vfs::mkdir("/proc", Mode::new(0o755));
    crate::kernel_services::vfs::mount("/proc", "tmpfs", "tmpfs", 0).unwrap();
    crate::kernel_services::vfs::mkdir("/proc/self", Mode::new(0o755)).unwrap();
    let fixture = crate::kernel_services::vfs::open(
        "/proc/self/mountinfo",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o444),
    )
    .unwrap();
    crate::kernel_services::vfs::close(fixture).unwrap();
    crate::kernel_services::fd::fd_init(0).unwrap();
    let inner = fd_epoll_create(0, false).unwrap();
    let outer = fd_epoll_create(0, false).unwrap();
    let mountinfo = fd_open(
        0,
        "/proc/self/mountinfo",
        OpenFlags::RDONLY,
        Mode::new(0o444),
    )
    .unwrap();
    let inner_state = crate::kernel_services::fd::fd_epoll_state(0, inner).unwrap();
    let outer_state = crate::kernel_services::fd::fd_epoll_state(0, outer).unwrap();
    fd_epoll_ctl(0, inner, EpollOp::Add, mountinfo, Interest::READABLE, 0x42).unwrap();
    fd_epoll_ctl(0, outer, EpollOp::Add, inner, Interest::READABLE, 0x24).unwrap();
    assert_eq!(
        fd_poll(0, inner, ServiceReadiness::READABLE),
        ServiceReadiness::NONE
    );

    crate::kernel_services::vfs::mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
    assert_eq!(
        fd_poll(0, outer, ServiceReadiness::READABLE),
        ServiceReadiness::READABLE
    );
    assert_eq!(
        crate::kernel_services::fd::epoll_collect(0, &outer_state, 8),
        [(ServiceReadiness::READABLE, 0x24)]
    );
    assert_eq!(
        crate::kernel_services::fd::epoll_collect(0, &inner_state, 8),
        [(ServiceReadiness::READABLE, 0x42)]
    );
    assert_eq!(
        fd_poll(0, outer, ServiceReadiness::READABLE),
        ServiceReadiness::NONE
    );

    fd_close(0, mountinfo).unwrap();
    fd_close(0, inner).unwrap();
    fd_close(0, outer).unwrap();
    crate::kernel_services::vfs::umount("/tmp").unwrap();
    crate::kernel_services::fd::fd_close_all(0);
    crate::kernel_services::fd::fd_init(0).unwrap();
    crate::kernel_services::vfs::umount("/proc").unwrap();
}
