//! Host tests for edge-triggered epoll readiness on timerfds and sockets.

use abi_linux::structs::Timespec;
use abi_linux::time::CLOCK_REALTIME;

use crate::kernel_services::fd::{
    EpollOp, Interest, Readiness, TimerfdCreateFlags, TimerfdSetFlags, epoll_collect, fd_close,
    fd_close_all, fd_epoll_create, fd_epoll_ctl, fd_epoll_state, fd_init, fd_read,
    fd_socket_install, fd_timerfd_create, fd_timerfd_object, fd_write,
};
use crate::kernel_services::net::{NetSocket, UnixSocket};

const SLOT: usize = 0;

fn setup() {
    crate::kernel_services::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

fn cleanup() {
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_et_timerfd_rearms_after_read() {
    let _vfs = crate::kernel_services::vfs::TEST_LOCK.lock();
    setup();
    let timer = fd_timerfd_create(SLOT, CLOCK_REALTIME, TimerfdCreateFlags::default()).unwrap();
    let object = fd_timerfd_object(SLOT, timer).unwrap();
    let past = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    let absolute = TimerfdSetFlags {
        abstime: true,
        cancel_on_set: false,
    };
    object.settime(absolute, past, Timespec::ZERO).unwrap();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Add,
        timer,
        Interest::READABLE | Interest::EDGE_TRIGGERED,
        0x71,
    )
    .unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 4),
        [(Readiness::READABLE, 0x71)]
    );
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    let mut count = [0u8; 8];
    assert_eq!(fd_read(SLOT, timer, &mut count).unwrap(), 8);
    // Reading the expired one-shot disarms it: readiness drops and re-arms
    // the edge interest for the next expiration.
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    object.settime(absolute, past, Timespec::ZERO).unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 4),
        [(Readiness::READABLE, 0x71)]
    );
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    fd_close(SLOT, timer).unwrap();
    fd_close(SLOT, epfd).unwrap();
    cleanup();
}

#[test]
fn epoll_et_socket_cycles_and_drains_without_spurious_edges() {
    let _vfs = crate::kernel_services::vfs::TEST_LOCK.lock();
    setup();
    let (left, right) =
        UnixSocket::pair(crate::kernel_services::net_api::unix::UnixSocketType::Stream);
    let read_fd = fd_socket_install(SLOT, NetSocket::Unix(left), false).unwrap();
    let write_fd = fd_socket_install(SLOT, NetSocket::Unix(right), false).unwrap();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Add,
        read_fd,
        Interest::READABLE | Interest::EDGE_TRIGGERED | Interest::ONESHOT,
        0x91,
    )
    .unwrap();
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    fd_write(SLOT, write_fd, b"abc").unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 4),
        [(Readiness::READABLE, 0x91)]
    );
    // One-shot disarm: the readable socket is not reported again.
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Modify,
        read_fd,
        Interest::READABLE | Interest::EDGE_TRIGGERED,
        0x92,
    )
    .unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 4),
        [(Readiness::READABLE, 0x92)]
    );
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    let mut data = [0u8; 3];
    assert_eq!(fd_read(SLOT, read_fd, &mut data).unwrap(), 3);
    assert_eq!(&data, b"abc");
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_write(SLOT, write_fd, b"z").unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 4),
        [(Readiness::READABLE, 0x92)]
    );

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    cleanup();
}

#[test]
fn epoll_create_legacy_syscall_validates_size_and_installs_a_descriptor() {
    use crate::dispatch::dispatch;
    use abi_linux::Errno;
    use abi_linux::syscall::nr;

    let _vfs = crate::kernel_services::vfs::TEST_LOCK.lock();
    setup();
    assert_eq!(
        dispatch(nr::EPOLL_CREATE, 0, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::EPOLL_CREATE, (-1i64) as u64, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    let epfd = dispatch(nr::EPOLL_CREATE, 8, 0, 0, 0, 0, 0);
    assert!(epfd >= 0);
    assert!(fd_epoll_state(SLOT, epfd as u64).is_ok());
    fd_close(SLOT, epfd as u64).unwrap();
    cleanup();
}
