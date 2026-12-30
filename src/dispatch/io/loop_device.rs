//! Linux loop-device ioctl translation.
//!
//! This module owns the Linux request numbers, user-structure sizes and field
//! offsets for loop control and loop block devices. The neutral loop service
//! keeps state, bindings and device nodes; requests here validate user memory
//! and call the service's typed operations.

use alloc::string::String;

use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::loop_device::{self, LoopNodeConfig};

use super::super::user::{user_slice, user_slice_mut};

fn require_loop_admin() -> KernelResult<()> {
    if crate::kernel_services::process::current_credentials_or_root()
        .has_cap_effective(kavrion_abi::caps::SYS_ADMIN)
    {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn is_loop_request(request: u32) -> bool {
    matches!(
        request,
        LOOP_SET_FD
            | LOOP_CLR_FD
            | LOOP_SET_STATUS
            | LOOP_GET_STATUS
            | LOOP_SET_STATUS64
            | LOOP_GET_STATUS64
            | LOOP_CHANGE_FD
            | LOOP_SET_CAPACITY
            | LOOP_SET_DIRECT_IO
            | LOOP_SET_BLOCK_SIZE
            | LOOP_CONFIGURE
            | LOOP_CTL_ADD
            | LOOP_CTL_REMOVE
            | LOOP_CTL_GET_FREE
    )
}

const LOOP_CONTROL_NAME: &str = "loop-control";
const LOOP_CONTROL_MAJOR: u32 = 10;
const LOOP_CONTROL_MINOR: u32 = 237;
const LOOP_NODE_PREFIX: &str = "loop";
const LOOP_PREALLOCATED: u32 = 8;

const LOOP_SET_FD: u32 = 0x4c00;
const LOOP_CLR_FD: u32 = 0x4c01;
const LOOP_SET_STATUS: u32 = 0x4c02;
const LOOP_GET_STATUS: u32 = 0x4c03;
const LOOP_SET_STATUS64: u32 = 0x4c04;
const LOOP_GET_STATUS64: u32 = 0x4c05;
const LOOP_CHANGE_FD: u32 = 0x4c06;
const LOOP_SET_CAPACITY: u32 = 0x4c07;
const LOOP_SET_DIRECT_IO: u32 = 0x4c08;
const LOOP_SET_BLOCK_SIZE: u32 = 0x4c09;
const LOOP_CONFIGURE: u32 = 0x4c0a;
const LOOP_CTL_ADD: u32 = 0x4c80;
const LOOP_CTL_REMOVE: u32 = 0x4c81;
const LOOP_CTL_GET_FREE: u32 = 0x4c82;

const LOOP_INFO64_SIZE: usize = 232;
const LOOP_INFO_SIZE: usize = 120;
const LOOP_FLAGS_READ_ONLY: u32 = 1;

const LOOP_INFO_NUMBER_OFFSET: usize = 0;
const LOOP_INFO_OFFSET_OFFSET: usize = 20;
const LOOP_INFO_SIZELIMIT_OFFSET: usize = 24;
const LOOP_INFO64_OFFSET_OFFSET: usize = 24;
const LOOP_INFO64_SIZELIMIT_OFFSET: usize = 32;
const LOOP_INFO64_NUMBER_OFFSET: usize = 40;
const LOOP_INFO64_FLAGS_OFFSET: usize = 52;

/// Install the Linux node policy and loop ioctl hook in the neutral service.
pub(crate) fn install_device_policy() {
    loop_device::set_node_config(Some(LoopNodeConfig {
        control_name: String::from(LOOP_CONTROL_NAME),
        control_major: LOOP_CONTROL_MAJOR,
        control_minor: LOOP_CONTROL_MINOR,
        node_prefix: String::from(LOOP_NODE_PREFIX),
        preallocated: LOOP_PREALLOCATED,
    }));
    loop_device::set_ioctl_hook(dispatch);
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(raw)
}

fn read_i32_as_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[offset..offset + 4]);
    u32::try_from(i32::from_le_bytes(raw)).unwrap_or(0) as u64
}

fn dispatch_control(request: u32, arg: u64) -> KernelResult<i64> {
    match request {
        LOOP_CTL_GET_FREE => loop_device::control_get_free().map(i64::from),
        LOOP_CTL_ADD => {
            let index = u32::try_from(arg).map_err(|_| KernelError::InvalidArgument)?;
            loop_device::control_add(index).map(i64::from)
        }
        LOOP_CTL_REMOVE => {
            let index = u32::try_from(arg).map_err(|_| KernelError::InvalidArgument)?;
            loop_device::control_remove(index)?;
            Ok(0)
        }
        _ => Err(KernelError::NotATerminal),
    }
}

fn set_status_from_user(index: u32, arg: u64, status64: bool) -> KernelResult<i64> {
    if status64 {
        let user = user_slice(arg, LOOP_INFO64_SIZE).ok_or(KernelError::Fault)?;
        let offset = read_u64_le(user.as_slice(), LOOP_INFO64_OFFSET_OFFSET);
        let sizelimit = read_u64_le(user.as_slice(), LOOP_INFO64_SIZELIMIT_OFFSET);
        loop_device::set_status(index, offset, sizelimit)?;
    } else {
        let user = user_slice(arg, LOOP_INFO_SIZE).ok_or(KernelError::Fault)?;
        let offset = read_i32_as_u64(user.as_slice(), LOOP_INFO_OFFSET_OFFSET);
        let sizelimit = read_i32_as_u64(user.as_slice(), LOOP_INFO_SIZELIMIT_OFFSET);
        loop_device::set_status(index, offset, sizelimit)?;
    }
    Ok(0)
}

fn get_status_to_user(index: u32, arg: u64, status64: bool) -> KernelResult<i64> {
    let status = loop_device::get_status(index)?;
    if status64 {
        let mut target = user_slice_mut(arg, LOOP_INFO64_SIZE).ok_or(KernelError::Fault)?;
        target.fill(0);
        target[LOOP_INFO64_NUMBER_OFFSET..LOOP_INFO64_NUMBER_OFFSET + 4]
            .copy_from_slice(&status.index.to_le_bytes());
        let flags = if status.read_only {
            LOOP_FLAGS_READ_ONLY
        } else {
            0
        };
        target[LOOP_INFO64_FLAGS_OFFSET..LOOP_INFO64_FLAGS_OFFSET + 4]
            .copy_from_slice(&flags.to_le_bytes());
        target.commit()?;
    } else {
        let mut target = user_slice_mut(arg, LOOP_INFO_SIZE).ok_or(KernelError::Fault)?;
        target.fill(0);
        target[LOOP_INFO_NUMBER_OFFSET..LOOP_INFO_NUMBER_OFFSET + 4]
            .copy_from_slice(&status.index.to_le_bytes());
        target.commit()?;
    }
    Ok(0)
}

fn dispatch_block(index: u32, request: u32, arg: u64) -> KernelResult<i64> {
    match request {
        LOOP_SET_FD => {
            loop_device::attach_fd(index, arg)?;
            Ok(0)
        }
        LOOP_CLR_FD => {
            loop_device::clear_fd(index)?;
            Ok(0)
        }
        LOOP_SET_STATUS64 => set_status_from_user(index, arg, true),
        LOOP_SET_STATUS => set_status_from_user(index, arg, false),
        LOOP_GET_STATUS64 => get_status_to_user(index, arg, true),
        LOOP_GET_STATUS => get_status_to_user(index, arg, false),
        LOOP_SET_CAPACITY => {
            loop_device::set_capacity(index)?;
            Ok(0)
        }
        LOOP_SET_BLOCK_SIZE => {
            let block_size = u32::try_from(arg).map_err(|_| KernelError::InvalidArgument)?;
            loop_device::set_block_size(index, block_size)?;
            Ok(0)
        }
        LOOP_SET_DIRECT_IO => {
            loop_device::set_direct_io(index, arg != 0)?;
            Ok(0)
        }
        LOOP_CHANGE_FD | LOOP_CONFIGURE => Err(KernelError::NotSupported),
        _ => Err(KernelError::NotATerminal),
    }
}

/// Dispatch one loop ioctl to the neutral loop service.
pub(crate) fn dispatch(index: Option<u32>, request: u32, arg: u64) -> KernelResult<i64> {
    if is_loop_request(request) {
        require_loop_admin()?;
    }
    match index {
        None => dispatch_control(request, arg),
        Some(index) => dispatch_block(index, request, arg),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use abi_linux::Errno;
    use kavrion_abi::flags::OpenFlags;
    use kavrion_abi::types::Mode;

    use super::*;
    use crate::kernel_services::fs::devfs;
    use crate::kernel_services::loop_device::LoopStatus;

    const PAGE_ADDR: usize = 0x0054_0000;

    fn scratch_page() -> u64 {
        use core::ffi::c_void;
        use core::sync::atomic::{AtomicUsize, Ordering};
        unsafe extern "C" {
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut c_void;
        }
        static PAGE: AtomicUsize = AtomicUsize::new(0);
        let mapped = PAGE.load(Ordering::Relaxed);
        if mapped != 0 {
            return mapped as u64;
        }
        // SAFETY: test-only fixed anonymous mapping inside USER_BASE..USER_LIMIT.
        let ptr = unsafe {
            mmap(
                PAGE_ADDR as *mut c_void,
                0x1000,
                1 | 2,
                0x02 | 0x20 | 0x10_0000,
                -1,
                0,
            )
        };
        assert_eq!(ptr as usize, PAGE_ADDR);
        PAGE.store(ptr as usize, Ordering::Relaxed);
        ptr as u64
    }

    fn write_bytes(page: u64, offset: usize, bytes: &[u8]) {
        assert!(offset + bytes.len() <= 0x1000);
        // SAFETY: the test mapped PAGE_ADDR and stays within the page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (page + offset as u64) as *mut u8,
                bytes.len(),
            );
        }
    }

    fn read_bytes(page: u64, offset: usize, len: usize) -> Vec<u8> {
        assert!(offset + len <= 0x1000);
        let mut out = vec![0u8; len];
        // SAFETY: the test mapped PAGE_ADDR and stays within the page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (page + offset as u64) as *const u8,
                out.as_mut_ptr(),
                len,
            );
        }
        out
    }

    fn write_u64(page: u64, offset: usize, value: u64) {
        write_bytes(page, offset, &value.to_le_bytes());
    }

    fn write_i32(page: u64, offset: usize, value: i32) {
        write_bytes(page, offset, &value.to_le_bytes());
    }

    fn read_u32(page: u64, offset: usize) -> u32 {
        u32::from_le_bytes(read_bytes(page, offset, 4).try_into().unwrap())
    }

    struct LoopEnv;

    impl Drop for LoopEnv {
        fn drop(&mut self) {
            cleanup();
        }
    }

    fn setup() -> LoopEnv {
        crate::kernel_services::vfs::init().unwrap();
        crate::kernel_services::vfs::fd_init(0).unwrap();
        crate::kernel_services::loop_device::reset_for_test();
        devfs::reset_block_devices();
        devfs::reset_char_devices();
        install_device_policy();
        crate::kernel_services::loop_device::init().unwrap();
        LoopEnv
    }

    fn cleanup() {
        crate::kernel_services::fd::fd_close_all(0);
        crate::kernel_services::vfs::fd_init(0).unwrap();
        crate::kernel_services::loop_device::reset_for_test();
        install_device_policy();
        devfs::reset_block_devices();
        devfs::reset_char_devices();
    }

    #[test]
    fn policy_installs_linux_loop_node_numbers_and_hook() {
        let _test = crate::kernel_services::vfs::TEST_LOCK.lock();
        let _env = setup();
        assert!(loop_device::ioctl_hook_installed());
        let numbers = devfs::char_device_numbers();
        assert!(numbers.iter().any(|(name, major, minor)| {
            name == "loop-control" && *major == 10 && *minor == 237
        }));
        let blocks = devfs::block_device_names();
        for index in 0..8u32 {
            assert!(blocks.contains(&alloc::format!("loop{index}")));
        }
    }

    #[test]
    fn control_hook_get_free_add_remove_and_unsupported() {
        let _test = crate::kernel_services::vfs::TEST_LOCK.lock();
        let _env = setup();

        assert_eq!(dispatch(None, LOOP_CTL_GET_FREE, 0), Ok(0));
        assert_eq!(dispatch(None, LOOP_CTL_ADD, 12), Ok(12));
        assert!(devfs::block_device_names().contains(&String::from("loop12")));
        assert_eq!(
            dispatch(None, LOOP_CTL_ADD, 1024),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            dispatch(None, LOOP_CTL_ADD, u64::MAX),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(dispatch(None, LOOP_CTL_REMOVE, 12), Ok(0));
        assert!(!devfs::block_device_names().contains(&String::from("loop12")));
        assert_eq!(dispatch(None, LOOP_CTL_REMOVE, 12), Ok(0));
        assert_eq!(
            dispatch(None, LOOP_SET_FD, 0),
            Err(KernelError::NotATerminal)
        );
        assert_eq!(
            dispatch(None, 0xdead_beef, 0),
            Err(KernelError::NotATerminal)
        );
    }

    #[test]
    fn block_hook_handles_attach_status_capacity_clear_and_errors() {
        let _test = crate::kernel_services::vfs::TEST_LOCK.lock();
        let _env = setup();
        let page = scratch_page();
        let fd = crate::kernel_services::fd::fd_open(
            0,
            "/hello.txt",
            OpenFlags::RDONLY,
            Mode::new(0o644),
        )
        .unwrap();

        assert_eq!(dispatch(Some(0), LOOP_SET_FD, fd), Ok(0));
        assert_eq!(dispatch(Some(0), LOOP_SET_FD, fd), Err(KernelError::Busy));
        assert_eq!(dispatch(None, LOOP_CTL_REMOVE, 0), Err(KernelError::Busy));
        assert_eq!(
            dispatch(Some(0), LOOP_SET_STATUS64, 0),
            Err(KernelError::Fault)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_SET_STATUS, 0),
            Err(KernelError::Fault)
        );

        write_bytes(page, 0, &[0u8; LOOP_INFO64_SIZE]);
        write_u64(page, LOOP_INFO64_OFFSET_OFFSET, 8);
        write_u64(page, LOOP_INFO64_SIZELIMIT_OFFSET, 16);
        assert_eq!(dispatch(Some(0), LOOP_SET_STATUS64, page), Ok(0));
        assert_eq!(
            loop_device::get_status(0),
            Ok(LoopStatus {
                index: 0,
                offset: 8,
                sizelimit: 16,
                read_only: true,
            })
        );

        write_bytes(page, 0, &[0u8; LOOP_INFO_SIZE]);
        write_i32(page, LOOP_INFO_OFFSET_OFFSET, 4);
        write_i32(page, LOOP_INFO_SIZELIMIT_OFFSET, 8);
        assert_eq!(dispatch(Some(0), LOOP_SET_STATUS, page), Ok(0));
        let status = loop_device::get_status(0).unwrap();
        assert_eq!((status.offset, status.sizelimit), (4, 8));
        write_i32(page, LOOP_INFO_OFFSET_OFFSET, -1);
        write_i32(page, LOOP_INFO_SIZELIMIT_OFFSET, -2);
        assert_eq!(dispatch(Some(0), LOOP_SET_STATUS, page), Ok(0));
        let status = loop_device::get_status(0).unwrap();
        assert_eq!((status.offset, status.sizelimit), (0, 0));

        write_bytes(page, 0, &[0xaa; LOOP_INFO64_SIZE]);
        assert_eq!(dispatch(Some(0), LOOP_GET_STATUS64, page), Ok(0));
        assert_eq!(read_u32(page, LOOP_INFO64_NUMBER_OFFSET), 0);
        assert_eq!(
            read_u32(page, LOOP_INFO64_FLAGS_OFFSET),
            LOOP_FLAGS_READ_ONLY
        );
        write_bytes(page, 0, &[0xaa; LOOP_INFO_SIZE]);
        assert_eq!(dispatch(Some(0), LOOP_GET_STATUS, page), Ok(0));
        assert_eq!(read_u32(page, LOOP_INFO_NUMBER_OFFSET), 0);
        assert_eq!(read_bytes(page, 4, 4), vec![0, 0, 0, 0]);

        assert_eq!(
            dispatch(Some(0), LOOP_GET_STATUS64, 0),
            Err(KernelError::Fault)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_GET_STATUS, 0),
            Err(KernelError::Fault)
        );
        assert_eq!(dispatch(Some(0), LOOP_SET_CAPACITY, 0), Ok(0));
        assert_eq!(dispatch(Some(0), LOOP_SET_BLOCK_SIZE, 0), Ok(0));
        assert_eq!(dispatch(Some(0), LOOP_SET_BLOCK_SIZE, 512), Ok(0));
        assert_eq!(
            dispatch(Some(0), LOOP_SET_BLOCK_SIZE, 1024),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_SET_BLOCK_SIZE, u64::MAX),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(dispatch(Some(0), LOOP_SET_DIRECT_IO, 0), Ok(0));
        assert_eq!(
            dispatch(Some(0), LOOP_SET_DIRECT_IO, 1),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_CHANGE_FD, fd),
            Err(KernelError::NotSupported)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_CONFIGURE, page),
            Err(KernelError::NotSupported)
        );
        assert_eq!(
            dispatch(Some(0), 0xdead_beef, 0),
            Err(KernelError::NotATerminal)
        );
        assert_eq!(dispatch(None, LOOP_CTL_GET_FREE, 0), Ok(1));

        assert_eq!(dispatch(Some(0), LOOP_CLR_FD, 0), Ok(0));
        assert_eq!(
            dispatch(Some(0), LOOP_CLR_FD, 0),
            Err(KernelError::NoSuchDeviceOrAddress)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_GET_STATUS64, 0),
            Err(KernelError::NoSuchDeviceOrAddress)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_GET_STATUS, 0),
            Err(KernelError::NoSuchDeviceOrAddress)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_SET_CAPACITY, 0),
            Err(KernelError::NoSuchDeviceOrAddress)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_SET_STATUS64, page),
            Err(KernelError::NoSuchDeviceOrAddress)
        );
        assert_eq!(dispatch(None, LOOP_CTL_REMOVE, 0), Ok(0));
    }

    #[test]
    fn sys_ioctl_routes_control_and_block_devices_to_the_hook() {
        let _test = crate::kernel_services::vfs::TEST_LOCK.lock();
        let _env = setup();
        let page = scratch_page();
        let control_fd = crate::kernel_services::fd::fd_open(
            0,
            "/dev/loop-control",
            OpenFlags::RDWR,
            Mode::new(0),
        )
        .unwrap();
        assert_eq!(
            crate::dispatch::io::sys_ioctl(control_fd, u64::from(LOOP_CTL_GET_FREE), 0),
            0
        );
        assert_eq!(
            crate::dispatch::io::sys_ioctl(control_fd, u64::from(LOOP_CTL_ADD), 11),
            11
        );
        assert_eq!(
            crate::dispatch::io::sys_ioctl(control_fd, u64::from(LOOP_CTL_REMOVE), 11),
            0
        );

        let loop_fd =
            crate::kernel_services::fd::fd_open(0, "/dev/loop7", OpenFlags::RDONLY, Mode::new(0))
                .unwrap();
        let file_fd = crate::kernel_services::fd::fd_open(
            0,
            "/hello.txt",
            OpenFlags::RDONLY,
            Mode::new(0o644),
        )
        .unwrap();
        assert_eq!(
            crate::dispatch::io::sys_ioctl(loop_fd, u64::from(LOOP_SET_FD), file_fd),
            0
        );
        write_bytes(page, 0, &[0u8; LOOP_INFO64_SIZE]);
        assert_eq!(
            crate::dispatch::io::sys_ioctl(loop_fd, u64::from(LOOP_GET_STATUS64), page),
            0
        );
        assert_eq!(read_u32(page, LOOP_INFO64_NUMBER_OFFSET), 7);
        assert_eq!(
            read_u32(page, LOOP_INFO64_FLAGS_OFFSET),
            LOOP_FLAGS_READ_ONLY
        );
        assert_eq!(
            crate::dispatch::io::sys_ioctl(loop_fd, u64::from(LOOP_CLR_FD), 0),
            0
        );
        assert_eq!(
            crate::dispatch::io::sys_ioctl(loop_fd, 0xdead_beef, 0),
            Errno::ENOTTY.as_i64()
        );
    }

    #[test]
    fn loop_ioctls_require_sys_admin() {
        use crate::kernel_services::process::test_support;
        use crate::kernel_services::process::{CapabilitySets, Credentials};
        use kernel_core::task::TaskState;

        let _test = crate::kernel_services::vfs::TEST_LOCK.lock();
        let _table = test_support::TABLE_TEST_LOCK.lock();
        test_support::clear();
        test_support::install(0, 100, TaskState::Running);
        test_support::set_current(0);
        test_support::set_credentials(0, Credentials::root());
        let _env = setup();
        let page = scratch_page();
        let fd = crate::kernel_services::fd::fd_open(
            0,
            "/hello.txt",
            OpenFlags::RDONLY,
            Mode::new(0o644),
        )
        .unwrap();
        assert_eq!(dispatch(Some(0), LOOP_SET_FD, fd), Ok(0));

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
            dispatch(None, LOOP_CTL_GET_FREE, 0),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            dispatch(None, LOOP_CTL_ADD, 12),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            dispatch(None, LOOP_CTL_REMOVE, 0),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_GET_STATUS64, page),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_SET_STATUS64, page),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_SET_CAPACITY, 0),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_CLR_FD, 0),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            dispatch(Some(0), LOOP_CONFIGURE, page),
            Err(KernelError::NotPermitted)
        );

        let mut privileged = unprivileged;
        privileged.caps.effective = 1u64 << kavrion_abi::caps::SYS_ADMIN;
        privileged.caps.permitted = privileged.caps.effective;
        test_support::set_credentials(0, privileged);
        assert!(loop_device::get_status(0).is_ok());
        assert_eq!(dispatch(None, LOOP_CTL_GET_FREE, 0), Ok(1));
        assert_eq!(dispatch(None, LOOP_CTL_ADD, 12), Ok(12));
        assert_eq!(dispatch(None, LOOP_CTL_REMOVE, 12), Ok(0));
        assert_eq!(dispatch(Some(0), LOOP_CLR_FD, 0), Ok(0));

        test_support::set_credentials(0, Credentials::root());
        crate::kernel_services::fd::fd_close(0, fd).unwrap();
        test_support::clear();
    }
}
