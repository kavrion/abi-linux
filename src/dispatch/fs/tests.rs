//! Host tests for file-creation masks on `open`/`creat`/`mkdir`/`mknod`.

use crate::kernel_services::fs::vfs::{S_IFIFO, S_IFMT};
use abi_linux::Errno;
use abi_linux::flags::OpenFlags;
use abi_linux::syscall::nr;
use abi_linux::types::Mode;
use kernel_core::task::TaskState;

use crate::kernel_services::process::test_support;
use crate::kernel_services::vfs::TEST_LOCK;

use super::{apply_mknod_umask, apply_umask, masked_mknod_mode, masked_mode};

const PATHS: [&str; 11] = [
    "/tmp/umask-file-022",
    "/tmp/umask-file-077",
    "/tmp/umask-file-000",
    "/tmp/umask-dir-022",
    "/tmp/umask-dir-077",
    "/tmp/umask-dir-000",
    "/tmp/umask-fifo-022",
    "/tmp/umask-fifo-077",
    "/tmp/umask-fifo-000",
    "/tmp/umask-chmod",
    "/tmp/umask-setid",
];

fn setup() {
    crate::dispatch::install_kernel_hooks();
    crate::kernel_services::vfs::init().unwrap();
    crate::kernel_services::vfs::fd_close_all(0);
    test_support::clear();
    test_support::install(0, 700, TaskState::Running);
    test_support::set_current(0);
    crate::kernel_services::vfs::fd_init(0).unwrap();
    clear_paths();
}

fn clear_paths() {
    for path in PATHS {
        let _ = crate::kernel_services::vfs::unlink(path);
        let _ = crate::kernel_services::vfs::rmdir(path);
    }
}

fn cleanup() {
    clear_paths();
    test_support::clear();
    crate::kernel_services::vfs::fd_close_all(0);
    let _ = crate::kernel_services::vfs::fd_init(0);
}

#[test]
fn umask_masks_open_creat_mkdir_and_mknod_modes() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();

    // The running fake process carries the kernel default umask (022); the
    // explicit masks cover the other Linux cases without mutating the table.
    assert_eq!(crate::kernel_services::process::current_umask(), 0o022);
    let cases = [(0o022u32, "022"), (0o077, "077"), (0, "000")];
    for (umask, suffix) in cases {
        let expected = 0o666 & !umask;
        assert_eq!(apply_umask(0o666, umask), expected);
        assert_eq!(apply_umask(0o777, umask), 0o777 & !umask);
        assert_eq!(
            apply_mknod_umask(S_IFIFO | 0o666, umask),
            S_IFIFO | expected
        );

        let file_mode = if umask == crate::kernel_services::process::current_umask() {
            masked_mode(0o666)
        } else {
            Mode::new(apply_umask(0o666, umask))
        };
        let file = alloc::format!("/tmp/umask-file-{suffix}");
        let fd = crate::kernel_services::vfs::open(
            &file,
            OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
            file_mode,
        )
        .expect("create file");
        crate::kernel_services::vfs::close(fd).unwrap();
        let metadata = crate::kernel_services::vfs::stat_path(&file).unwrap();
        assert_eq!(
            metadata.mode & 0o777,
            expected,
            "file mode with umask {umask:o}"
        );

        let dir = alloc::format!("/tmp/umask-dir-{suffix}");
        let dir_mode = if umask == crate::kernel_services::process::current_umask() {
            masked_mode(0o777)
        } else {
            Mode::new(apply_umask(0o777, umask))
        };
        crate::kernel_services::vfs::mkdir(&dir, dir_mode).unwrap();
        let metadata = crate::kernel_services::vfs::stat_path(&dir).unwrap();
        assert_eq!(
            metadata.mode & 0o777,
            0o777 & !umask,
            "directory mode with umask {umask:o}"
        );

        let fifo = alloc::format!("/tmp/umask-fifo-{suffix}");
        let fifo_mode = if umask == crate::kernel_services::process::current_umask() {
            masked_mknod_mode(S_IFIFO | 0o666)
        } else {
            Mode::new(apply_mknod_umask(S_IFIFO | 0o666, umask))
        };
        crate::kernel_services::vfs::mknod(&fifo, fifo_mode, 0).unwrap();
        let metadata = crate::kernel_services::vfs::stat_path(&fifo).unwrap();
        assert_eq!(metadata.mode & S_IFMT, S_IFIFO);
        assert_eq!(
            metadata.mode & 0o777,
            expected,
            "mknod mode with umask {umask:o}"
        );
    }

    // The umask never clears setuid/setgid/sticky bits, only permission bits.
    assert_eq!(apply_umask(0o4755, 0o077), 0o4700);
    assert_eq!(apply_mknod_umask(S_IFIFO | 0o6755, 0o077), S_IFIFO | 0o6700);
    cleanup();
}

#[test]
fn chmod_is_not_filtered_by_umask() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();

    assert_eq!(crate::kernel_services::process::current_umask(), 0o022);
    let path = "/tmp/umask-chmod";
    let fd = crate::kernel_services::vfs::open(
        path,
        OpenFlags::CREAT | OpenFlags::WRONLY | OpenFlags::TRUNC,
        masked_mode(0o666),
    )
    .unwrap();
    crate::kernel_services::vfs::close(fd).unwrap();
    assert_eq!(
        crate::kernel_services::vfs::stat_path(path).unwrap().mode & 0o777,
        0o644
    );

    crate::kernel_services::vfs::chmod(path, Mode::new(0o666)).unwrap();
    assert_eq!(
        crate::kernel_services::vfs::stat_path(path).unwrap().mode & 0o777,
        0o666
    );
    // The default mask still applies to the next creation, not to chmod.
    assert_eq!(masked_mode(0o666).get(), 0o644);
    cleanup();
}

#[test]
fn creat_is_wired_and_creation_syscalls_reach_their_validators() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();

    let at_fdcwd = abi_linux::types::at::FDCWD as i64 as u64;
    assert_eq!(
        crate::dispatch::dispatch(nr::CREAT, 0, 0o666, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        crate::dispatch::dispatch(nr::MKDIR, 0, 0o777, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        crate::dispatch::dispatch(nr::MKDIRAT, at_fdcwd, 0, 0o777, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        crate::dispatch::dispatch(nr::MKNOD, 0, u64::from(S_IFIFO | 0o666), 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        crate::dispatch::dispatch(
            nr::MKNODAT,
            at_fdcwd,
            0,
            u64::from(S_IFIFO | 0o666),
            0,
            0,
            0
        ),
        Errno::EFAULT.as_i64()
    );
    cleanup();
}

#[test]
fn fsync_fdatasync_syncfs_and_sync_reach_the_flush_path() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let path = "/tmp/umask-sync";
    let fd = crate::kernel_services::vfs::open(
        path,
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o644),
    )
    .unwrap();
    assert_eq!(crate::dispatch::dispatch(nr::FSYNC, fd, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        crate::dispatch::dispatch(nr::FDATASYNC, fd, 0, 0, 0, 0, 0),
        0
    );
    assert_eq!(crate::dispatch::dispatch(nr::SYNC_FS, fd, 0, 0, 0, 0, 0), 0);
    assert_eq!(crate::dispatch::dispatch(nr::SYNC, 0, 0, 0, 0, 0, 0), 0);
    crate::kernel_services::vfs::close(fd).unwrap();
    assert_eq!(
        crate::dispatch::dispatch(nr::FSYNC, fd, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        crate::dispatch::dispatch(nr::SYNC_FS, fd, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    let _ = crate::kernel_services::vfs::unlink(path);
    cleanup();
}

struct MemoryBlockDevice {
    data: std::sync::Mutex<Vec<u8>>,
}

impl crate::kernel_services::fs::block::BlockDevice for MemoryBlockDevice {
    fn block_size(&self) -> u32 {
        512
    }

    fn read_blocks(&self, first: u64, buf: &mut [u8]) -> kernel_core::KernelResult<()> {
        let guard = self.data.lock().map_err(|_| kernel_core::KernelError::Io)?;
        let start = usize::try_from(first)
            .ok()
            .and_then(|block| block.checked_mul(512))
            .ok_or(kernel_core::KernelError::InvalidArgument)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(kernel_core::KernelError::InvalidArgument)?;
        let source = guard.get(start..end).ok_or(kernel_core::KernelError::Io)?;
        buf.copy_from_slice(source);
        Ok(())
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn write_blocks(&self, first: u64, buf: &[u8]) -> kernel_core::KernelResult<()> {
        let mut guard = self.data.lock().map_err(|_| kernel_core::KernelError::Io)?;
        let start = usize::try_from(first)
            .ok()
            .and_then(|block| block.checked_mul(512))
            .ok_or(kernel_core::KernelError::InvalidArgument)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(kernel_core::KernelError::InvalidArgument)?;
        let target = guard
            .get_mut(start..end)
            .ok_or(kernel_core::KernelError::Io)?;
        target.copy_from_slice(buf);
        Ok(())
    }

    fn flush(&self) -> kernel_core::KernelResult<()> {
        Ok(())
    }
}

#[test]
fn mount_syscall_mounts_vfat_and_persists_files() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let Ok(output) = std::process::Command::new("mkfs.vfat")
        .arg("--help")
        .output()
    else {
        cleanup();
        return;
    };
    let _ = output;
    let dir = std::env::temp_dir().join(format!("kfs-kernel-vfat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("esp.img");
    let status = std::process::Command::new("mkfs.vfat")
        .args(["-F", "12", "-C"])
        .arg(&image)
        .arg("1440")
        .output()
        .unwrap();
    assert!(status.status.success());
    let bytes = std::fs::read(&image).unwrap();
    let device = std::sync::Arc::new(MemoryBlockDevice {
        data: std::sync::Mutex::new(bytes.clone()),
    });
    crate::kernel_services::fs::devfs::reset_block_devices();
    crate::kernel_services::fs::devfs::register_block_device(
        "vdtest",
        device.clone(),
        bytes.len() as u64,
        false,
    )
    .unwrap();
    let _ = crate::kernel_services::vfs::umount("/tmp/vfat-mount");
    crate::kernel_services::vfs::mkdir("/tmp/vfat-mount", Mode::new(0o755)).unwrap();
    crate::kernel_services::vfs::mount("/tmp/vfat-mount", "/dev/vdtest", "vfat", 0).unwrap();
    let fd = crate::kernel_services::vfs::open(
        "/tmp/vfat-mount/kernel.txt",
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o644),
    )
    .unwrap();
    assert_eq!(
        crate::kernel_services::vfs::write(fd, b"vfat from kernel\n").unwrap(),
        17
    );
    assert_eq!(crate::dispatch::dispatch(nr::FSYNC, fd, 0, 0, 0, 0, 0), 0);
    crate::kernel_services::vfs::close(fd).unwrap();
    // Fresh lookup sees the persisted directory entry and contents.
    let meta = crate::kernel_services::vfs::stat_path("/tmp/vfat-mount/kernel.txt").unwrap();
    assert_eq!(meta.size, 17);
    let fd = crate::kernel_services::vfs::open(
        "/tmp/vfat-mount/kernel.txt",
        OpenFlags::RDONLY,
        Mode::new(0),
    )
    .unwrap();
    let mut buffer = [0u8; 32];
    let read = crate::kernel_services::vfs::read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"vfat from kernel\n");
    crate::kernel_services::vfs::close(fd).unwrap();
    crate::kernel_services::vfs::umount("/tmp/vfat-mount").unwrap();
    let _ = crate::kernel_services::vfs::rmdir("/tmp/vfat-mount");
    crate::kernel_services::fs::devfs::reset_block_devices();

    let final_bytes = device.data.lock().unwrap().clone();
    std::fs::write(&image, &final_bytes).unwrap();
    if std::process::Command::new("fsck.vfat")
        .arg("--help")
        .output()
        .is_ok()
    {
        let check = std::process::Command::new("fsck.vfat")
            .args(["-n"])
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "fsck.vfat failed: {}{}",
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    cleanup();
}

const LCHMOD_PAGE: usize = 0x006F_0000;

fn map_lchmod_page() -> u64 {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU64, Ordering};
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
    static PAGE: AtomicU64 = AtomicU64::new(0);
    let current = PAGE.load(Ordering::Relaxed);
    if current != 0 {
        return current;
    }
    // SAFETY: test-only fixed anonymous mapping in the low user window.
    let ptr = unsafe {
        mmap(
            LCHMOD_PAGE as *mut c_void,
            0x1000,
            1 | 2,
            0x02 | 0x20 | 0x10_0000,
            -1,
            0,
        )
    };
    assert_ne!(ptr as isize, -1);
    PAGE.store(ptr as u64, Ordering::Relaxed);
    ptr as u64
}

fn write_page_cstr(page: u64, offset: usize, text: &str) -> u64 {
    let bytes = text.as_bytes();
    assert!(offset + bytes.len() < 4096);
    // SAFETY: offset stays inside the mapped scratch page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (page + offset as u64) as *mut u8,
            bytes.len(),
        );
        *((page + (offset + bytes.len()) as u64) as *mut u8) = 0;
    }
    page + offset as u64
}

#[test]
fn fchmodat2_nofollow_rejects_symlinks_and_updates_regular_entries() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let link = "/tmp/umask-lchmod-link";
    let file = "/tmp/umask-lchmod-file";
    let _ = crate::kernel_services::vfs::unlink(link);
    let _ = crate::kernel_services::vfs::unlink(file);
    crate::kernel_services::vfs::symlink("/hello.txt", link).unwrap();
    let fd = crate::kernel_services::vfs::open(
        file,
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    crate::kernel_services::vfs::close(fd).unwrap();

    let page = map_lchmod_page();
    let link_ptr = write_page_cstr(page, 0, link);
    let file_ptr = write_page_cstr(page, 128, file);
    let at_fdcwd = abi_linux::types::at::FDCWD as i64 as u64;
    let nofollow = u64::from(abi_linux::types::at::SYMLINK_NOFOLLOW as u32);
    assert_eq!(
        crate::dispatch::dispatch(nr::FCHMODAT2, at_fdcwd, link_ptr, 0o700, nofollow, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        crate::kernel_services::vfs::lstat_path(link).unwrap().mode & 0o777,
        0o777
    );
    assert_eq!(
        crate::dispatch::dispatch(nr::FCHMODAT2, at_fdcwd, file_ptr, 0o640, nofollow, 0, 0),
        0
    );
    assert_eq!(
        crate::kernel_services::vfs::stat_path(file).unwrap().mode & 0o777,
        0o640
    );
    let _ = crate::kernel_services::vfs::unlink(file);
    let _ = crate::kernel_services::vfs::unlink(link);
    cleanup();
}

#[test]
fn linux_hooks_install_default_umask_and_socket_mode() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();
    assert_eq!(crate::kernel_services::process::default_umask(), 0o022);
    assert_eq!(crate::kernel_services::process::current_umask(), 0o022);
    assert_eq!(
        crate::kernel_services::vfs::socket_node_mode(),
        Mode::new(crate::kernel_services::fs::vfs::S_IFSOCK | 0o755)
    );
    cleanup();
}

#[test]
fn linux_mount_and_mknod_policy_follows_credentials() {
    use crate::kernel_services::fs::vfs::S_IFCHR;
    use crate::kernel_services::process::{CapabilitySets, Credentials};
    use crate::kernel_services::vfs::permissions;

    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let mut creds = Credentials::root();
    creds.uid = 1000;
    creds.euid = 1000;
    creds.suid = 1000;
    creds.fsuid = 1000;
    creds.caps = CapabilitySets::empty();
    test_support::set_credentials(0, creds);
    assert_eq!(
        permissions::require_mount_authorization(),
        Err(kernel_core::KernelError::NotPermitted)
    );
    assert_eq!(
        permissions::check_mknod_mode(S_IFCHR | 0o600),
        Err(kernel_core::KernelError::NotPermitted)
    );
    assert_eq!(
        crate::kernel_services::vfs::mount_with_data("/tmp", "tmpfs", Some("tmpfs"), 0, ""),
        Err(kernel_core::KernelError::NotPermitted)
    );

    creds.caps.raise_effective(abi_linux::caps::CAP_SYS_ADMIN);
    creds.caps.raise_permitted(abi_linux::caps::CAP_SYS_ADMIN);
    creds.caps.raise_effective(abi_linux::caps::CAP_MKNOD);
    creds.caps.raise_permitted(abi_linux::caps::CAP_MKNOD);
    test_support::set_credentials(0, creds);
    assert_eq!(permissions::require_mount_authorization(), Ok(()));
    assert_eq!(permissions::check_mknod_mode(S_IFCHR | 0o600), Ok(()));
    cleanup();
}

#[test]
fn fallocate_rejects_unknown_modes_and_accepts_keep_size() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let path = "/tmp/umask-fallocate";
    let _ = crate::kernel_services::vfs::unlink(path);
    let fd = crate::kernel_services::vfs::open(
        path,
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(
        crate::dispatch::dispatch(nr::FALLOCATE, fd, 0, 0, 16, 0, 0),
        0
    );
    assert_eq!(crate::kernel_services::vfs::stat_fd(fd).unwrap().size, 16);
    assert_eq!(
        crate::dispatch::dispatch(nr::FALLOCATE, fd, 0x1, 32, 8, 0, 0),
        0
    );
    assert_eq!(crate::kernel_services::vfs::stat_fd(fd).unwrap().size, 16);
    assert_eq!(
        crate::dispatch::dispatch(nr::FALLOCATE, fd, 0x2, 0, 8, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    crate::kernel_services::vfs::close(fd).unwrap();
    let _ = crate::kernel_services::vfs::unlink(path);
    cleanup();
}

#[test]
fn seal_codec_hook_roundtrips_through_memfd_descriptor() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let fd = crate::kernel_services::fd::fd_memfd_alloc(0, false, true).unwrap();
    crate::kernel_services::fd::fd_add_seals(0, fd, 0x0f).unwrap();
    assert_eq!(
        crate::kernel_services::fd::fd_get_seals(0, fd).unwrap(),
        0x0f
    );
    assert_eq!(
        crate::kernel_services::fd::fd_add_seals(0, fd, 0x80),
        Err(kernel_core::KernelError::InvalidArgument)
    );
    crate::kernel_services::fd::fd_close(0, fd).unwrap();
    cleanup();
}
