use super::*;
use abi_linux::mount::{
    MOUNT_ATTR_ATIME, MOUNT_ATTR_IDMAP, MOUNT_ATTR_NOATIME, MOUNT_ATTR_NODEV,
    MOUNT_ATTR_NODIRATIME, MOUNT_ATTR_NOEXEC, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NOSYMFOLLOW,
    MOUNT_ATTR_RDONLY, MOUNT_ATTR_RELATIME, MOUNT_ATTR_STRICTATIME, fsconfig as fsconfig_abi,
};
use abi_linux::syscall::nr;

#[test]
fn classic_mount_flag_values_match_linux_uapi() {
    assert_eq!(MS_RDONLY, 1);
    assert_eq!(MS_NOSUID, 2);
    assert_eq!(MS_NODEV, 4);
    assert_eq!(MS_NOEXEC, 8);
    assert_eq!(MS_SYNCHRONOUS, 16);
    assert_eq!(MS_REMOUNT, 32);
    assert_eq!(MS_MANDLOCK, 64);
    assert_eq!(MS_NOSYMFOLLOW, 256);
    assert_eq!(MS_NOATIME, 1024);
    assert_eq!(MS_NODIRATIME, 2048);
    assert_eq!(MS_BIND, 4096);
    assert_eq!(MS_MOVE, 8192);
    assert_eq!(MS_REC, 16384);
    assert_eq!(MS_UNBINDABLE, 1 << 17);
    assert_eq!(MS_PRIVATE, 1 << 18);
    assert_eq!(MS_SLAVE, 1 << 19);
    assert_eq!(MS_SHARED, 1 << 20);
    assert_eq!(MS_RELATIME, 1 << 21);
    assert_eq!(MNT_FORCE, 1);
    assert_eq!(MNT_DETACH, 2);
    assert_eq!(UMOUNT_NOFOLLOW, 8);
}

#[test]
fn classic_mount_flags_translate_each_bit() {
    for (linux, neutral) in [
        (MS_RDONLY, MountFlags::RDONLY),
        (MS_NOSUID, MountFlags::NOSUID),
        (MS_NODEV, MountFlags::NODEV),
        (MS_NOEXEC, MountFlags::NOEXEC),
        (MS_SYNCHRONOUS, MountFlags::SYNCHRONOUS),
        (MS_MANDLOCK, MountFlags::MANDLOCK),
        (MS_NOATIME, MountFlags::NOATIME),
        (MS_NODIRATIME, MountFlags::NODIRATIME),
        (MS_RELATIME, MountFlags::RELATIME),
        (MS_NOSYMFOLLOW, MountFlags::NOSYMFOLLOW),
    ] {
        assert_eq!(mount_flags_from_linux(linux), neutral, "{linux:#x}");
    }
    let all = mount_flags_from_linux(
        MS_RDONLY
            | MS_NOSUID
            | MS_NODEV
            | MS_NOEXEC
            | MS_SYNCHRONOUS
            | MS_MANDLOCK
            | MS_NOATIME
            | MS_NODIRATIME
            | MS_RELATIME
            | MS_NOSYMFOLLOW,
    );
    assert_eq!(
        all,
        MountFlags::RDONLY
            | MountFlags::NOSUID
            | MountFlags::NODEV
            | MountFlags::NOEXEC
            | MountFlags::SYNCHRONOUS
            | MountFlags::MANDLOCK
            | MountFlags::NOATIME
            | MountFlags::NODIRATIME
            | MountFlags::RELATIME
            | MountFlags::NOSYMFOLLOW
    );
    assert_eq!(
        mount_flags_from_linux(MS_RDONLY | 0x8000_0000),
        MountFlags::RDONLY
    );
}

#[test]
fn classic_mount_flag_words_decode_to_neutral_requests() {
    assert_eq!(
        mount_request_from_linux(0, Some("tmpfs")).unwrap(),
        MountRequest::Mount
    );
    assert_eq!(
        mount_request_from_linux(0, None).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        mount_request_from_linux(MS_REMOUNT, None).unwrap(),
        MountRequest::Remount { merge: false }
    );
    assert_eq!(
        mount_request_from_linux(MS_REMOUNT | MS_BIND, None).unwrap(),
        MountRequest::Remount { merge: true }
    );
    assert_eq!(
        mount_request_from_linux(MS_MOVE, None).unwrap(),
        MountRequest::Move
    );
    assert_eq!(
        mount_request_from_linux(MS_BIND, None).unwrap(),
        MountRequest::Bind { recursive: false }
    );
    assert_eq!(
        mount_request_from_linux(MS_BIND | MS_REC, None).unwrap(),
        MountRequest::Bind { recursive: true }
    );
    assert_eq!(
        mount_request_from_linux(MS_REC | MS_PRIVATE, None).unwrap(),
        MountRequest::Propagation(MountPropagation::Private)
    );
    assert_eq!(
        mount_request_from_linux(MS_SHARED, None).unwrap(),
        MountRequest::Propagation(MountPropagation::Shared)
    );
    assert_eq!(
        mount_request_from_linux(MS_SLAVE, None).unwrap(),
        MountRequest::Propagation(MountPropagation::Slave)
    );
    assert_eq!(
        mount_request_from_linux(MS_UNBINDABLE, None).unwrap(),
        MountRequest::Propagation(MountPropagation::Unbindable)
    );
    assert_eq!(
        mount_request_from_linux(MS_SHARED | MS_PRIVATE, None).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        mount_request_from_linux(MS_REC, None).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        mount_request_from_linux(MS_MOVE | MS_BIND, None).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        mount_request_from_linux(MS_MOVE | MS_REMOUNT, None).unwrap_err(),
        KernelError::InvalidArgument
    );
}

#[test]
fn umount_flags_decode_and_reject_unknown_bits() {
    assert_eq!(umount_request_from_linux(0).unwrap(), UmountRequest::Normal);
    assert_eq!(
        umount_request_from_linux(MNT_FORCE).unwrap(),
        UmountRequest::Normal
    );
    assert_eq!(
        umount_request_from_linux(UMOUNT_NOFOLLOW).unwrap(),
        UmountRequest::Normal
    );
    assert_eq!(
        umount_request_from_linux(MNT_DETACH).unwrap(),
        UmountRequest::Detach
    );
    assert_eq!(
        umount_request_from_linux(MNT_DETACH | MNT_FORCE | UMOUNT_NOFOLLOW).unwrap(),
        UmountRequest::Detach
    );
    for flags in [4, 0x8000_0000] {
        assert_eq!(
            umount_request_from_linux(flags).unwrap_err(),
            KernelError::InvalidArgument
        );
    }
}

#[test]
fn mount_attr_and_fsconfig_uapi_values_match_linux() {
    assert_eq!(MOUNT_ATTR_RDONLY, 0x1);
    assert_eq!(MOUNT_ATTR_NOSUID, 0x2);
    assert_eq!(MOUNT_ATTR_NODEV, 0x4);
    assert_eq!(MOUNT_ATTR_NOEXEC, 0x8);
    assert_eq!(MOUNT_ATTR_NOATIME, 0x10);
    assert_eq!(MOUNT_ATTR_STRICTATIME, 0x20);
    assert_eq!(MOUNT_ATTR_ATIME, 0x70);
    assert_eq!(MOUNT_ATTR_RELATIME, 0);
    assert_eq!(MOUNT_ATTR_NODIRATIME, 0x80);
    assert_eq!(MOUNT_ATTR_IDMAP, 0x100000);
    assert_eq!(MOUNT_ATTR_NOSYMFOLLOW, 0x200000);

    assert_eq!(fsconfig_abi::SET_FLAG, 0);
    assert_eq!(fsconfig_abi::SET_STRING, 1);
    assert_eq!(fsconfig_abi::SET_BINARY, 2);
    assert_eq!(fsconfig_abi::SET_PATH, 3);
    assert_eq!(fsconfig_abi::SET_PATH_EMPTY, 4);
    assert_eq!(fsconfig_abi::SET_FD, 5);
    assert_eq!(fsconfig_abi::CMD_CREATE, 6);
    assert_eq!(fsconfig_abi::CMD_RECONFIGURE, 7);
    assert_eq!(fsconfig_abi::CMD_CREATE_EXCL, 8);
}

#[test]
fn mount_attr_bits_translate_one_to_one() {
    for (linux, neutral) in [
        (MOUNT_ATTR_RDONLY, kavrion_abi::mount::RDONLY),
        (MOUNT_ATTR_NOSUID, kavrion_abi::mount::NOSUID),
        (MOUNT_ATTR_NODEV, kavrion_abi::mount::NODEV),
        (MOUNT_ATTR_NOEXEC, kavrion_abi::mount::NOEXEC),
        (MOUNT_ATTR_NOATIME, kavrion_abi::mount::NOATIME),
        (MOUNT_ATTR_STRICTATIME, kavrion_abi::mount::STRICTATIME),
        (MOUNT_ATTR_NODIRATIME, kavrion_abi::mount::NODIRATIME),
        (MOUNT_ATTR_IDMAP, kavrion_abi::mount::IDMAP),
        (MOUNT_ATTR_NOSYMFOLLOW, kavrion_abi::mount::NOSYMFOLLOW),
    ] {
        assert_eq!(
            neutral_mount_attrs_from_linux(linux).unwrap(),
            neutral,
            "{linux:#x}"
        );
    }
    assert_eq!(neutral_mount_attrs_from_linux(0).unwrap(), 0);
    assert_eq!(
        neutral_mount_attrs_from_linux(0x100).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        neutral_mount_attrs_from_linux(0x8000_0000).unwrap_err(),
        KernelError::InvalidArgument
    );
    // The atime mask is represented by the neutral NOATIME/STRICTATIME
    // bits plus the reserved bit that the neutral validator rejects.
    assert_eq!(
        neutral_mount_attrs_from_linux(MOUNT_ATTR_ATIME).unwrap_err(),
        KernelError::InvalidArgument
    );
}

const PAGE_BASE: usize = 0x006E_0000;

fn scratch_page() -> u64 {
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
            PAGE_BASE as *mut c_void,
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

fn write_cstr(page: u64, offset: usize, text: &str) -> u64 {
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
fn sys_mount_and_umount_decode_linux_flags_into_neutral_requests() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    crate::kernel_services::vfs::init().unwrap();
    crate::kernel_services::vfs::fd_init(0).unwrap();
    let target_path = "/tmp/abi-mount-flag-test";
    let _ = crate::kernel_services::vfs::umount(target_path);
    let _ = crate::kernel_services::vfs::rmdir(target_path);
    crate::kernel_services::vfs::mkdir(target_path, abi_linux::types::Mode::new(0o755)).unwrap();

    let page = scratch_page();
    let source = write_cstr(page, 0, "tmpfs");
    let target = write_cstr(page, 64, target_path);
    let fstype = write_cstr(page, 256, "tmpfs");
    let flags = u64::from(MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | 0x8000_0000);
    assert_eq!(
        crate::dispatch::dispatch(nr::MOUNT, source, target, fstype, flags, 0, 0),
        0
    );
    let mount = crate::kernel_services::vfs::mount_table()
        .into_iter()
        .find(|mount| mount.target() == target_path)
        .expect("mounted at target");
    assert!(mount.flags().contains(MountFlags::RDONLY));
    assert!(mount.flags().contains(MountFlags::NOSUID));
    assert!(mount.flags().contains(MountFlags::NODEV));
    assert!(mount.flags().contains(MountFlags::NOEXEC));
    assert_eq!(
        crate::kernel_services::vfs::stat_path(target_path)
            .expect("mounted tmpfs root")
            .mode,
        crate::kernel_services::fs::vfs::S_IFDIR | 0o1777
    );

    // Invalid propagation combinations and unknown unmount bits report
    // EINVAL from the Linux flag decoder.
    assert_eq!(
        crate::dispatch::dispatch(
            nr::MOUNT,
            0,
            target,
            0,
            u64::from(MS_SHARED | MS_PRIVATE),
            0,
            0,
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        crate::dispatch::dispatch(nr::UMOUNT2, target, 4, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        crate::dispatch::dispatch(
            nr::MOUNT,
            source,
            target,
            fstype,
            u64::from(MS_REMOUNT | MS_RDONLY | MS_BIND),
            0,
            0,
        ),
        0
    );
    let mount = crate::kernel_services::vfs::mount_table()
        .into_iter()
        .find(|mount| mount.target() == target_path)
        .expect("remounted at target");
    assert!(mount.flags().contains(MountFlags::RDONLY));
    assert!(mount.flags().contains(MountFlags::NOSUID));

    assert_eq!(
        crate::dispatch::dispatch(nr::UMOUNT2, target, u64::from(MNT_DETACH), 0, 0, 0, 0,),
        0
    );
    let _ = crate::kernel_services::vfs::rmdir(target_path);
}

#[test]
fn mount_setattr_propagation_mask_matches_linux() {
    assert_eq!(validate_linux_propagation(0), Ok(()));
    assert_eq!(validate_linux_propagation(u64::from(MS_PRIVATE)), Ok(()));
    assert_eq!(
        validate_linux_propagation(u64::from(MS_REC | MS_SHARED)),
        Ok(())
    );
    for invalid in [
        u64::from(MS_REC),
        u64::from(MS_SHARED | MS_PRIVATE),
        u64::from(MS_PRIVATE | (1 << 25)),
    ] {
        assert_eq!(
            validate_linux_propagation(invalid),
            Err(KernelError::InvalidArgument)
        );
    }
}

#[test]
fn linux_root_layout_installs_system_directories_and_applets() {
    use crate::kernel_services::fs::Tmpfs;
    use crate::kernel_services::fs::vfs::Vfs;

    let tmpfs = Tmpfs::new();
    let mut vfs = Vfs::new();
    vfs.mount_fs("/", &tmpfs, "tmpfs", MountFlags::empty())
        .unwrap();
    linux_root_layout(&mut vfs).unwrap();
    for directory in [
        "/etc",
        "/tmp",
        "/run",
        "/bin",
        "/overlay",
        "/persist",
        "/usr",
        "/lib",
        "/lib64",
        "/host",
        "/proc",
        "/sys",
        "/sys/fs",
        "/sys/fs/cgroup",
    ] {
        let inode = vfs.resolve(directory).unwrap();
        assert!(inode.file_type().is_dir(), "{directory}");
    }
    assert_eq!(vfs.resolve("/mnt").unwrap().mode().get(), 0o040555);
    for applet in ["/bin/sh", "/bin/busybox", "/bin/echo"] {
        let inode = vfs.resolve(applet).unwrap();
        assert_eq!(inode.mode().get() & 0o170000, 0o100000, "{applet}");
        assert_ne!(inode.mode().get() & 0o111, 0, "{applet}");
    }
    assert_eq!(vfs.resolve("/hello.txt").unwrap().size(), 17);
    assert_eq!(vfs.resolve("/motd").unwrap().size(), 19);
    assert_eq!(
        vfs.resolve("/overlay/hello.txt").unwrap().mode().get() & 0o170000,
        0o100000
    );
}

#[test]
fn linux_tmpfs_option_translation_parses_typed_values() {
    let options = parse_linux_tmpfs_options("mode=1777,size=4K").unwrap();
    assert_eq!(options.mode, Some(Mode::new(0o1777)));
    assert_eq!(options.size, Some(4096));
    assert_eq!(options.root_permissions(), 0o1777);

    let defaults = parse_linux_tmpfs_options("").unwrap();
    assert_eq!(defaults.mode, None);
    assert_eq!(defaults.root_permissions(), 0o755);

    assert_eq!(parse_size("1M").unwrap(), 1024 * 1024);
    assert_eq!(parse_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
    assert_eq!(parse_size("3k").unwrap(), 3 * 1024);
    assert_eq!(parse_size("0").unwrap(), 0);
    let percent = parse_linux_tmpfs_options("size=50%").unwrap();
    assert_eq!(percent.size_percent, Some(50));
    assert_eq!(
        percent.resolved_size(),
        Some(crate::kernel_services::fs::tmpfs::total_memory_bytes().saturating_mul(50) / 100)
    );
    assert_eq!(
        parse_linux_tmpfs_options("nr_inodes=64k")
            .unwrap()
            .nr_inodes,
        Some(64 * 1024)
    );
    assert_eq!(
        parse_linux_tmpfs_options("nr_inodes=1m").unwrap().nr_inodes,
        Some(1024 * 1024)
    );
    let numeric_after_percent = parse_linux_tmpfs_options("size=50%,size=4K").unwrap();
    assert_eq!(numeric_after_percent.size, Some(4096));
    assert_eq!(numeric_after_percent.size_percent, None);
    assert_eq!(parse_octal_mode("0755").unwrap(), Mode::new(0o755));
    assert_eq!(parse_octal_mode("1777").unwrap(), Mode::new(0o1777));

    let parsed = parse_linux_tmpfs_options("uid=1000,gid=1000,nr_inodes=10,ro,size=512").unwrap();
    assert_eq!(parsed.mode, None);
    assert_eq!(parsed.size, Some(512));
    assert_eq!(parsed.uid, Some(1000));
    assert_eq!(parsed.gid, Some(1000));
    assert_eq!(parsed.nr_inodes, Some(10));
    assert_eq!(parse_decimal_u32("4294967295").unwrap(), u32::MAX);
    let duplicate = parse_linux_tmpfs_options("size=1K,size=2K,uid=0,uid=7").unwrap();
    assert_eq!(duplicate.size, Some(2048));
    assert_eq!(duplicate.uid, Some(7));
}

#[test]
fn linux_tmpfs_option_translation_rejects_invalid_values() {
    for data in [
        "mode=",
        "mode",
        "mode=888",
        "mode=77777",
        "mode=0x755",
        "mode=-1",
        "size=",
        "size",
        "size=abc",
        "size=4T",
        "size=12KB",
        "size=-1",
        "size=999999999999999999999999999",
        "size=18446744073709551615G",
        "uid=",
        "uid",
        "uid=abc",
        "uid=-1",
        "uid=4294967296",
        "gid=",
        "gid=1K",
        "gid=4294967296",
        "nr_inodes=",
        "nr_inodes",
        "nr_inodes=0",
        "nr_inodes=abc",
        "nr_inodes=-1",
        "nr_inodes=0K",
        "nr_inodes=18446744073709551616",
        "size=0%",
        "size=101%",
        "size=-5%",
        "size=%",
        "size=50%x",
    ] {
        assert_eq!(
            parse_linux_tmpfs_options(data).err(),
            Some(KernelError::InvalidArgument),
            "{data}"
        );
    }
    assert_eq!(
        parse_size(&format!("{}G", u64::MAX)).err(),
        Some(KernelError::InvalidArgument)
    );
}

#[test]
fn linux_tmpfs_fsconfig_option_hook_validates_names_and_flags() {
    let mut options = TmpfsMountOptions::default();
    let mut flags = MountFlags::empty();
    linux_tmpfs_option(
        FsContextOption::String("mode", "1777"),
        &mut options,
        &mut flags,
    )
    .unwrap();
    linux_tmpfs_option(
        FsContextOption::String("uid", "1000"),
        &mut options,
        &mut flags,
    )
    .unwrap();
    linux_tmpfs_option(FsContextOption::Flag("nosuid"), &mut options, &mut flags).unwrap();
    linux_tmpfs_option(FsContextOption::Flag("ro"), &mut options, &mut flags).unwrap();
    assert_eq!(options.mode, Some(Mode::new(0o1777)));
    assert_eq!(options.uid, Some(1000));
    assert!(flags.contains(MountFlags::NOSUID));
    assert!(flags.contains(MountFlags::RDONLY));

    linux_tmpfs_option(FsContextOption::Flag("rw"), &mut options, &mut flags).unwrap();
    assert!(!flags.contains(MountFlags::RDONLY));

    assert_eq!(
        linux_tmpfs_option(
            FsContextOption::String("nope", "1"),
            &mut options,
            &mut flags,
        )
        .unwrap_err(),
        KernelError::InvalidArgument
    );
}

#[test]
fn linux_overlay_option_translation_parses_paths_and_rejects_bad_data() {
    let parsed =
        parse_linux_overlay_options("lowerdir=/lower,upperdir=/upper,workdir=/work").unwrap();
    assert_eq!(parsed.lower, "/lower");
    assert_eq!(parsed.upper, "/upper");
    assert_eq!(parsed.work, "/work");

    assert_eq!(
        parse_linux_overlay_options("lowerdir=/lower,upperdir=/upper").unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        parse_linux_overlay_options("lowerdir=/a:/b,upperdir=/upper,workdir=/work").unwrap_err(),
        KernelError::NotSupported
    );
    assert_eq!(
        parse_linux_overlay_options("lowerdir=/lower,upperdir=/upper,workdir=/work,index=on")
            .unwrap_err(),
        KernelError::NotSupported
    );
    assert_eq!(
        parse_linux_overlay_options("lowerdir=/lower,upperdir=,workdir=/work").unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        parse_linux_overlay_options("lowerdir,upperdir=/upper,workdir=/work").unwrap_err(),
        KernelError::InvalidArgument
    );
}

#[test]
fn linux_virtual_mount_hook_mounts_abi_filesystems() {
    let _guard = crate::kernel_services::vfs::TEST_LOCK.lock();
    crate::dispatch::install_kernel_hooks();
    crate::kernel_services::vfs::init().unwrap();
    let _ = crate::kernel_services::vfs::umount("/mnt");
    for fstype in ["proc", "sysfs", "devpts", "cgroup2"] {
        crate::kernel_services::vfs::mount("/mnt", fstype, fstype, 0).unwrap();
        let mount = crate::kernel_services::vfs::mount_table()
            .into_iter()
            .find(|mount| mount.target() == "/mnt")
            .expect("mounted ABI virtual filesystem");
        assert_eq!(mount.fs_name(), fstype);
        crate::kernel_services::vfs::umount("/mnt").unwrap();
    }
}
