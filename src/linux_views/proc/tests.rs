use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec;

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;

use crate::kernel_services::fs::MountFlags;
use crate::kernel_services::fs::mount::MountPoint;
use crate::kernel_services::process::CapabilitySets;
use crate::kernel_services::process::test_support::TABLE_TEST_LOCK;
use crate::kernel_services::vfs;

static TEXT_LOCK: SpinLock<()> = SpinLock::new(());

#[test]
fn boot_cmdline_formats_and_mounts_use_linux_layout() {
    let tmpfs = crate::kernel_services::fs::Tmpfs::new();
    let root = tmpfs.root();
    let mounts = [
        MountPoint::new("/", root.clone(), MountFlags::empty(), "tmpfs").expect("root mount"),
        MountPoint::new("/proc", tmpfs.root(), MountFlags::RDONLY, "proc").expect("proc mount"),
        MountPoint::new(
            "/sys/fs/cgroup",
            tmpfs.root(),
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            "cgroup2",
        )
        .expect("cgroup2 mount"),
    ];
    let text = String::from_utf8(format_mountinfo(&mounts, "/")).expect("utf8");
    let root_id = mounts[0].id();
    let proc_id = mounts[1].id();
    let cgroup_id = mounts[2].id();
    assert!(text.contains(&format!(
        "{root_id} {root_id} 0:0 / / rw - tmpfs tmpfs rw\n"
    )));
    assert!(text.contains(&format!(
        "{proc_id} {root_id} 0:1 / /proc ro - proc proc ro\n"
    )));
    assert!(text.contains(&format!(
        "{cgroup_id} {root_id} 0:2 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw,nosuid,nodev,noexec\n"
    )));

    let mounts_text = String::from_utf8(format_mounts(&mounts, "/")).expect("utf8 mounts");
    assert!(mounts_text.contains("tmpfs / tmpfs rw 0 0\n"));
    assert!(mounts_text.contains("proc /proc proc ro 0 0\n"));

    // A chroot whose root is a mount target hides mounts outside it.
    let chroot_mounts = [
        MountPoint::new("/", root.clone(), MountFlags::empty(), "tmpfs").expect("root mount"),
        MountPoint::new("/mnt", tmpfs.root(), MountFlags::empty(), "ext4").expect("mnt mount"),
        MountPoint::new("/mnt/sys", tmpfs.root(), MountFlags::empty(), "sysfs").expect("sys mount"),
        MountPoint::new("/var", tmpfs.root(), MountFlags::empty(), "tmpfs").expect("var mount"),
    ];
    let chroot = String::from_utf8(format_mountinfo(&chroot_mounts, "/mnt")).expect("utf8 chroot");
    assert_eq!(chroot.lines().count(), 2);
    assert!(chroot.contains(" / rw "));
    assert!(chroot.contains(" /sys rw "));
    assert!(!chroot.contains("/var"));
}

#[test]
fn filesystems_devices_partitions_and_meminfo_have_linux_fields() {
    let filesystems = String::from_utf8(filesystems_text()).expect("utf8");
    for name in [
        "nodev\tproc\n",
        "nodev\tdevpts\n",
        "nodev\tcgroup2\n",
        "nodev\tsysfs\n",
        "ext4\n",
    ] {
        assert!(filesystems.contains(name), "missing {name}");
    }
    assert!(!filesystems.contains("nodev\text4"));

    let devices = String::from_utf8(devices_text()).expect("utf8 devices");
    assert!(devices.starts_with("Character devices:\n"));
    assert!(devices.contains("  4 ttyS0\n"));
    assert!(devices.contains("  5 console\n"));
    assert!(devices.contains("Block devices:\n"));

    let partitions = String::from_utf8(partitions_text()).expect("utf8 partitions");
    assert!(partitions.starts_with("major minor  #blocks  name\n"));

    let meminfo = String::from_utf8(meminfo_text()).expect("utf8 meminfo");
    for key in [
        "MemTotal:",
        "MemFree:",
        "MemAvailable:",
        "Buffers:",
        "Cached:",
        "PageTables:",
        "PageCachePages:",
        "PageCachePinned:",
        "PageCacheRefs:",
        "HeapFree:",
        "HeapLargest:",
    ] {
        assert!(meminfo.contains(key), "missing {key}");
    }
}

#[test]
fn vma_permissions_and_state_letters_match_proc_contracts() {
    assert_eq!(permissions(0b111), "rwxp");
    assert_eq!(permissions(0b101), "r-xp");
    assert_eq!(permissions(0), "---p");
    assert_eq!(state_letter(TaskState::Running), b'R');
    assert_eq!(state_letter(TaskState::Runnable), b'R');
    assert_eq!(state_letter(TaskState::Blocked), b'S');
    assert_eq!(state_letter(TaskState::Sleeping), b'S');
    assert_eq!(state_letter(TaskState::Zombie), b'Z');
    assert_eq!(state_letter(TaskState::Dead), b'X');
}

#[test]
fn exe_readlink_strips_the_logical_root_prefix() {
    assert_eq!(
        visible_exe_path(b"/mnt/tmp/tool", "/mnt"),
        b"/tmp/tool".to_vec()
    );
    assert_eq!(visible_exe_path(b"/mnt", "/mnt"), b"/".to_vec());
    assert_eq!(
        visible_exe_path(b"/usr/bin/sh", "/mnt"),
        b"/usr/bin/sh".to_vec()
    );
    assert_eq!(visible_exe_path(b"/mnt/tool", "/"), b"/mnt/tool".to_vec());
    assert_eq!(
        visible_exe_path(b"/mntx/tool", "/mnt"),
        b"/mntx/tool".to_vec()
    );
}

#[test]
fn backend_reads_processes_and_cpu_accounting_from_services() {
    let _lock = TABLE_TEST_LOCK.lock();
    crate::kernel_services::process::test_support::clear();
    crate::kernel_services::process::test_support::install(0, 7, TaskState::Running);
    crate::kernel_services::process::test_support::set_cpu_time_ns(0, 25_000_000, 15_000_000);
    crate::kernel_services::process::test_support::set_current(0);
    crate::kernel_services::proc_backend::record_process_command(
        7,
        Some(b"worker\0--flag\0"),
        Some(b"/bin/worker"),
    );

    let process = BACKEND.process(7).expect("fake process");
    assert_eq!(process.pid, 7);
    assert_eq!(process.ppid, 0);
    assert_eq!(process.state, b'R');
    assert_eq!(process.utime_ticks, 2);
    assert_eq!(process.stime_ticks, 1);
    assert_eq!(process.cmdline, b"worker\0--flag\0");
    assert_eq!(process.exe, b"/bin/worker");
    assert_eq!(BACKEND.readlink(7, "exe"), Some(b"/bin/worker".to_vec()));
    assert_eq!(BACKEND.process_ids(), vec![7]);

    let stat = String::from_utf8(proc_stat_text()).expect("utf8 stat");
    assert!(stat.starts_with("cpu  "));
    assert!(stat.contains("\ncpu0 "));
    assert!(stat.contains("\nbtime "));
    assert!(stat.contains("\nprocesses 7\n"));

    let loadavg = String::from_utf8(BACKEND.loadavg()).expect("utf8 loadavg");
    assert!(loadavg.starts_with("0.00 0.00 "));
    assert!(loadavg.ends_with(" 7\n"));
    crate::kernel_services::process::test_support::clear();
}

#[test]
fn capabilities_fall_back_to_root_only_for_pid_one() {
    let _lock = TABLE_TEST_LOCK.lock();
    crate::kernel_services::process::test_support::clear();
    let synthetic = BACKEND.process(1).expect("synthetic pid 1");
    assert_eq!(synthetic.cap_effective, CapabilitySets::ALL_KNOWN);
    assert_eq!(synthetic.cap_permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(synthetic.cap_bounding, CapabilitySets::ALL_KNOWN);
    assert_eq!(synthetic.cap_inheritable, 0);
    assert_eq!(synthetic.cap_ambient, 0);
    assert_ne!(synthetic.cap_effective, u64::MAX);
    crate::kernel_services::process::test_support::clear();
}

#[test]
fn cpuinfo_and_net_text_are_well_formed() {
    let _lock = TEXT_LOCK.lock();
    let cpuinfo = String::from_utf8(cpuinfo_text()).expect("utf8 cpuinfo");
    assert!(cpuinfo.contains("processor\t: 0"));
    assert!(cpuinfo.contains("model name\t:"));
    assert!(cpuinfo.contains("flags\t\t:"));

    let dev = String::from_utf8(proc_net_text("dev").expect("dev")).expect("utf8 dev");
    assert!(dev.contains("Inter-|"));
    let route = String::from_utf8(proc_net_text("route").expect("route")).expect("utf8 route");
    assert!(route.starts_with("Iface\tDestination"));
    let arp = String::from_utf8(proc_net_text("arp").expect("arp")).expect("utf8 arp");
    assert!(arp.starts_with("IP address"));
    assert!(proc_net_text("tcp").is_some());
    assert!(proc_net_text("protocols").is_some());
    assert!(proc_net_text("missing").is_none());
}

#[test]
fn backend_hostname_routes_through_uts_and_net() {
    let _lock = TABLE_TEST_LOCK.lock();
    crate::kernel_services::process::test_support::clear();
    crate::kernel_services::process::uts::reset_namespaces();
    crate::kernel_services::process::test_support::install(0, 100, TaskState::Running);
    crate::kernel_services::process::test_support::set_credentials(
        0,
        crate::kernel_services::process::Credentials::root(),
    );
    crate::kernel_services::process::test_support::set_current(0);
    assert_eq!(BACKEND.hostname(), Some(b"kavrion".to_vec()));
    assert_eq!(BACKEND.domainname(), Some(b"(none)".to_vec()));
    assert_eq!(BACKEND.set_hostname("node-a"), Some(Ok(())));
    assert_eq!(BACKEND.hostname(), Some(b"node-a".to_vec()));
    assert_eq!(BACKEND.set_domainname("example.test"), Some(Ok(())));
    assert_eq!(BACKEND.domainname(), Some(b"example.test".to_vec()));
    assert_eq!(
        crate::kernel_services::process::uts::unshare_current(),
        Ok(())
    );
    assert_eq!(BACKEND.set_hostname("private"), Some(Ok(())));
    assert_eq!(BACKEND.hostname(), Some(b"private".to_vec()));
    crate::kernel_services::process::test_support::clear();
    crate::kernel_services::process::uts::reset_namespaces();

    let _net_lock = crate::dispatch::net::ping_group_range::PING_GROUP_RANGE_TEST_LOCK.lock();
    let previous = BACKEND.ping_group_range().expect("kernel range");
    assert_eq!(BACKEND.set_ping_group_range(1000, 2000), Some(Ok(())));
    assert_eq!(BACKEND.ping_group_range(), Some((1000, 2000)));
    assert_eq!(
        crate::dispatch::net::ping_group_range::ping_group_range(),
        (1000, 2000)
    );
    assert_eq!(
        BACKEND.set_ping_group_range(0, 0x7fff_ffff + 1),
        Some(Err(kernel_core::KernelError::InvalidArgument))
    );
    assert_eq!(
        BACKEND.set_ping_group_range(previous.0, previous.1),
        Some(Ok(()))
    );
}

#[test]
fn task_names_and_thread_groups_follow_the_process_table() {
    let _lock = TABLE_TEST_LOCK.lock();
    crate::kernel_services::process::test_support::clear();
    crate::kernel_services::process::test_support::install(0, 7, TaskState::Running);
    crate::kernel_services::process::test_support::install_child(1, 42, 0, TaskState::Runnable);
    crate::kernel_services::process::test_support::set_current(0);

    assert_eq!(BACKEND.comm(7), None);
    assert_eq!(BACKEND.set_comm(7, b"worker"), Some(Ok(())));
    assert_eq!(BACKEND.comm(7), Some(b"worker".to_vec()));
    assert_eq!(
        BACKEND.set_comm(7, b"abc\0def"),
        Some(Err(kernel_core::KernelError::InvalidArgument))
    );
    assert_eq!(BACKEND.comm(7), Some(b"worker".to_vec()));
    let long = [b'x'; 20];
    assert_eq!(BACKEND.set_comm(7, &long), Some(Ok(())));
    assert_eq!(BACKEND.comm(7), Some([b'x'; 15].to_vec()));

    assert!(BACKEND.thread_ids(7).contains(&7));
    let sched = String::from_utf8(BACKEND.sched(7)).expect("utf8 sched");
    assert!(sched.contains("(7, #threads:"));
    crate::kernel_services::process::test_support::clear();
}

#[test]
fn auxv_io_and_default_net_files_are_consistent() {
    let auxv = BACKEND.auxv(1);
    assert_eq!(auxv.len(), 48);
    assert_eq!(u64::from_le_bytes(auxv[0..8].try_into().unwrap()), 6);
    assert!(BACKEND.io(1).starts_with(b"rchar:"));
    assert!(BACKEND.environ(1).is_empty());
    assert_eq!(BACKEND.cgroup(), b"0::/\n");
}

#[test]
fn fdinfo_reports_regular_files_and_pidfds() {
    let _vfs = vfs::TEST_LOCK.lock();
    vfs::init().expect("vfs init");
    let _table = TABLE_TEST_LOCK.lock();
    crate::kernel_services::process::test_support::clear();
    crate::kernel_services::process::test_support::install(0, 7, TaskState::Running);
    crate::kernel_services::process::test_support::set_current(0);
    crate::kernel_services::fd::fd_init(0).expect("fd init");
    let fd = crate::kernel_services::fd::fd_open(0, "/hello.txt", OpenFlags::RDONLY, Mode::new(0))
        .expect("open hello");
    let info = BACKEND.fdinfo(7, fd).expect("regular fdinfo");
    assert_ne!(info.mnt_id, 0);
    crate::kernel_services::fd::fd_close(0, fd).expect("close");
    assert_eq!(BACKEND.fdinfo(7, fd), None);
    let pidfd = crate::kernel_services::fd::fd_pidfd_open(7, 0).expect("pidfd");
    let info = BACKEND.fdinfo(7, pidfd).expect("pidfd info");
    assert_eq!((info.pid, info.flags), (Some(7), OpenFlags::RDWR.bits()));
    crate::kernel_services::fd::fd_close(0, pidfd).expect("close pidfd");
    crate::kernel_services::process::test_support::clear();
}
