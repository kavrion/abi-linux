//! Linux `/proc` text formatters moved out of neutral kernel services.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use kernel_core::mem::PAGE_SIZE;
use kernel_core::task::TaskState;

use crate::kernel_services::fs::MountFlags;
use crate::kernel_services::fs::cgroup2::CpuTimes;
use crate::kernel_services::fs::mount::MountPoint;
use crate::kernel_services::{init, net, page_cache, proc_backend, process, vfs};

pub(super) const BUILTIN_FILESYSTEMS: &[(&str, bool)] = &[
    ("proc", true),
    ("sysfs", true),
    ("cgroup2", true),
    ("tmpfs", true),
    ("devtmpfs", true),
    ("devpts", true),
    ("overlay", true),
    ("cpio", true),
    ("initramfs", true),
    ("9p", true),
    ("ext4", false),
    ("ext2", false),
    ("ext3", false),
    ("vfat", false),
    ("iso9660", false),
    ("squashfs", false),
];

pub(super) fn meminfo_text() -> Vec<u8> {
    let (free, allocated, freed) = init::with_frames(|frames| {
        (
            frames.free_frames(),
            frames.allocated_frames(),
            frames.freed_frames(),
        )
    });
    let cache = page_cache::stats();
    let (heap_free, heap_largest) = proc_backend::heap_stats();
    let page_kb = PAGE_SIZE as u64 / 1024;
    let heap_free_kb = heap_free / 1024;
    let heap_largest_kb = heap_largest / 1024;
    let managed = free.saturating_add(allocated.saturating_sub(freed));
    let total_kb = (managed as u64).saturating_mul(page_kb);
    let free_kb = (free as u64).saturating_mul(page_kb);
    let cached_kb = u64::try_from(cache.bytes).unwrap_or(0) / 1024;
    let available_kb = free_kb.saturating_add(cached_kb);
    let pages = u64::try_from(cache.pages).unwrap_or(u64::MAX);
    let pinned_pages = u64::try_from(cache.pinned_pages).unwrap_or(u64::MAX);
    let refs = u64::try_from(cache.refs).unwrap_or(u64::MAX);
    format!(
        "MemTotal:        {total_kb} kB\n\
MemFree:         {free_kb} kB\n\
MemAvailable:    {available_kb} kB\n\
Buffers:             0 kB\n\
Cached:          {cached_kb} kB\n\
PageTables:          0 kB\n\
PageCachePages:  {pages}\n\
PageCachePinned: {pinned_pages}\n\
PageCacheRefs:   {refs}\n\
HeapFree:        {heap_free_kb} kB\n\
HeapLargest:     {heap_largest_kb} kB\n"
    )
    .into_bytes()
}

pub(super) fn format_mounts(mounts: &[MountPoint], root: &str) -> Vec<u8> {
    let mut text = String::new();
    for mount in mounts {
        let Some(target) = mount_target_in_root(mount.target(), root) else {
            continue;
        };
        let filesystem = mount.fs_name();
        let _ = writeln!(
            text,
            "{} {} {} {} 0 0",
            filesystem,
            target,
            filesystem,
            mount_flags(mount.flags()),
        );
    }
    text.into_bytes()
}

pub(super) fn format_mountinfo(mounts: &[MountPoint], root: &str) -> Vec<u8> {
    let mut text = String::new();
    for (index, mount) in mounts.iter().enumerate() {
        let Some(target) = mount_target_in_root(mount.target(), root) else {
            continue;
        };
        let id = mount.id();
        let parent = parent_mount_id(mounts, root, mount);
        let filesystem = mount.fs_name();
        let options = mount_flags(mount.flags());
        let _ = writeln!(
            text,
            "{id} {parent} 0:{index} / {target} {options} - {filesystem} {filesystem} {options}",
        );
    }
    text.into_bytes()
}

pub(super) fn parent_mount_id(mounts: &[MountPoint], root: &str, mount: &MountPoint) -> u64 {
    mounts
        .iter()
        .filter(|candidate| mount_target_in_root(candidate.target(), root).is_some())
        .filter(|candidate| {
            candidate.target() != mount.target() && candidate.covers(mount.target())
        })
        .max_by_key(|candidate| candidate.target().len())
        .map_or(mount.id(), MountPoint::id)
}

pub(super) fn mount_target_in_root<'a>(target: &'a str, root: &str) -> Option<&'a str> {
    if root == "/" {
        return Some(target);
    }
    if target == root {
        return Some("/");
    }
    target
        .strip_prefix(root)
        .filter(|rest| rest.starts_with('/'))
}

pub(super) fn filesystems_text() -> Vec<u8> {
    let mut names: Vec<&'static str> = Vec::new();
    for (name, _) in BUILTIN_FILESYSTEMS {
        if !names.contains(name) {
            names.push(name);
        }
    }
    for mount in vfs::mount_table() {
        let name = mount.fs_name();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names.sort_unstable();
    let mut text = String::new();
    for name in names {
        let nodev = BUILTIN_FILESYSTEMS
            .iter()
            .find(|(builtin, _)| *builtin == name)
            .map_or(name != "ext4", |(_, nodev)| *nodev);
        if nodev {
            text.push_str("nodev\t");
        }
        text.push_str(name);
        text.push('\n');
    }
    text.into_bytes()
}

pub(super) fn devices_text() -> Vec<u8> {
    let mut text = String::from("Character devices:\n");
    for (name, major, _minor) in crate::kernel_services::fs::devfs::char_device_numbers() {
        let _ = writeln!(text, "{major:3} {name}");
    }
    text.push_str("\nBlock devices:\n");
    for name in crate::kernel_services::fs::devfs::block_device_names() {
        if let Some((major, _minor)) =
            crate::kernel_services::fs::devfs::block_device_numbers(&name)
        {
            let _ = writeln!(text, "{major:3} {name}");
        }
    }
    text.into_bytes()
}

pub(super) fn partitions_text() -> Vec<u8> {
    let mut text = String::from("major minor  #blocks  name\n");
    for name in crate::kernel_services::fs::devfs::block_device_names() {
        let Some((major, minor)) = crate::kernel_services::fs::devfs::block_device_numbers(&name)
        else {
            continue;
        };
        let bytes = crate::kernel_services::fs::devfs::block_device_size(&name).unwrap_or(0);
        let _ = writeln!(text, "{major:5} {minor:5} {:9} {name}", bytes / 1024);
    }
    text.into_bytes()
}

pub(super) fn mount_flags(flags: MountFlags) -> String {
    let mut text = String::from(if flags.contains(MountFlags::RDONLY) {
        "ro"
    } else {
        "rw"
    });
    for (flag, name) in [
        (MountFlags::NOSUID, "nosuid"),
        (MountFlags::NODEV, "nodev"),
        (MountFlags::NOEXEC, "noexec"),
        (MountFlags::RELATIME, "relatime"),
        (MountFlags::NOATIME, "noatime"),
        (MountFlags::NODIRATIME, "nodiratime"),
        (MountFlags::SYNCHRONOUS, "sync"),
        (MountFlags::MANDLOCK, "mand"),
    ] {
        if flags.contains(flag) {
            text.push(',');
            text.push_str(name);
        }
    }
    text
}

pub(super) fn proc_stat_text() -> Vec<u8> {
    const USER_HZ_TICK_NS: u64 = 10_000_000;
    let snapshot = process::process_snapshot();
    let mut user_ns = 0u64;
    let mut system_ns = 0u64;
    let mut running = 0usize;
    let mut blocked = 0usize;
    let mut max_pid = 1u64;
    for info in snapshot.iter().flatten() {
        max_pid = max_pid.max(info.pid);
        if let Some((user, system)) = process::cpu_time_ns(info.pid) {
            user_ns = user_ns.saturating_add(user);
            system_ns = system_ns.saturating_add(system);
        }
        match info.state {
            TaskState::Running | TaskState::Runnable => running += 1,
            TaskState::Blocked | TaskState::Sleeping => blocked += 1,
            _ => {}
        }
    }
    let uptime_ns = kernel_core::arch::monotonic_nanos();
    let user_ticks = user_ns / USER_HZ_TICK_NS;
    let system_ticks = system_ns / USER_HZ_TICK_NS;
    let total_ticks = uptime_ns / USER_HZ_TICK_NS;
    let idle_ticks = total_ticks.saturating_sub(user_ticks.saturating_add(system_ticks));
    let uptime_seconds = i64::try_from(uptime_ns / 1_000_000_000).unwrap_or(i64::MAX);
    let btime = kernel_core::time::realtime_epoch().saturating_sub(uptime_seconds);
    let cpu_line = format!("cpu  {user_ticks} 0 {system_ticks} {idle_ticks} 0 0 0 0 0 0\n");
    let mut text = String::new();
    text.push_str(&cpu_line);
    text.push_str(&cpu_line.replacen("cpu ", "cpu0 ", 1));
    text.push_str("intr 0\nctxt 0\n");
    text.push_str(&format!("btime {btime}\n"));
    text.push_str(&format!("processes {max_pid}\n"));
    text.push_str(&format!("procs_running {}\n", running.max(1)));
    text.push_str(&format!("procs_blocked {blocked}\n"));
    text.push_str("softirq 0 0 0 0 0 0 0 0 0 0 0\n");
    text.into_bytes()
}

pub(super) fn cpuinfo_text() -> Vec<u8> {
    let mut text = String::new();
    text.push_str("processor\t: 0\n");
    text.push_str("vendor_id\t: GenuineIntel\n");
    text.push_str("cpu family\t: 6\n");
    text.push_str("model\t\t: 158\n");
    text.push_str("model name\t: Kavrion Virtual CPU\n");
    text.push_str("stepping\t: 10\n");
    text.push_str("cpu MHz\t\t: 1000.000\n");
    text.push_str("cache size\t: 0 KB\n");
    text.push_str("physical id\t: 0\n");
    text.push_str("siblings\t: 1\n");
    text.push_str("core id\t\t: 0\n");
    text.push_str("cpu cores\t: 1\n");
    text.push_str("apicid\t\t: 0\n");
    text.push_str("initial apicid\t: 0\n");
    text.push_str("fpu\t\t: yes\n");
    text.push_str("fpu_exception\t: yes\n");
    text.push_str("cpuid level\t: 13\n");
    text.push_str("wp\t\t: yes\n");
    let mut flags = String::from(
        "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 syscall nx pdpe1gb lm",
    );
    #[cfg(target_arch = "x86_64")]
    {
        let leaf0 = core::arch::x86_64::__cpuid(0);
        let leaf1 = core::arch::x86_64::__cpuid(1);
        let leaf1_ecx = leaf1.ecx;
        let mut push = |bit: u32, name: &str| {
            if leaf1_ecx & (1 << bit) != 0 {
                flags.push(' ');
                flags.push_str(name);
            }
        };
        push(0, "sse3");
        push(9, "ssse3");
        push(12, "fma");
        push(13, "cx16");
        push(19, "sse4_1");
        push(20, "sse4_2");
        push(21, "x2apic");
        push(22, "movbe");
        push(23, "popcnt");
        push(25, "aes");
        push(26, "xsave");
        push(27, "osxsave");
        push(28, "avx");
        push(29, "f16c");
        push(30, "rdrand");
        if leaf0.eax >= 7 {
            let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
            let mut push7 = |bit: u32, name: &str| {
                if leaf7.ebx & (1 << bit) != 0 {
                    flags.push(' ');
                    flags.push_str(name);
                }
            };
            push7(3, "bmi1");
            push7(5, "avx2");
            push7(7, "smep");
            push7(8, "bmi2");
            push7(9, "erms");
            push7(10, "invpcid");
            push7(18, "rdseed");
            push7(20, "smap");
            push7(29, "sha_ni");
        }
    }
    text.push_str("flags\t\t: ");
    text.push_str(&flags);
    text.push('\n');
    text.push_str("bogomips\t: 2000.00\n");
    text.push_str("clflush size\t: 64\n");
    text.push_str("address sizes\t: 40 bits physical, 48 bits virtual\n\n");
    text.into_bytes()
}

fn ipv4_route_hex(ip: net::Ipv4Addr) -> String {
    format!("{:08X}", u32::from_le_bytes(ip.octets()))
}

fn route_prefix_mask(prefix_len: u8) -> String {
    let prefix = prefix_len.min(32);
    let mask = if prefix == 0 {
        0u32
    } else if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
    };
    format!("{:08X}", u32::from_le_bytes(mask.to_be_bytes()))
}

fn mac_text(mac: net::MacAddr) -> String {
    let bytes = mac.octets();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

pub(super) fn proc_net_text(name: &str) -> Option<Vec<u8>> {
    let snapshot = net::route_snapshot();
    let mut text = String::new();
    match name {
        "dev" => {
            text.push_str(
                "Inter-|   Receive                                                |  Transmit\n",
            );
            text.push_str(" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n");
            for link in &snapshot.links {
                text.push_str(&format!(
                    "{:>6}: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                    link.name
                ));
            }
            Some(text.into_bytes())
        }
        "route" => {
            text.push_str("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n");
            for route in &snapshot.routes {
                let net::RouteIp::V4(destination) = route.destination else {
                    continue;
                };
                let gateway = match route.gateway {
                    Some(net::RouteIp::V4(address)) => ipv4_route_hex(address),
                    _ => String::from("00000000"),
                };
                let device = snapshot.link_name(route.ifindex).unwrap_or("eth0");
                let mut flags = 0x1u32;
                if route.gateway.is_some() {
                    flags |= 0x2;
                }
                if route.prefix_len == 32 {
                    flags |= 0x4;
                }
                let mask = route_prefix_mask(route.prefix_len);
                text.push_str(&format!(
                    "{device}\t{}\t{gateway}\t{flags:04X}\t0\t0\t{}\t{mask}\t0\t0\t0\n",
                    ipv4_route_hex(destination),
                    route.priority,
                ));
            }
            Some(text.into_bytes())
        }
        "arp" => {
            text.push_str(
                "IP address       HW type     Flags       HW address            Mask     Device\n",
            );
            for neighbor in &snapshot.neighbors {
                let net::RouteIp::V4(address) = neighbor.destination else {
                    continue;
                };
                let device = snapshot.link_name(neighbor.ifindex).unwrap_or("eth0");
                text.push_str(&format!(
                    "{:<16} 0x1         0x2         {:<21} *        {device}\n",
                    address,
                    mac_text(neighbor.link_address)
                ));
            }
            Some(text.into_bytes())
        }
        "tcp" | "tcp6" => {
            text.push_str("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n");
            Some(text.into_bytes())
        }
        "udp" | "udp6" => {
            text.push_str("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n");
            Some(text.into_bytes())
        }
        "unix" => {
            text.push_str("Num       RefCount Protocol Flags    Type St Inode Path\n");
            Some(text.into_bytes())
        }
        "protocols" => {
            text.push_str("protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re sp bi br ha uh gp em\n");
            text.push_str("IP        1280      0       0   NI       0   yes  kernel      n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n\n");
            text.push_str("TCP       1984      0       0   NI      20   yes  kernel      y  y  y  n  n  y  y  y  y  y  y  n  y  y  n  n  n  n  n\n");
            text.push_str("UDP       1088      0       0   NI       0   yes  kernel      y  y  y  n  n  y  y  y  y  y  y  n  y  y  n  n  n  n  n\n");
            text.push_str("UNIX      1024      0       0   NI       0   yes  kernel      n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n\n");
            Some(text.into_bytes())
        }
        _ => None,
    }
}

/// Live CPU accounting for a cgroup v2 `cpu.stat` read.
pub(super) fn cgroup_cpu_stat_hook(path: &str, _ino: u64) -> Option<CpuTimes> {
    let normalized = if path.is_empty() {
        "/"
    } else if path.starts_with('/') {
        path
    } else {
        return Some(sum_cgroup_times(&format!("/{path}")));
    };
    Some(sum_cgroup_times(normalized))
}

fn sum_cgroup_times(path: &str) -> CpuTimes {
    let mut times = CpuTimes::default();
    let snapshot = process::process_snapshot();
    for info in snapshot.iter().flatten() {
        let member = proc_backend::process_cgroup_path(info.pid);
        let member = member.as_str();
        let in_scope = path == "/"
            || member == path
            || member
                .strip_prefix(path)
                .is_some_and(|rest| rest.starts_with('/'));
        if !in_scope {
            continue;
        }
        if let Some((user, system)) = process::cpu_time_ns(info.pid) {
            times.user_ns = times.user_ns.saturating_add(user);
            times.system_ns = times.system_ns.saturating_add(system);
            times.usage_ns = times.usage_ns.saturating_add(user.saturating_add(system));
        }
    }
    times
}
