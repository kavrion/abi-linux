//! Linux `/proc` backend and renderers installed into the neutral procfs
//! driver.
//!
//! `kernel-fs` owns the synthetic proc tree and the generic `ProcBackend`
//! trait. This module formats Linux uAPI snapshots from neutral kernel
//! services state: memory/mount/process/net text, `/proc/sys` inputs, process
//! metadata and fdinfo.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::kernel_services::proc_backend;
use crate::kernel_services::process;
use crate::kernel_services::{fd, vfs};
use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::seek;
use kernel_core::task::TaskState;

use super::*;
use crate::linux_views::uapi;

pub(super) static BACKEND: KernelProcBackend = KernelProcBackend;

/// Pidfd marker: `ino == PIDFD_INO_BASE | pid` (mirrors `fd/pidfd.rs`).
const PIDFD_INO_BASE: u64 = 1 << 63;

pub(super) struct KernelProcBackend;

/// Install the Linux procfs backend, root view and cgroup CPU hook.
pub(crate) fn install() {
    crate::kernel_services::fs::procfs::set_root_hook(linux_root);
    set_backend(&BACKEND);
    crate::kernel_services::fs::cgroup2::set_cpu_stat_hook(cgroup_cpu_stat_hook);
}

/// Root inode of the Linux procfs tree.
pub(crate) fn linux_root() -> InodeRef {
    Arc::new(ProcNode { node: Node::Root })
}

impl ProcBackend for KernelProcBackend {
    /// Uptime in nanoseconds from the calibrated monotonic clock.
    ///
    /// `ProcBackend` names the unit "ticks"; returning nanoseconds with
    /// `ticks_per_second = 1_000_000_000` lets procfs format `seconds.centiseconds`
    /// with the real monotonic clock instead of the nominal LAPIC tick rate.
    fn uptime_ticks(&self) -> u64 {
        kernel_core::arch::monotonic_nanos()
    }

    fn ticks_per_second(&self) -> u64 {
        kernel_core::time::NANOS_PER_SEC
    }

    fn meminfo(&self) -> Vec<u8> {
        meminfo_text()
    }

    fn mounts(&self) -> Vec<u8> {
        format_mounts(&vfs::mount_table(), process::current_fs_root().as_str())
    }

    fn filesystems(&self) -> Vec<u8> {
        filesystems_text()
    }

    fn cmdline(&self) -> Vec<u8> {
        proc_backend::boot_cmdline()
    }

    fn loadavg(&self) -> Vec<u8> {
        let snapshot = process::process_snapshot();
        let mut running = 0usize;
        let mut total = 0usize;
        let mut last = 0u64;
        for info in snapshot.iter().flatten() {
            total += 1;
            if matches!(info.state, TaskState::Running | TaskState::Runnable) {
                running += 1;
            }
            last = last.max(info.pid);
        }
        if total == 0 {
            running = 1;
            total = 1;
            last = self.self_pid();
        }
        format!("0.00 0.00 0.00 {running}/{total} {last}\n").into_bytes()
    }

    fn kmsg(&self) -> Vec<u8> {
        crate::linux_views::kmsg::proc_text()
    }

    fn mountinfo(&self) -> Vec<u8> {
        format_mountinfo(&vfs::mount_table(), process::current_fs_root().as_str())
    }

    fn cgroup(&self) -> Vec<u8> {
        b"0::/\n".to_vec()
    }

    fn cgroup_for(&self, pid: u64) -> Vec<u8> {
        let path = proc_backend::process_cgroup_path(pid);
        format!("0::{path}\n").into_bytes()
    }

    fn devices(&self) -> Vec<u8> {
        devices_text()
    }

    fn partitions(&self) -> Vec<u8> {
        partitions_text()
    }

    fn process_ids(&self) -> Vec<u64> {
        let snapshot = process::process_snapshot();
        let mut ids = Vec::new();
        for info in snapshot.iter().flatten() {
            ids.push(info.pid);
        }
        if ids.is_empty() && self.self_pid() == 1 {
            ids.push(1);
        }
        ids
    }

    fn process(&self, pid: u64) -> Option<ProcProcess> {
        let info = info_for(pid)?;
        Some(build_process(&info))
    }

    fn process_owner(&self, pid: u64) -> Option<(u32, u32)> {
        match process::credentials_of(pid) {
            Ok(creds) => Some((creds.euid, creds.egid)),
            Err(_) if pid == 1 && process::process_snapshot().iter().all(Option::is_none) => {
                Some((0, 0))
            }
            Err(_) => info_for(pid).map(|_| (0, 0)),
        }
    }

    fn process_fds(&self, pid: u64) -> Vec<u64> {
        let Some(info) = info_for(pid) else {
            return Vec::new();
        };
        let mut fds = Vec::new();
        for fd in 0..fd::FD_MAX as u64 {
            if fd::fd_is_open(info.slot, fd) {
                fds.push(fd);
            }
        }
        fds
    }

    fn fdinfo(&self, pid: u64, fd: u64) -> Option<ProcFdInfo> {
        let info = info_for(pid)?;
        if !fd::fd_is_open(info.slot, fd) {
            return None;
        }
        let metadata = fd::fd_stat(info.slot, fd).ok()?;
        let pidfd = (metadata.ino & PIDFD_INO_BASE != 0).then_some(metadata.ino & !PIDFD_INO_BASE);
        let mut flags = if pidfd.is_some() {
            OpenFlags::RDWR.bits()
        } else {
            fd::fd_status_flags(info.slot, fd).unwrap_or(0)
        };
        if fd::fd_get_cloexec(info.slot, fd).unwrap_or(false) {
            flags |= OpenFlags::CLOEXEC.bits();
        }
        let pos = fd::fd_lseek(info.slot, fd, 0, seek::CUR).unwrap_or(0);
        let path = match fd::fd_fs_class(info.slot, fd) {
            Ok(fd::FdFsClass::File(Some(path))) => path,
            _ => String::from("/"),
        };
        let mounts = vfs::mount_table_try().unwrap_or_default();
        let mnt_id =
            crate::kernel_services::fs::mount::mount_id_for_path(&mounts, &path).unwrap_or(0);
        Some(ProcFdInfo {
            pos,
            flags,
            mnt_id,
            ino: metadata.ino,
            pid: pidfd,
        })
    }

    fn self_pid(&self) -> u64 {
        process::current_tgid()
    }

    fn readlink(&self, pid: u64, name: &str) -> Option<Vec<u8>> {
        if name == "exe" {
            let root = process::current_fs_root();
            let command = proc_backend::process_command(pid)?;
            if command.exe.is_empty() {
                return None;
            }
            return Some(visible_exe_path(&command.exe, root.as_str()));
        }
        if name == "root" {
            let target = process::fs_root_of(pid)?;
            let caller = process::current_fs_root();
            return Some(visible_exe_path(
                target.as_str().as_bytes(),
                caller.as_str(),
            ));
        }
        if name == "cwd" {
            let target = process::cwd_of(pid)?;
            let caller = process::current_fs_root();
            return Some(visible_exe_path(
                target.as_str().as_bytes(),
                caller.as_str(),
            ));
        }
        let fd = name.strip_prefix("fd/")?.parse::<u64>().ok()?;
        let info = process::process_info(pid)?;
        if !fd::fd_is_open(info.slot, fd) {
            return None;
        }
        if fd::fd_pipe_read(info.slot, fd).is_some() || fd::fd_pipe_write(info.slot, fd).is_some() {
            return Some(format!("pipe:[{fd}]").into_bytes());
        }
        if fd::fd_is_console(info.slot, fd) == Some(true) {
            return Some(b"/dev/console".to_vec());
        }
        if fd::fd_is_tty(info.slot, fd) == Some(true) {
            return Some(b"/dev/tty".to_vec());
        }
        if fd::fd_epoll_state(info.slot, fd).is_ok() {
            return Some(b"anon_inode:[eventpoll]".to_vec());
        }
        if let Ok(fd::FdFsClass::File(Some(path))) = fd::fd_fs_class(info.slot, fd) {
            let root = process::current_fs_root();
            let root = root.as_str();
            let visible = if root != "/" {
                path.strip_prefix(root)
                    .filter(|rest| rest.starts_with('/'))
                    .unwrap_or(&path)
            } else {
                &path
            };
            return Some(visible.as_bytes().to_vec());
        }
        Some(format!("file:[{fd}]").into_bytes())
    }

    fn hostname(&self) -> Option<Vec<u8>> {
        Some(process::uts::current_hostname())
    }

    fn domainname(&self) -> Option<Vec<u8>> {
        Some(process::uts::current_domainname())
    }

    fn set_hostname(&self, name: &str) -> Option<kernel_core::KernelResult<()>> {
        Some(process::uts::set_current_hostname(name.as_bytes()))
    }

    fn set_domainname(&self, name: &str) -> Option<kernel_core::KernelResult<()>> {
        Some(process::uts::set_current_domainname(name.as_bytes()))
    }

    fn ping_group_range(&self) -> Option<(u32, u32)> {
        Some(crate::kernel_services::net::ping_group_range())
    }

    fn set_ping_group_range(&self, low: u32, high: u32) -> Option<kernel_core::KernelResult<()>> {
        Some(crate::kernel_services::net::set_ping_group_range(low, high))
    }

    fn check_process_access(&self, pid: u64, writable: bool) -> kernel_core::KernelResult<()> {
        if !process::process_table_ready() {
            return Ok(());
        }
        let current_pid = process::current_pid();
        let current_tgid = process::current_tgid();
        if pid == current_pid || pid == current_tgid {
            return Ok(());
        }
        let target = match process::credentials_of(pid) {
            Ok(credentials) => credentials,
            Err(_) => {
                return Err(kernel_core::KernelError::PermissionDenied);
            }
        };
        let caller = match process::current_credentials() {
            Ok(credentials) => credentials,
            Err(_) => {
                return Err(kernel_core::KernelError::PermissionDenied);
            }
        };
        if caller.euid == 0 || caller.caps.effective & (1u64 << kavrion_abi::caps::SYS_PTRACE) != 0
        {
            return Ok(());
        }
        let same_uid =
            caller.euid == target.uid || caller.euid == target.euid || caller.euid == target.suid;
        if !same_uid {
            return Err(kernel_core::KernelError::PermissionDenied);
        }
        if writable && caller.euid != target.euid && caller.euid != target.uid {
            return Err(kernel_core::KernelError::PermissionDenied);
        }
        Ok(())
    }

    fn proc_stat(&self) -> Vec<u8> {
        proc_stat_text()
    }

    fn cpuinfo(&self) -> Vec<u8> {
        cpuinfo_text()
    }

    fn proc_net(&self, name: &str) -> Option<Vec<u8>> {
        proc_net_text(name)
    }

    fn environ(&self, _pid: u64) -> Vec<u8> {
        Vec::new()
    }

    fn auxv(&self, _pid: u64) -> Vec<u8> {
        default_auxv()
    }

    fn smaps(&self, pid: u64) -> Vec<u8> {
        let Some(info) = info_for(pid) else {
            return Vec::new();
        };
        let (maps, _) = maps_for(info.slot);
        let mut out = Vec::new();
        for line in maps.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            out.extend_from_slice(line);
            out.push(b'\n');
            let Some(dash) = line.iter().position(|byte| *byte == b'-') else {
                continue;
            };
            let start = core::str::from_utf8(&line[..dash])
                .ok()
                .and_then(|text| u64::from_str_radix(text, 16).ok())
                .unwrap_or(0);
            let end_field = line[dash + 1..]
                .split(|byte| *byte == b' ')
                .next()
                .unwrap_or_default();
            let end = core::str::from_utf8(end_field)
                .ok()
                .and_then(|text| u64::from_str_radix(text, 16).ok())
                .unwrap_or(0);
            let size_kb = end.saturating_sub(start) / 1024;
            out.extend_from_slice(format!("Size:           {size_kb:8} kB\n").as_bytes());
            out.extend_from_slice(b"Rss:                   0 kB\nPss:                   0 kB\nShared_Clean:          0 kB\nShared_Dirty:          0 kB\nPrivate_Clean:         0 kB\nPrivate_Dirty:         0 kB\nAnonymous:             0 kB\n");
        }
        out
    }

    fn io(&self, _pid: u64) -> Vec<u8> {
        default_io_text()
    }

    fn sched(&self, pid: u64) -> Vec<u8> {
        let Some(process) = self.process(pid) else {
            return Vec::new();
        };
        let threads = self.thread_count(pid);
        let name = display_process_name(pid, &process);
        format!(
            "{name} ({}, #threads: {threads})\nse.exec_start : 0.000000\nse.sum_exec_runtime : {}.{:06}\nnr_switches : 0\n",
            process.pid,
            process.utime_ticks + process.stime_ticks,
            0,
        )
        .into_bytes()
    }

    fn thread_ids(&self, pid: u64) -> Vec<u64> {
        let snapshot = process::process_snapshot();
        let live = |candidate: u64| {
            snapshot.iter().flatten().any(|info| {
                info.pid == candidate && !matches!(info.state, TaskState::Zombie | TaskState::Dead)
            })
        };
        if snapshot.iter().all(Option::is_none) {
            return alloc::vec![pid];
        }
        let actual_tgid = proc_backend::thread_group_pairs()
            .iter()
            .find(|(tid, _)| *tid == pid)
            .map_or(pid, |(_, tgid)| *tgid);
        let mut ids = Vec::new();
        if live(actual_tgid) || actual_tgid == pid {
            ids.push(actual_tgid);
        }
        proc_backend::retain_thread_groups(live);
        for (tid, tgid) in proc_backend::thread_group_pairs() {
            if tgid == actual_tgid && !ids.contains(&tid) {
                ids.push(tid);
            }
        }
        if ids.is_empty() {
            ids.push(pid);
        }
        ids
    }

    fn comm(&self, pid: u64) -> Option<Vec<u8>> {
        proc_backend::task_comm(pid)
    }

    fn set_comm(&self, pid: u64, name: &[u8]) -> Option<kernel_core::KernelResult<()>> {
        if name.contains(&0) {
            return Some(Err(kernel_core::KernelError::InvalidArgument));
        }
        let len = name.len().min(uapi::TASK_COMM_MAX);
        Some(proc_backend::set_task_comm(pid, &name[..len]))
    }

    fn read_memory(
        &self,
        pid: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Option<kernel_core::KernelResult<usize>> {
        if pid != process::current_tgid() && pid != process::current_pid() {
            return Some(Err(kernel_core::KernelError::PermissionDenied));
        }
        if buf.is_empty() {
            return Some(Ok(0));
        }
        let Some(source) = crate::kernel_services::user_mem::user_slice(offset, buf.len()) else {
            return Some(Err(kernel_core::KernelError::Fault));
        };
        buf.copy_from_slice(source);
        Some(Ok(buf.len()))
    }
}
