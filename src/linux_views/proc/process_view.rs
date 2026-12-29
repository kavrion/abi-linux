//! Process snapshot conversion and auxiliary `/proc` helpers.

use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::task::TaskState;

use super::ProcProcess;
use crate::kernel_services::proc_backend;
use crate::kernel_services::process::{self, CapabilitySets, ProcessInfo};

const USER_HZ_TICK_NS: u64 = 10_000_000;

pub(super) fn maps_for(slot: usize) -> (Vec<u8>, u64) {
    let mut vm_size = 0u64;
    let maps = process::with_table(slot, |table| {
        let mut text = String::new();
        for vma in table.as_slice().iter().flatten() {
            vm_size = vm_size.saturating_add(vma.end.saturating_sub(vma.start));
            let path = match vma.kind {
                process::VmaKind::Anon => "[anon]",
                process::VmaKind::File => "[file]",
                process::VmaKind::Device => "[dev]",
            };
            let inode = vma.file.map_or(0, |(_, ino)| ino);
            let _ = core::fmt::Write::write_fmt(
                &mut text,
                format_args!(
                    "{:08x}-{:08x} {} {:08x} 00:00 {} {}\n",
                    vma.start,
                    vma.end,
                    permissions(vma.prot),
                    vma.file_offset,
                    inode,
                    path,
                ),
            );
        }
        text.into_bytes()
    })
    .unwrap_or_default();
    (maps, vm_size)
}

pub(super) fn permissions(prot: u8) -> String {
    let mut text = String::with_capacity(4);
    text.push(if prot & 1 != 0 { 'r' } else { '-' });
    text.push(if prot & 2 != 0 { 'w' } else { '-' });
    text.push(if prot & 4 != 0 { 'x' } else { '-' });
    text.push('p');
    text
}

pub(super) fn state_letter(state: TaskState) -> u8 {
    match state {
        TaskState::Running | TaskState::Runnable => b'R',
        TaskState::Blocked | TaskState::Sleeping => b'S',
        TaskState::Stopped => b'T',
        TaskState::Zombie => b'Z',
        TaskState::Dead => b'X',
    }
}

pub(super) fn default_io_text() -> Vec<u8> {
    b"rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n".to_vec()
}

/// Strip the logical root prefix from a stored executable path.
pub(super) fn visible_exe_path(path: &[u8], root: &str) -> Vec<u8> {
    if root == "/" {
        return path.to_vec();
    }
    let root = root.as_bytes();
    if path == root {
        return b"/".to_vec();
    }
    if let Some(rest) = path.strip_prefix(root)
        && rest.starts_with(b"/")
    {
        return rest.to_vec();
    }
    path.to_vec()
}

pub(super) fn info_for(pid: u64) -> Option<ProcessInfo> {
    process::process_info(pid).or_else(|| {
        let empty = process::process_snapshot().iter().all(Option::is_none);
        (pid == 1 && empty).then_some(ProcessInfo {
            slot: 0,
            pid,
            ppid: 0,
            pgid: pid,
            sid: pid,
            state: TaskState::Running,
        })
    })
}

pub(super) fn build_process(info: &ProcessInfo) -> ProcProcess {
    let (cmdline, exe) = match proc_backend::process_command(info.pid) {
        Some(command) => (command.argv, command.exe),
        None => (Vec::new(), Vec::new()),
    };
    let (maps, vm_size) = maps_for(info.slot);
    let credentials = process::credentials_of(info.pid);
    let caps = match &credentials {
        Ok(credentials) => credentials.caps,
        Err(_) if info.pid == 1 => CapabilitySets::root(),
        Err(_) => CapabilitySets::empty(),
    };
    let (uid, euid, suid, fsuid, gid, egid, sgid, fsgid) = match &credentials {
        Ok(credentials) => (
            credentials.uid,
            credentials.euid,
            credentials.suid,
            credentials.fsuid,
            credentials.gid,
            credentials.egid,
            credentials.sgid,
            credentials.fsgid,
        ),
        Err(_) => (0, 0, 0, 0, 0, 0, 0, 0),
    };
    let known = CapabilitySets::ALL_KNOWN;
    let (user_ns, system_ns) = process::cpu_time_ns(info.pid).unwrap_or((0, 0));
    let signal_status = process::signal_status_for_pid(info.pid).unwrap_or_default();
    ProcProcess {
        pid: info.pid,
        ppid: info.ppid,
        pgid: info.pgid,
        sid: info.sid,
        state: state_letter(info.state),
        cmdline,
        maps,
        exe,
        vm_size,
        rss_pages: None,
        start_ticks: 0,
        utime_ticks: user_ns / USER_HZ_TICK_NS,
        stime_ticks: system_ns / USER_HZ_TICK_NS,
        cap_inheritable: caps.inheritable & known,
        cap_permitted: caps.permitted & known,
        cap_effective: caps.effective & known,
        cap_bounding: caps.bounding & known,
        cap_ambient: caps.ambient & known,
        uid,
        euid,
        suid,
        fsuid,
        gid,
        egid,
        sgid,
        fsgid,
        signal_blocked: signal_status.blocked,
        signal_pending: signal_status.pending,
        signal_ignored: signal_status.ignored,
        signal_caught: signal_status.caught,
    }
}

/// Display name used by `/proc/<pid>/sched` and comm fallbacks.
pub(super) fn display_process_name(pid: u64, _process: &ProcProcess) -> String {
    if let Some(name) = proc_backend::task_comm(pid)
        && !name.is_empty()
    {
        return String::from_utf8_lossy(&name).into_owned();
    }
    if let Some(command) = proc_backend::process_command(pid) {
        if !command.argv.is_empty()
            && let Some(arg) = command
                .argv
                .split(|byte| *byte == 0)
                .find(|arg| !arg.is_empty())
        {
            let base = arg.rsplit(|byte| *byte == b'/').next().unwrap_or(arg);
            let text: String = base
                .iter()
                .filter(|byte| byte.is_ascii_graphic() && **byte != b'(' && **byte != b')')
                .take(super::super::uapi::TASK_COMM_MAX)
                .map(|byte| char::from(*byte))
                .collect();
            if !text.is_empty() {
                return text;
            }
        }
        if !command.exe.is_empty() {
            let exe = command.exe.as_slice();
            let base = exe.rsplit(|byte| *byte == b'/').next().unwrap_or(exe);
            let text: String = base
                .iter()
                .filter(|byte| byte.is_ascii_graphic() && **byte != b'(' && **byte != b')')
                .take(super::super::uapi::TASK_COMM_MAX)
                .map(|byte| char::from(*byte))
                .collect();
            if !text.is_empty() {
                return text;
            }
        }
    }
    String::from("kernel")
}
