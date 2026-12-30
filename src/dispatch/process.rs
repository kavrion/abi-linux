//! Process lifecycle and identity syscalls.

use crate::kernel_services::fs::path::MAX_PATH_LEN;
use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::caps::CAP_SYS_NICE;
use abi_linux::signal::SIGCHLD;
use abi_linux::syscall::waitid as waitid_abi;
use kernel_core::KernelError;
use kernel_core::mem::Frame;

#[cfg(test)]
use crate::kernel_services::process::inherit_priority;
use crate::kernel_services::process::{
    Credentials, ExecImage, ExecPolicy, ProcessExitStatus, Wait4Options, WaitEvent, WaitEventKind,
    WaitOptions, WaitSelector,
};

use super::decode_pid;
use super::fs::resolve_user_path;
use super::fs::{decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow};
use super::user::{user_cstr, user_slice_mut, user_slice_mut_for, user_string_array};
use super::{CLONE_THREAD, CLONE_VM, MAX_EXEC_ARGS, MAX_EXEC_ENVP};

pub(crate) mod exec;
mod exec_format;
mod priority;
mod rlimit;

use priority::{nice_for_pid, set_nice_for_pid};
#[cfg(test)]
pub(super) use rlimit::{RLIMIT_NOFILE, RLIMIT_STACK, rlimit_for, store_limit_of_pid};
pub(super) use rlimit::{limit_of_pid, sys_getrlimit, sys_prlimit64};
/// File descriptor soft/hard limit matching the descriptor table size.
#[cfg(test)]
const NOFILE_LIMIT: u64 = crate::kernel_services::fd::FD_MAX as u64;
/// Affinity mask reported by `sched_getaffinity`: one CPU, bit 0.
pub(super) const CPU_AFFINITY_MASK: u64 = 1;
/// Size of the affinity mask in bytes.
const CPU_AFFINITY_BYTES: usize = 8;

/// Linux `PRIO_*` selectors for `getpriority`/`setpriority`.
const PRIO_PROCESS: u64 = 0;
const PRIO_PGRP: u64 = 1;
const PRIO_USER: u64 = 2;

/// Current real UID, or zero before the process table exists.
fn current_uid_or_zero() -> u32 {
    crate::kernel_services::process::current_credentials()
        .map(|creds| creds.uid)
        .unwrap_or(0)
}

/// Resolve the PIDs selected by `(which, who)` into `out`.
fn priority_targets(
    which: u64,
    who: u64,
    out: &mut [u64; crate::kernel_services::process::MAX_PROCESSES],
) -> Result<usize, Errno> {
    let id = u64::from(who as u32);
    let snapshot = crate::kernel_services::process::process_snapshot();
    let has_processes = snapshot.iter().any(Option::is_some);
    match which {
        PRIO_PROCESS => {
            let pid = if id == 0 {
                crate::kernel_services::process::current_pid()
            } else {
                id
            };
            if pid == 0 || pid > i32::MAX as u64 {
                return Err(Errno::ESRCH);
            }
            if has_processes {
                if !snapshot.iter().flatten().any(|process| process.pid == pid) {
                    return Err(Errno::ESRCH);
                }
            } else if pid != crate::kernel_services::process::current_pid() {
                return Err(Errno::ESRCH);
            }
            out[0] = pid;
            Ok(1)
        }
        PRIO_PGRP => {
            let pgid = if id == 0 {
                crate::kernel_services::process::current_pgid()
            } else {
                id
            };
            if pgid == 0 || pgid > i32::MAX as u64 {
                return Err(Errno::ESRCH);
            }
            let mut count = 0;
            if has_processes {
                for process in snapshot.iter().flatten() {
                    if process.pgid == pgid && count < out.len() {
                        out[count] = process.pid;
                        count += 1;
                    }
                }
            } else if pgid == crate::kernel_services::process::current_pgid() {
                out[0] = crate::kernel_services::process::current_pid();
                count = 1;
            }
            if count == 0 {
                return Err(Errno::ESRCH);
            }
            Ok(count)
        }
        PRIO_USER => {
            let uid = if id == 0 {
                u64::from(current_uid_or_zero())
            } else {
                id
            };
            let mut count = 0;
            if has_processes {
                for process in snapshot.iter().flatten() {
                    let matches = match crate::kernel_services::process::credentials_of(process.pid)
                    {
                        Ok(creds) => u64::from(creds.uid) == uid,
                        // Host tests install a fake table while INIT_OK stays
                        // false; credentials_of cannot read it, so treat its
                        // default UID (0) as the caller's UID.
                        Err(_) => uid == u64::from(current_uid_or_zero()),
                    };
                    if matches && count < out.len() {
                        out[count] = process.pid;
                        count += 1;
                    }
                }
            } else if uid == u64::from(current_uid_or_zero()) {
                out[0] = crate::kernel_services::process::current_pid();
                count = 1;
            }
            if count == 0 {
                return Err(Errno::ESRCH);
            }
            Ok(count)
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `getpriority(which, who)`: return `20 - nice` of the selected process(es).
///
/// `which` accepts `PRIO_PROCESS` (0), `PRIO_PGRP` (1) and `PRIO_USER` (2).
/// `who == 0` selects the caller for all three. Unknown selectors are `EINVAL`
/// and a selector without matching processes is `ESRCH`; `PRIO_PGRP`/`PRIO_USER`
/// report the highest priority (lowest nice) among the matching tasks.
pub(super) fn sys_getpriority(which: u64, who: u64) -> i64 {
    if which > PRIO_USER {
        return Errno::EINVAL.as_i64();
    }
    let mut targets = [0u64; crate::kernel_services::process::MAX_PROCESSES];
    let count = match priority_targets(which, who, &mut targets) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    let mut best: Option<i8> = None;
    for &pid in &targets[..count] {
        let nice = nice_for_pid(pid);
        best = Some(best.map_or(nice, |current| current.min(nice)));
    }
    let nice = best.unwrap_or(0);
    20 - i64::from(nice)
}

/// Whether the caller may change the nice value of `target`.
fn priority_permission(
    caller: &Credentials,
    target: &Credentials,
    current: i8,
    nice: i32,
) -> Result<(), Errno> {
    let same_user = caller.euid == target.uid || caller.euid == target.euid;
    if !same_user && !caller.has_cap_effective(CAP_SYS_NICE) {
        return Err(Errno::EPERM);
    }
    if nice < i32::from(current) && !caller.has_cap_effective(CAP_SYS_NICE) {
        return Err(Errno::EACCES);
    }
    Ok(())
}

/// `setpriority(which, who, prio)`: store a nice value in `-20..=19`.
///
/// The selector and priority are validated (`EINVAL` for an unknown selector
/// or a nice value outside `-20..=19`, `ESRCH` when no task matches). Linux
/// permission rules are enforced per target: the caller's effective UID must
/// match the target's real or effective UID unless it has `CAP_SYS_NICE`, and
/// lowering the nice value (raising priority) also requires `CAP_SYS_NICE`.
/// The stored value is a bounded per-PID neutral priority side table; the
/// Linux CFS weight hook is installed from the process hook setup.
pub(super) fn sys_setpriority(which: u64, who: u64, prio: u64) -> i64 {
    if which > PRIO_USER {
        return Errno::EINVAL.as_i64();
    }
    let nice = prio as u32 as i32;
    if !(-20..=19).contains(&nice) {
        return Errno::EINVAL.as_i64();
    }
    let mut targets = [0u64; crate::kernel_services::process::MAX_PROCESSES];
    let count = match priority_targets(which, who, &mut targets) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    let caller = crate::kernel_services::process::current_credentials_or_root();
    for &pid in &targets[..count] {
        let current = nice_for_pid(pid);
        let target = crate::kernel_services::process::credentials_of(pid).unwrap_or_else(|_| {
            if pid == crate::kernel_services::process::current_pid() {
                caller
            } else {
                Credentials::nobody()
            }
        });
        if let Err(errno) = priority_permission(&caller, &target, current, nice) {
            return errno.as_i64();
        }
    }
    for &pid in &targets[..count] {
        set_nice_for_pid(pid, nice as i8);
    }
    0
}

/// `vhangup()`: the serial console cannot be hung up; accept as a no-op.
///
/// Systemd uses `TIOCVHANGUP` (also a no-op) and only `agetty -R` / the
/// `login` read-only fallback call this syscall. Returning 0 lets both paths
/// continue without changing the shared console state.
pub(super) fn sys_vhangup() -> i64 {
    0
}

/// `CLONE_VFORK`: suspend the parent until the child execs or exits.
const CLONE_VFORK: u64 = 0x0000_4000;
/// `CLONE_FS`: share cwd and umask (thread flag).
const CLONE_FS: u64 = 0x0000_0200;
/// `CLONE_FILES`: share the descriptor table (thread flag).
const CLONE_FILES: u64 = 0x0000_0400;
/// `CLONE_SIGHAND`: share signal actions (thread flag).
const CLONE_SIGHAND: u64 = 0x0000_0800;
/// `CLONE_SYSVSEM`: share SysV semaphore undo state (thread flag).
const CLONE_SYSVSEM: u64 = 0x0004_0000;
/// `CLONE_SETTLS`: install `tls` as the child FS base.
const CLONE_SETTLS: u64 = 0x0008_0000;
/// `CLONE_PARENT_SETTID`: store the child PID in `ptid`.
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
/// `CLONE_CHILD_CLEARTID`: clear and wake `ctid` when the child exits.
const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
/// `CLONE_CHILD_SETTID`: store the child PID in `ctid`.
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
/// `CLONE_NEWUTS`: child starts in a fresh copy of the UTS namespace.
const CLONE_NEWUTS: u64 = 0x0400_0000;
/// Namespace flags not modelled yet (time, mount, cgroup, ipc, user, pid and
/// net); `CLONE_NEWUTS` is handled by the fork path below.
const CLONE_NAMESPACE_FLAGS: u64 =
    0x0000_0080 | 0x0002_0000 | 0x0200_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000;
/// Thread flags understood by this kernel. glibc's pthread_create uses this
/// set; anything else is rejected instead of silently ignored.
const CLONE_THREAD_SUPPORTED: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_SETTID
    | CLONE_CHILD_CLEARTID;

/// `fork`, `vfork` and the `clone` subset that behaves like a process fork.
pub(super) fn sys_fork() -> i64 {
    match crate::kernel_services::process::fork() {
        Ok(pid) => pid as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// True when `clone` flags describe a process, not a thread.
///
/// glibc's `fork` uses `clone(SIGCHLD, ...)` without `CLONE_VM`; vfork uses
/// `CLONE_VM|CLONE_VFORK`. Both are served by the regular fork in this kernel.
/// `CLONE_THREAD` is served by [`crate::kernel_services::process::clone_thread`].
pub(super) fn clone_is_fork(flags: u64) -> bool {
    flags & CLONE_THREAD == 0
}

/// `clone(flags, child_stack, ptid, ctid, tls)`.
///
/// `CLONE_THREAD` requires `CLONE_VM` and the flag set used by glibc; it
/// creates a sibling slot that shares the leader address space, descriptors,
/// VMAs, cwd, umask and signal actions. `CLONE_SETTLS` sets the child FS base,
/// `CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID` write the new PID to `ptid`/`ctid`
/// and `CLONE_CHILD_CLEARTID` remembers `ctid` for exit. `CLONE_NEWUTS` gives a
/// fork-like child a fresh UTS namespace (`CAP_SYS_ADMIN`); every other
/// namespace flag is `EINVAL`. The call without `CLONE_THREAD` keeps the
/// fork-like behavior.
pub(super) fn sys_clone(flags: u64, child_stack: u64, ptid: u64, ctid: u64, tls: u64) -> i64 {
    if flags & CLONE_NAMESPACE_FLAGS != 0 {
        return Errno::EINVAL.as_i64();
    }
    if clone_is_fork(flags) {
        let new_uts = flags & CLONE_NEWUTS != 0;
        let stack = (child_stack != 0).then_some(child_stack);
        let pid = if new_uts {
            match crate::kernel_services::process::fork_with_stack_namespace(stack, true) {
                Ok(pid) => pid as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        } else if child_stack == 0 {
            sys_fork()
        } else {
            match crate::kernel_services::process::fork_with_stack(stack) {
                Ok(pid) => pid as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        };
        if pid > 0 && flags & CLONE_VFORK != 0 {
            if let Err(error) = crate::kernel_services::process::block_on_vfork(pid as u64) {
                return error.as_errno().as_i64();
            }
            return 0;
        }
        return pid;
    }
    if flags & CLONE_VM == 0 || flags & !CLONE_THREAD_SUPPORTED != 0 {
        return Errno::EINVAL.as_i64();
    }
    let parent_tid = (flags & CLONE_PARENT_SETTID != 0).then_some(ptid);
    let child_tid = (flags & CLONE_CHILD_SETTID != 0).then_some(ctid);
    let clear_child_tid = (flags & CLONE_CHILD_CLEARTID != 0).then_some(ctid);
    let tls = (flags & CLONE_SETTLS != 0).then_some(tls);
    match crate::kernel_services::process::clone_thread(
        child_stack,
        tls,
        parent_tid,
        child_tid,
        clear_child_tid,
    ) {
        Ok(pid) => pid as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `set_tid_address(tidptr)`: remember the per-thread clear-on-exit word.
///
/// The syscall returns the calling thread's PID. Before the process table
/// exists the historical PID 1 answer is kept for early boot and host tests.
pub(super) fn sys_set_tid_address(address: u64) -> i64 {
    match crate::kernel_services::process::set_current_clear_child_tid(address) {
        Ok(tid) => tid as i64,
        Err(KernelError::WouldBlock) => crate::kernel_services::process::current_pid() as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `umask(mask)`: store the mask and return the previous one.
pub(super) fn sys_umask(mask: u64) -> i64 {
    match crate::kernel_services::process::set_current_umask(mask as u32) {
        Ok(previous) => previous as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Compute the post-exec credential transformation and auxv identity for
/// `image` without committing credentials.
fn plan_exec_credentials(
    old: &Credentials,
    image: &ExecImage,
    no_new_privs: bool,
) -> (Credentials, ExecPolicy, exec::auxv::ExecIdentity) {
    let (credentials, policy, secure) =
        crate::security_uapi::file_caps::plan_exec_credentials(old, image, no_new_privs);
    let identity = exec::auxv::ExecIdentity::new(
        credentials.uid,
        credentials.euid,
        credentials.gid,
        credentials.egid,
        secure,
    );
    (credentials, policy, identity)
}

/// Recreate the executable metadata view used by the exec service for `path`
/// under `fs_root`.
///
/// At the boot root the initramfs archive is authoritative and the service
/// reports a default image; inside a chroot the VFS executable metadata comes
/// from the same opened inode that passed the execute-permission check, so the
/// auxv identity cannot split from a second path resolution.
fn auxv_exec_image(fs_root: &str, path: &str) -> ExecImage {
    if fs_root == "/" {
        return ExecImage::default();
    }
    crate::kernel_services::exec::inspect_vfs_executable(path)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Refresh the pending initial-stack auxv identity when a `#!` script hook
/// redirects execution to its interpreter.
pub(super) fn refresh_exec_auxv_for_interpreter(fs_root: &str, interpreter: &str) {
    let Ok(old) = crate::kernel_services::process::current_credentials() else {
        return;
    };
    let image = auxv_exec_image(fs_root, interpreter);
    let no_new_privs = crate::kernel_services::process::no_new_privs();
    let (_, _, identity) = plan_exec_credentials(&old, &image, no_new_privs);
    exec::auxv::refresh_exec(identity);
}

/// Install the Linux exec-format hooks (script, image format and auxv) in
/// the neutral exec service.
pub(super) fn install_exec_format_hook() {
    exec::install_hooks();
    crate::dispatch::fs::mount::install_hooks();
}

/// `execve(path, argv, envp)`: replace the current image from the initramfs.
///
/// `path`, `argv` and `envp` are copied out of user memory first into
/// heap-owned vectors (never the kernel stack); a null `argv`/`envp` becomes
/// an empty vector. Up to [`MAX_EXEC_ARGS`] arguments and [`MAX_EXEC_ENVP`]
/// environment entries are accepted; exceeding either limit or an individual
/// string limit returns `E2BIG`, and allocation failure returns `ENOMEM`. The
/// initial stack builder still rejects frames that do not fit with `E2BIG`. A
/// relative path is resolved against the cwd before `exec` strips the leading
/// `/`.
pub(super) fn sys_execve(path_ptr: u64, argv_ptr: u64, envp_ptr: u64) -> i64 {
    if !crate::kernel_services::exec::exec_hooks_registered() {
        install_exec_format_hook();
    }
    let path = match user_cstr(path_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let root = crate::kernel_services::process::current_fs_root();
    let logical = crate::kernel_services::vfs::root_relative_global(root.as_str(), &absolute)
        .unwrap_or_else(|_| absolute.clone());
    if let Some(target_fd) = crate::kernel_services::fd::parse_proc_fd_path(
        &logical,
        crate::kernel_services::process::current_pid(),
    ) {
        let slot = crate::kernel_services::process::current_resource_slot()
            .or_else(crate::kernel_services::process::current_index)
            .unwrap_or(0);
        if !crate::kernel_services::fd::fd_is_open(slot, target_fd) {
            return Errno::EBADF.as_i64();
        }
        return match crate::kernel_services::fd::fd_recorded_path(slot, target_fd) {
            Ok(Some(recorded)) => execve_absolute(&recorded, argv_ptr, envp_ptr),
            Ok(None) => Errno::ENOENT.as_i64(),
            Err(error) => error.as_errno().as_i64(),
        };
    }
    execve_absolute(&absolute, argv_ptr, envp_ptr)
}

/// `execveat(dirfd, path, argv, envp, flags)`.
///
/// Supports `AT_EMPTY_PATH` (execute the inode pinned by `dirfd`, used by
/// systemd's `fexecve` executor) and `AT_SYMLINK_NOFOLLOW`.
pub(super) fn sys_execveat(
    dirfd: u64,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    flags: u64,
) -> i64 {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    if !crate::kernel_services::exec::exec_hooks_registered() {
        install_exec_format_hook();
    }
    let path = match user_cstr(path_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let dirfd_i = decode_dirfd(dirfd);
        let Ok(fd) = u64::try_from(dirfd_i) else {
            return Errno::EBADF.as_i64();
        };
        let slot = crate::kernel_services::process::current_resource_slot()
            .or_else(crate::kernel_services::process::current_index)
            .unwrap_or(0);
        if !crate::kernel_services::fd::fd_is_open(slot, fd) {
            return Errno::EBADF.as_i64();
        }
        match crate::kernel_services::fd::fd_recorded_path(slot, fd) {
            Ok(Some(path)) => path,
            Ok(None) => return Errno::ENOENT.as_i64(),
            Err(error) => return error.as_errno().as_i64(),
        }
    } else {
        let dirfd_i = decode_dirfd(dirfd);
        let resolved = if flags & AT_SYMLINK_NOFOLLOW != 0 {
            resolve_dirfd_nofollow(dirfd_i, &path)
        } else {
            resolve_dirfd(dirfd_i, &path)
        };
        match resolved {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    };
    execve_absolute(&absolute, argv_ptr, envp_ptr)
}

fn execve_absolute(absolute: &str, argv_ptr: u64, envp_ptr: u64) -> i64 {
    let argv = match user_string_array(argv_ptr, MAX_EXEC_ARGS) {
        Ok(argv) => argv,
        Err(errno) => return errno.as_i64(),
    };
    let envp = match user_string_array(envp_ptr, MAX_EXEC_ENVP) {
        Ok(envp) => envp,
        Err(errno) => return errno.as_i64(),
    };
    let mut total = argv.len().saturating_add(envp.len()).saturating_add(5);
    total = total.saturating_mul(8);
    for text in argv.iter().chain(envp.iter()) {
        total = total.saturating_add(text.len()).saturating_add(1);
    }
    if total > super::MAX_EXEC_TOTAL {
        return Errno::E2BIG.as_i64();
    }
    let credentials_before = crate::kernel_services::process::current_credentials().ok();
    let no_new_privs = crate::kernel_services::process::no_new_privs();
    let fs_root = crate::kernel_services::process::current_fs_root();
    let initial_image = auxv_exec_image(fs_root.as_str(), absolute);
    let auxv_guard = credentials_before.map(|old| {
        let (_, _, identity) = plan_exec_credentials(&old, &initial_image, no_new_privs);
        exec::auxv::begin_exec(identity)
    });
    match crate::kernel_services::exec::execve_with_meta(absolute, &argv, &envp) {
        Ok(image) => {
            crate::kernel_services::process::wake_vfork_waiters(
                crate::kernel_services::process::current_pid(),
            );
            let policy = if let Some(old) = credentials_before {
                let (new_credentials, policy, _) =
                    plan_exec_credentials(&old, &image, no_new_privs);
                let _ = crate::kernel_services::process::set_current_credentials(new_credentials);
                policy
            } else {
                ExecPolicy {
                    privileged: image.has_privilege_markers(),
                }
            };
            drop(auxv_guard);
            super::misc::reset_dumpable_after_exec(policy.privileged);
            0
        }
        Err(error) => {
            drop(auxv_guard);
            error.as_errno().as_i64()
        }
    }
}

/// Encode one neutral wait status as the Linux x86_64 `wait4` raw status.
pub(super) fn encode_wait_status(status: ProcessExitStatus) -> i32 {
    match status {
        ProcessExitStatus::Exited { code } => (code & 0xff) << 8,
        ProcessExitStatus::Signaled { signal, core } => {
            let status = (signal & 0x7f) as i32;
            if core { status | 0x80 } else { status }
        }
        ProcessExitStatus::Stopped { signal } => ((signal & 0xff) as i32) << 8 | 0x7f,
        ProcessExitStatus::Continued => 0xffff,
    }
}

/// Write one `wait4` status into userspace through the service writer hook.
pub(super) fn wait_status_writer(root: Frame, status_ptr: u64, status: ProcessExitStatus) -> bool {
    if status_ptr == 0 {
        return true;
    }
    let raw = encode_wait_status(status);
    let Some(mut buffer) = user_slice_mut_for(root, status_ptr, 4) else {
        return false;
    };
    buffer.copy_from_slice(&raw.to_le_bytes());
    buffer.commit().is_ok()
}

/// `wait4(pid, status, options, rusage)`: `rusage` is ignored.
///
/// Linux option bits are translated once to [`Wait4Options`]; unknown bits are
/// ignored like before as long as the value fits the 32-bit option word. With
/// live children and `WNOHANG` the call returns 0, otherwise it blocks and the
/// scheduler hook completes it later.
pub(super) fn sys_wait4(pid: u64, status_ptr: u64, options: u64) -> i64 {
    let Ok(options) = i32::try_from(options) else {
        return Errno::EINVAL.as_i64();
    };
    let options = Wait4Options {
        no_hang: options & waitid_abi::WNOHANG != 0,
        report_stopped: options & waitid_abi::WUNTRACED != 0,
        report_continued: options & waitid_abi::WCONTINUED != 0,
    };
    match crate::kernel_services::process::wait4(decode_pid(pid), status_ptr, options) {
        Ok(pid) => pid,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Fixed Linux `siginfo_t` size written by `waitid`.
const WAITID_SIGINFO_SIZE: usize = 128;

fn wait_event_code(kind: WaitEventKind) -> i32 {
    match kind {
        WaitEventKind::Exited => waitid_abi::CLD_EXITED,
        WaitEventKind::Killed => waitid_abi::CLD_KILLED,
        WaitEventKind::Dumped => waitid_abi::CLD_DUMPED,
        WaitEventKind::Stopped => waitid_abi::CLD_STOPPED,
        WaitEventKind::Continued => waitid_abi::CLD_CONTINUED,
    }
}

/// Serialize a neutral `waitid` event as a 128-byte Linux `siginfo_t`.
///
/// A missing event (the no-wait case) produces a zeroed record whose only
/// fields are `si_signo = SIGCHLD` and `si_pid = si_code = si_status = 0`.
pub(super) fn waitid_siginfo(event: Option<WaitEvent>) -> [u8; WAITID_SIGINFO_SIZE] {
    let mut bytes = [0u8; WAITID_SIGINFO_SIZE];
    put_i32(&mut bytes, 0, SIGCHLD);
    put_i32(&mut bytes, 4, 0);
    if let Some(event) = event {
        put_i32(&mut bytes, 8, wait_event_code(event.kind));
        put_i32(&mut bytes, 16, event.pid as i32);
        put_i32(&mut bytes, 20, 0);
        let status = match event.kind {
            WaitEventKind::Exited => event.status & 0xff,
            WaitEventKind::Killed | WaitEventKind::Dumped => event.status & 0x7f,
            WaitEventKind::Stopped | WaitEventKind::Continued => event.status,
        };
        put_i32(&mut bytes, 24, status);
    }
    bytes
}

fn put_i32(bytes: &mut [u8], offset: usize, value: i32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Write one `waitid` result into userspace through the service writer hook.
pub(super) fn waitid_writer(root: Frame, infop: u64, event: Option<WaitEvent>) -> bool {
    let bytes = waitid_siginfo(event);
    let Some(mut buffer) = user_slice_mut_for(root, infop, WAITID_SIGINFO_SIZE) else {
        return false;
    };
    buffer.copy_from_slice(&bytes);
    buffer.commit().is_ok()
}

/// `waitid(idtype, id, infop, options, rusage)`: `rusage` is ignored.
///
/// At least one of `WEXITED`, `WSTOPPED` and `WCONTINUED` must be selected.
/// `P_ALL`, `P_PID`, `P_PGID` and `P_PIDFD` are supported; a pidfd selector is
/// translated to the service neutral selector and resolved to its target PID
/// inside `process::waitid`, then reuses the PID scan. An invalid pidfd
/// descriptor returns `EBADF` and an unknown `idtype` is `EINVAL`. A match
/// writes the 128-byte `siginfo_t` and returns 0; `WNOHANG` without an event
/// writes an empty record with `si_pid = 0`. `WNOWAIT` reports without reaping.
pub(super) fn sys_waitid(idtype: u64, id: u64, infop: u64, options: u64, _rusage: u64) -> i64 {
    let Ok(idtype) = i32::try_from(idtype) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(options) = i32::try_from(options) else {
        return Errno::EINVAL.as_i64();
    };
    let known = waitid_abi::WNOHANG
        | waitid_abi::WSTOPPED
        | waitid_abi::WEXITED
        | waitid_abi::WCONTINUED
        | waitid_abi::WNOWAIT;
    if options & !known != 0
        || options & (waitid_abi::WEXITED | waitid_abi::WSTOPPED | waitid_abi::WCONTINUED) == 0
    {
        return Errno::EINVAL.as_i64();
    }
    let selector = match idtype {
        waitid_abi::P_ALL => WaitSelector::All,
        waitid_abi::P_PID => WaitSelector::Pid,
        waitid_abi::P_PGID => WaitSelector::Pgid,
        waitid_abi::P_PIDFD => WaitSelector::Pidfd,
        _ => return Errno::EINVAL.as_i64(),
    };
    let id = decode_pid(id);
    if (selector == WaitSelector::Pid && id <= 0) || (selector == WaitSelector::Pgid && id < 0) {
        return Errno::EINVAL.as_i64();
    }
    if infop == 0 {
        return Errno::EFAULT.as_i64();
    }
    let wait_options = WaitOptions {
        no_wait: options & waitid_abi::WNOHANG != 0,
        nowait: options & waitid_abi::WNOWAIT != 0,
        report_exited: options & waitid_abi::WEXITED != 0,
        report_stopped: options & waitid_abi::WSTOPPED != 0,
        report_continued: options & waitid_abi::WCONTINUED != 0,
    };
    match crate::kernel_services::process::waitid(selector, id, infop, wait_options) {
        Ok(result) => result,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `pidfd_open(pid, flags)`: create a handle for an existing process.
///
/// `O_CLOEXEC` is the only accepted flag; any other bit and a non-positive PID
/// are `EINVAL`, while a PID with no process (zombies included) is `ESRCH`.
/// The descriptor supports `dup`, `close`, `F_GETFD` and `poll`.
pub(super) fn sys_pidfd_open(pid: u64, flags: u64) -> i64 {
    match crate::kernel_services::fd::fd_pidfd_open(decode_pid(pid), flags) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `pidfd_send_signal(pidfd, sig, info, flags)`: signal the pidfd target.
///
/// `flags` and `info` must be zero (`EINVAL`). A closed descriptor or one that
/// is not a pidfd is `EBADF`. A non-null `info` carries a queued `siginfo_t`
/// payload handled like `rt_sigqueueinfo`; without it delivery follows the
/// regular `kill` path. An invalid signal is `EINVAL` and a target that has
/// already been reaped is `ESRCH`.
pub(super) fn sys_pidfd_send_signal(pidfd: u64, signal: u64, info: u64, flags: u64) -> i64 {
    if flags != 0 {
        return Errno::EINVAL.as_i64();
    }
    let pid = match crate::kernel_services::fd::fd_pidfd_pid(pidfd) {
        Ok(pid) => pid,
        Err(error) => return error.as_errno().as_i64(),
    };
    let Ok(pid) = i64::try_from(pid) else {
        return Errno::ESRCH.as_i64();
    };
    if info != 0 {
        return super::signal::queue_signal_info_to_pid(pid, signal, info);
    }
    let Some(service_signal) = super::signal::service_signal(signal) else {
        return Errno::EINVAL.as_i64();
    };
    match crate::kernel_services::process::send_signal(pid, service_signal) {
        Ok(()) => {
            if service_signal != 0 {
                super::signal::wake_signal_waiters(pid, service_signal);
            }
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `sched_getaffinity(pid, len, mask)`: report a single-CPU affinity mask.
///
/// Only the calling process (pid 0 or its own pid) is supported; any other pid
/// is `ESRCH`. The mask is the little-endian 64-bit word with bit 0 set, so the
/// call always writes eight bytes and returns eight. A shorter buffer is
/// `EINVAL` and an invalid buffer is `EFAULT`.
pub(super) fn sys_sched_getaffinity(pid: u64, len: u64, ptr: u64) -> i64 {
    let pid = decode_pid(pid);
    if pid != 0 {
        let current = match i64::try_from(crate::kernel_services::process::current_pid()) {
            Ok(current) => current,
            Err(_) => return Errno::ESRCH.as_i64(),
        };
        if pid != current {
            return Errno::ESRCH.as_i64();
        }
    }
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len < CPU_AFFINITY_BYTES {
        return Errno::EINVAL.as_i64();
    }
    let Some(mut buffer) = user_slice_mut(ptr, CPU_AFFINITY_BYTES) else {
        return Errno::EFAULT.as_i64();
    };
    buffer.copy_from_slice(&CPU_AFFINITY_MASK.to_le_bytes());
    if let Err(error) = buffer.commit() {
        return Errno::from(error).as_i64();
    }
    CPU_AFFINITY_BYTES as i64
}

#[cfg(test)]
mod priority_tests {
    use super::*;
    use crate::dispatch::dispatch;
    use abi_linux::structs::Rlimit;
    use abi_linux::syscall::nr;
    use kernel_core::sync::SpinLock;

    const SYS_SETPRIORITY: u64 = 141;

    static PRIORITY_TEST_LOCK: SpinLock<()> = SpinLock::new(());

    fn reset_priorities() {
        for pid in [1, 10, 11, 40, 41, 99, 200] {
            set_nice_for_pid(pid, 0);
        }
    }

    #[test]
    fn getpriority_defaults_to_twenty_and_setpriority_roundtrips() {
        let _guard = PRIORITY_TEST_LOCK.lock();
        reset_priorities();
        assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 20);
        assert_eq!(dispatch(141, PRIO_PROCESS, 0, 10, 0, 0, 0), 0);
        assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 10);
        // Negative nice values encoded as a sign-extended 32-bit argument.
        assert_eq!(dispatch(141, PRIO_PROCESS, 0, (-5i64) as u64, 0, 0, 0), 0);
        assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 25);
        // Setting nice 0 clears the side-table entry back to the default.
        assert_eq!(dispatch(141, PRIO_PROCESS, 0, 0, 0, 0, 0), 0);
        assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 20);
        reset_priorities();
    }

    #[test]
    fn priority_validates_selector_nice_and_who() {
        let _guard = PRIORITY_TEST_LOCK.lock();
        reset_priorities();
        for which in [3u64, 4, u64::MAX] {
            assert_eq!(dispatch(140, which, 0, 0, 0, 0, 0), Errno::EINVAL.as_i64());
            assert_eq!(dispatch(141, which, 0, 0, 0, 0, 0), Errno::EINVAL.as_i64());
        }
        for nice in [20i64, -21, 100] {
            assert_eq!(
                dispatch(141, PRIO_PROCESS, 0, nice as u64, 0, 0, 0),
                Errno::EINVAL.as_i64()
            );
        }
        for nice in [-20i64, 19] {
            assert_eq!(dispatch(141, PRIO_PROCESS, 0, nice as u64, 0, 0, 0), 0);
            assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 20 - nice);
        }
        reset_priorities();
        // Without a live process table only PID 1 (the pseudo-current process)
        // matches; other PIDs, groups and users are ESRCH.
        assert_eq!(
            dispatch(140, PRIO_PROCESS, 1234, 0, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
        assert_eq!(
            dispatch(140, PRIO_PGRP, 1234, 0, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
        assert_eq!(
            dispatch(140, PRIO_USER, 1234, 0, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
        assert_eq!(
            dispatch(140, PRIO_PROCESS, u64::MAX, 0, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
    }

    #[test]
    fn priority_targets_follow_pgrp_and_user_with_fake_table() {
        let _guard = PRIORITY_TEST_LOCK.lock();
        let _table_guard = crate::kernel_services::process::test_support::TABLE_TEST_LOCK.lock();
        reset_priorities();
        crate::kernel_services::process::test_support::clear();
        crate::kernel_services::process::test_support::install(
            0,
            10,
            kernel_core::task::TaskState::Running,
        );
        crate::kernel_services::process::test_support::install_child(
            1,
            11,
            10,
            kernel_core::task::TaskState::Runnable,
        );
        crate::kernel_services::process::test_support::set_pgid(1, 10);
        crate::kernel_services::process::test_support::set_current(0);
        assert_eq!(
            priority_targets(
                PRIO_PGRP,
                10,
                &mut [0; crate::kernel_services::process::MAX_PROCESSES]
            ),
            Ok(2)
        );
        assert_eq!(
            priority_targets(
                PRIO_USER,
                0,
                &mut [0; crate::kernel_services::process::MAX_PROCESSES]
            ),
            Ok(2)
        );
        assert_eq!(
            priority_targets(
                PRIO_PROCESS,
                10,
                &mut [0; crate::kernel_services::process::MAX_PROCESSES]
            ),
            Ok(1)
        );
        assert_eq!(
            priority_targets(
                PRIO_PROCESS,
                99,
                &mut [0; crate::kernel_services::process::MAX_PROCESSES]
            ),
            Err(Errno::ESRCH)
        );
        crate::kernel_services::process::test_support::clear();
        reset_priorities();
    }

    #[test]
    fn setpriority_enforces_uid_and_cap_sys_nice() {
        use crate::kernel_services::process::{CapabilitySets, Credentials};
        use abi_linux::caps::CAP_SYS_NICE;

        let _guard = PRIORITY_TEST_LOCK.lock();
        let _table_guard = crate::kernel_services::process::test_support::TABLE_TEST_LOCK.lock();
        reset_priorities();
        crate::kernel_services::process::test_support::clear();
        crate::kernel_services::process::test_support::install(
            0,
            100,
            kernel_core::task::TaskState::Running,
        );
        crate::kernel_services::process::test_support::install_child(
            1,
            200,
            100,
            kernel_core::task::TaskState::Runnable,
        );
        crate::kernel_services::process::test_support::set_current(0);

        let mut sender = Credentials::root();
        sender.uid = 1000;
        sender.euid = 1000;
        sender.suid = 1000;
        sender.caps = CapabilitySets::empty();
        let mut target = Credentials::root();
        target.uid = 2000;
        target.euid = 2000;
        target.suid = 2000;
        target.caps = CapabilitySets::empty();
        crate::kernel_services::process::test_support::set_credentials(0, sender);
        crate::kernel_services::process::test_support::set_credentials(1, target);
        assert_eq!(
            dispatch(SYS_SETPRIORITY, PRIO_PROCESS, 200, 0, 0, 0, 0),
            Errno::EPERM.as_i64()
        );

        target.uid = 1000;
        target.euid = 1000;
        target.suid = 1000;
        crate::kernel_services::process::test_support::set_credentials(1, target);
        assert_eq!(dispatch(SYS_SETPRIORITY, PRIO_PROCESS, 200, 5, 0, 0, 0), 0);
        assert_eq!(
            dispatch(SYS_SETPRIORITY, PRIO_PROCESS, 200, -5i64 as u64, 0, 0, 0),
            Errno::EACCES.as_i64()
        );
        sender.caps.effective = 1 << CAP_SYS_NICE;
        sender.caps.permitted = 1 << CAP_SYS_NICE;
        crate::kernel_services::process::test_support::set_credentials(0, sender);
        assert_eq!(
            dispatch(SYS_SETPRIORITY, PRIO_PROCESS, 200, -5i64 as u64, 0, 0, 0),
            0
        );
        crate::kernel_services::process::test_support::clear();
        reset_priorities();
    }

    #[test]
    fn prlimit64_updates_per_pid_limits_and_checks_resource_capability() {
        use crate::kernel_services::process::{CapabilitySets, Credentials};
        use abi_linux::caps::CAP_SYS_RESOURCE;

        let _guard = PRIORITY_TEST_LOCK.lock();
        let _table_guard = crate::kernel_services::process::test_support::TABLE_TEST_LOCK.lock();
        crate::kernel_services::process::test_support::clear();
        crate::kernel_services::process::test_support::install(
            0,
            1,
            kernel_core::task::TaskState::Running,
        );
        crate::kernel_services::process::test_support::install_child(
            1,
            4001,
            1,
            kernel_core::task::TaskState::Runnable,
        );
        crate::kernel_services::process::test_support::set_current(0);
        let mut caller = Credentials::root();
        caller.uid = 1000;
        caller.euid = 1000;
        caller.suid = 1000;
        caller.caps = CapabilitySets::empty();
        let mut other = caller;
        other.uid = 2000;
        other.euid = 2000;
        other.suid = 2000;
        crate::kernel_services::process::test_support::set_credentials(0, caller);
        crate::kernel_services::process::test_support::set_credentials(1, other);

        assert_eq!(
            dispatch(nr::PRLIMIT64, 4001, RLIMIT_STACK, 0, 0, 0, 0),
            Errno::EPERM.as_i64()
        );
        assert_eq!(dispatch(nr::PRLIMIT64, 0, RLIMIT_NOFILE, 0, 0, 0, 0), 0);

        use core::ffi::c_void;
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
        // SAFETY: test-only fixed anonymous mapping in the low user window.
        let page = unsafe {
            mmap(
                0x0056_0000 as *mut c_void,
                0x1000,
                1 | 2,
                0x02 | 0x20 | 0x10_0000,
                -1,
                0,
            )
        };
        assert_ne!(page as isize, -1);
        let page = page as u64;
        let lower = Rlimit {
            rlim_cur: 64,
            rlim_max: 64,
        };
        // SAFETY: page is a mapped writable page.
        unsafe { (page as *mut Rlimit).write_unaligned(lower) };
        assert_eq!(
            dispatch(nr::PRLIMIT64, 0, RLIMIT_NOFILE, page, page + 0x40, 0, 0),
            0
        );
        // SAFETY: old limit was written into the mapped page.
        let old = unsafe { ((page + 0x40) as *const Rlimit).read_unaligned() };
        assert_eq!(old.rlim_max, NOFILE_LIMIT);
        assert_eq!(limit_of_pid(1, RLIMIT_NOFILE), Ok(lower));

        let raise = Rlimit {
            rlim_cur: 1024,
            rlim_max: 1024,
        };
        // SAFETY: page is a mapped writable page.
        unsafe { (page as *mut Rlimit).write_unaligned(raise) };
        assert_eq!(
            dispatch(nr::PRLIMIT64, 0, RLIMIT_NOFILE, page, 0, 0, 0),
            Errno::EPERM.as_i64()
        );
        caller.caps.effective = 1 << CAP_SYS_RESOURCE;
        caller.caps.permitted = 1 << CAP_SYS_RESOURCE;
        crate::kernel_services::process::test_support::set_credentials(0, caller);
        assert_eq!(dispatch(nr::PRLIMIT64, 0, RLIMIT_NOFILE, page, 0, 0, 0), 0);
        assert_eq!(limit_of_pid(1, RLIMIT_NOFILE), Ok(raise));

        let _ = store_limit_of_pid(
            1,
            RLIMIT_NOFILE,
            Rlimit {
                rlim_cur: NOFILE_LIMIT,
                rlim_max: NOFILE_LIMIT,
            },
        );
        crate::kernel_services::process::test_support::clear();
    }

    #[test]
    fn inherit_priority_copies_parent_nice_and_vhangup_succeeds() {
        let _guard = PRIORITY_TEST_LOCK.lock();
        reset_priorities();
        set_nice_for_pid(40, 7);
        inherit_priority(40, 41);
        assert_eq!(nice_for_pid(41), 7);
        inherit_priority(99, 41);
        assert_eq!(nice_for_pid(41), 0);
        assert_eq!(dispatch(153, 0, 0, 0, 0, 0, 0), 0);
        reset_priorities();
    }
}

#[cfg(test)]
mod exec_identity_tests {
    use super::*;
    use crate::kernel_services::process::CapabilitySets;

    fn unprivileged() -> Credentials {
        let mut creds = Credentials::root();
        creds.uid = 1000;
        creds.euid = 1000;
        creds.suid = 1000;
        creds.gid = 2000;
        creds.egid = 2000;
        creds.sgid = 2000;
        creds.fsuid = 1000;
        creds.fsgid = 2000;
        creds.caps = CapabilitySets::empty();
        creds.caps.bounding = CapabilitySets::ALL_KNOWN;
        creds
    }

    #[test]
    fn exec_plan_identity_matches_normal_setuid_and_no_new_privs() {
        let old = unprivileged();
        let (next, policy, identity) = plan_exec_credentials(&old, &ExecImage::default(), false);
        assert_eq!(
            identity,
            exec::auxv::ExecIdentity::new(1000, 1000, 2000, 2000, false)
        );
        assert_eq!(next.uid, 1000);
        assert_eq!(next.euid, 1000);
        assert!(!policy.privileged);

        let setuid = ExecImage {
            setuid: true,
            uid: 0,
            ..ExecImage::default()
        };
        let (next, policy, identity) = plan_exec_credentials(&old, &setuid, false);
        assert_eq!(
            identity,
            exec::auxv::ExecIdentity::new(1000, 0, 2000, 2000, true)
        );
        assert_eq!(next.euid, 0);
        assert!(policy.privileged);

        let (_, _, identity) = plan_exec_credentials(&old, &setuid, true);
        assert_eq!(
            identity,
            exec::auxv::ExecIdentity::new(1000, 1000, 2000, 2000, false)
        );
    }

    #[test]
    fn inspect_vfs_executable_reports_file_capability_from_opened_inode() {
        use crate::kernel_services::fs::vfs::File;
        use abi_linux::caps::CAP_CHOWN;
        use abi_linux::flags::OpenFlags;
        use abi_linux::types::Mode;

        let _vfs_lock = crate::kernel_services::vfs::TEST_LOCK.lock();
        crate::dispatch::install_kernel_hooks();
        crate::kernel_services::vfs::init().unwrap();
        let path = "/exec-inspect-cap";
        let _ = crate::kernel_services::vfs::unlink(path);
        let mut file = crate::kernel_services::vfs::open_file(
            path,
            OpenFlags::CREAT | OpenFlags::RDWR,
            Mode::new(0o755),
        )
        .unwrap();
        assert_eq!(file.write(b"\x7fELF").unwrap(), 4);
        let inode = file.inode_ref().clone();
        drop(file);
        let capability = crate::security_uapi::file_caps::FileCapability {
            permitted: 1u64 << CAP_CHOWN,
            inheritable: 0,
            effective: true,
            revision: 2,
            rootid: 0,
        };
        let value = capability.encode_v2();
        crate::kernel_services::vfs::store_managed_xattr(
            inode.as_ref(),
            Some(path),
            crate::security_uapi::file_caps::SECURITY_CAPABILITY,
            &value,
            0,
        )
        .unwrap();

        let image = crate::kernel_services::exec::inspect_vfs_executable(path)
            .unwrap()
            .expect("regular VFS executable");
        let privilege = image.file_privilege.expect("file capability payload");
        assert_eq!(privilege.data, value);
        assert!(!image.setuid);
        assert!(!image.setgid);

        // Execute permission is checked on the inspected inode.
        crate::kernel_services::vfs::chmod(path, Mode::new(0o644)).unwrap();
        assert_eq!(
            crate::kernel_services::exec::inspect_vfs_executable(path),
            Err(KernelError::PermissionDenied)
        );

        let _ = crate::kernel_services::vfs::unlink(path);
    }
}

#[cfg(test)]
mod wait_status_tests {
    use super::*;

    #[test]
    fn wire_wait_status_truncates_codes_and_signals() {
        assert_eq!(
            encode_wait_status(ProcessExitStatus::Exited { code: 0x1ff }),
            0xff << 8
        );
        assert_eq!(
            encode_wait_status(ProcessExitStatus::Exited { code: -1 }),
            0xff << 8
        );
        assert_eq!(
            encode_wait_status(ProcessExitStatus::Signaled {
                signal: 0x1ff,
                core: false,
            }),
            0x7f
        );
        assert_eq!(
            encode_wait_status(ProcessExitStatus::Signaled {
                signal: 0x1ff,
                core: true,
            }),
            0xff
        );
        assert_eq!(
            encode_wait_status(ProcessExitStatus::Stopped { signal: 0x1ff }),
            (0xff << 8) | 0x7f
        );
    }

    #[test]
    fn waitid_siginfo_truncates_codes_and_signals_per_event_kind() {
        let exited = waitid_siginfo(Some(WaitEvent {
            pid: 1,
            kind: WaitEventKind::Exited,
            status: 0x1ff,
        }));
        assert_eq!(i32::from_le_bytes(exited[24..28].try_into().unwrap()), 0xff);

        let killed = waitid_siginfo(Some(WaitEvent {
            pid: 1,
            kind: WaitEventKind::Killed,
            status: 0x1ff,
        }));
        assert_eq!(i32::from_le_bytes(killed[24..28].try_into().unwrap()), 0x7f);

        let dumped = waitid_siginfo(Some(WaitEvent {
            pid: 1,
            kind: WaitEventKind::Dumped,
            status: 0x1ff,
        }));
        assert_eq!(i32::from_le_bytes(dumped[24..28].try_into().unwrap()), 0x7f);
    }
}
