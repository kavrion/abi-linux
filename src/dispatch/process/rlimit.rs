//! Linux resource-limit ABI: numbered resources, `struct rlimit` and syscalls.
//!
//! The neutral service stores [`Resource`] keys and [`ResourceLimit`] pairs.
//! This module owns the Linux `RLIMIT_*` numbering, the userspace `rlimit`
//! layout conversion and the permission rules of `getrlimit`/`prlimit64`.

#[cfg(test)]
use crate::kernel_services::process::default_limit;
use crate::kernel_services::process::{
    Credentials, Resource, ResourceLimit, limit_of_pid as service_limit_of_pid,
    store_limit_of_pid as service_store_limit_of_pid,
};
use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::caps::CAP_SYS_RESOURCE;
use abi_linux::structs::Rlimit;

use super::super::decode_pid;
use super::super::user::{read_user, write_user};

/// Linux `RLIMIT_*` resource numbers on x86_64.
pub(super) const RLIMIT_CPU: u64 = 0;
pub(super) const RLIMIT_FSIZE: u64 = 1;
pub(super) const RLIMIT_DATA: u64 = 2;
pub(crate) const RLIMIT_STACK: u64 = 3;
pub(super) const RLIMIT_CORE: u64 = 4;
pub(super) const RLIMIT_RSS: u64 = 5;
pub(super) const RLIMIT_NPROC: u64 = 6;
pub(crate) const RLIMIT_NOFILE: u64 = 7;
pub(super) const RLIMIT_MEMLOCK: u64 = 8;
pub(super) const RLIMIT_AS: u64 = 9;
pub(super) const RLIMIT_LOCKS: u64 = 10;
pub(super) const RLIMIT_SIGPENDING: u64 = 11;
pub(super) const RLIMIT_MSGQUEUE: u64 = 12;
pub(super) const RLIMIT_NICE: u64 = 13;
pub(super) const RLIMIT_RTPRIO: u64 = 14;
pub(super) const RLIMIT_RTTIME: u64 = 15;
pub(super) const RLIMIT_COUNT: u64 = 16;
/// Linux `RLIM_INFINITY`.
#[allow(dead_code)]
pub(super) const RLIM_INFINITY: u64 = u64::MAX;

/// Decode a Linux `RLIMIT_*` resource number into the neutral service enum.
fn resource_for(resource: u64) -> Result<Resource, Errno> {
    if resource >= RLIMIT_COUNT {
        return Err(Errno::EINVAL);
    }
    match resource {
        RLIMIT_CPU => Ok(Resource::Cpu),
        RLIMIT_FSIZE => Ok(Resource::FileSize),
        RLIMIT_DATA => Ok(Resource::Data),
        RLIMIT_STACK => Ok(Resource::Stack),
        RLIMIT_CORE => Ok(Resource::Core),
        RLIMIT_RSS => Ok(Resource::Rss),
        RLIMIT_NPROC => Ok(Resource::NProcesses),
        RLIMIT_NOFILE => Ok(Resource::NoFile),
        RLIMIT_MEMLOCK => Ok(Resource::MemLock),
        RLIMIT_AS => Ok(Resource::AddressSpace),
        RLIMIT_LOCKS => Ok(Resource::Locks),
        RLIMIT_SIGPENDING => Ok(Resource::SigPending),
        RLIMIT_MSGQUEUE => Ok(Resource::MsgQueue),
        RLIMIT_NICE => Ok(Resource::Nice),
        RLIMIT_RTPRIO => Ok(Resource::RtPriority),
        RLIMIT_RTTIME => Ok(Resource::RtTime),
        _ => Err(Errno::EINVAL),
    }
}

fn to_rlimit(limit: ResourceLimit) -> Rlimit {
    Rlimit {
        rlim_cur: limit.current,
        rlim_max: limit.maximum,
    }
}

fn from_rlimit(limit: Rlimit) -> ResourceLimit {
    ResourceLimit {
        current: limit.rlim_cur,
        maximum: limit.rlim_max,
    }
}

/// Default limit reported for a Linux resource number.
#[cfg(test)]
pub(crate) fn rlimit_for(resource: u64) -> Result<Rlimit, Errno> {
    let resource = resource_for(resource)?;
    Ok(to_rlimit(default_limit(resource)))
}

/// Return the stored limit for `pid`, or the default when no override exists.
pub(crate) fn limit_of_pid(pid: u64, resource: u64) -> Result<Rlimit, Errno> {
    let resource = resource_for(resource)?;
    service_limit_of_pid(pid, resource)
        .map(to_rlimit)
        .map_err(Errno::from)
}

pub(crate) fn store_limit_of_pid(pid: u64, resource: u64, limit: Rlimit) -> Result<(), Errno> {
    let resource = resource_for(resource)?;
    service_store_limit_of_pid(pid, resource, from_rlimit(limit)).map_err(Errno::from)
}

/// `getrlimit(resource, rlim)`: copy the caller's limit to userspace.
pub(crate) fn sys_getrlimit(resource: u64, ptr: u64) -> i64 {
    let resource = match resource_for(resource) {
        Ok(resource) => resource,
        Err(errno) => return errno.as_i64(),
    };
    let pid = crate::kernel_services::process::current_pid();
    let limit = if crate::kernel_services::process::process_table_ready() {
        match crate::kernel_services::process::current_resource_limit(resource) {
            Ok(limit) => to_rlimit(limit),
            Err(error) => return error.as_errno().as_i64(),
        }
    } else {
        match crate::kernel_services::process::limit_of_pid(pid, resource) {
            Ok(limit) => to_rlimit(limit),
            Err(error) => return error.as_errno().as_i64(),
        }
    };
    write_user(ptr, limit)
}

/// `prlimit64(pid, resource, new_limit, old_limit)`.
///
/// `pid == 0` selects the caller. Another PID must exist; changing another
/// process's limits requires matching UID or `CAP_SYS_RESOURCE`. A non-null
/// `new_limit` is validated (`rlim_cur <= rlim_max`) and stored in the
/// per-PID table; raising the hard limit requires `CAP_SYS_RESOURCE`. The
/// previous value is copied to a non-null `old_limit`.
pub(crate) fn sys_prlimit64(pid: u64, resource: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    let requested = decode_pid(pid);
    let current_pid = crate::kernel_services::process::current_pid();
    let target_pid = if requested == 0 {
        current_pid
    } else {
        let Ok(requested) = u64::try_from(requested) else {
            return Errno::ESRCH.as_i64();
        };
        if requested != current_pid {
            if crate::kernel_services::process::process_info(requested).is_none() {
                return Errno::ESRCH.as_i64();
            }
            let caller = crate::kernel_services::process::current_credentials_or_root();
            let target = crate::kernel_services::process::credentials_of(requested)
                .unwrap_or_else(|_| Credentials::nobody());
            let same_user = caller.euid == target.uid || caller.euid == target.euid;
            if !same_user && !caller.has_cap_effective(CAP_SYS_RESOURCE) {
                return Errno::EPERM.as_i64();
            }
        }
        requested
    };
    let neutral_resource = match resource_for(resource) {
        Ok(resource) => resource,
        Err(errno) => return errno.as_i64(),
    };
    let live_current =
        target_pid == current_pid && crate::kernel_services::process::process_table_ready();
    let old = if live_current {
        match crate::kernel_services::process::current_resource_limit(neutral_resource) {
            Ok(limit) => to_rlimit(limit),
            Err(error) => return error.as_errno().as_i64(),
        }
    } else {
        match crate::kernel_services::process::limit_of_pid(target_pid, neutral_resource) {
            Ok(limit) => to_rlimit(limit),
            Err(error) => return error.as_errno().as_i64(),
        }
    };
    if new_ptr != 0 {
        let new = match read_user::<Rlimit>(new_ptr) {
            Ok(new) => new,
            Err(errno) => return errno.as_i64(),
        };
        if new.rlim_cur > new.rlim_max {
            return Errno::EINVAL.as_i64();
        }
        let caller = crate::kernel_services::process::current_credentials_or_root();
        if new.rlim_max > old.rlim_max && !caller.has_cap_effective(CAP_SYS_RESOURCE) {
            return Errno::EPERM.as_i64();
        }
        let neutral_limit = from_rlimit(new);
        if live_current
            && let Err(error) = crate::kernel_services::process::set_current_resource_limit(
                neutral_resource,
                neutral_limit,
            )
        {
            return error.as_errno().as_i64();
        }
        if let Err(errno) = store_limit_of_pid(target_pid, resource, new) {
            return errno.as_i64();
        }
    }
    if old_ptr != 0 {
        return write_user(old_ptr, old);
    }
    0
}

#[cfg(test)]
mod tests;
