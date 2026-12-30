//! SysV semaphore set state and operations for the Linux ABI personality.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::mem::size_of;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::sysvipc::{Caller, SemaphoreOp, SemaphoreOpOutcome};
use crate::kernel_services::user_mem::{read_user, user_slice, user_slice_mut, write_user};

use super::uapi::{
    GETALL, GETNCNT, GETPID, GETVAL, GETZCNT, IPC_CREAT, IPC_EXCL, IPC_PRIVATE, IPC_RMID, IPC_SET,
    IPC_STAT, IpcPerm64, SEMMSL, SEMOPM, SEMVMX, SETALL, SETVAL, SemDs, Sembuf, sembuf_to_op,
    valid_semaphore_flags,
};

struct Semaphore {
    val: i32,
    last_pid: i32,
}

struct SemSet {
    id: i32,
    perm: IpcPerm64,
    otime: i64,
    ctime: i64,
    sems: Vec<Semaphore>,
}

struct SemState {
    next_id: i32,
    sets: BTreeMap<i32, SemSet>,
}

impl SemState {
    const fn new() -> Self {
        Self {
            next_id: 0,
            sets: BTreeMap::new(),
        }
    }
}

static SEM_STATE: SpinLock<SemState> = SpinLock::new(SemState::new());

fn now_seconds() -> i64 {
    kernel_core::time::realtime_seconds(
        kernel_core::time::realtime_epoch(),
        kernel_core::arch::monotonic_nanos() / kernel_core::time::NANOS_PER_SEC,
    )
}

fn new_perm(key: i32, flags: i32, caller: Caller) -> IpcPerm64 {
    let uid = caller.uid;
    let gid = caller.gid;
    IpcPerm64 {
        key,
        uid,
        gid,
        cuid: uid,
        cgid: gid,
        mode: (flags & 0o777) as u32,
        ..IpcPerm64::default()
    }
}

fn effective_mode(perm: &IpcPerm64, caller: Caller) -> u32 {
    if caller.uid == 0 {
        return 0o777;
    }
    if caller.uid == perm.uid {
        (perm.mode >> 6) & 0o7
    } else if caller.gid == perm.gid {
        (perm.mode >> 3) & 0o7
    } else {
        perm.mode & 0o7
    }
}

fn can_access(perm: &IpcPerm64, want: u32, caller: Caller) -> bool {
    effective_mode(perm, caller) & want == want
}

fn is_owner_or_root(perm: &IpcPerm64, caller: Caller) -> bool {
    caller.uid == 0 || caller.uid == perm.uid || caller.uid == perm.cuid
}

fn alloc_id(next: &mut i32) -> Option<i32> {
    let id = *next;
    if id == i32::MAX {
        return None;
    }
    *next = id + 1;
    Some(id)
}

fn find_set_by_key(state: &SemState, key: i32) -> Option<i32> {
    state
        .sets
        .values()
        .find(|set| set.perm.key == key)
        .map(|set| set.id)
}

/// `semget(key, nsems, semflg)`: create or look up a semaphore set.
pub(super) fn semget(key: i32, nsems: i32, flags: i32, caller: Caller) -> KernelResult<i32> {
    if nsems < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let mut state = SEM_STATE.lock();
    if key != IPC_PRIVATE
        && let Some(id) = find_set_by_key(&state, key)
        && let Some(set) = state.sets.get(&id)
    {
        if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
            return Err(KernelError::AlreadyExists);
        }
        if nsems != 0 && nsems as usize != set.sems.len() {
            return Err(KernelError::InvalidArgument);
        }
        if !can_access(&set.perm, 0o6, caller) {
            return Err(KernelError::PermissionDenied);
        }
        return Ok(id);
    }
    if flags & IPC_CREAT == 0 {
        return Err(KernelError::NotFound);
    }
    if nsems <= 0 || nsems > SEMMSL {
        return Err(KernelError::InvalidArgument);
    }
    let count = nsems as usize;
    let mut sems = Vec::new();
    if sems.try_reserve_exact(count).is_err() {
        return Err(KernelError::NoMemory);
    }
    for _ in 0..count {
        sems.push(Semaphore {
            val: 0,
            last_pid: 0,
        });
    }
    let Some(id) = alloc_id(&mut state.next_id) else {
        return Err(KernelError::NoSpaceLeft);
    };
    let now = now_seconds();
    state.sets.insert(
        id,
        SemSet {
            id,
            perm: new_perm(key, flags, caller),
            otime: 0,
            ctime: now,
            sems,
        },
    );
    Ok(id)
}

/// Evaluate and commit one atomic `semop` array.
pub(super) fn try_semop_ops(
    semid: i32,
    ops: &[SemaphoreOp],
    pid: i32,
) -> KernelResult<SemaphoreOpOutcome> {
    let mut state = SEM_STATE.lock();
    let Some(set) = state.sets.get_mut(&semid) else {
        return Err(KernelError::InvalidArgument);
    };
    let mut values = Vec::new();
    values
        .try_reserve_exact(set.sems.len())
        .map_err(|_| KernelError::NoMemory)?;
    values.extend(set.sems.iter().map(|semaphore| semaphore.val));
    let mut blocked = false;
    for op in ops {
        let index = usize::from(op.sem_num);
        if index >= values.len() {
            return Err(KernelError::FileTooLarge);
        }
        let current = values[index];
        let delta = i32::from(op.sem_op);
        let next = if delta > 0 {
            let next = current.checked_add(delta).ok_or(KernelError::RangeError)?;
            if next > SEMVMX {
                return Err(KernelError::RangeError);
            }
            next
        } else if delta < 0 {
            let need = delta.checked_neg().ok_or(KernelError::RangeError)?;
            if current < need {
                blocked = true;
                continue;
            }
            current - need
        } else {
            if current != 0 {
                blocked = true;
                continue;
            }
            current
        };
        values[index] = next;
    }
    if blocked {
        return Ok(SemaphoreOpOutcome::WouldBlock);
    }
    for (index, value) in values.into_iter().enumerate() {
        if set.sems[index].val != value {
            set.sems[index].val = value;
            set.sems[index].last_pid = pid;
        }
    }
    set.otime = now_seconds();
    Ok(SemaphoreOpOutcome::Applied)
}

/// Completion hook for blocked `semop`.
pub(super) fn op_hook(set: i32, ops: &[SemaphoreOp], pid: i32) -> KernelResult<SemaphoreOpOutcome> {
    try_semop_ops(set, ops, pid)
}

fn read_sembuf_array(ptr: u64, nsops: usize) -> KernelResult<Vec<SemaphoreOp>> {
    if ptr == 0 {
        return Err(KernelError::Fault);
    }
    let bytes = nsops
        .checked_mul(size_of::<Sembuf>())
        .ok_or(KernelError::ArgumentListTooLong)?;
    let raw = user_slice(ptr, bytes).ok_or(KernelError::Fault)?;
    let mut ops = Vec::new();
    ops.try_reserve_exact(nsops)
        .map_err(|_| KernelError::NoMemory)?;
    for index in 0..nsops {
        let start = index * size_of::<Sembuf>();
        let mut buf = [0u8; size_of::<Sembuf>()];
        buf.copy_from_slice(&raw[start..start + size_of::<Sembuf>()]);
        let sem_num = u16::from_le_bytes([buf[0], buf[1]]);
        let sem_op = i16::from_le_bytes([buf[2], buf[3]]);
        let sem_flg = i16::from_le_bytes([buf[4], buf[5]]);
        let raw_op = Sembuf {
            sem_num,
            sem_op,
            sem_flg,
        };
        if !valid_semaphore_flags(sem_flg) {
            return Err(KernelError::InvalidArgument);
        }
        ops.push(sembuf_to_op(raw_op));
    }
    Ok(ops)
}

/// `semop(semid, sops, nsops)`: atomically apply a semaphore operation array.
pub(super) fn semop(semid: i32, sops_ptr: u64, nsops: u64, caller: Caller) -> KernelResult<i64> {
    let Ok(nsops) = usize::try_from(nsops) else {
        return Err(KernelError::ArgumentListTooLong);
    };
    if nsops == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if nsops > SEMOPM {
        return Err(KernelError::ArgumentListTooLong);
    }
    let ops = read_sembuf_array(sops_ptr, nsops)?;
    let nowait = ops.iter().any(|op| op.nowait);
    match try_semop_ops(semid, &ops, caller.pid)? {
        SemaphoreOpOutcome::Applied => {
            crate::kernel_services::process::wake_sem_waiters(semid);
            Ok(0)
        }
        SemaphoreOpOutcome::WouldBlock if !nowait => {
            match crate::kernel_services::process::block_on_semop(semid, ops) {
                Ok(()) => Ok(0),
                Err(error) => Err(error),
            }
        }
        SemaphoreOpOutcome::WouldBlock => Err(KernelError::WouldBlock),
    }
}

/// `semctl(semid, semnum, cmd, arg)`: control semaphore values and metadata.
pub(super) fn semctl(
    semid: i32,
    semnum: i32,
    cmd: i32,
    arg: u64,
    caller: Caller,
) -> KernelResult<i64> {
    match cmd {
        IPC_RMID => {
            let mut state = SEM_STATE.lock();
            let Some(set) = state.sets.get(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !is_owner_or_root(&set.perm, caller) {
                return Err(KernelError::NotPermitted);
            }
            state.sets.remove(&semid);
            drop(state);
            crate::kernel_services::process::wake_sem_waiters(semid);
            Ok(0)
        }
        IPC_STAT => {
            let ds = {
                let state = SEM_STATE.lock();
                let Some(set) = state.sets.get(&semid) else {
                    return Err(KernelError::InvalidArgument);
                };
                if !can_access(&set.perm, 0o4, caller) {
                    return Err(KernelError::PermissionDenied);
                }
                SemDs {
                    perm: set.perm,
                    otime: set.otime,
                    unused1: 0,
                    ctime: set.ctime,
                    unused2: 0,
                    nsems: set.sems.len() as u64,
                    unused3: 0,
                    unused4: 0,
                }
            };
            write_user(arg, ds).map(|()| 0)
        }
        IPC_SET => {
            if arg == 0 {
                return Err(KernelError::Fault);
            }
            let ds = read_user::<SemDs>(arg)?;
            let mut state = SEM_STATE.lock();
            let Some(set) = state.sets.get_mut(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !is_owner_or_root(&set.perm, caller) {
                return Err(KernelError::NotPermitted);
            }
            set.perm.uid = ds.perm.uid;
            set.perm.gid = ds.perm.gid;
            set.perm.mode = ds.perm.mode & 0o777;
            set.ctime = now_seconds();
            Ok(0)
        }
        GETPID | GETVAL | GETNCNT | GETZCNT => {
            let state = SEM_STATE.lock();
            let Some(set) = state.sets.get(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !can_access(&set.perm, 0o4, caller) {
                return Err(KernelError::PermissionDenied);
            }
            if semnum < 0 || semnum as usize >= set.sems.len() {
                return Err(KernelError::InvalidArgument);
            }
            let semaphore = &set.sems[semnum as usize];
            Ok(match cmd {
                GETPID => i64::from(semaphore.last_pid),
                GETVAL => i64::from(semaphore.val),
                _ => 0,
            })
        }
        SETVAL => {
            let value = arg as u32 as i32;
            if !(0..=SEMVMX).contains(&value) {
                return Err(KernelError::InvalidArgument);
            }
            let mut state = SEM_STATE.lock();
            let Some(set) = state.sets.get_mut(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !can_access(&set.perm, 0o2, caller) && !is_owner_or_root(&set.perm, caller) {
                return Err(KernelError::PermissionDenied);
            }
            if semnum < 0 || semnum as usize >= set.sems.len() {
                return Err(KernelError::InvalidArgument);
            }
            set.sems[semnum as usize].val = value;
            set.sems[semnum as usize].last_pid = caller.pid;
            set.ctime = now_seconds();
            drop(state);
            crate::kernel_services::process::wake_sem_waiters(semid);
            Ok(0)
        }
        GETALL => {
            let values = {
                let state = SEM_STATE.lock();
                let Some(set) = state.sets.get(&semid) else {
                    return Err(KernelError::InvalidArgument);
                };
                if !can_access(&set.perm, 0o4, caller) {
                    return Err(KernelError::PermissionDenied);
                }
                set.sems
                    .iter()
                    .map(|semaphore| semaphore.val as u16)
                    .collect::<Vec<u16>>()
            };
            if values.is_empty() {
                return Ok(0);
            }
            let bytes = values.len().checked_mul(2).ok_or(KernelError::Overflow)?;
            let Some(mut buffer) = user_slice_mut(arg, bytes) else {
                return Err(KernelError::Fault);
            };
            for (index, value) in values.into_iter().enumerate() {
                buffer.as_mut_slice()[index * 2..index * 2 + 2]
                    .copy_from_slice(&value.to_le_bytes());
            }
            buffer.commit()?;
            Ok(0)
        }
        SETALL => {
            let nsems = {
                let state = SEM_STATE.lock();
                let Some(set) = state.sets.get(&semid) else {
                    return Err(KernelError::InvalidArgument);
                };
                if !can_access(&set.perm, 0o2, caller) && !is_owner_or_root(&set.perm, caller) {
                    return Err(KernelError::PermissionDenied);
                }
                set.sems.len()
            };
            if nsems == 0 {
                return Ok(0);
            }
            let bytes = nsems.checked_mul(2).ok_or(KernelError::Overflow)?;
            let Some(raw) = user_slice(arg, bytes) else {
                return Err(KernelError::Fault);
            };
            let mut values = Vec::new();
            if values.try_reserve_exact(nsems).is_err() {
                return Err(KernelError::NoMemory);
            }
            for index in 0..nsems {
                let value = u16::from_le_bytes([raw[index * 2], raw[index * 2 + 1]]);
                if i32::from(value) > SEMVMX {
                    return Err(KernelError::RangeError);
                }
                values.push(i32::from(value));
            }
            let mut state = SEM_STATE.lock();
            let Some(set) = state.sets.get_mut(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if set.sems.len() != nsems {
                return Err(KernelError::InvalidArgument);
            }
            for (semaphore, value) in set.sems.iter_mut().zip(values) {
                semaphore.val = value;
                semaphore.last_pid = caller.pid;
            }
            set.ctime = now_seconds();
            drop(state);
            crate::kernel_services::process::wake_sem_waiters(semid);
            Ok(0)
        }
        _ => Err(KernelError::InvalidArgument),
    }
}
