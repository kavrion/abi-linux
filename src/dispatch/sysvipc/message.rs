//! SysV message queue state and operations for the Linux ABI personality.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::sysvipc::{Caller, MessageReceiveFlags, MessageReceiveOutcome};
use crate::kernel_services::user_mem::{read_user, user_slice, user_slice_mut_for, write_user};

use super::uapi::{
    IPC_CREAT, IPC_EXCL, IPC_NOWAIT, IPC_PRIVATE, IPC_RMID, IPC_SET, IPC_STAT, IpcPerm64, MSGMAX,
    MSGMNB, MsgDs,
};

struct Msg {
    mtype: i64,
    text: Vec<u8>,
}

struct MsgQueue {
    id: i32,
    perm: IpcPerm64,
    stime: i64,
    rtime: i64,
    ctime: i64,
    cbytes: u64,
    qnum: u64,
    qbytes: u64,
    lspid: i32,
    lrpid: i32,
    msgs: VecDeque<Msg>,
}

struct MsgState {
    next_id: i32,
    queues: BTreeMap<i32, MsgQueue>,
}

impl MsgState {
    const fn new() -> Self {
        Self {
            next_id: 0,
            queues: BTreeMap::new(),
        }
    }
}

static MSG_STATE: SpinLock<MsgState> = SpinLock::new(MsgState::new());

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

fn find_queue_by_key(state: &MsgState, key: i32) -> Option<i32> {
    state
        .queues
        .values()
        .find(|queue| queue.perm.key == key)
        .map(|queue| queue.id)
}

/// `msgget(key, msgflg)`: create or look up a message queue.
pub(super) fn msgget(key: i32, flags: i32, caller: Caller) -> KernelResult<i32> {
    let mut state = MSG_STATE.lock();
    if key != IPC_PRIVATE
        && let Some(id) = find_queue_by_key(&state, key)
        && let Some(queue) = state.queues.get(&id)
    {
        if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
            return Err(KernelError::AlreadyExists);
        }
        if !can_access(&queue.perm, 0o6, caller) {
            return Err(KernelError::PermissionDenied);
        }
        return Ok(id);
    }
    if flags & IPC_CREAT == 0 {
        return Err(KernelError::NotFound);
    }
    let Some(id) = alloc_id(&mut state.next_id) else {
        return Err(KernelError::NoSpaceLeft);
    };
    let now = now_seconds();
    let queue = MsgQueue {
        id,
        perm: new_perm(key, flags, caller),
        stime: 0,
        rtime: 0,
        ctime: now,
        cbytes: 0,
        qnum: 0,
        qbytes: MSGMNB,
        lspid: 0,
        lrpid: 0,
        msgs: VecDeque::new(),
    };
    state.queues.insert(id, queue);
    Ok(id)
}

/// `msgsnd(msqid, msgp, msgsz, msgflg)`: enqueue one message.
pub(super) fn msgsnd(
    msqid: i32,
    msgp: u64,
    msgsz: u64,
    flags: i32,
    caller: Caller,
) -> KernelResult<i64> {
    if flags & !IPC_NOWAIT != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let Ok(msgsz) = usize::try_from(msgsz) else {
        return Err(KernelError::InvalidArgument);
    };
    if msgsz > MSGMAX {
        return Err(KernelError::InvalidArgument);
    }
    if msgp == 0 {
        return Err(KernelError::Fault);
    }
    let mtype = read_user::<i64>(msgp)?;
    if mtype <= 0 {
        return Err(KernelError::InvalidArgument);
    }
    let Some(payload_ptr) = msgp.checked_add(8) else {
        return Err(KernelError::Fault);
    };
    let payload = user_slice(payload_ptr, msgsz).ok_or(KernelError::Fault)?;
    let mut text = Vec::new();
    if text.try_reserve_exact(msgsz).is_err() {
        return Err(KernelError::NoMemory);
    }
    text.extend_from_slice(payload.as_slice());

    let mut state = MSG_STATE.lock();
    let Some(queue) = state.queues.get_mut(&msqid) else {
        return Err(KernelError::InvalidArgument);
    };
    if !can_access(&queue.perm, 0o2, caller) {
        return Err(KernelError::PermissionDenied);
    }
    let added = msgsz as u64;
    if queue.cbytes.saturating_add(added) > queue.qbytes {
        return Err(KernelError::WouldBlock);
    }
    queue.msgs.push_back(Msg { mtype, text });
    queue.cbytes += added;
    queue.qnum = queue.qnum.saturating_add(1);
    queue.stime = now_seconds();
    queue.lspid = caller.pid;
    drop(state);
    crate::kernel_services::process::wake_msg_waiters(msqid);
    Ok(0)
}

fn select_message(queue: &MsgQueue, selector: i64, except: bool) -> Option<usize> {
    if selector == 0 {
        return (!queue.msgs.is_empty()).then_some(0);
    }
    if selector > 0 {
        return queue.msgs.iter().position(|msg| {
            if except {
                msg.mtype != selector
            } else {
                msg.mtype == selector
            }
        });
    }
    let limit = selector.checked_neg()?;
    let mut best: Option<(usize, i64)> = None;
    for (index, msg) in queue.msgs.iter().enumerate() {
        if msg.mtype <= limit && best.is_none_or(|(_, kind)| msg.mtype < kind) {
            best = Some((index, msg.mtype));
        }
    }
    best.map(|(index, _)| index)
}

/// Try to receive one message and copy it into the caller's user buffer.
pub(super) fn try_msg_recv(
    msqid: i32,
    msgp: u64,
    msgsz: u64,
    selector: i64,
    flags: MessageReceiveFlags,
    root: Frame,
    caller: Caller,
) -> KernelResult<MessageReceiveOutcome> {
    let Ok(msgsz) = usize::try_from(msgsz) else {
        return Err(KernelError::InvalidArgument);
    };
    if msgp == 0 {
        return Err(KernelError::Fault);
    }
    let (mtype, mut text) = {
        let mut state = MSG_STATE.lock();
        let Some(queue) = state.queues.get_mut(&msqid) else {
            return Err(KernelError::InvalidArgument);
        };
        if !can_access(&queue.perm, 0o4, caller) {
            return Err(KernelError::PermissionDenied);
        }
        let Some(index) = select_message(queue, selector, flags.except) else {
            return Ok(MessageReceiveOutcome::WouldBlock);
        };
        let length = queue
            .msgs
            .get(index)
            .map_or(0, |message| message.text.len());
        if length > msgsz && !flags.no_error {
            return Err(KernelError::ArgumentListTooLong);
        }
        let message = queue.msgs.remove(index).ok_or(KernelError::NotFound)?;
        queue.cbytes = queue.cbytes.saturating_sub(message.text.len() as u64);
        queue.qnum = queue.qnum.saturating_sub(1);
        queue.rtime = now_seconds();
        queue.lrpid = caller.pid;
        (message.mtype, message.text)
    };
    let copy_len = text.len().min(msgsz);
    let total = 8usize.checked_add(copy_len).ok_or(KernelError::Overflow)?;
    let Some(mut buffer) = user_slice_mut_for(root, msgp, total) else {
        return Err(KernelError::Fault);
    };
    buffer.as_mut_slice()[..8].copy_from_slice(&mtype.to_le_bytes());
    buffer.as_mut_slice()[8..8 + copy_len].copy_from_slice(&text[..copy_len]);
    buffer.commit()?;
    text.clear();
    Ok(MessageReceiveOutcome::Received(copy_len))
}

/// Completion hook for blocked `msgrcv`.
pub(super) fn receive_hook(
    queue: i32,
    msgp: u64,
    msgsz: u64,
    selector: i64,
    flags: MessageReceiveFlags,
    root: Frame,
    caller: Caller,
) -> KernelResult<MessageReceiveOutcome> {
    try_msg_recv(queue, msgp, msgsz, selector, flags, root, caller)
}

/// `msgctl(msqid, cmd, buf)`: inspect, modify or remove a message queue.
pub(super) fn msgctl(msqid: i32, cmd: i32, buf: u64, caller: Caller) -> KernelResult<i64> {
    match cmd {
        IPC_RMID => {
            let mut state = MSG_STATE.lock();
            let Some(queue) = state.queues.get(&msqid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !is_owner_or_root(&queue.perm, caller) && !can_access(&queue.perm, 0o2, caller) {
                return Err(KernelError::NotPermitted);
            }
            state.queues.remove(&msqid);
            drop(state);
            crate::kernel_services::process::wake_msg_waiters(msqid);
            Ok(0)
        }
        IPC_STAT => {
            let ds = {
                let state = MSG_STATE.lock();
                let Some(queue) = state.queues.get(&msqid) else {
                    return Err(KernelError::InvalidArgument);
                };
                if !can_access(&queue.perm, 0o4, caller) {
                    return Err(KernelError::PermissionDenied);
                }
                MsgDs {
                    perm: queue.perm,
                    stime: queue.stime,
                    rtime: queue.rtime,
                    ctime: queue.ctime,
                    cbytes: queue.cbytes,
                    qnum: queue.qnum,
                    qbytes: queue.qbytes,
                    lspid: queue.lspid,
                    lrpid: queue.lrpid,
                    unused4: 0,
                    unused5: 0,
                }
            };
            write_user(buf, ds).map(|()| 0)
        }
        IPC_SET => {
            if buf == 0 {
                return Err(KernelError::Fault);
            }
            let ds = read_user::<MsgDs>(buf)?;
            let mut state = MSG_STATE.lock();
            let Some(queue) = state.queues.get_mut(&msqid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !is_owner_or_root(&queue.perm, caller) {
                return Err(KernelError::NotPermitted);
            }
            queue.perm.uid = ds.perm.uid;
            queue.perm.gid = ds.perm.gid;
            queue.perm.mode = ds.perm.mode & 0o777;
            if ds.qbytes > 0 {
                queue.qbytes = ds.qbytes;
            }
            queue.ctime = now_seconds();
            Ok(0)
        }
        _ => Err(KernelError::InvalidArgument),
    }
}
