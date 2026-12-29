//! Linux x86_64 SysV IPC layouts, constants and flag translation.

use abi_linux::Errno;

use crate::kernel_services::sysvipc::{MessageReceiveFlags, SemaphoreOp};

/// Private key: always allocate a new queue or semaphore set.
pub(super) const IPC_PRIVATE: i32 = 0;
/// Create the object if it does not exist.
pub(super) const IPC_CREAT: i32 = 0o1000;
/// Fail if the key already exists (with `IPC_CREAT`).
pub(super) const IPC_EXCL: i32 = 0o2000;
/// Do not block when the operation cannot proceed immediately.
pub(super) const IPC_NOWAIT: i32 = 0o4000;
/// Truncate a received message that exceeds the caller buffer.
pub(super) const MSG_NOERROR: i32 = 0o10000;
/// Select a message whose type differs from the requested positive type.
pub(super) const MSG_EXCEPT: i32 = 0o20000;
/// Undo the semaphore operation when the process exits.
pub(super) const SEM_UNDO: i16 = 0x1000;

/// Remove the message queue or semaphore set.
pub(super) const IPC_RMID: i32 = 0;
/// Change owner/group/mode (and message queue `qbytes`).
pub(super) const IPC_SET: i32 = 1;
/// Copy metadata into the caller buffer.
pub(super) const IPC_STAT: i32 = 2;

/// `semctl` command: PID of the last semaphore operation.
pub(super) const GETPID: i32 = 11;
/// `semctl` command: value of one semaphore.
pub(super) const GETVAL: i32 = 12;
/// `semctl` command: values of all semaphores.
pub(super) const GETALL: i32 = 13;
/// `semctl` command: number of processes waiting for a value increase.
pub(super) const GETNCNT: i32 = 14;
/// `semctl` command: number of processes waiting for a zero value.
pub(super) const GETZCNT: i32 = 15;
/// `semctl` command: set one semaphore value.
pub(super) const SETVAL: i32 = 16;
/// `semctl` command: set all semaphore values.
pub(super) const SETALL: i32 = 17;

/// Maximum bytes in one SysV message text.
pub(super) const MSGMAX: usize = 8192;
/// Default maximum bytes queued on one message queue.
pub(super) const MSGMNB: u64 = 65536;
/// Maximum operations in one `semop` array.
pub(super) const SEMOPM: usize = 500;
/// Maximum semaphores in one set.
pub(super) const SEMMSL: i32 = 32000;
/// Maximum value of one semaphore.
pub(super) const SEMVMX: i32 = 32767;

/// Linux x86_64 `struct sembuf` (6 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Sembuf {
    pub sem_num: u16,
    pub sem_op: i16,
    pub sem_flg: i16,
}

/// Linux x86_64 `struct ipc64_perm` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct IpcPerm64 {
    pub key: i32,
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    pub mode: u32,
    pub seq: u16,
    pub pad2: u16,
    pub unused1: u64,
    pub unused2: u64,
}

/// Linux x86_64 `struct msqid64_ds` (120 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct MsgDs {
    pub perm: IpcPerm64,
    pub stime: i64,
    pub rtime: i64,
    pub ctime: i64,
    pub cbytes: u64,
    pub qnum: u64,
    pub qbytes: u64,
    pub lspid: i32,
    pub lrpid: i32,
    pub unused4: u64,
    pub unused5: u64,
}

/// Linux x86_64 `struct semid64_ds` (104 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SemDs {
    pub perm: IpcPerm64,
    pub otime: i64,
    pub unused1: u64,
    pub ctime: i64,
    pub unused2: u64,
    pub nsems: u64,
    pub unused3: u64,
    pub unused4: u64,
}

const _: () = assert!(core::mem::size_of::<Sembuf>() == 6);
const _: () = assert!(core::mem::size_of::<IpcPerm64>() == 48);
const _: () = assert!(core::mem::size_of::<MsgDs>() == 120);
const _: () = assert!(core::mem::size_of::<SemDs>() == 104);

/// Translate raw Linux message receive flags.
pub(super) fn parse_message_receive_flags(flags: i32) -> Result<MessageReceiveFlags, Errno> {
    if flags & !(IPC_NOWAIT | MSG_NOERROR | MSG_EXCEPT) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(MessageReceiveFlags {
        nonblock: flags & IPC_NOWAIT != 0,
        no_error: flags & MSG_NOERROR != 0,
        except: flags & MSG_EXCEPT != 0,
    })
}

/// Translate one `struct sembuf` into a neutral semaphore operation.
pub(super) fn sembuf_to_op(raw: Sembuf) -> SemaphoreOp {
    SemaphoreOp {
        sem_num: raw.sem_num,
        sem_op: raw.sem_op,
        nowait: raw.sem_flg & IPC_NOWAIT as i16 != 0,
        undo: raw.sem_flg & SEM_UNDO != 0,
    }
}

/// Whether a `struct sembuf` flag word only uses supported flags.
pub(super) fn valid_semaphore_flags(flags: i16) -> bool {
    flags & !(IPC_NOWAIT as i16 | SEM_UNDO) == 0
}
