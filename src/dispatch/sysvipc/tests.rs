//! Layout, translation and state tests for the Linux SysV IPC personality.

use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::Ordering;

use kernel_core::mem::Frame;

use super::message;
use super::semaphore;
use super::uapi::*;

fn caller() -> crate::kernel_services::sysvipc::Caller {
    crate::kernel_services::sysvipc::Caller {
        uid: 0,
        gid: 0,
        pid: 1234,
    }
}

#[test]
fn linux_struct_layouts_match_x86_64() {
    assert_eq!(size_of::<Sembuf>(), 6);
    assert_eq!(align_of::<Sembuf>(), 2);
    assert_eq!(offset_of!(Sembuf, sem_num), 0);
    assert_eq!(offset_of!(Sembuf, sem_op), 2);
    assert_eq!(offset_of!(Sembuf, sem_flg), 4);

    assert_eq!(size_of::<IpcPerm64>(), 48);
    assert_eq!(offset_of!(IpcPerm64, key), 0);
    assert_eq!(offset_of!(IpcPerm64, uid), 4);
    assert_eq!(offset_of!(IpcPerm64, gid), 8);
    assert_eq!(offset_of!(IpcPerm64, cuid), 12);
    assert_eq!(offset_of!(IpcPerm64, cgid), 16);
    assert_eq!(offset_of!(IpcPerm64, mode), 20);
    assert_eq!(offset_of!(IpcPerm64, seq), 24);
    assert_eq!(offset_of!(IpcPerm64, pad2), 26);
    assert_eq!(offset_of!(IpcPerm64, unused1), 32);
    assert_eq!(offset_of!(IpcPerm64, unused2), 40);

    assert_eq!(size_of::<MsgDs>(), 120);
    assert_eq!(offset_of!(MsgDs, perm), 0);
    assert_eq!(offset_of!(MsgDs, stime), 48);
    assert_eq!(offset_of!(MsgDs, rtime), 56);
    assert_eq!(offset_of!(MsgDs, ctime), 64);
    assert_eq!(offset_of!(MsgDs, cbytes), 72);
    assert_eq!(offset_of!(MsgDs, qnum), 80);
    assert_eq!(offset_of!(MsgDs, qbytes), 88);
    assert_eq!(offset_of!(MsgDs, lspid), 96);
    assert_eq!(offset_of!(MsgDs, lrpid), 100);
    assert_eq!(offset_of!(MsgDs, unused4), 104);
    assert_eq!(offset_of!(MsgDs, unused5), 112);

    assert_eq!(size_of::<SemDs>(), 104);
    assert_eq!(offset_of!(SemDs, perm), 0);
    assert_eq!(offset_of!(SemDs, otime), 48);
    assert_eq!(offset_of!(SemDs, unused1), 56);
    assert_eq!(offset_of!(SemDs, ctime), 64);
    assert_eq!(offset_of!(SemDs, unused2), 72);
    assert_eq!(offset_of!(SemDs, nsems), 80);
    assert_eq!(offset_of!(SemDs, unused3), 88);
    assert_eq!(offset_of!(SemDs, unused4), 96);
}

#[test]
fn flag_and_command_values_match_linux() {
    assert_eq!(IPC_PRIVATE, 0);
    assert_eq!((IPC_CREAT, IPC_EXCL, IPC_NOWAIT), (0o1000, 0o2000, 0o4000));
    assert_eq!((MSG_NOERROR, MSG_EXCEPT), (0o10000, 0o20000));
    assert_eq!(SEM_UNDO, 0x1000);
    assert_eq!((IPC_RMID, IPC_SET, IPC_STAT), (0, 1, 2));
    assert_eq!((GETPID, GETVAL, GETALL), (11, 12, 13));
    assert_eq!((GETNCNT, GETZCNT, SETVAL, SETALL), (14, 15, 16, 17));
    assert_eq!((MSGMAX, MSGMNB), (8192, 65536));
    assert_eq!((SEMOPM, SEMMSL, SEMVMX), (500, 32000, 32767));
}

#[test]
fn receive_flags_and_sembuf_translate() {
    let flags = parse_message_receive_flags(IPC_NOWAIT | MSG_NOERROR | MSG_EXCEPT).unwrap();
    assert!(flags.nonblock && flags.no_error && flags.except);
    let flags = parse_message_receive_flags(0).unwrap();
    assert!(!flags.nonblock && !flags.no_error && !flags.except);
    assert_eq!(
        parse_message_receive_flags(0o100_0000),
        Err(abi_linux::Errno::EINVAL)
    );

    let raw = Sembuf {
        sem_num: 3,
        sem_op: -2,
        sem_flg: IPC_NOWAIT as i16 | SEM_UNDO,
    };
    let op = sembuf_to_op(raw);
    assert_eq!(op.sem_num, 3);
    assert_eq!(op.sem_op, -2);
    assert!(op.nowait && op.undo);
    assert!(valid_semaphore_flags(raw.sem_flg));
    assert!(!valid_semaphore_flags(0x40));
}

#[test]
fn message_queue_roundtrip_and_limits() {
    let base = scratch_page();
    let caller = caller();
    let id = message::msgget(IPC_PRIVATE, IPC_CREAT | 0o600, caller).unwrap();
    let payload = b"hello";
    let msgp = base;
    crate::kernel_services::user_mem::write_user::<i64>(msgp, 7).unwrap();
    let mut body =
        crate::kernel_services::user_mem::user_slice_mut(msgp + 8, payload.len()).unwrap();
    body.as_mut_slice().copy_from_slice(payload);
    body.commit().unwrap();
    assert_eq!(
        message::msgsnd(id, msgp, payload.len() as u64, 0, caller),
        Ok(0)
    );
    // An empty receive blocks (reported as WouldBlock without IPC_NOWAIT).
    let flags = parse_message_receive_flags(0).unwrap();
    let recv = base + 0x100;
    let outcome = message::try_msg_recv(id, recv, 32, 7, flags, Frame::default(), caller).unwrap();
    assert_eq!(
        outcome,
        crate::kernel_services::sysvipc::MessageReceiveOutcome::Received(payload.len())
    );
    let out = crate::kernel_services::user_mem::user_slice(recv, 8 + payload.len()).unwrap();
    assert_eq!(i64::from_le_bytes(out[0..8].try_into().unwrap()), 7);
    assert_eq!(&out[8..], payload);
    let outcome = message::try_msg_recv(id, recv, 32, 7, flags, Frame::default(), caller).unwrap();
    assert_eq!(
        outcome,
        crate::kernel_services::sysvipc::MessageReceiveOutcome::WouldBlock
    );
    // Oversized payloads fail with E2BIG unless MSG_NOERROR truncates them.
    let big = base + 0x200;
    let long = [b'x'; 16];
    crate::kernel_services::user_mem::write_user::<i64>(big, 1).unwrap();
    let mut slice = crate::kernel_services::user_mem::user_slice_mut(big + 8, long.len()).unwrap();
    slice.as_mut_slice().copy_from_slice(&long);
    slice.commit().unwrap();
    assert_eq!(
        message::msgsnd(id, big, long.len() as u64, 0, caller),
        Ok(0)
    );
    assert_eq!(
        message::try_msg_recv(id, recv, 4, 1, flags, Frame::default(), caller),
        Err(kernel_core::KernelError::ArgumentListTooLong)
    );
    let trunc = parse_message_receive_flags(MSG_NOERROR).unwrap();
    let outcome = message::try_msg_recv(id, recv, 4, 1, trunc, Frame::default(), caller).unwrap();
    assert_eq!(
        outcome,
        crate::kernel_services::sysvipc::MessageReceiveOutcome::Received(4)
    );
    assert_eq!(message::msgctl(id, IPC_RMID, 0, caller), Ok(0));
}

#[test]
fn semaphore_set_operations_and_undo_flags() {
    let caller = caller();
    let id = semaphore::semget(IPC_PRIVATE, 2, IPC_CREAT | 0o600, caller).unwrap();
    assert_eq!(semaphore::semctl(id, 0, SETVAL, 5, caller), Ok(0));
    assert_eq!(semaphore::semctl(id, 0, GETVAL, 0, caller), Ok(5));
    let ops = [
        crate::kernel_services::sysvipc::SemaphoreOp {
            sem_num: 0,
            sem_op: -2,
            nowait: false,
            undo: false,
        },
        crate::kernel_services::sysvipc::SemaphoreOp {
            sem_num: 1,
            sem_op: 3,
            nowait: false,
            undo: true,
        },
    ];
    assert_eq!(
        semaphore::try_semop_ops(id, &ops, caller.pid),
        Ok(crate::kernel_services::sysvipc::SemaphoreOpOutcome::Applied)
    );
    assert_eq!(semaphore::semctl(id, 0, GETVAL, 0, caller), Ok(3));
    assert_eq!(semaphore::semctl(id, 1, GETVAL, 0, caller), Ok(3));
    let blocked = [crate::kernel_services::sysvipc::SemaphoreOp {
        sem_num: 0,
        sem_op: -4,
        nowait: true,
        undo: false,
    }];
    assert_eq!(
        semaphore::try_semop_ops(id, &blocked, caller.pid),
        Ok(crate::kernel_services::sysvipc::SemaphoreOpOutcome::WouldBlock)
    );
    assert_eq!(semaphore::semctl(id, 0, GETVAL, 0, caller), Ok(3));
    assert_eq!(semaphore::semctl(id, 0, IPC_RMID, 0, caller), Ok(0));
    let second = semaphore::semget(IPC_PRIVATE, 1, IPC_CREAT | 0o600, caller).unwrap();
    assert_eq!(semaphore::semctl(second, 0, IPC_RMID, 0, caller), Ok(0));
}

#[test]
fn pending_completion_hooks_receive_messages_and_apply_semaphores() {
    use crate::kernel_services::process::Pending;
    use kernel_core::arch::x86_64::exceptions::InterruptFrame;
    use kernel_core::task::TaskState;

    crate::dispatch::install_kernel_hooks();
    let _table_guard = crate::kernel_services::process::test_support::TABLE_TEST_LOCK.lock();
    let _pending_guard = crate::kernel_services::process::PENDING_TEST_LOCK.lock();
    crate::kernel_services::process::test_support::clear();
    let base = scratch_page();
    let caller = caller();

    let id = message::msgget(IPC_PRIVATE, IPC_CREAT | 0o600, caller).unwrap();
    crate::kernel_services::user_mem::write_user::<i64>(base, 5).unwrap();
    let mut body = crate::kernel_services::user_mem::user_slice_mut(base + 8, 2).unwrap();
    body.as_mut_slice().copy_from_slice(b"hi");
    body.commit().unwrap();
    message::msgsnd(id, base, 2, 0, caller).unwrap();

    crate::kernel_services::process::test_support::install(0, 42, TaskState::Blocked);
    crate::kernel_services::process::test_support::set_current(0);
    assert!(crate::kernel_services::process::set_pending(
        0,
        Pending::MsgRecv {
            queue: id,
            msgp: base + 0x100,
            msgsz: 8,
            selector: 5,
            flags: crate::kernel_services::sysvipc::MessageReceiveFlags::default(),
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(crate::kernel_services::process::test_support::complete(
        0, &mut frame
    ));
    assert_eq!(frame.rax, 2);
    assert_eq!(
        crate::kernel_services::process::test_support::state(0),
        Some(TaskState::Running)
    );
    let out = crate::kernel_services::user_mem::user_slice(base + 0x100, 10).unwrap();
    assert_eq!(i64::from_le_bytes(out[0..8].try_into().unwrap()), 5);
    assert_eq!(&out[8..10], b"hi");
    assert_eq!(message::msgctl(id, IPC_RMID, 0, caller), Ok(0));

    let sid = semaphore::semget(IPC_PRIVATE, 1, IPC_CREAT | 0o600, caller).unwrap();
    assert_eq!(semaphore::semctl(sid, 0, SETVAL, 0, caller), Ok(0));
    let ops = [crate::kernel_services::sysvipc::SemaphoreOp {
        sem_num: 0,
        sem_op: -1,
        nowait: false,
        undo: false,
    }];
    crate::kernel_services::process::test_support::install(0, 43, TaskState::Blocked);
    crate::kernel_services::process::test_support::set_current(0);
    assert!(crate::kernel_services::process::set_pending(
        0,
        Pending::SemOp {
            set: sid,
            ops: ops.to_vec(),
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(!crate::kernel_services::process::test_support::complete(
        0, &mut frame
    ));
    assert_eq!(
        crate::kernel_services::process::test_support::state(0),
        Some(TaskState::Blocked)
    );
    assert_eq!(semaphore::semctl(sid, 0, SETVAL, 3, caller), Ok(0));
    assert!(crate::kernel_services::process::test_support::complete(
        0, &mut frame
    ));
    assert_eq!(frame.rax, 0);
    assert_eq!(semaphore::semctl(sid, 0, GETVAL, 0, caller), Ok(2));
    assert_eq!(semaphore::semctl(sid, 0, IPC_RMID, 0, caller), Ok(0));
    crate::kernel_services::process::test_support::clear();
}

#[test]
fn syscall_wrappers_track_objects_and_reject_invalid_flags() {
    let id = super::sys_msgget(IPC_PRIVATE as u64, (IPC_CREAT | 0o600) as u64);
    assert!(id >= 0);
    assert_eq!(super::sys_msgctl(id as u64, IPC_RMID as u64, 0), 0);
    assert_eq!(
        super::sys_msgrcv(0, 0, 0, 0, 0o400000),
        abi_linux::Errno::EINVAL.as_i64()
    );
    let sid = super::sys_semget(IPC_PRIVATE as u64, 1, (IPC_CREAT | 0o600) as u64);
    assert!(sid >= 0);
    assert_eq!(super::sys_semctl(sid as u64, 0, IPC_RMID as u64, 0), 0);
    assert_eq!(super::sys_semop(0, 0, 0), abi_linux::Errno::EINVAL.as_i64());
}

/// Map one page inside the modelled low user window for pointer copies.
fn scratch_page() -> u64 {
    use core::ffi::c_void;
    use core::sync::atomic::AtomicUsize;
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
    const ADDR: usize = 0x0071_0000;
    static PAGE: AtomicUsize = AtomicUsize::new(0);
    let mapped = PAGE.load(Ordering::Relaxed);
    if mapped != 0 {
        return mapped as u64;
    }
    // SAFETY: test-only fixed anonymous mapping inside USER_BASE..USER_LIMIT.
    let ptr = unsafe {
        mmap(
            ADDR as *mut c_void,
            0x1000,
            1 | 2,
            0x02 | 0x20 | 0x10_0000,
            -1,
            0,
        )
    };
    assert_eq!(ptr as usize, ADDR);
    PAGE.store(ptr as usize, Ordering::Relaxed);
    ptr as u64
}
