//! Conformance tests for the neutral resource-limit translation.

use abi_linux::structs::Rlimit;

use super::*;

#[test]
fn linux_resource_numbers_map_to_neutral_resources() {
    let expected = [
        (RLIMIT_CPU, Resource::Cpu),
        (RLIMIT_FSIZE, Resource::FileSize),
        (RLIMIT_DATA, Resource::Data),
        (RLIMIT_STACK, Resource::Stack),
        (RLIMIT_CORE, Resource::Core),
        (RLIMIT_RSS, Resource::Rss),
        (RLIMIT_NPROC, Resource::NProcesses),
        (RLIMIT_NOFILE, Resource::NoFile),
        (RLIMIT_MEMLOCK, Resource::MemLock),
        (RLIMIT_AS, Resource::AddressSpace),
        (RLIMIT_LOCKS, Resource::Locks),
        (RLIMIT_SIGPENDING, Resource::SigPending),
        (RLIMIT_MSGQUEUE, Resource::MsgQueue),
        (RLIMIT_NICE, Resource::Nice),
        (RLIMIT_RTPRIO, Resource::RtPriority),
        (RLIMIT_RTTIME, Resource::RtTime),
    ];
    assert_eq!(expected.len(), RLIMIT_COUNT as usize);
    for (number, resource) in expected {
        assert_eq!(resource_for(number), Ok(resource));
    }
    assert_eq!(resource_for(RLIMIT_COUNT), Err(Errno::EINVAL));
    assert_eq!(resource_for(u64::MAX), Err(Errno::EINVAL));
}

#[test]
fn rlimit_layout_round_trips_neutral_resource_limit() {
    let neutral = ResourceLimit {
        current: 128,
        maximum: 4096,
    };
    let linux = to_rlimit(neutral);
    assert_eq!(core::mem::size_of::<Rlimit>(), 16);
    assert_eq!(core::mem::align_of::<Rlimit>(), 8);
    assert_eq!(core::mem::offset_of!(Rlimit, rlim_cur), 0);
    assert_eq!(core::mem::offset_of!(Rlimit, rlim_max), 8);
    assert_eq!(linux.rlim_cur, 128);
    assert_eq!(linux.rlim_max, 4096);
    assert_eq!(from_rlimit(linux), neutral);
    assert_eq!(RLIM_INFINITY, u64::MAX);
}

#[test]
fn neutral_defaults_preserve_the_linux_default_table() {
    assert_eq!(
        default_limit(Resource::Stack),
        ResourceLimit::new(8 * 1024 * 1024, 8 * 1024 * 1024)
    );
    assert_eq!(default_limit(Resource::Core), ResourceLimit::new(0, 0));
    assert_eq!(
        default_limit(Resource::NoFile).current,
        crate::kernel_services::fd::FD_MAX as u64
    );
    assert_eq!(
        default_limit(Resource::MemLock),
        ResourceLimit::new(64 * 1024, 64 * 1024)
    );
    for resource in [
        Resource::Cpu,
        Resource::FileSize,
        Resource::Data,
        Resource::Rss,
        Resource::NProcesses,
        Resource::AddressSpace,
        Resource::Locks,
        Resource::SigPending,
        Resource::MsgQueue,
        Resource::Nice,
        Resource::RtPriority,
        Resource::RtTime,
    ] {
        assert_eq!(default_limit(resource), ResourceLimit::INFINITE);
    }
}
