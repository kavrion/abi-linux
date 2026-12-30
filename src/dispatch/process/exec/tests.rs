//! Host tests for the Linux execution format: ELF interpreter paths, image
//! validation, large-file prefix sizing, `AT_*` auxv profile and SysV stack
//! contents.

use super::auxv::{
    self, AT_BASE, AT_CLKTCK, AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_GID, AT_HWCAP, AT_NULL,
    AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_RANDOM, AT_SECURE, AT_UID, CLKTCK, DYNAMIC_PAIRS,
    HWCAP_BASE, STATIC_PAIRS,
};
use super::linux_elf;
use crate::kernel_services::exec::stack::{self, AuxvInput, AuxvPair, StackFrame, StackKind};
use crate::kernel_services::exec::test_support::{
    build_image, read_u64, segment, static_pie_image,
};
use crate::kernel_services::libs::elf::{
    EHDR_SIZE, ET_DYN, ET_EXEC, PF_R, PF_W, PF_X, PHDR_SIZE, PT_GNU_STACK, PT_INTERP, PT_LOAD,
};
use crate::kernel_services::process::{CapabilitySets, Credentials, ExecImage, FilePrivilege};
use crate::kernel_services::user::{
    USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_TOP, USER_STACK_BOTTOM, USER_STACK_TOP,
};
use crate::security_uapi::file_caps::FileCapability;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use kernel_core::KernelError;
use kernel_core::sync::SpinLock;
use kernel_core::user_space::USER_HIGH_BASE;

/// Serializes tests that publish a pending exec auxv identity.
static AUXV_TEST_LOCK: SpinLock<()> = SpinLock::new(());

fn image_with_interp(path: &[u8]) -> Vec<u8> {
    let path_offset = EHDR_SIZE + 2 * PHDR_SIZE;
    let mut bytes = build_image(
        ET_DYN,
        0,
        &[
            segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x200),
            segment(PT_INTERP, PF_R, path_offset as u64, 0, path.len() as u64),
        ],
        0x1000.max(path_offset + path.len()),
    );
    bytes[path_offset..path_offset + path.len()].copy_from_slice(path);
    bytes
}

fn parsed(image: &[u8]) -> crate::kernel_services::exec::image::ImageInfo {
    linux_elf::parse_image(image)
        .expect("parse result")
        .expect("recognized ELF")
}

fn base_auxv() -> AuxvInput {
    AuxvInput {
        page_size: 4096,
        phdr: 0x0040_0040,
        phnum: 4,
        base: USER_HIGH_BASE,
        entry: 0x0040_0100,
        execfn: 0,
        random: 0,
    }
}

/// Parse only the auxv pairs out of a built high stack.
fn parsed_auxv(stack: &StackFrame) -> BTreeMap<u64, u64> {
    let bytes = &stack.bytes;
    let argc = usize::try_from(read_u64(bytes, 0)).expect("argc");
    let mut cursor = 8 + (argc + 1) * 8;
    loop {
        let pointer = read_u64(bytes, cursor);
        cursor += 8;
        if pointer == 0 {
            break;
        }
    }
    let mut seen = BTreeMap::new();
    while cursor + 16 <= bytes.len() {
        let key = read_u64(bytes, cursor);
        let value = read_u64(bytes, cursor + 8);
        cursor += 16;
        if key == AT_NULL {
            break;
        }
        seen.insert(key, value);
    }
    seen
}

fn build_linux_stack(
    image: &[u8],
    argv: &[String],
    envp: &[String],
    execfn: &str,
    random: &[u8; 16],
) -> StackFrame {
    let info = parsed(image);
    let plan = crate::kernel_services::dynamic::plan_main_image(&info).expect("plan");
    let profile = auxv::profile(StackKind::Dynamic).expect("dynamic profile");
    stack::build_with_profile(
        profile,
        argv,
        envp,
        Some(execfn),
        Some(random),
        AuxvInput {
            page_size: 4096,
            phdr: plan.phdr,
            phnum: plan.phnum,
            base: 0,
            entry: plan.entry,
            execfn: 0,
            random: 0,
        },
        USER_HIGH_STACK_TOP,
        USER_HIGH_STACK_BOTTOM,
    )
    .expect("stack")
}

fn unprivileged_credentials() -> Credentials {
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

fn file_capability_image(cap: u32) -> ExecImage {
    let capability = FileCapability {
        permitted: 1u64 << cap,
        inheritable: 0,
        effective: true,
        revision: 2,
        rootid: 0,
    };
    ExecImage {
        file_privilege: Some(FilePrivilege {
            data: capability.encode_v2().to_vec(),
        }),
        ..ExecImage::default()
    }
}

fn build_static_linux_stack(argv: &[String], envp: &[String], random: &[u8; 16]) -> StackFrame {
    let profile = auxv::profile(StackKind::Static).expect("static profile");
    stack::build_with_profile(
        profile,
        argv,
        envp,
        None,
        Some(random),
        AuxvInput {
            page_size: 4096,
            ..AuxvInput::default()
        },
        USER_STACK_TOP,
        USER_STACK_BOTTOM,
    )
    .expect("static stack")
}

#[test]
fn interpreter_path_is_absolute_nul_terminated_and_bounded() {
    let valid = b"/lib64/ld-linux-x86-64.so.2\0";
    let image = image_with_interp(valid);
    let info = parsed(&image);
    assert_eq!(
        info.interpreter.as_deref(),
        Some("/lib64/ld-linux-x86-64.so.2")
    );

    let mut interior = valid.to_vec();
    interior[3] = 0;
    let image = image_with_interp(&interior);
    assert_eq!(
        linux_elf::parse_image(&image),
        Err(KernelError::ExecFormatError)
    );

    let image = image_with_interp(&valid[..valid.len() - 1]);
    assert_eq!(
        linux_elf::parse_image(&image),
        Err(KernelError::ExecFormatError)
    );

    let image = image_with_interp(b"relative/interp\0");
    assert_eq!(
        linux_elf::parse_image(&image),
        Err(KernelError::ExecFormatError)
    );

    let mut too_long = vec![b'a'; 4097];
    too_long[0] = b'/';
    too_long.push(0);
    let image = image_with_interp(&too_long);
    assert_eq!(
        linux_elf::parse_image(&image),
        Err(KernelError::ExecFormatError)
    );

    let path_offset = EHDR_SIZE + 3 * PHDR_SIZE;
    let mut duplicate = build_image(
        ET_DYN,
        0,
        &[
            segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x200),
            segment(PT_INTERP, PF_R, path_offset as u64, 0, 3),
            segment(PT_INTERP, PF_R, (path_offset + 3) as u64, 0, 3),
        ],
        0x1000,
    );
    duplicate[path_offset..path_offset + 6].copy_from_slice(b"/a\0/b\0");
    assert_eq!(
        linux_elf::parse_image(&duplicate),
        Err(KernelError::ExecFormatError)
    );
}

#[test]
fn non_elf_bytes_are_not_this_format_and_malformed_elf_is_rejected() {
    assert_eq!(linux_elf::parse_image(b"#!/bin/sh\n"), Ok(None));
    assert_eq!(
        linux_elf::parse_image(b"\x7fELF"),
        Err(KernelError::ExecFormatError)
    );
}

#[test]
fn executable_stack_and_writable_executable_segments_are_recorded_or_rejected() {
    let stack_request = build_image(
        ET_EXEC,
        0x0040_0000,
        &[
            segment(PT_LOAD, PF_R | PF_X, 0, 0x0040_0000, 0x100),
            segment(PT_GNU_STACK, PF_R | PF_W | PF_X, 0, 0, 0),
        ],
        0x1000,
    );
    let info = parsed(&stack_request);
    assert!(info.executable_stack);

    let rwx = build_image(
        ET_EXEC,
        0x0040_0000,
        &[segment(PT_LOAD, PF_R | PF_W | PF_X, 0, 0x0040_0000, 0x100)],
        0x1000,
    );
    assert_eq!(
        linux_elf::parse_image(&rwx),
        Err(KernelError::ExecFormatError)
    );
}

#[test]
fn required_prefix_covers_headers_and_load_segments() {
    let image = build_image(
        ET_EXEC,
        0x0040_0000,
        &[segment(PT_LOAD, PF_R | PF_X, 0x100, 0x0040_0000, 0x100)],
        0x200,
    );
    assert_eq!(
        linux_elf::required_prefix_bytes(&image, 0x800, 0x400),
        Ok(Some(0x200))
    );
    assert_eq!(
        linux_elf::required_prefix_bytes(&image, 0x800, 0x100),
        Err(KernelError::ExecFormatError)
    );
    assert_eq!(
        linux_elf::required_prefix_bytes(b"not-elf", 0x800, 0x400),
        Ok(None)
    );
}

#[test]
fn dynamic_stack_is_aligned_and_carries_the_full_auxv() {
    let _lock = AUXV_TEST_LOCK.lock();
    let argv = [String::from("hello-dyn"), String::from("argument")];
    let envp = [String::from("PATH=/bin"), String::from("X=1")];
    let execfn = "/usr/bin/hello-dyn";
    let random = [0x5au8; 16];
    let profile = auxv::profile(StackKind::Dynamic).expect("profile");
    assert_eq!(profile.pairs, DYNAMIC_PAIRS);
    let stack = stack::build_with_profile(
        profile,
        &argv,
        &envp,
        Some(execfn),
        Some(&random),
        base_auxv(),
        USER_HIGH_STACK_TOP,
        USER_HIGH_STACK_BOTTOM,
    )
    .expect("stack");

    assert!(stack.start.is_multiple_of(16));
    assert_eq!(stack.start + stack.bytes.len() as u64, USER_HIGH_STACK_TOP);
    assert!(stack.start >= USER_HIGH_STACK_BOTTOM);

    let bytes = &stack.bytes;
    let read_string = |pointer: u64| {
        let offset = (pointer - stack.start) as usize;
        let nul = offset
            + bytes[offset..]
                .iter()
                .position(|byte| *byte == 0)
                .expect("NUL");
        &bytes[offset..nul]
    };

    assert_eq!(read_u64(bytes, 0), 2);
    let mut cursor = 8;
    for expected in &argv {
        assert_eq!(read_string(read_u64(bytes, cursor)), expected.as_bytes());
        cursor += 8;
    }
    assert_eq!(read_u64(bytes, cursor), 0);
    cursor += 8;
    for expected in &envp {
        assert_eq!(read_string(read_u64(bytes, cursor)), expected.as_bytes());
        cursor += 8;
    }
    assert_eq!(read_u64(bytes, cursor), 0);

    let seen = parsed_auxv(&stack);
    assert_eq!(seen.get(&AT_PHDR), Some(&0x0040_0040));
    assert_eq!(seen.get(&AT_PHENT), Some(&(PHDR_SIZE as u64)));
    assert_eq!(seen.get(&AT_PHNUM), Some(&4));
    assert_eq!(seen.get(&AT_PAGESZ), Some(&4096));
    assert_eq!(seen.get(&AT_BASE), Some(&USER_HIGH_BASE));
    assert_eq!(seen.get(&AT_ENTRY), Some(&0x0040_0100));
    assert_eq!(seen.get(&AT_HWCAP), Some(&HWCAP_BASE));
    assert_eq!(seen.get(&AT_CLKTCK), Some(&CLKTCK));
    assert_eq!(seen.get(&AT_SECURE), Some(&0));

    let random_pointer = *seen.get(&AT_RANDOM).expect("AT_RANDOM");
    let random_offset = (random_pointer - stack.start) as usize;
    assert_eq!(&bytes[random_offset..random_offset + 16], &random);
    let execfn_pointer = *seen.get(&AT_EXECFN).expect("AT_EXECFN");
    assert_eq!(read_string(execfn_pointer), execfn.as_bytes());
}

#[test]
fn static_profile_reports_pagesz_random_default_identity_and_terminator() {
    let _lock = AUXV_TEST_LOCK.lock();
    let profile = auxv::profile(StackKind::Static).expect("profile");
    assert_eq!(profile.pairs, STATIC_PAIRS);
    let mut pairs = [AuxvPair::default(); STATIC_PAIRS];
    (profile.fill)(
        &AuxvInput {
            page_size: 4096,
            random: 0x0040_1234,
            ..AuxvInput::default()
        },
        &mut pairs,
    );
    assert_eq!(
        pairs,
        [
            AuxvPair {
                tag: AT_PAGESZ,
                value: 4096
            },
            AuxvPair {
                tag: AT_UID,
                value: 0
            },
            AuxvPair {
                tag: AT_EUID,
                value: 0
            },
            AuxvPair {
                tag: AT_GID,
                value: 0
            },
            AuxvPair {
                tag: AT_EGID,
                value: 0
            },
            AuxvPair {
                tag: AT_SECURE,
                value: 0
            },
            AuxvPair {
                tag: AT_RANDOM,
                value: 0x0040_1234
            },
            AuxvPair {
                tag: AT_NULL,
                value: 0
            },
        ]
    );
}

#[test]
fn static_stack_carries_pagesz_and_in_frame_at_random_bytes() {
    let _lock = AUXV_TEST_LOCK.lock();
    let argv = [String::from("static"), String::from("arg")];
    let envp = [String::from("PATH=/bin")];
    let random = [0x3cu8; 16];
    let stack = build_static_linux_stack(&argv, &envp, &random);

    assert!(stack.start.is_multiple_of(16));
    assert_eq!(stack.start + stack.bytes.len() as u64, USER_STACK_TOP);
    assert!(stack.start >= USER_STACK_BOTTOM);

    let seen = parsed_auxv(&stack);
    assert_eq!(seen.get(&AT_PAGESZ), Some(&4096));
    let stack_end = stack.start + stack.bytes.len() as u64;
    let random_pointer = *seen.get(&AT_RANDOM).expect("AT_RANDOM");
    assert!((stack.start..stack_end).contains(&random_pointer));
    let offset = (random_pointer - stack.start) as usize;
    assert_eq!(&stack.bytes[offset..offset + 16], &random);
}

#[test]
fn static_pie_stack_carries_self_relocation_auxv() {
    let _lock = AUXV_TEST_LOCK.lock();
    let image = static_pie_image();
    let info = parsed(&image);
    assert_eq!(info.interpreter, None);
    let argv = [String::from("ldconfig")];
    let envp = [String::from("PATH=/usr/bin")];
    let execfn = "/usr/bin/ldconfig";
    let random = [0x5au8; 16];
    let stack = build_linux_stack(&image, &argv, &envp, execfn, &random);
    let plan = crate::kernel_services::dynamic::plan_main_image(&info).expect("plan");

    assert!(stack.start.is_multiple_of(16));
    assert_eq!(stack.start + stack.bytes.len() as u64, USER_HIGH_STACK_TOP);
    assert!(stack.start >= USER_HIGH_STACK_BOTTOM);

    let seen = parsed_auxv(&stack);
    assert_eq!(seen.get(&AT_PHDR), Some(&plan.phdr));
    assert_eq!(seen.get(&AT_PHENT), Some(&(PHDR_SIZE as u64)));
    assert_eq!(seen.get(&AT_PHNUM), Some(&plan.phnum));
    assert_eq!(seen.get(&AT_PAGESZ), Some(&4096));
    assert_eq!(seen.get(&AT_BASE), Some(&0));
    assert_eq!(seen.get(&AT_ENTRY), Some(&plan.entry));
    assert_eq!(seen.get(&AT_HWCAP), Some(&HWCAP_BASE));
    assert_eq!(seen.get(&AT_CLKTCK), Some(&CLKTCK));
    assert_eq!(seen.get(&AT_SECURE), Some(&0));

    let stack_end = stack.start + stack.bytes.len() as u64;
    let random_pointer = *seen.get(&AT_RANDOM).expect("AT_RANDOM");
    assert!((stack.start..stack_end).contains(&random_pointer));
    let offset = (random_pointer - stack.start) as usize;
    assert_eq!(&stack.bytes[offset..offset + 16], &random);

    let execfn_pointer = *seen.get(&AT_EXECFN).expect("AT_EXECFN");
    assert!((stack.start..stack_end).contains(&execfn_pointer));
    let offset = (execfn_pointer - stack.start) as usize;
    let nul = offset
        + stack.bytes[offset..]
            .iter()
            .position(|byte| *byte == 0)
            .expect("NUL");
    assert_eq!(&stack.bytes[offset..nul], execfn.as_bytes());
}

#[test]
fn auxv_reports_secure_and_ids_for_setuid_file_cap_and_normal_execs() {
    let _lock = AUXV_TEST_LOCK.lock();
    let argv = [String::from("prog")];
    let envp = [String::from("PATH=/bin")];
    let old = unprivileged_credentials();
    let dynamic_image = static_pie_image();
    let cases = [
        (
            "normal",
            ExecImage::default(),
            0u64,
            1000u64,
            1000u64,
            2000u64,
            2000u64,
        ),
        (
            "setuid",
            ExecImage {
                setuid: true,
                uid: 0,
                ..ExecImage::default()
            },
            1,
            1000,
            0,
            2000,
            2000,
        ),
        (
            "filecap",
            file_capability_image(kavrion_abi::caps::CHOWN),
            1,
            1000,
            1000,
            2000,
            2000,
        ),
    ];

    for (label, image, secure, uid, euid, gid, egid) in cases {
        let (next, _, planned_secure) =
            crate::security_uapi::file_caps::plan_exec_credentials(&old, &image, false);
        assert_eq!(planned_secure, secure != 0, "{label}");
        let identity =
            auxv::ExecIdentity::new(next.uid, next.euid, next.gid, next.egid, planned_secure);
        let guard = auxv::begin_exec(identity);
        let dynamic = build_linux_stack(&dynamic_image, &argv, &envp, "/usr/bin/prog", &[0x5a; 16]);
        let seen = parsed_auxv(&dynamic);
        assert_eq!(seen.get(&AT_SECURE), Some(&secure), "{label} dynamic");
        assert_eq!(seen.get(&AT_UID), Some(&uid), "{label} dynamic");
        assert_eq!(seen.get(&AT_EUID), Some(&euid), "{label} dynamic");
        assert_eq!(seen.get(&AT_GID), Some(&gid), "{label} dynamic");
        assert_eq!(seen.get(&AT_EGID), Some(&egid), "{label} dynamic");
        drop(guard);

        let guard = auxv::begin_exec(identity);
        let static_stack = build_static_linux_stack(&argv, &envp, &[0x5a; 16]);
        let seen = parsed_auxv(&static_stack);
        assert_eq!(seen.get(&AT_SECURE), Some(&secure), "{label} static");
        assert_eq!(seen.get(&AT_UID), Some(&uid), "{label} static");
        assert_eq!(seen.get(&AT_EUID), Some(&euid), "{label} static");
        assert_eq!(seen.get(&AT_GID), Some(&gid), "{label} static");
        assert_eq!(seen.get(&AT_EGID), Some(&egid), "{label} static");
        drop(guard);
    }
}

#[test]
fn auxv_identity_refresh_tracks_interpreter_and_guard_clears_pending() {
    let _lock = AUXV_TEST_LOCK.lock();
    let argv = [String::from("script")];
    let envp = [String::new()];
    let initial = auxv::ExecIdentity::new(1000, 1000, 2000, 2000, false);
    let interpreter = auxv::ExecIdentity::new(1000, 0, 2000, 2000, true);
    let guard = auxv::begin_exec(initial);
    auxv::refresh_exec(interpreter);
    let seen = parsed_auxv(&build_static_linux_stack(&argv, &envp, &[0x5a; 16]));
    assert_eq!(seen.get(&AT_SECURE), Some(&1));
    assert_eq!(seen.get(&AT_EUID), Some(&0));
    drop(guard);

    let seen = parsed_auxv(&build_static_linux_stack(&argv, &envp, &[0x5a; 16]));
    assert_eq!(seen.get(&AT_SECURE), Some(&0));
    assert_eq!(seen.get(&AT_UID), Some(&0));
    assert_eq!(seen.get(&AT_EUID), Some(&0));
}

#[test]
fn dynamic_main_auxv_keeps_interpreter_base() {
    let _lock = AUXV_TEST_LOCK.lock();
    let path = b"/lib64/ld-linux-x86-64.so.2\0";
    let image = image_with_interp(path);
    let info = parsed(&image);
    let plan = crate::kernel_services::dynamic::plan_main_image(&info).expect("main plan");
    let profile = auxv::profile(StackKind::Dynamic).expect("profile");
    let mut pairs = [AuxvPair::default(); DYNAMIC_PAIRS];
    (profile.fill)(
        &AuxvInput {
            page_size: 4096,
            phdr: plan.phdr,
            phnum: plan.phnum,
            base: USER_HIGH_BASE,
            entry: plan.entry,
            execfn: 0,
            random: 0,
        },
        &mut pairs,
    );
    let base = pairs
        .iter()
        .find(|pair| pair.tag == AT_BASE)
        .expect("AT_BASE");
    let entry = pairs
        .iter()
        .find(|pair| pair.tag == AT_ENTRY)
        .expect("AT_ENTRY");
    let phdr = pairs
        .iter()
        .find(|pair| pair.tag == AT_PHDR)
        .expect("AT_PHDR");
    assert_eq!(base.value, USER_HIGH_BASE);
    assert_eq!(phdr.value, plan.phdr);
    assert_eq!(entry.value, plan.entry);
}

#[test]
fn install_hooks_registers_the_linux_exec_contracts() {
    super::install_hooks();
    assert!(crate::kernel_services::exec::exec_hooks_registered());
}

#[test]
fn linux_exec_map_policy_allows_only_anonymous_private_wx() {
    use crate::kernel_services::process::{Vma, VmaTable, allows_write_execute};
    use kernel_core::sync::SpinLock;
    static POLICY_LOCK: SpinLock<()> = SpinLock::new(());

    let _guard = POLICY_LOCK.lock();
    super::install_hooks();
    let mut table = VmaTable::new();
    let anon = Vma::anon(0x1000, 0x2000, 1);
    let file = Vma::file(0x3000, 0x4000, 1, (7, 42), 0x3000);
    let shared_anon = Vma::anon(0x5000, 0x6000, 1).with_shared(true);
    assert_eq!(table.insert(anon), Ok(()));
    assert_eq!(table.insert(file), Ok(()));
    assert_eq!(table.insert(shared_anon), Ok(()));
    assert!(allows_write_execute(&anon));
    assert!(!allows_write_execute(&file));
    assert!(!allows_write_execute(&shared_anon));
    assert_eq!(table.protect_range(0x1000, 0x2000, 7), Ok(()));
    assert_eq!(
        table.protect_range(0x3000, 0x4000, 7),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        table.protect_range(0x5000, 0x6000, 7),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(table.get(0), Some(Vma::anon(0x1000, 0x2000, 7)));
    super::install_hooks();
}

#[test]
fn image_info_from_elf_builds_a_neutral_plan() {
    let image = build_image(
        ET_DYN,
        0x2000,
        &[segment(PT_LOAD, PF_R | PF_X, 0, 0x2000, 0x100)],
        0x1000,
    );
    let header = crate::kernel_services::libs::elf::Elf64Header::parse(&image).expect("header");
    let info = linux_elf::image_info_from_elf(&header, &image).expect("image info");
    assert_eq!(info.entry, 0x2000);
    assert_eq!(info.segments.len(), 1);
    assert!(info.segments[0].permissions.execute);
    let plan = crate::kernel_services::dynamic::plan_main_image(&info).expect("plan");
    assert_eq!(plan.entry, kernel_core::arch::USER_BASE);
}
