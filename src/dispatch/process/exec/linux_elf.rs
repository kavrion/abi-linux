//! Linux x86_64 ELF64 executable image parsing for `execve(2)`.
//!
//! The neutral exec service asks the registered image format to parse the
//! main image, any interpreter and large-file prefixes. This module owns the
//! Linux ELF policy: ELF64/x86_64 validation via the neutral `kernel-libs`
//! parser, the single absolute NUL-terminated `PT_INTERP` path within the VFS
//! path limit, non-executable `PT_GNU_STACK` metadata and W^X `PT_LOAD`
//! rejection.

use alloc::string::String;
use alloc::vec::Vec;

use crate::kernel_services::exec::image::{
    ImageFormat, ImageInfo, ImageKind, ImageSegment, SegmentPermissions,
};
use crate::kernel_services::fs::path::MAX_PATH_LEN;
use crate::kernel_services::libs::elf::{
    EHDR_SIZE, ELF_MAGIC, ET_DYN, ET_EXEC, Elf64Header, PHDR_SIZE, PT_GNU_STACK, PT_INTERP,
};
use kernel_core::{KernelError, KernelResult};

/// Convert a validated neutral ELF64 header and image bytes into an
/// [`ImageInfo`] without interpreting ABI-specific headers beyond the basic
/// load-segment table. Used by Linux adapter placement tests.
#[cfg(test)]
pub(crate) fn image_info_from_elf(header: &Elf64Header, elf: &[u8]) -> Option<ImageInfo> {
    header.validate_image(elf).ok()?;
    let kind = match header.e_type {
        ET_EXEC => ImageKind::Fixed,
        ET_DYN => ImageKind::PositionIndependent,
        _ => return None,
    };
    let mut segments = Vec::new();
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        segments.push(ImageSegment {
            offset: phase.p_offset,
            file_size: phase.p_filesz,
            vaddr: phase.p_vaddr,
            mem_size: phase.p_memsz,
            permissions: SegmentPermissions {
                read: phase.is_readable(),
                write: phase.is_writable(),
                execute: phase.is_executable(),
            },
        });
    }
    let table_len = u64::from(header.e_phnum).checked_mul(PHDR_SIZE as u64)?;
    let table_end = header.e_phoff.checked_add(table_len)?;
    let mut phdr_vaddr = None;
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if !phase.is_load() || !phase.is_readable() || phase.p_memsz == 0 {
            continue;
        }
        let file_end = phase.p_offset.checked_add(phase.p_filesz)?;
        if phase.p_offset > header.e_phoff || table_end > file_end {
            continue;
        }
        let delta = header.e_phoff.checked_sub(phase.p_offset)?;
        let vaddr = phase.p_vaddr.checked_add(delta)?;
        let memory_end = phase.p_vaddr.checked_add(phase.p_memsz)?;
        if vaddr.checked_add(table_len)? > memory_end {
            continue;
        }
        phdr_vaddr = Some(vaddr);
        break;
    }
    Some(ImageInfo {
        kind,
        entry: header.e_entry,
        segments,
        interpreter: None,
        phdr_vaddr,
        phnum: u64::from(header.e_phnum),
        executable_stack: false,
    })
}

/// Registered Linux image-format hooks.
pub(super) const FORMAT: ImageFormat = ImageFormat {
    parse: parse_image,
    required_prefix: required_prefix_bytes,
};

/// Parse and validate a Linux x86_64 ELF64 image.
///
/// Non-ELF bytes return `Ok(None)` so other formats (or the script hook) can
/// handle them. Malformed or unsupported ELF images are `ExecFormatError`.
pub(super) fn parse_image(data: &[u8]) -> KernelResult<Option<ImageInfo>> {
    if data.len() < 4 || data[..4] != ELF_MAGIC {
        return Ok(None);
    }
    let header = Elf64Header::parse(data).map_err(|_| KernelError::ExecFormatError)?;
    header
        .validate_image(data)
        .map_err(|_| KernelError::ExecFormatError)?;
    let kind = match header.e_type {
        ET_EXEC => ImageKind::Fixed,
        ET_DYN => ImageKind::PositionIndependent,
        _ => return Err(KernelError::ExecFormatError),
    };

    let mut segments = Vec::new();
    segments
        .try_reserve_exact(usize::from(header.e_phnum))
        .map_err(|_| KernelError::NoMemory)?;
    let mut interpreter = None;
    let mut executable_stack = false;
    for index in 0..usize::from(header.e_phnum) {
        let phase = header
            .program_header(data, index)
            .map_err(|_| KernelError::ExecFormatError)?;
        if phase.p_type == PT_INTERP {
            if interpreter.is_some() {
                return Err(KernelError::ExecFormatError);
            }
            interpreter = Some(parse_interp_path(data, &phase)?);
            continue;
        }
        if phase.p_type == PT_GNU_STACK {
            if phase.is_executable() {
                executable_stack = true;
            }
            continue;
        }
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        if phase.is_writable() && phase.is_executable() {
            return Err(KernelError::ExecFormatError);
        }
        segments.push(ImageSegment {
            offset: phase.p_offset,
            file_size: phase.p_filesz,
            vaddr: phase.p_vaddr,
            mem_size: phase.p_memsz,
            permissions: SegmentPermissions {
                read: phase.is_readable(),
                write: phase.is_writable(),
                execute: phase.is_executable(),
            },
        });
    }

    Ok(Some(ImageInfo {
        kind,
        entry: header.e_entry,
        segments,
        interpreter,
        phdr_vaddr: program_header_vaddr(&header, data),
        phnum: u64::from(header.e_phnum),
        executable_stack,
    }))
}

/// Parse one `PT_INTERP` payload into an absolute UTF-8 path.
///
/// The payload must be NUL-terminated, contain no interior NUL, start with
/// `/` and fit within the VFS path limit including the trailing NUL.
fn parse_interp_path(
    data: &[u8],
    phase: &crate::kernel_services::libs::elf::ProgramHeader,
) -> KernelResult<String> {
    let offset = usize::try_from(phase.p_offset).map_err(|_| KernelError::ExecFormatError)?;
    let len = usize::try_from(phase.p_filesz).map_err(|_| KernelError::ExecFormatError)?;
    if len == 0 || len > MAX_PATH_LEN + 1 {
        return Err(KernelError::ExecFormatError);
    }
    let end = offset
        .checked_add(len)
        .ok_or(KernelError::ExecFormatError)?;
    let bytes = data.get(offset..end).ok_or(KernelError::ExecFormatError)?;
    if bytes.last() != Some(&0) {
        return Err(KernelError::ExecFormatError);
    }
    let name = &bytes[..bytes.len() - 1];
    if name.is_empty() || name[0] != b'/' || name.contains(&0) {
        return Err(KernelError::ExecFormatError);
    }
    let path = core::str::from_utf8(name).map_err(|_| KernelError::ExecFormatError)?;
    let mut out = String::new();
    out.try_reserve_exact(path.len())
        .map_err(|_| KernelError::NoMemory)?;
    out.push_str(path);
    Ok(out)
}

/// Virtual address of the program-header table covered by a readable
/// `PT_LOAD` segment, before any load bias.
fn program_header_vaddr(header: &Elf64Header, elf: &[u8]) -> Option<u64> {
    let table_len = u64::from(header.e_phnum).checked_mul(PHDR_SIZE as u64)?;
    let table_end = header.e_phoff.checked_add(table_len)?;
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if !phase.is_load() || !phase.is_readable() || phase.p_memsz == 0 {
            continue;
        }
        let file_end = phase.p_offset.checked_add(phase.p_filesz)?;
        if phase.p_offset > header.e_phoff || table_end > file_end {
            continue;
        }
        let delta = header.e_phoff.checked_sub(phase.p_offset)?;
        let vaddr = phase.p_vaddr.checked_add(delta)?;
        let memory_end = phase.p_vaddr.checked_add(phase.p_memsz)?;
        if vaddr.checked_add(table_len)? > memory_end {
            return None;
        }
        return Some(vaddr);
    }
    None
}

/// Compute the leading file bytes required by a large Linux ELF image.
///
/// The probe must contain the ELF header and the program-header table. The
/// returned prefix covers the header, the table and every `PT_LOAD` file
/// range, preserving the historical behavior of loading only the executable
/// prefix of binaries with trailing debug data.
pub(super) fn required_prefix_bytes(
    prefix: &[u8],
    file_size: u64,
    max_bytes: u64,
) -> KernelResult<Option<u64>> {
    if prefix.len() < 4 || prefix[..4] != ELF_MAGIC {
        return Ok(None);
    }
    let header = Elf64Header::parse(prefix).map_err(|_| KernelError::ExecFormatError)?;
    header
        .validate()
        .map_err(|_| KernelError::ExecFormatError)?;
    let table_size = u64::from(header.e_phnum)
        .checked_mul(PHDR_SIZE as u64)
        .ok_or(KernelError::ExecFormatError)?;
    let table_end = header
        .e_phoff
        .checked_add(table_size)
        .ok_or(KernelError::ExecFormatError)?;
    if table_end > file_size || table_end > max_bytes || table_end > prefix.len() as u64 {
        return Err(KernelError::ExecFormatError);
    }
    let mut needed = table_end.max(EHDR_SIZE as u64);
    for index in 0..usize::from(header.e_phnum) {
        let phase = header
            .program_header(prefix, index)
            .map_err(|_| KernelError::ExecFormatError)?;
        if phase.p_filesz == 0 {
            continue;
        }
        let end = phase
            .p_offset
            .checked_add(phase.p_filesz)
            .ok_or(KernelError::ExecFormatError)?;
        if end > file_size || end > max_bytes {
            return Err(KernelError::ExecFormatError);
        }
        needed = needed.max(end);
    }
    Ok(Some(needed))
}
