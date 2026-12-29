//! Linux `#!` script interpretation for `execve(2)`.
//!
//! The service layer exposes a neutral exec-format hook and only owns the
//! mechanical image loading and path resolution. This module owns the Linux
//! script contract: the `#!` prefix, the 256-byte header window
//! (`BINPRM_BUF_SIZE`), the four-level recursion limit and the
//! `[interpreter, optional_arg?, script, original argv[1..]...]` layout.

use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::{KernelError, KernelResult};

/// Maximum nesting of `#!` script interpreters (Linux `binfmt_script`).
const MAX_SCRIPT_DEPTH: u8 = 4;
/// Linux `BINPRM_BUF_SIZE`: maximum shebang/header window considered.
const BINPRM_BUF_SIZE: usize = 256;
/// Maximum shebang line bytes considered (Linux `BINPRM_BUF_SIZE`).
const MAX_SHEBANG_BYTES: usize = BINPRM_BUF_SIZE;

/// Parse a Linux `#!` header and build the interpreter invocation.
///
/// Returns `Ok(None)` when `data` is not a script so the service can continue
/// with the next image format. A valid script yields the interpreter path
/// (prefixed with the process logical root when needed) and the Linux argv
/// layout. Malformed script headers are `ExecFormatError`; exceeding
/// `MAX_SCRIPT_DEPTH` is `SymlinkLoop`.
pub(super) fn linux_script_invocation(
    data: &[u8],
    script_global: &str,
    fs_root: &str,
    argv: &[String],
    depth: u8,
) -> KernelResult<Option<(String, Vec<String>)>> {
    if data.len() < 2 || &data[..2] != b"#!" {
        return Ok(None);
    }
    if depth >= MAX_SCRIPT_DEPTH {
        return Err(KernelError::SymlinkLoop);
    }
    let scan = &data[2..data.len().min(2 + MAX_SHEBANG_BYTES)];
    let line_len = scan
        .iter()
        .position(|&byte| byte == b'\n')
        .unwrap_or(scan.len());
    let mut line = &scan[..line_len];
    if let Some(stripped) = line.strip_suffix(b"\r") {
        line = stripped;
    }
    let mut index = 0usize;
    while index < line.len() && matches!(line[index], b' ' | b'\t') {
        index += 1;
    }
    let start = index;
    while index < line.len() && !matches!(line[index], b' ' | b'\t') {
        index += 1;
    }
    if index == start || line[start] != b'/' {
        return Err(KernelError::ExecFormatError);
    }
    let interpreter = ascii_field(&line[start..index])?;
    let interpreter_name = ascii_field(&line[start..index])?;
    while index < line.len() && matches!(line[index], b' ' | b'\t') {
        index += 1;
    }
    let optional = (index < line.len())
        .then(|| ascii_field(&line[index..]))
        .transpose()?;
    let interpreter_global = if fs_root == "/" {
        interpreter
    } else {
        let mut global = String::new();
        global
            .try_reserve_exact(fs_root.len() + interpreter.len())
            .map_err(|_| KernelError::NoMemory)?;
        global.push_str(fs_root.trim_end_matches('/'));
        global.push_str(&interpreter);
        global
    };
    let script_logical = crate::kernel_services::vfs::root_relative_global(fs_root, script_global)?;
    let extra = usize::from(optional.is_some()) + 1 + argv.len().saturating_sub(1);
    let mut new_argv = Vec::new();
    new_argv
        .try_reserve_exact(1 + extra)
        .map_err(|_| KernelError::NoMemory)?;
    new_argv.push(interpreter_name);
    if let Some(optional) = optional {
        new_argv.push(optional);
    }
    new_argv.push(script_logical);
    for arg in argv.iter().skip(1) {
        let mut copied = String::new();
        copied
            .try_reserve_exact(arg.len())
            .map_err(|_| KernelError::NoMemory)?;
        copied.push_str(arg);
        new_argv.push(copied);
    }
    Ok(Some((interpreter_global, new_argv)))
}

fn ascii_field(bytes: &[u8]) -> KernelResult<String> {
    let text = core::str::from_utf8(bytes).map_err(|_| KernelError::ExecFormatError)?;
    let mut out = String::new();
    out.try_reserve_exact(text.len())
        .map_err(|_| KernelError::NoMemory)?;
    out.push_str(text);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| String::from(*value)).collect()
    }

    #[test]
    fn non_script_data_passes_to_the_next_format() {
        assert_eq!(
            linux_script_invocation(b"\x7fELF", "/bin/tool", "/", &args(&["tool"]), 0),
            Ok(None)
        );
    }

    #[test]
    fn shebang_builds_the_linux_argv_layout() {
        let (interpreter, argv) = linux_script_invocation(
            b"#!/bin/sh -e\nignored\n",
            "/scripts/run",
            "/",
            &args(&["run", "one", "two"]),
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(interpreter, "/bin/sh");
        assert_eq!(argv, args(&["/bin/sh", "-e", "/scripts/run", "one", "two"]));
    }

    #[test]
    fn shebang_interpreter_is_prefixed_with_the_logical_root() {
        let (interpreter, argv) = linux_script_invocation(
            b"#! /bin/sh\r\n",
            "/mnt/scripts/run",
            "/mnt",
            &args(&["run", "x"]),
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(interpreter, "/mnt/bin/sh");
        assert_eq!(argv, args(&["/bin/sh", "/scripts/run", "x"]));
    }

    #[test]
    fn shebang_enforces_depth_prefix_and_encoding_contracts() {
        assert_eq!(
            linux_script_invocation(b"#!/bin/sh\n", "/s", "/", &args(&["s"]), 4),
            Err(KernelError::SymlinkLoop)
        );
        assert_eq!(
            linux_script_invocation(b"#!bin/sh\n", "/s", "/", &args(&["s"]), 0),
            Err(KernelError::ExecFormatError)
        );
        assert_eq!(
            linux_script_invocation(b"#!\xff/bin/sh\n", "/s", "/", &args(&["s"]), 0),
            Err(KernelError::ExecFormatError)
        );
    }

    #[test]
    fn shebang_line_window_is_limited() {
        // The interpreter field never extends past the 256-byte scan window.
        let mut header = Vec::from(&b"#!/"[..]);
        header.extend(core::iter::repeat_n(b'a', MAX_SHEBANG_BYTES + 32));
        let (interpreter, _) = linux_script_invocation(&header, "/s", "/", &args(&["s"]), 0)
            .unwrap()
            .unwrap();
        assert_eq!(interpreter.len(), MAX_SHEBANG_BYTES);
        assert!(interpreter.starts_with('/'));
    }
}
