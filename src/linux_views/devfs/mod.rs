//! Linux devtmpfs view installed into the neutral `kernel-fs` container.
//!
//! This module supplies the Linux fixed-device catalog (names, permission
//! modes, major/minor numbers, static `pts`/`shm` directories and the TPM
//! descriptor) plus the standard `/dev/fd` and `/dev/stdin|stdout|stderr`
//! compatibility links. The tree mechanics, dynamic block/character/symlink
//! registries and the neutral fallback catalog live in `kernel-fs`.

use crate::kernel_services::fs::devfs::{DevCatalog, FixedDir, FixedKind, FixedNode, TpmNode};
use crate::kernel_services::fs::devfs::{
    clear_catalog, clear_static_links, set_catalog, set_static_links,
};

pub use crate::kernel_services::fs::devfs::{
    DevFs, StaticLink, block_device, block_device_names, block_device_numbers, block_device_size,
    catalog, char_device, char_device_names, char_device_numbers, clear_console_io,
    fixed_device_numbers, register_block_device, register_char_device, reset_block_devices,
    reset_char_devices, reset_symlinks, set_console_io, unregister_block_device,
    unregister_char_device,
};

/// Standard Linux compatibility links under `/dev`.
pub const STATIC_LINKS: &[StaticLink] = &[
    StaticLink {
        name: "fd",
        target: "/proc/self/fd",
    },
    StaticLink {
        name: "stdin",
        target: "/proc/self/fd/0",
    },
    StaticLink {
        name: "stdout",
        target: "/proc/self/fd/1",
    },
    StaticLink {
        name: "stderr",
        target: "/proc/self/fd/2",
    },
];

const NODES: [FixedNode; 11] = [
    FixedNode {
        name: "console",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 5,
        minor: 1,
    },
    FixedNode {
        name: "full",
        kind: FixedKind::Full,
        permissions: 0o666,
        major: 1,
        minor: 7,
    },
    FixedNode {
        name: "null",
        kind: FixedKind::Null,
        permissions: 0o666,
        major: 1,
        minor: 3,
    },
    FixedNode {
        name: "ptmx",
        kind: FixedKind::Ptmx,
        permissions: 0o666,
        major: 5,
        minor: 2,
    },
    FixedNode {
        name: "random",
        kind: FixedKind::Random,
        permissions: 0o666,
        major: 1,
        minor: 8,
    },
    FixedNode {
        name: "tty",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 5,
        minor: 0,
    },
    FixedNode {
        name: "tty0",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 4,
        minor: 0,
    },
    FixedNode {
        name: "tty1",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 4,
        minor: 1,
    },
    FixedNode {
        name: "ttyS0",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 4,
        minor: 64,
    },
    FixedNode {
        name: "urandom",
        kind: FixedKind::Random,
        permissions: 0o666,
        major: 1,
        minor: 9,
    },
    FixedNode {
        name: "zero",
        kind: FixedKind::Zero,
        permissions: 0o666,
        major: 1,
        minor: 5,
    },
];

const DIRS: [FixedDir; 2] = [
    FixedDir {
        name: "pts",
        mode: 0o755,
    },
    FixedDir {
        name: "shm",
        mode: 0o1777,
    },
];

static LINUX_CATALOG: DevCatalog = DevCatalog {
    nodes: &NODES,
    dirs: &DIRS,
    extra_numbers: &[],
    tpm: Some(TpmNode {
        name: "tpm0",
        major: 10,
        minor: 224,
    }),
    block_major: 253,
    block_permissions: 0o660,
    char_permissions: 0o600,
    root_permissions: 0o755,
};

/// Install the Linux devtmpfs fixed-device catalog only.
pub fn install_catalog() {
    set_catalog(&LINUX_CATALOG);
}

/// Install the Linux devtmpfs catalog and compatibility links.
pub fn install() {
    install_catalog();
    set_static_links(STATIC_LINKS);
}

/// Remove the Linux devtmpfs catalog and compatibility links.
pub fn uninstall() {
    clear_catalog();
    clear_static_links();
}

#[cfg(test)]
mod tests;
