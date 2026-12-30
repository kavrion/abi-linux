//! Linux `devpts` view installed into the neutral `kernel-fs` shell.
//!
//! systemd mounts a `devpts` instance on `/dev/pts` during early boot. The
//! native PTY pairs live in the kernel descriptor layer, which intercepts
//! `/dev/ptmx` and `/dev/pts/N` before the VFS; this view only provides the
//! directory and the metadata those paths need:
//!
//! | Node | Metadata |
//! |---|---|
//! | `/dev/pts` | directory, mode `0o755` |
//! | `ptmx` | character device, mode `0o666` |
//! | `<N>` | character device, mode `0o620` (allocated by the PTY layer) |
//!
//! Device majors, the `dev_t` encoding, node names and modes are installed
//! through the neutral `kernel-fs` devpts hook contract when this module is
//! selected by the Linux personality.
//!
//! Reads and writes on the synthetic nodes answer `NoSuchDeviceOrAddress` because the real
//! I/O is served by the opened PTY pair. The root and `ptmx` stay read-only
//! (`ReadOnlyFilesystem` on mutations), while slave nodes accept `chown`/`chmod` so
//! `grantpt()`/`openpty()` callers such as sudo can hand a newly allocated
//! `/dev/pts/N` to the invoking user and tty group.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use kavrion_abi::types::{Ino, Mode};
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::fs::devpts::{
    clear_root_hook, clear_slave_reset_hook, set_root_hook, set_slave_reset_hook,
};
use crate::kernel_services::fs::mount::MountFlags;
use crate::kernel_services::fs::vfs::{
    DirEntry, FileSystem, FileType, Inode, InodeRef, S_IFCHR, S_IFDIR, S_IFMT,
};

use super::uapi;

/// Inode number of the devpts root.
const ROOT_INO: u64 = 1;
/// Inode number of the static `ptmx` node.
const PTMX_INO: u64 = 2;
/// Base of the inode range handed to slave nodes.
const SLAVE_INO_BASE: u64 = 0x1000;
/// Root directory mode.
const ROOT_MODE: u32 = S_IFDIR | 0o755;
/// `/dev/pts/ptmx` mode.
const PTMX_MODE: u32 = S_IFCHR | 0o666;
/// Slave mode: owner `rw`, group `w`.
const SLAVE_MODE: u32 = S_IFCHR | 0o620;

/// Device-number conventions installed by a compatibility personality.
///
/// The neutral driver only knows synthetic PTY nodes; the personality that
/// exposes the view supplies its `ptmx`/slave majors and `dev_t` encoding.
#[derive(Clone, Copy, Debug)]
pub struct DevPtsConventions {
    pub ptmx_major: u32,
    pub ptmx_minor: u32,
    pub slave_major: u32,
    pub encode_rdev: fn(u32, u32) -> u64,
}

static CONVENTIONS: SpinLock<Option<DevPtsConventions>> = SpinLock::new(None);

/// Install the device-number conventions used by `rdev` and the numbering
/// helpers. Repeated calls replace the previous conventions.
pub fn set_conventions(conventions: DevPtsConventions) {
    *CONVENTIONS.lock() = Some(conventions);
}

/// Remove installed conventions and return to neutral zero numbering.
pub fn clear_conventions() {
    *CONVENTIONS.lock() = None;
}

fn conventions() -> Option<DevPtsConventions> {
    *CONVENTIONS.lock()
}

/// Mutable metadata of one allocated slave node.
///
/// The PTY pair itself lives in the descriptor layer; devpts only owns the
/// mutable mode and ownership of the `/dev/pts/N` node so `chown`/`chmod`
/// from `openpty()` callers persist across lookups.
struct SlaveMeta {
    mode: AtomicU32,
    uid: AtomicU32,
    gid: AtomicU32,
}

impl SlaveMeta {
    const fn new() -> Self {
        Self {
            mode: AtomicU32::new(SLAVE_MODE),
            uid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
        }
    }

    fn mode(&self) -> Mode {
        Mode::new(self.mode.load(Ordering::Relaxed))
    }

    fn set_mode(&self, mode: Mode) {
        let current = self.mode.load(Ordering::Relaxed);
        let updated = (current & S_IFMT) | (mode.get() & 0o7777);
        self.mode.store(updated, Ordering::Relaxed);
    }

    fn uid(&self) -> u32 {
        self.uid.load(Ordering::Relaxed)
    }

    fn gid(&self) -> u32 {
        self.gid.load(Ordering::Relaxed)
    }

    fn set_owner(&self, uid: u32, gid: u32) {
        self.uid.store(uid, Ordering::Relaxed);
        self.gid.store(gid, Ordering::Relaxed);
    }
}

/// Per-slave metadata table keyed by slave number.
static SLAVE_META: SpinLock<BTreeMap<u32, Arc<SlaveMeta>>> = SpinLock::new(BTreeMap::new());

fn slave_meta(number: u32) -> Arc<SlaveMeta> {
    let mut table = SLAVE_META.lock();
    if let Some(meta) = table.get(&number) {
        return Arc::clone(meta);
    }
    let meta = Arc::new(SlaveMeta::new());
    table.insert(number, Arc::clone(&meta));
    meta
}

fn slave_mode(number: u32) -> Mode {
    SLAVE_META
        .lock()
        .get(&number)
        .map_or(Mode::new(SLAVE_MODE), |meta| meta.mode())
}

fn slave_uid(number: u32) -> u32 {
    SLAVE_META.lock().get(&number).map_or(0, |meta| meta.uid())
}

fn slave_gid(number: u32) -> u32 {
    SLAVE_META.lock().get(&number).map_or(0, |meta| meta.gid())
}

/// One synthetic node of the devpts tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node {
    Root,
    Ptmx,
    Slave(u32),
}

impl Node {
    fn ino(self) -> u64 {
        match self {
            Self::Root => ROOT_INO,
            Self::Ptmx => PTMX_INO,
            Self::Slave(number) => SLAVE_INO_BASE + u64::from(number),
        }
    }

    fn mode(self) -> Mode {
        match self {
            Self::Root => Mode::new(ROOT_MODE),
            Self::Ptmx => Mode::new(PTMX_MODE),
            Self::Slave(_) => Mode::new(SLAVE_MODE),
        }
    }

    fn file_type(self) -> FileType {
        match self {
            Self::Root => FileType::Dir,
            Self::Ptmx | Self::Slave(_) => FileType::CharDevice,
        }
    }

    fn lookup(self, name: &str) -> KernelResult<InodeRef> {
        if name.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        let node = match self {
            Self::Root if name == "ptmx" => Self::Ptmx,
            Self::Root => {
                if !name.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(KernelError::NotFound);
                }
                let number = name.parse::<u32>().map_err(|_| KernelError::NotFound)?;
                Self::Slave(number)
            }
            Self::Ptmx | Self::Slave(_) => return Err(KernelError::NotADirectory),
        };
        Ok(Arc::new(DevPtsNode { node }))
    }

    fn readdir(self) -> KernelResult<Vec<DirEntry>> {
        if self != Self::Root {
            return Err(KernelError::NotADirectory);
        }
        Ok(alloc::vec![
            DirEntry::new(String::from("."), Ino::new(ROOT_INO), FileType::Dir),
            DirEntry::new(String::from(".."), Ino::new(ROOT_INO), FileType::Dir),
            DirEntry::new(
                String::from("ptmx"),
                Ino::new(PTMX_INO),
                FileType::CharDevice
            ),
        ])
    }

    fn read(self) -> KernelResult<usize> {
        match self {
            Self::Root => Err(KernelError::IsADirectory),
            Self::Ptmx | Self::Slave(_) => Err(KernelError::NoSuchDeviceOrAddress),
        }
    }
}

/// Read-only `devpts` driver over the native PTY registry.
#[derive(Clone, Copy, Debug, Default)]
pub struct DevPtsFs;

impl DevPtsFs {
    pub const fn new() -> Self {
        Self
    }
}

impl FileSystem for DevPtsFs {
    fn name(&self) -> &'static str {
        "devpts"
    }

    fn mount(&self, _source: &str, _flags: MountFlags) -> KernelResult<InodeRef> {
        Ok(linux_root())
    }
}

/// Root inode of the Linux devpts view.
pub fn linux_root() -> InodeRef {
    Arc::new(DevPtsNode { node: Node::Root })
}

/// Install the Linux devpts view and its numbering conventions.
pub fn install() {
    set_root_hook(linux_root);
    set_slave_reset_hook(reset_slave_metadata);
    set_conventions(DevPtsConventions {
        ptmx_major: uapi::PTMX_MAJOR,
        ptmx_minor: uapi::PTMX_MINOR,
        slave_major: uapi::DEVPTS_MAJOR,
        encode_rdev: crate::kernel_services::fs::vfs::device_number,
    });
}

/// Remove the Linux devpts view and its numbering conventions.
pub fn uninstall() {
    clear_root_hook();
    clear_slave_reset_hook();
    clear_conventions();
}

/// Inode wrapper over one synthetic devpts node.
struct DevPtsNode {
    node: Node,
}

impl Inode for DevPtsNode {
    fn ino(&self) -> Ino {
        Ino::new(self.node.ino())
    }

    fn mode(&self) -> Mode {
        match self.node {
            Node::Slave(number) => slave_mode(number),
            _ => self.node.mode(),
        }
    }

    fn size(&self) -> u64 {
        0
    }

    fn uid(&self) -> u32 {
        match self.node {
            Node::Slave(number) => slave_uid(number),
            _ => 0,
        }
    }

    fn gid(&self) -> u32 {
        match self.node {
            Node::Slave(number) => slave_gid(number),
            _ => 0,
        }
    }

    fn rdev(&self) -> u64 {
        let Some(conventions) = conventions() else {
            return 0;
        };
        match self.node {
            Node::Root => 0,
            Node::Ptmx => (conventions.encode_rdev)(conventions.ptmx_major, conventions.ptmx_minor),
            Node::Slave(number) => (conventions.encode_rdev)(conventions.slave_major, number),
        }
    }

    fn file_type(&self) -> FileType {
        self.node.file_type()
    }

    fn lookup(&self, name: &str) -> KernelResult<InodeRef> {
        self.node.lookup(name)
    }

    fn readdir(&self) -> KernelResult<Vec<DirEntry>> {
        self.node.readdir()
    }

    fn create(&self, _name: &str, _mode: Mode) -> KernelResult<InodeRef> {
        Err(KernelError::ReadOnlyFilesystem)
    }

    fn mkdir(&self, _name: &str, _mode: Mode) -> KernelResult<InodeRef> {
        Err(KernelError::ReadOnlyFilesystem)
    }

    fn unlink(&self, _name: &str) -> KernelResult<()> {
        Err(KernelError::ReadOnlyFilesystem)
    }

    fn rmdir(&self, _name: &str) -> KernelResult<()> {
        Err(KernelError::ReadOnlyFilesystem)
    }

    fn read(&self, _offset: u64, _buf: &mut [u8]) -> KernelResult<usize> {
        self.node.read()
    }

    fn write(&self, _offset: u64, _data: &[u8]) -> KernelResult<usize> {
        match self.node {
            Node::Root => Err(KernelError::IsADirectory),
            Node::Ptmx | Node::Slave(_) => Err(KernelError::NoSuchDeviceOrAddress),
        }
    }

    fn set_mode(&self, mode: Mode) -> KernelResult<()> {
        match self.node {
            Node::Slave(number) => {
                slave_meta(number).set_mode(mode);
                Ok(())
            }
            Node::Root | Node::Ptmx => Err(KernelError::ReadOnlyFilesystem),
        }
    }

    fn set_owner(&self, uid: u32, gid: u32) -> KernelResult<()> {
        match self.node {
            Node::Slave(number) => {
                slave_meta(number).set_owner(uid, gid);
                Ok(())
            }
            Node::Root | Node::Ptmx => Err(KernelError::ReadOnlyFilesystem),
        }
    }

    fn truncate(&self, _size: u64) -> KernelResult<()> {
        Err(KernelError::ReadOnlyFilesystem)
    }
}

/// Forget the stored ownership/mode of `number` when its PTY pair is released.
///
/// A later allocation reuses the slave number with the default `root:tty`
/// metadata, as a freshly created devpts inode would.
pub fn reset_slave_metadata(number: u32) {
    SLAVE_META.lock().remove(&number);
}

/// `major:minor` pair of a devpts slave under the installed conventions.
pub fn slave_device_numbers(number: u32) -> (u32, u32) {
    match conventions() {
        Some(conventions) => (conventions.slave_major, number),
        None => (0, 0),
    }
}

/// `major:minor` pair of `/dev/pts/ptmx` under the installed conventions.
pub fn ptmx_device_numbers() -> (u32, u32) {
    match conventions() {
        Some(conventions) => (conventions.ptmx_major, conventions.ptmx_minor),
        None => (0, 0),
    }
}

#[cfg(test)]
mod tests;
