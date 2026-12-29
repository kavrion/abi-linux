//! Linux `/dev/kmsg`, `/proc/kmsg` and syslog text view over the neutral log
//! ring.
//!
//! The neutral `kernel-services` log service stores records with a sequence
//! number, monotonic nanoseconds, an opaque priority tag and message bytes.
//! This Linux view owns everything that is Linux-specific: the `/dev/kmsg`
//! character device (major 1, minor 11), its
//! `priority,seq,usec,flags;message` wire layout, the `<priority>` write
//! prefix, the `kernel: ` plain-text prefix and the `/proc/kmsg` snapshot.

#[cfg(test)]
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::console::klog::{self, DEFAULT_PRIORITY, LogRecord};
use crate::kernel_services::fs::char::{CharDevice, Readiness};

/// Prefix rendered for kernel-facility plain text lines.
const KERNEL_PREFIX: &[u8] = b"kernel:";

/// Split a monotonic nanosecond timestamp into `/dev/kmsg` microseconds.
const fn timestamp_usec(timestamp_ns: u64) -> u64 {
    timestamp_ns / 1_000
}

/// Format one record in the Linux `/dev/kmsg` wire layout.
pub(crate) fn format_record(record: &LogRecord) -> String {
    let mut formatted = String::new();
    let _ = write!(
        formatted,
        "{},{},{},-;",
        record.priority,
        record.seq,
        timestamp_usec(record.timestamp_ns)
    );
    let text = record.text();
    if let Ok(text) = core::str::from_utf8(text) {
        formatted.push_str(text);
    } else {
        for &byte in text {
            formatted.push(char::from(byte));
        }
    }
    formatted.push('\n');
    formatted
}

/// Format helper for diagnostics and conformance tests.
#[cfg(test)]
pub(crate) fn format_record_fields(
    priority: u16,
    seq: u64,
    timestamp_ns: u64,
    text: &str,
) -> String {
    format!(
        "{priority},{seq},{},-;{text}\n",
        timestamp_usec(timestamp_ns)
    )
}

/// Parse an optional `<priority>` prefix from a `/dev/kmsg` write payload.
pub(crate) fn parse_priority(line: &[u8]) -> (u16, &[u8]) {
    if line.first() != Some(&b'<') {
        return (DEFAULT_PRIORITY, line);
    }
    let Some(end) = line.iter().position(|&byte| byte == b'>') else {
        return (DEFAULT_PRIORITY, line);
    };
    if end <= 1 || end > 4 {
        return (DEFAULT_PRIORITY, line);
    }
    let mut priority: u16 = 0;
    for &byte in &line[1..end] {
        if !byte.is_ascii_digit() {
            return (DEFAULT_PRIORITY, line);
        }
        priority = priority
            .saturating_mul(10)
            .saturating_add(u16::from(byte - b'0'));
    }
    if priority > 999 {
        return (DEFAULT_PRIORITY, line);
    }
    (priority, &line[end + 1..])
}

/// Append a user-supplied `/dev/kmsg` line (without the newline).
fn push_user_line(line: &[u8]) {
    let (priority, text) = parse_priority(line);
    if text.is_empty() {
        return;
    }
    let _ = klog::push(priority, text);
}

/// Read one record in `/dev/kmsg` format for a per-open `cursor`.
pub(crate) fn read_record(cursor: &mut u64, out: &mut [u8]) -> KernelResult<usize> {
    if out.is_empty() {
        return Ok(0);
    }
    let (record, next) = klog::record_at(*cursor)?;
    let formatted = format_record(&record);
    let bytes = formatted.as_bytes();
    if out.len() < bytes.len() {
        return Err(KernelError::InvalidArgument);
    }
    out[..bytes.len()].copy_from_slice(bytes);
    *cursor = next;
    Ok(bytes.len())
}

/// Whether a record belongs to the kernel syslog facility.
fn is_kernel_priority(priority: u16) -> bool {
    priority < 8
}

/// Length of a plain-text line including the `kernel: ` display prefix.
fn plain_line_len(record: &LogRecord) -> usize {
    record.text().len()
        + if is_kernel_priority(record.priority) {
            KERNEL_PREFIX.len() + 1
        } else {
            0
        }
}

/// Copy a record as a plain text line with the syslog `kernel: ` prefix.
fn copy_plain(record: &LogRecord, out: &mut [u8]) -> usize {
    let text = record.text();
    let mut position = 0;
    if is_kernel_priority(record.priority) {
        out[..KERNEL_PREFIX.len()].copy_from_slice(KERNEL_PREFIX);
        position = KERNEL_PREFIX.len();
        out[position] = b' ';
        position += 1;
    }
    out[position..position + text.len()].copy_from_slice(text);
    position + text.len()
}

/// Read one plain text line for `syslog(2) READ` and `/proc/kmsg`.
pub(crate) fn read_plain(cursor: &mut u64, out: &mut [u8]) -> KernelResult<usize> {
    if out.is_empty() {
        return Ok(0);
    }
    let (record, next) = klog::record_at(*cursor)?;
    let total = plain_line_len(&record) + 1;
    if out.len() < total {
        return Err(KernelError::InvalidArgument);
    }
    let written = copy_plain(&record, out);
    out[written] = b'\n';
    *cursor = next;
    Ok(total)
}

/// Plain text of every record currently in the ring, one per line.
pub(crate) fn text_all() -> Vec<u8> {
    let records = klog::snapshot();
    let mut output = Vec::new();
    for record in &records {
        let mut line = [0u8; klog::MAX_MESSAGE + KERNEL_PREFIX.len() + 2];
        let written = copy_plain(record, &mut line);
        output.extend_from_slice(&line[..written]);
        output.push(b'\n');
    }
    output
}

/// Total bytes of plain text currently stored.
pub(crate) fn text_size() -> u64 {
    klog::snapshot().iter().fold(0u64, |total, record| {
        total.saturating_add(plain_line_len(record) as u64 + 1)
    })
}

/// `/proc/kmsg` plain-text snapshot of the ring.
pub(crate) fn proc_text() -> Vec<u8> {
    text_all()
}

/// Factory object registered as `/dev/kmsg`.
pub struct KmsgDevice;

impl CharDevice for KmsgDevice {
    fn open(&self) -> KernelResult<Option<Arc<dyn CharDevice>>> {
        Ok(Some(Arc::new(KmsgFile::new())))
    }
}

struct WriteState {
    buffer: [u8; 512],
    len: usize,
    overflow: bool,
}

struct KmsgFile {
    cursor: AtomicU64,
    write: SpinLock<WriteState>,
}

impl KmsgFile {
    fn new() -> Self {
        Self {
            cursor: AtomicU64::new(klog::oldest_seq()),
            write: SpinLock::new(WriteState {
                buffer: [0; 512],
                len: 0,
                overflow: false,
            }),
        }
    }
}

impl CharDevice for KmsgFile {
    fn read(&self, _offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut cursor = self.cursor.load(Ordering::Relaxed);
        let read = read_record(&mut cursor, buffer)?;
        self.cursor.store(cursor, Ordering::Relaxed);
        Ok(read)
    }

    fn write(&self, _offset: u64, data: &[u8]) -> KernelResult<usize> {
        let mut state = self.write.lock();
        for &byte in data {
            if state.overflow {
                if byte == b'\n' {
                    state.overflow = false;
                    state.len = 0;
                }
                continue;
            }
            if byte == b'\n' {
                let len = state.len;
                let mut line = [0u8; 512];
                line[..len].copy_from_slice(&state.buffer[..len]);
                state.len = 0;
                drop(state);
                push_user_line(&line[..len]);
                state = self.write.lock();
            } else if byte == b'\r' {
                continue;
            } else if state.len < state.buffer.len() {
                let index = state.len;
                state.buffer[index] = byte;
                state.len = index + 1;
            } else {
                state.overflow = true;
            }
        }
        Ok(data.len())
    }

    fn poll(&self, request: Readiness) -> Readiness {
        let mut readiness = Readiness::NONE;
        if request.contains(Readiness::READABLE)
            && klog::has_unread(self.cursor.load(Ordering::Relaxed))
        {
            readiness = readiness.union(Readiness::READABLE);
        }
        if request.contains(Readiness::WRITABLE) {
            readiness = readiness.union(Readiness::WRITABLE);
        }
        readiness
    }
}

/// New `/dev/kmsg` device object for the devfs registry.
pub fn kmsg_device() -> Arc<dyn CharDevice> {
    Arc::new(KmsgDevice)
}

/// Register the Linux `/dev/kmsg` character node.
///
/// The device node is only created outside host tests, matching the kernel
/// boot path where devtmpfs is mounted.
pub fn install() {
    #[cfg(not(test))]
    {
        let _ = crate::kernel_services::fs::devfs::register_char_device(
            "kmsg",
            super::uapi::KMSG_MAJOR,
            super::uapi::KMSG_MINOR,
            kmsg_device(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_services::console::klog::reset_for_tests;

    fn lock() -> kernel_core::sync::SpinLockGuard<'static, ()> {
        static LOCK: SpinLock<()> = SpinLock::new(());
        LOCK.lock()
    }

    #[test]
    fn kmsg_records_use_linux_devkmsg_layout_and_cursor() {
        let _guard = lock();
        reset_for_tests();
        klog::capture(b"kernel: boot ok\n");
        let records = klog::snapshot();
        assert_eq!(records.len(), 1);
        let record = records[0];
        let mut cursor = klog::oldest_seq();
        let mut out = [0u8; 128];
        let read = read_record(&mut cursor, &mut out).expect("record");
        let text = core::str::from_utf8(&out[..read]).expect("utf8");
        let expected =
            format_record_fields(record.priority, record.seq, record.timestamp_ns, "boot ok");
        assert_eq!(text, expected);
        assert_eq!(
            text,
            format!(
                "{},{},{},-;boot ok\n",
                record.priority,
                record.seq,
                record.timestamp_ns / 1_000
            )
        );
        assert_eq!(
            read_record(&mut cursor, &mut out),
            Err(KernelError::WouldBlock)
        );
        reset_for_tests();
    }

    #[test]
    fn kmsg_device_reads_formatted_records_and_accepts_writes() {
        let _guard = lock();
        reset_for_tests();
        klog::capture(b"kernel: boot ok\n");
        let device = KmsgDevice
            .open()
            .expect("open")
            .expect("per-open kmsg object");
        let mut buffer = [0u8; 128];
        let read = device.read(0, &mut buffer).expect("read record");
        let text = core::str::from_utf8(&buffer[..read]).expect("utf8");
        assert!(text.ends_with(",-;boot ok\n"), "{text}");
        assert_eq!(device.read(0, &mut buffer), Err(KernelError::WouldBlock));
        assert_eq!(device.poll(Readiness::READABLE), Readiness::NONE);
        assert_eq!(device.write(0, b"<14>user: hi\n"), Ok(13));
        assert_eq!(device.poll(Readiness::READABLE), Readiness::READABLE);
        let written = device.read(0, &mut buffer).expect("user record");
        let text = core::str::from_utf8(&buffer[..written]).expect("utf8");
        assert!(text.starts_with("14,1,"), "{text}");
        assert!(text.ends_with(",-;user: hi\n"), "{text}");
        reset_for_tests();
    }

    #[test]
    fn priority_prefix_is_parsed_for_user_kmsg_writes() {
        assert_eq!(
            parse_priority(b"<14>ident: hi"),
            (14, b"ident: hi".as_slice())
        );
        assert_eq!(
            parse_priority(b"plain"),
            (DEFAULT_PRIORITY, b"plain".as_slice())
        );
        assert_eq!(
            parse_priority(b"<abc>no"),
            (DEFAULT_PRIORITY, b"<abc>no".as_slice())
        );
        assert_eq!(
            parse_priority(b"<1000>too big"),
            (DEFAULT_PRIORITY, b"<1000>too big".as_slice())
        );
    }

    #[test]
    fn plain_text_prefixes_kernel_lines_and_keeps_user_lines_unprefixed() {
        let _guard = lock();
        reset_for_tests();
        klog::capture(b"kernel: boot ok\n");
        klog::push(14, b"user: hi");
        assert_eq!(text_all(), b"kernel: boot ok\nuser: hi\n");
        assert_eq!(proc_text(), b"kernel: boot ok\nuser: hi\n");
        assert_eq!(text_size(), 25);
        let mut cursor = klog::oldest_seq();
        let mut out = [0u8; 64];
        let read = read_plain(&mut cursor, &mut out).expect("first line");
        assert_eq!(&out[..read], b"kernel: boot ok\n");
        let read = read_plain(&mut cursor, &mut out).expect("second line");
        assert_eq!(&out[..read], b"user: hi\n");
        assert_eq!(
            read_plain(&mut cursor, &mut out),
            Err(KernelError::WouldBlock)
        );
        reset_for_tests();
    }

    #[test]
    fn empty_user_line_is_ignored_and_write_is_line_buffered() {
        let _guard = lock();
        reset_for_tests();
        let device = kmsg_device();
        let opened = device.open().expect("open").expect("file");
        assert_eq!(opened.write(0, b"\n"), Ok(1));
        assert!(klog::snapshot().is_empty());
        assert_eq!(opened.write(0, b"abc\ndef"), Ok(7));
        let records = klog::snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].text(), b"abc");
        reset_for_tests();
    }
}
