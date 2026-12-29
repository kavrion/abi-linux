//! Linux kernel log views used by the syscall dispatcher.
//!
//! The neutral ring buffer lives in `kernel-services`; the Linux plain-text
//! and `/dev/kmsg` wire adapters live in `linux_views::kmsg` and are exposed
//! here for `dispatch::syslog`.

pub(crate) use crate::linux_views::kmsg::{read_plain, text_all, text_size};
