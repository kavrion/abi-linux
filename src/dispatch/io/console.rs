//! Linux terminal UAPI (`termios`, `winsize`) and console/PTY ioctls.
//!
//! The neutral terminal service stores semantic flags, control characters and a
//! window size in cells/pixels. This module owns the Linux x86_64 binary
//! layouts, flag bits, `c_cc` indices and ioctl request values, and translates
//! them at the syscall boundary.

use alloc::sync::Arc;

use abi_linux::Errno;
use abi_linux::ErrnoExt;
use abi_linux::caps::{CAP_SYS_ADMIN, CAP_SYS_TTY_CONFIG};
use abi_linux::flags::OpenFlags;
use abi_linux::structs::{Termios, WinSize};

use crate::kernel_services::console::{ControlChar, FlushQueue, TerminalConfig, WindowSize};
use crate::kernel_services::pty::{PtyPair, PtySide};

use super::super::signal::service_signal;
use super::super::user::{read_user, write_user};

/// `ICRNL`: map CR to NL on input.
pub(crate) const ICRNL: u32 = 0x100;
/// `OPOST`: post-process output.
pub(crate) const OPOST: u32 = 0x1;
/// `ONLCR`: map NL to CR-NL on output.
pub(crate) const ONLCR: u32 = 0x4;
/// `ISIG`: enable INTR/QUIT/SUSP terminal events.
pub(crate) const ISIG: u32 = 0x1;
/// `ICANON`: canonical (line-oriented) input.
pub(crate) const ICANON: u32 = 0x2;
/// `ECHO`: echo input characters.
pub(crate) const ECHO: u32 = 0x8;
/// `ECHOE`: echo erase as backspace-space-backspace.
pub(crate) const ECHOE: u32 = 0x10;
/// `ECHOK`: echo KILL.
pub(crate) const ECHOK: u32 = 0x20;
/// `TOSTOP`: notify the foreground group when a background process writes.
pub(crate) const TOSTOP: u32 = 0x100;
/// `IEXTEN`: enable implementation-defined input processing.
pub(crate) const IEXTEN: u32 = 0x8000;
/// `B38400`: nominal line speed.
pub(crate) const B38400: u32 = 0x0f;

/// Number of `c_cc` entries in Linux `struct termios`.
pub(crate) const NCCS: usize = 19;
/// Linux x86_64 `c_cc` index of `VINTR`.
pub(crate) const VINTR: usize = 0;
/// Linux x86_64 `c_cc` index of `VQUIT`.
pub(crate) const VQUIT: usize = 1;
/// Linux x86_64 `c_cc` index of `VERASE`.
pub(crate) const VERASE: usize = 2;
/// Linux x86_64 `c_cc` index of `VKILL`.
pub(crate) const VKILL: usize = 3;
/// Linux x86_64 `c_cc` index of `VEOF`.
pub(crate) const VEOF: usize = 4;
/// Linux x86_64 `c_cc` index of `VTIME`.
pub(crate) const VTIME: usize = 5;
/// Linux x86_64 `c_cc` index of `VMIN`.
pub(crate) const VMIN: usize = 6;
/// Linux x86_64 `c_cc` index of `VSUSP`.
pub(crate) const VSUSP: usize = 10;

/// `TCGETS`: read `struct termios`.
pub(crate) const TCGETS: u64 = 0x5401;
/// `TCGETS2`: read `struct termios2`.
pub(crate) const TCGETS2: u64 = 0x802c_542a;
/// `TCSETS2`: set `struct termios2`.
pub(crate) const TCSETS2: u64 = 0x402c_542b;
/// `TCSETSW2`: set `struct termios2`, waiting for output to drain.
pub(crate) const TCSETSW2: u64 = 0x402c_542c;
/// `TCSETSF2`: set `struct termios2` and flush input.
pub(crate) const TCSETSF2: u64 = 0x402c_542d;
/// `TCSETS`: set `struct termios`.
pub(crate) const TCSETS: u64 = 0x5402;
/// `TCSETSW`: set `struct termios`, waiting for output to drain.
pub(crate) const TCSETSW: u64 = 0x5403;
/// `TCSETSF`: set `struct termios` and flush input.
pub(crate) const TCSETSF: u64 = 0x5404;
/// `TCFLSH`: discard terminal queues.
pub(crate) const TCFLSH: u64 = 0x540b;
/// `TIOCSCTTY`: set the controlling terminal.
pub(crate) const TIOCSCTTY: u64 = 0x540e;
/// `TIOCGPGRP`: read the foreground process group.
pub(crate) const TIOCGPGRP: u64 = 0x540f;
/// `TIOCSPGRP`: set the foreground process group.
pub(crate) const TIOCSPGRP: u64 = 0x5410;
/// `TIOCGWINSZ`: read `struct winsize`.
pub(crate) const TIOCGWINSZ: u64 = 0x5413;
/// `TIOCSWINSZ`: set `struct winsize`.
pub(crate) const TIOCSWINSZ: u64 = 0x5414;
/// `TIOCNOTTY`: detach the controlling terminal.
pub(crate) const TIOCNOTTY: u64 = 0x5422;
/// `TIOCGSID`: read the session ID of the terminal.
pub(crate) const TIOCGSID: u64 = 0x5429;
/// `TIOCGPTN`: read the PTY pair number.
pub(crate) const TIOCGPTN: u64 = 0x8004_5430;
/// `TIOCSPTLCK`: lock or unlock a PTY slave.
pub(crate) const TIOCSPTLCK: u64 = 0x4004_5431;
/// `TIOCVHANGUP`: virtual hangup used by systemd `TTYVHangup=`.
pub(crate) const TIOCVHANGUP: u64 = 0x5437;
/// `TIOCGPTPEER`: open the slave of the calling master and return its fd.
pub(crate) const TIOCGPTPEER: u64 = 0x5441;
/// `O_NOCTTY` bit accepted and ignored by `TIOCGPTPEER` (not stored).
pub(crate) const O_NOCTTY: u32 = 0o400;

/// `TCFLSH` queue selector: discard pending input.
const TCIFLUSH: u64 = 0;
/// `TCFLSH` queue selector: discard pending output.
const TCOFLUSH: u64 = 1;
/// `TCFLSH` queue selector: discard both queues.
const TCIOFLUSH: u64 = 2;

/// Virtual-terminal ioctls used by logind/libseat to hand a session its VT.
const VT_OPENQRY: u64 = 0x5600;
const VT_GETMODE: u64 = 0x5601;
const VT_SETMODE: u64 = 0x5602;
const VT_GETSTATE: u64 = 0x5603;
const VT_RELDISP: u64 = 0x5605;
const VT_ACTIVATE: u64 = 0x5606;
const VT_WAITACTIVE: u64 = 0x5607;
const VT_DISALLOCATE: u64 = 0x5608;
const VT_LOCKSWITCH: u64 = 0x560b;
const VT_UNLOCKSWITCH: u64 = 0x560c;
const KDGKBMODE: u64 = 0x4b44;
const KDSKBMODE: u64 = 0x4b45;
const KDGETMODE: u64 = 0x4b3b;
const KDSETMODE: u64 = 0x4b3a;

/// Linux `termios2`: the 44-byte ABI used by `TCGETS2`/`TCSETS*2`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios2 {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 19],
    c_ispeed: u32,
    c_ospeed: u32,
}

const _: () = assert!(core::mem::size_of::<Termios2>() == 44);
const _: () = assert!(core::mem::size_of::<Termios>() == 36);
const _: () = assert!(core::mem::size_of::<WinSize>() == 8);

fn termios_from_2(source: Termios2) -> Termios {
    Termios {
        c_iflag: source.c_iflag,
        c_oflag: source.c_oflag,
        c_cflag: source.c_cflag,
        c_lflag: source.c_lflag,
        c_line: source.c_line,
        c_cc: source.c_cc,
    }
}

fn termios_to_2(source: Termios) -> Termios2 {
    Termios2 {
        c_iflag: source.c_iflag,
        c_oflag: source.c_oflag,
        c_cflag: source.c_cflag,
        c_lflag: source.c_lflag,
        c_line: source.c_line,
        c_cc: source.c_cc,
        c_ispeed: B38400,
        c_ospeed: B38400,
    }
}

/// Translate a Linux `termios` layout into the neutral service model.
pub(crate) fn config_from_linux(termios: Termios) -> TerminalConfig {
    let mut config = TerminalConfig::console_default();
    config.input.cr_to_nl = termios.c_iflag & ICRNL != 0;
    config.output.postprocess = termios.c_oflag & OPOST != 0;
    config.output.nl_to_cr_nl = termios.c_oflag & ONLCR != 0;
    config.local.signals = termios.c_lflag & ISIG != 0;
    config.local.canonical = termios.c_lflag & ICANON != 0;
    config.local.echo = termios.c_lflag & ECHO != 0;
    config.local.echo_erase = termios.c_lflag & ECHOE != 0;
    config.local.echo_kill = termios.c_lflag & ECHOK != 0;
    config.local.background_write_signal = termios.c_lflag & TOSTOP != 0;
    config.local.extended = termios.c_lflag & IEXTEN != 0;
    config.control.interrupt = termios.c_cc[VINTR];
    config.control.quit = termios.c_cc[VQUIT];
    config.control.erase = termios.c_cc[VERASE];
    config.control.kill = termios.c_cc[VKILL];
    config.control.eof = termios.c_cc[VEOF];
    config.control.time = termios.c_cc[VTIME];
    config.control.min = termios.c_cc[VMIN];
    config.control.suspend = termios.c_cc[VSUSP];
    config
}

/// Encode the neutral service model as a Linux `termios` layout.
pub(crate) fn linux_from_config(config: &TerminalConfig) -> Termios {
    let mut c_iflag = 0u32;
    if config.input.cr_to_nl {
        c_iflag |= ICRNL;
    }
    let mut c_oflag = 0u32;
    if config.output.postprocess {
        c_oflag |= OPOST;
    }
    if config.output.nl_to_cr_nl {
        c_oflag |= ONLCR;
    }
    let mut c_lflag = 0u32;
    if config.local.signals {
        c_lflag |= ISIG;
    }
    if config.local.canonical {
        c_lflag |= ICANON;
    }
    if config.local.echo {
        c_lflag |= ECHO;
    }
    if config.local.echo_erase {
        c_lflag |= ECHOE;
    }
    if config.local.echo_kill {
        c_lflag |= ECHOK;
    }
    if config.local.background_write_signal {
        c_lflag |= TOSTOP;
    }
    if config.local.extended {
        c_lflag |= IEXTEN;
    }
    let mut c_cc = [0u8; NCCS];
    c_cc[VINTR] = config.control.get(ControlChar::Interrupt);
    c_cc[VQUIT] = config.control.get(ControlChar::Quit);
    c_cc[VERASE] = config.control.get(ControlChar::Erase);
    c_cc[VKILL] = config.control.get(ControlChar::Kill);
    c_cc[VEOF] = config.control.get(ControlChar::EndOfFile);
    c_cc[VTIME] = config.control.get(ControlChar::Time);
    c_cc[VMIN] = config.control.get(ControlChar::Min);
    c_cc[VSUSP] = config.control.get(ControlChar::Suspend);
    Termios {
        c_iflag,
        c_oflag,
        c_cflag: 0,
        c_lflag,
        c_line: 0,
        c_cc,
    }
}

fn window_size_from_linux(winsize: WinSize) -> WindowSize {
    WindowSize {
        rows: winsize.ws_row,
        cols: winsize.ws_col,
        width_pixels: winsize.ws_xpixel,
        height_pixels: winsize.ws_ypixel,
    }
}

fn linux_from_window_size(window_size: WindowSize) -> WinSize {
    WinSize {
        ws_row: window_size.rows,
        ws_col: window_size.cols,
        ws_xpixel: window_size.width_pixels,
        ws_ypixel: window_size.height_pixels,
    }
}

fn flush_queue(selector: u64) -> Option<FlushQueue> {
    match selector {
        TCIFLUSH => Some(FlushQueue::Input),
        TCOFLUSH => Some(FlushQueue::Output),
        TCIOFLUSH => Some(FlushQueue::Both),
        _ => None,
    }
}

/// Whether the caller may configure a virtual terminal.
fn tty_config_privileged() -> bool {
    crate::kernel_services::process::current_credentials_or_root()
        .has_cap_effective(CAP_SYS_TTY_CONFIG)
}

/// Whether the caller may make a terminal its controlling terminal.
///
/// Linux requires a session leader; `arg == 1` additionally permits a
/// privileged caller with `CAP_SYS_ADMIN` to steal the terminal.
fn session_leader_or_privileged(arg: u64) -> bool {
    if crate::kernel_services::process::current_is_session_leader() {
        return true;
    }
    arg == 1
        && crate::kernel_services::process::current_credentials()
            .is_ok_and(|creds| creds.has_cap_effective(CAP_SYS_ADMIN))
}

fn send_window_change(pgrp: i32) {
    if pgrp > 0
        && let Some(window_change) = service_signal(abi_linux::signal::SIGWINCH as u64)
    {
        let _ = crate::kernel_services::process::send_signal(-i64::from(pgrp), window_change);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VtStat {
    active: u16,
    signal: u16,
    state: u16,
}

/// Handle `TIOCGPTPEER` on a PTY master: open the matching slave and install
/// its descriptor in the caller's table without walking `/dev/pts/N`.
pub(crate) fn pty_open_peer(slot: usize, pair: &Arc<PtyPair>, side: PtySide, arg: u64) -> i64 {
    if side != PtySide::Master {
        return Errno::ENOTTY.as_i64();
    }
    let Ok(flags) = u32::try_from(arg) else {
        return Errno::EINVAL.as_i64();
    };
    let allowed = 0o3 | O_NOCTTY | OpenFlags::NONBLOCK.bits() | OpenFlags::CLOEXEC.bits();
    if flags & !allowed != 0 || flags & 0o3 == 0o3 {
        return Errno::EINVAL.as_i64();
    }
    let Ok(number) = u32::try_from(pair.number()) else {
        return Errno::EOVERFLOW.as_i64();
    };
    match crate::kernel_services::fd::fd_install_pty_slave(slot, number, OpenFlags(flags)) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// PTY-specific `ioctl` requests, including `TIOCGPTPEER`.
pub(crate) fn pty_ioctl(
    slot: usize,
    pair: &Arc<PtyPair>,
    side: PtySide,
    request: u64,
    arg: u64,
) -> i64 {
    if request == TIOCGPTPEER {
        return pty_open_peer(slot, pair, side, arg);
    }
    match request {
        TCGETS => write_user(arg, linux_from_config(&pair.config())),
        TCGETS2 => write_user(arg, termios_to_2(linux_from_config(&pair.config()))),
        TCSETS2 | TCSETSW2 => {
            let termios = match read_user::<Termios2>(arg) {
                Ok(termios) => termios_from_2(termios),
                Err(errno) => return errno.as_i64(),
            };
            pair.set_config(config_from_linux(termios));
            0
        }
        TCSETSF2 => {
            let termios = match read_user::<Termios2>(arg) {
                Ok(termios) => termios_from_2(termios),
                Err(errno) => return errno.as_i64(),
            };
            pair.set_config(config_from_linux(termios));
            pair.flush_input();
            0
        }
        TCSETS | TCSETSW => {
            let termios = match read_user::<Termios>(arg) {
                Ok(termios) => termios,
                Err(errno) => return errno.as_i64(),
            };
            pair.set_config(config_from_linux(termios));
            0
        }
        TCSETSF => {
            let termios = match read_user::<Termios>(arg) {
                Ok(termios) => termios,
                Err(errno) => return errno.as_i64(),
            };
            pair.set_config(config_from_linux(termios));
            pair.flush_input();
            0
        }
        TCFLSH => {
            let Some(queue) = flush_queue(arg) else {
                return Errno::EINVAL.as_i64();
            };
            pair.flush(queue);
            0
        }
        TIOCGWINSZ => write_user(arg, linux_from_window_size(pair.window_size())),
        TIOCSWINSZ => {
            let winsize = match read_user::<WinSize>(arg) {
                Ok(winsize) => winsize,
                Err(errno) => return errno.as_i64(),
            };
            let changed = pair.set_window_size(window_size_from_linux(winsize));
            if changed {
                send_window_change(pair.pgrp());
            }
            0
        }
        TIOCGPGRP => write_user(arg, pair.pgrp()),
        TIOCSPGRP => {
            let pgrp = match read_user::<i32>(arg) {
                Ok(pgrp) => pgrp,
                Err(errno) => return errno.as_i64(),
            };
            if pgrp <= 0 {
                return Errno::EINVAL.as_i64();
            }
            let sid = pair.sid();
            if sid > 0 {
                let current_sid =
                    i32::try_from(crate::kernel_services::process::current_sid()).unwrap_or(-1);
                if current_sid != sid {
                    return Errno::EPERM.as_i64();
                }
                if !crate::kernel_services::process::pgrp_in_session(pgrp as u64, sid as u64) {
                    return Errno::EPERM.as_i64();
                }
            }
            pair.set_pgrp(pgrp);
            0
        }
        TIOCGSID => {
            let sid = pair.sid();
            if sid <= 0 {
                return Errno::ENOTTY.as_i64();
            }
            write_user(arg, sid)
        }
        TIOCSCTTY => {
            if !session_leader_or_privileged(arg) {
                return Errno::EPERM.as_i64();
            }
            let pgrp =
                i32::try_from(crate::kernel_services::process::current_pgid()).unwrap_or(i32::MAX);
            let sid =
                i32::try_from(crate::kernel_services::process::current_sid()).unwrap_or(i32::MAX);
            if pair.sid() != 0 && pair.sid() != sid && arg != 1 {
                return Errno::EPERM.as_i64();
            }
            pair.set_controlling_terminal(pgrp, sid);
            if let Err(error) =
                crate::kernel_services::process::set_current_tty(alloc::sync::Arc::clone(pair))
            {
                return error.as_errno().as_i64();
            }
            0
        }
        TIOCNOTTY => {
            pair.clear_controlling_terminal();
            crate::kernel_services::process::clear_current_tty();
            0
        }
        TIOCVHANGUP => 0,
        TIOCGPTN if side == PtySide::Master => {
            let number = u32::try_from(pair.number()).unwrap_or(u32::MAX);
            write_user(arg, number)
        }
        // Linux unlocks when the argument is null; otherwise it reads an i32.
        TIOCSPTLCK if side == PtySide::Master => {
            if arg == 0 {
                pair.set_locked(false);
                return 0;
            }
            let locked = match read_user::<i32>(arg) {
                Ok(locked) => locked,
                Err(errno) => return errno.as_i64(),
            };
            pair.set_locked(locked != 0);
            0
        }
        _ => Errno::ENOTTY.as_i64(),
    }
}

/// Shared serial console `ioctl` requests after the tty check.
pub(crate) fn console_ioctl(request: u64, arg: u64) -> i64 {
    match request {
        TCGETS => write_user(
            arg,
            linux_from_config(&crate::kernel_services::console::console_config()),
        ),
        TCGETS2 => write_user(
            arg,
            termios_to_2(linux_from_config(
                &crate::kernel_services::console::console_config(),
            )),
        ),
        TCSETS2 | TCSETSW2 | TCSETSF2 => {
            let termios = match read_user::<Termios2>(arg) {
                Ok(termios) => termios_from_2(termios),
                Err(errno) => return errno.as_i64(),
            };
            crate::kernel_services::console::set_console_config(config_from_linux(termios));
            0
        }
        TCSETS | TCSETSW | TCSETSF => {
            let termios = match read_user::<Termios>(arg) {
                Ok(termios) => termios,
                Err(errno) => return errno.as_i64(),
            };
            crate::kernel_services::console::set_console_config(config_from_linux(termios));
            0
        }
        TCFLSH => {
            // The argument is the queue selector value, not a user pointer.
            if flush_queue(arg).is_none() {
                return Errno::EINVAL.as_i64();
            }
            0
        }
        TIOCGWINSZ => write_user(
            arg,
            linux_from_window_size(crate::kernel_services::console::console_window_size()),
        ),
        TIOCSWINSZ => {
            let winsize = match read_user::<WinSize>(arg) {
                Ok(winsize) => winsize,
                Err(errno) => return errno.as_i64(),
            };
            let window_size = window_size_from_linux(winsize);
            let previous = crate::kernel_services::console::console_window_size();
            let changed = !previous.same_dimensions(&window_size);
            crate::kernel_services::console::set_console_window_size(window_size);
            if changed {
                send_window_change(crate::kernel_services::console::console_pgrp());
            }
            0
        }
        TIOCGPGRP => write_user(arg, crate::kernel_services::console::console_pgrp()),
        TIOCSPGRP => {
            let pgrp = match read_user::<i32>(arg) {
                Ok(pgrp) => pgrp,
                Err(errno) => return errno.as_i64(),
            };
            if pgrp <= 0 {
                return Errno::EINVAL.as_i64();
            }
            crate::kernel_services::console::set_console_pgrp(pgrp);
            0
        }
        TIOCGSID => {
            let sid = crate::kernel_services::console::console_sid();
            if sid <= 0 {
                return Errno::ENOTTY.as_i64();
            }
            write_user(arg, sid)
        }
        TIOCSCTTY => {
            if !session_leader_or_privileged(arg) {
                return Errno::EPERM.as_i64();
            }
            let pgrp =
                i32::try_from(crate::kernel_services::process::current_pgid()).unwrap_or(i32::MAX);
            let sid =
                i32::try_from(crate::kernel_services::process::current_sid()).unwrap_or(i32::MAX);
            crate::kernel_services::console::set_console_controlling_terminal(pgrp, sid);
            0
        }
        // Detach only the caller's own session; TIOCNOTTY is accepted as a
        // no-op during early boot and from processes without a process table.
        TIOCNOTTY => {
            if crate::kernel_services::process::current_is_session_leader() {
                let current_sid = i32::try_from(crate::kernel_services::process::current_sid())
                    .unwrap_or(i32::MAX);
                if crate::kernel_services::console::console_sid() == current_sid {
                    crate::kernel_services::console::clear_console_controlling_terminal();
                }
            }
            0
        }
        // The serial line cannot be hung up in hardware; systemd's
        // `TTYVHangup=yes` only needs the request to succeed.
        TIOCVHANGUP => 0,
        // systemd-logind prepares the session VT with KDSKBMODE, KDSETMODE
        // and VT_SETMODE before libseat TakeControl can succeed.
        KDGKBMODE => write_user(
            arg,
            crate::kernel_services::console::console_kbmode() as i32,
        ),
        KDSKBMODE => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            crate::kernel_services::console::set_console_kbmode(arg as u32);
            0
        }
        KDGETMODE => write_user(
            arg,
            i32::from(crate::kernel_services::console::console_vt_graphics()),
        ),
        KDSETMODE => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            if arg > 3 {
                return Errno::EINVAL.as_i64();
            }
            crate::kernel_services::console::set_console_vt_graphics(arg == 1);
            0
        }
        VT_GETMODE => write_user(arg, crate::kernel_services::console::console_vt_mode()),
        VT_SETMODE => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            let mode = match read_user::<[u8; 8]>(arg) {
                Ok(mode) => mode,
                Err(errno) => return errno.as_i64(),
            };
            if mode[0] > 2 {
                return Errno::EINVAL.as_i64();
            }
            crate::kernel_services::console::set_console_vt_mode(mode);
            0
        }
        VT_GETSTATE => write_user(
            arg,
            VtStat {
                active: crate::kernel_services::console::console_vt_active(),
                signal: 0,
                state: 1,
            },
        ),
        VT_OPENQRY => write_user(arg, 1i32),
        VT_ACTIVATE => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            crate::kernel_services::console::set_console_vt_active(arg as u16);
            0
        }
        VT_WAITACTIVE => 0,
        VT_RELDISP | VT_DISALLOCATE | VT_LOCKSWITCH | VT_UNLOCKSWITCH => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            0
        }
        _ => Errno::ENOTTY.as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_termios_constants_and_cc_indices_match_x86_64() {
        assert_eq!(ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN, 0x803b);
        assert_eq!(ICRNL, 0x100);
        assert_eq!(OPOST, 0x1);
        assert_eq!(ONLCR, 0x4);
        assert_eq!(TOSTOP, 0x100);
        assert_eq!(B38400, 0x0f);
        assert_eq!((VINTR, VQUIT, VERASE, VKILL), (0, 1, 2, 3));
        assert_eq!((VEOF, VTIME, VMIN, VSUSP), (4, 5, 6, 10));
        assert_eq!(NCCS, 19);
        assert_eq!((TCIFLUSH, TCOFLUSH, TCIOFLUSH), (0, 1, 2));
        assert_eq!(TCGETS, 0x5401);
        assert_eq!(TCSETS, 0x5402);
        assert_eq!(TCSETSW, 0x5403);
        assert_eq!(TCSETSF, 0x5404);
        assert_eq!(TIOCGWINSZ, 0x5413);
        assert_eq!(TIOCSWINSZ, 0x5414);
    }

    #[test]
    fn termios_translation_preserves_semantic_fields() {
        let mut linux = Termios {
            c_iflag: ICRNL,
            c_oflag: OPOST | ONLCR,
            c_cflag: 0,
            c_lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | TOSTOP | IEXTEN,
            c_line: 0,
            c_cc: [0; NCCS],
        };
        linux.c_cc[VINTR] = 0x03;
        linux.c_cc[VQUIT] = 0x1c;
        linux.c_cc[VERASE] = 0x7f;
        linux.c_cc[VKILL] = 0x15;
        linux.c_cc[VEOF] = 0x04;
        linux.c_cc[VTIME] = 0;
        linux.c_cc[VMIN] = 1;
        linux.c_cc[VSUSP] = 0x1a;

        let config = config_from_linux(linux);
        assert!(config.input.cr_to_nl);
        assert!(config.output.postprocess);
        assert!(config.output.nl_to_cr_nl);
        assert!(config.local.signals);
        assert!(config.local.canonical);
        assert!(config.local.echo);
        assert!(config.local.echo_erase);
        assert!(config.local.echo_kill);
        assert!(config.local.background_write_signal);
        assert!(config.local.extended);
        assert_eq!(config.control.interrupt, 0x03);
        assert_eq!(config.control.suspend, 0x1a);
        assert_eq!(config.control.min, 1);

        let roundtrip = linux_from_config(&config);
        assert_eq!(roundtrip.c_iflag, ICRNL);
        assert_eq!(roundtrip.c_oflag, OPOST | ONLCR);
        assert_eq!(
            roundtrip.c_lflag,
            ISIG | ICANON | ECHO | ECHOE | ECHOK | TOSTOP | IEXTEN
        );
        assert_eq!(roundtrip.c_cc[VINTR], 0x03);
        assert_eq!(roundtrip.c_cc[VERASE], 0x7f);
        assert_eq!(roundtrip.c_cc[VMIN], 1);
        assert_eq!(roundtrip.c_cc[VTIME], 0);
    }

    #[test]
    fn termios2_roundtrip_reports_nominal_speeds() {
        let config = TerminalConfig::pty_default();
        let linux = linux_from_config(&config);
        let two = termios_to_2(linux);
        assert_eq!(two.c_ispeed, B38400);
        assert_eq!(two.c_ospeed, B38400);
        let back = termios_from_2(two);
        assert_eq!(back, linux);
    }

    #[test]
    fn window_size_translation_roundtrips() {
        let linux = WinSize {
            ws_row: 50,
            ws_col: 132,
            ws_xpixel: 1024,
            ws_ypixel: 768,
        };
        let neutral = window_size_from_linux(linux);
        assert_eq!(neutral.rows, 50);
        assert_eq!(neutral.cols, 132);
        assert_eq!(neutral.width_pixels, 1024);
        assert_eq!(neutral.height_pixels, 768);
        assert_eq!(linux_from_window_size(neutral), linux);
        assert_eq!(flush_queue(0), Some(FlushQueue::Input));
        assert_eq!(flush_queue(1), Some(FlushQueue::Output));
        assert_eq!(flush_queue(2), Some(FlushQueue::Both));
        assert_eq!(flush_queue(3), None);
    }
}
