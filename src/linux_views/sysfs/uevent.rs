//! Linux synthetic `uevent` write parser for the sysfs view.
//!
//! This module owns the Linux `kobject_synth_uevent()` input contract: the
//! action vocabulary (`add`, `remove`, `change`, `move`, `online`, `offline`,
//! `bind`, `unbind`), optional UUID followed by space-separated `KEY=VALUE`
//! arguments, single trailing newline/NUL tolerance and control-character
//! rejection. The neutral `kernel-fs` crate only carries the semantic event
//! metadata and hook contract.

use core::str;

use kernel_core::{KernelError, KernelResult};

#[cfg(test)]
pub(super) use super::TEST_LOCK;
#[cfg(test)]
pub(crate) use crate::kernel_services::fs::sysfs::uevent::Uevent;
pub(crate) use crate::kernel_services::fs::sysfs::uevent::UeventAction;

/// Every action accepted by the `uevent` store path.
pub(crate) const ALL_ACTIONS: [UeventAction; 8] = [
    UeventAction::Add,
    UeventAction::Remove,
    UeventAction::Change,
    UeventAction::Move,
    UeventAction::Online,
    UeventAction::Offline,
    UeventAction::Bind,
    UeventAction::Unbind,
];

/// Wire action name for a synthetic event.
pub(crate) const fn action_name(action: UeventAction) -> &'static str {
    match action {
        UeventAction::Add => "add",
        UeventAction::Remove => "remove",
        UeventAction::Change => "change",
        UeventAction::Move => "move",
        UeventAction::Online => "online",
        UeventAction::Offline => "offline",
        UeventAction::Bind => "bind",
        UeventAction::Unbind => "unbind",
    }
}

/// Parse an exact lowercase action name.
pub(crate) fn parse_action(text: &str) -> Option<UeventAction> {
    ALL_ACTIONS
        .into_iter()
        .find(|action| action_name(*action) == text)
}

/// Parsed contents of one `uevent` write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ParsedWrite<'a> {
    pub action: UeventAction,
    pub uuid: Option<&'a str>,
}

fn invalid() -> KernelError {
    KernelError::InvalidArgument
}

/// Validate the bytes written to a `uevent` attribute.
pub(crate) fn parse(data: &[u8]) -> KernelResult<ParsedWrite<'_>> {
    let end = if matches!(data.last(), Some(b'\n' | b'\0')) {
        data.len().saturating_sub(1)
    } else {
        data.len()
    };
    let bytes = &data[..end];
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(invalid());
    }
    let text = str::from_utf8(bytes).map_err(|_| invalid())?;
    if text.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(invalid());
    }
    let (action_text, args) = match text.split_once(' ') {
        Some((action, args)) => (action, Some(args)),
        None => (text, None),
    };
    let action = parse_action(action_text).ok_or_else(invalid)?;
    let uuid = match args {
        Some(args) => Some(parse_args(args)?),
        None => None,
    };
    Ok(ParsedWrite { action, uuid })
}

/// Parse `<uuid>` followed by optional `KEY=VALUE` synthetic arguments.
fn parse_args(args: &str) -> KernelResult<&str> {
    let mut tokens = args.split(' ');
    let uuid = tokens
        .next()
        .filter(|token| is_uuid(token))
        .ok_or_else(invalid)?;
    for token in tokens {
        let Some((key, value)) = token.split_once('=') else {
            return Err(invalid());
        };
        if key.is_empty()
            || value.is_empty()
            || !key.bytes().all(is_argument_byte)
            || !value.bytes().all(is_argument_byte)
        {
            return Err(invalid());
        }
    }
    Ok(uuid)
}

fn is_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

fn is_argument_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_vocabulary_is_protocol_boundary_owned() {
        assert_eq!(ALL_ACTIONS.len(), 8);
        for action in ALL_ACTIONS {
            assert_eq!(parse_action(action_name(action)), Some(action));
            assert_eq!(
                parse(action_name(action).as_bytes()).unwrap().action,
                action
            );
        }
        assert_eq!(parse_action("ADD"), None);
    }
}
