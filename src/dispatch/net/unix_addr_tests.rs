//! Conformance tests for the Linux `sockaddr_un` codec.

use alloc::string::String;
use alloc::vec::Vec;

use crate::kernel_services::net_api::unix::UnixAddr;
use abi_linux::Errno;

use super::unix_addr::{AF_UNIX, SOCKADDR_UN_LEN, UNIX_PATH_MAX, decode_addr, encode_addr};

fn path(name: &str) -> UnixAddr {
    UnixAddr::Path(String::from(name))
}

#[test]
fn sockaddr_un_roundtrips_pathname_and_abstract_names() {
    let pathname = path("/run/kernel-net-test-decode.sock");
    let (bytes, length) = encode_addr(Some(&pathname));
    assert_eq!(u16::from_ne_bytes([bytes[0], bytes[1]]), AF_UNIX);
    assert_eq!(decode_addr(&bytes[..length]), Ok(pathname));

    let abstract_name = UnixAddr::Abstract(Vec::from(&b"decode-abstract"[..]));
    let (bytes, length) = encode_addr(Some(&abstract_name));
    assert_eq!(decode_addr(&bytes[..length]), Ok(abstract_name));

    let (bytes, length) = encode_addr(None);
    assert_eq!(length, 2);
    assert_eq!(u16::from_ne_bytes([bytes[0], bytes[1]]), AF_UNIX);
}

#[test]
fn sockaddr_un_accepts_unterminated_pathnames() {
    let name = b"/run/kernel-net-test-unterminated.sock";
    let mut raw = Vec::from(AF_UNIX.to_ne_bytes());
    raw.extend_from_slice(name);
    let expected = core::str::from_utf8(name).unwrap();
    assert_eq!(
        decode_addr(&raw),
        Ok(UnixAddr::Path(String::from(expected)))
    );

    // Without a terminator the whole supplied sun_path is the name.
    let full = alloc::vec![b'a'; UNIX_PATH_MAX];
    let mut raw = Vec::from(AF_UNIX.to_ne_bytes());
    raw.extend_from_slice(&full);
    assert_eq!(raw.len(), SOCKADDR_UN_LEN);
    assert_eq!(
        decode_addr(&raw),
        Ok(UnixAddr::Path(String::from(
            core::str::from_utf8(&full).unwrap()
        )))
    );

    // An embedded NUL still ends the pathname before trailing bytes.
    let mut raw = Vec::from(AF_UNIX.to_ne_bytes());
    raw.extend_from_slice(b"abc\0ignored");
    assert_eq!(decode_addr(&raw), Ok(path("abc")));
}

#[test]
fn sockaddr_un_rejects_invalid_addresses() {
    assert_eq!(decode_addr(&[0u8; 2]), Err(Errno::EINVAL));

    let (mut wrong_family, _) = encode_addr(Some(&path("/run/family.sock")));
    wrong_family[0..2].copy_from_slice(&2u16.to_ne_bytes());
    assert_eq!(decode_addr(&wrong_family), Err(Errno::EAFNOSUPPORT));

    let mut invalid_utf8 = Vec::from(AF_UNIX.to_ne_bytes());
    invalid_utf8.push(0xff);
    assert_eq!(decode_addr(&invalid_utf8), Err(Errno::EINVAL));

    let empty = [AF_UNIX.to_ne_bytes()[0], 0, 0];
    assert_eq!(decode_addr(&empty), Ok(UnixAddr::Abstract(Vec::new())));

    let too_long = alloc::vec![0u8; SOCKADDR_UN_LEN + 1];
    assert_eq!(decode_addr(&too_long), Err(Errno::EINVAL));
}
