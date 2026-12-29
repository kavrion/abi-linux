//! Layout conformance for the Linux `stack_t` alternate-stack encoding.

use super::{SS_DISABLE, encode_stack_t};
use crate::kernel_services::process::AltStack;

#[test]
fn stack_t_encodes_neutral_altstack_state_with_linux_flags() {
    let disabled = encode_stack_t(&AltStack::disabled());
    assert_eq!(&disabled[0..8], &0u64.to_le_bytes());
    assert_eq!(&disabled[8..12], &(SS_DISABLE as i32).to_le_bytes());
    assert_eq!(&disabled[16..24], &0u64.to_le_bytes());

    let enabled = AltStack::new(0x0040_2000, 0x4000);
    let encoded = encode_stack_t(&enabled);
    assert_eq!(&encoded[0..8], &0x0040_2000u64.to_le_bytes());
    assert_eq!(&encoded[8..12], &0i32.to_le_bytes());
    assert_eq!(&encoded[16..24], &0x4000u64.to_le_bytes());
}
