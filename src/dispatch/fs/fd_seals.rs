//! Linux `F_SEAL_*` wire-mask translation for the neutral seal set.

use crate::kernel_services::fd::{SealCodec, SealSet, set_seal_codec};

/// Linux `F_SEAL_SEAL`: reject further seal additions.
const F_SEAL_SEAL: u32 = 0x1;
/// Linux `F_SEAL_SHRINK`: reject shrinking.
const F_SEAL_SHRINK: u32 = 0x2;
/// Linux `F_SEAL_GROW`: reject growing.
const F_SEAL_GROW: u32 = 0x4;
/// Linux `F_SEAL_WRITE`: reject writes.
const F_SEAL_WRITE: u32 = 0x8;
/// Linux `F_SEAL_FUTURE_WRITE`: reject future writable opens.
const F_SEAL_FUTURE_WRITE: u32 = 0x10;
/// Every Linux seal bit defined on x86_64.
const F_SEAL_ALL: u32 =
    F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;

fn decode_seals(mask: u32) -> Option<SealSet> {
    if mask & !F_SEAL_ALL != 0 {
        return None;
    }
    let mut seals = SealSet::NONE;
    if mask & F_SEAL_SEAL != 0 {
        seals.insert(SealSet::SEAL);
    }
    if mask & F_SEAL_SHRINK != 0 {
        seals.insert(SealSet::SHRINK);
    }
    if mask & F_SEAL_GROW != 0 {
        seals.insert(SealSet::GROW);
    }
    if mask & F_SEAL_WRITE != 0 {
        seals.insert(SealSet::WRITE);
    }
    if mask & F_SEAL_FUTURE_WRITE != 0 {
        seals.insert(SealSet::FUTURE_WRITE);
    }
    Some(seals)
}

fn encode_seals(seals: SealSet) -> u32 {
    let mut mask = 0u32;
    if seals.contains(SealSet::SEAL) {
        mask |= F_SEAL_SEAL;
    }
    if seals.contains(SealSet::SHRINK) {
        mask |= F_SEAL_SHRINK;
    }
    if seals.contains(SealSet::GROW) {
        mask |= F_SEAL_GROW;
    }
    if seals.contains(SealSet::WRITE) {
        mask |= F_SEAL_WRITE;
    }
    if seals.contains(SealSet::FUTURE_WRITE) {
        mask |= F_SEAL_FUTURE_WRITE;
    }
    mask
}

/// Install the Linux seal-mask codec in the neutral descriptor service.
pub(super) fn install_hooks() {
    set_seal_codec(SealCodec {
        decode: decode_seals,
        encode: encode_seals,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_seal_bits_translate_to_neutral_flags_and_back() {
        let neutral = decode_seals(F_SEAL_GROW | F_SEAL_WRITE).expect("known seals");
        assert_eq!(neutral, SealSet::GROW.union(SealSet::WRITE));
        assert_eq!(encode_seals(neutral), F_SEAL_GROW | F_SEAL_WRITE);
        assert_eq!(decode_seals(0), Some(SealSet::NONE));
        assert_eq!(decode_seals(0x20), None);
        assert_eq!(encode_seals(SealSet::ALL), F_SEAL_ALL);
    }

    #[test]
    fn linux_seal_constants_match_the_wire_contract() {
        assert_eq!(F_SEAL_SEAL, 0x1);
        assert_eq!(F_SEAL_SHRINK, 0x2);
        assert_eq!(F_SEAL_GROW, 0x4);
        assert_eq!(F_SEAL_WRITE, 0x8);
        assert_eq!(F_SEAL_FUTURE_WRITE, 0x10);
        assert_eq!(F_SEAL_ALL, 0x1f);
    }
}
