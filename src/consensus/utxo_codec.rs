// Adapted from MAZA and Bitcoin Core. Distributed under the MIT license in COPYING.

//! Compact on-disk encoding used by chainstate and block undo records. All
//! integer arithmetic has the same unsigned 64-bit semantics as Core.

use super::{bytes, script::pay_to_script_hash};

#[no_mangle]
extern "C" fn zap_compress_amount(mut amount: u64) -> u64 {
    if amount == 0 {
        return 0;
    }
    let mut exponent = 0;
    while exponent < 9 && amount % 10 == 0 {
        amount /= 10;
        exponent += 1;
    }
    let mantissa = if exponent == 9 {
        amount - 1
    } else {
        (amount / 10).wrapping_mul(9).wrapping_add(amount % 10 - 1)
    };
    mantissa.wrapping_mul(10).wrapping_add(1 + exponent)
}

#[no_mangle]
extern "C" fn zap_decompress_amount(encoded: u64) -> u64 {
    if encoded == 0 {
        return 0;
    }
    let exponent = (encoded - 1) % 10;
    let mantissa = (encoded - 1) / 10;
    let amount = if exponent == 9 {
        mantissa + 1
    } else {
        (mantissa / 9)
            .wrapping_mul(10)
            .wrapping_add(mantissa % 9 + 1)
    };
    amount.wrapping_mul(10u64.pow(exponent as u32))
}

type ValidPubkey = extern "C" fn(&[u8; 65]) -> bool;
type ExpandPubkey = extern "C" fn(&[u8; 33], &mut [u8; 65]) -> bool;

#[no_mangle]
extern "C" fn zap_special_script_size(tag: u32) -> usize {
    match tag {
        0 | 1 => 20,
        2..=5 => 32,
        _ => 0,
    }
}

// Write the tag and payload only for exactly representable scripts. Core
// historically checks curve membership for uncompressed keys and merely
// copies the 33 bytes of an already compressed key.
#[no_mangle]
unsafe extern "C" fn zap_compress_script(
    ptr: *const u8,
    len: usize,
    valid: ValidPubkey,
    out: &mut [u8; 33],
) -> usize {
    let script = unsafe { bytes(ptr, len) };
    let (tag, payload) = match script {
        [0x76, 0xa9, 20, hash @ .., 0x88, 0xac] if hash.len() == 20 => (0, hash),
        _ if pay_to_script_hash(script) => (1, &script[2..22]),
        [33, tag @ (2 | 3), x @ .., 0xac] if x.len() == 32 => (*tag, x),
        [65, key @ .., 0xac] => {
            let Ok(key) = <&[u8; 65]>::try_from(key) else {
                return 0;
            };
            if key[0] != 4 || !valid(key) {
                return 0;
            }
            (4 | (key[64] & 1), &key[1..33])
        }
        _ => return 0,
    };
    out[0] = tag;
    out[1..1 + payload.len()].copy_from_slice(payload);
    1 + payload.len()
}

#[no_mangle]
unsafe extern "C" fn zap_decompress_script(
    tag: u32,
    ptr: *const u8,
    len: usize,
    expand: ExpandPubkey,
    out: &mut [u8; 67],
) -> usize {
    if len == 0 || len != zap_special_script_size(tag) {
        return 0;
    }
    let payload = unsafe { bytes(ptr, len) };
    match tag {
        0 => {
            out[..3].copy_from_slice(&[0x76, 0xa9, 20]);
            out[3..23].copy_from_slice(payload);
            out[23..25].copy_from_slice(&[0x88, 0xac]);
            25
        }
        1 => {
            out[..2].copy_from_slice(&[0xa9, 20]);
            out[2..22].copy_from_slice(payload);
            out[22] = 0x87;
            23
        }
        2 | 3 => {
            out[..2].copy_from_slice(&[33, tag as u8]);
            out[2..34].copy_from_slice(payload);
            out[34] = 0xac;
            35
        }
        4 | 5 => {
            let mut compressed = [0; 33];
            compressed[0] = (tag - 2) as u8;
            compressed[1..].copy_from_slice(payload);
            let mut public_key = [0; 65];
            if !expand(&compressed, &mut public_key) {
                return 0;
            }
            out[0] = 65;
            out[1..66].copy_from_slice(&public_key);
            out[66] = 0xac;
            67
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_amount_vectors_and_decimals_round_trip() {
        for (amount, encoded) in [
            (0, 0),
            (1, 1),
            (1_000_000, 7),
            (100_000_000, 9),
            (5_000_000_000, 50),
            (2_100_000_000_000_000, 21_000_000),
        ] {
            assert_eq!(zap_compress_amount(amount), encoded);
            assert_eq!(zap_decompress_amount(encoded), amount);
        }
        for digit in 1..=10_000 {
            for scale in [1, 10, 1_000_000, 1_000_000_000] {
                let amount = digit * scale;
                assert_eq!(zap_decompress_amount(zap_compress_amount(amount)), amount);
            }
        }
    }

    #[test]
    fn legacy_tags_have_fixed_payload_sizes() {
        assert_eq!(
            (0..=6)
                .map(|tag| zap_special_script_size(tag))
                .collect::<Vec<_>>(),
            [20, 20, 32, 32, 32, 32, 0]
        );
    }
}
