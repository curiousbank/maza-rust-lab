// Adapted from Pieter Wuille's Bech32 code and the Bitcoin Core Base58 codec.
// Distributed under the MIT license in COPYING.

//! Text encodings used by the native wallet and address RPCs. The caller owns
//! all output buffers. Base58 digits are accumulated least significant first.

use super::bytes;
use core::slice;

const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M: u32 = 0x2bc830a3;

const fn inverse(alphabet: &[u8]) -> [u8; 128] {
    let mut table = [u8::MAX; 128];
    let mut i = 0;
    while i < alphabet.len() {
        table[alphabet[i] as usize] = i as u8;
        i += 1;
    }
    table
}
const FROM_BASE58: [u8; 128] = inverse(BASE58);
const FROM_BECH32: [u8; 128] = inverse(BECH32);

fn digit(table: &[u8; 128], ch: u8) -> Option<u8> {
    table
        .get(usize::from(ch))
        .copied()
        .filter(|&n| n != u8::MAX)
}

fn append_digit(value: u8, from: u32, to: u32, out: &mut [u8], used: &mut usize) -> Option<()> {
    let mut carry = u32::from(value);
    for slot in &mut out[..*used] {
        carry += from * u32::from(*slot);
        *slot = (carry % to) as u8;
        carry /= to;
    }
    while carry != 0 {
        *out.get_mut(*used)? = (carry % to) as u8;
        *used += 1;
        carry /= to;
    }
    Some(())
}

fn base58_encode(raw: &[u8], out: &mut [u8]) -> Option<usize> {
    let zeros = raw.iter().take_while(|&&n| n == 0).count();
    out.get_mut(..zeros)?.fill(b'1');
    let digits = &mut out[zeros..];
    let mut used = 0;
    for &value in &raw[zeros..] {
        append_digit(value, 256, 58, digits, &mut used)?;
    }
    digits[..used].reverse();
    for n in &mut digits[..used] {
        *n = BASE58[usize::from(*n)];
    }
    Some(zeros + used)
}

fn whitespace(ch: u8) -> bool {
    matches!(ch, b' ' | 9..=13)
}

fn base58_decode(text: &[u8], out: &mut [u8]) -> Option<usize> {
    let start = text
        .iter()
        .position(|&c| !whitespace(c))
        .unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|&c| !whitespace(c))
        .map_or(start, |i| i + 1);
    let text = &text[start..end];
    let zeros = text.iter().take_while(|&&c| c == b'1').count();
    out.get_mut(..zeros)?.fill(0);
    let digits = &mut out[zeros..];
    let mut used = 0;
    for &ch in &text[zeros..] {
        append_digit(digit(&FROM_BASE58, ch)?, 58, 256, digits, &mut used)?;
    }
    digits[..used].reverse();
    Some(zeros + used)
}

fn polymod(mut checksum: u32, value: u8) -> u32 {
    let high = checksum >> 25;
    checksum = (checksum & 0x1ffffff) << 5 ^ u32::from(value);
    for (bit, generator) in [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
        .iter()
        .enumerate()
    {
        if high & (1 << bit) != 0 {
            checksum ^= generator;
        }
    }
    checksum
}

fn hrp_checksum(hrp: &[u8]) -> u32 {
    hrp.iter()
        .map(|c| c >> 5)
        .chain(core::iter::once(0))
        .chain(hrp.iter().map(|c| c & 31))
        .fold(1, polymod)
}

fn constant(bip350: bool, values: &[u8]) -> u32 {
    if bip350 && values.first().is_some_and(|&v| v != 0) {
        BECH32M
    } else {
        1
    }
}

fn bech32_encode(hrp: &[u8], values: &[u8], bip350: bool, tail: &mut [u8]) -> Option<()> {
    if values.len().checked_add(6) != Some(tail.len()) {
        return None;
    }
    let mut checksum = hrp_checksum(hrp);
    for (&value, slot) in values.iter().zip(tail.iter_mut()) {
        *slot = *BECH32.get(usize::from(value))?;
        checksum = polymod(checksum, value);
    }
    let checksum = (0..6).fold(checksum, |c, _| polymod(c, 0)) ^ constant(bip350, values);
    for (index, slot) in tail[values.len()..].iter_mut().enumerate() {
        *slot = BECH32[((checksum >> (5 * (5 - index))) & 31) as usize];
    }
    Some(())
}

fn bech32_decode(
    input: &[u8],
    bip350: bool,
    hrp: &mut [u8; 90],
    values: &mut [u8; 90],
) -> Option<(usize, usize)> {
    if input.len() > 90
        || !input.iter().all(|c| (33..=126).contains(c))
        || (input.iter().any(u8::is_ascii_lowercase) && input.iter().any(u8::is_ascii_uppercase))
    {
        return None;
    }
    let sep = input.iter().rposition(|&c| c == b'1')?;
    let encoded = &input[sep + 1..];
    if sep == 0 || encoded.len() < 6 {
        return None;
    }
    for (slot, byte) in hrp.iter_mut().zip(&input[..sep]) {
        *slot = byte.to_ascii_lowercase();
    }
    let mut checksum = hrp_checksum(&hrp[..sep]);
    let tail = &mut values[..encoded.len()];
    for (slot, ch) in tail.iter_mut().zip(encoded) {
        *slot = digit(&FROM_BECH32, ch.to_ascii_lowercase())?;
        checksum = polymod(checksum, *slot);
    }
    (checksum == constant(bip350, tail)).then_some((sep, encoded.len() - 6))
}

unsafe fn output<'a>(ptr: *mut u8, len: usize) -> &'a mut [u8] {
    if len == 0 {
        &mut []
    } else {
        unsafe { slice::from_raw_parts_mut(ptr, len) }
    }
}

#[no_mangle]
unsafe extern "C" fn zap_base58_encode(
    ptr: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> usize {
    base58_encode(unsafe { bytes(ptr, len) }, unsafe { output(out, cap) }).unwrap_or(0)
}

#[no_mangle]
unsafe extern "C" fn zap_base58_decode(
    ptr: *const u8,
    len: usize,
    out: *mut u8,
    written: &mut usize,
) -> bool {
    if let Some(used) = base58_decode(unsafe { bytes(ptr, len) }, unsafe { output(out, len) }) {
        *written = used;
        true
    } else {
        false
    }
}

#[no_mangle]
unsafe extern "C" fn zap_bech32_encode(
    hrp: *const u8,
    prefix_len: usize,
    values: *const u8,
    len: usize,
    bip350: bool,
    out: *mut u8,
) -> bool {
    bech32_encode(
        unsafe { bytes(hrp, prefix_len) },
        unsafe { bytes(values, len) },
        bip350,
        unsafe { output(out, len + 6) },
    )
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn zap_bech32_decode(
    ptr: *const u8,
    len: usize,
    bip350: bool,
    hrp: &mut [u8; 90],
    values: &mut [u8; 90],
    prefix_len: &mut usize,
    value_len: &mut usize,
) -> bool {
    if let Some((h, n)) = bech32_decode(unsafe { bytes(ptr, len) }, bip350, hrp, values) {
        *prefix_len = h;
        *value_len = n;
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base58_preserves_leading_zeros_and_external_whitespace() {
        for (raw, encoded) in [
            (&b""[..], &b""[..]),
            (&[0, 0, 0][..], &b"111"[..]),
            (&b"bbb"[..], &b"a3gV"[..]),
            (
                &b"simply a long string"[..],
                &b"2cFupjhnEsSn59qHXstmK2ffpLv2"[..],
            ),
        ] {
            let mut out = [0; 64];
            let n = base58_encode(raw, &mut out).unwrap();
            assert_eq!(&out[..n], encoded);
            let spaced = [&b"\t\x0b"[..], encoded, &b"\r\n "[..]].concat();
            let n = base58_decode(&spaced, &mut out).unwrap();
            assert_eq!(&out[..n], raw);
        }
        for invalid in [&b"1 1"[..], b"0", b"I", b"O", b"l", &[0xff]] {
            assert!(base58_decode(invalid, &mut [0; 8]).is_none());
        }
    }

    #[test]
    fn bech32_case_checksum_and_research_profiles() {
        let mut hrp = [0; 90];
        let mut words = [0; 90];
        for address in [
            "A12UEL5L",
            "?1ezyfcl",
            "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
        ] {
            let (h, n) = bech32_decode(address.as_bytes(), false, &mut hrp, &mut words).unwrap();
            let mut tail = vec![0; n + 6];
            bech32_encode(&hrp[..h], &words[..n], false, &mut tail).unwrap();
            assert_eq!(
                [&hrp[..h], &b"1"[..], &tail].concat(),
                address.to_ascii_lowercase().as_bytes()
            );
        }
        assert!(bech32_decode(b"a12UEL5L", false, &mut hrp, &mut words).is_none());
        assert!(bech32_encode(b"zapcpu", &[32], true, &mut [0; 7]).is_none());
        for version in [0, 1, 2, 16] {
            let payload = [version, 3, 8, 2, 18, 31];
            let mut encoded = [0; 12];
            bech32_encode(b"zapcpu", &payload, true, &mut encoded).unwrap();
            let text = [&b"zapcpu1"[..], &encoded].concat();
            assert_eq!(
                bech32_decode(&text, true, &mut hrp, &mut words),
                Some((6, payload.len()))
            );
            assert_eq!(&words[..payload.len()], &payload);
            assert_eq!(
                bech32_decode(&text, false, &mut hrp, &mut words).is_some(),
                version == 0
            );
        }
    }
}
