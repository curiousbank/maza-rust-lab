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

// The first program byte carries both the visible decimal digit and a base32
// word. The remaining 31 bytes occupy 50 words with two zero padding bits.
fn pb_network(test: bool) -> (&'static [u8], &'static [u8]) {
    if test { (b"pbt", b"pb-zapcpu") } else { (b"pb", b"pb-zap") }
}

fn regroup<const FROM: u32, const TO: u32>(src: &[u8], dst: &mut [u8], pad: bool) -> Option<()> {
    let (mut buffer, mut bits) = (0u16, 0u32);
    let mut slots = dst.iter_mut();
    let mask = (1u16 << TO) - 1;
    for &value in src {
        if u16::from(value) >= (1u16 << FROM) { return None; }
        buffer = (buffer << FROM) | u16::from(value);
        bits += FROM;
        while bits >= TO {
            bits -= TO;
            *slots.next()? = ((buffer >> bits) & mask) as u8;
        }
    }
    if bits != 0 {
        if pad {
            *slots.next()? = ((buffer << (TO - bits)) & mask) as u8;
        } else if bits >= FROM || buffer & ((1u16 << bits) - 1) != 0 {
            return None;
        }
    }
    slots.next().is_none().then_some(())
}

#[no_mangle]
unsafe extern "C" fn zap_pb_encode(test: bool, program: &[u8; 32], output_ptr: *mut u8, len: usize) -> bool {
    let (prefix, domain) = pb_network(test);
    if len != prefix.len() + 58 { return false; }
    let mut words = [0u8; 53];
    words[0] = 2; // Witness version is bound by the checksum.
    words[1] = program[0] % 10;
    words[2] = program[0] / 10;
    let mut tail = [0u8; 59];
    if regroup::<8, 5>(&program[1..], &mut words[3..], true).is_none()
        || bech32_encode(domain, &words, true, &mut tail).is_none() { return false; }
    let text = unsafe { output(output_ptr, len) };
    text[..prefix.len()].copy_from_slice(prefix);
    text[prefix.len()] = b'0' + words[1];
    text[prefix.len() + 1..].copy_from_slice(&tail[2..]);
    true
}

#[no_mangle]
unsafe extern "C" fn zap_pb_decode(test: bool, text_ptr: *const u8, len: usize, program: &mut [u8; 32]) -> bool {
    let (prefix, domain) = pb_network(test);
    if len != prefix.len() + 58 { return false; }
    let text = unsafe { bytes(text_ptr, len) };
    if !text.starts_with(prefix) || !text[prefix.len()].is_ascii_digit() { return false; }
    let digit = text[prefix.len()] - b'0';
    let mut virtual_address = [0u8; 90];
    virtual_address[..domain.len()].copy_from_slice(domain);
    let n = domain.len();
    virtual_address[n..n+3].copy_from_slice(&[b'1', BECH32[2], BECH32[usize::from(digit)]]);
    virtual_address[n+3..n+60].copy_from_slice(&text[prefix.len()+1..]);
    let mut words = [0u8; 90];
    if bech32_decode(&virtual_address[..n+60], true, &mut [0u8; 90], &mut words) != Some((n, 53)) {
        return false;
    }
    let first = 10 * u16::from(words[2]) + u16::from(digit);
    if first > 255 || regroup::<5, 8>(&words[3..53], &mut program[1..], false).is_none() { return false; }
    program[0] = first as u8;
    true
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
