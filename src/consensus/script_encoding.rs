// Distributed under the MIT license in COPYING.

//! Stack values and signature encodings used by the ZAP Script interpreter.

use super::bytes;

#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
enum SignatureForm {
    InvalidDer,
    KnownHashType,
    UnknownHashType,
}

// Consume one unsigned DER INTEGER. A leading zero is required only when
// the high bit of the following byte would give the integer a negative sign.
fn after_integer(encoded: &[u8]) -> Option<&[u8]> {
    let [2, length, rest @ ..] = encoded else {
        return None;
    };
    let length = usize::from(*length);
    match rest.get(..length)? {
        [] => None,
        [0, next, ..] if next & 0x80 == 0 => None,
        [first, ..] if first & 0x80 != 0 => None,
        _ => rest.get(length..),
    }
}

fn signature_form(signature: &[u8]) -> SignatureForm {
    let Some((&mode, der)) = signature.split_last() else {
        return SignatureForm::InvalidDer;
    };
    let [0x30, length, integers @ ..] = der else {
        return SignatureForm::InvalidDer;
    };
    if !(9..=73).contains(&signature.len())
        || usize::from(*length) != integers.len()
        || after_integer(integers).and_then(after_integer) != Some(&[][..])
    {
        return SignatureForm::InvalidDer;
    }
    match mode & 0x7f {
        1..=3 => SignatureForm::KnownHashType,
        _ => SignatureForm::UnknownHashType,
    }
}

#[no_mangle]
unsafe extern "C" fn zap_script_signature(data: *const u8, length: usize) -> SignatureForm {
    signature_form(unsafe { bytes(data, length) })
}

#[repr(u8)]
enum PublicKeyForm {
    Invalid,
    Compressed,
    Uncompressed,
}

#[no_mangle]
unsafe extern "C" fn zap_script_public_key(data: *const u8, length: usize) -> PublicKeyForm {
    match (unsafe { bytes(data, length) }.first(), length) {
        (Some(2 | 3), 33) => PublicKeyForm::Compressed,
        (Some(4), 65) => PublicKeyForm::Uncompressed,
        _ => PublicKeyForm::Invalid,
    }
}

#[no_mangle]
unsafe extern "C" fn zap_script_truth(data: *const u8, length: usize) -> bool {
    match unsafe { bytes(data, length) }.split_last() {
        Some((&last, lower)) => last & 0x7f != 0 || lower.iter().any(|&byte| byte != 0),
        None => false,
    }
}

#[no_mangle]
unsafe extern "C" fn zap_script_minimal_push(data: *const u8, length: usize, opcode: u8) -> bool {
    let data = unsafe { bytes(data, length) };
    match data {
        [] => opcode == 0,
        [value @ 1..=16] => opcode == 0x50 + value,
        [0x81] => opcode == 0x4f,
        _ => match length {
            0..=75 => usize::from(opcode) == length,
            76..=255 => opcode == 0x4c,
            256..=65535 => opcode == 0x4d,
            _ => true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_integers_and_hash_byte_have_distinct_boundaries() {
        let mut signature = [0x30, 7, 2, 2, 0, 0x80, 2, 1, 0, 1];
        for mode in 0..=255 {
            signature[9] = mode;
            let expected = match mode {
                1..=3 | 0x81..=0x83 => SignatureForm::KnownHashType,
                _ => SignatureForm::UnknownHashType,
            };
            assert_eq!(signature_form(&signature), expected);
        }
        for length in 0..signature.len() {
            assert_eq!(
                signature_form(&signature[..length]),
                SignatureForm::InvalidDer
            );
        }
        for (index, value) in [(1, 8), (2, 3), (3, 0), (5, 0x7f), (6, 3), (7, 2), (8, 0x80)] {
            let mut changed = signature;
            changed[index] = value;
            assert_eq!(signature_form(&changed), SignatureForm::InvalidDer);
        }
    }

    #[test]
    fn stack_sign_bit_and_minimal_push_boundaries() {
        for (value, truth) in [
            (&[][..], false),
            (&[0], false),
            (&[0, 0x80], false),
            (&[0x80, 0], true),
            (&[1, 0x80], true),
        ] {
            assert_eq!(unsafe { zap_script_truth(value.as_ptr(), value.len()) }, truth);
        }
        for (length, first, opcode) in [
            (0, 0, 0), (1, 0, 1), (1, 1, 0x51), (1, 16, 0x60),
            (1, 0x81, 0x4f), (1, 17, 1), (75, 0, 75), (76, 0, 0x4c),
            (255, 0, 0x4c), (256, 0, 0x4d), (65535, 0, 0x4d),
        ] {
            let data = vec![first; length];
            for candidate in 0..=255 {
                let minimal = unsafe { zap_script_minimal_push(data.as_ptr(), length, candidate) };
                assert_eq!(minimal, candidate == opcode);
            }
        }
    }
}
