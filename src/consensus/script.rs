// Adapted from MAZA and Bitcoin Core. Distributed under the MIT license in COPYING.

//! Read Script instructions for validation, signature-operation accounting and
//! witness program recognition. Pushed bytes are borrowed from the script.

use core::slice;

const PUSHDATA1: u8 = 0x4c;
const PUSHDATA2: u8 = 0x4d;
const PUSHDATA4: u8 = 0x4e;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;

struct Instruction<'a> {
    opcode: u8,
    data: &'a [u8],
}

fn take<'a>(script: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let bytes = script.get(..len)?;
    *script = &script[len..];
    Some(bytes)
}

// Preserve the cursor even on incomplete pushes. The length field advances
// the cursor only when the whole field was present, just as the interpreter
// expects when reporting the failing instruction.
fn next<'a>(script: &mut &'a [u8]) -> Option<Instruction<'a>> {
    let (&opcode, rest) = script.split_first()?;
    *script = rest;
    let size = match opcode {
        0..=75 => opcode as usize,
        PUSHDATA1 => take(script, 1)?[0] as usize,
        PUSHDATA2 => u16::from_le_bytes(take(script, 2)?.try_into().ok()?) as usize,
        PUSHDATA4 => u32::from_le_bytes(take(script, 4)?.try_into().ok()?) as usize,
        _ => 0,
    };
    Some(Instruction {
        opcode,
        data: take(script, size)?,
    })
}

fn sigops(mut script: &[u8], accurate: bool, multisig_limit: u32) -> u32 {
    let mut count: u32 = 0;
    let mut previous = 0xff;
    while let Some(op) = next(&mut script) {
        let increment = match op.opcode {
            0xac | 0xad => 1,
            0xae | 0xaf if accurate && (OP_1..=OP_16).contains(&previous) => {
                u32::from(previous - OP_1 + 1)
            }
            0xae | 0xaf => multisig_limit,
            _ => 0,
        };
        count = count.wrapping_add(increment);
        previous = op.opcode;
    }
    count
}

fn pushed_script(mut script: &[u8]) -> Option<&[u8]> {
    let mut last = &[][..];
    while !script.is_empty() {
        let op = next(&mut script)?;
        if op.opcode > OP_16 {
            return None;
        }
        last = op.data;
    }
    Some(last)
}

pub(super) fn pay_to_script_hash(script: &[u8]) -> bool {
    matches!(script, [0xa9, 20, hash @ .., 0x87] if hash.len() == 20)
}

fn witness_version(script: &[u8]) -> Option<u8> {
    let [version, length, program @ ..] = script else {
        return None;
    };
    if !(2..=40).contains(length) || usize::from(*length) != program.len() {
        return None;
    }
    match *version {
        0 => Some(0),
        OP_1..=OP_16 => Some(*version - OP_1 + 1),
        _ => None,
    }
}

// All entry points borrow the exact initialized byte count from a native
// CScript. Its empty range is allowed to have a null pointer.
pub(super) unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

#[no_mangle]
unsafe extern "C" fn zap_script_next(
    ptr: *const u8,
    len: usize,
    consumed: &mut usize,
    data_len: &mut usize,
    opcode: &mut u8,
) -> bool {
    let mut script = unsafe { bytes(ptr, len) };
    let op = next(&mut script);
    *consumed = len - script.len();
    match op {
        Some(op) => {
            *opcode = op.opcode;
            *data_len = op.data.len();
            true
        }
        None => {
            *opcode = 0xff;
            *data_len = 0;
            false
        }
    }
}

#[no_mangle]
unsafe extern "C" fn zap_script_sigops(
    ptr: *const u8,
    len: usize,
    accurate: bool,
    limit: u32,
) -> u32 {
    sigops(unsafe { bytes(ptr, len) }, accurate, limit)
}

#[no_mangle]
unsafe extern "C" fn zap_redeem_sigops(ptr: *const u8, len: usize, limit: u32) -> u32 {
    pushed_script(unsafe { bytes(ptr, len) }).map_or(0, |redeem| sigops(redeem, true, limit))
}

#[no_mangle]
unsafe extern "C" fn zap_script_push_only(ptr: *const u8, len: usize) -> bool {
    pushed_script(unsafe { bytes(ptr, len) }).is_some()
}

#[no_mangle]
unsafe extern "C" fn zap_script_valid_ops(
    ptr: *const u8,
    len: usize,
    max_opcode: u8,
    max_element: usize,
) -> bool {
    let mut script = unsafe { bytes(ptr, len) };
    while !script.is_empty() {
        match next(&mut script) {
            Some(op) if op.opcode <= max_opcode && op.data.len() <= max_element => {}
            _ => return false,
        }
    }
    true
}

#[no_mangle]
unsafe extern "C" fn zap_script_p2sh(ptr: *const u8, len: usize) -> bool {
    pay_to_script_hash(unsafe { bytes(ptr, len) })
}

#[no_mangle]
unsafe extern "C" fn zap_script_witness_version(ptr: *const u8, len: usize) -> i32 {
    witness_version(unsafe { bytes(ptr, len) }).map_or(-1, i32::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_bytes_are_never_counted_as_opcodes() {
        for prefix in [
            vec![2],
            vec![PUSHDATA1, 2],
            vec![PUSHDATA2, 2, 0],
            vec![PUSHDATA4, 2, 0, 0, 0],
        ] {
            let mut program = prefix;
            program.extend_from_slice(&[0xac, 0xaf, 0x52, 0xae, 0xad]);
            let mut cursor = &program[..];
            assert_eq!(next(&mut cursor).unwrap().data, &[0xac, 0xaf]);
            assert_eq!(sigops(&program, true, 20), 3);
            assert_eq!(sigops(&program, false, 20), 21);
        }
    }

    #[test]
    fn truncated_push_preserves_cursor_at_failed_field() {
        for (script, remainder) in [
            (&[PUSHDATA2, 0xff][..], 1),
            (&[PUSHDATA4, 1, 2, 3], 3),
            (&[PUSHDATA2, 2, 0, 0xff], 1),
        ] {
            let mut cursor = script;
            assert!(next(&mut cursor).is_none());
            assert_eq!(cursor.len(), remainder);
            assert!(pushed_script(script).is_none());
        }
    }

    #[test]
    fn pushed_redeem_script_and_witness_boundaries() {
        assert_eq!(
            pushed_script(&[0x50, 2, 0x53, 0xae]),
            Some(&[0x53, 0xae][..])
        );
        assert_eq!(pushed_script(&[1, 0xaf, OP_16]), Some(&[][..]));
        assert_eq!(pushed_script(&[0xac]), None);
        for version in 0..=16 {
            for size in 0..=42 {
                let mut script = vec![if version == 0 { 0 } else { 0x50 + version }, size];
                script.resize(2 + usize::from(size), 1);
                assert_eq!(
                    witness_version(&script),
                    (2..=40).contains(&size).then_some(version)
                );
            }
        }
    }
}
