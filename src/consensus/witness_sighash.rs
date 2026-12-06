// Derived from MAZA and Bitcoin Core. Distributed under the MIT license in COPYING.
//! BIP143 component selection and the byte stream signed by witness-v0 and ZAP ML-DSA spends.

use core::ffi::c_void;

#[repr(C)]
struct Components {
    prevouts: bool,
    sequences: bool,
    all_outputs: bool,
    single_output: bool,
}

#[no_mangle]
extern "C" fn zap_witness_components(hash_type: u32, has_indexed_output: bool) -> Components {
    let anyone_can_pay = hash_type & 0x80 != 0;
    let mode = hash_type & 0x1f;
    let all_outputs = mode != 2 && mode != 3;
    Components {
        prevouts: !anyone_can_pay,
        sequences: !anyone_can_pay && all_outputs,
        all_outputs,
        single_output: mode == 3 && has_indexed_output,
    }
}

#[repr(C)]
struct Preimage<'a> {
    version: i32,
    prevouts: &'a [u8; 32],
    sequences: &'a [u8; 32],
    previous_txid: &'a [u8; 32],
    previous_vout: u32,
    script: *const u8,
    script_size: usize,
    amount: i64,
    sequence: u32,
    outputs: &'a [u8; 32],
    locktime: u32,
    hash_type: u32,
}

fn write_size(size: u64, mut write: impl FnMut(&[u8])) {
    match size {
        0..=252 => write(&[size as u8]),
        253..=0xffff => {
            write(&[253]);
            write(&(size as u16).to_le_bytes());
        }
        0x10000..=0xffff_ffff => {
            write(&[254]);
            write(&(size as u32).to_le_bytes());
        }
        _ => {
            write(&[255]);
            write(&size.to_le_bytes());
        }
    }
}

// The C++ caller provides initialized hash arrays, script bytes (null is valid
// for an empty script), and a synchronous, non-throwing SHA-256 sink.
#[no_mangle]
unsafe extern "C" fn zap_write_witness_preimage(
    tx: &Preimage<'_>,
    sink: *mut c_void,
    write_bytes: extern "C" fn(*mut c_void, *const u8, usize),
) {
    let write = |data: &[u8]| write_bytes(sink, data.as_ptr(), data.len());
    write(&tx.version.to_le_bytes());
    write(tx.prevouts);
    write(tx.sequences);
    write(tx.previous_txid);
    write(&tx.previous_vout.to_le_bytes());
    write_size(tx.script_size as u64, write);
    if tx.script_size != 0 {
        write_bytes(sink, tx.script, tx.script_size);
    }
    write(&tx.amount.to_le_bytes());
    write(&tx.sequence.to_le_bytes());
    write(tx.outputs);
    write(&tx.locktime.to_le_bytes());
    write(&tx.hash_type.to_le_bytes());
}
