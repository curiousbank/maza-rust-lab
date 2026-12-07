//! Consensus rules for the ZAP CPU chain. All hashes use Core's internal byte order.
//! The native backend supplies the audited hash primitives and the active branch's history.

mod address;
mod locktime;
mod merkle;
mod partial_merkle;
mod script;
mod script_encoding;
mod utxo_codec;
mod transaction_wire;
mod witness_sighash;

use core::cmp::Ordering;
use core::ffi::c_void;
use core::slice;

// The native adapters borrow initialized bytes for one call. Empty ranges may be null.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Target([u8; 32]);

impl Target {
    const ZERO: Self = Self([0; 32]);

    // Compact targets use a one-byte length and a three-byte signed magnitude.
    fn from_compact(bits: u32) -> (Self, bool) {
        let size = (bits >> 24) as i32;
        let word = bits & 0x007f_ffff;
        let mut value = Self::ZERO;
        let mut overflow = false;
        for i in 0..3 {
            let byte = (word >> (8 * i)) as u8;
            let offset = size - 3 + i;
            if (0..32).contains(&offset) {
                value.0[offset as usize] = byte;
            } else if offset >= 32 && byte != 0 {
                overflow = true;
            }
        }
        let valid = bits & 0x0080_0000 == 0 && value != Self::ZERO && !overflow;
        (value, valid)
    }

    fn compact(self) -> u32 {
        let Some(top) = self.0.iter().rposition(|&b| b != 0) else { return 0 };
        let mut size = top + 1;
        let mut word = 0;
        for (i, byte) in self.0[..size].iter().rev().take(3).enumerate() {
            word |= u32::from(*byte) << (16 - 8 * i);
        }
        if word & 0x0080_0000 != 0 {
            word >>= 8;
            size += 1;
        }
        ((size as u32) << 24) | word
    }

    fn compare(self, other: Self) -> Ordering {
        self.0.iter().rev().cmp(other.0.iter().rev())
    }

    // The original DGW rolling average uses unsigned 256-bit arithmetic.
    fn mul_add(self, multiplier: u32, addend: Self) -> Self {
        let mut result = Self::ZERO;
        let mut carry = 0u64;
        for (i, byte) in result.0.iter_mut().enumerate() {
            let n = u64::from(self.0[i]) * u64::from(multiplier) + u64::from(addend.0[i]) + carry;
            *byte = n as u8;
            carry = n >> 8;
        }
        result
    }

    fn div_rem(mut self, divisor: u32) -> (Self, u32) {
        let mut remainder = 0u64;
        for byte in self.0.iter_mut().rev() {
            let n = (remainder << 8) | u64::from(*byte);
            *byte = (n / u64::from(divisor)) as u8;
            remainder = n % u64::from(divisor);
        }
        (self, remainder as u32)
    }

    fn from_u64(value: u64) -> Self {
        let mut result = Self::ZERO;
        result.0[..8].copy_from_slice(&value.to_le_bytes());
        result
    }
}

#[no_mangle]
pub extern "C" fn zap_valid_work(hash: &[u8; 32], bits: u32, limit: &[u8; 32]) -> bool {
    let (target, valid) = Target::from_compact(bits);
    valid && target.compare(Target(*limit)) != Ordering::Greater
        && Target(*hash).compare(target) != Ordering::Greater
}

#[no_mangle]
pub extern "C" fn zap_retarget(bits: &[u32; 24], elapsed: i64, spacing: u32, limit: &[u8; 32]) -> u32 {
    // A zero target is invalid. ZAP's fixed spacing is 120 seconds.
    if spacing == 0 || spacing > u32::MAX / 72 {
        return 0;
    }
    let period = spacing * 24;
    let actual = elapsed.clamp(i64::from(period / 3), i64::from(period * 3)) as u32;
    let mut average = Target::from_compact(bits[0]).0;
    for (i, &compact) in bits.iter().enumerate().skip(1) {
        let count = (i + 1) as u32;
        let target = Target::from_compact(compact).0;
        average = average.mul_add(count, target).div_rem(count + 1).0;
    }
    let (quotient, remainder) = average.div_rem(period);
    let tail = u64::from(remainder) * u64::from(actual) / u64::from(period);
    let adjusted = quotient.mul_add(actual, Target::from_u64(tail));
    let limit = Target(*limit);
    if adjusted.compare(limit) == Ordering::Greater { limit.compact() } else { adjusted.compact() }
}

#[no_mangle]
pub extern "C" fn zap_subsidy(height: i32, halving_interval: i32, coin: i64) -> i64 {
    if height < 0 || halving_interval <= 0 || coin <= 0 || coin > i64::MAX / 5000 {
        return 0;
    }
    let reward = if height < 100_000 { 5000 } else { 1000 };
    let halvings = (height - 100_000).max(0) / halving_interval;
    (reward * coin).checked_shr(halvings as u32).unwrap_or(0).max(coin)
}

/// Exchange share of an operator's coinbase, rounded down to whole payus.
#[no_mangle]
pub extern "C" fn zap_exchange_share(reward: u64) -> u64 {
    (reward / 100) * 49 + (reward % 100) * 49 / 100
}

// The initial SHA-512 selects sixteen possible primitives at each ordinary node.
// Each result's last byte chooses a branch. Every path ends at the yespower gate.
const BRANCHES: [[usize; 2]; 21] = [
    [1, 2], [3, 4], [5, 6], [7, 8], [9, 10], [11, 12], [13, 14],
    [15, 16], [15, 16], [15, 16], [15, 16], [17, 18], [17, 18], [17, 18], [17, 18],
    [19, 20], [19, 20], [19, 20], [19, 20], [21, 21], [21, 21],
];

type HashRound = extern "C" fn(*mut c_void, u32, &mut [u8; 64]) -> bool;

#[no_mangle]
pub extern "C" fn zap_minotaurx(initial: &[u8; 64], output: &mut [u8; 32], context: *mut c_void, round: HashRound) -> bool {
    let mut digest = *initial;
    let mut node = 0;
    while node < BRANCHES.len() {
        let algorithm = u32::from(initial[node] % 16);
        if !round(context, algorithm, &mut digest) {
            return false;
        }
        node = BRANCHES[node][usize::from(digest[63] & 1)];
    }
    if !round(context, 16, &mut digest) {
        return false;
    }
    output.copy_from_slice(&digest[..32]);
    true
}
