// Adapted from MAZA and Bitcoin Core. Distributed under the MIT license in COPYING.

//! Finality and BIP68 relative locks. A limit is the last invalid height or
//! time. The median clock comes from the block preceding the coin's block.

use core::{ffi::c_void, slice};

type Sequence = extern "C" fn(*const c_void, usize) -> u32;
type MedianTime = extern "C" fn(*const c_void, i32) -> i64;

const DISABLED: u32 = 1 << 31;
const TIME_BASED: u32 = 1 << 22;
const RELATIVE_MASK: u32 = 0xffff;

fn final_at(lock: u32, height: i32, time: i64, mut sequences: impl Iterator<Item = u32>) -> bool {
    let boundary = if lock < 500_000_000 {
        i64::from(height)
    } else {
        time
    };
    lock == 0 || i64::from(lock) < boundary || sequences.all(|s| s == u32::MAX)
}

fn sequence_limits(
    heights: &mut [i32],
    sequence: impl Fn(usize) -> u32,
    median: impl Fn(i32) -> i64,
) -> (i32, i64) {
    let mut height_limit = -1;
    let mut time_limit = -1;
    for (i, height) in heights.iter_mut().enumerate() {
        let value = sequence(i);
        if value & DISABLED != 0 {
            // Callers use the remaining heights to find the highest locked input.
            *height = 0;
            continue;
        }
        let relative = (value & RELATIVE_MASK) as i32;
        if value & TIME_BASED != 0 {
            let base = median(height.saturating_sub(1).max(0));
            time_limit = time_limit.max(base + (i64::from(relative) << 9) - 1);
        } else {
            // Any mathematical limit beyond the largest representable height
            // also exceeds every candidate height.
            height_limit = height_limit.max(height.saturating_add(relative - 1));
        }
    }
    (height_limit, time_limit)
}

#[no_mangle]
extern "C" fn zap_tx_final(
    lock: u32,
    height: i32,
    time: i64,
    tx: *const c_void,
    inputs: usize,
    sequence: Sequence,
) -> bool {
    final_at(lock, height, time, (0..inputs).map(|i| sequence(tx, i)))
}

#[no_mangle]
unsafe extern "C" fn zap_tx_sequence_limits(
    version: i32,
    enforce: bool,
    tx: *const c_void,
    heights: *mut i32,
    count: usize,
    sequence: Sequence,
    block: *const c_void,
    median: MedianTime,
    min_height: &mut i32,
    min_time: &mut i64,
) {
    // The native version is intentionally interpreted as an unsigned number.
    (*min_height, *min_time) = if !enforce || (version as u32) < 2 || count == 0 {
        (-1, -1)
    } else {
        let heights = unsafe { slice::from_raw_parts_mut(heights, count) };
        sequence_limits(heights, |i| sequence(tx, i), |h| median(block, h))
    };
}

#[no_mangle]
extern "C" fn zap_tx_sequence_final(
    height: i32,
    median: i64,
    min_height: i32,
    min_time: i64,
) -> bool {
    height > min_height && median > min_time
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn absolute_height_and_time_are_strict() {
        for lock in [81, 500_000_000] {
            assert!(!final_at(
                lock,
                lock as i32,
                i64::from(lock),
                [0].into_iter()
            ));
            assert!(final_at(
                lock,
                lock as i32 + 1,
                i64::from(lock) + 1,
                [0].into_iter()
            ));
            assert!(final_at(lock, 0, 0, [u32::MAX, u32::MAX].into_iter()));
        }
        assert!(final_at(0, 0, 0, [1].into_iter()));
    }
    #[test]
    fn mixed_relative_locks_use_parent_clock_only_for_time_inputs() {
        let mut heights = [100, 200, 50, 0];
        let seq = [DISABLED | 20, 9, TIME_BASED | 3, TIME_BASED | 1];
        let limits = sequence_limits(
            &mut heights,
            |i| seq[i],
            |h| match h {
                49 => 90_000,
                0 => 50,
                _ => panic!("unexpected ancestor"),
            },
        );
        assert_eq!(heights, [0, 200, 50, 0]);
        assert_eq!(limits, (208, 90_000 + 3 * 512 - 1));
        assert!(!zap_tx_sequence_final(208, 100_000, limits.0, limits.1));
        assert!(!zap_tx_sequence_final(209, limits.1, limits.0, limits.1));
        assert!(zap_tx_sequence_final(209, limits.1 + 1, limits.0, limits.1));
    }
}
