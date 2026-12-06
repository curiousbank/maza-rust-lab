// Adapted from MAZA and Bitcoin Core. Distributed under the MIT license in COPYING.

//! Partial Merkle proofs used by filtered blocks and the transaction proof RPCs.
//! The wire format is a depth-first list of hashes and a packed, low-bit-first mask.

use super::merkle::{parent, Digest, HashPair};
use core::slice;

fn subtree(leaves: &[Digest], height: u32, pair: HashPair) -> Digest {
    if height == 0 {
        return leaves[0];
    }
    let half = 1 << (height - 1);
    let (left, right) = leaves.split_at(half.min(leaves.len()));
    let left = subtree(left, height - 1, pair);
    let right = if right.is_empty() {
        left
    } else {
        subtree(right, height - 1, pair)
    };
    parent(&left, &right, pair)
}

struct Builder<'a> {
    flags: &'a mut [u8],
    hashes: &'a mut [Digest],
    bits_used: usize,
    hashes_used: usize,
    pair: HashPair,
}

impl Builder<'_> {
    fn visit(&mut self, leaves: &[Digest], matches: &[u8], height: u32) {
        let matched = matches.iter().any(|&selected| selected != 0);
        if matched {
            self.flags[self.bits_used / 8] |= 1 << (self.bits_used % 8);
        }
        self.bits_used += 1;
        if height == 0 || !matched {
            self.hashes[self.hashes_used] = subtree(leaves, height, self.pair);
            self.hashes_used += 1;
            return;
        }
        let mid = leaves.len().min(1 << (height - 1));
        self.visit(&leaves[..mid], &matches[..mid], height - 1);
        if mid < leaves.len() {
            self.visit(&leaves[mid..], &matches[mid..], height - 1);
        }
    }
}

struct Reader<'a> {
    flags: &'a [u8],
    hashes: slice::Iter<'a, Digest>,
    bit: usize,
    pair: HashPair,
}

impl Reader<'_> {
    fn visit(
        &mut self,
        first: usize,
        width: usize,
        height: u32,
        matched: &mut impl FnMut(usize, Digest),
    ) -> Option<Digest> {
        let flag = self.flags.get(self.bit / 8)? & (1 << (self.bit % 8)) != 0;
        self.bit += 1;
        if !flag || height == 0 {
            let digest = *self.hashes.next()?;
            if flag {
                matched(first, digest);
            }
            return Some(digest);
        }
        let mid = width.min(1 << (height - 1));
        let left = self.visit(first, mid, height - 1, matched)?;
        let right = if mid == width {
            left
        } else {
            let right = self.visit(first + mid, width - mid, height - 1, matched)?;
            if left == right {
                return None;
            }
            right
        };
        Some(parent(&left, &right, self.pair))
    }
}

fn height(width: usize) -> u32 {
    usize::BITS - (width - 1).leading_zeros()
}

// The native caller bounds count by the block transaction limit. It supplies
// one mask byte and one writable hash slot per leaf, and ceil(3*count/8)
// zero-filled flag bytes. A tree of n leaves has at most 3*n nodes, including
// the short right branches of odd trees. No caller allocations cross the ABI.
#[no_mangle]
unsafe extern "C" fn zap_partial_build(
    leaves: *const Digest,
    mask: *const u8,
    count: usize,
    pair: HashPair,
    flags: *mut u8,
    hashes: *mut Digest,
    hash_count: &mut usize,
) -> usize {
    if count == 0 {
        *hash_count = 0;
        return 0;
    }
    let leaves = unsafe { slice::from_raw_parts(leaves, count) };
    let mask = unsafe { slice::from_raw_parts(mask, count) };
    let mut builder = Builder {
        flags: unsafe { slice::from_raw_parts_mut(flags, (3 * count).div_ceil(8)) },
        hashes: unsafe { slice::from_raw_parts_mut(hashes, count) },
        bits_used: 0,
        hashes_used: 0,
        pair,
    };
    builder.visit(leaves, mask, height(count));
    *hash_count = builder.hashes_used;
    builder.bits_used.div_ceil(8)
}

// The caller supplies one writable match and position per proof hash and
// discards both buffers on failure. The unconsumed bits in the final byte are
// wire padding and may have either value.
#[no_mangle]
unsafe extern "C" fn zap_partial_extract(
    count: u32,
    hashes: *const Digest,
    hash_count: usize,
    flags: *const u8,
    flag_bytes: usize,
    pair: HashPair,
    root: &mut Digest,
    matches: *mut Digest,
    indices: *mut u32,
    found: &mut usize,
) -> bool {
    if count == 0
        || hash_count == 0
        || hash_count > count as usize
        || flag_bytes < hash_count.div_ceil(8)
    {
        return false;
    }
    let mut reader = Reader {
        flags: unsafe { slice::from_raw_parts(flags, flag_bytes) },
        hashes: unsafe { slice::from_raw_parts(hashes, hash_count) }.iter(),
        bit: 0,
        pair,
    };
    let matches = unsafe { slice::from_raw_parts_mut(matches, hash_count) };
    let indices = unsafe { slice::from_raw_parts_mut(indices, hash_count) };
    let mut used = 0;
    let digest = reader.visit(
        0,
        count as usize,
        height(count as usize),
        &mut |index, hash| {
            matches[used] = hash;
            indices[used] = index as u32;
            used += 1;
        },
    );
    match digest {
        Some(digest) if reader.hashes.len() == 0 && reader.bit.div_ceil(8) == flag_bytes => {
            *root = digest;
            *found = used;
            true
        }
        _ => false,
    }
}
