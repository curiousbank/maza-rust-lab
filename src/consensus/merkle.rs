//! ZAP transaction and witness commitments, in the node's internal hash byte order.
//! A completed subtree occupies one slot per height. Padding the right edge
//! contributes to inclusion proofs but is never evidence of a duplicate subtree.

use core::slice;

pub(super) type Digest = [u8; 32];
pub(super) type HashPair = extern "C" fn(&Digest, &Digest, &mut Digest);
const LEVELS: usize = usize::BITS as usize;

#[derive(Clone, Copy)]
struct Subtree {
    digest: Digest,
    contains_target: bool,
}

pub(super) fn parent(left: &Digest, right: &Digest, pair: HashPair) -> Digest {
    let mut digest = [0; 32];
    pair(left, right, &mut digest);
    digest
}

fn join(
    left: Subtree,
    right: Subtree,
    pair: HashPair,
    sibling: &mut impl FnMut(Digest),
) -> Subtree {
    if left.contains_target {
        sibling(right.digest);
    } else if right.contains_target {
        sibling(left.digest);
    }
    Subtree {
        digest: parent(&left.digest, &right.digest, pair),
        contains_target: left.contains_target || right.contains_target,
    }
}

fn tree(
    leaves: &[Digest],
    target: Option<usize>,
    pair: HashPair,
    mut sibling: impl FnMut(Digest),
) -> (Digest, bool) {
    let mut peaks: [Option<Subtree>; LEVELS] = [None; LEVELS];
    let mut mutated = false;
    for (index, &digest) in leaves.iter().enumerate() {
        let mut node = Subtree {
            digest,
            contains_target: target == Some(index),
        };
        for slot in &mut peaks {
            match slot.take() {
                Some(left) => {
                    mutated |= left.digest == node.digest;
                    node = join(left, node, pair, &mut sibling);
                }
                None => {
                    *slot = Some(node);
                    break;
                }
            }
        }
    }

    // The lowest occupied peak is the furthest right. Raise it to the
    // next occupied height before combining it with the genuine left peak.
    let mut right_edge: Option<(usize, Subtree)> = None;
    for (level, peak) in peaks.into_iter().enumerate() {
        let Some(left) = peak else { continue };
        right_edge = Some(match right_edge {
            None => (level, left),
            Some((height, mut right)) => {
                for _ in height..level {
                    if right.contains_target {
                        sibling(right.digest);
                    }
                    right.digest = parent(&right.digest, &right.digest, pair);
                }
                (level + 1, join(left, right, pair, &mut sibling))
            }
        });
    }
    (right_edge.map_or([0; 32], |(_, node)| node.digest), mutated)
}

// The C++ adapters pass a contiguous vector of 32-byte digests borrowed for
// this call. An empty vector may supply a null data pointer.
unsafe fn digests<'a>(data: *const Digest, len: usize) -> &'a [Digest] {
    if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    }
}

#[no_mangle]
unsafe extern "C" fn zap_merkle_root(
    data: *const Digest,
    len: usize,
    pair: HashPair,
    root: &mut Digest,
) -> bool {
    let (digest, mutated) = tree(unsafe { digests(data, len) }, None, pair, |_| {});
    *root = digest;
    mutated
}

#[no_mangle]
unsafe extern "C" fn zap_merkle_branch(
    data: *const Digest,
    len: usize,
    index: u32,
    pair: HashPair,
    out: &mut [Digest; LEVELS],
) -> usize {
    if index as usize >= len {
        return 0;
    }
    let mut used = 0;
    tree(
        unsafe { digests(data, len) },
        Some(index as usize),
        pair,
        |digest| {
            out[used] = digest;
            used += 1;
        },
    );
    used
}

#[no_mangle]
unsafe extern "C" fn zap_merkle_from_branch(
    leaf: &Digest,
    data: *const Digest,
    len: usize,
    mut index: u32,
    pair: HashPair,
    root: &mut Digest,
) {
    let mut digest = *leaf;
    for sibling in unsafe { digests(data, len) } {
        digest = if index & 1 == 0 {
            parent(&digest, sibling, pair)
        } else {
            parent(sibling, &digest, pair)
        };
        index >>= 1;
    }
    *root = digest;
}
