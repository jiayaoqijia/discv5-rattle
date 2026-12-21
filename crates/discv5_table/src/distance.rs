// How far apart two IDs are: the number that has the bits in which they differ.

use enr::NodeId;

/// The number of bits up to the first in which the two differ: 0 if they are the
/// same, and 256 if they differ in the very first one.
pub fn distance(a: &NodeId, b: &NodeId) -> usize {
    let mut i = 0;
    while i < 32 {
        let differ = a[i] ^ b[i];
        if differ != 0 {
            return 8 * (32 - i) - differ.leading_zeros() as usize;
        }
        i += 1;
    }
    0
}

/// Whether `a` is closer to the target than `b`.
pub fn is_closer(target: &NodeId, a: &NodeId, b: &NodeId) -> bool {
    let mut i = 0;
    while i < 32 {
        if a[i] != b[i] {
            return a[i] ^ target[i] < b[i] ^ target[i];
        }
        i += 1;
    }
    false
}

/// The ID at this distance from `from` whose other bits are those of `random`.
pub fn id_at(from: &NodeId, distance: usize, random: &NodeId) -> NodeId {
    let mut out = *from;
    if distance == 0 || distance > 256 {
        return out;
    }
    // All bits before this one stay.
    let first = 256 - distance;
    let mut i = 0;
    while i < 32 {
        if i > first / 8 {
            out[i] = random[i];
        } else if i == first / 8 {
            let bit = 0x80u8 >> (first % 8);
            let after = bit.wrapping_sub(1);
            out[i] = (from[i] ^ bit) & !after | random[i] & after;
        }
        i += 1;
    }
    out
}
