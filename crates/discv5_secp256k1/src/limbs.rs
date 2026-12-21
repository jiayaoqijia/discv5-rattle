// Numbers of 256 bits as four limbs, the least significant one first.

/// A number of 256 bits.
pub type Limbs = [u64; 4];

pub const ZERO: Limbs = [0; 4];

/// The sum modulo 2^256, and whether it was more than that.
pub fn add(a: &Limbs, b: &Limbs) -> (Limbs, bool) {
    let mut out = ZERO;
    let mut carry = false;
    let mut i = 0;
    while i < 4 {
        let (sum, first) = a[i].overflowing_add(b[i]);
        let (sum, second) = sum.overflowing_add(carry as u64);
        out[i] = sum;
        carry = first | second;
        i += 1;
    }
    (out, carry)
}

/// The difference modulo 2^256, and whether it was below zero.
pub fn sub(a: &Limbs, b: &Limbs) -> (Limbs, bool) {
    let mut out = ZERO;
    let mut borrow = false;
    let mut i = 0;
    while i < 4 {
        let (rest, first) = a[i].overflowing_sub(b[i]);
        let (rest, second) = rest.overflowing_sub(borrow as u64);
        out[i] = rest;
        borrow = first | second;
        i += 1;
    }
    (out, borrow)
}

pub fn is_at_least(a: &Limbs, b: &Limbs) -> bool {
    !sub(a, b).1
}

/// The low and the high half of `a * b + c + d`, which always fit.
pub fn multiply_add(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let sum = (a as u128)
        .wrapping_mul(b as u128)
        .wrapping_add(c as u128)
        .wrapping_add(d as u128);
    (sum as u64, (sum >> 64) as u64)
}

/// The product, with eight limbs.
pub fn multiply(a: &Limbs, b: &Limbs) -> [u64; 8] {
    let mut out = [0u64; 8];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0u64;
        let mut j = 0;
        while j < 4 {
            let (low, high) = multiply_add(a[j], b[i], out[i + j], carry);
            out[i + j] = low;
            carry = high;
            j += 1;
        }
        out[i + 4] = carry;
        i += 1;
    }
    out
}

/// Reads a big-endian number.
pub fn from_bytes(bytes: &[u8; 32]) -> Limbs {
    let mut out = ZERO;
    let mut i = 0;
    while i < 32 {
        let limb = 3 - i / 8;
        out[limb] = out[limb] << 8 | bytes[i] as u64;
        i += 1;
    }
    out
}

/// Writes a big-endian number.
pub fn to_bytes(a: &Limbs) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (a[3 - i / 8] >> (56 - 8 * (i % 8))) as u8;
        i += 1;
    }
    out
}
