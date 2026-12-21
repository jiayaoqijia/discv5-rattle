// The field below secp256k1, whose modulus is 2^256 - 0x1000003d1. That makes it
// much faster than a field of any modulus.

use crate::limbs::{self, Limbs, ZERO, multiply, multiply_add};

/// A number below the modulus.
pub type Element = Limbs;

/// What the modulus lacks to 2^256.
const EXCESS: u64 = 0x1_0000_03d1;

pub const ONE: Element = [1, 0, 0, 0];

/// Takes the modulus away from a number below twice the modulus, if it isn't below
/// the modulus. `is_over` says that 2^256 is missing from it.
fn reduce(a: &Element, is_over: bool) -> Element {
    let (less, is_large) = limbs::add(a, &[EXCESS, 0, 0, 0]);
    if is_over || is_large { less } else { *a }
}

/// Reads a big-endian number, if it is below the modulus.
pub fn read(bytes: &[u8; 32]) -> Option<Element> {
    let out = limbs::from_bytes(bytes);
    if limbs::add(&out, &[EXCESS, 0, 0, 0]).1 {
        None
    } else {
        Some(out)
    }
}

pub fn add(a: &Element, b: &Element) -> Element {
    let (sum, carry) = limbs::add(a, b);
    reduce(&sum, carry)
}

pub fn sub(a: &Element, b: &Element) -> Element {
    let (rest, borrow) = limbs::sub(a, b);
    if borrow {
        // To add the modulus is to take away what it lacks to 2^256.
        limbs::sub(&rest, &[EXCESS, 0, 0, 0]).0
    } else {
        rest
    }
}

pub fn neg(a: &Element) -> Element {
    sub(&ZERO, a)
}

pub fn mul(a: &Element, b: &Element) -> Element {
    let wide = multiply(a, b);
    // 2^256 is as much as the excess.
    let mut out = ZERO;
    let mut carry = 0u64;
    let mut i = 0;
    while i < 4 {
        let (low, high) = multiply_add(wide[i + 4], EXCESS, wide[i], carry);
        out[i] = low;
        carry = high;
        i += 1;
    }
    let (low, high) = multiply_add(carry, EXCESS, 0, 0);
    let (sum, is_over) = limbs::add(&out, &[low, high, 0, 0]);
    reduce(&sum, is_over)
}

/// `a` to the power of 2^`count`, times `b`.
fn raise(a: &Element, count: u32, b: &Element) -> Element {
    let mut out = *a;
    for _ in 0..count {
        out = mul(&out, &out);
    }
    mul(&out, b)
}

/// The powers of `a` whose exponents have 2, 22 and 223 bits, all of them ones.
/// The exponents for inverses and roots start with these.
fn powers(a: &Element) -> (Element, Element, Element) {
    let two = raise(a, 1, a);
    let three = raise(&two, 1, a);
    let six = raise(&three, 3, &three);
    let nine = raise(&six, 3, &three);
    let eleven = raise(&nine, 2, &two);
    let some = raise(&eleven, 11, &eleven);
    let half = raise(&some, 22, &some);
    let most = raise(&half, 44, &half);
    let more = raise(&most, 88, &most);
    let all = raise(&more, 44, &half);
    (two, some, raise(&all, 3, &three))
}

/// The inverse, or zero for zero.
pub fn invert(a: &Element) -> Element {
    let (two, some, most) = powers(a);
    let out = raise(&most, 23, &some);
    let out = raise(&out, 5, a);
    let out = raise(&out, 3, &two);
    raise(&out, 2, a)
}

/// Either square root, if there is one.
pub fn sqrt(a: &Element) -> Option<Element> {
    let (two, some, most) = powers(a);
    let out = raise(&most, 23, &some);
    let out = raise(&out, 6, &two);
    let out = mul(&out, &out);
    let root = mul(&out, &out);
    if mul(&root, &root) == *a {
        Some(root)
    } else {
        None
    }
}

pub fn is_odd(a: &Element) -> bool {
    a[0] & 1 == 1
}
