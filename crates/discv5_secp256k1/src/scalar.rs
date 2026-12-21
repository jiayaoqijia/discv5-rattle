// Numbers modulo the order of the group, in Montgomery form: each stands for itself
// divided by 2^256.

use crate::limbs::{self, Limbs, ZERO, multiply_add};

/// The order of the group.
pub const ORDER: Limbs = [
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
];
/// Minus the inverse of the order, modulo 2^64.
const FACTOR: u64 = 0x4b0dff665588b13f;
/// 2^256.
const ONE: Limbs = [0x402da1732fc9bebf, 0x4551231950b75fc4, 1, 0];
/// 2^512, which converts into Montgomery form.
const RADIX_SQUARED: Limbs = [
    0x896cf21467d7d140,
    0x741496c20e7cf878,
    0xe697f5e45bcd07c6,
    0x9d671cd581c69bc5,
];
/// The order less two, with which a power is an inverse.
const LESS_TWO: Limbs = [
    0xbfd25e8cd036413f,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
];
/// Half of the order, rounded up.
const HALF: Limbs = [
    0xdfe92f46681b20a1,
    0x5d576e7357a4501d,
    0xffffffffffffffff,
    0x7fffffffffffffff,
];

/// A number below the order, in Montgomery form.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Scalar(Limbs);

impl Scalar {
    /// Reads a big-endian number, if it is below the order.
    pub fn read(bytes: &[u8; 32]) -> Option<Scalar> {
        let value = limbs::from_bytes(bytes);
        if limbs::is_at_least(&value, &ORDER) {
            None
        } else {
            Some(Scalar::of(&value))
        }
    }

    /// Any number of 256 bits, less the order as often as needed.
    pub fn of(value: &Limbs) -> Scalar {
        Scalar(*value).mul(&Scalar(RADIX_SQUARED))
    }

    /// The number that this stands for.
    pub fn value(&self) -> Limbs {
        self.mul(&Scalar([1, 0, 0, 0])).0
    }

    pub fn write(&self) -> [u8; 32] {
        limbs::to_bytes(&self.value())
    }

    pub fn is_zero(&self) -> bool {
        self.0 == ZERO
    }

    /// Whether the number is more than half of the order.
    pub fn is_large(&self) -> bool {
        limbs::is_at_least(&self.value(), &HALF)
    }

    pub fn add(&self, other: &Scalar) -> Scalar {
        let (sum, is_over) = limbs::add(&self.0, &other.0);
        let (less, is_small) = limbs::sub(&sum, &ORDER);
        if is_over || !is_small {
            Scalar(less)
        } else {
            Scalar(sum)
        }
    }

    pub fn sub(&self, other: &Scalar) -> Scalar {
        let (rest, borrow) = limbs::sub(&self.0, &other.0);
        if borrow {
            Scalar(limbs::add(&rest, &ORDER).0)
        } else {
            Scalar(rest)
        }
    }

    pub fn neg(&self) -> Scalar {
        Scalar(ZERO).sub(self)
    }

    /// Montgomery's multiplication, one limb of `other` at a time.
    pub fn mul(&self, other: &Scalar) -> Scalar {
        let a = &self.0;
        let b = &other.0;
        // One limb more than a number, and what doesn't fit there.
        let mut t = [0u64; 5];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u64;
            let mut j = 0;
            while j < 4 {
                let (low, high) = multiply_add(a[j], b[i], t[j], carry);
                t[j] = low;
                carry = high;
                j += 1;
            }
            let (top, is_over) = t[4].overflowing_add(carry);

            let scale = t[0].wrapping_mul(FACTOR);
            carry = multiply_add(scale, ORDER[0], t[0], 0).1;
            j = 1;
            while j < 4 {
                let (low, high) = multiply_add(scale, ORDER[j], t[j], carry);
                t[j - 1] = low;
                carry = high;
                j += 1;
            }
            let (last, is_over_again) = top.overflowing_add(carry);
            t[3] = last;
            t[4] = (is_over as u64).wrapping_add(is_over_again as u64);
            i += 1;
        }
        let out = [t[0], t[1], t[2], t[3]];
        let (less, is_small) = limbs::sub(&out, &ORDER);
        if t[4] != 0 || !is_small {
            Scalar(less)
        } else {
            Scalar(out)
        }
    }

    /// The inverse, or zero for zero.
    pub fn invert(&self) -> Scalar {
        let mut out = Scalar(ONE);
        let mut i = 256;
        while i > 0 {
            i -= 1;
            out = out.mul(&out);
            if (LESS_TWO[i / 64] >> (i % 64)) & 1 == 1 {
                out = out.mul(self);
            }
        }
        out
    }
}
