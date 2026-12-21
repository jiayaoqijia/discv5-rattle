// Sums of multiples of two points, which is where nearly all time goes.
//
// LAMBDA times a point is the point with BETA times its x. So a number can be split
// in two with half as many bits, where the second one is for that other point. The
// other constants find the two: they come from a short basis of all pairs (a, b)
// for which a + LAMBDA b is a multiple of the order.

use crate::base::{self, Element};
use crate::limbs::{Limbs, multiply};
use crate::point::Point;
use crate::scalar::Scalar;

pub const LAMBDA: Limbs = [
    0xdf02967c1b23bd72,
    0x122e22ea20816678,
    0xa5261c028812645a,
    0x5363ad4cc05c30e0,
];
const BETA: Element = [
    0xc1396c28719501ee,
    0x9cf0497512f58995,
    0x6e64479eac3434e9,
    0x7ae96a2b657c0710,
];
const SHARES: [Limbs; 2] = [
    [
        0xe893209a45dbb031,
        0x3daa8a1471e8ca7f,
        0xe86c90e49284eb15,
        0x3086d221a7d46bcd,
    ],
    [
        0x1571b4ae8ac47f71,
        0x221208ac9df506c6,
        0x6f547fa90abfe4c4,
        0xe4437ed6010e8828,
    ],
];
const SECONDS: [Limbs; 2] = [
    [0x6f547fa90abfe4c3, 0xe4437ed6010e8828, 0, 0],
    [
        0xd765cda83db1562c,
        0x8a280ac50774346d,
        0xfffffffffffffffe,
        0xffffffffffffffff,
    ],
];

/// The upper half of `a * b`, divided by 2^128 and rounded.
fn share(a: &Limbs, b: &Limbs) -> Limbs {
    let wide = multiply(a, b);
    let rounded = (wide[7] as u128) << 64 | wide[6] as u128;
    let rounded = rounded.wrapping_add((wide[5] >> 63) as u128);
    [rounded as u64, (rounded >> 64) as u64, 0, 0]
}

/// Splits a number into `a + LAMBDA b` with short ones.
pub fn split(scalar: &Scalar) -> [Scalar; 2] {
    let value = scalar.value();
    let first = Scalar::of(&share(&value, &SHARES[0])).mul(&Scalar::of(&SECONDS[0]));
    let second = Scalar::of(&share(&value, &SHARES[1])).mul(&Scalar::of(&SECONDS[1]));
    let short = first.add(&second);
    let rest = scalar.sub(&short.mul(&Scalar::of(&LAMBDA)));
    [rest, short]
}

/// How many digits a number of 256 bits can need, and some more.
const MOST_DIGITS: usize = 260;

/// The odd digits from -15 to 15, with zeros between them, that make up a number.
/// The first is the least significant, and one for 2^i is at i.
pub struct Digits {
    digits: [i8; MOST_DIGITS],
    pub count: usize,
}

pub fn digits(scalar: &Scalar) -> Digits {
    // The negative of a large number is short.
    let is_negative = scalar.is_large();
    let small = if is_negative {
        scalar.neg().value()
    } else {
        scalar.value()
    };
    // The fifth limb is empty, so that nothing is lost when a digit is taken away.
    let mut value = [small[0], small[1], small[2], small[3], 0];
    let mut out = Digits {
        digits: [0; MOST_DIGITS],
        count: 0,
    };
    let mut at = 0;
    while at < MOST_DIGITS {
        if value[0] & 1 == 1 {
            let low = (value[0] & 31) as i8;
            value[0] &= !31;
            let digit = if low > 16 {
                let mut carry = 32;
                let mut i = 0;
                while i < 5 {
                    let (sum, is_over) = value[i].overflowing_add(carry);
                    value[i] = sum;
                    carry = is_over as u64;
                    i += 1;
                }
                low.wrapping_sub(32)
            } else {
                low
            };
            out.digits[at] = if is_negative {
                digit.wrapping_neg()
            } else {
                digit
            };
            out.count = at + 1;
        }
        let [a, b, c, d, e] = value;
        value = [
            a >> 1 | b << 63,
            b >> 1 | c << 63,
            c >> 1 | d << 63,
            d >> 1 | e << 63,
            e >> 1,
        ];
        at += 1;
    }
    out
}

/// The odd multiples of a point up to 15.
type Multiples = [Point; 8];

fn multiples(place: &(Element, Element)) -> Multiples {
    let point = Point::new(place);
    let twice = point.double();
    let mut out = [point; 8];
    let mut i = 1;
    while i < 8 {
        out[i] = out[i - 1].add(&twice);
        i += 1;
    }
    out
}

/// Adds the multiple that the digit at `at` asks for.
fn add_digit(sum: &Point, digits: &Digits, at: usize, table: &Multiples) -> Point {
    let digit = match digits.digits.get(at) {
        Some(digit) => *digit,
        None => 0,
    };
    if digit == 0 {
        return *sum;
    }
    let Some(point) = table.get((digit.unsigned_abs() / 2) as usize) else {
        return *sum;
    };
    if digit < 0 {
        let opposite = Point {
            x: point.x,
            y: base::neg(&point.y),
            z: point.z,
        };
        sum.add(&opposite)
    } else {
        sum.add(point)
    }
}

/// The same multiples of LAMBDA times the point.
fn others(table: &Multiples) -> Multiples {
    let mut out = *table;
    for point in out.iter_mut() {
        point.x = base::mul(&point.x, &BETA);
    }
    out
}

/// `p * a + q * b`.
pub fn add_multiples(
    p: &(Element, Element),
    a: &Scalar,
    q: &(Element, Element),
    b: &Scalar,
) -> Point {
    let [a_low, a_high] = split(a);
    let [b_low, b_high] = split(b);
    let numbers = [
        digits(&a_low),
        digits(&a_high),
        digits(&b_low),
        digits(&b_high),
    ];
    let of_p = multiples(p);
    let of_q = multiples(q);
    let tables = [of_p, others(&of_p), of_q, others(&of_q)];
    let mut at = 0;
    let mut i = 0;
    while i < 4 {
        if numbers[i].count > at {
            at = numbers[i].count;
        }
        i += 1;
    }
    let mut result = Point::infinity();
    while at > 0 {
        at -= 1;
        result = result.double();
        i = 0;
        while i < 4 {
            result = add_digit(&result, &numbers[i], at, &tables[i]);
            i += 1;
        }
    }
    result
}
