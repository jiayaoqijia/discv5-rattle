// Points of the curve y^2 = x^3 + 7.

use crate::base::{self, Element, add, mul, sub};
use crate::limbs::ZERO;

/// A point as x / z^2 and y / z^3. It is at infinity if z is zero.
#[derive(Clone, Copy)]
pub struct Point {
    pub x: Element,
    pub y: Element,
    pub z: Element,
}

const INFINITY: Point = Point {
    x: base::ONE,
    y: base::ONE,
    z: ZERO,
};

/// `x^3 + 7`.
pub fn right_side(x: &Element) -> Element {
    add(&mul(&mul(x, x), x), &[7, 0, 0, 0])
}

impl Point {
    pub fn infinity() -> Point {
        INFINITY
    }

    pub fn new(place: &(Element, Element)) -> Point {
        Point {
            x: place.0,
            y: place.1,
            z: base::ONE,
        }
    }

    pub fn is_infinity(&self) -> bool {
        self.z == ZERO
    }

    /// Its x and y, unless it is at infinity.
    pub fn place(&self) -> Option<(Element, Element)> {
        if self.is_infinity() {
            return None;
        }
        let inverse = base::invert(&self.z);
        let square = mul(&inverse, &inverse);
        let cube = mul(&square, &inverse);
        Some((mul(&self.x, &square), mul(&self.y, &cube)))
    }

    pub fn double(&self) -> Point {
        if self.is_infinity() {
            return *self;
        }
        let xx = mul(&self.x, &self.x);
        let yy = mul(&self.y, &self.y);
        let yyyy = mul(&yy, &yy);
        let xyy = mul(&self.x, &yy);
        let s = add(&xyy, &xyy);
        let s = add(&s, &s);
        let m = add(&add(&xx, &xx), &xx);
        let x = sub(&mul(&m, &m), &add(&s, &s));
        let y2 = add(&yyyy, &yyyy);
        let y4 = add(&y2, &y2);
        let y8 = add(&y4, &y4);
        let y = sub(&mul(&m, &sub(&s, &x)), &y8);
        let yz = mul(&self.y, &self.z);
        Point {
            x,
            y,
            z: add(&yz, &yz),
        }
    }

    pub fn add(&self, other: &Point) -> Point {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let z1z1 = mul(&self.z, &self.z);
        let z2z2 = mul(&other.z, &other.z);
        let u1 = mul(&self.x, &z2z2);
        let u2 = mul(&other.x, &z1z1);
        let s1 = mul(&self.y, &mul(&other.z, &z2z2));
        let s2 = mul(&other.y, &mul(&self.z, &z1z1));
        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            }
            return INFINITY;
        }
        let h = sub(&u2, &u1);
        let r = sub(&s2, &s1);
        let hh = mul(&h, &h);
        let hhh = mul(&h, &hh);
        let v = mul(&u1, &hh);
        let x = sub(&sub(&mul(&r, &r), &hhh), &add(&v, &v));
        let y = sub(&mul(&r, &sub(&v, &x)), &mul(&s1, &hhh));
        Point {
            x,
            y,
            z: mul(&h, &mul(&self.z, &other.z)),
        }
    }
}
