use crate::base;
use crate::ecdsa::G;
use crate::limbs::{self, Limbs, ZERO};
use crate::multiples::{LAMBDA, add_multiples, digits, split};
use crate::point::Point;
use crate::scalar::{ORDER, Scalar};
use crate::*;

const TOP: u64 = u64::MAX;

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

/// Numbers with many patterns, always the same ones.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> Limbs {
        std::array::from_fn(|_| {
            self.0 = self
                .0
                .wrapping_mul(0x5851_f42d_4c95_7f2d)
                .wrapping_add(0x14057b7ef767814f);
            self.0 ^ self.0 >> 31
        })
    }
}

/// The remainder of a product, one bit at a time.
fn slow_product(a: &Limbs, b: &Limbs, modulus: &Limbs) -> Limbs {
    let double_and_add = |sum: &Limbs, more: &Limbs| {
        let (sum, is_over) = limbs::add(sum, more);
        if is_over || limbs::is_at_least(&sum, modulus) {
            limbs::sub(&sum, modulus).0
        } else {
            sum
        }
    };
    let mut out = ZERO;
    for i in (0..256).rev() {
        out = double_and_add(&out, &out);
        if b[i / 64] >> (i % 64) & 1 == 1 {
            out = double_and_add(&out, a);
        }
    }
    out
}

#[test]
fn products_in_both_fields() {
    let p = [TOP - 0x1_0000_03d0, TOP, TOP, TOP];
    let mut noise = Noise(1);
    let mut numbers = vec![ZERO, [1, 0, 0, 0], [0, 0, 0, 1 << 63], [0, TOP, 0, TOP]];
    numbers.push(limbs::sub(&p, &[1, 0, 0, 0]).0);
    numbers.push(limbs::sub(&ORDER, &[1, 0, 0, 0]).0);
    numbers.push(limbs::sub(&ORDER, &[2, 0, 0, 0]).0);
    while numbers.len() < 60 {
        numbers.push(noise.next());
    }
    for a in &numbers {
        for b in &numbers {
            if !limbs::is_at_least(a, &p) && !limbs::is_at_least(b, &p) {
                assert_eq!(base::mul(a, b), slow_product(a, b, &p));
                assert_eq!(base::sub(&base::add(a, b), b), *a);
            }
            if !limbs::is_at_least(a, &ORDER) && !limbs::is_at_least(b, &ORDER) {
                let (x, y) = (Scalar::of(a), Scalar::of(b));
                assert_eq!(x.mul(&y).value(), slow_product(a, b, &ORDER));
                assert_eq!(x.add(&y).sub(&y).value(), *a);
            }
        }
        if !limbs::is_at_least(a, &p) && *a != ZERO {
            assert_eq!(base::mul(a, &base::invert(a)), base::ONE);
            let square = base::mul(a, a);
            let root = base::sqrt(&square).unwrap();
            assert!(root == *a || root == base::neg(a));
        }
        if !limbs::is_at_least(a, &ORDER) && *a != ZERO {
            let x = Scalar::of(a);
            assert_eq!(x.mul(&x.invert()).value(), [1, 0, 0, 0]);
        }
    }
    assert_eq!(base::read(&[0xff; 32]), None);
    assert_eq!(base::read(&limbs::to_bytes(&p)), None);
    assert_eq!(Scalar::read(&limbs::to_bytes(&ORDER)), None);
}

fn slow_multiple(point: &Point, scalar: &Limbs) -> Point {
    let mut out = Point::infinity();
    for i in (0..256).rev() {
        out = out.double();
        if scalar[i / 64] >> (i % 64) & 1 == 1 {
            out = out.add(point);
        }
    }
    out
}

/// The split and the digits give what doubling and adding bit by bit gives.
#[test]
fn multiples_are_right() {
    let g = Point::new(&G);
    let mut noise = Noise(5);
    let mut numbers = vec![ZERO, [1, 0, 0, 0], [16, 0, 0, 0], LAMBDA];
    for change in [1, 2, 16, 17] {
        numbers.push(limbs::sub(&ORDER, &[change, 0, 0, 0]).0);
    }
    for _ in 0..40 {
        numbers.push(noise.next());
    }
    for (i, a) in numbers.iter().enumerate() {
        let a = Scalar::of(a);
        let b = Scalar::of(&numbers[(i * 7 + 3) % numbers.len()]);
        for part in split(&a) {
            assert!(digits(&part).count < 131);
        }
        let q = slow_multiple(&g, &noise.next());
        let slow = slow_multiple(&g, &a.value()).add(&slow_multiple(&q, &b.value()));
        let fast = add_multiples(&G, &a, &q.place().unwrap(), &b);
        assert_eq!(fast.place(), slow.place());
    }
}

#[test]
fn signatures_name_their_key() {
    let secret = [0x11; 32];
    let key = public_key(&secret, &[7; 32]).unwrap();
    assert_eq!(public_key(&secret, &[0xee; 32]), Some(key));
    let other = public_key(&[0x12; 32], &[7; 32]).unwrap();
    for i in 1..20 {
        let hash = [i; 32];
        let signature = sign(&hash, &secret, &[i; 32]).unwrap();
        assert_eq!(sign(&hash, &secret, &[0x77; 32]), Some(signature));
        assert!(verify(&hash, &signature, &key));
        assert!(!verify(&hash, &signature, &other));
        assert!(!verify(&[i + 1; 32], &signature, &key));
        for at in [0, 31, 32, 63] {
            let mut changed = signature;
            changed[at] ^= 1;
            assert!(!verify(&hash, &changed, &key));
        }
        // The other s that fits is refused.
        let mut large = signature;
        let mut half = [0; 32];
        half.copy_from_slice(&signature[32..]);
        large[32..].copy_from_slice(&Scalar::read(&half).unwrap().neg().write());
        assert!(!verify(&hash, &large, &key));
    }
    assert_eq!(expand(&compress(&key)), Some(key));
    assert!(!verify(&[1; 32], &[0; 64], &key));
    assert!(!verify(&[1; 32], &[0xff; 64], &key));
    assert!(!verify(&[1; 32], &[1; 64], &[1; 64]));
}

/// "Satoshi Nakamoto" signed with the key 1 and the nonce of RFC 6979, a common
/// example for this curve.
#[test]
fn the_nonce_is_the_usual_one() {
    let mut secret = [0; 32];
    secret[31] = 1;
    let hash = discv5_hashes::sha256(b"Satoshi Nakamoto");
    let known = "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8\
                 2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5";
    assert_eq!(sign(&hash, &secret, &[3; 32]), Some(bytes(known)));
}

#[test]
fn both_sides_share_a_secret() {
    let (one, two) = ([0x11; 32], [0x22; 32]);
    let a = shared_point(&one, &public_key(&two, &[1; 32]).unwrap(), &[2; 32]);
    let b = shared_point(&two, &public_key(&one, &[3; 32]).unwrap(), &[4; 32]);
    assert!(a.is_some() && a == b);
    // Not on the curve.
    assert_eq!(shared_point(&one, &[1; 64], &[2; 32]), None);
    assert_eq!(expand(&[4; 33]), None);
    assert_eq!(public_key(&[0; 32], &[1; 32]), None);
    assert_eq!(public_key(&[0xff; 32], &[1; 32]), None);
}

/// The keys 1 and 2 have the generator and its double.
#[test]
fn known_keys() {
    let mut secret = [0u8; 32];
    secret[31] = 1;
    let key = public_key(&secret, &[9; 32]).unwrap();
    assert_eq!(key[..4], [0x79, 0xbe, 0x66, 0x7e]);
    assert_eq!(key[60..], [0xfb, 0x10, 0xd4, 0xb8]);
    secret[31] = 2;
    let key = public_key(&secret, &[9; 32]).unwrap();
    assert_eq!(key[..4], [0xc6, 0x04, 0x7f, 0x94]);
}
