// Keys, signatures, and secrets that two keys share.

use crate::base::{self, Element};
use crate::limbs;
use crate::multiples::add_multiples;
use crate::point::{Point, right_side};
use crate::scalar::Scalar;
use discv5_hashes::{hmac_sha256, sha256};

/// The generator.
pub const G: (Element, Element) = (
    [
        0x59f2815b16f81798,
        0x029bfcdb2dce28d9,
        0x55a06295ce870b07,
        0x79be667ef9dcbbac,
    ],
    [
        0x9c47d08ffb10d4b8,
        0xfd17b448a6855419,
        0x5da4fbfc0e1108a8,
        0x483ada7726a3c465,
    ],
);

/// A public key: the x and then the y of its point.
pub type PublicKey = [u8; 64];

/// Two halves of 32 bytes in one array.
fn join(a: &[u8; 32], b: &[u8; 32]) -> [u8; 64] {
    let mut out = [0; 64];
    let mut i = 0;
    while i < 32 {
        out[i] = a[i];
        out[32 + i] = b[i];
        i += 1;
    }
    out
}

fn halves(both: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut a = [0; 32];
    let mut b = [0; 32];
    let mut i = 0;
    while i < 32 {
        a[i] = both[i];
        b[i] = both[32 + i];
        i += 1;
    }
    (a, b)
}

pub fn write_point(point: &Point) -> Option<PublicKey> {
    let (x, y) = point.place()?;
    Some(join(&limbs::to_bytes(&x), &limbs::to_bytes(&y)))
}

/// Reads a public key, if its point is on the curve.
fn read_point(key: &PublicKey) -> Option<(Element, Element)> {
    let (x, y) = halves(key);
    let x = base::read(&x)?;
    let y = base::read(&y)?;
    if base::mul(&y, &y) == right_side(&x) {
        Some((x, y))
    } else {
        None
    }
}

/// A secret number times a point. The secret is split in two parts by `blind`, so
/// that the time says less about it if that is new each time.
fn multiply(point: &(Element, Element), secret: &Scalar, blind: &[u8; 32]) -> Point {
    let one = Scalar::of(&limbs::from_bytes(blind));
    let other = secret.sub(&one);
    add_multiples(point, &one, point, &other)
}

/// Reads a secret key, which is a number from 1 to the group's order.
fn read_secret(secret: &[u8; 32]) -> Option<Scalar> {
    let secret = Scalar::read(secret)?;
    if secret.is_zero() { None } else { Some(secret) }
}

/// The public key of a secret one, unless that isn't in the range for secret keys.
/// `blind` is any number that nobody else knows, best a new one each time.
pub fn public_key(secret: &[u8; 32], blind: &[u8; 32]) -> Option<PublicKey> {
    let secret = read_secret(secret)?;
    write_point(&multiply(&G, &secret, blind))
}

/// The short form of a public key: whether y is odd, and x.
pub fn compress(key: &PublicKey) -> [u8; 33] {
    let mut out = [0; 33];
    out[0] = if key[63] & 1 == 1 { 3 } else { 2 };
    let mut i = 0;
    while i < 32 {
        out[1 + i] = key[i];
        i += 1;
    }
    out
}

/// A public key from its short form, if there is such a point.
pub fn expand(key: &[u8; 33]) -> Option<PublicKey> {
    if key[0] != 2 && key[0] != 3 {
        return None;
    }
    let mut half = [0; 32];
    let mut i = 0;
    while i < 32 {
        half[i] = key[1 + i];
        i += 1;
    }
    let x = base::read(&half)?;
    let mut y = base::sqrt(&right_side(&x))?;
    if base::is_odd(&y) != (key[0] == 3) {
        y = base::neg(&y);
    }
    Some(join(&half, &limbs::to_bytes(&y)))
}

/// What both can compute who have one of the two secret keys: the product of the
/// two with the generator, in the short form.
pub fn shared_point(secret: &[u8; 32], public: &PublicKey, blind: &[u8; 32]) -> Option<[u8; 33]> {
    let secret = read_secret(secret)?;
    let point = read_point(public)?;
    let shared = write_point(&multiply(&point, &secret, blind))?;
    Some(compress(&shared))
}

/// How many nonces are tried. One in 2^127 is of no use.
const TRIES: usize = 8;

/// The nonces of RFC 6979, which nobody can tell from random numbers without the
/// secret key.
struct Nonces {
    k: [u8; 32],
    v: [u8; 32],
}

impl Nonces {
    fn mix(&mut self, byte: u8, more: &[u8]) {
        let mut message = self.v.to_vec();
        message.push(byte);
        message.extend_from_slice(more);
        self.k = hmac_sha256(&self.k, &message);
        self.v = hmac_sha256(&self.k, &self.v);
    }

    fn new(secret: &[u8; 32], hash: &[u8; 32]) -> Nonces {
        let mut seed = secret.to_vec();
        // The hash counts modulo the order.
        seed.extend_from_slice(&Scalar::of(&limbs::from_bytes(hash)).write());
        let mut nonces = Nonces {
            k: [0; 32],
            v: [1; 32],
        };
        nonces.mix(0, &seed);
        nonces.mix(1, &seed);
        nonces
    }

    fn next(&mut self) -> [u8; 32] {
        self.v = hmac_sha256(&self.k, &self.v);
        let nonce = self.v;
        self.mix(0, &[]);
        nonce
    }
}

/// Signs a hash, as r and then s. The nonce is that of RFC 6979, so the same hash
/// always gets the same signature. With a secret key out of range this gives nothing.
pub fn sign(hash: &[u8; 32], secret: &[u8; 32], blind: &[u8; 32]) -> Option<[u8; 64]> {
    let key = read_secret(secret)?;
    let hash_scalar = Scalar::of(&limbs::from_bytes(hash));
    let mut nonces = Nonces::new(secret, hash);
    let mut other_blind = *blind;
    for _ in 0..TRIES {
        let bytes = nonces.next();
        other_blind = sha256(&other_blind);
        let Some(nonce) = read_secret(&bytes) else {
            continue;
        };
        let Some(point) = write_point(&multiply(&G, &nonce, &other_blind)) else {
            continue;
        };
        let r = Scalar::of(&limbs::from_bytes(&halves(&point).0));
        let mut s = hash_scalar.add(&r.mul(&key)).mul(&nonce.invert());
        if r.is_zero() || s.is_zero() {
            continue;
        }
        if s.is_large() {
            s = s.neg();
        }
        return Some(join(&r.write(), &s.write()));
    }
    None
}

/// Whether a signature of a hash was made with the secret key of `key`. One with a
/// large s is refused, since anyone can make it from the one with a small s.
pub fn verify(hash: &[u8; 32], signature: &[u8; 64], key: &PublicKey) -> bool {
    let (r_bytes, s_bytes) = halves(signature);
    let (Some(r), Some(s)) = (read_secret(&r_bytes), read_secret(&s_bytes)) else {
        return false;
    };
    let Some(point) = read_point(key) else {
        return false;
    };
    if s.is_large() {
        return false;
    }
    let inverse = s.invert();
    let u1 = Scalar::of(&limbs::from_bytes(hash)).mul(&inverse);
    let u2 = r.mul(&inverse);
    match add_multiples(&G, &u1, &point, &u2).place() {
        Some((x, _)) => Scalar::of(&x) == r,
        None => false,
    }
}
