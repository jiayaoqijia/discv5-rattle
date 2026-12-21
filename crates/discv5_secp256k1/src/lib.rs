// The curve secp256k1: keys, ECDSA signatures, and shared secrets.
//
// Nothing here runs in constant time. The functions with a secret key take a random
// number too, which splits the secret in two parts that differ each time. That is
// enough for the key that names a node to its peers, but don't sign transactions
// with this code.

mod base;
mod ecdsa;
mod limbs;
mod multiples;
mod point;
mod scalar;

pub use ecdsa::{PublicKey, compress, expand, public_key, shared_point, sign, verify};

#[cfg(test)]
mod tests;
