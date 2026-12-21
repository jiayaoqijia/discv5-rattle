// The hash functions of node discovery: Keccak-256 names nodes and signs their
// records, and SHA-256 is in the handshake.

mod keccak;
mod sha256;

pub use keccak::keccak256;
pub use sha256::{Hasher, hkdf_sha256, hmac_sha256, sha256};

#[cfg(test)]
mod tests;
