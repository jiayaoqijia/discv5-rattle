// What nodes of the consensus layer put in their records. To the rest of this crate,
// all of it is bytes.

use crate::address::array4;
use crate::record::Record;

/// The key `eth2`: the fork that a node is on, and the next one that it knows of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ForkId {
    pub digest: [u8; 4],
    pub next_version: [u8; 4],
    pub next_epoch: u64,
}

impl ForkId {
    pub fn read(bytes: &[u8]) -> Option<ForkId> {
        if bytes.len() != 16 {
            return None;
        }
        let mut epoch = 0u64;
        for byte in bytes.get(8..)?.iter().rev() {
            epoch = epoch << 8 | *byte as u64;
        }
        Some(ForkId {
            digest: array4(bytes.get(..4)?)?,
            next_version: array4(bytes.get(4..8)?)?,
            next_epoch: epoch,
        })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut out = self.digest.to_vec();
        out.extend_from_slice(&self.next_version);
        out.extend_from_slice(&self.next_epoch.to_le_bytes());
        out
    }
}

pub fn fork_id(record: &Record) -> Option<ForkId> {
    ForkId::read(record.bytes(b"eth2")?)
}

/// The key `nfd`, the digest of the next fork.
pub fn next_fork_digest(record: &Record) -> Option<[u8; 4]> {
    array4(record.bytes(b"nfd")?)
}

/// Whether bit `at` is set in the bits of `key`, such as `attnets` or `syncnets`. A
/// value of another length than usual is no reason to refuse a node.
pub fn has_bit(record: &Record, key: &[u8], at: usize) -> bool {
    let Some(bits) = record.bytes(key) else {
        return false;
    };
    match bits.get(at / 8) {
        Some(byte) => byte >> (at % 8) & 1 == 1,
        None => false,
    }
}

/// A number such as `cgc`, the count of custody groups.
pub fn count(record: &Record, key: &[u8]) -> Option<u64> {
    let bytes = record.bytes(key)?;
    if bytes.len() > 8 {
        return None;
    }
    let mut value = 0u64;
    for byte in bytes {
        value = value << 8 | *byte as u64;
    }
    Some(value)
}
