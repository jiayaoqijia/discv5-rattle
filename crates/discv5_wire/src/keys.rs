// The secrets of a session, and the signature that shows who asks for one.

use discv5_hashes::{hkdf_sha256, sha256};
use discv5_secp256k1::{PublicKey, expand, shared_point, sign, verify};
use enr::NodeId;

/// The keys of a session. The initiator is the one who made the handshake packet, and
/// encrypts with the first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Keys {
    pub initiator: [u8; 16],
    pub recipient: [u8; 16],
}

fn derive(
    shared: &[u8; 33],
    challenge: &[u8],
    initiator_id: &NodeId,
    recipient_id: &NodeId,
) -> Keys {
    let mut info = b"discovery v5 key agreement".to_vec();
    info.extend_from_slice(initiator_id);
    info.extend_from_slice(recipient_id);
    let both = hkdf_sha256(challenge, shared, &info);
    let mut keys = Keys {
        initiator: [0; 16],
        recipient: [0; 16],
    };
    let mut i = 0;
    while i < 16 {
        keys.initiator[i] = both[i];
        keys.recipient[i] = both[16 + i];
        i += 1;
    }
    keys
}

/// The keys as the initiator finds them, with its new ephemeral key. `challenge` is
/// the start of the WHOAREYOU packet, unmasked. `blind` is a random number.
pub fn derive_keys(
    ephemeral_secret: &[u8; 32],
    recipient_key: &PublicKey,
    challenge: &[u8],
    initiator_id: &NodeId,
    recipient_id: &NodeId,
    blind: &[u8; 32],
) -> Option<Keys> {
    let shared = shared_point(ephemeral_secret, recipient_key, blind)?;
    Some(derive(&shared, challenge, initiator_id, recipient_id))
}

/// The keys as the recipient finds them, with its own secret key.
pub fn recover_keys(
    secret: &[u8; 32],
    ephemeral_key: &[u8; 33],
    challenge: &[u8],
    initiator_id: &NodeId,
    recipient_id: &NodeId,
    blind: &[u8; 32],
) -> Option<Keys> {
    let shared = shared_point(secret, &expand(ephemeral_key)?, blind)?;
    Some(derive(&shared, challenge, initiator_id, recipient_id))
}

/// What the initiator signs.
fn proof(challenge: &[u8], ephemeral_key: &[u8; 33], recipient_id: &NodeId) -> [u8; 32] {
    let mut text = b"discovery v5 identity proof".to_vec();
    text.extend_from_slice(challenge);
    text.extend_from_slice(ephemeral_key);
    text.extend_from_slice(recipient_id);
    sha256(&text)
}

/// The signature that answers a challenge.
pub fn challenge_signature(
    secret: &[u8; 32],
    challenge: &[u8],
    ephemeral_key: &[u8; 33],
    recipient_id: &NodeId,
    blind: &[u8; 32],
) -> Option<[u8; 64]> {
    sign(
        &proof(challenge, ephemeral_key, recipient_id),
        secret,
        blind,
    )
}

/// Whether the owner of `key` answered this challenge.
pub fn check_signature(
    signature: &[u8; 64],
    key: &PublicKey,
    challenge: &[u8],
    ephemeral_key: &[u8; 33],
    recipient_id: &NodeId,
) -> bool {
    let hash = proof(challenge, ephemeral_key, recipient_id);
    verify(&hash, signature, key)
}
