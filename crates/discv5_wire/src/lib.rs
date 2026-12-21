// The packets of the Node Discovery Protocol v5.1, and the messages in them.
//
// Nothing here has a state: `discv5_sessions` keeps the keys and knows whose turn it
// is.

mod keys;
mod message;
mod packet;

pub use keys::{Keys, challenge_signature, check_signature, derive_keys, recover_keys};
pub use message::{Message, MessageError, RequestId};
pub use packet::{
    FEWEST_BYTES, Kind, MOST_BYTES, Nonce, Packet, PacketError, Start, decrypt, seal_handshake,
    seal_message, who_are_you,
};

#[cfg(test)]
mod tests;
#[cfg(test)]
#[path = "../../../tests/vectors/src/vectors.rs"]
mod vectors;
