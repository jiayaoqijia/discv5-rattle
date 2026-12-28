// The packets. Each has a random IV, a header that is masked with a key that every
// observer could know, and a message under the session's key.

use discv5_aes::{mask, open, seal};
use enr::NodeId;

/// The most and the fewest bytes that a packet may have.
pub const MOST_BYTES: usize = 1280;
pub const FEWEST_BYTES: usize = 63;

/// Behind a message is its tag.
const TAG: usize = 16;
/// The part of a header that all kinds have, behind the IV.
const START: usize = 23;
/// Where the record is in a handshake: after the ID, two lengths, the signature and
/// the ephemeral key.
const RECORD: usize = 32 + 2 + 64 + 33;

/// A number that is new for each packet under a key.
pub type Nonce = [u8; 12];

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Kind {
    Message {
        source: NodeId,
    },
    /// Asks for a handshake. The packet's nonce is that of the packet that couldn't
    /// be decrypted.
    WhoAreYou {
        /// A random number, which the handshake signs.
        id_nonce: [u8; 16],
        /// Of the newest record that the sender knows of the other one, or 0.
        sequence: u64,
    },
    Handshake {
        source: NodeId,
        signature: [u8; 64],
        ephemeral_key: [u8; 33],
        /// The sender's record in RLP, or nothing.
        record: Vec<u8>,
    },
}

/// A packet without its mask. The message in it is still encrypted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Packet {
    pub nonce: Nonce,
    pub kind: Kind,
    /// The IV and the header, which the message's tag also covers. For a WHOAREYOU
    /// packet, this is what the handshake signs.
    pub start: Vec<u8>,
    /// The message and its tag.
    pub sealed: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PacketError {
    TooShort,
    TooLong,
    /// Most likely, this packet is of another protocol, or for another node.
    NotForUs,
    UnknownVersion,
    UnknownKind,
    /// The part of the header that depends on the kind has a wrong length.
    WrongLength,
    /// The identity scheme isn't "v4", or a WHOAREYOU packet has a message.
    Unsupported,
}

/// The first 16 bytes of the receiver's ID.
fn mask_key(receiver: &NodeId) -> [u8; 16] {
    let mut key = [0; 16];
    let mut i = 0;
    while i < 16 {
        key[i] = receiver[i];
        i += 1;
    }
    key
}

/// Copies as many bytes as fit from the place `at` on. The callers have checked that
/// they are there, and any that aren't would be zeros.
fn copy<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    let mut from = at;
    for byte in out.iter_mut() {
        if let Some(value) = bytes.get(from) {
            *byte = *value;
        }
        from = from.saturating_add(1);
    }
    out
}

/// The first bytes of a packet's header without their mask, or fewer if it has fewer. The
/// IV isn't one of them.
fn unmask(receiver: &NodeId, bytes: &[u8], length: usize) -> Vec<u8> {
    let masked = bytes.get(16..).unwrap_or(&[]);
    let mut plain = masked.get(..length).unwrap_or(masked).to_vec();
    mask(&mask_key(receiver), &copy(bytes, 0), &mut plain);
    plain
}

impl Packet {
    /// Reads a packet that came to the node `receiver`.
    pub fn decode(receiver: &NodeId, bytes: &[u8]) -> Result<Packet, PacketError> {
        if bytes.len() < FEWEST_BYTES {
            return Err(PacketError::TooShort);
        }
        if bytes.len() > MOST_BYTES {
            return Err(PacketError::TooLong);
        }
        // This part has the header's length in it. Most of a packet needn't be unmasked,
        // and nothing more of one that isn't for this node.
        let plain = unmask(receiver, bytes, START);
        if copy::<6>(&plain, 0) != *b"discv5" {
            return Err(PacketError::NotForUs);
        }
        if copy::<2>(&plain, 6) != [0, 1] {
            return Err(PacketError::UnknownVersion);
        }
        let [flag] = copy::<1>(&plain, 8);
        let nonce = copy(&plain, 9);
        let size = u16::from_be_bytes(copy(&plain, 21)) as usize;
        let end = START.saturating_add(size);
        let plain = unmask(receiver, bytes, end);
        let (Some(header), Some(data)) = (plain.get(..end), plain.get(START..end)) else {
            return Err(PacketError::WrongLength);
        };
        let sealed = bytes.get(end.saturating_add(16)..).unwrap_or(&[]).to_vec();
        let kind = if flag == 0 {
            if size != 32 {
                return Err(PacketError::WrongLength);
            }
            Kind::Message {
                source: copy(data, 0),
            }
        } else if flag == 1 {
            if size != 24 {
                return Err(PacketError::WrongLength);
            }
            if !sealed.is_empty() {
                return Err(PacketError::Unsupported);
            }
            Kind::WhoAreYou {
                id_nonce: copy(data, 0),
                sequence: u64::from_be_bytes(copy(data, 16)),
            }
        } else if flag == 2 {
            if size < 34 {
                return Err(PacketError::WrongLength);
            }
            if copy::<2>(data, 32) != [64, 33] {
                return Err(PacketError::Unsupported);
            }
            let Some(record) = data.get(RECORD..) else {
                return Err(PacketError::WrongLength);
            };
            Kind::Handshake {
                source: copy(data, 0),
                signature: copy(data, 34),
                ephemeral_key: copy(data, 98),
                record: record.to_vec(),
            }
        } else {
            return Err(PacketError::UnknownKind);
        };
        let mut start = copy::<16>(bytes, 0).to_vec();
        start.extend_from_slice(header);
        Ok(Packet {
            nonce,
            kind,
            start,
            sealed,
        })
    }
}

/// Decrypts the message of a packet, if the key is right.
pub fn decrypt(packet: &Packet, key: &[u8; 16]) -> Option<Vec<u8>> {
    let length = packet.sealed.len().checked_sub(TAG)?;
    let mut text = packet.sealed.get(..length)?.to_vec();
    let tag = copy(&packet.sealed, length);
    if open(key, &packet.nonce, &packet.start, &mut text, &tag) {
        Some(text)
    } else {
        None
    }
}

/// What every packet begins with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Start {
    /// A random number.
    pub iv: [u8; 16],
    pub nonce: Nonce,
}

fn put_start(start: &Start, flag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = start.iv.to_vec();
    out.extend_from_slice(b"discv5\x00\x01");
    out.push(flag);
    out.extend_from_slice(&start.nonce);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Masks the header, and puts the rest behind it.
fn finish(receiver: &NodeId, start: &Start, header: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut masked = header.get(16..).unwrap_or(&[]).to_vec();
    mask(&mask_key(receiver), &start.iv, &mut masked);
    let mut out = start.iv.to_vec();
    out.extend_from_slice(&masked);
    out.extend_from_slice(sealed);
    out
}

/// A packet with an encrypted message, unless it would be too long.
fn seal_packet(
    receiver: &NodeId,
    start: &Start,
    header: &[u8],
    key: &[u8; 16],
    message: &[u8],
) -> Option<Vec<u8>> {
    if header
        .len()
        .saturating_add(message.len())
        .saturating_add(TAG)
        > MOST_BYTES
    {
        return None;
    }
    let mut sealed = message.to_vec();
    let tag = seal(key, &start.nonce, header, &mut sealed)?;
    sealed.extend_from_slice(&tag);
    Some(finish(receiver, start, header, &sealed))
}

/// An ordinary packet. To ask for a handshake, encrypt anything with a random key.
pub fn seal_message(
    receiver: &NodeId,
    start: &Start,
    source: &NodeId,
    key: &[u8; 16],
    message: &[u8],
) -> Option<Vec<u8>> {
    let header = put_start(start, 0, source);
    seal_packet(receiver, start, &header, key, message)
}

/// A WHOAREYOU packet, and what the handshake has to sign. The nonce is that of the
/// packet that this answers.
pub fn who_are_you(
    receiver: &NodeId,
    start: &Start,
    id_nonce: &[u8; 16],
    sequence: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut data = id_nonce.to_vec();
    data.extend_from_slice(&sequence.to_be_bytes());
    let header = put_start(start, 1, &data);
    (finish(receiver, start, &header, &[]), header)
}

/// A handshake packet, with the first message of the session. `record` is the
/// sender's record, or empty if the other one has it.
pub fn seal_handshake(
    receiver: &NodeId,
    start: &Start,
    source: &NodeId,
    signature: &[u8; 64],
    ephemeral_key: &[u8; 33],
    record: &[u8],
    key: &[u8; 16],
    message: &[u8],
) -> Option<Vec<u8>> {
    let mut data = source.to_vec();
    data.push(64);
    data.push(33);
    data.extend_from_slice(signature);
    data.extend_from_slice(ephemeral_key);
    data.extend_from_slice(record);
    let header = put_start(start, 2, &data);
    seal_packet(receiver, start, &header, key, message)
}
