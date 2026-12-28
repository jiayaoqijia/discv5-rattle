use crate::address::{Address, Endpoint, array4, array16};
use discv5_hashes::keccak256;
use discv5_rlp::{Reader, RlpError, put_bytes, put_list, put_u64};
use discv5_secp256k1::{PublicKey, compress, expand, public_key, sign, verify};

/// The most bytes that a record may have.
pub const MOST_BYTES: usize = 300;

/// The hash of a node's public key.
pub type NodeId = [u8; 32];

pub fn node_id(key: &PublicKey) -> NodeId {
    keccak256(key)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnrError {
    TooLong,
    /// The bytes aren't the encoding of a record.
    Encoding(RlpError),
    /// The keys aren't in order, or one is there twice.
    KeyOrder,
    /// Not the identity scheme "v4".
    UnknownScheme,
    BadPublicKey,
    BadSignature,
    /// The text doesn't start with `enr:`, or isn't base 64.
    BadText,
}

/// One key of a record, and the encoding of its value.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Pair {
    key: Vec<u8>,
    value: Vec<u8>,
}

/// A record whose signature is right.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Record {
    sequence: u64,
    pairs: Vec<Pair>,
    public_key: PublicKey,
    id: NodeId,
    encoding: Vec<u8>,
}

/// Whether `a` is before `b` in the order of a dictionary.
fn is_before(a: &[u8], b: &[u8]) -> bool {
    let mut i = 0;
    while i < a.len() && i < b.len() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
        i += 1;
    }
    a.len() < b.len()
}

fn array33(bytes: &[u8]) -> Option<[u8; 33]> {
    if bytes.len() != 33 {
        return None;
    }
    let mut out = [0; 33];
    let mut i = 0;
    while i < 33 {
        out[i] = bytes[i];
        i += 1;
    }
    Some(out)
}

fn array64(bytes: &[u8]) -> Option<[u8; 64]> {
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0; 64];
    let mut i = 0;
    while i < 64 {
        out[i] = bytes[i];
        i += 1;
    }
    Some(out)
}

/// The value of a key, still encoded.
fn find<'a>(pairs: &'a [Pair], key: &[u8]) -> Option<&'a [u8]> {
    for pair in pairs {
        if pair.key.as_slice() == key {
            return Some(&pair.value);
        }
    }
    None
}

fn find_bytes<'a>(pairs: &'a [Pair], key: &[u8]) -> Option<&'a [u8]> {
    Reader::new(find(pairs, key)?).bytes().ok()
}

/// What the signature is of: a list of the sequence number and the pairs.
fn content(sequence: u64, pairs: &[Pair]) -> Vec<u8> {
    let mut payload = Vec::new();
    put_u64(&mut payload, sequence);
    for pair in pairs {
        put_bytes(&mut payload, &pair.key);
        payload.extend_from_slice(&pair.value);
    }
    payload
}

impl Record {
    pub fn decode(bytes: &[u8]) -> Result<Record, EnrError> {
        if bytes.len() > MOST_BYTES {
            return Err(EnrError::TooLong);
        }
        let mut reader = Reader::of_list(bytes).map_err(EnrError::Encoding)?;
        let signature = reader.bytes().map_err(EnrError::Encoding)?;
        let signature = array64(signature).ok_or(EnrError::BadSignature)?;
        let signed = reader.rest();
        let sequence = reader.u64().map_err(EnrError::Encoding)?;
        let mut pairs: Vec<Pair> = Vec::new();
        // Each pair takes two bytes or more.
        for _ in 0..MOST_BYTES {
            if reader.is_empty() {
                break;
            }
            let key = reader.bytes().map_err(EnrError::Encoding)?;
            let value = reader.raw().map_err(EnrError::Encoding)?;
            if let Some(last) = pairs.last() {
                if !is_before(&last.key, key) {
                    return Err(EnrError::KeyOrder);
                }
            }
            pairs.push(Pair {
                key: key.to_vec(),
                value: value.to_vec(),
            });
        }
        if find_bytes(&pairs, b"id") != Some(b"v4") {
            return Err(EnrError::UnknownScheme);
        }
        let short = find_bytes(&pairs, b"secp256k1").ok_or(EnrError::BadPublicKey)?;
        let short = array33(short).ok_or(EnrError::BadPublicKey)?;
        let public_key = expand(&short).ok_or(EnrError::BadPublicKey)?;
        let mut whole = Vec::new();
        put_list(&mut whole, signed);
        if !verify(&keccak256(&whole), &signature, &public_key) {
            return Err(EnrError::BadSignature);
        }
        Ok(Record {
            sequence,
            pairs,
            public_key,
            id: node_id(&public_key),
            encoding: bytes.to_vec(),
        })
    }

    /// Goes up with each change that the node makes to its record.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn id(&self) -> &NodeId {
        &self.id
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// The record in RLP.
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// The value of a key, if there is one that isn't a list.
    pub fn bytes(&self, key: &[u8]) -> Option<&[u8]> {
        find_bytes(&self.pairs, key)
    }

    /// A port, such as `tcp`, `udp6` or `quic`.
    pub fn port(&self, key: &[u8]) -> Option<u16> {
        let port = Reader::new(find(&self.pairs, key)?).u16().ok()?;
        if port == 0 { None } else { Some(port) }
    }

    /// Where the node listens for IPv4 packets.
    pub fn endpoint4(&self) -> Option<Endpoint> {
        Some(Endpoint {
            address: Address::V4(array4(self.bytes(b"ip")?)?),
            port: self.port(b"udp")?,
        })
    }

    /// Where the node listens for IPv6 packets. A record with one port for both has
    /// it as `udp`.
    pub fn endpoint6(&self) -> Option<Endpoint> {
        let address = Address::V6(array16(self.bytes(b"ip6")?)?);
        let port = match self.port(b"udp6") {
            Some(port) => port,
            None => self.port(b"udp")?,
        };
        Some(Endpoint { address, port })
    }

    /// Whether the node says that it listens there.
    pub fn has_endpoint(&self, endpoint: &Endpoint) -> bool {
        match endpoint.address {
            Address::V4(_) => self.endpoint4() == Some(*endpoint),
            Address::V6(_) => self.endpoint6() == Some(*endpoint),
        }
    }

    /// The same content, to change it.
    pub fn to_builder(&self) -> Builder {
        Builder {
            sequence: self.sequence,
            pairs: self.pairs.clone(),
        }
    }
}

/// A record that isn't signed yet.
#[derive(Clone, Debug)]
pub struct Builder {
    pub sequence: u64,
    pairs: Vec<Pair>,
}

impl Builder {
    pub fn new(sequence: u64) -> Builder {
        Builder {
            sequence,
            pairs: Vec::new(),
        }
    }

    /// Takes a key out.
    pub fn remove(&mut self, key: &[u8]) {
        let mut kept = Vec::new();
        for pair in &self.pairs {
            if pair.key.as_slice() != key {
                kept.push(pair.clone());
            }
        }
        self.pairs = kept;
    }

    /// Sets a key to a value that is already in RLP.
    fn set_encoded(&mut self, key: &[u8], value: Vec<u8>) {
        let new = Pair {
            key: key.to_vec(),
            value,
        };
        let mut before = Vec::new();
        let mut after = Vec::new();
        for pair in &self.pairs {
            if is_before(&pair.key, key) {
                before.push(pair.clone());
            } else if pair.key.as_slice() != key {
                after.push(pair.clone());
            }
        }
        before.push(new);
        before.append(&mut after);
        self.pairs = before;
    }

    pub fn set(&mut self, key: &[u8], value: &[u8]) {
        let mut encoded = Vec::new();
        put_bytes(&mut encoded, value);
        self.set_encoded(key, encoded);
    }

    pub fn set_number(&mut self, key: &[u8], value: u64) {
        let mut encoded = Vec::new();
        put_u64(&mut encoded, value);
        self.set_encoded(key, encoded);
    }

    /// Sets the address, and the port for UDP.
    pub fn set_endpoint(&mut self, endpoint: &Endpoint) {
        match endpoint.address {
            Address::V4(bytes) => {
                self.set(b"ip", &bytes);
                self.set_number(b"udp", endpoint.port as u64);
            }
            Address::V6(bytes) => {
                self.set(b"ip6", &bytes);
                self.set_number(b"udp6", endpoint.port as u64);
            }
        }
    }

    /// Signs the record with the node's secret key, unless it is too long or that key
    /// is out of range. `blind` is a random number.
    pub fn sign(&self, secret: &[u8; 32], blind: &[u8; 32]) -> Option<Record> {
        let public_key = public_key(secret, blind)?;
        let mut builder = self.clone();
        builder.set(b"id", b"v4");
        builder.set(b"secp256k1", &compress(&public_key));
        let signed = content(builder.sequence, &builder.pairs);
        let mut whole = Vec::new();
        put_list(&mut whole, &signed);
        let signature = sign(&keccak256(&whole), secret, blind)?;
        let mut payload = Vec::new();
        put_bytes(&mut payload, &signature);
        payload.extend_from_slice(&signed);
        let mut encoding = Vec::new();
        put_list(&mut encoding, &payload);
        if encoding.len() > MOST_BYTES {
            return None;
        }
        Some(Record {
            sequence: builder.sequence,
            pairs: builder.pairs,
            public_key,
            id: node_id(&public_key),
            encoding,
        })
    }
}
