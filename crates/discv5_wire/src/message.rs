// The messages: a byte for the type, and a list in RLP.

use discv5_rlp::{Reader, RlpError, put_bytes, put_list, put_u64};
use enr::Address;

/// What an answer has in common with its request. It has 8 bytes or fewer.
pub type RequestId = Vec<u8>;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Message {
    Ping {
        id: RequestId,
        /// The sequence number of the sender's record.
        sequence: u64,
    },
    Pong {
        id: RequestId,
        sequence: u64,
        /// Where the PING came from.
        address: Address,
        port: u16,
    },
    FindNode {
        id: RequestId,
        /// Logarithmic distances from the asked node, where 0 is that node itself.
        distances: Vec<u64>,
    },
    Nodes {
        id: RequestId,
        /// How many messages the answer has.
        total: u64,
        /// Records in RLP. They aren't checked yet.
        records: Vec<Vec<u8>>,
    },
    TalkRequest {
        id: RequestId,
        protocol: Vec<u8>,
        request: Vec<u8>,
    },
    TalkResponse {
        id: RequestId,
        response: Vec<u8>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MessageError {
    Empty,
    UnknownType(u8),
    Encoding(RlpError),
    /// The request ID has more than 8 bytes.
    LongId,
    /// The IP address in a PONG has neither 4 nor 16 bytes.
    BadAddress,
}

impl From<RlpError> for MessageError {
    fn from(error: RlpError) -> MessageError {
        MessageError::Encoding(error)
    }
}

/// More of anything than fits in a packet.
const MOST_ITEMS: usize = 1280;

impl Message {
    pub fn id(&self) -> &RequestId {
        match self {
            Message::Ping { id, .. } => id,
            Message::Pong { id, .. } => id,
            Message::FindNode { id, .. } => id,
            Message::Nodes { id, .. } => id,
            Message::TalkRequest { id, .. } => id,
            Message::TalkResponse { id, .. } => id,
        }
    }

    pub fn is_request(&self) -> bool {
        matches!(
            self,
            Message::Ping { .. } | Message::FindNode { .. } | Message::TalkRequest { .. }
        )
    }

    /// Whether this is of the kind that answers `request`.
    pub fn answers(&self, request: &Message) -> bool {
        matches!(
            (request, self),
            (Message::Ping { .. }, Message::Pong { .. })
                | (Message::FindNode { .. }, Message::Nodes { .. })
                | (Message::TalkRequest { .. }, Message::TalkResponse { .. })
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        put_bytes(&mut payload, self.id());
        let kind = match self {
            Message::Ping { sequence, .. } => {
                put_u64(&mut payload, *sequence);
                1
            }
            Message::Pong {
                sequence,
                address,
                port,
                ..
            } => {
                put_u64(&mut payload, *sequence);
                put_bytes(&mut payload, &address.to_vec());
                put_u64(&mut payload, *port as u64);
                2
            }
            Message::FindNode { distances, .. } => {
                let mut list = Vec::new();
                for distance in distances {
                    put_u64(&mut list, *distance);
                }
                put_list(&mut payload, &list);
                3
            }
            Message::Nodes { total, records, .. } => {
                put_u64(&mut payload, *total);
                let mut list = Vec::new();
                for record in records {
                    list.extend_from_slice(record);
                }
                put_list(&mut payload, &list);
                4
            }
            Message::TalkRequest {
                protocol, request, ..
            } => {
                put_bytes(&mut payload, protocol);
                put_bytes(&mut payload, request);
                5
            }
            Message::TalkResponse { response, .. } => {
                put_bytes(&mut payload, response);
                6
            }
        };
        let mut out = vec![kind];
        put_list(&mut out, &payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Message, MessageError> {
        let (Some(kind), Some(list)) = (bytes.first(), bytes.get(1..)) else {
            return Err(MessageError::Empty);
        };
        let kind = *kind;
        if kind < 1 || kind > 6 {
            return Err(MessageError::UnknownType(kind));
        }
        let mut reader = Reader::of_list(list)?;
        let id = reader.bytes()?;
        if id.len() > 8 {
            return Err(MessageError::LongId);
        }
        let id = id.to_vec();
        let message = if kind == 1 {
            let sequence = reader.u64()?;
            Message::Ping { id, sequence }
        } else if kind == 2 {
            let sequence = reader.u64()?;
            let address = Address::read(reader.bytes()?).ok_or(MessageError::BadAddress)?;
            let port = reader.u16()?;
            Message::Pong {
                id,
                sequence,
                address,
                port,
            }
        } else if kind == 3 {
            let mut list = reader.list()?;
            let mut distances = Vec::new();
            for _ in 0..MOST_ITEMS {
                if list.is_empty() {
                    break;
                }
                distances.push(list.u64()?);
            }
            Message::FindNode { id, distances }
        } else if kind == 4 {
            let total = reader.u64()?;
            let mut list = reader.list()?;
            let mut records = Vec::new();
            for _ in 0..MOST_ITEMS {
                if list.is_empty() {
                    break;
                }
                records.push(list.raw()?.to_vec());
            }
            Message::Nodes { id, total, records }
        } else if kind == 5 {
            let protocol = reader.bytes()?.to_vec();
            let request = reader.bytes()?.to_vec();
            Message::TalkRequest {
                id,
                protocol,
                request,
            }
        } else {
            let response = reader.bytes()?.to_vec();
            Message::TalkResponse { id, response }
        };
        reader.finish()?;
        Ok(message)
    }
}
