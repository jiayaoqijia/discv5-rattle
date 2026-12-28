// Where a node is.

/// An IP address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// An IP address and a UDP port.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Endpoint {
    pub address: Address,
    pub port: u16,
}

impl Address {
    /// Reads 4 or 16 bytes. An IPv4 address inside an IPv6 one counts as the former,
    /// so that a node has one address.
    pub fn read(bytes: &[u8]) -> Option<Address> {
        if let Some(four) = array4(bytes) {
            return Some(Address::V4(four));
        }
        let sixteen = array16(bytes)?;
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = sixteen;
        let zeros = a | b | c | d | e | f | g | h | i | j;
        if zeros == 0 && k == 0xff && l == 0xff {
            return Some(Address::V4([m, n, o, p]));
        }
        Some(Address::V6(sixteen))
    }

    pub fn to_vec(&self) -> Vec<u8> {
        match self {
            Address::V4(bytes) => bytes.to_vec(),
            Address::V6(bytes) => bytes.to_vec(),
        }
    }

    /// Whether this is the machine itself.
    pub fn is_loopback(&self) -> bool {
        match self {
            Address::V4([a, _, _, _]) => *a == 127,
            Address::V6(bytes) => *bytes == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        }
    }

    /// Whether this is in a network that isn't part of the internet.
    pub fn is_private(&self) -> bool {
        match self {
            Address::V4([a, b, _, _]) => {
                *a == 10
                    || (*a == 172 && *b >= 16 && *b < 32)
                    || (*a == 192 && *b == 168)
                    || (*a == 169 && *b == 254)
                    || (*a == 100 && *b >= 64 && *b < 128)
            }
            Address::V6([a, b, ..]) => *a & 0xfe == 0xfc || (*a == 0xfe && *b & 0xc0 == 0x80),
        }
    }

    /// Whether this can't be the address of one node. An IPv4 address inside an IPv6 one
    /// can't either: a record has a place of its own for the former.
    pub fn is_special(&self) -> bool {
        match self {
            Address::V4([a, _, _, _]) => *a == 0 || *a >= 224,
            Address::V6(bytes) => {
                let [a, b, c, d, e, f, g, h, i, j, k, l, ..] = bytes;
                let zeros = *a | *b | *c | *d | *e | *f | *g | *h | *i | *j;
                let is_inside = zeros == 0 && *k == 0xff && *l == 0xff;
                *a == 0xff || *bytes == [0; 16] || is_inside
            }
        }
    }

    /// The part of the address that one owner is likely to have all of: 24 bits of an
    /// IPv4 address, and 64 of an IPv6 one.
    pub fn range(&self) -> Address {
        match self {
            Address::V4([a, b, c, _]) => Address::V4([*a, *b, *c, 0]),
            Address::V6([a, b, c, d, e, f, g, h, ..]) => {
                Address::V6([*a, *b, *c, *d, *e, *f, *g, *h, 0, 0, 0, 0, 0, 0, 0, 0])
            }
        }
    }

    /// Whether a node at this address may say that another one is at `other`. One
    /// from the internet can't know what is in a private network, and could make us
    /// send packets into ours.
    pub fn may_name(&self, other: &Address) -> bool {
        if other.is_special() {
            return false;
        }
        if other.is_loopback() {
            return self.is_loopback();
        }
        if other.is_private() {
            return self.is_private() || self.is_loopback();
        }
        true
    }
}

pub fn array4(bytes: &[u8]) -> Option<[u8; 4]> {
    if bytes.len() != 4 {
        return None;
    }
    Some([bytes[0], bytes[1], bytes[2], bytes[3]])
}

pub fn array16(bytes: &[u8]) -> Option<[u8; 16]> {
    if bytes.len() != 16 {
        return None;
    }
    let mut out = [0; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = bytes[i];
        i += 1;
    }
    Some(out)
}
