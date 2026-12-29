// How much others may have this node do. Each address has a limit, so that nobody can
// use up what is there for the others, and all together have one, since a sender can
// make up addresses.

use discv5_hashes::sha256;
use enr::Address;

/// How many limits there are for addresses. Two that share one by chance count
/// together, and only who knows the secret can tell which do.
const PLACES: usize = 4096;

/// So many may come at once, and then one more after each pause, in milliseconds. Without a
/// pause there is no limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rate {
    pub burst: u64,
    pub pause: u64,
}

impl Rate {
    /// Counts one more, if there is room for it. `free` is the time from which the whole
    /// burst can come again.
    fn takes(&self, free: &mut u64, now: u64) -> bool {
        let last = now.saturating_add(self.burst.saturating_mul(self.pause));
        // A time after that is from before the clock was set back.
        let from = if *free < now || *free > last {
            now
        } else {
            *free
        };
        let next = from.saturating_add(self.pause);
        if next > last {
            return false;
        }
        *free = next;
        true
    }
}

/// Counts what comes from each address, in memory that doesn't grow.
pub struct Limits {
    secret: [u8; 32],
    each: Rate,
    all: Rate,
    free: Vec<u64>,
    all_free: u64,
}

impl Limits {
    /// One address may send at the rate `each`, and all together at the rate `all`.
    /// `secret` is a random number.
    pub fn new(secret: &[u8; 32], each: Rate, all: Rate) -> Limits {
        Limits {
            secret: *secret,
            each,
            all,
            free: vec![0; PLACES],
            all_free: 0,
        }
    }

    /// Counts something that came from an address. If there is no room for it, nothing
    /// more should be done.
    pub fn takes(&mut self, now: u64, address: &Address) -> bool {
        let place = self.place(address);
        let Some(free) = self.free.get_mut(place) else {
            return false;
        };
        self.each.takes(free, now) && self.all.takes(&mut self.all_free, now)
    }

    /// The place of an address. One user has all of an IPv6 network of 64 bits.
    fn place(&self, address: &Address) -> usize {
        let mut text = self.secret.to_vec();
        match address {
            Address::V4(bytes) => text.extend_from_slice(bytes),
            Address::V6([a, b, c, d, e, f, g, h, ..]) => {
                text.extend_from_slice(&[*a, *b, *c, *d, *e, *f, *g, *h]);
            }
        }
        let [low, high, ..] = sha256(&text);
        u16::from_le_bytes([low, high]) as usize % PLACES
    }
}
