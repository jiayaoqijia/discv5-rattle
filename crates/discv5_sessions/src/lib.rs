// The sessions with other nodes: their keys, the handshakes, and the requests that
// wait for an answer.
//
// Nothing here reads a clock or a socket. The caller brings in the packets and the
// time in milliseconds, and takes out what is to be sent and what happened.

mod calls;
mod limits;
mod random;
mod sessions;

pub use calls::{MOST_CALLS_PER_PEER, TIMEOUT};
pub use limits::{Limits, Rate};
pub use random::Random;
pub use sessions::{
    Ask, Event, HANDSHAKES, MOST_CHALLENGES, MOST_SESSIONS, PACKETS, Peer, Sessions,
};

#[cfg(test)]
mod tests;
