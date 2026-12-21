// Ethereum node records (EIP-778) with the identity scheme "v4": what a node says
// of itself, under its signature.

mod address;
mod beacon;
mod record;
mod text;

pub use address::{Address, Endpoint};
pub use beacon::{ForkId, count, fork_id, has_bit, next_fork_digest};
pub use record::{Builder, EnrError, MOST_BYTES, NodeId, Record, node_id};
pub use text::{from_base64, to_base64};

#[cfg(test)]
mod tests;
