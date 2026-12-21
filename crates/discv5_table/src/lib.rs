// The nodes that this one knows, ordered as in Kademlia by the distance of their IDs.
//
// The time is in milliseconds, and always comes from the caller.

mod distance;
mod table;

pub use distance::{distance, id_at, is_closer};
pub use table::{Added, MOST_NODES, MOST_SPARE, Node, PER_RANGE, PER_RANGE_AND_BUCKET, Table};

#[cfg(test)]
mod tests;
