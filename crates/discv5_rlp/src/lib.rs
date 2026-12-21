// Recursive length prefix encoding, with a decoder that accepts only the one
// canonical encoding of each value.

mod read;
mod write;

pub use read::{Reader, RlpError};
pub use write::{put_bytes, put_list, put_u64};

#[cfg(test)]
mod tests;
