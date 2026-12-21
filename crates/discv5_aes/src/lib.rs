// AES-128 in counter mode, which masks headers, and AES-128-GCM, which encrypts
// messages.

mod portable;

pub use portable::{mask, open, seal};

#[cfg(test)]
mod tests;
