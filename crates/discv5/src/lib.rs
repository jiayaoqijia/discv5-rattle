// Node discovery v5.1: a node that answers others, keeps a table of those that are
// there, and looks for more.
//
// Nothing here reads a clock or a socket. The caller brings in the packets and the
// time in milliseconds, and takes out what is to be sent and what was found.

mod discovery;
mod lookup;
mod silent;
mod votes;

pub use discovery::{Discovery, Family, Found, REFRESH, Settings};
pub use discv5_sessions::{Limits, Rate};
pub use discv5_table::is_closer;
pub use lookup::{Lookup, PARALLEL, RESULT};
pub use silent::{SHORT_PAUSE, Silent};
pub use votes::{FEWEST_VOTES, Votes};

#[cfg(test)]
mod floods;
#[cfg(test)]
mod tests;
