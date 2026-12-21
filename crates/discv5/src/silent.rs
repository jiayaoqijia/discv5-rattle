// Which endpoints didn't answer. Lookups leave them out for a while, for others go on
// naming nodes that are gone, and could name an endpoint where there never was one to
// have us send packets there.

use enr::Endpoint;

/// How many milliseconds an endpoint is left out after the first failure. Each other
/// failure doubles that, up to the most.
pub const SHORT_PAUSE: u64 = 10_000;
const LONG_PAUSE: u64 = 300_000;
/// How many endpoints are remembered.
const MOST_ENDPOINTS: usize = 1000;

struct Entry {
    endpoint: Endpoint,
    until: u64,
    pause: u64,
}

/// The endpoints from the first that failed to the last.
pub struct Silent {
    entries: Vec<Entry>,
}

impl Silent {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Silent {
        Silent {
            entries: Vec::new(),
        }
    }

    /// Whether to leave the endpoint out for now.
    pub fn has(&self, now: u64, endpoint: &Endpoint) -> bool {
        for entry in &self.entries {
            if entry.endpoint == *endpoint {
                return now < entry.until;
            }
        }
        false
    }

    pub fn failed(&mut self, now: u64, endpoint: &Endpoint) {
        let mut pause = SHORT_PAUSE;
        for entry in &self.entries {
            if entry.endpoint == *endpoint {
                // Several requests that fail together count once.
                if now < entry.until {
                    return;
                }
                pause = entry.pause.saturating_mul(2).min(LONG_PAUSE);
            }
        }
        self.answered(endpoint);
        if self.entries.len() >= MOST_ENDPOINTS {
            self.entries.remove(0);
        }
        self.entries.push(Entry {
            endpoint: *endpoint,
            until: now.saturating_add(pause),
            pause,
        });
    }

    pub fn answered(&mut self, endpoint: &Endpoint) {
        let mut place = None;
        let mut at = 0usize;
        for entry in &self.entries {
            if entry.endpoint == *endpoint {
                place = Some(at);
            }
            at = at.saturating_add(1);
        }
        if let Some(at) = place {
            if at < self.entries.len() {
                self.entries.remove(at);
            }
        }
    }
}
