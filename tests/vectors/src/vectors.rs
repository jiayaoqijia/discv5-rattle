// Reads the page discv5-wire-test-vectors.md of ethereum/devp2p, which
// tools/get_vectors.sh downloads.

/// The number of each packet on the page.
pub const PING: usize = 0;
pub const WHO: usize = 1;
pub const HANDSHAKE: usize = 2;
pub const WITH_ENR: usize = 3;

fn is_hex(text: &str) -> bool {
    let mut is_hex = !text.is_empty();
    for letter in text.as_bytes() {
        is_hex = is_hex && matches!(letter, b'0'..=b'9' | b'a'..=b'f');
    }
    is_hex
}

/// A packet in hexadecimal, which is on several lines.
pub fn packet(page: &str, number: usize) -> Option<String> {
    let mut packet = String::new();
    let mut before = 0usize;
    for line in page.lines() {
        let line = line.trim();
        if is_hex(line) {
            packet.push_str(line);
        } else if !packet.is_empty() {
            if before == number {
                return Some(packet);
            }
            before = before.saturating_add(1);
            packet = String::new();
        }
    }
    None
}

/// The hexadecimal digits of a value by its name, and by how many values of that name come
/// before it.
pub fn value(page: &str, name: &str, number: usize) -> Option<String> {
    let mut before = 0usize;
    for line in page.lines() {
        let line = line.trim();
        let line = line.strip_prefix("# ").unwrap_or(line);
        let Some(rest) = line.strip_prefix(name) else {
            continue;
        };
        let digits = match rest.strip_prefix(" = 0x") {
            Some(digits) => Some(digits),
            None => rest.strip_prefix(": 0x"),
        };
        if let Some(digits) = digits
            && is_hex(digits)
        {
            if before == number {
                return Some(digits.to_string());
            }
            before = before.saturating_add(1);
        }
    }
    None
}
