// The text form: `enr:` and the record in base 64, with the letters for URLs and no
// padding.

use crate::record::{EnrError, Record};

fn letter(value: u8) -> char {
    let value = value & 63;
    let byte = if value < 26 {
        value.wrapping_add(b'A')
    } else if value < 52 {
        value.wrapping_add(b'a' - 26)
    } else if value < 62 {
        value.wrapping_sub(52).wrapping_add(b'0')
    } else if value == 62 {
        b'-'
    } else {
        b'_'
    };
    byte as char
}

fn value(letter: u8) -> Option<u8> {
    if letter >= b'A' && letter <= b'Z' {
        Some(letter - b'A')
    } else if letter >= b'a' && letter <= b'z' {
        Some(letter - b'a' + 26)
    } else if letter >= b'0' && letter <= b'9' {
        Some(letter - b'0' + 52)
    } else if letter == b'-' {
        Some(62)
    } else if letter == b'_' {
        Some(63)
    } else {
        None
    }
}

pub fn to_base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    // The bits that aren't written yet, and how many they are.
    let mut bits = 0u32;
    let mut count = 0u32;
    for byte in bytes {
        bits = bits << 8 | *byte as u32;
        count += 8;
        while count >= 6 {
            count -= 6;
            out.push(letter((bits >> count) as u8));
        }
    }
    if count > 0 {
        out.push(letter((bits << (6 - count)) as u8));
    }
    out
}

/// Reads base 64, of which only the one form is accepted that `to_base64` gives.
pub fn from_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut count = 0u32;
    for letter in text.as_bytes() {
        bits = bits << 6 | value(*letter)? as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    // What is left are zeros, and fewer than a letter has.
    if count >= 6 || bits & ((1 << count) - 1) != 0 {
        return None;
    }
    Some(out)
}

impl Record {
    pub fn from_text(text: &str) -> Result<Record, EnrError> {
        let Some(letters) = text.trim().strip_prefix("enr:") else {
            return Err(EnrError::BadText);
        };
        let bytes = from_base64(letters).ok_or(EnrError::BadText)?;
        Record::decode(&bytes)
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("enr:");
        out.push_str(&to_base64(self.encoding()));
        out
    }
}
