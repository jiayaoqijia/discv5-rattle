// Encoding. Each function appends to `out`.

fn put_header(out: &mut Vec<u8>, base: u8, length: usize) {
    if length < 56 {
        out.push(base.wrapping_add(length as u8));
        return;
    }
    let mut size = 0u8;
    let mut rest = length as u64;
    while rest > 0 {
        rest >>= 8;
        size = size.wrapping_add(1);
    }
    out.push(base.wrapping_add(55).wrapping_add(size));
    put_digits(out, length as u64);
}

/// The big-endian bytes of a number, without leading zeros.
fn put_digits(out: &mut Vec<u8>, value: u64) {
    let mut has_begun = false;
    for byte in value.to_be_bytes() {
        if byte != 0 {
            has_begun = true;
        }
        if has_begun {
            out.push(byte);
        }
    }
}

pub fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        out.push(bytes[0]);
        return;
    }
    put_header(out, 0x80, bytes.len());
    out.extend_from_slice(bytes);
}

pub fn put_u64(out: &mut Vec<u8>, value: u64) {
    let mut digits = Vec::new();
    put_digits(&mut digits, value);
    put_bytes(out, &digits);
}

/// A list, given the encodings of its elements one after another.
pub fn put_list(out: &mut Vec<u8>, payload: &[u8]) {
    put_header(out, 0xc0, payload.len());
    out.extend_from_slice(payload);
}
