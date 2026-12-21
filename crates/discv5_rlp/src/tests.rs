use crate::*;

/// The examples of the RLP specification.
#[test]
fn known_encodings() {
    let bytes = |value: &[u8]| {
        let mut out = Vec::new();
        put_bytes(&mut out, value);
        out
    };
    let number = |value: u64| {
        let mut out = Vec::new();
        put_u64(&mut out, value);
        out
    };
    assert_eq!(bytes(b"dog"), b"\x83dog");
    assert_eq!(bytes(b""), [0x80]);
    assert_eq!(bytes(&[0]), [0]);
    assert_eq!(bytes(&[0x80]), [0x81, 0x80]);
    assert_eq!(number(0), [0x80]);
    assert_eq!(number(15), [15]);
    assert_eq!(number(1024), [0x82, 4, 0]);
    let long = bytes(&[b'a'; 56]);
    assert_eq!(long[..3], [0xb8, 56, b'a']);
    assert_eq!(bytes(&[1; 1024])[..3], [0xb9, 4, 0]);
    let mut list = Vec::new();
    put_list(&mut list, &[bytes(b"cat"), bytes(b"dog")].concat());
    assert_eq!(list, b"\xc8\x83cat\x83dog");
    let mut reader = Reader::of_list(&list).ok().unwrap();
    assert_eq!(reader.raw(), Ok(&b"\x83cat"[..]));
    assert_eq!(reader.bytes(), Ok(&b"dog"[..]));
    assert!(reader.is_empty() && reader.bytes() == Err(RlpError::TooShort));
}

#[test]
fn lengths_and_numbers_come_back() {
    for length in [0, 1, 2, 55, 56, 57, 255, 256, 65535, 65536] {
        let mut out = Vec::new();
        put_bytes(&mut out, &vec![0x91; length]);
        let mut reader = Reader::new(&out);
        assert_eq!(reader.bytes().map(|bytes| bytes.len()), Ok(length));
        assert_eq!(reader.finish(), Ok(()));
        for cut in 0..out.len().min(80) {
            assert_eq!(Reader::new(&out[..cut]).bytes(), Err(RlpError::TooShort));
        }
    }
    for shift in 0..64 {
        for value in [1u64 << shift, (1 << shift) - 1, u64::MAX >> shift] {
            let mut out = Vec::new();
            put_u64(&mut out, value);
            assert_eq!(Reader::new(&out).u64(), Ok(value));
        }
    }
}

#[test]
fn only_canonical_encodings() {
    use RlpError::*;
    let bytes = |input: &[u8]| Reader::new(input).bytes().err();
    assert_eq!(bytes(&[0x81, 0x7f]), Some(NotCanonical));
    assert_eq!(bytes(&[0xb8, 3, 1, 2, 3]), Some(NotCanonical));
    assert_eq!(bytes(&[0xb9, 0, 60]), Some(NotCanonical));
    assert_eq!(bytes(&[0xbf; 9]), Some(TooShort));
    assert_eq!(bytes(&[0xc0]), Some(WrongKind));
    assert_eq!(Reader::new(&[0x80]).list().err(), Some(WrongKind));
    assert_eq!(Reader::new(&[0]).u64(), Err(NotCanonical));
    assert_eq!(Reader::new(&[0x82, 0, 1]).u64(), Err(NotCanonical));
    assert_eq!(Reader::new(&[0x89; 10]).u64(), Err(WrongLength));
    assert_eq!(Reader::new(&[0x83, 1, 0, 0]).u16(), Err(WrongLength));
    assert_eq!(Reader::of_list(&[0xc0, 0]).err(), Some(TrailingBytes));
}
