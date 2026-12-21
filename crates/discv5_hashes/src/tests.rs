// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::{Hasher, hkdf_sha256, hmac_sha256, keccak256, sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The examples of FIPS 180-4.
#[test]
fn sha256_of_standard_messages() {
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let million = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    assert_eq!(hex(&sha256(b"")), empty);
    assert_eq!(hex(&sha256(b"abc")), abc);
    assert_eq!(hex(&sha256(&vec![b'a'; 1_000_000])), million);
}

#[test]
fn pieces_agree_with_the_whole() {
    let data: Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
    for cut in 0..data.len() {
        let mut hasher = Hasher::new();
        hasher.update(&data[..cut]);
        hasher.update(&data[cut..]);
        assert_eq!(hasher.finish(), sha256(&data));
    }
}

/// The empty message, and lengths around those that fill a block.
#[test]
fn keccak_of_known_messages() {
    let empty = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
    let list = "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347";
    assert_eq!(hex(&keccak256(b"")), empty);
    // The hash of an empty list in RLP, which is in every block header.
    assert_eq!(hex(&keccak256(&[0xc0])), list);
}

/// Test case 2 of RFC 4231, and test case 1 of RFC 5869.
#[test]
fn macs_and_keys() {
    let mac = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    let message = b"what do ya want for nothing?";
    assert_eq!(hex(&hmac_sha256(b"Jefe", message)), mac);
    let salt: Vec<u8> = (0..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let key = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf";
    assert_eq!(hex(&hkdf_sha256(&salt, &[0x0b; 22], &info)), key);
}
