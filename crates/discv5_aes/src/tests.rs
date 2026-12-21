use crate::{mask, open, seal};

fn hex(text: &str) -> Vec<u8> {
    let pairs = text.as_bytes().chunks(2);
    pairs
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().unwrap()
}

/// F.5.1 of NIST SP 800-38A.
#[test]
fn counter_mode() {
    let key = array("2b7e151628aed2a6abf7158809cf4f3c");
    let start = array("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let text = hex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    );
    let known = hex(
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff\
         5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee",
    );
    for length in 0..=text.len() {
        let mut data = text[..length].to_vec();
        mask(&key, &start, &mut data);
        assert_eq!(data, known[..length]);
    }
}

/// Test cases 1 to 4 of the paper on GCM by McGrew and Viega.
#[test]
fn galois_counter_mode() {
    let text = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
    let sealed = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                  21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985";
    let (key, nonce) = (
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
    );
    let (zeros, zero) = (
        "00000000000000000000000000000000",
        "000000000000000000000000",
    );
    let ad = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
    let cases = [
        (zeros, zero, "", "", "", "58e2fccefa7e3061367f1d57a4e7455a"),
        (
            zeros,
            zero,
            "",
            zeros,
            "0388dace60b6a392f328c2b971b2fe78",
            "ab6e47d42cec13bdf53a67b21257bddf",
        ),
        (
            key,
            nonce,
            "",
            text,
            sealed,
            "4d5c2af327cd64a62cf35abd2ba6fab4",
        ),
        (
            key,
            nonce,
            ad,
            &text[..120],
            &sealed[..120],
            "5bc94fbc3221a5db94fae95ae7121a47",
        ),
    ];
    for (key, nonce, ad, text, sealed, known) in cases {
        let (key, nonce, ad) = (array(key), array(nonce), hex(ad));
        let mut data = hex(text);
        let tag = seal(&key, &nonce, &ad, &mut data).unwrap();
        assert_eq!(data, hex(sealed));
        assert_eq!(tag, array(known));
        assert!(open(&key, &nonce, &ad, &mut data, &tag));
        assert_eq!(data, hex(text));
        let mut wrong = tag;
        wrong[15] ^= 1;
        assert!(!open(&key, &nonce, &ad, &mut data, &wrong));
    }
}
