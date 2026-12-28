use crate::*;

const EXAMPLE: &str = "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOonrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPKY0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8";

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn secret() -> [u8; 32] {
    bytes("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
}

/// The test vector of EIP-778.
#[test]
fn the_example() {
    let record = Record::from_text(EXAMPLE).unwrap();
    let id = "a448f24c6d18e575453db13171562b71999873db5b286df957af199ec94617f7";
    assert_eq!(*record.id(), bytes::<32>(id));
    assert_eq!(record.sequence(), 1);
    let endpoint = Endpoint {
        address: Address::V4([127, 0, 0, 1]),
        port: 30303,
    };
    assert_eq!(record.endpoint4(), Some(endpoint));
    assert_eq!(record.endpoint6(), None);
    assert_eq!(record.to_text(), EXAMPLE);

    let mut builder = Builder::new(1);
    builder.set_endpoint(&endpoint);
    let made = builder.sign(&secret(), &[5; 32]).unwrap();
    // The example's signature has another nonce, so only what is signed is the same.
    assert_eq!(made.id(), record.id());
    assert_eq!(made.encoding()[68..], record.encoding()[68..]);
    assert_eq!(Record::decode(made.encoding()), Ok(made));
}

#[test]
fn every_changed_byte_is_noticed() {
    let record = Record::from_text(EXAMPLE).unwrap();
    let good = record.encoding();
    for at in 0..good.len() {
        for bit in 0..8 {
            let mut bad = good.to_vec();
            bad[at] ^= 1 << bit;
            assert!(Record::decode(&bad).is_err(), "byte {at}, bit {bit}");
        }
    }
    for cut in 0..good.len() {
        assert!(Record::decode(&good[..cut]).is_err());
    }
    let longer = [good, &[0]].concat();
    assert!(Record::decode(&longer).is_err());
}

#[test]
fn what_cannot_be_read() {
    for text in [
        "",
        "enr:",
        "enr",
        "enr:!",
        "enr:A",
        "enr:AAA",
        &EXAMPLE[4..],
    ] {
        assert!(Record::from_text(text).is_err());
    }
    assert_eq!(Record::decode(&[0xc0; 301]), Err(EnrError::TooLong));
    assert_eq!(
        Record::from_text(&format!("{EXAMPLE}=")),
        Err(EnrError::BadText)
    );
}

#[test]
fn builders_keep_the_order() {
    let mut builder = Builder::new(7);
    builder.set(b"zz", b"last");
    builder.set(b"attnets", &[0, 0x10, 0, 0, 0, 0, 0, 0x80]);
    builder.set(b"syncnets", &[5]);
    builder.set(b"eth2", &[1; 16]);
    builder.set(b"eth2", &[2; 16]);
    builder.set(b"a", b"");
    builder.remove(b"zz");
    builder.set_number(b"cgc", 128);
    let record = builder.sign(&secret(), &[1; 32]).unwrap();
    assert_eq!(Record::decode(record.encoding()), Ok(record.clone()));
    assert_eq!(Record::from_text(&record.to_text()), Ok(record.clone()));
    let bits: Vec<usize> = (0..70)
        .filter(|at| has_bit(&record, b"attnets", *at))
        .collect();
    assert_eq!(bits, [12, 63]);
    assert!(has_bit(&record, b"syncnets", 2) && !has_bit(&record, b"syncnets", 1));
    assert!(record.bytes(b"zz").is_none() && record.bytes(b"a") == Some(b""));
    assert_eq!(count(&record, b"cgc"), Some(128));
    let fork = fork_id(&record).unwrap();
    assert_eq!(fork.next_epoch, 0x0202020202020202);
    assert_eq!(fork.write(), [2; 16]);

    builder.set(b"much", &[1; 200]);
    assert_eq!(builder.sign(&secret(), &[1; 32]), None);
    assert_eq!(Builder::new(1).sign(&[0; 32], &[1; 32]), None);
}

/// The published bootnodes of four networks.
#[test]
fn bootnodes() {
    let networks = [
        include_str!("data/mainnet.txt"),
        include_str!("data/sepolia.txt"),
        include_str!("data/hoodi.txt"),
        include_str!("data/gnosis.txt"),
    ];
    let mut count = 0;
    let mut forks = 0;
    for network in networks {
        for text in network.lines() {
            let record = Record::from_text(text).unwrap();
            assert_eq!(record.to_text(), text);
            assert!(record.endpoint4().is_some());
            // Some bootnodes serve no one network, and name no fork.
            forks += fork_id(&record).is_some() as usize;
            count += 1;
        }
    }
    assert_eq!((count, forks), (46, 26));
}

#[test]
fn addresses() {
    let v4 = |a, b| Address::V4([a, b, 3, 4]);
    let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 3, 4];
    assert_eq!(Address::read(&mapped), Some(v4(8, 8)));
    assert_eq!(Address::read(&[1; 5]), None);
    assert!(v4(8, 8).may_name(&v4(9, 9)));
    assert!(!v4(8, 8).may_name(&v4(10, 9)) && !v4(8, 8).may_name(&v4(127, 0)));
    assert!(v4(10, 8).may_name(&v4(172, 16)) && !v4(10, 8).may_name(&v4(127, 0)));
    assert!(v4(127, 0).may_name(&v4(127, 0)) && !v4(127, 0).may_name(&v4(224, 0)));
    assert_eq!(v4(8, 8).range(), Address::V4([8, 8, 3, 0]));
    let mut six = [0; 16];
    assert!(Address::V6(six).is_special());
    six[10] = 0xff;
    six[11] = 0xff;
    assert!(Address::V6(six).is_special());
    six[10] = 0;
    six[11] = 0;
    six[15] = 1;
    assert!(Address::V6(six).is_loopback());
    six[0] = 0xfe;
    six[1] = 0x80;
    assert!(Address::V6(six).is_private());
}
