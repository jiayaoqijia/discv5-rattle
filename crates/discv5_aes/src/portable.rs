// AES-128 in counter mode and GCM, from FIPS 197, NIST SP 800-38A and SP 800-38D.
//
// It works on eight blocks at once, where each of eight words has one bit of every
// byte, so nothing is looked up at a secret place. The substitution is the circuit
// by Boyar and Peralta, "A depth-16 circuit for the AES S-box".
//
// It is proved never to panic, but not that it is what the standards define. A test
// program compares it with ciphers for which that is proved: see `tests/ciphers`.

const BLOCK: usize = 16;
/// How many bytes are worked on at once.
const BATCH: usize = 128;

/// Bit `i` of every byte is in word `i`. In there, byte `j` of a block has the
/// bits `8 j` to `8 j + 7`, one for each block.
type Planes = [u128; 8];

/// The bytes 0, 4, 8 and 12 of each block.
const ROW: u128 = 0x000000ff_000000ff_000000ff_000000ff;

fn to_planes(bytes: &[u8; BATCH]) -> Planes {
    let mut out = [0u128; 8];
    let mut i = 0;
    while i < 128 {
        let place = 8 * (i % 16) + i / 16;
        let mut bit = 0;
        while bit < 8 {
            out[bit] |= ((bytes[i] >> bit & 1) as u128) << place;
            bit += 1;
        }
        i += 1;
    }
    out
}

fn from_planes(planes: &Planes) -> [u8; BATCH] {
    let mut out = [0u8; BATCH];
    let mut i = 0;
    while i < 128 {
        let place = 8 * (i % 16) + i / 16;
        let mut bit = 0;
        while bit < 8 {
            out[i] |= ((planes[bit] >> place & 1) as u8) << bit;
            bit += 1;
        }
        i += 1;
    }
    out
}

/// Puts every byte through the S-box.
fn substitute(q: &mut Planes) {
    let (x0, x1, x2, x3) = (q[7], q[6], q[5], q[4]);
    let (x4, x5, x6, x7) = (q[3], q[2], q[1], q[0]);

    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    let t2 = y12 & y15;
    let t4 = y3 & y6 ^ t2;
    let t6 = y4 & x7 ^ t2;
    let t7 = y13 & y16;
    let t9 = y5 & y1 ^ t7;
    let t11 = y2 & y7 ^ t7;
    let t12 = y9 & y11;
    let t14 = y14 & y17 ^ t12;
    let t16 = y8 & y10 ^ t12;
    let t21 = t4 ^ t14 ^ y20;
    let t22 = t6 ^ t16 ^ y19;
    let t23 = t9 ^ t14 ^ y21;
    let t24 = t11 ^ t16 ^ y18;
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t29 = t25 & t27 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t33 = t31 & t30 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;

    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s3 = t53 ^ t66;
    q[7] = t59 ^ t63;
    q[6] = t64 ^ !s3;
    q[5] = t55 ^ !(t64 ^ t65);
    q[4] = s3;
    q[3] = t51 ^ t66;
    q[2] = t47 ^ t65;
    q[1] = t56 ^ !t62;
    q[0] = t48 ^ !t60;
}

/// Turns row `r` of each block by `r` columns.
fn shift_rows(q: &mut Planes) {
    for plane in q.iter_mut() {
        let x = *plane;
        *plane = x & ROW
            | x.rotate_right(32) & ROW << 8
            | x.rotate_right(64) & ROW << 16
            | x.rotate_right(96) & ROW << 24;
    }
}

/// The next byte of each column in the place of each, around in a circle.
fn next_row(x: u128) -> u128 {
    x >> 8 & !(ROW << 24) | (x & ROW) << 24
}

fn mix_columns(q: &mut Planes) {
    let old = *q;
    let mut sums = [0u128; 8];
    let mut i = 0;
    while i < 8 {
        sums[i] = old[i] ^ next_row(old[i]);
        i += 1;
    }
    i = 0;
    while i < 8 {
        // Twice a byte is the byte shifted, less the polynomial if it overflows.
        let mut twice = if i == 0 { sums[7] } else { sums[i - 1] };
        if i == 1 || i == 3 || i == 4 {
            twice ^= sums[7];
        }
        let next = next_row(old[i]);
        let after = next_row(next);
        q[i] = twice ^ next ^ after ^ next_row(after);
        i += 1;
    }
}

fn add_key(q: &mut Planes, key: &Planes) {
    let mut i = 0;
    while i < 8 {
        q[i] ^= key[i];
        i += 1;
    }
}

/// Puts the four bytes through the S-box. Only the first block of the batch is used,
/// whose byte `i` has the bits `8 i` of the planes.
fn substitute_word(word: [u8; 4]) -> [u8; 4] {
    let mut planes = [0u128; 8];
    let mut i = 0;
    while i < 4 {
        let mut bit = 0;
        while bit < 8 {
            planes[bit] |= ((word[i] >> bit & 1) as u128) << (8 * i);
            bit += 1;
        }
        i += 1;
    }
    substitute(&mut planes);
    let mut out = [0u8; 4];
    let mut j = 0;
    while j < 4 {
        let mut bit = 0;
        while bit < 8 {
            out[j] |= ((planes[bit] >> (8 * j) & 1) as u8) << bit;
            bit += 1;
        }
        j += 1;
    }
    out
}

/// The planes of a batch whose eight blocks are all this one: byte `j` has the bits
/// `8 j` to `8 j + 7`, which are all the same.
fn spread(block: &[u8; BLOCK]) -> Planes {
    let mut out = [0u128; 8];
    let mut j = 0;
    while j < 16 {
        let mut bit = 0;
        while bit < 8 {
            // A mask in place of a branch, since keys are secret.
            let all = 0u128.wrapping_sub((block[j] >> bit & 1) as u128) & 0xff;
            out[bit] |= all << (8 * j);
            bit += 1;
        }
        j += 1;
    }
    out
}

/// The keys of the eleven rounds.
struct Aes {
    keys: [Planes; 11],
}

impl Aes {
    fn new(key: &[u8; 16]) -> Aes {
        let mut words = [[0u8; 4]; 44];
        let mut i = 0;
        while i < 4 {
            words[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
            i += 1;
        }
        let mut constant = 1u8;
        while i < 44 {
            let mut last = words[i - 1];
            if i % 4 == 0 {
                last = substitute_word([last[1], last[2], last[3], last[0]]);
                last[0] ^= constant;
                // These are public.
                constant = constant << 1 ^ if constant >= 0x80 { 0x1b } else { 0 };
            }
            let before = words[i - 4];
            words[i] = [
                before[0] ^ last[0],
                before[1] ^ last[1],
                before[2] ^ last[2],
                before[3] ^ last[3],
            ];
            i += 1;
        }
        let mut keys = [[0u128; 8]; 11];
        let mut round = 0;
        while round < 11 {
            let mut block = [0u8; BLOCK];
            let mut j = 0;
            while j < 16 {
                block[j] = words[4 * round + j / 4][j % 4];
                j += 1;
            }
            keys[round] = spread(&block);
            round += 1;
        }
        Aes { keys }
    }

    fn encrypt_batch(&self, bytes: &[u8; BATCH]) -> [u8; BATCH] {
        let mut q = to_planes(bytes);
        add_key(&mut q, &self.keys[0]);
        let mut round = 1;
        while round < 11 {
            substitute(&mut q);
            shift_rows(&mut q);
            if round < 10 {
                mix_columns(&mut q);
            }
            add_key(&mut q, &self.keys[round]);
            round += 1;
        }
        from_planes(&q)
    }

    fn encrypt(&self, block: u128) -> u128 {
        let bytes = self.encrypt_batch(&counters(block));
        let mut out = 0u128;
        let mut i = 0;
        while i < 16 {
            out = out << 8 | bytes[i] as u128;
            i += 1;
        }
        out
    }

    /// Adds the stream that starts with the block `start` to the data. Only the
    /// last 32 bits of a block count, as in GCM, if `is_short`.
    fn apply(&self, start: u128, is_short: bool, data: &mut [u8]) {
        let mut block = start;
        let mut ready = [0u8; BATCH];
        let mut used = BATCH;
        for byte in data.iter_mut() {
            if used >= 128 {
                let mut blocks = [0u8; BATCH];
                let mut i = 0;
                while i < 128 {
                    blocks[i] = (block >> (120 - 8 * (i % 16))) as u8;
                    if i % 16 == 15 {
                        block = next(block, is_short);
                    }
                    i += 1;
                }
                ready = self.encrypt_batch(&blocks);
                used = 0;
            }
            *byte ^= ready[used];
            used += 1;
        }
    }
}

fn next(block: u128, is_short: bool) -> u128 {
    if is_short {
        let low = (block as u32).wrapping_add(1);
        block >> 32 << 32 | low as u128
    } else {
        block.wrapping_add(1)
    }
}

/// A batch whose first block has this number.
fn counters(block: u128) -> [u8; BATCH] {
    let mut out = [0u8; BATCH];
    let mut i = 0;
    while i < 16 {
        out[i] = (block >> (120 - 8 * i)) as u8;
        i += 1;
    }
    out
}

fn number(bytes: &[u8; BLOCK]) -> u128 {
    u128::from_be_bytes(*bytes)
}

/// Encrypts or decrypts `data` with AES-128 in counter mode.
pub fn mask(key: &[u8; 16], start: &[u8; 16], data: &mut [u8]) {
    Aes::new(key).apply(number(start), false, data);
}

/// The product in GCM's field, where the first bit is that of the number one.
fn multiply(a: u128, b: u128) -> u128 {
    let mut out = 0u128;
    let mut b = b;
    let mut i = 0u32;
    while i < 128 {
        // Masks in place of branches, since the numbers are secret.
        let bit = a >> (127 - i) & 1;
        out ^= b & 0u128.wrapping_sub(bit);
        let low = b & 1;
        b = b >> 1 ^ 0u128.wrapping_sub(low) & (0xe1 << 120);
        i += 1;
    }
    out
}

/// Adds data to GCM's hash, with zeros up to a whole block.
fn absorb(hash: u128, key: u128, data: &[u8]) -> u128 {
    let mut hash = hash;
    let mut block = 0u128;
    let mut count = 0usize;
    for byte in data {
        block = block << 8 | *byte as u128;
        count += 1;
        if count >= 16 {
            hash = multiply(hash ^ block, key);
            block = 0;
            count = 0;
        }
    }
    if count > 0 {
        while count < 16 {
            block <<= 8;
            count += 1;
        }
        hash = multiply(hash ^ block, key);
    }
    hash
}

/// The block that a nonce's stream starts with. It hides the tag.
fn first_block(nonce: &[u8; 12]) -> u128 {
    let mut out = 0u128;
    let mut i = 0;
    while i < 12 {
        out = out << 8 | nonce[i] as u128;
        i += 1;
    }
    out << 32 | 1
}

fn tag(aes: &Aes, first: u128, ad: &[u8], text: &[u8]) -> [u8; 16] {
    let key = aes.encrypt(0);
    let hash = absorb(absorb(0, key, ad), key, text);
    let bits = (ad.len() as u128).wrapping_mul(8) << 64 | (text.len() as u128).wrapping_mul(8);
    let hash = multiply(hash ^ bits, key);
    (hash ^ aes.encrypt(first)).to_be_bytes()
}

/// Encrypts `text` in place with AES-128-GCM, and gives the tag of it and of `ad`.
pub fn seal(key: &[u8; 16], nonce: &[u8; 12], ad: &[u8], text: &mut [u8]) -> Option<[u8; 16]> {
    let aes = Aes::new(key);
    let first = first_block(nonce);
    aes.apply(next(first, true), true, text);
    Some(tag(&aes, first, ad, text))
}

/// Decrypts `text` in place, if the tag is right. Otherwise it leaves it alone, and
/// gives false.
pub fn open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    ad: &[u8],
    text: &mut [u8],
    known: &[u8; 16],
) -> bool {
    let aes = Aes::new(key);
    let first = first_block(nonce);
    if number(&tag(&aes, first, ad, text)) ^ number(known) != 0 {
        return false;
    }
    aes.apply(next(first, true), true, text);
    true
}
