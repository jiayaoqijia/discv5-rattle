use discv5_hashes::keccak256;

/// Random numbers that nobody can foretell without the seed.
pub struct Random {
    seed: [u8; 32],
    count: u64,
}

impl Random {
    pub fn new(seed: &[u8; 32]) -> Random {
        Random {
            seed: *seed,
            count: 0,
        }
    }

    pub fn take(&mut self) -> [u8; 32] {
        self.count = self.count.wrapping_add(1);
        let mut text = self.seed.to_vec();
        text.extend_from_slice(&self.count.to_be_bytes());
        keccak256(&text)
    }

    pub fn number(&mut self) -> u64 {
        let [a, b, c, d, e, f, g, h, ..] = self.take();
        u64::from_be_bytes([a, b, c, d, e, f, g, h])
    }

    pub fn sixteen(&mut self) -> [u8; 16] {
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, ..] = self.take();
        [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p]
    }

    /// A nonce, which has a part that counts, so that none comes twice.
    pub fn nonce(&mut self) -> [u8; 12] {
        let [a, b, c, d, e, f, g, h, ..] = self.take();
        let [_, _, _, _, i, j, k, l] = self.count.to_be_bytes();
        [i, j, k, l, a, b, c, d, e, f, g, h]
    }
}
