//! Randomised tests: a generator of the crate's own that mutates valid
//! inputs into malformed ones, for every parser of what the system gives
//! and every table the crate keeps. Each test checks that nothing panics
//! and that no bound is passed.
//!
//! The generator is seeded, so a failure repeats. `NETHERTUN_FUZZ_ROUNDS`
//! sets the rounds of each test; the default keeps `cargo test` quick.

/// A small, seeded generator: `SplitMix64`.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Returns a number below `n`, which must not be 0.
    pub(crate) fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap_or(1)).unwrap_or(0)
    }

    pub(crate) fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// Returns the rounds of each randomised test.
pub(crate) fn rounds() -> usize {
    std::env::var("NETHERTUN_FUZZ_ROUNDS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(20_000)
}

/// Returns `sample` with one to four random mutations: bytes flipped or
/// set to an edge value, the input cut or grown, a part repeated, or
/// 16-bit and 32-bit fields, such as lengths, set to edge values.
pub(crate) fn mutate(rng: &mut Rng, sample: &[u8]) -> Vec<u8> {
    let mut m = sample.to_vec();
    for _ in 0..=rng.below(4) {
        let len = m.len().max(1);
        match rng.below(8) {
            0 => {
                let i = rng.below(len);
                if let Some(b) = m.get_mut(i) {
                    *b ^= 1 << rng.below(8);
                }
            }
            1 => {
                let i = rng.below(len);
                let edge = [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff][rng.below(6)];
                if let Some(b) = m.get_mut(i) {
                    *b = edge;
                }
            }
            2 => m.truncate(rng.below(len + 1)),
            3 => {
                for _ in 0..rng.below(64) {
                    m.push(rng.byte());
                }
            }
            4 => {
                let at = rng.below(len);
                let end = (at + rng.below(32)).min(m.len());
                let part = m.get(at..end).map(<[u8]>::to_vec).unwrap_or_default();
                m.extend(part);
            }
            5 => {
                let i = rng.below(len);
                let edge: [u8; 2] = [[0, 0], [0xff, 0xff], [0, 1], [4, 0], [0x10, 0]][rng.below(5)];
                for (k, b) in edge.iter().enumerate() {
                    if let Some(x) = m.get_mut(i + k) {
                        *x = *b;
                    }
                }
            }
            6 => {
                let i = rng.below(len);
                let edge = [0u32, 1, 4, 16, 0xffff, 0xffff_ffff, 0x8000_0000][rng.below(7)];
                for (k, b) in edge.to_ne_bytes().iter().enumerate() {
                    if let Some(x) = m.get_mut(i + k) {
                        *x = *b;
                    }
                }
            }
            _ => {
                let i = rng.below(len);
                let n = rng.below(16);
                for k in 0..n {
                    if let Some(x) = m.get_mut(i + k) {
                        *x = rng.byte();
                    }
                }
            }
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generator_repeats_and_mutates() {
        let (mut a, mut b) = (Rng::new(7), Rng::new(7));
        assert_eq!(a.next(), b.next());
        let sample = [1u8; 40];
        let mut changed = 0;
        for _ in 0..100 {
            if mutate(&mut a, &sample) != sample {
                changed += 1;
            }
        }
        assert!(changed > 50);
    }

    #[test]
    fn descriptions_from_text_never_panic() {
        let mut rng = Rng::new(1);
        let samples: [&[u8]; 4] = [
            b"10.7.0.1/24",
            b"fd00::1/64",
            b"0.0.0.0/0",
            b"::ffff:1.2.3.4/128",
        ];
        for _ in 0..rounds() {
            let i = rng.below(samples.len());
            let s = samples[i];
            let m = mutate(&mut rng, s);
            let text = String::from_utf8_lossy(&m);
            let _ = text.parse::<crate::Prefix>();
            if let Ok(r) = text.parse::<crate::Route>() {
                assert!(r.destination().prefix_len() <= 128);
            }
        }
    }
}
