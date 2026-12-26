//! Salted 12-byte prefix Bloom filter and bucket table for exact whole-token leak lookup.
//!
//! Secret bytes are NEVER copied out of page-locked buffers into this index; it stores only
//! session-salted 64-bit prefix digests and non-secret vault handle lookup keys.

use std::collections::HashMap;

use zeroize::Zeroizing;

use super::leak_check::MIN_VAULT_CHECK_SECRET_LEN;
use crate::domain::salt::SessionSalt;

const BLOOM_WORDS: usize = 256;
const BLOOM_MASK: u16 = 0x3fff;

pub(super) struct LeakPrefixIndex {
    keys: Zeroizing<[u64; 2]>,
    bloom: [u64; BLOOM_WORDS],
    buckets: HashMap<u64, Vec<String>>,
}

impl LeakPrefixIndex {
    pub(super) fn new(salt: &SessionSalt, generation: u16) -> Self {
        let mac = Zeroizing::new(salt.derive_scoped_cap_mac(
            generation,
            "broxy-leak-prefix-index-v1",
            "",
        ));
        let [
            a0, a1, a2, a3, a4, a5, a6, a7,
            b0, b1, b2, b3, b4, b5, b6, b7,
            ..,
        ] = *mac;
        let k0 = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
        let k1 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        Self {
            keys: Zeroizing::new([k0, k1]),
            bloom: [0; BLOOM_WORDS],
            buckets: HashMap::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub(super) fn insert(&mut self, key: &str, needle: &[u8]) {
        let Some(prefix) = needle.first_chunk::<MIN_VAULT_CHECK_SECRET_LEN>() else {
            return;
        };
        let digest = hash_prefix_12(*self.keys, prefix);
        set_bloom_bits(&mut self.bloom, digest);
        let bucket = self.buckets.entry(digest).or_default();
        if !bucket.iter().any(|existing| existing == key) {
            bucket.push(key.to_owned());
        }
    }

    pub(super) fn remove(&mut self, key: &str, needle: &[u8]) {
        let Some(prefix) = needle.first_chunk::<MIN_VAULT_CHECK_SECRET_LEN>() else {
            return;
        };
        let digest = hash_prefix_12(*self.keys, prefix);
        let empty = match self.buckets.get_mut(&digest) {
            Some(bucket) => {
                bucket.retain(|existing| existing != key);
                bucket.is_empty()
            }
            None => false,
        };
        if empty {
            let _removed = self.buckets.remove(&digest);
        }
    }

    pub(super) fn rebuild_bloom(&mut self) {
        self.bloom = [0; BLOOM_WORDS];
        for &digest in self.buckets.keys() {
            set_bloom_bits(&mut self.bloom, digest);
        }
    }

    pub(super) fn candidates_for(
        &self,
        window: &[u8; MIN_VAULT_CHECK_SECRET_LEN],
    ) -> Option<&[String]> {
        let digest = hash_prefix_12(*self.keys, window);
        if !bloom_contains(&self.bloom, digest) {
            return None;
        }
        self.buckets.get(&digest).map(Vec::as_slice)
    }
}

fn fold_mul(a: u64, b: u64) -> u64 {
    let prod = u128::from(a).wrapping_mul(u128::from(b));
    let [
        l0, l1, l2, l3, l4, l5, l6, l7,
        h0, h1, h2, h3, h4, h5, h6, h7,
    ] = prod.to_le_bytes();
    u64::from_le_bytes([l0, l1, l2, l3, l4, l5, l6, l7])
        ^ u64::from_le_bytes([h0, h1, h2, h3, h4, h5, h6, h7])
}

fn hash_prefix_12(keys: [u64; 2], prefix: &[u8; MIN_VAULT_CHECK_SECRET_LEN]) -> u64 {
    let [k0, k1] = keys;
    let &[b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11] = prefix;
    let lo = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let hi = u64::from(u32::from_le_bytes([b8, b9, b10, b11]));
    let mixed = fold_mul(lo ^ k0, (hi ^ k1) | (1u64 << 63));
    fold_mul(mixed ^ hi ^ k0, k1 | 1)
}

fn bloom_coords(digest: u64) -> [(usize, u64); 2] {
    let [b0, b1, b2, b3, ..] = digest.to_le_bytes();
    let p1 = usize::from(u16::from_le_bytes([b0, b1]) & BLOOM_MASK);
    let p2 = usize::from(u16::from_le_bytes([b2, b3]) & BLOOM_MASK);
    [(p1 >> 6, 1u64 << (p1 & 63)), (p2 >> 6, 1u64 << (p2 & 63))]
}

fn set_bloom_bits(bloom: &mut [u64; BLOOM_WORDS], digest: u64) {
    for (word, mask) in bloom_coords(digest) {
        if let Some(slot) = bloom.get_mut(word) {
            *slot |= mask;
        }
    }
}

fn bloom_contains(bloom: &[u64; BLOOM_WORDS], digest: u64) -> bool {
    let [(w1, m1), (w2, m2)] = bloom_coords(digest);
    bloom.get(w1).is_some_and(|&word| word & m1 != 0)
        && bloom.get(w2).is_some_and(|&word| word & m2 != 0)
}
