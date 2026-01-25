use anchor_lang::prelude::*;

pub const TREE_DEPTH: usize = 16;
pub const MAX_LEAVES: u32 = 65536;

#[account]
pub struct IncrementalMerkleTree {
    pub filled_subtrees: [[u8; 32]; TREE_DEPTH],
    pub current_root: [u8; 32],
    pub next_index: u32,
}

impl IncrementalMerkleTree {
    pub const SIZE: usize = 8 + (32 * TREE_DEPTH) + 32 + 4;

    pub fn is_full(&self) -> bool {
        self.next_index >= MAX_LEAVES
    }
}

#[account]
pub struct NullifierRegistry {
    pub nullifiers: Vec<[u8; 32]>,
}

impl NullifierRegistry {
    pub fn contains(&self, nullifier: &[u8; 32]) -> bool {
        self.nullifiers.iter().any(|n| n == nullifier)
    }

    pub fn insert(&mut self, nullifier: [u8; 32]) {
        self.nullifiers.push(nullifier);
    }
}
