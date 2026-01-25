use anchor_lang::prelude::*;

pub const ROOT_HISTORY_SIZE: usize = 32;

#[account]
#[derive(Default)]
pub struct ShieldedPool {
    pub root_history: [[u8; 32]; ROOT_HISTORY_SIZE],
    pub current_root_index: u8,
    pub leaf_count: u32,
    pub bump: u8,
    pub sol_vault_bump: u8,
    pub msol_vault_bump: u8,
    pub buffer_ratio: u8,
    pub total_shares: u128,
    pub immutable: bool,
}

impl ShieldedPool {
    pub const SIZE: usize = 8 + (32 * ROOT_HISTORY_SIZE) + 1 + 4 + 1 + 1 + 1 + 1 + 16 + 1;

    pub fn current_root(&self) -> [u8; 32] {
        self.root_history[self.current_root_index as usize]
    }

    pub fn is_known_root(&self, root: &[u8; 32]) -> bool {
        if root == &[0u8; 32] {
            return self.leaf_count == 0;
        }
        self.root_history.iter().any(|r| r == root)
    }

    pub fn push_root(&mut self, root: [u8; 32]) {
        self.current_root_index = ((self.current_root_index as usize + 1) % ROOT_HISTORY_SIZE) as u8;
        self.root_history[self.current_root_index as usize] = root;
    }
}
