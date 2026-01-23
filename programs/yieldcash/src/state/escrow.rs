use anchor_lang::prelude::*;

#[account]
#[derive(InitSpace)]
pub struct Escrow {
    pub authority: Pubkey,
    pub total_deposits: u64,
    pub pending_count: u64,
    pub batch_count: u64,
    pub bump: u8,
}
