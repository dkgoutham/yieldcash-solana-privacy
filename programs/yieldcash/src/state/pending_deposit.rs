use anchor_lang::prelude::*;

#[account]
#[derive(InitSpace)]
pub struct PendingDeposit {
    pub depositor: Pubkey,
    pub amount: u64,
    pub timestamp: i64,
    pub batch_id: u64,
    pub bump: u8,
}
