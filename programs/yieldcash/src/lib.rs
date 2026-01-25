use anchor_lang::prelude::*;

pub mod constants;
pub mod error;
pub mod state;

use state::*;
use constants::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod yieldcash {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let pool = &mut ctx.accounts.pool;
        pool.bump = ctx.bumps.pool;
        pool.leaf_count = 0;
        pool.current_root_index = 0;
        pool.buffer_ratio = DEFAULT_BUFFER_RATIO;
        pool.total_shares = 0;
        pool.immutable = true;
        Ok(())
    }

    pub fn deposit(_ctx: Context<Deposit>, _params: DepositParams) -> Result<()> {
        Ok(())
    }

    pub fn withdraw(_ctx: Context<Withdraw>, _params: WithdrawParams) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = ShieldedPool::SIZE,
        seeds = [POOL_SEED],
        bump
    )]
    pub pool: Account<'info, ShieldedPool>,

    #[account(mut)]
    pub authority: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct DepositParams {
    pub proof: Vec<u8>,
    pub output_commitment: [u8; 32],
    pub deposit_amount: u64,
    pub current_index: u64,
    pub current_timestamp: u64,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(
        mut,
        seeds = [POOL_SEED],
        bump = pool.bump
    )]
    pub pool: Account<'info, ShieldedPool>,

    #[account(mut)]
    pub depositor: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct WithdrawParams {
    pub proof: Vec<u8>,
    pub merkle_root: [u8; 32],
    pub nullifier: [u8; 32],
    pub change_commitment: [u8; 32],
    pub withdrawal_amount: u64,
    pub current_index: u64,
    pub current_timestamp: u64,
    pub recipient: Pubkey,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(
        mut,
        seeds = [POOL_SEED],
        bump = pool.bump
    )]
    pub pool: Account<'info, ShieldedPool>,

    #[account(mut)]
    pub withdrawer: Signer<'info>,

    pub system_program: Program<'info, System>,
}
