use anchor_lang::prelude::*;

pub mod constants;
pub mod error;
pub mod state;
pub mod utils;

use state::*;
use constants::*;
use utils::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod yieldcash {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let pool = &mut ctx.accounts.pool;
        let merkle_tree = &mut ctx.accounts.merkle_tree;
        let nullifier_registry = &mut ctx.accounts.nullifier_registry;

        let empty_root = compute_empty_root();

        pool.root_history[0] = empty_root;
        pool.current_root_index = 0;
        pool.leaf_count = 0;
        pool.bump = ctx.bumps.pool;
        pool.sol_vault_bump = ctx.bumps.sol_vault;
        pool.msol_vault_bump = ctx.bumps.msol_vault;
        pool.buffer_ratio = DEFAULT_BUFFER_RATIO;
        pool.total_shares = 0;
        pool.immutable = true;

        merkle_tree.current_root = empty_root;
        merkle_tree.next_index = 0;
        for i in 0..TREE_DEPTH {
            merkle_tree.filled_subtrees[i] = ZEROS[i];
        }

        nullifier_registry.nullifiers = Vec::new();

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

    #[account(
        init,
        payer = authority,
        space = IncrementalMerkleTree::SIZE,
        seeds = [MERKLE_SEED],
        bump
    )]
    pub merkle_tree: Account<'info, IncrementalMerkleTree>,

    #[account(
        init,
        payer = authority,
        space = 8 + 4 + 32 * 1000,
        seeds = [NULLIFIER_SEED],
        bump
    )]
    pub nullifier_registry: Account<'info, NullifierRegistry>,

    #[account(
        seeds = [SOL_VAULT_SEED],
        bump
    )]
    pub sol_vault: SystemAccount<'info>,

    #[account(
        seeds = [MSOL_VAULT_SEED],
        bump
    )]
    pub msol_vault: SystemAccount<'info>,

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
