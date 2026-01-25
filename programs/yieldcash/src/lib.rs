//! YieldCash: DeFi-Composable Privacy Pools on Solana
//!
//! A yield-bearing shielded pool implementing the UTXO privacy model
//! with Merkle tree commitments, nullifiers for double-spend prevention,
//! and selective compliance disclosure via ZK proofs.
//!
//! # Architecture
//!
//! - **Shielded Pool**: Stores note commitments in a Merkle tree
//! - **Join-Split Pattern**: 2-in, 2-out UTXO model for all operations
//! - **Yield Generation**: Pool funds stake to Marinade for yield
//! - **MEV Protection**: Optional Arcium batching for large withdrawals

use anchor_lang::prelude::*;
use anchor_lang::system_program;

pub mod constants;
pub mod error;
pub mod state;
pub mod utils;

use constants::*;
use error::YieldCashError;
use state::*;
use utils::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod yieldcash {
    use super::*;

    /// Initializes the shielded pool with empty Merkle tree and vaults.
    ///
    /// Creates all required accounts:
    /// - ShieldedPool: Main state with root history and share accounting
    /// - IncrementalMerkleTree: Stores note commitments
    /// - NullifierRegistry: Tracks spent nullifiers
    /// - SOL/mSOL vault PDAs: For holding deposited funds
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
        merkle_tree.filled_subtrees.copy_from_slice(&ZEROS);

        nullifier_registry.nullifiers = Vec::new();

        Ok(())
    }

    /// Deposits SOL into the shielded pool and creates a new note commitment.
    ///
    /// # Flow
    /// 1. Validates denomination is one of the fixed tiers (0.05, 0.1, 0.5, 1, 5 SOL)
    /// 2. Validates timestamp is within acceptable bounds
    /// 3. Verifies the ZK proof (placeholder - actual verification via CPI)
    /// 4. Transfers SOL from depositor to vault
    /// 5. Inserts note commitment into Merkle tree
    /// 6. Updates pool state (root history, leaf count, shares)
    ///
    /// # Arguments
    /// * `params` - Deposit parameters including proof, commitment, and amount
    pub fn deposit(ctx: Context<Deposit>, params: DepositParams) -> Result<()> {
        // 1. Verify valid denomination
        require!(
            is_valid_denomination(params.deposit_amount),
            YieldCashError::InvalidDenomination
        );

        // 2. Validate timestamp bounds
        let clock = Clock::get()?;
        let chain_ts = clock.unix_timestamp;
        let proof_ts = params.current_timestamp as i64;

        require!(
            proof_ts <= chain_ts + TIMESTAMP_MAX_FUTURE,
            YieldCashError::TimestampInFuture
        );
        require!(
            proof_ts >= chain_ts - TIMESTAMP_MAX_PAST,
            YieldCashError::TimestampTooOld
        );

        // 3. Verify ZK proof
        // TODO: Implement CPI to Sunspot verifier program
        // For now, we trust the proof bytes are valid
        // verify_join_split_proof(&ctx.accounts.verifier_program, &params)?;

        // 4. Transfer SOL from depositor to vault
        let transfer_ctx = CpiContext::new(
            ctx.accounts.system_program.to_account_info(),
            system_program::Transfer {
                from: ctx.accounts.depositor.to_account_info(),
                to: ctx.accounts.sol_vault.to_account_info(),
            },
        );
        system_program::transfer(transfer_ctx, params.deposit_amount)?;

        // 5. Insert commitment into Merkle tree
        let merkle_tree = &mut ctx.accounts.merkle_tree;
        let new_root = insert_leaf(merkle_tree, params.output_commitment)?;

        // 6. Update pool state
        let pool = &mut ctx.accounts.pool;
        pool.push_root(new_root);
        pool.leaf_count = merkle_tree.next_index;

        // 7. Calculate and add shares: shares = deposit_amount * SCALE / current_index
        let index = params.current_index.max(SCALE as u64) as u128;
        let shares_minted = (params.deposit_amount as u128)
            .checked_mul(SCALE)
            .and_then(|v| v.checked_div(index))
            .ok_or(YieldCashError::ArithmeticOverflow)?;

        pool.total_shares = pool
            .total_shares
            .checked_add(shares_minted)
            .ok_or(YieldCashError::ArithmeticOverflow)?;

        Ok(())
    }

    /// Withdraws SOL from the shielded pool by spending a note.
    ///
    /// Placeholder implementation - full logic in Task 2.4.
    pub fn withdraw(_ctx: Context<Withdraw>, _params: WithdrawParams) -> Result<()> {
        Ok(())
    }
}

/// Accounts required for pool initialization.
#[derive(Accounts)]
pub struct Initialize<'info> {
    /// Main pool state account (PDA).
    #[account(
        init,
        payer = authority,
        space = ShieldedPool::SIZE,
        seeds = [POOL_SEED],
        bump
    )]
    pub pool: Account<'info, ShieldedPool>,

    /// Incremental Merkle tree for note commitments (PDA).
    #[account(
        init,
        payer = authority,
        space = IncrementalMerkleTree::SIZE,
        seeds = [MERKLE_SEED],
        bump
    )]
    pub merkle_tree: Account<'info, IncrementalMerkleTree>,

    /// Registry for tracking spent nullifiers (PDA).
    #[account(
        init,
        payer = authority,
        space = 8 + 4 + 32 * 1000,
        seeds = [NULLIFIER_SEED],
        bump
    )]
    pub nullifier_registry: Account<'info, NullifierRegistry>,

    /// SOL vault PDA for holding deposited funds.
    #[account(
        seeds = [SOL_VAULT_SEED],
        bump
    )]
    pub sol_vault: SystemAccount<'info>,

    /// mSOL vault PDA for holding staked funds.
    #[account(
        seeds = [MSOL_VAULT_SEED],
        bump
    )]
    pub msol_vault: SystemAccount<'info>,

    /// Transaction fee payer and initial authority.
    #[account(mut)]
    pub authority: Signer<'info>,

    pub system_program: Program<'info, System>,
}

/// Parameters for the deposit instruction.
#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct DepositParams {
    /// ZK proof bytes from the join-split circuit.
    pub proof: Vec<u8>,

    /// Commitment hash for the new note being created.
    pub output_commitment: [u8; 32],

    /// Amount of SOL to deposit (must be valid denomination).
    pub deposit_amount: u64,

    /// Current share index (TVL / total_shares * SCALE).
    pub current_index: u64,

    /// Unix timestamp used in the proof (must be recent).
    pub current_timestamp: u64,
}

/// Accounts required for depositing SOL.
#[derive(Accounts)]
pub struct Deposit<'info> {
    /// Pool state to update root history and shares.
    #[account(
        mut,
        seeds = [POOL_SEED],
        bump = pool.bump
    )]
    pub pool: Account<'info, ShieldedPool>,

    /// Merkle tree to insert the new commitment.
    #[account(
        mut,
        seeds = [MERKLE_SEED],
        bump
    )]
    pub merkle_tree: Account<'info, IncrementalMerkleTree>,

    /// SOL vault to receive the deposit.
    /// CHECK: PDA verified by seeds, receives SOL transfer.
    #[account(
        mut,
        seeds = [SOL_VAULT_SEED],
        bump = pool.sol_vault_bump
    )]
    pub sol_vault: SystemAccount<'info>,

    /// User depositing SOL.
    #[account(mut)]
    pub depositor: Signer<'info>,

    pub system_program: Program<'info, System>,
}

/// Parameters for the withdraw instruction.
#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct WithdrawParams {
    /// ZK proof bytes from the join-split circuit.
    pub proof: Vec<u8>,

    /// Merkle root the proof was generated against.
    pub merkle_root: [u8; 32],

    /// Nullifier for the note being spent.
    pub nullifier: [u8; 32],

    /// Commitment for the change note (if any).
    pub change_commitment: [u8; 32],

    /// Amount of SOL to withdraw (must be valid denomination).
    pub withdrawal_amount: u64,

    /// Current share index.
    pub current_index: u64,

    /// Unix timestamp used in the proof.
    pub current_timestamp: u64,

    /// Recipient address for the withdrawn SOL.
    pub recipient: Pubkey,
}

/// Accounts required for withdrawing SOL.
#[derive(Accounts)]
pub struct Withdraw<'info> {
    /// Pool state to verify root and update shares.
    #[account(
        mut,
        seeds = [POOL_SEED],
        bump = pool.bump
    )]
    pub pool: Account<'info, ShieldedPool>,

    /// User initiating the withdrawal.
    #[account(mut)]
    pub withdrawer: Signer<'info>,

    pub system_program: Program<'info, System>,
}
