use anchor_lang::prelude::*;
use crate::{Escrow, ESCROW_SEED};

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        init,
        payer = authority,
        space = 8 + Escrow::INIT_SPACE,
        seeds = [ESCROW_SEED],
        bump
    )]
    pub escrow: Account<'info, Escrow>,

    pub system_program: Program<'info, System>,
}

pub fn handle_initialize(ctx: Context<Initialize>) -> Result<()> {
    ctx.accounts.escrow.set_inner(Escrow {
        authority: ctx.accounts.authority.key(),
        total_deposits: 0,
        pending_count: 0,
        batch_count: 0,
        bump: ctx.bumps.escrow,
    });
    Ok(())
}
