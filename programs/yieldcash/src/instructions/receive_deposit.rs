use anchor_lang::prelude::*;
use anchor_lang::system_program::{transfer, Transfer};
use crate::{Escrow, PendingDeposit, YieldCashError, ESCROW_SEED, PENDING_SEED, is_valid_denomination};

#[derive(Accounts)]
#[instruction(amount: u64)]
pub struct ReceiveDeposit<'info> {
    #[account(mut)]
    pub depositor: Signer<'info>,

    #[account(mut, seeds = [ESCROW_SEED], bump = escrow.bump)]
    pub escrow: Account<'info, Escrow>,

    #[account(
        init,
        payer = depositor,
        space = 8 + PendingDeposit::INIT_SPACE,
        seeds = [PENDING_SEED, depositor.key().as_ref(), &escrow.pending_count.to_le_bytes()],
        bump
    )]
    pub pending_deposit: Account<'info, PendingDeposit>,

    pub system_program: Program<'info, System>,
}

pub fn handle_receive_deposit(ctx: Context<ReceiveDeposit>, amount: u64) -> Result<()> {
    require!(is_valid_denomination(amount), YieldCashError::InvalidDenomination);

    transfer(
        CpiContext::new(
            ctx.accounts.system_program.to_account_info(),
            Transfer {
                from: ctx.accounts.depositor.to_account_info(),
                to: ctx.accounts.escrow.to_account_info(),
            },
        ),
        amount,
    )?;

    let escrow = &mut ctx.accounts.escrow;
    ctx.accounts.pending_deposit.set_inner(PendingDeposit {
        depositor: ctx.accounts.depositor.key(),
        amount,
        timestamp: Clock::get()?.unix_timestamp,
        batch_id: escrow.batch_count,
        bump: ctx.bumps.pending_deposit,
    });

    escrow.total_deposits = escrow.total_deposits.checked_add(amount)
        .ok_or(YieldCashError::Overflow)?;
    escrow.pending_count = escrow.pending_count.checked_add(1)
        .ok_or(YieldCashError::Overflow)?;

    Ok(())
}
