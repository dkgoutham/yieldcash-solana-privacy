pub mod constants;
pub mod error;
pub mod instructions;
pub mod state;

use anchor_lang::prelude::*;

pub use constants::*;
pub use error::*;
pub use instructions::*;
pub use state::*;

declare_id!("G37Zq96aAZXoQeSJHCTe5etMJdxBgnm9Jjcipnxiqrko");

#[program]
pub mod yieldcash {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        handle_initialize(ctx)
    }

    pub fn receive_deposit(ctx: Context<ReceiveDeposit>, amount: u64) -> Result<()> {
        handle_receive_deposit(ctx, amount)
    }
}
