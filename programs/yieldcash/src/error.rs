use anchor_lang::prelude::*;

#[error_code]
pub enum YieldCashError {
    #[msg("Invalid denomination")]
    InvalidDenomination,
    #[msg("Arithmetic overflow")]
    Overflow,
    #[msg("Insufficient funds")]
    InsufficientFunds,
    #[msg("Unauthorized")]
    Unauthorized,
}
