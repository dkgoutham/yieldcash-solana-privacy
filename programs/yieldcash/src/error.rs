use anchor_lang::prelude::*;

#[error_code]
pub enum YieldCashError {
    #[msg("Invalid denomination amount")]
    InvalidDenomination,
    #[msg("Nullifier has already been spent")]
    NullifierAlreadySpent,
    #[msg("Unknown Merkle root")]
    UnknownMerkleRoot,
    #[msg("Proof verification failed")]
    ProofVerificationFailed,
    #[msg("Timestamp too far in the future")]
    TimestampInFuture,
    #[msg("Timestamp too old")]
    TimestampTooOld,
    #[msg("Merkle tree is full")]
    MerkleTreeFull,
    #[msg("Insufficient SOL in vault")]
    InsufficientVaultBalance,
    #[msg("Arithmetic overflow")]
    ArithmeticOverflow,
}
