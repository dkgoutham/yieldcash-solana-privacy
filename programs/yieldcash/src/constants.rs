pub const ESCROW_SEED: &[u8] = b"escrow";
pub const PENDING_SEED: &[u8] = b"pending";

pub const DENOMINATIONS: [u64; 4] = [
    100_000_000,   // 0.1 SOL
    500_000_000,   // 0.5 SOL
    1_000_000_000, // 1 SOL
    5_000_000_000, // 5 SOL
];

pub fn is_valid_denomination(amount: u64) -> bool {
    DENOMINATIONS.contains(&amount)
}
