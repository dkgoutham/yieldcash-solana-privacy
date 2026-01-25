pub const SCALE: u128 = 1_000_000_000;

pub const DENOM_0_05_SOL: u64 = 50_000_000;
pub const DENOM_0_1_SOL: u64 = 100_000_000;
pub const DENOM_0_5_SOL: u64 = 500_000_000;
pub const DENOM_1_SOL: u64 = 1_000_000_000;
pub const DENOM_5_SOL: u64 = 5_000_000_000;

pub const VALID_DENOMINATIONS: [u64; 5] = [
    DENOM_0_05_SOL,
    DENOM_0_1_SOL,
    DENOM_0_5_SOL,
    DENOM_1_SOL,
    DENOM_5_SOL,
];

pub const DEFAULT_BUFFER_RATIO: u8 = 15;

pub const POOL_SEED: &[u8] = b"shielded_pool";
pub const MERKLE_SEED: &[u8] = b"merkle_tree";
pub const NULLIFIER_SEED: &[u8] = b"nullifier_registry";
pub const SOL_VAULT_SEED: &[u8] = b"sol_vault";
pub const MSOL_VAULT_SEED: &[u8] = b"msol_vault";

pub const DUMMY_COMMITMENT: [u8; 32] = [0u8; 32];

pub fn is_valid_denomination(amount: u64) -> bool {
    amount == 0 || VALID_DENOMINATIONS.contains(&amount)
}
