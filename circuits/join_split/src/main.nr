use dep::poseidon2;

/// Merkle tree depth for note commitments (2^16 = 65,536 leaves)
global TREE_DEPTH: u32 = 16;

/// Scale factor for share precision (1e9)
global SCALE: u64 = 1_000_000_000;

/// Valid denomination: 0.05 SOL in lamports
global DENOM_0_05_SOL: u64 = 50_000_000;
/// Valid denomination: 0.1 SOL in lamports
global DENOM_0_1_SOL: u64 = 100_000_000;
/// Valid denomination: 0.5 SOL in lamports
global DENOM_0_5_SOL: u64 = 500_000_000;
/// Valid denomination: 1 SOL in lamports
global DENOM_1_SOL: u64 = 1_000_000_000;
/// Valid denomination: 5 SOL in lamports
global DENOM_5_SOL: u64 = 5_000_000_000;

/// Represents a UTXO note in the shielded pool
///
/// Notes store shares (not SOL amounts) to enable automatic yield distribution.
/// Commitment = poseidon2(value, asset_type, owner, randomness, denomination)
struct Note {
    /// Amount in shares (for ycSOL) or lamports (for SOL)
    value: u64,
    /// Asset type: 0 = SOL, 1 = ycSOL (staked shares)
    asset_type: u8,
    /// Owner's public key derived as poseidon2(master_secret, 0)
    owner: Field,
    /// Random blinding factor for commitment uniqueness
    randomness: Field,
    /// Denomination index: 0=0.05, 1=0.1, 2=0.5, 3=1, 4=5 SOL
    denomination: u8,
}

/// Input note with Merkle proof for spending
struct InputNote {
    /// The note being spent
    note: Note,
    /// Merkle path siblings from leaf to root
    path: [Field; 16],
    /// Path direction indices (0 = left, 1 = right)
    indices: [u1; 16],
}

/// Computes Merkle root from leaf and authentication path
///
/// Traverses from leaf to root, hashing with siblings based on path indices.
/// index=0 means leaf is left child, index=1 means leaf is right child.
fn compute_merkle_root(leaf: Field, path: [Field; 16], indices: [u1; 16]) -> Field {
    let mut current = leaf;
    for i in 0..16 {
        if indices[i] == 1 {
            current = poseidon2::bn254::hash_2([path[i], current]);
        } else {
            current = poseidon2::bn254::hash_2([current, path[i]]);
        }
    }
    current
}

/// Computes note commitment from note fields
///
/// commitment = poseidon2(value, asset_type, owner, randomness, denomination, 0, 0, 0)
fn compute_commitment(note: Note) -> Field {
    poseidon2::bn254::hash_8([
        note.value as Field,
        note.asset_type as Field,
        note.owner,
        note.randomness,
        note.denomination as Field,
        0,
        0,
        0,
    ])
}

/// Computes nullifier to prevent double-spending
///
/// nullifier = poseidon2(commitment, master_secret)
fn compute_nullifier(commitment: Field, master_secret: Field) -> Field {
    poseidon2::bn254::hash_2([commitment, master_secret])
}

/// Checks if amount is a valid fixed denomination (or zero for dummy notes)
///
/// Valid denominations: 0, 0.05, 0.1, 0.5, 1, 5 SOL
fn is_valid_denomination(amount: u64) -> bool {
    (amount == 0)
        | (amount == DENOM_0_05_SOL)
        | (amount == DENOM_0_1_SOL)
        | (amount == DENOM_0_5_SOL)
        | (amount == DENOM_1_SOL)
        | (amount == DENOM_5_SOL)
}

/// Verifies value conservation: inputs + deposits = outputs + withdrawals
///
/// All values are converted to shares using the current index for fair comparison.
/// This ensures no value is created or destroyed in the transaction.
fn verify_value_conservation(
    in_0_shares: u64,
    in_1_shares: u64,
    out_0_shares: u64,
    out_1_shares: u64,
    public_value_in: u64,
    public_value_out: u64,
    current_index: u64,
) {
    let deposit_shares = (public_value_in as u128 * SCALE as u128) / current_index as u128;
    let withdraw_shares = (public_value_out as u128 * SCALE as u128) / current_index as u128;

    let input_total = in_0_shares as u128 + in_1_shares as u128 + deposit_shares;
    let output_total = out_0_shares as u128 + out_1_shares as u128 + withdraw_shares;

    assert(input_total == output_total);
}

/// Join-Split circuit: 2-in, 2-out UTXO transaction
///
/// This circuit handles all pool operations:
/// - Deposit: dummy inputs -> new note output
/// - Withdraw: note input -> dummy output + SOL
/// - Transfer: note input -> new note output (different owner)
/// - Merge: 2 note inputs -> 1 combined note
/// - Split: 1 note input -> 2 note outputs
///
/// Nullifier = poseidon2(commitment, master_secret)
fn main(
    // Private inputs
    in_0: InputNote,
    in_1: InputNote,
    out_0: Note,
    out_1: Note,
    master_secret: Field,
    // Public inputs
    merkle_root: pub Field,
    nullifier_0: pub Field,
    nullifier_1: pub Field,
    output_commitment_0: pub Field,
    output_commitment_1: pub Field,
    public_value_in: pub u64,
    public_value_out: pub u64,
    current_index: pub u64,
    recipient: pub Field,
) {
    // TODO: Verify input notes exist in Merkle tree (or are dummy)
    // TODO: Verify nullifiers correctly derived from commitment + secret
    // TODO: Verify output commitments correctly formed
    // TODO: Verify value conservation: inputs + deposit = outputs + withdrawal
    // TODO: Verify denomination constraints
}
