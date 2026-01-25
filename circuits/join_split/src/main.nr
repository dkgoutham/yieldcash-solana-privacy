//! 2-input, 2-output UTXO circuit for shielded deposits, withdrawals, transfers, merges, and splits.
//!
//! Inspired by Zcash Sapling and Tornado Cash Nova. Guarantees nullifier uniqueness,
//! Merkle membership, value conservation, fixed denominations, and timestamped notes.

use dep::poseidon2;

// ============================================================================
// Constants
// ============================================================================

/// Precision multiplier for share <-> lamport math (1e9).
global SCALE: u64 = 1_000_000_000;

/// Ceiling for note values to prevent u128 overflow (2^63 - 1).
global MAX_VALUE: u64 = 9_223_372_036_854_775_807;

/// Allowed public deposit/withdraw amounts (lamports). Zero is implicitly valid for dummy notes.
global VALID_DENOMINATIONS: [u64; 5] = [
    50_000_000,    // 0.05 SOL
    100_000_000,   // 0.1 SOL
    500_000_000,   // 0.5 SOL
    1_000_000_000, // 1 SOL
    5_000_000_000, // 5 SOL
];

// ============================================================================
// Data Structures
// ============================================================================

/// UTXO preimage. Commitment uses chained `hash_2`:
/// ```text
/// value_commit = hash_2(hash_2(value, asset_type), hash_2(denomination, timestamp))
/// commitment   = hash_2(hash_2(value_commit, owner), randomness)
/// ```
struct Note {
    value: u64,
    /// 0 = SOL, 1 = ycSOL.
    asset_type: u8,
    owner: Field,
    randomness: Field,
    /// Index into `VALID_DENOMINATIONS`.
    denomination: u8,
    timestamp: u64,
}

/// A spendable note bundled with its 16-level Merkle proof.
struct InputNote {
    note: Note,
    path: [Field; 16],
    /// `indices[i] == 1` means current node is right child at level `i`.
    indices: [u1; 16],
}

// ============================================================================
// Cryptographic Functions
// ============================================================================

/// Walks a 16-level Merkle path from `leaf` to root.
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

/// Produces a hiding commitment via chained `hash_2`.
fn compute_commitment(note: Note) -> Field {
    let value_hash = poseidon2::bn254::hash_2([note.value as Field, note.asset_type as Field]);
    let time_hash = poseidon2::bn254::hash_2([note.denomination as Field, note.timestamp as Field]);
    let value_commit = poseidon2::bn254::hash_2([value_hash, time_hash]);

    let owner_hash = poseidon2::bn254::hash_2([value_commit, note.owner]);
    poseidon2::bn254::hash_2([owner_hash, note.randomness])
}

/// Derives a nullifier that uniquely identifies a spent note: `hash_2([commitment, secret])`.
fn compute_nullifier(commitment: Field, master_secret: Field) -> Field {
    poseidon2::bn254::hash_2([commitment, master_secret])
}

/// Derives a public key from a master secret: `hash_2([secret, 0])`.
fn compute_owner_pubkey(master_secret: Field) -> Field {
    poseidon2::bn254::hash_2([master_secret, 0])
}

// ============================================================================
// Validation Functions
// ============================================================================

/// Returns `true` if `amount` is zero or matches a standard denomination.
fn is_valid_denomination(amount: u64) -> bool {
    let mut valid = amount == 0;
    for i in 0..5 {
        valid = valid | (amount == VALID_DENOMINATIONS[i]);
    }
    valid
}

/// Zero-value placeholder used to pad the fixed 2-in / 2-out structure.
fn is_dummy_note(note: Note) -> bool {
    note.value == 0
}

/// Asserts `inputs + deposits == outputs + withdrawals` after share conversion.
///
/// # Panics
/// - `current_index == 0`
/// - Any value exceeds `MAX_VALUE`
/// - Conservation violated
fn verify_value_conservation(
    in_0_shares: u64,
    in_1_shares: u64,
    out_0_shares: u64,
    out_1_shares: u64,
    public_value_in: u64,
    public_value_out: u64,
    current_index: u64,
) {
    assert(current_index != 0);

    assert(in_0_shares <= MAX_VALUE);
    assert(in_1_shares <= MAX_VALUE);
    assert(out_0_shares <= MAX_VALUE);
    assert(out_1_shares <= MAX_VALUE);
    assert(public_value_in <= MAX_VALUE);
    assert(public_value_out <= MAX_VALUE);

    let deposit_shares = (public_value_in as u128 * SCALE as u128) / current_index as u128;
    let withdraw_shares = (public_value_out as u128 * SCALE as u128) / current_index as u128;

    let input_total = in_0_shares as u128 + in_1_shares as u128 + deposit_shares;
    let output_total = out_0_shares as u128 + out_1_shares as u128 + withdraw_shares;

    assert(input_total == output_total);
}

/// Validates ownership, Merkle membership, and nullifier for a real note.
/// For dummy notes, only enforces `expected_nullifier == 0`.
fn verify_input_note(
    input: InputNote,
    master_secret: Field,
    merkle_root: Field,
    expected_nullifier: Field,
    owner_pubkey: Field,
) {
    if is_dummy_note(input.note) {
        assert(expected_nullifier == 0);
    } else {
        assert(input.note.owner == owner_pubkey);

        let commitment = compute_commitment(input.note);
        let computed_root = compute_merkle_root(commitment, input.path, input.indices);
        assert(computed_root == merkle_root);

        let computed_nullifier = compute_nullifier(commitment, master_secret);
        assert(computed_nullifier == expected_nullifier);
    }
}

// ============================================================================
// Main Circuit
// ============================================================================

/// Proves a valid 2-in, 2-out shielded transaction.
///
/// Output notes must have `timestamp == current_timestamp`. On-chain validation
/// uses asymmetric bounds: future <= 60s, past <= 600s (batching window).
///
/// # Panics
/// - Duplicate non-zero nullifiers
/// - Ownership, Merkle, or nullifier mismatch on inputs
/// - Output value > `MAX_VALUE`
/// - Output timestamp != `current_timestamp` (non-dummy)
/// - Output owner not in {self, recipient} (non-dummy)
/// - Value conservation violated
/// - Public amount not in `VALID_DENOMINATIONS`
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
    current_timestamp: pub u64,
    recipient: pub Field,
) {
    let owner_pubkey = compute_owner_pubkey(master_secret);

    // Nullifiers must differ unless both inputs are dummy
    let both_dummy = is_dummy_note(in_0.note) & is_dummy_note(in_1.note);
    assert(both_dummy | (nullifier_0 != nullifier_1));

    verify_input_note(in_0, master_secret, merkle_root, nullifier_0, owner_pubkey);
    verify_input_note(in_1, master_secret, merkle_root, nullifier_1, owner_pubkey);

    assert(out_0.value <= MAX_VALUE);
    assert(out_1.value <= MAX_VALUE);

    // Output timestamps must equal current_timestamp
    if !is_dummy_note(out_0) {
        assert(out_0.timestamp == current_timestamp);
    }
    if !is_dummy_note(out_1) {
        assert(out_1.timestamp == current_timestamp);
    }

    // Output commitments must match public inputs
    let computed_commitment_0 = compute_commitment(out_0);
    let computed_commitment_1 = compute_commitment(out_1);
    assert(computed_commitment_0 == output_commitment_0);
    assert(computed_commitment_1 == output_commitment_1);

    // Outputs must go to self or recipient
    if !is_dummy_note(out_0) {
        let valid_owner = (out_0.owner == owner_pubkey) | (out_0.owner == recipient);
        assert(valid_owner);
    }
    if !is_dummy_note(out_1) {
        let valid_owner = (out_1.owner == owner_pubkey) | (out_1.owner == recipient);
        assert(valid_owner);
    }

    verify_value_conservation(
        in_0.note.value,
        in_1.note.value,
        out_0.value,
        out_1.value,
        public_value_in,
        public_value_out,
        current_index,
    );

    assert(is_valid_denomination(public_value_in));
    assert(is_valid_denomination(public_value_out));
}
