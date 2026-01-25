//! Join-Split Circuit for YieldCash Shielded Pool
//!
//! Implements a 2-input, 2-output UTXO transaction model inspired by Zcash Sapling
//! and Tornado Cash Nova. This circuit is the core primitive enabling:
//!
//! - **Deposit**: Convert public SOL into shielded notes
//! - **Withdraw**: Convert shielded notes back to public SOL
//! - **Transfer**: Send notes to another user privately
//! - **Merge**: Combine multiple notes into one
//! - **Split**: Divide one note into multiple smaller notes
//!
//! # Security Properties
//!
//! - **Nullifier uniqueness**: Prevents double-spending via unique nullifiers
//! - **Merkle membership**: Proves note existence without revealing which note
//! - **Value conservation**: Ensures no value creation/destruction
//! - **Fixed denominations**: Enhances anonymity set by standardizing amounts
//!
//! # Cryptographic Primitives
//!
//! - Poseidon2 hash (BN254): For commitments, nullifiers, and Merkle tree
//! - 16-level Merkle tree: Supports 65,536 notes

use dep::poseidon2;

// ============================================================================
// Constants
// ============================================================================

/// Scale factor for share-to-lamport conversions (1e9).
/// Matches the precision used in the yield-bearing token index.
global SCALE: u64 = 1_000_000_000;

/// Maximum allowed note value to prevent arithmetic overflow.
/// Set to 2^63 - 1 to safely fit in i64 and allow headroom for u128 math.
global MAX_VALUE: u64 = 9_223_372_036_854_775_807;

/// Fixed denomination amounts in lamports.
///
/// Using fixed denominations improves privacy by making all notes of the same
/// denomination indistinguishable, increasing the anonymity set size.
///
/// | Index | SOL   | Lamports      |
/// |-------|-------|---------------|
/// | 0     | 0.05  | 50,000,000    |
/// | 1     | 0.1   | 100,000,000   |
/// | 2     | 0.5   | 500,000,000   |
/// | 3     | 1.0   | 1,000,000,000 |
/// | 4     | 5.0   | 5,000,000,000 |
global VALID_DENOMINATIONS: [u64; 5] = [
    50_000_000,
    100_000_000,
    500_000_000,
    1_000_000_000,
    5_000_000_000,
];

// ============================================================================
// Data Structures
// ============================================================================

/// A UTXO note representing value in the shielded pool.
///
/// Notes are the fundamental unit of value in the privacy system. Each note
/// is a commitment to a specific value owned by a specific user, blinded by
/// randomness to hide the relationship between notes.
///
/// # Commitment Scheme
///
/// ```text
/// commitment = Poseidon2(value, asset_type, owner, randomness, denomination, 0, 0, 0)
/// ```
///
/// The trailing zeros pad to 8 elements for the hash function.
struct Note {
    /// Value in shares (ycSOL) or lamports (SOL).
    /// For yield-bearing notes, this represents pool shares that appreciate over time.
    value: u64,

    /// Asset type identifier.
    /// - 0: Native SOL (lamports)
    /// - 1: ycSOL (yield-bearing staked shares)
    asset_type: u8,

    /// Owner's public key, derived as `Poseidon2(master_secret, 0)`.
    /// Only the holder of the corresponding master_secret can spend this note.
    owner: Field,

    /// Random blinding factor ensuring commitment uniqueness.
    /// Must be generated with sufficient entropy (e.g., 254-bit random field element).
    randomness: Field,

    /// Denomination tier index (0-4) corresponding to VALID_DENOMINATIONS.
    /// Constrains note values to fixed amounts for anonymity.
    denomination: u8,
}

/// An input note bundled with its Merkle membership proof.
///
/// To spend a note, the prover must demonstrate:
/// 1. Knowledge of the note's preimage (value, owner, randomness, etc.)
/// 2. The note's commitment exists in the Merkle tree (membership proof)
/// 3. Ownership via the master_secret that derives the owner pubkey
struct InputNote {
    /// The note being spent.
    note: Note,

    /// Merkle authentication path: sibling hashes from leaf to root.
    /// Length 16 for a tree of depth 16 (65,536 leaves).
    path: [Field; 16],

    /// Path direction bits indicating left (0) or right (1) at each level.
    /// indices[i] = 0: current node is left child, sibling is right
    /// indices[i] = 1: current node is right child, sibling is left
    indices: [u1; 16],
}

// ============================================================================
// Cryptographic Functions
// ============================================================================

/// Computes Merkle root from a leaf commitment and authentication path.
///
/// Traverses from leaf to root, combining the current hash with each sibling
/// according to the path indices. This proves membership without revealing
/// the leaf's position in the tree.
///
/// # Arguments
///
/// * `leaf` - The note commitment (leaf hash)
/// * `path` - Array of sibling hashes along the path to root
/// * `indices` - Direction bits: 0 = leaf is left child, 1 = leaf is right child
///
/// # Returns
///
/// The computed Merkle root, which must match the public on-chain root.
fn compute_merkle_root(leaf: Field, path: [Field; 16], indices: [u1; 16]) -> Field {
    let mut current = leaf;
    for i in 0..16 {
        // If index is 1, current node is right child: hash(sibling, current)
        // If index is 0, current node is left child: hash(current, sibling)
        if indices[i] == 1 {
            current = poseidon2::bn254::hash_2([path[i], current]);
        } else {
            current = poseidon2::bn254::hash_2([current, path[i]]);
        }
    }
    current
}

/// Computes the note commitment from its constituent fields.
///
/// The commitment hides the note contents while binding to all fields.
/// Uses 8-element Poseidon2 with zero-padding for unused slots.
///
/// # Arguments
///
/// * `note` - The note to commit to
///
/// # Returns
///
/// A field element representing the note commitment.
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

/// Computes a nullifier to prevent double-spending.
///
/// The nullifier is deterministically derived from the note commitment and
/// the owner's master secret. Publishing the nullifier reveals nothing about
/// the note, but attempting to spend the same note twice will produce the
/// same nullifier, which the contract rejects.
///
/// # Arguments
///
/// * `commitment` - The note commitment being nullified
/// * `master_secret` - The owner's secret key
///
/// # Returns
///
/// A unique nullifier for this note/owner combination.
fn compute_nullifier(commitment: Field, master_secret: Field) -> Field {
    poseidon2::bn254::hash_2([commitment, master_secret])
}

/// Derives the owner public key from a master secret.
///
/// This one-way derivation allows proving ownership without revealing
/// the master secret. The public key can be shared for receiving notes.
///
/// # Arguments
///
/// * `master_secret` - The user's secret key
///
/// # Returns
///
/// The corresponding public key (owner field in notes).
fn compute_owner_pubkey(master_secret: Field) -> Field {
    poseidon2::bn254::hash_2([master_secret, 0])
}

// ============================================================================
// Validation Functions
// ============================================================================

/// Validates that an amount matches a fixed denomination or is zero.
///
/// Zero is allowed for dummy notes (placeholders in the 2-in, 2-out structure).
/// All other amounts must match one of the five standard denominations.
///
/// # Arguments
///
/// * `amount` - The lamport amount to validate
///
/// # Returns
///
/// `true` if amount is zero or matches a valid denomination.
fn is_valid_denomination(amount: u64) -> bool {
    let mut valid = amount == 0;
    for i in 0..5 {
        valid = valid | (amount == VALID_DENOMINATIONS[i]);
    }
    valid
}

/// Checks if a note is a dummy (zero-value placeholder).
///
/// Dummy notes are used to maintain the fixed 2-in, 2-out structure when
/// fewer real notes are needed. For example, a simple deposit uses two
/// dummy inputs and one real output.
///
/// # Arguments
///
/// * `note` - The note to check
///
/// # Returns
///
/// `true` if the note has zero value.
fn is_dummy_note(note: Note) -> bool {
    note.value == 0
}

/// Verifies value conservation across the transaction.
///
/// Ensures the fundamental invariant: value in = value out.
/// Converts public SOL amounts to shares using the current index for
/// accurate comparison with share-denominated notes.
///
/// # Arguments
///
/// * `in_0_shares`, `in_1_shares` - Input note values (in shares)
/// * `out_0_shares`, `out_1_shares` - Output note values (in shares)
/// * `public_value_in` - SOL being deposited (lamports)
/// * `public_value_out` - SOL being withdrawn (lamports)
/// * `current_index` - Current share-to-SOL conversion index
///
/// # Panics
///
/// Asserts if value conservation is violated or if inputs are invalid.
fn verify_value_conservation(
    in_0_shares: u64,
    in_1_shares: u64,
    out_0_shares: u64,
    out_1_shares: u64,
    public_value_in: u64,
    public_value_out: u64,
    current_index: u64,
) {
    // Prevent division by zero
    assert(current_index != 0);

    // Range check all values to prevent overflow in u128 arithmetic
    assert(in_0_shares <= MAX_VALUE);
    assert(in_1_shares <= MAX_VALUE);
    assert(out_0_shares <= MAX_VALUE);
    assert(out_1_shares <= MAX_VALUE);
    assert(public_value_in <= MAX_VALUE);
    assert(public_value_out <= MAX_VALUE);

    // Convert public SOL amounts to share equivalents
    // shares = lamports * SCALE / current_index
    let deposit_shares = (public_value_in as u128 * SCALE as u128) / current_index as u128;
    let withdraw_shares = (public_value_out as u128 * SCALE as u128) / current_index as u128;

    // Verify: inputs + deposits = outputs + withdrawals
    let input_total = in_0_shares as u128 + in_1_shares as u128 + deposit_shares;
    let output_total = out_0_shares as u128 + out_1_shares as u128 + withdraw_shares;

    assert(input_total == output_total);
}

/// Verifies an input note's validity for spending.
///
/// For real notes, verifies:
/// 1. Ownership: note.owner matches the derived owner_pubkey
/// 2. Existence: Merkle proof validates against the public root
/// 3. Nullifier: Computed nullifier matches the public nullifier
///
/// For dummy notes (value=0), only verifies the nullifier is zero
/// to prevent malleability attacks.
///
/// # Arguments
///
/// * `input` - The input note with Merkle proof
/// * `master_secret` - Prover's secret key (proves ownership)
/// * `merkle_root` - Public Merkle root to verify against
/// * `expected_nullifier` - Public nullifier that must match
/// * `owner_pubkey` - Derived public key from master_secret
fn verify_input_note(
    input: InputNote,
    master_secret: Field,
    merkle_root: Field,
    expected_nullifier: Field,
    owner_pubkey: Field,
) {
    if is_dummy_note(input.note) {
        // Dummy notes must have zero nullifier to prevent malleability
        assert(expected_nullifier == 0);
    } else {
        // Verify ownership
        assert(input.note.owner == owner_pubkey);

        // Verify Merkle membership
        let commitment = compute_commitment(input.note);
        let computed_root = compute_merkle_root(commitment, input.path, input.indices);
        assert(computed_root == merkle_root);

        // Verify nullifier derivation
        let computed_nullifier = compute_nullifier(commitment, master_secret);
        assert(computed_nullifier == expected_nullifier);
    }
}

// ============================================================================
// Main Circuit
// ============================================================================

/// Join-Split circuit entry point.
///
/// Proves a valid 2-input, 2-output UTXO transaction. The circuit constrains:
///
/// 1. **Input validity**: Each input note exists in the tree and is owned by prover
/// 2. **Output validity**: Output commitments are correctly computed
/// 3. **Value conservation**: Total input value equals total output value
/// 4. **Nullifier correctness**: Nullifiers are correctly derived
/// 5. **Denomination compliance**: Public amounts use fixed denominations
///
/// # Public Inputs
///
/// * `merkle_root` - Current Merkle tree root (from on-chain state)
/// * `nullifier_0`, `nullifier_1` - Nullifiers for spent notes
/// * `output_commitment_0`, `output_commitment_1` - New note commitments
/// * `public_value_in` - SOL being deposited (0 for transfers)
/// * `public_value_out` - SOL being withdrawn (0 for transfers)
/// * `current_index` - Share-to-SOL index for yield calculations
/// * `recipient` - Allowed recipient pubkey for transfers (or self)
///
/// # Private Inputs
///
/// * `in_0`, `in_1` - Input notes with Merkle proofs
/// * `out_0`, `out_1` - Output notes (new UTXOs)
/// * `master_secret` - Prover's secret key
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
    // Derive owner public key from master secret
    let owner_pubkey = compute_owner_pubkey(master_secret);

    // Nullifiers must be unique to prevent replay attacks
    // Exception: both can be 0 if both inputs are dummy notes
    let both_dummy = is_dummy_note(in_0.note) & is_dummy_note(in_1.note);
    assert(both_dummy | (nullifier_0 != nullifier_1));

    // Verify input notes (ownership, Merkle membership, nullifiers)
    verify_input_note(in_0, master_secret, merkle_root, nullifier_0, owner_pubkey);
    verify_input_note(in_1, master_secret, merkle_root, nullifier_1, owner_pubkey);

    // Range check output values to prevent overflow
    assert(out_0.value <= MAX_VALUE);
    assert(out_1.value <= MAX_VALUE);

    // Verify output commitments match the public values
    let computed_commitment_0 = compute_commitment(out_0);
    let computed_commitment_1 = compute_commitment(out_1);
    assert(computed_commitment_0 == output_commitment_0);
    assert(computed_commitment_1 == output_commitment_1);

    // Verify output ownership: must be self or designated recipient
    if !is_dummy_note(out_0) {
        let valid_owner = (out_0.owner == owner_pubkey) | (out_0.owner == recipient);
        assert(valid_owner);
    }
    if !is_dummy_note(out_1) {
        let valid_owner = (out_1.owner == owner_pubkey) | (out_1.owner == recipient);
        assert(valid_owner);
    }

    // Verify value conservation: inputs + deposits = outputs + withdrawals
    verify_value_conservation(
        in_0.note.value,
        in_1.note.value,
        out_0.value,
        out_1.value,
        public_value_in,
        public_value_out,
        current_index,
    );

    // Verify public amounts use fixed denominations
    assert(is_valid_denomination(public_value_in));
    assert(is_valid_denomination(public_value_out));
}
