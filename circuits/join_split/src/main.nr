use dep::poseidon2;

/// Merkle tree depth for note commitments (2^16 = 65,536 leaves)
global TREE_DEPTH: u32 = 16;

/// Scale factor for share precision (1e9)
global SCALE: u64 = 1_000_000_000;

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

fn compute_nullifier(commitment: Field, master_secret: Field) -> Field {
    poseidon2::bn254::hash_2([commitment, master_secret])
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
