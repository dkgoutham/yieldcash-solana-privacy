//! Note operations with Noir-compatible commitment computation
//!
//! The commitment scheme matches exactly what the Noir circuit uses:
//! ```text
//! value_hash    = hash_2(value, asset_type)
//! time_hash     = hash_2(denomination, timestamp)
//! value_commit  = hash_2(value_hash, time_hash)
//! owner_hash    = hash_2(value_commit, owner)
//! commitment    = hash_2(owner_hash, randomness)
//! ```

use acir::{AcirField, FieldElement};
use crate::crypto::{hash_2, compute_owner_pubkey, compute_nullifier as crypto_nullifier, random_field, field_to_bytes, CryptoError};
use crate::types::{Note, StoredNote, AssetType, MerkleProof, TREE_DEPTH};

/// Compute note commitment using the exact same algorithm as the Noir circuit
pub fn compute_commitment(note: &Note) -> Result<FieldElement, CryptoError> {
    // value_hash = hash_2(value, asset_type)
    let value_hash = hash_2(
        FieldElement::from(note.value),
        FieldElement::from(note.asset_type as u64),
    )?;

    // time_hash = hash_2(denomination, timestamp)
    let time_hash = hash_2(
        FieldElement::from(note.denomination as u64),
        FieldElement::from(note.timestamp),
    )?;

    // value_commit = hash_2(value_hash, time_hash)
    let value_commit = hash_2(value_hash, time_hash)?;

    // owner_hash = hash_2(value_commit, owner)
    let owner_hash = hash_2(value_commit, note.owner)?;

    // commitment = hash_2(owner_hash, randomness)
    hash_2(owner_hash, note.randomness)
}

/// Create a new note for a deposit
pub fn create_deposit_note(
    value_shares: u64,
    master_secret: FieldElement,
    denomination: u8,
    timestamp: u64,
) -> Result<Note, CryptoError> {
    let owner = compute_owner_pubkey(master_secret)?;
    let randomness = random_field();

    Ok(Note {
        value: value_shares,
        asset_type: AssetType::YcSol,
        owner,
        randomness,
        denomination,
        timestamp,
    })
}

/// Create a stored note with commitment
pub fn create_stored_note(
    note: Note,
    leaf_index: u32,
) -> Result<StoredNote, CryptoError> {
    let commitment_field = compute_commitment(&note)?;
    let commitment = field_to_bytes(&commitment_field);

    Ok(StoredNote {
        note,
        commitment,
        leaf_index,
        spent: false,
    })
}

/// Compute nullifier for a stored note
pub fn compute_note_nullifier(
    note: &StoredNote,
    master_secret: FieldElement,
) -> Result<FieldElement, CryptoError> {
    let commitment = compute_commitment(&note.note)?;
    crypto_nullifier(commitment, master_secret)
}

/// Create a dummy (zero-value) note for padding
pub fn create_dummy_note() -> Note {
    Note {
        value: 0,
        asset_type: AssetType::Sol,
        owner: FieldElement::zero(),
        randomness: FieldElement::zero(),
        denomination: 0,
        timestamp: 0,
    }
}

/// Create a dummy merkle proof
pub fn create_dummy_merkle_proof() -> MerkleProof {
    MerkleProof {
        path: [FieldElement::zero(); TREE_DEPTH],
        indices: [0u8; TREE_DEPTH],
    }
}

/// Check if a note is a dummy (zero-value) note
pub fn is_dummy_note(note: &Note) -> bool {
    note.value == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_commitment_deterministic() {
        let note = Note {
            value: 1_000_000_000,
            asset_type: AssetType::YcSol,
            owner: FieldElement::from(0x1234u128),
            randomness: FieldElement::from(0xabcdu128),
            denomination: 3,
            timestamp: 1700000000,
        };

        let c1 = compute_commitment(&note).unwrap();
        let c2 = compute_commitment(&note).unwrap();

        assert_eq!(c1, c2, "Commitment should be deterministic");
    }

    #[test]
    fn test_commitment_hiding() {
        // Same note but different randomness should produce different commitments
        let note1 = Note {
            value: 1_000_000_000,
            asset_type: AssetType::YcSol,
            owner: FieldElement::from(0x1234u128),
            randomness: FieldElement::from(0xaaau128),
            denomination: 3,
            timestamp: 1700000000,
        };

        let note2 = Note {
            value: 1_000_000_000,
            asset_type: AssetType::YcSol,
            owner: FieldElement::from(0x1234u128),
            randomness: FieldElement::from(0xbbbu128),
            denomination: 3,
            timestamp: 1700000000,
        };

        let c1 = compute_commitment(&note1).unwrap();
        let c2 = compute_commitment(&note2).unwrap();

        assert_ne!(c1, c2, "Different randomness should produce different commitments");
    }

    #[test]
    fn test_commitment_binding() {
        let base = Note {
            value: 1_000_000_000,
            asset_type: AssetType::YcSol,
            owner: FieldElement::from(0x1234u128),
            randomness: FieldElement::from(0xabcdu128),
            denomination: 3,
            timestamp: 1700000000,
        };
        let base_commit = compute_commitment(&base).unwrap();

        // Change value
        let mut changed = base.clone();
        changed.value = 2_000_000_000;
        assert_ne!(compute_commitment(&changed).unwrap(), base_commit);

        // Change owner
        let mut changed = base.clone();
        changed.owner = FieldElement::from(0x5678u128);
        assert_ne!(compute_commitment(&changed).unwrap(), base_commit);

        // Change timestamp
        let mut changed = base.clone();
        changed.timestamp = 1800000000;
        assert_ne!(compute_commitment(&changed).unwrap(), base_commit);
    }

    #[test]
    fn test_dummy_note() {
        let dummy = create_dummy_note();
        assert!(is_dummy_note(&dummy));

        let real = Note {
            value: 1_000_000_000,
            asset_type: AssetType::YcSol,
            owner: FieldElement::from(0x1234u128),
            randomness: random_field(),
            denomination: 3,
            timestamp: 1700000000,
        };
        assert!(!is_dummy_note(&real));
    }
}
