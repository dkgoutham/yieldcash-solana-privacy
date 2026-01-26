//! Proof generation for the join-split circuit
//!
//! Prepares inputs for the Noir circuit and handles proof serialization.

use acir::FieldElement;
use serde::{Deserialize, Serialize};

use crate::crypto::{compute_merkle_root, field_to_bytes, CryptoError};
use crate::note::{compute_commitment, compute_note_nullifier, create_deposit_note, create_dummy_note};
use crate::types::{Note, StoredNote, MerkleProof, lamports_to_shares, get_denomination_index};

/// Public inputs for the join-split circuit
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicInputs {
    pub merkle_root: [u8; 32],
    pub nullifier_0: [u8; 32],
    pub nullifier_1: [u8; 32],
    pub output_commitment_0: [u8; 32],
    pub output_commitment_1: [u8; 32],
    pub public_value_in: u64,
    pub public_value_out: u64,
    pub current_index: u64,
    pub current_timestamp: u64,
    pub recipient: [u8; 32],
}

/// Result of preparing a deposit
#[derive(Debug)]
pub struct DepositProofData {
    pub public_inputs: PublicInputs,
    pub output_note: Note,
    pub commitment: [u8; 32],
}

/// Result of preparing a withdrawal
#[derive(Debug)]
pub struct WithdrawProofData {
    pub public_inputs: PublicInputs,
    pub nullifier: [u8; 32],
    pub change_note: Option<Note>,
    pub change_commitment: [u8; 32],
}

/// Prepare data for a deposit proof
pub fn prepare_deposit(
    deposit_amount: u64,
    current_index: u64,
    master_secret: FieldElement,
    current_timestamp: u64,
    merkle_root: FieldElement,
) -> Result<DepositProofData, CryptoError> {
    let denomination = get_denomination_index(deposit_amount)
        .ok_or_else(|| CryptoError::HashError("Invalid denomination".into()))?;

    // Convert deposit to shares
    let shares = lamports_to_shares(deposit_amount, current_index);

    // Create output note
    let output_note = create_deposit_note(shares, master_secret, denomination, current_timestamp)?;
    let output_commitment = compute_commitment(&output_note)?;

    // Dummy second output
    let dummy_note = create_dummy_note();
    let dummy_commitment = compute_commitment(&dummy_note)?;

    let public_inputs = PublicInputs {
        merkle_root: field_to_bytes(&merkle_root),
        nullifier_0: [0u8; 32],  // No input notes
        nullifier_1: [0u8; 32],
        output_commitment_0: field_to_bytes(&output_commitment),
        output_commitment_1: field_to_bytes(&dummy_commitment),
        public_value_in: deposit_amount,
        public_value_out: 0,
        current_index,
        current_timestamp,
        recipient: [0u8; 32],  // Self
    };

    Ok(DepositProofData {
        public_inputs,
        output_note,
        commitment: field_to_bytes(&output_commitment),
    })
}

/// Prepare data for a withdrawal proof
pub fn prepare_withdraw(
    input_note: &StoredNote,
    merkle_proof: &MerkleProof,
    withdraw_amount: u64,
    current_index: u64,
    master_secret: FieldElement,
    current_timestamp: u64,
    merkle_root: FieldElement,
    recipient: FieldElement,
) -> Result<WithdrawProofData, CryptoError> {
    // Compute nullifier for input note
    let nullifier = compute_note_nullifier(input_note, master_secret)?;

    // Verify merkle membership
    let input_commitment = compute_commitment(&input_note.note)?;
    let computed_root = compute_merkle_root(input_commitment, &merkle_proof.path, &merkle_proof.indices)?;

    if computed_root != merkle_root {
        return Err(CryptoError::HashError("Merkle proof invalid".into()));
    }

    // Calculate shares being withdrawn
    let withdraw_shares = lamports_to_shares(withdraw_amount, current_index);

    // Create change note if partial withdrawal
    let (change_note, change_commitment) = if input_note.note.value > withdraw_shares {
        let change_value = input_note.note.value - withdraw_shares;
        let change = create_deposit_note(
            change_value,
            master_secret,
            input_note.note.denomination,
            current_timestamp,
        )?;
        let commit = compute_commitment(&change)?;
        (Some(change), commit)
    } else {
        let dummy = create_dummy_note();
        let commit = compute_commitment(&dummy)?;
        (None, commit)
    };

    let public_inputs = PublicInputs {
        merkle_root: field_to_bytes(&merkle_root),
        nullifier_0: field_to_bytes(&nullifier),
        nullifier_1: [0u8; 32],  // Only one input
        output_commitment_0: field_to_bytes(&change_commitment),
        output_commitment_1: [0u8; 32],
        public_value_in: 0,
        public_value_out: withdraw_amount,
        current_index,
        current_timestamp,
        recipient: field_to_bytes(&recipient),
    };

    Ok(WithdrawProofData {
        public_inputs,
        nullifier: field_to_bytes(&nullifier),
        change_note,
        change_commitment: field_to_bytes(&change_commitment),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use acir::AcirField;
    use crate::crypto::random_field;

    #[test]
    fn test_prepare_deposit() {
        let master_secret = random_field();
        let merkle_root = FieldElement::zero();
        let timestamp = 1700000000u64;
        let index = 1_000_000_000u64;  // SCALE

        let result = prepare_deposit(
            50_000_000,  // 0.05 SOL
            index,
            master_secret,
            timestamp,
            merkle_root,
        ).unwrap();

        assert_eq!(result.public_inputs.public_value_in, 50_000_000);
        assert_eq!(result.public_inputs.public_value_out, 0);
        assert_eq!(result.output_note.value, 50_000_000);  // At SCALE, lamports = shares
    }

    #[test]
    fn test_deposit_rejects_invalid_denomination() {
        let master_secret = random_field();
        let merkle_root = FieldElement::zero();

        let result = prepare_deposit(
            123456789,  // Invalid
            1_000_000_000,
            master_secret,
            1700000000,
            merkle_root,
        );

        assert!(result.is_err());
    }
}
