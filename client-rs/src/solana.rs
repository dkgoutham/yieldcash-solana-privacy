//! Solana client for interacting with the YieldCash on-chain program
//!
//! This module provides the interface between the Rust client and the deployed
//! Solana program, handling transaction building, signing, and submission.
//!
//! The on-chain instruction params are intentionally slim: only proof and
//! public_witness. All other values (amounts, commitments, nullifiers, merkle
//! insertion) are extracted on-chain from the ZK proof's public witness.

use crate::crypto::{field_to_bytes, random_field, CryptoError};
use crate::merkle::InsertionPath;
use crate::note::create_stored_note;
use crate::proof_gen::{
    generate_deposit_proof, generate_withdraw_proof, DepositProofInput,
    ProofGenConfig, ProofGenError, WithdrawProofInput,
};
use crate::types::{MerkleProof, StoredNote};
use acir::{AcirField, FieldElement};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum SolanaClientError {
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Proof generation error: {0}")]
    ProofGen(#[from] ProofGenError),
    #[error("Invalid denomination: {0}")]
    InvalidDenomination(u64),
    #[error("Pool not initialized")]
    PoolNotInitialized,
    #[error("Insufficient balance")]
    InsufficientBalance,
    #[error("RPC error: {0}")]
    RpcError(String),
}

/// Program IDs and seeds
pub mod program {
    pub const PROGRAM_ID: &str = "8Xr5vvjshTFqVtkMzrWNV2ZCw4pKqxNdoir1B1KdrNWR";
    pub const VERIFIER_ID: &str = "8wT5a8Wog8VeWta3hmghJDngqDkRbFNN1xj619mmgZkW";
    pub const POOL_SEED: &[u8] = b"shielded_pool";
    pub const MERKLE_SEED: &[u8] = b"merkle_tree";
    pub const NULLIFIER_SEED: &[u8] = b"nullifier_registry";
    pub const SOL_VAULT_SEED: &[u8] = b"sol_vault";
    pub const MSOL_VAULT_SEED: &[u8] = b"msol_vault";
}

/// Pool state fetched from on-chain
#[derive(Debug, Clone)]
pub struct PoolState {
    pub root_history: [[u8; 32]; 32],
    pub current_root_index: u8,
    pub leaf_count: u32,
    pub total_shares: u128,
    pub index: u64,
}

/// Deposit instruction parameters (matching on-chain DepositParams).
///
/// Contains only proof and public_witness. The merkle insertion root
/// is now embedded in the public witness and verified on-chain.
#[derive(Debug, Clone)]
pub struct DepositParams {
    pub proof: Vec<u8>,
    pub public_witness: Vec<u8>,
}

/// Withdraw instruction parameters (matching on-chain WithdrawParams).
///
/// Contains only proof and public_witness. The merkle insertion root
/// (for change notes) is embedded in the public witness.
#[derive(Debug, Clone)]
pub struct WithdrawParams {
    pub proof: Vec<u8>,
    pub public_witness: Vec<u8>,
}

/// Result of preparing a deposit
#[derive(Debug)]
pub struct PreparedDeposit {
    pub params: DepositParams,
    pub note: StoredNote,
    /// Output commitment bytes (needed for client-side merkle tree insertion after tx confirms)
    pub output_commitment: [u8; 32],
}

/// Result of preparing a withdrawal
#[derive(Debug)]
pub struct PreparedWithdraw {
    pub params: WithdrawParams,
    pub nullifier: [u8; 32],
    pub change_note: Option<StoredNote>,
    /// Change commitment bytes (needed for client-side merkle tree insertion after tx confirms)
    pub change_commitment: [u8; 32],
}

/// Prepare a deposit transaction with real ZK proof generation.
///
/// This function:
/// 1. Computes the output note and commitment
/// 2. Generates a Groth16 proof via nargo + sunspot (includes merkle insertion proof)
/// 3. Returns all parameters needed to build the on-chain instruction
///
/// The `insertion_path` must be obtained from `ClientMerkleTree::get_insertion_path()`
/// before calling this function. After the deposit succeeds on-chain, the caller
/// must update their local tree with `tree.insert(output_commitment)`.
pub fn prepare_deposit_tx(
    deposit_amount: u64,
    current_index: u64,
    master_secret: FieldElement,
    current_timestamp: u64,
    insertion_path: &InsertionPath,
    proof_gen_config: &ProofGenConfig,
) -> Result<PreparedDeposit, SolanaClientError> {
    let output_randomness = random_field();

    // Generate the ZK proof using nargo + sunspot
    let proof_input = DepositProofInput {
        deposit_amount,
        current_index,
        current_timestamp,
        master_secret,
        output_randomness,
        insertion_siblings: insertion_path.siblings,
        insertion_indices: insertion_path.indices,
        insertion_old_root: insertion_path.old_root,
        insertion_leaf_index: insertion_path.leaf_index,
    };

    let generated = generate_deposit_proof(&proof_input, proof_gen_config)?;

    // Create stored note with leaf index from insertion path
    let owner = crate::crypto::compute_owner_pubkey(master_secret)?;
    let deposit_shares = crate::types::lamports_to_shares(deposit_amount, current_index);
    let note = crate::types::Note {
        value: deposit_shares,
        asset_type: crate::types::AssetType::YcSol,
        owner,
        randomness: output_randomness,
        denomination: crate::types::get_denomination_index(deposit_amount).unwrap_or(0),
        timestamp: current_timestamp,
    };
    let stored_note = create_stored_note(note, insertion_path.leaf_index)?;

    let params = DepositParams {
        proof: generated.proof,
        public_witness: generated.public_witness,
    };

    Ok(PreparedDeposit {
        params,
        note: stored_note,
        output_commitment: generated.output_commitment_0,
    })
}

/// Prepare a withdrawal transaction with real ZK proof generation.
///
/// The `insertion_path` is required for partial withdrawals (where a change note
/// is created). Pass `None` for full withdrawals with no change note.
pub fn prepare_withdraw_tx(
    input_note: &StoredNote,
    merkle_proof: &MerkleProof,
    withdraw_amount: u64,
    current_index: u64,
    master_secret: FieldElement,
    current_timestamp: u64,
    merkle_root: FieldElement,
    recipient: [u8; 32],
    insertion_path: Option<&InsertionPath>,
    proof_gen_config: &ProofGenConfig,
) -> Result<PreparedWithdraw, SolanaClientError> {
    let change_randomness = random_field();
    let recipient_field = FieldElement::from_be_bytes_reduce(&recipient);

    // Generate the ZK proof
    let proof_input = WithdrawProofInput {
        input_note: input_note.clone(),
        merkle_proof: merkle_proof.clone(),
        withdraw_amount,
        current_index,
        current_timestamp,
        master_secret,
        merkle_root,
        recipient: recipient_field,
        change_randomness,
        insertion_siblings: insertion_path.map(|p| p.siblings),
        insertion_indices: insertion_path.map(|p| p.indices),
        insertion_old_root: insertion_path.map(|p| p.old_root),
        insertion_leaf_index: insertion_path.map(|p| p.leaf_index),
    };

    let generated = generate_withdraw_proof(&proof_input, proof_gen_config)?;

    // Compute nullifier
    let input_commitment = crate::note::compute_commitment(&input_note.note)?;
    let nullifier = crate::crypto::compute_nullifier(input_commitment, master_secret)?;
    let nullifier_bytes = field_to_bytes(&nullifier);

    // Create change note if partial withdrawal
    let withdraw_shares = crate::types::lamports_to_shares(withdraw_amount, current_index);
    let change_note = if input_note.note.value > withdraw_shares {
        let change_value = input_note.note.value - withdraw_shares;
        let owner = crate::crypto::compute_owner_pubkey(master_secret)?;
        let note = crate::types::Note {
            value: change_value,
            asset_type: crate::types::AssetType::YcSol,
            owner,
            randomness: change_randomness,
            denomination: input_note.note.denomination,
            timestamp: current_timestamp,
        };
        let leaf_idx = insertion_path.map(|p| p.leaf_index).unwrap_or(0);
        Some(create_stored_note(note, leaf_idx)?)
    } else {
        None
    };

    let params = WithdrawParams {
        proof: generated.proof,
        public_witness: generated.public_witness,
    };

    Ok(PreparedWithdraw {
        params,
        nullifier: nullifier_bytes,
        change_note,
        change_commitment: generated.output_commitment_0,
    })
}

/// Encode deposit instruction data (Anchor discriminator + params)
///
/// Wire format matches on-chain DepositParams with AnchorDeserialize:
/// - discriminator (8 bytes)
/// - proof: Vec<u8> (4-byte LE length + bytes)
/// - public_witness: Vec<u8> (4-byte LE length + bytes)
pub fn encode_deposit_instruction(params: &DepositParams) -> Vec<u8> {
    // Anchor discriminator for "deposit" instruction
    let discriminator: [u8; 8] = [242, 35, 198, 137, 82, 225, 242, 182];

    let mut data = Vec::new();
    data.extend_from_slice(&discriminator);

    // Proof length (u32 LE) + proof bytes
    data.extend_from_slice(&(params.proof.len() as u32).to_le_bytes());
    data.extend_from_slice(&params.proof);

    // Public witness length (u32 LE) + public witness bytes
    data.extend_from_slice(&(params.public_witness.len() as u32).to_le_bytes());
    data.extend_from_slice(&params.public_witness);

    data
}

/// Encode withdraw instruction data (Anchor discriminator + params)
///
/// Wire format matches on-chain WithdrawParams with AnchorDeserialize:
/// - discriminator (8 bytes)
/// - proof: Vec<u8> (4-byte LE length + bytes)
/// - public_witness: Vec<u8> (4-byte LE length + bytes)
pub fn encode_withdraw_instruction(params: &WithdrawParams) -> Vec<u8> {
    // Anchor discriminator for "withdraw" instruction
    let discriminator: [u8; 8] = [183, 18, 70, 156, 148, 109, 161, 34];

    let mut data = Vec::new();
    data.extend_from_slice(&discriminator);

    // Proof length (u32 LE) + proof bytes
    data.extend_from_slice(&(params.proof.len() as u32).to_le_bytes());
    data.extend_from_slice(&params.proof);

    // Public witness length (u32 LE) + public witness bytes
    data.extend_from_slice(&(params.public_witness.len() as u32).to_le_bytes());
    data.extend_from_slice(&params.public_witness);

    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_deposit_instruction() {
        let params = DepositParams {
            proof: vec![1, 2, 3],
            public_witness: vec![4, 5, 6, 7],
        };

        let encoded = encode_deposit_instruction(&params);

        // Check discriminator
        assert_eq!(&encoded[0..8], &[242, 35, 198, 137, 82, 225, 242, 182]);

        // Check proof length
        let proof_len = u32::from_le_bytes([encoded[8], encoded[9], encoded[10], encoded[11]]);
        assert_eq!(proof_len, 3);

        // Check public witness length starts after proof
        let pw_offset = 12 + 3; // discriminator(8) + len(4) + proof(3)
        let pw_len = u32::from_le_bytes([
            encoded[pw_offset],
            encoded[pw_offset + 1],
            encoded[pw_offset + 2],
            encoded[pw_offset + 3],
        ]);
        assert_eq!(pw_len, 4);

        // Check total size: 8 + 4 + 3 + 4 + 4 = 23 (no new_merkle_root)
        assert_eq!(encoded.len(), 23);
    }

    #[test]
    fn test_encode_withdraw_instruction() {
        let params = WithdrawParams {
            proof: vec![1, 2, 3],
            public_witness: vec![4, 5, 6, 7],
        };

        let encoded = encode_withdraw_instruction(&params);

        // Check discriminator
        assert_eq!(&encoded[0..8], &[183, 18, 70, 156, 148, 109, 161, 34]);

        // Check proof length
        let proof_len = u32::from_le_bytes([encoded[8], encoded[9], encoded[10], encoded[11]]);
        assert_eq!(proof_len, 3);

        // Same structure as deposit encoding
        let pw_offset = 12 + 3;
        let pw_len = u32::from_le_bytes([
            encoded[pw_offset],
            encoded[pw_offset + 1],
            encoded[pw_offset + 2],
            encoded[pw_offset + 3],
        ]);
        assert_eq!(pw_len, 4);

        // Check total size: same as deposit (no new_merkle_root)
        assert_eq!(encoded.len(), 23);
    }
}
