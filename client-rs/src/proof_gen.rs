//! ZK proof generation using nargo + sunspot
//!
//! This module generates Groth16 proofs for the join-split circuit by:
//! 1. Building Prover.toml from structured inputs
//! 2. Running `nargo execute` to produce a witness
//! 3. Running `sunspot prove` to produce a Groth16 proof + public witness
//! 4. Reading back the binary artifacts

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use acir::{AcirField, FieldElement};
use thiserror::Error;

use crate::crypto::{compute_owner_pubkey, compute_merkle_root, field_to_bytes, CryptoError};
use crate::note::{compute_commitment, create_dummy_note};
use crate::types::{AssetType, Note, MerkleProof, StoredNote, SCALE};

#[derive(Error, Debug)]
pub enum ProofGenError {
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("nargo execute failed: {0}")]
    NargoFailed(String),
    #[error("sunspot prove failed: {0}")]
    SunspotFailed(String),
    #[error("Missing artifact: {0}")]
    MissingArtifact(String),
    #[error("Invalid proof size: expected {expected}, got {actual}")]
    InvalidProofSize { expected: usize, actual: usize },
    #[error("Invalid public witness size: expected {expected}, got {actual}")]
    InvalidPwSize { expected: usize, actual: usize },
}

/// Expected sizes for Groth16 artifacts
pub const PROOF_SIZE: usize = 388;
/// 12-byte header + 13 × 32-byte field elements = 428 bytes
pub const PUBLIC_WITNESS_SIZE: usize = 428;

/// Result of generating a ZK proof
#[derive(Debug)]
pub struct GeneratedProof {
    /// Groth16 proof bytes (388 bytes)
    pub proof: Vec<u8>,
    /// Public witness bytes (428 bytes: 12-byte header + 13 × 32-byte fields)
    pub public_witness: Vec<u8>,
    /// Output commitment 0
    pub output_commitment_0: [u8; 32],
    /// Output commitment 1
    pub output_commitment_1: [u8; 32],
}

/// Configuration for the proof generation pipeline
#[derive(Debug, Clone)]
pub struct ProofGenConfig {
    /// Path to the circuit directory (contains Nargo.toml, src/main.nr)
    pub circuit_dir: PathBuf,
    /// Path to the nargo binary (default: "nargo" from PATH)
    pub nargo_bin: PathBuf,
    /// Path to the sunspot binary
    pub sunspot_bin: PathBuf,
}

impl Default for ProofGenConfig {
    fn default() -> Self {
        let home = std::env::var("HOME").unwrap_or_default();
        Self {
            circuit_dir: PathBuf::from(format!(
                "{}/solana-privacy-hack/circuits/join_split",
                home
            )),
            nargo_bin: PathBuf::from("nargo"),
            sunspot_bin: PathBuf::from(format!("{}/sunspot/go/sunspot", home)),
        }
    }
}

fn field_to_hex(f: &FieldElement) -> String {
    format!("0x{}", hex::encode(field_to_bytes(f)))
}

/// Input data for a deposit proof
#[derive(Debug, Clone)]
pub struct DepositProofInput {
    pub deposit_amount: u64,
    pub current_index: u64,
    pub current_timestamp: u64,
    pub master_secret: FieldElement,
    /// Deterministic randomness for the output note (use random_field() in production)
    pub output_randomness: FieldElement,
    /// Insertion path from ClientMerkleTree::get_insertion_path()
    pub insertion_siblings: [FieldElement; 16],
    pub insertion_indices: [u8; 16],
    pub insertion_old_root: FieldElement,
    pub insertion_leaf_index: u32,
}

/// Input data for a withdraw proof
#[derive(Debug, Clone)]
pub struct WithdrawProofInput {
    pub input_note: StoredNote,
    pub merkle_proof: MerkleProof,
    pub withdraw_amount: u64,
    pub current_index: u64,
    pub current_timestamp: u64,
    pub master_secret: FieldElement,
    pub merkle_root: FieldElement,
    pub recipient: FieldElement,
    /// Deterministic randomness for the change note (use random_field() in production)
    pub change_randomness: FieldElement,
    /// Insertion path for the change note (None = full withdrawal, no insertion)
    pub insertion_siblings: Option<[FieldElement; 16]>,
    pub insertion_indices: Option<[u8; 16]>,
    pub insertion_old_root: Option<FieldElement>,
    pub insertion_leaf_index: Option<u32>,
}

/// Generate a Groth16 proof for a deposit transaction.
///
/// This function:
/// 1. Computes the output note and commitments using the client SDK crypto
/// 2. Computes the insertion new root from the commitment and insertion path
/// 3. Writes Prover.toml with all circuit inputs (including insertion)
/// 4. Runs `nargo execute` to generate the witness
/// 5. Runs `sunspot prove` to generate the Groth16 proof
/// 6. Returns the proof bytes, public witness bytes, and commitments
pub fn generate_deposit_proof(
    input: &DepositProofInput,
    config: &ProofGenConfig,
) -> Result<GeneratedProof, ProofGenError> {
    let owner_pubkey = compute_owner_pubkey(input.master_secret)?;
    let deposit_shares =
        ((input.deposit_amount as u128 * SCALE as u128) / input.current_index as u128) as u64;

    // Create output note 0: the deposited funds
    let out_0 = Note {
        value: deposit_shares,
        asset_type: AssetType::YcSol,
        owner: owner_pubkey,
        randomness: input.output_randomness,
        denomination: 0,
        timestamp: input.current_timestamp,
    };
    let out_0_commitment = compute_commitment(&out_0)?;

    // Output 1 is a dummy note
    let dummy = create_dummy_note();
    let out_1_commitment = compute_commitment(&dummy)?;

    let merkle_root = FieldElement::zero();

    // Compute insertion new root: tree with output_commitment_0 at the insertion position
    let insertion_new_root = compute_merkle_root(
        out_0_commitment,
        &input.insertion_siblings,
        &input.insertion_indices,
    )?;

    // Build Prover.toml
    let prover_toml = build_deposit_prover_toml(
        &merkle_root,
        &out_0_commitment,
        &out_1_commitment,
        input.deposit_amount,
        input.current_index,
        input.current_timestamp,
        &input.master_secret,
        deposit_shares,
        &owner_pubkey,
        &input.output_randomness,
        &input.insertion_siblings,
        &input.insertion_indices,
        &input.insertion_old_root,
        &insertion_new_root,
        input.insertion_leaf_index,
    );

    // Write Prover.toml and run pipeline
    let (proof, pw) = run_proof_pipeline(&prover_toml, config)?;

    Ok(GeneratedProof {
        proof,
        public_witness: pw,
        output_commitment_0: field_to_bytes(&out_0_commitment),
        output_commitment_1: field_to_bytes(&out_1_commitment),
    })
}

/// Generate a Groth16 proof for a withdraw transaction.
pub fn generate_withdraw_proof(
    input: &WithdrawProofInput,
    config: &ProofGenConfig,
) -> Result<GeneratedProof, ProofGenError> {
    let owner_pubkey = compute_owner_pubkey(input.master_secret)?;

    // Compute nullifier for input note
    let input_commitment = compute_commitment(&input.input_note.note)?;
    let nullifier = crate::crypto::compute_nullifier(input_commitment, input.master_secret)?;

    // Calculate shares being withdrawn
    let withdraw_shares =
        ((input.withdraw_amount as u128 * SCALE as u128) / input.current_index as u128) as u64;

    // Create change note if partial withdrawal
    let change_value = input.input_note.note.value.saturating_sub(withdraw_shares);
    let (change_note, change_commitment) = if change_value > 0 {
        let change = Note {
            value: change_value,
            asset_type: AssetType::YcSol,
            owner: owner_pubkey,
            randomness: input.change_randomness,
            denomination: input.input_note.note.denomination,
            timestamp: input.current_timestamp,
        };
        let commit = compute_commitment(&change)?;
        (Some(change), commit)
    } else {
        let dummy = create_dummy_note();
        let commit = compute_commitment(&dummy)?;
        (None, commit)
    };

    // Output 1 is dummy (second output unused in simple withdraw)
    let dummy = create_dummy_note();
    let out_1_commitment = compute_commitment(&dummy)?;

    // Compute insertion fields
    let (ins_siblings, ins_indices, ins_old_root, ins_new_root, ins_leaf_index) =
        if let (Some(siblings), Some(indices), Some(old_root), Some(leaf_idx)) = (
            input.insertion_siblings.as_ref(),
            input.insertion_indices.as_ref(),
            input.insertion_old_root,
            input.insertion_leaf_index,
        ) {
            let new_root = compute_merkle_root(change_commitment, siblings, indices)?;
            (*siblings, *indices, old_root, new_root, leaf_idx)
        } else {
            // No insertion: all zeros
            (
                [FieldElement::zero(); 16],
                [0u8; 16],
                FieldElement::zero(),
                FieldElement::zero(),
                0u32,
            )
        };

    // Build Prover.toml
    let prover_toml = build_withdraw_prover_toml(
        &input.merkle_root,
        &nullifier,
        &change_commitment,
        &out_1_commitment,
        input.withdraw_amount,
        input.current_index,
        input.current_timestamp,
        &input.master_secret,
        &input.recipient,
        &input.input_note,
        &input.merkle_proof,
        change_note.as_ref(),
        &input.change_randomness,
        &owner_pubkey,
        &ins_siblings,
        &ins_indices,
        &ins_old_root,
        &ins_new_root,
        ins_leaf_index,
    )?;

    let (proof, pw) = run_proof_pipeline(&prover_toml, config)?;

    Ok(GeneratedProof {
        proof,
        public_witness: pw,
        output_commitment_0: field_to_bytes(&change_commitment),
        output_commitment_1: field_to_bytes(&out_1_commitment),
    })
}

/// Build Prover.toml string for a deposit
fn build_deposit_prover_toml(
    merkle_root: &FieldElement,
    out_0_commitment: &FieldElement,
    out_1_commitment: &FieldElement,
    deposit_amount: u64,
    current_index: u64,
    current_timestamp: u64,
    master_secret: &FieldElement,
    deposit_shares: u64,
    owner_pubkey: &FieldElement,
    randomness: &FieldElement,
    insertion_siblings: &[FieldElement; 16],
    insertion_indices: &[u8; 16],
    insertion_old_root: &FieldElement,
    insertion_new_root: &FieldElement,
    insertion_leaf_index: u32,
) -> String {
    let ins_siblings_str: Vec<String> = insertion_siblings
        .iter()
        .map(|f| format!("\"{}\"", field_to_hex(f)))
        .collect();
    let ins_indices_str: Vec<String> = insertion_indices
        .iter()
        .map(|i| format!("\"{}\"", i))
        .collect();

    format!(
        r#"# Auto-generated by client-rs SDK
merkle_root = "{merkle_root}"
nullifier_0 = "0"
nullifier_1 = "0"
output_commitment_0 = "{out_0_commit}"
output_commitment_1 = "{out_1_commit}"
public_value_in = "{deposit_amount}"
public_value_out = "0"
current_index = "{current_index}"
current_timestamp = "{current_timestamp}"
recipient = "0"
insertion_old_root = "{ins_old_root}"
insertion_new_root = "{ins_new_root}"
insertion_leaf_index = "{ins_leaf_index}"

master_secret = "{master_secret_hex}"
insertion_siblings = [{ins_siblings}]
insertion_indices = [{ins_indices}]

[in_0]
indices = ["0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]
path = ["0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]

[in_0.note]
value = "0"
asset_type = "0"
owner = "0"
randomness = "0"
denomination = "0"
timestamp = "0"

[in_1]
indices = ["0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]
path = ["0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]

[in_1.note]
value = "0"
asset_type = "0"
owner = "0"
randomness = "0"
denomination = "0"
timestamp = "0"

[out_0]
value = "{deposit_shares}"
asset_type = "1"
owner = "{owner_hex}"
randomness = "{randomness_hex}"
denomination = "0"
timestamp = "{current_timestamp}"

[out_1]
value = "0"
asset_type = "0"
owner = "0"
randomness = "0"
denomination = "0"
timestamp = "0"
"#,
        merkle_root = field_to_hex(merkle_root),
        out_0_commit = field_to_hex(out_0_commitment),
        out_1_commit = field_to_hex(out_1_commitment),
        deposit_amount = deposit_amount,
        current_index = current_index,
        current_timestamp = current_timestamp,
        ins_old_root = field_to_hex(insertion_old_root),
        ins_new_root = field_to_hex(insertion_new_root),
        ins_leaf_index = insertion_leaf_index,
        master_secret_hex = field_to_hex(master_secret),
        ins_siblings = ins_siblings_str.join(", "),
        ins_indices = ins_indices_str.join(", "),
        deposit_shares = deposit_shares,
        owner_hex = field_to_hex(owner_pubkey),
        randomness_hex = field_to_hex(randomness),
    )
}

/// Build Prover.toml string for a withdraw
#[allow(clippy::too_many_arguments)]
fn build_withdraw_prover_toml(
    merkle_root: &FieldElement,
    nullifier: &FieldElement,
    change_commitment: &FieldElement,
    out_1_commitment: &FieldElement,
    withdraw_amount: u64,
    current_index: u64,
    current_timestamp: u64,
    master_secret: &FieldElement,
    recipient: &FieldElement,
    input_note: &StoredNote,
    merkle_proof: &MerkleProof,
    change_note: Option<&Note>,
    _change_randomness: &FieldElement,
    _owner_pubkey: &FieldElement,
    insertion_siblings: &[FieldElement; 16],
    insertion_indices: &[u8; 16],
    insertion_old_root: &FieldElement,
    insertion_new_root: &FieldElement,
    insertion_leaf_index: u32,
) -> Result<String, ProofGenError> {
    // Format merkle path and indices arrays
    let path_str: Vec<String> = merkle_proof
        .path
        .iter()
        .map(|f| format!("\"{}\"", field_to_hex(f)))
        .collect();
    let indices_str: Vec<String> = merkle_proof
        .indices
        .iter()
        .map(|i| format!("\"{}\"", i))
        .collect();

    let ins_siblings_str: Vec<String> = insertion_siblings
        .iter()
        .map(|f| format!("\"{}\"", field_to_hex(f)))
        .collect();
    let ins_indices_str: Vec<String> = insertion_indices
        .iter()
        .map(|i| format!("\"{}\"", i))
        .collect();

    let in_note = &input_note.note;

    // Change note values
    let (change_value, change_owner, change_rand, change_denom, change_ts) =
        if let Some(cn) = change_note {
            (
                cn.value,
                field_to_hex(&cn.owner),
                field_to_hex(&cn.randomness),
                cn.denomination,
                cn.timestamp,
            )
        } else {
            (0, "0".to_string(), "0".to_string(), 0, 0)
        };

    let change_asset_type = if change_note.is_some() { 1 } else { 0 };

    Ok(format!(
        r#"# Auto-generated by client-rs SDK (withdraw)
merkle_root = "{merkle_root}"
nullifier_0 = "{nullifier}"
nullifier_1 = "0"
output_commitment_0 = "{change_commit}"
output_commitment_1 = "{out_1_commit}"
public_value_in = "0"
public_value_out = "{withdraw_amount}"
current_index = "{current_index}"
current_timestamp = "{current_timestamp}"
recipient = "{recipient}"
insertion_old_root = "{ins_old_root}"
insertion_new_root = "{ins_new_root}"
insertion_leaf_index = "{ins_leaf_index}"

master_secret = "{master_secret_hex}"
insertion_siblings = [{ins_siblings}]
insertion_indices = [{ins_indices}]

[in_0]
indices = [{indices}]
path = [{path}]

[in_0.note]
value = "{in_value}"
asset_type = "{in_asset}"
owner = "{in_owner}"
randomness = "{in_randomness}"
denomination = "{in_denom}"
timestamp = "{in_timestamp}"

[in_1]
indices = ["0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]
path = ["0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]

[in_1.note]
value = "0"
asset_type = "0"
owner = "0"
randomness = "0"
denomination = "0"
timestamp = "0"

[out_0]
value = "{change_value}"
asset_type = "{change_asset}"
owner = "{change_owner}"
randomness = "{change_rand}"
denomination = "{change_denom}"
timestamp = "{change_ts}"

[out_1]
value = "0"
asset_type = "0"
owner = "0"
randomness = "0"
denomination = "0"
timestamp = "0"
"#,
        merkle_root = field_to_hex(merkle_root),
        nullifier = field_to_hex(nullifier),
        change_commit = field_to_hex(change_commitment),
        out_1_commit = field_to_hex(out_1_commitment),
        withdraw_amount = withdraw_amount,
        current_index = current_index,
        current_timestamp = current_timestamp,
        recipient = field_to_hex(recipient),
        ins_old_root = field_to_hex(insertion_old_root),
        ins_new_root = field_to_hex(insertion_new_root),
        ins_leaf_index = insertion_leaf_index,
        master_secret_hex = field_to_hex(master_secret),
        ins_siblings = ins_siblings_str.join(", "),
        ins_indices = ins_indices_str.join(", "),
        indices = indices_str.join(", "),
        path = path_str.join(", "),
        in_value = in_note.value,
        in_asset = in_note.asset_type as u8,
        in_owner = field_to_hex(&in_note.owner),
        in_randomness = field_to_hex(&in_note.randomness),
        in_denom = in_note.denomination,
        in_timestamp = in_note.timestamp,
        change_value = change_value,
        change_asset = change_asset_type,
        change_owner = change_owner,
        change_rand = change_rand,
        change_denom = change_denom,
        change_ts = change_ts,
    ))
}

/// Write Prover.toml, run nargo execute + sunspot prove, read back artifacts
fn run_proof_pipeline(
    prover_toml: &str,
    config: &ProofGenConfig,
) -> Result<(Vec<u8>, Vec<u8>), ProofGenError> {
    let circuit_dir = &config.circuit_dir;
    let target_dir = circuit_dir.join("target");

    // Write Prover.toml
    let prover_path = circuit_dir.join("Prover.toml");
    fs::write(&prover_path, prover_toml)?;

    // Run nargo execute
    let nargo_output = Command::new(&config.nargo_bin)
        .args(["execute"])
        .current_dir(circuit_dir)
        .output()?;

    if !nargo_output.status.success() {
        return Err(ProofGenError::NargoFailed(
            String::from_utf8_lossy(&nargo_output.stderr).to_string(),
        ));
    }

    // Run sunspot prove
    let prove_output = Command::new(&config.sunspot_bin)
        .args([
            "prove",
            "join_split.json",
            "join_split.gz",
            "join_split.ccs",
            "join_split.pk",
        ])
        .current_dir(&target_dir)
        .output()?;

    if !prove_output.status.success() {
        return Err(ProofGenError::SunspotFailed(
            String::from_utf8_lossy(&prove_output.stderr).to_string(),
        ));
    }

    // Read proof
    let proof_path = target_dir.join("join_split.proof");
    let proof = fs::read(&proof_path).map_err(|_| {
        ProofGenError::MissingArtifact(proof_path.display().to_string())
    })?;

    if proof.len() != PROOF_SIZE {
        return Err(ProofGenError::InvalidProofSize {
            expected: PROOF_SIZE,
            actual: proof.len(),
        });
    }

    // Read public witness
    let pw_path = target_dir.join("join_split.pw");
    let pw = fs::read(&pw_path).map_err(|_| {
        ProofGenError::MissingArtifact(pw_path.display().to_string())
    })?;

    if pw.len() != PUBLIC_WITNESS_SIZE {
        return Err(ProofGenError::InvalidPwSize {
            expected: PUBLIC_WITNESS_SIZE,
            actual: pw.len(),
        });
    }

    Ok((proof, pw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_deposit_prover_toml() {
        let master_secret = FieldElement::from(12345u128);
        let owner = compute_owner_pubkey(master_secret).unwrap();
        let randomness = FieldElement::from(0x42u128);
        let merkle_root = FieldElement::zero();

        let out_0 = Note {
            value: 50_000_000,
            asset_type: AssetType::YcSol,
            owner,
            randomness,
            denomination: 0,
            timestamp: 1700000000,
        };
        let out_0_commit = compute_commitment(&out_0).unwrap();
        let dummy = create_dummy_note();
        let out_1_commit = compute_commitment(&dummy).unwrap();

        // Dummy insertion path (all zeros for testing)
        let ins_siblings = [FieldElement::zero(); 16];
        let ins_indices = [0u8; 16];
        let ins_old_root = FieldElement::zero();
        let ins_new_root = FieldElement::zero();

        let toml = build_deposit_prover_toml(
            &merkle_root,
            &out_0_commit,
            &out_1_commit,
            50_000_000,
            1_000_000_000,
            1700000000,
            &master_secret,
            50_000_000,
            &owner,
            &randomness,
            &ins_siblings,
            &ins_indices,
            &ins_old_root,
            &ins_new_root,
            0,
        );

        // Verify key fields are present
        assert!(toml.contains("merkle_root"));
        assert!(toml.contains("public_value_in = \"50000000\""));
        assert!(toml.contains("public_value_out = \"0\""));
        assert!(toml.contains("master_secret"));
        assert!(toml.contains("[in_0]"));
        assert!(toml.contains("[out_0]"));
        assert!(toml.contains("[out_1]"));
        assert!(toml.contains("insertion_old_root"));
        assert!(toml.contains("insertion_new_root"));
        assert!(toml.contains("insertion_leaf_index"));
        assert!(toml.contains("insertion_siblings"));
        assert!(toml.contains("insertion_indices"));
    }
}
