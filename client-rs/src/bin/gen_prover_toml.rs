//! Generate Prover.toml for the join_split circuit
//!
//! Outputs a valid Prover.toml for a deposit transaction that can be used
//! with `nargo execute` and `sunspot prove`.

use acir::{AcirField, FieldElement};
use yieldcash_client::crypto::{compute_owner_pubkey, field_to_bytes, hash_2};
use yieldcash_client::note::{compute_commitment, create_dummy_note};
use yieldcash_client::types::{AssetType, Note, SCALE, VALID_DENOMINATIONS};

fn field_to_hex(f: &FieldElement) -> String {
    format!("0x{}", hex::encode(field_to_bytes(f)))
}

fn main() {
    let master_secret = FieldElement::from(12345u128);
    let owner_pubkey = compute_owner_pubkey(master_secret).unwrap();

    // --- Deposit scenario ---
    // Deposit 0.05 SOL: public_value_in = 50_000_000, public_value_out = 0
    // Input: 2 dummy notes (no existing notes)
    // Output: 1 real note with value = deposit_shares, 1 dummy note

    let deposit_amount: u64 = VALID_DENOMINATIONS[0]; // 50_000_000
    let current_index: u64 = SCALE;
    let current_timestamp: u64 = 1700000000;

    // Calculate shares for deposit
    let deposit_shares = (deposit_amount as u128 * SCALE as u128) / current_index as u128;

    // Dummy note commitment (all-zero note)
    let dummy = create_dummy_note();
    let dummy_commitment = compute_commitment(&dummy).unwrap();

    // Create output note 0: the deposited funds
    let out_0 = Note {
        value: deposit_shares as u64,
        asset_type: AssetType::YcSol,
        owner: owner_pubkey,
        randomness: FieldElement::from(0x42u128), // deterministic for testing
        denomination: 0, // denomination index
        timestamp: current_timestamp,
    };
    let out_0_commitment = compute_commitment(&out_0).unwrap();

    // Output 1 is a dummy note
    let out_1 = create_dummy_note();
    let out_1_commitment = compute_commitment(&out_1).unwrap();

    // For dummy inputs, merkle_root doesn't matter, nullifiers must be 0
    let merkle_root = FieldElement::zero();

    println!("# Auto-generated Prover.toml for deposit test");
    println!("# Deposit {} lamports (0.05 SOL) with SCALE index", deposit_amount);
    println!();
    println!("# Public inputs");
    println!("merkle_root = \"{}\"", field_to_hex(&merkle_root));
    println!("nullifier_0 = \"0\"");
    println!("nullifier_1 = \"0\"");
    println!("output_commitment_0 = \"{}\"", field_to_hex(&out_0_commitment));
    println!("output_commitment_1 = \"{}\"", field_to_hex(&out_1_commitment));
    println!("public_value_in = \"{}\"", deposit_amount);
    println!("public_value_out = \"0\"");
    println!("current_index = \"{}\"", current_index);
    println!("current_timestamp = \"{}\"", current_timestamp);
    println!("recipient = \"0\"");
    println!();
    println!("# Private inputs");
    println!("master_secret = \"{}\"", field_to_hex(&master_secret));
    println!();
    println!("# Input 0: Dummy note");
    println!("[in_0]");
    println!("indices = [\"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\"]");
    println!("path = [\"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\"]");
    println!();
    println!("[in_0.note]");
    println!("value = \"0\"");
    println!("asset_type = \"0\"");
    println!("owner = \"0\"");
    println!("randomness = \"0\"");
    println!("denomination = \"0\"");
    println!("timestamp = \"0\"");
    println!();
    println!("# Input 1: Dummy note");
    println!("[in_1]");
    println!("indices = [\"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\"]");
    println!("path = [\"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\", \"0\"]");
    println!();
    println!("[in_1.note]");
    println!("value = \"0\"");
    println!("asset_type = \"0\"");
    println!("owner = \"0\"");
    println!("randomness = \"0\"");
    println!("denomination = \"0\"");
    println!("timestamp = \"0\"");
    println!();
    println!("# Output 0: Real note (deposit)");
    println!("[out_0]");
    println!("value = \"{}\"", out_0.value);
    println!("asset_type = \"{}\"", out_0.asset_type as u8);
    println!("owner = \"{}\"", field_to_hex(&out_0.owner));
    println!("randomness = \"{}\"", field_to_hex(&out_0.randomness));
    println!("denomination = \"{}\"", out_0.denomination);
    println!("timestamp = \"{}\"", out_0.timestamp);
    println!();
    println!("# Output 1: Dummy note");
    println!("[out_1]");
    println!("value = \"0\"");
    println!("asset_type = \"0\"");
    println!("owner = \"0\"");
    println!("randomness = \"0\"");
    println!("denomination = \"0\"");
    println!("timestamp = \"0\"");

    // Print useful info to stderr
    eprintln!("=== Generated Deposit Prover.toml ===");
    eprintln!("  Deposit amount: {} lamports", deposit_amount);
    eprintln!("  Deposit shares: {}", deposit_shares);
    eprintln!("  Owner pubkey: {}", field_to_hex(&owner_pubkey));
    eprintln!("  Output 0 commitment: {}", field_to_hex(&out_0_commitment));
    eprintln!("  Dummy note commitment: {}", field_to_hex(&dummy_commitment));
    eprintln!("  Output 1 commitment: {}", field_to_hex(&out_1_commitment));
}
