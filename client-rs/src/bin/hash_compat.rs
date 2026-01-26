//! Hash compatibility verification tool
//!
//! Prints hash values for known inputs that can be compared with Noir circuit outputs.

use acir::{AcirField, FieldElement};
use yieldcash_client::crypto::{hash_2, compute_owner_pubkey, compute_nullifier, field_to_bytes};
use yieldcash_client::note::compute_commitment;
use yieldcash_client::types::{Note, AssetType};

fn main() {
    println!("=== YieldCash Hash Compatibility Test ===\n");

    // Test 1: Owner pubkey derivation
    // Noir: compute_owner_pubkey(0x111)
    println!("Test 1: Owner Pubkey Derivation");
    let pk1 = compute_owner_pubkey(FieldElement::from(0x111u128)).unwrap();
    let pk2 = compute_owner_pubkey(FieldElement::from(0x222u128)).unwrap();
    let pk3 = compute_owner_pubkey(FieldElement::from(0x333u128)).unwrap();
    println!("  compute_owner_pubkey(0x111) = 0x{}", hex::encode(field_to_bytes(&pk1)));
    println!("  compute_owner_pubkey(0x222) = 0x{}", hex::encode(field_to_bytes(&pk2)));
    println!("  compute_owner_pubkey(0x333) = 0x{}", hex::encode(field_to_bytes(&pk3)));
    println!("  All different: {}\n", pk1 != pk2 && pk2 != pk3 && pk1 != pk3);

    // Test 2: Nullifier computation
    // Noir: compute_nullifier(0x12345678, 0x111)
    println!("Test 2: Nullifier Computation");
    let commitment_field = FieldElement::from(0x12345678u128);
    let n1 = compute_nullifier(commitment_field, FieldElement::from(0x111u128)).unwrap();
    let n2 = compute_nullifier(commitment_field, FieldElement::from(0x222u128)).unwrap();
    println!("  compute_nullifier(0x12345678, 0x111) = 0x{}", hex::encode(field_to_bytes(&n1)));
    println!("  compute_nullifier(0x12345678, 0x222) = 0x{}", hex::encode(field_to_bytes(&n2)));
    println!("  Different secrets produce different nullifiers: {}\n", n1 != n2);

    // Test 3: Note commitment
    // Using same values as Noir test: test_commitment_hiding_property
    println!("Test 3: Note Commitment");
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
    println!("  Note 1 commitment: 0x{}", hex::encode(field_to_bytes(&c1)));
    println!("  Note 2 commitment: 0x{}", hex::encode(field_to_bytes(&c2)));
    println!("  Hiding property (c1 != c2): {}\n", c1 != c2);

    // Test 4: Basic hash_2 values for cross-checking
    println!("Test 4: Basic hash_2 Values");
    let h1 = hash_2(FieldElement::from(123u128), FieldElement::from(456u128)).unwrap();
    let h2 = hash_2(FieldElement::zero(), FieldElement::zero()).unwrap();
    let h3 = hash_2(FieldElement::from(1u128), FieldElement::from(0u128)).unwrap();
    println!("  hash_2(123, 456) = 0x{}", hex::encode(field_to_bytes(&h1)));
    println!("  hash_2(0, 0)     = 0x{}", hex::encode(field_to_bytes(&h2)));
    println!("  hash_2(1, 0)     = 0x{}", hex::encode(field_to_bytes(&h3)));

    println!("\n=== All tests completed ===");
}
