//! YieldCash Rust Client SDK
//!
//! Provides Noir-compatible cryptographic primitives for the YieldCash privacy pool.
//! Uses the same Poseidon2 implementation as Noir's bn254 blackbox solver.

pub mod crypto;
pub mod merkle;
pub mod types;
pub mod note;
pub mod proof;
pub mod proof_gen;
pub mod solana;

pub use crypto::*;
pub use merkle::*;
pub use types::*;
pub use note::*;
pub use proof_gen::*;
pub use solana::*;
