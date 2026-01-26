//! Client-side incremental Merkle tree using Poseidon2 (Noir-compatible).
//!
//! Mirrors the on-chain IncrementalMerkleTree structure but performs
//! hash computations using the real Poseidon2 function from
//! `bn254_blackbox_solver`, matching the Noir circuit.
//!
//! The on-chain program cannot run Poseidon2 (BPF doesn't support arkworks),
//! so the client computes merkle roots and proofs off-chain and passes
//! the results to the program.

use acir::{AcirField, FieldElement};
use crate::crypto::{hash_2, field_to_bytes, CryptoError};
use crate::types::{MerkleProof, TREE_DEPTH};

/// Client-side incremental Merkle tree with Poseidon2 hashing.
///
/// Tracks all inserted leaves and filled subtrees to support:
/// - Computing new roots after leaf insertion
/// - Generating merkle proofs for any inserted leaf
pub struct ClientMerkleTree {
    /// Hash of the rightmost filled subtree at each level (same as on-chain).
    filled_subtrees: [FieldElement; TREE_DEPTH],
    /// Precomputed zero hashes for each level.
    zeros: [FieldElement; TREE_DEPTH],
    /// Current root of the tree.
    pub current_root: FieldElement,
    /// Next leaf index.
    pub next_index: u32,
    /// All inserted leaves (needed for merkle proof generation).
    leaves: Vec<FieldElement>,
}

impl ClientMerkleTree {
    /// Create a new empty Merkle tree.
    pub fn new() -> Result<Self, CryptoError> {
        let zeros = Self::compute_zeros()?;
        // Empty root = hash_2(zeros[15], zeros[15])
        let empty_root = hash_2(zeros[TREE_DEPTH - 1], zeros[TREE_DEPTH - 1])?;

        Ok(ClientMerkleTree {
            filled_subtrees: zeros,
            zeros,
            current_root: empty_root,
            next_index: 0,
            leaves: Vec::new(),
        })
    }

    /// Compute the zero hashes for each level using Poseidon2.
    fn compute_zeros() -> Result<[FieldElement; TREE_DEPTH], CryptoError> {
        let mut zeros = [FieldElement::zero(); TREE_DEPTH];
        let mut current = FieldElement::zero();
        for i in 0..TREE_DEPTH {
            zeros[i] = current;
            current = hash_2(current, current)?;
        }
        Ok(zeros)
    }

    /// Insert a leaf and return the new root.
    ///
    /// Uses the same incremental insertion algorithm as the on-chain tree
    /// (Tornado Cash pattern), but with real Poseidon2 hashing.
    pub fn insert(&mut self, leaf: FieldElement) -> Result<FieldElement, CryptoError> {
        self.leaves.push(leaf);

        let mut current_index = self.next_index;
        let mut current_hash = leaf;

        for level in 0..TREE_DEPTH {
            if current_index % 2 == 0 {
                self.filled_subtrees[level] = current_hash;
                current_hash = hash_2(current_hash, self.zeros[level])?;
            } else {
                current_hash = hash_2(self.filled_subtrees[level], current_hash)?;
            }
            current_index /= 2;
        }

        self.next_index += 1;
        self.current_root = current_hash;
        Ok(current_hash)
    }

    /// Get the current root as bytes.
    pub fn root_bytes(&self) -> [u8; 32] {
        field_to_bytes(&self.current_root)
    }

    /// Generate a merkle proof for the leaf at the given index.
    ///
    /// Returns the path (sibling hashes) and indices (left/right position)
    /// needed by the Noir circuit to verify membership.
    pub fn get_proof(&self, leaf_index: u32) -> Result<MerkleProof, CryptoError> {
        let mut path = [FieldElement::zero(); TREE_DEPTH];
        let mut indices = [0u8; TREE_DEPTH];

        for level in 0..TREE_DEPTH {
            let node_pos = (leaf_index as usize) >> level;
            indices[level] = (node_pos & 1) as u8;
            let sibling_pos = node_pos ^ 1;
            path[level] = self.compute_node(level, sibling_pos)?;
        }

        Ok(MerkleProof { path, indices })
    }

    /// Compute the hash value of a node at a given (level, index) in the tree.
    ///
    /// Uses the optimization that entirely empty subtrees equal the
    /// precomputed zero hash at that level, avoiding unnecessary computation.
    fn compute_node(&self, level: usize, index: usize) -> Result<FieldElement, CryptoError> {
        if level == 0 {
            // Leaf level
            if index < self.leaves.len() {
                Ok(self.leaves[index])
            } else {
                Ok(self.zeros[0])
            }
        } else {
            // Check if entire subtree is empty (optimization)
            let first_leaf_in_subtree = index * (1 << level);
            if first_leaf_in_subtree >= self.leaves.len() {
                return Ok(self.zeros[level]);
            }

            let left = self.compute_node(level - 1, index * 2)?;
            let right = self.compute_node(level - 1, index * 2 + 1)?;
            hash_2(left, right)
        }
    }
}

/// Convenience function: create an empty root as bytes.
pub fn empty_root_bytes() -> Result<[u8; 32], CryptoError> {
    let tree = ClientMerkleTree::new()?;
    Ok(tree.root_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_tree_root_matches_on_chain() {
        let tree = ClientMerkleTree::new().unwrap();
        let root = tree.root_bytes();

        // Must match the EMPTY_ROOT in programs/yieldcash/src/utils.rs
        let expected: [u8; 32] = [
            0x14, 0xf4, 0x4d, 0x67, 0x2e, 0xb3, 0x57, 0x73,
            0x9e, 0x42, 0x46, 0x34, 0x97, 0xf9, 0xfd, 0xac,
            0x46, 0x62, 0x3a, 0xf8, 0x63, 0xee, 0xa4, 0xd9,
            0x47, 0xca, 0x00, 0xa4, 0x97, 0xdc, 0xde, 0xb3,
        ];

        assert_eq!(root, expected, "Empty root must match on-chain EMPTY_ROOT");
    }

    #[test]
    fn test_insert_single_leaf() {
        let mut tree = ClientMerkleTree::new().unwrap();
        let leaf = FieldElement::from(42u128);

        let root1 = tree.insert(leaf).unwrap();
        assert_ne!(tree.root_bytes(), [0u8; 32], "Root should change after insert");

        // Inserting the same leaf again should give a different root
        // (because it's at a different index)
        let root2 = tree.insert(leaf).unwrap();
        assert_ne!(root1, root2, "Different insertions should give different roots");
    }

    #[test]
    fn test_merkle_proof_verifies() {
        let mut tree = ClientMerkleTree::new().unwrap();
        let leaf = FieldElement::from(12345u128);

        tree.insert(leaf).unwrap();
        let proof = tree.get_proof(0).unwrap();

        // Verify the proof by computing the root from the proof
        let computed_root = crate::crypto::compute_merkle_root(
            leaf,
            &proof.path,
            &proof.indices,
        ).unwrap();

        assert_eq!(
            computed_root, tree.current_root,
            "Merkle proof should verify to the current root"
        );
    }

    #[test]
    fn test_merkle_proof_two_leaves() {
        let mut tree = ClientMerkleTree::new().unwrap();
        let leaf_a = FieldElement::from(111u128);
        let leaf_b = FieldElement::from(222u128);

        tree.insert(leaf_a).unwrap();
        tree.insert(leaf_b).unwrap();

        // Proof for first leaf
        let proof_a = tree.get_proof(0).unwrap();
        let root_a = crate::crypto::compute_merkle_root(leaf_a, &proof_a.path, &proof_a.indices).unwrap();
        assert_eq!(root_a, tree.current_root);

        // Proof for second leaf
        let proof_b = tree.get_proof(1).unwrap();
        let root_b = crate::crypto::compute_merkle_root(leaf_b, &proof_b.path, &proof_b.indices).unwrap();
        assert_eq!(root_b, tree.current_root);
    }
}
