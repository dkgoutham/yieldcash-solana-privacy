use dep::poseidon::poseidon::bn254;

fn main(
    current_shares: Field,
    current_salt: Field,
    shares_to_burn: Field,
    new_salt: Field,
    nullifier_secret: Field,
    current_commitment: pub Field,
    new_commitment: pub Field,
    nullifier: pub Field,
) {
    let computed_current = bn254::hash_2([current_shares, current_salt]);
    assert(computed_current == current_commitment);

    let new_shares = current_shares - shares_to_burn;
    let computed_new = bn254::hash_2([new_shares, new_salt]);
    assert(computed_new == new_commitment);

    let computed_nullifier = bn254::hash_3([current_commitment, shares_to_burn, nullifier_secret]);
    assert(computed_nullifier == nullifier);
}

#[test]
fn test_withdrawal() {
    let current_shares = 1000000000;
    let current_salt = 12345;
    let shares_to_burn = 500000000;
    let new_salt = 67890;
    let nullifier_secret = 11111;

    let current_commitment = bn254::hash_2([current_shares, current_salt]);
    let new_shares = current_shares - shares_to_burn;
    let new_commitment = bn254::hash_2([new_shares, new_salt]);
    let nullifier = bn254::hash_3([current_commitment, shares_to_burn, nullifier_secret]);

    main(
        current_shares,
        current_salt,
        shares_to_burn,
        new_salt,
        nullifier_secret,
        current_commitment,
        new_commitment,
        nullifier,
    );
}
