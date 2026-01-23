use dep::poseidon::poseidon::bn254;

fn main(
    old_shares: Field,
    old_salt: Field,
    new_salt: Field,
    old_commitment: pub Field,
    new_commitment: pub Field,
    shares_minted: pub Field,
) {
    let computed_old = bn254::hash_2([old_shares, old_salt]);
    assert(computed_old == old_commitment);

    let new_shares = old_shares + shares_minted;
    let computed_new = bn254::hash_2([new_shares, new_salt]);
    assert(computed_new == new_commitment);
}

#[test]
fn test_deposit() {
    let old_shares = 0;
    let old_salt = 12345;
    let new_salt = 67890;
    let shares_minted = 1000000000;
    let old_commitment = bn254::hash_2([old_shares, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares, new_salt]);

    main(
        old_shares,
        old_salt,
        new_salt,
        old_commitment,
        new_commitment,
        shares_minted,
    );
}
