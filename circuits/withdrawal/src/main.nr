use dep::poseidon::poseidon::bn254;

global SCALE: u64 = 1000000000;
global MIN_INDEX: u64 = SCALE;

fn main(
    current_shares: u64,
    current_salt: Field,
    shares_to_burn: u64,
    new_salt: Field,
    nullifier_secret: Field,
    current_commitment: pub Field,
    new_commitment: pub Field,
    index: pub u64,
    payout_lamports: pub u64,
    nullifier: pub Field,
) {
    let computed_current = bn254::hash_2([current_shares as Field, current_salt]);
    assert(computed_current == current_commitment);

    assert(shares_to_burn <= current_shares);

    assert(index >= MIN_INDEX);

    let computed_payout = ((shares_to_burn as u128 * index as u128) / SCALE as u128) as u64;
    assert(computed_payout == payout_lamports);

    let new_shares = current_shares - shares_to_burn;
    let computed_new = bn254::hash_2([new_shares as Field, new_salt]);
    assert(computed_new == new_commitment);

    let computed_nullifier = bn254::hash_3([
        current_commitment,
        shares_to_burn as Field,
        nullifier_secret,
    ]);
    assert(computed_nullifier == nullifier);
}

#[test]
fn test_withdrawal() {
    let current_shares: u64 = 2000000000;
    let current_salt: Field = 0x1234;
    let shares_to_burn: u64 = 500000000;
    let new_salt: Field = 0x5678;
    let nullifier_secret: Field = 0xabcd;
    let index = SCALE;

    let current_commitment = bn254::hash_2([current_shares as Field, current_salt]);
    let new_shares = current_shares - shares_to_burn;
    let new_commitment = bn254::hash_2([new_shares as Field, new_salt]);
    let payout_lamports = ((shares_to_burn as u128 * index as u128) / SCALE as u128) as u64;
    let nullifier = bn254::hash_3([current_commitment, shares_to_burn as Field, nullifier_secret]);

    main(
        current_shares,
        current_salt,
        shares_to_burn,
        new_salt,
        nullifier_secret,
        current_commitment,
        new_commitment,
        index,
        payout_lamports,
        nullifier,
    );
}

#[test(should_fail)]
fn test_underflow() {
    let current_shares: u64 = 100;
    let current_salt: Field = 0x1234;
    let shares_to_burn: u64 = 1000;
    let new_salt: Field = 0x5678;
    let nullifier_secret: Field = 0xabcd;
    let index = SCALE;

    let current_commitment = bn254::hash_2([current_shares as Field, current_salt]);
    let payout_lamports = ((shares_to_burn as u128 * index as u128) / SCALE as u128) as u64;
    let new_commitment = bn254::hash_2([0 as Field, new_salt]);
    let nullifier = bn254::hash_3([current_commitment, shares_to_burn as Field, nullifier_secret]);

    main(
        current_shares,
        current_salt,
        shares_to_burn,
        new_salt,
        nullifier_secret,
        current_commitment,
        new_commitment,
        index,
        payout_lamports,
        nullifier,
    );
}

#[test(should_fail)]
fn test_wrong_payout() {
    let current_shares: u64 = 1000000000;
    let current_salt: Field = 0x1234;
    let shares_to_burn: u64 = 500000000;
    let new_salt: Field = 0x5678;
    let nullifier_secret: Field = 0xabcd;
    let index = SCALE;

    let current_commitment = bn254::hash_2([current_shares as Field, current_salt]);
    let new_shares = current_shares - shares_to_burn;
    let new_commitment = bn254::hash_2([new_shares as Field, new_salt]);
    let wrong_payout: u64 = 999999999;
    let nullifier = bn254::hash_3([current_commitment, shares_to_burn as Field, nullifier_secret]);

    main(
        current_shares,
        current_salt,
        shares_to_burn,
        new_salt,
        nullifier_secret,
        current_commitment,
        new_commitment,
        index,
        wrong_payout,
        nullifier,
    );
}

#[test(should_fail)]
fn test_wrong_nullifier() {
    let current_shares: u64 = 1000000000;
    let current_salt: Field = 0x1234;
    let shares_to_burn: u64 = 500000000;
    let new_salt: Field = 0x5678;
    let nullifier_secret: Field = 0xabcd;
    let index = SCALE;

    let current_commitment = bn254::hash_2([current_shares as Field, current_salt]);
    let new_shares = current_shares - shares_to_burn;
    let new_commitment = bn254::hash_2([new_shares as Field, new_salt]);
    let payout_lamports = ((shares_to_burn as u128 * index as u128) / SCALE as u128) as u64;
    let wrong_nullifier: Field = 0xbad;

    main(
        current_shares,
        current_salt,
        shares_to_burn,
        new_salt,
        nullifier_secret,
        current_commitment,
        new_commitment,
        index,
        payout_lamports,
        wrong_nullifier,
    );
}
