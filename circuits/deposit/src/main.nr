use dep::poseidon::poseidon::bn254;

global SCALE: u64 = 1000000000;
global DENOM_0_1_SOL: u64 = 100000000;
global DENOM_0_5_SOL: u64 = 500000000;
global DENOM_1_SOL: u64 = 1000000000;
global DENOM_5_SOL: u64 = 5000000000;
global MIN_INDEX: u64 = SCALE;

fn is_valid_denomination(amount: u64) -> bool {
    (amount == DENOM_0_1_SOL)
        | (amount == DENOM_0_5_SOL)
        | (amount == DENOM_1_SOL)
        | (amount == DENOM_5_SOL)
}

fn main(
    old_shares: u64,
    old_salt: Field,
    deposit_lamports: u64,
    new_salt: Field,
    old_commitment: pub Field,
    new_commitment: pub Field,
    index: pub u64,
    shares_minted: pub u64,
) {
    let computed_old = bn254::hash_2([old_shares as Field, old_salt]);
    assert(computed_old == old_commitment);

    assert(is_valid_denomination(deposit_lamports));

    assert(index >= MIN_INDEX);

    let computed_shares = (deposit_lamports as u128 * SCALE as u128) / index as u128;
    assert(computed_shares == shares_minted as u128);

    let new_shares = old_shares + shares_minted;
    let computed_new = bn254::hash_2([new_shares as Field, new_salt]);
    assert(computed_new == new_commitment);
}

#[test]
fn test_first_deposit() {
    let old_shares: u64 = 0;
    let old_salt: Field = 0x1234567890abcdef;
    let new_salt: Field = 0xfedcba0987654321;
    let deposit_lamports = DENOM_1_SOL;
    let index = SCALE;
    let shares_minted = ((deposit_lamports as u128 * SCALE as u128) / index as u128) as u64;

    let old_commitment = bn254::hash_2([old_shares as Field, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares as Field, new_salt]);

    main(
        old_shares,
        old_salt,
        deposit_lamports,
        new_salt,
        old_commitment,
        new_commitment,
        index,
        shares_minted,
    );
}

#[test]
fn test_subsequent_deposit() {
    let old_shares: u64 = 1000000000;
    let old_salt: Field = 0xaabbccdd;
    let new_salt: Field = 0xddccbbaa;
    let deposit_lamports = DENOM_5_SOL;
    let index: u64 = 1050000000;
    let shares_minted = ((deposit_lamports as u128 * SCALE as u128) / index as u128) as u64;

    let old_commitment = bn254::hash_2([old_shares as Field, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares as Field, new_salt]);

    main(
        old_shares,
        old_salt,
        deposit_lamports,
        new_salt,
        old_commitment,
        new_commitment,
        index,
        shares_minted,
    );
}

#[test]
fn test_all_denominations() {
    let old_salt: Field = 0x11111111;
    let new_salt: Field = 0x22222222;
    let index = SCALE;
    let denominations = [DENOM_0_1_SOL, DENOM_0_5_SOL, DENOM_1_SOL, DENOM_5_SOL];

    for denom in denominations {
        let old_shares: u64 = 0;
        let shares_minted = ((denom as u128 * SCALE as u128) / index as u128) as u64;
        let old_commitment = bn254::hash_2([old_shares as Field, old_salt]);
        let new_shares = old_shares + shares_minted;
        let new_commitment = bn254::hash_2([new_shares as Field, new_salt]);

        main(
            old_shares,
            old_salt,
            denom,
            new_salt,
            old_commitment,
            new_commitment,
            index,
            shares_minted,
        );
    }
}

#[test(should_fail)]
fn test_invalid_denomination() {
    let old_shares: u64 = 0;
    let old_salt: Field = 0x1234;
    let new_salt: Field = 0x5678;
    let deposit_lamports: u64 = 200000000;
    let index = SCALE;
    let shares_minted = ((deposit_lamports as u128 * SCALE as u128) / index as u128) as u64;

    let old_commitment = bn254::hash_2([old_shares as Field, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares as Field, new_salt]);

    main(
        old_shares,
        old_salt,
        deposit_lamports,
        new_salt,
        old_commitment,
        new_commitment,
        index,
        shares_minted,
    );
}

#[test(should_fail)]
fn test_zero_index() {
    let old_shares: u64 = 0;
    let old_salt: Field = 0x1234;
    let new_salt: Field = 0x5678;
    let deposit_lamports = DENOM_1_SOL;
    let index: u64 = 0;
    let shares_minted: u64 = 1000000000;

    let old_commitment = bn254::hash_2([old_shares as Field, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares as Field, new_salt]);

    main(
        old_shares,
        old_salt,
        deposit_lamports,
        new_salt,
        old_commitment,
        new_commitment,
        index,
        shares_minted,
    );
}

#[test(should_fail)]
fn test_index_below_minimum() {
    let old_shares: u64 = 0;
    let old_salt: Field = 0x1234;
    let new_salt: Field = 0x5678;
    let deposit_lamports = DENOM_1_SOL;
    let index: u64 = 999999999;
    let shares_minted: u64 = 1000000000;

    let old_commitment = bn254::hash_2([old_shares as Field, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares as Field, new_salt]);

    main(
        old_shares,
        old_salt,
        deposit_lamports,
        new_salt,
        old_commitment,
        new_commitment,
        index,
        shares_minted,
    );
}
