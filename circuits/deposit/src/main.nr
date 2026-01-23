use dep::poseidon::poseidon::bn254;

global SCALE: Field = 1000000000;
global DENOM_0_1_SOL: Field = 100000000;
global DENOM_0_5_SOL: Field = 500000000;
global DENOM_1_SOL: Field = 1000000000;
global DENOM_5_SOL: Field = 5000000000;

fn is_valid_denomination(amount: Field) -> bool {
    (amount == DENOM_0_1_SOL)
        | (amount == DENOM_0_5_SOL)
        | (amount == DENOM_1_SOL)
        | (amount == DENOM_5_SOL)
}

fn main(
    old_shares: Field,
    old_salt: Field,
    deposit_lamports: Field,
    new_salt: Field,
    old_commitment: pub Field,
    new_commitment: pub Field,
    index: pub Field,
    shares_minted: pub Field,
) {
    let computed_old = bn254::hash_2([old_shares, old_salt]);
    assert(computed_old == old_commitment);

    assert(is_valid_denomination(deposit_lamports));

    let computed_shares = (deposit_lamports * SCALE) / index;
    assert(computed_shares == shares_minted);

    let new_shares = old_shares + shares_minted;
    let computed_new = bn254::hash_2([new_shares, new_salt]);
    assert(computed_new == new_commitment);
}

#[test]
fn test_first_deposit() {
    let old_shares = 0;
    let old_salt: Field = 0x1234567890abcdef;
    let new_salt: Field = 0xfedcba0987654321;
    let deposit_lamports = DENOM_1_SOL;
    let index = SCALE;
    let shares_minted = (deposit_lamports * SCALE) / index;

    let old_commitment = bn254::hash_2([old_shares, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares, new_salt]);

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
    let old_shares: Field = 1000000000;
    let old_salt: Field = 0xaabbccdd;
    let new_salt: Field = 0xddccbbaa;
    let deposit_lamports = DENOM_5_SOL;
    let index: Field = 1050000000;
    let shares_minted = (deposit_lamports * SCALE) / index;

    let old_commitment = bn254::hash_2([old_shares, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares, new_salt]);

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
        let old_shares = 0;
        let shares_minted = (denom * SCALE) / index;
        let old_commitment = bn254::hash_2([old_shares, old_salt]);
        let new_shares = old_shares + shares_minted;
        let new_commitment = bn254::hash_2([new_shares, new_salt]);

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
    let old_shares = 0;
    let old_salt: Field = 0x1234;
    let new_salt: Field = 0x5678;
    let deposit_lamports: Field = 200000000;
    let index = SCALE;
    let shares_minted = (deposit_lamports * SCALE) / index;

    let old_commitment = bn254::hash_2([old_shares, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares, new_salt]);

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
fn test_wrong_old_commitment() {
    let old_shares = 0;
    let old_salt: Field = 0x1234;
    let new_salt: Field = 0x5678;
    let deposit_lamports = DENOM_1_SOL;
    let index = SCALE;
    let shares_minted = (deposit_lamports * SCALE) / index;

    let wrong_old_commitment: Field = 0xdeadbeef;
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares, new_salt]);

    main(
        old_shares,
        old_salt,
        deposit_lamports,
        new_salt,
        wrong_old_commitment,
        new_commitment,
        index,
        shares_minted,
    );
}

#[test(should_fail)]
fn test_wrong_shares_calculation() {
    let old_shares = 0;
    let old_salt: Field = 0x1234;
    let new_salt: Field = 0x5678;
    let deposit_lamports = DENOM_1_SOL;
    let index = SCALE;
    let wrong_shares_minted: Field = 999999999;

    let old_commitment = bn254::hash_2([old_shares, old_salt]);
    let new_shares = old_shares + wrong_shares_minted;
    let new_commitment = bn254::hash_2([new_shares, new_salt]);

    main(
        old_shares,
        old_salt,
        deposit_lamports,
        new_salt,
        old_commitment,
        new_commitment,
        index,
        wrong_shares_minted,
    );
}
