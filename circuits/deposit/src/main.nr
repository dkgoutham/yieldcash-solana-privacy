use dep::poseidon2;

global SCALE: u64 = 1000000000;
global DENOM_0_1_SOL: u64 = 100000000;
global DENOM_0_5_SOL: u64 = 500000000;
global DENOM_1_SOL: u64 = 1000000000;
global DENOM_5_SOL: u64 = 5000000000;
global MIN_INDEX: u64 = SCALE;

fn hash2(a: Field, b: Field) -> Field {
    poseidon2::bn254::hash_2([a, b])
}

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
    assert(hash2(old_shares as Field, old_salt) == old_commitment);
    assert(is_valid_denomination(deposit_lamports));
    assert(index >= MIN_INDEX);
    assert((deposit_lamports as u128 * SCALE as u128) / index as u128 == shares_minted as u128);
    assert(hash2((old_shares + shares_minted) as Field, new_salt) == new_commitment);
}

fn compute_shares(deposit: u64, index: u64) -> u64 {
    ((deposit as u128 * SCALE as u128) / index as u128) as u64
}

fn make_test_inputs(
    old_shares: u64,
    deposit: u64,
    index: u64,
) -> (Field, Field, u64) {
    let shares = compute_shares(deposit, index);
    let old_commitment = hash2(old_shares as Field, 0x1234);
    let new_commitment = hash2((old_shares + shares) as Field, 0x5678);
    (old_commitment, new_commitment, shares)
}

#[test]
fn test_deposit() {
    let (old_commitment, new_commitment, shares) = make_test_inputs(0, DENOM_1_SOL, SCALE);
    main(0, 0x1234, DENOM_1_SOL, 0x5678, old_commitment, new_commitment, SCALE, shares);
}

#[test(should_fail)]
fn test_invalid_denomination() {
    let (old_commitment, new_commitment, shares) = make_test_inputs(0, 200000000, SCALE);
    main(0, 0x1234, 200000000, 0x5678, old_commitment, new_commitment, SCALE, shares);
}

#[test(should_fail)]
fn test_invalid_index() {
    let old_commitment = hash2(0, 0x1234);
    let new_commitment = hash2(0, 0x5678);
    main(0, 0x1234, DENOM_1_SOL, 0x5678, old_commitment, new_commitment, 0, 0);
}

#[test(should_fail)]
fn test_wrong_commitment() {
    let (_, new_commitment, shares) = make_test_inputs(0, DENOM_1_SOL, SCALE);
    let fake_commitment = hash2(9999, 0x1234);
    main(0, 0x1234, DENOM_1_SOL, 0x5678, fake_commitment, new_commitment, SCALE, shares);
}

#[test(should_fail)]
fn test_wrong_shares() {
    let old_commitment = hash2(0, 0x1234);
    let wrong_shares: u64 = 2000000000;
    let new_commitment = hash2(wrong_shares as Field, 0x5678);
    main(0, 0x1234, DENOM_1_SOL, 0x5678, old_commitment, new_commitment, SCALE, wrong_shares);
}
