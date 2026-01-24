use dep::poseidon2;

global SCALE: u64 = 1000000000;
global MIN_INDEX: u64 = SCALE;

fn hash2(a: Field, b: Field) -> Field {
    poseidon2::bn254::hash_2([a, b])
}

fn hash3(a: Field, b: Field, c: Field) -> Field {
    poseidon2::bn254::hash_3([a, b, c])
}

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
    assert(hash2(current_shares as Field, current_salt) == current_commitment);
    assert(shares_to_burn <= current_shares);
    assert(index >= MIN_INDEX);
    assert(((shares_to_burn as u128 * index as u128) / SCALE as u128) as u64 == payout_lamports);
    assert(hash2((current_shares - shares_to_burn) as Field, new_salt) == new_commitment);
    assert(hash3(current_commitment, shares_to_burn as Field, nullifier_secret) == nullifier);
}

fn compute_payout(shares: u64, index: u64) -> u64 {
    ((shares as u128 * index as u128) / SCALE as u128) as u64
}

struct TestInputs {
    current_commitment: Field,
    new_commitment: Field,
    payout: u64,
    nullifier: Field,
}

fn make_test_inputs(current_shares: u64, burn: u64, index: u64, secret: Field) -> TestInputs {
    let current_commitment = hash2(current_shares as Field, 0x1234);
    TestInputs {
        current_commitment,
        new_commitment: hash2((current_shares - burn) as Field, 0x5678),
        payout: compute_payout(burn, index),
        nullifier: hash3(current_commitment, burn as Field, secret),
    }
}

#[test]
fn test_withdrawal() {
    let t = make_test_inputs(2000000000, 500000000, SCALE, 0xabcd);
    main(2000000000, 0x1234, 500000000, 0x5678, 0xabcd, t.current_commitment, t.new_commitment, SCALE, t.payout, t.nullifier);
}

#[test(should_fail)]
fn test_underflow() {
    let current_commitment = hash2(100, 0x1234);
    let new_commitment = hash2(0, 0x5678);
    let payout = compute_payout(1000, SCALE);
    let nullifier = hash3(current_commitment, 1000, 0xabcd);
    main(100, 0x1234, 1000, 0x5678, 0xabcd, current_commitment, new_commitment, SCALE, payout, nullifier);
}

#[test(should_fail)]
fn test_wrong_payout() {
    let t = make_test_inputs(1000000000, 500000000, SCALE, 0xabcd);
    main(1000000000, 0x1234, 500000000, 0x5678, 0xabcd, t.current_commitment, t.new_commitment, SCALE, 999999999, t.nullifier);
}

#[test(should_fail)]
fn test_wrong_nullifier() {
    let t = make_test_inputs(1000000000, 500000000, SCALE, 0xabcd);
    main(1000000000, 0x1234, 500000000, 0x5678, 0xabcd, t.current_commitment, t.new_commitment, SCALE, t.payout, 0xbad);
}
