use dep::poseidon2;

global MAX_BATCH_SIZE: u32 = 8;
global SCALE: u64 = 1000000000;
global DENOM_0_1_SOL: u64 = 100000000;
global DENOM_0_5_SOL: u64 = 500000000;
global DENOM_1_SOL: u64 = 1000000000;
global DENOM_5_SOL: u64 = 5000000000;
global MIN_INDEX: u64 = SCALE;

fn hash2(a: Field, b: Field) -> Field {
    poseidon2::bn254::hash_2([a, b])
}

fn hash3(a: Field, b: Field, c: Field) -> Field {
    poseidon2::bn254::hash_3([a, b, c])
}

struct DepositData {
    old_shares: u64,
    old_salt: Field,
    deposit_lamports: u64,
    shares_minted: u64,
    new_salt: Field,
    old_commitment: Field,
    new_commitment: Field,
}

fn is_valid_denomination(amount: u64) -> bool {
    (amount == 0)
        | (amount == DENOM_0_1_SOL)
        | (amount == DENOM_0_5_SOL)
        | (amount == DENOM_1_SOL)
        | (amount == DENOM_5_SOL)
}

fn verify_single_deposit(d: DepositData, index: u64) {
    assert(hash2(d.old_shares as Field, d.old_salt) == d.old_commitment);
    assert(is_valid_denomination(d.deposit_lamports));
    if d.deposit_lamports != 0 {
        let computed = ((d.deposit_lamports as u128 * SCALE as u128) / index as u128) as u64;
        assert(computed == d.shares_minted);
    } else {
        assert(d.shares_minted == 0);
    }
    assert(hash2((d.old_shares + d.shares_minted) as Field, d.new_salt) == d.new_commitment);
}

fn compute_leaf(d: DepositData) -> Field {
    hash3(d.old_commitment, d.new_commitment, d.deposit_lamports as Field)
}

fn compute_merkle_root(leaves: [Field; MAX_BATCH_SIZE]) -> Field {
    let mut layer: [Field; MAX_BATCH_SIZE] = leaves;
    let mut size: u32 = MAX_BATCH_SIZE;
    for _ in 0..3 {
        let mut next: [Field; MAX_BATCH_SIZE] = [0; MAX_BATCH_SIZE];
        let pairs = size / 2;
        for j in 0..MAX_BATCH_SIZE / 2 {
            if j < pairs {
                next[j] = hash2(layer[j * 2], layer[j * 2 + 1]);
            }
        }
        layer = next;
        size = pairs;
    }
    layer[0]
}

fn main(
    deposit_data: [DepositData; MAX_BATCH_SIZE],
    actual_batch_size: u8,
    batch_merkle_root: pub Field,
    total_lamports_deposited: pub u64,
    total_shares_minted: pub u64,
    index: pub u64,
) {
    assert(actual_batch_size as u32 <= MAX_BATCH_SIZE);
    assert(actual_batch_size > 0);
    assert(index >= MIN_INDEX);

    let mut total_lamports: u64 = 0;
    let mut total_shares: u64 = 0;
    let mut leaves: [Field; MAX_BATCH_SIZE] = [0; MAX_BATCH_SIZE];
    let empty_leaf = hash3(0, 0, 0);

    for i in 0..MAX_BATCH_SIZE {
        if i < actual_batch_size as u32 {
            let d = deposit_data[i];
            verify_single_deposit(d, index);
            total_lamports += d.deposit_lamports;
            total_shares += d.shares_minted;
            leaves[i] = compute_leaf(d);
        } else {
            leaves[i] = empty_leaf;
        }
    }

    assert(total_lamports == total_lamports_deposited);
    assert(total_shares == total_shares_minted);
    assert(compute_merkle_root(leaves) == batch_merkle_root);
}

fn compute_shares(deposit: u64, index: u64) -> u64 {
    ((deposit as u128 * SCALE as u128) / index as u128) as u64
}

fn make_deposit(old_shares: u64, deposit: u64, index: u64) -> DepositData {
    let shares = compute_shares(deposit, index);
    DepositData {
        old_shares,
        old_salt: 0x1234,
        deposit_lamports: deposit,
        shares_minted: shares,
        new_salt: 0x5678,
        old_commitment: hash2(old_shares as Field, 0x1234),
        new_commitment: hash2((old_shares + shares) as Field, 0x5678),
    }
}

fn empty_deposit() -> DepositData {
    let commitment = hash2(0, 0);
    DepositData {
        old_shares: 0,
        old_salt: 0,
        deposit_lamports: 0,
        shares_minted: 0,
        new_salt: 0,
        old_commitment: commitment,
        new_commitment: commitment,
    }
}

fn compute_batch_root(d: DepositData) -> Field {
    let mut leaves: [Field; MAX_BATCH_SIZE] = [0; MAX_BATCH_SIZE];
    leaves[0] = compute_leaf(d);
    let empty_leaf = hash3(0, 0, 0);
    for i in 1..MAX_BATCH_SIZE {
        leaves[i] = empty_leaf;
    }
    compute_merkle_root(leaves)
}

#[test]
fn test_batch() {
    let d = make_deposit(0, DENOM_1_SOL, SCALE);
    let e = empty_deposit();
    let data = [d, e, e, e, e, e, e, e];
    main(data, 1, compute_batch_root(d), DENOM_1_SOL, d.shares_minted, SCALE);
}

#[test(should_fail)]
fn test_wrong_merkle_root() {
    let d = make_deposit(0, DENOM_1_SOL, SCALE);
    let e = empty_deposit();
    main([d, e, e, e, e, e, e, e], 1, 0xbad, DENOM_1_SOL, d.shares_minted, SCALE);
}

#[test(should_fail)]
fn test_invalid_denomination() {
    let d = make_deposit(0, 200000000, SCALE);
    let e = empty_deposit();
    let data = [d, e, e, e, e, e, e, e];
    main(data, 1, compute_batch_root(d), 200000000, d.shares_minted, SCALE);
}

#[test(should_fail)]
fn test_zero_batch_size() {
    let e = empty_deposit();
    main([e, e, e, e, e, e, e, e], 0, 0, 0, 0, SCALE);
}
