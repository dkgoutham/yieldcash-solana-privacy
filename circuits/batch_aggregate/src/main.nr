use dep::poseidon::poseidon::bn254;

global MAX_BATCH_SIZE: u32 = 8;
global SCALE: u64 = 1000000000;
global DENOM_0_1_SOL: u64 = 100000000;
global DENOM_0_5_SOL: u64 = 500000000;
global DENOM_1_SOL: u64 = 1000000000;
global DENOM_5_SOL: u64 = 5000000000;
global MIN_INDEX: u64 = SCALE;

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
    let computed_old = bn254::hash_2([d.old_shares as Field, d.old_salt]);
    assert(computed_old == d.old_commitment);

    assert(is_valid_denomination(d.deposit_lamports));

    if d.deposit_lamports != 0 {
        let computed_shares =
            ((d.deposit_lamports as u128 * SCALE as u128) / index as u128) as u64;
        assert(computed_shares == d.shares_minted);
    } else {
        assert(d.shares_minted == 0);
    }

    let new_shares = d.old_shares + d.shares_minted;
    let computed_new = bn254::hash_2([new_shares as Field, d.new_salt]);
    assert(computed_new == d.new_commitment);
}

fn compute_leaf(d: DepositData) -> Field {
    bn254::hash_3([d.old_commitment, d.new_commitment, d.deposit_lamports as Field])
}

fn hash_pair(left: Field, right: Field) -> Field {
    bn254::hash_2([left, right])
}

fn compute_merkle_root(leaves: [Field; MAX_BATCH_SIZE]) -> Field {
    let mut current_layer: [Field; MAX_BATCH_SIZE] = leaves;
    let mut layer_size: u32 = MAX_BATCH_SIZE;

    for _ in 0..3 {
        let mut next_layer: [Field; MAX_BATCH_SIZE] = [0; MAX_BATCH_SIZE];
        let pairs = layer_size / 2;
        for j in 0..MAX_BATCH_SIZE / 2 {
            if j < pairs {
                next_layer[j] = hash_pair(current_layer[j * 2], current_layer[j * 2 + 1]);
            }
        }
        current_layer = next_layer;
        layer_size = pairs;
    }

    current_layer[0]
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

    let mut computed_total_lamports: u64 = 0;
    let mut computed_total_shares: u64 = 0;
    let mut leaves: [Field; MAX_BATCH_SIZE] = [0; MAX_BATCH_SIZE];

    for i in 0..MAX_BATCH_SIZE {
        if i < actual_batch_size as u32 {
            let d = deposit_data[i];
            verify_single_deposit(d, index);
            computed_total_lamports += d.deposit_lamports;
            computed_total_shares += d.shares_minted;
            leaves[i] = compute_leaf(d);
        } else {
            let empty_leaf = bn254::hash_3([0, 0, 0]);
            leaves[i] = empty_leaf;
        }
    }

    assert(computed_total_lamports == total_lamports_deposited);
    assert(computed_total_shares == total_shares_minted);

    let computed_root = compute_merkle_root(leaves);
    assert(computed_root == batch_merkle_root);
}

#[test]
fn test_batch() {
    let index = SCALE;
    let shares_minted = ((DENOM_1_SOL as u128 * SCALE as u128) / index as u128) as u64;

    let d = DepositData {
        old_shares: 0,
        old_salt: 0x1234,
        deposit_lamports: DENOM_1_SOL,
        shares_minted,
        new_salt: 0x5678,
        old_commitment: bn254::hash_2([0, 0x1234]),
        new_commitment: bn254::hash_2([shares_minted as Field, 0x5678]),
    };

    let empty_commitment = bn254::hash_2([0, 0]);
    let empty = DepositData {
        old_shares: 0,
        old_salt: 0,
        deposit_lamports: 0,
        shares_minted: 0,
        new_salt: 0,
        old_commitment: empty_commitment,
        new_commitment: empty_commitment,
    };

    let deposit_data = [d, empty, empty, empty, empty, empty, empty, empty];

    let mut leaves: [Field; MAX_BATCH_SIZE] = [0; MAX_BATCH_SIZE];
    leaves[0] = compute_leaf(d);
    let empty_leaf = bn254::hash_3([0, 0, 0]);
    for i in 1..MAX_BATCH_SIZE {
        leaves[i] = empty_leaf;
    }
    let root = compute_merkle_root(leaves);

    main(deposit_data, 1, root, DENOM_1_SOL, shares_minted, index);
}

#[test(should_fail)]
fn test_wrong_merkle_root() {
    let index = SCALE;
    let shares_minted = ((DENOM_1_SOL as u128 * SCALE as u128) / index as u128) as u64;

    let d = DepositData {
        old_shares: 0,
        old_salt: 0x1234,
        deposit_lamports: DENOM_1_SOL,
        shares_minted,
        new_salt: 0x5678,
        old_commitment: bn254::hash_2([0, 0x1234]),
        new_commitment: bn254::hash_2([shares_minted as Field, 0x5678]),
    };

    let empty_commitment = bn254::hash_2([0, 0]);
    let empty = DepositData {
        old_shares: 0,
        old_salt: 0,
        deposit_lamports: 0,
        shares_minted: 0,
        new_salt: 0,
        old_commitment: empty_commitment,
        new_commitment: empty_commitment,
    };

    let deposit_data = [d, empty, empty, empty, empty, empty, empty, empty];

    main(deposit_data, 1, 0xbad, DENOM_1_SOL, shares_minted, index);
}

#[test(should_fail)]
fn test_invalid_denomination() {
    let index = SCALE;
    let invalid_amount: u64 = 200000000;
    let shares = ((invalid_amount as u128 * SCALE as u128) / index as u128) as u64;

    let d = DepositData {
        old_shares: 0,
        old_salt: 0x1234,
        deposit_lamports: invalid_amount,
        shares_minted: shares,
        new_salt: 0x5678,
        old_commitment: bn254::hash_2([0, 0x1234]),
        new_commitment: bn254::hash_2([shares as Field, 0x5678]),
    };

    let empty_commitment = bn254::hash_2([0, 0]);
    let empty = DepositData {
        old_shares: 0,
        old_salt: 0,
        deposit_lamports: 0,
        shares_minted: 0,
        new_salt: 0,
        old_commitment: empty_commitment,
        new_commitment: empty_commitment,
    };

    let deposit_data = [d, empty, empty, empty, empty, empty, empty, empty];

    let mut leaves: [Field; MAX_BATCH_SIZE] = [0; MAX_BATCH_SIZE];
    leaves[0] = compute_leaf(d);
    let empty_leaf = bn254::hash_3([0, 0, 0]);
    for i in 1..MAX_BATCH_SIZE {
        leaves[i] = empty_leaf;
    }
    let root = compute_merkle_root(leaves);

    main(deposit_data, 1, root, invalid_amount, shares, index);
}

#[test(should_fail)]
fn test_zero_batch_size() {
    let empty_commitment = bn254::hash_2([0, 0]);
    let empty = DepositData {
        old_shares: 0,
        old_salt: 0,
        deposit_lamports: 0,
        shares_minted: 0,
        new_salt: 0,
        old_commitment: empty_commitment,
        new_commitment: empty_commitment,
    };

    let deposit_data = [empty, empty, empty, empty, empty, empty, empty, empty];

    main(deposit_data, 0, 0, 0, 0, SCALE);
}
