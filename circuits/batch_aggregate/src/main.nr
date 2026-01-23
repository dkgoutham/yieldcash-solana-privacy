use dep::poseidon::poseidon::bn254;

global MAX_BATCH_SIZE: u32 = 8;

struct DepositData {
    old_shares: Field,
    old_salt: Field,
    deposit_lamports: Field,
    shares_minted: Field,
    new_salt: Field,
    old_commitment: Field,
    new_commitment: Field,
}

fn verify_single_deposit(d: DepositData) {
    let computed_old = bn254::hash_2([d.old_shares, d.old_salt]);
    assert(computed_old == d.old_commitment);

    let new_shares = d.old_shares + d.shares_minted;
    let computed_new = bn254::hash_2([new_shares, d.new_salt]);
    assert(computed_new == d.new_commitment);
}

fn compute_leaf(d: DepositData) -> Field {
    bn254::hash_3([d.old_commitment, d.new_commitment, d.deposit_lamports])
}

fn main(
    deposit_data: [DepositData; MAX_BATCH_SIZE],
    actual_batch_size: u8,
    batch_merkle_root: pub Field,
    total_lamports_deposited: pub Field,
    total_shares_minted: pub Field,
) {
    let mut computed_total_lamports: Field = 0;
    let mut computed_total_shares: Field = 0;
    let mut leaves: [Field; MAX_BATCH_SIZE] = [0; MAX_BATCH_SIZE];

    for i in 0..MAX_BATCH_SIZE {
        if i < actual_batch_size as u32 {
            let d = deposit_data[i];
            verify_single_deposit(d);
            computed_total_lamports += d.deposit_lamports;
            computed_total_shares += d.shares_minted;
            leaves[i] = compute_leaf(d);
        }
    }

    assert(computed_total_lamports == total_lamports_deposited);
    assert(computed_total_shares == total_shares_minted);
}

#[test]
fn test_batch_single() {
    let old_shares = 0;
    let old_salt = 12345;
    let new_salt = 67890;
    let deposit_lamports = 1000000000;
    let shares_minted = 1000000000;
    let old_commitment = bn254::hash_2([old_shares, old_salt]);
    let new_shares = old_shares + shares_minted;
    let new_commitment = bn254::hash_2([new_shares, new_salt]);

    let d = DepositData {
        old_shares,
        old_salt,
        deposit_lamports,
        shares_minted,
        new_salt,
        old_commitment,
        new_commitment,
    };

    let empty = DepositData {
        old_shares: 0,
        old_salt: 0,
        deposit_lamports: 0,
        shares_minted: 0,
        new_salt: 0,
        old_commitment: bn254::hash_2([0, 0]),
        new_commitment: bn254::hash_2([0, 0]),
    };

    let deposit_data = [d, empty, empty, empty, empty, empty, empty, empty];
    let leaf = compute_leaf(d);

    main(deposit_data, 1, leaf, deposit_lamports, shares_minted);
}
