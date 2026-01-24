use dep::poseidon2;

fn main(a: Field, b: Field, c: Field) -> pub (Field, Field) {
    let hash2 = poseidon2::bn254::hash_2([a, b]);
    let hash3 = poseidon2::bn254::hash_3([a, b, c]);
    (hash2, hash3)
}
