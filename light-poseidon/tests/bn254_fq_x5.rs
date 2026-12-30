use ark_bn254::Fr;
use ark_ff::{BigInteger, BigInteger256, One, PrimeField, UniformRand, Zero};
use light_poseidon::{
    bytes_to_prime_field_element_be, bytes_to_prime_field_element_le, validate_bytes_length,
    Poseidon, PoseidonError,
};
use light_poseidon::{PoseidonBytesHasher, PoseidonHasher};
use rand::Rng;

/// Checks the hash of `1` as a prime field element.
#[test]
fn test_poseidon_one() {
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();

    let expected = [
        0, 122, 243, 70, 226, 211, 4, 39, 158, 121, 224, 169, 243, 2, 63, 119, 18, 148, 167, 138,
        203, 112, 231, 63, 144, 175, 226, 124, 173, 64, 30, 129,
    ];

    let input = Fr::from_be_bytes_mod_order(&[1u8]);
    let hash = hasher.hash(&[input, input]).unwrap();

    assert_eq!(hash.into_bigint().to_bytes_be(), expected,);

    let input = Fr::from_be_bytes_mod_order(&[0u8, 1u8]);
    let hash = hasher.hash(&[input, input]).unwrap();

    assert_eq!(hash.into_bigint().to_bytes_be(), expected);

    let input = Fr::from_be_bytes_mod_order(&[0u8, 0u8, 1u8]);
    let hash = hasher.hash(&[input, input]).unwrap();

    assert_eq!(hash.into_bigint().to_bytes_be(), expected);
}

/// Checks the hash of byte slices consistng of ones and twos.
#[test]
fn test_poseidon_bn254_x5_fq_input_ones_twos() {
    let input1 = Fr::from_be_bytes_mod_order(&[1u8; 32]);
    let input2 = Fr::from_be_bytes_mod_order(&[2u8; 32]);
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();
    assert_eq!(
        hash.into_bigint().to_bytes_be(),
        [
            13, 84, 225, 147, 143, 138, 140, 28, 125, 235, 94, 3, 85, 242, 99, 25, 32, 123, 132,
            254, 156, 162, 206, 27, 38, 231, 53, 200, 41, 130, 25, 144
        ]
    );

    let hash = hasher.hash_bytes_be(&[&[1u8; 32], &[2u8; 32]]).unwrap();
    assert_eq!(
        hash,
        [
            13, 84, 225, 147, 143, 138, 140, 28, 125, 235, 94, 3, 85, 242, 99, 25, 32, 123, 132,
            254, 156, 162, 206, 27, 38, 231, 53, 200, 41, 130, 25, 144
        ]
    );

    let hash = hasher.hash_bytes_le(&[&[1u8; 32], &[2u8; 32]]).unwrap();
    assert_eq!(
        hash,
        [
            144, 25, 130, 41, 200, 53, 231, 38, 27, 206, 162, 156, 254, 132, 123, 32, 25, 99, 242,
            85, 3, 94, 235, 125, 28, 140, 138, 143, 147, 225, 84, 13
        ]
    )
}

/// Checks thebash of bytes slices consisting of ones and twos, with a custom
/// domain tag.
#[test]
fn test_poseidon_bn254_x5_fq_with_domain_tag() {
    let input1 = Fr::from_be_bytes_mod_order(&[1u8; 32]);
    let input2 = Fr::from_be_bytes_mod_order(&[2u8; 32]);
    let mut hasher = Poseidon::<Fr>::with_domain_tag_circom(2, Fr::zero()).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();

    let expected_tag_zero = [
        13, 84, 225, 147, 143, 138, 140, 28, 125, 235, 94, 3, 85, 242, 99, 25, 32, 123, 132, 254,
        156, 162, 206, 27, 38, 231, 53, 200, 41, 130, 25, 144,
    ];

    assert_eq!(hash.into_bigint().to_bytes_be(), expected_tag_zero);

    let mut hasher = Poseidon::<Fr>::with_domain_tag_circom(2, Fr::one()).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();

    assert_ne!(hash.into_bigint().to_bytes_be(), expected_tag_zero);
}

/// Checks the hash of one and two.
#[test]
fn test_poseidon_bn254_x5_fq_input_one_two() {
    let input1 = Fr::from_be_bytes_mod_order(&[1]);
    let input2 = Fr::from_be_bytes_mod_order(&[2]);

    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();

    assert_eq!(
        hash.into_bigint().to_bytes_le(),
        [
            154, 24, 23, 68, 122, 96, 25, 158, 81, 69, 50, 116, 242, 23, 54, 42, 207, 233, 98, 150,
            107, 76, 246, 61, 65, 144, 214, 231, 245, 192, 92, 17
        ]
    );
}

#[test]
fn test_poseidon_bn254_x5_fq_input_random() {
    let input1 = Fr::from_be_bytes_mod_order(&[
        0x06, 0x9c, 0x63, 0x81, 0xac, 0x0b, 0x96, 0x8e, 0x88, 0x1c, 0x91, 0x3c, 0x17, 0xd8, 0x36,
        0x06, 0x7f, 0xd1, 0x5f, 0x2c, 0xc7, 0x9f, 0x90, 0x2c, 0x80, 0x70, 0xb3, 0x6d, 0x28, 0x66,
        0x17, 0xdd,
    ]);
    let input2 = Fr::from_be_bytes_mod_order(&[
        0xc3, 0x3b, 0x60, 0x04, 0x2f, 0x76, 0xc7, 0xfb, 0xd0, 0x5d, 0xb7, 0x76, 0x23, 0xcb, 0x17,
        0xb8, 0x1d, 0x49, 0x41, 0x4b, 0x82, 0xe5, 0x6a, 0x2e, 0xc0, 0x18, 0xf7, 0xa5, 0x5c, 0x3f,
        0x30, 0x0b,
    ]);

    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();
    assert_eq!(
        hash.into_bigint().to_bytes_le(),
        [
            75, 85, 249, 42, 66, 238, 230, 151, 158, 90, 250, 51, 131, 212, 131, 18, 151, 235, 96,
            103, 135, 243, 186, 61, 173, 135, 52, 77, 132, 173, 19, 10
        ]
    )
}

/// Check whether providing different number of inputs than supported by the
/// hasher results in an error.
#[test]
fn test_poseidon_bn254_x5_fq_too_many_inputs() {
    let mut rng = rand::thread_rng();

    for i in 1..13 {
        let mut hasher = Poseidon::<Fr>::new_circom(i).unwrap();

        for j in 1..13 {
            if i != j {
                let inputs: Vec<_> = (0..j).map(|_| Fr::rand(&mut rng)).collect();
                let res = hasher.hash(&inputs);
                assert!(res.is_err());

                let inputs_bytes_be: Vec<_> = inputs
                    .iter()
                    .map(|i| i.into_bigint().to_bytes_be())
                    .collect();
                let inputs_bytes_be: Vec<&[u8]> = inputs_bytes_be.iter().map(|v| &v[..]).collect();
                let res_bytes_be = hasher.hash_bytes_be(&inputs_bytes_be);
                assert!(res_bytes_be.is_err());

                let inputs_bytes_le: Vec<_> = inputs
                    .iter()
                    .map(|i| i.into_bigint().to_bytes_le())
                    .collect();
                let inputs_bytes_le: Vec<&[u8]> = inputs_bytes_le.iter().map(|v| &v[..]).collect();
                let res_bytes_le = hasher.hash_bytes_le(&inputs_bytes_le);
                assert!(res_bytes_le.is_err());
            }
        }
    }
}

/// Check whether `validate_bytes_length` returns an error when an input is a
/// byte slice with greater number of elements than indicated by the modulus.
#[test]
fn test_poseidon_bn254_x5_fq_validate_bytes_length() {
    for i in 1..31 {
        let input = vec![1u8; i];
        let res = validate_bytes_length::<Fr>(&input);
        assert!(res.is_err());
    }

    let input = vec![1u8; 32];
    let res = validate_bytes_length::<Fr>(&input).unwrap();
    assert_eq!(res, &input);

    for i in 33..64 {
        let input = vec![1u8; i];
        let res = validate_bytes_length::<Fr>(&input);
        assert!(res.is_err());
    }
}

/// Check whether `validate_bytes_length` returns an error when an input is a
/// byte slice with greater number of elements than indicated by the modulus.
/// Randomize the length.
#[test]
fn test_poseidon_bn254_x5_fq_validate_bytes_length_fuzz() {
    let mut rng = rand::thread_rng();

    for _ in 0..100 {
        let len = rng.gen_range(33..524_288_000); // Maximum 500 MB.
        let input = vec![1u8; len];
        let res = validate_bytes_length::<Fr>(&input);

        assert!(res.is_err());
    }
}

/// Checks whether hashes generated by [`PoseidonHasher::hash`],
/// [`PoseidonBytesHasher::hash_bytes_be`] and [`PoseidonBytesHasher::hash_bytes_le`]
/// are the same.
#[test]
fn test_poseidon_bn254_x5_fq_bytes() {
    let mut rng = rand::thread_rng();

    for _ in 0..100 {
        for nr_inputs in 1..12 {
            let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

            // Hash prime field elements.
            let mut inputs = Vec::with_capacity(nr_inputs);
            for _ in 0..nr_inputs {
                inputs.push(Fr::rand(&mut rng));
            }
            let res = hasher.hash(&inputs).unwrap();

            // Hash big-endian bytes. Ensure that the result is the same.
            let inputs_bytes_be: Vec<_> = inputs
                .iter()
                .map(|i| i.into_bigint().to_bytes_be())
                .collect();
            let inputs_bytes_be: Vec<&[u8]> = inputs_bytes_be.iter().map(|v| &v[..]).collect();
            let res_bytes_be = hasher.hash_bytes_be(&inputs_bytes_be).unwrap();
            assert_eq!(res.into_bigint().to_bytes_be(), res_bytes_be);

            // Hash little-endian bytes. Ensure that the result is the same.
            let inputs_bytes_le: Vec<_> = inputs
                .iter()
                .map(|i| i.into_bigint().to_bytes_le())
                .collect();
            let inputs_bytes_le: Vec<&[u8]> = inputs_bytes_le.iter().map(|v| &v[..]).collect();
            let res_bytes_le = hasher.hash_bytes_le(&inputs_bytes_le).unwrap();
            assert_eq!(res.into_bigint().to_bytes_le(), res_bytes_le);
        }
    }
}

macro_rules! test_bytes_to_prime_field_element {
    ($name:ident, $to_bytes_method:ident, $fn:ident) => {
        /// Checks whether `bytes_to_prime_field_element_*` functions:
        ///
        /// * Are converting the valid byte slices appropriately.
        /// * Are throwing an error if the input is greater or equal to the
        ///   modulus.
        #[test]
        fn $name() {
            // Test conversion of random prime field elements from bytes to `F`.
            let mut rng = rand::thread_rng();
            for _ in 0..100 {
                let f = Fr::rand(&mut rng);
                let f = f.into_bigint().$to_bytes_method();
                let res = $fn::<Fr>(&f);
                assert!(res.is_ok());
            }

            let mut lt = Fr::MODULUS;
            lt.sub_with_borrow(&BigInteger256::from(1u64));
            let lt = lt.$to_bytes_method();
            let res = $fn::<Fr>(&lt);

            assert!(res.is_ok());

            let eq = Fr::MODULUS;
            let eq = eq.$to_bytes_method();
            let res = $fn::<Fr>(&eq);

            assert!(res.is_err());

            let mut gt = Fr::MODULUS;
            gt.add_with_carry(&BigInteger256::from(1u64));
            let gt = gt.$to_bytes_method();
            let res = $fn::<Fr>(&gt);

            assert!(res.is_err());
        }
    };
}

test_bytes_to_prime_field_element!(
    test_poseidon_bn254_x5_fq_to_prime_field_element_be,
    to_bytes_be,
    bytes_to_prime_field_element_be
);

test_bytes_to_prime_field_element!(
    test_poseidon_bn254_x5_fq_to_prime_field_element_le,
    to_bytes_le,
    bytes_to_prime_field_element_le
);

macro_rules! test_random_input_same_results {
    ($name:ident, $method:ident) => {
        /// Check whether hashing the same input twice, separately, produces the
        /// same results.
        #[test]
        fn $name() {
            let input = [1u8; 32];

            for nr_inputs in 1..12 {
                let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

                let mut inputs = Vec::with_capacity(nr_inputs);
                for _ in 0..nr_inputs {
                    inputs.push(input.as_slice());
                }

                let hash1 = hasher.$method(inputs.as_slice()).unwrap();
                let hash2 = hasher.$method(inputs.as_slice()).unwrap();

                assert_eq!(hash1, hash2);
            }
        }
    };
}

test_random_input_same_results!(
    test_poseidon_bn254_x5_fq_hash_bytes_be_random_input_same_results,
    hash_bytes_be
);

test_random_input_same_results!(
    test_poseidon_bn254_x5_fq_hash_bytes_le_random_input_same_results,
    hash_bytes_le
);

macro_rules! test_invalid_input_length {
    ($name:ident, $method:ident) => {
        /// Checks whether hashing byte slices with number of elements larger
        /// than indicated by modulus returns an error.
        #[test]
        fn $name() {
            let mut rng = rand::thread_rng();

            for _ in 0..100 {
                let len = rng.gen_range(33..524_288_000); // Maximum 500 MB.
                let input = vec![1u8; len];

                for nr_inputs in 1..12 {
                    let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

                    let mut inputs = Vec::with_capacity(nr_inputs);
                    for _ in 0..nr_inputs {
                        inputs.push(input.as_slice());
                    }

                    let hash = hasher.$method(inputs.as_slice());
                    assert_eq!(
                        hash,
                        Err(PoseidonError::InvalidInputLength {
                            len,
                            modulus_bytes_len: 32,
                        })
                    );
                }
            }
        }
    };
}

test_invalid_input_length!(
    test_poseidon_bn254_x5_fq_hash_bytes_be_invalid_input_length,
    hash_bytes_be
);

test_invalid_input_length!(
    test_poseidon_bn254_x5_fq_hash_bytes_le_invalid_input_length,
    hash_bytes_le
);

macro_rules! test_fuzz_input_gte_field_size {
    ($name:ident, $method:ident, $to_bytes_method:ident) => {
        /// Checks whether hashing a byte slice representing an element larger
        /// than modulus returns an error.
        #[test]
        fn $name() {
            let mut greater_than_field_size = Fr::MODULUS;
            let mut rng = rand::thread_rng();
            let random_number = rng.gen_range(0u64..1_000_000u64);
            greater_than_field_size.add_with_carry(&BigInteger256::from(random_number));
            let greater_than_field_size = greater_than_field_size.$to_bytes_method();

            assert_eq!(greater_than_field_size.len(), 32);

            for nr_inputs in 1..12 {
                let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

                let mut inputs = Vec::with_capacity(nr_inputs);
                for _ in 0..nr_inputs {
                    inputs.push(&greater_than_field_size[..]);
                }

                let hash = hasher.$method(inputs.as_slice());
                assert_eq!(hash, Err(PoseidonError::InputLargerThanModulus));
            }
        }
    };
}

test_fuzz_input_gte_field_size!(
    test_fuzz_poseidon_bn254_fq_hash_bytes_be_input_gt_field_size,
    hash_bytes_be,
    to_bytes_be
);

test_fuzz_input_gte_field_size!(
    test_fuzz_poseidon_bn254_fq_hash_bytes_le_input_gt_field_size,
    hash_bytes_le,
    to_bytes_le
);

macro_rules! test_input_gte_field_size {
    ($name:ident, $method:ident, $greater_than_field_size:expr) => {
        /// Checks whether hashing a byte slice representing an element larger
        /// than modulus returns an error.
        #[test]
        fn $name() {
            for nr_inputs in 1..12 {
                let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

                let mut inputs = Vec::with_capacity(nr_inputs);
                for _ in 0..nr_inputs {
                    inputs.push(&$greater_than_field_size[..]);
                }

                let hash = hasher.$method(inputs.as_slice());
                assert_eq!(hash, Err(PoseidonError::InputLargerThanModulus));
            }
        }
    };
}

test_input_gte_field_size!(
    test_poseidon_bn254_fq_hash_bytes_be_input_gt_field_size_our_check,
    hash_bytes_be,
    [
        216, 137, 85, 159, 239, 194, 107, 138, 254, 68, 21, 16, 165, 41, 64, 148, 208, 198, 201,
        59, 220, 102, 142, 81, 49, 251, 174, 183, 183, 182, 4, 32,
    ]
);

test_input_gte_field_size!(
    test_poseidon_bn254_fq_hash_bytes_le_input_gt_field_size_our_check,
    hash_bytes_le,
    [
        32, 4, 182, 183, 183, 174, 251, 49, 81, 142, 102, 220, 59, 201, 198, 208, 148, 64, 41, 165,
        16, 21, 68, 254, 138, 107, 194, 239, 159, 85, 137, 216,
    ]
);

test_input_gte_field_size!(
    test_poseidon_bn254_fq_hash_bytes_be_input_gt_field_size,
    hash_bytes_be,
    [
        48, 100, 78, 114, 225, 49, 160, 41, 184, 80, 69, 182, 129, 129, 88, 93, 40, 51, 232, 72,
        121, 185, 112, 145, 67, 225, 245, 147, 240, 0, 0, 2
    ]
);

test_input_gte_field_size!(
    test_poseidon_bn254_fq_hash_bytes_le_input_gt_field_size,
    hash_bytes_le,
    [
        2, 0, 0, 240, 147, 245, 225, 67, 145, 112, 185, 121, 72, 232, 51, 40, 93, 88, 129, 129,
        182, 69, 80, 184, 41, 160, 49, 225, 114, 78, 100, 48
    ]
);

macro_rules! test_input_eq_field_size {
    ($name:ident, $method:ident, $to_bytes_method:ident) => {
        /// Checks whether hashing a byte slice representing a modulus returns
        /// an error.
        #[test]
        fn $name() {
            let mut hasher = Poseidon::<Fr>::new_circom(1).unwrap();
            let input = Fr::MODULUS.$to_bytes_method();
            let hash = hasher.$method(&[&input]);
            assert_eq!(hash, Err(PoseidonError::InputLargerThanModulus));
        }
    };
}

test_input_eq_field_size!(test_input_eq_field_size_be, hash_bytes_be, to_bytes_be);
test_input_eq_field_size!(test_input_eq_field_size_le, hash_bytes_le, to_bytes_le);

/// Checks that endianness is honored correctly and produces expected hashes.
#[test]
fn test_endianness() {
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();

    let le_input: &[u8] = &[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1,
    ];
    let be_input: &[u8] = &[
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];

    let hash1 = hasher.hash_bytes_le(&[le_input, le_input]).unwrap();
    let mut hash2 = hasher.hash_bytes_be(&[be_input, be_input]).unwrap();

    assert_ne!(hash1, hash2);

    // Make `hash2` little-endian.
    hash2.reverse();
    assert_eq!(hash1, hash2);

    let one = BigInteger256::from(1u64);
    let le_input = one.to_bytes_le();
    let be_input = one.to_bytes_be();

    let hash3 = hasher.hash_bytes_le(&[&le_input, &le_input]).unwrap();
    let mut hash4 = hasher.hash_bytes_be(&[&be_input, &be_input]).unwrap();

    assert_ne!(hash3, hash4);

    // Make `hash4` little-endian.
    hash4.reverse();
    assert_eq!(hash3, hash4);
}

/// Checks whether providing an empty input results in an error.
#[test]
fn test_empty_input() {
    let empty: &[u8] = &[];
    let non_empty = &[1u8; 32];

    // All inputs empty.
    for nr_inputs in 1..12 {
        let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

        let mut inputs = Vec::with_capacity(nr_inputs);
        for _ in 0..nr_inputs {
            inputs.push(empty);
        }

        let hash = hasher.hash_bytes_be(inputs.as_slice());
        assert_eq!(hash, Err(PoseidonError::EmptyInput));

        let hash = hasher.hash_bytes_le(inputs.as_slice());
        assert_eq!(hash, Err(PoseidonError::EmptyInput));
    }

    // One empty input.
    for nr_inputs in 1..12 {
        let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

        let mut inputs = Vec::with_capacity(nr_inputs);
        for _ in 0..(nr_inputs - 1) {
            inputs.push(non_empty.as_slice());
        }
        inputs.push(empty);

        let hash = hasher.hash_bytes_be(inputs.as_slice());
        assert_eq!(hash, Err(PoseidonError::EmptyInput));

        let hash = hasher.hash_bytes_le(inputs.as_slice());
        assert_eq!(hash, Err(PoseidonError::EmptyInput));
    }
}

// test cases were created with circomlibjs poseidon([1, ...]) for 1 to 16 inputs
const TEST_CASES: [[u8; 32]; 12] = [
    [
        41, 23, 97, 0, 234, 169, 98, 189, 193, 254, 108, 101, 77, 106, 60, 19, 14, 150, 164, 209,
        22, 139, 51, 132, 139, 137, 125, 197, 2, 130, 1, 51,
    ],
    [
        0, 122, 243, 70, 226, 211, 4, 39, 158, 121, 224, 169, 243, 2, 63, 119, 18, 148, 167, 138,
        203, 112, 231, 63, 144, 175, 226, 124, 173, 64, 30, 129,
    ],
    [
        2, 192, 6, 110, 16, 167, 42, 189, 43, 51, 195, 178, 20, 203, 62, 129, 188, 177, 182, 227,
        9, 97, 205, 35, 194, 2, 177, 134, 115, 191, 37, 67,
    ],
    [
        8, 44, 156, 55, 10, 13, 36, 244, 65, 111, 188, 65, 74, 55, 104, 31, 120, 68, 45, 39, 216,
        99, 133, 153, 28, 23, 214, 252, 12, 75, 125, 113,
    ],
    [
        16, 56, 150, 5, 174, 104, 141, 79, 20, 219, 133, 49, 34, 196, 125, 102, 168, 3, 199, 43,
        65, 88, 156, 177, 191, 134, 135, 65, 178, 6, 185, 187,
    ],
    [
        42, 115, 246, 121, 50, 140, 62, 171, 114, 74, 163, 229, 189, 191, 80, 179, 144, 53, 215,
        114, 159, 19, 91, 151, 9, 137, 15, 133, 197, 220, 94, 118,
    ],
    [
        34, 118, 49, 10, 167, 243, 52, 58, 40, 66, 20, 19, 157, 157, 169, 89, 190, 42, 49, 178,
        199, 8, 165, 248, 25, 84, 178, 101, 229, 58, 48, 184,
    ],
    [
        23, 126, 20, 83, 196, 70, 225, 176, 125, 43, 66, 51, 66, 81, 71, 9, 92, 79, 202, 187, 35,
        61, 35, 11, 109, 70, 162, 20, 217, 91, 40, 132,
    ],
    [
        14, 143, 238, 47, 228, 157, 163, 15, 222, 235, 72, 196, 46, 187, 68, 204, 110, 231, 5, 95,
        97, 251, 202, 94, 49, 59, 138, 95, 202, 131, 76, 71,
    ],
    [
        46, 196, 198, 94, 99, 120, 171, 140, 115, 48, 133, 79, 74, 112, 119, 193, 255, 146, 96,
        228, 72, 133, 196, 184, 29, 209, 49, 173, 58, 134, 205, 150,
    ],
    [
        0, 113, 61, 65, 236, 166, 53, 241, 23, 212, 236, 188, 235, 95, 58, 102, 220, 65, 66, 235,
        112, 181, 103, 101, 188, 53, 143, 27, 236, 64, 187, 155,
    ],
    [
        20, 57, 11, 224, 186, 239, 36, 155, 212, 124, 101, 221, 172, 101, 194, 229, 46, 133, 19,
        192, 129, 193, 205, 114, 201, 128, 6, 9, 142, 154, 143, 190,
    ],
];

#[test]
fn test_circom_1_to_12_inputs() {
    let mut inputs = Vec::new();
    let value = [vec![0u8; 31], vec![1u8]].concat();
    for i in 1..13 {
        inputs.push(value.as_slice());
        let mut hasher = Poseidon::<Fr>::new_circom(i).unwrap();
        let hash = hasher.hash_bytes_be(&inputs[..]).unwrap();
        assert_eq!(hash, TEST_CASES[i - 1]);
    }
    let mut inputs = Vec::new();
    let value = [vec![0u8; 31], vec![2u8]].concat();
    for i in 1..13 {
        inputs.push(value.as_slice());
        let mut hasher = Poseidon::<Fr>::new_circom(i).unwrap();
        let hash = hasher.hash_bytes_be(&inputs[..]).unwrap();
        assert!(hash != TEST_CASES[i - 1]);
    }
}

/// Checks whether creating a hasher for more than 12 inputs results in an
/// error.
#[test]
fn test_circom_solana_t_gt_12_fails() {
    use light_poseidon::PoseidonError;

    let mut inputs = Vec::new();
    let value = [vec![0u8; 31], vec![1u8]].concat();
    for i in 13..16 {
        inputs.push(value.as_slice());
        let hasher = Poseidon::<Fr>::new_circom(i);
        unsafe {
            assert_eq!(
                hasher.unwrap_err_unchecked(),
                PoseidonError::InvalidWidthCircom {
                    width: i + 1,
                    max_limit: 13
                }
            );
        }
    }
}

/// Checks whether crating a hasher for 0 inputs results in an error.
#[test]
fn test_circom_t_0_fails() {
    use light_poseidon::PoseidonError;
    let hasher = Poseidon::<Fr>::new_circom(0);
    unsafe {
        assert_eq!(
            hasher.unwrap_err_unchecked(),
            PoseidonError::InvalidWidthCircom {
                width: 1,
                max_limit: 13
            }
        );
    }
}

/// Checks whether collision attempts with padding in big-endian inputs is
/// prevented by enforcing the input size.
#[test]
fn test_poseidon_bn254_padding_collision_be() {
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();

    // Correct 32-byte inputs with explicit padding.
    let res = hasher.hash_bytes_be(&[
        &[
            0, 0, 0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1,
        ],
        &[
            0, 0, 0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1,
        ],
    ]);
    assert!(res.is_ok());

    // Manual attempts to cause collision by passing shorter inputs.
    let res = hasher.hash_bytes_be(&[
        &[
            0, 0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1,
        ],
        &[
            0, 0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 31,
            modulus_bytes_len: 32
        })
    ));
    let res = hasher.hash_bytes_be(&[
        &[
            0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1,
        ],
        &[
            0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 30,
            modulus_bytes_len: 32
        })
    ));
    let res = hasher.hash_bytes_be(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 29,
            modulus_bytes_len: 32
        })
    ));

    // Brute-force attempts to cause collision.
    for ones in 1..31 {
        // Valid 32-byte input.
        let mut input = vec![0; 32];
        for byte in input.iter_mut().rev().take(ones) {
            *byte = 1;
        }
        let res = hasher.hash_bytes_be(&[&input, &input]);
        assert!(res.is_ok());

        // Invalid shorter inputs.
        for len in ones..31 {
            let mut input = vec![0; len];
            for byte in input.iter_mut().rev().take(ones) {
                *byte = 1;
            }
            let res = hasher.hash_bytes_be(&[&input]);
            assert!(matches!(
                res,
                Err(PoseidonError::InvalidInputLength {
                    len: _,
                    modulus_bytes_len: 32
                })
            ));
        }
    }
}

/// Checks whether collision attempts with padding in big-endian inputs is
/// prevented by enforcing the input size.
#[test]
fn test_poseidon_bn254_padding_collision_le() {
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();

    // Correct 32-byte inputs with explicit padding.
    let res = hasher.hash_bytes_le(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0, 0, 0,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0, 0, 0,
        ],
    ]);
    assert!(res.is_ok());

    // Manual attempts to cause collision by passing shorter inputs.
    let res = hasher.hash_bytes_le(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0, 0,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0, 0,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 31,
            modulus_bytes_len: 32
        })
    ));
    let res = hasher.hash_bytes_le(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 30,
            modulus_bytes_len: 32
        })
    ));
    let res = hasher.hash_bytes_le(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 29,
            modulus_bytes_len: 32
        })
    ));

    // Brute-force attempts to cause collision.
    for ones in 1..31 {
        // Valid 32-byte input.
        let mut input = vec![0; 32];
        for byte in input.iter_mut().take(ones) {
            *byte = 1;
        }
        let res = hasher.hash_bytes_le(&[&input, &input]);
        assert!(res.is_ok());

        // Invalid shorter inputs.
        for len in ones..31 {
            let mut input = vec![0; len];
            for byte in input.iter_mut().take(ones) {
                *byte = 1;
            }
            let res = hasher.hash_bytes_le(&[&input]);
            assert!(matches!(
                res,
                Err(PoseidonError::InvalidInputLength {
                    len: _,
                    modulus_bytes_len: 32
                })
            ));
        }
    }
}

#[test]
fn test_poseidon_ex_circomlibjs_reference_vectors() {
    use light_poseidon::{PoseidonExBytesHasher, PoseidonExHasher};

    // Reference vectors generated with circomlibjs (buildPoseidonReference & buildPoseidonOpt, curve "bn128").
    let cases: &[(&[u64], u64, usize, &[&str])] = &[
        (
            &[1, 2],
            0,
            3,
            &[
                "115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a",
                "0fca49b798923ab0239de1c9e7a4a9a2210312b6a2f616d18b5a87f9b628ae29",
                "0e7ae82e40091e63cbd4f16a6d16310b3729d4b6e138fcf54110e2867045a30c",
            ],
        ),
        (
            &[1, 2],
            0,
            2,
            &[
                "115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a",
                "0fca49b798923ab0239de1c9e7a4a9a2210312b6a2f616d18b5a87f9b628ae29",
            ],
        ),
        (
            &[1, 2],
            0,
            1,
            &["115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a"],
        ),
        (
            &[1],
            0,
            2,
            &[
                "29176100eaa962bdc1fe6c654d6a3c130e96a4d1168b33848b897dc502820133",
                "112a4f9241e384b0ede4655e6d2bbf7ebd9595775de9e7536df87cd487852fc4",
            ],
        ),
        (
            &[1, 2],
            42,
            3,
            &[
                "12214d8cd1d6290e934f6cb4a10cbe5ece4d901db9dbda65d80a65e68b7710e2",
                "00f8fee50d22f7ad2be3475ef5d3e54189bbf5e1b7341a7214c586ad004fa41a",
                "1916d67e047afcd6768669367d3a3e92c042d3c67580e9650f82aaebeefe5fb8",
            ],
        ),
        (
            &[10, 20, 30],
            7,
            4,
            &[
                "1ec9c7d50d173dcbe353a777dac1790797a796cc34999ec3e38b9b3d972a26be",
                "218b30aa1aeff14437504ec3b89dd5cc78dd9ea372413af5e338fa01f793d631",
                "029310a9301a2219f4e776610f0719f852b72d9b64bc42da80dc33313a103419",
                "2b95860fda340e63647b236f0cf045f4248e4aa1a99cabb32dbe73a2b8579e27",
            ],
        ),
        (
            &[1, 2, 3, 4, 5],
            0,
            6,
            &[
                "0dab9449e4a1398a15224c0b15a49d598b2174d305a316c918125f8feeb123c0",
                "05cf88c465d1f87a273fed9f778b64367d3b32e45f274c03b4f441940f6d2db9",
                "2c6c70449c91e046669977a3bf21021976db909b35843833babfbcba4937a2b3",
                "2cabceb63c5f917cc45d3fcbad6733b8d42e2a2a12e1aeb4e3eb8fb6f3d2ca40",
                "21ea1279294dbc9a32bc13827d052ce939d5397b4cb7b19e2ead087f41cfdfd7",
                "208adf8d7f4ac061f00db710aef42f3b2f13176de26674b0a5f4436b883db6bc",
            ],
        ),
        (
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            0,
            13,
            &[
                "058814945232937db248a01e7cc55b3d681cc08702c8168494e856c1ef7693b5",
                "15ebbcb5a7b5633fc41e44ad68f6ff71db704f90e90475d0323f7f31ae372a8a",
                "18322ee21c6c451d7ba0c6016962b39a58c2e360c29fa202d093156ff0bbcda4",
                "26af967f8e94fab0f0979b103bc07dda7476facd00bcdb1911a6386b4072e6f6",
                "1d0d26b886f6408b2fab0106aa9b23ea53f7071ddd135a6b71e51c2166558516",
                "0ea889f5588f04eff2026325d9e4808330440a620a5f6121b12d6d980bbed9b8",
                "10ab08b962a60a2af872a0380ca8bfe8f29bc5d43634e6f3cedce56a4940a892",
                "0f81b92afcfc2c28579f471ed063d98de7189f94847bcccab01904ed7fafd313",
                "014035e355d460c3945e5515276692ccbadb6accc02410eb362c52edafd594e4",
                "21e817f8920b070e7f536e0855731ada6d31c029f51a9eea4ebac58abcf92769",
                "154c981d4646eba83e0eb99f490ce733fdf5527e04fbf07fccfd80e57defb7c8",
                "1c5762d6835ec79f8aab00fed30536ab4cb50727a5ce4b710d7804b8fbcaedd7",
                "1a6df4eadbafbed2a14f78606ca1326f4bef58a348cffc2a0e8c050dab9cff94",
            ],
        ),
    ];

    for (raw_inputs, init_state, out_len, expected_hex) in cases {
        let mut hasher =
            Poseidon::<Fr>::with_domain_tag_circom(raw_inputs.len(), Fr::from(*init_state))
                .unwrap();
        let inputs: Vec<Fr> = raw_inputs.iter().map(|&x| Fr::from(x)).collect();

        let outputs = hasher.hash_ex(&inputs, *out_len).unwrap();
        assert_eq!(outputs.len(), *out_len);
        for (out, exp_hex) in outputs.iter().zip(expected_hex.iter()) {
            assert_eq!(hex::encode(out.into_bigint().to_bytes_be()), *exp_hex);
        }

        // First output must match single-output hash()
        let single = hasher.hash(&inputs).unwrap();
        assert_eq!(outputs[0], single);

        // Verify BE and LE byte APIs
        let inputs_be: Vec<Vec<u8>> = inputs
            .iter()
            .map(|x| x.into_bigint().to_bytes_be())
            .collect();
        let inputs_be_refs: Vec<&[u8]> = inputs_be.iter().map(|v| v.as_slice()).collect();
        let bytes_be = hasher.hash_bytes_be_ex(&inputs_be_refs, *out_len).unwrap();
        assert_eq!(bytes_be.len(), *out_len);
        for (b, exp_hex) in bytes_be.iter().zip(expected_hex.iter()) {
            assert_eq!(hex::encode(b), *exp_hex);
        }

        let inputs_le: Vec<Vec<u8>> = inputs
            .iter()
            .map(|x| x.into_bigint().to_bytes_le())
            .collect();
        let inputs_le_refs: Vec<&[u8]> = inputs_le.iter().map(|v| v.as_slice()).collect();
        let bytes_le = hasher.hash_bytes_le_ex(&inputs_le_refs, *out_len).unwrap();
        assert_eq!(bytes_le.len(), *out_len);
        for (be, le) in bytes_be.iter().zip(bytes_le.iter()) {
            let mut rev = *le;
            rev.reverse();
            assert_eq!(*be, rev);
        }
    }
}

#[test]
fn test_poseidon_ex_errors_and_reuse() {
    use light_poseidon::{PoseidonExBytesHasher, PoseidonExHasher};

    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();
    let inputs = [Fr::from(1u64), Fr::from(2u64)];

    // out_len == 0 is invalid
    assert_eq!(
        hasher.hash_ex(&inputs, 0),
        Err(PoseidonError::InvalidNumberOfOutputs {
            outputs: 0,
            max_limit: 3,
        })
    );
    // out_len > width (3) is invalid
    assert_eq!(
        hasher.hash_ex(&inputs, 4),
        Err(PoseidonError::InvalidNumberOfOutputs {
            outputs: 4,
            max_limit: 3,
        })
    );
    // Bytes API rejects invalid out_len as well
    assert_eq!(
        hasher.hash_bytes_be_ex(&[&[1u8; 32], &[2u8; 32]], 0),
        Err(PoseidonError::InvalidNumberOfOutputs {
            outputs: 0,
            max_limit: 3,
        })
    );
    assert_eq!(
        hasher.hash_bytes_le_ex(&[&[1u8; 32], &[2u8; 32]], 4),
        Err(PoseidonError::InvalidNumberOfOutputs {
            outputs: 4,
            max_limit: 3,
        })
    );
    // Wrong input count is rejected
    assert_eq!(
        hasher.hash_ex(&[Fr::from(1u64)], 2),
        Err(PoseidonError::InvalidNumberOfInputs {
            inputs: 1,
            max_limit: 2,
            width: 3,
        })
    );

    // Hasher remains cleanly reusable after errors and repeated calls
    let first = hasher.hash_ex(&inputs, 3).unwrap();
    let second = hasher.hash_ex(&inputs, 3).unwrap();
    assert_eq!(first, second);
}
