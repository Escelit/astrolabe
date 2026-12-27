//! Ground-truth probe for Soroban Protocol 25/29 BLS12-381 host functions
//! (`soroban-sdk 29.0.1`, `soroban-env-host 29.0.1`).

#![no_std]

#[cfg(test)]
mod tests {
    extern crate std;

    use ark_bls12_381::{Fq, Fq2, Fr as ArkFr, G1Affine, G2Affine};
    use ark_ec::AffineRepr;
    use ark_ff::{BigInteger, PrimeField};
    use soroban_sdk::{
        crypto::bls12_381::{Fr as HostFr, G1Affine as HostG1, G2Affine as HostG2},
        vec, BytesN, Env, U256,
    };

    fn fq_to_be48(v: Fq) -> [u8; 48] {
        let mut out = [0u8; 48];
        let be = v.into_bigint().to_bytes_be();
        let start = 48 - be.len();
        out[start..].copy_from_slice(&be);
        out
    }

    fn fr_to_be32(v: ArkFr) -> [u8; 32] {
        let mut out = [0u8; 32];
        let be = v.into_bigint().to_bytes_be();
        let start = 32 - be.len();
        out[start..].copy_from_slice(&be);
        out
    }

    fn g1_to_be96(p: G1Affine) -> [u8; 96] {
        let mut out = [0u8; 96];
        out[0..48].copy_from_slice(&fq_to_be48(p.x));
        out[48..96].copy_from_slice(&fq_to_be48(p.y));
        out
    }

    fn g2_to_be192(p: G2Affine, c1_first: bool) -> [u8; 192] {
        let mut out = [0u8; 192];
        let Fq2 { c0: x0, c1: x1 } = p.x;
        let Fq2 { c0: y0, c1: y1 } = p.y;
        if c1_first {
            out[0..48].copy_from_slice(&fq_to_be48(x1));
            out[48..96].copy_from_slice(&fq_to_be48(x0));
            out[96..144].copy_from_slice(&fq_to_be48(y1));
            out[144..192].copy_from_slice(&fq_to_be48(y0));
        } else {
            out[0..48].copy_from_slice(&fq_to_be48(x0));
            out[48..96].copy_from_slice(&fq_to_be48(x1));
            out[96..144].copy_from_slice(&fq_to_be48(y0));
            out[144..192].copy_from_slice(&fq_to_be48(y1));
        }
        out
    }

    fn bls12_381_r_be() -> [u8; 32] {
        let mut out = [0u8; 32];
        let be = ArkFr::MODULUS.to_bytes_be();
        let start = 32 - be.len();
        out[start..].copy_from_slice(&be);
        out
    }

    #[test]
    fn probe_bls12_381_fp2_order() {
        let env = Env::default();
        let bls = env.crypto().bls12_381();

        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();

        let host_g1 = HostG1::from_array(&env, &g1_to_be96(g1));
        let host_g2_c1_c0 = HostG2::from_array(&env, &g2_to_be192(g2, true));
        let host_g2_c0_c1 = HostG2::from_array(&env, &g2_to_be192(g2, false));

        // Check pairing with c1 || c0 order
        let ok_c1_c0 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let vp1 = vec![&env, -host_g1.clone(), host_g1.clone()];
            let vp2 = vec![&env, host_g2_c1_c0.clone(), host_g2_c1_c0.clone()];
            bls.pairing_check(vp1, vp2)
        }));
        std::println!("pairing_check(c1||c0): {:?}", ok_c1_c0);

        // Check pairing with c0 || c1 order
        let ok_c0_c1 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let vp1 = vec![&env, -host_g1.clone(), host_g1.clone()];
            let vp2 = vec![&env, host_g2_c0_c1.clone(), host_g2_c0_c1.clone()];
            bls.pairing_check(vp1, vp2)
        }));
        std::println!("pairing_check(c0||c1): {:?}", ok_c0_c1);

        assert_eq!(ok_c1_c0.ok(), Some(true));
        assert!(ok_c0_c1.is_err());
    }

    #[test]
    fn probe_bls12_381_infinity_encoding() {
        let env = Env::default();
        let bls = env.crypto().bls12_381();

        let g1_zero = [0u8; 96];
        let g2_zero = [0u8; 192];
        let mut g1_flag = [0u8; 96];
        g1_flag[0] = 0x40;
        let mut g2_flag = [0u8; 192];
        g2_flag[0] = 0x40;

        let zero_pairing = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let p1 = HostG1::from_array(&env, &g1_zero);
            let p2 = HostG2::from_array(&env, &g2_zero);
            bls.pairing_check(vec![&env, p1], vec![&env, p2])
        }));
        std::println!("pairing_check(all-zero infinity): {:?}", zero_pairing);

        let flag_pairing = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let p1 = HostG1::from_array(&env, &g1_flag);
            let p2 = HostG2::from_array(&env, &g2_flag);
            bls.pairing_check(vec![&env, p1], vec![&env, p2])
        }));
        std::println!("pairing_check(0x40-flag infinity): {:?}", flag_pairing);

        let g1_add_zero = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let g1 = HostG1::from_array(&env, &g1_to_be96(G1Affine::generator()));
            let neg_g1 = -g1.clone();
            bls.g1_add(&g1, &neg_g1).to_array()
        }));
        if let Ok(arr) = g1_add_zero {
            std::println!("g1_add(G, -G) byte[0] = 0x{:02x}, all_zero = {}", arr[0], arr.iter().all(|&b| b == 0));
        }

        let g2_add_zero = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let g2 = HostG2::from_array(&env, &g2_to_be192(G2Affine::generator(), true));
            let neg_g2 = -g2.clone();
            bls.g2_add(&g2, &neg_g2).to_array()
        }));
        if let Ok(arr) = g2_add_zero {
            std::println!("g2_add(G, -G) byte[0] = 0x{:02x}, all_zero = {}", arr[0], arr.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn probe_bls12_381_scalar_reduction() {
        let env = Env::default();
        let bls = env.crypto().bls12_381();

        let g1 = HostG1::from_array(&env, &g1_to_be96(G1Affine::generator()));
        let r_be = bls12_381_r_be();
        let mut r_plus_1 = r_be;
        r_plus_1[31] += 1;

        let res_r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let fr = HostFr::from_u256(U256::from_be_bytes(&env, &BytesN::from_array(&env, &r_be).into()));
            bls.g1_mul(&g1, &fr).to_array()
        }));
        std::println!("g1_mul(G1, r): {:?}", res_r.as_ref().map(|a| a[0]));

        let res_r_plus_1 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let fr = HostFr::from_u256(U256::from_be_bytes(&env, &BytesN::from_array(&env, &r_plus_1).into()));
            bls.g1_mul(&g1, &fr).to_array()
        }));
        if let Ok(arr) = res_r_plus_1 {
            std::println!("g1_mul(G1, r+1) == G1: {}", arr == g1_to_be96(G1Affine::generator()));
        } else {
            std::println!("g1_mul(G1, r+1) trapped");
        }

        // Verify exact 1 * G1 matches arkworks
        let one = fr_to_be32(ArkFr::from(1u64));
        let fr_one = HostFr::from_u256(U256::from_be_bytes(&env, &BytesN::from_array(&env, &one).into()));
        assert_eq!(bls.g1_mul(&g1, &fr_one).to_array(), g1_to_be96(G1Affine::generator()));
    }

    #[test]
    fn probe_bls12_381_subgroup_and_curve_checks() {
        let env = Env::default();
        let bls = env.crypto().bls12_381();

        let valid_g1 = HostG1::from_array(&env, &g1_to_be96(G1Affine::generator()));
        let valid_g2 = HostG2::from_array(&env, &g2_to_be192(G2Affine::generator(), true));

        // Off-curve G1 (x=1, y=1)
        let mut off_g1 = [0u8; 96];
        off_g1[47] = 1;
        off_g1[95] = 1;
        let off_curve_g1 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let p = HostG1::from_array(&env, &off_g1);
            bls.pairing_check(vec![&env, p], vec![&env, valid_g2.clone()])
        }));
        std::println!("pairing_check(off-curve G1): is_err={}", off_curve_g1.is_err());

        // Off-curve G2
        let mut off_g2 = g2_to_be192(G2Affine::generator(), true);
        off_g2[191] ^= 0x01;
        let off_curve_g2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let p = HostG2::from_array(&env, &off_g2);
            bls.pairing_check(vec![&env, valid_g1.clone()], vec![&env, p])
        }));
        std::println!("pairing_check(off-curve G2): is_err={}", off_curve_g2.is_err());
    }
}
