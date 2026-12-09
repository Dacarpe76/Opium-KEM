//! Opción B — Tercera familia 100% post-cuántica: CSIDH-512 (Isogenias de Curvas Elípticas)
//!
//! Implementación completa desde cero sobre el primo oficial de CSIDH-512 (511 bits):
//!   p = 4 * (3 * 5 * 7 * ... * 373 * 587) - 1
//!
//! - Curvas supersingulares de Montgomery: E_A: y^2 = x^3 + A*x^2 + x sobre F_p.
//! - Aritmética proyectiva x-only (escalera de Montgomery) + fórmulas de isogenia de
//!   Costello–Hisil (evaluación de puntos) y Meyer–Reith (actualización del coeficiente A).
//! - Clave pública y ciphertext ultracompactos: ¡solo 64 bytes cada uno!

use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand::RngCore;
use sha3::{Digest, Sha3_256};
use std::sync::OnceLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Los 74 primos impares oficiales de CSIDH-512.
pub const CSIDH_PRIMES: [u64; 74] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
    79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179,
    181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283,
    293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 587,
];

/// Rango de exponentes secretos [-5, 5]^74 (espacio de claves 11^74 ≈ 2^256).
const MAX_EXP: i8 = 5;

struct CsidhParams {
    p: BigUint,
    p_minus_1_div_2: BigUint,
    p_minus_2: BigUint,
}

fn params() -> &'static CsidhParams {
    static PARAMS: OnceLock<CsidhParams> = OnceLock::new();
    PARAMS.get_or_init(|| {
        let mut prod = BigUint::from(4u64);
        for &l in &CSIDH_PRIMES {
            prod *= l;
        }
        let p = prod - BigUint::one();
        let p_minus_1_div_2 = (&p - BigUint::one()) >> 1;
        let p_minus_2 = &p - BigUint::from(2u64);
        CsidhParams {
            p,
            p_minus_1_div_2,
            p_minus_2,
        }
    })
}

#[inline]
fn f_add(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    let s = a + b;
    if &s >= p { s - p } else { s }
}

#[inline]
fn f_sub(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    if a >= b { a - b } else { (a + p) - b }
}

#[inline]
fn f_mul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a * b) % p
}

#[inline]
fn f_sq(a: &BigUint, p: &BigUint) -> BigUint {
    (a * a) % p
}

#[inline]
fn f_inv(a: &BigUint, prm: &CsidhParams) -> BigUint {
    a.modpow(&prm.p_minus_2, &prm.p)
}

#[inline]
fn f_pow_u64(a: &BigUint, e: u64, p: &BigUint) -> BigUint {
    a.modpow(&BigUint::from(e), p)
}

/// Símbolo de Legendre en F_p: devuelve 1 si residuo cuadrático, -1 si no residuo, 0 si 0.
fn legendre(a: &BigUint, prm: &CsidhParams) -> i8 {
    if a.is_zero() {
        return 0;
    }
    let r = a.modpow(&prm.p_minus_1_div_2, &prm.p);
    if r.is_one() {
        1
    } else {
        -1
    }
}

/// Punto proyectivo x-only (X : Z) en curva de Montgomery.
#[derive(Clone, Debug)]
struct ProjPoint {
    x: BigUint,
    z: BigUint,
}

impl ProjPoint {
    fn infinity() -> Self {
        Self {
            x: BigUint::one(),
            z: BigUint::zero(),
        }
    }

    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }
}

/// Duplicación proyectiva xDBL en Montgomery (A24plus = A + 2, C24 = 4).
fn xdbl(pt: &ProjPoint, a24plus: &BigUint, c24: &BigUint, p: &BigUint) -> ProjPoint {
    let t0 = f_sub(&pt.x, &pt.z, p);
    let t1 = f_add(&pt.x, &pt.z, p);
    let t0 = f_sq(&t0, p);
    let t1 = f_sq(&t1, p);
    let z2 = f_mul(c24, &t0, p);
    let x2 = f_mul(&z2, &t1, p);
    let diff = f_sub(&t1, &t0, p);
    let t0 = f_mul(a24plus, &diff, p);
    let z2 = f_add(&z2, &t0, p);
    let z2 = f_mul(&z2, &diff, p);
    ProjPoint { x: x2, z: z2 }
}

/// Suma diferencial proyectiva xADD(P, Q, P - Q).
fn xadd(p1: &ProjPoint, p2: &ProjPoint, diff: &ProjPoint, p: &BigUint) -> ProjPoint {
    let v0 = f_add(&p1.x, &p1.z, p);
    let v1 = f_sub(&p2.x, &p2.z, p);
    let v1 = f_mul(&v1, &v0, p);
    let v0 = f_sub(&p1.x, &p1.z, p);
    let v2 = f_add(&p2.x, &p2.z, p);
    let v2 = f_mul(&v2, &v0, p);
    let v3 = f_add(&v1, &v2, p);
    let v3 = f_sq(&v3, p);
    let v4 = f_sub(&v1, &v2, p);
    let v4 = f_sq(&v4, p);
    let x3 = f_mul(&diff.z, &v3, p);
    let z3 = f_mul(&diff.x, &v4, p);
    ProjPoint { x: x3, z: z3 }
}

/// Multiplicación escalar xMUL(P, k) mediante escalera de Montgomery.
fn xmul(pt: &ProjPoint, k: &BigUint, a24plus: &BigUint, c24: &BigUint, p: &BigUint) -> ProjPoint {
    if k.is_zero() || pt.is_infinity() {
        return ProjPoint::infinity();
    }
    let mut r0 = ProjPoint::infinity();
    let mut r1 = pt.clone();
    let bits = k.bits();
    for i in (0..bits).rev() {
        if k.bit(i) {
            r0 = xadd(&r0, &r1, pt, p);
            r1 = xdbl(&r1, a24plus, c24, p);
        } else {
            r1 = xadd(&r0, &r1, pt, p);
            r0 = xdbl(&r0, a24plus, c24, p);
        }
    }
    r0
}

/// Calcula la l-isogenia (l impar) con núcleo <Q>, actualiza el coeficiente A de la curva
/// (fórmula Meyer–Reith) y evalúa la imagen del punto `eval_pt` (fórmula Costello–Hisil).
fn apply_isogeny(
    a_coeff: &BigUint,
    kernel_gen: &ProjPoint,
    eval_pt: &ProjPoint,
    l: u64,
    prm: &CsidhParams,
) -> (BigUint, ProjPoint) {
    let p = &prm.p;
    let d = ((l - 1) / 2) as usize;
    let c24 = BigUint::from(4u64);
    let two = BigUint::from(2u64);
    let a24plus = f_add(a_coeff, &two, p);
    let a24minus = f_sub(a_coeff, &two, p);

    let px_plus_z = f_add(&eval_pt.x, &eval_pt.z, p);
    let px_minus_z = f_sub(&eval_pt.x, &eval_pt.z, p);

    let mut pi_plus = BigUint::one();
    let mut pi_minus = BigUint::one();
    let mut eval_x_prod = BigUint::one();
    let mut eval_z_prod = BigUint::one();

    // Generar Q_1 = Q, Q_2 = 2Q, ..., Q_d = dQ
    let mut q_prev = ProjPoint::infinity();
    let mut q_curr = kernel_gen.clone();

    for k in 1..=d {
        let q_plus = f_add(&q_curr.x, &q_curr.z, p);
        let q_minus = f_sub(&q_curr.x, &q_curr.z, p);

        pi_plus = f_mul(&pi_plus, &q_plus, p);
        pi_minus = f_mul(&pi_minus, &q_minus, p);

        // Costello–Hisil: (X-Z)(Xk+Zk) ± (X+Z)(Xk-Zk)
        let t0 = f_mul(&px_minus_z, &q_plus, p);
        let t1 = f_mul(&px_plus_z, &q_minus, p);
        eval_x_prod = f_mul(&eval_x_prod, &f_add(&t0, &t1, p), p);
        eval_z_prod = f_mul(&eval_z_prod, &f_sub(&t0, &t1, p), p);

        if k < d {
            let q_next = if k == 1 {
                xdbl(&q_curr, &a24plus, &c24, p)
            } else {
                xadd(&q_curr, kernel_gen, &q_prev, p)
            };
            q_prev = q_curr;
            q_curr = q_next;
        }
    }

    // Nuevo coeficiente A' mediante fórmula de Meyer–Reith (Edwards-Montgomery):
    // a' = a^l * pi_plus^8,  d' = d^l * pi_minus^8
    // A' = 2 * (a' + d') / (a' - d')
    let pi_m8 = f_sq(&f_sq(&f_sq(&pi_minus, p), p), p);
    let pi_p8 = f_sq(&f_sq(&f_sq(&pi_plus, p), p), p);

    let new_a24p = f_mul(&f_pow_u64(&a24plus, l, p), &pi_p8, p);
    let new_a24m = f_mul(&f_pow_u64(&a24minus, l, p), &pi_m8, p);

    let num = f_add(&new_a24p, &new_a24m, p);
    let num = f_add(&num, &num, p); // 2 * (new_a24p + new_a24m)
    let den = f_sub(&new_a24p, &new_a24m, p);
    let new_a = f_mul(&num, &f_inv(&den, prm), p);

    // Imagen del punto eval_pt
    let img_x = f_mul(&eval_pt.x, &f_sq(&eval_x_prod, p), p);
    let img_z = f_mul(&eval_pt.z, &f_sq(&eval_z_prod, p), p);

    (new_a, ProjPoint { x: img_x, z: img_z })
}

/// Acción de grupo CSIDH: calcula [e] * E_A sobre F_p.
pub fn csidh_action<R: RngCore>(start_a: &BigUint, secret: &[i8; 74], rng: &mut R) -> BigUint {
    let prm = params();
    let p = &prm.p;
    let c24 = BigUint::from(4u64);
    let two = BigUint::from(2u64);

    let mut a = start_a % p;
    let mut e = *secret;

    while e.iter().any(|&v| v != 0) {
        // Muestrear coordenada x aleatoria en F_p
        let mut buf = [0u8; 64];
        rng.fill_bytes(&mut buf);
        let x = BigUint::from_bytes_le(&buf) % p;

        // rhs = x^3 + A*x^2 + x mod p
        let x2 = f_sq(&x, p);
        let x3 = f_mul(&x2, &x, p);
        let ax2 = f_mul(&a, &x2, p);
        let rhs = f_add(&f_add(&x3, &ax2, p), &x, p);

        let sign = legendre(&rhs, prm);
        if sign == 0 {
            continue;
        }

        // Índices activos con el signo coincidente (curva o twist cuadrático)
        let active: Vec<usize> = (0..74)
            .filter(|&i| (sign > 0 && e[i] > 0) || (sign < 0 && e[i] < 0))
            .collect();
        if active.is_empty() {
            continue;
        }

        // Cofactor k = 4 * prod_{i not in active} l_i
        let mut k = BigUint::from(4u64);
        for (i, &l) in CSIDH_PRIMES.iter().enumerate() {
            if !((sign > 0 && e[i] > 0) || (sign < 0 && e[i] < 0)) {
                k *= l;
            }
        }

        let mut a24plus = f_add(&a, &two, p);
        let pt0 = ProjPoint {
            x,
            z: BigUint::one(),
        };
        let mut pt = xmul(&pt0, &k, &a24plus, &c24, p);
        if pt.is_infinity() {
            continue;
        }

        for (pos, &idx) in active.iter().enumerate() {
            let l = CSIDH_PRIMES[idx];
            // q_rem = prod_{j in active[pos+1..]} l_j
            let mut q_rem = BigUint::one();
            for &other_idx in &active[pos + 1..] {
                q_rem *= CSIDH_PRIMES[other_idx];
            }

            let q_pt = xmul(&pt, &q_rem, &a24plus, &c24, p);
            if !q_pt.is_infinity() {
                let (new_a, new_pt) = apply_isogeny(&a, &q_pt, &pt, l, prm);
                a = new_a;
                pt = new_pt;
                a24plus = f_add(&a, &two, p);
                e[idx] -= sign;
            }
        }
    }
    a
}

fn biguint_to_64(v: &BigUint) -> [u8; 64] {
    let mut out = [0u8; 64];
    let bytes = v.to_bytes_le();
    let n = bytes.len().min(64);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

fn sample_secret_exponents<R: RngCore>(rng: &mut R) -> [i8; 74] {
    let mut e = [0i8; 74];
    let mut b = [0u8; 1];
    let span = (2 * MAX_EXP + 1) as u8; // 11 valores en [-5, 5]
    let limit = (256 / span as u16) * span as u16;
    for slot in &mut e {
        loop {
            rng.fill_bytes(&mut b);
            if (b[0] as u16) < limit {
                *slot = (b[0] % span) as i8 - MAX_EXP;
                break;
            }
        }
    }
    e
}

fn kdf_csidh(shared_a: &[u8; 64], ct: &[u8; 64], pk: &[u8; 64]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"CSIDH-512-KEM-V1");
    h.update(shared_a);
    h.update(ct);
    h.update(pk);
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsidhPublicKey {
    pub bytes: [u8; 64], // Coeficiente A de Montgomery (64 bytes)
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CsidhSecretKey {
    exponents: [i8; 74],
    #[zeroize(skip)]
    pk_bytes: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsidhCiphertext {
    pub bytes: [u8; 64], // Curva efímera [e_ephem] * E_0 (64 bytes)
}

pub struct CsidhKem;

impl CsidhKem {
    pub fn keygen<R: RngCore>(rng: &mut R) -> (CsidhPublicKey, CsidhSecretKey) {
        let exponents = sample_secret_exponents(rng);
        let e0 = BigUint::zero();
        let pub_a = csidh_action(&e0, &exponents, rng);
        let pk_bytes = biguint_to_64(&pub_a);
        (
            CsidhPublicKey { bytes: pk_bytes },
            CsidhSecretKey {
                exponents,
                pk_bytes,
            },
        )
    }

    pub fn encaps<R: RngCore>(pk: &CsidhPublicKey, rng: &mut R) -> (CsidhCiphertext, [u8; 32]) {
        let ephem = sample_secret_exponents(rng);
        let e0 = BigUint::zero();
        let ct_a = csidh_action(&e0, &ephem, rng);
        let ct_bytes = biguint_to_64(&ct_a);

        let peer_a = BigUint::from_bytes_le(&pk.bytes);
        let shared_a = csidh_action(&peer_a, &ephem, rng);
        let shared_bytes = biguint_to_64(&shared_a);

        let ss = kdf_csidh(&shared_bytes, &ct_bytes, &pk.bytes);
        (CsidhCiphertext { bytes: ct_bytes }, ss)
    }

    pub fn decaps<R: RngCore>(
        sk: &CsidhSecretKey,
        ct: &CsidhCiphertext,
        rng: &mut R,
    ) -> [u8; 32] {
        let ct_a = BigUint::from_bytes_le(&ct.bytes);
        let shared_a = csidh_action(&ct_a, &sk.exponents, rng);
        let shared_bytes = biguint_to_64(&shared_a);
        kdf_csidh(&shared_bytes, &ct.bytes, &sk.pk_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_csidh512_commutativity_and_kem_roundtrip() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xC51D_2026);
        let (pk, sk) = CsidhKem::keygen(&mut rng);
        let (ct, ss_enc) = CsidhKem::encaps(&pk, &mut rng);
        let ss_dec = CsidhKem::decaps(&sk, &ct, &mut rng);
        assert_eq!(ss_enc, ss_dec, "La acción de grupo CSIDH-512 debe conmutar exactamente");
    }
}
