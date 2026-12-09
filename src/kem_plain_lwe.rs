//! KEM-D: Retículo NO Estructurado — Plain-LWE (parámetros estilo FrodoKEM-640)
//!
//! A diferencia de Module-LWE (que usa el anillo ciclotómico estructurado Z_q[x]/(x^256+1)),
//! Plain-LWE opera sobre matrices aleatorias planas A ∈ Z_q^{n×n} SIN ninguna estructura
//! algebraica polinómica o ideal.
//!
//! Motivación (diciembre de 2026):
//! Los algoritmos cuánticos asintóticos ("galácticos") descubiertos en noviembre de 2026
//! explotan precisamente la estructura algebraica de los retículos de módulo/ideales sobre
//! anillos ciclotómicos potencia de 2, mientras que los retículos NO estructurados (Plain-LWE)
//! quedan fuera de esa superficie de ataque y salen reforzados en las reducciones teóricas.
//!
//! Parámetros (perfil FrodoKEM-640 / NIST Nivel 1):
//!   - Dimensión n = 640, módulo q = 2^15 = 32768, barras m_bar = n_bar = 8.
//!   - Mensaje semilla mu = 16 bytes (128 bits, 2 bits por entrada de la matriz 8x8).
//!   - Ruido gaussiano discreto FrodoKEM-640 vía tabla CDT en tiempo constante (σ = 2.8, soporte [-12, 12], DFR ≈ 2^-138.7, Nivel 1 NIST ~145 bits).
//!   - Clave pública: 16 B (seed_A) + 9600 B (B empaquetado a 15 bits) = 9616 B.
//!   - Ciphertext: 9600 B (C1) + 120 B (C2) = 9720 B.
//!   - Seguridad IND-CCA2: Transformación Fujisaki-Okamoto con rechazo implícito constante-tiempo.

use rand::RngCore;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake128, Shake256};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PLWE_N: usize = 640;
pub const PLWE_NBAR: usize = 8;
pub const PLWE_Q: u16 = 32768; // 2^15
const Q_MASK: u16 = 0x7FFF;
/// Tabla CDT oficial de FrodoKEM-640 (σ = 2.8, soporte [-12, 12], NIST Nivel 1).
const FRODO640_CDF_TABLE: [u16; 13] = [
    4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767,
];

pub const PLWE_PK_BYTES: usize = 16 + (PLWE_N * PLWE_NBAR * 15 / 8); // 9616 bytes
pub const PLWE_CT_BYTES: usize = (PLWE_N * PLWE_NBAR * 15 / 8) + (PLWE_NBAR * PLWE_NBAR * 15 / 8); // 9720 bytes

/// Empaqueta coeficientes de 15 bits (mod 2^15) en bytes.
fn pack_15(vals: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity((vals.len() * 15 + 7) / 8);
    let mut bit_buf: u64 = 0;
    let mut bit_len: usize = 0;
    for &v in vals {
        bit_buf |= ((v & Q_MASK) as u64) << bit_len;
        bit_len += 15;
        while bit_len >= 8 {
            out.push((bit_buf & 0xFF) as u8);
            bit_buf >>= 8;
            bit_len -= 8;
        }
    }
    if bit_len > 0 {
        out.push((bit_buf & 0xFF) as u8);
    }
    out
}

/// Desempaqueta coeficientes de 15 bits (mod 2^15).
fn unpack_15(bytes: &[u8], count: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity(count);
    let mut bit_buf: u64 = 0;
    let mut bit_len: usize = 0;
    let mut idx = 0usize;
    for _ in 0..count {
        while bit_len < 15 {
            bit_buf |= (bytes[idx] as u64) << bit_len;
            idx += 1;
            bit_len += 8;
        }
        out.push((bit_buf & 0x7FFF) as u16);
        bit_buf >>= 15;
        bit_len -= 15;
    }
    out
}

/// Genera la fila `row` (640 entradas mod 2^15) de la matriz pública A sin estructura desde SHAKE128.
fn gen_a_row(seed_a: &[u8; 16], row: u16, out_row: &mut [u16; PLWE_N]) {
    let mut h = Shake128::default();
    h.update(&row.to_le_bytes());
    h.update(seed_a);
    let mut xof = h.finalize_xof();
    let mut raw = [0u8; PLWE_N * 2];
    xof.read(&mut raw);
    for j in 0..PLWE_N {
        out_row[j] = u16::from_le_bytes([raw[2 * j], raw[2 * j + 1]]) & Q_MASK;
    }
}

/// Muestrea `count` enteros pequeños con la tabla CDT oficial de FrodoKEM-640 (σ = 2.8)
/// en tiempo constante sin ramas dependientes de datos secretos (mod 2^15).
fn sample_noise(seed: &[u8; 32], domain: u8, count: usize) -> Vec<u16> {
    let mut h = Shake256::default();
    h.update(&[domain]);
    h.update(seed);
    let mut xof = h.finalize_xof();
    let mut bytes = vec![0u8; count * 2];
    xof.read(&mut bytes);

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let r = u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]);
        let sign = (r & 1) as i32;
        let t = (r >> 1) as i32; // entero uniforme en [0, 32767]

        // Comparación constante-tiempo contra los 12 umbrales CDT (Algoritmo 5 de FrodoKEM)
        let mut sample = 0i32;
        for &cdf in &FRODO640_CDF_TABLE[..12] {
            sample += ((cdf as i32 - t) >> 31) & 1;
        }
        // Aplicar signo sin ramas: si sign == 1 -> -sample, si sign == 0 -> +sample
        let mask = -sign;
        let signed = (sample ^ mask).wrapping_sub(mask);
        out.push((signed as u16) & Q_MASK);
    }
    out
}

/// Codifica 16 bytes (128 bits) en una matriz 8x8 (2 bits por entrada -> múltiplo de 2^13 = 8192).
fn encode_mu(mu: &[u8; 16]) -> [u16; PLWE_NBAR * PLWE_NBAR] {
    let mut out = [0u16; 64];
    for i in 0..64 {
        let byte = mu[i >> 2];
        let shift = (i & 3) * 2;
        let two_bits = ((byte >> shift) & 0x03) as u16;
        out[i] = two_bits << 13; // 0, 8192, 16384, 24576
    }
    out
}

/// Decodifica una matriz 8x8 (mod 2^15) a 16 bytes redondeando al múltiplo más cercano de 8192.
fn decode_mu(mat: &[u16; PLWE_NBAR * PLWE_NBAR]) -> [u8; 16] {
    let mut mu = [0u8; 16];
    for i in 0..64 {
        let val = mat[i] & Q_MASK;
        // Sumar 2^12 = 4096 y desplazar 13 bits (redondeo al más cercano mod 4)
        let two_bits = (((val as u32 + 4096) >> 13) & 0x03) as u8;
        mu[i >> 2] |= two_bits << ((i & 3) * 2);
    }
    mu
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainLwePublicKey {
    pub bytes: Vec<u8>, // 9616 bytes: seed_A (16 B) || pack(B) (9600 B)
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PlainLweSecretKey {
    s_t: Vec<u16>, // S^T (8 x 640) para acceso contiguo rápido
    #[zeroize(skip)]
    pk_bytes: Vec<u8>,
    pk_hash: [u8; 32],
    z: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainLweCiphertext {
    pub bytes: Vec<u8>, // 9720 bytes: pack(C1) || pack(C2)
}

fn sha3_256(chunks: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for c in chunks {
        Digest::update(&mut h, c);
    }
    h.finalize().into()
}

fn shake256_64(chunks: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    let mut h = Shake256::default();
    for c in chunks {
        h.update(c);
    }
    let mut buf = [0u8; 64];
    h.finalize_xof().read(&mut buf);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&buf[0..32]);
    b.copy_from_slice(&buf[32..64]);
    (a, b)
}

fn shake256_32(chunks: &[&[u8]]) -> [u8; 32] {
    let mut h = Shake256::default();
    for c in chunks {
        h.update(c);
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

fn pke_encrypt(pk_bytes: &[u8], mu: &[u8; 16], coins: &[u8; 32]) -> Vec<u8> {
    assert_eq!(pk_bytes.len(), PLWE_PK_BYTES);
    let mut seed_a = [0u8; 16];
    seed_a.copy_from_slice(&pk_bytes[0..16]);
    let b_mat = unpack_15(&pk_bytes[16..], PLWE_N * PLWE_NBAR);

    let s_prime = sample_noise(coins, 0x11, PLWE_NBAR * PLWE_N); // 8 x 640
    let e_prime = sample_noise(coins, 0x12, PLWE_NBAR * PLWE_N); // 8 x 640
    let e_pp = sample_noise(coins, 0x13, PLWE_NBAR * PLWE_NBAR); // 8 x 8

    // C1 = S' * A + E' (8 x 640), calculando A fila a fila en streaming
    let mut c1 = e_prime;
    let mut a_row = [0u16; PLWE_N];
    for k in 0..PLWE_N {
        gen_a_row(&seed_a, k as u16, &mut a_row);
        for i in 0..PLWE_NBAR {
            let sp = s_prime[i * PLWE_N + k];
            let c1_row = &mut c1[i * PLWE_N..(i + 1) * PLWE_N];
            for j in 0..PLWE_N {
                c1_row[j] = c1_row[j].wrapping_add(sp.wrapping_mul(a_row[j])) & Q_MASK;
            }
        }
    }

    // C2 = S' * B + E'' + Encode(mu) (8 x 8)
    let enc = encode_mu(mu);
    let mut c2 = [0u16; PLWE_NBAR * PLWE_NBAR];
    for i in 0..PLWE_NBAR {
        for j in 0..PLWE_NBAR {
            let mut acc = e_pp[i * PLWE_NBAR + j].wrapping_add(enc[i * PLWE_NBAR + j]);
            for k in 0..PLWE_N {
                acc = acc.wrapping_add(
                    s_prime[i * PLWE_N + k].wrapping_mul(b_mat[k * PLWE_NBAR + j]),
                );
            }
            c2[i * PLWE_NBAR + j] = acc & Q_MASK;
        }
    }

    let mut out = Vec::with_capacity(PLWE_CT_BYTES);
    out.extend_from_slice(&pack_15(&c1));
    out.extend_from_slice(&pack_15(&c2));
    out
}

fn pke_decrypt(s_t: &[u16], ct_bytes: &[u8]) -> [u8; 16] {
    let c1_packed_len = PLWE_N * PLWE_NBAR * 15 / 8;
    let c1 = unpack_15(&ct_bytes[0..c1_packed_len], PLWE_NBAR * PLWE_N);
    let c2 = unpack_15(&ct_bytes[c1_packed_len..], PLWE_NBAR * PLWE_NBAR);

    // M = C2 - C1 * S (donde S^T tiene forma 8 x 640)
    let mut diff = [0u16; PLWE_NBAR * PLWE_NBAR];
    for i in 0..PLWE_NBAR {
        for j in 0..PLWE_NBAR {
            let mut prod: u16 = 0;
            for k in 0..PLWE_N {
                prod = prod.wrapping_add(c1[i * PLWE_N + k].wrapping_mul(s_t[j * PLWE_N + k]));
            }
            diff[i * PLWE_NBAR + j] = c2[i * PLWE_NBAR + j].wrapping_sub(prod) & Q_MASK;
        }
    }
    decode_mu(&diff)
}

pub struct PlainLweKem;

impl PlainLweKem {
    pub fn keygen<R: RngCore>(rng: &mut R) -> (PlainLwePublicKey, PlainLweSecretKey) {
        let mut seed_a = [0u8; 16];
        let mut seed_se = [0u8; 32];
        let mut z = [0u8; 32];
        rng.fill_bytes(&mut seed_a);
        rng.fill_bytes(&mut seed_se);
        rng.fill_bytes(&mut z);

        // S^T (8 x 640) y E (640 x 8)
        let s_t = sample_noise(&seed_se, 0x01, PLWE_NBAR * PLWE_N);
        let e_mat = sample_noise(&seed_se, 0x02, PLWE_N * PLWE_NBAR);

        // B = A * S + E (640 x 8), fila por fila sin almacenar A completa en RAM
        let mut b_mat = e_mat;
        let mut a_row = [0u16; PLWE_N];
        for i in 0..PLWE_N {
            gen_a_row(&seed_a, i as u16, &mut a_row);
            for j in 0..PLWE_NBAR {
                let mut acc = b_mat[i * PLWE_NBAR + j];
                let s_col = &s_t[j * PLWE_N..(j + 1) * PLWE_N];
                for k in 0..PLWE_N {
                    acc = acc.wrapping_add(a_row[k].wrapping_mul(s_col[k]));
                }
                b_mat[i * PLWE_NBAR + j] = acc & Q_MASK;
            }
        }

        let mut pk_bytes = Vec::with_capacity(PLWE_PK_BYTES);
        pk_bytes.extend_from_slice(&seed_a);
        pk_bytes.extend_from_slice(&pack_15(&b_mat));
        let pk_hash = sha3_256(&[&pk_bytes]);

        (
            PlainLwePublicKey {
                bytes: pk_bytes.clone(),
            },
            PlainLweSecretKey {
                s_t,
                pk_bytes,
                pk_hash,
                z,
            },
        )
    }

    pub fn encaps<R: RngCore>(pk: &PlainLwePublicKey, rng: &mut R) -> (PlainLweCiphertext, [u8; 32]) {
        let mut mu = [0u8; 16];
        rng.fill_bytes(&mut mu);
        let pk_hash = sha3_256(&[&pk.bytes]);
        let (coins, k_bar) = shake256_64(&[&pk_hash, &mu]);

        let ct_bytes = pke_encrypt(&pk.bytes, &mu, &coins);
        let ss = sha3_256(&[b"OPIUM-PLAIN-LWE-640", &ct_bytes, &k_bar]);
        (PlainLweCiphertext { bytes: ct_bytes }, ss)
    }

    /// Desencapsulación IND-CCA2 (FO) con rechazo implícito en tiempo constante.
    pub fn decaps(sk: &PlainLweSecretKey, ct: &PlainLweCiphertext) -> [u8; 32] {
        if ct.bytes.len() != PLWE_CT_BYTES {
            return shake256_32(&[&sk.z, &ct.bytes]);
        }
        let mu_p = pke_decrypt(&sk.s_t, &ct.bytes);
        let (coins_p, k_bar_p) = shake256_64(&[&sk.pk_hash, &mu_p]);
        let ct_p = pke_encrypt(&sk.pk_bytes, &mu_p, &coins_p);

        let k_ok = sha3_256(&[b"OPIUM-PLAIN-LWE-640", &ct.bytes, &k_bar_p]);
        let k_rej = shake256_32(&[&sk.z, &ct.bytes]);

        let is_valid = ct.bytes.as_slice().ct_eq(ct_p.as_slice());
        let mut ss = [0u8; 32];
        for i in 0..32 {
            ss[i] = u8::conditional_select(&k_rej[i], &k_ok[i], is_valid);
        }
        ss
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_plain_lwe_640_roundtrip_and_cca2() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xF80D_2026);
        let (pk, sk) = PlainLweKem::keygen(&mut rng);
        assert_eq!(pk.bytes.len(), PLWE_PK_BYTES);

        let (ct, ss_enc) = PlainLweKem::encaps(&pk, &mut rng);
        assert_eq!(ct.bytes.len(), PLWE_CT_BYTES);
        let ss_dec = PlainLweKem::decaps(&sk, &ct);
        assert_eq!(ss_enc, ss_dec);

        // Alterar 1 bit debe activar rechazo implícito
        let mut bad = ct.clone();
        bad.bytes[500] ^= 0x01;
        assert_ne!(PlainLweKem::decaps(&sk, &bad), ss_enc);
    }
}
