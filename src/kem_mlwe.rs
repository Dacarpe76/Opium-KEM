//! KEM-A: Module-LWE (parámetros reales NIST Nivel 1 — ML-KEM-512 / FIPS 203)
//!
//! - Anillo: R_q = Z_q[x] / (x^256 + 1), con n = 256 y q = 3329 (primo).
//! - Rango de módulo: k = 2 (dimensión reticular total k*n = 512, ~128 bits de seguridad).
//! - Ruido: Distribución Binomial Centrada CBD_{eta1=3} y CBD_{eta2=2}.
//! - Compresión: d_u = 10, d_v = 4 (tamaños exactos de ML-KEM-512: pk = 800 B, ct = 768 B).
//! - Seguridad IND-CCA2: Transformación Fujisaki-Okamoto con rechazo implícito en tiempo constante.

use rand::RngCore;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Sha3_512, Shake128, Shake256};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const N: usize = 256;
pub const K: usize = 2;
pub const Q: u16 = 3329;
pub const ETA1: usize = 3;
pub const ETA2: usize = 2;
pub const DU: usize = 10;
pub const DV: usize = 4;

pub const PK_BYTES: usize = K * (N * 12 / 8) + 32; // 800 bytes
pub const CT_BYTES: usize = K * (N * DU / 8) + (N * DV / 8); // 768 bytes

#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Poly {
    pub coeffs: [u16; N],
}

impl Poly {
    pub fn zero() -> Self {
        Self { coeffs: [0; N] }
    }

    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = [0u16; N];
        for i in 0..N {
            let s = self.coeffs[i] + rhs.coeffs[i];
            out[i] = if s >= Q { s - Q } else { s };
        }
        Self { coeffs: out }
    }

    pub fn sub(&self, rhs: &Self) -> Self {
        let mut out = [0u16; N];
        for i in 0..N {
            let a = self.coeffs[i] as i32;
            let b = rhs.coeffs[i] as i32;
            let mut d = a - b;
            if d < 0 {
                d += Q as i32;
            }
            out[i] = d as u16;
        }
        Self { coeffs: out }
    }

    /// Multiplicación exacta negacíclica en Z_q[x]/(x^N + 1).
    /// Auditable y determinista bit a bit.
    pub fn mul(&self, rhs: &Self) -> Self {
        let mut acc = [0i64; N];
        for i in 0..N {
            let ai = self.coeffs[i] as i64;
            for j in 0..N {
                let prod = ai * (rhs.coeffs[j] as i64);
                let idx = i + j;
                if idx < N {
                    acc[idx] += prod;
                } else {
                    acc[idx - N] -= prod;
                }
            }
        }
        let mut out = [0u16; N];
        let q = Q as i64;
        for i in 0..N {
            let r = acc[i].rem_euclid(q);
            out[i] = r as u16;
        }
        Self { coeffs: out }
    }

    /// Empaquetado exacto a 12 bits por coeficiente (384 bytes).
    pub fn to_bytes_12(&self) -> [u8; N * 12 / 8] {
        let mut out = [0u8; 384];
        for i in 0..(N / 2) {
            let t0 = self.coeffs[2 * i] % Q;
            let t1 = self.coeffs[2 * i + 1] % Q;
            out[3 * i] = (t0 & 0xFF) as u8;
            out[3 * i + 1] = (((t0 >> 8) & 0x0F) | ((t1 & 0x0F) << 4)) as u8;
            out[3 * i + 2] = ((t1 >> 4) & 0xFF) as u8;
        }
        out
    }

    /// Desempaquetado de 12 bits por coeficiente (384 bytes).
    pub fn from_bytes_12(bytes: &[u8]) -> Self {
        let mut coeffs = [0u16; N];
        for i in 0..(N / 2) {
            let b0 = bytes[3 * i] as u16;
            let b1 = bytes[3 * i + 1] as u16;
            let b2 = bytes[3 * i + 2] as u16;
            coeffs[2 * i] = (b0 | ((b1 & 0x0F) << 8)) % Q;
            coeffs[2 * i + 1] = ((b1 >> 4) | (b2 << 4)) % Q;
        }
        Self { coeffs }
    }

    /// Compresión de coeficientes a `d` bits (d = 10 o d = 4).
    pub fn compress(&self, d: usize) -> Vec<u8> {
        let mask = (1u32 << d) - 1;
        let q = Q as u32;
        let mut bit_buf: u64 = 0;
        let mut bit_len: usize = 0;
        let mut out = Vec::with_capacity(N * d / 8);

        for &c in &self.coeffs {
            let comp = ((((c as u32) << d) + (q / 2)) / q) & mask;
            bit_buf |= (comp as u64) << bit_len;
            bit_len += d;
            while bit_len >= 8 {
                out.push((bit_buf & 0xFF) as u8);
                bit_buf >>= 8;
                bit_len -= 8;
            }
        }
        out
    }

    /// Descompresión desde `d` bits a Z_q.
    pub fn decompress(bytes: &[u8], d: usize) -> Self {
        let mask = (1u64 << d) - 1;
        let q = Q as u32;
        let mut bit_buf: u64 = 0;
        let mut bit_len: usize = 0;
        let mut byte_idx = 0usize;
        let mut coeffs = [0u16; N];

        for coeff in &mut coeffs {
            while bit_len < d {
                bit_buf |= (bytes[byte_idx] as u64) << bit_len;
                byte_idx += 1;
                bit_len += 8;
            }
            let y = (bit_buf & mask) as u32;
            bit_buf >>= d;
            bit_len -= d;
            *coeff = (((y * q) + (1u32 << (d - 1))) >> d) as u16;
        }
        Self { coeffs }
    }

    /// Codifica un mensaje de 32 bytes (256 bits) en R_q (bit 1 -> floor((q+1)/2) = 1665).
    pub fn from_msg(msg: &[u8; 32]) -> Self {
        let mut coeffs = [0u16; N];
        let half_q = (Q + 1) / 2;
        for i in 0..32 {
            for b in 0..8 {
                let bit = ((msg[i] >> b) & 1) as u16;
                coeffs[8 * i + b] = bit * half_q;
            }
        }
        Self { coeffs }
    }

    /// Decodifica R_q a 32 bytes mediante compress_1(c).
    pub fn to_msg(&self) -> [u8; 32] {
        let mut msg = [0u8; 32];
        let q = Q as u32;
        for i in 0..32 {
            let mut byte = 0u8;
            for b in 0..8 {
                let c = self.coeffs[8 * i + b] as u32;
                let bit = (((c << 1) + (q / 2)) / q) & 1;
                byte |= (bit as u8) << b;
            }
            msg[i] = byte;
        }
        msg
    }
}

/// Muestreo uniforme en R_q por rechazo desde SHAKE-128(rho || j || i).
fn sample_uniform_poly(rho: &[u8; 32], i: u8, j: u8) -> Poly {
    let mut hasher = Shake128::default();
    hasher.update(rho);
    hasher.update(&[j, i]);
    let mut reader = hasher.finalize_xof();

    let mut coeffs = [0u16; N];
    let mut idx = 0usize;
    let mut buf = [0u8; 3];
    while idx < N {
        reader.read(&mut buf);
        let d1 = (buf[0] as u16) | (((buf[1] & 0x0F) as u16) << 8);
        let d2 = ((buf[1] >> 4) as u16) | ((buf[2] as u16) << 4);
        if d1 < Q {
            coeffs[idx] = d1;
            idx += 1;
        }
        if idx < N && d2 < Q {
            coeffs[idx] = d2;
            idx += 1;
        }
    }
    Poly { coeffs }
}

/// Muestreo de distribución binomial centrada CBD_eta desde SHAKE-256(seed || nonce).
fn sample_cbd(seed: &[u8; 32], nonce: u8, eta: usize) -> Poly {
    let mut hasher = Shake256::default();
    hasher.update(seed);
    hasher.update(&[nonce]);
    let mut reader = hasher.finalize_xof();

    let mut bytes = vec![0u8; 64 * eta];
    reader.read(&mut bytes);

    let mut coeffs = [0u16; N];
    let mut bit_pos = 0usize;

    let read_bit = |pos: usize, data: &[u8]| -> i32 { ((data[pos / 8] >> (pos % 8)) & 1) as i32 };

    for coeff in &mut coeffs {
        let mut a = 0i32;
        let mut b = 0i32;
        for _ in 0..eta {
            a += read_bit(bit_pos, &bytes);
            bit_pos += 1;
        }
        for _ in 0..eta {
            b += read_bit(bit_pos, &bytes);
            bit_pos += 1;
        }
        let mut diff = a - b;
        if diff < 0 {
            diff += Q as i32;
        }
        *coeff = diff as u16;
    }
    Poly { coeffs }
}

fn expand_matrix_a(rho: &[u8; 32]) -> [[Poly; K]; K] {
    [
        [sample_uniform_poly(rho, 0, 0), sample_uniform_poly(rho, 0, 1)],
        [sample_uniform_poly(rho, 1, 0), sample_uniform_poly(rho, 1, 1)],
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlwePublicKey {
    pub bytes: Vec<u8>, // 800 bytes: t (768 B) || rho (32 B)
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlweSecretKey {
    s: [Poly; K],
    #[zeroize(skip)]
    pk_bytes: Vec<u8>,
    pk_hash: [u8; 32],
    z: [u8; 32], // Semilla secreta para rechazo implícito FO
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlweCiphertext {
    pub bytes: Vec<u8>, // 768 bytes
}

fn pke_encrypt(pk_bytes: &[u8], msg: &[u8; 32], coins: &[u8; 32]) -> Vec<u8> {
    assert_eq!(pk_bytes.len(), PK_BYTES);
    let t = [
        Poly::from_bytes_12(&pk_bytes[0..384]),
        Poly::from_bytes_12(&pk_bytes[384..768]),
    ];
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk_bytes[768..800]);

    let a = expand_matrix_a(&rho);
    let r = [sample_cbd(coins, 0, ETA1), sample_cbd(coins, 1, ETA1)];
    let e1 = [sample_cbd(coins, 2, ETA2), sample_cbd(coins, 3, ETA2)];
    let e2 = sample_cbd(coins, 4, ETA2);

    // u = A^T * r + e1
    let mut u = [Poly::zero(), Poly::zero()];
    for i in 0..K {
        let mut acc = Poly::zero();
        for j in 0..K {
            acc = acc.add(&a[j][i].mul(&r[j]));
        }
        u[i] = acc.add(&e1[i]);
    }

    // v = t^T * r + e2 + Encode(msg)
    let mut v = Poly::zero();
    for i in 0..K {
        v = v.add(&t[i].mul(&r[i]));
    }
    v = v.add(&e2).add(&Poly::from_msg(msg));

    let mut ct = Vec::with_capacity(CT_BYTES);
    for ui in &u {
        ct.extend_from_slice(&ui.compress(DU));
    }
    ct.extend_from_slice(&v.compress(DV));
    ct
}

fn pke_decrypt(s: &[Poly; K], ct_bytes: &[u8]) -> [u8; 32] {
    assert_eq!(ct_bytes.len(), CT_BYTES);
    let u_len = N * DU / 8; // 320 bytes
    let u = [
        Poly::decompress(&ct_bytes[0..u_len], DU),
        Poly::decompress(&ct_bytes[u_len..2 * u_len], DU),
    ];
    let v = Poly::decompress(&ct_bytes[2 * u_len..CT_BYTES], DV);

    let mut su = Poly::zero();
    for i in 0..K {
        su = su.add(&s[i].mul(&u[i]));
    }
    v.sub(&su).to_msg()
}

fn sha3_256(chunks: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for c in chunks {
        Digest::update(&mut h, c);
    }
    h.finalize().into()
}

fn sha3_512_split(chunks: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    let mut h = Sha3_512::new();
    for c in chunks {
        Digest::update(&mut h, c);
    }
    let out = h.finalize();
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&out[0..32]);
    b.copy_from_slice(&out[32..64]);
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

pub struct MlweKem;

impl MlweKem {
    pub fn keygen<R: RngCore>(rng: &mut R) -> (MlwePublicKey, MlweSecretKey) {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        rng.fill_bytes(&mut d);
        rng.fill_bytes(&mut z);

        let (rho, sigma) = sha3_512_split(&[&d]);
        let a = expand_matrix_a(&rho);

        let s = [sample_cbd(&sigma, 0, ETA1), sample_cbd(&sigma, 1, ETA1)];
        let e = [sample_cbd(&sigma, 2, ETA1), sample_cbd(&sigma, 3, ETA1)];

        // t = A * s + e
        let mut t = [Poly::zero(), Poly::zero()];
        for i in 0..K {
            let mut acc = Poly::zero();
            for j in 0..K {
                acc = acc.add(&a[i][j].mul(&s[j]));
            }
            t[i] = acc.add(&e[i]);
        }

        let mut pk_bytes = Vec::with_capacity(PK_BYTES);
        for ti in &t {
            pk_bytes.extend_from_slice(&ti.to_bytes_12());
        }
        pk_bytes.extend_from_slice(&rho);

        let pk_hash = sha3_256(&[&pk_bytes]);

        (
            MlwePublicKey {
                bytes: pk_bytes.clone(),
            },
            MlweSecretKey {
                s,
                pk_bytes,
                pk_hash,
                z,
            },
        )
    }

    pub fn encaps<R: RngCore>(pk: &MlwePublicKey, rng: &mut R) -> (MlweCiphertext, [u8; 32]) {
        let mut m = [0u8; 32];
        rng.fill_bytes(&mut m);
        // Hash m para robustez contra entropía imperfecta
        let m = sha3_256(&[&m]);
        let pk_hash = sha3_256(&[&pk.bytes]);

        let (k_bar, coins) = sha3_512_split(&[&m, &pk_hash]);
        let ct_bytes = pke_encrypt(&pk.bytes, &m, &coins);
        let ct_hash = sha3_256(&[&ct_bytes]);
        let ss = sha3_256(&[&k_bar, &ct_hash]);

        (MlweCiphertext { bytes: ct_bytes }, ss)
    }

    /// Desencapsulación IND-CCA2 con transformación Fujisaki-Okamoto y rechazo implícito constante-tiempo.
    pub fn decaps(sk: &MlweSecretKey, ct: &MlweCiphertext) -> [u8; 32] {
        if ct.bytes.len() != CT_BYTES {
            return shake256_32(&[&sk.z, &ct.bytes]);
        }
        let m_prime = pke_decrypt(&sk.s, &ct.bytes);
        let (k_bar_prime, coins_prime) = sha3_512_split(&[&m_prime, &sk.pk_hash]);
        let ct_prime = pke_encrypt(&sk.pk_bytes, &m_prime, &coins_prime);

        let ct_hash = sha3_256(&[&ct.bytes]);
        let k_ok = sha3_256(&[&k_bar_prime, &ct_hash]);
        let k_rej = shake256_32(&[&sk.z, &ct.bytes]);

        // Selección en tiempo constante (sin ramificaciones dependientes del secreto)
        let is_valid = ct.bytes.as_slice().ct_eq(ct_prime.as_slice());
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
    fn test_mlwe_roundtrip_and_cca2_implicit_rejection() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_1206);
        let (pk, sk) = MlweKem::keygen(&mut rng);
        assert_eq!(pk.bytes.len(), PK_BYTES);

        let (ct, ss_enc) = MlweKem::encaps(&pk, &mut rng);
        assert_eq!(ct.bytes.len(), CT_BYTES);

        let ss_dec = MlweKem::decaps(&sk, &ct);
        assert_eq!(ss_enc, ss_dec, "El secreto compartido debe coincidir");

        // Prueba IND-CCA2: alterar 1 solo bit del ciphertext
        let mut tampered = ct.clone();
        tampered.bytes[17] ^= 0x01;
        let ss_tampered_1 = MlweKem::decaps(&sk, &tampered);
        let ss_tampered_2 = MlweKem::decaps(&sk, &tampered);

        assert_ne!(ss_tampered_1, ss_enc, "Un ciphertext alterado nunca debe devolver ss_enc");
        assert_eq!(ss_tampered_1, ss_tampered_2, "El rechazo implícito debe ser determinista");
    }
}
