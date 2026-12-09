//! KEM-B: Código Quasi-Cíclico MDPC (arquitectura BIKE Nivel 1 — Ronda 4 NIST)
//!
//! - Familia matemática independiente de LWE: Decodificación de síndromes en códigos
//!   lineales binarios quasi-cíclicos (QC-MDPC) sobre F_2[x] / (x^r - 1).
//! - Parámetros reales BIKE-L1 (~128 bits de seguridad post-cuántica):
//!   r = 12323 (primo con 2 raíz primitiva mod r), d = 71 (peso por bloque), t = 134 (peso de error).
//! - Decodificador: Black-Gray-Flip (BGF) con umbrales oficiales de la especificación BIKE R4.
//! - Seguridad IND-CCA2: Transformación Fujisaki-Okamoto con rechazo implícito en tiempo constante.

use rand::RngCore;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const R_BITS: usize = 12323;
pub const D_WEIGHT: usize = 71; // Peso impar por bloque (w = 2*d = 142)
pub const T_ERROR: usize = 134; // Peso total del vector de error (e0, e1)
pub const R_BYTES: usize = (R_BITS + 7) / 8; // 1541 bytes
pub const WORDS: usize = (R_BITS + 63) / 64; // 193 palabras u64
const LAST_WORD_MASK: u64 = (1u64 << (R_BITS % 64)) - 1;
const TAU: usize = 3;
const NB_ITER: usize = 5;

/// Polinomio binario en F_2[x] / (x^R_BITS - 1).
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BinPoly {
    words: [u64; WORDS],
}

impl BinPoly {
    pub fn zero() -> Self {
        Self { words: [0; WORDS] }
    }

    pub fn one() -> Self {
        let mut p = Self::zero();
        p.words[0] = 1;
        p
    }

    #[inline]
    pub fn get_bit(&self, idx: usize) -> u8 {
        ((self.words[idx >> 6] >> (idx & 63)) & 1) as u8
    }

    #[inline]
    pub fn set_bit(&mut self, idx: usize) {
        self.words[idx >> 6] |= 1u64 << (idx & 63);
    }

    #[inline]
    pub fn flip_bit(&mut self, idx: usize) {
        self.words[idx >> 6] ^= 1u64 << (idx & 63);
    }

    pub fn weight(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn is_zero(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    pub fn xor_assign(&mut self, rhs: &Self) {
        for i in 0..WORDS {
            self.words[i] ^= rhs.words[i];
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; R_BYTES];
        for (i, &w) in self.words.iter().enumerate() {
            let b = w.to_le_bytes();
            let start = i * 8;
            let end = (start + 8).min(R_BYTES);
            out[start..end].copy_from_slice(&b[..end - start]);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut words = [0u64; WORDS];
        for i in 0..WORDS {
            let start = i * 8;
            if start >= bytes.len() {
                break;
            }
            let end = (start + 8).min(bytes.len());
            let mut buf = [0u8; 8];
            buf[..end - start].copy_from_slice(&bytes[start..end]);
            words[i] = u64::from_le_bytes(buf);
        }
        words[WORDS - 1] &= LAST_WORD_MASK;
        Self { words }
    }

    pub fn from_support(supp: &[u16]) -> Self {
        let mut p = Self::zero();
        for &pos in supp {
            p.set_bit(pos as usize);
        }
        p
    }

    /// Rotación cíclica izquierda de `shift` bits módulo R_BITS: x^shift * self mod (x^R - 1).
    pub fn rotl(&self, shift: usize) -> Self {
        let s = shift % R_BITS;
        if s == 0 {
            return self.clone();
        }
        let mut out = Self::zero();
        // Copiar [0 .. R-s) -> [s .. R)
        // Copiar [R-s .. R) -> [0 .. s)
        // Implementación rápida a nivel de palabras usando desplazamiento + máscara
        let split = R_BITS - s;
        // Parte 1: desplazar self a la izquierda `s` bits y recortar a R_BITS
        let word_shift = s >> 6;
        let bit_shift = s & 63;
        if bit_shift == 0 {
            for i in 0..(WORDS - word_shift) {
                out.words[i + word_shift] |= self.words[i];
            }
        } else {
            for i in 0..(WORDS - word_shift) {
                let w = self.words[i];
                out.words[i + word_shift] |= w << bit_shift;
                if i + word_shift + 1 < WORDS {
                    out.words[i + word_shift + 1] |= w >> (64 - bit_shift);
                }
            }
        }
        out.words[WORDS - 1] &= LAST_WORD_MASK;

        // Parte 2: desplazar self a la derecha `split` bits y hacer OR en los bits bajos
        let r_word = split >> 6;
        let r_bit = split & 63;
        if r_bit == 0 {
            for i in r_word..WORDS {
                out.words[i - r_word] |= self.words[i];
            }
        } else {
            for i in r_word..WORDS {
                let w = self.words[i];
                out.words[i - r_word] |= w >> r_bit;
                if i > r_word {
                    out.words[i - r_word - 1] |= w << (64 - r_bit);
                }
            }
        }
        out.words[WORDS - 1] &= LAST_WORD_MASK;
        out
    }

    /// Multiplicación en F_2[x]/(x^R_BITS - 1) por un polinomio disperso dado por su soporte.
    pub fn mul_sparse(&self, supp: &[u16]) -> Self {
        let mut acc = Self::zero();
        for &pos in supp {
            let shifted = self.rotl(pos as usize);
            acc.xor_assign(&shifted);
        }
        acc
    }

    /// Multiplicación general en F_2[x]/(x^R_BITS - 1) (aprovecha dispersión del operando `rhs`).
    pub fn mul_dense(&self, rhs: &Self) -> Self {
        let mut acc = Self::zero();
        for (wi, &w) in rhs.words.iter().enumerate() {
            let mut bits = w;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                let pos = (wi << 6) + tz;
                if pos < R_BITS {
                    let shifted = self.rotl(pos);
                    acc.xor_assign(&shifted);
                }
                bits &= bits - 1;
            }
        }
        acc
    }

    /// Inverso multiplicativo en F_2[x]/(x^R_BITS - 1) mediante Algoritmo de Euclides Extendido.
    /// Para r = 12323 primo con 2 raíz primitiva mod r, todo polinomio de peso impar < r-1 es invertible.
    pub fn invert(&self) -> Option<Self> {
        // Representación extendida con espacio para grado R_BITS (194 palabras)
        const EW: usize = WORDS + 1;

        fn deg(p: &[u64; EW]) -> isize {
            for i in (0..EW).rev() {
                if p[i] != 0 {
                    return (i * 64 + 63 - p[i].leading_zeros() as usize) as isize;
                }
            }
            -1
        }

        fn xor_shifted(dst: &mut [u64; EW], src: &[u64; EW], shift: usize) {
            let ws = shift >> 6;
            let bs = shift & 63;
            if bs == 0 {
                for i in 0..(EW - ws) {
                    dst[i + ws] ^= src[i];
                }
            } else {
                for i in 0..(EW - ws) {
                    let w = src[i];
                    if w == 0 {
                        continue;
                    }
                    dst[i + ws] ^= w << bs;
                    if i + ws + 1 < EW {
                        dst[i + ws + 1] ^= w >> (64 - bs);
                    }
                }
            }
        }

        let mut a = [0u64; EW];
        // a = x^R_BITS + 1
        a[0] = 1;
        a[R_BITS >> 6] |= 1u64 << (R_BITS & 63);

        let mut b = [0u64; EW];
        b[..WORDS].copy_from_slice(&self.words);

        let mut ua = [0u64; EW];
        let mut ub = [0u64; EW];
        ub[0] = 1;

        let mut da = R_BITS as isize;
        let mut db = deg(&b);
        if db < 0 {
            return None;
        }

        while db > 0 {
            if da < db {
                std::mem::swap(&mut a, &mut b);
                std::mem::swap(&mut ua, &mut ub);
                std::mem::swap(&mut da, &mut db);
            }
            let shift = (da - db) as usize;
            xor_shifted(&mut a, &b, shift);
            xor_shifted(&mut ua, &ub, shift);
            da = deg(&a);
        }

        if db != 0 {
            return None; // No invertible (gcd != 1)
        }

        let mut res = [0u64; WORDS];
        res.copy_from_slice(&ub[..WORDS]);
        res[WORDS - 1] &= LAST_WORD_MASK;
        Some(Self { words: res })
    }
}

/// Muestrea `weight` índices únicos en [0, range) desde un XOF determinista.
fn sample_unique_indices(xof: &mut impl XofReader, range: usize, weight: usize) -> Vec<u16> {
    let mut chosen = vec![false; range];
    let mut out = Vec::with_capacity(weight);
    let mut buf = [0u8; 2];
    let limit = (65536 / range) * range;
    while out.len() < weight {
        xof.read(&mut buf);
        let val = u16::from_le_bytes(buf) as usize;
        if val < limit {
            let idx = val % range;
            if !chosen[idx] {
                chosen[idx] = true;
                out.push(idx as u16);
            }
        }
    }
    out.sort_unstable();
    out
}

/// Deriva el vector de error (e0, e1) de peso total exacto T_ERROR a partir de una semilla m.
fn derive_error_pair(m: &[u8; 32]) -> (BinPoly, BinPoly) {
    let mut h = Shake256::default();
    h.update(b"QC-MDPC-BIKE-H");
    h.update(m);
    let mut xof = h.finalize_xof();

    let indices = sample_unique_indices(&mut xof, 2 * R_BITS, T_ERROR);
    let mut e0 = BinPoly::zero();
    let mut e1 = BinPoly::zero();
    for idx in indices {
        let i = idx as usize;
        if i < R_BITS {
            e0.set_bit(i);
        } else {
            e1.set_bit(i - R_BITS);
        }
    }
    (e0, e1)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QcMdpcPublicKey {
    pub bytes: Vec<u8>, // R_BYTES = 1541 bytes (polinomio h = h1 * h0^{-1})
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct QcMdpcSecretKey {
    h0_supp: Vec<u16>,
    h1_supp: Vec<u16>,
    sigma: [u8; 32], // Semilla para rechazo implícito FO
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QcMdpcCiphertext {
    pub c0: Vec<u8>,  // R_BYTES = 1541 bytes (síndrome s = e0 + e1*h)
    pub c1: [u8; 32], // m XOR H(e0 || e1)
}

impl QcMdpcCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.c0.len() + 32);
        out.extend_from_slice(&self.c0);
        out.extend_from_slice(&self.c1);
        out
    }
}

/// Calcula el conteo de comprobaciones de paridad insatisfechas (UPC) para cada posición
/// de e0 (con soporte h0) y e1 (con soporte h1).
fn compute_upc(s_bits: &[u8; R_BITS], supp: &[u16]) -> [u8; R_BITS] {
    let mut upc = [0u8; R_BITS];
    for &j in supp {
        let j = j as usize;
        // Para i en [0, R_BITS - j): k = i + j
        let split = R_BITS - j;
        for i in 0..split {
            upc[i] += s_bits[i + j];
        }
        // Para i en [R_BITS - j, R_BITS): k = i + j - R_BITS
        for i in split..R_BITS {
            upc[i] += s_bits[i - split];
        }
    }
    upc
}

#[inline]
fn bgf_threshold(syndrome_weight: usize) -> usize {
    let t = (0.0069722 * (syndrome_weight as f64) + 13.530).floor() as usize;
    t.max(36)
}

#[inline]
fn poly_to_bits(p: &BinPoly) -> [u8; R_BITS] {
    let mut bits = [0u8; R_BITS];
    for i in 0..R_BITS {
        bits[i] = p.get_bit(i);
    }
    bits
}

#[inline]
fn recompute_syndrome(
    s_priv: &BinPoly,
    e0: &BinPoly,
    e1: &BinPoly,
    h0_supp: &[u16],
    h1_supp: &[u16],
) -> BinPoly {
    let mut s = s_priv.clone();
    s.xor_assign(&e0.mul_sparse(h0_supp));
    s.xor_assign(&e1.mul_sparse(h1_supp));
    s
}

/// Decodificador iterativo Black-Gray-Flip (BGF) de BIKE Ronda 4 en modo paralelo
/// sin salida temprana: ejecuta siempre exactamente NB_ITER iteraciones y un número
/// fijo de multiplicaciones dispersas para eliminar la fuga temporal entre válido e inválido.
fn bgf_decode(s_priv: &BinPoly, h0_supp: &[u16], h1_supp: &[u16]) -> (BinPoly, BinPoly, bool) {
    let mut s_cur = s_priv.clone();
    let mut e0 = BinPoly::zero();
    let mut e1 = BinPoly::zero();

    for iter in 0..NB_ITER {
        let s_bits = poly_to_bits(&s_cur);
        let s_weight = s_cur.weight();
        let threshold = bgf_threshold(s_weight);
        let upc0 = compute_upc(&s_bits, h0_supp);
        let upc1 = compute_upc(&s_bits, h1_supp);

        let mut black0 = [0u8; R_BITS];
        let mut black1 = [0u8; R_BITS];
        let mut gray0 = [0u8; R_BITS];
        let mut gray1 = [0u8; R_BITS];

        for i in 0..R_BITS {
            let c0 = upc0[i] as usize;
            let f0 = (c0 >= threshold) as u64;
            e0.words[i >> 6] ^= f0 << (i & 63);
            black0[i] = f0 as u8;
            gray0[i] = ((c0 < threshold) & (c0 + TAU >= threshold)) as u8;

            let c1 = upc1[i] as usize;
            let f1 = (c1 >= threshold) as u64;
            e1.words[i >> 6] ^= f1 << (i & 63);
            black1[i] = f1 as u8;
            gray1[i] = ((c1 < threshold) & (c1 + TAU >= threshold)) as u8;
        }

        s_cur = recompute_syndrome(s_priv, &e0, &e1, h0_supp, h1_supp);

        // En la primera iteración: refinamiento en máscara negra y luego gris (umbral (d+1)/2 + 1 = 36)
        if iter == 0 {
            let masked_t = (D_WEIGHT + 1) / 2 + 1;
            for (mask0, mask1) in [(&black0, &black1), (&gray0, &gray1)] {
                let sb = poly_to_bits(&s_cur);
                let u0 = compute_upc(&sb, h0_supp);
                let u1 = compute_upc(&sb, h1_supp);
                for i in 0..R_BITS {
                    let f0 = ((mask0[i] != 0) & ((u0[i] as usize) >= masked_t)) as u64;
                    e0.words[i >> 6] ^= f0 << (i & 63);
                    let f1 = ((mask1[i] != 0) & ((u1[i] as usize) >= masked_t)) as u64;
                    e1.words[i >> 6] ^= f1 << (i & 63);
                }
                s_cur = recompute_syndrome(s_priv, &e0, &e1, h0_supp, h1_supp);
            }
        }
    }

    let ok = s_cur.is_zero();
    (e0, e1, ok)
}

fn hash_error_pair(e0: &BinPoly, e1: &BinPoly) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, b"QC-MDPC-BIKE-L");
    Digest::update(&mut h, &e0.to_bytes());
    Digest::update(&mut h, &e1.to_bytes());
    h.finalize().into()
}

fn derive_shared_key(m: &[u8; 32], c0: &[u8], c1: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, b"QC-MDPC-BIKE-K");
    Digest::update(&mut h, m);
    Digest::update(&mut h, c0);
    Digest::update(&mut h, c1);
    h.finalize().into()
}

fn derive_reject_key(sigma: &[u8; 32], c0: &[u8], c1: &[u8; 32]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(b"QC-MDPC-BIKE-REJ");
    h.update(sigma);
    h.update(c0);
    h.update(c1);
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

pub struct QcMdpcKem;

impl QcMdpcKem {
    pub fn keygen<R: RngCore>(rng: &mut R) -> (QcMdpcPublicKey, QcMdpcSecretKey) {
        let mut seed = [0u8; 32];
        let mut sigma = [0u8; 32];
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut sigma);

        let mut h = Shake256::default();
        h.update(b"QC-MDPC-KEYGEN");
        h.update(&seed);
        let mut xof = h.finalize_xof();

        let h0_supp = sample_unique_indices(&mut xof, R_BITS, D_WEIGHT);
        let h1_supp = sample_unique_indices(&mut xof, R_BITS, D_WEIGHT);

        let h0 = BinPoly::from_support(&h0_supp);
        let h0_inv = h0
            .invert()
            .expect("Todo polinomio de peso impar d=71 es invertible mod x^12323 - 1");
        let pub_h = h0_inv.mul_sparse(&h1_supp);

        (
            QcMdpcPublicKey {
                bytes: pub_h.to_bytes(),
            },
            QcMdpcSecretKey {
                h0_supp,
                h1_supp,
                sigma,
            },
        )
    }

    pub fn encaps<R: RngCore>(pk: &QcMdpcPublicKey, rng: &mut R) -> (QcMdpcCiphertext, [u8; 32]) {
        let mut m = [0u8; 32];
        rng.fill_bytes(&mut m);

        let (e0, e1) = derive_error_pair(&m);
        let pub_h = BinPoly::from_bytes(&pk.bytes);

        // c0 = e0 + e1 * h
        let mut c0_poly = pub_h.mul_dense(&e1);
        c0_poly.xor_assign(&e0);
        let c0 = c0_poly.to_bytes();

        // c1 = m XOR L(e0, e1)
        let mask = hash_error_pair(&e0, &e1);
        let mut c1 = [0u8; 32];
        for i in 0..32 {
            c1[i] = m[i] ^ mask[i];
        }

        let ss = derive_shared_key(&m, &c0, &c1);
        (QcMdpcCiphertext { c0, c1 }, ss)
    }

    /// Desencapsulación IND-CCA2 (FO) con rechazo implícito en tiempo constante.
    pub fn decaps(sk: &QcMdpcSecretKey, ct: &QcMdpcCiphertext) -> [u8; 32] {
        if ct.c0.len() != R_BYTES {
            return derive_reject_key(&sk.sigma, &ct.c0, &ct.c1);
        }
        let c0_poly = BinPoly::from_bytes(&ct.c0);
        let s_priv = c0_poly.mul_sparse(&sk.h0_supp);

        let (e0_p, e1_p, decoded_ok) = bgf_decode(&s_priv, &sk.h0_supp, &sk.h1_supp);

        let mask = hash_error_pair(&e0_p, &e1_p);
        let mut m_prime = [0u8; 32];
        for i in 0..32 {
            m_prime[i] = ct.c1[i] ^ mask[i];
        }

        // Re-derivación determinista FO: verifica que (e0', e1') coincide exactamente con H(m')
        let (e0_check, e1_check) = derive_error_pair(&m_prime);
        let eq0 = e0_p.to_bytes().as_slice().ct_eq(e0_check.to_bytes().as_slice());
        let eq1 = e1_p.to_bytes().as_slice().ct_eq(e1_check.to_bytes().as_slice());
        let ok_choice = Choice::from(decoded_ok as u8);
        let is_valid = eq0 & eq1 & ok_choice;

        let k_ok = derive_shared_key(&m_prime, &ct.c0, &ct.c1);
        let k_rej = derive_reject_key(&sk.sigma, &ct.c0, &ct.c1);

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
    fn test_binpoly_inversion_exact() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xB1CE_0001);
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut h = Shake256::default();
        h.update(&seed);
        let mut xof = h.finalize_xof();

        let supp = sample_unique_indices(&mut xof, R_BITS, D_WEIGHT);
        let p = BinPoly::from_support(&supp);
        let inv = p.invert().expect("Inverso debe existir");
        let prod = inv.mul_sparse(&supp);
        assert_eq!(prod, BinPoly::one(), "p * p^-1 debe ser 1 mod x^r - 1");
    }

    #[test]
    fn test_qcmdpc_roundtrip_and_cca2_implicit_rejection() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xB1CE_2026);
        let (pk, sk) = QcMdpcKem::keygen(&mut rng);
        assert_eq!(pk.bytes.len(), R_BYTES);

        let (ct, ss_enc) = QcMdpcKem::encaps(&pk, &mut rng);
        let ss_dec = QcMdpcKem::decaps(&sk, &ct);
        assert_eq!(ss_enc, ss_dec, "El secreto compartido QC-MDPC debe coincidir");

        // Prueba IND-CCA2: alterar 1 bit en c1 (y en c0)
        let mut tampered_c1 = ct.clone();
        tampered_c1.c1[0] ^= 0x80;
        let ss_bad1 = QcMdpcKem::decaps(&sk, &tampered_c1);
        assert_ne!(ss_bad1, ss_enc);

        let mut tampered_c0 = ct.clone();
        tampered_c0.c0[100] ^= 0x01;
        let ss_bad0 = QcMdpcKem::decaps(&sk, &tampered_c0);
        assert_ne!(ss_bad0, ss_enc);
    }
}
