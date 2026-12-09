//! Combinadores Híbridos IND-CCA2 (Defensa en Profundidad Real)
//!
//! 1. `HybridKem` (Base):           Module-LWE + QC-MDPC (2 familias PQC)
//! 2. `TripleX25519Kem` (Opción A): X25519 + Module-LWE + QC-MDPC (Clásico + 2 PQC)
//! 3. `TripleCsidhKem` (Opción B):  Module-LWE + QC-MDPC + CSIDH-512 (3 familias 100% PQC)
//! 4. `AuthHybridKem` (Opción C):   Module-LWE + QC-MDPC + Firma Hash Merkle-WOTS+ (autenticado)

use crate::kem_code::{QcMdpcCiphertext, QcMdpcKem, QcMdpcPublicKey, QcMdpcSecretKey};
use crate::kem_csidh::{CsidhCiphertext, CsidhKem, CsidhPublicKey, CsidhSecretKey};
use crate::kem_mlwe::{MlweCiphertext, MlweKem, MlwePublicKey, MlweSecretKey};
use crate::kem_x25519::{X25519Ciphertext, X25519Kem, X25519PublicKey, X25519SecretKey};
use crate::sig_hash::{HashSigPublicKey, HashSigSecretKey, HashSignature, MerkleWotsSig};
use rand::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256};

const DOMAIN_SEP_2: &[u8] = b"PQC-HYBRID-KEM-MLWE-QCMDPC-V1";
const DOMAIN_SEP_3A: &[u8] = b"PQC-TRIPLE-KEM-X25519-MLWE-QCMDPC-V1";
const DOMAIN_SEP_3B: &[u8] = b"PQC-TRIPLE-KEM-MLWE-QCMDPC-CSIDH512-V1";

// ============================================================================
// BASE: Doble Cerradura PQC (Module-LWE + QC-MDPC)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublicKey {
    pub mlwe: MlwePublicKey,
    pub code: QcMdpcPublicKey,
}

impl HybridPublicKey {
    pub fn total_bytes(&self) -> usize {
        self.mlwe.bytes.len() + self.code.bytes.len()
    }

    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"HYBRID-PK-HASH");
        h.update(&self.mlwe.bytes);
        h.update(&self.code.bytes);
        h.finalize().into()
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_bytes());
        out.extend_from_slice(&self.mlwe.bytes);
        out.extend_from_slice(&self.code.bytes);
        out
    }
}

#[derive(Clone)]
pub struct HybridSecretKey {
    pub mlwe: MlweSecretKey,
    pub code: QcMdpcSecretKey,
    pub pk_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridCiphertext {
    pub mlwe: MlweCiphertext,
    pub code: QcMdpcCiphertext,
}

impl HybridCiphertext {
    pub fn total_bytes(&self) -> usize {
        self.mlwe.bytes.len() + self.code.c0.len() + self.code.c1.len()
    }
}

fn combine_2(
    ss_a: &[u8; 32],
    ss_b: &[u8; 32],
    ct: &HybridCiphertext,
    pk_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_SEP_2);
    h.update(ss_a);
    h.update(ss_b);
    h.update(&ct.mlwe.bytes);
    h.update(&ct.code.c0);
    h.update(&ct.code.c1);
    h.update(pk_hash);
    h.finalize().into()
}

pub struct HybridKem;

impl HybridKem {
    pub fn keygen<R: RngCore>(rng: &mut R) -> (HybridPublicKey, HybridSecretKey) {
        let (pk_a, sk_a) = MlweKem::keygen(rng);
        let (pk_b, sk_b) = QcMdpcKem::keygen(rng);
        let pk = HybridPublicKey {
            mlwe: pk_a,
            code: pk_b,
        };
        let pk_hash = pk.hash();
        let sk = HybridSecretKey {
            mlwe: sk_a,
            code: sk_b,
            pk_hash,
        };
        (pk, sk)
    }

    pub fn encaps<R: RngCore>(pk: &HybridPublicKey, rng: &mut R) -> (HybridCiphertext, [u8; 32]) {
        let (ct_a, ss_a) = MlweKem::encaps(&pk.mlwe, rng);
        let (ct_b, ss_b) = QcMdpcKem::encaps(&pk.code, rng);
        let ct = HybridCiphertext {
            mlwe: ct_a,
            code: ct_b,
        };
        let ss = combine_2(&ss_a, &ss_b, &ct, &pk.hash());
        (ct, ss)
    }

    pub fn decaps(sk: &HybridSecretKey, ct: &HybridCiphertext) -> [u8; 32] {
        let ss_a = MlweKem::decaps(&sk.mlwe, &ct.mlwe);
        let ss_b = QcMdpcKem::decaps(&sk.code, &ct.code);
        combine_2(&ss_a, &ss_b, ct, &sk.pk_hash)
    }
}

// ============================================================================
// OPCIÓN A: Triple Cerradura (X25519 + Module-LWE + QC-MDPC)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripleX25519PublicKey {
    pub x25519: X25519PublicKey,
    pub hybrid: HybridPublicKey,
}

impl TripleX25519PublicKey {
    pub fn total_bytes(&self) -> usize {
        32 + self.hybrid.total_bytes()
    }

    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"TRIPLE-X25519-PK");
        h.update(&self.x25519.bytes);
        h.update(&self.hybrid.hash());
        h.finalize().into()
    }
}

#[derive(Clone)]
pub struct TripleX25519SecretKey {
    pub x25519: X25519SecretKey,
    pub hybrid: HybridSecretKey,
    pub pk_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripleX25519Ciphertext {
    pub x25519: X25519Ciphertext,
    pub hybrid: HybridCiphertext,
}

impl TripleX25519Ciphertext {
    pub fn total_bytes(&self) -> usize {
        32 + self.hybrid.total_bytes()
    }
}

fn combine_3a(
    ss_x: &[u8; 32],
    ss_a: &[u8; 32],
    ss_b: &[u8; 32],
    ct: &TripleX25519Ciphertext,
    pk_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_SEP_3A);
    h.update(ss_x);
    h.update(ss_a);
    h.update(ss_b);
    h.update(&ct.x25519.bytes);
    h.update(&ct.hybrid.mlwe.bytes);
    h.update(&ct.hybrid.code.c0);
    h.update(&ct.hybrid.code.c1);
    h.update(pk_hash);
    h.finalize().into()
}

pub struct TripleX25519Kem;

impl TripleX25519Kem {
    pub fn keygen<R: RngCore + CryptoRng>(
        rng: &mut R,
    ) -> (TripleX25519PublicKey, TripleX25519SecretKey) {
        let (pk_x, sk_x) = X25519Kem::keygen(rng);
        let (pk_h, sk_h) = HybridKem::keygen(rng);
        let pk = TripleX25519PublicKey {
            x25519: pk_x,
            hybrid: pk_h,
        };
        let pk_hash = pk.hash();
        let sk = TripleX25519SecretKey {
            x25519: sk_x,
            hybrid: sk_h,
            pk_hash,
        };
        (pk, sk)
    }

    pub fn encaps<R: RngCore + CryptoRng>(
        pk: &TripleX25519PublicKey,
        rng: &mut R,
    ) -> (TripleX25519Ciphertext, [u8; 32]) {
        let (ct_x, ss_x) = X25519Kem::encaps(&pk.x25519, rng);
        let (ct_a, ss_a) = MlweKem::encaps(&pk.hybrid.mlwe, rng);
        let (ct_b, ss_b) = QcMdpcKem::encaps(&pk.hybrid.code, rng);
        let ct = TripleX25519Ciphertext {
            x25519: ct_x,
            hybrid: HybridCiphertext {
                mlwe: ct_a,
                code: ct_b,
            },
        };
        let ss = combine_3a(&ss_x, &ss_a, &ss_b, &ct, &pk.hash());
        (ct, ss)
    }

    pub fn decaps(sk: &TripleX25519SecretKey, ct: &TripleX25519Ciphertext) -> [u8; 32] {
        let ss_x = X25519Kem::decaps(&sk.x25519, &ct.x25519);
        let ss_a = MlweKem::decaps(&sk.hybrid.mlwe, &ct.hybrid.mlwe);
        let ss_b = QcMdpcKem::decaps(&sk.hybrid.code, &ct.hybrid.code);
        combine_3a(&ss_x, &ss_a, &ss_b, ct, &sk.pk_hash)
    }
}

// ============================================================================
// OPCIÓN B: Triple Cerradura 100% PQC (Module-LWE + QC-MDPC + CSIDH-512)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripleCsidhPublicKey {
    pub hybrid: HybridPublicKey,
    pub csidh: CsidhPublicKey,
}

impl TripleCsidhPublicKey {
    pub fn total_bytes(&self) -> usize {
        self.hybrid.total_bytes() + 64
    }

    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"TRIPLE-CSIDH-PK");
        h.update(&self.hybrid.hash());
        h.update(&self.csidh.bytes);
        h.finalize().into()
    }
}

#[derive(Clone)]
pub struct TripleCsidhSecretKey {
    pub hybrid: HybridSecretKey,
    pub csidh: CsidhSecretKey,
    pub pk_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripleCsidhCiphertext {
    pub hybrid: HybridCiphertext,
    pub csidh: CsidhCiphertext,
}

impl TripleCsidhCiphertext {
    pub fn total_bytes(&self) -> usize {
        self.hybrid.total_bytes() + 64
    }
}

fn combine_3b(
    ss_a: &[u8; 32],
    ss_b: &[u8; 32],
    ss_c: &[u8; 32],
    ct: &TripleCsidhCiphertext,
    pk_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_SEP_3B);
    h.update(ss_a);
    h.update(ss_b);
    h.update(ss_c);
    h.update(&ct.hybrid.mlwe.bytes);
    h.update(&ct.hybrid.code.c0);
    h.update(&ct.hybrid.code.c1);
    h.update(&ct.csidh.bytes);
    h.update(pk_hash);
    h.finalize().into()
}

pub struct TripleCsidhKem;

impl TripleCsidhKem {
    pub fn keygen<R: RngCore>(rng: &mut R) -> (TripleCsidhPublicKey, TripleCsidhSecretKey) {
        let (pk_h, sk_h) = HybridKem::keygen(rng);
        let (pk_c, sk_c) = CsidhKem::keygen(rng);
        let pk = TripleCsidhPublicKey {
            hybrid: pk_h,
            csidh: pk_c,
        };
        let pk_hash = pk.hash();
        let sk = TripleCsidhSecretKey {
            hybrid: sk_h,
            csidh: sk_c,
            pk_hash,
        };
        (pk, sk)
    }

    pub fn encaps<R: RngCore>(
        pk: &TripleCsidhPublicKey,
        rng: &mut R,
    ) -> (TripleCsidhCiphertext, [u8; 32]) {
        let (ct_a, ss_a) = MlweKem::encaps(&pk.hybrid.mlwe, rng);
        let (ct_b, ss_b) = QcMdpcKem::encaps(&pk.hybrid.code, rng);
        let (ct_c, ss_c) = CsidhKem::encaps(&pk.csidh, rng);
        let ct = TripleCsidhCiphertext {
            hybrid: HybridCiphertext {
                mlwe: ct_a,
                code: ct_b,
            },
            csidh: ct_c,
        };
        let ss = combine_3b(&ss_a, &ss_b, &ss_c, &ct, &pk.hash());
        (ct, ss)
    }

    pub fn decaps<R: RngCore>(
        sk: &TripleCsidhSecretKey,
        ct: &TripleCsidhCiphertext,
        rng: &mut R,
    ) -> [u8; 32] {
        let ss_a = MlweKem::decaps(&sk.hybrid.mlwe, &ct.hybrid.mlwe);
        let ss_b = QcMdpcKem::decaps(&sk.hybrid.code, &ct.hybrid.code);
        let ss_c = CsidhKem::decaps(&sk.csidh, &ct.csidh, rng);
        combine_3b(&ss_a, &ss_b, &ss_c, ct, &sk.pk_hash)
    }
}

// ============================================================================
// OPCIÓN C: Doble Cerradura PQC + Sello de Autenticidad Hash (Merkle-WOTS+)
// ============================================================================

#[derive(Clone, Debug)]
pub struct AuthHybridBundle {
    pub kem_pk: HybridPublicKey,
    pub sig_pk: HashSigPublicKey,
    pub pk_signature: HashSignature,
}

impl AuthHybridBundle {
    pub fn total_pk_and_sig_bytes(&self) -> usize {
        self.kem_pk.total_bytes() + self.sig_pk.total_bytes() + self.pk_signature.total_bytes()
    }
}

pub struct AuthHybridKem;

impl AuthHybridKem {
    /// Genera el par de claves KEM híbrido + firma la clave pública con Merkle-WOTS+ (solo SHA3).
    pub fn keygen_signed<R: RngCore>(
        rng: &mut R,
    ) -> (AuthHybridBundle, HybridSecretKey, HashSigSecretKey) {
        let (kem_pk, kem_sk) = HybridKem::keygen(rng);
        let (sig_pk, mut sig_sk) = MerkleWotsSig::keygen(rng);
        let pk_signature = MerkleWotsSig::sign(&mut sig_sk, &kem_pk.serialize());
        (
            AuthHybridBundle {
                kem_pk,
                sig_pk,
                pk_signature,
            },
            kem_sk,
            sig_sk,
        )
    }

    /// Verifica la firma basada en Hash antes de encapsular.
    pub fn verify_and_encaps<R: RngCore>(
        bundle: &AuthHybridBundle,
        rng: &mut R,
    ) -> Option<(HybridCiphertext, [u8; 32])> {
        if !MerkleWotsSig::verify(&bundle.sig_pk, &bundle.kem_pk.serialize(), &bundle.pk_signature)
        {
            return None;
        }
        Some(HybridKem::encaps(&bundle.kem_pk, rng))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_hybrid_kem_roundtrip_and_dual_cca2() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xCAFE_BABE_2026);
        let (pk, sk) = HybridKem::keygen(&mut rng);
        let (ct, ss_enc) = HybridKem::encaps(&pk, &mut rng);
        let ss_dec = HybridKem::decaps(&sk, &ct);
        assert_eq!(ss_enc, ss_dec);

        let mut bad_a = ct.clone();
        bad_a.mlwe.bytes[0] ^= 0x01;
        assert_ne!(HybridKem::decaps(&sk, &bad_a), ss_enc);

        let mut bad_b = ct.clone();
        bad_b.code.c1[31] ^= 0x01;
        assert_ne!(HybridKem::decaps(&sk, &bad_b), ss_enc);
    }

    #[test]
    fn test_triple_x25519_kem() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xAAA1_2026);
        let (pk, sk) = TripleX25519Kem::keygen(&mut rng);
        let (ct, ss_enc) = TripleX25519Kem::encaps(&pk, &mut rng);
        let ss_dec = TripleX25519Kem::decaps(&sk, &ct);
        assert_eq!(ss_enc, ss_dec);
    }

    #[test]
    fn test_triple_csidh_kem() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xBBB2_2026);
        let (pk, sk) = TripleCsidhKem::keygen(&mut rng);
        let (ct, ss_enc) = TripleCsidhKem::encaps(&pk, &mut rng);
        let ss_dec = TripleCsidhKem::decaps(&sk, &ct, &mut rng);
        assert_eq!(ss_enc, ss_dec);
    }

    #[test]
    fn test_auth_hybrid_kem_with_hash_sig() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xCCC3_2026);
        let (bundle, sk, _sig_sk) = AuthHybridKem::keygen_signed(&mut rng);
        let (ct, ss_enc) = AuthHybridKem::verify_and_encaps(&bundle, &mut rng)
            .expect("Firma Merkle-WOTS+ debe verificar");
        let ss_dec = HybridKem::decaps(&sk, &ct);
        assert_eq!(ss_enc, ss_dec);
    }
}
