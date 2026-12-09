//! Cripto-Agilidad Explícita (`suite_id`) para Opium-KEM
//!
//! Permite intercambiar o retirar cualquier familia criptográfica sin romper el
//! protocolo y previene ataques de degradación (*downgrade attacks*) vinculando
//! el identificador `suite_id` dentro del separador de dominio del combinador SHA3-256.
//!
//! Suites soportadas:
//!   - `0x01` (StandardHybrid):     X25519 + Module-LWE (ML-KEM-512) + QC-MDPC (BIKE-L1)
//!   - `0x02` (UnstructuredHybrid): X25519 + Plain-LWE (Frodo-640, sin anillo ciclotómico) + QC-MDPC (BIKE-L1)
//!   - `0x03` (PurePqcIsogeny):     Module-LWE + QC-MDPC + CSIDH-512

use crate::combiner::{
    TripleCsidhCiphertext, TripleCsidhKem, TripleCsidhPublicKey, TripleCsidhSecretKey,
    TripleX25519Ciphertext, TripleX25519Kem, TripleX25519PublicKey, TripleX25519SecretKey,
};
use crate::kem_code::{QcMdpcCiphertext, QcMdpcKem, QcMdpcPublicKey, QcMdpcSecretKey};
use crate::kem_plain_lwe::{
    PlainLweCiphertext, PlainLweKem, PlainLwePublicKey, PlainLweSecretKey,
};
use crate::kem_x25519::{X25519Ciphertext, X25519Kem, X25519PublicKey, X25519SecretKey};
use rand::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherSuiteId {
    StandardHybrid = 0x01,
    UnstructuredHybrid = 0x02,
    PurePqcIsogeny = 0x03,
}

impl CipherSuiteId {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::StandardHybrid),
            0x02 => Some(Self::UnstructuredHybrid),
            0x03 => Some(Self::PurePqcIsogeny),
            _ => None,
        }
    }
}

/// Suite `0x02`: X25519 + Plain-LWE (retículo NO estructurado) + QC-MDPC (códigos).
/// Completamente inmune a algoritmos cuánticos que exploten estructura de anillos ciclotómicos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnstructuredHybridPublicKey {
    pub x25519: X25519PublicKey,
    pub plain_lwe: PlainLwePublicKey,
    pub code: QcMdpcPublicKey,
}

impl UnstructuredHybridPublicKey {
    pub fn total_bytes(&self) -> usize {
        32 + self.plain_lwe.bytes.len() + self.code.bytes.len()
    }

    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"OPIUM-SUITE-02-PK");
        h.update(&self.x25519.bytes);
        h.update(&self.plain_lwe.bytes);
        h.update(&self.code.bytes);
        h.finalize().into()
    }
}

#[derive(Clone)]
pub struct UnstructuredHybridSecretKey {
    pub x25519: X25519SecretKey,
    pub plain_lwe: PlainLweSecretKey,
    pub code: QcMdpcSecretKey,
    pub pk_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnstructuredHybridCiphertext {
    pub x25519: X25519Ciphertext,
    pub plain_lwe: PlainLweCiphertext,
    pub code: QcMdpcCiphertext,
}

impl UnstructuredHybridCiphertext {
    pub fn total_bytes(&self) -> usize {
        32 + self.plain_lwe.bytes.len() + self.code.c0.len() + self.code.c1.len()
    }
}

fn combine_suite_02(
    ss_x: &[u8; 32],
    ss_p: &[u8; 32],
    ss_c: &[u8; 32],
    ct: &UnstructuredHybridCiphertext,
    pk_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"OPIUM-AGILE-KEM-V1");
    h.update(&[CipherSuiteId::UnstructuredHybrid as u8]);
    h.update(ss_x);
    h.update(ss_p);
    h.update(ss_c);
    h.update(&ct.x25519.bytes);
    h.update(&ct.plain_lwe.bytes);
    h.update(&ct.code.c0);
    h.update(&ct.code.c1);
    h.update(pk_hash);
    h.finalize().into()
}

pub struct UnstructuredHybridKem;

impl UnstructuredHybridKem {
    pub fn keygen<R: RngCore + CryptoRng>(
        rng: &mut R,
    ) -> (UnstructuredHybridPublicKey, UnstructuredHybridSecretKey) {
        let (pk_x, sk_x) = X25519Kem::keygen(rng);
        let (pk_p, sk_p) = PlainLweKem::keygen(rng);
        let (pk_c, sk_c) = QcMdpcKem::keygen(rng);
        let pk = UnstructuredHybridPublicKey {
            x25519: pk_x,
            plain_lwe: pk_p,
            code: pk_c,
        };
        let pk_hash = pk.hash();
        let sk = UnstructuredHybridSecretKey {
            x25519: sk_x,
            plain_lwe: sk_p,
            code: sk_c,
            pk_hash,
        };
        (pk, sk)
    }

    pub fn encaps<R: RngCore + CryptoRng>(
        pk: &UnstructuredHybridPublicKey,
        rng: &mut R,
    ) -> (UnstructuredHybridCiphertext, [u8; 32]) {
        let (ct_x, ss_x) = X25519Kem::encaps(&pk.x25519, rng);
        let (ct_p, ss_p) = PlainLweKem::encaps(&pk.plain_lwe, rng);
        let (ct_c, ss_c) = QcMdpcKem::encaps(&pk.code, rng);
        let ct = UnstructuredHybridCiphertext {
            x25519: ct_x,
            plain_lwe: ct_p,
            code: ct_c,
        };
        let ss = combine_suite_02(&ss_x, &ss_p, &ss_c, &ct, &pk.hash());
        (ct, ss)
    }

    pub fn decaps(sk: &UnstructuredHybridSecretKey, ct: &UnstructuredHybridCiphertext) -> [u8; 32] {
        let ss_x = X25519Kem::decaps(&sk.x25519, &ct.x25519);
        let ss_p = PlainLweKem::decaps(&sk.plain_lwe, &ct.plain_lwe);
        let ss_c = QcMdpcKem::decaps(&sk.code, &ct.code);
        combine_suite_02(&ss_x, &ss_p, &ss_c, ct, &sk.pk_hash)
    }
}

/// Envoltorio cripto-ágil unificado etiquetado con `suite_id` (anti-downgrade).
pub enum AgilePublicKey {
    Suite01(TripleX25519PublicKey),
    Suite02(UnstructuredHybridPublicKey),
    Suite03(TripleCsidhPublicKey),
}

pub enum AgileSecretKey {
    Suite01(TripleX25519SecretKey),
    Suite02(UnstructuredHybridSecretKey),
    Suite03(TripleCsidhSecretKey),
}

pub enum AgileCiphertext {
    Suite01(TripleX25519Ciphertext),
    Suite02(UnstructuredHybridCiphertext),
    Suite03(TripleCsidhCiphertext),
}

impl AgileCiphertext {
    pub fn suite_id(&self) -> CipherSuiteId {
        match self {
            Self::Suite01(_) => CipherSuiteId::StandardHybrid,
            Self::Suite02(_) => CipherSuiteId::UnstructuredHybrid,
            Self::Suite03(_) => CipherSuiteId::PurePqcIsogeny,
        }
    }
}

/// Vincula explícitamente el `suite_id` y el hash de clave pública al secreto compartido
/// de forma uniforme para TODAS las suites (0x01, 0x02, 0x03) para prevenir confusión de dominio.
fn bind_agile_suite(suite: CipherSuiteId, ss_inner: &[u8; 32], pk_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"OPIUM-AGILE-KEM-V1");
    h.update(&[suite as u8]);
    h.update(ss_inner);
    h.update(pk_hash);
    h.finalize().into()
}

pub struct AgileOpiumKem;

impl AgileOpiumKem {
    pub fn keygen<R: RngCore + CryptoRng>(
        suite: CipherSuiteId,
        rng: &mut R,
    ) -> (AgilePublicKey, AgileSecretKey) {
        match suite {
            CipherSuiteId::StandardHybrid => {
                let (pk, sk) = TripleX25519Kem::keygen(rng);
                (AgilePublicKey::Suite01(pk), AgileSecretKey::Suite01(sk))
            }
            CipherSuiteId::UnstructuredHybrid => {
                let (pk, sk) = UnstructuredHybridKem::keygen(rng);
                (AgilePublicKey::Suite02(pk), AgileSecretKey::Suite02(sk))
            }
            CipherSuiteId::PurePqcIsogeny => {
                let (pk, sk) = TripleCsidhKem::keygen(rng);
                (AgilePublicKey::Suite03(pk), AgileSecretKey::Suite03(sk))
            }
        }
    }

    pub fn encaps<R: RngCore + CryptoRng>(
        pk: &AgilePublicKey,
        rng: &mut R,
    ) -> (AgileCiphertext, [u8; 32]) {
        match pk {
            AgilePublicKey::Suite01(p) => {
                let (ct, ss) = TripleX25519Kem::encaps(p, rng);
                let bound = bind_agile_suite(CipherSuiteId::StandardHybrid, &ss, &p.hash());
                (AgileCiphertext::Suite01(ct), bound)
            }
            AgilePublicKey::Suite02(p) => {
                let (ct, ss) = UnstructuredHybridKem::encaps(p, rng);
                let bound = bind_agile_suite(CipherSuiteId::UnstructuredHybrid, &ss, &p.hash());
                (AgileCiphertext::Suite02(ct), bound)
            }
            AgilePublicKey::Suite03(p) => {
                let (ct, ss) = TripleCsidhKem::encaps(p, rng);
                let bound = bind_agile_suite(CipherSuiteId::PurePqcIsogeny, &ss, &p.hash());
                (AgileCiphertext::Suite03(ct), bound)
            }
        }
    }

    pub fn decaps<R: RngCore>(
        sk: &AgileSecretKey,
        ct: &AgileCiphertext,
        rng: &mut R,
    ) -> Result<[u8; 32], &'static str> {
        match (sk, ct) {
            (AgileSecretKey::Suite01(s), AgileCiphertext::Suite01(c)) => {
                let ss = TripleX25519Kem::decaps(s, c);
                Ok(bind_agile_suite(CipherSuiteId::StandardHybrid, &ss, &s.pk_hash))
            }
            (AgileSecretKey::Suite02(s), AgileCiphertext::Suite02(c)) => {
                let ss = UnstructuredHybridKem::decaps(s, c);
                Ok(bind_agile_suite(CipherSuiteId::UnstructuredHybrid, &ss, &s.pk_hash))
            }
            (AgileSecretKey::Suite03(s), AgileCiphertext::Suite03(c)) => {
                let ss = TripleCsidhKem::decaps(s, c, rng);
                Ok(bind_agile_suite(CipherSuiteId::PurePqcIsogeny, &ss, &s.pk_hash))
            }
            _ => Err("Desajuste de suite_id (posible intento de downgrade)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_crypto_agility_suite_02_unstructured_and_downgrade_rejection() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xA611_2026);
        let (pk2, sk2) = AgileOpiumKem::keygen(CipherSuiteId::UnstructuredHybrid, &mut rng);
        let (ct2, ss_enc) = AgileOpiumKem::encaps(&pk2, &mut rng);
        assert_eq!(ct2.suite_id(), CipherSuiteId::UnstructuredHybrid);

        let ss_dec = AgileOpiumKem::decaps(&sk2, &ct2, &mut rng).unwrap();
        assert_eq!(ss_enc, ss_dec);

        // Intento de downgrade (usar sk de Suite01 con ct de Suite02) -> rechazado
        let (_pk1, sk1) = AgileOpiumKem::keygen(CipherSuiteId::StandardHybrid, &mut rng);
        assert!(AgileOpiumKem::decaps(&sk1, &ct2, &mut rng).is_err());
    }
}
