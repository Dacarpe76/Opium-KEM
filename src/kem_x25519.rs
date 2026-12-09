//! Opción A — Cerradura Clásica: X25519 DH-KEM (RFC 7748 + KDF SHA3-256)
//!
//! Aporta respaldo clásico probado durante décadas (estilo X-Wing / TLS 1.3 híbrido)
//! con un coste mínimo: 32 bytes de clave pública, 32 bytes de ciphertext, ~50 µs.

use rand::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X25519PublicKey {
    pub bytes: [u8; 32],
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct X25519SecretKey {
    secret_bytes: [u8; 32],
    #[zeroize(skip)]
    pk_bytes: [u8; 32],
    rej_seed: [u8; 32], // Semilla de rechazo implícito ante puntos de orden bajo (shared == 0)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X25519Ciphertext {
    pub bytes: [u8; 32],
}

fn kdf_x25519(dh_shared: &[u8; 32], ct: &[u8; 32], pk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"X25519-DHKEM-V1");
    h.update(dh_shared);
    h.update(ct);
    h.update(pk);
    h.finalize().into()
}

fn kdf_x25519_reject(rej_seed: &[u8; 32], ct: &[u8; 32], pk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"X25519-DHKEM-LOW-ORDER-REJ-V1");
    h.update(rej_seed);
    h.update(ct);
    h.update(pk);
    h.finalize().into()
}

pub struct X25519Kem;

impl X25519Kem {
    pub fn keygen<R: RngCore + CryptoRng>(rng: &mut R) -> (X25519PublicKey, X25519SecretKey) {
        let sk = StaticSecret::random_from_rng(&mut *rng);
        let pk = PublicKey::from(&sk);
        let pk_bytes = *pk.as_bytes();
        let secret_bytes = sk.to_bytes();
        let mut rej_seed = [0u8; 32];
        rng.fill_bytes(&mut rej_seed);
        (
            X25519PublicKey { bytes: pk_bytes },
            X25519SecretKey {
                secret_bytes,
                pk_bytes,
                rej_seed,
            },
        )
    }

    pub fn encaps<R: RngCore + CryptoRng>(
        pk: &X25519PublicKey,
        rng: &mut R,
    ) -> (X25519Ciphertext, [u8; 32]) {
        let ephem_sk = StaticSecret::random_from_rng(rng);
        let ephem_pk = PublicKey::from(&ephem_sk);
        let ct_bytes = *ephem_pk.as_bytes();

        let peer_pk = PublicKey::from(pk.bytes);
        let shared = ephem_sk.diffie_hellman(&peer_pk);
        let ss = kdf_x25519(shared.as_bytes(), &ct_bytes, &pk.bytes);
        (X25519Ciphertext { bytes: ct_bytes }, ss)
    }

    /// Desencapsulación con detección en tiempo constante de puntos de orden bajo (RFC 7748 §6.1).
    /// Si el secreto compartido DH es todo ceros, sustituye la salida por rechazo implícito secreto.
    pub fn decaps(sk: &X25519SecretKey, ct: &X25519Ciphertext) -> [u8; 32] {
        let static_sk = StaticSecret::from(sk.secret_bytes);
        let ephem_pk = PublicKey::from(ct.bytes);
        let shared = static_sk.diffie_hellman(&ephem_pk);

        let zeros = [0u8; 32];
        let is_low_order = shared.as_bytes().ct_eq(&zeros);

        let k_ok = kdf_x25519(shared.as_bytes(), &ct.bytes, &sk.pk_bytes);
        let k_rej = kdf_x25519_reject(&sk.rej_seed, &ct.bytes, &sk.pk_bytes);

        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::conditional_select(&k_ok[i], &k_rej[i], is_low_order);
        }
        out
    }

    /// Devuelve true si el punto efímero produce salida DH nula (punto de orden bajo).
    pub fn is_low_order_ciphertext(sk: &X25519SecretKey, ct: &X25519Ciphertext) -> bool {
        let static_sk = StaticSecret::from(sk.secret_bytes);
        let ephem_pk = PublicKey::from(ct.bytes);
        let shared = static_sk.diffie_hellman(&ephem_pk);
        bool::from(shared.as_bytes().ct_eq(&[0u8; 32]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_x25519_kem_roundtrip() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x25519_2026);
        let (pk, sk) = X25519Kem::keygen(&mut rng);
        let (ct, ss_enc) = X25519Kem::encaps(&pk, &mut rng);
        let ss_dec = X25519Kem::decaps(&sk, &ct);
        assert_eq!(ss_enc, ss_dec);

        let mut bad = ct.clone();
        bad.bytes[0] ^= 0x01;
        assert_ne!(X25519Kem::decaps(&sk, &bad), ss_enc);
    }
}
