//! Mensajería cifrada de extremo a extremo (E2EE) usando:
//!   - KEM Híbrido Triple: X25519 + Module-LWE (ML-KEM-512) + QC-MDPC (BIKE-L1)
//!   - Cifrado autenticado simétrico: ChaCha20-Poly1305 (clave de 256 bits)
//!
//! Formato binario del sobre cifrado (`EncryptedEnvelope`):
//!   [0..32]         x25519_ct (32 B)
//!   [32..800]       mlwe_ct (768 B)
//!   [800..2341]     code_c0 (1541 B)
//!   [2341..2373]    code_c1 (32 B)
//!   [2373..2385]    nonce ChaCha20 (12 B)
//!   [2385..]        ciphertext + tag Poly1305 (plaintext.len() + 16 B)
//!
//! Todo el KEM ciphertext (2373 B) se pasa como AAD (Associated Data) a ChaCha20-Poly1305.

use crate::combiner::{
    HybridCiphertext, HybridPublicKey, TripleX25519Ciphertext, TripleX25519Kem,
    TripleX25519PublicKey, TripleX25519SecretKey,
};
use crate::kem_code::{QcMdpcCiphertext, QcMdpcPublicKey, R_BYTES};
use crate::kem_mlwe::{MlweCiphertext, MlwePublicKey, CT_BYTES as MLWE_CT_BYTES, PK_BYTES as MLWE_PK_BYTES};
use crate::kem_x25519::{X25519Ciphertext, X25519PublicKey};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::{CryptoRng, RngCore};

pub const TRIPLE_PK_BYTES: usize = 32 + MLWE_PK_BYTES + R_BYTES; // 2373 bytes
pub const TRIPLE_KEM_CT_BYTES: usize = 32 + MLWE_CT_BYTES + R_BYTES + 32; // 2373 bytes
pub const ENVELOPE_HEADER_BYTES: usize = TRIPLE_KEM_CT_BYTES + 12; // 2385 bytes

pub fn serialize_triple_pk(pk: &TripleX25519PublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(TRIPLE_PK_BYTES);
    out.extend_from_slice(&pk.x25519.bytes);
    out.extend_from_slice(&pk.hybrid.mlwe.bytes);
    out.extend_from_slice(&pk.hybrid.code.bytes);
    out
}

pub fn deserialize_triple_pk(bytes: &[u8]) -> Result<TripleX25519PublicKey, &'static str> {
    if bytes.len() != TRIPLE_PK_BYTES {
        return Err("Tamaño de clave pública triple inválido (esperados 2373 bytes)");
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&bytes[0..32]);
    let mlwe = bytes[32..32 + MLWE_PK_BYTES].to_vec();
    let code = bytes[32 + MLWE_PK_BYTES..TRIPLE_PK_BYTES].to_vec();
    Ok(TripleX25519PublicKey {
        x25519: X25519PublicKey { bytes: x },
        hybrid: HybridPublicKey {
            mlwe: MlwePublicKey { bytes: mlwe },
            code: QcMdpcPublicKey { bytes: code },
        },
    })
}

/// Cifra un mensaje arbitrario para la clave pública `recipient_pk_bytes` usando:
/// Triple-KEM (X25519 + Module-LWE + QC-MDPC) + ChaCha20-Poly1305.
pub fn encrypt_message<R: RngCore + CryptoRng>(
    recipient_pk_bytes: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, &'static str> {
    let pk = deserialize_triple_pk(recipient_pk_bytes)?;
    let (kem_ct, shared_secret) = TripleX25519Kem::encaps(&pk, rng);

    let mut kem_ct_bytes = Vec::with_capacity(TRIPLE_KEM_CT_BYTES);
    kem_ct_bytes.extend_from_slice(&kem_ct.x25519.bytes);
    kem_ct_bytes.extend_from_slice(&kem_ct.hybrid.mlwe.bytes);
    kem_ct_bytes.extend_from_slice(&kem_ct.hybrid.code.c0);
    kem_ct_bytes.extend_from_slice(&kem_ct.hybrid.code.c1);

    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&shared_secret));
    let aead_ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &kem_ct_bytes,
            },
        )
        .map_err(|_| "Fallo al cifrar con ChaCha20-Poly1305")?;

    let mut envelope = Vec::with_capacity(ENVELOPE_HEADER_BYTES + aead_ct.len());
    envelope.extend_from_slice(&kem_ct_bytes);
    envelope.extend_from_slice(&nonce_bytes);
    envelope.extend_from_slice(&aead_ct);
    Ok(envelope)
}

/// Descifra y verifica un sobre cifrado usando la clave privada del destinatario.
pub fn decrypt_message(
    sk: &TripleX25519SecretKey,
    envelope: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if envelope.len() < ENVELOPE_HEADER_BYTES + 16 {
        return Err("Sobre cifrado demasiado corto");
    }

    let kem_ct_bytes = &envelope[0..TRIPLE_KEM_CT_BYTES];
    let mut x_ct = [0u8; 32];
    x_ct.copy_from_slice(&kem_ct_bytes[0..32]);
    let mlwe_ct = kem_ct_bytes[32..32 + MLWE_CT_BYTES].to_vec();
    let code_c0 = kem_ct_bytes[32 + MLWE_CT_BYTES..32 + MLWE_CT_BYTES + R_BYTES].to_vec();
    let mut code_c1 = [0u8; 32];
    code_c1.copy_from_slice(&kem_ct_bytes[32 + MLWE_CT_BYTES + R_BYTES..TRIPLE_KEM_CT_BYTES]);

    let kem_ct = TripleX25519Ciphertext {
        x25519: X25519Ciphertext { bytes: x_ct },
        hybrid: HybridCiphertext {
            mlwe: MlweCiphertext { bytes: mlwe_ct },
            code: QcMdpcCiphertext {
                c0: code_c0,
                c1: code_c1,
            },
        },
    };

    let shared_secret = TripleX25519Kem::decaps(sk, &kem_ct);
    let nonce_bytes = &envelope[TRIPLE_KEM_CT_BYTES..ENVELOPE_HEADER_BYTES];
    let aead_ct = &envelope[ENVELOPE_HEADER_BYTES..];

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&shared_secret));
    cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: aead_ct,
                aad: kem_ct_bytes,
            },
        )
        .map_err(|_| "Autenticación fallida: clave incorrecta o mensaje manipulado")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_e2ee_message_roundtrip_and_tamper() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xE2EE_2026);
        let (pk, sk) = TripleX25519Kem::keygen(&mut rng);
        let pk_bytes = serialize_triple_pk(&pk);
        assert_eq!(pk_bytes.len(), TRIPLE_PK_BYTES);

        let msg = "Hola móvil! Este mensaje viaja con triple cerradura post-cuántica 🔐";
        let env = encrypt_message(&pk_bytes, msg.as_bytes(), &mut rng).unwrap();
        let dec = decrypt_message(&sk, &env).unwrap();
        assert_eq!(String::from_utf8(dec).unwrap(), msg);

        // Alterar 1 bit en cualquier parte del sobre debe fallar
        let mut bad = env.clone();
        bad[50] ^= 0x01;
        assert!(decrypt_message(&sk, &bad).is_err());

        let mut bad2 = env.clone();
        let last = bad2.len() - 1;
        bad2[last] ^= 0x80;
        assert!(decrypt_message(&sk, &bad2).is_err());
    }
}
