//! Ratchet Simétrico Post-Cuántico para Opium-KEM
//!
//! Reduce el sobrecoste por mensaje de 2.401 bytes (Triple-KEM completo) a solo
//! 41 bytes (98,3% de reducción) manteniendo 256 bits de seguridad post-cuántica
//! y Forward Secrecy por mensaje (cada clave anterior se borra con `zeroize`).
//!
//! Formato binario de sobres Ratchet:
//!   - Tipo 0x01 (Handshake / Re-key, mensaje #0 y cada REKEY_INTERVAL mensajes):
//!       [0x01 (1 B) | session_id (8 B) | triple_kem_ct (2373 B) | nonce (12 B) | aead_ct+tag]
//!       Sobrecoste total: 2.410 B. Establece `chain_key` de 256 bits en RAM.
//!   - Tipo 0x02 (Mensaje Ratchet, mensajes #1..#19):
//!       [0x02 (1 B) | session_id (8 B) | msg_num (4 B LE) | nonce (12 B) | aead_ct+tag]
//!       Sobrecoste total: 41 B (25 B cabecera + 16 B tag Poly1305).
//!       Deriva `msg_key = SHA3-256("OPIUM-RATCHET-MSG" || chain_key || msg_num)`
//!       y avanza `chain_key = SHA3-256("OPIUM-RATCHET-STEP" || chain_key)`.

use crate::aead_msg::{
    deserialize_triple_pk, TRIPLE_KEM_CT_BYTES,
};
use crate::combiner::{
    HybridCiphertext, TripleX25519Ciphertext, TripleX25519Kem, TripleX25519SecretKey,
};
use crate::kem_code::{QcMdpcCiphertext, R_BYTES};
use crate::kem_mlwe::{MlweCiphertext, CT_BYTES as MLWE_CT_BYTES};
use crate::kem_x25519::X25519Ciphertext;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PKT_HANDSHAKE: u8 = 0x01;
pub const PKT_RATCHET: u8 = 0x02;
pub const REKEY_INTERVAL: u32 = 20;
const MAX_SKIP: u32 = 64;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RatchetChain {
    #[zeroize(skip)]
    pub session_id: [u8; 8],
    pub chain_key: [u8; 32],
    #[zeroize(skip)]
    pub msg_num: u32,
}

fn kdf_msg_key(chain_key: &[u8; 32], session_id: &[u8; 8], msg_num: u32) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"OPIUM-RATCHET-MSG-V1");
    h.update(chain_key);
    h.update(session_id);
    h.update(&msg_num.to_le_bytes());
    h.finalize().into()
}

fn kdf_next_chain(chain_key: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"OPIUM-RATCHET-STEP-V1");
    h.update(chain_key);
    h.finalize().into()
}

/// Estado de sesiones Ratchet en RAM nativa (un canal de envío por destinatario y
/// canales de recepción indexados por `session_id`).
#[derive(Default)]
pub struct RatchetManager {
    /// Clave: hash SHA3-256 de la PK del destinatario -> cadena de envío activa
    pub send_chains: HashMap<[u8; 32], RatchetChain>,
    /// Clave: session_id (8 B) -> cadena de recepción activa
    pub recv_chains: HashMap<[u8; 8], RatchetChain>,
}

impl RatchetManager {
    pub fn clear(&mut self) {
        self.send_chains.clear();
        self.recv_chains.clear();
    }

    /// Cifra `plaintext` para `recipient_pk_bytes`:
    /// - Si no hay sesión activa o se alcanzó `REKEY_INTERVAL`, emite un paquete `0x01` (Triple-KEM).
    /// - En caso contrario, emite un paquete compacto `0x02` (solo 41 B de sobrecoste).
    pub fn encrypt<R: RngCore + CryptoRng>(
        &mut self,
        recipient_pk_bytes: &[u8],
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, &'static str> {
        let pk_id: [u8; 32] = Sha3_256::digest(recipient_pk_bytes).into();

        let need_handshake = match self.send_chains.get(&pk_id) {
            None => true,
            Some(c) => c.msg_num >= REKEY_INTERVAL,
        };

        if need_handshake {
            let pk = deserialize_triple_pk(recipient_pk_bytes)?;
            let (kem_ct, shared_secret) = TripleX25519Kem::encaps(&pk, rng);

            let mut session_id = [0u8; 8];
            rng.fill_bytes(&mut session_id);

            let mut kem_ct_bytes = Vec::with_capacity(TRIPLE_KEM_CT_BYTES);
            kem_ct_bytes.extend_from_slice(&kem_ct.x25519.bytes);
            kem_ct_bytes.extend_from_slice(&kem_ct.hybrid.mlwe.bytes);
            kem_ct_bytes.extend_from_slice(&kem_ct.hybrid.code.c0);
            kem_ct_bytes.extend_from_slice(&kem_ct.hybrid.code.c1);

            let msg_key = kdf_msg_key(&shared_secret, &session_id, 0);
            let next_chain = kdf_next_chain(&shared_secret);

            let mut nonce_bytes = [0u8; 12];
            rng.fill_bytes(&mut nonce_bytes);

            let mut aad = Vec::with_capacity(1 + 8 + TRIPLE_KEM_CT_BYTES);
            aad.push(PKT_HANDSHAKE);
            aad.extend_from_slice(&session_id);
            aad.extend_from_slice(&kem_ct_bytes);

            let cipher = ChaCha20Poly1305::new(Key::from_slice(&msg_key));
            let aead_ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plaintext,
                        aad: &aad,
                    },
                )
                .map_err(|_| "Fallo ChaCha20-Poly1305 en Handshake")?;

            // Guardar nueva cadena en RAM para los próximos 19 mensajes compactos
            self.send_chains.insert(
                pk_id,
                RatchetChain {
                    session_id,
                    chain_key: next_chain,
                    msg_num: 1,
                },
            );

            let mut out = Vec::with_capacity(aad.len() + 12 + aead_ct.len());
            out.extend_from_slice(&aad);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&aead_ct);
            Ok(out)
        } else {
            let chain = self.send_chains.get_mut(&pk_id).unwrap();
            let msg_num = chain.msg_num;
            let session_id = chain.session_id;
            let msg_key = kdf_msg_key(&chain.chain_key, &session_id, msg_num);

            // Avanzar cadena y borrar clave anterior (Forward Secrecy)
            let next_ck = kdf_next_chain(&chain.chain_key);
            chain.chain_key.zeroize();
            chain.chain_key = next_ck;
            chain.msg_num += 1;

            let mut nonce_bytes = [0u8; 12];
            rng.fill_bytes(&mut nonce_bytes);

            let mut aad = Vec::with_capacity(1 + 8 + 4);
            aad.push(PKT_RATCHET);
            aad.extend_from_slice(&session_id);
            aad.extend_from_slice(&msg_num.to_le_bytes());

            let cipher = ChaCha20Poly1305::new(Key::from_slice(&msg_key));
            let aead_ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plaintext,
                        aad: &aad,
                    },
                )
                .map_err(|_| "Fallo ChaCha20-Poly1305 en Ratchet")?;

            let mut out = Vec::with_capacity(aad.len() + 12 + aead_ct.len());
            out.extend_from_slice(&aad);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&aead_ct);
            Ok(out)
        }
    }

    /// Descifra un sobre tipo `0x01` (Triple-KEM Handshake), `0x02` (Ratchet compacto),
    /// o retrocompatible sin prefijo (`aead_msg::decrypt_message`).
    pub fn decrypt(
        &mut self,
        sk: &TripleX25519SecretKey,
        envelope: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if envelope.is_empty() {
            return Err("Sobre vacío");
        }
        match envelope[0] {
            PKT_HANDSHAKE => {
                let hdr_len = 1 + 8 + TRIPLE_KEM_CT_BYTES;
                if envelope.len() < hdr_len + 12 + 16 {
                    return Err("Sobre Handshake demasiado corto");
                }
                let mut session_id = [0u8; 8];
                session_id.copy_from_slice(&envelope[1..9]);
                let kem_ct_bytes = &envelope[9..hdr_len];

                let mut x_ct = [0u8; 32];
                x_ct.copy_from_slice(&kem_ct_bytes[0..32]);
                let mlwe_ct = kem_ct_bytes[32..32 + MLWE_CT_BYTES].to_vec();
                let code_c0 =
                    kem_ct_bytes[32 + MLWE_CT_BYTES..32 + MLWE_CT_BYTES + R_BYTES].to_vec();
                let mut code_c1 = [0u8; 32];
                code_c1.copy_from_slice(
                    &kem_ct_bytes[32 + MLWE_CT_BYTES + R_BYTES..TRIPLE_KEM_CT_BYTES],
                );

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
                let msg_key = kdf_msg_key(&shared_secret, &session_id, 0);
                let nonce_bytes = &envelope[hdr_len..hdr_len + 12];
                let aead_ct = &envelope[hdr_len + 12..];

                let cipher = ChaCha20Poly1305::new(Key::from_slice(&msg_key));
                let pt = cipher
                    .decrypt(
                        Nonce::from_slice(nonce_bytes),
                        Payload {
                            msg: aead_ct,
                            aad: &envelope[0..hdr_len],
                        },
                    )
                    .map_err(|_| "Autenticación fallida en Handshake")?;

                // Solo actualizamos la cadena de recepción tras verificar Poly1305
                let next_chain = kdf_next_chain(&shared_secret);
                self.recv_chains.insert(
                    session_id,
                    RatchetChain {
                        session_id,
                        chain_key: next_chain,
                        msg_num: 1,
                    },
                );
                Ok(pt)
            }
            PKT_RATCHET => {
                let hdr_len = 1 + 8 + 4;
                if envelope.len() < hdr_len + 12 + 16 {
                    return Err("Sobre Ratchet demasiado corto");
                }
                let mut session_id = [0u8; 8];
                session_id.copy_from_slice(&envelope[1..9]);
                let msg_num = u32::from_le_bytes([
                    envelope[9],
                    envelope[10],
                    envelope[11],
                    envelope[12],
                ]);

                let chain = self
                    .recv_chains
                    .get(&session_id)
                    .ok_or("Sesión Ratchet desconocida en RAM")?;

                if msg_num < chain.msg_num || msg_num - chain.msg_num > MAX_SKIP {
                    return Err("Número de mensaje Ratchet fuera de ventana (replay/desfase)");
                }

                // Avanzar copia temporal de la cadena hasta `msg_num` (solo commiteamos si Poly1305 pasa)
                let mut tmp_ck = chain.chain_key;
                for _ in chain.msg_num..msg_num {
                    let nxt = kdf_next_chain(&tmp_ck);
                    tmp_ck.zeroize();
                    tmp_ck = nxt;
                }
                let msg_key = kdf_msg_key(&tmp_ck, &session_id, msg_num);

                let nonce_bytes = &envelope[hdr_len..hdr_len + 12];
                let aead_ct = &envelope[hdr_len + 12..];
                let cipher = ChaCha20Poly1305::new(Key::from_slice(&msg_key));
                let pt = cipher
                    .decrypt(
                        Nonce::from_slice(nonce_bytes),
                        Payload {
                            msg: aead_ct,
                            aad: &envelope[0..hdr_len],
                        },
                    )
                    .map_err(|_| "Autenticación fallida en Ratchet")?;

                // Avanzar cadena real tras autenticar
                let next_ck = kdf_next_chain(&tmp_ck);
                tmp_ck.zeroize();
                let chain_mut = self.recv_chains.get_mut(&session_id).unwrap();
                chain_mut.chain_key.zeroize();
                chain_mut.chain_key = next_ck;
                chain_mut.msg_num = msg_num + 1;

                Ok(pt)
            }
            _ => crate::aead_msg::decrypt_message(sk, envelope),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead_msg::serialize_triple_pk;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_ratchet_size_reduction_and_forward_secrecy() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x9A7C_2026);
        let (pk_bob, sk_bob) = TripleX25519Kem::keygen(&mut rng);
        let pk_bob_bytes = serialize_triple_pk(&pk_bob);

        let mut alice = RatchetManager::default();
        let mut bob = RatchetManager::default();

        // Mensaje #0: Handshake Triple-KEM (~2414 B para "Hola")
        let env0 = alice.encrypt(&pk_bob_bytes, b"Hola", &mut rng).unwrap();
        assert_eq!(env0[0], PKT_HANDSHAKE);
        assert_eq!(env0.len(), 1 + 8 + TRIPLE_KEM_CT_BYTES + 12 + 4 + 16);
        assert_eq!(bob.decrypt(&sk_bob, &env0).unwrap(), b"Hola");

        // Mensaje #1: Ratchet compacto (¡solo 45 B para "Hola", reducción del 98,1%!)
        let env1 = alice.encrypt(&pk_bob_bytes, b"Hola", &mut rng).unwrap();
        assert_eq!(env1[0], PKT_RATCHET);
        assert_eq!(env1.len(), 1 + 8 + 4 + 12 + 4 + 16); // 45 bytes totales!
        assert_eq!(bob.decrypt(&sk_bob, &env1).unwrap(), b"Hola");

        // Replay del mensaje #1 debe ser rechazado (Forward Secrecy)
        assert!(bob.decrypt(&sk_bob, &env1).is_err());

        // Probar 25 mensajes seguidos (incluyendo re-key automático en el #20)
        for i in 2..25 {
            let msg = format!("Mensaje #{}", i);
            let env = alice.encrypt(&pk_bob_bytes, msg.as_bytes(), &mut rng).unwrap();
            if i == REKEY_INTERVAL {
                assert_eq!(env[0], PKT_HANDSHAKE, "Debe hacer re-key automático cada 20 mensajes");
            } else {
                assert_eq!(env[0], PKT_RATCHET);
            }
            assert_eq!(bob.decrypt(&sk_bob, &env).unwrap(), msg.as_bytes());
        }
    }
}
