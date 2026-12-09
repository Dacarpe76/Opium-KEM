//! Interfaz nativa C-ABI (FFI) para Flutter (`dart:ffi`) en Android, iOS, Linux, macOS y Windows.
//!
//! Seguridad en memoria:
//! - Las claves privadas (`TripleX25519SecretKey` y `HashSigSecretKey`) se generan y viven
//!   EXCLUSIVAMENTE en memoria RAM nativa de Rust (`zeroize` al limpiar/cerrar).
//! - Nunca se serializan ni se escriben en disco.
//! - Toda la criptografía pesada (X25519 + Module-LWE + QC-MDPC + ChaCha20-Poly1305 + Merkle-WOTS+)
//!   se ejecuta en código máquina nativo Rust.

#![cfg(not(target_arch = "wasm32"))]

use crate::aead_msg::{decrypt_message, encrypt_message, serialize_triple_pk};
use crate::combiner::{TripleX25519Kem, TripleX25519SecretKey};
use crate::ratchet::RatchetManager;
use crate::sig_hash::{HashSigPublicKey, HashSigSecretKey, HashSignature, MerkleWotsSig};
use rand::rngs::OsRng;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Sha3_256};
use std::slice;
use std::sync::{Mutex, OnceLock};

static NATIVE_SK: Mutex<Option<TripleX25519SecretKey>> = Mutex::new(None);
static NATIVE_SIG_SK: Mutex<Option<HashSigSecretKey>> = Mutex::new(None);
static NATIVE_RATCHET: OnceLock<Mutex<RatchetManager>> = OnceLock::new();

fn ratchet_mgr() -> &'static Mutex<RatchetManager> {
    NATIVE_RATCHET.get_or_init(|| Mutex::new(RatchetManager::default()))
}

#[repr(C)]
pub struct FfiBuffer {
    pub ptr: *mut u8,
    pub len: usize,
}

fn vec_to_ffi(mut v: Vec<u8>) -> FfiBuffer {
    v.shrink_to_fit();
    let ptr = v.as_mut_ptr();
    let len = v.len();
    std::mem::forget(v);
    FfiBuffer { ptr, len }
}

fn empty_ffi() -> FfiBuffer {
    FfiBuffer {
        ptr: std::ptr::null_mut(),
        len: 0,
    }
}

/// Libera un buffer devuelto por cualquiera de las funciones FFI.
#[no_mangle]
pub extern "C" fn pqc_free_buffer(buf: FfiBuffer) {
    if !buf.ptr.is_null() && buf.len > 0 {
        unsafe {
            let _ = Vec::from_raw_parts(buf.ptr, buf.len, buf.len);
        }
    }
}

/// Borra explícitamente las claves privadas y cadenas Ratchet de la RAM (zeroize).
#[no_mangle]
pub extern "C" fn pqc_wipe_keys() {
    *NATIVE_SK.lock().unwrap() = None;
    *NATIVE_SIG_SK.lock().unwrap() = None;
    ratchet_mgr().lock().unwrap().clear();
}

/// Cifra `msg` usando el Ratchet Post-Cuántico (2.410 B en handshake/rekey, solo 41 B en los 19 siguientes).
#[no_mangle]
pub extern "C" fn pqc_ratchet_encrypt(
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
) -> FfiBuffer {
    if pk_ptr.is_null() || (msg_ptr.is_null() && msg_len > 0) {
        return empty_ffi();
    }
    let pk = unsafe { slice::from_raw_parts(pk_ptr, pk_len) };
    let msg = if msg_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
    };
    let mut rng = OsRng;
    match ratchet_mgr().lock().unwrap().encrypt(pk, msg, &mut rng) {
        Ok(env) => vec_to_ffi(env),
        Err(_) => empty_ffi(),
    }
}

/// Descifra un sobre Ratchet (`0x01` Handshake, `0x02` compacto o sobre clásico) en RAM.
#[no_mangle]
pub extern "C" fn pqc_ratchet_decrypt(env_ptr: *const u8, env_len: usize) -> FfiBuffer {
    if env_ptr.is_null() || env_len == 0 {
        return empty_ffi();
    }
    let env = unsafe { slice::from_raw_parts(env_ptr, env_len) };
    let guard = NATIVE_SK.lock().unwrap();
    let Some(sk) = guard.as_ref() else {
        return empty_ffi();
    };
    match ratchet_mgr().lock().unwrap().decrypt(sk, env) {
        Ok(pt) => vec_to_ffi(pt),
        Err(_) => empty_ffi(),
    }
}

/// Genera (o restaura deterministamente) el par Triple-KEM (2373 B) + Merkle-WOTS+ (64 B)
/// a partir de una semilla maestra de 32 bytes y un índice de hoja WOTS+ (`leaf_offset`).
/// Las claves privadas viven únicamente en RAM nativa.
#[no_mangle]
pub extern "C" fn pqc_keygen_from_seed(seed_ptr: *const u8, leaf_offset: u32) -> FfiBuffer {
    if seed_ptr.is_null() {
        return empty_ffi();
    }
    let mut seed = [0u8; 32];
    unsafe {
        std::ptr::copy_nonoverlapping(seed_ptr, seed.as_mut_ptr(), 32);
    }
    let mut rng = ChaCha20Rng::from_seed(seed);
    let (pk, sk) = TripleX25519Kem::keygen(&mut rng);
    let (sig_pk, mut sig_sk) = MerkleWotsSig::keygen(&mut rng);
    MerkleWotsSig::set_next_leaf(&mut sig_sk, leaf_offset);

    let mut combined_pk = Vec::with_capacity(2373 + 64);
    combined_pk.extend_from_slice(&serialize_triple_pk(&pk));
    combined_pk.extend_from_slice(&sig_pk.to_bytes());

    *NATIVE_SK.lock().unwrap() = Some(sk);
    *NATIVE_SIG_SK.lock().unwrap() = Some(sig_sk);

    vec_to_ffi(combined_pk)
}

/// Genera par de claves Triple-KEM (2373 B) + par de firma Merkle-WOTS+ (64 B) con OsRng.
/// Devuelve un buffer de 2437 bytes: `[kem_pk (2373 B) || sig_pk (64 B)]`.
/// Las claves privadas quedan únicamente en RAM nativa.
#[no_mangle]
pub extern "C" fn pqc_keygen() -> FfiBuffer {
    let mut rng = OsRng;
    let (pk, sk) = TripleX25519Kem::keygen(&mut rng);
    let (sig_pk, sig_sk) = MerkleWotsSig::keygen(&mut rng);

    let mut combined_pk = Vec::with_capacity(2373 + 64);
    combined_pk.extend_from_slice(&serialize_triple_pk(&pk));
    combined_pk.extend_from_slice(&sig_pk.to_bytes());

    *NATIVE_SK.lock().unwrap() = Some(sk);
    *NATIVE_SIG_SK.lock().unwrap() = Some(sig_sk);

    vec_to_ffi(combined_pk)
}

/// Cifra `msg` para `recipient_kem_pk` (2373 B) con Triple-KEM + ChaCha20-Poly1305.
#[no_mangle]
pub extern "C" fn pqc_encrypt(
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
) -> FfiBuffer {
    if pk_ptr.is_null() || (msg_ptr.is_null() && msg_len > 0) {
        return empty_ffi();
    }
    let pk = unsafe { slice::from_raw_parts(pk_ptr, pk_len) };
    let msg = if msg_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
    };
    let mut rng = OsRng;
    match encrypt_message(pk, msg, &mut rng) {
        Ok(env) => vec_to_ffi(env),
        Err(_) => empty_ffi(),
    }
}

/// Descifra `envelope` en RAM usando la clave privada almacenada en Rust.
/// Si la autenticación falla (1 bit alterado o clave incorrecta), devuelve buffer vacío (ptr = null).
#[no_mangle]
pub extern "C" fn pqc_decrypt(env_ptr: *const u8, env_len: usize) -> FfiBuffer {
    if env_ptr.is_null() || env_len == 0 {
        return empty_ffi();
    }
    let env = unsafe { slice::from_raw_parts(env_ptr, env_len) };
    let guard = NATIVE_SK.lock().unwrap();
    let Some(sk) = guard.as_ref() else {
        return empty_ffi();
    };
    match decrypt_message(sk, env) {
        Ok(pt) => vec_to_ffi(pt),
        Err(_) => empty_ffi(),
    }
}

/// Firma `data` con la clave Merkle-WOTS+ (SHA-3) del dispositivo.
#[no_mangle]
pub extern "C" fn pqc_sign(data_ptr: *const u8, data_len: usize) -> FfiBuffer {
    if data_ptr.is_null() || data_len == 0 {
        return empty_ffi();
    }
    let data = unsafe { slice::from_raw_parts(data_ptr, data_len) };
    let mut guard = NATIVE_SIG_SK.lock().unwrap();
    let Some(sig_sk) = guard.as_mut() else {
        return empty_ffi();
    };
    let sig = MerkleWotsSig::sign(sig_sk, data);
    vec_to_ffi(sig.to_bytes())
}

/// Verifica una firma Merkle-WOTS+ (1 = válida, 0 = inválida).
#[no_mangle]
pub extern "C" fn pqc_verify(
    sig_pk_ptr: *const u8,
    sig_pk_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    if sig_pk_ptr.is_null() || data_ptr.is_null() || sig_ptr.is_null() {
        return 0;
    }
    let pk_bytes = unsafe { slice::from_raw_parts(sig_pk_ptr, sig_pk_len) };
    let data = unsafe { slice::from_raw_parts(data_ptr, data_len) };
    let sig_bytes = unsafe { slice::from_raw_parts(sig_ptr, sig_len) };

    let Some(pk) = HashSigPublicKey::from_bytes(pk_bytes) else {
        return 0;
    };
    let Some(sig) = HashSignature::from_bytes(sig_bytes) else {
        return 0;
    };
    if MerkleWotsSig::verify(&pk, data, &sig) { 1 } else { 0 }
}

/// Calcula SHA3-256 (32 bytes) para verificar la huella del QR contra la PK descargada.
#[no_mangle]
pub extern "C" fn pqc_sha3_256(data_ptr: *const u8, data_len: usize) -> FfiBuffer {
    if data_ptr.is_null() && data_len > 0 {
        return empty_ffi();
    }
    let data = if data_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data_ptr, data_len) }
    };
    let hash: [u8; 32] = Sha3_256::digest(data).into();
    vec_to_ffi(hash.to_vec())
}
