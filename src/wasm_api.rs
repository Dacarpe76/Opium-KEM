//! Interfaz WebAssembly (WASM) para ejecutar nuestra criptografía Rust
//! (X25519 + Module-LWE + QC-MDPC + ChaCha20-Poly1305 + Firma Hash Merkle-WOTS+)
//! directamente en el navegador del móvil y del ordenador.
//! Las claves privadas NUNCA salen de la memoria lineal WASM.

#![cfg(target_arch = "wasm32")]

use crate::aead_msg::{decrypt_message, encrypt_message, serialize_triple_pk};
use crate::combiner::{TripleX25519Kem, TripleX25519SecretKey};
use crate::sig_hash::{HashSigPublicKey, HashSigSecretKey, HashSignature, MerkleWotsSig};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::sync::Mutex;

static DEVICE_SK: Mutex<Option<TripleX25519SecretKey>> = Mutex::new(None);
static DEVICE_SIG_SK: Mutex<Option<HashSigSecretKey>> = Mutex::new(None);
static LAST_OUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static LAST_SIG_PK: Mutex<Vec<u8>> = Mutex::new(Vec::new());

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            let _ = Vec::from_raw_parts(ptr, 0, len);
        }
    }
}

#[no_mangle]
pub extern "C" fn wasm_last_out_ptr() -> *const u8 {
    LAST_OUT.lock().unwrap().as_ptr()
}

#[no_mangle]
pub extern "C" fn wasm_last_out_len() -> usize {
    LAST_OUT.lock().unwrap().len()
}

#[no_mangle]
pub extern "C" fn wasm_sig_pk_ptr() -> *const u8 {
    LAST_SIG_PK.lock().unwrap().as_ptr()
}

#[no_mangle]
pub extern "C" fn wasm_sig_pk_len() -> usize {
    LAST_SIG_PK.lock().unwrap().len()
}

/// Genera par de claves Triple-KEM + par de firma post-cuántica Merkle-WOTS+ (SHA-3).
#[no_mangle]
pub extern "C" fn wasm_keygen(seed_ptr: *const u8) -> usize {
    let mut seed = [0u8; 32];
    unsafe {
        std::ptr::copy_nonoverlapping(seed_ptr, seed.as_mut_ptr(), 32);
    }
    let mut rng = ChaCha20Rng::from_seed(seed);
    let (pk, sk) = TripleX25519Kem::keygen(&mut rng);
    let (sig_pk, sig_sk) = MerkleWotsSig::keygen(&mut rng);

    let pk_bytes = serialize_triple_pk(&pk);
    let len = pk_bytes.len();

    *DEVICE_SK.lock().unwrap() = Some(sk);
    *DEVICE_SIG_SK.lock().unwrap() = Some(sig_sk);
    *LAST_SIG_PK.lock().unwrap() = sig_pk.to_bytes().to_vec();
    *LAST_OUT.lock().unwrap() = pk_bytes;
    len
}

/// Cifra un mensaje para `pk_ptr[..pk_len]`. Devuelve longitud del sobre cifrado o 0 si error.
#[no_mangle]
pub extern "C" fn wasm_encrypt(
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    seed_ptr: *const u8,
) -> usize {
    let pk = unsafe { std::slice::from_raw_parts(pk_ptr, pk_len) };
    let msg = unsafe { std::slice::from_raw_parts(msg_ptr, msg_len) };
    let mut seed = [0u8; 32];
    unsafe {
        std::ptr::copy_nonoverlapping(seed_ptr, seed.as_mut_ptr(), 32);
    }
    let mut rng = ChaCha20Rng::from_seed(seed);

    match encrypt_message(pk, msg, &mut rng) {
        Ok(env) => {
            let len = env.len();
            *LAST_OUT.lock().unwrap() = env;
            len
        }
        Err(_) => {
            LAST_OUT.lock().unwrap().clear();
            0
        }
    }
}

/// Firma un bloque arbitrario (ej. envelope || from || to) con la clave Merkle-WOTS+ del dispositivo.
#[no_mangle]
pub extern "C" fn wasm_sign(data_ptr: *const u8, data_len: usize) -> usize {
    let data = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
    let mut guard = DEVICE_SIG_SK.lock().unwrap();
    let Some(sig_sk) = guard.as_mut() else {
        return 0;
    };
    let sig = MerkleWotsSig::sign(sig_sk, data);
    let bytes = sig.to_bytes();
    let len = bytes.len();
    *LAST_OUT.lock().unwrap() = bytes;
    len
}

/// Verifica una firma Merkle-WOTS+ (devuelve 1 si válida, 0 si inválida).
#[no_mangle]
pub extern "C" fn wasm_verify(
    sig_pk_ptr: *const u8,
    sig_pk_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    let pk_bytes = unsafe { std::slice::from_raw_parts(sig_pk_ptr, sig_pk_len) };
    let data = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
    let sig_bytes = unsafe { std::slice::from_raw_parts(sig_ptr, sig_len) };

    let Some(pk) = HashSigPublicKey::from_bytes(pk_bytes) else {
        return 0;
    };
    let Some(sig) = HashSignature::from_bytes(sig_bytes) else {
        return 0;
    };
    if MerkleWotsSig::verify(&pk, data, &sig) { 1 } else { 0 }
}

/// Descifra un sobre usando la clave privada almacenada en WASM.
#[no_mangle]
pub extern "C" fn wasm_decrypt(env_ptr: *const u8, env_len: usize) -> isize {
    let env = unsafe { std::slice::from_raw_parts(env_ptr, env_len) };
    let sk_guard = DEVICE_SK.lock().unwrap();
    let Some(sk) = sk_guard.as_ref() else {
        return -1;
    };
    match decrypt_message(sk, env) {
        Ok(pt) => {
            let len = pt.len() as isize;
            *LAST_OUT.lock().unwrap() = pt;
            len
        }
        Err(_) => {
            LAST_OUT.lock().unwrap().clear();
            -1
        }
    }
}
