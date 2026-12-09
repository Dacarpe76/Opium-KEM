//! Opción C — Tercera familia 100% post-cuántica: Firma basada únicamente en Hash
//! (WOTS+ con w = 16 + Árbol de Merkle de altura H = 4, estilo XMSS / SPHINCS+)
//!
//! - Suposición matemática: ÚNICAMENTE resistencia a preimagen/colisión de SHA3-256
//!   (cero álgebra, cero retículos, cero códigos, cero curvas).
//! - Permite autenticar las claves públicas del KEM híbrido con un "sello de lacre"
//!   post-cuántico verificable por cualquiera.
//! - Clave pública: 32 bytes (raíz Merkle).
//! - Firma: 2.276 bytes (índice 4 B + 67 cadenas WOTS+ de 32 B + ruta Merkle de 4*32 B).

use rand::RngCore;
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, ZeroizeOnDrop};

const W: usize = 16; // Parámetro Winternitz (chunks de 4 bits)
const L1: usize = 64; // 256 bits / 4 bits
const L2: usize = 3; // Checksum máximo = 64 * 15 = 960 < 16^3
const L_TOTAL: usize = L1 + L2; // 67 cadenas
const TREE_HEIGHT: usize = 6; // 2^6 = 64 firmas one-time por árbol
const NUM_LEAVES: usize = 1 << TREE_HEIGHT;

fn sha3_chunks(chunks: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize().into()
}

/// Función de cadena WOTS+: aplica SHA3-256 `steps` veces con separación de dominio por posición.
fn chain(input: &[u8; 32], start: usize, steps: usize, leaf_idx: u32, chain_idx: u8, pub_seed: &[u8; 32]) -> [u8; 32] {
    let mut cur = *input;
    for step in start..(start + steps) {
        let addr = [
            leaf_idx.to_le_bytes()[0],
            leaf_idx.to_le_bytes()[1],
            leaf_idx.to_le_bytes()[2],
            leaf_idx.to_le_bytes()[3],
            chain_idx,
            step as u8,
        ];
        cur = sha3_chunks(&[b"WOTS-CHAIN", pub_seed, &addr, &cur]);
    }
    cur
}

/// Deriva la clave secreta de una cadena concreta a partir de la semilla maestra.
fn derive_wots_sk(sk_seed: &[u8; 32], leaf_idx: u32, chain_idx: u8) -> [u8; 32] {
    sha3_chunks(&[b"WOTS-SK", sk_seed, &leaf_idx.to_le_bytes(), &[chain_idx]])
}

/// Calcula la hoja Merkle (hash comprimido de las 67 claves públicas WOTS+ de esa hoja).
fn compute_wots_leaf(sk_seed: &[u8; 32], pub_seed: &[u8; 32], leaf_idx: u32) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"WOTS-LEAF");
    h.update(pub_seed);
    h.update(&leaf_idx.to_le_bytes());
    for c in 0..L_TOTAL {
        let sk_i = derive_wots_sk(sk_seed, leaf_idx, c as u8);
        let pk_i = chain(&sk_i, 0, W - 1, leaf_idx, c as u8, pub_seed);
        h.update(&pk_i);
    }
    h.finalize().into()
}

/// Convierte un digest de 32 bytes en 64 dígitos base-16 + 3 dígitos de checksum.
fn message_to_base_w(msg_hash: &[u8; 32]) -> [u8; L_TOTAL] {
    let mut digits = [0u8; L_TOTAL];
    let mut csum: u32 = 0;
    for i in 0..32 {
        let hi = (msg_hash[i] >> 4) & 0x0F;
        let lo = msg_hash[i] & 0x0F;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (W as u32 - 1 - hi as u32) + (W as u32 - 1 - lo as u32);
    }
    // Checksum en 3 nibbles (big-endian)
    digits[64] = ((csum >> 8) & 0x0F) as u8;
    digits[65] = ((csum >> 4) & 0x0F) as u8;
    digits[66] = (csum & 0x0F) as u8;
    digits
}

fn merkle_parent(left: &[u8; 32], right: &[u8; 32], pub_seed: &[u8; 32]) -> [u8; 32] {
    sha3_chunks(&[b"MERKLE-NODE", pub_seed, left, right])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashSigPublicKey {
    pub root: [u8; 32],
    pub pub_seed: [u8; 32],
}

impl HashSigPublicKey {
    pub fn total_bytes(&self) -> usize {
        64
    }

    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.root);
        out[32..64].copy_from_slice(&self.pub_seed);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 64 {
            return None;
        }
        let mut root = [0u8; 32];
        let mut pub_seed = [0u8; 32];
        root.copy_from_slice(&bytes[0..32]);
        pub_seed.copy_from_slice(&bytes[32..64]);
        Some(Self { root, pub_seed })
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HashSigSecretKey {
    sk_seed: [u8; 32],
    #[zeroize(skip)]
    pub_seed: [u8; 32],
    #[zeroize(skip)]
    leaves: Vec<[u8; 32]>,
    next_leaf: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashSignature {
    pub leaf_idx: u32,
    pub wots_sig: Vec<[u8; 32]>, // 67 * 32 = 2144 bytes
    pub auth_path: Vec<[u8; 32]>, // 4 * 32 = 128 bytes
}

impl HashSignature {
    pub fn total_bytes(&self) -> usize {
        4 + self.wots_sig.len() * 32 + self.auth_path.len() * 32
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_bytes());
        out.extend_from_slice(&self.leaf_idx.to_le_bytes());
        for w in &self.wots_sig {
            out.extend_from_slice(w);
        }
        for a in &self.auth_path {
            out.extend_from_slice(a);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let expected = 4 + L_TOTAL * 32 + TREE_HEIGHT * 32;
        if bytes.len() != expected {
            return None;
        }
        let leaf_idx = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut wots_sig = Vec::with_capacity(L_TOTAL);
        let mut pos = 4;
        for _ in 0..L_TOTAL {
            let mut b = [0u8; 32];
            b.copy_from_slice(&bytes[pos..pos + 32]);
            wots_sig.push(b);
            pos += 32;
        }
        let mut auth_path = Vec::with_capacity(TREE_HEIGHT);
        for _ in 0..TREE_HEIGHT {
            let mut b = [0u8; 32];
            b.copy_from_slice(&bytes[pos..pos + 32]);
            auth_path.push(b);
            pos += 32;
        }
        Some(Self {
            leaf_idx,
            wots_sig,
            auth_path,
        })
    }
}

pub struct MerkleWotsSig;

impl MerkleWotsSig {
    pub fn set_next_leaf(sk: &mut HashSigSecretKey, leaf: u32) {
        sk.next_leaf = leaf % (NUM_LEAVES as u32);
    }

    pub fn keygen<R: RngCore>(rng: &mut R) -> (HashSigPublicKey, HashSigSecretKey) {
        let mut sk_seed = [0u8; 32];
        let mut pub_seed = [0u8; 32];
        rng.fill_bytes(&mut sk_seed);
        rng.fill_bytes(&mut pub_seed);

        let mut leaves = Vec::with_capacity(NUM_LEAVES);
        for i in 0..NUM_LEAVES {
            leaves.push(compute_wots_leaf(&sk_seed, &pub_seed, i as u32));
        }

        // Construir raíz del árbol Merkle
        let mut level = leaves.clone();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks_exact(2) {
                next.push(merkle_parent(&pair[0], &pair[1], &pub_seed));
            }
            level = next;
        }

        (
            HashSigPublicKey {
                root: level[0],
                pub_seed,
            },
            HashSigSecretKey {
                sk_seed,
                pub_seed,
                leaves,
                next_leaf: 0,
            },
        )
    }

    pub fn sign(sk: &mut HashSigSecretKey, message: &[u8]) -> HashSignature {
        let idx = sk.next_leaf % (NUM_LEAVES as u32);
        sk.next_leaf = sk.next_leaf.wrapping_add(1);

        let digest = sha3_chunks(&[b"MERKLE-WOTS-MSG", &sk.pub_seed, &idx.to_le_bytes(), message]);
        let digits = message_to_base_w(&digest);

        let mut wots_sig = Vec::with_capacity(L_TOTAL);
        for c in 0..L_TOTAL {
            let sk_i = derive_wots_sk(&sk.sk_seed, idx, c as u8);
            let sig_i = chain(&sk_i, 0, digits[c] as usize, idx, c as u8, &sk.pub_seed);
            wots_sig.push(sig_i);
        }

        // Ruta de autenticación Merkle
        let mut auth_path = Vec::with_capacity(TREE_HEIGHT);
        let mut level = sk.leaves.clone();
        let mut cur_idx = idx as usize;
        for _ in 0..TREE_HEIGHT {
            let sibling = cur_idx ^ 1;
            auth_path.push(level[sibling]);
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks_exact(2) {
                next.push(merkle_parent(&pair[0], &pair[1], &sk.pub_seed));
            }
            level = next;
            cur_idx >>= 1;
        }

        HashSignature {
            leaf_idx: idx,
            wots_sig,
            auth_path,
        }
    }

    pub fn verify(pk: &HashSigPublicKey, message: &[u8], sig: &HashSignature) -> bool {
        if sig.wots_sig.len() != L_TOTAL || sig.auth_path.len() != TREE_HEIGHT {
            return false;
        }
        let idx = sig.leaf_idx;
        let digest = sha3_chunks(&[b"MERKLE-WOTS-MSG", &pk.pub_seed, &idx.to_le_bytes(), message]);
        let digits = message_to_base_w(&digest);

        // Completar cada cadena WOTS+ desde digits[c] hasta W - 1
        let mut h = Sha3_256::new();
        h.update(b"WOTS-LEAF");
        h.update(&pk.pub_seed);
        h.update(&idx.to_le_bytes());
        for c in 0..L_TOTAL {
            let rem = (W - 1) - (digits[c] as usize);
            let pk_i = chain(&sig.wots_sig[c], digits[c] as usize, rem, idx, c as u8, &pk.pub_seed);
            h.update(&pk_i);
        }
        let mut node: [u8; 32] = h.finalize().into();

        // Subir por el árbol Merkle hasta la raíz
        let mut cur_idx = idx as usize;
        for sibling in &sig.auth_path {
            if cur_idx & 1 == 0 {
                node = merkle_parent(&node, sibling, &pk.pub_seed);
            } else {
                node = merkle_parent(sibling, &node, &pk.pub_seed);
            }
            cur_idx >>= 1;
        }

        node == pk.root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_merkle_wots_sign_verify_and_tamper() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x9075_2026);
        let (pk, mut sk) = MerkleWotsSig::keygen(&mut rng);
        let msg = b"Clave publica hibrida MLWE + QC-MDPC";

        let sig = MerkleWotsSig::sign(&mut sk, msg);
        assert!(MerkleWotsSig::verify(&pk, msg, &sig));

        // Alterar el mensaje debe invalidar la firma
        assert!(!MerkleWotsSig::verify(&pk, b"Clave publica manipulada!", &sig));
    }
}
