use pqc_hybrid_proto::combiner::{TripleCsidhKem, TripleX25519Kem};
use pqc_hybrid_proto::crypto_agility::UnstructuredHybridKem;
use pqc_hybrid_proto::kem_code::QcMdpcKem;
use pqc_hybrid_proto::kem_csidh::CsidhKem;
use pqc_hybrid_proto::kem_mlwe::MlweKem;
use pqc_hybrid_proto::kem_plain_lwe::PlainLweKem;
use pqc_hybrid_proto::kem_x25519::X25519Kem;
use pqc_hybrid_proto::sig_hash::MerkleWotsSig;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::time::Instant;

fn stats_ms(samples: &[f64]) -> (f64, f64) {
    let n = samples.len() as f64;
    let mean = samples.iter().sum::<f64>() / n;
    let var = samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0).max(1.0);
    (mean, var.sqrt())
}

fn fmt(mean_ms: f64, sd_ms: f64) -> String {
    if mean_ms < 1.0 {
        format!("{:.1} ± {:.1} us", mean_ms * 1000.0, sd_ms * 1000.0)
    } else {
        format!("{:.2} ± {:.2} ms", mean_ms, sd_ms)
    }
}

fn bench<F: FnMut()>(n: usize, mut f: F) -> String {
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        f();
        v.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let (m, s) = stats_ms(&v);
    fmt(m, s)
}

fn main() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x2026_1208);
    let n = 20;

    // X25519
    let (pk_x, sk_x) = X25519Kem::keygen(&mut rng);
    let (ct_x, _) = X25519Kem::encaps(&pk_x, &mut rng);
    println!("X25519 | KG: {} | Enc: {} | Dec: {}",
        bench(n, || { let _ = X25519Kem::keygen(&mut rng); }),
        bench(n, || { let _ = X25519Kem::encaps(&pk_x, &mut rng); }),
        bench(n, || { let _ = X25519Kem::decaps(&sk_x, &ct_x); }),
    );

    // ML-LWE
    let (pk_m, sk_m) = MlweKem::keygen(&mut rng);
    let (ct_m, _) = MlweKem::encaps(&pk_m, &mut rng);
    println!("ML-LWE | KG: {} | Enc: {} | Dec: {}",
        bench(n, || { let _ = MlweKem::keygen(&mut rng); }),
        bench(n, || { let _ = MlweKem::encaps(&pk_m, &mut rng); }),
        bench(n, || { let _ = MlweKem::decaps(&sk_m, &ct_m); }),
    );

    // Plain-LWE (Frodo-640 CDT sigma=2.8)
    let (pk_p, sk_p) = PlainLweKem::keygen(&mut rng);
    let (ct_p, _) = PlainLweKem::encaps(&pk_p, &mut rng);
    println!("Plain-LWE | KG: {} | Enc: {} | Dec: {}",
        bench(n, || { let _ = PlainLweKem::keygen(&mut rng); }),
        bench(n, || { let _ = PlainLweKem::encaps(&pk_p, &mut rng); }),
        bench(n, || { let _ = PlainLweKem::decaps(&sk_p, &ct_p); }),
    );

    // QC-MDPC
    let (pk_c, sk_c) = QcMdpcKem::keygen(&mut rng);
    let (ct_c, _) = QcMdpcKem::encaps(&pk_c, &mut rng);
    println!("QC-MDPC | KG: {} | Enc: {} | Dec: {}",
        bench(n, || { let _ = QcMdpcKem::keygen(&mut rng); }),
        bench(n, || { let _ = QcMdpcKem::encaps(&pk_c, &mut rng); }),
        bench(n, || { let _ = QcMdpcKem::decaps(&sk_c, &ct_c); }),
    );

    // Merkle-WOTS+
    let (pk_s, mut sk_s) = MerkleWotsSig::keygen(&mut rng);
    let sig = MerkleWotsSig::sign(&mut sk_s, b"bench");
    println!("Merkle-WOTS+ | KG: {} | Sign: {} | Ver: {}",
        bench(5, || { let _ = MerkleWotsSig::keygen(&mut rng); }),
        bench(n, || { let _ = MerkleWotsSig::sign(&mut sk_s, b"bench"); }),
        bench(n, || { assert!(MerkleWotsSig::verify(&pk_s, b"bench", &sig)); }),
    );

    // Suite 0x01
    let (pk1, sk1) = TripleX25519Kem::keygen(&mut rng);
    let (ct1, _) = TripleX25519Kem::encaps(&pk1, &mut rng);
    println!("Suite 0x01 | KG: {} | Enc: {} | Dec: {}",
        bench(n, || { let _ = TripleX25519Kem::keygen(&mut rng); }),
        bench(n, || { let _ = TripleX25519Kem::encaps(&pk1, &mut rng); }),
        bench(n, || { let _ = TripleX25519Kem::decaps(&sk1, &ct1); }),
    );

    // Suite 0x02
    let (pk2, sk2) = UnstructuredHybridKem::keygen(&mut rng);
    let (ct2, _) = UnstructuredHybridKem::encaps(&pk2, &mut rng);
    println!("Suite 0x02 | KG: {} | Enc: {} | Dec: {}",
        bench(n, || { let _ = UnstructuredHybridKem::keygen(&mut rng); }),
        bench(n, || { let _ = UnstructuredHybridKem::encaps(&pk2, &mut rng); }),
        bench(n, || { let _ = UnstructuredHybridKem::decaps(&sk2, &ct2); }),
    );

    // CSIDH-512 & Suite 0x03 (N=5)
    let (pk_i, sk_i) = CsidhKem::keygen(&mut rng);
    let (ct_i, _) = CsidhKem::encaps(&pk_i, &mut rng);
    println!("CSIDH-512 | KG: {} | Enc: {} | Dec: {}",
        bench(5, || { let _ = CsidhKem::keygen(&mut rng); }),
        bench(5, || { let _ = CsidhKem::encaps(&pk_i, &mut rng); }),
        bench(5, || { let _ = CsidhKem::decaps(&sk_i, &ct_i, &mut rng); }),
    );
    let (pk3, sk3) = TripleCsidhKem::keygen(&mut rng);
    let (ct3, _) = TripleCsidhKem::encaps(&pk3, &mut rng);
    println!("Suite 0x03 | KG: {} | Enc: {} | Dec: {}",
        bench(5, || { let _ = TripleCsidhKem::keygen(&mut rng); }),
        bench(5, || { let _ = TripleCsidhKem::encaps(&pk3, &mut rng); }),
        bench(5, || { let _ = TripleCsidhKem::decaps(&sk3, &ct3, &mut rng); }),
    );
}
