use pqc_hybrid_proto::attacks::heisenberg::{
    break_heisenberg_dlog, HeisenbergElem, HEISENBERG_PRIME,
};
use pqc_hybrid_proto::combiner::{AuthHybridKem, HybridKem, TripleCsidhKem, TripleX25519Kem};
use pqc_hybrid_proto::crypto_agility::UnstructuredHybridKem;
use pqc_hybrid_proto::kem_code::QcMdpcKem;
use pqc_hybrid_proto::kem_csidh::CsidhKem;
use pqc_hybrid_proto::kem_mlwe::MlweKem;
use pqc_hybrid_proto::kem_plain_lwe::PlainLweKem;
use pqc_hybrid_proto::kem_x25519::X25519Kem;
use pqc_hybrid_proto::sig_hash::MerkleWotsSig;
use rand::rngs::OsRng;
use std::time::{Duration, Instant};

fn fmt_dur(d: Duration) -> String {
    let us = d.as_secs_f64() * 1_000_000.0;
    if us >= 1000.0 {
        format!("{:.2} ms", us / 1000.0)
    } else {
        format!("{:.1} µs", us)
    }
}

fn main() {
    let mut rng = OsRng;

    println!("================================================================================");
    println!("  COMPARATIVA DE ARQUITECTURAS POST-CUANTICAS EN RUST (Release)");
    println!("================================================================================\n");

    // 0. Refutación Heisenberg
    let p = HEISENBERG_PRIME;
    let g = HeisenbergElem::new(0x1234_5678_9ABC_DEF1, 0xFEDC_BA98_7654_3210, 42, p);
    let secret_k: u128 = 0x4F9A_2C1E_8877_6655_4433_2211_AABB_CCDD & ((1u128 << 126) - 1);
    let h = g.pow(secret_k, p);
    let t0 = Instant::now();
    let rec = break_heisenberg_dlog(g, h, p).unwrap();
    assert_eq!(rec, secret_k);
    println!(
        "[Control] Ataque clasico a Heisenberg H_3(Z_p) (Ideario.txt): ROTO en {}\n",
        fmt_dur(t0.elapsed())
    );

    println!("--- 1. COMPONENTES INDIVIDUALES ---");
    println!(
        "{:<26} | {:>9} | {:>9} | {:>10} | {:>10} | {:>10}",
        "Primitiva", "PK / Pub", "CT / Sig", "KeyGen", "Enc/Sign", "Dec/Ver"
    );
    println!("{}", "-".repeat(86));

    // X25519
    let t0 = Instant::now();
    let (pk_x, sk_x) = X25519Kem::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (ct_x, ss_x1) = X25519Kem::encaps(&pk_x, &mut rng);
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let ss_x2 = X25519Kem::decaps(&sk_x, &ct_x);
    let d_dec = t0.elapsed();
    assert_eq!(ss_x1, ss_x2);
    println!(
        "{:<26} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "X25519 (Clasico ECC)",
        pk_x.bytes.len(),
        ct_x.bytes.len(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );

    // Module-LWE
    let t0 = Instant::now();
    let (pk_a, sk_a) = MlweKem::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (ct_a, ss_a1) = MlweKem::encaps(&pk_a, &mut rng);
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let ss_a2 = MlweKem::decaps(&sk_a, &ct_a);
    let d_dec = t0.elapsed();
    assert_eq!(ss_a1, ss_a2);
    println!(
        "{:<26} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "Module-LWE (ML-KEM-512)",
        pk_a.bytes.len(),
        ct_a.bytes.len(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );

    // Plain-LWE (Frodo-640, retículo NO estructurado)
    let t0 = Instant::now();
    let (pk_p, sk_p) = PlainLweKem::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (ct_p, ss_p1) = PlainLweKem::encaps(&pk_p, &mut rng);
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let ss_p2 = PlainLweKem::decaps(&sk_p, &ct_p);
    let d_dec = t0.elapsed();
    assert_eq!(ss_p1, ss_p2);
    println!(
        "{:<26} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "Plain-LWE (Frodo-640)",
        pk_p.bytes.len(),
        ct_p.bytes.len(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );

    // QC-MDPC
    let t0 = Instant::now();
    let (pk_b, sk_b) = QcMdpcKem::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (ct_b, ss_b1) = QcMdpcKem::encaps(&pk_b, &mut rng);
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let ss_b2 = QcMdpcKem::decaps(&sk_b, &ct_b);
    let d_dec = t0.elapsed();
    assert_eq!(ss_b1, ss_b2);
    println!(
        "{:<26} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "QC-MDPC (BIKE Nivel 1)",
        pk_b.bytes.len(),
        ct_b.c0.len() + ct_b.c1.len(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );

    // CSIDH-512
    let t0 = Instant::now();
    let (pk_c, sk_c) = CsidhKem::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (ct_c, ss_c1) = CsidhKem::encaps(&pk_c, &mut rng);
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let ss_c2 = CsidhKem::decaps(&sk_c, &ct_c, &mut rng);
    let d_dec = t0.elapsed();
    assert_eq!(ss_c1, ss_c2);
    println!(
        "{:<26} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "CSIDH-512 (Isogenias)",
        pk_c.bytes.len(),
        ct_c.bytes.len(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );

    // Firma Hash Merkle-WOTS+
    let sample_msg = b"Clave publica hibrida MLWE + QC-MDPC";
    let t0 = Instant::now();
    let (spk, mut ssk) = MerkleWotsSig::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let sig = MerkleWotsSig::sign(&mut ssk, sample_msg);
    let d_sign = t0.elapsed();
    let t0 = Instant::now();
    assert!(MerkleWotsSig::verify(&spk, sample_msg, &sig));
    let d_ver = t0.elapsed();
    println!(
        "{:<26} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "Merkle-WOTS+ (Firma Hash)",
        spk.total_bytes(),
        sig.total_bytes(),
        fmt_dur(d_kg),
        fmt_dur(d_sign),
        fmt_dur(d_ver)
    );

    println!("\n--- 2. ARQUITECTURAS COMBINADAS (DEFENSA EN PROFUNDIDAD) ---");
    println!(
        "{:<34} | {:>9} | {:>9} | {:>10} | {:>10} | {:>10}",
        "Arquitectura", "PK+Cert", "CT", "KeyGen", "Encaps", "Decaps"
    );
    println!("{}", "-".repeat(94));

    // Base: Doble PQC
    let t0 = Instant::now();
    let (hpk, hsk) = HybridKem::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (hct, hss1) = HybridKem::encaps(&hpk, &mut rng);
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let hss2 = HybridKem::decaps(&hsk, &hct);
    let d_dec = t0.elapsed();
    assert_eq!(hss1, hss2);
    println!(
        "{:<34} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "Base: MLWE + QC-MDPC",
        hpk.total_bytes(),
        hct.total_bytes(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );

    // Opción A: Triple con X25519
    let t0 = Instant::now();
    let (pk3a, sk3a) = TripleX25519Kem::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (ct3a, ss3a1) = TripleX25519Kem::encaps(&pk3a, &mut rng);
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let ss3a2 = TripleX25519Kem::decaps(&sk3a, &ct3a);
    let d_dec = t0.elapsed();
    assert_eq!(ss3a1, ss3a2);
    println!(
        "{:<34} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "Opc A: X25519 + MLWE + QC-MDPC",
        pk3a.total_bytes(),
        ct3a.total_bytes(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );

    // Suite 0x02: Triple sin retículo estructurado (X25519 + Plain-LWE + QC-MDPC)
    let t0 = Instant::now();
    let (pk_u, sk_u) = UnstructuredHybridKem::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (ct_u, ss_u1) = UnstructuredHybridKem::encaps(&pk_u, &mut rng);
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let ss_u2 = UnstructuredHybridKem::decaps(&sk_u, &ct_u);
    let d_dec = t0.elapsed();
    assert_eq!(ss_u1, ss_u2);
    println!(
        "{:<34} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "Suite 02: X25519+PlainLWE+QCMDPC",
        pk_u.total_bytes(),
        ct_u.total_bytes(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );

    // Opción B: Triple 100% PQC con CSIDH-512
    let t0 = Instant::now();
    let (pk3b, sk3b) = TripleCsidhKem::keygen(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (ct3b, ss3b1) = TripleCsidhKem::encaps(&pk3b, &mut rng);
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let ss3b2 = TripleCsidhKem::decaps(&sk3b, &ct3b, &mut rng);
    let d_dec = t0.elapsed();
    assert_eq!(ss3b1, ss3b2);
    println!(
        "{:<34} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "Opc B: MLWE + QC-MDPC + CSIDH-512",
        pk3b.total_bytes(),
        ct3b.total_bytes(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );

    // Opción C: Doble PQC + Firma Hash Merkle-WOTS+
    let t0 = Instant::now();
    let (bundle, ask, _ssig) = AuthHybridKem::keygen_signed(&mut rng);
    let d_kg = t0.elapsed();
    let t0 = Instant::now();
    let (act, ass1) = AuthHybridKem::verify_and_encaps(&bundle, &mut rng).unwrap();
    let d_enc = t0.elapsed();
    let t0 = Instant::now();
    let ass2 = HybridKem::decaps(&ask, &act);
    let d_dec = t0.elapsed();
    assert_eq!(ass1, ass2);
    println!(
        "{:<34} | {:>7} B | {:>7} B | {:>10} | {:>10} | {:>10}",
        "Opc C: MLWE + QC-MDPC + HashSig",
        bundle.total_pk_and_sig_bytes(),
        act.total_bytes(),
        fmt_dur(d_kg),
        fmt_dur(d_enc),
        fmt_dur(d_dec)
    );
}
