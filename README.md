# Opium-KEM

**An Exploratory, Crypto-Agile Hybrid Post-Quantum Key Encapsulation and Payload-Reduction Architecture in Rust**

> *A humble engineering study and open invitation to evaluate the practical viability of multi-family, crypto-agile Post-Quantum Cryptography.*

- **Author:** Daniel Carballa Peón
- **License:** Creative Commons Attribution 4.0 International ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/))
- **Zenodo DOI:** `10.5281/zenodo.25006200` (https://doi.org/10.5281/zenodo.25006200)
- **Papers:**
  - English: [`paper/opium_pqc_paper.pdf`](paper/opium_pqc_paper.pdf)
  - Español: [`paper/opium_pqc_paper_es.pdf`](paper/opium_pqc_paper_es.pdf)

---

## Overview

`Opium-KEM` makes no claim of inventing a new mathematical hardness assumption, nor is it a certified production library. Instead, it provides a clean, self-contained, auditable Rust reference implementation that combines established, independent cryptographic families under an **IND-CCA2 hybrid KEM combiner** with uniform **`suite_id` crypto-agility**:

| Suite ID | Components | Public Key | Ciphertext | Encaps (i5-1135G7) | Decaps (i5-1135G7) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`0x01`** | `X25519` + `Module-LWE (ML-KEM-512)` + `QC-MDPC (BIKE-L1)` | 2,373 B | 2,373 B | 425.6 ± 18.8 µs | 1.40 ± 0.07 ms |
| **`0x02`** | `X25519` + `Plain-LWE (FrodoKEM-640 CDT, σ=2.8)` + `QC-MDPC (BIKE-L1)` | 11,189 B | 11,325 B | 2.80 ± 0.16 ms | 3.75 ± 0.31 ms |
| **`0x03`** | `Module-LWE` + `QC-MDPC` + `CSIDH-512` | 2,405 B | 2,405 B | 469.12 ± 43.52 ms | 215.62 ± 14.37 ms |

### Key Components
- **`src/attacks/heisenberg.rs`** — Empirical $O(\log p)$ classical break of a naive non-abelian $H_3(\mathbb{Z}_p)$ proposal (`862.5 µs` over $p = 2^{127}-1$).
- **`src/kem_mlwe.rs`** — Structured Module-LWE (`ML-KEM-512` parameters) with Fujisaki–Okamoto implicit rejection.
- **`src/kem_plain_lwe.rs`** — Unstructured Plain-LWE (`FrodoKEM-640` parameters, official constant-time CDT discrete Gaussian sampler $\sigma = 2.8$, zero cyclotomic ring structure).
- **`src/kem_code.rs`** — Binary `QC-MDPC` (`BIKE-L1`) with fixed 5-iteration parallel BGF decoder.
- **`src/kem_csidh.rs`** — Optional `CSIDH-512` isogeny KEM.
- **`src/kem_x25519.rs`** — Classical `X25519` fallback with constant-time low-order point rejection.
- **`src/sig_hash.rs`** — Stateful `Merkle-WOTS+` signatures using only `SHA3-256`.
- **`src/combiner.rs` & `src/crypto_agility.rs`** — IND-CCA2 hybrid combiners with uniform `OPIUM-AGILE-KEM-V1 || suite_id || ss_inner || pk_hash` binding.
- **`src/ratchet.rs`** — Post-Quantum Symmetric Ratchet amortizing hybrid handshakes down to `41 B` per message (`-98.3%` in Suite `0x01`, `-99.6%` in Suite `0x02`) with `zeroize` Forward Secrecy.
- **`tests/security_audit.rs`** — Automated Red-Team audit suite (malleability bit-flips, IND-CPA Hamming distance, Shannon entropy, X25519 low-order points, DFR stress test, timing side-channel ratio).

---

## Reproducing Tests and Benchmarks

```bash
# Run all 21 unit and Red-Team security audit tests
cargo test --release

# Run statistical benchmarks (mean ± std-dev)
cargo run --release --example bench_stats
```

---

## Citation & License

Copyright © 2026 **Daniel Carballa Peón**. This work is licensed under **Creative Commons Attribution 4.0 International (CC BY 4.0)**. You are free to share, study, and adapt this material with attribution:

```bibtex
@misc{carballa2026opiumkem,
  author       = {Carballa Pe{\'o}n, Daniel},
  title        = {Opium-KEM: An Exploratory, Crypto-Agile Hybrid Post-Quantum Key Encapsulation and Payload-Reduction Architecture},
  year         = {2026},
  month        = dec,
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.25006200},
  url          = {https://doi.org/10.5281/zenodo.25006200}
}
```
