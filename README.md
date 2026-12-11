# Post-Quantum vs Classical Cryptography: Benchmark and V2X Intersection Case Study

[![tests](https://github.com/wikipycoder/pqc-vs-classical-benchmark/actions/workflows/tests.yml/badge.svg)](https://github.com/wikipycoder/pqc-vs-classical-benchmark/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20FIPS%20204-informational)
![License](https://img.shields.io/badge/license-MIT-green)

A reproducible benchmark of the NIST post-quantum standards **ML-KEM**
(FIPS 203) and **ML-DSA** (FIPS 204) against the classical algorithms they
replace (RSA, ECDH, X25519, ECDSA, Ed25519), with a case study on what the
switch means for signed vehicle-to-everything (V2X) safety messages at a
cooperative intersection.

> **Main result.** Post-quantum algorithms are fast enough for connected
> vehicles: on the test laptop every operation stays under 1.5 ms even in the
> slowest 1% of runs.
> But they are **12 to 38 times larger**, so a V2X radio channel that carries
> today's ECDSA-signed traffic at 54% load would need **417%** of its capacity
> with ML-DSA-44 at an intersection with 100 vehicles. The bottleneck is
> bandwidth, not computation.

![Post-quantum cost at a glance](results/figures/summary.png)

## Contents

1. [Motivation](#1-motivation)
2. [Research questions](#2-research-questions)
3. [Method](#3-method)
4. [Results](#4-results)
5. [V2X intersection case study](#5-v2x-intersection-case-study)
6. [Discussion](#6-discussion)
7. [Reproducing the results](#7-reproducing-the-results)
8. [Limitations and future work](#8-limitations-and-future-work)
9. [References](#9-references)

## 1. Motivation

A large enough quantum computer running Shor's algorithm would break RSA and
elliptic-curve cryptography, which today protect almost all key exchange and
digital signatures. Encrypted data recorded now can be decrypted later
("harvest now, decrypt later"), and vehicles sold today will still be in use
when that becomes possible. In 2024 NIST published the first post-quantum
standards, ML-KEM and ML-DSA, and migration has started.

Connected vehicles are a hard case for this migration. They broadcast signed
safety messages (BSM in the US, CAM in Europe) about ten times per second, over
a shared radio channel with limited capacity, under latency limits of about
100 ms. At an intersection managed cooperatively, dozens of vehicles and a
roadside unit must sign and verify each other's messages continuously. This
project measures what post-quantum security costs in that setting.

## 2. Research questions

| | Question | Short answer |
|---|---|---|
| **RQ1** | How fast are ML-KEM and ML-DSA compared with the classical algorithms they replace? | Comparable. ML-KEM-768 encapsulation is faster than X25519; ML-DSA-44 verification is faster than ECDSA P-256 on the test laptop. Signing is about 5x slower than ECDSA but still under 0.2 ms. |
| **RQ2** | How much larger are their keys, ciphertexts and signatures? | 36x more bytes per key exchange (ML-KEM-768 vs X25519) and 38x larger signatures (ML-DSA-44 vs ECDSA). |
| **RQ3** | What happens to V2X safety messaging at an intersection if ECDSA is replaced by ML-DSA? | Computation stays within budget, but messages no longer fit one packet and the radio channel is close to saturation with only 20 vehicles. |

## 3. Method

**Same engine for all algorithms.** Every algorithm runs through the Python
[`cryptography`](https://cryptography.io) library on OpenSSL, so differences
come from the algorithms, not from different implementations or languages.

**Algorithms (13 in total).**

| Role | Post-quantum | Classical |
|---|---|---|
| Key establishment | ML-KEM-768, ML-KEM-1024 | X25519, ECDH P-256, RSA-2048/3072 (OAEP) |
| Digital signatures | ML-DSA-44, ML-DSA-65, ML-DSA-87 | ECDSA P-256, Ed25519, RSA-2048/3072 (PSS) |

Diffie-Hellman schemes are run as a KEM (fresh ephemeral key against a static
public key) and RSA as RSA-OAEP key transport, so all key-establishment
algorithms do the same job: keygen, encapsulate, decapsulate. Signatures are
made over a 300-byte message, the typical size of a V2X safety payload.

**Timing.** Each operation is warmed up, then timed call by call with a
nanosecond clock for up to 1,000 calls or 5 seconds (RSA key generation reaches
the time limit first, with 26 to 112 samples). The tables report the
**median** and the **99th percentile (p99)**. The p99 matters for real-time
systems: a deadline is missed by the slow tail, not by the average.

**Sizes.** Reported in the most compact standard encoding, as they would travel
in a bandwidth-limited protocol: raw r||s for ECDSA, compressed points for
P-256 (as in IEEE 1609.2 and ETSI TS 103 097), and the modulus for RSA.

**Correctness checks** (`tests/`, also run automatically on GitHub for Linux
and Windows, Python 3.11 to 3.13): every algorithm must round-trip, every
signature must fail on a tampered message, and ML-KEM and ML-DSA sizes must
match FIPS 203 and FIPS 204 exactly.

**Test machine** (`results/system_info.json`): Intel x86-64 laptop, 8 logical
cores, Windows 10, Python 3.11.3, `cryptography` 51.0.1, OpenSSL 4.1.1.

## 4. Results

### 4.1 Size

![Sizes](results/figures/sizes.png)

### 4.2 Key establishment

| Algorithm | Quantum-safe | NIST level | Public key | Ciphertext | keygen | encaps | decaps |
|---|:---:|:---:|---:|---:|---:|---:|---:|
| ML-KEM-768 | ✅ | 3 | 1,184 B | 1,088 B | 237.6 µs <sub>p99 483.5 µs</sub> | 51.1 µs <sub>p99 125.2 µs</sub> | 75.8 µs <sub>p99 171.2 µs</sub> |
| ML-KEM-1024 | ✅ | 5 | 1,568 B | 1,568 B | 331.2 µs <sub>p99 600.8 µs</sub> | 70.2 µs <sub>p99 156.9 µs</sub> | 100.9 µs <sub>p99 215.0 µs</sub> |
| X25519 | ❌ | classical | 32 B | 32 B | 47.7 µs <sub>p99 124.3 µs</sub> | 80.5 µs <sub>p99 161.3 µs</sub> | 37.3 µs <sub>p99 78.3 µs</sub> |
| ECDH P-256 | ❌ | classical | 33 B | 33 B | 26.7 µs <sub>p99 61.2 µs</sub> | 86.2 µs <sub>p99 203.0 µs</sub> | 90.5 µs <sub>p99 195.4 µs</sub> |
| RSA-2048 (OAEP) | ❌ | classical | 256 B | 256 B | 45.7 ms <sub>p99 120.3 ms</sub> | 32.9 µs <sub>p99 83.6 µs</sub> | 568.5 µs <sub>p99 1.2 ms</sub> |
| RSA-3072 (OAEP) | ❌ | classical | 384 B | 384 B | 154.0 ms <sub>p99 405.1 ms</sub> | 50.4 µs <sub>p99 113.1 µs</sub> | 1.6 ms <sub>p99 2.5 ms</sub> |

![Key exchange timing](results/figures/timing_kem.png)

### 4.3 Digital signatures

| Algorithm | Quantum-safe | NIST level | Public key | Signature | keygen | sign | verify |
|---|:---:|:---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | ✅ | 2 | 1,312 B | 2,420 B | 99.4 µs <sub>p99 202.9 µs</sub> | 176.7 µs <sub>p99 783.5 µs</sub> | 65.8 µs <sub>p99 139.3 µs</sub> |
| ML-DSA-65 | ✅ | 3 | 1,952 B | 3,309 B | 175.9 µs <sub>p99 377.9 µs</sub> | 300.2 µs <sub>p99 1.2 ms</sub> | 108.6 µs <sub>p99 228.4 µs</sub> |
| ML-DSA-87 | ✅ | 5 | 2,592 B | 4,627 B | 239.7 µs <sub>p99 457.6 µs</sub> | 390.7 µs <sub>p99 1.4 ms</sub> | 186.0 µs <sub>p99 376.2 µs</sub> |
| ECDSA P-256 | ❌ | classical | 33 B | 64 B | 26.3 µs <sub>p99 77.0 µs</sub> | 36.8 µs <sub>p99 90.8 µs</sub> | 74.1 µs <sub>p99 146.4 µs</sub> |
| Ed25519 | ❌ | classical | 32 B | 64 B | 45.4 µs <sub>p99 111.5 µs</sub> | 42.7 µs <sub>p99 97.3 µs</sub> | 116.7 µs <sub>p99 239.1 µs</sub> |
| RSA-2048 (PSS) | ❌ | classical | 256 B | 256 B | 37.9 ms <sub>p99 109.8 ms</sub> | 542.4 µs <sub>p99 1.1 ms</sub> | 33.8 µs <sub>p99 78.7 µs</sub> |
| RSA-3072 (PSS) | ❌ | classical | 384 B | 384 B | 205.2 ms <sub>p99 541.5 ms</sub> | 1.8 ms <sub>p99 5.5 ms</sub> | 50.3 µs <sub>p99 124.8 µs</sub> |

![Signature timing](results/figures/timing_signatures.png)

**Signing tail.** ML-DSA signing has a longer tail than classical signing: its
p99 is 4.4x its median for ML-DSA-44, against 2.5x for ECDSA P-256. This comes
from the algorithm's design, which retries internally until it produces a
valid signature (rejection sampling). A real-time protocol must budget for the
tail, not the median.

### 4.4 Cross-machine check

The benchmark was also run on a 2-core Linux cloud machine (Python 3.13,
`cryptography` 50.0.1, OpenSSL 4.0.2); full data is in
[`results/reference-linux/`](results/reference-linux/).

| Ratio of median times | Windows laptop | Linux cloud VM |
|---|---:|---:|
| ML-KEM-768 encaps ÷ X25519 encaps | 0.63x | 0.31x |
| ML-KEM-768 decaps ÷ X25519 decaps | 2.03x | 0.92x |
| ML-DSA-44 verify ÷ ECDSA P-256 verify | 0.89x | 1.40x |
| ML-DSA-44 sign ÷ ECDSA P-256 sign | 4.80x | 15.79x |

Speed ratios depend on the CPU and the OpenSSL build, so the exact factors
should not be over-read. Three conclusions hold on both machines: ML-KEM is at
least as fast as elliptic-curve key exchange for encapsulation, ML-DSA
verification is within 1.5x of ECDSA, and every post-quantum operation stays
under 3 ms at p99. Sizes are fixed by the standards and identical everywhere.

## 5. V2X intersection case study

What happens if the ECDSA signature on every V2X safety message is replaced
by ML-DSA?

![Signed V2X message size](results/figures/v2x_message_size.png)

| Algorithm | Message + cert digest | Message + full certificate | Fits one 1,500 B packet | Security share of avg. message |
|---|---:|---:|:---:|---:|
| ECDSA P-256 | 392 B | 531 B | ✅ | 26% |
| Ed25519 | 392 B | 530 B | ✅ | 26% |
| ML-DSA-44 | 2,748 B | 6,522 B | ❌ | 90% |
| ML-DSA-65 | 3,637 B | 8,940 B | ❌ | 93% |
| ML-DSA-87 | 4,955 B | 12,216 B | ❌ | 95% |

![Channel load](results/figures/v2x_channel_load.png)

| Algorithm | Channel load, 20 vehicles | Channel load, 100 vehicles | Verify CPU at 100 vehicles | Sign + verify, p99 |
|---|---:|---:|---:|---:|
| ECDSA P-256 | 11% | 54% | 7.3% of one core | 0.24 ms |
| Ed25519 | 11% | 54% | 11.6% of one core | 0.34 ms |
| ML-DSA-44 | **83%** | **417%** | 6.5% of one core | 0.92 ms |
| ML-DSA-65 | **111%** | **556%** | 10.8% of one core | 1.46 ms |
| ML-DSA-87 | **152%** | **758%** | 18.4% of one core | 1.82 ms |

The computational cost is small: at 100 vehicles, verifying every received
ML-DSA-44 message uses 6.5% of one laptop core, and signing plus verifying one
message takes under 1 ms of a 100 ms budget. The channel is the problem.
ML-DSA-44 nearly fills the channel with only 20 vehicles and needs over four
times its capacity at 100.

**Model and assumptions.** This is a first-order analytical model, not a
network simulation. Each vehicle sends a 300 B payload at 10 Hz with a 20 B
security header and its signature. Nine messages in ten identify the signer by
an 8 B certificate digest and one carries the full certificate (subject public
key, CA signature, 50 B metadata, CA using the same algorithm). The channel is
802.11p/DSRC at its 6 Mbps default data rate. Load ignores MAC/PHY overhead,
retransmissions and congestion control, so real load would be higher, which
makes the conclusion conservative. Every value is set in `ASSUMPTIONS` in
[`src/v2x_analysis.py`](src/v2x_analysis.py) and recorded in the CSV headers.

## 6. Discussion

The results point to one design requirement: **post-quantum V2X security must
be bandwidth-aware and latency-aware.** Signing every message with full
ML-DSA and attaching certificates as today will not fit the channel.
Promising directions include:

- **Hybrid and selective protection:** full post-quantum signatures for
  safety-critical decisions (for example, intersection slot grants) and lighter
  protection for routine status messages.
- **Amortisation:** one post-quantum signature authenticating a batch or chain
  of messages, with cheap symmetric authentication in between.
- **Certificate handling:** caching, compression, and sending certificates
  only to new neighbours.
- **Smaller schemes:** evaluating FN-DSA (Falcon), whose signatures are much
  smaller than ML-DSA's, when standardised implementations become available.

These questions are the subject of the author's planned PhD research on a
latency-aware post-quantum security protocol for cooperative intersection
management. This repository provides the measured baseline for that work.

## 7. Reproducing the results

Requires Python 3.10+ and `cryptography` 48 or newer (earlier versions do not
provide ML-KEM and ML-DSA).

```bash
git clone https://github.com/wikipycoder/pqc-vs-classical-benchmark.git
cd pqc-vs-classical-benchmark
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m pytest -q tests          # 13 checks: round-trip, tamper, FIPS sizes
python run_all.py                  # full run, about 1 minute
python run_all.py --quick          # smoke run, about 15 seconds
```

Outputs go to `results/` (CSV and JSON) and `results/figures/` (PNG). To test
other scenarios, edit `ASSUMPTIONS` in `src/v2x_analysis.py` and run
`python src/v2x_analysis.py && python src/plots.py`.

```
pqc-vs-classical-benchmark/
├── run_all.py                benchmark -> V2X analysis -> figures
├── src/
│   ├── algorithms.py         uniform wrappers for all 13 algorithms
│   ├── benchmark.py          timing (median, mean, p95, p99) and sizes
│   ├── v2x_analysis.py       signed-message size and intersection load model
│   └── plots.py              figures
├── tests/
│   └── test_correctness.py   round-trip, tamper and FIPS 203/204 size checks
├── results/                  Windows laptop results (CSV, JSON, figures)
│   └── reference-linux/      cross-check run on a Linux cloud VM
├── .github/workflows/        automatic tests on Linux and Windows
├── CITATION.cff
├── requirements.txt
└── LICENSE
```

## 8. Limitations and future work

- **Hardware.** Timings come from general-purpose CPUs. Vehicle on-board units
  and roadside units often use slower embedded processors or hardware security
  modules; benchmarking on an ARM board is the next step.
- **Analytical V2X model.** Packet loss, collisions and congestion control
  need a network simulator such as ns-3 or Veins (OMNeT++ with SUMO).
- **Algorithm coverage.** ML-KEM-512 and FN-DSA (Falcon) are not available in
  the OpenSSL build used; hybrid schemes (for example X25519 + ML-KEM) are not
  yet included.
- **Python overhead.** Each call carries a small, roughly constant Python
  overhead that affects all algorithms alike and does not change the
  comparison.

## 9. References

1. NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024.
2. NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard*, 2024.
3. IEEE, *Std 1609.2: Security Services for Applications and Management Messages* (WAVE).
4. ETSI, *TS 103 097: Intelligent Transport Systems; Security header and certificate formats*.
5. P. W. Shor, "Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer," *SIAM Journal on Computing*, 26(5), 1997.

## Author

**Abdul Waqar**, MS Cybersecurity, Department of Telecommunication
Engineering, Mehran University of Engineering and Technology (MUET), Jamshoro,
Pakistan.

If you use this work, please cite it using the "Cite this repository" button
or [`CITATION.cff`](CITATION.cff).

## License

MIT. See [LICENSE](LICENSE).
