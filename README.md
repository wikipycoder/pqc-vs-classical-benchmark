# pqc-vs-classical-benchmark

[![tests](https://github.com/wikipycoder/pqc-vs-classical-benchmark/actions/workflows/tests.yml/badge.svg)](https://github.com/wikipycoder/pqc-vs-classical-benchmark/actions/workflows/tests.yml)

I wrote this to find out what it really costs to move from classical public-key
crypto (RSA, ECDH, ECDSA) to the new NIST post-quantum standards, ML-KEM
(FIPS 203) and ML-DSA (FIPS 204), and what that means for connected vehicles
at an intersection. It is preliminary work for my PhD proposal on
latency-aware post-quantum security for cooperative intersection management.

Short version of what I found:

- **Speed is not the problem.** On my laptop ML-KEM-768 encapsulation (53 µs)
  is faster than X25519 (83 µs), and ML-DSA-44 verifies a bit faster than
  ECDSA P-256 (72 µs vs 80 µs). Signing is slower (218 µs vs 39 µs) but still
  far below a millisecond.
- **Size is the problem.** An ML-DSA-44 signature is 2,420 bytes, ECDSA is 64.
  A signed V2X safety message with its certificate grows from 531 B to 6,522 B
  and no longer fits in one packet.
- With 100 vehicles around an intersection that is roughly **417% of the radio
  channel** instead of 54%. The CPU copes fine, the channel does not.
- **Hybrid** (classical and PQC together, as recommended by ANSSI and BSI for
  the transition) adds very little on top of PQC alone: 64 extra bytes for the
  signature, 64 for the key exchange.
- I tried a simple fix: **sign once per second and use an HMAC key chain in
  between** (TESLA idea). It brings the load down to about 96%, but a message
  can only be verified 100 ms after it arrives, which is the whole latency
  budget. So there is a real bandwidth vs latency trade-off, and that is the
  question I want to work on.

![summary](results/figures/summary.png)

## What I measured

All 14 algorithms go through the same library (Python `cryptography` on
OpenSSL), so differences come from the algorithms, not from different
implementations.

| | Post-quantum | Classical | Hybrid |
|---|---|---|---|
| Key exchange | ML-KEM-768, ML-KEM-1024 | X25519, ECDH P-256, RSA-2048/3072 (OAEP) | X25519 + ML-KEM-768 |
| Signatures | ML-DSA-44, ML-DSA-65, ML-DSA-87 | ECDSA P-256, Ed25519, RSA-2048/3072 (PSS) | ECDSA P-256 + ML-DSA-44 |

A few details:

- ECDH and X25519 are run as a KEM (ephemeral key against a static public
  key) and RSA as RSA-OAEP key transport, so every key exchange does the same
  three steps: keygen, encaps, decaps.
- The hybrid KEM runs both exchanges and hashes the two secrets together with
  SHA3-256 (same idea as X-Wing). The composite signature has ECDSA and ML-DSA
  both sign the message, and both must verify.
- Each operation is warmed up, then timed call by call, up to 1,000 calls or
  5 seconds. I report the **median** and the **99th percentile (p99)**. For a
  real-time system the slow tail matters more than the average.
- Sizes use the compact encodings a V2X stack would send: raw r||s for ECDSA,
  compressed P-256 points (as in IEEE 1609.2 / ETSI TS 103 097), RSA modulus.
- 18 tests check that everything round-trips, that tampered signatures fail,
  that ML-KEM/ML-DSA sizes match FIPS 203/204 exactly, that each hybrid breaks
  if either half is tampered with, and that the mitigation prototype catches
  modified messages. GitHub Actions runs them on Linux, Windows and ARM with
  Python 3.11, 3.12 and 3.13.

## Results on my laptop

Intel x86-64, 8 logical cores, Windows 10, Python 3.11.3, `cryptography`
51.0.1, OpenSSL 4.1.1 (`results/system_info.json`). Times are median, with
p99 in brackets. Sizes in bytes.

### Key exchange

| Algorithm | Type | Public key | Ciphertext | keygen | encaps | decaps |
|---|---|---:|---:|---:|---:|---:|
| ML-KEM-768 | PQC | 1,184 | 1,088 | 239 µs (401 µs) | 53.1 µs (124 µs) | 79.5 µs (165 µs) |
| ML-KEM-1024 | PQC | 1,568 | 1,568 | 319 µs (550 µs) | 67.6 µs (151 µs) | 100 µs (211 µs) |
| X25519 | classical | 32 | 32 | 47.7 µs (103 µs) | 83.3 µs (172 µs) | 35.4 µs (80.9 µs) |
| ECDH P-256 | classical | 33 | 33 | 26.7 µs (60.8 µs) | 84.4 µs (184 µs) | 94.2 µs (190 µs) |
| RSA-2048 (OAEP) | classical | 256 | 256 | 45.5 ms (112.8 ms) | 29.8 µs (66.3 µs) | 622 µs (11.5 ms) |
| RSA-3072 (OAEP) | classical | 384 | 384 | 157.7 ms (669.2 ms) | 48.9 µs (127 µs) | 1.8 ms (5.1 ms) |
| X25519 + ML-KEM-768 | hybrid | 1,216 | 1,120 | 292 µs (705 µs) | 146 µs (468 µs) | 129 µs (349 µs) |

![key exchange timing](results/figures/timing_kem.png)

### Signatures

| Algorithm | Type | Public key | Signature | keygen | sign | verify |
|---|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | PQC | 1,312 | 2,420 | 107 µs (305 µs) | 218 µs (1.1 ms) | 71.6 µs (192 µs) |
| ML-DSA-65 | PQC | 1,952 | 3,309 | 186 µs (453 µs) | 344 µs (2.1 ms) | 116 µs (333 µs) |
| ML-DSA-87 | PQC | 2,592 | 4,627 | 256 µs (728 µs) | 448 µs (2.8 ms) | 200 µs (589 µs) |
| ECDSA P-256 | classical | 33 | 64 | 33.0 µs (96.1 µs) | 38.7 µs (100 µs) | 80.2 µs (266 µs) |
| Ed25519 | classical | 32 | 64 | 47.7 µs (136 µs) | 45.7 µs (114 µs) | 126 µs (338 µs) |
| RSA-2048 (PSS) | classical | 256 | 256 | 48.2 ms (161.0 ms) | 602 µs (2.7 ms) | 30.0 µs (86.7 µs) |
| RSA-3072 (PSS) | classical | 384 | 384 | 160.2 ms (460.1 ms) | 1.9 ms (4.8 ms) | 50.5 µs (162 µs) |
| ECDSA P-256 + ML-DSA-44 | hybrid | 1,345 | 2,484 | 139 µs (347 µs) | 275 µs (1.6 ms) | 164 µs (452 µs) |

![signature timing](results/figures/timing_signatures.png)

One thing I did not expect: ML-DSA signing has a long tail. Its p99 is about
5x its median (1.1 ms vs 218 µs), while for ECDSA it is about 2.6x. This comes
from the algorithm itself, which retries internally until it gets a valid
signature (rejection sampling). If a protocol has a hard deadline, it has to
plan for the tail.

![sizes](results/figures/sizes.png)

### Same benchmark on two other machines

To check that this is not just my laptop, the same code also ran on a 2-core
x86 Linux VM and on GitHub's free ARM runner (4 vCPU, aarch64). Raw data is in
`results/reference-linux/` and `results/reference-arm64/`.

| Ratio of medians | My laptop (x86, Windows) | Linux VM (x86) | GitHub ARM runner |
|---|---:|---:|---:|
| ML-KEM-768 encaps / X25519 encaps | 0.64x | 0.31x | 0.28x |
| ML-KEM-768 decaps / X25519 decaps | 2.25x | 0.92x | 0.69x |
| ML-DSA-44 verify / ECDSA P-256 verify | 0.89x | 1.41x | 0.90x |
| ML-DSA-44 sign / ECDSA P-256 sign | 5.64x | 16.08x | 8.30x |

The exact factors depend a lot on the CPU and on how OpenSSL is built, so I
would not read too much into any single number. What holds on all three
machines: ML-KEM encapsulation is faster than X25519, ML-DSA verification is
within 1.5x of ECDSA, signing is clearly slower, and no post-quantum or hybrid
operation goes above 3 ms even at p99. Sizes are fixed by the standards, so
they are the same everywhere.

## V2X intersection case study

What happens if the ECDSA signature on every V2X safety message is replaced
with ML-DSA?

| Signature | Msg + cert digest | Msg + full certificate | Fits one 1,500 B packet | Channel load, 20 vehicles | Channel load, 100 vehicles | Sign + verify (p99) |
|---|---:|---:|---|---:|---:|---:|
| ECDSA P-256 | 392 B | 531 B | yes | 11% | 54% | 0.37 ms |
| Ed25519 | 392 B | 530 B | yes | 11% | 54% | 0.45 ms |
| ML-DSA-44 | 2,748 B | 6,522 B | no | 83% | 417% | 1.25 ms |
| ML-DSA-65 | 3,637 B | 8,940 B | no | 111% | 556% | 2.43 ms |
| ML-DSA-87 | 4,955 B | 12,216 B | no | 152% | 758% | 3.38 ms |
| ECDSA P-256 + ML-DSA-44 | 2,812 B | 6,683 B | no | 85% | 427% | 2.06 ms |

![message size](results/figures/v2x_message_size.png)

![channel load](results/figures/v2x_channel_load.png)

Computation is fine. Verifying every ML-DSA-44 message from 100 vehicles takes
about 7% of one laptop core, and sign + verify stays under 1.5 ms (p99)
against a 100 ms latency budget. The channel is what breaks: ML-DSA-44 nearly fills it
with 20 vehicles and needs four times its capacity with 100.

How the model works (it is a first-order estimate, not a network simulation):
each vehicle sends a 300 B payload at 10 Hz, plus a 20 B security header and
the signature. Nine messages out of ten identify the signer with an 8 B
certificate digest, one carries the full certificate (public key + CA
signature + 50 B of metadata, CA using the same algorithm). The channel is
802.11p/DSRC at its default 6 Mbps. I ignore MAC/PHY overhead, collisions and
congestion control, so real load would be higher. All of these values are in
`ASSUMPTIONS` in `src/v2x_analysis.py` and written into the CSV headers, so
they are easy to change.

## Trying to fix it: sign once per second

Two ideas, both in `src/mitigation.py`:

1. Send the full certificate every 5 s instead of every second.
2. Sign only once per second with ML-DSA and protect the other messages with
   an HMAC, using a one-way hash chain of keys. This is the TESLA idea (Perrig
   et al., 2000): the sender signs the start of the chain once, each message
   is MACed with the next key, and that key is revealed in the following
   message. The receiver checks the revealed key against the chain and then
   checks the earlier message.

This is a working prototype, not just a formula. In a run of 1,000 messages
with 20 deliberately modified ones, all 979 honest messages were accepted, all
20 modified ones were rejected, and only the very last message stayed
unchecked (no key comes after it). Message sizes in the table come from these
real messages.

| Scheme | Avg. message | Channel load, 100 vehicles | Extra delay before a message can be trusted |
|---|---:|---:|---:|
| ECDSA P-256, every message signed (today) | 406 B | 54% | none |
| ML-DSA-44, every message signed | 3,125 B | 417% | none |
| ML-DSA-44, every message signed, cert every 5 s | 2,824 B | 376% | none |
| ML-DSA-44 once per second + HMAC chain | 1,024 B | 137% | 100 ms |
| ML-DSA-44 once per second + HMAC chain, cert every 5 s | 721 B | 96% | 100 ms |

![mitigation](results/figures/mitigation.png)

Signing once per second cuts the load by 3x (more than 4x together with
less frequent certificates), but the receiver has to
wait one message period (100 ms) for the key before it can trust a message.
For a safety message with a 100 ms budget that is too late. So neither "sign
everything" nor "sign once per second" works as it is. Finding designs in
between (shorter key release, signing only critical messages like slot grants,
smaller certificates, smaller signature schemes) is what I plan to study.

## Run it yourself

Needs Python 3.10+ and `cryptography` 48 or newer (older versions do not have
ML-KEM and ML-DSA).

```bash
git clone https://github.com/wikipycoder/pqc-vs-classical-benchmark.git
cd pqc-vs-classical-benchmark
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m pytest -q tests          # 18 tests
python run_all.py                  # full run, about 1 minute
python run_all.py --quick          # quick run
```

Results go to `results/` (CSV, JSON) and `results/figures/` (PNG). Close other
programs and keep the laptop plugged in, otherwise the timings get noisy.

```
src/algorithms.py      wrappers for all 14 algorithms
src/benchmark.py       timing and sizes
src/v2x_analysis.py    signed message size and channel load model
src/mitigation.py      HMAC-chain prototype and comparison
src/plots.py           charts
tests/                 18 tests
results/               my laptop run, plus reference-linux/ and reference-arm64/
```

## Limitations and next steps

- These are general-purpose CPUs. Vehicle on-board units are slower embedded
  boards, sometimes with crypto hardware. Next step: run it on a Raspberry Pi
  class board.
- The V2X numbers come from an analytical model. Packet loss, collisions and
  congestion control need a simulator such as ns-3 or Veins (OMNeT++ + SUMO).
- The prototype assumes loose time sync between sender and receiver, which
  TESLA needs for security. I have not modelled that part yet.
- ML-KEM-512 and FN-DSA (Falcon, much smaller signatures) are not in the
  OpenSSL build I used.
- Formal verification of the protocol (Tamarin or ProVerif) is planned for the
  PhD, not done here.

## References

1. NIST, FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard, 2024.
2. NIST, FIPS 204: Module-Lattice-Based Digital Signature Standard, 2024.
3. IEEE Std 1609.2, Security Services for Applications and Management Messages (WAVE).
4. ETSI TS 103 097, Intelligent Transport Systems: Security header and certificate formats.
5. A. Perrig, R. Canetti, J. D. Tygar, D. Song, "Efficient Authentication and Signing of Multicast Streams over Lossy Channels," IEEE Symposium on Security and Privacy, 2000.
6. M. Barbosa et al., "X-Wing: The Hybrid KEM You've Been Looking For," IACR Communications in Cryptology, 2024.
7. P. W. Shor, "Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer," SIAM Journal on Computing, 1997.

## Author

Abdul Waqar ([@wikipycoder](https://github.com/wikipycoder)), MS Cybersecurity,
Mehran University of Engineering and Technology (MUET), Jamshoro, Pakistan.

If you use this, there is a "Cite this repository" button on the right (from
`CITATION.cff`). MIT license.
