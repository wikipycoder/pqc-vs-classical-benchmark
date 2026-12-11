"""
Timing and size benchmark for classical vs post-quantum algorithms.

For every operation we record many single-call timings and report the median,
mean, 95th and 99th percentile. Tail latency (p95/p99) matters for real-time
systems such as cooperative intersection management, where a rare slow
operation can cause a missed deadline.

Outputs (in results/):
    timings.csv       one row per (algorithm, operation)
    sizes.csv         one row per algorithm: public key, ciphertext/signature
    system_info.json  machine and library versions, for reproducibility
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import statistics
import time
from datetime import datetime, timezone

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend

from algorithms import KEMS, SIGNATURES

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")

# Message size used for signing: roughly the size of a basic safety /
# cooperative awareness message payload before security headers.
MESSAGE = os.urandom(300)


def measure(fn, iterations: int, time_budget_s: float, warmup: int = 5):
    """Call fn() repeatedly and return per-call times in microseconds.

    Stops at `iterations` calls or after `time_budget_s` seconds, whichever
    comes first, but always collects at least 20 samples.
    """
    for _ in range(warmup):
        fn()
    samples = []
    start = time.perf_counter()
    while len(samples) < iterations:
        t0 = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - t0) / 1000.0)
        if len(samples) >= 20 and time.perf_counter() - start > time_budget_s:
            break
    return samples


def summarise(samples):
    s = sorted(samples)
    pct = lambda p: s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]
    return {
        "n": len(s),
        "median_us": round(statistics.median(s), 2),
        "mean_us": round(statistics.fmean(s), 2),
        "p95_us": round(pct(95), 2),
        "p99_us": round(pct(99), 2),
        "min_us": round(s[0], 2),
    }


def run(iterations: int, budget: float):
    timings, sizes = [], []

    for k in KEMS:
        print(f"  KEM  {k.name:<24}", end="", flush=True)
        sk, pk = k.keygen()
        ss, ct = k.encaps(pk)
        ops = {
            "keygen": lambda: k.keygen(),
            "encaps": lambda: k.encaps(pk),
            "decaps": lambda: k.decaps(sk, ct),
        }
        for op, fn in ops.items():
            st = summarise(measure(fn, iterations, budget))
            timings.append({"type": "KEM", "algorithm": k.name,
                            "family": k.family, "operation": op, **st})
            print(f" {op}={st['median_us']:>10.1f}us", end="", flush=True)
        print()
        sizes.append({"type": "KEM", "algorithm": k.name, "family": k.family,
                      "quantum_safe": k.quantum_safe,
                      "nist_level": k.nist_level,
                      "public_key_bytes": len(k.pk_bytes(pk)),
                      "ciphertext_or_signature_bytes": len(ct)})

    for g in SIGNATURES:
        print(f"  SIG  {g.name:<24}", end="", flush=True)
        sk, pk = g.keygen()
        sig = g.sign(sk, MESSAGE)
        ops = {
            "keygen": lambda: g.keygen(),
            "sign": lambda: g.sign(sk, MESSAGE),
            "verify": lambda: g.verify(pk, sig, MESSAGE),
        }
        for op, fn in ops.items():
            st = summarise(measure(fn, iterations, budget))
            timings.append({"type": "Signature", "algorithm": g.name,
                            "family": g.family, "operation": op, **st})
            print(f" {op}={st['median_us']:>10.1f}us", end="", flush=True)
        print()
        sizes.append({"type": "Signature", "algorithm": g.name,
                      "family": g.family, "quantum_safe": g.quantum_safe,
                      "nist_level": g.nist_level,
                      "public_key_bytes": len(g.pk_bytes(pk)),
                      "ciphertext_or_signature_bytes": len(sig)})
    return timings, sizes


def write_csv(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def system_info(iterations, budget):
    return {
        "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "cpu_count": os.cpu_count(),
        "cryptography": cryptography.__version__,
        "openssl": backend.openssl_version_text(),
        "iterations_per_op": iterations,
        "time_budget_s_per_op": budget,
        "signed_message_bytes": len(MESSAGE),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--iterations", type=int, default=1000,
                    help="max timed calls per operation (default 1000)")
    ap.add_argument("--budget", type=float, default=5.0,
                    help="max seconds per operation (default 5)")
    ap.add_argument("--quick", action="store_true",
                    help="fast smoke run: 100 iterations, 1 s budget")
    a = ap.parse_args()
    if a.quick:
        a.iterations, a.budget = 100, 1.0

    os.makedirs(RESULTS, exist_ok=True)
    print(f"Benchmarking (up to {a.iterations} calls or {a.budget}s per op)")
    timings, sizes = run(a.iterations, a.budget)
    write_csv(os.path.join(RESULTS, "timings.csv"), timings)
    write_csv(os.path.join(RESULTS, "sizes.csv"), sizes)
    with open(os.path.join(RESULTS, "system_info.json"), "w") as f:
        json.dump(system_info(a.iterations, a.budget), f, indent=2)
    print("Saved results/timings.csv, results/sizes.csv, results/system_info.json")


if __name__ == "__main__":
    main()
