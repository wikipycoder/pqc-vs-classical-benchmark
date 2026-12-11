"""
What do the benchmark numbers mean for vehicle-to-everything (V2X) messages
at a cooperative intersection?

Connected vehicles broadcast short safety messages (BSM in the US, CAM in
Europe) about 10 times per second. Each one is signed so receivers can trust
it. Today that signature is ECDSA P-256 (IEEE 1609.2 / ETSI TS 103 097).
This script estimates what happens when it is replaced by ML-DSA.

It is a simple first-order model, not a network simulation. All assumptions
are listed in ASSUMPTIONS below and written into the output files so readers
can change them.

Outputs (in results/):
    v2x_message_sizes.csv      signed message size per algorithm
    v2x_intersection_load.csv  channel and CPU load vs number of vehicles
"""

from __future__ import annotations

import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")

ASSUMPTIONS = {
    # application payload of one safety message, before security
    "payload_bytes": 300,
    # security header fields other than signature / signer
    # (protocol version, generation time, PSID, etc.)
    "header_bytes": 20,
    # signer identified by a short certificate digest in most messages
    "digest_bytes": 8,
    # non-key, non-signature fields of a certificate (IDs, validity, region)
    "cert_metadata_bytes": 50,
    # messages per second per vehicle
    "msg_rate_hz": 10,
    # one full certificate is attached per second, digest otherwise
    "certs_per_second": 1,
    # reference single-packet limit (typical MTU)
    "packet_limit_bytes": 1500,
    # 802.11p / DSRC default data rate on a 10 MHz channel
    "channel_rate_mbps": 6.0,
    # end-to-end latency requirement for safety messages
    "latency_budget_ms": 100.0,
    "vehicle_counts": [20, 50, 100, 200],
}

# Only the signature algorithms relevant to V2X are analysed
ALGOS = ["ECDSA P-256", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
         "ECDSA P-256 + ML-DSA-44"]


def load(path):
    with open(path) as f:
        return list(csv.DictReader(f))


def message_sizes(sizes):
    A = ASSUMPTIONS
    rows = []
    for r in sizes:
        if r["algorithm"] not in ALGOS:
            continue
        pk = int(r["public_key_bytes"])
        sig = int(r["ciphertext_or_signature_bytes"])
        # certificate = subject public key + issuer (CA) signature + metadata,
        # assuming the CA uses the same algorithm
        cert = pk + sig + A["cert_metadata_bytes"]
        base = A["payload_bytes"] + A["header_bytes"] + sig
        with_digest = base + A["digest_bytes"]
        with_cert = base + cert
        # average bytes per message given the cert attachment policy
        frac_cert = A["certs_per_second"] / A["msg_rate_hz"]
        avg = frac_cert * with_cert + (1 - frac_cert) * with_digest
        rows.append({
            "algorithm": r["algorithm"],
            "family": r["family"],
            "signature_bytes": sig,
            "public_key_bytes": pk,
            "certificate_bytes": cert,
            "msg_with_digest_bytes": with_digest,
            "msg_with_certificate_bytes": with_cert,
            "avg_msg_bytes": round(avg, 1),
            "security_overhead_pct": round(
                100 * (avg - A["payload_bytes"]) / avg, 1),
            "fits_one_packet_with_cert": with_cert <= A["packet_limit_bytes"],
        })
    return rows


def intersection_load(msg_rows, timings):
    A = ASSUMPTIONS
    t = {(r["algorithm"], r["operation"]): r for r in timings}
    rows = []
    for m in msg_rows:
        name = m["algorithm"]
        sign_med = float(t[(name, "sign")]["median_us"])
        sign_p99 = float(t[(name, "sign")]["p99_us"])
        ver_med = float(t[(name, "verify")]["median_us"])
        ver_p99 = float(t[(name, "verify")]["p99_us"])
        for n in A["vehicle_counts"]:
            msgs_per_s = n * A["msg_rate_hz"]
            bits_per_s = msgs_per_s * m["avg_msg_bytes"] * 8
            # each receiver (vehicle or intersection manager) hears every
            # other sender and must verify their messages
            verifies_per_s = (n - 1) * A["msg_rate_hz"]
            rows.append({
                "algorithm": name,
                "family": m["family"],
                "vehicles": n,
                "offered_load_kbps": round(bits_per_s / 1000, 1),
                "channel_utilisation_pct": round(
                    100 * bits_per_s / (A["channel_rate_mbps"] * 1e6), 1),
                "verify_cpu_pct_one_core": round(
                    100 * verifies_per_s * ver_med / 1e6, 2),
                "sign_plus_verify_median_ms": round(
                    (sign_med + ver_med) / 1000, 3),
                "sign_plus_verify_p99_ms": round(
                    (sign_p99 + ver_p99) / 1000, 3),
                "crypto_share_of_latency_budget_pct": round(
                    100 * (sign_p99 + ver_p99) / 1000
                    / A["latency_budget_ms"], 2),
            })
    return rows


def write_csv(path, rows, note):
    with open(path, "w", newline="") as f:
        f.write(f"# {note}\n")
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    sizes = load(os.path.join(RESULTS, "sizes.csv"))
    timings = load(os.path.join(RESULTS, "timings.csv"))
    msgs = message_sizes(sizes)
    load_rows = intersection_load(msgs, timings)
    note = "assumptions: " + "; ".join(f"{k}={v}" for k, v in
                                        ASSUMPTIONS.items())
    write_csv(os.path.join(RESULTS, "v2x_message_sizes.csv"), msgs, note)
    write_csv(os.path.join(RESULTS, "v2x_intersection_load.csv"),
              load_rows, note)

    print(f"{'Algorithm':<25}{'sig':>6}{'msg+digest':>12}{'msg+cert':>10}"
          f"{'avg':>8}{'overhead':>10}{'fits 1500B':>12}")
    for m in msgs:
        print(f"{m['algorithm']:<25}{m['signature_bytes']:>6}"
              f"{m['msg_with_digest_bytes']:>12}"
              f"{m['msg_with_certificate_bytes']:>10}"
              f"{m['avg_msg_bytes']:>8}{m['security_overhead_pct']:>9}%"
              f"{str(m['fits_one_packet_with_cert']):>12}")
    print("\nAt 100 vehicles:")
    for r in load_rows:
        if r["vehicles"] == 100:
            print(f"  {r['algorithm']:<25} channel {r['channel_utilisation_pct']:>6}%"
                  f"   verify CPU {r['verify_cpu_pct_one_core']:>6}% of a core"
                  f"   sign+verify p99 {r['sign_plus_verify_p99_ms']} ms")
    print("Saved results/v2x_message_sizes.csv, results/v2x_intersection_load.csv")


if __name__ == "__main__":
    main()
