"""
Can we make ML-DSA fit the V2X channel?

Signing every safety message with ML-DSA-44 overloads the channel (see
v2x_analysis.py). Here I try two simple fixes and measure what they cost:

  1. Send the full certificate less often (every 5 s instead of every 1 s).
  2. Sign only once per second and protect the other messages with a cheap
     HMAC, using a hash chain of keys (the TESLA idea, Perrig et al. 2002).

TESLA in short: the sender makes a chain of keys K10 -> K9 -> ... -> K0 where
K(i-1) = H(K(i)). It signs K0 once with ML-DSA. Message i carries an HMAC made
with key Ki and reveals the previous key K(i-1). The receiver checks a revealed
key by hashing it back to K0, then checks the HMAC of the earlier message.
Catch: a message can only be checked when the NEXT message reveals its key,
so authentication is delayed by one message period. That is the trade-off.

This file has a small working sender/receiver, so the sizes and timings come
from real messages, not just from a formula.

Outputs (results/):
    mitigation.csv              bytes/message, channel load, auth delay per scheme
    mitigation_prototype.json   measured prototype costs and checks
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import statistics
import struct
import time

from cryptography.hazmat.primitives.asymmetric import mldsa

from v2x_analysis import ASSUMPTIONS

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")

A = ASSUMPTIONS
PERIOD_MS = 1000 / A["msg_rate_hz"]        # 100 ms between messages
CHAIN_LEN = A["msg_rate_hz"]               # one signature per second
H = lambda b: hashlib.sha256(b).digest()


# --------------------------------------------------------------------------
# TESLA-style prototype
# --------------------------------------------------------------------------
class Sender:
    def __init__(self, cert_every_s=1):
        self.sk = mldsa.MLDSA44PrivateKey.generate()
        self.pk = self.sk.public_key()
        pk_len = len(self.pk.public_bytes_raw())
        self.cert = os.urandom(pk_len + 2420 + A["cert_metadata_bytes"])
        self.cert_every = cert_every_s
        self.epoch = -1
        self.i = 0
        self.prev_key = b""

    def _new_epoch(self):
        self.epoch += 1
        k = os.urandom(32)
        chain = [k]
        for _ in range(CHAIN_LEN):
            chain.append(H(chain[-1]))
        self.chain = chain[::-1]           # chain[0] = anchor, chain[i] = Ki
        self.i = 0

    def send(self, payload: bytes) -> bytes:
        prev_last = b""
        if self.i == 0 or self.i == CHAIN_LEN:
            if self.epoch >= 0:
                prev_last = self.chain[CHAIN_LEN]   # reveal last key of old chain
            self._new_epoch()
        self.i += 1
        key = self.chain[self.i]
        disclosed = self.chain[self.i - 1]
        hdr = os.urandom(A["header_bytes"]) + os.urandom(A["digest_bytes"])
        body = struct.pack(">IB", self.epoch, self.i) + payload
        tag = hmac.new(key, hdr + body, hashlib.sha256).digest()
        extra = b""
        if self.i == 1:                     # first message of the second
            anchor = self.chain[0]
            sig = self.sk.sign(struct.pack(">I", self.epoch) + anchor)
            extra = anchor + sig + prev_last
            if self.epoch % self.cert_every == 0:
                extra += self.cert
        # layout: hdr | body | tag | disclosed key | [anchor | sig | old key | cert]
        return hdr + body + tag + disclosed + extra


class Receiver:
    def __init__(self, pk, payload_len):
        self.pk = pk
        self.plen = payload_len
        self.anchor = {}
        self.pending = {}          # (epoch, i) -> (signed part, tag)
        self.known_key = {}        # epoch -> (index, key)
        self.accepted = 0
        self.rejected = 0

    def receive(self, msg: bytes):
        hl = A["header_bytes"] + A["digest_bytes"]
        hdr, rest = msg[:hl], msg[hl:]
        epoch, i = struct.unpack(">IB", rest[:5])
        body = rest[:5 + self.plen]
        tag = rest[5 + self.plen:5 + self.plen + 32]
        disclosed = rest[5 + self.plen + 32:5 + self.plen + 64]
        extra = rest[5 + self.plen + 64:]
        if i == 1:
            anchor, sig = extra[:32], extra[32:32 + 2420]
            if epoch > 0:
                self._check(epoch - 1, CHAIN_LEN, extra[2452:2484])
            try:
                self.pk.verify(sig, struct.pack(">I", epoch) + anchor)
                self.anchor[epoch] = anchor
                self.known_key[epoch] = (0, anchor)
            except Exception:
                self.rejected += 1
                return
        # the revealed key K(i-1) lets us check message i-1
        if i >= 2:
            self._check(epoch, i - 1, disclosed)
        self.pending[(epoch, i)] = (hdr + body, tag)

    def _check(self, epoch, idx, key):
        """Check revealed key `key` = K(idx) against the chain, then the
        HMAC of the waiting message number idx."""
        if epoch not in self.known_key:
            return
        j, kj = self.known_key[epoch]
        k = key
        for _ in range(idx - j):
            k = H(k)
        if k != kj:
            return
        self.known_key[epoch] = (idx, key)
        prev = self.pending.pop((epoch, idx), None)
        if prev is None:
            return
        signed, t = prev
        good = hmac.new(key, signed, hashlib.sha256).digest()
        if hmac.compare_digest(good, t):
            self.accepted += 1
        else:
            self.rejected += 1


def run_prototype(n_messages=1000, tamper_every=50):
    s = Sender()
    r = Receiver(s.pk, A["payload_bytes"])
    sizes, t_send, t_recv = [], [], []
    tampered = 0
    for n in range(n_messages):
        payload = os.urandom(A["payload_bytes"])
        t0 = time.perf_counter_ns()
        m = s.send(payload)
        t_send.append((time.perf_counter_ns() - t0) / 1000)
        sizes.append(len(m))
        if n % tamper_every == 7:          # flip one payload byte
            pos = A["header_bytes"] + A["digest_bytes"] + 10
            m = m[:pos] + bytes([m[pos] ^ 1]) + m[pos + 1:]
            tampered += 1
        t0 = time.perf_counter_ns()
        r.receive(m)
        t_recv.append((time.perf_counter_ns() - t0) / 1000)
    # the very last message of the run is never checked (no next key)
    checked = r.accepted + r.rejected
    return {
        "messages": n_messages,
        "tampered_sent": tampered,
        "accepted": r.accepted,
        "rejected": r.rejected,
        "all_tampered_rejected": r.rejected == tampered,
        "unchecked_at_end": n_messages - checked,
        "avg_msg_bytes": round(statistics.fmean(sizes), 1),
        "plain_msg_bytes": min(sizes),
        "signed_msg_bytes_with_cert": max(sizes),
        "sender_us_median": round(statistics.median(t_send), 1),
        "sender_us_mean": round(statistics.fmean(t_send), 1),
        "sender_us_p99": round(sorted(t_send)[int(0.99 * len(t_send))], 1),
        "receiver_us_median": round(statistics.median(t_recv), 1),
        "receiver_us_mean": round(statistics.fmean(t_recv), 1),
        "receiver_us_p99": round(sorted(t_recv)[int(0.99 * len(t_recv))], 1),
    }


# --------------------------------------------------------------------------
# Compare schemes
# --------------------------------------------------------------------------
def load_pct(avg_bytes, vehicles):
    bits = vehicles * A["msg_rate_hz"] * avg_bytes * 8
    return round(100 * bits / (A["channel_rate_mbps"] * 1e6), 1)


def schemes(proto_avg_cert1, proto_avg_cert5):
    sig_ml, pk_ml = 2420, 1312
    sig_ec, pk_ec = 64, 33
    meta = A["cert_metadata_bytes"]
    base = A["payload_bytes"] + A["header_bytes"] + A["digest_bytes"]

    def every_msg_signed(sig, pk, cert_every_s):
        cert = pk + sig + meta
        frac = 1 / (A["msg_rate_hz"] * cert_every_s)
        return base + sig + frac * (cert - A["digest_bytes"])

    return [
        ("ECDSA P-256, every message signed (today)", "Classical",
         every_msg_signed(sig_ec, pk_ec, 1), 0),
        ("ML-DSA-44, every message signed", "Post-quantum",
         every_msg_signed(sig_ml, pk_ml, 1), 0),
        ("ML-DSA-44, every message signed, cert every 5 s", "Post-quantum",
         every_msg_signed(sig_ml, pk_ml, 5), 0),
        ("ML-DSA-44 once per second + HMAC chain", "Post-quantum",
         proto_avg_cert1, PERIOD_MS),
        ("ML-DSA-44 once per second + HMAC chain, cert every 5 s",
         "Post-quantum", proto_avg_cert5, PERIOD_MS),
    ]


def main():
    os.makedirs(RESULTS, exist_ok=True)
    proto = run_prototype()
    # same prototype with certificate every 5 s
    s5 = Sender(cert_every_s=5)
    sizes5 = [len(s5.send(os.urandom(A["payload_bytes"]))) for _ in range(1000)]
    avg5 = round(statistics.fmean(sizes5), 1)

    rows = []
    for name, fam, avg, delay in schemes(proto["avg_msg_bytes"], avg5):
        rows.append({
            "scheme": name, "family": fam, "avg_msg_bytes": round(avg, 1),
            **{f"load_pct_{n}_vehicles": load_pct(avg, n)
               for n in A["vehicle_counts"]},
            "extra_auth_delay_ms": delay,
            "delay_share_of_budget_pct": round(
                100 * delay / A["latency_budget_ms"]),
        })
    with open(os.path.join(RESULTS, "mitigation.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(RESULTS, "mitigation_prototype.json"), "w") as f:
        json.dump(proto, f, indent=2)

    print("Prototype check:", {k: proto[k] for k in
          ("messages", "accepted", "rejected", "tampered_sent",
           "all_tampered_rejected", "unchecked_at_end")})
    print(f"Prototype msg sizes: plain {proto['plain_msg_bytes']} B, "
          f"signed+cert {proto['signed_msg_bytes_with_cert']} B, "
          f"avg {proto['avg_msg_bytes']} B")
    print(f"Prototype cost per msg: sender {proto['sender_us_mean']} us, "
          f"receiver {proto['receiver_us_mean']} us (mean, incl. ML-DSA "
          f"once per second)\n")
    print(f"{'Scheme':<58}{'avg B':>8}{'load@100':>10}{'delay':>8}")
    for r in rows:
        print(f"{r['scheme']:<58}{r['avg_msg_bytes']:>8}"
              f"{r['load_pct_100_vehicles']:>9}%{r['extra_auth_delay_ms']:>6.0f}ms")
    print("Saved results/mitigation.csv, results/mitigation_prototype.json")


if __name__ == "__main__":
    main()
