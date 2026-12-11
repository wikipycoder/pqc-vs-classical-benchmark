"""Sanity checks: every algorithm must round-trip, and PQC sizes must match the
NIST standards (FIPS 203 for ML-KEM, FIPS 204 for ML-DSA)."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from algorithms import KEMS, SIGNATURES  # noqa: E402

# (public key bytes, ciphertext bytes) from FIPS 203
FIPS203 = {"ML-KEM-768": (1184, 1088), "ML-KEM-1024": (1568, 1568)}
# (public key bytes, signature bytes) from FIPS 204
# hybrid sizes = sum of the parts (pk, ciphertext/signature)
HYBRID = {"X25519 + ML-KEM-768": (1184 + 32, 1088 + 32),
          "ECDSA P-256 + ML-DSA-44": (33 + 1312, 64 + 2420)}
FIPS204 = {"ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309),
           "ML-DSA-87": (2592, 4627)}


@pytest.mark.parametrize("kem", KEMS, ids=lambda k: k.name)
def test_kem_roundtrip(kem):
    sk, pk = kem.keygen()
    ss, ct = kem.encaps(pk)
    assert kem.decaps(sk, ct) == ss
    expected = FIPS203.get(kem.name) or HYBRID.get(kem.name)
    if expected:
        assert (len(kem.pk_bytes(pk)), len(ct)) == expected


@pytest.mark.parametrize("sig", SIGNATURES, ids=lambda s: s.name)
def test_signature_roundtrip(sig):
    sk, pk = sig.keygen()
    msg = b"intersection-manager: slot 7 granted to vehicle 42"
    s = sig.sign(sk, msg)
    sig.verify(pk, s, msg)
    with pytest.raises(Exception):
        sig.verify(pk, s, msg + b"tampered")
    expected = FIPS204.get(sig.name) or HYBRID.get(sig.name)
    if expected:
        assert (len(sig.pk_bytes(pk)), len(s)) == expected


def test_hybrid_kem_needs_both_parts():
    kem = next(k for k in KEMS if k.name == "X25519 + ML-KEM-768")
    sk, pk = kem.keygen()
    ss, ct = kem.encaps(pk)
    # flip one byte in the X25519 part only: key must change
    bad = ct[:-1] + bytes([ct[-1] ^ 1])
    assert kem.decaps(sk, bad) != ss


def test_composite_signature_needs_both_parts():
    sig = next(s for s in SIGNATURES if s.name == "ECDSA P-256 + ML-DSA-44")
    sk, pk = sig.keygen()
    msg = b"slot grant"
    s = sig.sign(sk, msg)
    for i in (5, 100):   # 5 = inside ECDSA part, 100 = inside ML-DSA part
        bad = s[:i] + bytes([s[i] ^ 1]) + s[i + 1:]
        with pytest.raises(Exception):
            sig.verify(pk, bad, msg)
