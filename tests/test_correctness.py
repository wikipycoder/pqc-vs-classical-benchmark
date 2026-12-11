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
FIPS204 = {"ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309),
           "ML-DSA-87": (2592, 4627)}


@pytest.mark.parametrize("kem", KEMS, ids=lambda k: k.name)
def test_kem_roundtrip(kem):
    sk, pk = kem.keygen()
    ss, ct = kem.encaps(pk)
    assert kem.decaps(sk, ct) == ss
    if kem.name in FIPS203:
        assert (len(kem.pk_bytes(pk)), len(ct)) == FIPS203[kem.name]


@pytest.mark.parametrize("sig", SIGNATURES, ids=lambda s: s.name)
def test_signature_roundtrip(sig):
    sk, pk = sig.keygen()
    msg = b"intersection-manager: slot 7 granted to vehicle 42"
    s = sig.sign(sk, msg)
    sig.verify(pk, s, msg)
    with pytest.raises(Exception):
        sig.verify(pk, s, msg + b"tampered")
    if sig.name in FIPS204:
        assert (len(sig.pk_bytes(pk)), len(s)) == FIPS204[sig.name]
