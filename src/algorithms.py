"""
Uniform wrappers around classical and post-quantum algorithms.

Every algorithm runs on the same engine (the `cryptography` library on top of
OpenSSL), so differences in the results come from the algorithms themselves and
not from different implementations.

Two families are covered:

* Key establishment (KEM style): keygen -> encaps -> decaps
    - ML-KEM-768, ML-KEM-1024           (post-quantum, NIST FIPS 203)
    - X25519, ECDH P-256                 (classical, used as a DH-based KEM)
    - RSA-2048, RSA-3072 with OAEP       (classical, RSA-KEM style)
    - X25519 + ML-KEM-768                (hybrid)

* Digital signatures: keygen -> sign -> verify
    - ML-DSA-44, ML-DSA-65, ML-DSA-87    (post-quantum, NIST FIPS 204)
    - ECDSA P-256, Ed25519               (classical)
    - RSA-2048, RSA-3072 with PSS        (classical)
    - ECDSA P-256 + ML-DSA-44            (hybrid / composite)

Sizes are reported in their most compact standard encoding, which is how they
would travel inside a bandwidth-limited message (for example ECDSA as raw r||s
and P-256 public keys as compressed points, as in IEEE 1609.2 / ETSI ITS).
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Callable

import cryptography
from cryptography.hazmat.primitives import hashes, serialization

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
except ImportError as exc:
    raise SystemExit(
        f"cryptography {cryptography.__version__} has no ML-KEM/ML-DSA support.\n"
        "Upgrade it with:  python -m pip install --upgrade \"cryptography>=48\""
    ) from exc

from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    padding,
    rsa,
    x25519,
)
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

RAW = serialization.Encoding.Raw
RAW_PUB = serialization.PublicFormat.Raw
X962 = serialization.Encoding.X962
COMPRESSED = serialization.PublicFormat.CompressedPoint


# --------------------------------------------------------------------------- #
# Data structures
# --------------------------------------------------------------------------- #
@dataclass
class KEM:
    name: str
    family: str             # "Post-quantum", "Classical" or "Hybrid"
    quantum_safe: bool
    nist_level: str         # approximate security category
    keygen: Callable        # () -> (private, public)
    encaps: Callable        # (public) -> (shared_secret, ciphertext_bytes)
    decaps: Callable        # (private, ciphertext_bytes) -> shared_secret
    pk_bytes: Callable      # (public) -> bytes


@dataclass
class Signature:
    name: str
    family: str
    quantum_safe: bool
    nist_level: str
    keygen: Callable        # () -> (private, public)
    sign: Callable          # (private, msg) -> signature_bytes
    verify: Callable        # (public, sig, msg) -> None (raises on failure)
    pk_bytes: Callable      # (public) -> bytes


def _pair(priv):
    return priv, priv.public_key()


# --------------------------------------------------------------------------- #
# Key establishment
# --------------------------------------------------------------------------- #
def _mlkem(cls, name, level):
    return KEM(
        name=name, family="Post-quantum", quantum_safe=True, nist_level=level,
        keygen=lambda: _pair(cls.generate()),
        encaps=lambda pk: pk.encapsulate(),
        decaps=lambda sk, ct: sk.decapsulate(ct),
        pk_bytes=lambda pk: pk.public_bytes_raw(),
    )


def _x25519_encaps(pk):
    eph = x25519.X25519PrivateKey.generate()
    return eph.exchange(pk), eph.public_key().public_bytes(RAW, RAW_PUB)


def _x25519_decaps(sk, ct):
    return sk.exchange(x25519.X25519PublicKey.from_public_bytes(ct))


def _p256_encaps(pk):
    eph = ec.generate_private_key(ec.SECP256R1())
    return (eph.exchange(ec.ECDH(), pk),
            eph.public_key().public_bytes(X962, COMPRESSED))


def _p256_decaps(sk, ct):
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ct)
    return sk.exchange(ec.ECDH(), peer)


_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)


def _rsa_encaps(pk):
    secret = os.urandom(32)
    return secret, pk.encrypt(secret, _OAEP)


def _rsa_pk_bytes(pk):
    # modulus only, the dominant part of an RSA public key
    n = pk.public_numbers().n
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def _rsa_kem(bits, level):
    return KEM(
        name=f"RSA-{bits} (OAEP)", family="Classical", quantum_safe=False,
        nist_level=level,
        keygen=lambda: _pair(rsa.generate_private_key(65537, bits)),
        encaps=_rsa_encaps,
        decaps=lambda sk, ct: sk.decrypt(ct, _OAEP),
        pk_bytes=_rsa_pk_bytes,
    )


# Hybrid: X25519 + ML-KEM-768. Both run, and the two shared secrets are
# hashed together (same idea as X-Wing / X25519MLKEM768), so an attacker has
# to break both to get the key.
_XWING_LABEL = b"pqc-bench-hybrid-v1"


def _hybrid_keygen():
    msk = mlkem.MLKEM768PrivateKey.generate()
    xsk = x25519.X25519PrivateKey.generate()
    return (msk, xsk), (msk.public_key(), xsk.public_key())


def _hybrid_combine(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL).digest()


def _hybrid_encaps(pk):
    mpk, xpk = pk
    ss_m, ct_m = mpk.encapsulate()
    ss_x, ct_x = _x25519_encaps(xpk)
    pk_x = xpk.public_bytes(RAW, RAW_PUB)
    return _hybrid_combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def _hybrid_decaps(sk, ct):
    msk, xsk = sk
    ct_m, ct_x = ct[:-32], ct[-32:]
    ss_m = msk.decapsulate(ct_m)
    ss_x = _x25519_decaps(xsk, ct_x)
    pk_x = xsk.public_key().public_bytes(RAW, RAW_PUB)
    return _hybrid_combine(ss_m, ss_x, ct_x, pk_x)


def _hybrid_pk_bytes(pk):
    return pk[0].public_bytes_raw() + pk[1].public_bytes(RAW, RAW_PUB)


KEMS = [
    _mlkem(mlkem.MLKEM768PrivateKey, "ML-KEM-768", "3"),
    _mlkem(mlkem.MLKEM1024PrivateKey, "ML-KEM-1024", "5"),
    KEM("X25519", "Classical", False, "~1 (classical)",
        keygen=lambda: _pair(x25519.X25519PrivateKey.generate()),
        encaps=_x25519_encaps, decaps=_x25519_decaps,
        pk_bytes=lambda pk: pk.public_bytes(RAW, RAW_PUB)),
    KEM("ECDH P-256", "Classical", False, "~1 (classical)",
        keygen=lambda: _pair(ec.generate_private_key(ec.SECP256R1())),
        encaps=_p256_encaps, decaps=_p256_decaps,
        pk_bytes=lambda pk: pk.public_bytes(X962, COMPRESSED)),
    _rsa_kem(2048, "<1 (classical)"),
    _rsa_kem(3072, "~1 (classical)"),
    KEM("X25519 + ML-KEM-768", "Hybrid", True, "3",
        keygen=_hybrid_keygen, encaps=_hybrid_encaps, decaps=_hybrid_decaps,
        pk_bytes=_hybrid_pk_bytes),
]


# --------------------------------------------------------------------------- #
# Signatures
# --------------------------------------------------------------------------- #
def _mldsa(cls, name, level):
    return Signature(
        name=name, family="Post-quantum", quantum_safe=True, nist_level=level,
        keygen=lambda: _pair(cls.generate()),
        sign=lambda sk, m: sk.sign(m),
        verify=lambda pk, s, m: pk.verify(s, m),
        pk_bytes=lambda pk: pk.public_bytes_raw(),
    )


def _ecdsa_sign(sk, msg):
    # convert DER to fixed-size raw r||s (64 bytes), the on-the-wire V2X form
    r, s = decode_dss_signature(sk.sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _ecdsa_verify(pk, sig, msg):
    from cryptography.hazmat.primitives.asymmetric.utils import (
        encode_dss_signature,
    )
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    pk.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))


_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                   salt_length=padding.PSS.DIGEST_LENGTH)


def _rsa_sig(bits, level):
    return Signature(
        name=f"RSA-{bits} (PSS)", family="Classical", quantum_safe=False,
        nist_level=level,
        keygen=lambda: _pair(rsa.generate_private_key(65537, bits)),
        sign=lambda sk, m: sk.sign(m, _PSS, hashes.SHA256()),
        verify=lambda pk, s, m: pk.verify(s, m, _PSS, hashes.SHA256()),
        pk_bytes=_rsa_pk_bytes,
    )


# Composite signature: ECDSA P-256 and ML-DSA-44 both sign the message and
# both must verify. Still valid if either algorithm is broken.
def _comp_keygen():
    e = ec.generate_private_key(ec.SECP256R1())
    d = mldsa.MLDSA44PrivateKey.generate()
    return (e, d), (e.public_key(), d.public_key())


def _comp_sign(sk, msg):
    return _ecdsa_sign(sk[0], msg) + sk[1].sign(msg)


def _comp_verify(pk, sig, msg):
    _ecdsa_verify(pk[0], sig[:64], msg)
    pk[1].verify(sig[64:], msg)


def _comp_pk_bytes(pk):
    return pk[0].public_bytes(X962, COMPRESSED) + pk[1].public_bytes_raw()


SIGNATURES = [
    _mldsa(mldsa.MLDSA44PrivateKey, "ML-DSA-44", "2"),
    _mldsa(mldsa.MLDSA65PrivateKey, "ML-DSA-65", "3"),
    _mldsa(mldsa.MLDSA87PrivateKey, "ML-DSA-87", "5"),
    Signature("ECDSA P-256", "Classical", False, "~1 (classical)",
              keygen=lambda: _pair(ec.generate_private_key(ec.SECP256R1())),
              sign=_ecdsa_sign, verify=_ecdsa_verify,
              pk_bytes=lambda pk: pk.public_bytes(X962, COMPRESSED)),
    Signature("Ed25519", "Classical", False, "~1 (classical)",
              keygen=lambda: _pair(ed25519.Ed25519PrivateKey.generate()),
              sign=lambda sk, m: sk.sign(m),
              verify=lambda pk, s, m: pk.verify(s, m),
              pk_bytes=lambda pk: pk.public_bytes(RAW, RAW_PUB)),
    _rsa_sig(2048, "<1 (classical)"),
    _rsa_sig(3072, "~1 (classical)"),
    Signature("ECDSA P-256 + ML-DSA-44", "Hybrid", True, "2",
              keygen=_comp_keygen, sign=_comp_sign, verify=_comp_verify,
              pk_bytes=_comp_pk_bytes),
]
