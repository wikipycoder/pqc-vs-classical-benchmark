import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from mitigation import run_prototype  # noqa: E402


def test_hmac_chain_prototype():
    r = run_prototype(n_messages=200, tamper_every=25)
    # every tampered message caught, every honest one accepted,
    # only the very last message is left unchecked (no next key)
    assert r["all_tampered_rejected"]
    assert r["accepted"] == 200 - r["tampered_sent"] - 1
    assert r["unchecked_at_end"] == 1
