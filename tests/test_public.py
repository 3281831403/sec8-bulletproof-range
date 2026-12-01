"""Public contract tests for the encrypted-bit range proof."""

from __future__ import annotations

import pytest

from bprange import (
    add_bit,
    begin_range,
    commit,
    decrypt_range,
    keygen,
    seal_range,
    setup,
    verify_range,
)

SEED = bytes(range(32))
NONCE = bytes(range(16))
PUBLIC = 996066441268299667
COMMITMENT = (869811831625518025, 1056299370715420106)
AGGREGATE = (869811831625518025, 1056299370715420106)
ENTRY_ZERO = (1495836264751177061, 2301593714224178104)


def _params():
    params = setup(SEED)
    return params, keygen(params, SEED)


def _sealed(value=200, bits=8):
    params, keys = _params()
    state = begin_range(params, keys["public"], value, bits, NONCE)
    for _ in range(bits):
        state = add_bit(state)
    return params, keys, seal_range(state)


def test_public_setup_keygen_and_commit() -> None:
    params, keys = _params()
    assert params == {"p": 2305843009213699919, "q": 1152921504606849959, "g": 4}
    assert keys["public"] == PUBLIC
    value = commit(params, keys["public"], 200, 12345)
    assert value == (795214175948646732, 607065046647437052)
    assert decrypt_range(keys["secret"], params, value) == 200
    with pytest.raises(ValueError):
        commit(params, keys["public"], 200, -1)
    with pytest.raises(ValueError):
        keygen(params, b"short")


def test_public_proof_accepts_in_range_value() -> None:
    params, keys, state = _sealed()
    assert len(state["entries"]) == 8
    assert state["entries"][0]["first"] == ENTRY_ZERO[0]
    assert state["entries"][0]["second"] == ENTRY_ZERO[1]
    assert state["aggregate"] == AGGREGATE
    assert state["commitment"] == COMMITMENT
    assert verify_range(state) is True
    assert decrypt_range(keys["secret"], params, state["commitment"]) == 200


def test_public_proof_rejects_tampering() -> None:
    params, keys, state = _sealed()
    broken = dict(state)
    entries = [dict(entry) for entry in state["entries"]]
    transcripts = list(entries[3]["transcripts"])
    transcripts[0] = ((transcripts[0][0] + 1) % 1152921504606849959, transcripts[0][1])
    entries[3]["transcripts"] = transcripts
    broken["entries"] = entries
    assert verify_range(broken) is False
    shifted = dict(state)
    shifted["commitment"] = (state["commitment"][0], state["commitment"][1] * 2 % 2305843009213699919)
    assert verify_range(shifted) is False


def test_public_phase_ordering() -> None:
    params, keys = _params()
    state = begin_range(params, keys["public"], 5, 3, NONCE)
    with pytest.raises(ValueError):
        verify_range(state)
    with pytest.raises(ValueError):
        seal_range(state)
    state = add_bit(add_bit(add_bit(state)))
    with pytest.raises(ValueError):
        add_bit(state)
    sealed = seal_range(state)
    with pytest.raises(ValueError):
        add_bit(sealed)
    assert verify_range(sealed) is True
    assert decrypt_range(keys["secret"], params, sealed["commitment"]) == 5


def test_public_range_bounds() -> None:
    params, keys = _params()
    with pytest.raises(ValueError):
        begin_range(params, keys["public"], 256, 8, NONCE)
    with pytest.raises(ValueError):
        begin_range(params, keys["public"], 0, 0, NONCE)
    with pytest.raises(ValueError):
        begin_range(params, keys["public"], 0, 13, NONCE)
    with pytest.raises(ValueError):
        begin_range(params, keys["public"], 0, 8, b"short")
    state = begin_range(params, keys["public"], 255, 8, NONCE)
    for _ in range(8):
        state = add_bit(state)
    sealed = seal_range(state)
    assert verify_range(sealed) is True
    assert decrypt_range(keys["secret"], params, sealed["commitment"]) == 255