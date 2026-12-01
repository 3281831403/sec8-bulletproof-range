"""Range proof over encrypted bits with OR composed equality proofs.

A value is encrypted bit by bit with ElGamal, so each bit ciphertext
``(u_j, w_j) = (g^rj, g^bj * pk^rj)`` hides the bit while binding it.  For every
bit the prover shows that the ciphertext encrypts either zero or one: an OR of
two Chaum-Pedersen proofs that the discrete logarithms of the two halves agree,
one for ``w_j`` and one for ``w_j / g``.  The weighted product of the bit
ciphertexts is the commitment to the whole value, which the verifier recomputes
before checking the OR transcripts.
"""

from __future__ import annotations

import hashlib

_P = 2305843009213699919
_Q = 1152921504606849959
_G = 4
_MAX_BITS = 12


def _pow(base, exponent):
    return pow(base, exponent, _P)


def _check_params(params):
    if not isinstance(params, dict):
        raise ValueError("invalid parameters")
    if params.get("p") != _P or params.get("q") != _Q or params.get("g") != _G:
        raise ValueError("invalid parameters")
    return params


def _check_public(public):
    if type(public) is not int or not (1 < public < _P):
        raise ValueError("invalid public key")
    if _pow(public, _Q) != 1:
        raise ValueError("invalid public key")
    return public


def _check_scalar(value):
    if type(value) is not int or not (0 <= value < _Q):
        raise ValueError("invalid scalar")
    return value


def _check_group(value):
    if type(value) is not int or not (1 <= value < _P):
        raise ValueError("invalid ciphertext")
    return value


def setup(seed):
    """Derive the group parameters from a seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("invalid seed")
    return {"p": _P, "q": _Q, "g": _G}


def keygen(params, seed):
    """Derive an ElGamal key pair for the bit ciphertexts."""
    _check_params(params)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("invalid seed")
    secret = int.from_bytes(hashlib.sha256(b"range-secret|" + bytes(seed)).digest(), "big") % (_Q - 1) + 1
    return {"secret": secret, "public": _pow(_G, secret)}


def commit(params, public, value, blinding):
    """Encrypt a value as a binding commitment (g^r, g^value * pk^r)."""
    _check_params(params)
    public = _check_public(public)
    if type(value) is not int or not (0 <= value < (1 << _MAX_BITS)):
        raise ValueError("invalid value")
    blind = _check_scalar(blinding)
    return (_pow(_G, blind), _pow(_G, value) * _pow(public, blind) % _P)


def _bit_blinding(nonce, index):
    digest = hashlib.sha256(b"range-bit|" + bytes(nonce) + index.to_bytes(2, "big")).digest()
    return int.from_bytes(digest, "big") % _Q


def _derive(state, label, index):
    digest = hashlib.sha256(
        b"range-" + label + b"|" + state["nonce"] + index.to_bytes(2, "big")
    ).digest()
    return int.from_bytes(digest, "big") % _Q


def begin_range(params, public, value, bits, nonce):
    """Stage 1: validate the value and derive the per-bit blindings."""
    _check_params(params)
    public = _check_public(public)
    if type(bits) is not int or not (1 <= bits <= _MAX_BITS):
        raise ValueError("invalid bits")
    if type(value) is not int or not (0 <= value < (1 << bits)):
        raise ValueError("invalid value")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != 16:
        raise ValueError("invalid nonce")
    blindings = [_bit_blinding(nonce, index) for index in range(bits)]
    total = 0
    for index, blind in enumerate(blindings):
        total = (total + blind * (1 << index)) % _Q
    commitment = (_pow(_G, total), _pow(_G, value) * _pow(public, total) % _P)
    return {
        "phase": "opened",
        "params": params,
        "public": public,
        "bits": bits,
        "value": value,
        "nonce": bytes(nonce),
        "blindings": blindings,
        "commitment": commitment,
        "entries": [],
    }


def _statements(first, second):
    return [(first, second), (first, second * pow(_G, -1, _P) % _P)]


def add_bit(state):
    """Stage 2: append one bit ciphertext together with its OR transcript."""
    if not isinstance(state, dict) or state.get("phase") != "opened":
        raise ValueError("bad phase")
    index = len(state["entries"])
    if index >= state["bits"]:
        raise ValueError("all bits added")
    public = state["public"]
    blind = state["blindings"][index]
    bit = (state["value"] >> index) & 1
    first = _pow(_G, blind)
    second = _pow(_G, bit) * _pow(public, blind) % _P
    real = bit
    simulated = 1 - bit
    real_nonce = _derive(state, b"real", index)
    real_commitment = (_pow(_G, real_nonce), _pow(public, real_nonce))
    simulated_challenge = _derive(state, b"sim-e", index)
    simulated_response = _derive(state, b"sim-z", index)
    simulated_statement = _statements(first, second)[simulated]
    simulated_commitment = (
        _pow(_G, simulated_response) * pow(simulated_statement[0], -simulated_challenge, _P) % _P,
        _pow(public, simulated_response) * pow(simulated_statement[1], -simulated_challenge, _P) % _P,
    )
    commitments = [None, None]
    commitments[real] = real_commitment
    commitments[simulated] = simulated_commitment
    payload = b"range-or|" + bytes([index]) + str(first).encode() + b"|" + str(second).encode()
    for pair in commitments:
        payload += b"|" + str(pair[0]).encode() + b"|" + str(pair[1]).encode()
    challenge = int.from_bytes(hashlib.sha256(payload).digest(), "big") % _Q
    real_challenge = (challenge - simulated_challenge) % _Q
    real_response = (real_nonce + real_challenge * blind) % _Q
    transcripts = [None, None]
    transcripts[real] = (real_challenge, real_response)
    transcripts[simulated] = (simulated_challenge, simulated_response)
    advanced = dict(state)
    advanced["entries"] = state["entries"] + [
        {"index": index, "first": first, "second": second, "transcripts": transcripts}
    ]
    return advanced


def _entry_challenge(entry, public):
    payload = (
        b"range-or|"
        + bytes([entry["index"]])
        + str(entry["first"]).encode()
        + b"|"
        + str(entry["second"]).encode()
    )
    statements = _statements(entry["first"], entry["second"])
    for branch in range(2):
        challenge, response = entry["transcripts"][branch]
        first_point = _pow(_G, response) * pow(statements[branch][0], -challenge, _P) % _P
        second_point = (
            _pow(public, response)
            * pow(statements[branch][1], -challenge, _P)
            % _P
        )
        payload += b"|" + str(first_point).encode() + b"|" + str(second_point).encode()
    return int.from_bytes(hashlib.sha256(payload).digest(), "big") % _Q


def _is_scalar(value):
    return type(value) is int and 0 <= value < _Q


def _is_group(value):
    return type(value) is int and 1 <= value < _P


def _valid_entry(entry, public):
    """Recompute both OR branches and check the challenge-sum equation."""
    if not isinstance(entry, dict):
        return False
    index = entry.get("index")
    if type(index) is not int or not (0 <= index < _MAX_BITS):
        return False
    first = entry.get("first")
    second = entry.get("second")
    if not _is_group(first) or not _is_group(second):
        return False
    transcripts = entry.get("transcripts")
    if not isinstance(transcripts, (list, tuple)) or len(transcripts) != 2:
        return False
    statements = _statements(first, second)
    for branch in range(2):
        transcript = transcripts[branch]
        if not isinstance(transcript, (list, tuple)) or len(transcript) != 2:
            return False
        challenge, response = transcript
        if not _is_scalar(challenge) or not _is_scalar(response):
            return False
        first_point = _pow(_G, response) * pow(statements[branch][0], -challenge, _P) % _P
        second_point = (
            _pow(public, response)
            * pow(statements[branch][1], -challenge, _P)
            % _P
        )
        if not (_is_group(first_point) and _is_group(second_point)):
            return False
    challenge_sum = (transcripts[0][0] + transcripts[1][0]) % _Q
    if challenge_sum != _entry_challenge(entry, public):
        return False
    return True


def _aggregate(entries):
    first = 1
    second = 1
    for entry in entries:
        weight = 1 << entry["index"]
        first = first * pow(entry["first"], weight, _P) % _P
        second = second * pow(entry["second"], weight, _P) % _P
    return first, second


def seal_range(state):
    """Stage 3: fold the bit ciphertexts into the value commitment."""
    if not isinstance(state, dict):
        raise ValueError("bad phase")
    phase = state.get("phase")
    if phase == "sealed":
        # Sealing is idempotent: re-sealing must reproduce the same result.
        if len(state["entries"]) != state["bits"]:
            raise ValueError("incomplete range proof")
        if tuple(state.get("aggregate", ())) != tuple(state["commitment"]):
            raise ValueError("commitment mismatch")
        return state
    if phase != "opened":
        raise ValueError("bad phase")
    if len(state["entries"]) != state["bits"]:
        raise ValueError("incomplete range proof")
    aggregate = _aggregate(state["entries"])
    if aggregate != tuple(state["commitment"]):
        raise ValueError("commitment mismatch")
    sealed = dict(state)
    sealed["aggregate"] = aggregate
    sealed["phase"] = "sealed"
    return sealed


def verify_range(state):
    """Stage 4: check every bit transcript and the aggregate commitment."""
    if not isinstance(state, dict) or state.get("phase") != "sealed":
        raise ValueError("bad phase")
    public = state.get("public")
    if not _is_group(public) or _pow(public, _Q) != 1:
        return False
    entries = state.get("entries")
    bits = state.get("bits")
    if not isinstance(entries, list) or type(bits) is not int:
        return False
    if len(entries) != bits or not (1 <= bits <= _MAX_BITS):
        return False
    for position, entry in enumerate(entries):
        if not _valid_entry(entry, public) or entry["index"] != position:
            return False
    aggregate = _aggregate(entries)
    if aggregate != tuple(state["commitment"]):
        return False
    if tuple(state.get("aggregate", ())) != aggregate:
        return False
    return True


def decrypt_range(secret, params, commitment):
    """Recover the value from the commitment with the decryption key."""
    _check_params(params)
    if type(secret) is not int or not (1 <= secret < _Q):
        raise ValueError("invalid secret")
    if not isinstance(commitment, (tuple, list)) or len(commitment) != 2:
        raise ValueError("invalid commitment")
    first = _check_group(commitment[0])
    second = _check_group(commitment[1])
    target = second * pow(first, _Q - secret, _P) % _P
    for value in range(1 << _MAX_BITS):
        if _pow(_G, value) == target:
            return value
    raise ValueError("invalid commitment")