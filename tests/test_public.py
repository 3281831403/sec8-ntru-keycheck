"""Public smoke tests for NTRU key consistency checking."""

from __future__ import annotations

import pytest

from ntrukeycheck import (
    Q,
    SETS,
    check_key,
    decode_private_key,
    decode_public_key,
    encode_private_key,
    encode_public_key,
    keygen,
    multiply,
    parameters,
)

SEED = bytes(range(32))


def test_parameter_tables_and_key_sizes() -> None:
    expected = {
        "NTRU-443-sim": (53, 9, 9, 106, 106),
        "NTRU-743-sim": (67, 11, 11, 134, 134),
        "NTRU-1277-sim": (83, 13, 13, 166, 166),
    }
    for name, (n, df, dg, pk_len, sk_len) in expected.items():
        table = parameters(name)
        assert (table["n"], table["df"], table["dg"]) == (n, df, dg)
        assert table["q"] == Q == 2053
        assert (table["pk_len"], table["sk_len"]) == (pk_len, sk_len)
        keys = keygen(SEED, name)
        assert len(keys["pk"]) == pk_len and len(keys["sk"]) == sk_len
        assert check_key(keys["pk"], keys["sk"])["state"] == "accepted"
    with pytest.raises(ValueError):
        parameters("NTRU-9999")


def test_generated_pair_verifies() -> None:
    for name in SETS:
        keys = keygen(SEED, name)
        result = check_key(keys["pk"], keys["sk"])
        assert result["state"] == "accepted"
        assert result["stage"] == "settle"
        assert result["consistent"] is True
        assert result["stages"] == [
            "parse_pk",
            "parse_sk",
            "weights",
            "product",
            "policy",
            "settle",
        ]
        assert result["name"] == name
        h = decode_public_key(keys["pk"])["h"]
        f = decode_private_key(keys["sk"])["f"]
        g = decode_private_key(keys["sk"])["g"]
        assert multiply(f, h, name) == [value % Q for value in g]


def test_key_framing_is_exact() -> None:
    keys = keygen(SEED)
    table = parameters()
    longer = check_key(keys["pk"] + b"\x00", keys["sk"])
    assert longer["state"] == "rejected"
    assert longer["stage"] == "parse_pk"
    assert longer["reason"] == "malformed_public_key"
    short_key = check_key(keys["pk"][:-2], keys["sk"])
    assert short_key["state"] == "rejected"
    assert short_key["stage"] == "parse_pk"
    longer_sk = check_key(keys["pk"], keys["sk"] + b"\x00")
    assert longer_sk["state"] == "rejected"
    assert longer_sk["stage"] == "parse_sk"
    assert longer_sk["reason"] == "malformed_private_key"
    assert len(keys["pk"]) == table["pk_len"]
    with pytest.raises(ValueError):
        decode_public_key(keys["pk"][:-2])


def test_coefficients_must_be_canonical_ternary() -> None:
    keys = keygen(SEED)
    table = parameters()
    raw_public = bytearray(keys["pk"])
    raw_public[8:10] = Q.to_bytes(2, "big")
    refused = check_key(bytes(raw_public), keys["sk"])
    assert refused["state"] == "rejected"
    assert refused["stage"] == "parse_pk"
    assert refused["reason"] == "noncanonical_key"
    with pytest.raises(ValueError):
        encode_public_key([Q] + [0] * (table["n"] - 1), "NTRU-443-sim")
    raw = bytearray(keys["sk"])
    raw[3] = 0x07
    bad_secret = check_key(keys["pk"], bytes(raw))
    assert bad_secret["state"] == "rejected"
    assert bad_secret["stage"] == "parse_sk"
    assert bad_secret["reason"] == "malformed_private_key"


def test_design_weights_and_product_are_enforced() -> None:
    keys = keygen(SEED)
    table = parameters()
    f = decode_private_key(keys["sk"])["f"]
    g = decode_private_key(keys["sk"])["g"]
    shifted = list(f)
    shifted[next(index for index, value in enumerate(shifted) if value)] = 0
    light = check_key(keys["pk"], encode_private_key(shifted, g, "NTRU-443-sim"))
    assert light["state"] == "rejected"
    assert light["stage"] == "weights"
    assert light["reason"] == "bad_f_weight"
    other_g = list(g)
    swap = next(index for index, value in enumerate(other_g) if value == 0)
    other_g[swap] = 1
    heavy = check_key(keys["pk"], encode_private_key(f, other_g, "NTRU-443-sim"))
    assert heavy["state"] == "rejected"
    assert heavy["stage"] in ("weights", "product")
    mismatched = list(g)
    pivot = next(index for index, value in enumerate(mismatched) if value)
    mismatched[pivot] = -mismatched[pivot]
    broken = check_key(keys["pk"], encode_private_key(f, mismatched, "NTRU-443-sim"))
    assert broken["state"] == "rejected"
    assert broken["stage"] == "product"
    assert broken["reason"] == "inconsistent_pair"
    assert "settle" not in broken["stages"]
    assert decode_private_key(keys["sk"])["n"] == table["n"]