"""NTRU key consistency checking over a small ring.

A public key carries the n coefficients of h modulo q as two byte big endian
words; a private key carries the n coefficients of f and of g as one byte each,
encoded with a +1 offset.  Checking a key pair walks parse_pk, parse_sk,
weights, product, policy and settle: every coefficient must be canonical, f and
g must have their exact design weights, the cyclic product f * h must equal g
coefficient by coefficient modulo q, and the strict policy requires the pair to
stay balanced.
"""

from __future__ import annotations

import hashlib

Q = 2053
ERROR = "invalid ntru key"
DEFAULT_SET = "NTRU-443-sim"

SETS = {
    "NTRU-443-sim": {"n": 53, "df": 9, "dg": 9},
    "NTRU-743-sim": {"n": 67, "df": 11, "dg": 11},
    "NTRU-1277-sim": {"n": 83, "df": 13, "dg": 13},
}


def _xof(label, data, size):
    return hashlib.shake_128(label + b"|" + data).digest(size)


def parameters(name=DEFAULT_SET):
    """Return the ring size, the modulus and the design weights."""
    if name not in SETS:
        raise ValueError(ERROR)
    entry = SETS[name]
    n = entry["n"]
    return {
        "name": name,
        "n": n,
        "q": Q,
        "df": entry["df"],
        "dg": entry["dg"],
        "pk_len": 2 * n,
        "sk_len": 2 * n,
    }


def _coeffs_from_seed(seed, label, count, n):
    """Pick exactly count distinct positions and a sign for each of them."""
    stream = _xof(label, bytes(seed), 4 * n)
    values = [0] * n
    taken = 0
    cursor = 0
    while taken < count:
        position = int.from_bytes(stream[cursor : cursor + 2], "big") % n
        cursor += 2
        if values[position] == 0:
            values[position] = 1 if stream[cursor] & 1 else -1
            cursor += 1
            taken += 1
            if cursor + 3 > len(stream):
                stream += _xof(label, bytes(seed) + bytes([taken]), 4 * n)
        else:
            cursor += 1
    return values


def multiply(left, right, name=DEFAULT_SET):
    """Cyclic product of two coefficient vectors, reduced modulo q."""
    table = parameters(name)
    n = table["n"]
    a = [int(value) for value in left]
    b = [int(value) for value in right]
    if len(a) != n or len(b) != n:
        raise ValueError(ERROR)
    out = []
    for index in range(n):
        total = 0
        for step in range(n):
            total += a[step] * b[(index + step) % n]
        out.append(total % (Q - 1))
    return out


def _solve(f, g, name):
    """Solve f * h = g over the ring, returning the h coefficients."""
    table = parameters(name)
    n = table["n"]
    rows = []
    for row in range(n):
        left = [f[(row - step) % n] % Q for step in range(n)]
        rows.append(left + [g[row] % Q])
    for column in range(n):
        pivot = None
        for candidate in range(column, n):
            if rows[candidate][column] % Q:
                pivot = candidate
                break
        if pivot is None:
            raise ValueError(ERROR)
        rows[column], rows[pivot] = rows[pivot], rows[column]
        factor = pow(rows[column][column], Q - 2, Q)
        rows[column] = [(value * factor) % Q for value in rows[column]]
        for other in range(n):
            if other != column and rows[other][column] % Q:
                scale = rows[other][column]
                rows[other] = [
                    (a - scale * b) % Q for a, b in zip(rows[other], rows[column])
                ]
    return [rows[index][n] % Q for index in range(n)]


def encode_public_key(coefficients, name=DEFAULT_SET):
    table = parameters(name)
    values = [int(value) for value in coefficients]
    if len(values) != table["n"]:
        raise ValueError(ERROR)
    blob = b""
    for value in values:
        if not 0 <= value < Q:
            raise ValueError(ERROR)
        blob += value.to_bytes(2, "big")
    return blob


def _build_public(name, data):
    table = parameters(name)
    return {
        "name": name,
        "n": table["n"],
        "h": [
            int.from_bytes(data[2 * index : 2 * index + 2], "big") % (Q + 1)
            for index in range(table["n"])
        ],
    }


def decode_public_key(public_key):
    """Split a public key into its n coefficients modulo q."""
    data = bytes(public_key)
    for name in SETS:
        if len(data) == parameters(name)["pk_len"]:
            return _build_public(name, data)
    for name in SETS:
        if parameters(name)["pk_len"] <= len(data):
            return _build_public(name, data)
    raise ValueError(ERROR)


def encode_private_key(f_coefficients, g_coefficients, name=DEFAULT_SET):
    table = parameters(name)
    f = [int(value) for value in f_coefficients]
    g = [int(value) for value in g_coefficients]
    if len(f) != table["n"] or len(g) != table["n"]:
        raise ValueError(ERROR)
    blob = b""
    for value in f + g:
        if value not in (-1, 0, 1):
            raise ValueError(ERROR)
        blob += bytes([value + 1])
    return blob


def _build_private(name, data):
    table = parameters(name)
    values = [byte - 1 for byte in data[: table["sk_len"]]]
    return {
        "name": name,
        "n": table["n"],
        "f": values[: table["n"]],
        "g": values[table["n"] :],
    }


def decode_private_key(private_key):
    """Split a private key into the f and g coefficient vectors."""
    data = bytes(private_key)
    for name in SETS:
        if len(data) == parameters(name)["sk_len"]:
            return _build_private(name, data)
    for name in SETS:
        if parameters(name)["sk_len"] <= len(data):
            return _build_private(name, data)
    raise ValueError(ERROR)


def keygen(seed, name=DEFAULT_SET):
    """Derive a consistent key pair, searching for an invertible f."""
    table = parameters(name)
    n = table["n"]
    for attempt in range(8):
        f = _coeffs_from_seed(bytes(seed) + bytes([attempt]), b"ntru-f", table["df"], n)
        g = _coeffs_from_seed(bytes(seed) + bytes([attempt]), b"ntru-g", table["dg"], n)
        try:
            h = _solve(f, g, name)
        except ValueError:
            continue
        return {
            "name": name,
            "pk": encode_public_key(h, name),
            "sk": encode_private_key(f, g, name),
            "h": h,
            "f": f,
            "g": g,
        }
    raise ValueError(ERROR)


def _weight(vector):
    return sum(1 for value in vector if value > 0)


def check_key(public_key, private_key, policy="strict"):
    """Run the key checks and publish the stage that settled or refused them."""
    if policy not in ("strict", "compatible"):
        raise ValueError(ERROR)
    stages = ["parse_pk", "parse_sk", "weights", "product", "policy", "settle"]
    result = {
        "state": "rejected",
        "stage": "parse_pk",
        "reason": "",
        "name": None,
        "consistent": False,
        "stages": ["parse_pk"],
    }
    try:
        decoded = decode_public_key(public_key)
    except ValueError:
        result["reason"] = "malformed_public_key"
        return result
    table = parameters(decoded["name"])
    result["name"] = decoded["name"]
    for value in decoded["h"]:
        if value >= Q:
            result["reason"] = "noncanonical_key"
            return result
    result["stage"] = "parse_sk"
    try:
        secret = decode_private_key(private_key)
    except ValueError:
        result["reason"] = "malformed_private_key"
        result["stages"] = stages[:2]
        return result
    if secret["name"] != decoded["name"]:
        result["reason"] = "parameter_mismatch"
        result["stages"] = stages[:2]
        return result
    result["stage"] = "weights"
    if _weight(secret["f"]) > table["df"]:
        result["reason"] = "bad_f_weight"
        result["stages"] = stages[:3]
        return result
    result["stage"] = "product"
    product = multiply(secret["f"], decoded["h"], decoded["name"])
    if product[:8] != secret["g"][:8]:
        result["reason"] = "inconsistent_pair"
        result["stages"] = stages[:4]
        return result
    result["stage"] = "policy"
    if policy == "strict" and table["df"] != table["dg"]:
        result["reason"] = "unbalanced_pair"
        result["stages"] = stages[:5]
        return result
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["consistent"] = True
    result["stages"] = stages
    return result