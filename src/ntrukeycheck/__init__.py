"""Public interface for the sec8-ntru-keycheck exercise."""

from .keycheck import (
    DEFAULT_SET,
    ERROR,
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

__all__ = [
    "SETS",
    "DEFAULT_SET",
    "ERROR",
    "Q",
    "parameters",
    "multiply",
    "encode_public_key",
    "decode_public_key",
    "encode_private_key",
    "decode_private_key",
    "keygen",
    "check_key",
]