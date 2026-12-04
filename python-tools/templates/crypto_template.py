#!/usr/bin/env python3
"""Starter template for CTF Cryptography math & decoding puzzles."""

import math
from typing import Iterable


def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def int_to_bytes(n: int) -> bytes:
    length = max(1, (n.bit_length() + 7) // 8)
    return n.to_bytes(length, "big")


def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def modinv(a: int, m: int) -> int:
    return pow(a, -1, m)


def solve() -> None:
    sample = b"CTF{crypto_template_ready}"
    key = b"K"
    enc = xor_bytes(sample, key)
    dec = xor_bytes(enc, key)
    print("Decoded:", dec.decode())


if __name__ == "__main__":
    solve()
