#!/usr/bin/env python3
"""CLI Mini-CyberChef: multi-layer text/encoding decoder for CTF challenges."""

import argparse
import base64
import codecs
import re
import sys
import urllib.parse
from typing import List, Optional, Tuple


def is_printable_text(data: bytes) -> bool:
    if not data:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.90


def try_hex(text: str) -> Optional[str]:
    cleaned = re.sub(r"\s+", "", text)
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) >= 4 and len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        raw = bytes.fromhex(cleaned)
        if is_printable_text(raw):
            return raw.decode("utf-8")
    return None


def try_binary(text: str) -> Optional[str]:
    bits = re.sub(r"\s+", "", text)
    if len(bits) >= 16 and len(bits) % 8 == 0 and re.fullmatch(r"[01]+", bits):
        raw = bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))
        if is_printable_text(raw):
            return raw.decode("utf-8")
    return None


def try_base64(text: str) -> Optional[str]:
    cleaned = re.sub(r"\s+", "", text)
    if len(cleaned) < 4 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", cleaned):
        return None
    pad = (-len(cleaned)) % 4
    candidate = cleaned + ("=" * pad)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(candidate.encode("ascii"))
            if raw and is_printable_text(raw):
                decoded = raw.decode("utf-8")
                if decoded != text:
                    return decoded
        except Exception:
            continue
    return None


def try_base32(text: str) -> Optional[str]:
    cleaned = re.sub(r"\s+", "", text).upper()
    if len(cleaned) < 8 or not re.fullmatch(r"[A-Z2-7=]+", cleaned):
        return None
    pad = (-len(cleaned)) % 8
    try:
        raw = base64.b32decode(cleaned + ("=" * pad))
        if raw and is_printable_text(raw):
            decoded = raw.decode("utf-8")
            if decoded != text:
                return decoded
    except Exception:
        return None
    return None


def try_url(text: str) -> Optional[str]:
    if "%" in text:
        decoded = urllib.parse.unquote(text)
        if decoded != text:
            return decoded
    return None


def auto_decode(text: str, max_depth: int = 8) -> List[Tuple[str, str]]:
    steps: List[Tuple[str, str]] = []
    current = text.strip()
    decoders = [
        ("URL", try_url),
        ("BINARY", try_binary),
        ("HEX", try_hex),
        ("BASE32", try_base32),
        ("BASE64", try_base64),
    ]
    for _ in range(max_depth):
        progressed = False
        for name, fn in decoders:
            result = fn(current)
            if result is not None and result != current:
                steps.append((name, result))
                current = result
                progressed = True
                break
        if not progressed:
            break
    return steps


def main() -> None:
    parser = argparse.ArgumentParser(description="CLI Mini-CyberChef auto-decoder")
    parser.add_argument("input", nargs="?", help="Encoded string (or read from stdin)")
    parser.add_argument("--rot13", action="store_true", help="Also display ROT13 output")
    parser.add_argument("--max-depth", type=int, default=8, help="Max recursive decoding layers")
    args = parser.parse_args()

    raw_input = args.input if args.input is not None else sys.stdin.read().strip()
    if not raw_input:
        parser.error("Provide an input string as argument or via stdin.")

    steps = auto_decode(raw_input, max_depth=args.max_depth)
    if steps:
        for idx, (method, value) in enumerate(steps, 1):
            print(f"[{idx}] {method} -> {value}")
    else:
        print("[INFO] Tidak ada lapisan encoding otomatis yang cocok.")

    if args.rot13:
        target = steps[-1][1] if steps else raw_input
        print(f"[ROT13] -> {codecs.decode(target, 'rot_13')}")


if __name__ == "__main__":
    main()
