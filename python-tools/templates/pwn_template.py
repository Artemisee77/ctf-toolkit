#!/usr/bin/env python3
"""Starter template for CTF Binary/I-O challenge interaction (stdlib subprocess & socket)."""

import socket
import struct
import subprocess
from typing import Tuple


def p64(val: int) -> bytes:
    return struct.pack("<Q", val)


def u64(data: bytes) -> int:
    return struct.unpack("<Q", data.ljust(8, b"\x00")[:8])[0]


def run_local(binary: str, stdin_data: bytes) -> Tuple[bytes, bytes]:
    proc = subprocess.Popen(
        [binary],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.communicate(stdin_data, timeout=5)


def connect_tcp(host: str, port: int) -> socket.socket:
    return socket.create_connection((host, port), timeout=5)


if __name__ == "__main__":
    print("Configure local binary path or CTF challenge host:port in pwn_template.py")
