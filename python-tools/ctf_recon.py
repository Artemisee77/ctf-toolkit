#!/usr/bin/env python3
"""Local CTF artifact & file analyzer orchestrator (metadata, hash, entropy, flaghunt)."""

import argparse
import hashlib
import math
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
FLAGHUNT_BIN = ROOT_DIR / "rust-tools" / "flaghunt" / "target" / "release" / "flaghunt"


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def inspect_file(path: Path) -> None:
    size = path.stat().st_size
    sha256 = hashlib.sha256()
    sample = bytearray()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            sha256.update(chunk)
            if len(sample) < 1024 * 1024:
                sample.extend(chunk[: (1024 * 1024) - len(sample)])

    file_type = "unknown"
    try:
        res = subprocess.run(["file", "-b", str(path)], capture_output=True, text=True, check=False)
        if res.returncode == 0:
            file_type = res.stdout.strip()
    except FileNotFoundError:
        pass

    print(f"[FILE]    {path}")
    print(f"[SIZE]    {size} bytes")
    print(f"[TYPE]    {file_type}")
    print(f"[SHA256]  {sha256.hexdigest()}")
    print(f"[ENTROPY] {shannon_entropy(bytes(sample)):.4f} bits/byte")


def run_flaghunt(target: Path, pattern: str, magic: bool) -> None:
    if not FLAGHUNT_BIN.exists():
        print(f"[WARN] Binary flaghunt belum dibangun di {FLAGHUNT_BIN}. Jalankan `make rust`.")
        return
    cmd = [str(FLAGHUNT_BIN), str(target), "-p", pattern]
    if magic:
        cmd.append("--magic")
    print(f"[RUN]     {' '.join(cmd)}")
    subprocess.run(cmd, check=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF Artifact Auto-Recon Orchestrator")
    parser.add_argument("target", help="File atau direktori challenge yang akan dianalisis")
    parser.add_argument("-p", "--pattern", default=r"CTF\{[^}\r\n]{1,200}\}", help="Pola regex flag")
    parser.add_argument("-m", "--magic", action="store_true", help="Aktifkan deteksi magic bytes")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target tidak ditemukan: {target}", file=sys.stderr)
        sys.exit(1)

    if target.is_file():
        inspect_file(target)
    else:
        count = sum(1 for p in target.rglob("*") if p.is_file())
        print(f"[DIR]     {target} ({count} file)")

    run_flaghunt(target, args.pattern, args.magic)


if __name__ == "__main__":
    main()
