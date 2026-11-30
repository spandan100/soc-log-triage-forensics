#!/usr/bin/env python3
"""Safe Static File Forensics: Hashes, Shannon Entropy & IOC Keyword Triage."""

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
from typing import Any


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def inspect_file(target: Path, ioc_path: Path) -> dict[str, Any]:
    raw = target.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    md5 = hashlib.md5(raw).hexdigest()
    entropy = round(shannon_entropy(raw), 3)
    iocs = json.loads(ioc_path.read_text(encoding="utf-8"))

    text_lower = raw.decode("utf-8", errors="ignore").lower()
    matched_keywords = [kw for kw in iocs.get("suspicious_keywords", []) if kw.lower() in text_lower]
    hash_hit = sha256 in set(iocs.get("malicious_sha256", []))

    return {
        "file": str(target),
        "size_bytes": len(raw),
        "sha256": sha256,
        "md5": md5,
        "shannon_entropy": entropy,
        "packed_or_encrypted_suspect": entropy >= 7.2,
        "ioc_hash_match": hash_hit,
        "matched_keywords": matched_keywords,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Static forensics triage on a file without executing it.")
    parser.add_argument("--file", required=True, type=Path)
    parser.add_argument("--iocs", required=True, type=Path)
    args = parser.parse_args()
    report = inspect_file(args.file, args.iocs)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
