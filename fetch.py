#!/usr/bin/env python3
"""Retrieve and verify the original advisory snapshots."""

import csv
import hashlib
import sys
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent
COMMIT = "658ae1338b4ada1f085c39f0dc86fa234f87f640"

UPSTREAM = (
    "https://raw.githubusercontent.com/cisagov/CSAF/"
)

RAW = ROOT / "raw"
RAW.mkdir(exist_ok=True)

with (ROOT / "advisories.csv").open() as f:
    records = list(csv.DictReader(f))

failed = 0

for row in records:
    url = row["source"].replace(
        UPSTREAM + "develop/",
        UPSTREAM + COMMIT + "/",
        1,
    )

    name = Path(url).name

    try:
        with urlopen(url, timeout=30) as response:
            content = response.read()

        actual = hashlib.sha256(content).hexdigest()

        if actual != row["sha256"]:
            raise ValueError("SHA-256 mismatch")

        (RAW / name).write_bytes(content)
        print(f"OK: {name}")

    except Exception as exc:
        failed += 1
        print(f"FAIL: {name}: {exc}", file=sys.stderr)

print(f"\nVerified: {len(records) - failed}/{len(records)}")

if failed:
    sys.exit(1)
