#!/usr/bin/env python3
"""Pre-packs first N requests of CloudPhysics w100 into dense 4KiB page indices (uint32)."""
import array
import struct
import subprocess
from pathlib import Path

TRACES_DIR = Path(__file__).resolve().parent / "traces"
SRC = TRACES_DIR / "w100.oracleGeneral.bin.zst"
OUT = TRACES_DIR / "w100_1.5m.u32"
LIMIT = 1_500_000

proc = subprocess.Popen(["zstd", "-dc", str(SRC)], stdout=subprocess.PIPE)
assert proc.stdout is not None
data = proc.stdout.read(24 * LIMIT)
proc.stdout.close()
proc.wait()

id_map = {}
pages = array.array("I")
next_id = 0
for ts, oid, sz, nxt in struct.iter_unpack("<I Q I q", data):
    idx = id_map.get(oid)
    if idx is None:
        idx = next_id
        id_map[oid] = idx
        next_id += 1
    pages.append(idx)

OUT.write_bytes(pages.tobytes())
print(f"Wrote {len(pages)} requests, {next_id} unique 4KiB pages ({next_id * 4096 / (1024**3):.2f} GiB) -> {OUT}")
