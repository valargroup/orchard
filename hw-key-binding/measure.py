#!/usr/bin/env python3
"""Run a built Hinoki benchmark binary and summarize it as one JSON record.

Runs with one Rayon thread and Hinoki's trace on, then reports median prove
time, verify time and proof size over the measured runs (run 0 is a warm-up),
plus the layout line and the witness split that Hinoki prints.

Usage: measure.py <label> <bench-binary>
"""

import json
import os
import re
import statistics
import subprocess
import sys


def main():
    label, binary = sys.argv[1], sys.argv[2]
    env = dict(os.environ, RAYON_NUM_THREADS="1", HALO2_FULL_BITZ_TRACE="1")
    output = subprocess.run(
        [binary], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, check=True
    ).stdout.splitlines()
    runs = [dict(re.findall(r"(\w+)=([\d.]+)", l)) for l in output if re.match(r"\w+ run=\d+", l)]
    measured = [r for r in runs if r["run"] != "0"]
    trace = next(l for l in output if l.startswith("separated binary witness"))
    record = {
        "label": label,
        "samples": len(measured),
        "median_prove_ms": statistics.median(float(r["synthesis_prove_ms"]) for r in measured),
        "median_verify_ms": statistics.median(float(r["decode_verify_ms"]) for r in measured),
        "median_proof_bytes": statistics.median(int(r["bytes"]) for r in measured),
        "max_proof_bytes": max(int(r["bytes"]) for r in measured),
        "layout": next(l for l in output if "layout packed_words" in l),
        "witness_bits": {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", trace)},
    }
    print(json.dumps(record, indent=2))


if __name__ == "__main__":
    main()
