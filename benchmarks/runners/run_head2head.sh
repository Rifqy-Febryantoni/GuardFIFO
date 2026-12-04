#!/usr/bin/env bash
set -euo pipefail

PY="${PYTHON:-python3}"
RUNNER="benchmarks/runners/run_suite.py"
OUT="results/guardfifo_head2head"

echo "=== [1/3] phase4b_h2h_filesearch (n=2, 5 policies = 10 runs) ==="
"$PY" "$RUNNER" --suite filesearch --run-name phase4b_h2h_filesearch --output-root "$OUT" \
  --seed 20264401 --iterations 2 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --data-dir /mnt/work/filesearch_linux \
  --policies baseline_lru,cache_ext_mru,cache_ext_sampling,cache_ext_s3fifo,cache_ext_as3fifo_v3

echo "=== [2/3] phase4b_h2h_twitter_c17 (n=2, 30s/60s, 6 policies = 12 runs) ==="
"$PY" "$RUNNER" --suite twitter --run-name phase4b_h2h_twitter_c17 --output-root "$OUT" \
  --seed 20264402 --iterations 2 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --clusters 17 --warmup-seconds 30 --runtime-seconds 60 \
  --policies baseline_lru,baseline_mglru,cache_ext_sampling,cache_ext_lhd,cache_ext_s3fifo,cache_ext_as3fifo_v3

echo "=== [3/3] phase4b_h2h_twitter_c34 (n=2, 30s/60s, 6 policies = 12 runs) ==="
"$PY" "$RUNNER" --suite twitter --run-name phase4b_h2h_twitter_c34 --output-root "$OUT" \
  --seed 20264403 --iterations 2 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --clusters 34 --warmup-seconds 30 --runtime-seconds 60 \
  --policies baseline_lru,baseline_mglru,cache_ext_sampling,cache_ext_lhd,cache_ext_s3fifo,cache_ext_as3fifo_v3

echo "=== RUNNING AUTHORITATIVE analyze.py ON PHASE 4B ==="
"$PY" analysis/analyze.py \
  --raw-root "$OUT" \
  --output docs/HEAD2HEAD_SUMMARY.md

echo "=== PHASE 4B HEAD-TO-HEAD COMPLETED CLEANLY ==="
