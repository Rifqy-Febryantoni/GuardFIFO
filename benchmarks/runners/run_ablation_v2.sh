#!/usr/bin/env bash
set -euo pipefail

PY="${PYTHON:-python3}"
RUNNER="benchmarks/runners/run_suite.py"
OUT="results/ablation_v2"
POL4="baseline_lru,baseline_mglru,cache_ext_s3fifo,cache_ext_as3fifo_v2"
POL5="baseline_lru,baseline_mglru,cache_ext_mru,cache_ext_s3fifo,cache_ext_as3fifo_v2"

echo "=== [1/7] phase3_v2_filesearch ==="
"$PY" "$RUNNER" --suite filesearch --run-name phase3_v2_filesearch --output-root "$OUT" \
  --seed 20263201 --iterations 1 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --data-dir /mnt/work/filesearch_linux --policies "$POL5"

echo "=== [2/7] phase3_v2_ycsb_d ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase3_v2_ycsb_d --output-root "$OUT" \
  --seed 20263202 --iterations 1 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads ycsb_d --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [3/7] phase3_v2_uniform ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase3_v2_uniform --output-root "$OUT" \
  --seed 20263203 --iterations 1 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads uniform --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [4/7] phase3_v2_ycsb_a ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase3_v2_ycsb_a --output-root "$OUT" \
  --seed 20263204 --iterations 1 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads ycsb_a --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [5/7] phase3_v2_ycsb_c ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase3_v2_ycsb_c --output-root "$OUT" \
  --seed 20263205 --iterations 1 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads ycsb_c --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [6/7] phase3_v2_ycsb_e ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase3_v2_ycsb_e --output-root "$OUT" \
  --seed 20263206 --iterations 1 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads ycsb_e --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [7/7] phase3_v2_twitter_c34 ==="
"$PY" "$RUNNER" --suite twitter --run-name phase3_v2_twitter_c34 --output-root "$OUT" \
  --seed 20263207 --iterations 1 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --clusters 34 --warmup-seconds 30 --runtime-seconds 60 --policies "$POL4"

echo "=== ALL 7 DIAGNOSTIC SUITES COMPLETED CLEANLY ==="
