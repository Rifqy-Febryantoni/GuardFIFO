#!/usr/bin/env bash
set -euo pipefail

PY="${PYTHON:-python3}"
RUNNER="benchmarks/runners/run_suite.py"
PS_RUNNER="benchmarks/runners/run_phase_shift_test.py"
OUT="results/guardfifo_main"
POL4="baseline_lru,baseline_mglru,cache_ext_s3fifo,cache_ext_as3fifo_v3"
POL5_FS="baseline_lru,baseline_mglru,cache_ext_mru,cache_ext_s3fifo,cache_ext_as3fifo_v3"
POL5_CPU="baseline_lru,baseline_mglru,cache_ext_fifo,cache_ext_s3fifo,cache_ext_as3fifo_v3"

echo "=== [1/10] phase4_v3_cpu_overhead (n=2, 5 policies x 2 cgroups = 20 runs) ==="
"$PY" "$RUNNER" --suite cpu_overhead --run-name phase4_v3_cpu_overhead --output-root "$OUT" \
  --seed 20264301 --iterations 2 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --target-dir /mnt/work/fio_dir --policies "$POL5_CPU"

echo "=== [2/10] phase4_v3_filesearch (n=3, 5 policies = 15 runs) ==="
"$PY" "$RUNNER" --suite filesearch --run-name phase4_v3_filesearch --output-root "$OUT" \
  --seed 20264302 --iterations 3 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --data-dir /mnt/work/filesearch_linux --policies "$POL5_FS"

echo "=== [3/10] phase4_v3_twitter_c34 (n=3, 30s/90s, 4 policies = 12 runs) ==="
"$PY" "$RUNNER" --suite twitter --run-name phase4_v3_twitter_c34 --output-root "$OUT" \
  --seed 20264303 --iterations 3 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --clusters 34 --warmup-seconds 30 --runtime-seconds 90 --policies "$POL4"

echo "=== [4/10] phase4_v3_twitter_c17 (n=3, 30s/90s, 4 policies = 12 runs) ==="
"$PY" "$RUNNER" --suite twitter --run-name phase4_v3_twitter_c17 --output-root "$OUT" \
  --seed 20264304 --iterations 3 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --clusters 17 --warmup-seconds 30 --runtime-seconds 90 --policies "$POL4"

echo "=== [5/10] phase4_v3_ycsb_d (n=3, 30s/60s, 4 policies = 12 runs) ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase4_v3_ycsb_d --output-root "$OUT" \
  --seed 20264305 --iterations 3 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads ycsb_d --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [6/10] phase4_v3_uniform (n=3, 30s/60s, 4 policies = 12 runs) ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase4_v3_uniform --output-root "$OUT" \
  --seed 20264306 --iterations 3 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads uniform --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [7/10] phase4_v3_ycsb_a (n=3, 30s/60s, 4 policies = 12 runs) ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase4_v3_ycsb_a --output-root "$OUT" \
  --seed 20264307 --iterations 3 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads ycsb_a --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [8/10] phase4_v3_ycsb_c (n=3, 30s/60s, 4 policies = 12 runs) ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase4_v3_ycsb_c --output-root "$OUT" \
  --seed 20264308 --iterations 3 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads ycsb_c --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [9/10] phase4_v3_ycsb_e (n=3, 30s/60s, 4 policies = 12 runs) ==="
"$PY" "$RUNNER" --suite ycsb_scaled --run-name phase4_v3_ycsb_e --output-root "$OUT" \
  --seed 20264309 --iterations 3 --cpu-mask 0,2 --no-smt-toggle --stop-on-error \
  --workloads ycsb_e --ycsb-branch leveldb-latency --warmup-seconds 30 --runtime-seconds 60 \
  --cgroup-mib 1024 --policies "$POL4"

echo "=== [10/10] phase4_v3_phase_shift (n=2, 5 policies = 10 runs) ==="
"$PY" "$PS_RUNNER" --run-name phase4_v3_phase_shift --output-root "$OUT" \
  --seed 20264310 --iterations 2 --cpu-mask 0,2

echo "=== RUNNING AUTHORITATIVE analyze.py ON PHASE 4 ==="
"$PY" analysis/analyze.py \
  --raw-root "$OUT" \
  --output docs/MAIN_EVAL_SUMMARY.md

echo "=== ALL 10 PHASE 4 SUITES COMPLETED CLEANLY ==="
