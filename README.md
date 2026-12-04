# GuardFIFO: Adaptive Multi-FIFO Page Cache Eviction Policy for Linux eBPF

**GuardFIFO** is an adaptive Linux page cache eviction policy built on top of the [`cache_ext`](https://github.com/cache-ext/cache_ext) eBPF framework (SOSP 2025). It operates purely on generic kernel signals (no application hints required) and adapts automatically across diverse cache access patterns — including one-hit scans, looping sequential scans exceeding RAM, skewed/hot database workloads, and dynamic phase shifts.

![GuardFIFO Architecture](docs/figures/guardfifo_architecture.png)

---

## Design Overview

Static page cache eviction policies exhibit strong rank reversal across workloads: MRU excels on looping scans (`filesearch`) but degrades severely on databases, whereas S3-FIFO filters one-hit floods effectively but thrashes on looping scans and incurs hit-path CPU overhead on in-RAM workloads.

GuardFIFO builds on a single unified Multi-FIFO foundation (`Small Queue`, `Main Queue`, `Ghost List`) with four core mechanisms:

1. **Dynamic Queue Sizing (`Window Feedback Controller`):** Every evaluation window (`cache_size / 2` evictions), the controller adjusts `Small Queue` between `5%` and `10%` based on the ghost-hit ratio, always preserving `90%–95%` of RAM for `Main Queue`.
2. **Reversible Looping-Scan Guard:** When cyclic thrashing is detected (`Main >= 70%`, `ghost_hit >= 55%`, and in-cache `reuse <= 3%`), GuardFIFO switches `Small Queue` admission from `TAIL` to `HEAD` (MRU-like eviction of scan pages) while shielding `Main Queue`. It automatically reverts to normal `TAIL` admission when temporal locality returns (`Small reuse >= 15%`) or after 3 idle windows.
3. **Low-Overhead Hit Path (`Fast-Exit`):** On `folio_accessed`, saturated hot pages (`freq == 3`) already recorded in the current epoch return immediately with zero writes and zero atomic operations.
4. **Bounded 2-Pass Eviction:** Main-queue eviction scans are capped at 2 passes plus a clean-page fallback using `bpf_cache_ext_list_iterate_extended` (no random sampling), bounding eviction tail latency (`p99`).

---

## Preliminary Evaluation Summary (13 Benchmarks)

GuardFIFO was evaluated in same-session randomized runs against native Linux baselines (`Linux LRU`, `Linux MGLRU`) and static `cache_ext` eBPF policies (`FIFO`, `MRU`, `LFU/sampling`, `LHD`, `S3-FIFO`) across 9 core + phase-shift workloads and 4 external unseen benchmarks (`PostgreSQL pgbench`, `Filebench webserver`, `CloudPhysics w100`, `DuckDB TPC-H`) using the exact same frozen binary without parameter changes.

![GuardFIFO Overall Results](docs/figures/guardfifo_overall_results.png)

*Note on raw logs:* In the archived `results/*/results.json` files, the final frozen GuardFIFO binary is recorded under its experiment identifier `cache_ext_as3fifo_v3` (with earlier iterative prototypes recorded as `cache_ext_as3fifo` and `cache_ext_as3fifo_v2`). Raw JSON files are preserved unmodified so all reported numbers and SHA-256 digests remain reproducible via `analysis/analyze.py`.

---

## Repository Structure

```text
GuardFIFO/
├── policies/
│   ├── guardfifo/                 # Final GuardFIFO eBPF policy (guardfifo.bpf.c, guardfifo.c, Makefile)
│   ├── prototypes/                # Earlier iterative designs (v1, v2) used in ablation experiments
│   └── baselines/                 # Baseline cache_ext eBPF policies used in evaluation (GPL-2.0)
├── benchmarks/
│   ├── cache_ext_bench/           # Benchmark drivers from cache_ext (filesearch, Twitter, LevelDB, fio)
│   ├── runners/                   # Evaluation runners (main suite, phase-shift, and external unseen suite)
│   ├── external/                  # Buffered pread trace replayer (trace_replayer.c) & trace prep script
│   └── configs/                   # Frozen experiment plans (JSON)
├── analysis/
│   ├── analyze.py                 # Statistical aggregation and SHA-256 verification from raw JSONs
│   ├── generate_guardfifo_diagram.py
│   └── generate_overall_summary.py
├── results/
│   ├── baseline/                  # Baseline reproduction across cache_ext policies
│   ├── ablation_v1/               # Prototype v1 pilot results
│   ├── ablation_v2/               # Prototype v2 diagnostic results
│   ├── guardfifo_main/            # Main GuardFIFO evaluation (10 suites incl. phase_shift & fio)
│   ├── guardfifo_head2head/       # Head-to-head all-eBPF evaluation (filesearch, Twitter c17/c34)
│   └── guardfifo_unseen/          # Out-of-sample evaluation (PostgreSQL, DuckDB, Filebench, CloudPhysics)
└── docs/
    └── figures/                   # Architecture diagram and evaluation plots
```

---

## Prerequisites & Build

GuardFIFO requires a Linux kernel patched with `cache_ext` (kernel `6.6.8-cache-ext+` with cgroup v2 and BTF enabled), `clang-14`, `bpftool`, and `libbpf`. Please follow the kernel installation instructions from the upstream [`cache_ext`](https://github.com/cache-ext/cache_ext) repository first.

### Building GuardFIFO

```bash
cd policies/guardfifo
# Optional: point CACHE_EXT_DIR to your local cache_ext checkout if vmlinux.h is already built there
make CACHE_EXT_DIR=/path/to/cache_ext
```

### Running GuardFIFO on a Cgroup

```bash
sudo ./policies/guardfifo/guardfifo.out \
  --watch_dir /path/to/workload_data \
  --cgroup_size $((1024 * 1024 * 1024)) \
  --cgroup_path /sys/fs/cgroup/cache_ext_test
```

### Reproducing Analysis & Figures

```bash
python3 analysis/analyze.py --raw-root results/guardfifo_main --output /tmp/guardfifo_summary.md
python3 analysis/generate_overall_summary.py
python3 analysis/generate_guardfifo_diagram.py
```

---

## Acknowledgments & References

- Upstream framework and baseline policies: T. Zussman et al., *"cache_ext: Customizing the Page Cache with eBPF"*, ACM SOSP 2025 ([github.com/cache-ext/cache_ext](https://github.com/cache-ext/cache_ext)).
- Foundational cache replacement literature: Chou & DeWitt (VLDB 1985), O'Neil et al. (SIGMOD 1993), Kim et al. (UBM, OSDI 2000), Jiang & Zhang (LIRS, SIGMETRICS 2002), Megiddo & Modha (ARC, FAST 2003), and Yang et al. (S3-FIFO, SOSP 2023).
