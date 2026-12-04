#!/usr/bin/env python3
"""
Statistical analyzer for GuardFIFO and baseline page cache eviction experiments.

Reads ONLY raw JSON files under lab_workspace/raw_results/, verifies live SHA-256 hashes,
computes descriptive statistics, strictly separates Kelas Generik vs Kelas Berinformasi Aplikasi,
and writes lab_workspace/01_BASELINE_RESULTS.md.
"""

import argparse
import hashlib
import json
import math
import statistics
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
LAB_ROOT = REPO_ROOT
RAW_RESULTS_ROOT = LAB_ROOT / "raw_results"
DEFAULT_OUT_MD = LAB_ROOT / "01_BASELINE_RESULTS.md"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def summarize(vals: List[float]) -> Dict[str, float]:
    n = len(vals)
    mean = statistics.fmean(vals)
    std = statistics.stdev(vals) if n >= 2 else 0.0
    med = statistics.median(vals)
    return {
        "n": n,
        "mean": mean,
        "std": std,
        "median": med,
        "min": min(vals),
        "max": max(vals),
    }


def pct_delta(val: float, base: Optional[float], higher_is_better: bool = True) -> str:
    if base is None or base == 0:
        return "N/A"
    diff = ((val - base) / base) * 100.0
    sign = "+" if diff >= 0 else ""
    return f"{sign}{diff:.2f}%"


def primary_metric_for_suite(suite: str) -> Tuple[str, str, bool]:
    """Returns (metric_key, display_unit, higher_is_better)."""
    if suite == "filesearch":
        return ("runtime_sec", "Runtime (s, lower=better)", False)
    if suite == "cpu_overhead":
        return ("read_iops", "Read IOPS (higher=better)", True)
    return ("throughput_avg", "Total Throughput (ops/s, higher=better)", True)


def collect_runs(raw_root: Path) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    all_records: List[Dict[str, Any]] = []
    file_registry: List[Dict[str, Any]] = []

    for results_file in sorted(raw_root.glob("*/results.json")):
        suite_dir = results_file.parent
        manifest_file = suite_dir / "manifest.json"
        summary_file = suite_dir / "summary.json"
        res_hash = sha256_file(results_file)
        man_hash = sha256_file(manifest_file) if manifest_file.exists() else None
        manifest = json.loads(manifest_file.read_text()) if manifest_file.exists() else {}
        summary = json.loads(summary_file.read_text()) if summary_file.exists() else {}

        records = json.loads(results_file.read_text())
        file_registry.append({
            "run_name": suite_dir.name,
            "suite": manifest.get("suite", "unknown"),
            "seed": manifest.get("seed"),
            "results_path": str(results_file),
            "results_sha256": res_hash,
            "manifest_path": str(manifest_file) if manifest_file.exists() else None,
            "manifest_sha256": man_hash,
            "total_records": len(records),
            "ok_records": sum(1 for r in records if r.get("status") == "OK"),
            "failed_records": sum(1 for r in records if r.get("status") != "OK"),
            "dmesg_flagged": summary.get("dmesg_audit", {}).get("flagged_count"),
            "dmesg_log": summary.get("dmesg_audit", {}).get("dmesg_log_path"),
        })
        for rec in records:
            rec["_source_file"] = str(results_file)
            rec["_source_sha256"] = res_hash
            rec["_run_name"] = suite_dir.name
            all_records.append(rec)

    return all_records, file_registry


def format_generic_section(records: List[Dict[str, Any]]) -> str:
    lines: List[str] = []
    lines.append("## 2. Kelas Generik (Tanpa Informasi/Hint Aplikasi)\n")

    by_suite_bench: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        if r.get("comparison_class") == "generic" and r.get("status") == "OK":
            by_suite_bench[(r["suite"], r["benchmark"])].append(r)

    if not by_suite_bench:
        lines.append("_Belum ada data Kelas Generik._\n")
        return "\n".join(lines)

    for (suite, bench) in sorted(by_suite_bench.keys()):
        group = by_suite_bench[(suite, bench)]
        metric_key, metric_label, higher_better = primary_metric_for_suite(suite)
        sources = sorted({(r["_source_file"], r["_source_sha256"]) for r in group})

        by_policy: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in group:
            by_policy[r["policy_id"]].append(r)

        stats_map: Dict[str, Dict[str, float]] = {}
        for pid, recs in by_policy.items():
            vals = [float(r["results"][metric_key]) for r in recs if metric_key in r.get("results", {})]
            if vals:
                stats_map[pid] = summarize(vals)

        base_lru = stats_map.get("baseline_lru", {}).get("mean")
        base_mglru = stats_map.get("baseline_mglru", {}).get("mean")

        lines.append(f"### 2.{suite} — `{bench}`")
        for sf, sh in sources:
            lines.append(f"- Sumber: `{sf}` | SHA-256: `{sh}`")

        if suite == "cpu_overhead":
            lines.append("")
            lines.append("| Policy | n | Read IOPS (mean ± std) | BW (MiB/s) | Avg Lat (us) | p99 Lat (us) | CPU Sum (%) | CPU%/MIOP | Δ IOPS vs LRU |")
            lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
            order = sorted(by_policy.keys(), key=lambda k: stats_map[k]["mean"], reverse=True)
            for pid in order:
                recs = by_policy[pid]
                s_iops = summarize([r["results"]["read_iops"] for r in recs])
                s_bw = summarize([r["results"]["read_bw_kib_s"] / 1024.0 for r in recs])
                s_lat = summarize([r["results"]["read_lat_mean_ns"] / 1000.0 for r in recs])
                s_p99 = summarize([r["results"]["read_lat_p99_ns"] / 1000.0 for r in recs])
                s_cpu = summarize([r["results"]["cpu_usage_pct_sum"] for r in recs])
                s_cpum = summarize([r["results"]["cpu_pct_per_miop"] for r in recs if r["results"].get("cpu_pct_per_miop") is not None])
                lines.append(
                    f"| `{pid}` | {s_iops['n']} | {s_iops['mean']:.1f} ± {s_iops['std']:.1f} | "
                    f"{s_bw['mean']:.2f} | {s_lat['mean']:.2f} | {s_p99['mean']:.2f} | "
                    f"{s_cpu['mean']:.2f} | {s_cpum['mean']:.2f} | {pct_delta(s_iops['mean'], base_lru, True)} |"
                )
            lines.append("")
        elif suite == "filesearch":
            lines.append("")
            lines.append(f"| Policy | n | {metric_label} (mean ± std) | Median | Min | Max | Δ vs Linux LRU | Δ vs Linux MGLRU |")
            lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
            order = sorted(stats_map.keys(), key=lambda k: stats_map[k]["mean"], reverse=False)
            for pid in order:
                st = stats_map[pid]
                lines.append(
                    f"| `{pid}` | {st['n']} | {st['mean']:.3f} ± {st['std']:.3f} | "
                    f"{st['median']:.3f} | {st['min']:.3f} | {st['max']:.3f} | "
                    f"{pct_delta(st['mean'], base_lru, False)} | {pct_delta(st['mean'], base_mglru, False)} |"
                )
            lines.append("")
        else:
            lines.append("")
            lines.append(f"| Policy | n | {metric_label} (mean ± std) | Median | Read Avg Lat (us) | Read p99 Lat (us) | Δ vs Linux LRU | Δ vs Linux MGLRU |")
            lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
            order = sorted(stats_map.keys(), key=lambda k: stats_map[k]["mean"], reverse=True)
            for pid in order:
                st = stats_map[pid]
                recs = by_policy[pid]
                lat_avg = summarize([r["results"]["latency_avg"] / 1000.0 for r in recs])
                lat_p99 = summarize([r["results"]["latency_p99"] / 1000.0 for r in recs])
                lines.append(
                    f"| `{pid}` | {st['n']} | {st['mean']:.2f} ± {st['std']:.2f} | "
                    f"{st['median']:.2f} | {lat_avg['mean']:.2f} | {lat_p99['mean']:.2f} | "
                    f"{pct_delta(st['mean'], base_lru, True)} | {pct_delta(st['mean'], base_mglru, True)} |"
                )
            lines.append("")

    return "\n".join(lines)


def format_app_informed_section(records: List[Dict[str, Any]]) -> str:
    lines: List[str] = []
    lines.append("## 3. Kelas Berinformasi Aplikasi (Memanfaatkan Hint / Struktur Aplikasi)\n")

    by_bench: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        if r.get("comparison_class") == "app_informed" and r.get("status") == "OK":
            by_bench[r["benchmark"]].append(r)

    if not by_bench:
        lines.append("_Belum ada data Kelas Berinformasi Aplikasi._\n")
        return "\n".join(lines)

    for bench in sorted(by_bench.keys()):
        group = by_bench[bench]
        sources = sorted({(r["_source_file"], r["_source_sha256"]) for r in group})
        by_policy: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in group:
            by_policy[r["policy_id"]].append(r)

        tot_map = {
            pid: summarize([r["results"]["throughput_avg"] for r in recs])
            for pid, recs in by_policy.items()
        }
        read_map = {
            pid: summarize([r["results"].get("read_throughput_avg", 0.0) for r in recs])
            for pid, recs in by_policy.items()
        }
        scan_map = {
            pid: summarize([r["results"].get("scan_throughput_avg", 0.0) for r in recs])
            for pid, recs in by_policy.items()
        }
        base_lru_tot = tot_map.get("baseline_lru", {}).get("mean")
        base_lru_read = read_map.get("baseline_lru", {}).get("mean")

        lines.append(f"### 3.1 `{bench}`")
        for sf, sh in sources:
            lines.append(f"- Sumber: `{sf}` | SHA-256: `{sh}`")
        lines.append("")
        lines.append("| Policy / Hint | n | Total Thr (ops/s) | Read Thr (ops/s) | Scan Thr (ops/s) | Read Avg Lat (us) | Read p99 Lat (us) | Δ Total vs LRU | Δ Read vs LRU |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")

        order = sorted(tot_map.keys(), key=lambda k: tot_map[k]["mean"], reverse=True)
        for pid in order:
            recs = by_policy[pid]
            st_t = tot_map[pid]
            st_r = read_map[pid]
            st_s = scan_map[pid]
            lat_avg = summarize([r["results"]["latency_avg"] / 1000.0 for r in recs])
            lat_p99 = summarize([r["results"]["latency_p99"] / 1000.0 for r in recs])
            lines.append(
                f"| `{pid}` | {st_t['n']} | {st_t['mean']:.2f} ± {st_t['std']:.2f} | "
                f"{st_r['mean']:.2f} ± {st_r['std']:.2f} | {st_s['mean']:.2f} ± {st_s['std']:.2f} | "
                f"{lat_avg['mean']:.2f} | {lat_p99['mean']:.2f} | "
                f"{pct_delta(st_t['mean'], base_lru_tot, True)} | {pct_delta(st_r['mean'], base_lru_read, True)} |"
            )
        lines.append("")

    return "\n".join(lines)


def format_failed_section(records: List[Dict[str, Any]]) -> str:
    failed = [r for r in records if r.get("status") != "OK"]
    lines = ["## 4. Infrastructure Failure Log\n"]
    if not failed:
        lines.append("Tidak ada run yang gagal (`INFRA_FAILED = 0`).\n")
        return "\n".join(lines)
    lines.append("| Suite | Unit ID | Status | Sumber | Error |")
    lines.append("|---|---|---|---|---|")
    for r in failed:
        err = (r.get("error") or "").replace("\n", " ")[:180]
        lines.append(f"| `{r['suite']}` | `{r['unit_id']}` | `{r['status']}` | `{r['_source_file']}` | `{err}` |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze raw cache_ext JSON results")
    parser.add_argument("--raw-root", type=Path, default=RAW_RESULTS_ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUT_MD)
    args = parser.parse_args()

    records, registry = collect_runs(args.raw_root)

    md: List[str] = []
    md.append("# GuardFIFO Evaluation Summary\n")
    md.append(f"- **Dihasilkan oleh:** `analysis/analyze.py` (SHA-256: `{sha256_file(Path(__file__).resolve())}`)")
    md.append(f"- **Waktu Generasi (UTC):** `{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`")
    md.append(f"- **Total Run Terbaca:** `{len(records)}` (`OK={sum(1 for r in records if r.get('status') == 'OK')}`, `FAILED={sum(1 for r in records if r.get('status') != 'OK')}`)\n")

    md.append("## 1. Inventaris File Hasil Mentah & Verifikasi SHA-256\n")
    md.append("| Run Name | Suite | Seed | OK / Total | dmesg Flagged | File JSON & SHA-256 |")
    md.append("|---|---|---:|---:|---:|---|")
    for f in registry:
        md.append(
            f"| `{f['run_name']}` | `{f['suite']}` | `{f['seed']}` | "
            f"{f['ok_records']}/{f['total_records']} | {f['dmesg_flagged']} | "
            f"`{f['results_path']}`<br>`{f['results_sha256']}` |"
        )
    md.append("")

    md.append(format_generic_section(records))
    md.append(format_app_informed_section(records))
    md.append(format_failed_section(records))

    content = "\n".join(md)
    args.output.write_text(content)
    print(content)
    print(f"\n[analyze.py] Saved report to {args.output} (SHA-256: {sha256_file(args.output)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
