#!/usr/bin/env python3
"""
Fair randomized Phase-Shift benchmark (Looping Scan -> Hot-Subset Locality)
inside a single continuous cgroup + policy loader lifecycle.

Proves empirically whether cache_ext_as3fifo_v3's Looping-Scan Guard both
activates during Phase A (1.5 GiB looping scan > 1 GiB cache) AND cleanly
deactivates during Phase B (hot subset < 1 GiB repeated scans) without app hints.
"""

import argparse
import hashlib
import json
import os
import random
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_suite as rs

POLICIES = [
    {"id": "baseline_lru", "kind": "baseline", "mglru": False, "loader": None},
    {"id": "baseline_mglru", "kind": "baseline", "mglru": True, "loader": None},
    {"id": "cache_ext_mru", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_mru.out"},
    {"id": "cache_ext_s3fifo", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_s3fifo.out", "needs_cgroup_size": True},
    rs.AS3FIFO_V3_POLICY,
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-name", default="phase4_v3_phase_shift")
    parser.add_argument("--output-root", type=Path, default=rs.LAB_ROOT / "raw_results_phase4_v3")
    parser.add_argument("--seed", type=int, default=20264310)
    parser.add_argument("--iterations", type=int, default=2)
    parser.add_argument("--cpu-mask", default="0,2")
    parser.add_argument("--data-dir", default="/mnt/work/filesearch_linux")
    parser.add_argument("--hot-subdir", default="drivers/net")
    parser.add_argument("--scan-passes", type=int, default=5)
    parser.add_argument("--hot-passes", type=int, default=25)
    args = parser.parse_args()

    rs.acquire_lock(args.run_name)

    def _sig_handler(signum, frame):
        rs.release_lock()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    try:
        sys_info = rs.check_kernel_and_system()
        suite_dir = args.output_root / args.run_name
        suite_dir.mkdir(parents=True, exist_ok=True)
        hot_dir = str(Path(args.data_dir) / args.hot_subdir)
        if not Path(hot_dir).exists():
            raise FileNotFoundError(f"Hot subdir missing: {hot_dir}")

        units = []
        for p in POLICIES:
            for it in range(1, args.iterations + 1):
                units.append({
                    "unit_id": f"phase_shift__{p['id']}__iter{it}",
                    "policy": p,
                    "iteration": it,
                    "cgroup_size_bytes": 1 * rs.GiB,
                })
        rng = random.Random(args.seed)
        rng.shuffle(units)
        for idx, u in enumerate(units, start=1):
            u["execution_order"] = idx

        manifest = {
            "run_name": args.run_name,
            "suite": "phase_shift",
            "seed": args.seed,
            "iterations": args.iterations,
            "cpu_mask": args.cpu_mask,
            "data_dir": args.data_dir,
            "hot_dir": hot_dir,
            "scan_passes": args.scan_passes,
            "hot_passes": args.hot_passes,
            "script_sha256": rs.sha256_file(Path(__file__).resolve()),
            "system_pre_run": sys_info,
            "execution_plan": [
                {"order": u["execution_order"], "unit_id": u["unit_id"], "policy_id": u["policy"]["id"], "iteration": u["iteration"]}
                for u in units
            ],
        }
        rs.atomic_write_json(suite_dir / "manifest.json", manifest)

        results = []
        for u in units:
            p = u["policy"]
            cg = rs.DEFAULT_CGROUP_CACHE_EXT if p["kind"] == "cache_ext" else rs.DEFAULT_CGROUP_BASELINE
            policy_proc = None
            rec = {
                "unit_id": u["unit_id"],
                "suite": "filesearch",
                "comparison_class": "generic",
                "benchmark": "phase_shift_scan_to_hot",
                "policy_id": p["id"],
                "policy_kind": p["kind"],
                "mglru_enabled": p["mglru"],
                "loader": p.get("loader"),
                "iteration": u["iteration"],
                "cgroup_size_bytes": u["cgroup_size_bytes"],
                "cpu_mask": args.cpu_mask,
                "started_utc": rs.utc_now(),
                "status": "RUNNING",
            }
            try:
                rs.disable_swap()
                rs.set_mglru(p["mglru"])
                rs.drop_page_cache()
                rs.recreate_cgroup(cg, u["cgroup_size_bytes"])

                if p["kind"] == "cache_ext" and p.get("loader"):
                    policy_proc = rs.SafePolicyProcess(
                        loader_name=p["loader"],
                        cgroup=cg,
                        watch_dir=args.data_dir,
                        cgroup_size=u["cgroup_size_bytes"],
                        loader_abs=p.get("loader_abs"),
                        needs_cgroup_size=bool(p.get("needs_cgroup_size", False)),
                    )
                    policy_proc.start()

                # Phase A: full looping scan (1.5 GiB > 1 GiB cache)
                cmd_a = [
                    "taskset", "-c", args.cpu_mask,
                    "sudo", "cgexec", "-g", f"memory:{cg}",
                    "/bin/sh", "-c",
                    f"for i in $(seq 1 {args.scan_passes}); do rg write {args.data_dir} > /dev/null; done",
                ]
                t0 = time.monotonic()
                rs.run_cmd(cmd_a, timeout=600)
                t1 = time.monotonic()

                # Phase B: hot-subset locality (drivers/net) interleaved with cold background reads
                # so evictions cross window boundaries while hot pages experience high reuse
                bg_dirs = " ".join(
                    str(Path(args.data_dir) / d)
                    for d in ("drivers/gpu", "sound", "arch")
                    if (Path(args.data_dir) / d).exists()
                )
                cmd_b = [
                    "taskset", "-c", args.cpu_mask,
                    "sudo", "cgexec", "-g", f"memory:{cg}",
                    "/bin/sh", "-c",
                    f"for k in $(seq 1 5); do "
                    f"  for j in $(seq 1 5); do rg write {hot_dir} > /dev/null; done; "
                    f"  rg write {bg_dirs} > /dev/null; "
                    f"done",
                ]
                rs.run_cmd(cmd_b, timeout=600)
                t2 = time.monotonic()

                rec["results"] = {
                    "phase_a_scan_sec": t1 - t0,
                    "phase_b_hot_sec": t2 - t1,
                    "runtime_sec": t2 - t0,
                }
                rec["status"] = "OK"
            except Exception as e:
                rec["status"] = "INFRA_FAILED"
                rec["error"] = str(e)
            finally:
                if policy_proc is not None:
                    rec["teardown"] = policy_proc.stop()
                rs.delete_cgroup(cg)
                rs.set_mglru(False)
                rec["finished_utc"] = rs.utc_now()
                time.sleep(3)

            results.append(rec)
            rs.atomic_write_json(suite_dir / "results.json", results)
            if rec["status"] != "OK":
                break

        dmesg_audit = rs.audit_dmesg(args.run_name, rs.LOGS_ROOT / f"{args.run_name}_dmesg.log")
        summary = {
            "run_name": args.run_name,
            "finished_utc": rs.utc_now(),
            "total_recorded": len(results),
            "ok_count": sum(1 for r in results if r["status"] == "OK"),
            "failed_count": sum(1 for r in results if r["status"] != "OK"),
            "dmesg_audit": dmesg_audit,
        }
        rs.atomic_write_json(suite_dir / "summary.json", summary)
        rs.write_sha256sums(suite_dir)
        return 0 if summary["failed_count"] == 0 else 1
    finally:
        rs.release_lock()


if __name__ == "__main__":
    raise SystemExit(main())
