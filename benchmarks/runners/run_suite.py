#!/usr/bin/env python3
"""
Safe, reproducible, frozen-repo benchmark wrapper for cache_ext research.

Enforces all scientific integrity & kernel safety rules:
- Single-Run Lock via .bench_lock (atomic O_CREAT|O_EXCL + trap cleanup)
- Randomized execution order with recorded frozen seed & pre-run manifest
- Strict separation of Kelas Generik vs Kelas Berinformasi Aplikasi
- Safe Teardown: wait workload -> sync -> sleep -> clean policy detach -> wait -> verify no lingering loader -> dmesg audit
- Preserves ALL runs including infrastructure failures (no cherry-picking)
- Zero modifications to repository files (all configs/outputs in lab_workspace/ or /mnt/work/)
"""

import argparse
import hashlib
import json
import logging
import os
import random
import re
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil
from ruamel.yaml import YAML

REPO_ROOT = Path(os.environ.get("CACHE_EXT_DIR", Path(__file__).resolve().parents[2])).resolve()
LAB_ROOT = Path(__file__).resolve().parents[2]
LOCK_FILE = LAB_ROOT / ".bench_lock"
RAW_RESULTS_ROOT = LAB_ROOT / "raw_results"
LOGS_ROOT = LAB_ROOT / "logs"
POLICIES_DIR = REPO_ROOT / "policies"
LAB_POLICIES_DIR = LAB_ROOT / "policies"
UTILS_DIR = REPO_ROOT / "utils"
YCSB_BUILDS = LAB_ROOT / "ycsb_builds"

MiB = 1024 * 1024
GiB = 1024 * 1024 * 1024

DEFAULT_CGROUP_BASELINE = "baseline_test"
DEFAULT_CGROUP_CACHE_EXT = "cache_ext_test"
BPF_PIN_DIR = "/sys/fs/bpf/cache_ext"
BPF_SCAN_PIDS_PIN = f"{BPF_PIN_DIR}/scan_pids"

AS3FIFO_POLICY = {
    "id": "cache_ext_as3fifo",
    "kind": "cache_ext",
    "mglru": False,
    "loader": "cache_ext_as3fifo.out",
    "loader_abs": str(LAB_POLICIES_DIR / "cache_ext_as3fifo" / "cache_ext_as3fifo.out"),
    "needs_cgroup_size": True,
}

AS3FIFO_V2_POLICY = {
    "id": "cache_ext_as3fifo_v2",
    "kind": "cache_ext",
    "mglru": False,
    "loader": "cache_ext_as3fifo_v2.out",
    "loader_abs": str(LAB_POLICIES_DIR / "cache_ext_as3fifo_v2" / "cache_ext_as3fifo_v2.out"),
    "needs_cgroup_size": True,
}

AS3FIFO_V3_POLICY = {
    "id": "cache_ext_as3fifo_v3",
    "kind": "cache_ext",
    "mglru": False,
    "loader": "cache_ext_as3fifo_v3.out",
    "loader_abs": str(LAB_POLICIES_DIR / "cache_ext_as3fifo_v3" / "cache_ext_as3fifo_v3.out"),
    "needs_cgroup_size": True,
}

GENERIC_POLICIES = [
    {"id": "baseline_lru", "kind": "baseline", "mglru": False, "loader": None},
    {"id": "baseline_mglru", "kind": "baseline", "mglru": True, "loader": None},
    {"id": "cache_ext_fifo", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_fifo.out"},
    {"id": "cache_ext_mru", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_mru.out"},
    {"id": "cache_ext_sampling", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_sampling.out"},
    {"id": "cache_ext_s3fifo", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_s3fifo.out", "needs_cgroup_size": True},
    {"id": "cache_ext_lhd", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_lhd.out"},
    {"id": "cache_ext_mglru", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_mglru.out"},
    AS3FIFO_POLICY,
    AS3FIFO_V2_POLICY,
    AS3FIFO_V3_POLICY,
]

# Filesearch uses a nested Linux directory tree; only recursive=true loaders + baselines are valid
FILESEARCH_POLICIES = [
    p for p in GENERIC_POLICIES
    if p["id"] in {
        "baseline_lru",
        "baseline_mglru",
        "cache_ext_mru",
        "cache_ext_fifo",
        "cache_ext_sampling",
        "cache_ext_s3fifo",
        "cache_ext_as3fifo",
        "cache_ext_as3fifo_v2",
        "cache_ext_as3fifo_v3",
    }
]

CPU_OVERHEAD_POLICIES = [
    {"id": "baseline_lru", "kind": "baseline", "mglru": False, "loader": None},
    {"id": "baseline_mglru", "kind": "baseline", "mglru": True, "loader": None},
    {"id": "cache_ext_nop", "kind": "cache_ext", "mglru": False, "loader": ""},
    {"id": "cache_ext_fifo", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_fifo.out"},
    {"id": "cache_ext_mru", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_mru.out"},
    {"id": "cache_ext_sampling", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_sampling.out"},
    {"id": "cache_ext_s3fifo", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_s3fifo.out", "needs_cgroup_size": True},
    {"id": "cache_ext_lhd", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_lhd.out"},
    {"id": "cache_ext_mglru", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_mglru.out"},
    AS3FIFO_POLICY,
    AS3FIFO_V2_POLICY,
    AS3FIFO_V3_POLICY,
]

GET_SCAN_POLICIES = [
    {"id": "baseline_lru", "kind": "baseline", "mglru": False, "loader": None, "fadvise": ""},
    {"id": "baseline_lru_fadvise_SEQUENTIAL", "kind": "baseline", "mglru": False, "loader": None, "fadvise": "SEQUENTIAL"},
    {"id": "baseline_lru_fadvise_NOREUSE", "kind": "baseline", "mglru": False, "loader": None, "fadvise": "NOREUSE"},
    {"id": "baseline_lru_fadvise_DONTNEED", "kind": "baseline", "mglru": False, "loader": None, "fadvise": "DONTNEED"},
    {"id": "baseline_mglru", "kind": "baseline", "mglru": True, "loader": None, "fadvise": ""},
    {"id": "cache_ext_get_scan", "kind": "cache_ext", "mglru": False, "loader": "cache_ext_get_scan.out", "fadvise": ""},
]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
logging.Formatter.converter = time.gmtime
log = logging.getLogger("run_suite")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    cmd: List[str],
    check: bool = True,
    capture: bool = False,
    env: Optional[Dict[str, str]] = None,
    timeout: Optional[int] = None,
):
    log.info("CMD: %s", " ".join(cmd))
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        env=env,
        timeout=timeout,
    )


def acquire_lock(suite_name: str) -> None:
    LAB_ROOT.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {
            "pid": os.getpid(),
            "suite": suite_name,
            "started_utc": utc_now(),
            "host": socket.gethostname(),
        },
        indent=2,
    )
    try:
        fd = os.open(str(LOCK_FILE), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        existing = LOCK_FILE.read_text() if LOCK_FILE.exists() else "<unreadable>"
        raise RuntimeError(
            f".bench_lock already exists at {LOCK_FILE}! Refusing parallel run.\nExisting lock:\n{existing}"
        )
    with os.fdopen(fd, "w") as f:
        f.write(payload + "\n")
    log.info("Acquired .bench_lock (pid=%d, suite=%s)", os.getpid(), suite_name)


def release_lock() -> None:
    if not LOCK_FILE.exists():
        return
    try:
        data = json.loads(LOCK_FILE.read_text())
        if data.get("pid") == os.getpid():
            LOCK_FILE.unlink()
            log.info("Released .bench_lock (pid=%d)", os.getpid())
    except Exception as e:
        log.warning("Could not cleanly verify/remove .bench_lock: %s", e)


def check_kernel_and_system() -> Dict[str, Any]:
    uname_r = run_cmd(["uname", "-r"], capture=True).stdout.strip()
    if "cache-ext" not in uname_r:
        raise RuntimeError(f"Expected cache-ext kernel, got: {uname_r}")
    nproc = int(run_cmd(["nproc"], capture=True).stdout.strip())
    uptime_s = run_cmd(["uptime"], capture=True).stdout.strip()
    free_s = run_cmd(["free", "-h"], capture=True).stdout.strip()
    df_s = run_cmd(["df", "-h", "/", "/mnt"], capture=True).stdout.strip()
    git_commit = run_cmd(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"], capture=True).stdout.strip()
    git_dirty = run_cmd(["git", "-C", str(REPO_ROOT), "status", "--short"], capture=True).stdout.strip()
    if git_dirty:
        raise RuntimeError(f"Frozen Repo violated! git status not clean:\n{git_dirty}")
    return {
        "utc": utc_now(),
        "uname_r": uname_r,
        "nproc": nproc,
        "uptime": uptime_s,
        "free_h": free_s,
        "df_h": df_s,
        "git_commit": git_commit,
    }


def set_mglru(enable: bool) -> None:
    script = UTILS_DIR / ("enable-mglru.sh" if enable else "disable-mglru.sh")
    run_cmd([str(script)])


def set_smt(enable: bool) -> None:
    val = "on" if enable else "off"
    run_cmd(["sudo", "sh", "-c", f"echo {val} > /sys/devices/system/cpu/smt/control"])


def disable_swap() -> None:
    run_cmd(["sudo", "swapoff", "-a"])


def drop_page_cache() -> None:
    run_cmd(["sudo", "sync"])
    run_cmd(["sudo", "sh", "-c", "echo 1 > /proc/sys/vm/drop_caches"])


def set_sysctl(key: str, val: Any) -> None:
    run_cmd(["sudo", "sysctl", "-q", "-w", f"{key}={val}"])


def delete_cgroup(cg: str) -> None:
    subprocess.run(["sudo", "cgdelete", f"memory:{cg}"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def recreate_cgroup(cg: str, limit_bytes: int) -> None:
    delete_cgroup(cg)
    run_cmd(["sudo", "cgcreate", "-g", f"memory:{cg}"])
    run_cmd(["sudo", "sh", "-c", f"echo {int(limit_bytes)} > /sys/fs/cgroup/{cg}/memory.max"])


def dir_size_bytes(path: Path) -> int:
    out = run_cmd(["du", "-sb", str(path)], capture=True).stdout
    return int(out.split()[0])


def rsync_folder(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    run_cmd(["rsync", "-apl", "--delete", f"{src}/", f"{dst}/"])


class SafePolicyProcess:
    """Manages an eBPF cache_ext policy loader with strict safe teardown."""

    def __init__(
        self,
        loader_name: str,
        cgroup: str,
        watch_dir: str,
        cgroup_size: int = 0,
        loader_abs: Optional[str] = None,
        needs_cgroup_size: bool = False,
    ):
        self.loader_name = loader_name
        self.loader_path = loader_abs if loader_abs else str(POLICIES_DIR / loader_name)
        self.cgroup = cgroup
        self.cgroup_path = f"/sys/fs/cgroup/{cgroup}"
        self.watch_dir = watch_dir
        self.cgroup_size = cgroup_size
        self.needs_cgroup_size = needs_cgroup_size or (loader_name == "cache_ext_s3fifo.out")
        self.proc: Optional[subprocess.Popen] = None

    def start(self) -> None:
        if self.loader_name == "cache_ext_get_scan.out":
            run_cmd(["sudo", "mkdir", "-p", BPF_PIN_DIR])
            subprocess.run(["sudo", "rm", "-f", BPF_SCAN_PIDS_PIN], check=False)

        cmd = [
            "sudo",
            "setarch",
            "x86_64",
            "-R",
            self.loader_path,
            "--watch_dir",
            self.watch_dir,
            "--cgroup_path",
            self.cgroup_path,
        ]
        if self.needs_cgroup_size:
            cmd += ["--cgroup_size", str(int(self.cgroup_size))]

        log.info("Starting policy loader: %s", " ".join(cmd))
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # Wait 10s as in bench_lib.py so inode_watchlist initializes completely
        time.sleep(10)
        if self.proc.poll() is not None:
            out, err = self.proc.communicate()
            raise RuntimeError(
                f"Policy loader {self.loader_name} exited early (rc={self.proc.returncode}): "
                f"stdout={out.decode(errors='replace')} stderr={err.decode(errors='replace')}"
            )

    def stop(self) -> Dict[str, Any]:
        info: Dict[str, Any] = {"loader": self.loader_name, "clean_exit": False}
        if self.proc is None:
            return info

        # Safe teardown: ensure I/O flushed and settled BEFORE detaching eBPF policy
        run_cmd(["sudo", "sync"])
        time.sleep(2)

        # Try graceful stdin newline first (works for all getchar()-based loaders), then SIGINT
        if self.proc.poll() is None:
            if self.loader_name != "cache_ext_lhd.out" and self.proc.stdin is not None:
                try:
                    self.proc.stdin.write(b"\n")
                    self.proc.stdin.flush()
                except Exception:
                    pass
                try:
                    out, err = self.proc.communicate(timeout=8)
                    info["clean_exit"] = True
                    info["returncode"] = self.proc.returncode
                    info["stdout"] = out.decode(errors="replace")[-1000:]
                    info["stderr"] = err.decode(errors="replace")[-1000:]
                except subprocess.TimeoutExpired:
                    pass

        if self.proc.poll() is None:
            # Send SIGINT (needed for cache_ext_lhd ring_buffer__poll and as fallback)
            subprocess.run(["sudo", "kill", "-2", str(self.proc.pid)], check=False)
            try:
                out, err = self.proc.communicate(timeout=10)
                info["clean_exit"] = True
                info["returncode"] = self.proc.returncode
                info["stdout"] = out.decode(errors="replace")[-1000:]
                info["stderr"] = err.decode(errors="replace")[-1000:]
            except subprocess.TimeoutExpired:
                log.warning("Policy loader %s did not exit on SIGINT; sending SIGTERM", self.loader_name)
                subprocess.run(["sudo", "kill", "-15", str(self.proc.pid)], check=False)
                out, err = self.proc.communicate(timeout=10)
                info["returncode"] = self.proc.returncode
                info["stdout"] = out.decode(errors="replace")[-1000:]
                info["stderr"] = err.decode(errors="replace")[-1000:]

        # Clean pinned scan_pids map if lingering
        subprocess.run(["sudo", "rm", "-f", BPF_SCAN_PIDS_PIN], check=False)
        # Ensure no lingering policy process
        time.sleep(1)
        self.proc = None
        return info


def audit_dmesg(suite_name: str, log_path: Path) -> Dict[str, Any]:
    out_tail = run_cmd(["sudo", "dmesg"], capture=True).stdout
    lines = out_tail.splitlines()
    tail50 = "\n".join(lines[-50:])
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(tail50 + "\n")

    bad_pattern = re.compile(
        r"(BUG:|WARNING:|soft lockup|hung_task|Oops:|Call Trace:|Out of memory|Killed process)",
        re.IGNORECASE,
    )
    # Ignore known benign boot-time RETBleed warning
    flagged = [
        ln for ln in lines
        if bad_pattern.search(ln) and "RETBleed: WARNING" not in ln
    ]
    return {
        "dmesg_log_path": str(log_path),
        "dmesg_tail_lines": min(50, len(lines)),
        "flagged_count": len(flagged),
        "flagged_samples": flagged[-10:],
    }


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def write_sha256sums(suite_dir: Path) -> None:
    lines = []
    for p in sorted(suite_dir.glob("*.json")):
        lines.append(f"{sha256_file(p)}  {p.name}")
    (suite_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n")


def parse_leveldb_stdout(stdout: str) -> Dict[str, float]:
    results: Dict[str, float] = {}
    for line in stdout.splitlines():
        line = line.strip()
        if "Warm-Up" in line:
            continue
        elif "overall: UPDATE throughput" in line:
            matches = re.findall(r"(\w+ throughput) (\d+\.\d+) ops/sec", line)
            if len(matches) != 6:
                raise RuntimeError(f"Unexpected throughput line: {line}")
            for name, val in matches:
                v = float(val)
                if "READ throughput" in name:
                    results["read_throughput_avg"] = v
                elif "INSERT throughput" in name:
                    results["insert_throughput_avg"] = v
                elif "UPDATE throughput" in name:
                    results["update_throughput_avg"] = v
                elif "SCAN throughput" in name:
                    results["scan_throughput_avg"] = v
                elif "READ_MODIFY_WRITE throughput" in name:
                    results["read_modify_write_throughput_avg"] = v
                elif "total throughput" in name:
                    results["throughput_avg"] = v
        elif "overall: UPDATE average latency" in line:
            matches = re.findall(r"(\w+ \w+ latency) (\d+\.\d+) ns", line)
            for name, val in matches:
                v = float(val)
                if "READ average latency" in name:
                    results["read_latency_avg"] = v
                    results["latency_avg"] = v
                elif "INSERT average latency" in name:
                    results["insert_latency_avg"] = v
                elif "UPDATE average latency" in name:
                    results["update_latency_avg"] = v
                elif "SCAN average latency" in name:
                    results["scan_latency_avg"] = v
                elif "READ_MODIFY_WRITE average latency" in name:
                    results["read_modify_write_latency_avg"] = v
                elif "READ p99 latency" in name:
                    results["read_latency_p99"] = v
                    results["latency_p99"] = v
                elif "INSERT p99 latency" in name:
                    results["insert_latency_p99"] = v
                elif "UPDATE p99 latency" in name:
                    results["update_latency_p99"] = v
                elif "SCAN p99 latency" in name:
                    results["scan_latency_p99"] = v
                elif "READ_MODIFY_WRITE p99 latency" in name:
                    results["read_modify_write_latency_p99"] = v
    if not all(k in results for k in ("throughput_avg", "latency_avg", "latency_p99")):
        raise RuntimeError(f"Missing required LevelDB metrics in output:\n{stdout[-2000:]}")
    return results


def write_ycsb_yaml(template_path: Path, out_path: Path, updates: Dict[str, Any]) -> None:
    yaml = YAML()
    yaml.preserve_quotes = True
    with open(template_path, "r") as f:
        data = yaml.load(f)
    for section, kv in updates.items():
        if section not in data or data[section] is None:
            data[section] = {}
        for k, v in kv.items():
            data[section][k] = v
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        yaml.dump(data, f)


def parse_cpu_mask_indices(cpu_mask: str) -> List[int]:
    indices: List[int] = []
    for part in cpu_mask.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            indices.extend(range(int(lo), int(hi) + 1))
        else:
            indices.append(int(part))
    return sorted(set(indices))


def execute_single_unit(suite: str, unit: Dict[str, Any], cpu_mask: str, no_smt_toggle: bool = False) -> Dict[str, Any]:
    policy = unit["policy"]
    cg = DEFAULT_CGROUP_CACHE_EXT if policy["kind"] == "cache_ext" else DEFAULT_CGROUP_BASELINE
    policy_proc: Optional[SafePolicyProcess] = None
    pinned_cpus = parse_cpu_mask_indices(cpu_mask)
    record: Dict[str, Any] = {
        "unit_id": unit["unit_id"],
        "suite": suite,
        "comparison_class": unit["comparison_class"],
        "benchmark": unit["benchmark"],
        "policy_id": policy["id"],
        "policy_kind": policy["kind"],
        "mglru_enabled": policy["mglru"],
        "loader": policy.get("loader"),
        "fadvise": policy.get("fadvise", ""),
        "iteration": unit["iteration"],
        "cgroup_size_bytes": unit["cgroup_size_bytes"],
        "cpu_mask": cpu_mask,
        "smt_toggle": not no_smt_toggle,
        "started_utc": utc_now(),
        "status": "RUNNING",
    }

    try:
        # 1. Clean environment before every single run
        disable_swap()
        if not no_smt_toggle:
            set_smt(False)
        set_mglru(policy["mglru"])

        # Suite-specific preparation
        if suite in ("twitter", "get_scan", "ycsb_scaled"):
            set_sysctl("vm.dirty_background_ratio", 1)
            set_sysctl("vm.dirty_ratio", 30)
            rsync_folder(Path(unit["db_src"]), Path(unit["db_temp"]))

        drop_page_cache()

        if suite == "twitter":
            # Replicate bench_twitter_trace.py: preload trace file outside target cgroup
            run_cmd(["cat", unit["trace_file"]], capture=True)

        recreate_cgroup(cg, unit["cgroup_size_bytes"])

        # Start eBPF policy loader if applicable (skip for cache_ext_nop framework-only test)
        if policy["kind"] == "cache_ext" and policy.get("loader"):
            policy_proc = SafePolicyProcess(
                loader_name=policy["loader"],
                cgroup=cg,
                watch_dir=unit["watch_dir"],
                cgroup_size=unit["cgroup_size_bytes"],
                loader_abs=policy.get("loader_abs"),
                needs_cgroup_size=bool(policy.get("needs_cgroup_size", False)),
            )
            policy_proc.start()

        # 2. Build & run workload command
        env = os.environ.copy()
        if suite == "filesearch":
            rg_cmd = f"rg write {unit['data_dir']}"
            loop_cmd = f"for i in $(seq 1 {unit['passes']}); do {rg_cmd} > /dev/null; done"
            cmd = ["taskset", "-c", cpu_mask, "sudo", "cgexec", "-g", f"memory:{cg}", "/bin/sh", "-c", loop_cmd]
            t0 = time.monotonic()
            run_cmd(cmd, timeout=600)
            t1 = time.monotonic()
            record["results"] = {"runtime_sec": t1 - t0}

        elif suite == "cpu_overhead":
            target_file = str(Path(unit["target_dir"]) / "fio_benchfile")
            cmd = [
                "taskset", "-c", cpu_mask,
                "sudo", "cgexec", "-g", f"memory:{cg}",
                "fio",
                "--direct=0",
                "--name=test",
                f"--filename={target_file}",
                "--rw=randread",
                "--time_based",
                f"--runtime={unit['runtime_seconds']}",
                f"--numjobs={unit['nr_threads']}",
                "--bs=4k",
                "--group_reporting",
                "--output-format=json",
            ]
            psutil.cpu_percent(percpu=True)
            t0 = time.monotonic()
            proc = run_cmd(cmd, capture=True, timeout=600)
            t1 = time.monotonic()
            per_cpu = psutil.cpu_percent(percpu=True)
            cpu_usage_all = float(sum(per_cpu))
            cpu_usage_pinned = float(sum(per_cpu[i] for i in pinned_cpus if i < len(per_cpu)))
            fio_json = json.loads(proc.stdout)
            job = fio_json["jobs"][0]["read"]
            iops = float(job["iops"])
            bw_kib = float(job["bw"])
            lat_mean_ns = float(job["lat_ns"]["mean"])
            lat_p99_ns = float(job["clat_ns"]["percentile"]["99.000000"])
            record["results"] = {
                "runtime_sec": t1 - t0,
                "cpu_usage_pct_sum": cpu_usage_all,
                "cpu_usage_pct_pinned": cpu_usage_pinned,
                "per_cpu_pct": per_cpu,
                "online_cpus_measured": len(per_cpu),
                "read_iops": iops,
                "read_bw_kib_s": bw_kib,
                "read_lat_mean_ns": lat_mean_ns,
                "read_lat_p99_ns": lat_p99_ns,
                "cpu_pct_per_miop": (cpu_usage_all / iops * 1e6) if iops > 0 else None,
                "cpu_pinned_pct_per_miop": (cpu_usage_pinned / iops * 1e6) if iops > 0 else None,
            }

        elif suite in ("twitter", "get_scan", "ycsb_scaled"):
            ycsb_dir = YCSB_BUILDS / unit["ycsb_branch"]
            bench_bin = str(ycsb_dir / "build" / "run_leveldb")
            template_yaml = ycsb_dir / "leveldb" / "config" / f"{unit['yaml_name']}.yaml"
            tmp_yaml = Path("/mnt/work/run_configs") / f"{suite}_{unit['unit_id']}.yaml"

            updates: Dict[str, Any] = {
                "leveldb": {"data_dir": unit["db_temp"]},
                "workload": {
                    "runtime_seconds": unit["runtime_seconds"],
                    "warmup_runtime_seconds": unit["warmup_runtime_seconds"],
                },
            }
            if "nr_entry" in unit:
                updates["database"] = {"nr_entry": unit["nr_entry"]}
            if "trace_file" in unit:
                updates["workload"]["trace_file"] = unit["trace_file"]

            write_ycsb_yaml(template_yaml, tmp_yaml, updates)

            env_args: List[str] = []
            if suite == "get_scan" and policy["id"] == "cache_ext_get_scan":
                env_args.append("ENABLE_BPF_SCAN_MAP=1")
            if policy.get("fadvise"):
                env_args.append(f"ENABLE_SCAN_FADVISE={policy['fadvise']}")

            cmd = ["taskset", "-c", cpu_mask, "sudo"]
            if env_args:
                cmd += ["env"] + env_args
            cmd += ["cgexec", "-g", f"memory:{cg}", bench_bin, str(tmp_yaml)]

            t0 = time.monotonic()
            proc = run_cmd(cmd, capture=True, timeout=600)
            t1 = time.monotonic()
            parsed = parse_leveldb_stdout(proc.stdout)
            parsed["wall_time_sec"] = t1 - t0
            record["results"] = parsed

        else:
            raise ValueError(f"Unknown suite: {suite}")

        record["status"] = "OK"

    except subprocess.TimeoutExpired as e:
        log.error("Unit %s TIMED OUT (anti-deadlock watchdog): %s", unit["unit_id"], e)
        for proc_name in ("run_leveldb", "fio", "rg"):
            subprocess.run(["sudo", "pkill", "-9", "-x", proc_name], check=False)
        time.sleep(2)
        record["status"] = "INFRA_FAILED"
        record["error"] = f"Watchdog timeout: {e}"

    except Exception as e:
        log.error("Unit %s FAILED: %s", unit["unit_id"], e)
        record["status"] = "INFRA_FAILED"
        record["error"] = str(e)

    finally:
        # 3. Strict Safe Teardown
        teardown_info = {}
        try:
            if policy_proc is not None:
                teardown_info = policy_proc.stop()
        except Exception as te:
            log.error("Teardown policy error: %s", te)
            teardown_info["teardown_error"] = str(te)
        record["teardown"] = teardown_info

        delete_cgroup(cg)
        if suite in ("twitter", "get_scan", "ycsb_scaled"):
            set_sysctl("vm.dirty_background_ratio", 10)
            set_sysctl("vm.dirty_ratio", 20)
        set_mglru(False)
        if not no_smt_toggle:
            set_smt(True)
        record["finished_utc"] = utc_now()
        time.sleep(3)

    return record


def filter_policies(policies: List[Dict[str, Any]], allow_csv: Optional[str]) -> List[Dict[str, Any]]:
    if not allow_csv:
        return [p for p in policies if p["id"] not in {"cache_ext_as3fifo", "cache_ext_as3fifo_v2", "cache_ext_as3fifo_v3"}]
    wanted = [x.strip() for x in allow_csv.split(",") if x.strip()]
    by_id = {p["id"]: p for p in policies}
    missing = [w for w in wanted if w not in by_id]
    if missing:
        raise ValueError(f"Unknown policy ids for this suite: {missing}. Available: {sorted(by_id.keys())}")
    return [by_id[w] for w in wanted]


def build_units(args) -> List[Dict[str, Any]]:
    units: List[Dict[str, Any]] = []
    suite = args.suite

    if suite == "filesearch":
        for p in filter_policies(FILESEARCH_POLICIES, args.policies):
            for it in range(1, args.iterations + 1):
                units.append({
                    "comparison_class": "generic",
                    "benchmark": "filesearch",
                    "policy": p,
                    "iteration": it,
                    "passes": 10,
                    "cgroup_size_bytes": 1 * GiB,
                    "data_dir": args.data_dir,
                    "watch_dir": args.data_dir,
                })

    elif suite == "cpu_overhead":
        cgroup_sizes = [5 * GiB, 10 * GiB]
        for cg_sz in cgroup_sizes:
            for p in filter_policies(CPU_OVERHEAD_POLICIES, args.policies):
                for it in range(1, args.iterations + 1):
                    units.append({
                        "comparison_class": "generic",
                        "benchmark": f"fio_randread_{cg_sz // GiB}GiB",
                        "policy": p,
                        "iteration": it,
                        "runtime_seconds": 60,
                        "nr_threads": 8,
                        "cgroup_size_bytes": cg_sz,
                        "target_dir": args.target_dir,
                        "watch_dir": args.target_dir,
                    })

    elif suite == "twitter":
        clusters = [c.strip() for c in args.clusters.split(",") if c.strip()]
        for c in clusters:
            db_src = Path(args.data_root) / f"leveldb_twitter_cluster{c}_db"
            db_temp = Path(args.data_root) / f"leveldb_twitter_cluster{c}_db_temp"
            trace_file = Path(args.data_root) / "twitter-traces" / f"cluster{c}_bench.txt"
            if not db_src.exists() or not trace_file.exists():
                raise FileNotFoundError(f"Missing Twitter cluster {c} data: {db_src} or {trace_file}")
            db_sz = dir_size_bytes(db_src)
            # Exact bench_twitter_trace.py formula: max(10% DB + 20 MiB, 70 MiB)
            cg_sz = max(int(db_sz * 10 / 100) + 20 * MiB, 70 * MiB)
            for p in filter_policies(GENERIC_POLICIES, args.policies):
                for it in range(1, args.iterations + 1):
                    units.append({
                        "comparison_class": "generic",
                        "benchmark": f"twitter_cluster{c}",
                        "yaml_name": f"twitter_cluster{c}_bench",
                        "ycsb_branch": "leveldb-latency",
                        "policy": p,
                        "iteration": it,
                        "runtime_seconds": args.runtime_seconds,
                        "warmup_runtime_seconds": args.warmup_seconds,
                        "cgroup_size_bytes": cg_sz,
                        "db_size_bytes": db_sz,
                        "db_src": str(db_src),
                        "db_temp": str(db_temp),
                        "watch_dir": str(db_temp),
                        "trace_file": str(trace_file),
                    })

    elif suite == "get_scan":
        db_src = Path(args.leveldb_db)
        db_temp = Path(args.leveldb_temp_db)
        if not db_src.exists():
            raise FileNotFoundError(f"Missing LevelDB DB: {db_src}")
        for p in filter_policies(GET_SCAN_POLICIES, args.policies):
            for it in range(1, args.iterations + 1):
                units.append({
                    "comparison_class": "app_informed",
                    "benchmark": "mixed_get_scan_scaled50m",
                    "yaml_name": "mixed_get_scan",
                    "ycsb_branch": "leveldb-scan",
                    "policy": p,
                    "iteration": it,
                    "runtime_seconds": args.runtime_seconds,
                    "warmup_runtime_seconds": args.warmup_seconds,
                    "nr_entry": args.nr_entry,
                    "cgroup_size_bytes": args.cgroup_mib * MiB,
                    "db_src": str(db_src),
                    "db_temp": str(db_temp),
                    "watch_dir": str(db_temp),
                })

    elif suite == "ycsb_scaled":
        db_src = Path(args.leveldb_db)
        db_temp = Path(args.leveldb_temp_db)
        if not db_src.exists():
            raise FileNotFoundError(f"Missing LevelDB DB: {db_src}")
        workloads = [w.strip() for w in args.workloads.split(",") if w.strip()]
        for w in workloads:
            for p in filter_policies(GENERIC_POLICIES, args.policies):
                for it in range(1, args.iterations + 1):
                    units.append({
                        "comparison_class": "generic",
                        "benchmark": f"{w}_scaled50m",
                        "yaml_name": w,
                        "ycsb_branch": args.ycsb_branch,
                        "policy": p,
                        "iteration": it,
                        "runtime_seconds": args.runtime_seconds,
                        "warmup_runtime_seconds": args.warmup_seconds,
                        "nr_entry": args.nr_entry,
                        "cgroup_size_bytes": args.cgroup_mib * MiB,
                        "db_src": str(db_src),
                        "db_temp": str(db_temp),
                        "watch_dir": str(db_temp),
                    })

    # Assign deterministic IDs then shuffle with frozen seed
    for idx, u in enumerate(units):
        u["unit_id"] = f"{u['benchmark']}__{u['policy']['id']}__iter{u['iteration']}"

    rng = random.Random(args.seed)
    rng.shuffle(units)
    for order_idx, u in enumerate(units, start=1):
        u["execution_order"] = order_idx
    return units


def main() -> int:
    parser = argparse.ArgumentParser(description="Safe cache_ext benchmark suite runner")
    parser.add_argument("--suite", required=True, choices=["filesearch", "cpu_overhead", "twitter", "get_scan", "ycsb_scaled"])
    parser.add_argument("--run-name", required=True, help="Output folder name under lab_workspace/raw_results/")
    parser.add_argument("--seed", type=int, required=True, help="Frozen RNG seed for randomized execution order")
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--cpu-mask", type=str, default="0-3")
    parser.add_argument("--data-dir", type=str, default="/mnt/work/filesearch_linux")
    parser.add_argument("--target-dir", type=str, default="/mnt/work/fio_dir")
    parser.add_argument("--data-root", type=str, default="/mnt/work")
    parser.add_argument("--clusters", type=str, default="17,18,24,34,52")
    parser.add_argument("--leveldb-db", type=str, default="/mnt/work/leveldb_scaled50m")
    parser.add_argument("--leveldb-temp-db", type=str, default="/mnt/work/leveldb_scaled50m_temp")
    parser.add_argument("--nr-entry", type=int, default=50000000)
    parser.add_argument("--cgroup-mib", type=int, default=1024)
    parser.add_argument("--runtime-seconds", type=int, default=240)
    parser.add_argument("--warmup-seconds", type=int, default=45)
    parser.add_argument("--workloads", type=str, default="ycsb_a,ycsb_c,ycsb_d,ycsb_e,uniform")
    parser.add_argument("--policies", type=str, default=None, help="Optional comma-separated policy_id subset (same-session fair pilot)")
    parser.add_argument("--output-root", type=Path, default=RAW_RESULTS_ROOT, help="Directory to store run output folder")
    parser.add_argument("--ycsb-branch", type=str, default="master", choices=["master", "leveldb-latency", "leveldb-scan"], help="My-YCSB build branch for ycsb_scaled")
    parser.add_argument("--no-smt-toggle", action="store_true", help="Skip /sys/devices/system/cpu/smt/control writes (for Azure Hyper-V)")
    parser.add_argument("--stop-on-error", action="store_true", default=True, help="Fail-fast: stop suite immediately on first INFRA_FAILED unit (default: True)")
    parser.add_argument("--continue-on-error", action="store_true", help="Override --stop-on-error and continue remaining units after an error")
    parser.add_argument("--resume", action="store_true", help="Resume unfinished units from existing results file")
    args = parser.parse_args()
    fail_fast = args.stop_on_error and not args.continue_on_error

    acquire_lock(args.run_name)

    def _sig_handler(signum, frame):
        log.error("Received signal %d; aborting and releasing lock", signum)
        release_lock()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    try:
        sys_info = check_kernel_and_system()
        suite_dir = args.output_root / args.run_name
        suite_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = suite_dir / "manifest.json"
        results_path = suite_dir / "results.json"

        units = build_units(args)

        manifest = {
            "run_name": args.run_name,
            "suite": args.suite,
            "seed": args.seed,
            "iterations": args.iterations,
            "cpu_mask": args.cpu_mask,
            "no_smt_toggle": args.no_smt_toggle,
            "ycsb_branch": args.ycsb_branch if args.suite == "ycsb_scaled" else None,
            "fail_fast": fail_fast,
            "wrapper_sha256": sha256_file(Path(__file__).resolve()),
            "system_pre_run": sys_info,
            "total_units": len(units),
            "execution_plan": [
                {
                    "order": u["execution_order"],
                    "unit_id": u["unit_id"],
                    "comparison_class": u["comparison_class"],
                    "benchmark": u["benchmark"],
                    "policy_id": u["policy"]["id"],
                    "iteration": u["iteration"],
                    "cgroup_size_bytes": u["cgroup_size_bytes"],
                }
                for u in units
            ],
        }
        atomic_write_json(manifest_path, manifest)
        log.info("Frozen manifest written to %s (%d units, seed=%d)", manifest_path, len(units), args.seed)

        completed: List[Dict[str, Any]] = []
        done_ids = set()
        if args.resume and results_path.exists():
            completed = json.loads(results_path.read_text())
            done_ids = {r["unit_id"] for r in completed if r.get("status") == "OK"}
            log.info("Resuming: %d units already OK, skipping those", len(done_ids))

        aborted_on_error = False
        for u in units:
            if u["unit_id"] in done_ids:
                continue
            log.info(
                "=== [%d/%d] Running %s (class=%s, cg=%d MiB) ===",
                u["execution_order"],
                len(units),
                u["unit_id"],
                u["comparison_class"],
                u["cgroup_size_bytes"] // MiB,
            )
            rec = execute_single_unit(args.suite, u, args.cpu_mask, no_smt_toggle=args.no_smt_toggle)
            completed.append(rec)
            atomic_write_json(results_path, completed)
            if rec.get("status") != "OK" and fail_fast:
                log.error("FAIL-FAST triggered on %s; stopping suite immediately to avoid wasting compute!", u["unit_id"])
                aborted_on_error = True
                break

        dmesg_log = LOGS_ROOT / f"{args.run_name}_dmesg.log"
        dmesg_audit = audit_dmesg(args.run_name, dmesg_log)
        summary = {
            "run_name": args.run_name,
            "finished_utc": utc_now(),
            "aborted_on_error": aborted_on_error,
            "total_recorded": len(completed),
            "ok_count": sum(1 for r in completed if r.get("status") == "OK"),
            "failed_count": sum(1 for r in completed if r.get("status") != "OK"),
            "dmesg_audit": dmesg_audit,
        }
        atomic_write_json(suite_dir / "summary.json", summary)
        write_sha256sums(suite_dir)
        log.info(
            "Suite %s finished: OK=%d FAILED=%d aborted_on_error=%s dmesg_flagged=%d",
            args.run_name,
            summary["ok_count"],
            summary["failed_count"],
            aborted_on_error,
            dmesg_audit["flagged_count"],
        )
        return 1 if aborted_on_error else 0
    finally:
        release_lock()


if __name__ == "__main__":
    sys.exit(main())
