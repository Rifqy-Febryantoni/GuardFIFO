#!/usr/bin/env python3
"""
Phase 5 Out-of-Sample ("Unseen") Benchmark Harness for GuardFIFO (cache_ext_as3fifo_v3).

Strictly adheres to all research integrity rules:
- Frozen guardFIFO binary (cache_ext_as3fifo_v3.out) with zero parameter retuning
- Single-Run Lock via .bench_lock
- Randomized policy execution order per suite with recorded seed
- Fair baseline comparisons (baseline_lru, baseline_mglru, cache_ext_s3fifo, cache_ext_sampling, cache_ext_as3fifo_v3)
- Safe teardown (wait workload -> sync -> settle -> stop policy -> clean scan_pids -> dmesg audit)
- Zero modifications to main repository files
"""

import argparse
import hashlib
import json
import logging
import os
import platform
import random
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(os.environ.get("CACHE_EXT_DIR", Path(__file__).resolve().parents[2])).resolve()
LAB_ROOT = Path(__file__).resolve().parents[2]
LOCK_FILE = LAB_ROOT / ".bench_lock"
RAW_ROOT = LAB_ROOT / "raw_results_unseen"
LOGS_ROOT = LAB_ROOT / "logs"
POLICIES_DIR = REPO_ROOT / "policies"
V3_BIN = LAB_ROOT / "policies" / "cache_ext_as3fifo_v3" / "cache_ext_as3fifo_v3.out"
UTILS_DIR = REPO_ROOT / "utils"
EXT_DIR = LAB_ROOT / "external_benchmarks"
VENV_PY = LAB_ROOT / ".venv" / "bin" / "python3"
PG_BIN = Path("/usr/lib/postgresql/16/bin")
FILEBENCH_BIN = EXT_DIR / "filebench_bin" / "bin" / "filebench"
REPLAYER_BIN = EXT_DIR / "trace_replayer"
TRACE_U32 = EXT_DIR / "traces" / "w100_1.5m.u32"

MiB = 1024 * 1024
GiB = 1024 * 1024 * 1024

CGROUP_BASELINE = "baseline_test"
CGROUP_CACHE_EXT = "cache_ext_test"
BPF_SCAN_PIDS_PIN = "/sys/fs/bpf/cache_ext/scan_pids"

POLICIES = [
    {"id": "baseline_lru", "kind": "baseline", "mglru": False, "loader": None},
    {"id": "baseline_mglru", "kind": "baseline", "mglru": True, "loader": None},
    {"id": "cache_ext_s3fifo", "kind": "cache_ext", "mglru": False, "loader_abs": str(POLICIES_DIR / "cache_ext_s3fifo.out"), "needs_cgroup_size": True},
    {"id": "cache_ext_sampling", "kind": "cache_ext", "mglru": False, "loader_abs": str(POLICIES_DIR / "cache_ext_sampling.out"), "needs_cgroup_size": False},
    {"id": "cache_ext_as3fifo_v3", "kind": "cache_ext", "mglru": False, "loader_abs": str(V3_BIN), "needs_cgroup_size": True},
]

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("unseen_bench")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: List[str], capture: bool = False, check: bool = True, timeout: Optional[int] = None, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, stdout=subprocess.PIPE if capture else None, stderr=subprocess.PIPE if capture else None,
                          text=True, check=check, timeout=timeout, **kwargs)


class MachineLock:
    def __init__(self, lock_path: Path):
        self.lock_path = lock_path
        self.fd: Optional[int] = None

    def __enter__(self):
        payload = {"pid": os.getpid(), "utc": datetime.now(timezone.utc).isoformat()}
        try:
            self.fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            raise RuntimeError(f".bench_lock active: {self.lock_path}")
        os.write(self.fd, json.dumps(payload).encode())
        os.fsync(self.fd)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        if self.lock_path.exists():
            self.lock_path.unlink()


class SafePolicyRunner:
    def __init__(self, cg_name: str, loader_abs: str, watch_dir: str, cgroup_size: int, needs_cgroup_size: bool):
        self.cg_path = f"/sys/fs/cgroup/{cg_name}"
        self.loader_abs = loader_abs
        self.watch_dir = watch_dir
        self.cgroup_size = cgroup_size
        self.needs_cgroup_size = needs_cgroup_size
        self.proc: Optional[subprocess.Popen] = None

    def start(self):
        cmd = ["sudo", "setarch", "x86_64", "-R", self.loader_abs,
               "--watch_dir", self.watch_dir, "--cgroup_path", self.cg_path]
        if self.needs_cgroup_size:
            cmd += ["--cgroup_size", str(int(self.cgroup_size))]
        log.info("Starting eBPF policy: %s", " ".join(cmd))
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(10)
        if self.proc.poll() is not None:
            out, err = self.proc.communicate()
            raise RuntimeError(f"Loader exited early (rc={self.proc.returncode}): {err.decode(errors='replace')}")

    def stop(self) -> Dict[str, Any]:
        info: Dict[str, Any] = {"loader": Path(self.loader_abs).name, "clean_exit": False}
        if self.proc is None:
            return info
        run_cmd(["sudo", "sync"])
        time.sleep(2)
        if self.proc.poll() is None and self.proc.stdin is not None:
            try:
                self.proc.stdin.write(b"\n")
                self.proc.stdin.flush()
                out, err = self.proc.communicate(timeout=8)
                info["clean_exit"] = True
                info["returncode"] = self.proc.returncode
                info["stdout"] = out.decode(errors="replace")[-1000:]
                info["stderr"] = err.decode(errors="replace")[-1000:]
            except Exception:
                pass
        if self.proc.poll() is None:
            subprocess.run(["sudo", "kill", "-2", str(self.proc.pid)], check=False)
            try:
                out, err = self.proc.communicate(timeout=10)
                info["clean_exit"] = True
                info["returncode"] = self.proc.returncode
                info["stdout"] = out.decode(errors="replace")[-1000:]
                info["stderr"] = err.decode(errors="replace")[-1000:]
            except subprocess.TimeoutExpired:
                subprocess.run(["sudo", "kill", "-15", str(self.proc.pid)], check=False)
                self.proc.communicate(timeout=5)
        subprocess.run(["sudo", "rm", "-f", BPF_SCAN_PIDS_PIN], check=False)
        time.sleep(1)
        self.proc = None
        return info


def setup_cgroup(cg_name: str, limit_bytes: int):
    p = Path(f"/sys/fs/cgroup/{cg_name}")
    if p.exists():
        # move any stray pids out? normally empty
        run_cmd(["sudo", "rmdir", str(p)], check=False)
    run_cmd(["sudo", "mkdir", "-p", str(p)])
    run_cmd(["sudo", "sh", "-c", f"echo {int(limit_bytes)} > {p}/memory.max"])
    if (p / "memory.swap.max").exists():
        run_cmd(["sudo", "sh", "-c", f"echo 0 > {p}/memory.swap.max"], check=False)


def reset_system(mglru_enabled: bool):
    run_cmd(["sudo", str(UTILS_DIR / ("enable-mglru.sh" if mglru_enabled else "disable-mglru.sh"))])
    run_cmd(["sudo", "swapoff", "-a"])
    run_cmd(["sudo", "sync"])
    run_cmd(["sudo", "sh", "-c", "echo 3 > /proc/sys/vm/drop_caches"])


def audit_dmesg(log_path: Path) -> Dict[str, Any]:
    lines = run_cmd(["sudo", "dmesg"], capture=True).stdout.splitlines()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("\n".join(lines[-80:]) + "\n")
    pat = re.compile(r"(BUG:|WARNING:|soft lockup|hung_task|Oops:|Call Trace:|Out of memory|Killed process)", re.IGNORECASE)
    flagged = [ln for ln in lines if pat.search(ln) and "RETBleed: WARNING" not in ln]
    return {"flagged_count": len(flagged), "flagged_samples": flagged[-10:]}


def parse_as3fifo_stats(stdout_txt: str) -> Dict[str, Any]:
    out = {}
    for ln in stdout_txt.splitlines():
        if "AS3FIFO_V3_STATS" in ln or "AS3FIFO_STATS" in ln:
            for tok in ln.split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    try:
                        out[k] = int(v)
                    except ValueError:
                        out[k] = v
    return out


# ---------------- Dataset Preparation ----------------
def prepare_datasets(work_root: Path):
    work_root.mkdir(parents=True, exist_ok=True)

    # 1. PostgreSQL master cluster (pgbench scale 150 -> ~2.2 GiB)
    pg_master = work_root / "ext_pgdata_master"
    if not (pg_master / "PG_VERSION").exists():
        log.info("Initializing PostgreSQL 16 pgbench SF=150 master cluster...")
        if pg_master.exists():
            shutil.rmtree(pg_master)
        sock_dir = Path("/tmp/pg_sock_init")
        sock_dir.mkdir(parents=True, exist_ok=True)
        run_cmd([str(PG_BIN / "initdb"), "-D", str(pg_master), "-U", "postgres", "--auth=trust"])
        with open(pg_master / "postgresql.conf", "a") as f:
            f.write(f"\nshared_buffers = 128MB\nlisten_addresses = ''\nunix_socket_directories = '{sock_dir}'\nmax_wal_size = 2GB\ncheckpoint_timeout = 15min\n")
        run_cmd([str(PG_BIN / "pg_ctl"), "-D", str(pg_master), "-l", str(work_root / "pg_init.log"), "start"])
        try:
            run_cmd([str(PG_BIN / "createdb"), "-h", str(sock_dir), "-U", "postgres", "bench"])
            run_cmd([str(PG_BIN / "pgbench"), "-h", str(sock_dir), "-U", "postgres", "-i", "-s", "150", "--quiet", "bench"])
            run_cmd([str(PG_BIN / "psql"), "-h", str(sock_dir), "-U", "postgres", "-d", "bench", "-c", "VACUUM FREEZE ANALYZE;"])
        finally:
            run_cmd([str(PG_BIN / "pg_ctl"), "-D", str(pg_master), "stop", "-m", "fast"])
        run_cmd(["sync"])

    # 2. DuckDB TPC-H SF=6 (~1.6 GiB compressed columnar DB)
    tpch_dir = work_root / "ext_tpch"
    tpch_db = tpch_dir / "tpch_sf6.duckdb"
    if not tpch_db.exists():
        log.info("Generating DuckDB TPC-H SF=6 database...")
        tpch_dir.mkdir(parents=True, exist_ok=True)
        run_cmd([str(VENV_PY), "-c", f"import duckdb; con=duckdb.connect('{tpch_db}'); con.execute('INSTALL tpch; LOAD tpch; CALL dbgen(sf=6);'); con.close()"])
        run_cmd(["sync"])

    # 3. CloudPhysics w100 dense 3.32 GiB backing file (869,203 * 4KiB)
    cp_dir = work_root / "ext_cloudphysics"
    cp_dat = cp_dir / "backing.dat"
    target_bytes = 869203 * 4096
    if not cp_dat.exists() or cp_dat.stat().st_size != target_bytes:
        log.info("Materializing CloudPhysics 3.32 GiB non-zero backing file (for real ext4 disk reads)...")
        cp_dir.mkdir(parents=True, exist_ok=True)
        # Fast C helper via dd from /dev/zero + fio verify? Wait: non-sparse file using fallocate + fio sequential write so real blocks exist!
        run_cmd(["fio", "--name=initcp", f"--filename={cp_dat}", f"--size={target_bytes}",
                 "--rw=write", "--bs=1M", "--ioengine=psync", "--direct=1"], capture=True)
        run_cmd(["sync"])


# ---------------- Individual Benchmark Runners ----------------
def run_pgbench_mixed(cg_name: str, work_root: Path) -> Dict[str, Any]:
    pg_run = work_root / "ext_pgdata_run"
    sock_dir = Path("/tmp/pg_sock_ext")
    sock_dir.mkdir(parents=True, exist_ok=True)
    log_file = work_root / "pg_bench.log"
    run_cmd(["sudo", "cgexec", "-g", f"memory:{cg_name}", "runuser", "-u", "ubuntu", "--",
             "taskset", "-c", "0,2",
             str(PG_BIN / "pg_ctl"), "-D", str(pg_run), "-l", str(log_file), "-o", f"-k {sock_dir}", "start"])
    scan_proc = None
    scan_count_file = Path("/tmp/pg_scan_count.txt")
    scan_count_file.write_text("0\n")
    try:
        # 10s warmup
        run_cmd(["sudo", "cgexec", "-g", f"memory:{cg_name}", "runuser", "-u", "ubuntu", "--",
                 "taskset", "-c", "0,2",
                 str(PG_BIN / "pgbench"), "-h", str(sock_dir), "-U", "postgres", "-S", "-c", "4", "-j", "2", "-T", "10", "bench"], capture=True)
        # Concurrent background sequential table scan inside SAME cgroup
        scan_sh = (
            f"c=0; while true; do "
            f"{PG_BIN}/psql -h {sock_dir} -U postgres -d bench -tAc 'SELECT count(*), sum(abalance) FROM pgbench_accounts;' > /dev/null 2>&1 || break; "
            f"c=$((c+1)); echo $c > {scan_count_file}; done"
        )
        scan_proc = subprocess.Popen(["sudo", "cgexec", "-g", f"memory:{cg_name}", "runuser", "-u", "ubuntu", "--",
                                      "taskset", "-c", "0,2", "/bin/sh", "-c", scan_sh])
        res = run_cmd(["sudo", "cgexec", "-g", f"memory:{cg_name}", "runuser", "-u", "ubuntu", "--",
                       "taskset", "-c", "0,2",
                       str(PG_BIN / "pgbench"), "-h", str(sock_dir), "-U", "postgres", "-S", "-c", "4", "-j", "2", "-T", "40", "bench"],
                      capture=True, timeout=180)
        if scan_proc is not None:
            subprocess.run(["sudo", "pkill", "-9", "-f", "pg_scan_count"], check=False)
            scan_proc.terminate()
            scan_proc.wait(timeout=5)
        tps = None
        lat_avg = None
        for ln in res.stdout.splitlines():
            m = re.search(r"tps = ([\d.]+)", ln)
            if m:
                tps = float(m.group(1))
            m2 = re.search(r"latency average = ([\d.]+) ms", ln)
            if m2:
                lat_avg = float(m2.group(1))
        scans = int(scan_count_file.read_text().strip() or "0")
        return {"pgbench_tps": tps, "latency_avg_ms": lat_avg, "bg_scan_passes": scans}
    finally:
        if scan_proc is not None and scan_proc.poll() is None:
            subprocess.run(["sudo", "pkill", "-9", "-f", "pg_scan_count"], check=False)
            scan_proc.kill()
            scan_proc.wait(timeout=5)
        run_cmd([str(PG_BIN / "pg_ctl"), "-D", str(pg_run), "stop", "-m", "fast"], check=False)


def run_duckdb_tpch(cg_name: str, work_root: Path) -> Dict[str, Any]:
    tpch_db = work_root / "ext_tpch" / "tpch_sf6.duckdb"
    py_code = f"""
import duckdb, time
con = duckdb.connect('{tpch_db}', read_only=True)
con.execute("SET memory_limit='128MB'; SET threads=2; SET temp_directory='/tmp/duckdb_tmp'; LOAD tpch;")
queries = [1, 3, 5, 6, 9, 18]
t0 = time.monotonic()
for _pass in range(2):
    for q in queries:
        con.execute(f"PRAGMA tpch({{q}});").fetchall()
dt = time.monotonic() - t0
con.close()
print(f"DUCKDB_TPCH_OK queries={{len(queries)*2}} runtime_sec={{dt:.4f}} qps={{(len(queries)*2)/dt:.4f}}")
"""
    res = run_cmd(["sudo", "cgexec", "-g", f"memory:{cg_name}", "runuser", "-u", "ubuntu", "--",
                   "taskset", "-c", "0,2", str(VENV_PY), "-c", py_code], capture=True, timeout=240)
    m = re.search(r"runtime_sec=([\d.]+)\s+qps=([\d.]+)", res.stdout)
    if not m:
        raise RuntimeError(f"Unexpected DuckDB output: {res.stdout}")
    return {"runtime_sec": float(m.group(1)), "qps": float(m.group(2))}


def run_filebench_webserver(cg_name: str, work_root: Path) -> Dict[str, Any]:
    fb_dir = work_root / "ext_fb_web"
    wml_path = Path("/tmp/ext_webserver.f")
    wml = f"""
set $dir={fb_dir}
set $nfiles=80000
set $meandirwidth=50
set $filesize=cvar(type=cvar-gamma,parameters=mean:16384;gamma:1.5)
set $nthreads=8
set $iosize=1m
set $meanappendsize=16k

define fileset name=bigfileset,path=$dir,size=$filesize,entries=$nfiles,dirwidth=$meandirwidth,prealloc=100,readonly
define fileset name=logfiles,path=$dir,size=$filesize,entries=1,dirwidth=$meandirwidth,prealloc

define process name=filereader,instances=1
{{
  thread name=filereaderthread,memsize=2m,instances=$nthreads
  {{
    flowop openfile name=openfile1,filesetname=bigfileset,fd=1
    flowop readwholefile name=readfile1,fd=1,iosize=$iosize
    flowop closefile name=closefile1,fd=1
    flowop openfile name=openfile2,filesetname=bigfileset,fd=1
    flowop readwholefile name=readfile2,fd=1,iosize=$iosize
    flowop closefile name=closefile2,fd=1
    flowop openfile name=openfile3,filesetname=bigfileset,fd=1
    flowop readwholefile name=readfile3,fd=1,iosize=$iosize
    flowop closefile name=closefile3,fd=1
    flowop openfile name=openfile4,filesetname=bigfileset,fd=1
    flowop readwholefile name=readfile4,fd=1,iosize=$iosize
    flowop closefile name=closefile4,fd=1
    flowop openfile name=openfile5,filesetname=bigfileset,fd=1
    flowop readwholefile name=readfile5,fd=1,iosize=$iosize
    flowop closefile name=closefile5,fd=1
    flowop appendfilerand name=appendlog,filesetname=logfiles,iosize=$meanappendsize,fd=2
  }}
}}
run 35
"""
    wml_path.write_text(wml)
    res = run_cmd(["sudo", "setarch", "x86_64", "-R", "cgexec", "-g", f"memory:{cg_name}", "taskset", "-c", "0,2",
                   str(FILEBENCH_BIN), "-f", str(wml_path)], capture=True, timeout=240)
    # Example: "1234.567: IO Summary: 450123 ops 12860.657 ops/s 12000/1200 rd/wr  210.5mb/s ..."
    m = re.search(r"IO Summary:\s+\d+\s+ops\s+([\d.]+)\s+ops/s.*?([\d.]+)mb/s", res.stdout)
    if not m:
        raise RuntimeError(f"Unexpected Filebench output: {res.stdout[-500:]}")
    return {"ops_per_sec": float(m.group(1)), "mb_per_sec": float(m.group(2))}


def run_cloudphysics_trace(cg_name: str, work_root: Path) -> Dict[str, Any]:
    cp_dat = work_root / "ext_cloudphysics" / "backing.dat"
    res = run_cmd(["sudo", "cgexec", "-g", f"memory:{cg_name}", "taskset", "-c", "0,2",
                   str(REPLAYER_BIN), str(cp_dat), str(TRACE_U32), "4"], capture=True, timeout=240)
    m = re.search(r"elapsed_sec=([\d.]+)\s+throughput_ops_s=([\d.]+)", res.stdout)
    if not m:
        raise RuntimeError(f"Unexpected Replayer output: {res.stdout}")
    return {"elapsed_sec": float(m.group(1)), "throughput_ops_s": float(m.group(2))}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=20261204)
    parser.add_argument("--work-root", type=Path, default=Path("/mnt/work"))
    parser.add_argument("--run-name", type=str, default="phase5_unseen_4bench_n1")
    parser.add_argument("--only-suite", type=str, default=None)
    args = parser.parse_args()

    krel = platform.release()
    if "cache-ext" not in krel:
        raise RuntimeError(f"Must run on 6.6.8-cache-ext+ kernel, got {krel}")

    suites = [
        {"suite": "ext_pgbench_mixed", "watch_dir": str(args.work_root / "ext_pgdata_run"), "cgroup_bytes": 512 * MiB},
        {"suite": "ext_duckdb_tpch", "watch_dir": str(args.work_root / "ext_tpch"), "cgroup_bytes": 512 * MiB},
        {"suite": "ext_filebench_webserver", "watch_dir": str(args.work_root / "ext_fb_web"), "cgroup_bytes": 512 * MiB},
        {"suite": "ext_cloudphysics_trace", "watch_dir": str(args.work_root / "ext_cloudphysics"), "cgroup_bytes": 384 * MiB},
    ]
    if args.only_suite:
        suites = [s for s in suites if s["suite"] == args.only_suite]

    out_dir = RAW_ROOT / args.run_name
    out_dir.mkdir(parents=True, exist_ok=True)

    with MachineLock(LOCK_FILE):
        prepare_datasets(args.work_root)

        rng = random.Random(args.seed)
        units = []
        for s in suites:
            pol_list = list(POLICIES)
            rng.shuffle(pol_list)
            for p in pol_list:
                units.append({
                    "unit_id": f"{s['suite']}__{p['id']}__iter1",
                    "suite": s["suite"],
                    "watch_dir": s["watch_dir"],
                    "cgroup_bytes": s["cgroup_bytes"],
                    "policy": p,
                })

        manifest = {
            "run_name": args.run_name,
            "seed": args.seed,
            "kernel": krel,
            "frozen_v3_sha256": sha256_file(V3_BIN),
            "script_sha256": sha256_file(Path(__file__)),
            "utc_start": datetime.now(timezone.utc).isoformat(),
            "total_units": len(units),
            "execution_order": [u["unit_id"] for u in units],
        }
        (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))

        results = []
        for idx, u in enumerate(units, 1):
            p = u["policy"]
            s_name = u["suite"]
            log.info("=== [%d/%d] %s ===", idx, len(units), u["unit_id"])
            rec: Dict[str, Any] = {
                "unit_id": u["unit_id"],
                "suite": s_name,
                "policy_id": p["id"],
                "cgroup_bytes": u["cgroup_bytes"],
                "utc_start": datetime.now(timezone.utc).isoformat(),
                "status": "FAILED",
            }
            policy_runner: Optional[SafePolicyRunner] = None
            try:
                # Pre-create clean mutable dirs BEFORE starting eBPF policy so dir_watcher indexes initial state
                if s_name == "ext_pgbench_mixed":
                    pg_run = args.work_root / "ext_pgdata_run"
                    if pg_run.exists():
                        shutil.rmtree(pg_run)
                    run_cmd(["rsync", "-a", f"{args.work_root / 'ext_pgdata_master'}/", f"{pg_run}/"])
                elif s_name == "ext_filebench_webserver":
                    fb_dir = args.work_root / "ext_fb_web"
                    if fb_dir.exists():
                        run_cmd(["sudo", "rm", "-rf", str(fb_dir)])
                    fb_dir.mkdir(parents=True, exist_ok=True)

                reset_system(p["mglru"])
                cg_name = CGROUP_BASELINE if p["kind"] == "baseline" else CGROUP_CACHE_EXT
                setup_cgroup(cg_name, u["cgroup_bytes"])

                if p["kind"] == "cache_ext":
                    policy_runner = SafePolicyRunner(
                        cg_name=cg_name,
                        loader_abs=p["loader_abs"],
                        watch_dir=u["watch_dir"],
                        cgroup_size=u["cgroup_bytes"],
                        needs_cgroup_size=p["needs_cgroup_size"],
                    )
                    policy_runner.start()

                if s_name == "ext_pgbench_mixed":
                    metrics = run_pgbench_mixed(cg_name, args.work_root)
                elif s_name == "ext_duckdb_tpch":
                    metrics = run_duckdb_tpch(cg_name, args.work_root)
                elif s_name == "ext_filebench_webserver":
                    metrics = run_filebench_webserver(cg_name, args.work_root)
                elif s_name == "ext_cloudphysics_trace":
                    metrics = run_cloudphysics_trace(cg_name, args.work_root)
                else:
                    raise ValueError(s_name)

                rec["results"] = metrics
                rec["status"] = "OK"
            except Exception as e:
                log.error("Unit %s FAILED: %s", u["unit_id"], e)
                rec["error"] = str(e)
            finally:
                if policy_runner is not None:
                    td = policy_runner.stop()
                    rec["teardown"] = td
                    if p["id"] == "cache_ext_as3fifo_v3" and "stdout" in td:
                        rec["v3_telemetry"] = parse_as3fifo_stats(td["stdout"])
                rec["utc_end"] = datetime.now(timezone.utc).isoformat()
                results.append(rec)
                (out_dir / "results.json").write_text(json.dumps(results, indent=2))

        dmesg_info = audit_dmesg(LOGS_ROOT / f"{args.run_name}_dmesg.log")
        summary = {
            "run_name": args.run_name,
            "ok_count": sum(1 for r in results if r["status"] == "OK"),
            "total": len(results),
            "dmesg": dmesg_info,
            "utc_end": datetime.now(timezone.utc).isoformat(),
        }
        (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))
        log.info("DONE: %d/%d OK, dmesg flagged=%d", summary["ok_count"], summary["total"], dmesg_info["flagged_count"])


if __name__ == "__main__":
    main()
