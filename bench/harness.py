#!/usr/bin/env python3
"""Reproducible ABBA benchmark harness for BloodScan vs a pinned baseline.

Zero third-party dependencies (Python 3 stdlib only). Every timed run is
validated against fixture ground truth before it is accepted; any mismatch is
a hard failure. Results are written to bench/results/<date>-<host>/ as
environment.json, runs.jsonl and summary.md.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import platform
import random
import re
import resource
import shlex
import shutil
import socket
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_SERVER = REPO_ROOT / "tests" / "fixture_server.py"
MICROBENCH_SRC = Path(__file__).resolve().parent / "microbench.c"
RESULTS_ROOT = Path(__file__).resolve().parent / "results"

BOOTSTRAP_RESAMPLES = 10_000
B1_PORT = 19101
B2_PORTS = (19101, 19102, 19103, 19104, 19105)
B3_PORTS = (3306, 5432, 6379, 8080, 8443, 27017)
BLOODSCAN_TIMEOUT_MS = 1000
BASELINE_TIMEOUT_MS = 1000
BASELINE_ULIMIT = 5000
PINNED_BASELINE_VERSION = "baseline 4.0.1"
PINNED_BASELINE_SHA256 = "8d61cd616407d7963b0567cd4b02433bc1e3f8bef724931d6770b3751148d240"
# Compressed port-range spec matching BloodScan's built-in `top1000` set
# (1,000 ports from ports.blood). reference baseline 4.0.1's `--top` reads `ports` from
# the config file and falls back to all 65,535 ports when `-n`/`--no-config`
# is set, so B3 passes the identical 1,000-port set explicitly via `-p`.
B3_TOP1000_SPEC = (
    "1-2,5,7,9,11,13,15,17,19-25,27,29,31,33,37,39,41-56,58,61-74,76,78-80,"
    "82,84-86,88-91,93-113,115-143,145-196,198-224,242-248,256-257,259-269,"
    "271,280-284,287,308-320,322-324,333,344-348,350-452,456-536,538-569,"
    "571-584,586-590,592-658,660-699,701-702,704-707,709-715,729-731,741-742,"
    "744,747-754,758-765,767,769-777,780,800-802,808,810,828-833,847-848,"
    "853-854,860-862,871,873,875,886-888,900-903,910-913,953,989-993,995-1001,"
    "1010,1021-1022,1025-1026,1029,1033-1275,1277-1302,1433-1434,1521,1723,"
    "1883,2049,2181,2375-2376,3000,3128,3260,3306,3389,4444,4567,5000,5060,"
    "5222,5432,5672,5900,5984,6000,6379,6443,6667,7001,7070,8000,8008,"
    "8080-8081,8088,8443,8888,9000,9042,9090,9092,9100,9200,9300,9418,11211,"
    "15672,27017-27018,50000"
)
VETH_PARENT = "bsv0"
VETH_PEER = "bsv1"
VETH_PARENT_IP = "10.77.0.1"
VETH_TARGET_DEFAULT = "10.77.0.2"
TUN_PARENT = "bstun0"
TUN_PEER = "bstun1"
TUN_PARENT_IP = "10.88.0.1/24"
TUN_TARGET_DEFAULT = "10.88.0.2"
MODES = ("connect", "syn")
CAP_NET_RAW_BIT = 13
TUN_BRIDGE_CODE = """
import fcntl
import os
import select
import struct
import sys

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

ready_path, parent_name, peer_name = sys.argv[1:4]

def attach(name):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    try:
        ifr = struct.pack("16sH", name.encode("ascii"), IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(fd, TUNSETIFF, ifr)
    except OSError:
        os.close(fd)
        raise
    return fd

parent_fd = attach(parent_name)
peer_fd = attach(peer_name)
tmp_path = f"{ready_path}.{os.getpid()}.tmp"
with open(tmp_path, "w", encoding="utf-8") as handle:
    handle.write("ready\\n")
os.replace(tmp_path, ready_path)
peer_of = {parent_fd: peer_fd, peer_fd: parent_fd}
while True:
    readable, _, _ = select.select([parent_fd, peer_fd], [], [])
    for fd in readable:
        try:
            packet = os.read(fd, 65536)
        except OSError:
            continue
        if not packet:
            continue
        try:
            os.write(peer_of[fd], packet)
        except OSError:
            continue
"""


@dataclass(frozen=True)
class BenchSpec:
    id: str
    title: str
    default_runs: int
    fixture_ports: tuple[int, ...]
    filtered: bool = False


BENCHMARKS: dict[str, BenchSpec] = {
    "B1": BenchSpec(
        id="B1",
        title="Startup / launch overhead (T0, 1 port)",
        default_runs=30,
        fixture_ports=(B1_PORT,),
    ),
    "B2": BenchSpec(
        id="B2",
        title="Full 65,535-port discover (loopback/veth, S2)",
        default_runs=10,
        fixture_ports=B2_PORTS,
    ),
    "B3": BenchSpec(
        id="B3",
        title="Sparse / top-1000 ports (S2)",
        default_runs=30,
        fixture_ports=B3_PORTS,
    ),
    "B9": BenchSpec(
        id="B9",
        title="All-filtered 65,535 ports (nftables DROP, S4)",
        default_runs=10,
        fixture_ports=(),
        filtered=True,
    ),
}


@dataclass
class RunResult:
    duration_ms: float | None
    exit_code: int | None
    rss_kib: int | None
    open_ports: list[int] | None
    accuracy_ok: bool
    error: str | None
    command: list[str]
    backend: str
    timing_command: list[str] | None = None


class AccuracyError(RuntimeError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def raw_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)


def sha256_file(path: str | Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def read_text(path: str | Path) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def read_sysctl(path: str) -> str | None:
    value = read_text(path)
    return value.strip() if value is not None else None


def tool_version_line(path: str) -> str | None:
    try:
        proc = subprocess.run(
            [path, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    lines = proc.stdout.strip().splitlines()
    return lines[0] if lines else None


def resolve_binary(raw: str) -> str:
    if "/" in raw:
        path = Path(raw).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"binary does not exist: {raw}")
        if not os.access(path, os.X_OK):
            raise PermissionError(f"binary is not executable: {raw}")
        return str(path.resolve())
    found = shutil.which(raw)
    if not found:
        raise FileNotFoundError(f"binary not found in PATH: {raw}")
    return str(Path(found).resolve())


def resolve_command(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"required command not found in PATH: {name}")
    return found


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Interleaved ABBA benchmark harness for BloodScan vs baseline",
    )
    parser.add_argument(
        "--bench",
        default="B1,B2,B3,B9",
        help="Comma-separated benchmark IDs (default: B1,B2,B3,B9)",
    )
    parser.add_argument(
        "--mode",
        choices=("connect", "syn", "both"),
        default="connect",
        help=(
            "Engine mode: connect, syn (raw L3; needs CAP_NET_RAW), or both "
            "(default: connect)"
        ),
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=None,
        help="Measured runs per tool (default per benchmark: B1=30, B2=10, B3=30, B9=10)",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=1,
        help="Warmup runs per tool before measurement (default: 1)",
    )
    parser.add_argument("--seed", type=int, default=1337, help="Bootstrap RNG base seed")
    parser.add_argument(
        "--topology",
        choices=("loopback", "veth", "tun"),
        default="loopback",
        help=(
            "Network topology (default: loopback; veth and tun require a "
            "rootless netns)"
        ),
    )
    parser.add_argument(
        "--target",
        default=None,
        help=(
            "Target IP (default: 127.0.0.1 for loopback, 10.77.0.2 for veth, "
            "10.88.0.2 for tun)"
        ),
    )
    parser.add_argument(
        "--results-dir",
        default=None,
        help="Override results directory (default: bench/results/<date>-<host>)",
    )
    parser.add_argument(
        "--allow-unpinned-baseline",
        action="store_true",
        help="Allow running even if BASELINE_BIN SHA-256 does not match PINNED_BASELINE_SHA256",
    )
    parser.add_argument("--veth-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--tun-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--child-iface", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--child-entered", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--child-ready", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--child-ports", default="", help=argparse.SUPPRESS)
    parser.add_argument("--child-target", default=None, help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def netns_child_main(args: argparse.Namespace) -> int:
    if not args.child_entered or not args.child_ready or not args.child_target:
        print("harness: missing child-netns arguments", file=sys.stderr)
        return 2
    if not FIXTURE_SERVER.is_file():
        print(f"harness: fixture server missing: {FIXTURE_SERVER}", file=sys.stderr)
        return 1
    iface = args.child_iface or (TUN_PEER if args.tun_child else VETH_PEER)
    require_arphrd_none = bool(args.tun_child)
    try:
        Path(args.child_entered).write_text("entered\n", encoding="utf-8")
        ip_bin = resolve_command("ip")
        subprocess.run([ip_bin, "link", "set", "lo", "up"], check=False, capture_output=True)
        deadline = time.monotonic() + 5.0
        while True:
            present = subprocess.run(
                [ip_bin, "link", "show", iface],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode == 0
            if present:
                break
            if time.monotonic() >= deadline:
                print(f"harness: {iface} did not appear in child netns", file=sys.stderr)
                return 1
            time.sleep(0.05)
        if require_arphrd_none:
            detail = subprocess.run(
                [ip_bin, "-d", "link", "show", "dev", iface],
                check=True,
                capture_output=True,
                text=True,
            )
            if "link/none" not in detail.stdout:
                print(
                    f"harness: {iface} is not ARPHRD_NONE (expected link/none)",
                    file=sys.stderr,
                )
                return 1
        subprocess.run(
            [ip_bin, "addr", "add", f"{args.child_target}/24", "dev", iface],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [ip_bin, "link", "set", iface, "up"],
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        print(f"harness: child-netns setup failed: {exc.stderr or exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"harness: child-netns setup failed: {exc}", file=sys.stderr)
        return 1
    os.execv(
        sys.executable,
        [
            sys.executable,
            str(FIXTURE_SERVER),
            "--bind",
            args.child_target,
            "--ports",
            args.child_ports,
            "--ready-file",
            args.child_ready,
        ],
    )
    return 1


def wait_for_nonempty_file(path: Path, proc: subprocess.Popen[bytes], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if path.stat().st_size > 0:
                return True
        except OSError:
            pass
        if proc.poll() is not None:
            try:
                return path.stat().st_size > 0
            except OSError:
                return False
        time.sleep(0.05)
    return False


class Fixture:
    """Starts fixture_server on loopback or in a child netns behind a veth pair."""

    def __init__(self, topology: str, target: str, ports: Sequence[int]) -> None:
        self.topology = topology
        self.target = target
        self.ports = tuple(sorted(ports))
        self.expected_open_ports = sorted(self.ports)
        self._tmp: Path | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._bridge_proc: subprocess.Popen[bytes] | None = None
        self._veth_created = False
        self._tun_created = False
        self._stderr_path: Path | None = None

    @property
    def child_pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    def _read_ready(self, ready: Path) -> None:
        try:
            doc = json.loads(ready.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"invalid fixture ready JSON {ready}: {exc}") from exc
        if doc.get("bind") != self.target:
            raise RuntimeError(
                f"fixture bind mismatch: {doc.get('bind')!r} != {self.target!r}"
            )
        if doc.get("open_ports") != self.expected_open_ports:
            raise RuntimeError(
                f"fixture ground truth mismatch: {doc.get('open_ports')!r} "
                f"!= expected {self.expected_open_ports!r}"
            )

    def start(self) -> None:
        if not FIXTURE_SERVER.is_file():
            raise RuntimeError(f"fixture server not found: {FIXTURE_SERVER}")
        self._tmp = Path(tempfile.mkdtemp(prefix="bloodscan-bench-fixture-"))
        try:
            if self.topology == "loopback":
                self._start_loopback()
            elif self.topology == "veth":
                self._start_veth()
            elif self.topology == "tun":
                self._start_tun()
            else:
                raise RuntimeError(f"unknown topology: {self.topology}")
        except Exception:
            self.stop()
            raise

    def _start_loopback(self) -> None:
        assert self._tmp is not None
        ready = self._tmp / "ready.json"
        self._stderr_path = self._tmp / "fixture.stderr"
        ports_csv = ",".join(str(p) for p in self.ports)
        with open(self._stderr_path, "wb") as err:
            self._proc = subprocess.Popen(
                [
                    sys.executable,
                    str(FIXTURE_SERVER),
                    "--bind",
                    self.target,
                    "--ports",
                    ports_csv,
                    "--ready-file",
                    str(ready),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err,
            )
        if not wait_for_nonempty_file(ready, self._proc, 5.0):
            detail = read_text(self._stderr_path) or ""
            raise RuntimeError(f"fixture_server failed to become ready: {detail.strip()}")
        self._read_ready(ready)

    def _start_veth(self) -> None:
        assert self._tmp is not None
        ip_bin = resolve_command("ip")
        unshare_bin = resolve_command("unshare")
        try:
            iface = ipaddress.ip_interface(f"{self.target}/24")
        except ValueError as exc:
            raise RuntimeError(f"invalid veth target IP: {self.target}") from exc
        if iface.version != 4:
            raise RuntimeError("veth topology currently requires an IPv4 target")
        parent_ip = iface.network.network_address + 1
        if str(parent_ip) == str(iface.ip):
            parent_ip = iface.network.network_address + 2
        parent_cidr = f"{parent_ip}/24"

        def ip_run(args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
            proc = subprocess.run(
                [ip_bin, *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
            )
            if check and proc.returncode != 0:
                raise RuntimeError(
                    f"ip {' '.join(args)} failed: {proc.stderr.strip()} "
                    "(veth requires CAP_NET_ADMIN; run inside "
                    "`unshare --user --map-root-user --net`)"
                )
            return proc

        if ip_run(["link", "show", VETH_PARENT], check=False).returncode == 0:
            raise RuntimeError(
                f"interface {VETH_PARENT} already exists; run in a fresh rootless netns"
            )
        ip_run(["link", "add", VETH_PARENT, "type", "veth", "peer", "name", VETH_PEER])
        self._veth_created = True

        entered = self._tmp / "entered"
        ready = self._tmp / "ready.json"
        self._stderr_path = self._tmp / "fixture.stderr"
        ports_csv = ",".join(str(p) for p in self.ports)
        child_cmd = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--veth-child",
            "--child-entered",
            str(entered),
            "--child-ready",
            str(ready),
            "--child-ports",
            ports_csv,
            "--child-target",
            self.target,
        ]
        with open(self._stderr_path, "wb") as err:
            self._proc = subprocess.Popen(
                [unshare_bin, "--net", *child_cmd],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err,
            )
        if not wait_for_nonempty_file(entered, self._proc, 5.0):
            detail = read_text(self._stderr_path) or ""
            raise RuntimeError(
                f"failed to enter child netns via unshare --net: {detail.strip()}"
            )
        try:
            ip_run(["link", "set", VETH_PEER, "netns", str(self._proc.pid)])
        except RuntimeError as exc:
            raise RuntimeError(
                f"failed to move {VETH_PEER} into child netns: {exc}"
            ) from exc
        ip_run(["addr", "add", parent_cidr, "dev", VETH_PARENT])
        ip_run(["link", "set", VETH_PARENT, "up"])
        if not wait_for_nonempty_file(ready, self._proc, 5.0):
            detail = read_text(self._stderr_path) or ""
            raise RuntimeError(f"veth fixture_server failed to become ready: {detail.strip()}")
        self._read_ready(ready)

    def _start_tun(self) -> None:
        assert self._tmp is not None
        tun_dev = Path("/dev/net/tun")
        try:
            is_char = stat.S_ISCHR(tun_dev.stat().st_mode)
        except OSError:
            is_char = False
        if not is_char:
            raise RuntimeError("/dev/net/tun is missing or not a character device")
        try:
            iface = ipaddress.ip_interface(f"{self.target}/24")
        except ValueError as exc:
            raise RuntimeError(f"invalid tun target IP: {self.target}") from exc
        if iface.version != 4:
            raise RuntimeError("tun topology currently requires an IPv4 target")
        parent_ip = iface.network.network_address + 1
        if str(parent_ip) == str(iface.ip):
            parent_ip = iface.network.network_address + 2
        parent_cidr = f"{parent_ip}/24"

        ip_bin = resolve_command("ip")
        unshare_bin = resolve_command("unshare")

        def ip_run(args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
            proc = subprocess.run(
                [ip_bin, *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
            )
            if check and proc.returncode != 0:
                raise RuntimeError(
                    f"ip {' '.join(args)} failed: {proc.stderr.strip()} "
                    "(tun topology requires CAP_NET_ADMIN; run inside "
                    "`unshare --user --map-root-user --net`)"
                )
            return proc

        for name in (TUN_PARENT, TUN_PEER):
            if ip_run(["link", "show", name], check=False).returncode == 0:
                raise RuntimeError(
                    f"interface {name} already exists; run in a fresh rootless netns"
                )
        ip_run(["tuntap", "add", "dev", TUN_PARENT, "mode", "tun"])
        self._tun_created = True
        ip_run(["tuntap", "add", "dev", TUN_PEER, "mode", "tun"])

        bridge_ready = self._tmp / "tun-bridge-ready"
        bridge_err_path = self._tmp / "tun-bridge.stderr"
        with open(bridge_err_path, "wb") as err:
            self._bridge_proc = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    TUN_BRIDGE_CODE,
                    str(bridge_ready),
                    TUN_PARENT,
                    TUN_PEER,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err,
            )
        if not wait_for_nonempty_file(bridge_ready, self._bridge_proc, 5.0):
            detail = read_text(bridge_err_path) or ""
            raise RuntimeError(f"TUN bridge failed to attach: {detail.strip()}")

        entered = self._tmp / "entered"
        ready = self._tmp / "ready.json"
        self._stderr_path = self._tmp / "fixture.stderr"
        ports_csv = ",".join(str(p) for p in self.ports)
        child_cmd = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--tun-child",
            "--child-iface",
            TUN_PEER,
            "--child-entered",
            str(entered),
            "--child-ready",
            str(ready),
            "--child-ports",
            ports_csv,
            "--child-target",
            self.target,
        ]
        with open(self._stderr_path, "wb") as err:
            self._proc = subprocess.Popen(
                [unshare_bin, "--net", *child_cmd],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err,
            )
        if not wait_for_nonempty_file(entered, self._proc, 5.0):
            detail = read_text(self._stderr_path) or ""
            raise RuntimeError(
                f"failed to enter TUN child netns via unshare --net: {detail.strip()}"
            )
        try:
            ip_run(["link", "set", TUN_PEER, "netns", str(self._proc.pid)])
        except RuntimeError as exc:
            raise RuntimeError(
                f"failed to move {TUN_PEER} into child netns: {exc}"
            ) from exc
        ip_run(["addr", "add", parent_cidr, "dev", TUN_PARENT])
        ip_run(["link", "set", TUN_PARENT, "up"])
        if not wait_for_nonempty_file(ready, self._proc, 5.0):
            detail = read_text(self._stderr_path) or ""
            raise RuntimeError(f"TUN fixture_server failed to become ready: {detail.strip()}")
        self._read_ready(ready)

    @staticmethod
    def _stop_proc(proc: subprocess.Popen[bytes] | None) -> None:
        if proc is None:
            return
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass

    def stop(self) -> None:
        self._stop_proc(self._proc)
        self._proc = None
        self._stop_proc(self._bridge_proc)
        self._bridge_proc = None
        ip_bin = shutil.which("ip")
        if self._veth_created:
            if ip_bin:
                subprocess.run(
                    [ip_bin, "link", "del", VETH_PARENT],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            self._veth_created = False
        if self._tun_created:
            if ip_bin:
                for name in (TUN_PEER, TUN_PARENT):
                    subprocess.run(
                        [ip_bin, "link", "del", name],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
            self._tun_created = False
        if self._tmp is not None:
            shutil.rmtree(self._tmp, ignore_errors=True)
            self._tmp = None


class IngressDropFilter:
    """nftables input-chain DROP for all TCP ports (B9 all-filtered fixture).

    The rule drops probes on the target's input hook (matching the functional
    S4 fixture in tests/netns.sh). For veth/tun topologies the target lives in
    a child netns and the rule is installed there via nsenter. An output-hook
    DROP in the scanner netns would make raw-socket sendto() return EPERM on
    dropped probes instead of modelling a filtered target.
    """

    def __init__(self, port_range: str = "1-65535", namespace_pid: int | None = None) -> None:
        self.port_range = port_range
        self.namespace_pid = namespace_pid
        self.table = f"bloodscan_bench_{os.getpid()}"
        self._nft: str | None = None
        self._prefix: list[str] = []

    def _run_nft(self, args: Sequence[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        assert self._nft is not None
        proc = subprocess.run(
            [*self._prefix, self._nft, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
        )
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"nft {' '.join(args)} failed: {proc.stderr.strip()} "
                "(B9 needs rootless userns netns with CAP_NET_ADMIN and nftables: "
                "run under `unshare --user --map-root-user --net`)"
            )
        return proc

    def start(self) -> None:
        try:
            self._nft = resolve_command("nft")
        except RuntimeError as exc:
            raise RuntimeError(
                "nft is required for B9 all-filtered mode; install nftables"
            ) from exc
        if self.namespace_pid is not None:
            try:
                nsenter = resolve_command("nsenter")
            except RuntimeError as exc:
                raise RuntimeError(
                    "nsenter is required to install the B9 filter in the target netns"
                ) from exc
            self._prefix = [nsenter, "-t", str(self.namespace_pid), "-n"]
        try:
            self._run_nft(["delete", "table", "inet", self.table], check=False)
            self._run_nft(["add", "table", "inet", self.table])
            self._run_nft(
                [
                    f"add chain inet {self.table} input "
                    "{ type filter hook input priority 0; policy accept; }"
                ]
            )
            self._run_nft(
                [
                    "add",
                    "rule",
                    "inet",
                    self.table,
                    "input",
                    "tcp",
                    "dport",
                    self.port_range,
                    "drop",
                ]
            )
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        if self._nft is not None:
            self._run_nft(["delete", "table", "inet", self.table], check=False)
            self._nft = None
            self._prefix = []


def abba_sequence(runs: int) -> list[str]:
    sequence: list[str] = []
    blocks = runs // 2
    for _ in range(blocks):
        sequence.extend(["bloodscan", "baseline", "baseline", "bloodscan"])
    if runs % 2:
        sequence.extend(["bloodscan", "baseline"])
    return sequence


def parse_bloodscan_json(
    stdout: str,
    target: str,
    expected_engine: str | None = None,
    expect_all_filtered: bool = False,
) -> list[int]:
    doc = json.loads(stdout)
    if not isinstance(doc, dict):
        raise ValueError("BloodScan JSON root is not an object")
    engine = doc.get("engine")
    if expected_engine is not None and engine != expected_engine:
        raise ValueError(f"BloodScan engine={engine!r}, expected {expected_engine!r}")
    hosts = doc.get("hosts")
    if not isinstance(hosts, list):
        raise ValueError("BloodScan JSON missing hosts list")
    matching = [h for h in hosts if isinstance(h, dict) and h.get("ip") == target]
    if len(matching) != 1:
        raise ValueError(f"expected exactly one host {target!r}, found {len(matching)}")
    host = matching[0]
    if doc.get("complete") is not True:
        raise ValueError(f"BloodScan complete={doc.get('complete')!r}")
    raw_ports = host.get("open_ports")
    if not isinstance(raw_ports, list) or not all(isinstance(p, int) for p in raw_ports):
        raise ValueError(f"invalid open_ports: {raw_ports!r}")
    counts = host.get("counts")
    if isinstance(counts, dict):
        if counts.get("open") != len(raw_ports):
            raise ValueError(
                f"counts.open={counts.get('open')!r} != len(open_ports)={len(raw_ports)}"
            )
        parts = [counts.get(k) for k in ("open", "closed", "filtered", "unknown")]
        if all(isinstance(v, int) for v in parts) and isinstance(counts.get("scanned"), int):
            if sum(parts) != counts["scanned"]:  # type: ignore[arg-type]
                raise ValueError(
                    f"counts sum {sum(parts)} != scanned={counts.get('scanned')!r}"
                )
        if expect_all_filtered:
            if (
                counts.get("filtered") != counts.get("scanned")
                or counts.get("open") != 0
                or counts.get("closed") != 0
                or counts.get("unknown") != 0
            ):
                raise ValueError(
                    "filtered fixture expected all ports filtered, got "
                    f"counts={counts!r}"
                )
    elif expect_all_filtered:
        raise ValueError("filtered fixture missing counts object")
    return sorted(raw_ports)


def parse_baseline_greppable(stdout: str, target: str) -> list[int]:
    ports: list[int] = []
    seen_host = False
    line_re = re.compile(r"^\s*(\S+)\s*->\s*\[([^\]]*)\]\s*$")
    for line in stdout.splitlines():
        if not line.strip():
            continue
        match = line_re.match(line)
        if not match:
            raise ValueError(f"unexpected baseline -g output line: {line!r}")
        host = match.group(1)
        if host != target:
            raise ValueError(f"baseline reported host {host!r}, expected {target!r}")
        seen_host = True
        inside = match.group(2).strip()
        if inside:
            for token in inside.split(","):
                token = token.strip()
                if not token.isdigit():
                    raise ValueError(f"invalid port token in baseline output: {token!r}")
                ports.append(int(token))
    if not seen_host and not stdout.strip():
        return []
    return sorted(set(ports))


def measure_direct(
    cmd: list[str],
    parser: Callable[[str], list[int]],
    expected: list[int],
    timeout: float = 300.0,
) -> RunResult:
    start = raw_ns()
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return RunResult(
            duration_ms=None,
            exit_code=None,
            rss_kib=None,
            open_ports=None,
            accuracy_ok=False,
            error=f"{type(exc).__name__}: {exc}",
            command=cmd,
            backend="direct",
        )
    end = raw_ns()
    duration_ms = (end - start) / 1_000_000.0
    exit_code = proc.returncode
    try:
        open_ports = parser(proc.stdout)
    except Exception as exc:
        return RunResult(
            duration_ms=duration_ms,
            exit_code=exit_code,
            rss_kib=None,
            open_ports=None,
            accuracy_ok=False,
            error=f"output parse error: {exc}",
            command=cmd,
            backend="direct",
        )
    errors: list[str] = []
    if exit_code != 0:
        errors.append(f"exit_code={exit_code}")
    if open_ports != expected:
        errors.append(f"open_ports={open_ports} != expected {expected}")
    return RunResult(
        duration_ms=duration_ms,
        exit_code=exit_code,
        rss_kib=None,
        open_ports=open_ports,
        accuracy_ok=not errors,
        error="; ".join(errors) if errors else None,
        command=cmd,
        backend="direct",
    )


def measure_microbench(
    microbench: Path,
    cmd: list[str],
    parser: Callable[[str], list[int]],
    expected: list[int],
    timeout: float = 300.0,
) -> RunResult:
    stdout_tmp = Path(tempfile.mkdtemp(prefix="bloodscan-stdout-"))
    stdout_file = stdout_tmp / "child.stdout"
    timing_cmd = [str(microbench), "--stdout-file", str(stdout_file), "1", *cmd]
    try:
        try:
            proc = subprocess.run(
                timing_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return RunResult(
                duration_ms=None,
                exit_code=None,
                rss_kib=None,
                open_ports=None,
                accuracy_ok=False,
                error=f"microbench failed: {type(exc).__name__}: {exc}",
                command=cmd,
                backend="microbench",
                timing_command=timing_cmd,
            )
        if proc.returncode != 0:
            return RunResult(
                duration_ms=None,
                exit_code=None,
                rss_kib=None,
                open_ports=None,
                accuracy_ok=False,
                error=f"microbench exited {proc.returncode}: {proc.stderr.strip()}",
                command=cmd,
                backend="microbench",
                timing_command=timing_cmd,
            )
        try:
            summary = json.loads(proc.stdout)
            duration_ms = float(summary["median_ms"])
            rss_kib = int(summary["median_rss_kib"])
            codes = summary["exit_codes"]
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            return RunResult(
                duration_ms=None,
                exit_code=None,
                rss_kib=None,
                open_ports=None,
                accuracy_ok=False,
                error=f"microbench JSON parse error: {exc}",
                command=cmd,
                backend="microbench",
                timing_command=timing_cmd,
            )
        exit_code = (
            codes[0]
            if isinstance(codes, list) and len(codes) == 1 and isinstance(codes[0], int)
            else None
        )
        captured_stdout = read_text(stdout_file)
        if captured_stdout is None:
            return RunResult(
                duration_ms=duration_ms,
                exit_code=exit_code,
                rss_kib=rss_kib,
                open_ports=None,
                accuracy_ok=False,
                error=f"failed to read captured child stdout: {stdout_file}",
                command=cmd,
                backend="microbench",
                timing_command=timing_cmd,
            )
        try:
            open_ports = parser(captured_stdout)
        except Exception as exc:
            return RunResult(
                duration_ms=duration_ms,
                exit_code=exit_code,
                rss_kib=rss_kib,
                open_ports=None,
                accuracy_ok=False,
                error=f"output parse error: {exc}",
                command=cmd,
                backend="microbench",
                timing_command=timing_cmd,
            )
        errors: list[str] = []
        if exit_code is None:
            errors.append(f"unexpected microbench exit_codes={codes!r}")
        elif exit_code != 0:
            errors.append(f"microbench child exit_code={exit_code}")
        if open_ports != expected:
            errors.append(f"open_ports={open_ports} != expected {expected}")
        return RunResult(
            duration_ms=duration_ms,
            exit_code=exit_code,
            rss_kib=rss_kib,
            open_ports=open_ports,
            accuracy_ok=not errors,
            error="; ".join(errors) if errors else None,
            command=cmd,
            backend="microbench",
            timing_command=timing_cmd,
        )
    finally:
        shutil.rmtree(stdout_tmp, ignore_errors=True)


def ensure_microbench() -> tuple[Path, Path | None]:
    env_bin = os.environ.get("MICROBENCH_BIN")
    if env_bin:
        path = Path(resolve_binary(env_bin))
        return path, None
    if not MICROBENCH_SRC.is_file():
        raise RuntimeError(f"microbench source not found: {MICROBENCH_SRC}")
    compiler = os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
    if not compiler:
        raise RuntimeError("no C compiler found (need clang or cc for microbench.c)")
    tmpdir = Path(tempfile.mkdtemp(prefix="bloodscan-microbench-"))
    out = tmpdir / "microbench"
    proc = subprocess.run(
        [compiler, "-O2", "-Wall", "-Wextra", "-std=c11", str(MICROBENCH_SRC), "-o", str(out)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    if proc.returncode != 0:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise RuntimeError(f"microbench compilation failed:\n{proc.stderr.strip()}")
    return out, tmpdir


def build_commands(
    spec: BenchSpec,
    target: str,
    bloodscan_bin: str,
    baseline_bin: str,
    mode: str = "connect",
) -> dict[str, list[str]]:
    if mode not in MODES:
        raise ValueError(f"unsupported benchmark mode: {mode!r}")
    if spec.id == "B1":
        bs_port_args = ["-p", str(B1_PORT)]
        base_port_args = ["-p", str(B1_PORT)]
    elif spec.id == "B3":
        bs_port_args = ["-p", "top1000"]
        base_port_args = ["-p", B3_TOP1000_SPEC]
    else:
        bs_port_args = ["-p", "1-65535"]
        base_port_args = ["-r", "1-65535"]
    baseline_cmd = [
        baseline_bin,
        "-a",
        target,
        "-n",
        *base_port_args,
        "-g",
        "-t",
        str(BASELINE_TIMEOUT_MS),
        "--ulimit",
        str(BASELINE_ULIMIT),
    ]
    if mode == "syn":
        baseline_cmd.extend(["--scan-type", "syn"])
    return {
        "bloodscan": [
            bloodscan_bin,
            target,
            *bs_port_args,
            "--mode",
            mode,
            "--timeout",
            str(BLOODSCAN_TIMEOUT_MS),
            "--json",
            "--no-banner",
            "--no-progress",
            "--no-nmap",
        ],
        "baseline": baseline_cmd,
    }


def median_sorted(sorted_values: list[float]) -> float:
    n = len(sorted_values)
    if n == 0:
        raise ValueError("empty sample")
    if n % 2:
        return sorted_values[n // 2]
    return (sorted_values[n // 2 - 1] + sorted_values[n // 2]) / 2.0


def percentile_nearest_rank(sorted_values: list[float], pct: float) -> float:
    n = len(sorted_values)
    idx = max(0, min(n - 1, math.ceil(pct / 100.0 * n) - 1))
    return sorted_values[idx]


def summarize_values(values: list[float], rss_values: list[int]) -> dict[str, object]:
    sorted_vals = sorted(values)
    return {
        "n": len(sorted_vals),
        "median_ms": median_sorted(sorted_vals),
        "min_ms": sorted_vals[0],
        "p95_ms": percentile_nearest_rank(sorted_vals, 95.0),
        "max_ms": sorted_vals[-1],
        "stddev_ms": statistics.stdev(sorted_vals) if len(sorted_vals) > 1 else 0.0,
        "median_rss_kib": int(round(statistics.median(rss_values))) if rss_values else None,
    }


def quantile_sorted(sorted_values: list[float], q: float) -> float:
    n = len(sorted_values)
    if n == 1:
        return sorted_values[0]
    pos = q * (n - 1)
    lower = int(math.floor(pos))
    upper = min(lower + 1, n - 1)
    frac = pos - lower
    return sorted_values[lower] * (1.0 - frac) + sorted_values[upper] * frac


def bootstrap_ci_medians(
    bloodscan_values: list[float],
    baseline_values: list[float],
    resamples: int,
    seed: int,
) -> tuple[float, float]:
    """Paired ABBA-block bootstrap 95% CI on median(bloodscan_i - baseline_i)."""
    if len(bloodscan_values) != len(baseline_values) or not bloodscan_values:
        raise ValueError("paired bootstrap requires equal non-empty sample lists")
    paired_diffs = [a - b for a, b in zip(bloodscan_values, baseline_values)]
    # Group consecutive paired differences into ABBA blocks of size 2
    # (preserving drift cancellation across A,B,B,A; trailing odd pair is size 1).
    blocks = [paired_diffs[i : i + 2] for i in range(0, len(paired_diffs), 2)]
    num_blocks = len(blocks)
    rng = random.Random(seed)
    boot_medians: list[float] = []
    for _ in range(resamples):
        sample_diffs: list[float] = []
        for _ in range(num_blocks):
            sample_diffs.extend(blocks[rng.randrange(num_blocks)])
        sample_diffs.sort()
        boot_medians.append(median_sorted(sample_diffs))
    boot_medians.sort()
    return quantile_sorted(boot_medians, 0.025), quantile_sorted(boot_medians, 0.975)


def has_cap_net_raw() -> bool:
    status = read_text("/proc/self/status") or ""
    for line in status.splitlines():
        if line.startswith("CapEff:"):
            try:
                value = int(line.split(":", 1)[1].strip(), 16)
            except ValueError:
                return False
            return bool(value & (1 << CAP_NET_RAW_BIT))
    return False


def collect_environment(
    args: argparse.Namespace,
    bloodscan_bin: str,
    baseline_bin: str,
    benches: list[BenchSpec],
    target: str,
) -> dict[str, object]:
    uname = platform.uname()
    cpu_model = None
    cpuinfo = read_text("/proc/cpuinfo") or ""
    for line in cpuinfo.splitlines():
        if line.lower().startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip() if ":" in line else None
            break
    mem_total_kib = None
    for line in (read_text("/proc/meminfo") or "").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                mem_total_kib = int(parts[1])
            break
    nofile_soft, nofile_hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    baseline_sha = sha256_file(baseline_bin)
    bloodscan_sha = sha256_file(bloodscan_bin)
    baseline_version = tool_version_line(baseline_bin)
    bloodscan_version = tool_version_line(bloodscan_bin)
    clang = shutil.which("clang")
    clang_version = None
    if clang:
        try:
            proc = subprocess.run(
                [clang, "--version"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                timeout=10,
            )
            lines = proc.stdout.strip().splitlines()
            clang_version = lines[0] if lines else None
        except (OSError, subprocess.SubprocessError):
            clang_version = None
    return {
        "schema": 1,
        "timestamp_utc": utc_now(),
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "uname": {
            "system": uname.system,
            "node": uname.node,
            "release": uname.release,
            "version": uname.version,
            "machine": uname.machine,
        },
        "python_version": platform.python_version(),
        "cpu": {
            "model_name": cpu_model,
            "logical_cpus": os.cpu_count(),
        },
        "memory_total_kib": mem_total_kib,
        "nofile": {
            "soft": nofile_soft,
            "hard": nofile_hard,
        },
        "governor": read_sysctl(
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"
        ),
        "sysctls": {
            "net.ipv4.ip_local_port_range": read_sysctl(
                "/proc/sys/net/ipv4/ip_local_port_range"
            ),
            "net.netfilter.nf_conntrack_count": read_sysctl(
                "/proc/sys/net/netfilter/nf_conntrack_count"
            ),
            "net.netfilter.nf_conntrack_max": read_sysctl(
                "/proc/sys/net/netfilter/nf_conntrack_max"
            ),
            "net.core.somaxconn": read_sysctl("/proc/sys/net/core/somaxconn"),
            "net.ipv4.tcp_rmem": read_sysctl("/proc/sys/net/ipv4/tcp_rmem"),
            "net.ipv4.tcp_wmem": read_sysctl("/proc/sys/net/ipv4/tcp_wmem"),
        },
        "clang_version": clang_version,
        "microbench_source": str(MICROBENCH_SRC),
        "microbench_sha256": sha256_file(MICROBENCH_SRC),
        "fixture_server": {
            "path": str(FIXTURE_SERVER),
            "sha256": sha256_file(FIXTURE_SERVER),
        },
        "bloodscan": {
            "path": bloodscan_bin,
            "version": bloodscan_version,
            "sha256": bloodscan_sha,
        },
        "baseline": {
            "path": baseline_bin,
            "version": baseline_version,
            "sha256": baseline_sha,
            "pinned_version": PINNED_BASELINE_VERSION,
            "pinned_sha256": PINNED_BASELINE_SHA256,
            "sha256_matches_pinned": baseline_sha == PINNED_BASELINE_SHA256,
            "allow_unpinned_baseline": args.allow_unpinned_baseline,
        },
        "topology": args.topology,
        "target": target,
        "mode": args.mode,
        "cap_net_raw": has_cap_net_raw(),
        "benchmarks_requested": [b.id for b in benches],
        "runs_per_tool_override": args.runs,
        "warmup": args.warmup,
        "seed": args.seed,
        "bootstrap_resamples": BOOTSTRAP_RESAMPLES,
    }


def append_run_entry(
    handle: object,
    *,
    spec: BenchSpec,
    mode: str,
    topology: str,
    target: str,
    tool: str,
    kind: str,
    run_index: int | None,
    order_index: int | None,
    result: RunResult,
    expected: list[int],
) -> None:
    entry: dict[str, object] = {
        "timestamp_utc": utc_now(),
        "benchmark": spec.id,
        "mode": mode,
        "topology": topology,
        "target": target,
        "tool": tool,
        "kind": kind,
        "run_index": run_index,
        "order_index": order_index,
        "duration_ms": (
            round(result.duration_ms, 6) if result.duration_ms is not None else None
        ),
        "exit_code": result.exit_code,
        "rss_kib": result.rss_kib,
        "expected_open_ports": expected,
        "open_ports": result.open_ports,
        "accuracy_ok": result.accuracy_ok,
        "error": result.error,
        "backend": result.backend,
        "command": result.command,
    }
    if result.timing_command is not None:
        entry["timing_command"] = result.timing_command
    assert hasattr(handle, "write")
    handle.write(json.dumps(entry, sort_keys=True) + "\n")  # type: ignore[union-attr]
    handle.flush()  # type: ignore[union-attr]


def run_benchmark(
    spec: BenchSpec,
    args: argparse.Namespace,
    *,
    mode: str,
    target: str,
    bloodscan_bin: str,
    baseline_bin: str,
    microbench: Path | None,
    runs_handle: object,
    bench_index: int,
) -> dict[str, object]:
    runs_per_tool = args.runs if args.runs is not None else spec.default_runs
    if runs_per_tool < 1:
        raise ValueError("runs per tool must be >= 1")
    if args.warmup < 0:
        raise ValueError("warmup must be >= 0")
    commands = build_commands(spec, target, bloodscan_bin, baseline_bin, mode)
    expected = sorted(spec.fixture_ports)
    parsers: dict[str, Callable[[str], list[int]]] = {
        "bloodscan": lambda out: parse_bloodscan_json(
            out, target, expected_engine=mode, expect_all_filtered=spec.filtered
        ),
        "baseline": lambda out: parse_baseline_greppable(out, target),
    }
    measured: dict[str, list[float]] = {"bloodscan": [], "baseline": []}
    rss: dict[str, list[int]] = {"bloodscan": [], "baseline": []}
    report: dict[str, object] = {
        "id": spec.id,
        "title": spec.title,
        "mode": mode,
        "status": "failed",
        "error": None,
        "topology": args.topology,
        "target": target,
        "expected_open_ports": expected,
        "fixture_ports": list(spec.fixture_ports),
        "runs_per_tool": runs_per_tool,
        "warmup": args.warmup,
        "commands": commands,
        "measured": measured,
        "rss": rss,
        "stats": {"bloodscan": None, "baseline": None},
        "comparison": None,
    }
    fixture = Fixture(args.topology, target, spec.fixture_ports)
    drop_filter: IngressDropFilter | None = None

    def execute(tool: str) -> RunResult:
        cmd = commands[tool]
        parser = parsers[tool]
        if spec.id in ("B1", "B2", "B3"):
            if microbench is None:
                raise RuntimeError(f"{spec.id} requires a compiled microbench binary")
            return measure_microbench(microbench, cmd, parser, expected)
        return measure_direct(cmd, parser, expected)

    try:
        fixture.start()
        if spec.filtered:
            ns_pid = fixture.child_pid if args.topology != "loopback" else None
            drop_filter = IngressDropFilter("1-65535", ns_pid)
            drop_filter.start()
        for warm_index in range(args.warmup):
            order = ("bloodscan", "baseline") if warm_index % 2 == 0 else ("baseline", "bloodscan")
            for tool in order:
                result = execute(tool)
                append_run_entry(
                    runs_handle,
                    spec=spec,
                    mode=mode,
                    topology=args.topology,
                    target=target,
                    tool=tool,
                    kind="warmup",
                    run_index=warm_index,
                    order_index=None,
                    result=result,
                    expected=expected,
                )
                if not result.accuracy_ok:
                    raise AccuracyError(f"{tool} warmup failed: {result.error}")
        sequence = abba_sequence(runs_per_tool)
        counts = {"bloodscan": 0, "baseline": 0}
        for order_index, tool in enumerate(sequence):
            run_index = counts[tool]
            counts[tool] += 1
            result = execute(tool)
            append_run_entry(
                runs_handle,
                spec=spec,
                mode=mode,
                topology=args.topology,
                target=target,
                tool=tool,
                kind="measured",
                run_index=run_index,
                order_index=order_index,
                result=result,
                expected=expected,
            )
            if not result.accuracy_ok:
                raise AccuracyError(f"{tool} measured run {run_index} failed: {result.error}")
            assert result.duration_ms is not None
            measured[tool].append(result.duration_ms)
            if result.rss_kib is not None:
                rss[tool].append(result.rss_kib)

        stats = {
            tool: summarize_values(measured[tool], rss[tool])
            for tool in ("bloodscan", "baseline")
        }
        bs_median = float(stats["bloodscan"]["median_ms"])  # type: ignore[index]
        base_median = float(stats["baseline"]["median_ms"])  # type: ignore[index]
        median_diff = bs_median - base_median
        paired_diffs = sorted(
            a - b for a, b in zip(measured["bloodscan"], measured["baseline"])
        )
        paired_median_diff = median_sorted(paired_diffs)
        seed = args.seed + bench_index * 1009
        ci_low, ci_high = bootstrap_ci_medians(
            measured["bloodscan"],
            measured["baseline"],
            BOOTSTRAP_RESAMPLES,
            seed,
        )
        ci_excludes_zero = ci_low > 0.0 or ci_high < 0.0
        if ci_excludes_zero and abs(paired_median_diff) >= 1.0:
            verdict = "bloodscan faster" if paired_median_diff < 0.0 else "bloodscan slower"
        else:
            verdict = "tie"
        report["stats"] = stats
        report["comparison"] = {
            "median_diff_ms": median_diff,
            "paired_median_diff_ms": paired_median_diff,
            "direction": "bloodscan - baseline (negative favors bloodscan)",
            "ci_method": "paired_abba_block_bootstrap",
            "ci_95_ms": [ci_low, ci_high],
            "bootstrap_resamples": BOOTSTRAP_RESAMPLES,
            "bootstrap_seed": seed,
            "ci_excludes_zero": ci_excludes_zero,
            "abs_diff_ge_1ms": abs(paired_median_diff) >= 1.0,
            "verdict": verdict,
        }
        report["status"] = "passed"
    except Exception as exc:
        report["status"] = "failed"
        report["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if drop_filter is not None:
            try:
                drop_filter.stop()
            except Exception as exc:
                print(f"harness: failed to remove nft filter: {exc}", file=sys.stderr)
        try:
            fixture.stop()
        except Exception as exc:
            print(f"harness: failed to stop fixture: {exc}", file=sys.stderr)
    return report


def markdown_summary(
    env: dict[str, object],
    reports: list[dict[str, object]],
    failed: bool,
    skipped: list[tuple[BenchSpec, str]],
) -> str:
    lines: list[str] = []
    lines.append("# BloodScan benchmark summary")
    lines.append("")
    lines.append(f"- Timestamp (UTC): `{env.get('timestamp_utc')}`")
    lines.append(f"- Host: `{env.get('hostname')}` ({env.get('platform')})")
    lines.append(
        f"- Topology: `{env.get('topology')}` · target `{env.get('target')}` · "
        f"requested mode `{env.get('mode')}`"
    )
    baseline = env.get("baseline", {})
    bloodscan = env.get("bloodscan", {})
    assert isinstance(baseline, dict) and isinstance(bloodscan, dict)
    lines.append(
        f"- BloodScan: `{bloodscan.get('path')}` version `{bloodscan.get('version')}` "
        f"sha256 `{bloodscan.get('sha256')}`"
    )
    lines.append(
        f"- Baseline: `{baseline.get('path')}` version `{baseline.get('version')}` "
        f"sha256 `{baseline.get('sha256')}` "
        f"(pinned {baseline.get('pinned_version')} / `{baseline.get('pinned_sha256')}`, "
        f"matches pinned: `{baseline.get('sha256_matches_pinned')}`)"
    )
    lines.append(
        f"- Bootstrap: {env.get('bootstrap_resamples')} resamples, base seed `{env.get('seed')}`"
    )
    lines.append(f"- Overall accuracy gate: `{'FAIL' if failed else 'PASS'}`")
    lines.append("")
    for report in reports:
        spec_id = report.get("id")
        report_mode = report.get("mode", "connect")
        lines.append(f"## {spec_id} [{report_mode}] — {report.get('title')}")
        lines.append("")
        status = report.get("status")
        lines.append(f"- Status: `{status}`")
        lines.append(f"- Engine: `{report_mode}` (like-for-like connect-vs-connect / syn-vs-syn)")
        if report.get("error"):
            lines.append(f"- Error: `{report.get('error')}`")
        lines.append(f"- Topology: `{report.get('topology')}` · target `{report.get('target')}`")
        lines.append(f"- Fixture open ports (ground truth): `{report.get('expected_open_ports')}`")
        lines.append(
            f"- Runs per tool: {report.get('runs_per_tool')} measured, "
            f"{report.get('warmup')} warmup (ABBA interleaved)"
        )
        commands = report.get("commands", {})
        assert isinstance(commands, dict)
        for tool in ("bloodscan", "baseline"):
            cmd = commands.get(tool, [])
            lines.append(f"- `{tool}` command: `{shlex.join(cmd)}`")  # type: ignore[arg-type]
        lines.append("")
        stats = report.get("stats", {})
        assert isinstance(stats, dict)
        if all(isinstance(stats.get(t), dict) for t in ("bloodscan", "baseline")):
            lines.append(
                "| Tool | n | median ms | min ms | p95 ms | max ms | stddev ms | median RSS KiB | accuracy |"
            )
            lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
            for tool in ("bloodscan", "baseline"):
                st = stats[tool]
                assert isinstance(st, dict)
                rss_val = st.get("median_rss_kib")
                rss_text = str(rss_val) if rss_val is not None else "n/a"
                lines.append(
                    f"| {tool} | {st['n']} | {st['median_ms']:.3f} | {st['min_ms']:.3f} | "
                    f"{st['p95_ms']:.3f} | {st['max_ms']:.3f} | {st['stddev_ms']:.3f} | "
                    f"{rss_text} | 100% |"
                )
            comp = report.get("comparison")
            if isinstance(comp, dict):
                ci = comp.get("ci_95_ms", [0.0, 0.0])
                lines.append("")
                lines.append(
                    f"- Median difference (median(bloodscan) - median(baseline)): "
                    f"`{comp['median_diff_ms']:.3f} ms` · "
                    f"paired median(bloodscan_i - baseline_i): "
                    f"`{comp['paired_median_diff_ms']:.3f} ms`"
                )
                lines.append(
                    f"- 95% paired ABBA-block bootstrap CI "
                    f"({comp['bootstrap_resamples']} resamples, seed {comp['bootstrap_seed']}): "
                    f"`[{ci[0]:.3f}, {ci[1]:.3f}] ms`"  # type: ignore[index]
                )
                lines.append(
                    f"- CI excludes 0: `{comp['ci_excludes_zero']}` · "
                    f"|diff| >= 1 ms: `{comp['abs_diff_ge_1ms']}` · "
                    f"verdict: **{comp['verdict']}**"
                )
        else:
            measured = report.get("measured", {})
            assert isinstance(measured, dict)
            lines.append(
                "- Measured samples before failure: "
                f"bloodscan={len(measured.get('bloodscan', []))}, "
                f"baseline={len(measured.get('baseline', []))}"
            )
        lines.append("")
    if skipped:
        lines.append("## Skipped benchmarks")
        lines.append("")
        for spec, skipped_mode in skipped:
            lines.append(
                f"- `{spec.id}` [{skipped_mode}] ({spec.title}): not run after an earlier failure"
            )
        lines.append("")
    lines.append("## Artifacts")
    lines.append("")
    lines.append("- `environment.json` — host, kernel, limits, sysctls, binary hashes")
    lines.append("- `runs.jsonl` — one JSON object per warmup/measured run, including accuracy")
    lines.append("- `summary.md` — this file")
    lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    if args.veth_child or args.tun_child:
        return netns_child_main(args)

    raw_bloodscan = os.environ.get("BLOODSCAN_BIN")
    raw_baseline = os.environ.get("BASELINE_BIN")
    if not raw_bloodscan or not raw_baseline:
        print(
            "harness: BLOODSCAN_BIN and BASELINE_BIN environment variables are required",
            file=sys.stderr,
        )
        return 2
    try:
        bloodscan_bin = resolve_binary(raw_bloodscan)
        baseline_bin = resolve_binary(raw_baseline)
    except OSError as exc:
        print(f"harness: {exc}", file=sys.stderr)
        return 2

    baseline_sha = sha256_file(baseline_bin)
    if baseline_sha != PINNED_BASELINE_SHA256 and not args.allow_unpinned_baseline:
        print(
            f"harness: baseline binary SHA-256 mismatch for {baseline_bin}\n"
            f"  actual: {baseline_sha}\n"
            f"  pinned: {PINNED_BASELINE_SHA256} ({PINNED_BASELINE_VERSION})\n"
            "  pass --allow-unpinned-baseline to override",
            file=sys.stderr,
        )
        return 2

    bench_ids = [part.strip().upper() for part in args.bench.split(",") if part.strip()]
    if not bench_ids:
        print("harness: --bench selected no benchmarks", file=sys.stderr)
        return 2
    unknown = [b for b in bench_ids if b not in BENCHMARKS]
    if unknown:
        print(f"harness: unknown benchmark IDs: {', '.join(unknown)}", file=sys.stderr)
        return 2
    # Preserve canonical order B1, B2, B3, B9 while deduplicating.
    benches = [BENCHMARKS[b] for b in ("B1", "B2", "B3", "B9") if b in bench_ids]
    if args.runs is not None and args.runs < 1:
        print("harness: --runs must be >= 1", file=sys.stderr)
        return 2
    if args.warmup < 0:
        print("harness: --warmup must be >= 0", file=sys.stderr)
        return 2
    modes = list(MODES) if args.mode == "both" else [args.mode]
    if "syn" in modes and not has_cap_net_raw():
        print(
            "harness: --mode syn requires CAP_NET_RAW "
            "(run inside `unshare --user --map-root-user --net`)",
            file=sys.stderr,
        )
        return 2
    target = args.target or (
        VETH_TARGET_DEFAULT
        if args.topology == "veth"
        else TUN_TARGET_DEFAULT
        if args.topology == "tun"
        else "127.0.0.1"
    )

    results_dir = (
        Path(args.results_dir)
        if args.results_dir
        else RESULTS_ROOT
        / f"{datetime.now(timezone.utc).strftime('%Y-%m-%d')}-"
        f"{re.sub(r'[^A-Za-z0-9._-]+', '-', socket.gethostname())}"
    )
    results_dir.mkdir(parents=True, exist_ok=True)

    microbench: Path | None = None
    microbench_tmp: Path | None = None
    if any(spec.id in ("B1", "B2", "B3") for spec in benches):
        try:
            microbench, microbench_tmp = ensure_microbench()
        except Exception as exc:
            print(f"harness: {exc}", file=sys.stderr)
            return 1

    env = collect_environment(args, bloodscan_bin, baseline_bin, benches, target)
    (results_dir / "environment.json").write_text(
        json.dumps(env, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    work_items: list[tuple[BenchSpec, str]] = [
        (spec, mode) for spec in benches for mode in modes
    ]
    reports: list[dict[str, object]] = []
    failed = False
    skipped: list[tuple[BenchSpec, str]] = []
    runs_path = results_dir / "runs.jsonl"
    try:
        with open(runs_path, "w", encoding="utf-8") as runs_handle:
            for index, (spec, mode) in enumerate(work_items):
                print(
                    f"harness: running {spec.id} [{mode}] ({args.topology}, target {target}, "
                    f"runs/tool={args.runs if args.runs is not None else spec.default_runs})",
                    file=sys.stderr,
                )
                report = run_benchmark(
                    spec,
                    args,
                    mode=mode,
                    target=target,
                    bloodscan_bin=bloodscan_bin,
                    baseline_bin=baseline_bin,
                    microbench=microbench,
                    runs_handle=runs_handle,
                    bench_index=index,
                )
                reports.append(report)
                if report["status"] != "passed":
                    failed = True
                    skipped = work_items[index + 1 :]
                    print(
                        f"harness: {spec.id} [{mode}] FAILED: {report['error']}",
                        file=sys.stderr,
                    )
                    break
    finally:
        if microbench_tmp is not None:
            shutil.rmtree(microbench_tmp, ignore_errors=True)

    (results_dir / "summary.md").write_text(
        markdown_summary(env, reports, failed, skipped), encoding="utf-8"
    )
    print(f"harness: results written to {results_dir}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
