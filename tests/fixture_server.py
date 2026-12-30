#!/usr/bin/env python3
"""Rootless TCP fixture server with explicit ground-truth output.

Binds a known set of TCP ports (comma-separated ports and/or inclusive
start-end ranges, supporting dense fixtures like S3) on one IPv4 or IPv6
address, publishes {"bind": ..., "open_ports": [...]} once all listeners are
ready, then sleeps until SIGTERM/SIGINT and closes every listener cleanly.
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import signal
import socket
import sys
import time
from pathlib import Path


def _parse_single_port(raw: str) -> int:
    try:
        port = int(raw, 10)
    except ValueError as exc:
        raise ValueError(f"invalid port token: {raw!r}") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return port


def parse_ports(spec: str) -> list[int]:
    ports: list[int] = []
    seen: set[int] = set()
    for raw in spec.split(","):
        token = raw.strip()
        if not token:
            continue
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
                raise ValueError(f"invalid port range: {token!r}")
            start = _parse_single_port(parts[0].strip())
            end = _parse_single_port(parts[1].strip())
            if start > end:
                raise ValueError(f"inverted port range: {token!r}")
            for port in range(start, end + 1):
                if port not in seen:
                    seen.add(port)
                    ports.append(port)
        else:
            port = _parse_single_port(token)
            if port not in seen:
                seen.add(port)
                ports.append(port)
    return ports


def ensure_nofile_headroom(port_count: int) -> None:
    needed = port_count + 64
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return
    if soft >= needed:
        return
    target = needed if hard == resource.RLIM_INFINITY else min(hard, needed)
    if target > soft:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        except (OSError, ValueError):
            pass


def open_listeners(bind: str, ports: list[int]) -> tuple[list[socket.socket], list[int]]:
    ensure_nofile_headroom(len(ports))
    family = socket.AF_INET6 if ":" in bind else socket.AF_INET
    sockets: list[socket.socket] = []
    actual_ports: list[int] = []
    try:
        for port in ports:
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((bind, port))
                sock.listen(128)
            except OSError:
                sock.close()
                raise
            sockets.append(sock)
            actual_ports.append(int(sock.getsockname()[1]))
    except OSError:
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass
        raise
    return sockets, sorted(actual_ports)


def publish_ready(bind: str, open_ports: list[int], ready_file: str | None) -> None:
    payload = json.dumps(
        {"bind": bind, "open_ports": open_ports},
        sort_keys=True,
        separators=(",", ":"),
    ) + "\n"
    if ready_file:
        path = Path(ready_file)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, path)
    else:
        sys.stdout.write(payload)
        sys.stdout.flush()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="TCP fixture server with ready JSON ground truth")
    parser.add_argument("--bind", default="127.0.0.1", help="IPv4 or IPv6 address to listen on")
    parser.add_argument(
        "--ports",
        default="",
        help="Comma-separated TCP ports or inclusive start-end ranges to open (empty means S1: all closed)",
    )
    parser.add_argument(
        "--dense-count",
        type=int,
        default=0,
        help="Open N consecutive ports starting at --base-port (convenience for S3 dense fixtures)",
    )
    parser.add_argument(
        "--base-port",
        type=int,
        default=21001,
        help="Starting port when --dense-count > 0 (default: 21001)",
    )
    parser.add_argument(
        "--ready-file",
        default=None,
        help="Write ready JSON to this file and atomically move it into place",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        if args.dense_count < 0:
            raise ValueError("--dense-count must be >= 0")
        if args.dense_count > 0:
            end_port = args.base_port + args.dense_count - 1
            if not (1 <= args.base_port <= 65535 and 1 <= end_port <= 65535):
                raise ValueError(
                    f"dense port range out of bounds: {args.base_port}-{end_port}"
                )
            seen = set(ports)
            for port in range(args.base_port, end_port + 1):
                if port not in seen:
                    seen.add(port)
                    ports.append(port)
    except ValueError as exc:
        print(f"fixture_server: {exc}", file=sys.stderr)
        return 2

    try:
        sockets, open_ports = open_listeners(args.bind, ports)
    except OSError as exc:
        print(f"fixture_server: bind {args.bind} failed: {exc}", file=sys.stderr)
        return 1

    running = True

    def handle_signal(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    try:
        publish_ready(args.bind, open_ports, args.ready_file)
        while running:
            time.sleep(0.1)
    except OSError as exc:
        print(f"fixture_server: failed to publish readiness: {exc}", file=sys.stderr)
        return 1
    finally:
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
