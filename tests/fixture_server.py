#!/usr/bin/env python3
"""Rootless TCP fixture server with explicit ground-truth output.

Binds a known set of TCP ports on one IPv4 or IPv6 address, publishes
{"bind": ..., "open_ports": [...]} once all listeners are ready, then sleeps
until SIGTERM/SIGINT and closes every listener cleanly.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import time
from pathlib import Path


def parse_ports(spec: str) -> list[int]:
    ports: list[int] = []
    seen: set[int] = set()
    for raw in spec.split(","):
        token = raw.strip()
        if not token:
            continue
        try:
            port = int(token, 10)
        except ValueError as exc:
            raise ValueError(f"invalid port token: {token!r}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range: {port}")
        if port not in seen:
            seen.add(port)
            ports.append(port)
    return ports


def open_listeners(bind: str, ports: list[int]) -> tuple[list[socket.socket], list[int]]:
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
        help="Comma-separated TCP ports to open (empty means S1: all closed)",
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
