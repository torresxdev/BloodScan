#!/usr/bin/env python3
"""Adversarial raw packet responder for BloodScan stress tests (C3).

Captures outgoing TCP SYN probes on a loopback interface with an AF_PACKET
socket, injects crafted forged/malformed/truncated/duplicate/out-of-order TCP
and ICMP packets over raw IPv4 sockets, and optionally replays genuine kernel
replies as duplicates.  Python standard library only; requires CAP_NET_RAW
(available inside `unshare --user --map-root-user --net`).

Modes:
  exact       Real fixture classification: inject adversarial noise and replay
              captured genuine replies as duplicates. No valid ICMP is sent.
  forged      Forged-cookie rejection (used with nftables DROP ports): inject
              forged/wrong-cookie TCP replies, wrong-seq ICMP, malformed
              packets, unknown source ports and wrong IPs. Never sends a valid
              cookie for the active probe.
  icmp-valid  Send valid ICMP destination-unreachable quotes (plus malformed
              ICMP noise and duplicates) for filtered ports.
  junk        Continuous malformed/forged noise for connect-engine sanity;
              does not need to observe SYN probes.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import signal
import socket
import struct
import sys
import time
from pathlib import Path

ETH_P_ALL = 0x0003
ETH_HDR_LEN = 14
ETHERTYPE_IPV4 = 0x0800
IPPROTO_ICMP = 1
IPPROTO_TCP = 6

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for idx in range(0, len(data), 2):
        total += (data[idx] << 8) | data[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def parse_ports(spec: str) -> list[int]:
    ports: list[int] = []
    seen: set[int] = set()
    for raw in spec.split(","):
        token = raw.strip()
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start, end = int(start_s, 10), int(end_s, 10)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"invalid port range: {token!r}")
            values = range(start, end + 1)
        else:
            port = int(token, 10)
            if not (1 <= port <= 65535):
                raise ValueError(f"invalid port: {token!r}")
            values = [port]
        for port in values:
            if port not in seen:
                seen.add(port)
                ports.append(port)
    return ports


def ipv4_bytes(addr: str) -> bytes:
    return socket.inet_aton(addr)


def build_ipv4(
    src_ip: str,
    dst_ip: str,
    proto: int,
    payload: bytes,
    *,
    total_len: int | None = None,
    ident: int | None = None,
    frag: int = 0,
    ttl: int = 64,
    ihl: int = 5,
    version: int = 4,
    bad_checksum: bool = False,
) -> bytes:
    if ident is None:
        ident = int(time.monotonic_ns()) & 0xFFFF
    header_len = ihl * 4
    if total_len is None:
        total_len = header_len + len(payload)
    header = bytearray(
        struct.pack(
            "!BBHHHBBH4s4s",
            ((version & 0xF) << 4) | (ihl & 0xF),
            0,
            total_len & 0xFFFF,
            ident & 0xFFFF,
            frag & 0xFFFF,
            ttl & 0xFF,
            proto & 0xFF,
            0,
            ipv4_bytes(src_ip),
            ipv4_bytes(dst_ip),
        )
    )
    if header_len > 20:
        header.extend(b"\x00" * (header_len - 20))
    if not bad_checksum:
        csum = checksum(bytes(header))
        header[10:12] = struct.pack("!H", csum)
    else:
        header[10:12] = b"\xde\xad"
    return bytes(header) + payload


def tcp_checksum(
    src_ip: str,
    dst_ip: str,
    segment: bytes,
    mode: str = "valid",
) -> int:
    if mode == "zero":
        return 0
    if mode == "bad":
        return 0xDEAD
    pseudo = (
        ipv4_bytes(src_ip)
        + ipv4_bytes(dst_ip)
        + struct.pack("!BBH", 0, IPPROTO_TCP, len(segment))
    )
    return checksum(pseudo + segment)


def build_tcp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    *,
    data_offset_words: int = 5,
    options: bytes = b"",
    window: int = 65535,
    payload: bytes = b"",
    csum_mode: str = "valid",
) -> bytes:
    if data_offset_words < 5:
        header = struct.pack(
            "!HHIIBBHHH",
            src_port & 0xFFFF,
            dst_port & 0xFFFF,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            ((data_offset_words & 0xF) << 4),
            flags & 0x3F,
            window & 0xFFFF,
            0,
            0,
        )
        return header + options + payload
    padding = b""
    expected_options = (data_offset_words - 5) * 4
    if len(options) < expected_options:
        padding = b"\x00" * (expected_options - len(options))
    elif len(options) > expected_options:
        options = options[:expected_options]
    segment = bytearray(
        struct.pack(
            "!HHIIBBHHH",
            src_port & 0xFFFF,
            dst_port & 0xFFFF,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            ((data_offset_words & 0xF) << 4),
            flags & 0x3F,
            window & 0xFFFF,
            0,
            0,
        )
        + options
        + padding
        + payload
    )
    csum = tcp_checksum(src_ip, dst_ip, bytes(segment), csum_mode)
    segment[16:18] = struct.pack("!H", csum)
    return bytes(segment)


def build_icmp_unreach(code: int, quote: bytes, *, icmp_type: int = 3) -> bytes:
    message = bytearray(struct.pack("!BBHI", icmp_type, code, 0, 0) + quote)
    csum = checksum(bytes(message))
    message[2:4] = struct.pack("!H", csum)
    return bytes(message)


def build_inner_tcp_quote(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
) -> bytes:
    tcp = build_tcp(src_ip, dst_ip, src_port, dst_port, seq, 0, TCP_SYN)
    inner_ip = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, tcp)
    return inner_ip


def parse_tcp_frame(data: bytes) -> dict[str, object] | None:
    if len(data) < ETH_HDR_LEN + 20:
        return None
    if struct.unpack("!H", data[12:14])[0] != ETHERTYPE_IPV4:
        return None
    ip = data[ETH_HDR_LEN:]
    if (ip[0] >> 4) != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ihl < 20 or len(ip) < ihl + 14:
        return None
    total_len = struct.unpack("!H", ip[2:4])[0]
    proto = ip[9]
    src_ip = socket.inet_ntoa(ip[12:16])
    dst_ip = socket.inet_ntoa(ip[16:20])
    if proto != IPPROTO_TCP:
        return {
            "proto": proto,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "raw_ip": ip[:total_len] if total_len <= len(ip) else ip,
        }
    tcp = ip[ihl:]
    if len(tcp) < 14:
        return None
    sport, dport, seq, ack, off_flags = struct.unpack("!HHIIH", tcp[:14])
    flags = tcp[13]
    data_off_words = tcp[12] >> 4
    raw_ip = ip[:total_len] if 20 <= total_len <= len(ip) else ip
    return {
        "proto": proto,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": sport,
        "dst_port": dport,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "data_off_words": data_off_words,
        "raw_ip": raw_ip,
    }


class RawResponder:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.mode = args.mode
        self.local_ip = args.local_ip
        self.target_ip = args.target_ip
        self.iface = args.iface
        self.scan_ports = parse_ports(args.ports)
        self.scan_port_set = set(self.scan_ports)
        self.running = True
        self.probes: dict[tuple[int, int, int], dict[str, object]] = {}
        self.block_ports: set[int] = set()
        self.probe_by_port: dict[int, int] = {}
        self.genuine_seen: set[tuple[int, int, int, int, int]] = set()
        self.pending: list[tuple[float, bytes]] = []
        self.summary = {
            "mode": self.mode,
            "probes_seen": 0,
            "packets_sent": 0,
            "forged_sent": 0,
            "malformed_sent": 0,
            "icmp_sent": 0,
            "genuine_replayed": 0,
            "send_errors": 0,
            "unknown_src_port": args.unknown_src_port,
        }
        self.src_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.src_sock.bind((self.iface, 0))
        self.src_sock.setblocking(False)
        self.tx_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        self.tx_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        self.tx_sock.settimeout(0.2)
        self.last_junk = 0.0

    def stop(self, *_args: object) -> None:
        self.running = False

    def send_ip(self, packet: bytes, kind: str) -> None:
        try:
            self.tx_sock.sendto(packet, (self.target_ip, 0))
            self.summary["packets_sent"] += 1
            if kind == "forged":
                self.summary["forged_sent"] += 1
            elif kind == "malformed":
                self.summary["malformed_sent"] += 1
            elif kind == "icmp":
                self.summary["icmp_sent"] += 1
        except OSError:
            self.summary["send_errors"] += 1

    def send_tcp_raw(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        seq: int,
        ack: int,
        flags: int,
        *,
        kind: str = "forged",
        data_offset_words: int = 5,
        options: bytes = b"",
        payload: bytes = b"",
        csum_mode: str = "valid",
        ip_total_len: int | None = None,
        ip_frag: int = 0,
    ) -> None:
        segment = build_tcp(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            data_offset_words=data_offset_words,
            options=options,
            payload=payload,
            csum_mode=csum_mode,
        )
        packet = build_ipv4(
            src_ip,
            dst_ip,
            IPPROTO_TCP,
            segment,
            total_len=ip_total_len,
            frag=ip_frag,
        )
        self.send_ip(packet, kind)

    def send_icmp_raw(
        self,
        src_ip: str,
        dst_ip: str,
        icmp_payload: bytes,
        kind: str = "icmp",
    ) -> None:
        packet = build_ipv4(src_ip, dst_ip, IPPROTO_ICMP, icmp_payload)
        self.send_ip(packet, kind)

    def send_malformed_tcp(self, probe: dict[str, object]) -> None:
        sport = int(probe["dst_port"])
        block = int(probe["src_port"])
        iss = int(probe["seq"])
        bad_ack = (iss + 7) & 0xFFFFFFFF
        # Valid IPv4 header, malformed TCP fields / weird flags / bad checksum.
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 1234, bad_ack,
            TCP_SYN | TCP_ACK, kind="malformed", data_offset_words=0,
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 1234, bad_ack,
            TCP_SYN | TCP_ACK, kind="malformed", data_offset_words=15,
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 1234, bad_ack,
            TCP_RST | TCP_ACK, kind="malformed", data_offset_words=4,
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 99, bad_ack,
            TCP_FIN | TCP_PSH | TCP_URG, kind="malformed", data_offset_words=5,
            payload=b"hb-junk-payload",
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 7, bad_ack,
            0, kind="malformed", data_offset_words=5,
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 42, bad_ack,
            TCP_RST | TCP_SYN | TCP_ACK | TCP_FIN, kind="malformed",
            data_offset_words=5,
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 1234, bad_ack,
            TCP_SYN | TCP_ACK, kind="malformed", csum_mode="bad",
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 1234, bad_ack,
            TCP_SYN | TCP_ACK, kind="malformed", csum_mode="zero",
            data_offset_words=6, options=b"\x02\x04\x05\xb4",
        )
        # Inconsistent/truncated IP total length and fragmented IPv4 header.
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 1234, bad_ack,
            TCP_SYN | TCP_ACK, kind="malformed", ip_total_len=30,
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block, 1234, bad_ack,
            TCP_SYN | TCP_ACK, kind="malformed", ip_frag=0x2000,
        )

    def send_malformed_icmp(self, probe: dict[str, object]) -> None:
        sport = int(probe["dst_port"])
        block = int(probe["src_port"])
        iss = int(probe["seq"])
        wrong_seq = (iss + 1) & 0xFFFFFFFF
        # Wrong-seq quote: must not conclude the probe early.
        quote = build_inner_tcp_quote(self.local_ip, self.target_ip, block, sport, wrong_seq)
        for code in (3, 0, 4, 13):
            msg = build_icmp_unreach(code, quote)
            self.send_icmp_raw(self.target_ip, self.local_ip, msg, kind="malformed")
        # Truncated quote (less than IPv4 header + 8 bytes TCP), bad inner fields.
        self.send_icmp_raw(
            self.target_ip, self.local_ip, build_icmp_unreach(3, b"\x45\x00\x00"),
            kind="malformed",
        )
        bad_inner = bytearray(quote)
        bad_inner[9] = 17  # inner protocol UDP
        self.send_icmp_raw(
            self.target_ip, self.local_ip, build_icmp_unreach(3, bytes(bad_inner)),
            kind="malformed",
        )
        frag_inner = bytearray(quote)
        frag_inner[6:8] = struct.pack("!H", 0x2000)
        self.send_icmp_raw(
            self.target_ip, self.local_ip, build_icmp_unreach(3, bytes(frag_inner)),
            kind="malformed",
        )
        # Non-destination-unreachable ICMP type.
        self.send_icmp_raw(
            self.target_ip, self.local_ip, build_icmp_unreach(3, quote, icmp_type=11),
            kind="malformed",
        )

    def send_adversarial_set(self, probe: dict[str, object]) -> None:
        sport = int(probe["dst_port"])
        block = int(probe["src_port"])
        iss = int(probe["seq"])
        # Forged cookies: wrong ack values with otherwise valid SYN-ACK / RST.
        for ack_val in ((iss + 2) & 0xFFFFFFFF, iss, 0, 0xA5A5A5A5):
            self.send_tcp_raw(
                self.target_ip, self.local_ip, sport, block,
                0x11223344 ^ sport, ack_val, TCP_SYN | TCP_ACK, kind="forged",
            )
        for ack_val in ((iss + 2) & 0xFFFFFFFF, iss, 0):
            self.send_tcp_raw(
                self.target_ip, self.local_ip, sport, block,
                0, ack_val, TCP_RST | TCP_ACK, kind="forged",
            )
        # Duplicate one forged SYN-ACK and one forged RST.
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block,
            0x55667788, (iss + 2) & 0xFFFFFFFF, TCP_SYN | TCP_ACK, kind="forged",
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, block,
            0, (iss + 2) & 0xFFFFFFFF, TCP_RST | TCP_ACK, kind="forged",
        )
        # Unknown source port with ack == iss+1 (fails cookie because source
        # port is part of the hash) addressed to the active block port.
        unknown_src = self.args.unknown_src_port
        while unknown_src in self.scan_port_set or unknown_src in self.block_ports:
            unknown_src = 1024 + ((unknown_src + 1) % 60000)
        self.send_tcp_raw(
            self.target_ip, self.local_ip, unknown_src, block,
            0, (iss + 1) & 0xFFFFFFFF, TCP_SYN | TCP_ACK, kind="forged",
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, unknown_src, block,
            0, (iss + 1) & 0xFFFFFFFF, TCP_RST | TCP_ACK, kind="forged",
        )
        # Wrong destination port (outside the source-port block).
        wrong_dst = 1 if block != 1 else 2
        self.send_tcp_raw(
            self.target_ip, self.local_ip, sport, wrong_dst,
            0, (iss + 1) & 0xFFFFFFFF, TCP_SYN | TCP_ACK, kind="forged",
        )
        # Wrong reply source/destination IPs with matching ports/ack.
        wrong_peer = self.args.wrong_ip
        self.send_tcp_raw(
            wrong_peer, self.local_ip, sport, block,
            0, (iss + 1) & 0xFFFFFFFF, TCP_SYN | TCP_ACK, kind="forged",
        )
        self.send_tcp_raw(
            self.target_ip, wrong_peer, sport, block,
            0, (iss + 1) & 0xFFFFFFFF, TCP_SYN | TCP_ACK, kind="forged",
        )
        self.send_malformed_tcp(probe)
        self.send_malformed_icmp(probe)

    def send_valid_icmp_set(self, probe: dict[str, object]) -> None:
        sport = int(probe["dst_port"])
        block = int(probe["src_port"])
        iss = int(probe["seq"])
        self.send_malformed_icmp(probe)
        self.send_adversarial_set(probe)
        quote = build_inner_tcp_quote(self.local_ip, self.target_ip, block, sport, iss)
        msg = build_icmp_unreach(3, quote)
        self.send_icmp_raw(self.target_ip, self.local_ip, msg, kind="icmp")
        # Duplicate valid ICMP must not double-count or crash.
        self.send_icmp_raw(self.target_ip, self.local_ip, msg, kind="icmp")

    def handle_probe(self, probe: dict[str, object]) -> None:
        if self.mode == "exact" or self.mode == "forged":
            self.send_adversarial_set(probe)
        elif self.mode == "icmp-valid":
            self.send_valid_icmp_set(probe)
        else:
            raise ValueError(f"mode {self.mode!r} does not handle probes")

    def maybe_send_junk(self) -> None:
        now = time.monotonic()
        if now - self.last_junk < 0.003:
            return
        self.last_junk = now
        port = self.scan_ports[int(now * 1000) % len(self.scan_ports)]
        block = self.args.unknown_src_port
        self.send_tcp_raw(
            self.target_ip, self.local_ip, port, block,
            1, 2, TCP_SYN | TCP_ACK, kind="forged",
            data_offset_words=0,
        )
        self.send_tcp_raw(
            self.target_ip, self.local_ip, port, block,
            1, 2, TCP_RST | TCP_ACK, kind="forged",
        )
        self.send_malformed_icmp(
            {"dst_port": port, "src_port": block, "seq": 1}
        )

    def ingest_frame(self, data: bytes) -> None:
        pkt = parse_tcp_frame(data)
        if pkt is None or pkt.get("proto") != IPPROTO_TCP:
            return
        src_ip = pkt["src_ip"]
        dst_ip = pkt["dst_ip"]
        src_port = int(pkt["src_port"])
        dst_port = int(pkt["dst_port"])
        flags = int(pkt["flags"])
        seq = int(pkt["seq"])
        ack = int(pkt["ack"])

        if self.mode == "junk":
            return

        # Outgoing SYN probe from the scanner: local -> target, SYN only.
        if (
            src_ip == self.local_ip
            and dst_ip == self.target_ip
            and flags == TCP_SYN
            and dst_port in self.scan_port_set
            and src_port not in self.scan_port_set
        ):
            key = (src_port, dst_port, seq)
            if key not in self.probes:
                probe = {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "seq": seq,
                }
                self.probes[key] = probe
                self.block_ports.add(src_port)
                self.probe_by_port[dst_port] = src_port
                self.summary["probes_seen"] += 1
                self.handle_probe(probe)
            return

        # Genuine kernel reply (valid cookie): target -> local, ack == iss+1.
        if (
            self.mode == "exact"
            and src_ip == self.target_ip
            and dst_ip == self.local_ip
            and src_port in self.scan_port_set
            and dst_port in self.block_ports
        ):
            block = dst_port
            iss = None
            for probe in self.probes.values():
                if int(probe["src_port"]) == block and int(probe["dst_port"]) == src_port:
                    iss = int(probe["seq"])
                    break
            if iss is None:
                return
            is_genuine = ack == ((iss + 1) & 0xFFFFFFFF) and (
                (flags & TCP_RST) != 0
                or ((flags & TCP_SYN) != 0 and (flags & TCP_ACK) != 0)
            )
            if not is_genuine:
                return
            gkey = (src_port, dst_port, seq, ack, flags)
            if gkey in self.genuine_seen:
                return
            self.genuine_seen.add(gkey)
            raw_ip = pkt.get("raw_ip")
            if isinstance(raw_ip, (bytes, bytearray)) and len(raw_ip) >= 20:
                # Replay the exact genuine reply packet multiple times
                # (immediate duplicates + one delayed out-of-order copy).
                for _ in range(2):
                    self.send_ip(bytes(raw_ip), "dup")
                self.pending.append((time.monotonic() + 0.03, bytes(raw_ip)))
                self.summary["genuine_replayed"] += 1

    def flush_pending(self) -> None:
        if not self.pending:
            return
        now = time.monotonic()
        still: list[tuple[float, bytes]] = []
        for due, packet in self.pending:
            if due <= now:
                self.send_ip(packet, "dup")
            else:
                still.append((due, packet))
        self.pending = still

    def drain_capture(self) -> None:
        while True:
            try:
                data, _addr = self.src_sock.recvfrom(65535)
            except BlockingIOError:
                return
            except OSError:
                return
            self.ingest_frame(data)

    def run(self) -> int:
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        if self.args.ready_file:
            ready_path = Path(self.args.ready_file)
            tmp = ready_path.with_name(f".{ready_path.name}.{os.getpid()}.tmp")
            tmp.write_text("ready\n", encoding="utf-8")
            os.replace(tmp, ready_path)
        while self.running:
            try:
                readable, _, _ = select.select([self.src_sock], [], [], 0.05)
            except InterruptedError:
                continue
            if readable:
                self.drain_capture()
            self.flush_pending()
            if self.mode == "junk":
                self.maybe_send_junk()
        if self.args.summary_file:
            summary_path = Path(self.args.summary_file)
            tmp = summary_path.with_name(f".{summary_path.name}.{os.getpid()}.tmp")
            tmp.write_text(
                json.dumps(self.summary, sort_keys=True) + "\n", encoding="utf-8"
            )
            os.replace(tmp, summary_path)
        try:
            self.src_sock.close()
            self.tx_sock.close()
        except OSError:
            pass
        return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("exact", "forged", "icmp-valid", "junk"), required=True)
    parser.add_argument("--ports", required=True, help="Scanned TCP port spec (e.g. 19101-19120)")
    parser.add_argument("--local-ip", default="127.0.0.1")
    parser.add_argument("--target-ip", default="127.0.0.1")
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--unknown-src-port", type=int, default=65001)
    parser.add_argument("--wrong-ip", default="127.0.0.2")
    parser.add_argument("--ready-file", default=None)
    parser.add_argument("--summary-file", default=None)
    return parser


def main(argv: list[str]) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        responder = RawResponder(args)
    except OSError as exc:
        print(f"raw_responder: setup failed: {exc}", file=sys.stderr)
        return 1
    return responder.run()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
