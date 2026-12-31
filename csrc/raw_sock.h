#ifndef BLOODSCAN_CSRC_RAW_SOCK_H
#define BLOODSCAN_CSRC_RAW_SOCK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Probe whether this process can open an AF_INET/SOCK_RAW/IPPROTO_RAW socket.
/// Returns 0 on success, or a negative errno on failure.
int32_t bs_raw_probe(void);

/// Drop CAP_NET_RAW from the effective/permitted/inheritable sets with
/// capget/capset syscalls. When set_no_new_privs is non-zero, also set
/// PR_SET_NO_NEW_PRIVS so later Nmap handoff is not affected otherwise.
/// Returns 0 on success, or a negative errno on failure.
int32_t bs_cap_drop_net_raw(int32_t set_no_new_privs);

/// Open an IPv4 raw transmit socket (IPPROTO_RAW, IP_HDRINCL=1).
/// Returns the file descriptor on success, or a negative errno on failure.
int32_t bs_raw_open_tx(void);

/// Open an IPv4 raw TCP receive socket with a classic BPF filter accepting
/// only IPv4 TCP packets whose destination port is in [port_lo, port_hi].
/// Returns the file descriptor on success, or a negative errno on failure.
int32_t bs_raw_open_rx_tcp(uint32_t port_lo, uint32_t port_hi);

/// Open an IPv4 raw ICMP receive socket.
/// Returns the file descriptor on success, or a negative errno on failure.
int32_t bs_raw_open_rx_icmp(void);

/// Set O_NONBLOCK on an open file descriptor.
/// Returns 0 on success, or a negative errno on failure.
int32_t bs_raw_set_nonblocking(int32_t fd);

/// Send one complete IPv4 packet through a raw transmit socket.
/// dst_ip_host is the destination IPv4 address in host byte order.
/// Returns len on success, or a negative errno on failure.
int64_t bs_raw_send(int32_t fd, const uint8_t *pkt, uint64_t len, uint32_t dst_ip_host);

/// Receive one packet from a raw socket into buf.
/// Returns the number of bytes received (0 is possible), or a negative errno.
int64_t bs_raw_recv(int32_t fd, uint8_t *buf, uint64_t cap);

/// Look up the kernel-selected source IPv4 address for dst_ip_host using a
/// connected UDP socket and getsockname; no packet is sent.
/// dst_ip_host and *out_src_ip_host are in host byte order.
/// Returns 0 on success, or a negative errno on failure.
int32_t bs_raw_src_ip(uint32_t dst_ip_host, uint32_t *out_src_ip_host);

/// Close a raw socket file descriptor.
/// Returns 0 on success, or a negative errno on failure.
int32_t bs_raw_close(int32_t fd);

/// Stream /proc/net/tcp and /proc/net/tcp6, collecting LISTEN (0A) local TCP
/// ports into out up to cap entries. Missing /proc files are treated as empty.
/// Returns the number of ports written, or a negative errno on I/O failure.
int64_t bs_collect_listen_ports(uint16_t *out, uint64_t cap);

#ifdef __cplusplus
}
#endif

#endif
