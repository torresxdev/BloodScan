#define _GNU_SOURCE
#include "raw_sock.h"

#include <errno.h>
#include <stdint.h>

#ifdef __linux__


#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static int bs_proc_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int bs_proc_hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a') + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A') + 10;
    }
    return -1;
}

/* Returns 1 when line is a LISTEN (state 0A) entry and writes its local port. */
static int bs_proc_parse_listen_line(const char *line, uint16_t *port) {
    const char *p = line;
    const char *local;
    const char *local_end;
    const char *state;
    const char *state_end;
    const char *colon = NULL;
    const char *h;
    uint64_t value = 0;
    uint64_t digits = 0;

    /* Token 0: sl. */
    while (*p != '\0' && bs_proc_is_space(*p)) {
        p++;
    }
    while (*p != '\0' && !bs_proc_is_space(*p)) {
        p++;
    }
    /* Token 1: local_address. */
    while (*p != '\0' && bs_proc_is_space(*p)) {
        p++;
    }
    local = p;
    while (*p != '\0' && !bs_proc_is_space(*p)) {
        p++;
    }
    local_end = p;
    /* Token 2: rem_address. */
    while (*p != '\0' && bs_proc_is_space(*p)) {
        p++;
    }
    while (*p != '\0' && !bs_proc_is_space(*p)) {
        p++;
    }
    /* Token 3: st. */
    while (*p != '\0' && bs_proc_is_space(*p)) {
        p++;
    }
    state = p;
    while (*p != '\0' && !bs_proc_is_space(*p)) {
        p++;
    }
    state_end = p;

    if (local == local_end) {
        return 0;
    }
    if ((uint64_t)(state_end - state) != 2u || state[0] != '0' || state[1] != 'A') {
        return 0;
    }
    for (p = local; p < local_end; p++) {
        if (*p == ':') {
            colon = p;
        }
    }
    if (colon == NULL) {
        return 0;
    }
    for (h = colon + 1; h < local_end; h++) {
        int nibble = bs_proc_hex_nibble(*h);
        if (nibble < 0 || digits >= 4u) {
            return 0;
        }
        value = (value << 4) | (uint64_t)nibble;
        digits++;
    }
    if (digits == 0u) {
        return 0;
    }
    *port = (uint16_t)value;
    return 1;
}

static int bs_proc_collect_file(const char *path, uint16_t *out, uint64_t cap, uint64_t *count) {
    char line[512];
    FILE *fp;

    errno = 0;
    fp = fopen(path, "r");
    if (fp == NULL) {
        int saved = errno;
        if (saved == ENOENT) {
            return 0;
        }
        return saved != 0 ? -saved : -EIO;
    }

    while (*count < cap && fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        if (len == sizeof(line) - 1u && line[len - 1u] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != '\n' && ch != EOF) {
            }
            if (ch == EOF && ferror(fp)) {
                int saved = errno != 0 ? errno : EIO;
                (void)fclose(fp);
                return -saved;
            }
            continue;
        }
        uint16_t port = 0;
        if (bs_proc_parse_listen_line(line, &port) != 0) {
            out[*count] = port;
            (*count)++;
        }
    }

    if (ferror(fp)) {
        int saved = errno != 0 ? errno : EIO;
        (void)fclose(fp);
        return -saved;
    }
    (void)fclose(fp);
    return 0;
}

int64_t bs_collect_listen_ports(uint16_t *out, uint64_t cap) {
    uint64_t count = 0;
    int rc;

    if (out == NULL && cap != 0u) {
        return -EINVAL;
    }
    if (cap == 0u) {
        return 0;
    }
    rc = bs_proc_collect_file("/proc/net/tcp", out, cap, &count);
    if (rc < 0) {
        return (int64_t)rc;
    }
    if (count < cap) {
        rc = bs_proc_collect_file("/proc/net/tcp6", out, cap, &count);
        if (rc < 0) {
            return (int64_t)rc;
        }
    }
    return (int64_t)count;
}

static int32_t bs_save_errno_and_close(int fd, int saved_errno) {
    (void)close(fd);
    return -saved_errno;
}

int32_t bs_raw_probe(void) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        return -errno;
    }
    (void)close(fd);
    return 0;
}

int32_t bs_cap_drop_net_raw(int32_t set_no_new_privs) {
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];
    unsigned int index = (unsigned int)CAP_NET_RAW / 32u;
    uint32_t bit;

    if (index >= 2u) {
        return -EINVAL;
    }

    memset(&hdr, 0, sizeof(hdr));
    memset(data, 0, sizeof(data));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;

    if (syscall(SYS_capget, &hdr, data) < 0) {
        return -errno;
    }

    bit = (uint32_t)1u << ((unsigned int)CAP_NET_RAW % 32u);
    data[index].effective &= ~bit;
    data[index].permitted &= ~bit;
    data[index].inheritable &= ~bit;

    if (syscall(SYS_capset, &hdr, data) < 0) {
        return -errno;
    }

    if (set_no_new_privs != 0 && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        return -errno;
    }
    return 0;
}

int32_t bs_raw_open_tx(void) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    int one = 1;

    if (fd < 0) {
        return -errno;
    }
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, (socklen_t)sizeof(one)) < 0) {
        int saved = errno;
        return bs_save_errno_and_close(fd, saved);
    }
    return (int32_t)fd;
}

int32_t bs_raw_open_rx_tcp(uint32_t port_lo, uint32_t port_hi) {
    struct sock_filter insns[] = {
        /* 0 */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
        /* 1 */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xf0),
        /* 2 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x40, 0, 10),
        /* 3 */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
        /* 4 */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0f),
        /* 5 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 5, 0, 7),
        /* 6 */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),
        /* 7 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6, 0, 5),
        /* 8 */ BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),
        /* 9 */ BPF_STMT(BPF_LD | BPF_H | BPF_IND, 2),
        /* 10 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, port_lo, 0, 2),
        /* 11 */ BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, port_hi, 1, 0),
        /* 12 */ BPF_STMT(BPF_RET | BPF_K, 0xffffffffu),
        /* 13 */ BPF_STMT(BPF_RET | BPF_K, 0u),
    };
    struct sock_fprog prog;
    int fd;

    if (port_lo > port_hi || port_hi > 65535u) {
        return -EINVAL;
    }

    fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (fd < 0) {
        return -errno;
    }

    prog.len = (unsigned short)(sizeof(insns) / sizeof(insns[0]));
    prog.filter = insns;
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, (socklen_t)sizeof(prog)) < 0) {
        int saved = errno;
        return bs_save_errno_and_close(fd, saved);
    }
    return (int32_t)fd;
}

int32_t bs_raw_open_rx_icmp(void) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0) {
        return -errno;
    }
    return (int32_t)fd;
}

int32_t bs_raw_set_nonblocking(int32_t fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -errno;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -errno;
    }
    return 0;
}

int64_t bs_raw_send(int32_t fd, const uint8_t *pkt, uint64_t len, uint32_t dst_ip_host) {
    struct sockaddr_in dst;
    ssize_t sent;

    if (pkt == NULL) {
        return -EINVAL;
    }
    if (len > (uint64_t)PTRDIFF_MAX) {
        return -EMSGSIZE;
    }

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = 0;
    dst.sin_addr.s_addr = htonl(dst_ip_host);

    sent = sendto(fd, pkt, (size_t)len, 0, (const struct sockaddr *)&dst, (socklen_t)sizeof(dst));
    if (sent < 0) {
        return -(int64_t)errno;
    }
    if ((uint64_t)sent != len) {
        return -EIO;
    }
    return (int64_t)sent;
}

int64_t bs_raw_recv(int32_t fd, uint8_t *buf, uint64_t cap) {
    ssize_t got;

    if (buf == NULL && cap != 0u) {
        return -EINVAL;
    }
    if (cap > (uint64_t)PTRDIFF_MAX) {
        return -EINVAL;
    }

    got = recv(fd, buf, (size_t)cap, 0);
    if (got < 0) {
        return -(int64_t)errno;
    }
    return (int64_t)got;
}

int32_t bs_raw_src_ip(uint32_t dst_ip_host, uint32_t *out_src_ip_host) {
    struct sockaddr_in dst;
    struct sockaddr_in src;
    socklen_t src_len;
    int fd;

    if (out_src_ip_host == NULL) {
        return -EINVAL;
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -errno;
    }

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(9);
    dst.sin_addr.s_addr = htonl(dst_ip_host);

    if (connect(fd, (const struct sockaddr *)&dst, (socklen_t)sizeof(dst)) < 0) {
        int saved = errno;
        return bs_save_errno_and_close(fd, saved);
    }

    memset(&src, 0, sizeof(src));
    src_len = (socklen_t)sizeof(src);
    if (getsockname(fd, (struct sockaddr *)&src, &src_len) < 0) {
        int saved = errno;
        return bs_save_errno_and_close(fd, saved);
    }
    (void)close(fd);

    if (src.sin_family != AF_INET) {
        return -EAFNOSUPPORT;
    }
    *out_src_ip_host = ntohl(src.sin_addr.s_addr);
    return 0;
}

int32_t bs_raw_close(int32_t fd) {
    if (close(fd) < 0) {
        return -errno;
    }
    return 0;
}

#else
int32_t bs_raw_probe(void) {
    return -EOPNOTSUPP;
}

int32_t bs_cap_drop_net_raw(int32_t set_no_new_privs) {
    (void)set_no_new_privs;
    return -EOPNOTSUPP;
}

int32_t bs_raw_open_tx(void) {
    return -EOPNOTSUPP;
}

int32_t bs_raw_open_rx_tcp(uint32_t port_lo, uint32_t port_hi) {
    (void)port_lo;
    (void)port_hi;
    return -EOPNOTSUPP;
}

int32_t bs_raw_open_rx_icmp(void) {
    return -EOPNOTSUPP;
}

int32_t bs_raw_set_nonblocking(int32_t fd) {
    (void)fd;
    return -EOPNOTSUPP;
}

int64_t bs_raw_send(int32_t fd, const uint8_t *pkt, uint64_t len, uint32_t dst_ip_host) {
    (void)fd;
    (void)pkt;
    (void)len;
    (void)dst_ip_host;
    return -EOPNOTSUPP;
}

int64_t bs_raw_recv(int32_t fd, uint8_t *buf, uint64_t cap) {
    (void)fd;
    (void)buf;
    (void)cap;
    return -EOPNOTSUPP;
}

int32_t bs_raw_src_ip(uint32_t dst_ip_host, uint32_t *out_src_ip_host) {
    (void)dst_ip_host;
    (void)out_src_ip_host;
    return -EOPNOTSUPP;
}

int32_t bs_raw_close(int32_t fd) {
    (void)fd;
    return -EOPNOTSUPP;
}

int64_t bs_collect_listen_ports(uint16_t *out, uint64_t cap) {
    (void)out;
    (void)cap;
    return -EOPNOTSUPP;
}

#endif
