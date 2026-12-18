#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "nd_ipset.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef ND_IPSET_PATH
#define ND_IPSET_PATH "/sbin/ipset"
#endif
#define STATIC_SET "tp_proxy"
#define DOMAIN_SET "tp_domain"
#define NET_ARGS "hash:net", "family", "inet", "hashsize", "8192", "maxelem", "65536"

/* ipset(8) handles set type negotiation and batched static imports. No
 * shell, no expansion of file content into an executable or arguments. */
static int run_ipset(FILE *input, char *const argv[])
{
    int fd = input ? fileno(input) : -1, status;
    if (input && fd < 0) return -1;
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        if (fd >= 0 && fd != STDIN_FILENO) {
            if (dup2(fd, STDIN_FILENO) < 0) _exit(126);
            close(fd);
        }
        execv(ND_IPSET_PATH, argv);
        _exit(127);
    }
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 0;
    fprintf(stderr, "[dns] %s %s failed (status %d)\n", ND_IPSET_PATH, argv[1], status);
    errno = EIO;
    return -1;
}

#define IPSET(input, ...) run_ipset(input, (char *const[]){ND_IPSET_PATH, __VA_ARGS__, NULL})

/* Canonicalize one literal address/prefix. hash:net cannot store /0. */
static int write_net(char *s, FILE *out, const char *stage)
{
    char *slash = strchr(s, '/');
    unsigned prefix = 32;
    if (slash) {
        *slash++ = '\0';
        if (!*slash || strlen(slash) > 2 || slash[strspn(slash, "0123456789")])
            return -1;
        prefix = (unsigned)strtoul(slash, NULL, 10);
        if (!prefix || prefix > 32) return -1;
    }
    struct in_addr addr;
    char ip[INET_ADDRSTRLEN];
    if (inet_pton(AF_INET, s, &addr) != 1) return -1;
    addr.s_addr &= htonl(UINT32_MAX << (32u - prefix));
    if (!inet_ntop(AF_INET, &addr, ip, sizeof(ip))) return -1;
    return fprintf(out, "add %s %s/%u\n", stage, ip, prefix) < 0 ? -1 : 0;
}

/* Reject malformed or empty input before touching a live set. Bounded
 * parser, including for downloads with NULs or unterminated lines. */
static int parse_nets(const char *file, FILE *out, const char *stage)
{
    FILE *in = fopen(file, "r");
    if (!in) {
        perror(file);
        return -1;
    }
    unsigned line = 1, entries = 0;
    char token[32];
    size_t used = 0;
    int comment = 0, trailing = 0, rc = -1;
    for (;;) {
        int c = getc(in);
        if (c == '\n' || c == EOF) {
            if (used) {
                token[used] = 0;
                if (write_net(token, out, stage) < 0) break;
                entries++;
            }
            if (c == EOF) {
                if (entries && !ferror(in) && !fflush(out) && !fseek(out, 0, SEEK_SET))
                    rc = 0;
                break;
            }
            used = 0;
            comment = trailing = 0;
            line++;
        } else if (c == '#') {
            comment = 1;
        } else if (!comment) {
            if (c == ' ' || c == '\t' || c == '\r') {
                if (used) trailing = 1;
            } else {
                if (!c || trailing || used >= sizeof(token) - 1) break;
                token[used++] = (char)c;
            }
        }
    }
    fclose(in);
    if (rc) {
        fprintf(stderr, "[dns] %s:%u: invalid/empty IPv4 list or I/O failure\n", file, line);
        errno = EINVAL;
    }
    return rc;
}

int nd_ipset_setup(const char *ipfile, int need_domain)
{
    char stage[32];
    FILE *batch = NULL;
    int rc = -1;
    if (ipfile) {
        snprintf(stage, sizeof(stage), "nd_proxy_%ld", (long)getpid());
        batch = tmpfile();
        if (!batch) { perror("ipset tmpfile"); return -1; }
        if (parse_nets(ipfile, batch, stage)) goto done;
    }
    if (need_domain &&
        IPSET(NULL, "-exist", "create", DOMAIN_SET, "hash:ip", "family", "inet",
              "hashsize", "1024", "maxelem", "32768", "timeout", "600"))
        goto done;
    if (!ipfile) return 0;

    /* Only destroy a staging set that this process successfully created.
     * On restore/swap failure, do not flush or replace active entries. */
    if (IPSET(NULL, "create", stage, NET_ARGS)) goto done;
    if (!IPSET(batch, "-exist", "restore") &&
        !IPSET(NULL, "-exist", "create", STATIC_SET, NET_ARGS) &&
        !IPSET(NULL, "swap", stage, STATIC_SET))
        rc = 0;
    if (IPSET(NULL, "destroy", stage))
        fprintf(stderr, "[dns] could not remove temporary set %s\n", stage);
done:
    if (batch) fclose(batch);
    return rc;
}

#if defined(__linux__) && !defined(ND_IPSET_USE_CLI)
#include <linux/netlink.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/ipset/ip_set.h>
#include <sys/socket.h>
#include <sys/time.h>

/* Version 6 ADD is accepted on both protocol-6 and protocol-7 kernels.
 * Fixed-layout request: all nlattrs start on 4-byte boundaries, lengths
 * include their own header, but exclude any trailing padding. */
struct add_msg {
    struct nlmsghdr h;
    struct nfgenmsg nf;
    struct nlattr protocol;
    uint8_t version, pad[3];
    struct nlattr setname;
    char name[12];
    struct nlattr data, ip, address;
    uint32_t ip_be;
    struct nlattr timeout;
    uint32_t ttl_be;
};

static int netlink_add(uint32_t ip_be, unsigned ttl)
{
    /* No NLM_F_EXCL: the kernel refreshes existing entries (-exist). */
    struct add_msg req = {
        .h = {
            .nlmsg_len = sizeof(req),
            .nlmsg_type = (NFNL_SUBSYS_IPSET << 8) | IPSET_CMD_ADD,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK,
            .nlmsg_seq = 1,
        },
        .nf = { .nfgen_family = AF_INET, .version = NFNETLINK_V0 },
        .protocol = { 5, IPSET_ATTR_PROTOCOL }, .version = 6,
        .setname = { 4 + sizeof(DOMAIN_SET), IPSET_ATTR_SETNAME },
        .name = DOMAIN_SET,
        .data = { 24, IPSET_ATTR_DATA | NLA_F_NESTED },
        .ip = { 12, IPSET_ATTR_IP | NLA_F_NESTED },
        .address = { 8, IPSET_ATTR_IPADDR_IPV4 | NLA_F_NET_BYTEORDER },
        .ip_be = ip_be,
        .timeout = { 8, IPSET_ATTR_TIMEOUT | NLA_F_NET_BYTEORDER },
        .ttl_be = htonl(ttl)
    };
    /* One private socket per transaction prevents ACKs crossing threads
     * or a timed-out ACK being accepted for a subsequent request. */
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0) return -1;
    int rc = -1;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 250000 };
    struct sockaddr_nl peer = { .nl_family = AF_NETLINK };
    socklen_t peerlen = sizeof(peer);
    struct { struct nlmsghdr h; struct nlmsgerr error; unsigned char rest[256]; } ack;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0 ||
        sendto(fd, &req, sizeof(req), 0, (struct sockaddr *)&peer, peerlen) != (ssize_t)sizeof(req))
        goto done;
    ssize_t n = recvfrom(fd, &ack, sizeof(ack), 0, (struct sockaddr *)&peer, &peerlen);
    if (n < 0) goto done;
    if (peerlen != sizeof(peer) || peer.nl_pid != 0 ||
        n < (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
        ack.h.nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
        ack.h.nlmsg_len > (size_t)n || ack.h.nlmsg_seq != req.h.nlmsg_seq ||
        ack.h.nlmsg_type != NLMSG_ERROR) {
        errno = EPROTO;
        goto done;
    }
    if (ack.error.error) {
        errno = ack.error.error < 0 && ack.error.error > -4096 ? -ack.error.error : EIO;
        goto done;
    }
    rc = 0;
done:
    {
        int saved = errno;
        close(fd);
        errno = saved;
    }
    return rc;
}
#endif

int nd_ipset_add(uint32_t ip_be, unsigned ttl)
{
    if (ip_be == 0) { errno = EINVAL; return -1; }
    /* In ipset timeout zero means permanent, even for DNS TTL zero. */
    if (ttl < 30) ttl = 30;
    if (ttl > 2147483) ttl = 2147483;
#if defined(__linux__) && !defined(ND_IPSET_USE_CLI)
    return netlink_add(ip_be, ttl);
#else
    char ip[INET_ADDRSTRLEN], seconds[16];
    if (!inet_ntop(AF_INET, &ip_be, ip, sizeof(ip))) return -1;
    snprintf(seconds, sizeof(seconds), "%u", ttl);
    return IPSET(NULL, "-exist", "add", DOMAIN_SET, ip, "timeout", seconds);
#endif
}
