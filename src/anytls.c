/* AnyTLS v2 outbound. Keep TLS on bounded workers, never on libev threads.
 * A private socketpair reuses the existing SOCKS address/handshake code without
 * opening a local port or transmitting a SOCKS greeting to the server. */
#include "anytls.h"
#include "at_wire.h"
#include "at_padding.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <openssl/sha.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <time.h>

#ifndef AT_MAX_SESSIONS
#define AT_MAX_SESSIONS 32
#endif

enum { WASTE, SYN, PSH, FIN, SETTINGS, ALERT, PADDING, SYNACK, PING, PONG, SERVER_SETTINGS };
enum { HEADER = 7, MAX_FRAME = 65535, BLOCK = 16384, IO_SECONDS = 10 };

bool at_enabled;
static bool insecure, verify_ip;
static char name[256];
static unsigned char secret[SHA256_DIGEST_LENGTH];
static SSL_CTX *context;
static struct sockaddr_storage server;
static socklen_t server_len;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static bool stopping;
static void at_shutdown(void);
/* Join completed workers before their slots are reused. OpenSSL's thread
 * destructors must finish before process-wide TLS teardown. */
static struct job {
    pthread_t tid;
    bool joinable;
    struct channel *channel;
} jobs[AT_MAX_SESSIONS];

struct channel {
    struct job *job;
    int control, datagram, fd;
    SSL *ssl;
    uint32_t sid;
    bool v2, acknowledged;
    at_scheme_t scheme;
    unsigned packet;
    unsigned char *rx, *tx, *udp;
    size_t used;
};

static void put16(unsigned char *p, size_t v) {
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}

void at_set_insecure(void) {
    insecure = true;
}

int at_init(const char *ip, unsigned short port, const char *sni,
            const char *ca, const char *password) {
    if (at_enabled || !ip || !port || !password || !*password || (ca && insecure))
        return -1;
    if (!sni) sni = ip;
    if (!*sni || strlen(sni) >= sizeof name) return -1;
    strcpy(name, sni);
    struct sockaddr_in *v4 = (struct sockaddr_in *)&server;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&server;
    if (inet_pton(AF_INET, ip, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        server_len = sizeof *v4;
    } else if (inet_pton(AF_INET6, ip, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        server_len = sizeof *v6;
    } else return -1;
    unsigned char buf[16];
    verify_ip = inet_pton(AF_INET, name, buf) == 1 || inet_pton(AF_INET6, name, buf) == 1;
    if (!SHA256((const unsigned char *)password, strlen(password), secret)) return -1;
    context = SSL_CTX_new(TLS_client_method());
    if (!context || !SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION)) goto fail;
    if (!insecure) {
        SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
        if (!(ca ? SSL_CTX_load_verify_locations(context, ca, NULL)
                 : SSL_CTX_set_default_verify_paths(context))) goto fail;
    }
    /* LIFO: TLS has already registered its process cleanup. */
    if (atexit(at_shutdown)) goto fail;
    at_enabled = true;
    return 0;
fail:
    SSL_CTX_free(context);
    context = NULL;
    return -1;
}

static int timeouts(int fd) {
    struct timeval tv = { IO_SECONDS, 0 };
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) ||
           setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

static int pair(int type, int fds[2]) {
#ifdef SOCK_CLOEXEC
    type |= SOCK_CLOEXEC;
#endif
    if (socketpair(AF_UNIX, type, 0, fds)) return -1;
    if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) || fcntl(fds[1], F_SETFD, FD_CLOEXEC) ||
        fcntl(fds[0], F_SETFL, O_NONBLOCK) || timeouts(fds[1])) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    return 0;
}

static int dial(void) {
#ifdef AT_TESTING
    extern int at_test_dial(void);
    return at_test_dial();
#else
    int fd = socket(server.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    if (timeouts(fd) || connect(fd, (const struct sockaddr *)&server, server_len)) {
        close(fd);
        return -1;
    }
    return fd;
#endif
}

static bool local_io(int fd, unsigned char *p, size_t size, bool writing) {
    while (size) {
        ssize_t n = writing ? send(fd, p, size, 0) : recv(fd, p, size, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        size -= (size_t)n;
    }
    return true;
}

static int destination(struct channel *c, unsigned char *addr) {
    unsigned char b[4];
    if (!local_io(c->control, b, 3, false) || memcmp(b, "\x05\x01\x00", 3)) return -1;
    b[1] = 0;
    if (!local_io(c->control, b, 2, true) || !local_io(c->control, b, 4, false) ||
        b[0] != 5 || b[1] != (c->datagram < 0 ? 1 : 3) || b[2]) return -1;
    addr[0] = b[3];
    int have = 1, rest;
    switch (b[3]) {
    case 1: rest = 6; break;
    case 4: rest = 18; break;
    case 3:
        if (!local_io(c->control, addr + 1, 1, false) || !addr[1]) return -1;
        have++;
        rest = addr[1] + 2;
        break;
    default: return -1;
    }
    if (!local_io(c->control, addr + have, (size_t)rest, false)) return -1;
    return c->datagram < 0 ? have + rest : at_uot_open(addr, 259);
}

static bool reply(struct channel *c, unsigned char status) {
    unsigned char r[] = {5, status, 0, 1, 127, 0, 0, 1, 0, 1};
    return local_io(c->control, r, sizeof r, true);
}

static bool tls_io(SSL *ssl, unsigned char *p, size_t size, bool writing) {
    while (size) {
        int n = writing ? SSL_write(ssl, p, (int)size) : SSL_read(ssl, p, (int)size);
        if (n <= 0) return false;
        p += n;
        size -= (size_t)n;
    }
    return true;
}

static bool authenticate(struct channel *c) {
    int fd = dial();
    if (fd < 0) return false;
    pthread_mutex_lock(&lock);
    if (stopping) {
        pthread_mutex_unlock(&lock);
        close(fd);
        return false;
    }
    c->fd = fd;
    pthread_mutex_unlock(&lock);
    if (timeouts(fd)) return false;
    c->ssl = SSL_new(context);
    if (!c->ssl || !SSL_set_fd(c->ssl, c->fd)) return false;
    if (!verify_ip && !SSL_set_tlsext_host_name(c->ssl, name)) return false;
    if (!insecure) {
        X509_VERIFY_PARAM *param = SSL_get0_param(c->ssl);
        if (!param || !(verify_ip ? X509_VERIFY_PARAM_set1_ip_asc(param, name)
                                  : X509_VERIFY_PARAM_set1_host(param, name, 0))) return false;
    }
    if (SSL_connect(c->ssl) != 1 ||
        (!insecure && SSL_get_verify_result(c->ssl) != X509_V_OK)) {
        fprintf(stderr, "[anytls] TLS handshake or certificate verification failed\n");
        return false;
    }
    at_scheme_snapshot(&c->scheme);
    int sizes[16];
    int pad = at_scheme_sizes(&c->scheme, 0, sizes) > 0 && sizes[0] > 0 ? sizes[0] : 0;
    unsigned char *auth = calloc(1, (size_t)pad + 34);
    if (!auth) return false;
    memcpy(auth, secret, 32);
    put16(auth + 32, (size_t)pad);
    bool ok = tls_io(c->ssl, auth, (size_t)pad + 34, true);
    OPENSSL_cleanse(auth, 34);
    free(auth);
    return ok;
}

static size_t frame(unsigned char *out, unsigned cmd, uint32_t sid, size_t size) {
    uint32_t id = htonl(sid);
    out[0] = (unsigned char)cmd;
    memcpy(out + 1, &id, 4);
    put16(out + 5, size);
    return size + HEADER;
}

/* tx has an additional BLOCK for the last, partially filled record. */
static bool write_packet(struct channel *c, size_t len) {
    int sizes[16];
    unsigned char *p = c->tx;
    int count = c->packet < 32 ? at_scheme_sizes(&c->scheme, ++c->packet, sizes) : 0;
    for (int i = 0; i < count; i++) {
        if (sizes[i] < 0) {
            if (!len) break;
            continue;
        }
        size_t take = (size_t)sizes[i];
        if (take > BLOCK) return false;
        if (take > len) {
            if (take - len >= HEADER) {
                frame(p + len, WASTE, 0, take - len - HEADER);
                memset(p + len + HEADER, 0, take - len - HEADER);
                len = take;
            } else take = len;
        }
        if (take && !tls_io(c->ssl, p, take, true)) return false;
        len -= take;
        if (len) p += take;
        else p = c->tx;
    }
    return tls_io(c->ssl, p, len, true);
}

static bool open_stream(struct channel *c, const unsigned char *dst, int n) {
    size_t pos = 0;
    if (!c->sid) {
        int written = snprintf((char *)c->tx + HEADER, 160,
                               "v=2\nclient=tproxy/1.0\npadding-md5=%s", c->scheme.md5);
        if (written <= 0 || written >= 160) return false;
        pos = frame(c->tx, SETTINGS, 0, (size_t)written);
    }
    ++c->sid;
    pos += frame(c->tx + pos, SYN, c->sid, 0);
    memcpy(c->tx + pos + HEADER, dst, (size_t)n);
    pos += frame(c->tx + pos, PSH, c->sid, (size_t)n);
    return write_packet(c, pos);
}

static bool report_open(struct channel *c) {
    if (c->acknowledged) return true;
    c->acknowledged = true;
    return reply(c, 0);
}

static bool deliver(struct channel *c, unsigned char *buf, size_t size) {
    if (c->datagram < 0) return local_io(c->control, buf, size, true);
    if (size + c->used > 2 * MAX_FRAME) return false;
    memcpy(c->udp + c->used, buf, size);
    c->used += size;
    size_t pos = 0;
    while (pos < c->used) {
        size_t consumed;
        int n = at_uot_decode(c->tx, MAX_FRAME, c->udp + pos, c->used - pos, &consumed);
        if (n < 0) return false;
        if (!n) break;
        if (send(c->datagram, c->tx, (size_t)n, 0) != n) return false;
        pos += consumed;
    }
    c->used -= pos;
    if (pos && c->used) memmove(c->udp, c->udp + pos, c->used);
    return c->used <= MAX_FRAME;
}

/* Return 1 for clean FIN, -1 for a failed transport or stream. */
static int inbound(struct channel *c) {
    unsigned char h[HEADER];
    if (!tls_io(c->ssl, h, HEADER, false)) return -1;
    uint32_t sid;
    memcpy(&sid, h + 1, 4);
    sid = ntohl(sid);
    size_t len = (size_t)h[5] * 256 + h[6];
    if (!tls_io(c->ssl, c->rx, len, false)) return -1;
    switch (h[0]) {
    case SERVER_SETTINGS:
        c->v2 = true;
        return 0;
    case PADDING:
        if (at_scheme_update(c->rx, len) < 0)
            fprintf(stderr, "[anytls] ignoring invalid padding settings\n");
        return 0;
    case PING:
        return write_packet(c, frame(c->tx, PONG, sid, 0)) ? 0 : -1;
    case WASTE:
    case PONG: return 0;
    case ALERT:
        for (size_t i = 0; i < len; ++i)
            if (c->rx[i] < 32 || c->rx[i] > 126) c->rx[i] = '?';
        fprintf(stderr, "[anytls] server alert: %.*s\n", len > 200 ? 200 : (int)len,
                (char *)c->rx);
        return -1;
    default: break;
    }
    if (sid != c->sid) return 0; /* Late frames from a closed stream. */
    switch (h[0]) {
    case SYNACK: return !len && report_open(c) ? 0 : -1;
    case FIN: return c->acknowledged && !c->used ? 1 : -1;
    case PSH:
        return report_open(c) && deliver(c, c->rx, len) ? 0 : -1;
    default: return 0;
    }
}

static int outbound(struct channel *c) {
    unsigned char *p = c->tx + HEADER;
    int n;
    if (c->datagram < 0) {
        n = (int)recv(c->control, p, BLOCK, 0);
        if (n == 0) return 1;
    } else {
        n = (int)recv(c->datagram, p, MAX_FRAME, 0);
        if (n >= 0) {
            n = at_uot_encode(p, MAX_FRAME, p, (size_t)n);
            if (n < 0) return 0; /* Invalid/fragmented datagram. */
        }
    }
    if (n < 0) return errno == EINTR ? 0 : -1;
    return write_packet(c, frame(c->tx, PSH, c->sid, (size_t)n)) ? 0 : -1;
}

static bool relay(struct channel *c) {
    struct pollfd fds[] = {{c->fd, POLLIN, 0}, {c->control, 0, 0}, {c->datagram, 0, 0}};
    for (;;) {
        /* Some servers defer UDP setup until a first datagram arrives.
         * Permit early data for v1 and that case. A late negative SYNACK
         * still closes the stream, and never triggers a direct fallback. */
        bool wait_ack = !c->acknowledged;
        int timeout = !wait_ack ? 300000 : c->v2 && c->datagram < 0 ? 10000 : 300;
        fds[1].events = wait_ack ? 0 : POLLIN;
        fds[2].events = wait_ack ? 0 : POLLIN;
        bool pending = SSL_pending(c->ssl) > 0;
        int rc = poll(fds, 3, pending ? 0 : timeout);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) return false;
        if (!rc && !pending) {
            if (!wait_ack || timeout != 300 || !report_open(c)) return false;
            continue;
        }
        if (pending || fds[0].revents) {
            int status = inbound(c);
            if (status) return status > 0;
        }
        if (wait_ack && fds[1].revents) return false;
        if (!wait_ack && (fds[1].revents || fds[2].revents)) {
            int status = c->datagram >= 0 && fds[1].revents ? 1 : outbound(c);
            if (status < 0) return false;
            if (status > 0) return write_packet(c, frame(c->tx, FIN, c->sid, 0));
        }
    }
}

/* Reuse sessions sequentially. Only one worker owns a given SSL object.
 * An idle thread is woken under lock and retires after 20 s of inactivity. */
struct idle {
    struct idle *next;
    pthread_cond_t ready;
    int control, datagram;
};
static struct idle *pool;

static bool reuse(struct channel *c) {
    if (c->sid == UINT32_MAX || !c->v2) return false;
    struct idle entry = { .ready = PTHREAD_COND_INITIALIZER, .control = -1 };
    struct timespec until = { time(NULL) + 20, 0 };
    pthread_mutex_lock(&lock);
    entry.next = pool;
    pool = &entry;
    while (!stopping && entry.control < 0 && !pthread_cond_timedwait(&entry.ready, &lock, &until)) {}
    struct idle **p = &pool;
    while (*p != &entry) p = &(*p)->next;
    *p = entry.next;
    if (stopping && entry.control >= 0) {
        close(entry.control);
        if (entry.datagram >= 0) close(entry.datagram);
        entry.control = -1;
    }
    c->control = entry.control;
    c->datagram = entry.datagram;
    pthread_mutex_unlock(&lock);
    pthread_cond_destroy(&entry.ready);
    return c->control >= 0;
}

static void disconnect(struct channel *c) {
    SSL_free(c->ssl);
    pthread_mutex_lock(&lock);
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;
    pthread_mutex_unlock(&lock);
    c->ssl = NULL;
    c->packet = c->sid = 0;
    c->v2 = false;
}

static bool serve(struct channel *c) {
    unsigned char dst[259];
    int n = destination(c, dst);
    if (n < 0) return false;
    c->acknowledged = false;
    c->used = 0;
    if (c->datagram >= 0 && !c->udp) c->udp = malloc(2 * MAX_FRAME);
    if (!c->rx || !c->tx || (c->datagram >= 0 && !c->udp)) return false;
    if (c->ssl) {
        /* Discard stale sessions before sending a new SYN. Never retry a
         * partially sent stream or forward already acknowledged bytes twice. */
        struct pollfd probe = {c->fd, POLLIN, 0};
        if (SSL_pending(c->ssl) || poll(&probe, 1, 0) != 0) disconnect(c);
    }
    if ((!c->ssl && !authenticate(c)) || !open_stream(c, dst, n) || !relay(c)) {
        if (!c->acknowledged) reply(c, 1);
        return false;
    }
    return true;
}

static void *run(void *ptr) {
    struct channel *c = ptr;
    c->tx = malloc(MAX_FRAME + HEADER + BLOCK);
    c->rx = malloc(MAX_FRAME);
    do {
        bool clean = serve(c);
        pthread_mutex_lock(&lock);
        close(c->control);
        if (c->datagram >= 0) close(c->datagram);
        c->datagram = c->control = -1;
        pthread_mutex_unlock(&lock);
        free(c->udp);
        c->udp = NULL;
        if (!clean) break;
    } while (reuse(c));
    disconnect(c);
    free(c->tx);
    free(c->rx);
    pthread_mutex_lock(&lock);
    c->job->channel = NULL;
    pthread_mutex_unlock(&lock);
    free(c);
    return NULL;
}

static void at_shutdown(void) {
    pthread_mutex_lock(&lock);
    stopping = true;
    for (struct idle *p = pool; p; p = p->next) pthread_cond_signal(&p->ready);
    for (size_t i = 0; i < AT_MAX_SESSIONS; ++i) {
        struct channel *c = jobs[i].channel;
        if (!c) continue;
        /* Wake blocking reads and poll. Only the owner actually closes. */
        if (c->fd >= 0) shutdown(c->fd, SHUT_RDWR);
        if (c->control >= 0) shutdown(c->control, SHUT_RDWR);
        if (c->datagram >= 0) shutdown(c->datagram, SHUT_RDWR);
    }
    pthread_mutex_unlock(&lock);
    for (size_t i = 0; i < AT_MAX_SESSIONS; ++i)
        if (jobs[i].joinable) pthread_join(jobs[i].tid, NULL);
    SSL_CTX_free(context);
    OPENSSL_cleanse(secret, sizeof secret);
}

int at_open(int *udp_fd) {
    int io[2], udp[2] = {-1, -1};
    if (udp_fd) *udp_fd = -1;
    if (!at_enabled) { errno = EINVAL; return -1; }
    if (pair(SOCK_STREAM, io)) return -1;
    if (udp_fd && pair(SOCK_DGRAM, udp)) {
        close(io[0]);
        close(io[1]);
        return -1;
    }
    int err = 0;
    pthread_mutex_lock(&lock);
    if (stopping) { err = ECANCELED; goto done; }
    for (struct idle *p = pool; p; p = p->next) {
        if (p->control >= 0) continue;
        p->control = io[1];
        p->datagram = udp[1];
        pthread_cond_signal(&p->ready);
        goto done;
    }
    struct job *job = NULL;
    for (size_t i = 0; i < AT_MAX_SESSIONS; ++i) {
        if (!jobs[i].channel) { job = &jobs[i]; break; }
    }
    if (!job) {
        err = EAGAIN;
    } else {
        if (job->joinable) {
            pthread_join(job->tid, NULL);
            job->joinable = false;
        }
        struct channel *c = calloc(1, sizeof *c);
        if (!c) { err = ENOMEM; goto done; }
        c->control = io[1];
        c->datagram = udp[1];
        c->fd = -1;
        c->job = job;
        pthread_attr_t attr;
        err = pthread_attr_init(&attr);
        if (!err) {
            err = pthread_attr_setstacksize(&attr, 512 * 1024);
            if (!err) err = pthread_create(&job->tid, &attr, run, c);
            pthread_attr_destroy(&attr);
        }
        if (err) free(c);
        else {
            job->channel = c;
            job->joinable = true;
        }
    }
done:
    pthread_mutex_unlock(&lock);
    if (err) {
        close(io[0]);
        close(io[1]);
        if (udp_fd) { close(udp[0]); close(udp[1]); }
        errno = err;
        return -1;
    }
    if (udp_fd) *udp_fd = udp[0];
    return io[0];
}
