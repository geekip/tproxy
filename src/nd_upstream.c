/* DNS forwarding for the bounded DNS worker pool. Configuration is immutable
 * during service. Each transaction owns its socket or a thread-local TLS handle. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "nd_upstream.h"
#include "nd_wire.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#ifdef ND_WITH_DOH
#include <pthread.h>
#include <curl/curl.h>
#endif

enum nd_kind { ND_UDP, ND_TCP, ND_HTTPS };
struct nd_server {
    enum nd_kind kind;
    struct sockaddr_in addr;
#ifdef ND_WITH_DOH
    char *url;
    struct curl_slist *resolve;
#endif
};
static struct nd_server servers[ND_MAX_UPSTREAMS];
static int nservers;

static int nd_port(const char *str)
{
    int p = 0;
    for (; *str; str++) {
        if (*str < '0' || *str > '9') return -1;
        p = 10 * p + (*str - '0');
        if (p > 65535) return -1;
    }
    return p ? p : -1;
}

static int nd_ipv4(struct sockaddr_in *addr, const char *ip, int port)
{
    if (!ip || port < 1 || port > 65535) return -1;
    memset(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_port = htons((uint16_t)port);
    return inet_pton(AF_INET, ip, &addr->sin_addr) == 1 &&
           addr->sin_addr.s_addr != INADDR_ANY ? 0 : -1;
}

static int64_t nd_now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int nd_remaining(int64_t deadline)
{
    int64_t now = nd_now();
    if (now < 0 || deadline <= now) return 0;
    return deadline - now > INT_MAX ? INT_MAX : (int)(deadline - now);
}

#ifdef ND_WITH_DOH
struct nd_curl_handles { CURL *handle[ND_MAX_UPSTREAMS]; };
static pthread_key_t curl_key;
static int curl_ready;
static struct curl_slist *headers;

static void nd_destroy_handles(void *data)
{
    struct nd_curl_handles *pool = data;
    if (!pool) return;
    for (int i = 0; i < ND_MAX_UPSTREAMS; i++)
        if (pool->handle[i]) curl_easy_cleanup(pool->handle[i]);
    free(pool);
}

static int nd_curl_init(void)
{
    if (curl_ready) return 0;
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return -1;
    if (!(curl_version_info(CURLVERSION_NOW)->features & CURL_VERSION_SSL)) goto fail;
    headers = curl_slist_append(NULL, "Accept: application/dns-message");
    if (!headers || !curl_slist_append(headers, "Content-Type: application/dns-message") ||
        !curl_slist_append(headers, "Expect:") ||
        pthread_key_create(&curl_key, nd_destroy_handles)) goto fail;
    curl_ready = 1;
    return 0;
fail:
    curl_slist_free_all(headers);
    headers = NULL;
    curl_global_cleanup();
    return -1;
}

static int nd_valid_hostname(const char *s)
{
    size_t label = 0;
    int has_letter = 0;
    for (const char *c = s; *c; c++) {
        if (*c == '.') {
            if (!label || c[-1] == '-') return 0;
            label = 0;
            continue;
        }
        if ((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z')) has_letter = 1;
        else if (!(*c >= '0' && *c <= '9') && !(*c == '-' && label)) return 0;
        if (++label > 63) return 0;
    }
    return label && has_letter && s[strlen(s) - 1] != '-';
}

/* https://host[:port]/dns-query#IPv4 pins the bootstrap address while
 * retaining the hostname for TLS verification and HTTP Host. */
static int nd_parse_https(struct nd_server *s, char *url)
{
    char host[254], mapping[288];
    char *pin = strchr(url, '#');
    if (pin) *pin++ = 0;
    const char *authority = url + 8;
    size_t len = strcspn(authority, "/");
    if (!len || len >= sizeof(host)) return -1;
    memcpy(host, authority, len);
    host[len] = 0;
    char *portstr = strchr(host, ':');
    int port = 443;
    if (portstr) {
        *portstr++ = 0;
        if ((port = nd_port(portstr)) < 0) return -1;
    }
    struct sockaddr_in tmp;
    int numeric = nd_ipv4(&tmp, host, port) == 0;
    if (!numeric && !nd_valid_hostname(host)) return -1;
    if (pin && (numeric || nd_ipv4(&tmp, pin, port))) return -1;
    if (nd_curl_init()) return -1;
    if (!numeric && !pin && !(curl_version_info(CURLVERSION_NOW)->features & CURL_VERSION_ASYNCHDNS)) {
        fprintf(stderr, "DNS: libcurl needs asynchronous DNS or an explicit #IPv4 bootstrap\n");
        return -1;
    }
    if (pin) {
        snprintf(mapping, sizeof(mapping), "%s:%d:%s", host, port, pin);
        s->resolve = curl_slist_append(NULL, mapping);
        if (!s->resolve) return -1;
    }
    s->kind = ND_HTTPS;
    s->url = malloc(strlen(url) + sizeof("/dns-query"));
    if (!s->url) return -1;
    strcpy(s->url, url);
    if (!authority[len]) strcat(s->url, "/dns-query");
    return 0;
}

struct nd_body { unsigned char *buf; size_t cap, used; };

static size_t nd_write_body(char *data, size_t size, size_t nmemb, void *arg)
{
    struct nd_body *b = arg;
    if (!size || nmemb > (b->cap - b->used) / size) return 0;
    size_t n = size * nmemb;
    memcpy(b->buf + b->used, data, n);
    b->used += n;
    return n;
}

static int nd_doh(const struct nd_server *s, const unsigned char *q, size_t n,
                  unsigned char *r, size_t cap, int64_t deadline)
{
    struct nd_curl_handles *pool = pthread_getspecific(curl_key);
    if (!pool) {
        pool = calloc(1, sizeof(*pool));
        if (!pool || pthread_setspecific(curl_key, pool)) { free(pool); return -1; }
    }
    CURL **slot = &pool->handle[s - servers];
    if (!*slot) *slot = curl_easy_init();
    CURL *c = *slot;
    if (!c) return -1;
    /* RFC 8484 section 4.1: use ID 0 on the HTTPS leg. */
    unsigned char *body = malloc(n);
    if (!body) return -1;
    memcpy(body, q, n);
    body[0] = body[1] = 0;
    struct nd_body b = {r, cap, 0};
    int len = -1, ms = nd_remaining(deadline);
    long status;
    char *type = NULL;
    const char *ca = getenv("ND_DOH_CA_FILE");
    const char mime[] = "application/dns-message";
    if (!ms) goto done;
#define ND_SET(opt, val) do { if (curl_easy_setopt(c, opt, val) != CURLE_OK) goto done; } while (0)
    ND_SET(CURLOPT_URL, s->url);
    ND_SET(CURLOPT_PROXY, "");
    ND_SET(CURLOPT_FOLLOWLOCATION, 0L);
    ND_SET(CURLOPT_NOSIGNAL, 1L);
    ND_SET(CURLOPT_SSL_VERIFYPEER, 1L);
    ND_SET(CURLOPT_SSL_VERIFYHOST, 2L);
    ND_SET(CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
    ND_SET(CURLOPT_IPRESOLVE, (long)CURL_IPRESOLVE_V4);
    ND_SET(CURLOPT_TIMEOUT_MS, (long)ms);
    if (ca && *ca) ND_SET(CURLOPT_CAINFO, ca);
    if (s->resolve) ND_SET(CURLOPT_RESOLVE, s->resolve);
    ND_SET(CURLOPT_HTTPHEADER, headers);
    ND_SET(CURLOPT_POSTFIELDSIZE, (long)n);
    ND_SET(CURLOPT_POSTFIELDS, (char *)body);
    ND_SET(CURLOPT_WRITEFUNCTION, nd_write_body);
    ND_SET(CURLOPT_WRITEDATA, &b);
#undef ND_SET
    if (curl_easy_perform(c) != CURLE_OK ||
        curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK ||
        status < 200 || status >= 300 ||
        curl_easy_getinfo(c, CURLINFO_CONTENT_TYPE, &type) != CURLE_OK || !type ||
        strncasecmp(type, mime, sizeof(mime)-1) ||
        (type[sizeof(mime)-1] && type[sizeof(mime)-1] != ';') ||
        b.used < 12 || r[0] || r[1]) goto done;
    r[0] = q[0];
    r[1] = q[1];
    len = (int)b.used;
done:
    /* Drop borrowed pointers now, while retaining this worker's connection cache. */
    curl_easy_reset(c);
    free(body);
    return len;
}
#endif

static int nd_parse(struct nd_server *s, char *spec)
{
    if (!*spec || strlen(spec) > 2048) return -1;
    for (const unsigned char *p = (unsigned char *)spec; *p; p++)
        if (*p <= ' ' || *p == 127 || *p == '\\') return -1;
    if (!strncmp(spec, "https://", 8)) {
#ifdef ND_WITH_DOH
        return nd_parse_https(s, spec);
#else
        fprintf(stderr, "DNS: https:// requires a build with ND_WITH_DOH and libcurl\n");
        return -1;
#endif
    }
    s->kind = ND_UDP;
    if (!strncmp(spec, "udp://", 6)) spec += 6;
    else if (!strncmp(spec, "tcp://", 6)) { spec += 6; s->kind = ND_TCP; }
    char *port = strchr(spec, ':');
    if (port) *port++ = 0;
    return nd_ipv4(&s->addr, spec, port ? nd_port(port) : 53);
}

static void nd_clear(struct nd_server *s)
{
#ifdef ND_WITH_DOH
    free(s->url);
    curl_slist_free_all(s->resolve);
#endif
    memset(s, 0, sizeof(*s));
}

int nd_upstream_add(const char *spec)
{
    if (!spec || strlen(spec) > ND_MAX_UPSTREAMS * 2049) { errno = EINVAL; return -1; }
    char *copy = strdup(spec);
    if (!copy) return -1;
    int first = nservers;
    char *p = copy;
    while (p) {
        char *next = strchr(p, ',');
        if (next) *next++ = 0;
        if (nservers == ND_MAX_UPSTREAMS || nd_parse(&servers[nservers], p)) {
            fprintf(stderr, "DNS: invalid or unsupported upstream #%d (max %d)\n",
                    nservers + 1, ND_MAX_UPSTREAMS);
            if (nservers < ND_MAX_UPSTREAMS) nd_clear(&servers[nservers]);
            while (nservers > first) nd_clear(&servers[--nservers]);
            free(copy);
            errno = EINVAL;
            return -1;
        }
        nservers++;
        p = next;
    }
    free(copy);
    return 0;
}

int nd_upstream_count(void) { return nservers; }

int nd_upstream_conflicts(const char *listen_ip, int port)
{
    struct in_addr listen;
    if (!listen_ip || inet_pton(AF_INET, listen_ip, &listen) != 1) return 1;
    for (int i = 0; i < nservers; i++) {
        const struct nd_server *s = &servers[i];
        if (s->kind == ND_HTTPS || ntohs(s->addr.sin_port) != port) continue;
        uint32_t upstream = s->addr.sin_addr.s_addr;
        if (upstream == listen.s_addr ||
            (listen.s_addr == INADDR_ANY && (ntohl(upstream) >> 24) == 127)) return 1;
    }
    return 0;
}

void nd_upstream_free(void)
{
#ifdef ND_WITH_DOH
    if (curl_ready) {
        nd_destroy_handles(pthread_getspecific(curl_key));
        pthread_key_delete(curl_key);
        curl_slist_free_all(headers);
        headers = NULL;
    }
#endif
    while (nservers) nd_clear(&servers[--nservers]);
#ifdef ND_WITH_DOH
    if (curl_ready) { curl_global_cleanup(); curl_ready = 0; }
#endif
}

static int nd_wait(int fd, short events, int64_t deadline)
{
    struct pollfd pfd = {fd, events, 0};
    for (;;) {
        int ms = nd_remaining(deadline);
        if (!ms) return -1;
        int rc = poll(&pfd, 1, ms);
        if (rc < 0 && errno == EINTR) continue;
        return rc > 0 && (pfd.revents & events) ? 0 : -1;
    }
}

static int nd_connect(const struct sockaddr_in *addr, int type, int64_t deadline)
{
    int fd = socket(AF_INET, type, 0);
    if (fd < 0) return -1;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto fail;
#ifdef SO_NOSIGPIPE
    int yes = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes))) goto fail;
#endif
    if (connect(fd, (const struct sockaddr *)addr, sizeof(*addr))) {
        int err = 0;
        socklen_t len = sizeof(err);
        if (errno != EINPROGRESS || nd_wait(fd, POLLOUT, deadline) ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) || err) goto fail;
    }
    return fd;
fail:
    close(fd);
    return -1;
}

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static int nd_write_all(int fd, const unsigned char *p, size_t n, int64_t deadline, int datagram)
{
    while (n) {
        if (!nd_remaining(deadline)) return -1;
        ssize_t count = send(fd, p, n, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (nd_wait(fd, POLLOUT, deadline)) return -1;
            continue;
        }
        if (count <= 0 || (datagram && (size_t)count != n)) return -1;
        p += count;
        n -= (size_t)count;
    }
    return 0;
}

static int nd_read_all(int fd, unsigned char *p, size_t n, int64_t deadline)
{
    while (n) {
        if (nd_wait(fd, POLLIN, deadline)) return -1;
        ssize_t count = recv(fd, p, n, 0);
        if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (count <= 0) return -1;
        p += count;
        n -= (size_t)count;
    }
    return 0;
}

static int nd_tcp(const struct sockaddr_in *addr, const unsigned char *q, size_t n,
                  unsigned char *r, size_t cap, int64_t deadline)
{
    int fd = nd_connect(addr, SOCK_STREAM, deadline);
    if (fd < 0) return -1;
    unsigned char prefix[2] = {(unsigned char)(n >> 8), (unsigned char)n};
    int len = -1;
    if (!nd_write_all(fd, prefix, 2, deadline, 0) &&
        !nd_write_all(fd, q, n, deadline, 0) &&
        !nd_read_all(fd, prefix, 2, deadline)) {
        size_t sz = (size_t)prefix[0] * 256 + prefix[1];
        if (sz >= 12 && sz <= cap && !nd_read_all(fd, r, sz, deadline))
            len = (int)sz;
    }
    close(fd);
    return len;
}

static int nd_udp(const struct sockaddr_in *addr, const unsigned char *q, size_t n,
                  unsigned char *r, size_t cap, int64_t deadline)
{
    int fd = nd_connect(addr, SOCK_DGRAM, deadline);
    if (fd < 0) return -1;
    int len = -1;
    if (nd_write_all(fd, q, n, deadline, 1)) goto done;
    /* connect() restricts datagrams to the selected server. Also validate ID
     * and question, ignoring stray responses without extending the deadline. */
    while (!nd_wait(fd, POLLIN, deadline)) {
        struct iovec iov = {r, cap};
        struct msghdr msg = {0};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        ssize_t got = recvmsg(fd, &msg, 0);
        if (got < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (got < 0) break;
        if (got < 12 || (size_t)got > cap) continue;
        if (msg.msg_flags & MSG_TRUNC) r[2] |= 2;
        if (!nd_reply_matches(q, n, r, (size_t)got)) continue;
        len = (int)got;
        break;
    }
done:
    close(fd);
    return len;
}

int nd_exchange(const unsigned char *query, size_t qlen,
                unsigned char *reply, size_t cap, int timeout_ms)
{
    int64_t now = nd_now();
    if (!query || !reply || qlen < 12 || qlen > 65535 || cap < 12 ||
        now < 0 || timeout_ms <= 0) return -1;
    if (cap > 65535) cap = 65535;
    int64_t end = now + timeout_ms;
    for (int i = 0; i < nservers; i++) {
        now = nd_now();
        if (now < 0 || now >= end) break;
        /* Preserve time for the remaining servers even if one silently drops. */
        int left = nservers - i;
        int64_t deadline = now + (end - now + left - 1) / left;
        const struct nd_server *s = &servers[i];
        int n = -1, matched = 0;
        if (s->kind == ND_UDP) {
            n = nd_udp(&s->addr, query, qlen, reply, cap, deadline);
            if (n < 12) continue;
            if (reply[2] & 2)
                n = nd_tcp(&s->addr, query, qlen, reply, cap, deadline);
            else
                matched = 1; /* nd_udp checked the wire reply while receiving */
        } else if (s->kind == ND_TCP) {
            n = nd_tcp(&s->addr, query, qlen, reply, cap, deadline);
#ifdef ND_WITH_DOH
        } else if (s->kind == ND_HTTPS) {
            n = nd_doh(s, query, qlen, reply, cap, deadline);
#endif
        }
        if (n < 12 || (reply[2] & 2)) continue;
        if (!matched && !nd_reply_matches(query, qlen, reply, (size_t)n)) continue;
        int rcode = reply[3] & 15;
        if ((rcode == 2 || rcode == 5) && left > 1) continue;
        return n;
    }
    return -1;
}
