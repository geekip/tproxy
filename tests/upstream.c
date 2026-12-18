/* No network access required. From the project root:
 * cc -std=c99 -D_GNU_SOURCE -pthread tests/upstream.c src/nd_wire.c -o /tmp/up-test
 * Add -DND_WITH_DOH and link -lcurl for DoH parser tests.
 * Use functional.py --doh for the local TLS handshake test. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <assert.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int fd_peer = -1, socktype, requests;
static const unsigned char q[] = {
    0x56,0x78,1,0,0,1,0,0,0,0,0,0,1,'a',4,'t','e','s','t',0,0,1,0,1
};
static int peer_socket(int family, int type, int proto)
{
    assert(family == AF_INET && proto == 0);
    if (fd_peer >= 0) close(fd_peer);
    int pair[2];
    assert(socketpair(AF_UNIX, type, 0, pair) == 0);
    socktype = type;
    fd_peer = pair[1];
    return pair[0];
}

static int peer_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    assert(fd >= 0 && len == sizeof(struct sockaddr_in));
    requests++;
    int port = ntohs(((const struct sockaddr_in *)addr)->sin_port);
    unsigned char r[sizeof q + 1];
    memcpy(r, q, sizeof q);
    r[2] = 0x81;
    r[3] = 0x80;
    if (port == 54) return 0; /* timeout */
    if (port == 55) r[3] |= 2; /* SERVFAIL */
    if (port == 56) r[3] |= 3; /* NXDOMAIN */
    if (port == 57) r[3] |= 5; /* REFUSED */
    size_t n = sizeof q;
    if (socktype == SOCK_DGRAM) {
        if (port == 58) r[2] |= 2; /* explicit TC */
        if (port == 59) r[n++] = 0; /* local MSG_TRUNC */
        if (port == 60) {
            r[0] ^= 1;
            assert(write(fd_peer, r, n) == (ssize_t)n);
            r[0] ^= 1;
            r[13] = 'z';
            assert(write(fd_peer, r, n) == (ssize_t)n);
            r[13] = 'a';
        }
    } else {
        unsigned char prefix[] = {0, (unsigned char)n};
        assert(write(fd_peer, prefix, 2) == 2);
        if (port == 61) r[0] ^= 1;
    }
    assert(write(fd_peer, r, n) == (ssize_t)n);
    return 0;
}

#define socket peer_socket
#define connect peer_connect
#include "../src/nd_upstream.c"
#undef connect
#undef socket

static void run(const char *spec, int expect, int calls)
{
    unsigned char out[sizeof q];
    requests = 0;
    assert(!nd_upstream_add(spec));
    int n = nd_exchange(q, sizeof q, out, sizeof out, 80);
    if (expect < 0) assert(n == -1);
    else {
        assert(n == (int)sizeof out);
        assert((out[3] & 15) == expect);
    }
    assert(requests == calls);
    nd_upstream_free();
}

int main(void)
{
    assert(!nd_upstream_add("223.5.5.5,192.0.2.120:53"));
    assert(!nd_upstream_add("tcp://127.0.0.1:5353,udp://127.0.0.1"));
    assert(nd_upstream_conflicts("0.0.0.0", 5353));
    assert(nd_upstream_conflicts("192.0.2.120", 53));
    assert(!nd_upstream_conflicts("127.0.0.1", 5354));
    assert(!nd_upstream_conflicts("10.0.0.1", 53));
    assert(nd_upstream_add("1.2.3.4,tcp://127.0.0.1:0") < 0);
    assert(nd_upstream_count() == 4);
    assert(nd_upstream_add("udp://127.0.0.1:65536") < 0);
    assert(nd_upstream_add("0.0.0.0") < 0);
    assert(nd_upstream_add(",") < 0);
    assert(nd_upstream_add("1.2.3.4,") < 0);
    assert(nd_upstream_add("http://example.test") < 0);
    assert(nd_upstream_add("https://bad@example.test/") < 0);
#ifdef ND_WITH_DOH
    assert(!nd_upstream_add("https://localhost:443#127.0.0.1"));
    assert(!strcmp(servers[4].url, "https://localhost:443/dns-query"));
    assert(!strcmp(servers[4].resolve->data, "localhost:443:127.0.0.1"));
    assert(!nd_upstream_add("https://192.0.2.1/dns-query"));
    assert(nd_upstream_add("https://example.test/dns-query#999.0.0.1") < 0);
#else
    assert(nd_upstream_add("https://1.1.1.1/dns-query") < 0);
#endif
    nd_upstream_free();
    run("192.0.2.1", 0, 1);
    run("udp://192.0.2.1:54", -1, 1);
    run("192.0.2.1:54,192.0.2.2", 0, 2);
    run("192.0.2.1:55,tcp://192.0.2.2", 0, 2);
    run("192.0.2.1:56,192.0.2.2", 3, 1);
    run("192.0.2.1:57,192.0.2.2", 0, 2);
    run("192.0.2.1:58", 0, 2);
    run("192.0.2.1:59", 0, 2);
    run("192.0.2.1:60", 0, 1);
    run("tcp://192.0.2.1:61", -1, 1);
    close(fd_peer);
    puts("PASS  upstream parser, atomic rollback, loop detection, datagram/stream IO, timeout, TC, ID/question, failover");
    return 0;
}
