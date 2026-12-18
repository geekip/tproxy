/* Test-only SOCKS peer. The encrypted transport is an inherited AF_UNIX fd. */
#include "anytls.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int peer = -1;

int at_test_dial(void)
{
    int fd = peer;
    peer = -1;
    if (fd < 0) errno = ECONNREFUSED;
    return fd;
}

static void check(int ok, const char *why)
{
    if (!ok) {
        fprintf(stderr, "at-client: %s\n", why);
        exit(1);
    }
}

static void make_blocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    check(flags >= 0 && (flags & O_NONBLOCK), "at_open must return nonblocking descriptors");
    check(!fcntl(fd, F_SETFL, flags & ~O_NONBLOCK), "cannot change test peer to blocking mode");
}

static int send_all(int fd, const unsigned char *p, size_t len)
{
    while (len) {
        ssize_t n = send(fd, p, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        p += n;
        len -= (size_t)n;
    }
    return 1;
}

static int read_all(int fd, unsigned char *p, size_t len)
{
    while (len) {
        ssize_t n = recv(fd, p, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        p += n;
        len -= (size_t)n;
    }
    return 1;
}

static void tcp_test(int fd)
{
    static const unsigned char request[] = "client\0data";
    static const unsigned char response[] = "server\0reply";
    unsigned char b[sizeof(response)];
    check(send_all(fd, request, sizeof(request) - 1), "TCP write");
    check(read_all(fd, b, sizeof(response) - 1) && !memcmp(b, response, sizeof(response) - 1),
          "TCP reassembly");
    check(recv(fd, b, 1, 0) == 0, "FIN did not close the TCP stream");
}

static void udp_test(int fd)
{
    static const unsigned char v4[] = {0,0,0,1,192,0,2,25,0,53,'o','n','e',0};
    static const unsigned char v6[] = {0,0,0,4,0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1,1,0xbb,'s','i','x'};
    static const unsigned char name[] = {0,0,0,3,7,'u','p','.','t','e','s','t',0,80,'d','n','s'};
    const unsigned char *pkts[] = {v4, v6, name};
    const size_t lens[] = {sizeof v4, sizeof v6, sizeof name};
    unsigned char b[128];
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++)
        check(send(fd, pkts[i], lens[i], 0) == (ssize_t)lens[i], "send UDP datagram");
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        ssize_t n = recv(fd, b, sizeof b, 0);
        check(n == (ssize_t)lens[i] && !memcmp(b, pkts[i], lens[i]), "UoT packet boundary/address mismatch");
    }
}

int main(int argc, char **argv)
{
    static const unsigned char greeting[] = {5,1,0};
    static const unsigned char connect_req[] = {5,1,0,3,12,'e','x','a','m','p','l','e','.','t','e','s','t',1,0xbb};
    static const unsigned char assoc_req[] = {5,3,0,1,0,0,0,0,0,0};
    unsigned char reply[32];
    int udpfd = -1;
    check(argc == 5 && getenv("AT_TEST_PASSWORD"), "expected mode fd sni ca");
    signal(SIGPIPE, SIG_IGN);
    alarm(9);
    peer = atoi(argv[2]);
    int udp = !strcmp(argv[1], "udp");
    int cert = !strcmp(argv[1], "badcert");
    int denied = !strcmp(argv[1], "denied");
    check(peer > 2, "missing inherited transport");
    check(at_init("127.0.0.1", 443, argv[3], argv[4], getenv("AT_TEST_PASSWORD")) == 0, "at_init");
    int fd = at_open(udp ? &udpfd : NULL);
    if (fd < 0 && cert && peer == -1) return 0;
    check(fd >= 0, "at_open");
    make_blocking(fd);
    if (udp) make_blocking(udpfd);
    if (!send_all(fd, greeting, sizeof greeting) || !read_all(fd, reply, 2)) {
        check(cert, "SOCKS greeting");
        goto done;
    }
    check(reply[0] == 5 && reply[1] == 0, "SOCKS authentication should be NOAUTH");
    const unsigned char *request = udp ? assoc_req : connect_req;
    size_t len = udp ? sizeof assoc_req : sizeof connect_req;
    if (!send_all(fd, request, 3) || !send_all(fd, request + 3, len - 3) || !read_all(fd, reply, 2)) {
        check(cert || denied, "missing SOCKS reply");
        goto done;
    }
    check(reply[0] == 5, "wrong SOCKS version in reply");
    if (cert || denied) {
        check(reply[1] != 0, "failed TLS or SYNACK reported success");
        goto done;
    }
    check(reply[1] == 0 && read_all(fd, reply + 2, 2) && reply[2] == 0, "SOCKS command failed");
    check(reply[3] == 1 || reply[3] == 4, "unexpected BND address type");
    check(read_all(fd, reply + 4, reply[3] == 1 ? 6 : 18), "short SOCKS BND address");
    if (udp) udp_test(udpfd);
    else tcp_test(fd);
done:
    if (udpfd >= 0) close(udpfd);
    close(fd);
    return 0;
}
