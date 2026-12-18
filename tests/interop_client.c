/* Test only: drive the actual AnyTLS transport over at_open's private
 * SOCKS endpoints. All TCP and UDP destinations are on loopback. */
#include "anytls.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static void require(int yes, const char *stage)
{
    if (!yes) {
        fprintf(stderr, "interop-client: %s failed\n", stage);
        exit(1);
    }
}

static unsigned short parse_port(const char *s)
{
    char *end;
    long p = strtol(s, &end, 10);
    require(*s && !*end && p > 0 && p <= 65535, "port validation");
    return (unsigned short)p;
}

/* Only the harness side becomes blocking. The transport retains its own
 * nonblocking descriptors; subprocess timeout bounds the entire test. */
static void setup(int fd)
{
    struct timeval wait = {7, 0};
    int flags = fcntl(fd, F_GETFL);
    require(flags >= 0 && !fcntl(fd, F_SETFL, flags & ~O_NONBLOCK), "socket flags");
    require(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait)) &&
            !setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof(wait)), "socket timeouts");
}

static void transfer(int fd, unsigned char *p, size_t len, int write_mode, const char *stage)
{
    while (len) {
        ssize_t n = write_mode ? send(fd, p, len, 0) : recv(fd, p, len, 0);
        if (n < 0 && errno == EINTR) continue;
        require(n > 0, stage);
        p += n;
        len -= (size_t)n;
    }
}

static int open_flow(unsigned short port, int *udp)
{
    int fd = at_open(udp);
    unsigned char hello[] = {5, 1, 0}, reply[22];
    unsigned char request[] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
    require(fd >= 0, "at_open");
    setup(fd);
    if (udp) {
        require(*udp >= 0, "UDP socketpair");
        setup(*udp);
    } else {
        request[1] = 1;
        request[4] = 127;
        request[7] = 1;
        request[8] = (unsigned char)(port >> 8);
        request[9] = (unsigned char)port;
    }
    transfer(fd, hello, sizeof hello, 1, "SOCKS greeting");
    transfer(fd, reply, 2, 0, "SOCKS method");
    require(reply[0] == 5 && !reply[1], "SOCKS NOAUTH");
    transfer(fd, request, sizeof request, 1, "SOCKS command");
    transfer(fd, reply, 4, 0, "SOCKS handshake reply");
    require(reply[0] == 5 && !reply[1] && !reply[2] && (reply[3] == 1 || reply[3] == 4),
            udp ? "UDP ASSOCIATE" : "TCP CONNECT");
    transfer(fd, reply + 4, reply[3] == 1 ? 6 : 18, 0, "SOCKS bound address");
    return fd;
}

static void tcp_echo(unsigned short port)
{
    int fd = open_flow(port, NULL);
    unsigned char data[32769], reply[sizeof data];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (unsigned char)(i * 13u + 7u);
    transfer(fd, data, sizeof data, 1, "TCP send");
    transfer(fd, reply, sizeof reply, 0, "TCP receive");
    require(!memcmp(data, reply, sizeof data), "TCP binary echo");
    close(fd);
    puts("PASS TCP 32769-byte binary echo");
    fflush(stdout);
}

static void udp_echo(unsigned short port)
{
    int dgram = -1;
    int fd = open_flow(0, &dgram);
    unsigned char out[10 + 1200] = {0, 0, 0, 1, 127, 0, 0, 1, 0, 0};
    unsigned char in[sizeof out + 32];
    const size_t sizes[] = {7, 1200, 17};
    out[8] = (unsigned char)(port >> 8);
    out[9] = (unsigned char)port;
    for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; k++) {
        size_t payload = sizes[k];
        for (size_t i = 0; i < payload; i++) out[i + 10] = (unsigned char)(i + k);
        require(send(dgram, out, payload + 10, 0) == (ssize_t)(payload + 10), "UDP send");
        ssize_t n = recv(dgram, in, sizeof in, 0);
        require(n >= 10 && !in[0] && !in[1] && !in[2], "UDP receive or fragmentation");
        /* Servers using a dual-stack socket may return ::ffff:127.0.0.1. */
        static const unsigned char mapped[] = {0,0,0,0,0,0,0,0,0,0,255,255};
        size_t offset = in[3] == 4 ? 12 : 0;
        require((in[3] == 1 || (in[3] == 4 && n >= 22 && !memcmp(in + 4, mapped, 12))) &&
                (size_t)n == payload + 10 + offset &&
                !memcmp(in + 4 + offset, out + 4, payload + 6), "UDP address/port or echo");
    }
    close(dgram);
    close(fd);
    puts("PASS UDP over TCP v2, 3 datagrams with preserved source and boundaries");
}

int main(int argc, char **argv)
{
    const char *pw = getenv("AT_INTEROP_PASSWORD");
    require(argc == 5 && pw && *pw, "expected listener-port tcp-port udp-port ca-file");
    signal(SIGPIPE, SIG_IGN);
    unsigned short server = parse_port(argv[1]);
    const char *ca = argv[4];
    if (!strcmp(ca, "anytls-go-ephemeral")) {
        /* The upstream reference server creates its own certificate on startup.
         * This exception is available only to this loopback test executable. */
        ca = NULL;
        at_set_insecure();
    }
    require(!at_init("127.0.0.1", server, "localhost", ca, pw), "at_init");
    tcp_echo(parse_port(argv[2]));
    udp_echo(parse_port(argv[3]));
    return 0;
}
