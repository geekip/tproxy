#ifndef ND_DNS_H
#define ND_DNS_H
#include <stddef.h>
#include <stdint.h>

#define ND_SHORT_OPTIONS "d:i:m:"
enum { ND_LISTEN = 2001, ND_NO_AAAA, ND_WORKERS, ND_TIMEOUT, ND_READY };
#define ND_LONG_OPTIONS \
    {"dns-server", required_argument, NULL, 'd'}, \
    {"proxy-ips", required_argument, NULL, 'i'}, \
    {"proxy-domains", required_argument, NULL, 'm'}, \
    {"dns-listen", required_argument, NULL, ND_LISTEN}, \
    {"dns-no-aaaa", no_argument, NULL, ND_NO_AAAA}, \
    {"dns-workers", required_argument, NULL, ND_WORKERS}, \
    {"dns-timeout", required_argument, NULL, ND_TIMEOUT}, \
    {"dns-ready-file", required_argument, NULL, ND_READY},
#define ND_CASES case 'd': case 'i': case 'm': case ND_LISTEN: \
    case ND_NO_AAAA: case ND_WORKERS: case ND_TIMEOUT: case ND_READY:
#define ND_HELP \
    " -d, --dns-server <list>            enable DNS; repeat or comma-separate udp://, tcp://, https://\n" \
    " -i, --proxy-ips <file>             load IPv4/CIDRs into tp_proxy\n" \
    " -m, --proxy-domains <file>         suffix list for FakeDNS or tp_domain (requires -d)\n" \
    "     --dns-listen <IPv4:port>       UDP+TCP, default 127.0.0.1:5353\n" \
    "     --dns-workers <1..16>          DNS worker count, default 4\n" \
    "     --dns-timeout <100..10000>     total upstream timeout, default 3000 ms\n" \
    "     --dns-no-aaaa                  answer AAAA with NODATA\n" \
    "     --dns-ready-file <file>        create new PID file after listeners are ready\n" \
    "     With -d and --enable-fakedns only -m matches get FakeIP; no separate FakeDNS port.\n"

typedef size_t (*nd_fake_fn)(const uint8_t *, size_t, uint8_t *, size_t);
int nd_option(int key, const char *value);
int nd_enabled(void);
int nd_start(nd_fake_fn fake);
int nd_mark_ready(void);
void nd_stop(void);
#endif
