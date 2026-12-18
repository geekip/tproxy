/* Offline integration checks. Use the real rules, DNS wire codec and FakeDNS pool. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fakedns.h"
#include "logutils.h"
#include "nd_wire.h"

/* FakeDNS normally gets these from the application. */
bool g_verbose = false;
void log_print(log_level_t level, const char *fmt, ...) {
    (void)level;
    (void)fmt;
}

/* A IN WwW.Proxy.test. The test label starts at offset 22. */
static const unsigned char query[] = {
    0x15,0x33, 1,0, 0,1, 0,0, 0,0, 0,0,
    3,'W','w','W', 5,'P','r','o','x','y', 4,'t','e','s','t', 0, 0,1, 0,1
};

static void test_domains(void) {
    char path[] = "/tmp/tproxy-domains-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "w");
    assert(f);
    assert(fputs("proxy.test\n*.wild.test\n-.exact.test\nfull:one.test\n"
                 "+.tree.test\ndomain:zone.test\n", f) >= 0);
    assert(fclose(f) == 0);
    int rc = nd_domains_load(path);
    assert(unlink(path) == 0);
    assert(rc == 0);

    assert(nd_match("proxy.test") && nd_match("www.proxy.test"));
    assert(!nd_match("notproxy.test") && !nd_match("proxy.test.invalid"));
    assert(nd_match("x.wild.test") && !nd_match("wild.test"));
    assert(nd_match("exact.test") && !nd_match("x.exact.test"));
    assert(nd_match("one.test") && !nd_match("x.one.test"));
    assert(nd_match("tree.test") && nd_match("x.tree.test"));
    assert(nd_match("zone.test") && nd_match("x.zone.test"));
}

static void test_wire(void) {
    struct nd_question q;
    assert(nd_question_read(query, sizeof query - 1, &q) != 0);
    assert(nd_question_read(query, sizeof query, &q) == 0);
    assert(strcmp(q.name, "www.proxy.test") == 0 && q.type == 1);
    assert(q.end == sizeof query && nd_match(q.name));

    /* Compressed CNAME -> edge.test, A for edge.test, unrelated A for test. */
    static const unsigned char records[] = {
        0xc0,12, 0,5, 0,1, 0,0,0,60, 0,7, 4,'e','d','g','e',0xc0,22,
        0xc0,44, 0,1, 0,1, 0,0,0,90, 0,4, 203,0,113,27,
        0xc0,22, 0,1, 0,1, 0,0,0,45, 0,4, 192,0,2,99
    };
    unsigned char reply[sizeof query + sizeof records];
    memcpy(reply, query, sizeof query);
    reply[2] = 0x81;
    reply[3] = 0x80;
    reply[7] = 3;
    unsigned char *rr = reply + sizeof query;
    memcpy(rr, records, sizeof records);
    assert(nd_reply_matches(query, sizeof query, reply, sizeof reply));
    reply[0] ^= 1;
    assert(!nd_reply_matches(query, sizeof query, reply, sizeof reply));
    reply[0] ^= 1;
    reply[13] = 'x';
    assert(!nd_reply_matches(query, sizeof query, reply, sizeof reply));
    reply[13] = query[13];

    struct nd_answer out[128];
    assert(nd_addresses(reply, sizeof reply, &q, out) == 1);
    assert(out[0].ip == inet_addr("203.0.113.27") && out[0].ttl == 60);
    assert(nd_addresses(reply, sizeof query + 19 + 15, &q, out) < 0);

    /* Both the alias and its target constrain the time the route is usable. */
    unsigned char *a = rr + 19;
    a[9] = 40;
    assert(nd_addresses(reply, sizeof reply, &q, out) == 1 && out[0].ttl == 40);
    a[9] = 1;
    assert(nd_addresses(reply, sizeof reply, &q, out) == 1 && out[0].ttl == 30);
    uint32_t long_ttl = htonl(3000000);
    memcpy(rr + 6, &long_ttl, sizeof long_ttl);
    memcpy(a + 6, &long_ttl, sizeof long_ttl);
    assert(nd_addresses(reply, sizeof reply, &q, out) == 1 && out[0].ttl == 2147483);
}

static void test_fakedns(void) {
    unsigned char reply[512], again[sizeof query];
    fakedns_init("198.18.0.0/24");
    size_t n = fakedns_process_query(query, sizeof query, reply, sizeof reply);
    assert(n == sizeof query + 16 && reply[7] == 1);
    assert(nd_reply_matches(query, sizeof query, reply, n));
    uint32_t ip;
    memcpy(&ip, reply + n - sizeof ip, sizeof ip);
    assert((ntohl(ip) >> 8) == 0xc61200u && fakedns_is_fakeip(ip));

    char name[256];
    assert(fakedns_reverse_lookup(ip, name, sizeof name));
    assert(strcmp(name, "www.proxy.test") == 0 && nd_match(name));
    bool miss = true;
    const char *resolved = fakedns_try_resolve(ip, &miss);
    assert(resolved && !miss && strcmp(resolved, name) == 0);
    assert(!fakedns_try_resolve(ip ^ htonl(1), &miss) && miss);
    assert(!fakedns_try_resolve(inet_addr("203.0.113.27"), &miss) && !miss);

    /* A new transaction with different letter case must reuse the mapping. */
    memcpy(again, query, sizeof query);
    again[1] ^= 1;
    again[13] = 'w';
    assert(fakedns_process_query(again, sizeof again, reply, sizeof reply) == n);
    assert(nd_reply_matches(again, sizeof again, reply, n));
    assert(memcmp(reply + n - sizeof ip, &ip, sizeof ip) == 0);

    again[sizeof again - 3] = 28; /* AAAA */
    n = fakedns_process_query(again, sizeof again, reply, sizeof reply);
    assert(n == sizeof again && reply[6] == 0 && reply[7] == 0 && !(reply[3] & 15));
}

int main(void) {
    test_domains();
    test_wire();
    test_fakedns();
    nd_domains_free();
    puts("DNS rules, compressed answers, TTL limits and FakeDNS mapping passed");
    return 0;
}
