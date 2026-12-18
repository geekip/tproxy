/* Real DNS workers with nonprivileged IPSet and FakeIP fixtures. */
#include "nd_dns.h"
#include "nd_ipset.h"
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int nd_ipset_setup(const char *path, int need) { return !path && need ? 0 : -1; }
int nd_ipset_add(uint32_t addr, unsigned ttl) {
    if (getenv("TEST_DENY_SET") || addr != inet_addr("192.0.2.32") || ttl != 77) return -1;
    puts("SET");
    fflush(stdout);
    return 0;
}

static size_t fake(const uint8_t *q,size_t n,uint8_t *out,size_t cap) {
    static const uint8_t a[] = {192,12,0,1,0,1,0,0,0,1,0,4,198,18,0,42};
    if (cap < n+sizeof a) return 0;
    memcpy(out,q,n);
    out[2] = 129;
    out[3] = 128;
    out[7] = 1;
    memcpy(out+n,a,sizeof a);
    return n+sizeof a;
}

int main(int argc, char **argv) {
    signal(SIGPIPE,SIG_IGN);
    if (argc != 5 || nd_option(ND_LISTEN,argv[1]) || nd_option('d',argv[2]) ||
        nd_option('m',argv[3]) || nd_start(atoi(argv[4]) ? fake : NULL)) return 1;
    puts("READY");
    fflush(stdout);
    (void)getchar();
    nd_stop();
    return 0;
}
