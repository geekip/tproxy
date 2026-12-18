#ifndef TPROXY_ANYTLS_H
#define TPROXY_ANYTLS_H
#include <stdbool.h>

extern bool at_enabled;
/* Immutable once the event loops start. */
void at_set_insecure(void);
int at_init(const char *ip, unsigned short port, const char *sni,
            const char *ca, const char *password);

/* Return a private nonblocking stream endpoint. For UDP ASSOCIATE also
 * return a connected datagram endpoint. The caller owns both descriptors. */
int at_open(int *udp_fd);
#endif
