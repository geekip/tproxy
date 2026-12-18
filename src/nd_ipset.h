#ifndef ND_IPSET_H
#define ND_IPSET_H

#include <stdint.h>

/* Load ipfile into tp_proxy (NULL to leave untouched). Create tp_domain
 * when need_domain is nonzero. Run before starting the worker threads. */
int nd_ipset_setup(const char *ipfile, int need_domain);

/* Synchronous, thread-safe IPv4 update. ip_be is in network byte order.
 * Both functions return 0 on success, -1 on failure. */
int nd_ipset_add(uint32_t ip_be, unsigned ttl);

#endif
