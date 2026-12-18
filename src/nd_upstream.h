#ifndef ND_UPSTREAM_H
#define ND_UPSTREAM_H

#include <stddef.h>

/* Configure before starting any workers. Each -d argument can be a comma
 * separated list. An invalid argument is rejected as a unit. */
#define ND_MAX_UPSTREAMS 16
int nd_upstream_add(const char *spec); /* 0 or -1 */
int nd_upstream_count(void);
int nd_upstream_conflicts(const char *listen_ip, int port);
void nd_upstream_free(void); /* only after joining workers */

/* Distinct query and reply buffers. Timeout covers all upstream attempts.
 * Return DNS wire length on success, -1 on error. */
int nd_exchange(const unsigned char *query, size_t qlen,
                unsigned char *reply, size_t cap, int timeout_ms);

#endif
