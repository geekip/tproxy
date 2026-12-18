#ifndef AT_WIRE_H
#define AT_WIRE_H
#include <stddef.h>
/* Buffers may be disjoint or identical. Decode consumes one packet and
 * returns zero for an incomplete packet, negative for invalid input. */
int at_uot_encode(unsigned char *, size_t, const unsigned char *, size_t);
int at_uot_decode(unsigned char *, size_t, const unsigned char *, size_t, size_t *);
int at_uot_open(unsigned char *, size_t);
#endif
