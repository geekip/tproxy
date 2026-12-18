#ifndef AT_PADDING_H
#define AT_PADDING_H
#include <stddef.h>
#include <stdint.h>
typedef struct {
    char md5[33];
    unsigned count[32], stop;
    struct { uint16_t min, max; } range[32][16];
} at_scheme_t;
void at_scheme_snapshot(at_scheme_t *s);
int at_scheme_update(const unsigned char *data, size_t len);
int at_scheme_sizes(const at_scheme_t *s, unsigned pkt, int sizes[16]);
#endif
