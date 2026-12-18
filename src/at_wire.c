#include "at_wire.h"
#include <string.h>

static int address_size(const unsigned char *p, size_t n, int type) {
    int size;
    if (type == 1) size = 7;
    else if (type == 4) size = 19;
    else if (type == 3) {
        if (n < 2) return 0;
        if (!p[1]) return -1;
        size = p[1]+4;
        if (n >= (size_t)size && memchr(p+2,0,p[1])) return -1;
    } else return -1;
    return n < (size_t)size ? 0 : size;
}

int at_uot_encode(unsigned char *dst, size_t cap, const unsigned char *p, size_t n) {
    if (n<4 || n>65536 || n-1>cap || p[0] || p[1] || p[2]) return -1;
    int len = address_size(p+3,n-3,p[3]);
    if (len<=0) return -1;
    unsigned char tag = p[3]==1 ? 0 : p[3]==4 ? 1 : 2;
    size_t payload = n-3-(size_t)len;
    memmove(dst+1,p+4,(size_t)len-1);
    dst[0] = tag;
    dst[len] = (unsigned char)(payload >> 8);
    dst[len+1] = (unsigned char)payload;
    memmove(dst+len+2,p+len+3,payload);
    return (int)n-1;
}

int at_uot_decode(unsigned char *dst, size_t cap, const unsigned char *p, size_t n, size_t *used) {
    *used = 0;
    if (!n) return 0;
    if (p[0]>2) return -1;
    const unsigned char tags[] = {1,4,3};
    unsigned char tag = tags[p[0]];
    int len = address_size(p,n,tag);
    if (len<=0) return len;
    if (n < (size_t)len+2) return 0;
    size_t payload = 256u*p[len] + p[len+1];
    size_t full = (size_t)len + 2 + payload;
    if (full+1>cap) return -1;
    if (n<full) return 0;
    memmove(dst+len+3,p+len+2,payload);
    memmove(dst+4,p+1,(size_t)len-1);
    memset(dst,0,3);
    dst[3]=tag;
    *used = full;
    return (int)full+1;
}

int at_uot_open(unsigned char *dst, size_t cap) {
    static const char host[] = "sp.v2.udp-over-tcp.arpa";
    size_t size = sizeof host + 11;
    if (cap < size) return -1;
    memset(dst,0,size);
    dst[0] = 3;
    dst[1] = sizeof host - 1;
    memcpy(dst+2,host,sizeof host - 1);
    dst[sizeof host + 4] = 1;
    return (int)size;
}
