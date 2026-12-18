/* Parse peer-supplied AnyTLS settings as data. Bound both CPU and the
 * amount of extra traffic that a server can request per packet. */
#include "at_padding.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;
static at_scheme_t current;
static int initialized;

static int number(const char *s, int max) {
    if (!s || !*s || strlen(s)>5 || s[strspn(s,"0123456789")]) return -1;
    int n = atoi(s);
    return n > max ? -1 : n;
}

static int parse(at_scheme_t *s, const unsigned char *data, size_t len) {
    if (!len || len>8192 || memchr(data,0,len)) return -1;
    char copy[8193];
    memcpy(copy,data,len);
    copy[len] = 0;
    int stop = -1;
    char *lines = NULL;
    for (char *line=strtok_r(copy,"\r\n",&lines); line; line=strtok_r(NULL,"\r\n",&lines)) {
        char *values = strchr(line,'=');
        if (!values || !values[1]) return -1;
        *values++ = 0;
        if (!strcmp(line,"stop")) {
            if (stop >= 0 || (stop=number(values,32)) < 0) return -1;
            continue;
        }
        int key = number(line,31);
        if (key < 0 || s->count[key]) return -1;
        int total = 0;
        char *tokens = NULL;
        for (char *tok=strtok_r(values,",",&tokens); tok; tok=strtok_r(NULL,",",&tokens)) {
            unsigned pos = s->count[key]++;
            if (pos >= 16 || (!key && pos)) return -1;
            if (key && !strcmp(tok,"c")) continue;
            char *max = strchr(tok,'-');
            if (!max) return -1;
            *max++ = 0;
            int a = number(tok,16384), b = number(max,16384);
            if (a <= 0 || b <= 0) return -1;
            if (a>b) { int tmp=a; a=b; b=tmp; }
            if ((total += b)>32768 || (!key && b>16350)) return -1;
            s->range[key][pos].min = (uint16_t)a;
            s->range[key][pos].max = (uint16_t)b;
        }
        if (!s->count[key]) return -1;
    }
    if (stop < 0) return -1;
    s->stop = (unsigned)stop;
    /* Protocol identifier only. Authentication uses SHA-256 in anytls.c. */
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned out;
    if (!EVP_Digest(data,len,hash,&out,EVP_md5(),NULL) || out != 16) return -1;
    for (unsigned i=0; i<out; i++) snprintf(s->md5+i*2,3,"%02x",(unsigned)hash[i]);
    return 0;
}

int at_scheme_update(const unsigned char *data, size_t len) {
    at_scheme_t tmp = {0};
    if (parse(&tmp,data,len)) return -1;
    pthread_mutex_lock(&guard);
    current = tmp;
    initialized = 1;
    pthread_mutex_unlock(&guard);
    return 0;
}

void at_scheme_snapshot(at_scheme_t *s) {
    static const unsigned char defaults[] =
        "stop=8\n0=30-30\n1=100-400\n"
        "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
        "3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
    pthread_mutex_lock(&guard);
    if (!initialized) {
        if (parse(&current,defaults,sizeof defaults-1))
            strcpy(current.md5,"75cff2ad89aadf5e257059ee571ebe11");
        initialized = 1;
    }
    *s = current;
    pthread_mutex_unlock(&guard);
}

int at_scheme_sizes(const at_scheme_t *s, unsigned pkt, int sizes[16]) {
    if (pkt>=s->stop || pkt>=32) return 0;
    for (unsigned i=0; i<s->count[pkt]; i++) {
        int a = s->range[pkt][i].min, b = s->range[pkt][i].max;
        unsigned char rnd[2] = {0};
        if (b>a && RAND_bytes(rnd,2) != 1) return 0;
        sizes[i] = a == 0 ? -1 : a == b ? a : a + (rnd[0]*256+rnd[1]) % (b-a);
    }
    return (int)s->count[pkt];
}
