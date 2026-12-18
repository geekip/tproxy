#ifndef ND_WIRE_H
#define ND_WIRE_H
#include <stddef.h>
#include <stdint.h>
struct nd_question {
    char name[256];
    size_t end;
    unsigned type, limit;
};
int nd_question_read(const unsigned char *p, size_t n, struct nd_question *q);
int nd_reply_matches(const unsigned char *query, size_t qlen, const unsigned char *reply, size_t n);
int nd_domains_load(const char *path);
void nd_domains_free(void);
int nd_match(const char *name);
struct nd_answer { uint32_t ip, ttl; };
int nd_addresses(const unsigned char *reply, size_t n, const struct nd_question *q,
                 struct nd_answer out[128]);
#endif
