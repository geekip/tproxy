#include "nd_wire.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned u16(const unsigned char *p) { return (unsigned)p[0]*256 + p[1]; }
static int valid(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '-' || c == '_';
}

/* DNS names are label sequences. Reject embedded dots, forward pointers and
 * overlong chains so wire data cannot smuggle an apparent matching suffix. */
static int read_name(const unsigned char *p, size_t n, size_t *off,
                     char name[256], int compressed) {
    size_t i = *off, used = 0, next = 0;
    for (unsigned loops = 0; loops < 160 && i < n; loops++) {
        unsigned len = p[i++];
        if (!len) {
            *off = next ? next : i;
            name[used] = 0;
            return 0;
        }
        if (compressed && (len & 192) == 192 && i < n) {
            size_t target = ((len & 63) << 8) | p[i];
            if (target < 12 || target >= i-1) return -1;
            if (!next) next = i+1;
            i = target;
            continue;
        }
        if (len > 63 || i+len > n) return -1;
        if (used) name[used++] = '.';
        if (used+len > 253) return -1;
        for (unsigned j = 0; j < len; j++) {
            unsigned char c = p[i++];
            if (!valid(c)) return -1;
            name[used++] = (char)tolower(c);
        }
    }
    return -1;
}

static int question(const unsigned char *p, size_t n, struct nd_question *q) {
    size_t off = 12;
    if (n < 17 || u16(p+4) != 1 || read_name(p, n, &off, q->name, 0) ||
        off+4 > n || u16(p+off+2) != 1) return -1;
    q->type = u16(p+off);
    q->end = off+4;
    q->limit = 512;
    return 0;
}

int nd_question_read(const unsigned char *p, size_t n, struct nd_question *q) {
    if (question(p,n,q) || (p[2] & 0xfa) || u16(p+6) || u16(p+8)) return -1;
    const unsigned char *opt = p + q->end;
    if (!u16(p+10)) return q->end == n ? 0 : -1;
    if (u16(p+10) != 1 || n < q->end+11 || opt[0] || u16(opt+1) != 41 ||
        q->end+11+u16(opt+9) != n || opt[6]) return -1;
    unsigned limit = u16(opt+3);
    q->limit = limit < 512 ? 512 : limit > 4096 ? 4096 : limit;
    return 0;
}

int nd_reply_matches(const unsigned char *a, size_t na, const unsigned char *b, size_t nb) {
    struct nd_question x, y;
    return !question(a,na,&x) && !question(b,nb,&y) && (b[2]&0xf8) == 0x80 &&
           u16(a) == u16(b) && x.type == y.type && !strcmp(x.name, y.name);
}

enum { EXACT = 1, CHILD = 2 };
struct rule { char *key; unsigned flags; };
static struct rule *rules;
static size_t count;
static int compare(const void *x, const void *y) {
    return strcmp(((const struct rule *)x)->key, ((const struct rule *)y)->key);
}

void nd_domains_free(void) {
    for (size_t i=0; i<count; i++) free(rules[i].key);
    free(rules);
    rules = NULL;
    count = 0;
}

int nd_domains_load(const char *path) {
    FILE *fp = fopen(path,"r");
    if (!fp) return -1;
    size_t cap = 0, total = 0;
    char line[1024];
    while (fgets(line,sizeof line,fp)) {
        if (!strchr(line,'\n') && !feof(fp)) goto bad;
        line[strcspn(line,"#\r\n")] = 0;
        char *s = line + strspn(line," \t");
        size_t len = strlen(s);
        while (len && isspace((unsigned char)s[len-1])) s[--len] = 0;
        if (!len) continue;
        unsigned flags = EXACT | CHILD;
        if (!strncmp(s, "full:", 5)) { s+=5; flags=EXACT; }
        else if (!strncmp(s, "domain:", 7)) s+=7;
        else if (!strncmp(s, "-.", 2)) { s+=2; flags=EXACT; }
        else if (!strncmp(s, "*.", 2)) { s+=2; flags=CHILD; }
        else if (!strncmp(s, "+.", 2)) s+=2;
        else if (*s == '.') s++;
        len = strlen(s);
        if (len && s[len-1] == '.') s[--len] = 0;
        if (!len || len > 253 || count >= 524288 || (total+=len+1) > 16*1024*1024) goto bad;
        size_t label = 0;
        for (char *p=s; *p; p++) {
            if (*p == '.') {
                if (!label) goto bad;
                label = 0;
            } else {
                if (!valid((unsigned char)*p) || ++label > 63) goto bad;
                *p = (char)tolower((unsigned char)*p);
            }
        }
        if (!label) goto bad;
        if (count == cap) {
            cap = cap ? cap*2 : 256;
            struct rule *tmp = realloc(rules,cap*sizeof *rules);
            if (!tmp) goto bad;
            rules = tmp;
        }
        rules[count] = (struct rule){strdup(s),flags};
        if (!rules[count].key) goto bad;
        ++count;
    }
    if (ferror(fp)) goto bad;
    fclose(fp);
    if (count) qsort(rules,count,sizeof *rules,compare);
    size_t used = 0;
    for (size_t i=0; i<count; i++) {
        if (used && !strcmp(rules[used-1].key,rules[i].key)) {
            rules[used-1].flags |= rules[i].flags;
            free(rules[i].key);
        } else rules[used++] = rules[i];
    }
    count = used;
    return 0;
bad:
    fclose(fp);
    nd_domains_free();
    return -1;
}

int nd_match(const char *name) {
    if (!count) return 0;
    const char *suffix = name;
    while (*suffix) {
        struct rule key = {(char *)suffix,0};
        struct rule *r = bsearch(&key, rules, count, sizeof *rules, compare);
        if (r && (r->flags & (suffix == name ? EXACT : CHILD))) return 1;
        suffix = strchr(suffix,'.');
        if (!suffix) break;
        ++suffix;
    }
    return 0;
}

/* Follow only IN records on the question's CNAME chain. A bounded rescan
 * handles out-of-order RRs without copying an entire response into structs. */
int nd_addresses(const unsigned char *p, size_t n, const struct nd_question *q,
                 struct nd_answer out[128]) {
    struct nd_question response;
    if (question(p,n,&response) || strcmp(response.name,q->name) ||
        response.type != 1 || (p[2] & 2) || u16(p+6) > 1024) return -1;
    char target[256];
    strcpy(target,q->name);
    uint32_t lifetime = 2147483;
    for (unsigned depth=0; depth<=16; depth++) {
        size_t pos = response.end;
        int found = 0;
        char alias[256] = {0};
        for (unsigned i=0; i<u16(p+6); i++) {
            char owner[256];
            if (read_name(p,n,&pos,owner,1) || pos+10 > n) return -1;
            unsigned type = u16(p+pos), cls = u16(p+pos+2), len = u16(p+pos+8);
            uint32_t ttl = (uint32_t)u16(p+pos+4)<<16 | u16(p+pos+6);
            pos += 10;
            if (pos+len > n) return -1;
            if (cls == 1 && !strcmp(owner,target)) {
                if (ttl > lifetime) ttl = lifetime;
                if (type == 5) {
                    size_t cursor = pos;
                    if (*alias || read_name(p,n,&cursor,alias,1) || !*alias ||
                        cursor != pos+len) return -1;
                    lifetime = ttl;
                } else if (type == 1) {
                    if (len != 4 || found >= 128) return -1;
                    memcpy(&out[found].ip,p+pos,4);
                    out[found++].ttl = ttl < 30 ? 30 : ttl;
                }
            }
            pos += len;
        }
        if (!*alias) return found;
        if (found) return -1;
        strcpy(target,alias);
    }
    return -1;
}
