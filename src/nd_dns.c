#include "nd_dns.h"
#include "nd_wire.h"
#include "nd_upstream.h"
#include "nd_ipset.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { MAX_QUERY = 4096, MAX_REPLY = 65535, MAX_WORKERS = 16 };
static char host[INET_ADDRSTRLEN] = "127.0.0.1";
static int port = 5353, workers = 4, timeout = 3000, no_aaaa, dns_options;
static const char *static_path, *domains, *ready_path;
static int udp = -1, tcp = -1, started, ready, running;
static pthread_t threads[MAX_WORKERS];
static pthread_mutex_t writer = PTHREAD_MUTEX_INITIALIZER;
static nd_fake_fn fake;

static int number(const char *s, int min, int max, int *out) {
    if (!s || !*s || s[strspn(s,"0123456789")]) return -1;
    long n = strtol(s,NULL,10);
    if (n < min || n > max) return -1;
    *out = (int)n;
    return 0;
}

int nd_option(int key, const char *value) {
    if (key == 'i') {
        if (!value || !*value) return -1;
        static_path = value;
        return 0;
    }
    dns_options = 1;
    if (key == ND_NO_AAAA) { no_aaaa = 1; return 0; }
    if (!value || !*value) return -1;
    switch (key) {
    case 'm': domains = value; return 0;
    case 'd': return nd_upstream_add(value);
    case ND_READY: ready_path = value; return 0;
    case ND_WORKERS: return number(value,1,MAX_WORKERS,&workers);
    case ND_TIMEOUT: return number(value,100,10000,&timeout);
    case ND_LISTEN: {
        const char *colon = strchr(value,':');
        if (!colon || (size_t)(colon-value) >= sizeof host) return -1;
        memcpy(host,value,(size_t)(colon-value));
        host[colon-value] = 0;
        struct in_addr ip;
        return inet_pton(AF_INET,host,&ip) == 1 ? number(colon+1,1,65535,&port) : -1;
    }
    default: return -1;
    }
}

int nd_enabled(void) { return nd_upstream_count() != 0; }

static int brief(const uint8_t *q, size_t len, uint8_t *r, int code, int tc) {
    memcpy(r,q,len);
    r[2] = (uint8_t)(0x80 | (q[2]&1) | (tc ? 2 : 0));
    r[3] = (uint8_t)(0x80 | code);
    memset(r+6,0,6);
    return (int)len;
}

static int process(const uint8_t *q, size_t len, uint8_t *r, int stream) {
    struct nd_question question;
    if (nd_question_read(q,len,&question)) return -1;
    int hit = nd_match(question.name);
    size_t end = question.end;
    int n;
    if ((question.type == 28 && (no_aaaa || hit)) ||
        (hit && (question.type == 64 || question.type == 65 || question.type == 255)))
        return brief(q,end,r,0,0);
    if (hit && fake && question.type == 1) {
        pthread_mutex_lock(&writer);
        n = (int)fake(q,len,r,MAX_REPLY);
        pthread_mutex_unlock(&writer);
        if (n < 12 || !r[7]) return brief(q,end,r,2,0);
    } else {
        n = nd_exchange(q,len,r,MAX_REPLY,timeout);
        if (n < 12) return brief(q,end,r,2,0);
        if (hit && !fake && question.type == 1 && !(r[3]&15)) {
            struct nd_answer ips[128];
            int count = nd_addresses(r,(size_t)n,&question,ips);
            if (count < 0) return brief(q,end,r,2,0);
            for (int i=0; i<count; i++) {
                if (nd_ipset_add(ips[i].ip,ips[i].ttl))
                    return brief(q,end,r,2,0);
            }
        }
    }
    if (!stream && (unsigned)n > question.limit) return brief(q,end,r,0,1);
    return n;
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return (int64_t)t.tv_sec*1000 + t.tv_nsec/1000000;
}
static int live(void) { return __atomic_load_n(&running,__ATOMIC_ACQUIRE); }

static int transfer(int fd, uint8_t *buf, size_t len, int send_data, int64_t deadline) {
    while (len && live()) {
        int64_t left = deadline-now_ms();
        if (left <= 0) return -1;
        struct pollfd p = {fd,send_data ? POLLOUT : POLLIN,0};
        int rc = poll(&p,1,left > 200 ? 200 : (int)left);
        if (!rc || (rc < 0 && errno == EINTR)) continue;
        if (rc < 0) return -1;
        ssize_t n = send_data ? send(fd,buf,len,MSG_DONTWAIT) : recv(fd,buf,len,MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) return -1;
        len -= (size_t)n;
        buf += n;
    }
    return len ? -1 : 0;
}

static void tcp_query(int fd, uint8_t *q, uint8_t *r) {
    uint8_t prefix[2];
    for (int i=0; i<16 && live(); ++i) {
        int64_t deadline = now_ms() + (i ? 500 : 2000);
        if (transfer(fd,prefix,2,0,deadline)) return;
        unsigned n = (unsigned)prefix[0]*256+prefix[1];
        if (n < 12 || n > MAX_QUERY || transfer(fd,q,n,0,deadline)) return;
        int rc = process(q,n,r,1);
        if (rc < 0) return;
        prefix[0] = (uint8_t)(rc>>8);
        prefix[1] = (uint8_t)rc;
        deadline = now_ms()+2000;
        if (transfer(fd,prefix,2,1,deadline) || transfer(fd,r,(size_t)rc,1,deadline)) return;
    }
}

static void *worker(void *arg) {
    uint8_t q[MAX_QUERY+1], r[MAX_REPLY];
    struct pollfd p[] = {{udp,POLLIN,0},{tcp,POLLIN,0}};
    int poll_count = workers > 1 && !(uintptr_t)arg ? 1 : 2;
    while (live()) {
        if (poll(p,poll_count,200) <= 0) continue;
        if (p[0].revents & POLLIN) {
            struct sockaddr_in from;
            socklen_t size = sizeof from;
            ssize_t n = recvfrom(udp,q,sizeof q,0,(void *)&from,&size);
            if (n >= 12 && n <= MAX_QUERY) {
                int rc = process(q,(size_t)n,r,0);
                if (rc > 0) sendto(udp,r,(size_t)rc,0,(void *)&from,size);
            }
        }
        if (poll_count == 2 && (p[1].revents & POLLIN)) {
            int fd = accept(tcp,NULL,NULL);
            if (fd >= 0) {
                fcntl(fd,F_SETFD,FD_CLOEXEC);
                tcp_query(fd,q,r);
                close(fd);
            }
        }
    }
    return NULL;
}

static int listener(int type) {
    int fd = socket(AF_INET,type|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd < 0) return -1;
    struct sockaddr_in addr = { .sin_family=AF_INET,.sin_port=htons((uint16_t)port) };
    int on = 1;
    if (type == SOCK_STREAM) setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
    if (inet_pton(AF_INET,host,&addr.sin_addr) != 1 ||
        bind(fd,(void *)&addr,sizeof addr) || (type == SOCK_STREAM && listen(fd,64))) {
        close(fd);
        return -1;
    }
    return fd;
}

int nd_mark_ready(void) {
    if (!ready_path) return 0;
    int fd = open(ready_path,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
    if (fd < 0) return -1;
    char pid[32];
    int n = snprintf(pid,sizeof pid,"%ld\n",(long)getpid());
    int ok = write(fd,pid,(size_t)n) == n;
    if (close(fd) || !ok) { unlink(ready_path); return -1; }
    ready = 1;
    return 0;
}

void nd_stop(void) {
    if (ready) { unlink(ready_path); ready = 0; }
    __atomic_store_n(&running,0,__ATOMIC_RELEASE);
    while (started) pthread_join(threads[--started],NULL);
    if (udp >= 0) close(udp);
    if (tcp >= 0) close(tcp);
    udp = tcp = -1;
    nd_domains_free();
    nd_upstream_free();
}

int nd_start(nd_fake_fn callback) {
    fake = callback;
    if (!nd_enabled() && dns_options) {
        fprintf(stderr,"[dns] DNS options require -d\n");
        return -1;
    }
    if (nd_enabled()) {
        if (nd_upstream_conflicts(host,port) || (fake && !domains)) {
            fprintf(stderr,"[dns] recursive upstream or missing -m with FakeDNS\n");
            return -1;
        }
        if (domains && nd_domains_load(domains)) {
            fprintf(stderr,"[dns] cannot load domain file\n");
            return -1;
        }
        udp = listener(SOCK_DGRAM);
        tcp = listener(SOCK_STREAM);
        if (udp < 0 || tcp < 0) { perror("[dns] listen"); goto fail; }
    }
    if ((static_path || (domains && !fake)) && nd_ipset_setup(static_path,domains && !fake)) { fprintf(stderr,"[dns] cannot initialize ipsets\n"); goto fail; }
    if (!nd_enabled()) return 0;
    __atomic_store_n(&running,1,__ATOMIC_RELEASE);
    for (; started < workers; ++started)
        if (pthread_create(&threads[started],NULL,worker,(void *)(uintptr_t)started))
            goto fail;
    return 0;
fail:
    nd_stop();
    return -1;
}
