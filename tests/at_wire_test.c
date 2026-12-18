#include <assert.h>
#include <string.h>
#include "at_wire.h"
#include "at_padding.h"

int main(void) {
    unsigned char pkt[] = {0,0,0,1,192,0,2,32,0,53,42,10,0};
    unsigned char buf[512];
    int n=at_uot_open(buf,sizeof buf);
    assert(n==35 && buf[0]==3 && buf[1]==23 && buf[28]==1);
    memcpy(buf,pkt,sizeof pkt);
    n=at_uot_encode(buf,sizeof buf,buf,sizeof pkt);
    assert(n==12 && buf[0]==0 && buf[8]==3);
    size_t used=0;
    for (int i=0; i<n; i++)
        assert(at_uot_decode(buf,sizeof buf,buf,(size_t)i,&used)==0 && !used);
    assert(at_uot_decode(buf,sizeof buf,buf,(size_t)n,&used)==13 && used==12);
    assert(!memcmp(buf,pkt,sizeof pkt));
    pkt[2]=1;
    assert(at_uot_encode(buf,sizeof buf,pkt,sizeof pkt)<0);

    at_scheme_t s;
    int sizes[16];
    at_scheme_snapshot(&s);
    assert(at_scheme_sizes(&s,0,sizes)==1 && sizes[0]==30);
    static const unsigned char valid[] = "stop=2\n0=16-16\n1=64-64,c";
    assert(at_scheme_update(valid,sizeof valid-1)==0);
    static const unsigned char bad[] = "stop=32\n0=65535-65535";
    assert(at_scheme_update(bad,sizeof bad-1)<0);
    at_scheme_snapshot(&s);
    assert(at_scheme_sizes(&s,0,sizes)==1 && sizes[0]==16);
    assert(at_scheme_sizes(&s,1,sizes)==2 && sizes[0]==64 && sizes[1]==-1);
    assert(at_scheme_sizes(&s,2,sizes)==0);
    return 0;
}
