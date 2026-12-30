/* Regression test: local Unix datagrams only, no route add/delete on the host. */
#define main msroute_entrypoint
#include "msroute.c"
#undef main
#include <assert.h>
int main(void) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)==0);
    fd=pair[0];
    struct timeval tv={.tv_usec=100000};
    assert(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv)==0);
    struct entry a={.key={0xb465312c,32},.gw=0xc0a83202,.index=15,.flags=TAG|RTF_HOST};
    int rc=request(a,RTM_ADD,NULL);
    if(rc!=0){fprintf(stderr,"ADD incorrectly depends on echo: %s\n",strerror(rc));return 1;}
    struct message sent;
    assert(read(pair[1],&sent,sizeof sent)>0 && sent.h.rtm_type==RTM_ADD);
    assert(request(a,RTM_DELETE,NULL)==0);
    assert(read(pair[1],&sent,sizeof sent)>0 && sent.h.rtm_type==RTM_DELETE);
    close(pair[0]);close(pair[1]);
    fd=-1;
    assert(socketpair(AF_UNIX,SOCK_DGRAM,0,pair)==0);
    queryfd=pair[0];
    struct message reply=encode(a,RTM_GET,seq+1);
    reply.h.rtm_seq--;
    assert(write(pair[1],&reply,reply.h.rtm_msglen)==reply.h.rtm_msglen);
    reply.h.rtm_seq++;
    assert(write(pair[1],&reply,reply.h.rtm_msglen)==reply.h.rtm_msglen);
    struct entry got={0};
    assert(request(a,RTM_GET,&got)==0 && got.key.dst==a.key.dst);
    assert(request(a,RTM_GET,&got)==ETIMEDOUT);
    assert(request(a,RTM_DELETE,&got)==EINVAL);
    assert(request(a,RTM_GET,NULL)==EINVAL);
    close(pair[0]);close(pair[1]);queryfd=-1;
    puts("stale query reply and time limit: passed");
    puts("mutations need no echo: passed");
    return 0;
}
