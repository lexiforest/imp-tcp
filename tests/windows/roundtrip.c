// Exercise the public C ABI against a native listener on the temporary adapter.
#undef NDEBUG
#include <winsock2.h>
#include <imp_tcp.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
static void wait_for_event(ImpStream *s) {
    WSAPOLLFD p = {imp_notify_socket(s), POLLRDNORM, 0};
    assert(WSAPoll(&p, 1, 5000)==1 && p.revents & POLLRDNORM);
    assert(imp_drain(s)==0);
}
int main(void) {
    WSADATA wsa;
    assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    ImpStack *stack = NULL;
    int rc = imp_stack_open("imp-abi",0xc0000202,1500,16,&stack);
    if(rc) { fprintf(stderr,"opening Wintun returned %d\n",rc); return 1; }
    SOCKET listener = socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0xc0000201);
    int len=sizeof(addr);
    assert(bind(listener,(struct sockaddr*)&addr,len)==0);
    assert(getsockname(listener,(struct sockaddr*)&addr,&len)==0);
    assert(listen(listener,1)==0);
    for(int i=0;i<3;i++){
        ImpStream *s=NULL;
        rc=i==2 ? imp_connect_windows_2022(stack,0xc0000201,ntohs(addr.sin_port),&s)
             : i ? imp_connect_windows_2025(stack,0xc0000201,ntohs(addr.sin_port),&s)
             : imp_connect_profile(stack,0xc0000201,ntohs(addr.sin_port),imp_default_profile(),&s);
        assert(rc==0);
        while((rc=imp_connected(s))==-EAGAIN) wait_for_event(s);
        assert(rc==0);
        struct sockaddr_in peer={0};
        SOCKET server=accept(listener,(struct sockaddr*)&peer,&len);
        assert(server!=INVALID_SOCKET && ntohl(peer.sin_addr.s_addr)==0xc0000202);
        assert(imp_local_port(s)==ntohs(peer.sin_port));
        for(int repeat=0;repeat<2;repeat++){
            char req[]="GET / HTTP/1.1\r\nHost: local.test\r\n\r\n";
            char resp[]="HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            char buf[128];
            assert(imp_send(s,(uint8_t*)req,strlen(req))==strlen(req));
            assert(recv(server,buf,strlen(req),MSG_WAITALL)==strlen(req) && !memcmp(req,buf,strlen(req)));
            assert(send(server,resp,strlen(resp),0)==strlen(resp));
            size_t pos=0;
            while(pos<strlen(resp)){
                ptrdiff_t n=imp_recv(s,(uint8_t*)buf+pos,sizeof(buf)-pos);
                if(n==-EAGAIN){wait_for_event(s);continue;}
                assert(n>0);
                pos+=n;
            }
            assert(pos==strlen(resp) && !memcmp(buf,resp,pos));
        }
        assert(imp_shutdown_write(s)==0);
        char ch;
        assert(recv(server,&ch,1,0)==0);
        closesocket(server);
        while((rc=imp_recv(s,(uint8_t*)&ch,1))==-EAGAIN) wait_for_event(s);
        assert(rc==0);
        imp_close(s);
        puts(i==2 ? "Windows 2022 passed" : i ? "Windows 2025 passed" : "default passed");
    }
    closesocket(listener);
    imp_stack_close(stack);
    WSACleanup();
}
