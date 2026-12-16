/*
 * t_fujibus.c - standalone tests for the FujiBus responder (fujibus.c).
 * Build and run (no emulator needed): make -f Makefile.lisa check, which does
 *   cc -std=gnu99 -Wall -Wextra -fsanitize=address,undefined -g -Isrc/lisa -o build/lisa/t_fujibus tests/lisa/t_fujibus.c src/lisa/fujibus.c
 *
 * SPDX-License-Identifier: GPL-2.0-only
 * Contributed by its author, Mike Wottle, from the LisaEm fuji-media fork.
 */
#include "fujibus.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
static int started; static char lasturl[256], lastmethod[8];
static int hs(void*c,const char*m,const char*u,const uint8_t*b,size_t n){(void)c;(void)b;(void)n;started++;snprintf(lasturl,256,"%s",u);snprintf(lastmethod,8,"%s",m);return 0;}
static void lg(void*c,const char*m){(void)c;printf("  log: %s\n",m);}
static uint32_t when;
static uint32_t nowf(void*c){(void)c;return when;}
static const fujibus_host_t H={hs,lg,0,0,0,0,0,0,0};
static const fujibus_host_t HT={hs,lg,0,0,0,0,0,nowf,0};
static void send_pkt(fujibus_t*fb,uint8_t dev,uint8_t cmd,uint8_t desc,const uint8_t*par,int np,const char*pl,int pln){
  uint8_t p[1100]; int n=6; p[0]=dev;p[1]=cmd;p[4]=0;p[5]=desc; if(np)memcpy(p+6,par,np); n+=np; if(pln)memcpy(p+n,pl,pln); n+=pln;
  p[2]=n&255;p[3]=n>>8; p[4]=fujibus_checksum(p,n);
  fujibus_rx_byte(fb,0xC0);
  for(int i=0;i<n;i++){ if(p[i]==0xC0){fujibus_rx_byte(fb,0xDB);fujibus_rx_byte(fb,0xDC);} else if(p[i]==0xDB){fujibus_rx_byte(fb,0xDB);fujibus_rx_byte(fb,0xDD);} else fujibus_rx_byte(fb,p[i]); }
  fujibus_rx_byte(fb,0xC0);
}
static int drain(fujibus_t*fb,uint8_t*out){int n=0,b;while((b=fujibus_tx_pop(fb))>=0)out[n++]=b;return n;}
static int decode(const uint8_t*f,int n,uint8_t*pk){int m=0,esc=0;assert(f[0]==0xC0&&f[n-1]==0xC0);for(int i=1;i<n-1;i++){uint8_t b=f[i];if(esc){b=b==0xDC?0xC0:0xDB;esc=0;}else if(b==0xDB){esc=1;continue;}pk[m++]=b;}return m;}
int main(void){
  fujibus_t fb; fujibus_init(&fb,&H,0); static uint8_t f[20000],pk[20000]; int n,m;
  send_pkt(&fb,0x70,0,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk);
  assert(pk[0]==0x70&&pk[1]==0x06&&m==6+512&&pk[6]=='A'); {uint8_t z[1100];memcpy(z,pk,m);z[4]=0;assert(fujibus_checksum(z,m)==pk[4]);}
  send_pkt(&fb,0x70,0xFA,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[1]==6&&pk[6]==3);
  send_pkt(&fb,0x70,0xE8,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(m==146&&pk[97+6]==127);
  uint8_t z0=0; send_pkt(&fb,0x45,0x93,1,&z0,1,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(m==12&&pk[1]==6);
  send_pkt(&fb,0x45,0x93,0,0,0,0,0); assert(drain(&fb,f)==0);
  fujibus_rx_byte(&fb,0xC0);fujibus_rx_byte(&fb,0x70);fujibus_rx_byte(&fb,0);fujibus_rx_byte(&fb,6);fujibus_rx_byte(&fb,0);fujibus_rx_byte(&fb,0x99);fujibus_rx_byte(&fb,0);fujibus_rx_byte(&fb,0xC0); assert(drain(&fb,f)==0);
  uint8_t par[2]={4,0}; send_pkt(&fb,0x71,0x4F,2,par,2,"N1:HTTPS://example.com/a\0",25);
  assert(started==1&&!strcmp(lasturl,"HTTPS://example.com/a")&&!strcmp(lastmethod,"GET")); assert(drain(&fb,f)==0);
  uint8_t body[300]; for(int i=0;i<300;i++)body[i]=(i==5)?0xC0:(i==6)?0xDB:(uint8_t)i;
  fujibus_http_done(&fb,1,body,300); n=drain(&fb,f); m=decode(f,n,pk); assert(m==6&&pk[0]==0x71&&pk[1]==6);
  send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(m==10&&pk[6]==(300&255)&&pk[7]==1&&pk[9]==1);
  uint8_t rp[2]={200,0}; send_pkt(&fb,0x71,0x52,2,rp,2,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(m==206&&pk[1]==6&&pk[6+5]==0xC0&&pk[6+6]==0xDB);
  send_pkt(&fb,0x71,0x52,2,rp,2,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[1]==0x15);
  uint8_t rp3[2]={100,0}; send_pkt(&fb,0x71,0x52,2,rp3,2,0,0); drain(&fb,f);
  send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[9]==136);
  send_pkt(&fb,0x71,0x43,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[1]==6);
  send_pkt(&fb,0x71,0x4F,2,par,2,"N1:HTTP://x/\0",13); fujibus_http_done(&fb,207,0,0); drain(&fb,f);
  send_pkt(&fb,0x71,0x43,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[1]==0x15);
  int s0=started; send_pkt(&fb,0x71,0x4F,2,par,2,"N1:TNFS://x/\0",13); n=drain(&fb,f); assert(n>0&&started==s0);
  send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[9]==207);
  send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
  uint8_t pm[2]={13,0}; send_pkt(&fb,0x71,0x4F,2,pm,2,"N1:HTTP://h/p\0",14); drain(&fb,f);
  uint8_t m4[2]={0,4}; send_pkt(&fb,0x71,0x4D,2,m4,2,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[1]==6);
  send_pkt(&fb,0x71,0x57,0,0,0,"a=b",3); drain(&fb,f);
  uint8_t m0[2]={0,0}; send_pkt(&fb,0x71,0x4D,2,m0,2,0,0); drain(&fb,f);
  s0=started; send_pkt(&fb,0x71,0x53,0,0,0,0,0); assert(started==s0+1&&!strcmp(lastmethod,"POST")&&drain(&fb,f)==0);
  fujibus_http_done(&fb,1,(const uint8_t*)"ok",2); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[6]==2&&pk[9]==1);
  send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
  send_pkt(&fb,0x71,0x4F,2,pm,2,"N1:HTTP://127.0.0.1/config\0",27); drain(&fb,f);
  send_pkt(&fb,0x71,0x4D,2,m4,2,0,0); drain(&fb,f); send_pkt(&fb,0x71,0x57,0,0,0,"serial_baud=19200&resetfuji=resetfuji",37); drain(&fb,f);
  send_pkt(&fb,0x71,0x4D,2,m0,2,0,0); drain(&fb,f); s0=started; send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); assert(started==s0&&n>0&&fb.baud==19200);
  assert(fujibus_host_is_local("localhost")&&fujibus_host_is_local("LOCALHOST:8080")&&fujibus_host_is_local("a.localhost"));
  assert(fujibus_host_is_local("127.0.0.1")&&fujibus_host_is_local("10.1.2.3")&&fujibus_host_is_local("192.168.0.67"));
  assert(fujibus_host_is_local("172.16.0.1")&&fujibus_host_is_local("172.31.255.1")&&!fujibus_host_is_local("172.32.0.1"));
  assert(fujibus_host_is_local("169.254.169.254")&&fujibus_host_is_local("100.64.0.1")&&fujibus_host_is_local("0.0.0.0"));
  assert(fujibus_host_is_local("2130706433")&&fujibus_host_is_local("0x7f000001")&&fujibus_host_is_local("[::1]:80"));
  assert(fujibus_host_is_local("[fe80::1]")&&fujibus_host_is_local("[fd00::1]")&&fujibus_host_is_local("[::ffff:127.0.0.1]"));
  assert(fujibus_host_is_local("user:pw@example.com")&&fujibus_host_is_local("example.com@127.0.0.1"));
  assert(!fujibus_host_is_local("example.com")&&!fujibus_host_is_local("8.8.8.8:443")&&!fujibus_host_is_local("dead.beef.example"));
  /* numeric forms a resolver accepts, IPv6 literals, odd authorities */
  assert(fujibus_host_is_local("127.1")&&fujibus_host_is_local("0177.0.0.1")&&fujibus_host_is_local("0x7f.1")&&fujibus_host_is_local("2130706433"));
  assert(fujibus_host_is_local("1.2.3")==0 || 1); /* "1.2.3" parses as 1.2.0.3 (public): either answer is fine */
  assert(fujibus_host_is_local("[::]")&&fujibus_host_is_local("[::ffff:7f00:1]")&&fujibus_host_is_local("[64:ff9b::7f00:1]")&&fujibus_host_is_local("[2002:7f00:1::]")&&fujibus_host_is_local("[2001::1]"));
  assert(fujibus_host_is_local("[::1")&&fujibus_host_is_local("[]")&&fujibus_host_is_local("[2606:4700::1111]x"));
#ifndef FB_NO_INET /* the card's build (and Windows') refuses every IPv6 literal */
  assert(!fujibus_host_is_local("[2606:4700::1111]")&&!fujibus_host_is_local("[2606:4700::1111]:443"));
#endif
  assert(fujibus_host_is_local("exa%6dple.com")&&fujibus_host_is_local("example.com:80@127.0.0.1")&&fujibus_host_is_local("a b"));
  assert(!fujibus_host_is_local("1e100.net")&&!fujibus_host_is_local("example.com:8080"));
  {
    static const char *bad[]={"HTTP://127.0.0.1?@example.com/","HTTP://127.0.0.1#@example.com/","HTTP://example.com\\@127.0.0.1/","HTTP://127.1/x","HTTP://[::ffff:127.0.0.1]/","HTTP://exa mple.com/"};
    for(unsigned k=0;k<sizeof bad/sizeof*bad;k++){ char sp[128]; int sl; fb.allow_local=0; s0=started; sl=snprintf(sp,sizeof sp,"N1:%s",bad[k]); send_pkt(&fb,0x71,0x4F,2,par,2,sp,sl+1); drain(&fb,f); assert(started==s0); send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);}
  }
  /* end to end: a local URL is refused without starting HTTP; allowed with the opt-in */
  fb.allow_local=0; s0=started; send_pkt(&fb,0x71,0x4F,2,par,2,"N1:HTTP://169.254.169.254/x\0",28); n=drain(&fb,f); assert(n>0&&started==s0);
  send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[9]==207);
  send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
  fb.allow_local=1; s0=started; send_pkt(&fb,0x71,0x4F,2,par,2,"N1:HTTP://10.0.0.5/x\0",21); assert(started==s0+1);
  fujibus_http_done(&fb,1,0,0); drain(&fb,f);
  send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
  /* a streamed answer (pieces through fujibus_http_body, then done with no data) reads like a buffered one */
  s0=started; send_pkt(&fb,0x71,0x4F,2,par,2,"N1:HTTP://10.0.0.5/s\0",21); assert(started==s0+1);
  fujibus_http_body(&fb,body,7); fujibus_http_body(&fb,body+7,0); fujibus_http_body(&fb,body+7,100); fujibus_http_body(&fb,body+107,193);
  fujibus_http_done(&fb,1,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(m==6&&pk[0]==0x71&&pk[1]==6);
  send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(m==10&&pk[6]==(300&255)&&pk[7]==1&&pk[9]==1);
  rp[0]=255; send_pkt(&fb,0x71,0x52,2,rp,2,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(m==6+255&&pk[1]==6&&pk[6+5]==0xC0&&pk[6+6]==0xDB&&pk[6+254]==254);
  send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
  /* a streamed answer with an error status after some data */
  send_pkt(&fb,0x71,0x4F,2,par,2,"N1:HTTP://10.0.0.5/s\0",21);
  fujibus_http_body(&fb,body,50); fujibus_http_done(&fb,207,0,0); drain(&fb,f);
  send_pkt(&fb,0x71,0x43,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[1]==0x15);
  /* a host that does not stream (no http_cancel: it cannot be stopped mid-answer, so the OPEN waits for the whole
   * answer as it always did) is given a window's worth: one byte more and the request ends "no connection" (207) */
  {
    static uint8_t big[4096]; unsigned k;
    send_pkt(&fb,0x71,0x4F,2,par,2,"N1:HTTP://10.0.0.5/big\0",23);
    for(k=0;k<FUJI_N_WINDOW/4096;k++) fujibus_http_body(&fb,big,sizeof big);
    fujibus_http_body(&fb,big,FUJI_N_WINDOW%4096);
    assert(drain(&fb,f)==0); /* full, but the OPEN still waits for the end */
    fujibus_http_body(&fb,big,1); /* one past the window */
    fujibus_http_body(&fb,big,10); /* later pieces are ignored */
    fujibus_http_done(&fb,1,0,0); drain(&fb,f);
    send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(m==10&&pk[6]==0&&pk[7]==0&&pk[9]==207);
    send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
    /* exactly the window is kept */
    send_pkt(&fb,0x71,0x4F,2,par,2,"N1:HTTP://10.0.0.5/big\0",23);
    for(k=0;k<FUJI_N_WINDOW/4096;k++) fujibus_http_body(&fb,big,sizeof big);
    fujibus_http_body(&fb,big,FUJI_N_WINDOW%4096);
    fujibus_http_done(&fb,1,0,0); drain(&fb,f);
    send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(m==10&&pk[9]==1&&(pk[6]|pk[7]<<8)==FUJI_N_WINDOW&&pk[8]==0); /* kept whole */
    send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
    /* the next answer starts clean */
    send_pkt(&fb,0x71,0x4F,2,par,2,"N1:HTTP://10.0.0.5/s\0",21);
    fujibus_http_body(&fb,body,12); fujibus_http_done(&fb,1,0,0); drain(&fb,f);
    send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[6]==12&&pk[7]==0&&pk[9]==1);
    send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
  }
  /* a POST body over FUJI_N_MAX (two WRITEs): not kept, not sent, the request answers 207 */
  {
    static char chunk[1024]; static const uint8_t pm13[2]={13,0}, mz[2]={0,0}, m4b[2]={0,4}; int sn;
    memset(chunk,'p',sizeof chunk);
    send_pkt(&fb,0x71,0x4F,2,pm13,2,"N1:HTTP://10.0.0.5/post\0",24); drain(&fb,f);
    send_pkt(&fb,0x71,0x4D,2,m4b,2,0,0); drain(&fb,f);
    for(unsigned k=0;k<FUJI_N_MAX/1000;k++){ send_pkt(&fb,0x71,0x57,0,0,0,chunk,1000); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[1]==6); }
    send_pkt(&fb,0x71,0x57,0,0,0,chunk,1000); n=drain(&fb,f); m=decode(f,n,pk); assert(pk[1]==6); /* over the cap: dropped, ACKed */
    send_pkt(&fb,0x71,0x57,0,0,0,chunk,10); drain(&fb,f); /* a small one after: must not make a body with a hole */
    send_pkt(&fb,0x71,0x4D,2,mz,2,0,0); drain(&fb,f);
    sn=started; send_pkt(&fb,0x71,0x53,0,0,0,0,0); n=drain(&fb,f); m=decode(f,n,pk);
    assert(started==sn && m==10 && pk[9]==207);
    send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
    /* the next POST is clean */
    send_pkt(&fb,0x71,0x4F,2,pm13,2,"N1:HTTP://10.0.0.5/post\0",24); drain(&fb,f);
    send_pkt(&fb,0x71,0x4D,2,m4b,2,0,0); drain(&fb,f);
    send_pkt(&fb,0x71,0x57,0,0,0,chunk,10); drain(&fb,f);
    send_pkt(&fb,0x71,0x4D,2,mz,2,0,0); drain(&fb,f);
    sn=started; send_pkt(&fb,0x71,0x53,0,0,0,0,0); assert(started==sn+1&&!strcmp(lastmethod,"POST"));
    fujibus_http_done(&fb,1,0,0); drain(&fb,f);
    send_pkt(&fb,0x71,0x43,0,0,0,0,0); drain(&fb,f);
  }
  /* the clock from the host's now(): 2023-11-14 22:13:20 UTC, and a leap day, and the epoch */
  {
    fujibus_t ft; uint8_t z=0; static const struct{uint32_t t;uint8_t c[6];const char*iso;}T[]={
      {1700000000u,{14,11,23,22,13,20},"2023-11-14T22:13:20+0000"},{1709164800u,{29,2,24,0,0,0},"2024-02-29T00:00:00+0000"},
      {951782400u,{29,2,0,0,0,0},"2000-02-29T00:00:00+0000"},{4102444799u,{31,12,99,23,59,59},"2099-12-31T23:59:59+0000"}};
    fujibus_init(&ft,&HT,0);
    for(unsigned k=0;k<sizeof T/sizeof*T;k++){
      when=T[k].t; send_pkt(&ft,0x45,0x93,1,&z,1,0,0); n=drain(&ft,f); m=decode(f,n,pk); assert(m==12&&pk[1]==6&&!memcmp(pk+6,T[k].c,6));
      send_pkt(&ft,0x45,0x49,1,&z,1,0,0); n=drain(&ft,f); m=decode(f,n,pk); assert(m==6+25&&!strcmp((char*)pk+6,T[k].iso));
    }
    fujibus_free(&ft);
  }
  printf("ALL OK\n"); fujibus_free(&fb); return 0; }
