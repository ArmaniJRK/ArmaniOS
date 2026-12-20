/* Runtime aplikacji userspace ring 3 (ROBIN 6.8), jak browser.
   Wejscie: "APP1 <aplikacja>\n<argumenty>", wyjscie tekstowe. */
#include "app_engine.h"
typedef unsigned long long u64;
static char input_buf[4096]; static char output_buf[4096];
static long sys3(long nr,long a,long b,long c){long r;__asm__ volatile("int $0x80":"=a"(r):"a"(nr),"D"(a),"S"(b),"d"(c):"rcx","r11","memory");return r;}
void *memset(void*d,int v,u64 n){unsigned char*p=d;for(u64 i=0;i<n;i++)p[i]=(unsigned char)v;return d;}
void *memcpy(void*d,const void*s,u64 n){unsigned char*p=d;const unsigned char*q=s;for(u64 i=0;i<n;i++)p[i]=q[i];return d;}
__attribute__((section(".text.start"),noreturn)) void _start(void){
 int total=0;for(;;){long n=sys3(0,0,(long)(input_buf+total),(long)(sizeof(input_buf)-1-total));if(n<=0)break;total+=(int)n;if(total>=(int)sizeof(input_buf)-1)break;}
 input_buf[total]=0;char app[48];int ai=0;const char*p=input_buf;
 if(p[0]=='A'&&p[1]=='P'&&p[2]=='P'&&p[3]=='1'&&p[4]==' ')p+=5;
 while(*p&&*p!='\n'&&ai<47)app[ai++]=*p++;app[ai]=0;if(*p=='\n')p++;
 int len=app_engine_run(app,p,output_buf,sizeof(output_buf));
 if(len<0)sys3(60,1,0,0);
 int done=0;while(done<len){long n=sys3(1,1,(long)(output_buf+done),len-done);if(n<=0)break;done+=(int)n;}
 sys3(60,0,0,0);for(;;)__asm__ volatile("hlt");
}
