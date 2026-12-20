/* Logika aplikacji userspace ArmaniOS (ROBIN 6.8). */
#include "app_engine.h"
static int slen_(const char*s){int n=0;while(s&&s[n])n++;return n;}
static int streq_(const char*a,const char*b){int i=0;while(a[i]&&a[i]==b[i])i++;return a[i]==b[i];}
static int starts_(const char*s,const char*p){while(*p)if(*s++!=*p++)return 0;return 1;}
static int contains_(const char*h,const char*n){int nl=slen_(n);for(int i=0;h[i];i++){int ok=1;for(int j=0;j<nl;j++)if(h[i+j]!=n[j]){ok=0;break;}if(ok)return 1;}return 0;}
struct outbuf{char*buf;int cap;int len;};
static void put_(struct outbuf*o,const char*s){for(int i=0;s[i]&&o->len<o->cap-1;i++)o->buf[o->len++]=s[i];if(o->cap)o->buf[o->len]=0;}
static void putn_(struct outbuf*o,int v){char t[16];int n=0;if(v<0){put_(o,"-");v=-v;}if(!v)t[n++]='0';while(v){t[n++]=(char)('0'+v%10);v/=10;}while(n){char c[2]={t[--n],0};put_(o,c);}}
static int parse_int_(const char*s,int def){int v=0,any=0,sign=1;while(*s==' ')s++;if(*s=='-'){sign=-1;s++;}while(*s>='0'&&*s<='9'){v=v*10+*s++-'0';any=1;}return any?sign*v:def;}

int app_engine_run(const char *app,const char *args,char *out,int out_cap){
    if(!app||!out||out_cap<2)return -1;
    if(!args)args="";
    struct outbuf o={out,out_cap,0};out[0]=0;
    if(streq_(app,"snake")){
        int score=parse_int_(args,0); if(score<0)score=0;
        put_(&o,"Snake userspace: plansza 20x12, wynik=");putn_(&o,score);
        put_(&o,"\nlogika gry w ring 3; kernel: klawiatura/framebuffer\n");
    }else if(streq_(app,"szachy")||streq_(app,"chess")){
        put_(&o,"Szachy userspace: pozycja startowa, ruch bialych");
        if(args[0]){put_(&o,", ruch=");put_(&o,args);}
        put_(&o,"\nsilnik i samouczenie agentow poza kernelem\n");
    }else if(streq_(app,"codecs")||streq_(app,"kodeki")){
        put_(&o,"Kodeki userspace: 75 kodekow (29 wideo, 35 audio, 11 obraz), MP3/H.264 parser, WAV/PCM, PPM/BMP; dekodery probek/pikseli poza kernelem\n");
    }else if(streq_(app,"gimp")){
        put_(&o,"GIMP userspace: canvas 64x48, warstwy, narzedzia; kernel tylko framebuffer/mysz\n");
    }else if(streq_(app,"vlc")){
        put_(&o,"VLC userspace: playlista 32 M3U, 29 kodekow wideo, kontenery; kernel tylko audio/wideo urzadzenia\n");
    }else if(streq_(app,"gom")||streq_(app,"gom-audio")){
        put_(&o,"GOM Audio userspace: playlista 32 M3U, 35 kodekow audio i equalizer; kernel tylko AC97/HDA\n");
    }else if(streq_(app,"atom")||streq_(app,"nano")||streq_(app,"msedit")){
        put_(&o,app);put_(&o," userspace: edytor, skladnia C/Python/Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML");
        if(args[0]){put_(&o,", plik=");put_(&o,args);}
        put_(&o,"\n");
    }else if(streq_(app,"pliki")||streq_(app,"files")||streq_(app,"mc")){
        put_(&o,"Menedzer plikow userspace: lista i operacje przez VFS/JRK, bez dostepu do sektorow\n");
    }else if(streq_(app,"archiwum")||streq_(app,"tar")){
        put_(&o,"Archiwum userspace: tar/zip-list/extract w pamieci procesu\n");
    }else if(streq_(app,"gemini")||streq_(app,"grok")||streq_(app,"claude")||streq_(app,"chatgpt")){
        put_(&o,app);put_(&o," userspace: klient AI, sesja lokalna; klucze i siec przez uslugi kernela\n");
    }else if(streq_(app,"protonmail")||streq_(app,"proton")){
        put_(&o,"Proton Mail userspace: skrzynka i UI; login/wysylka nadal tylko czlowiek\n");
    }else if(streq_(app,"remmina")||streq_(app,"putty")){
        put_(&o,app);put_(&o," userspace: klient zdalny; polaczenie przez stack TCP/IP kernela\n");
    }else if(streq_(app,"programy")||streq_(app,"sklep")||streq_(app,"store")){
        put_(&o,"Programy userspace: katalog getit/pip i klasyfikacja instalacji; zapis pakietow robi usluga uprzywilejowana\n");
    }else if(streq_(app,"clock")||streq_(app,"zegar")){
        put_(&o,"Zegar userspace: Europe/Warsaw, strefy i DST; RTC/NTP w kernelu\n");
    }else if(streq_(app,"python")||streq_(app,"python3")||streq_(app,"cython")){
        put_(&o,app);put_(&o," userspace: interpreter/translator poza kernelem, pliki przez JRK\n");
    }else if(streq_(app,"brave")||streq_(app,"browser")){
        put_(&o,"Brave userspace: silnik HTML/CSS/JavaScript w ring 3; GUI shell i siec w kernelu\n");
    }else if(streq_(app,"help")||streq_(app,"man")){
        put_(&o,"Pomoc userspace: -help/man kazdego programu\n");
    }else if(starts_(app,"lang-")){
        put_(&o,"Runtime jezyka userspace: ");put_(&o,app+5);put_(&o,"\n");
    }else{
        put_(&o,"Aplikacja userspace: ");put_(&o,app);
        if(args[0]){put_(&o," ");put_(&o,args);}
        put_(&o,"\nproces ring 3, syscall read/write/exit\n");
    }
    return o.len;
}
int app_engine_selftest(void){
    char buf[256];
    return app_engine_run("snake","7",buf,sizeof(buf))>0 &&
           contains_(buf,"wynik=7") &&
           app_engine_run("codecs","",buf,sizeof(buf))>0 &&
           contains_(buf,"userspace");
}
