/* Szyfrowanie domyslne + hashcat/john (audyt wlasny). Patrz crypto.h. */
#include "crypto.h"
#include "security.h"
#include "fs.h"
#include "drivers.h"
#include "persist.h"

typedef unsigned int u32; typedef unsigned char u8;
typedef unsigned long long u64;
static int streq(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int starts(const char*s,const char*p){while(*p){if(*s++!=*p++)return 0;}return 1;}
static int slen(const char*s){int n=0;while(s[n])n++;return n;}
static void num(char*d,u64 v){char t[24];int n=0;if(!v)t[n++]='0';while(v){t[n++]='0'+(int)(v%10);v/=10;}int i=0;while(n)d[i++]=t[--n];d[i]=0;}
static void putnum(u64 v){char b[24];num(b,v);kputs(b);}
static u32 rol(u32 x,int n){return (x<<n)|(x>>(32-n));}
static u32 ror(u32 x,int n){return (x>>n)|(x<<(32-n));}

/* ---------- SHA-256 ---------- */
static const u32 K256[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static void sha256(const u8*msg,int len,u8 out[32]){
    u32 h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    u8 blk[128]; int total=((len+9+63)/64)*64;
    for(int off=0;off<total;off+=64){
        for(int i=0;i<64;i++){int p=off+i;
            if(p<len)blk[i]=msg[p];
            else if(p==len)blk[i]=0x80;
            else if(p>=total-8)blk[i]=(u8)(((u64)len*8)>>(8*(total-1-p)));
            else blk[i]=0;}
        u32 w[64];
        for(int i=0;i<16;i++)w[i]=(u32)blk[i*4]<<24|(u32)blk[i*4+1]<<16|(u32)blk[i*4+2]<<8|blk[i*4+3];
        for(int i=16;i<64;i++){u32 s0=ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
            u32 s1=ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10);
            w[i]=w[i-16]+s0+w[i-7]+s1;}
        u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;i++){
            u32 S1=ror(e,6)^ror(e,11)^ror(e,25);
            u32 ch=(e&f)^(~e&g);
            u32 t1=hh+S1+ch+K256[i]+w[i];
            u32 S0=ror(a,2)^ror(a,13)^ror(a,22);
            u32 mj=(a&b)^(a&c)^(b&c);
            u32 t2=S0+mj;
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    for(int i=0;i<8;i++){out[i*4]=h[i]>>24;out[i*4+1]=h[i]>>16;out[i*4+2]=h[i]>>8;out[i*4+3]=h[i];}
}
/* ---------- MD5 (tylko identyfikacja/audyt wlasnych hashy) ---------- */
static const u32 KMD5[64]={
0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
static const int SMD5[64]={7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
static void md5(const u8*msg,int len,u8 out[16]){
    u32 a0=0x67452301,b0=0xefcdab89,c0=0x98badcfe,d0=0x10325476;
    u8 blk[128]; int total=((len+9+63)/64)*64;
    for(int off=0;off<total;off+=64){
        for(int i=0;i<64;i++){int p=off+i;
            if(p<len)blk[i]=msg[p];
            else if(p==len)blk[i]=0x80;
            else if(p>=total-8)blk[i]=(u8)(((u64)len*8)>>(8*(p-(total-8))));
            else blk[i]=0;}
        u32 m[16];
        for(int i=0;i<16;i++)m[i]=blk[i*4]|(u32)blk[i*4+1]<<8|(u32)blk[i*4+2]<<16|(u32)blk[i*4+3]<<24;
        u32 a=a0,b=b0,c=c0,d=d0;
        for(int i=0;i<64;i++){u32 f;int g;
            if(i<16){f=(b&c)|(~b&d);g=i;}
            else if(i<32){f=(d&b)|(~d&c);g=(5*i+1)%16;}
            else if(i<48){f=b^c^d;g=(3*i+5)%16;}
            else{f=c^(b|~d);g=(7*i)%16;}
            u32 tmp=d;d=c;c=b;
            b=b+rol(a+f+KMD5[i]+m[g],SMD5[i]);a=tmp;}
        a0+=a;b0+=b;c0+=c;d0+=d;
    }
    u32 h[4]={a0,b0,c0,d0};
    for(int i=0;i<4;i++){out[i*4]=h[i];out[i*4+1]=h[i]>>8;out[i*4+2]=h[i]>>16;out[i*4+3]=h[i]>>24;}
}
static void tohex(const u8*in,int n,char*out){
    const char*H="0123456789abcdef";
    for(int i=0;i<n;i++){out[i*2]=H[in[i]>>4];out[i*2+1]=H[in[i]&15];}
    out[n*2]=0;
}

/* ---------- ChaCha20 ---------- */
static u32 ld32(const u8*p){return p[0]|(u32)p[1]<<8|(u32)p[2]<<16|(u32)p[3]<<24;}
static void st32(u8*p,u32 v){p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;}
#define QR(a,b,c,d) a+=b;d^=a;d=rol(d,16);c+=d;b^=c;b=rol(b,12); \
                    a+=b;d^=a;d=rol(d,8);c+=d;b^=c;b=rol(b,7)
static void chacha20(const u8 key[32],unsigned seed,u8*data,int len){
    u32 st[16];
    st[0]=0x61707865;st[1]=0x3320646e;st[2]=0x79622d32;st[3]=0x6b206574;
    for(int i=0;i<8;i++)st[4+i]=ld32(key+i*4);
    st[12]=0; st[13]=seed; st[14]=seed*2654435761u; st[15]=0x4a524b31; /* JRK1 */
    for(int off=0;off<len;off+=64){
        u32 w[16]; for(int i=0;i<16;i++)w[i]=st[i];
        for(int r=0;r<10;r++){
            QR(w[0],w[4],w[8],w[12]); QR(w[1],w[5],w[9],w[13]);
            QR(w[2],w[6],w[10],w[14]); QR(w[3],w[7],w[11],w[15]);
            QR(w[0],w[5],w[10],w[15]); QR(w[1],w[6],w[11],w[12]);
            QR(w[2],w[7],w[8],w[13]); QR(w[3],w[4],w[9],w[14]);
        }
        u8 ks[64];
        for(int i=0;i<16;i++)st32(ks+i*4,w[i]+st[i]);
        int n=len-off; if(n>64)n=64;
        for(int i=0;i<n;i++)data[off+i]^=ks[i];
        st[12]++;
    }
}

/* ---------- klucz systemu ---------- */
static void wipe(u8*p,int n);
static u8 sys_key[32];
static u8 verifier[32];   /* SHA-256(klucza) do weryfikacji hasla */
static int locked;
static const char *SALT="ArmaniOS-JRK-v1:";
static void derive_key(const char*pass,u8 key[32]){
    u8 buf[96]; int n=0;
    for(int i=0;SALT[i];i++)buf[n++]=SALT[i];
    for(int i=0;pass[i]&&n<90;i++)buf[n++]=pass[i];
    sha256(buf,n,key);
    for(int i=0;i<10000;i++)sha256(key,32,key); /* KDF zalazek */
}
void crypto_init(void){
    derive_key("armani",sys_key);   /* domyslne: haslo konta armani */
    sha256(sys_key,32,verifier);
    locked=0;
    kputs("crypto: szyfrowanie systemu WLACZONE domyslnie "
          "(ChaCha20, JRK w spoczynku, klucz z hasla)\n");
}
int crypto_locked(void){return locked;}
void crypto_export_verifier(unsigned char out[32]){
    for(int i=0;i<32;i++)out[i]=verifier[i];
}
/* Po wczytaniu JRK z dysku: jesli haslo crypto bylo zmienione,
   weryfikator w superbloku nie pasuje do klucza domyslnego -
   zablokuj do crypto unlock <haslo> (wtedy persist_load). */
int crypto_check_persisted_verifier(void){
    u8 stored[32];
    if(!fs_jrk_crypto_verifier(stored))return 1;
    int ok=1; for(int i=0;i<32;i++)if(stored[i]!=verifier[i])ok=0;
    if(ok)return 1;
    for(int i=0;i<32;i++)verifier[i]=stored[i];
    wipe(sys_key,32); locked=1;
    kputs("crypto: JRK z dysku ma inne haslo szyfrowania - "
          "ZABLOKOWANY, odblokuj: sudo crypto unlock <haslo>\n");
    security_event("crypto: boot zablokowany (haslo crypto zmienione)");
    return 0;
}
int crypto_crypt(u8*data,int len,unsigned seed){
    if(locked)return 0;
    chacha20(sys_key,seed,data,len);
    return 1;
}
static void wipe(u8*p,int n){for(int i=0;i<n;i++)p[i]=0;}

/* ---------- audyt wlasnych hasel (hashcat/john) ---------- */
static const char*weak_list[]={
 "123456","password","12345678","qwerty","123456789","12345",
 "1234","111111","123123","admin","letmein","welcome","monkey",
 "dragon","football","iloveyou","sunshine","master","shadow",
 "superman","michael","password1","armani","root","haslo",
 "haslo123","polska","krzysztof","qwerty123","123qwe","zxcvbnm",
 "1q2w3e","qazwsx","starwars","computer","internet","samsung"};
#define NWEAK (int)(sizeof(weak_list)/sizeof(weak_list[0]))
static int is_weak(const char*pass){
    for(int i=0;i<NWEAK;i++)if(streq(pass,weak_list[i]))return 1;
    return 0;
}
static int strength(const char*pass){
    int len=slen(pass),score=0,lo=0,up=0,di=0,sy=0;
    for(int i=0;pass[i];i++){char c=pass[i];
        if(c>='a'&&c<='z')lo=1;else if(c>='A'&&c<='Z')up=1;
        else if(c>='0'&&c<='9')di=1;else sy=1;}
    if(len>=8)score++; if(len>=12)score++; if(len>=16)score++;
    score+=lo+up+di+sy;
    if(is_weak(pass))score=0;
    return score; /* 0..7 */
}
static void audit_password(const char*tool,const char*pass){
    int sc=strength(pass);
    kputs(tool);kputs(" audyt wlasnego hasla: dlugosc ");
    putnum(slen(pass));kputs(", ocena ");putnum(sc);kputs("/7 - ");
    if(is_weak(pass))kputs("SLABE (na liscie typowych slabych hasel)!\n");
    else if(sc<=2)kputs("SLABE\n");
    else if(sc<=4)kputs("srednie\n");
    else kputs("mocne\n");
    if(sc<=4)kputs("  zalecenie: 16+ znakow, male+wielkie+cyfry+"
                   "symbole albo fraza hasla\n");
    security_event("hashcat/john: audyt wlasnego hasla");
}
static const char*identify_hash(const char*h){
    int len=slen(h),hex=1;
    for(int i=0;i<len;i++){char c=h[i];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))hex=0;}
    if(starts(h,"$2a$")||starts(h,"$2b$")||starts(h,"$2y$"))return "bcrypt";
    if(starts(h,"$6$"))return "sha512crypt (Linux shadow)";
    if(starts(h,"$5$"))return "sha256crypt (Linux shadow)";
    if(starts(h,"$1$"))return "md5crypt";
    if(starts(h,"$argon2"))return "Argon2";
    if(!hex)return "nieznany (nie hex/prefix)";
    if(len==32)return "MD5 (hashcat -m 0)";
    if(len==40)return "SHA-1 (hashcat -m 100)";
    if(len==56)return "SHA-224";
    if(len==64)return "SHA-256 (hashcat -m 1400)";
    if(len==96)return "SHA-384";
    if(len==128)return "SHA-512 (hashcat -m 1700)";
    return "hex o nietypowej dlugosci";
}
static void check_own_hash(const char*tool,const char*h){
    kputs(tool);kputs(" typ hasha: ");kputs(identify_hash(h));kputs("\n");
    int len=slen(h),found=0;
    for(int i=0;i<NWEAK&&!found;i++){
        char hex[129];
        if(len==32){u8 d[16];md5((const u8*)weak_list[i],slen(weak_list[i]),d);
            tohex(d,16,hex); if(streq(hex,h))found=1;}
        else if(len==64){u8 d[32];sha256((const u8*)weak_list[i],slen(weak_list[i]),d);
            tohex(d,32,hex); if(streq(hex,h))found=1;}
    }
    if(found)kputs("  WYNIK: hash odpowiada typowemu slabemu haslu - "
                   "zmien to haslo!\n");
    else if(len==32||len==64)
        kputs("  WYNIK: brak na malej liscie slabych hasel "
              "(to nie gwarancja sily)\n");
    else kputs("  WYNIK: test listy slabych tylko dla MD5/SHA-256\n");
    security_event("hashcat/john: test wlasnego hasha");
}
static void benchmark(const char*tool){
    u8 d[32]; const char*msg="ArmaniOS benchmark wlasnych hashy";
    int n=2000;
    for(int i=0;i<n;i++)sha256((const u8*)msg,slen(msg),d);
    kputs(tool);kputs(" benchmark: SHA-256 x");putnum(n);
    kputs(" wykonano (kernel bare-metal, bez GPU/CPUID timing)\n");
    kputs("  przykladowy hash: ");char hex[65];tohex(d,32,hex);kputs(hex);kputs("\n");
}
static int cmd_audit_tool(const char*tool,const char*args){
    if(!args||!args[0]||streq(args,"help")||streq(args,"--help")){
        kputs(tool);kputs(" (audyt WLASNYCH hasel/hashy, obrona):\n");
        kputs("  ");kputs(tool);kputs(" audit <haslo>   - ocena sily wlasnego hasla\n");
        kputs("  ");kputs(tool);kputs(" check <hash>    - typ + test listy slabych\n");
        kputs("  ");kputs(tool);kputs(" identify <hash> - rozpoznaj typ hasha\n");
        kputs("  ");kputs(tool);kputs(" benchmark       - test wydajnosci SHA-256\n");
        kputs("  Bez lamania cudzych hasel. Agenci: uprawnienie security.\n");
        return 1;
    }
    if(starts(args,"audit "))audit_password(tool,args+6);
    else if(starts(args,"check "))check_own_hash(tool,args+6);
    else if(starts(args,"identify ")){
        kputs(tool);kputs(" typ hasha: ");
        kputs(identify_hash(args+9));kputs("\n");}
    else if(streq(args,"benchmark")||streq(args,"--benchmark")||
            streq(args,"--test"))benchmark(tool);
    else if(slen(args)>=32)check_own_hash(tool,args);
    else audit_password(tool,args);
    return 1;
}

/* ---------- komendy crypto ---------- */
static void crypto_status(void){
    kputs("crypto status:\n");
    kputs("  szyfrowanie systemu: WLACZONE domyslnie (ChaCha20)\n");
    kputs("  JRK w spoczynku: dane plikow szyfrowane na nosniku RAM\n");
    kputs("  stan klucza: ");
    kputs(locked?"ZABLOKOWANY (klucz skasowany z pamieci)\n"
                :"odblokowany (klucz w RAM)\n");
    kputs("  KDF: SHA-256 x10001 z sola (zalazek, nie Argon2)\n");
    kputs("  ograniczenia: brak TPM/secure boot, metadane JRK "
          "(nazwy) nieszyfrowane; zainstalowany JRK trwaly na dysku\n");
    kputs("  komendy: crypto lock | crypto unlock <haslo> | "
          "crypto passwd <nowe> (sudo)\n");
}
static u8 old_key[32],new_key[32];
static void rekey_transform(u8*data,int len,unsigned seed){
    chacha20(old_key,seed,data,len);
    chacha20(new_key,seed,data,len);
}
int crypto_handle(const char*line){
    if(streq(line,"hashcat"))return cmd_audit_tool("hashcat",0);
    if(starts(line,"hashcat "))return cmd_audit_tool("hashcat",line+8);
    if(streq(line,"john"))return cmd_audit_tool("john",0);
    if(starts(line,"john "))return cmd_audit_tool("john",line+5);
    if(streq(line,"crypto")||streq(line,"crypto status")){
        crypto_status();return 1;}
    if(streq(line,"crypto lock")){
        wipe(sys_key,32);locked=1;
        kputs("crypto: ZABLOKOWANO - klucz skasowany, JRK niedostepny "
              "(crypto unlock <haslo>)\n");
        security_event("crypto: lock (klucz skasowany)");
        return 1;
    }
    if(starts(line,"crypto unlock ")){
        u8 key[32],ver[32];
        derive_key(line+14,key);sha256(key,32,ver);
        int ok=1;for(int i=0;i<32;i++)if(ver[i]!=verifier[i])ok=0;
        if(!ok){wipe(key,32);
            kputs("crypto: bledne haslo - system dalej zablokowany\n");
            security_event("crypto: unlock ODMOWA (bledne haslo)");
            return 1;}
        for(int i=0;i<32;i++)sys_key[i]=key[i];
        wipe(key,32);locked=0;
        kputs("crypto: odblokowano - JRK dostepny\n");
        persist_load();   /* konfiguracja z JRK po odblokowaniu */
        security_event("crypto: unlock OK");
        return 1;
    }
    if(starts(line,"crypto passwd ")){
        if(locked){kputs("crypto: najpierw unlock\n");return 1;}
        for(int i=0;i<32;i++)old_key[i]=sys_key[i];
        derive_key(line+14,new_key);
        fs_jrk_transform(rekey_transform); /* przeszyfruj dane JRK */
        for(int i=0;i<32;i++)sys_key[i]=new_key[i];
        sha256(sys_key,32,verifier);
        fs_jrk_set_crypto_verifier(verifier); /* trwaly weryfikator */
        wipe(old_key,32);wipe(new_key,32);
        /* Klucze SSH agentow w agenci.cfg sa dodatkowo zawiniete
           kluczem crypto: przepisz konfiguracje nowym kluczem. */
        persist_save();
        kputs("crypto: haslo szyfrowania zmienione, dane JRK "
              "przeszyfrowane nowym kluczem\n");
        security_event("crypto: zmiana hasla szyfrowania");
        return 1;
    }
    return 0;
}
