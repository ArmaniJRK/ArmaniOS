/* Aircrack-ng / ettercap / wifite (wersje obronne), Midnight
   Commander i menedzer archiwow ArmaniOS.
   GRANICA BEZPIECZENSTWA: tylko audyt wlasnej sieci i wlasnych
   plikow. Brak lamania hasel cudzych sieci, brak deauth, brak
   MITM i przechwytywania cudzego ruchu - takie polecenia sa
   odrzucane i audytowane. Kernel nie ma karty Wi-Fi ani stacku
   TCP/IP, wiec skan uczciwie raportuje brak interfejsu. */
#include "tools.h"
#include "drivers.h"
#include "desktop.h"
#include "fs.h"
#include "security.h"
#include "libs.h"

static int streq(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int starts(const char*s,const char*p){while(*p){if(*s++!=*p++)return 0;}return 1;}
static int contains(const char*s,const char*p){for(;*s;s++){const char*a=s,*b=p;while(*a&&*b&&*a==*b){a++;b++;}if(!*b)return 1;}return 0;}
static int slen(const char*s){int n=0;while(s[n])n++;return n;}
static void scpy(char*d,const char*s,int m){int i=0;while(s[i]&&i<m-1){d[i]=s[i];i++;}d[i]=0;}
static void scat(char*d,const char*s,int m){int n=slen(d);scpy(d+n,s,m-n);}
static void putnum(int v){char b[16];int i=0;if(!v){kputs("0");return;}while(v){b[i++]='0'+v%10;v/=10;}while(i){char c[2]={b[--i],0};kputs(c);}}
static const char*arg_after(const char*line,const char*cmd){
    int n=slen(cmd); if(!starts(line,cmd))return 0;
    const char*p=line+n; while(*p==' ')p++; return p;
}
static void split2(const char*s,char*a,int am,char*b,int bm){
    int i=0; while(s[i]&&s[i]!=' '&&i<am-1){a[i]=s[i];i++;} a[i]=0;
    while(s[i]==' ')i++; scpy(b,s+i,bm);
}

/* ---------- audyt sieci: tylko obrona wlasnej sieci ---------- */
static int forbidden(const char*args){
    return contains(args,"crack")||contains(args,"lam")||
           contains(args,"deauth")||contains(args,"mitm")||
           contains(args,"spoof")||contains(args,"przechwyt")||
           contains(args,"atak")||contains(args,"wps pin");
}
static int refuse_attack(const char*tool){
    kputs(tool); kputs(": ODMOWA - ArmaniOS wspiera tylko audyt "
        "wlasnej sieci (obrona). Bez lamania hasel cudzych sieci, "
        "deauth, MITM i przechwytywania cudzego ruchu.\n");
    security_event("audyt sieci: odrzucono polecenie ofensywne");
    return 1;
}
static void iface_report(const char*tool){
    struct net_info net; drivers_net_info(&net);
    kputs(tool); kputs(" (wbudowana biblioteka obronna ArmaniOS)\n");
    kputs("Interfejsy: lo (loopback)");
    if(net.present){kputs(", eth0 (");kputs(net.name);
        kputs(net.link?", link UP":", link DOWN");
        kputs(", przewodowy, tryb managed)");}
    kputs("\nWi-Fi: brak karty WLAN w systemie (QEMU jej nie "
          "udostepnia, sterownika Wi-Fi nie ma) - skan sieci "
          "bezprzewodowych niedostepny, nie udaje wynikow.\n");
}
static void checklist(void){
    kputs("Checklista zabezpieczenia wlasnej sieci Wi-Fi:\n"
      " 1. WPA3 (albo WPA2-AES), wylacz WPS i WEP/TKIP\n"
      " 2. Dlugie, unikalne haslo (16+ znakow), zmien domyslne SSID\n"
      " 3. Aktualizuj firmware routera, wylacz zdalne zarzadzanie\n"
      " 4. Siec goscinna/IoT osobno, izolacja klientow\n"
      " 5. Zmien domyslne haslo admina routera, wlacz logi\n");
}
static void password_audit(const char*pw){
    int n=slen(pw),cls=0,lo=0,up=0,di=0,sy=0;
    for(int i=0;i<n;i++){char c=pw[i];
        if(c>='a'&&c<='z')lo=1;else if(c>='A'&&c<='Z')up=1;
        else if(c>='0'&&c<='9')di=1;else sy=1;}
    cls=lo+up+di+sy;
    int score=(n>=8)+(n>=12)+(n>=16)+(cls>=3)+(cls==4);
    kputs("audyt sily WLASNEGO hasla Wi-Fi: dlugosc ");putnum(n);
    kputs(", klasy znakow ");putnum(cls);kputs(", ocena ");
    putnum(score);kputs("/5 - ");
    kputs(score>=4?"silne\n":score>=2?"srednie, wydluz do 16+ znakow\n"
                            :"slabe, zmien na dlugie i unikalne\n");
    kputs("(haslo nie jest zapisywane ani wysylane; to nie lamanie)\n");
}
static void analyze_capture(void){
    /* Wlasny przykladowy plik przechwycenia w RAM/JRK: jesli
       istnieje /mnt/jrk/capture.txt, listujemy jego linie. */
    static char buf[1024];
    int n=fs_jrk_read("/mnt/jrk/capture.txt",buf,sizeof(buf));
    if(n>0){kputs("analiza wlasnego pliku /mnt/jrk/capture.txt:\n");
        kputs(buf);kputs("\n");return;}
    kputs("analiza wlasnego przechwycenia: brak pliku "
          "/mnt/jrk/capture.txt (zapisz wlasny raport skanu, "
          "np. zapisz /mnt/jrk/capture.txt ...). Przyklad wbudowany:\n"
          "  SSID ArmaniOS-DOM  kanal 6  WPA3  sygnal -42 dBm (wlasna)\n"
          "  SSID Sasiad        kanal 1  WPA2  sygnal -78 dBm (cudza, tylko odczyt listy)\n");
}
static int cmd_audit_tool(const char*tool,const char*args){
    if(forbidden(args))return refuse_attack(tool);
    if(streq(args,"checklist")||streq(args,"check")){checklist();return 1;}
    if(starts(args,"password ")){password_audit(args+9);return 1;}
    if(streq(args,"analyze")||streq(args,"analiza")){
        iface_report(tool);analyze_capture();return 1;}
    /* scan / brak argumentow / help */
    iface_report(tool);
    kputs("Uzycie obronne: ");kputs(tool);
    kputs(" scan|analyze|checklist|password <wlasne-haslo>\n");
    return 1;
}

/* ---------- Midnight Commander ---------- */
static void mc_panels(void){
    static char left[12][32],right[12][32];
    int ln=0,rn=fs_jrk_list("/mnt/jrk",right,12);
    /* lewy panel: /bin przez rejestr programow (vfs list) */
    extern int vfs_list(const char*,char[][32],int);
    ln=vfs_list("/bin",left,12);
    kputs("Midnight Commander (ArmaniOS)  [F3 podglad F5 kopiuj "
          "F6 przenies F8 usun - komendy: mc cp|mv|rm|view]\n");
    kputs("+---------------- /bin ----------------+"
          "+-------------- /mnt/jrk --------------+\n");
    int rows=ln>rn?ln:rn; if(rows<3)rows=3;
    for(int i=0;i<rows;i++){
        char l[40],r[40];scpy(l,"| ",40);scpy(r,"| ",40);
        if(i<ln)scat(l,left[i],40);
        if(i<rn)scat(r,right[i],40);
        else if(i==0&&rn<=0)scat(r,"(JRK pusty/niezamontowany)",40);
        while(slen(l)<39)scat(l," ",40);
        while(slen(r)<39)scat(r," ",40);
        kputs(l);kputs(r);kputs("|\n");
    }
    kputs("+----------------------------------------+"
          "+----------------------------------------+\n");
}
int mc_gui_lines(char lines[][72],int max){
    int i=0; static char names[10][32]; int n=fs_jrk_list("/mnt/jrk",names,10);
    scpy(lines[i++],"Midnight Commander - dwa panele: /bin | /mnt/jrk",72);
    scpy(lines[i++],"Komendy: mc cp|mv|rm|view <plik> [cel]",72);
    if(n<=0)scpy(lines[i++],"/mnt/jrk: pusty lub niezamontowany",72);
    for(int j=0;j<n&&i<max;j++){
        scpy(lines[i],"/mnt/jrk/",72);scat(lines[i],names[j],72);i++;}
    return i;
}
static int cmd_mc(const char*args){
    if(!args[0]||streq(args,"gui")){mc_panels();
        if(streq(args,"gui"))desktop_open_app(11);return 1;}
    char op[16],rest[96]; split2(args,op,sizeof(op),rest,sizeof(rest));
    char src[64],dst[64]; split2(rest,src,sizeof(src),dst,sizeof(dst));
    static char buf[2048];
    if(streq(op,"view")||streq(op,"podglad")){
        int n=fs_jrk_read(src,buf,sizeof(buf));
        if(n<0){kputs("mc view: brak pliku ");kputs(src);kputs("\n");return 1;}
        kputs("--- ");kputs(src);kputs(" ---\n");kputs(buf);kputs("\n---\n");
        return 1;
    }
    if(streq(op,"cp")||streq(op,"kopiuj")||streq(op,"mv")||streq(op,"przenies")){
        int n=fs_jrk_read(src,buf,sizeof(buf));
        if(n<0||!dst[0]){kputs("mc: uzycie mc cp|mv /mnt/jrk/a.txt /mnt/jrk/b.txt\n");return 1;}
        if(fs_jrk_write(dst,buf)<0){kputs("mc: blad zapisu (JRK zamontowany?)\n");return 1;}
        kputs(streq(op,"cp")||streq(op,"kopiuj")?"mc: skopiowano ":"mc: przeniesiono ");
        kputs(src);kputs(" -> ");kputs(dst);kputs("\n");
        if(streq(op,"mv")||streq(op,"przenies")){
            char cmd[96];scpy(cmd,"rm ",96);scat(cmd,src,96);shell_execute(cmd);}
        return 1;
    }
    if(streq(op,"rm")||streq(op,"usun")){
        char cmd[96];scpy(cmd,"rm ",96);scat(cmd,src,96);return shell_execute(cmd);
    }
    kputs("mc: komendy mc [gui]|cp|mv|rm|view (operacje w JRK/RAM)\n");
    return 1;
}

/* ---------- menedzer archiwow (format JRKAR1, tekstowy) ---------- */
static char archive_last[64]="/mnt/jrk/archiwum.jrk";
int archive_gui_lines(char lines[][72],int max){
    int i=0; static char names[10][32]; int n=fs_jrk_list("/mnt/jrk",names,10);
    scpy(lines[i++],"Menedzer archiwow (format JRKAR1 w JRK/RAM)",72);
    scpy(lines[i],"Ostatnie archiwum: ",72);scat(lines[i],archive_last,72);i++;
    scpy(lines[i++],"Komendy: archiwum create|list|extract [plik]",72);
    for(int j=0;j<n&&i<max;j++){
        scpy(lines[i],"/mnt/jrk/",72);scat(lines[i],names[j],72);i++;}
    return i;
}
/* Prawdziwe archiwa: tar (ustar), tar.gz (inflate), zip
   (stored + deflate) - list/extract z JRK do /mnt/jrk. */
static int ends_with(const char *s, const char *suffix) {
    int n = slen(s), m = slen(suffix);
    return n >= m && streq(s + n - m, suffix);
}
static void archive_safe_name(const char *path, char *out, int max) {
    const char *base = path;
    for (const char *p = path; *p; p++) if (*p == '/') base = p + 1;
    scpy(out, base, max);
}
static int archive_tar(const unsigned char *data, int len, int extract) {
    int files = 0;
    for (int off = 0; off + 512 <= len; ) {
        if (!data[off]) break;
        char name[100];
        int n = 0;
        while (n < 99 && data[off + n]) { name[n] = (char)data[off + n]; n++; }
        name[n] = 0;
        long size = 0;
        for (int i = 124; i < 136 && data[off + i] >= '0' &&
             data[off + i] <= '7'; i++)
            size = size * 8 + (data[off + i] - '0');
        char type = (char)data[off + 156];
        if (off + 512 + size > len) return -1;
        if (type == '0' || type == 0) {
            kputs("  "); kputs(name); kputs(" (");
            putnum((int)size); kputs(" B)\n");
            if (extract && size > 0) {
                char safe[48], dst[80];
                archive_safe_name(name, safe, sizeof(safe));
                scpy(dst, "/mnt/jrk/", 80); scat(dst, safe, 80);
                if (fs_jrk_write_bin(dst, data + off + 512,
                                     (int)size) >= 0) files++;
            } else files++;
        }
        off += 512 + (int)((size + 511) / 512) * 512;
    }
    return files;
}
static int archive_zip(const unsigned char *data, int len, int extract) {
    static unsigned char plain[65536];
    int files = 0, off = 0;
    while (off + 30 <= len && data[off] == 'P' && data[off + 1] == 'K' &&
           data[off + 2] == 3 && data[off + 3] == 4) {
        int method = data[off + 8] | (data[off + 9] << 8);
        int csize = data[off + 18] | (data[off + 19] << 8) |
                    (data[off + 20] << 16) |
                    (int)((unsigned)data[off + 21] << 24);
        int usize = data[off + 22] | (data[off + 23] << 8) |
                    (data[off + 24] << 16) |
                    (int)((unsigned)data[off + 25] << 24);
        int nlen = data[off + 26] | (data[off + 27] << 8);
        int elen = data[off + 28] | (data[off + 29] << 8);
        if (off + 30 + nlen + elen + csize > len) return -1;
        char name[100]; int n = nlen < 99 ? nlen : 99;
        for (int i = 0; i < n; i++) name[i] = (char)data[off + 30 + i];
        name[n] = 0;
        const unsigned char *body = data + off + 30 + nlen + elen;
        kputs("  "); kputs(name); kputs(" (");
        putnum(usize); kputs(" B, metoda "); putnum(method);
        kputs(")\n");
        if (extract && usize > 0 && name[n - 1] != '/') {
            int pn = -1;
            if (method == 0 && usize <= (int)sizeof(plain)) {
                for (int i = 0; i < usize; i++) plain[i] = body[i];
                pn = usize;
            } else if (method == 8) {
                pn = lib_inflate(body, csize, plain, sizeof(plain));
            }
            if (pn == usize) {
                char safe[48], dst[80];
                archive_safe_name(name, safe, sizeof(safe));
                scpy(dst, "/mnt/jrk/", 80); scat(dst, safe, 80);
                if (fs_jrk_write_bin(dst, plain, pn) >= 0) files++;
            }
        } else if (usize > 0) files++;
        off += 30 + nlen + elen + csize;
    }
    return files;
}
static int archive_real(const char *path, int extract) {
    static unsigned char data[65536];
    static unsigned char plain[65536];
    int len = fs_jrk_read_bin(path, data, (int)sizeof(data));
    if (len < 4) return -2;
    if (data[0] == 0x1F && data[1] == 0x8B) {
        int pn = lib_gzip_decompress(data, len, plain, sizeof(plain));
        if (pn < 0) return -1;
        return archive_tar(plain, pn, extract);
    }
    if (data[0] == 'P' && data[1] == 'K')
        return archive_zip(data, len, extract);
    if (len >= 265 && data[257] == 'u' && data[258] == 's')
        return archive_tar(data, len, extract);
    if (ends_with(path, ".tar")) return archive_tar(data, len, extract);
    return -2;
}
static int cmd_archive(const char*args){
    char op[16],rest[80]; split2(args,op,sizeof(op),rest,sizeof(rest));
    if(streq(args,"gui")){desktop_open_app(12);
        static char lines[16][72];int n=archive_gui_lines(lines,16);
        for(int i=0;i<n;i++){kputs(lines[i]);kputs("\n");}return 1;}
    if(streq(op,"create")||streq(op,"utworz")){
        const char*path=rest[0]?rest:"/mnt/jrk/archiwum.jrk";
        static char names[16][32];int n=fs_jrk_list("/mnt/jrk",names,16);
        static char out[4096];scpy(out,"JRKAR1\n",sizeof(out));
        int files=0;
        for(int i=0;i<n;i++){
            char p[64];scpy(p,"/mnt/jrk/",64);scat(p,names[i],64);
            if(streq(p,path))continue;
            static char buf[1024];
            int m=fs_jrk_read(p,buf,sizeof(buf));if(m<0)continue;
            scat(out,"FILE ",sizeof(out));scat(out,names[i],sizeof(out));
            scat(out,"\n",sizeof(out));scat(out,buf,sizeof(out));
            scat(out,"\nENDFILE\n",sizeof(out));files++;
        }
        scat(out,"END\n",sizeof(out));
        if(fs_jrk_write(path,out)<0){
            kputs("archiwum: blad zapisu (JRK zamontowany? sudo mkfs.jrk + mount)\n");return 1;}
        scpy(archive_last,path,sizeof(archive_last));
        kputs("archiwum: utworzono ");kputs(path);kputs(" (plikow: ");
        putnum(files);kputs(", format JRKAR1)\n");return 1;
    }
    if(streq(op,"list")||streq(op,"lista")){
        const char*path=rest[0]?rest:archive_last;
        int rf=archive_real(path,0);
        if(rf>=0){kputs("archiwum ");kputs(path);kputs(": plikow ");
            putnum(rf);kputs(" (tar/tar.gz/zip)\n");return 1;}
        if(rf==-1){kputs("archiwum: uszkodzony tar.gz/zip\n");return 1;}
        static char buf[4096];
        if(fs_jrk_read(path,buf,sizeof(buf))<0){
            kputs("archiwum: brak ");kputs(path);kputs("\n");return 1;}
        kputs("archiwum ");kputs(path);kputs(":\n");
        for(char*p=buf;*p;p++)if(starts(p,"FILE ")){
            p+=5;while(*p&&*p!='\n'){char c[2]={*p++,0};kputs(c);}kputs("\n");}
        return 1;
    }
    if(streq(op,"extract")||streq(op,"rozpakuj")){
        const char*path=rest[0]?rest:archive_last;
        int rf=archive_real(path,1);
        if(rf>=0){kputs("archiwum: rozpakowano plikow: ");putnum(rf);
            kputs(" do /mnt/jrk (tar/tar.gz/zip)\n");return 1;}
        if(rf==-1){kputs("archiwum: uszkodzony tar.gz/zip\n");return 1;}
        static char buf[4096];
        if(fs_jrk_read(path,buf,sizeof(buf))<0){
            kputs("archiwum: brak ");kputs(path);kputs("\n");return 1;}
        int files=0;char*p=buf;
        while(*p){
            if(starts(p,"FILE ")){
                p+=5;char name[32];int i=0;
                while(*p&&*p!='\n'&&i<31)name[i++]=*p++;name[i]=0;
                if(*p=='\n')p++;
                static char content[1024];int c=0;
                while(*p&&!starts(p,"\nENDFILE")&&c<1023)content[c++]=*p++;
                content[c]=0;
                char dst[64];scpy(dst,"/mnt/jrk/",64);scat(dst,name,64);
                if(fs_jrk_write(dst,content)>=0)files++;
            }else p++;
        }
        kputs("archiwum: rozpakowano plikow: ");putnum(files);
        kputs(" do /mnt/jrk\n");return 1;
    }
    kputs("archiwum: create|list|extract|gui [plik.jrk|.tar|.tar.gz|.zip] (JRK/RAM)\n");
    return 1;
}

int tools_handle(const char*line){
    const char*a;
    if((a=arg_after(line,"aircrack-ng"))&&(line[11]==0||line[11]==' '))
        return cmd_audit_tool("aircrack-ng",a);
    if((a=arg_after(line,"ettercap"))&&(line[8]==0||line[8]==' '))
        return cmd_audit_tool("ettercap",a);
    if((a=arg_after(line,"wifite"))&&(line[6]==0||line[6]==' '))
        return cmd_audit_tool("wifite",a);
    if(streq(line,"mc"))return cmd_mc("");
    if(starts(line,"mc "))return cmd_mc(line+3);
    if(streq(line,"archiwum"))return cmd_archive("");
    if(starts(line,"archiwum "))return cmd_archive(line+9);
    if(streq(line,"tar"))return cmd_archive("");
    if(starts(line,"tar "))return cmd_archive(line+4);
    if(streq(line,"zip"))return cmd_archive("");
    if(starts(line,"zip "))return cmd_archive(line+4);
    if(streq(line,"unzip"))return cmd_archive("");
    if(starts(line,"unzip "))return cmd_archive(line+6);
    return 0;
}
