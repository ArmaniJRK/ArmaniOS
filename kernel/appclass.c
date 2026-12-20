/* Klasyfikacja kernel/userspace + runtime aplikacji (6.8),
   pelna funkcjonalnosc i zaleznosci programow (7.0). */
#include "appclass.h"
#include "app_engine.h"
#include "fs.h"
#include "security.h"
#include "usermode.h"
#include "getit.h"
#include "help.h"
#include "libs.h"
#include "programs.h"
#include "users.h"
#ifdef ARCH_X86_64
#include "app_runtime.h"
#endif
#define CLS_KERNEL 0
#define CLS_USER 1
#define CLS_HYBRID 2
static int slen_(const char*s){int n=0;while(s&&s[n])n++;return n;}
static int streq_(const char*a,const char*b){int i=0;while(a[i]&&a[i]==b[i])i++;return a[i]==b[i];}
static int starts_(const char*s,const char*p){while(*p)if(*s++!=*p++)return 0;return 1;}
static void scpy_(char*d,const char*s,int max){int i=0;if(max<=0)return;while(s&&s[i]&&i<max-1){d[i]=s[i];i++;}d[i]=0;}
static void scat_(char*d,const char*s,int max){scpy_(d+slen_(d),s,max-slen_(d));}
static int contains_ci(const char*h,const char*n){
    if(!h||!n)return 0;
    for(int i=0;h[i];i++){int ok=1;for(int j=0;n[j];j++){int a=h[i+j],b=n[j];if(a>='A'&&a<='Z')a+=32;if(b>='A'&&b<='Z')b+=32;if(a!=b){ok=0;break;}}if(ok)return 1;}
    return 0;
}
static void put_int(int v){char t[16];int n=0;if(v<0){kputs("-");v=-v;}if(!v){kputs("0");return;}while(v){t[n++]=(char)('0'+v%10);v/=10;}while(n){char c[2]={t[--n],0};kputs(c);}}
const char *appclass_class_name(int cls){
    return cls==CLS_KERNEL?"kernel":cls==CLS_USER?"userspace":"hybryda";
}
struct app_entry{const char*name;int cls;const char*reason;};
static const struct app_entry registry[]={
 {"hood",0,"bootloader i mapa pamieci"},
 {"devmgr",0,"sterowniki i sprzet"},{"urzadzenia",0,"sterowniki i sprzet"},
 {"security",0,"polityka bezpieczenstwa"},{"selinux",0,"MAC i konteksty"},
 {"sestatus",0,"SELinux"},{"getenforce",0,"SELinux"},{"setenforce",0,"SELinux"},
 {"users",0,"konta i uprawnienia"},{"su",0,"konto root"},{"sudo",0,"uprawnienia"},
 {"passwd",0,"hasla"},{"useradd",0,"konta"},{"userdel",0,"konta"},
 {"fs",0,"systemy plikow"},{"mkfs.jrk",0,"format JRK"},{"fsck.jrk",0,"JRK"},
 {"mount",0,"montowanie FS"},{"umount",0,"montowanie FS"},{"blkid",0,"sektory dysku"},
 {"ip",0,"stack TCP/IP"},{"firewall",0,"filtrowanie pakietow"},{"iptables",0,"filtrowanie pakietow"},
 {"dhclient",0,"DHCP w stacku"},{"tor",2,"daemon usluga, klient userspace"},
 {"sshd",0,"usluga uprzywilejowana"},{"crypto",0,"klucze i szyfrowanie JRK"},
 {"persist",0,"trwalosc systemowa"},{"amd-info",0,"detekcja sprzetu"},
 {"amd-gpu",0,"detekcja GPU"},{"hardware",0,"sprzet"},{"lshw",0,"sprzet"},
 {"installer",2,"kreator userspace, zapis dysku uprzywilejowany"},
 {"instalator",2,"kreator userspace, zapis dysku uprzywilejowany"},
 {"rufus",2,"GUI userspace, zapis nosnika uprzywilejowany"},
 {"disks",2,"plan userspace, apply MBR uprzywilejowany"},
 {"dyski",2,"plan userspace, apply MBR uprzywilejowany"},
 {"gparted",2,"plan userspace, apply uprzywilejowany"},
 {"testdisk",2,"analiza userspace, odczyt sektorow usluga"},
 {"getit",2,"katalog userspace, instalacja usluga uprzywilejowana"},
 {"apt",2,"katalog userspace, instalacja usluga uprzywilejowana"},
 {"dpkg",2,"pakiety .deb, instalacja uprzywilejowana"},
 {"pip",1,"moduly Pythona userspace"},{"python-pip",1,"moduly Pythona userspace"},
 {"desktop",2,"compositor kernel, aplikacje userspace"},
 {"gui",2,"compositor kernel, aplikacje userspace"},
 {"taskbar",2,"compositor kernel, stan aplikacji userspace"},
 {"taskmgr",2,"widok userspace, kill uprzywilejowany"},
 {"menedzer-zadan",2,"widok userspace, kill uprzywilejowany"},
 {"agents",2,"GUI/logika userspace, zarzadzanie tylko root"},
 {"agentos",2,"zarzadzanie agentami hybryda, tryb tylko root"},
 {"agentctl",2,"alias agentos, tryb tylko root"},
 {"platform",1,"rejestr platform userspace"},
 {"platforms",1,"alias platform userspace"},
 {"agent",2,"agent userspace, uprawnienia kernela"},
 {"sound",2,"mikser userspace, AC97/HDA kernel"},
 {"alsamixer",2,"mikser userspace, sterownik kernel"},
 {"mikser",2,"mikser userspace, sterownik kernel"},
 {"brave",2,"GUI shell kernel, silnik HTML/CSS/JS ring 3"},
 {"przegladarka",2,"GUI shell kernel, silnik ring 3"},
 {"browser",1,"silnik HTML/CSS/JS ring 3"},{"silnik",1,"silnik HTML/CSS/JS ring 3"},
 {"snake",1,"gra userspace"},{"szachy",1,"gra i silnik userspace"},
 {"chess",1,"gra i silnik userspace"},{"python",1,"interpreter userspace"},
 {"python3",1,"interpreter userspace"},{"py",1,"interpreter userspace"},
 {"cython",1,"translator C->Python userspace"},{"c2py",1,"translator userspace"},
 {"atom",1,"edytor userspace"},{"nano",1,"edytor userspace"},{"msedit",1,"edytor userspace"},
 {"gimp",1,"grafika userspace"},{"vlc",1,"multimedia userspace"},
 {"gom",1,"audio userspace"},{"gom-audio",1,"audio userspace"},
 {"codecs",1,"kodeki userspace"},{"kodeki",1,"kodeki userspace"},
 {"pliki",1,"menedzer plikow userspace"},{"files",1,"menedzer plikow userspace"},
 {"mc",1,"menedzer plikow userspace"},{"archiwum",1,"archiwa userspace"},
 {"tar",1,"archiwa userspace"},{"zip",1,"archiwa userspace"},{"unzip",1,"archiwa userspace"},{"gemini",1,"klient AI userspace"},
 {"grok",1,"klient AI userspace"},{"claude",1,"klient AI userspace"},
 {"chatgpt",1,"klient AI userspace"},{"protonmail",1,"klient poczty userspace"},
 {"proton",1,"klient poczty userspace"},{"remmina",1,"klient zdalny userspace"},
 {"putty",1,"klient SSH userspace"},{"programy",1,"sklep userspace"},
 {"sklep",1,"sklep userspace"},{"store",1,"sklep userspace"},
 {"clock",1,"zegar userspace"},{"zegar",1,"zegar userspace"},
 {"ustawienia",2,"UI userspace, zmiany systemowe sudo"},
 {"settings",2,"UI userspace, zmiany systemowe sudo"},
 {"curl",1,"klient HTTP userspace"},{"wget",1,"klient HTTP userspace"},
 {"ssh",1,"klient SSH userspace"},{"vt",1,"analiza probek userspace"},
 {"virustotal-cli",1,"analiza probek userspace"},
 {"hashcat",1,"audyt wlasnych hasel userspace"},
 {"john",1,"audyt wlasnych hasel userspace"},
 {"aircrack-ng",1,"audyt wlasnej sieci userspace"},
 {"ettercap",1,"audyt wlasnej sieci userspace"},
 {"wifite",1,"audyt wlasnej sieci userspace"},
 {"wine",1,"warstwa zgodnosci userspace"},{"win32",1,"loader userspace"},
 {"dos",1,"emulator userspace"},{"busybox",1,"applety userspace"},
 {"help",1,"pomoc userspace"},{"man",1,"manual userspace"},
 {"armash",1,"shell userspace"},{"terminal",1,"terminal userspace"},
 {"rustc",1,"kompilator Rust userspace"},{"cargo",1,"Rust userspace"},
 {"kotlin",1,"runtime Kotlin userspace"},{"kotlinc",1,"kompilator Kotlin userspace"},
 {"ruby",1,"interpreter Ruby userspace"},{"javascript",1,"JS userspace"},
 {"js",1,"JS userspace"},{"node",1,"Node.js userspace"},
 {"nodejs",1,"Node.js userspace"},{"java",1,"JVM userspace"},
 {"javac",1,"kompilator Java userspace"},{"html",1,"HTML/Brave userspace"},
 {"appclass",1,"klasyfikacja i runtime aplikacji userspace"},
 {"klasyfikacja",1,"klasyfikacja aplikacji userspace"},
 {"languages",1,"jezyki programowania userspace"},
 {"jezyki",1,"jezyki programowania userspace"},
 {"crosslib",1,"biblioteki cross-jezykowe userspace"},
 {"gcloud",1,"Google Cloud CLI userspace"},
 {"git",1,"git userspace"},
 {"repo",1,"git-repo userspace"},
 {"git-repo",1,"git-repo userspace"},
 {"gsutil",1,"Google Cloud Storage CLI userspace"},
 {"bq",1,"BigQuery CLI userspace"},
 {"xlib",1,"biblioteki cross-jezykowe userspace"},
 {"info",1,"informacje o systemie userspace"},
 {"echo",1,"shell userspace"},
 {"ls",1,"lista plikow userspace"},
 {"cd",1,"shell userspace"},
 {"pwd",1,"shell userspace"},
 {"tree",1,"drzewo plikow userspace"},
 {"cat",1,"odczyt plikow userspace"},
 {"which",1,"PATH userspace"},
 {"whoami",1,"konto userspace"},
 {"id",1,"konto i kontekst userspace"},
 {"export",1,"shell userspace"},
 {"trwalosc",0,"trwalosc systemowa"},
 {"chmod",2,"UI userspace, metadane FS usluga"},
 {"lscpu",0,"detekcja CPU"},
 {"lspci",0,"detekcja PCI"},
 {"lsusb",0,"enumeracja USB"},
 {"lsmod",0,"sterowniki kernela"},
 {"dmesg",0,"log kernela"},
 {"date",1,"data userspace, RTC kernel"},
 {"uptime",1,"czas pracy userspace"},
 {"vm",1,"detekcja VM userspace"},
 {"sandbox",1,"detekcja sandbox userspace"},
 {"agentlib",2,"biblioteki agentow, bramka uprawnien"},
 {"update",2,"aktualizacja usluga uprzywilejowana"},
 {"chcon",0,"etykiety SELinux"},
 {"restorecon",0,"etykiety SELinux"},
 {"getsebool",0,"booleany SELinux"},
 {"setsebool",0,"booleany SELinux"},
 {"semanage",0,"polityka SELinux"},
 {"ausearch",0,"audyt AVC SELinux"},
 {"matchpathcon",0,"konteksty SELinux"},
 {"amd64",0,"detekcja AMD64"},
 {"wallpaper",2,"tapeta compositor, wybor userspace"},
 {"tapeta",2,"tapeta compositor, wybor userspace"},
 {"monitor",1,"monitor zasobow userspace"},
 {"top",1,"monitor procesow userspace"},
 {"ifconfig",2,"konfiguracja sieci usluga kernela"},
 {"iwconfig",2,"Wi-Fi usluga kernela"},
 {"usb",0,"host USB kernela"},
 {"wifi",2,"Wi-Fi parser userspace, radio kernel"},
 {"nmap",1,"skan wlasnej sieci userspace"},
 {"net",2,"UI sieci, stack kernela"},
 {"nmcli",2,"UI sieci, stack kernela"},
 {"ping",1,"klient ICMP userspace"},
 {"ping6",1,"klient ICMPv6 userspace"},
 {"ipv6",1,"informacje IPv6 userspace"},
 {"nslookup",1,"klient DNS userspace"},
 {"host",1,"klient DNS userspace"},
 {"dig",1,"klient DNS userspace"},
 {"tls",1,"klient TLS userspace"},
 {"cacerts",1,"magazyn CA userspace"},
 {"ca-store",1,"magazyn CA userspace"},
 {"tornet",1,"klient Tor userspace"},
 {"tordaemon",2,"daemon Tor usluga, klient userspace"},
 {"udhcpc",0,"DHCP w stacku"},
 {"netstat",1,"gniazda userspace"},
 {"ss",1,"gniazda userspace"},
 {"ntp",2,"synchronizacja czasu usluga"},
 {"logo",1,"logo userspace"},
 {"menu",2,"menu compositor, aplikacje userspace"},
 {"start",2,"menu compositor, aplikacje userspace"},
 {"timezone",2,"strefa czasowa, zmiana sudo"},
 {"timedatectl",2,"czas systemowy, zmiana sudo"},
 {"language",2,"jezyk UI, zmiana systemowa sudo"},
 {"jezyk",2,"jezyk UI, zmiana systemowa sudo"},
 {"keyboard",2,"uklad klawiatury, zmiana sudo"},
 {"klawiatura",2,"uklad klawiatury, zmiana sudo"},
 {"zapisz",1,"zapis plikow JRK userspace"},
 {"touch",1,"pliki userspace"},
 {"mkdir",1,"pliki userspace"},
 {"rm",1,"pliki userspace"},
 {"ps",1,"lista zadan userspace"},
 {"kill",2,"widok userspace, kill uprzywilejowany"},
 {"window",2,"okna compositor, aplikacje userspace"},
 {"ssh-keygen",1,"klucze SSH userspace"},
 {"ssh-copy-id",1,"klucze SSH userspace"},
 {"bluetoothctl",2,"UI Bluetooth, radio kernel"},
 {"iw",2,"UI Wi-Fi, radio kernel"},
 {"input",0,"wejscie PS/2 kernela"},
 {"grep",1,"tekst userspace"},
 {"wc",1,"tekst userspace"},
 {"head",1,"tekst userspace"},
 {"tail",1,"tekst userspace"},
 {"alias",1,"shell userspace"},
 {"unalias",1,"shell userspace"},
 {"history",1,"shell userspace"},
 {"env",1,"srodowisko userspace"},
 {"printenv",1,"srodowisko userspace"},
 {"source",1,"shell userspace"},
 {"exit",1,"shell userspace"},
 {"zainstaluj",2,"instalator hybryda"},
 {"diskdirector",2,"plan userspace, apply MBR uprzywilejowany"},
 {"acronis",2,"plan userspace, apply MBR uprzywilejowany"},
 {"exeinfo",1,"analiza PE userspace"},
 {"przyklad-exe",1,"przyklad instalatora userspace"},
 {"dosbox-stub",1,"emulator DOS userspace"},
 {"przyklad-win32",1,"przyklad Win32 userspace"},
 {"usb-modeswitch",2,"UI userspace, USB kernel"},
 {"usbmodeswitch",2,"UI userspace, USB kernel"},
 {"macchanger",2,"UI userspace, MAC usluga kernela"},
 {"adb",2,"klient userspace, USB kernel"},
 {"aplay",2,"odtwarzanie userspace, AC97 kernel"},
 {"speaker-test",2,"test userspace, AC97 kernel"},
 {"startup-sound",2,"dzwiek startowy usluga kernela"},
 {"shutdown-sound",2,"sowa zamykania usluga kernela"},
 {"sprzet",0,"sprzet"},
 {"dzwiek",2,"mikser userspace, sterownik kernel"},
 {"libs",1,"rejestr bibliotek userspace"},
 {"sha256sum",1,"hash userspace"},
 {"md5sum",1,"hash userspace"},
 {"usermode",2,"loader ELF usluga kernela, proces ring 3"},
 {"elf",2,"loader ELF usluga kernela, proces ring 3"},
 {"uname",1,"informacje kernela userspace"},
 {"Muse",1,"klient AI userspace"},
 {"pendrive",2,"UI userspace, zapis nosnika uprzywilejowany"},
 {"gomaudio",1,"audio userspace"},
 {"armanirufus",2,"GUI userspace, zapis nosnika uprzywilejowany"},
 {"kod",1,"edycja kodu userspace"},
 {"code",1,"edycja kodu userspace"},
 {"halt",0,"zamykanie systemu"},
 {"shutdown",0,"zamykanie systemu"},
 {"reboot",0,"restart systemu"},
 {"hello",1,"pakiet getit userspace"},
 {"calc",1,"pakiet getit userspace"},
 {"czas",1,"pakiet getit userspace"},
 {"notatka",1,"pakiet getit userspace"},
 {"los",1,"pakiet getit userspace"},
 {"kali-themes",1,"pakiet Kali userspace"},
 {"kali-wallpapers",1,"pakiet Kali userspace"},
 {"kali-menu",1,"pakiet Kali userspace"},
 {"amd-microcode",0,"mikrokod CPU usluga kernela"},
 {"amdgpu-firmware",0,"firmware GPU usluga kernela"},
 {"amd-tools",1,"narzedzia AMD userspace"},
 {"hello-win",1,"payload .exe userspace"},
};
#define NREG (int)(sizeof(registry)/sizeof(registry[0]))
struct installed_entry{char source[16];char name[40];int cls;char reason[80];int used;};
static struct installed_entry installed[32];
int appclass_lookup(const char *name,const char **reason){
    for(int i=0;i<NREG;i++)if(streq_(registry[i].name,name)){
        if(reason)*reason=registry[i].reason;return registry[i].cls;
    }
    for(int i=0;i<32;i++)if(installed[i].used&&streq_(installed[i].name,name)){
        if(reason)*reason=installed[i].reason;return installed[i].cls;
    }
    if(reason)*reason="nieznana aplikacja: domyslnie userspace, bez kernela";
    return CLS_USER;
}
static int classify_install(const char*source,const char*name,
                            const char*desc,const char*payload,
                            const char**reason){
    const char *known_reason=0;
    /* Znana aplikacja zachowuje klase z rejestru. */
    for(int i=0;i<NREG;i++)if(streq_(registry[i].name,name)){
        if(reason)*reason=registry[i].reason;return registry[i].cls;
    }
    (void)known_reason;
    if(contains_ci(name,"microcode")||contains_ci(name,"firmware")||
       contains_ci(name,"driver")||contains_ci(name,"sterownik")||
       contains_ci(desc,"mikrokod")||contains_ci(desc,"firmware")||
       contains_ci(desc,"sterownik")||contains_ci(payload,".ko")||
       contains_ci(payload,".inf")||contains_ci(name,"kernel")){
        if(reason)*reason="sterownik/firmware/kernel: tylko usluga kernela, sudo i audyt";
        return CLS_KERNEL;
    }
    if(contains_ci(name,"daemon")||contains_ci(name,"service")||
       contains_ci(desc,"daemon")||contains_ci(desc,"usluga systemowa")){
        if(reason)*reason="usluga hybrydowa: logika userspace, operacje uprzywilejowane przez bramke";
        return CLS_HYBRID;
    }
    if(streq_(source,"pip")){
        if(reason)*reason="modul pip: userspace, bez kodu kernela";
        return CLS_USER;
    }
    if(streq_(source,"exe")){
        if(reason)*reason="program .exe/payload: userspace, warstwa zgodnosci";
        return CLS_USER;
    }
    if(streq_(source,"deb")){
        if(reason)*reason="pakiet .deb: aplikacja userspace, instalacja uprzywilejowana";
        return CLS_USER;
    }
    if(reason)*reason="pakiet aplikacji: userspace (domyslnie, newest-wins)";
    return CLS_USER;
}
int appclass_install_event(const char *source,const char *name,
                           const char *desc,const char *payload){
    if(!source)source="install"; if(!name)name="?";
    if(!desc)desc=""; if(!payload)payload="";
    const char *reason="";
    int cls=classify_install(source,name,desc,payload,&reason);
    int slot=-1;
    for(int i=0;i<32;i++)if(installed[i].used&&streq_(installed[i].name,name)&&streq_(installed[i].source,source))slot=i;
    if(slot<0)for(int i=0;i<32;i++)if(!installed[i].used){slot=i;break;}
    if(slot>=0){
        scpy_(installed[slot].source,source,16);
        scpy_(installed[slot].name,name,40);
        installed[slot].cls=cls;
        scpy_(installed[slot].reason,reason,80);
        installed[slot].used=1;
    }
    kputs("Klasyfikacja instalacji: ");kputs(name);
    kputs(" -> ");kputs(appclass_class_name(cls));
    kputs(" (");kputs(source);kputs(") - ");kputs(reason);kputs("\n");
    if(cls==CLS_KERNEL)
        kputs("UWAGA: klasa kernel nie jest aplikacja userspace; "
              "wymaga sudo, audytu i nie laduje sie jako proces ring 3.\n");
    /* Manifest JRK: dopisz, jesli zamontowany. */
    static char manifest[4096];
    int n=fs_jrk_read("/mnt/jrk/appclass.txt",manifest,sizeof(manifest));
    if(n<0){manifest[0]=0;n=0;}
    char line[224];line[0]=0;
    scat_(line,source,sizeof(line));scat_(line," ",sizeof(line));
    scat_(line,name,sizeof(line));scat_(line," ",sizeof(line));
    scat_(line,appclass_class_name(cls),sizeof(line));
    scat_(line," ",sizeof(line));scat_(line,reason,sizeof(line));
    scat_(line,"\n",sizeof(line));
    if(!contains_ci(manifest,line)){
        scat_(manifest,line,sizeof(manifest));
        if(fs_jrk_write("/mnt/jrk/appclass.txt",manifest)>=0)
            kputs("Manifest klasyfikacji: /mnt/jrk/appclass.txt\n");
    }
    security_event(cls==CLS_KERNEL?
        "appclass install: klasa kernel (sudo/audyt)":
        "appclass install: sklasyfikowano userspace/hybryda");
    return cls;
}
static int run_userspace(const char*app,const char*args){
    const char*reason="";int cls=appclass_lookup(app,&reason);
    if(cls==CLS_KERNEL){
        kputs("appclass: ");kputs(app);
        kputs(" to klasa kernel (");kputs(reason);
        kputs(") - nie uruchamiam w userspace ani jako aplikacje.\n");
        security_event("appclass run: odmowa klasy kernel");
        return 1;
    }
#ifdef ARCH_X86_64
    if(usermode_ring3_ready()){
        static char input[4096];static char output[4096];
        input[0]=0;scat_(input,"APP1 ",sizeof(input));
        scat_(input,app,sizeof(input));scat_(input,"\n",sizeof(input));
        scat_(input,args?args:"",sizeof(input));
        int out_len=0;
        int rc=usermode_run_elf_io(app_runtime_elf,
            (int)app_runtime_elf_len,app,input,slen_(input),
            output,sizeof(output),&out_len);
        if(rc==0&&out_len>0){
            output[out_len< (int)sizeof(output)?out_len:(int)sizeof(output)-1]=0;
            kputs(output);
            kputs("appclass: wykonano w userspace ring 3 (");
            kputs(appclass_class_name(cls));kputs(")\n");
            security_event("appclass run: aplikacja userspace ring 3");
            return 1;
        }
        kputs("appclass: runtime ring 3 blad, fallback silnika kernela\n");
    }
#endif
    static char output[4096];
    int len=app_engine_run(app,args,output,sizeof(output));
    if(len>0)kputs(output);
    kputs("appclass: wykonano fallbackiem kernela ARM/ARM64 (");
    kputs(appclass_class_name(cls));kputs(")\n");
    return 1;
}
static void list_class(int wanted){
    int counts[3]={0,0,0};
    for(int i=0;i<NREG;i++)counts[registry[i].cls]++;
    kputs("Klasyfikacja aplikacji ArmaniOS (ROBIN 7.0): kernel=");
    put_int(counts[0]);kputs(" userspace=");put_int(counts[1]);
    kputs(" hybryda=");put_int(counts[2]);kputs("\n");
    kputs("Zasada: aplikacje/gry/edytory/multimedia/klienci/runtime "
          "jezykow = userspace; sprzet/sterowniki/FS/stack/bezpieczenstwo "
          "= kernel; GUI z operacjami uprzywilejowanymi = hybryda.\n");
    for(int i=0;i<NREG;i++){
        if(wanted>=0&&registry[i].cls!=wanted)continue;
        kputs("  ");kputs(registry[i].name);kputs(" -> ");
        kputs(appclass_class_name(registry[i].cls));
        kputs(" - ");kputs(registry[i].reason);kputs("\n");
    }
    int any=0;
    for(int i=0;i<32;i++)if(installed[i].used){
        if(!any){kputs("Zainstalowane w tej sesji (klasyfikacja instalacji):\n");any=1;}
        kputs("  ");kputs(installed[i].source);kputs(" ");
        kputs(installed[i].name);kputs(" -> ");
        kputs(appclass_class_name(installed[i].cls));
        kputs(" - ");kputs(installed[i].reason);kputs("\n");
    }
}
/* ---------- pelna funkcjonalnosc sklasyfikowanych programow (7.0) ----------
   Kazdy program z /bin (249) i komendy pakietow getit maja wpis
   klasyfikacji, zaleznosci (biblioteki systemowe + pakiety
   getit/pip wymagane do pelnej funkcjonalnosci) oraz audyt:
   appclass deps <app>     - wymagane biblioteki i pakiety
   appclass full [app]     - audyt: /bin, -help/man, biblioteki,
                             pakiety, klasa i runtime
   appclass ensure <app|all> [online]
                           - dociaga brakujace pakiety getit/pip
                             (online: najpierw getit update, czyli
                             pobranie indeksow APT przez HTTP/HTTPS)
   appclass verify         - audyt calosci + selftest runtime
   Biblioteki sa wbudowane w kernel (rejestr libs), pakiety
   getit/pip aktywuja sie w RAM/JRK; zawartosci .deb ze zdalnego
   repo system nadal nie pobiera (skompresowane, obca arch.). */
static int name_in(const char *name, const char *list) {
    /* list: nazwy rozdzielone spacja */
    int nl = slen_(name);
    for (int i = 0; list[i]; i++) {
        if (i && list[i - 1] != ' ') continue;
        int j = 0;
        while (j < nl && list[i + j] == name[j]) j++;
        if (j == nl && (list[i + j] == ' ' || !list[i + j])) return 1;
    }
    return 0;
}
static const char *deps_libs(const char *name) {
    if (name_in(name, "brave przegladarka browser silnik html"))
        return "libc libgui libbrowser libnet libssl libjson libxml";
    if (name_in(name, "vlc gom gom-audio gomaudio codecs kodeki"))
        return "libc libgui libaudio libavcodec libavformat libpng libjpeg";
    if (name_in(name, "gimp"))
        return "libc libm libgui libpng libjpeg libavcodec";
    if (name_in(name, "python python3 py pip python-pip cython c2py"))
        return "libc libm libcrypto libjson libxml libsqlite libnet libssl liblanguages";
    if (name_in(name, "crosslib xlib"))
        return "libc libcross libcrypto libz libjson libxml libsqlite libsecurity";
    if (name_in(name, "gcloud gsutil bq"))
        return "libc libgcloud libnet libssl libjson libcrypto";
    if (name_in(name, "repo git-repo"))
        return "libc libgitrepo libnet libssl libxml libcrypto";
    if (streq_(name, "git"))
        return "libc libgit libcrypto libz";
    if (name_in(name, "rustc cargo kotlin kotlinc ruby javascript js node nodejs java javac languages jezyki"))
        return "libc liblanguages libbrowser libcross";
    if (name_in(name, "gemini grok Muse claude chatgpt protonmail proton remmina putty ssh ssh-keygen ssh-copy-id curl wget tls tornet nmap ping ping6 nslookup host dig netstat ss"))
        return "libc libnet libssl libcrypto libjson";
    if (name_in(name, "tor tordaemon"))
        return "libc libnet libssl libtor libcrypto";
    if (name_in(name, "selinux sestatus getenforce setenforce chcon restorecon getsebool setsebool semanage ausearch matchpathcon security"))
        return "libc libselinux libcrypto";
    if (name_in(name, "amd-info amd-gpu amd64 amd-tools amd-microcode amdgpu-firmware"))
        return "libc libamd libamd-cpu libamdgpu libhip";
    if (name_in(name, "usb lsusb usb-modeswitch usbmodeswitch adb pendrive"))
        return "libc libusb";
    if (name_in(name, "sound alsamixer mikser dzwiek aplay speaker-test startup-sound shutdown-sound"))
        return "libc libaudio libgui";
    if (name_in(name, "snake szachy chess"))
        return "libc libm libgui";
    if (name_in(name, "atom nano msedit kod code terminal armash"))
        return "libc libgui liblanguages";
    if (name_in(name, "agentos agentctl"))
        return "libc libagentos libagent libcrypto libjson libnet libssl libgui";
    if (name_in(name, "agents agent agentlib"))
        return "libc libagent libagentos libcrypto libjson libnet libssl";
    if (name_in(name, "vt virustotal-cli hashcat john crypto sha256sum md5sum"))
        return "libc libcrypto libz";
    if (name_in(name, "archiwum tar"))
        return "libc libz libcrypto";
    if (name_in(name, "desktop gui taskbar menu start logo wallpaper tapeta window monitor top taskmgr menedzer-zadan programy sklep store ustawienia settings clock zegar"))
        return "libc libgui libappclass";
    if (name_in(name, "appclass klasyfikacja"))
        return "libc libappclass libgui";
    if (name_in(name, "libs"))
        return "libc libcrypto libz libjson libxml libsqlite libcross libsecurity";
    if (name_in(name, "sshd zapisz ssh-copy-id"))
        return "libc libcrypto libnet libssl";
    if (name_in(name, "getit apt dpkg programy sklep store"))
        return "libc libz libcrypto libjson libappclass libgui";
    if (name_in(name, "installer instalator zainstaluj rufus armanirufus disks dyski diskdirector acronis gparted testdisk pendrive pliki files mc"))
        return "libc libgui libusb libz libappclass";
    if (name_in(name, "ip firewall iptables dhclient udhcpc ifconfig iwconfig net nmcli wifi iw bluetoothctl macchanger usb-modeswitch usbmodeswitch aircrack-ng ettercap wifite"))
        return "libc libnet libssl libcrypto";
    if (name_in(name, "cacerts ca-store"))
        return "libc libssl libcrypto libnet";
    if (name_in(name, "wine win32 dos dosbox-stub exeinfo przyklad-exe przyklad-win32 hello-win"))
        return "libc libz libgui";
    if (name_in(name, "hood devmgr urzadzenia hardware sprzet lshw lscpu lspci lsmod dmesg input vm sandbox usermode elf"))
        return "libc libappclass";
    if (name_in(name, "fs mkfs.jrk fsck.jrk mount umount blkid chmod"))
        return "libc libcrypto libz";
    if (name_in(name, "su sudo passwd useradd userdel users persist trwalosc halt shutdown reboot kill ps"))
        return "libc libcrypto libselinux";
    return "libc";
}
/* Pakiety wymagane: "getit:<nazwa>" / "pip:<nazwa>" rozdzielone spacja. */
static const char *deps_pkgs(const char *name) {
    if (name_in(name, "rustc cargo")) return "getit:rust";
    if (name_in(name, "kotlin kotlinc")) return "getit:kotlin";
    if (streq_(name, "ruby")) return "getit:ruby";
    if (name_in(name, "javascript js node nodejs"))
        return "getit:nodejs pip:dukpy";
    if (name_in(name, "java javac")) return "getit:openjdk";
    if (name_in(name, "html brave przegladarka browser silnik"))
        return "getit:html5 pip:html5lib pip:dukpy pip:beautifulsoup4";
    if (name_in(name, "python python3 py pip python-pip"))
        return "pip:requests pip:numpy pip:pandas pip:flask pip:pygame "
               "pip:pillow pip:matplotlib pip:beautifulsoup4 "
               "pip:cryptography pip:pyserial pip:html5lib pip:dukpy";
    if (streq_(name, "gimp")) return "pip:pillow pip:matplotlib";
    if (name_in(name, "snake szachy chess")) return "pip:pygame";
    if (name_in(name, "gemini grok Muse claude chatgpt protonmail proton"))
        return "pip:requests pip:cryptography";
    if (name_in(name, "vt virustotal-cli hashcat john"))
        return "pip:cryptography";
    if (name_in(name, "amd-info amd-gpu amd64")) return "getit:amd-tools";
    if (name_in(name, "monitor top")) return "getit:monitor";
    if (streq_(name, "hello")) return "getit:hello";
    if (streq_(name, "calc")) return "getit:calc";
    if (streq_(name, "czas")) return "getit:czas";
    if (streq_(name, "notatka")) return "getit:notatnik";
    if (streq_(name, "los")) return "getit:los";
    if (name_in(name, "gcloud gsutil bq"))
        return "getit:google-cloud-cli";
    if (name_in(name, "repo git-repo"))
        return "getit:git-repo";
    if (streq_(name, "git")) return "getit:git";
    if (name_in(name, "agentos agentctl agents agent agentlib"))
        return "getit:agentos";
    return "";
}
static int is_classified(const char *name) {
    for (int i = 0; i < NREG; i++)
        if (streq_(registry[i].name, name)) return 1;
    return 0;
}
/* Iteracja po tokenach listy rozdzielonej spacja. */
static int each_token(const char *list,
                      int (*cb)(const char *tok, void *ctx), void *ctx) {
    int n = 0;
    while (*list) {
        while (*list == ' ') list++;
        if (!*list) break;
        char tok[48]; int i = 0;
        while (list[i] && list[i] != ' ' && i < 47) { tok[i] = list[i]; i++; }
        tok[i] = 0;
        while (list[i] && list[i] != ' ') i++;
        list += i;
        n += cb(tok, ctx);
    }
    return n;
}
struct audit_ctx { int ok; int missing; int verbose; };
static int audit_lib(const char *tok, void *v) {
    struct audit_ctx *c = v;
    if (libs_find(tok)) { c->ok++; return 1; }
    c->missing++;
    if (c->verbose) { kputs("  BRAK biblioteki: "); kputs(tok); kputs("\n"); }
    return 0;
}
static int audit_pkg(const char *tok, void *v) {
    struct audit_ctx *c = v;
    int exists = 0, installed = 0;
    if (starts_(tok, "getit:")) {
        exists = getit_package_exists(tok + 6);
        installed = getit_package_installed(tok + 6);
    } else if (starts_(tok, "pip:")) {
        exists = pip_package_exists(tok + 4);
        installed = pip_is_installed(tok + 4);
    }
    if (exists) {
        c->ok++;
        if (c->verbose) {
            kputs("  pakiet "); kputs(tok);
            kputs(installed ? ": zainstalowany\n"
                            : ": dostepny (appclass ensure)\n");
        }
        return 1;
    }
    c->missing++;
    if (c->verbose) { kputs("  BRAK pakietu: "); kputs(tok); kputs("\n"); }
    return 0;
}
static int ensure_pkg(const char *tok, void *v) {
    struct audit_ctx *c = v;
    int ok = 0;
    if (starts_(tok, "getit:")) ok = getit_ensure_package(tok + 6);
    else if (starts_(tok, "pip:")) ok = pip_ensure_package(tok + 4);
    if (ok) c->ok++; else c->missing++;
    return ok;
}
static int audit_one(const char *name, int verbose) {
    const char *reason = "";
    int cls = appclass_lookup(name, &reason);
    int classified = is_classified(name);
    int inbin = users_in_bin(name);
    int help = help_is_program(name);
    struct audit_ctx libs = {0, 0, verbose};
    struct audit_ctx pkgs = {0, 0, verbose};
    if (verbose) {
        kputs(name); kputs(" -> "); kputs(appclass_class_name(cls));
        kputs(" - "); kputs(reason); kputs("\n");
        kputs(inbin ? "  /bin: tak\n" : "  /bin: nie (pakiet/alias)\n");
        kputs(help ? "  -help/man: tak\n" : "  -help/man: BRAK\n");
        kputs("  biblioteki: "); kputs(deps_libs(name)); kputs("\n");
        kputs("  pakiety: ");
        kputs(deps_pkgs(name)[0] ? deps_pkgs(name) : "(brak)");
        kputs("\n");
        kputs(cls == CLS_KERNEL
            ? "  runtime: usluga kernela (sudo/audyt)\n"
            : cls == CLS_HYBRID
            ? "  runtime: hybryda (logika userspace, operacje uprzywilejowane)\n"
            : "  runtime: userspace ring 3 (fallback ARM/ARM64)\n");
    }
    each_token(deps_libs(name), audit_lib, &libs);
    each_token(deps_pkgs(name), audit_pkg, &pkgs);
    int ok = classified && help && !libs.missing && !pkgs.missing;
    if (verbose) kputs(ok ? "  pelna funkcjonalnosc: OK\n"
                           : "  pelna funkcjonalnosc: BRAKI\n");
    return ok;
}
static int bin_total, bin_classified;
static void count_bin(const char *name) {
    bin_total++;
    if (is_classified(name)) bin_classified++;
}
static int audit_all(int verbose) {
    int ok = 0, bad = 0;
    for (int i = 0; i < NREG; i++) {
        if (audit_one(registry[i].name, 0)) ok++;
        else {
            bad++;
            if (verbose) audit_one(registry[i].name, 1);
        }
    }
    bin_total = 0; bin_classified = 0;
    users_each_bin(count_bin);
    kputs("appclass full: sklasyfikowane programy=");
    put_int(NREG); kputs(" OK="); put_int(ok);
    kputs(" braki="); put_int(bad); kputs("\n");
    kputs("appclass full: /bin sklasyfikowane ");
    put_int(bin_classified); kputs("/"); put_int(bin_total); kputs("\n");
    kputs("appclass full: biblioteki w rejestrze=");
    put_int(libs_count()); kputs("\n");
    return bad == 0 && bin_classified == bin_total;
}
static int ensure_one(const char *name) {
    struct audit_ctx c = {0, 0, 0};
    each_token(deps_pkgs(name), ensure_pkg, &c);
    return c.missing == 0;
}
static int ensure_all(int online) {
    if (online) {
        kputs("appclass ensure: pobieram indeksy zrodel (getit update)...\n");
        getit_handle("getit update");
    }
    /* Wszystkie pakiety wymagane przez sklasyfikowane programy:
       jezyki, narzedzia getit i moduly pip. Pakiety kernel
       (amd-microcode/amdgpu-firmware) celowo poza ensure:
       pobieranie/ladowanie firmware niedostepne, wykrywanie
       robi amd-info/amd-gpu. */
    static const char *required =
        "getit:hello getit:calc getit:czas getit:notatnik getit:los "
        "getit:monitor getit:rust getit:kotlin getit:ruby "
        "getit:nodejs getit:openjdk getit:html5 getit:amd-tools "
        "getit:google-cloud-cli getit:git-repo getit:git getit:agentos "
        "pip:requests pip:numpy pip:pandas pip:flask pip:pygame "
        "pip:pillow pip:matplotlib pip:beautifulsoup4 "
        "pip:cryptography pip:pyserial pip:html5lib pip:dukpy";
    struct audit_ctx c = {0, 0, 0};
    each_token(required, ensure_pkg, &c);
    kputs("appclass ensure all: pakiety gotowe=");
    put_int(c.ok); kputs(" braki="); put_int(c.missing); kputs("\n");
    security_event("appclass ensure: dociagnieto pakiety wymagane");
    return c.missing == 0;
}

int appclass_handle(const char *line){
    const char *args=0;
    if(streq_(line,"appclass")||streq_(line,"klasyfikacja"))args="";
    else if(starts_(line,"appclass "))args=line+9;
    else if(starts_(line,"klasyfikacja "))args=line+13;
    else return 0;
    if(!args[0]||streq_(args,"list")||streq_(args,"status")){list_class(-1);return 1;}
    if(streq_(args,"kernel")){list_class(CLS_KERNEL);return 1;}
    if(streq_(args,"userspace")||streq_(args,"user")){list_class(CLS_USER);return 1;}
    if(streq_(args,"hybryda")||streq_(args,"hybrid")){list_class(CLS_HYBRID);return 1;}
    if(starts_(args,"show ")||starts_(args,"check ")){
        const char*name=args+(starts_(args,"show ")?5:6);
        const char*reason="";int cls=appclass_lookup(name,&reason);
        kputs(name);kputs(" -> ");kputs(appclass_class_name(cls));
        kputs(" - ");kputs(reason);kputs("\n");return 1;
    }
    if(starts_(args,"run ")){
        const char*rest=args+4;char app[48];int i=0;
        while(rest[i]&&rest[i]!=' '&&i<47){app[i]=rest[i];i++;}
        app[i]=0;const char*app_args=rest[i]==' '?rest+i+1:"";
        if(!app[0]){kputs("uzycie: appclass run <aplikacja> [argumenty]\n");return 1;}
        return run_userspace(app,app_args);
    }
    if(streq_(args,"test")){
        int ok=app_engine_selftest();
        kputs("appclass test: klasyfikacja brave=hybryda, snake=userspace, "
              "selinux=kernel\n");
        run_userspace("snake","7");
        run_userspace("codecs","");
        kputs(ok?"appclass test: PASS\n":"appclass test: FAIL\n");
        return 1;
    }
    if(starts_(args,"install-class ")){
        /* appclass install-class <zrodlo> <nazwa> [opis] */
        const char*rest=args+14;char source[24],name[48];int i=0;
        while(rest[i]&&rest[i]!=' '&&i<23){source[i]=rest[i];i++;}
        source[i]=0;rest+=i;while(*rest==' ')rest++;i=0;
        while(rest[i]&&rest[i]!=' '&&i<47){name[i]=rest[i];i++;}
        name[i]=0;const char*desc=rest[i]==' '?rest+i+1:"";
        appclass_install_event(source[0]?source:"manual",name,desc,"");
        return 1;
    }
    if(starts_(args,"deps ")){
        const char*name=args+5;const char*reason="";
        int cls=appclass_lookup(name,&reason);
        kputs(name);kputs(" -> ");kputs(appclass_class_name(cls));
        kputs(" - ");kputs(reason);kputs("\n");
        kputs("biblioteki wymagane: ");kputs(deps_libs(name));kputs("\n");
        kputs("pakiety wymagane: ");
        kputs(deps_pkgs(name)[0]?deps_pkgs(name):"(brak)");kputs("\n");
        return 1;
    }
    if(streq_(args,"full")||streq_(args,"doctor")||streq_(args,"audit")){
        int ok=audit_all(1);
        kputs(ok?"appclass full: PASS (wszystkie programy kompletne)\n"
                :"appclass full: FAIL (braki powyzej)\n");
        return 1;
    }
    if(starts_(args,"full ")){audit_one(args+5,1);return 1;}
    if(streq_(args,"verify")){
        int ok=audit_all(0);
        int rt=app_engine_selftest();
        kputs(rt?"appclass verify: runtime aplikacji PASS\n"
                :"appclass verify: runtime aplikacji FAIL\n");
        kputs(ok&&rt?"appclass verify: PASS\n":"appclass verify: FAIL\n");
        return 1;
    }
    if(starts_(args,"ensure ")){
        const char*rest=args+7;char app[48];int i=0;
        while(rest[i]&&rest[i]!=' '&&i<47){app[i]=rest[i];i++;}
        app[i]=0;const char*opt=rest[i]==' '?rest+i+1:"";
        int online=streq_(opt,"online");
        if(!app[0]){kputs("uzycie: appclass ensure <app|all> [online]\n");return 1;}
        int ok;
        if(streq_(app,"all"))ok=ensure_all(online);
        else{
            if(online){kputs("appclass ensure: pobieram indeksy (getit update)...\n");getit_handle("getit update");}
            ok=ensure_one(app);
            kputs("appclass ensure ");kputs(app);
            kputs(ok?": pakiety wymagane gotowe\n":": BRAKI pakietow\n");
            security_event("appclass ensure: pakiety programu");
        }
        if(ok)audit_one(streq_(app,"all")?"brave":app,1);
        return 1;
    }
    kputs("uzycie: appclass list|kernel|userspace|hybryda|show <app>|"
          "run <app> [args]|deps <app>|full [app]|ensure <app|all> [online]|"
          "verify|test|install-class <zrodlo> <nazwa> [opis]\n");
    return 1;
}
