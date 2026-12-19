/* Menedzer zadan, menedzer urzadzen, transport HTTP/HTTPS/Tor.
   Model procesow uczciwy: kernel kooperacyjny, zadania systemowe
   jako wpisy z PID/stanem/priorytetem; kill zatrzymuje zadanie
   (nie watek), focus przelacza okno aplikacji na pulpicie. */
#include "tasks.h"
#include "desktop.h"
#include "drivers.h"
#include "security.h"
#include "users.h"
#include "fs.h"
typedef unsigned long long u64;
static int streq(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int starts(const char*s,const char*p){while(*p){if(*s++!=*p++)return 0;}return 1;}
static int slen(const char*s){int n=0;while(s[n])n++;return n;}
static void scpy(char*d,const char*s,int m){int i=0;while(s[i]&&i<m-1){d[i]=s[i];i++;}d[i]=0;}
static void scat(char*d,const char*s,int m){scpy(d+slen(d),s,m-slen(d));}
static void num(char*dst,u64 v){char t[24];int n=0;if(!v)t[n++]='0';
 while(v){u64 q=0;unsigned r=0;for(int i=63;i>=0;i--){r=(r<<1)|(unsigned)((v>>i)&1);
 if(r>=10){r-=10;q|=(u64)1<<i;}}t[n++]=(char)('0'+r);v=q;}
 int i=0;while(n)dst[i++]=t[--n];dst[i]=0;}
static int atoi_(const char*s){int v=0,any=0;while(*s>='0'&&*s<='9'){v=v*10+(*s++-'0');any=1;}return any?v:-1;}

/* ---------- model zadan ---------- */
struct task{int pid;const char*name;const char*desc;int prio;int state;int app;int system;};
enum{ST_RUN=0,ST_SLEEP=1,ST_STOP=2};
static struct task tasks[]={
 {1,"kernel","jadra systemu (nie do zabicia)",-20,ST_RUN,0,1},
 {2,"shell","konsola szeregowa (nie do zabicia)",0,ST_RUN,0,1},
 {3,"pulpit","desktop LXDE-style + pasek",5,ST_RUN,0,1},
 {4,"monitor","monitor zasobow po prawej",10,ST_SLEEP,0,1},
 {5,"agenci","agenci AI-administratorzy",0,ST_SLEEP,3,1},
 {6,"getit","menedzer pakietow",10,ST_SLEEP,0,0},
 {7,"siec","obsluga sieci / transport",0,ST_SLEEP,2,1},
 {8,"brave","przegladarka GUI",5,ST_SLEEP,7,0},
 {9,"snake","gra Snake",15,ST_SLEEP,5,0},
};
#define NTASKS (int)(sizeof(tasks)/sizeof(tasks[0]))
static int focus_pid=2;
static int selected_pid=9; /* zaznaczony proces w GUI (domyslnie snake) */
static const char*state_name(int s){return s==ST_RUN?"running":s==ST_SLEEP?"sleeping":"stopped";}
int tasks_count_running(void){int n=0;for(int i=0;i<NTASKS;i++)if(tasks[i].state!=ST_STOP)n++;return n;}
static struct task*find_task(const char*arg){
 int pid=atoi_(arg);
 for(int i=0;i<NTASKS;i++)if(tasks[i].pid==pid||streq(tasks[i].name,arg))return &tasks[i];
 return 0;
}
static void task_line(struct task*t,char*dst,int max){
 char nb[24];dst[0]=0;
 num(nb,(u64)t->pid);scat(dst,nb,max);
 for(int n=slen(dst);n<5;n++)scat(dst," ",max);
 scat(dst,t->name,max);
 for(int n=slen(dst);n<15;n++)scat(dst," ",max);
 scat(dst,state_name(t->state),max);
 for(int n=slen(dst);n<25;n++)scat(dst," ",max);
 scat(dst,"prio ",max);
 if(t->prio<0){scat(dst,"-",max);num(nb,(u64)(-t->prio));}else num(nb,(u64)t->prio);
 scat(dst,nb,max);scat(dst,"  ",max);scat(dst,t->desc,max);
 if(t->pid==focus_pid)scat(dst,"  [focus]",max);
}
static void cmd_ps(void){
 kputs("PID  NAZWA     STAN      PRIORYTET  OPIS\n");
 for(int i=0;i<NTASKS;i++){char l[96];task_line(&tasks[i],l,96);kputs(l);kputs("\n");}
 kputs("Model kooperacyjny: zadania systemowe, nie osobne watki. "
       "Menedzer zadan GUI: taskmgr\n");
}
int tasks_gui_lines(char lines[][72],int max){
 int i=0;scpy(lines[i++],"Menedzer zadan (procesow) - kernel ROBIN",72);
 scpy(lines[i++],"PID NAZWA    STAN     PRIO OPIS",72);
 for(int k=0;k<NTASKS&&i<max-4;k++){
  char l[96];task_line(&tasks[k],l,96);
  lines[i][0]=0;
  scat(lines[i],tasks[k].pid==selected_pid?"> ":"  ",72);
  scat(lines[i],l,72);i++;
 }
 /* opcja Kill proces wyraznie w oknie GUI (przycisk + komenda) */
 scpy(lines[i++],"[ Kill proces ]  [ Przelacz ]  [ Uruchom ]",72);
 scpy(lines[i++],"Zaznacz: taskmgr select <pid|nazwa>",72);
 scpy(lines[i++],"Kill: taskmgr kill <pid|nazwa> [POTWIERDZAM] (sudo)",72);
 scpy(lines[i++],"Przelaczenie: taskmgr focus <pid|nazwa>",72);
 return i;
}
int tasks_selected_pid(void){return selected_pid;}
static int cmd_kill(const char*arg){
 if(!arg||!arg[0]){
  /* Kill proces z GUI: zaznaczony proces */
  char nb[24];num(nb,(u64)selected_pid);
  return cmd_kill(nb);
 }
 /* potwierdzenie dla zadan systemowych: ... POTWIERDZAM */
 int confirmed=0;char name[32];scpy(name,arg,32);
 int nl=slen(name);
 if(nl>11&&streq(name+nl-11," POTWIERDZAM")){
  confirmed=1;name[nl-11]=0;
 }
 struct task*t=find_task(name);
 if(!t){kputs("kill: brak zadania ");kputs(arg);kputs("\n");return 1;}
 if(t->pid<=2){
  kputs("kill: odmowa - ");kputs(t->name);
  kputs(" jest krytyczny, nie da sie go zakonczyc\n");
  security_event("taskmgr: odmowa kill zadania krytycznego");
  return 1;
 }
 if(t->state==ST_STOP){kputs("kill: zadanie juz zakonczone\n");return 1;}
 if(t->system&&!confirmed){
  kputs("kill: ");kputs(t->name);
  kputs(" to zadanie systemowe - potwierdz: taskmgr kill ");
  kputs(t->name);kputs(" POTWIERDZAM (sudo)\n");
  security_event("taskmgr: kill systemowy bez potwierdzenia");
  return 1;
 }
 t->state=ST_STOP;
 if(focus_pid==t->pid)focus_pid=2;
 kputs("kill: zakonczono zadanie ");char nb[24];num(nb,(u64)t->pid);
 kputs(nb);kputs(" (");kputs(t->name);kputs("), stan: stopped\n");
 security_event("taskmgr: zakonczono zadanie");
 return 1;
}
static int cmd_focus(const char*arg){
 struct task*t=arg?find_task(arg):0;
 if(!t){kputs("taskmgr focus: brak zadania\n");return 1;}
 if(t->state==ST_STOP){kputs("taskmgr focus: zadanie zakonczone, najpierw taskmgr start ");kputs(t->name);kputs("\n");return 1;}
 focus_pid=t->pid;
 if(t->app)desktop_open_app(t->app);
 kputs("taskmgr: przelaczono na proces ");kputs(t->name);
 kputs(t->app?" (okno aplikacji na wierzchu, 'desktop' rysuje)\n":" (focus terminala)\n");
 return 1;
}

/* ---------- menedzer urzadzen ---------- */
int devices_gui_lines(char lines[][72],int max){
 return drivers_device_lines(lines,max);
}

/* ---------- instalacja sterownika z pliku .inf (3.0) ---------- */
static char lower_c(char c){return c>='A'&&c<='Z'?(char)(c+32):c;}
static int contains_ci(const char*s,const char*sub){
 for(int i=0;s[i];i++){int ok=1;
  for(int k=0;sub[k];k++)if(lower_c(s[i+k])!=lower_c(sub[k]))ok=0;
  if(ok)return 1;}
 return 0;
}
static void trim_copy(char*dst,const char*src,int max){
 while(*src==' '||*src=='\t'||*src=='"')src++;
 int n=0;
 while(src[n]&&src[n]!='\r'&&src[n]!='\n'&&src[n]!=';'&&n<max-1){
  dst[n]=src[n];n++;}
 while(n>0&&(dst[n-1]==' '||dst[n-1]=='\t'||dst[n-1]=='"'))n--;
 dst[n]=0;
}
/* wartosc klucza INF (Provider=..., Class=..., DriverVer=...) */
static int inf_value(const char*text,const char*key,char*dst,int max){
 int kl=slen(key);
 for(const char*p=text;*p;p++){
  if(p!=text&&p[-1]!='\n')continue;
  int ok=1;
  for(int i=0;i<kl;i++)if(lower_c(p[i])!=lower_c(key[i]))ok=0;
  if(!ok)continue;
  const char*q=p+kl;
  while(*q==' '||*q=='\t')q++;
  if(*q!='=')continue;
  trim_copy(dst,q+1,max);
  return dst[0]!=0;
 }
 dst[0]=0;return 0;
}
static unsigned hex4(const char*s){
 unsigned v=0;int n=0;
 while(n<4){char c=lower_c(s[n]);unsigned d;
  if(c>='0'&&c<='9')d=(unsigned)(c-'0');
  else if(c>='a'&&c<='f')d=(unsigned)(c-'a'+10);
  else break;
  v=(v<<4)|d;n++;}
 return n==4?v:0x10000;
}
/* Szuka HWID PCI\VEN_xxxx&DEV_yyyy dopasowanego do wykrytego PCI.
   Zwraca 1 i wypelnia vendor/device + nazwe urzadzenia docelowego. */
static int inf_match_hwid(const char*text,unsigned*ven,unsigned*dev){
 for(const char*p=text;*p;p++){
  if(lower_c(p[0])!='v'||lower_c(p[1])!='e'||lower_c(p[2])!='n'||p[3]!='_')
   continue;
  unsigned v=hex4(p+4);
  const char*q=p+8;
  if(v>0xFFFF||!contains_ci(q,"dev_"))continue;
  while(*q&&!(lower_c(q[0])=='d'&&lower_c(q[1])=='e'&&
              lower_c(q[2])=='v'&&q[3]=='_'))q++;
  if(!*q)continue;
  unsigned d=hex4(q+4);
  if(d>0xFFFF)continue;
  if(drivers_match_pci(v,d)){*ven=v;*dev=d;return 1;}
 }
 return 0;
}
static const char*inf_target_for_class(const char*cls){
 if(contains_ci(cls,"media")||contains_ci(cls,"audio")||
    contains_ci(cls,"sound"))return "sound";
 if(contains_ci(cls,"net"))return "ethernet";
 if(contains_ci(cls,"display"))return "gpu";
 if(contains_ci(cls,"usb"))return "usb";
 if(contains_ci(cls,"bluetooth"))return "bluetooth";
 if(contains_ci(cls,"hdc")||contains_ci(cls,"diskdrive")||
    contains_ci(cls,"scsiadapter"))return "ata";
 return 0;
}
static void inf_path(char*dst,const char*arg,int max){
 dst[0]=0;
 if(arg[0]=='/')scpy(dst,arg,max);
 else{scat(dst,"/mnt/jrk/",max);scat(dst,arg,max);}
}
static void cmd_devmgr_example_inf(void){
 static const char*inf=
  "; Przykladowy sterownik ArmaniOS (.inf)\n"
  "[Version]\n"
  "Signature=\"$WINDOWS NT$\"\n"
  "Class=MEDIA\n"
  "ClassGuid={4d36e96c-e325-11ce-bfc1-08002be10318}\n"
  "Provider=Armani\n"
  "DriverVer=01/01/2026,3.0.0.0\n"
  "[Manufacturer]\n"
  "%Armani%=ArmaniModels,NTamd64\n"
  "[ArmaniModels.NTamd64]\n"
  "%AC97.DeviceDesc%=AC97_Install, PCI\\VEN_8086&DEV_2415\n"
  "%HDA.DeviceDesc%=HDA_Install, PCI\\VEN_8086&DEV_293E\n"
  "%E1000.DeviceDesc%=E1000_Install, PCI\\VEN_8086&DEV_100E\n"
  "[Strings]\n"
  "Armani=\"Armani\"\n";
 if(fs_jrk_write("/mnt/jrk/przyklad.inf",inf)){
  kputs("devmgr: zapisano /mnt/jrk/przyklad.inf\n");
  kputs("instalacja: sudo devmgr inf przyklad.inf\n");
 }else kputs("devmgr: blad zapisu .inf (zamontuj JRK: sudo mkfs.jrk; "
             "sudo mount /dev/ram0 /mnt/jrk)\n");
}
static void cmd_devmgr_inf(const char*arg){
 char path[96];inf_path(path,arg,96);
 static char text[4096];
 int len=fs_jrk_read(path,text,sizeof(text));
 if(len<=0){
  kputs("devmgr inf: nie moge odczytac ");kputs(path);
  kputs(" (plik na JRK? przyklad: devmgr example-inf)\n");
  security_event("devmgr inf: blad odczytu pliku .inf");
  return;
 }
 char provider[48],cls[32],ver[48];
 if(!inf_value(text,"Provider",provider,sizeof(provider)))
  scpy(provider,"nieznany",sizeof(provider));
 if(!inf_value(text,"Class",cls,sizeof(cls)))
  scpy(cls,"Unknown",sizeof(cls));
 if(!inf_value(text,"DriverVer",ver,sizeof(ver)))
  scpy(ver,"1.0",sizeof(ver));
 /* wersja po przecinku w DriverVer=data,wersja */
 const char*vp=ver;
 for(const char*p=ver;*p;p++)if(*p==',')vp=p+1;
 while(*vp==' ')vp++;
 int major=atoi_(vp);
 const char*dot=vp;while(*dot&&*dot!='.')dot++;
 int minor=*dot?atoi_(dot+1):0;
 if(major<0)major=1;if(minor<0)minor=0;
 unsigned version=((unsigned)major<<16)|(unsigned)minor;
 unsigned ven=0,dev=0;
 kputs("devmgr inf: Provider=");kputs(provider);
 kputs(" Class=");kputs(cls);
 kputs(" DriverVer=");kputs(ver);kputs("\n");
 if(!inf_match_hwid(text,&ven,&dev)){
  kputs("devmgr inf: brak dopasowania HWID do wykrytego sprzetu "
        "(PCI) - sterownika nie zainstalowano\n");
  security_event("devmgr inf: brak dopasowania HWID");
  return;
 }
 const char*target=inf_target_for_class(cls);
 char name[24];
 if(target)scpy(name,target,sizeof(name));
 else{
  name[0]=0;scat(name,"inf-",sizeof(name));
  char low[16];int n=0;
  for(int i=0;cls[i]&&n<15;i++){
   char c=lower_c(cls[i]);
   if((c>='a'&&c<='z')||(c>='0'&&c<='9'))low[n++]=c;
  }
  low[n]=0;scat(name,low[0]?low:"device",sizeof(name));
 }
 char detail[72];detail[0]=0;
 scat(detail,".inf ",sizeof(detail));scat(detail,provider,sizeof(detail));
 scat(detail," ",sizeof(detail));scat(detail,cls,sizeof(detail));
 scat(detail," PCI\\VEN_",sizeof(detail));
 {char nb[12]; /* hex recznie */
  const char*hd="0123456789abcdef";
  nb[0]=hd[(ven>>12)&15];nb[1]=hd[(ven>>8)&15];nb[2]=hd[(ven>>4)&15];
  nb[3]=hd[ven&15];nb[4]=0;scat(detail,nb,sizeof(detail));}
 scat(detail,"&DEV_",sizeof(detail));
 {char nb[12];const char*hd="0123456789abcdef";
  nb[0]=hd[(dev>>12)&15];nb[1]=hd[(dev>>8)&15];nb[2]=hd[(dev>>4)&15];
  nb[3]=hd[dev&15];nb[4]=0;scat(detail,nb,sizeof(detail));}
 unsigned old=drivers_version_of(name);
 if(drivers_register_inf(name,contains_ci(cls,"media")?"audio":"inf",
                         version,detail)){
  kputs("devmgr inf: zainstalowano sterownik ");kputs(name);
  kputs(" v");char nb[24];num(nb,(u64)major);kputs(nb);kputs(".");
  num(nb,(u64)minor);kputs(nb);
  kputs(old?" (zastapil starszy, newest-wins)\n":" (nowy wpis)\n");
  security_event("devmgr inf: zainstalowano sterownik z pliku .inf");
 }else{
  kputs("devmgr inf: odrzucono - aktywny sterownik ");kputs(name);
  kputs(" jest nowszy lub rowny (newest-wins, bez dublowania)\n");
  security_event("devmgr inf: odrzucono duplikat/starsza wersje");
 }
}
static void cmd_devmgr(const char*args){
 if(args&&starts(args,"disable ")){
  const char*name=args+8;
  if(drivers_set_enabled(name,0)){
   kputs("devmgr: urzadzenie ");kputs(name);kputs(" WYLACZONE (sterownik nieaktywny)\n");
   security_event("devmgr: wylaczono urzadzenie");
  }else{kputs("devmgr: nie mozna wylaczyc ");kputs(name);
        kputs(" (krytyczne albo brak urzadzenia)\n");}
  return;
 }
 if(args&&starts(args,"enable ")){
  const char*name=args+7;
  if(drivers_set_enabled(name,1)){
   kputs("devmgr: urzadzenie ");kputs(name);kputs(" WLACZONE (prze-sondowane)\n");
   security_event("devmgr: wlaczono urzadzenie");
  }else{kputs("devmgr: brak urzadzenia ");kputs(name);kputs("\n");}
  return;
 }
 if(args&&streq(args,"rescan")){
  drivers_rescan();
  kputs("devmgr: sprzet wykryty ponownie, sterowniki dobrane "
        "(raport: hardware)\n");
  security_event("devmgr: ponowne wykrywanie sprzetu");
  return;
 }
 if(args&&streq(args,"hardware")){
  static char lines[40][72];int n=drivers_hardware_lines(lines,40);
  for(int i=0;i<n;i++){kputs(lines[i]);kputs("\n");}
  return;
 }
 if(args&&(streq(args,"example-inf")||streq(args,"przyklad-inf"))){
  cmd_devmgr_example_inf();return;
 }
 if(args&&starts(args,"inf ")){cmd_devmgr_inf(args+4);return;}
 desktop_open_app(9);
 char lines[16][72];int n=devices_gui_lines(lines,16);
 kputs("+-- Menedzer urzadzen (GUI) --+\n");
 for(int i=0;i<n;i++){kputs(lines[i]);kputs("\n");}
 kputs("'desktop' rysuje okno na pulpicie/framebufferze\n");
}

/* ---------- transport HTTP / HTTPS / Tor ---------- */
static int transport=1; /* domyslnie HTTPS */
const char*net_transport_name(void){
 return transport==0?"http":transport==2?"tor":"https";}
int net_transport_is_tor(void){return transport==2;}
static void transport_status(void){
 kputs("net transport: ");kputs(net_transport_name());kputs("\n");
 if(transport==0)
  kputs("  HTTP: jawny, port 80 - nieszyfrowany (niezalecany)\n");
 else if(transport==1)
  kputs("  HTTPS: TLS 1.3, port 443 - szyfrowany (domyslny, "
        "certyfikat weryfikowany: magazyn CA, cacerts)\n");
 else{
  kputs("  Tor: tryb prywatny przez biblioteke tornet (SOCKS5)\n");
  kputs("  obwod guard->middle->exit buduje demon Tor; "
        "stan: tornet circuit\n");
 }
 kputs("  polaczenie: HTTP i HTTPS (TLS 1.3) na stacku TCP/IP; "
       "Tor przez SOCKS5 demona\n");
 kputs("  uzywa go: brave (https/.onion), curl --tor, tornet\n");
}
int net_transport_handle(const char*args){
 if(!args||!args[0]||streq(args,"status")){transport_status();return 1;}
 if(streq(args,"http")||streq(args,"https")||streq(args,"tor")){
  transport=streq(args,"http")?0:streq(args,"tor")?2:1;
  kputs("net transport: ustawiono ");kputs(net_transport_name());
  kputs(transport==2?" (tryb prywatny Tor)\n":"\n");
  security_event("net: zmieniono transport");
  transport_status();
  return 1;
 }
 kputs("net transport: uzycie: net transport http|https|tor|status\n");
 return 1;
}

int tasks_handle(const char*line){
 if(streq(line,"ps")||streq(line,"ps aux")){cmd_ps();return 1;}
 if(streq(line,"kill"))return cmd_kill(0);
 if(starts(line,"kill "))return cmd_kill(line+5);
 if(streq(line,"taskmgr")||streq(line,"taskmgr gui")||
    streq(line,"menedzer-zadan")){
  desktop_open_app(8);
  char lines[16][72];int n=tasks_gui_lines(lines,16);
  kputs("+-- Menedzer zadan (GUI) --+\n");
  for(int i=0;i<n;i++){kputs(lines[i]);kputs("\n");}
  kputs("'desktop' rysuje okno na pulpicie/framebufferze\n");
  return 1;
 }
 if(starts(line,"taskmgr select ")){
  struct task*t=find_task(line+15);
  if(!t){kputs("taskmgr select: brak zadania\n");return 1;}
  selected_pid=t->pid;
  kputs("taskmgr: zaznaczono proces ");char nb[24];
  num(nb,(u64)t->pid);kputs(nb);kputs(" (");kputs(t->name);
  kputs(") - przycisk [ Kill proces ] w GUI\n");
  desktop_open_app(8);
  return 1;
 }
 if(streq(line,"taskmgr kill"))return cmd_kill(0);
 if(starts(line,"taskmgr focus "))return cmd_focus(line+14);
 if(starts(line,"taskmgr kill "))return cmd_kill(line+13);
 if(starts(line,"taskmgr start ")){
  struct task*t=find_task(line+14);
  if(!t){kputs("taskmgr start: brak zadania\n");return 1;}
  t->state=ST_SLEEP;
  kputs("taskmgr: uruchomiono zadanie ");kputs(t->name);kputs("\n");
  return 1;
 }
 if(streq(line,"devmgr")||streq(line,"devmgr gui")||
    streq(line,"urzadzenia")){cmd_devmgr(0);return 1;}
 if(starts(line,"devmgr ")){cmd_devmgr(line+7);return 1;}
 return 0;
}
