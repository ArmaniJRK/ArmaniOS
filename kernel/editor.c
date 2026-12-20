/* Edytory tekstu nano i msedit dla ArmaniOS.
   nano: pasek tytulu GNU nano, skroty ^G ^O ^W ^K ^X na dole.
   msedit: menu File Edit Search View Help, pasek statusu.
   Oba: numery linii, kursor strzalkami, zapis Ctrl+O/Ctrl+S,
   wyjscie Ctrl+X/Ctrl+Q, wyszukiwanie Ctrl+W (nano) /
   Ctrl+F (msedit), usuwanie linii Ctrl+K.
   Zapis tylko na JRK (/mnt/jrk/...); pliki wirtualne VFS
   otwieraja sie tylko do odczytu. Bufor: 64 linie x 95 znakow. */
#include "editor.h"
#include "arch.h"
#include "fs.h"
#include "vfs.h"
#include "armash.h"
#include "desktop.h"
#include "security.h"
#include "agentlib.h"
#include "languages.h"

void kputs(const char *s);

#define MAXL 64
#define MAXC 96
static char buf_lines[MAXL][MAXC];
static int nlines = 1;
static char cur_path[96] = "";
static int cur_readonly = 1;
static int cur_msedit;
static char status_msg[72] = "";

static int slen(const char *s){int n=0;while(s[n])n++;return n;}
static int streq(const char *a,const char *b){
    while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int starts(const char *s,const char *p){
    while(*p){if(*s++!=*p++)return 0;}return 1;}
static void scpy(char *d,const char *s,int max){
    int i=0;while(s[i]&&i<max-1){d[i]=s[i];i++;}d[i]=0;}
static void scat(char *d,const char *s,int max){
    int n=slen(d);scpy(d+n,s,max-n);}
static void num(char *d,int v){
    char t[12];int i=0;if(!v){d[0]='0';d[1]=0;return;}
    while(v){t[i++]='0'+v%10;v/=10;}
    int j=0;while(i)d[j++]=t[--i];d[j]=0;}

static void load_text(const char *text){
    nlines=0;int col=0;buf_lines[0][0]=0;
    for(int i=0;text[i];i++){
        if(text[i]=='\n'){
            buf_lines[nlines][col]=0;nlines++;col=0;
            if(nlines>=MAXL){nlines=MAXL-1;break;}
            buf_lines[nlines][0]=0;
        }else if(text[i]!='\r'&&col<MAXC-1){
            buf_lines[nlines][col++]=text[i];
            buf_lines[nlines][col]=0;
        }
    }
    nlines++;
    if(nlines>1&&buf_lines[nlines-1][0]==0)nlines--;
    if(nlines<1){nlines=1;buf_lines[0][0]=0;}
}
static int load_file(const char *path){
    static char text[6144];
    scpy(cur_path,path,sizeof(cur_path));
    if(starts(path,"/mnt/jrk/")){
        cur_readonly=0;
        int n=fs_jrk_read(path,text,sizeof(text));
        if(n<0){load_text("");scpy(status_msg,"nowy plik",72);return 1;}
        load_text(text);scpy(status_msg,"wczytano z JRK",72);return 1;
    }
    /* plik wirtualny: odczyt przez cat (capture), tylko odczyt */
    cur_readonly=1;
    char cmd[128];scpy(cmd,"cat ",sizeof(cmd));scat(cmd,path,sizeof(cmd));
    kputs_capture_start(text,sizeof(text));
    vfs_handle(cmd);
    kputs_capture_end();
    if(starts(text,"cat: brak pliku")||starts(text,"cat: ")){
        kputs(cur_msedit?"msedit: brak pliku ":"nano: brak pliku ");
        kputs(path);kputs(" (zapis tylko na /mnt/jrk/...)\n");
        return 0;
    }
    load_text(text);
    scpy(status_msg,"tylko odczyt (plik wirtualny)",72);
    return 1;
}
static int save_file(void){
    if(cur_readonly){
        scpy(status_msg,"tylko odczyt - zapis na /mnt/jrk/...",72);
        return 0;
    }
    static char text[6144];text[0]=0;
    for(int i=0;i<nlines;i++){
        scat(text,buf_lines[i],sizeof(text));
        scat(text,"\n",sizeof(text));
    }
    if(fs_jrk_write(cur_path,text)<0){
        scpy(status_msg,"BLAD zapisu (JRK zamontowany? crypto lock?)",72);
        return 0;
    }
    scpy(status_msg,"zapisano",72);return 1;
}

static void draw(int row,int col,int dirty){
    kputs("\033[2J\033[H");
    if(cur_msedit){
        kputs("\033[47;30m File  Edit  Search  View  Help        msedit - ");
        kputs(cur_path);kputs(cur_readonly?" [tylko odczyt]":"");
        kputs(" \033[0m\n");
    }else{
        kputs("\033[47;30m  GNU nano (ArmaniOS)        ");
        kputs(cur_path);kputs(cur_readonly?" [tylko odczyt]":"");
        kputs(dirty?" *":"");kputs(" \033[0m\n");
    }
    int top=row>14?row-14:0;
    for(int i=top;i<nlines&&i<top+18;i++){
        char nb[12];num(nb,i+1);
        kputs("\033[36m");
        for(int p=slen(nb);p<3;p++)kputs(" ");
        kputs(nb);kputs(" \033[0m");
        kputs(buf_lines[i]);kputs("\n");
    }
    kputs("\033[47;30m ");
    if(cur_msedit)
        kputs("Ctrl+S Zapisz  Ctrl+F Szukaj  Ctrl+K Linia-  Ctrl+Q Wyjdz");
    else
        kputs("^G Pomoc  ^O Zapisz  ^W Szukaj  ^K Linia-  ^X Wyjdz");
    kputs(" \033[0m\n");
    char nb[12];
    kputs("Ln ");num(nb,row+1);kputs(nb);
    kputs(", Kol ");num(nb,col+1);kputs(nb);
    if(dirty)kputs("  [zmieniony]");
    if(status_msg[0]){kputs("  ");kputs(status_msg);}
    kputs("\n");
}
static int search_from(const char *needle,int row,int col){
    int nl=slen(needle);if(!nl)return -1;
    for(int r=row;r<nlines;r++){
        int c0=(r==row)?col+1:0;
        for(int c=c0;buf_lines[r][c];c++){
            int ok=1;
            for(int k=0;k<nl;k++)
                if(buf_lines[r][c+k]!=needle[k])ok=0;
            if(ok)return r*1000+c;
        }
    }
    return -1;
}
static void edit_loop(void){
    int row=0,col=0,dirty=0,confirm_exit=0;
    draw(row,col,dirty);
    for(;;){
        int c=serial_getc();
        if(c==27){ /* strzalki ESC [ A/B/C/D */
            int c2=serial_getc();
            if(c2=='['){
                int c3=serial_getc();
                if(c3=='A'&&row>0)row--;
                else if(c3=='B'&&row<nlines-1)row++;
                else if(c3=='C'&&col<slen(buf_lines[row]))col++;
                else if(c3=='D'&&col>0)col--;
                if(col>slen(buf_lines[row]))col=slen(buf_lines[row]);
            }
        }else if(c==15||c==19){ /* Ctrl+O / Ctrl+S */
            if(save_file())dirty=0;
            confirm_exit=0;
        }else if(c==24||c==17){ /* Ctrl+X / Ctrl+Q */
            if(dirty&&!confirm_exit){
                confirm_exit=1;
                scpy(status_msg,
                  "niezapisane zmiany: ^O zapis, ^X ponownie = wyjscie bez zapisu",72);
            }else break;
        }else if(c==23||c==6){ /* Ctrl+W / Ctrl+F szukaj */
            char needle[48];int ni=0;
            kputs(cur_msedit?"Szukaj: ":"Szukaj: ");
            for(;;){
                int ch=serial_getc();
                if(ch=='\n'||ch=='\r')break;
                if((ch==127||ch==8)&&ni>0){ni--;kputs("\b \b");}
                else if(ch>=32&&ch<127&&ni<47){
                    needle[ni++]=(char)ch;
                    char s[2]={(char)ch,0};kputs(s);
                }
            }
            needle[ni]=0;kputs("\n");
            int hit=search_from(needle,row,col);
            if(hit<0)hit=search_from(needle,0,-1);
            if(hit>=0){
                row=hit/1000;col=hit%1000;
                scpy(status_msg,"znaleziono: ",72);
                scat(status_msg,needle,72);
            }else{
                scpy(status_msg,"nie znaleziono: ",72);
                scat(status_msg,needle,72);
            }
        }else if(c==11){ /* Ctrl+K usun linie */
            if(!cur_readonly){
                for(int i=row;i<nlines-1;i++)
                    scpy(buf_lines[i],buf_lines[i+1],MAXC);
                if(nlines>1)nlines--;else buf_lines[0][0]=0;
                if(row>=nlines)row=nlines-1;
                col=0;dirty=1;confirm_exit=0;
                scpy(status_msg,"usunieto linie",72);
            }
        }else if(c==7){ /* Ctrl+G pomoc */
            scpy(status_msg,
              "strzalki=kursor Enter=nowa linia ^O/^S zapis ^W/^F szukaj ^K linia- ^X/^Q wyjscie",72);
        }else if(c=='\n'||c=='\r'){
            if(!cur_readonly&&nlines<MAXL){
                for(int i=nlines;i>row+1;i--)
                    scpy(buf_lines[i],buf_lines[i-1],MAXC);
                scpy(buf_lines[row+1],buf_lines[row]+col,MAXC);
                buf_lines[row][col]=0;
                nlines++;row++;col=0;dirty=1;confirm_exit=0;
            }
        }else if(c==127||c==8){
            if(!cur_readonly){
                if(col>0){
                    char *l=buf_lines[row];
                    for(int i=col-1;l[i];i++)l[i]=l[i+1];
                    col--;dirty=1;confirm_exit=0;
                }else if(row>0){
                    int prev=slen(buf_lines[row-1]);
                    scat(buf_lines[row-1],buf_lines[row],MAXC);
                    for(int i=row;i<nlines-1;i++)
                        scpy(buf_lines[i],buf_lines[i+1],MAXC);
                    nlines--;row--;col=prev;dirty=1;confirm_exit=0;
                }
            }
        }else if(c>=32&&c<127){
            if(!cur_readonly){
                char *l=buf_lines[row];int n=slen(l);
                if(n<MAXC-1){
                    for(int i=n;i>=col;i--)l[i+1]=l[i];
                    l[col++]=(char)c;dirty=1;confirm_exit=0;
                }
            }else scpy(status_msg,"tylko odczyt",72);
        }
        draw(row,col,dirty);
    }
    kputs("\033[2J\033[H");
    kputs(cur_msedit?"msedit: zamknieto ":"nano: zamknieto ");
    kputs(cur_path);kputs("\n");
}

static void resolve_path(const char *arg,char *out,int max){
    if(arg[0]=='/'){scpy(out,arg,max);return;}
    scpy(out,vfs_cwd(),max);
    if(!streq(out,"/"))scat(out,"/",max);
    scat(out,arg,max);
}
/* ===== kod/code: nieinteraktywna edycja kodu (ROBIN 5.0) =====
   Agenci z uprawnieniem kod edytuja i poprawiaja pliki kodu
   na JRK (/mnt/jrk) bez edytora interaktywnego; czlowiek tez.
   Lockdown blokuje edycje w kontekscie agenta (bramka w
   agents.c + tu), kazda zmiana idzie do audytu security. */
static void kod_path(const char *arg,char *out,int max){
    if(starts(arg,"/mnt/jrk/")){scpy(out,arg,max);return;}
    if(arg[0]=='/'){scpy(out,"/mnt/jrk",max);scat(out,arg,max);return;}
    scpy(out,"/mnt/jrk/",max);scat(out,arg,max);
}
static int kod_word(const char **pp,char *dst,int max){
    const char *p=*pp;while(*p==' ')p++;
    int i=0;while(p[i]&&p[i]!=' '&&i<max-1){dst[i]=p[i];i++;}
    dst[i]=0;*pp=p+i;while(**pp==' ')(*pp)++;
    return i>0;
}
static int kod_handle(const char *line){
    const char *arg;
    if(streq(line,"kod")||starts(line,"kod "))arg=line+3;
    else if(streq(line,"code")||starts(line,"code "))arg=line+4;
    else return 0;
    while(*arg==' ')arg++;
    char sub[24];const char *rest=arg;
    if(!kod_word(&rest,sub,sizeof(sub))||streq(sub,"status")){
        kputs("kod: edycja kodu na JRK (agent: uprawnienie kod)\n");
        kputs("  kod list | kod show <plik>\n");
        kputs("  kod write <plik> <tekst> | kod append <plik> <tekst>\n");
        kputs("  kod fix <plik> <stary> <nowy>\n");
        kputs("  aliasy: pokaz/edytuj/dopisz/popraw, code = kod\n");
        kputs("  lockdown: ");kputs(security_lockdown_active()?
            "WLACZONY (edycja agentow zablokowana)\n":"wylaczony\n");
        return 1;
    }
    int write=streq(sub,"write")||streq(sub,"edytuj")||streq(sub,"edit");
    int append=streq(sub,"append")||streq(sub,"dopisz");
    int fix=streq(sub,"fix")||streq(sub,"popraw");
    if(streq(sub,"list")||streq(sub,"lista")){
        char names[32][32];int n=fs_jrk_list("/mnt/jrk",names,32);
        if(n<0){kputs("kod: JRK niezamontowany (sudo mount /dev/ram0 /mnt/jrk)\n");return 1;}
        kputs("kod: pliki na /mnt/jrk:\n");
        for(int i=0;i<n;i++){kputs("  ");kputs(names[i]);kputs("\n");}
        if(!n)kputs("  (brak)\n");
        return 1;
    }
    char name[64];
    if(!kod_word(&rest,name,sizeof(name))){
        kputs("kod: uzycie: kod show|write|append|fix <plik> ...\n");return 1;
    }
    char path[96];kod_path(name,path,sizeof(path));
    static char text[6144];
    if(streq(sub,"show")||streq(sub,"pokaz")){
        int n=fs_jrk_read(path,text,sizeof(text));
        if(n<0){kputs("kod: brak pliku ");kputs(path);kputs("\n");return 1;}
        kputs(text);if(n&&text[n-1]!='\n')kputs("\n");
        return 1;
    }
    if(!write&&!append&&!fix){
        kputs("kod: nieznana podkomenda '");kputs(sub);
        kputs("' (kod status)\n");return 1;
    }
    if(agent_api_current()[0]&&security_lockdown_active()){
        security_event("kod edit: ODMOWA (lockdown)");
        kputs("kod: tryb lockdown - edycja kodu przez agenta zablokowana\n");
        return 1;
    }
    if(write){
        scpy(text,rest,sizeof(text));scat(text,"\n",sizeof(text));
    }else if(append){
        int n=fs_jrk_read(path,text,sizeof(text));
        if(n<0)text[0]=0;
        scat(text,rest,sizeof(text));scat(text,"\n",sizeof(text));
    }else{ /* fix: zamien pierwsze wystapienie */
        char oldw[64];const char *r2=rest;
        if(!kod_word(&r2,oldw,sizeof(oldw))||!*r2){
            kputs("kod fix: uzycie: kod fix <plik> <stary> <nowy>\n");
            return 1;
        }
        const char *neww=starts(r2,"=> ")?r2+3:r2;
        int n=fs_jrk_read(path,text,sizeof(text));
        if(n<0){kputs("kod: brak pliku ");kputs(path);kputs("\n");return 1;}
        int ol=slen(oldw),pos=-1;
        for(int i=0;text[i];i++){
            int ok=1;for(int k=0;k<ol;k++)if(text[i+k]!=oldw[k])ok=0;
            if(ok){pos=i;break;}
        }
        if(pos<0){kputs("kod fix: nie znaleziono '");kputs(oldw);
            kputs("' w ");kputs(path);kputs("\n");return 1;}
        static char out[6144];out[0]=0;
        char head[6144];scpy(head,text,sizeof(head));head[pos]=0;
        scat(out,head,sizeof(out));scat(out,neww,sizeof(out));
        scat(out,text+pos+ol,sizeof(out));
        scpy(text,out,sizeof(text));
    }
    if(fs_jrk_write(path,text)<0){
        kputs("kod: blad zapisu ");kputs(path);
        kputs(" (JRK zamontowany? crypto lock?)\n");return 1;
    }
    char ev[112];scpy(ev,"kod ",sizeof(ev));scat(ev,sub,sizeof(ev));
    scat(ev," ",sizeof(ev));scat(ev,path,sizeof(ev));
    if(agent_api_current()[0]){scat(ev," agent=",sizeof(ev));
        scat(ev,agent_api_current(),sizeof(ev));}
    security_event(ev);
    kputs("kod: zapisano ");kputs(path);kputs("\n");
    return 1;
}
int editor_handle(const char *line){
    if(kod_handle(line))return 1;
    int msedit;
    const char *arg;
    if(streq(line,"nano")||starts(line,"nano ")){msedit=0;arg=line+4;}
    else if(streq(line,"msedit")||starts(line,"msedit ")){
        msedit=1;arg=line+6;}
    else return 0;
    while(*arg==' ')arg++;
    cur_msedit=msedit;
    desktop_open_app(msedit?16:15);
    if(!*arg||streq(arg,"gui")){
        /* okno GUI na pulpicie: ostatni plik / pusty bufor */
        if(!cur_path[0]){
            scpy(cur_path,"/mnt/jrk/bez-nazwy.txt",sizeof(cur_path));
            cur_readonly=0;load_text("");
            scpy(status_msg,"nowy plik",72);
        }
        char lines[24][72];
        int n=editor_gui_lines(msedit?16:15,lines,24);
        for(int i=0;i<n;i++){kputs(lines[i]);kputs("\n");}
        kputs(msedit?"msedit <plik> - edycja (Ctrl+S zapis, Ctrl+Q wyjscie)\n"
                    :"nano <plik> - edycja (^O zapis, ^X wyjscie)\n");
        return 1;
    }
    char path[96];resolve_path(arg,path,sizeof(path));
    if(!load_file(path))return 1;
    edit_loop();
    return 1;
}
int editor_gui_lines(int which,char lines[][72],int max_lines){
    int n=0;
    if(n<max_lines){
        scpy(lines[n],which==16?
          "msedit - Microsoft Edit (ArmaniOS)":
          "nano - GNU nano (ArmaniOS)",72);n++;
    }
    if(n<max_lines){
        scpy(lines[n],which==16?
          "File  Edit  Search  View  Help":
          "^G Pomoc  ^O Zapisz  ^W Szukaj  ^X Wyjdz",72);n++;
    }
    if(n<max_lines){
        scpy(lines[n],"Plik: ",72);
        scat(lines[n],cur_path[0]?cur_path:"(brak - nano <plik>)",72);
        scat(lines[n]," [skladnia: ",72);scat(lines[n],languages_syntax_for_file(cur_path),72);scat(lines[n],"]",72);
        if(cur_readonly&&cur_path[0])scat(lines[n]," [tylko odczyt]",72);
        n++;
    }
    for(int i=0;i<nlines&&n<max_lines-1;i++){
        char nb[12];num(nb,i+1);
        scpy(lines[n],nb,72);scat(lines[n]," ",72);
        scat(lines[n],buf_lines[i],72);n++;
    }
    if(n<max_lines){
        scpy(lines[n],which==16?
          "Ctrl+S zapis  Ctrl+F szukaj  Ctrl+Q wyjscie":
          "^O zapis  ^W szukaj  ^K linia-  ^X wyjscie",72);n++;
    }
    return n;
}
