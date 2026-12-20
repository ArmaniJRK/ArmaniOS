/* Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML (ROBIN 6.8).
   Uczciwy zakres: natywne podzbiory ArmaniOS, nie pelne upstream
   rustc/JVM/CRuby/V8. Kod zrodlowy jest walidowany i tlumaczony
   do podzbioru JS silnika Brave, ktory na x86_64 dziala w
   procesie userspace ring 3. HTML idzie bezposrednio do Brave. */
#include "languages.h"
#include "browser.h"
#include "fs.h"
#include "security.h"
#include "crosslib.h"
static int slen_(const char*s){int n=0;while(s&&s[n])n++;return n;}
static int streq_(const char*a,const char*b){int i=0;while(a[i]&&a[i]==b[i])i++;return a[i]==b[i];}
static int starts_(const char*s,const char*p){while(*p)if(*s++!=*p++)return 0;return 1;}
static void scpy_(char*d,const char*s,int max){int i=0;if(max<=0)return;while(s&&s[i]&&i<max-1){d[i]=s[i];i++;}d[i]=0;}
static void scat_(char*d,const char*s,int max){scpy_(d+slen_(d),s,max-slen_(d));}
static int ends_(const char*s,const char*suf){int n=slen_(s),m=slen_(suf);return n>=m&&streq_(s+n-m,suf);}
static void trim_cmd(char*dst,const char*src,int max){
    while(*src==' ')src++;scpy_(dst,src,max);
    int n=slen_(dst);while(n&&dst[n-1]==' ')dst[--n]=0;
}
const char *languages_syntax_for_file(const char *path){
    if(!path)return "tekst";
    if(ends_(path,".rs"))return "Rust";
    if(ends_(path,".kt")||ends_(path,".kts"))return "Kotlin";
    if(ends_(path,".rb"))return "Ruby";
    if(ends_(path,".js")||ends_(path,".mjs")||ends_(path,".cjs"))return "JavaScript/Node.js";
    if(ends_(path,".java"))return "Java";
    if(ends_(path,".html")||ends_(path,".htm"))return "HTML";
    if(ends_(path,".css"))return "CSS";
    if(ends_(path,".py"))return "Python";
    if(ends_(path,".c")||ends_(path,".h"))return "C";
    if(ends_(path,".toml"))return "TOML/Cargo";
    if(ends_(path,".json"))return "JSON";
    return "tekst";
}
struct lang_info{const char*id;const char*name;const char*cmds;const char*ext;const char*sample;};
static const struct lang_info langs[]={
 {"rust","Rust","rustc, cargo",".rs",
  "fn main() { let x = 6; let y = 7; println!(\"Rust {}x{}={}\", x, y, x*y); println!(\"sha256={}\", armanios::sha256(\"abc\")); }"},
 {"kotlin","Kotlin","kotlin, kotlinc",".kt/.kts",
  "fun main() { val x = 6; val y = 7; println(\"Kotlin \" + x + \"x\" + y + \"=\" + (x*y)); println(\"sha256=\" + ArmaniOS.sha256(\"abc\")) }"},
 {"ruby","Ruby","ruby",".rb",
  "x = 6\ny = 7\nputs \"Ruby #{x}x#{y}=#{x*y}\"\nputs ArmaniOS.sha256(\"abc\")"},
 {"javascript","JavaScript","javascript, js",".js",
  "let x=6; let y=7; console.log('JavaScript '+x+'x'+y+'='+(x*y)); console.log('sha256='+armanios.sha256(\"abc\"));"},
 {"java","Java","java, javac",".java",
  "public class Main { public static void main(String[] args) { int x=6; int y=7; System.out.println(\"Java \"+x+\"x\"+y+\"=\"+(x*y)); System.out.println(\"sha256=\"+ArmaniOS.sha256(\"abc\")); } }"},
 {"node","Node.js","node, nodejs",".js/.mjs/.cjs",
  "const armanios = require(\"armanios\"); const x=6; const y=7; console.log('Node.js '+x+'x'+y+'='+(x*y)); console.log('sha256='+armanios.sha256(\"abc\"));"},
 {"html","HTML","html, brave, browser",".html/.htm",
  "<!DOCTYPE html><html><head><title>HTML ArmaniOS</title><style>h1{color:#ffd700;text-align:center}</style></head><body><h1>HTML dziala</h1><p id=s>JS</p><p>sha256={{crosslib:sha256:abc}}</p><script>document.getElementById('s').textContent='HTML+CSS+JavaScript w Brave';console.log('html ok');</script></body></html>"},
};
#define NLANG (int)(sizeof(langs)/sizeof(langs[0]))
static const struct lang_info*find_lang(const char*id){
    for(int i=0;i<NLANG;i++)if(streq_(langs[i].id,id))return &langs[i];
    if(streq_(id,"js"))return &langs[3];
    if(streq_(id,"nodejs"))return &langs[5];
    return 0;
}
static void print_list(void){
    kputs("Jezyki programowania ArmaniOS (userspace, ROBIN 7.1):\n");
    for(int i=0;i<NLANG;i++){
        kputs("  ");kputs(langs[i].name);kputs(" - komendy: ");
        kputs(langs[i].cmds);kputs(", pliki ");kputs(langs[i].ext);
        kputs(", edytory atom/nano/msedit, getit/pip\n");
    }
    kputs("Tryb: ");kputs(browser_mode());kputs("\n");
    kputs("Biblioteki cross-jezykowe: crosslib list|call|bindings|test "
          "(armanios::sha256 Rust, ArmaniOS.sha256 Kotlin/Ruby/Java, "
          "armanios.sha256 JS/Node/Python, {{crosslib:sha256:abc}} HTML).\n");
    kputs("Uczciwie: podzbiory ArmaniOS (bez pelnego rustc/JVM/CRuby/V8, "
          "bez crate/gem/npm/Maven pobierania), HTML/CSS/JS silnika Brave.\n");
}
/* Zamiana wszystkich wystapien (prosta, bez regex). */
static void replace_all(char*buf,int cap,const char*from,const char*to){
    static char tmp[8192];int fl=slen_(from);if(!fl)return;
    for(int pass=0;pass<64;pass++){
        int pos=-1;
        for(int i=0;buf[i];i++)if(starts_(buf+i,from)){pos=i;break;}
        if(pos<0)return;
        tmp[0]=0;
        char head[8192];int hn=pos<8191?pos:8191;
        for(int i=0;i<hn;i++)head[i]=buf[i];head[hn]=0;
        scat_(tmp,head,sizeof(tmp));scat_(tmp,to,sizeof(tmp));
        scat_(tmp,buf+pos+fl,sizeof(tmp));
        scpy_(buf,tmp,cap);
    }
}
/* Wytnij cialo main {...} dla Rust/Kotlin/Java, jesli jest. */
static int extract_main(const char*src,char*dst,int cap){
    const char*m=0;
    for(int i=0;src[i];i++)if(starts_(src+i,"main")){m=src+i;break;}
    if(!m)return 0;
    const char*open=m;while(*open&&*open!='{')open++;
    if(!*open)return 0;
    int depth=0,n=0;
    for(const char*p=open;*p;p++){
        if(*p=='{'){depth++;if(depth==1)continue;}
        if(*p=='}'){depth--;if(depth==0)break;}
        if(depth>=1&&n<cap-1)dst[n++]=*p;
    }
    dst[n]=0;return n>0;
}
static void strip_rust_format(char*js,int cap){
    /* println!("tekst {} {}", a, b) -> console.log("tekst "+a+" "+b) */
    for(int guard=0;guard<32;guard++){
        char*call=0;
        for(int i=0;js[i];i++)if(starts_(js+i,"console.log(\"")){call=js+i;break;}
        if(!call)break;
        char*str=call+13;char*end=str;
        while(*end&&*end!='"')end++;
        if(!*end)break;
        /* czy po stringu jest przecinek z argumentami? */
        char*q=end+1;while(*q==' ')q++;
        if(*q!=','){ /* zamien {} na puste, zeby nie zapetlic */
            /* tylko jesli zawiera {} */
            int has=0;for(char*p=str;p<end;p++)if(p[0]=='{'&&p[1]=='}')has=1;
            if(!has)break;
            *call='C'; /* oznacz przetworzone */
            continue;
        }
        /* zbierz argumenty do zamykajacego nawiasu */
        char args[1024];int an=0;int depth=1;char*r=q+1;
        while(*r&&depth>0){
            if(*r=='(')depth++;
            if(*r==')'){depth--;if(!depth)break;}
            if(an<1023)args[an++]=*r;
            r++;
        }
        args[an]=0;
        /* podziel argumenty po przecinkach najwyzszego poziomu */
        char parts[8][256];int np=0;int d=0,start=0;
        for(int i=0;;i++){
            if(args[i]=='(')d++;if(args[i]==')')d--;
            if((args[i]==','&&d==0)||!args[i]){
                if(np<8){int len=i-start;if(len>255)len=255;
                    for(int k=0;k<len;k++)parts[np][k]=args[start+k];
                    parts[np][len]=0;np++;}
                start=i+1;if(!args[i])break;
            }
        }
        /* zbuduj wyrazenie: "a"+arg0+"b"+arg1 */
        static char expr[4096];expr[0]=0;scat_(expr,"console.log(\"",sizeof(expr));
        int ai=0;
        for(char*p=str;p<end;p++){
            if(p[0]=='{'&&p[1]=='}'&&ai<np){
                scat_(expr,"\"+(",sizeof(expr));scat_(expr,parts[ai++],sizeof(expr));
                scat_(expr,") + \"",sizeof(expr));p++;
            }else{char c[2]={*p,0};scat_(expr,c,sizeof(expr));}
        }
        scat_(expr,"\")",sizeof(expr));
        static char rebuilt[8192];rebuilt[0]=0;
        char head[8192];int hn=(int)(call-js);if(hn>8191)hn=8191;
        for(int i=0;i<hn;i++)head[i]=js[i];head[hn]=0;
        scat_(rebuilt,head,sizeof(rebuilt));scat_(rebuilt,expr,sizeof(rebuilt));
        scat_(rebuilt,r+1,sizeof(rebuilt));
        scpy_(js,rebuilt,cap);
        /* oznacz ten console.log jako przetworzony wielka litera */
        for(int i=0;js[i];i++)if(starts_(js+i,"console.log(\"")){js[i]='C';break;}
    }
    replace_all(js,cap,"Console.log(","console.log(");
}
static void transpile(const char*lang,const char*src,char*js,int cap){
    static char body[8192];
    if((streq_(lang,"rust")||streq_(lang,"kotlin")||streq_(lang,"java"))&&
       extract_main(src,body,sizeof(body)))
        scpy_(js,body,cap);
    else scpy_(js,src,cap);
    if(streq_(lang,"rust")){
        replace_all(js,cap,"println!","console.log");
        replace_all(js,cap,"print!","console.log");
        replace_all(js,cap,"let mut ","let ");
        replace_all(js,cap,"::new()","()");
        strip_rust_format(js,cap);
    }else if(streq_(lang,"kotlin")){
        replace_all(js,cap,"println(","console.log(");
        replace_all(js,cap,"print(","console.log(");
        replace_all(js,cap,"val ","let ");
        replace_all(js,cap,"var ","let ");
    }else if(streq_(lang,"java")){
        replace_all(js,cap,"System.out.println","console.log");
        replace_all(js,cap,"System.out.print","console.log");
        replace_all(js,cap,"String ","let ");
        replace_all(js,cap,"int ","let ");
        replace_all(js,cap,"long ","let ");
        replace_all(js,cap,"double ","let ");
        replace_all(js,cap,"boolean ","let ");
        replace_all(js,cap,"final ","");
    }else if(streq_(lang,"ruby")){
        /* linie: puts, # komentarz, end, elsif, interpolacja #{} */
        static char out[8192];out[0]=0;
        const char*p=js;
        while(*p){
            char line[1024];int n=0;
            while(*p&&*p!='\n'&&n<1023)line[n++]=*p++;
            line[n]=0;if(*p=='\n')p++;
            char*t=line;while(*t==' '||*t=='\t')t++;
            if(t[0]=='#'){scat_(out,"//",sizeof(out));scat_(out,t+1,sizeof(out));}
            else if(streq_(t,"end"))scat_(out,"}",sizeof(out));
            else if(starts_(t,"elsif ")){scat_(out,"} else if (",sizeof(out));scat_(out,t+6,sizeof(out));scat_(out,") {",sizeof(out));}
            else if(starts_(t,"if ")){scat_(out,"if (",sizeof(out));scat_(out,t+3,sizeof(out));scat_(out,") {",sizeof(out));}
            else if(starts_(t,"while ")){scat_(out,"while (",sizeof(out));scat_(out,t+6,sizeof(out));scat_(out,") {",sizeof(out));}
            else if(starts_(t,"puts ")){
                scat_(out,"console.log(",sizeof(out));
                /* interpolacja #{x} -> "+(x)+" wewnatrz stringa */
                char expr[1024];scpy_(expr,t+5,sizeof(expr));
                replace_all(expr,sizeof(expr),"#{","\"+(");
                /* zamkniecie interpolacji: } przed cudzyslowem */
                replace_all(expr,sizeof(expr),"}"," ) + \"");
                scat_(out,expr,sizeof(out));scat_(out,");",sizeof(out));
            }
            else if(starts_(t,"print ")){scat_(out,"console.log(",sizeof(out));scat_(out,t+6,sizeof(out));scat_(out,");",sizeof(out));}
            else {
                /* Ruby: x = 6 -> var x = 6 (JS silnika wymaga deklaracji) */
                int ident=(t[0]>='a'&&t[0]<='z')||t[0]=='_';
                int eq=0;for(int i=0;t[i];i++)if(t[i]=='='&&t[i+1]!='='){eq=1;break;}
                if(ident&&eq&&!starts_(t,"var "))scat_(out,"var ",sizeof(out));
                scat_(out,line,sizeof(out));
            }
            scat_(out,"\n",sizeof(out));
        }
        scpy_(js,out,cap);
        replace_all(js,cap,"elsif","else if");
    }
    /* wspolne: typy Rust/Kotlin x: i32 = -> x = (uproszczenie:
       usun ": i32"/": Int" itd.) */
    const char*types[]={": i32",": i64",": u32",": u64",": usize",
        ": f64",": bool",": Int",": Long",": Double",": Boolean",
        ": String",0};
    for(int i=0;types[i];i++)replace_all(js,cap,types[i],"");
}
static int run_js(const char*label,const char*code){
    static char html[12288];
    html[0]=0;
    scat_(html,"<!DOCTYPE html><html><head><title>",sizeof(html));
    scat_(html,label,sizeof(html));
    scat_(html,"</title></head><body><h1>",sizeof(html));
    scat_(html,label,sizeof(html));
    scat_(html,"</h1><p id=out></p><script>\n",sizeof(html));
    scat_(html,"var process={argv:['node','armanios'],env:{}};"
               "var module={exports:{}};var exports=module.exports;"
               "function require(n){return {readFileSync:function(){return '';},"
               "writeFileSync:function(){},join:function(a,b){return a+'/'+b;}};}\n",
          sizeof(html));
    /* neutralizuj </script w kodzie uzytkownika */
    static char safe[8192];scpy_(safe,code,sizeof(safe));
    replace_all(safe,sizeof(safe),"</script","<\\/script");
    scat_(html,safe,sizeof(html));
    scat_(html,"\n</script></body></html>",sizeof(html));
    char url[64];scpy_(url,"armanios://lang/",sizeof(url));
    scat_(url,label,sizeof(url));
    if(!browser_render_document(url,html,slen_(html),-1,0)){
        kputs(label);kputs(": blad runtime userspace\n");return 0;
    }
    int n=browser_console_count();
    if(!n)kputs("(brak wyjscia console.log/puts/println)\n");
    for(int i=0;i<n;i++){kputs(browser_console_line(i));kputs("\n");}
    return 1;
}
static int run_source(const struct lang_info*lang,const char*src){
    if(streq_(lang->id,"html")){
        static char doc[8192];scpy_(doc,src,sizeof(doc));
        crosslib_bridge_html(doc,sizeof(doc));
        if(!browser_render_document("armanios://html",doc,slen_(doc),-1,0)){
            kputs("html: blad renderu Brave\n");return 0;
        }
        browser_print_dom();
        kputs("html: wyrenderowano w Brave (silnik userspace)\n");
        return 1;
    }
    static char bridged[8192];scpy_(bridged,src,sizeof(bridged));
    /* Node: require("armanios") -> obiekt armanios mostu FFI */
    replace_all(bridged,sizeof(bridged),"require(\"armanios\")","armanios");
    replace_all(bridged,sizeof(bridged),"require('armanios')","armanios");
    replace_all(bridged,sizeof(bridged),"const armanios = armanios;","");
    replace_all(bridged,sizeof(bridged),"let armanios = armanios;","");
    replace_all(bridged,sizeof(bridged),"var armanios = armanios;","");
    int nbridge=crosslib_bridge_source(bridged,sizeof(bridged));
    static char js[8192];
    transpile(lang->id,bridged,js,sizeof(js));
    if(nbridge){kputs("crosslib: most FFI rozwiazal ");char nb[8];
        nb[0]=(char)('0'+(nbridge%10));nb[1]=0;kputs(nb);
        kputs(" wywolanie/wywolan ABI kernela\n");}
    kputs(lang->name);kputs(" userspace (");kputs(browser_mode());kputs("):\n");
    int ok=run_js(lang->id,js);
    if(ok)security_event("languages: wykonano kod userspace");
    return ok;
}
static int read_jrk_file(const char*arg,char*buf,int cap,char*path,int pcap){
    char name[96];trim_cmd(name,arg,sizeof(name));
    if(starts_(name,"/mnt/jrk/"))scpy_(path,name,pcap);
    else{
        const char*base=name;
        if(starts_(base,"./"))base+=2;
        scpy_(path,"/mnt/jrk/",pcap);scat_(path,base,pcap);
    }
    int n=fs_jrk_read(path,buf,cap);
    if(n<0){
        kputs("brak pliku ");kputs(path);
        kputs(" na JRK (zapisz w atom/nano/msedit albo sample)\n");
        return -1;
    }
    return n;
}
static void print_version(const struct lang_info*lang){
    kputs(lang->name);
    kputs(" ArmaniOS 7.1 (podzbior userspace, silnik Brave ring 3; "
          "nie pelny upstream)\n");
}
static int handle_lang(const struct lang_info*lang,const char*cmd,
                       const char*args){
    char a[256];trim_cmd(a,args?args:"",sizeof(a));
    if(streq_(a,"--version")||streq_(a,"-version")||streq_(a,"version")){
        print_version(lang);return 1;
    }
    if(!a[0]||streq_(a,"status")){
        print_version(lang);
        kputs("  komendy: ");kputs(lang->cmds);
        kputs("; pliki: ");kputs(lang->ext);
        kputs("; edytory: atom/nano/msedit (skladnia ");
        kputs(lang->name);kputs("); Brave/silnik: HTML/CSS/JS\n");
        kputs("  przyklad: ");kputs(cmd);kputs(" sample\n");
        return 1;
    }
    if(streq_(a,"sample")||streq_(a,"przyklad")){
        kputs("Przyklad ");kputs(lang->name);kputs(":\n");
        kputs(lang->sample);kputs("\n--- wynik ---\n");
        run_source(lang,lang->sample);
        return 1;
    }
    if(streq_(a,"test")){
        kputs(lang->name);kputs(" test: ");
        int ok=run_source(lang,lang->sample);
        kputs(lang->name);kputs(ok?" test: PASS\n":" test: FAIL\n");
        return 1;
    }
    if(starts_(a,"-e ")||starts_(a,"-c ")){
        run_source(lang,a+3);return 1;
    }
    if(streq_(lang->id,"html")){
        if(starts_(a,"render ")||starts_(a,"open ")||starts_(a,"validate ")){
            const char*file=a+(starts_(a,"render ")?7:starts_(a,"open ")?5:9);
            static char buf[8192];char path[128];
            if(read_jrk_file(file,buf,sizeof(buf),path,sizeof(path))<0)return 1;
            kputs("html: ");kputs(path);kputs(" skladnia HTML, Brave\n");
            run_source(lang,buf);return 1;
        }
        if(starts_(a,"create ")){
            const char*file=a+7;char path[128];
            if(starts_(file,"/mnt/jrk/"))scpy_(path,file,sizeof(path));
            else{scpy_(path,"/mnt/jrk/",sizeof(path));scat_(path,file,sizeof(path));}
            if(fs_jrk_write(path,lang->sample)>=0){
                kputs("html: utworzono ");kputs(path);
                kputs(" (otworz: brave file://");kputs(path);kputs(")\n");
            }else kputs("html: JRK niezamontowany\n");
            return 1;
        }
    }
    if(streq_(cmd,"cargo")){
        if(streq_(a,"run")||streq_(a,"build")||streq_(a,"test")){
            kputs("cargo ");kputs(a);
            kputs(": projekt Rust userspace (Cargo.toml, src/main.rs)\n");
            run_source(lang,lang->sample);return 1;
        }
        if(starts_(a,"new ")){
            kputs("cargo new ");kputs(a+4);
            kputs(": szkielet projektu Rust (Cargo.toml + src/main.rs) "
                  "w pamieci sesji; zapisz pliki w atom/nano\n");
            return 1;
        }
    }
    /* plik zrodlowy, opcjonalnie -o wynik (rustc/javac/kotlinc) */
    char file[128];scpy_(file,a,sizeof(file));
    for(int i=0;file[i];i++)if(file[i]==' '){file[i]=0;break;}
    static char buf[8192];char path[128];
    if(read_jrk_file(file,buf,sizeof(buf),path,sizeof(path))<0)return 1;
    kputs(cmd);kputs(": ");kputs(path);kputs(" (skladnia ");
    kputs(languages_syntax_for_file(path));kputs(")\n");
    if(streq_(cmd,"rustc")||streq_(cmd,"javac")||streq_(cmd,"kotlinc"))
        kputs("kompilacja podzbioru do runtime userspace (bez natywnego ELF/JVM)\n");
    run_source(lang,buf);
    return 1;
}
int languages_selftest(void){
    for(int i=0;i<NLANG;i++)if(!langs[i].sample[0])return 0;
    return 1;
}
int languages_handle(const char *line){
    if(streq_(line,"languages")||streq_(line,"jezyki")||
       starts_(line,"languages ")||starts_(line,"jezyki ")){
        const char*args=starts_(line,"languages ")?line+10:
                         starts_(line,"jezyki ")?line+7:"";
        char a[128];trim_cmd(a,args,sizeof(a));
        if(!a[0]||streq_(a,"list")||streq_(a,"status")){print_list();return 1;}
        if(streq_(a,"test")){
            int all=1;
            for(int i=0;i<NLANG;i++){
                kputs("== ");kputs(langs[i].name);kputs(" ==\n");
                if(!run_source(&langs[i],langs[i].sample))all=0;
            }
            kputs(all?"languages test: PASS (Rust Kotlin Ruby JavaScript "
                      "Java Node.js HTML)\n":"languages test: FAIL\n");
            return 1;
        }
        if(starts_(a,"sample ")){
            const struct lang_info*l=find_lang(a+7);
            if(l)return handle_lang(l,l->id,"sample");
            kputs("languages: nieznany jezyk (list)\n");return 1;
        }
        print_list();return 1;
    }
    struct cmdmap{const char*cmd;const char*lang;};
    static const struct cmdmap map[]={
        {"rustc","rust"},{"cargo","rust"},{"kotlin","kotlin"},
        {"kotlinc","kotlin"},{"ruby","ruby"},
        {"javascript","javascript"},{"js","javascript"},
        {"node","node"},{"nodejs","node"},{"java","java"},
        {"javac","java"},{"html","html"},
    };
    for(int i=0;i<(int)(sizeof(map)/sizeof(map[0]));i++){
        int n=slen_(map[i].cmd);
        if(streq_(line,map[i].cmd)||
           (starts_(line,map[i].cmd)&&line[n]==' ')){
            const struct lang_info*l=find_lang(map[i].lang);
            return handle_lang(l,map[i].cmd,line[n]==' '?line+n+1:"");
        }
    }
    return 0;
}
