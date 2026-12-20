/* Natywny Python ArmaniOS (kernel 1.3).
   Interpreter podzbioru Pythona napisany w C i wbudowany w kernel:
   zmienne, print, if/elif/else, while, for, def/return, listy,
   slowniki, importy. Biblioteki standardowe (podzbior): math,
   random, time, os, sys, json, string oraz modul systemowy
   armanios (getit/agents/security/desktop/shell z uprawnieniami
   shella/agenta). To NIE jest pelny CPython - kernel jest w C,
   Python jest natywnym jezykiem skryptowym systemu. Liczby
   zmiennoprzecinkowe: stale przecinkowe x1000 (bez FPU/SSE). */
#include "python.h"
#include "agentlib.h"
#include "arch.h"
#include "drivers.h"
#include "vfs.h"
#include "fs.h"
#include "users.h"
#include "getit.h"
#include "programs.h"
#include "libs.h"
#include "crosslib.h"

typedef long long i64;
typedef unsigned long long u64;

static int streq(const char *a,const char *b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int starts(const char *s,const char *p){while(*p){if(*s++!=*p++)return 0;}return 1;}
static int slen(const char *s){int n=0;while(s[n])n++;return n;}
static void scpy(char *d,const char *s,int m){int i=0;while(s[i]&&i<m-1){d[i]=s[i];i++;}d[i]=0;}
static void scat(char *d,const char *s,int m){int n=slen(d);scpy(d+n,s,m-n);}
static int isdig(char c){return c>='0'&&c<='9';}
static int isalpha_(char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||c=='_';}
static void num_str(char *dst,i64 v){
    char tmp[24];int n=0,neg=v<0;u64 u=neg?(u64)(-v):(u64)v;
    if(!u)tmp[n++]='0';
    while(u){u64 q=0;unsigned rem=0;
        for(int i=63;i>=0;i--){rem=(rem<<1)|(unsigned)((u>>i)&1);
            if(rem>=10){rem-=10;q|=(u64)1<<i;}}
        tmp[n++]=(char)('0'+rem);u=q;}
    int i=0;if(neg)dst[i++]='-';
    while(n)dst[i++]=tmp[--n];dst[i]=0;
}
static i64 divmod_i(i64 a,i64 b,int mod){
    if(!b)return 0;int neg=(a<0)!=(b<0);u64 ua=a<0?(u64)(-a):(u64)a;
    u64 ub=b<0?(u64)(-b):(u64)b;u64 q=0,r=0;
    for(int i=63;i>=0;i--){r=(r<<1)|((ua>>i)&1);
        if(r>=ub){r-=ub;q|=(u64)1<<i;}}
    if(mod){i64 rr=(i64)r;return a<0?-rr:rr;}
    return neg?-(i64)q:(i64)q;
}

/* ---------- wartosci ---------- */
enum{T_NONE,T_INT,T_DEC,T_STR,T_LIST,T_DICT,T_BOOL,T_MOD};
struct Val{int t;i64 i;char *s;int idx;};
#define MAXLISTS 64
#define MAXDICTS 32
static struct Val lists[MAXLISTS][32];static int list_len[MAXLISTS],nlists;
static char dict_keys[MAXDICTS][16][32];static struct Val dict_vals[MAXDICTS][16];
static int dict_len[MAXDICTS],ndicts;
static char strpool[16384];static int strused;
static char *str_dup(const char *s,int n){
    if(strused+n+1>=(int)sizeof(strpool))return (char*)"";
    char *d=strpool+strused;for(int i=0;i<n;i++)d[i]=s[i];d[n]=0;
    strused+=n+1;return d;
}
static struct Val vint(i64 v){struct Val x={T_INT,v,0,-1};return x;}
static struct Val vdec(i64 v){struct Val x={T_DEC,v,0,-1};return x;}
static struct Val vbool(int v){struct Val x={T_BOOL,v,0,-1};return x;}
static struct Val vnone(void){struct Val x={T_NONE,0,0,-1};return x;}
static struct Val vstr(const char *s){struct Val x={T_STR,0,str_dup(s,slen(s)),-1};return x;}
static struct Val vmod(const char *s){struct Val x={T_MOD,0,str_dup(s,slen(s)),-1};return x;}
static struct Val vlist(void){
    if(nlists>=MAXLISTS)return vnone();
    int id=nlists++;list_len[id]=0;
    struct Val x={T_LIST,0,0,id};return x;
}
static struct Val vdict(void){
    if(ndicts>=MAXDICTS)return vnone();
    int id=ndicts++;dict_len[id]=0;
    struct Val x={T_DICT,0,0,id};return x;
}
static i64 to_dec(struct Val v){return v.t==T_DEC?v.i:v.i*1000;}
static int truthy(struct Val v){
    if(v.t==T_NONE)return 0;
    if(v.t==T_STR)return v.s&&v.s[0];
    if(v.t==T_LIST)return list_len[v.idx]>0;
    if(v.t==T_DICT)return dict_len[v.idx]>0;
    return v.i!=0;
}
static void val_str(struct Val v,char *dst,int max);
static void val_repr(struct Val v,char *dst,int max){
    if(v.t==T_STR){scpy(dst,"'",max);scat(dst,v.s,max);scat(dst,"'",max);}
    else val_str(v,dst,max);
}
static void val_str(struct Val v,char *dst,int max){
    char nb[32];
    switch(v.t){
    case T_NONE:scpy(dst,"None",max);break;
    case T_BOOL:scpy(dst,v.i?"True":"False",max);break;
    case T_INT:num_str(dst,v.i);break;
    case T_DEC:{i64 a=v.i<0?-v.i:v.i;num_str(nb,divmod_i(a,1000,0));
        scpy(dst,v.i<0?"-":"",max);scat(dst,nb,max);scat(dst,".",max);
        i64 f=divmod_i(a,1000,1);
        char fb[8];fb[0]=(char)('0'+divmod_i(f,100,0));
        fb[1]=(char)('0'+divmod_i(divmod_i(f,100,1),10,0));
        fb[2]=(char)('0'+divmod_i(f,10,1));fb[3]=0;
        int l=3;while(l>1&&fb[l-1]=='0')fb[--l]=0;
        scat(dst,fb,max);break;}
    case T_STR:case T_MOD:scpy(dst,v.s?v.s:"",max);break;
    case T_LIST:{scpy(dst,"[",max);
        for(int i=0;i<list_len[v.idx];i++){char b[96];
            val_repr(lists[v.idx][i],b,sizeof(b));
            if(i)scat(dst,", ",max);scat(dst,b,max);}
        scat(dst,"]",max);break;}
    case T_DICT:{scpy(dst,"{",max);
        for(int i=0;i<dict_len[v.idx];i++){char b[96];
            if(i)scat(dst,", ",max);
            scat(dst,"'",max);scat(dst,dict_keys[v.idx][i],max);
            scat(dst,"': ",max);
            val_repr(dict_vals[v.idx][i],b,sizeof(b));scat(dst,b,max);}
        scat(dst,"}",max);break;}
    default:scpy(dst,"?",max);
    }
}

/* ---------- srodowisko ---------- */
#define MAXVARS 96
static char var_names[MAXVARS][32];static struct Val var_vals[MAXVARS];
static int nvars;
static int var_find(const char *name){
    for(int i=0;i<nvars;i++)if(streq(var_names[i],name))return i;
    return -1;
}
static void var_set(const char *name,struct Val v){
    int i=var_find(name);
    if(i<0){if(nvars>=MAXVARS)return;i=nvars++;scpy(var_names[i],name,32);}
    var_vals[i]=v;
}
struct Func{char name[32];char params[6][32];int nparams;int body_start,body_end;};
static struct Func funcs[16];static int nfuncs;
static char *src_lines[160];static int src_indent[160],nlines;
static int py_error;
static void py_err(const char *kind,const char *msg){
    if(!py_error){kputs(kind);kputs(": ");kputs(msg);kputs("\n");}
    py_error=1;
}
static unsigned rng_state=12345;
static unsigned rng_next(void){
    rng_state=rng_state*1103515245+12345;return (rng_state>>16)&0x7fff;
}

/* ---------- parser wyrazen ---------- */
static const char *ep;
static void skip_ws(void){while(*ep==' '||*ep=='\t')ep++;}
static struct Val parse_expr(void);
static struct Val call_named(const char *mod,const char *name,
                             struct Val *args,int nargs,struct Val self,int has_self);
static int parse_args(struct Val *args,int max){
    int n=0;skip_ws();
    if(*ep==')'){ep++;return 0;}
    while(n<max){
        args[n++]=parse_expr();skip_ws();
        if(*ep==','){ep++;continue;}
        break;
    }
    skip_ws();if(*ep==')')ep++;
    return n;
}
static struct Val parse_primary(void){
    skip_ws();
    if(*ep=='('){ep++;struct Val v=parse_expr();skip_ws();
        if(*ep==')')ep++;return v;}
    if(*ep=='['){ep++;struct Val l=vlist();skip_ws();
        if(*ep!=']'){for(;;){struct Val e=parse_expr();
            if(list_len[l.idx]<32)lists[l.idx][list_len[l.idx]++]=e;
            skip_ws();if(*ep==','){ep++;continue;}break;}}
        skip_ws();if(*ep==']')ep++;return l;}
    if(*ep=='{'){ep++;struct Val d=vdict();skip_ws();
        if(*ep!='}'){for(;;){struct Val k=parse_expr();skip_ws();
            if(*ep==':')ep++;struct Val val=parse_expr();
            char kb[32];val_str(k,kb,sizeof(kb));
            int id=d.idx;
            if(dict_len[id]<16){scpy(dict_keys[id][dict_len[id]],kb,32);
                dict_vals[id][dict_len[id]++]=val;}
            skip_ws();if(*ep==','){ep++;continue;}break;}}
        skip_ws();if(*ep=='}')ep++;return d;}
    if(*ep=='"'||*ep=='\''){
        char q=*ep++;char buf[256];int n=0;
        while(*ep&&*ep!=q&&n<255){
            if(*ep=='\\'&&ep[1]){ep++;
                buf[n++]=*ep=='n'?'\n':*ep=='t'?'\t':*ep;ep++;}
            else buf[n++]=*ep++;
        }
        if(*ep==q)ep++;buf[n]=0;return vstr(buf);
    }
    if(isdig(*ep)||(*ep=='.'&&isdig(ep[1]))){
        i64 v=0;int dec=0,frac=0,fd=0;
        while(isdig(*ep)){v=v*10+(*ep-'0');ep++;}
        if(*ep=='.'&&isdig(ep[1])){dec=1;ep++;
            while(isdig(*ep)&&fd<3){frac=frac*10+(*ep-'0');fd++;ep++;}
            while(isdig(*ep))ep++;
            while(fd<3){frac*=10;fd++;}
        }
        return dec?vdec(v*1000+frac):vint(v);
    }
    if(isalpha_(*ep)){
        char name[40];int n=0;
        while((isalpha_(*ep)||isdig(*ep))&&n<39)name[n++]=*ep++;
        name[n]=0;
        if(streq(name,"True"))return vbool(1);
        if(streq(name,"False"))return vbool(0);
        if(streq(name,"None"))return vnone();
        skip_ws();
        if(*ep=='('){ep++;struct Val args[8];
            int na=parse_args(args,8);
            return call_named(0,name,args,na,vnone(),0);}
        int i=var_find(name);
        if(i<0){py_err("NameError",name);return vnone();}
        return var_vals[i];
    }
    if(*ep)ep++;
    return vnone();
}
static struct Val parse_postfix(void){
    struct Val v=parse_primary();
    for(;;){
        skip_ws();
        if(*ep=='['){ep++;struct Val ix=parse_expr();skip_ws();
            if(*ep==']')ep++;
            if(v.t==T_LIST){i64 i=ix.i;if(i<0)i+=list_len[v.idx];
                v=(i>=0&&i<list_len[v.idx])?lists[v.idx][i]:vnone();}
            else if(v.t==T_STR){i64 i=ix.i;int l=slen(v.s);
                if(i<0)i+=l;char b[2]={0,0};
                if(i>=0&&i<l)b[0]=v.s[i];v=vstr(b);}
            else if(v.t==T_DICT){char kb[32];val_str(ix,kb,sizeof(kb));
                int id=v.idx;v=vnone();
                for(int i=0;i<dict_len[id];i++)
                    if(streq(dict_keys[id][i],kb))v=dict_vals[id][i];
            }
            continue;
        }
        if(*ep=='.'){
            ep++;char attr[40];int n=0;
            while((isalpha_(*ep)||isdig(*ep))&&n<39)attr[n++]=*ep++;
            attr[n]=0;skip_ws();
            if(*ep=='('){ep++;struct Val args[8];
                int na=parse_args(args,8);
                if(v.t==T_MOD)v=call_named(v.s,attr,args,na,vnone(),0);
                else v=call_named(0,attr,args,na,v,1);
            }else{
                v=call_named(v.t==T_MOD?v.s:0,attr,0,0,v,v.t!=T_MOD);
            }
            continue;
        }
        break;
    }
    return v;
}
static struct Val apply_op(const char *op,struct Val a,struct Val b){
    if(streq(op,"+")&&a.t==T_STR&&b.t==T_STR){
        char buf[512];scpy(buf,a.s,sizeof(buf));scat(buf,b.s,sizeof(buf));
        return vstr(buf);
    }
    if(streq(op,"+")&&a.t==T_LIST&&b.t==T_LIST){
        struct Val l=vlist();
        for(int i=0;i<list_len[a.idx]&&list_len[l.idx]<32;i++)
            lists[l.idx][list_len[l.idx]++]=lists[a.idx][i];
        for(int i=0;i<list_len[b.idx]&&list_len[l.idx]<32;i++)
            lists[l.idx][list_len[l.idx]++]=lists[b.idx][i];
        return l;
    }
    if(streq(op,"*")&&a.t==T_STR&&b.t==T_INT){
        char buf[512];buf[0]=0;
        for(i64 i=0;i<b.i&&i<20;i++)scat(buf,a.s,sizeof(buf));
        return vstr(buf);
    }
    if(a.t==T_DEC||b.t==T_DEC||streq(op,"/")){
        i64 x=to_dec(a),y=to_dec(b);
        if(streq(op,"+"))return vdec(x+y);
        if(streq(op,"-"))return vdec(x-y);
        if(streq(op,"*"))return vdec(divmod_i(x*y,1000,0));
        if(streq(op,"/"))return y?vdec(divmod_i(x*1000,y,0)):vnone();
        if(streq(op,"=="))return vbool(x==y);
        if(streq(op,"!="))return vbool(x!=y);
        if(streq(op,"<"))return vbool(x<y);
        if(streq(op,">"))return vbool(x>y);
        if(streq(op,"<="))return vbool(x<=y);
        if(streq(op,">="))return vbool(x>=y);
    }
    if(streq(op,"==")){
        if(a.t==T_STR&&b.t==T_STR)return vbool(streq(a.s,b.s));
        return vbool(a.t==b.t&&a.i==b.i);
    }
    if(streq(op,"!="))return vbool(!truthy(apply_op("==",a,b)));
    if(streq(op,"<"))return vbool(a.i<b.i);
    if(streq(op,">"))return vbool(a.i>b.i);
    if(streq(op,"<="))return vbool(a.i<=b.i);
    if(streq(op,">="))return vbool(a.i>=b.i);
    if(streq(op,"+"))return vint(a.i+b.i);
    if(streq(op,"-"))return vint(a.i-b.i);
    if(streq(op,"*"))return vint(a.i*b.i);
    if(streq(op,"//"))return vint(divmod_i(a.i,b.i,0));
    if(streq(op,"%"))return vint(divmod_i(a.i,b.i,1));
    if(streq(op,"**")){i64 r=1;for(i64 i=0;i<b.i&&i<30;i++)r*=a.i;return vint(r);}
    return vnone();
}
static struct Val parse_unary(void){
    skip_ws();
    if(starts(ep,"not ")){ep+=4;return vbool(!truthy(parse_unary()));}
    if(*ep=='-'){ep++;struct Val v=parse_unary();
        return v.t==T_DEC?vdec(-v.i):vint(-v.i);}
    if(*ep=='+'){ep++;return parse_unary();}
    return parse_postfix();
}
static struct Val parse_mul(void){
    struct Val a=parse_unary();
    for(;;){skip_ws();
        if(starts(ep,"**")){ep+=2;a=apply_op("**",a,parse_unary());}
        else if(starts(ep,"//")){ep+=2;a=apply_op("//",a,parse_unary());}
        else if(*ep=='*'||*ep=='/'||*ep=='%'){
            char op[2]={*ep,0};ep++;a=apply_op(op,a,parse_unary());
        }else break;
    }
    return a;
}
static struct Val parse_add(void){
    struct Val a=parse_mul();
    for(;;){skip_ws();
        if(*ep=='+'||*ep=='-'){char op[2]={*ep,0};ep++;
            a=apply_op(op,a,parse_mul());}
        else break;
    }
    return a;
}
static struct Val parse_cmp(void){
    struct Val a=parse_add();
    for(;;){skip_ws();
        const char *ops[]={"==","!=","<=",">=","<",">"};
        int hit=0;
        for(int i=0;i<6;i++)if(starts(ep,ops[i])){
            ep+=slen(ops[i]);a=apply_op(ops[i],a,parse_add());hit=1;break;}
        if(!hit)break;
    }
    return a;
}
static struct Val parse_expr(void){
    struct Val a=parse_cmp();
    for(;;){skip_ws();
        if(starts(ep,"and ")){ep+=4;struct Val b=parse_cmp();
            a=truthy(a)?b:a;}
        else if(starts(ep,"or ")){ep+=3;struct Val b=parse_cmp();
            a=truthy(a)?a:b;}
        else break;
    }
    return a;
}
static struct Val eval_str(const char *s){
    const char *save=ep;ep=s;struct Val v=parse_expr();ep=save;return v;
}

/* ---------- biblioteki i funkcje wbudowane ---------- */
static int exec_block(int start,int end,int indent,struct Val *ret);
static int shell_cmd_str(const char *prefix,const char *arg){
    char buf[160];scpy(buf,prefix,sizeof(buf));
    if(arg&&arg[0]){scat(buf," ",sizeof(buf));scat(buf,arg,sizeof(buf));}
    return shell_execute(buf)?0:1;
}
static struct Val call_named(const char *mod,const char *name,
                             struct Val *args,int nargs,struct Val self,int has_self){
    char buf[256];
    /* metody listy/slownika/stringa */
    if(has_self){
        if(self.t==T_LIST&&streq(name,"append")&&nargs>=1){
            if(list_len[self.idx]<32)lists[self.idx][list_len[self.idx]++]=args[0];
            return vnone();
        }
        if(self.t==T_DICT&&streq(name,"keys")){
            struct Val l=vlist();
            for(int i=0;i<dict_len[self.idx];i++)
                lists[l.idx][list_len[l.idx]++]=vstr(dict_keys[self.idx][i]);
            return l;
        }
        if(self.t==T_DICT&&streq(name,"get")&&nargs>=1){
            char kb[32];val_str(args[0],kb,sizeof(kb));
            for(int i=0;i<dict_len[self.idx];i++)
                if(streq(dict_keys[self.idx][i],kb))
                    return dict_vals[self.idx][i];
            return nargs>1?args[1]:vnone();
        }
        if(self.t==T_STR&&streq(name,"upper")){
            scpy(buf,self.s,sizeof(buf));
            for(int i=0;buf[i];i++)if(buf[i]>='a'&&buf[i]<='z')buf[i]-=32;
            return vstr(buf);
        }
        if(self.t==T_STR&&streq(name,"lower")){
            scpy(buf,self.s,sizeof(buf));
            for(int i=0;buf[i];i++)if(buf[i]>='A'&&buf[i]<='Z')buf[i]+=32;
            return vstr(buf);
        }
        if(self.t==T_STR&&streq(name,"split")){
            struct Val l=vlist();char tmp[256];scpy(tmp,self.s,sizeof(tmp));
            char sep=nargs&&args[0].t==T_STR?args[0].s[0]:' ';
            char *p=tmp;
            while(*p&&list_len[l.idx]<32){
                while(*p==sep)p++;if(!*p)break;
                char *st=p;while(*p&&*p!=sep)p++;
                if(*p)*p++=0;
                lists[l.idx][list_len[l.idx]++]=vstr(st);
            }
            return l;
        }
        if(self.t==T_STR&&streq(name,"join")&&nargs>=1&&args[0].t==T_LIST){
            buf[0]=0;
            for(int i=0;i<list_len[args[0].idx];i++){
                if(i)scat(buf,self.s,sizeof(buf));
                char b[96];val_str(lists[args[0].idx][i],b,sizeof(b));
                scat(buf,b,sizeof(buf));
            }
            return vstr(buf);
        }
        py_err("AttributeError",name);return vnone();
    }
    if(mod){
        if(streq(mod,"math")){
            if(streq(name,"pi"))return vdec(3142);
            if(streq(name,"e"))return vdec(2718);
            if(nargs<1)return vnone();
            i64 x=to_dec(args[0]);
            if(streq(name,"sqrt")){
                if(x<0)return vnone();
                if(x==0)return vdec(0);
                i64 lo=0,hi=x>1000?x:1000;
                while(lo<hi){i64 mid=divmod_i(lo+hi+1,2,0);
                    if(divmod_i(mid*mid,1000,0)<=x)lo=mid;else hi=mid-1;}
                return vdec(lo);
            }
            if(streq(name,"floor"))return vint(divmod_i(x,1000,0));
            if(streq(name,"ceil"))return vint(divmod_i(x+999,1000,0));
            if(streq(name,"fabs")||streq(name,"abs"))
                return vdec(x<0?-x:x);
            if(streq(name,"sin")||streq(name,"cos")){
                /* szereg Taylora, x w radianach x1000 */
                i64 t=x;
                if(streq(name,"cos"))t=x; /* cos przez sin(pi/2-x) nizej */
                i64 a=streq(name,"sin")?x:1571-x;
                i64 term=a,sum=a;
                for(int k=1;k<6;k++){
                    term=divmod_i(term*a,1000,0);
                    term=divmod_i(term*a,1000,0);
                    term=-divmod_i(term,(2*k)*(2*k+1),0);
                    sum+=term;
                }
                (void)t;return vdec(sum);
            }
            if(streq(name,"pow")&&nargs>=2){
                struct Val r=vint(1);
                for(i64 i=0;i<args[1].i&&i<30;i++)
                    r=apply_op("*",r,args[0]);
                return r;
            }
        }
        if(streq(mod,"random")){
            if(streq(name,"seed")&&nargs>=1){rng_state=(unsigned)args[0].i;return vnone();}
            if(streq(name,"randint")&&nargs>=2){
                i64 lo=args[0].i,hi=args[1].i;
                if(hi<lo)return vint(lo);
                return vint(lo+divmod_i(rng_next(),hi-lo+1,1));
            }
            if(streq(name,"random"))return vdec(divmod_i(rng_next(),33,0));
            if(streq(name,"choice")&&nargs>=1&&args[0].t==T_LIST&&list_len[args[0].idx])
                return lists[args[0].idx][divmod_i(rng_next(),list_len[args[0].idx],1)];
        }
        if(streq(mod,"time")){
            if(streq(name,"time"))return vint((i64)drivers_uptime_seconds());
            if(streq(name,"sleep"))return vnone();
            if(streq(name,"ctime")||streq(name,"strftime")){
                char dt[32];
                if(drivers_datetime_str(dt,sizeof(dt)))return vstr(dt);
                return vstr("");
            }
        }
        if(streq(mod,"os")){
            if(streq(name,"getcwd"))return vstr(vfs_cwd());
            if(streq(name,"listdir")){
                const char *path=nargs&&args[0].t==T_STR?args[0].s:vfs_cwd();
                struct Val l=vlist();
                if(starts(path,"/mnt/jrk")){
                    char names[24][32];int n=fs_jrk_list(path,names,24);
                    for(int i=0;i<n;i++)lists[l.idx][list_len[l.idx]++]=vstr(names[i]);
                    return l;
                }
                char names[32][32];int n=vfs_list(path,names,32);
                for(int i=0;i<n&&list_len[l.idx]<32;i++)
                    lists[l.idx][list_len[l.idx]++]=vstr(names[i]);
                if(streq(path,"/bin")){
                    /* programy /bin dopisuje rejestr users przez which;
                       tu zwracamy katalogi/pliki z vfs + znane programy */
                    const char *extra[]={"python","getit","agents","brave","snake","desktop","window"};
                    for(int i=0;i<7&&list_len[l.idx]<32;i++)
                        lists[l.idx][list_len[l.idx]++]=vstr(extra[i]);
                }
                return l;
            }
            if(streq(name,"system")&&nargs>=1){
                char b[128];val_str(args[0],b,sizeof(b));
                return vint(shell_execute(b)?0:1);
            }
            if(streq(name,"name"))return vstr("armanios");
        }
        if(streq(mod,"sys")){
            if(streq(name,"version"))return vstr("ArmaniOS Python 1.3 (podzbior, kernel C)");
            if(streq(name,"platform"))return vstr(arch_name());
            if(streq(name,"argv")){struct Val l=vlist();
                lists[l.idx][list_len[l.idx]++]=vstr("python");return l;}
        }
        if(streq(mod,"json")){
            if(streq(name,"dumps")&&nargs>=1){
                char b[256];val_str(args[0],b,sizeof(b));
                /* zamien ' na " dla JSON */
                for(int i=0;b[i];i++)if(b[i]=='\'')b[i]='"';
                return vstr(b);
            }
            if(streq(name,"loads")&&nargs>=1&&args[0].t==T_STR){
                char tmp[256];scpy(tmp,args[0].s,sizeof(tmp));
                return eval_str(tmp);
            }
        }
        if(streq(mod,"string")){
            if(streq(name,"ascii_letters"))
                return vstr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
            if(streq(name,"digits"))return vstr("0123456789");
            if(streq(name,"ascii_lowercase"))return vstr("abcdefghijklmnopqrstuvwxyz");
        }
        if(streq(mod,"armanios")){
            /* Biblioteki zarzadzania systemem dla agentow AI:
               kazda dziedzina z rejestru agentlib, wykonanie
               przez shell + bramke uprawnien agenta i audyt. */
            char b[128];b[0]=0;
            if(nargs>=1)val_str(args[0],b,sizeof(b));
            if(streq(name,"version"))return vstr(KERNEL_VERSION);
            if(streq(name,"libs")&&nargs<1){
                /* biblioteki systemowe (komenda libs) */
                struct Val l=vlist();
                for(int i=0;i<libs_count()&&list_len[l.idx]<32;i++)
                    lists[l.idx][list_len[l.idx]++]=
                        vstr(libs_get(i)->name);
                return l;
            }
            if(streq(name,"help")){
                return vint(shell_cmd_str("agents lib",b));
            }
            if(streq(name,"shell"))return vint(shell_execute(b)?0:1);
            /* biblioteki cross-jezykowe: armanios.sha256("abc"),
               armanios.crosslib("crc32","123456789") - to samo ABI */
            if(streq(name,"crosslib")&&nargs>=1){
                char a2[256];a2[0]=0;
                if(nargs>=2)val_str(args[1],a2,sizeof(a2));
                char a3[256];a3[0]=0;
                if(nargs>=3)val_str(args[2],a3,sizeof(a3));
                char out[512];
                if(crosslib_call(b,a2,a3,out,sizeof(out))<0)
                    return vnone();
                return vstr(out);
            }
            if(crosslib_find(name)){
                char a2[256];a2[0]=0;
                if(nargs>=2)val_str(args[1],a2,sizeof(a2));
                char out[512];
                if(crosslib_call(name,b,a2,out,sizeof(out))<0)
                    return vnone();
                return vstr(out);
            }
            const struct agent_lib *lib=agentlib_find(name);
            if(lib)return vint(shell_cmd_str(lib->base,b));
        }

        if(streq(mod,"hashlib")&&nargs>=1){
            char b[256];val_str(args[0],b,sizeof(b));
            char hex[65];
            if(streq(name,"sha256")){
                lib_sha256_hex((const unsigned char*)b,slen(b),hex);
                return vstr(hex);
            }
            if(streq(name,"md5")){
                lib_md5_hex((const unsigned char*)b,slen(b),hex);
                return vstr(hex);
            }
            if(streq(name,"sha1")){
                unsigned char d[20];
                lib_sha1((const unsigned char*)b,slen(b),d);
                lib_hex(d,20,hex,sizeof(hex));
                return vstr(hex);
            }
            if(streq(name,"sha256_file")){
                static unsigned char fb[8192];
                char path[128];
                if(starts(b,"/mnt/jrk/"))scpy(path,b,sizeof(path));
                else{scpy(path,"/mnt/jrk/",sizeof(path));
                     scat(path,b,sizeof(path));}
                int len=fs_jrk_read_bin(path,fb,sizeof(fb));
                if(len<0)return vstr("");
                lib_sha256_hex(fb,len,hex);
                return vstr(hex);
            }
        }
        if(streq(mod,"base64")&&nargs>=1){
            char b[256];val_str(args[0],b,sizeof(b));
            if(streq(name,"b64encode")){
                char out[384];
                if(lib_base64_encode((const unsigned char*)b,
                                     slen(b),out,sizeof(out))<0)
                    return vstr("");
                return vstr(out);
            }
            if(streq(name,"b64decode")){
                unsigned char out[256];
                int n=lib_base64_decode(b,out,sizeof(out)-1);
                if(n<0)return vstr("");
                out[n]=0;
                return vstr((const char*)out);
            }
        }
        if(streq(mod,"sqlite3")){
            /* libsqlite KV: set/get/delete/count/save/load */
            char b[128];b[0]=0;
            if(nargs>=1)val_str(args[0],b,sizeof(b));
            if(streq(name,"set")&&nargs>=2){
                char v[128];val_str(args[1],v,sizeof(v));
                return vint(lib_kv_set(b,v));
            }
            if(streq(name,"get")){
                char v[128];
                if(lib_kv_get(b,v,sizeof(v)))return vstr(v);
                return vnone();
            }
            if(streq(name,"delete"))return vint(lib_kv_del(b));
            if(streq(name,"count"))return vint(lib_kv_count());
            if(streq(name,"save"))
                return vint(lib_kv_save(b[0]?b:
                                        "/mnt/jrk/libsqlite.db"));
            if(streq(name,"load"))
                return vint(lib_kv_load(b[0]?b:
                                        "/mnt/jrk/libsqlite.db"));
        }
        if(streq(mod,"urllib")&&nargs>=1){
            char b[192];val_str(args[0],b,sizeof(b));
            if(streq(name,"get")||streq(name,"urlopen")){
                static char body[4096];
                int status=0;
                int len=starts(b,"https://")
                    ? lib_ssl_https_get(b,body,sizeof(body),&status)
                    : lib_net_http_get(b,body,sizeof(body),&status);
                if(len<0){
                    kputs("urllib: blad pobrania (siec? net dhcp)\n");
                    return vstr("");
                }
                body[len<4095?len:4095]=0;
                return vstr(body);
            }
        }
        if(streq(mod,"ssl")){
            if(streq(name,"version"))return vstr(lib_ssl_version());
            if(streq(name,"get")&&nargs>=1){
                char b[192];val_str(args[0],b,sizeof(b));
                static char body[4096];
                int status=0;
                int len=lib_ssl_https_get(b,body,sizeof(body),
                                          &status);
                if(len<0)return vstr("");
                body[len<4095?len:4095]=0;
                return vstr(body);
            }
        }
        if(streq(mod,"socket")){
            if(streq(name,"open")&&nargs>=2){
                char b[128];val_str(args[0],b,sizeof(b));
                return vint(lib_socket_open(b,(int)args[1].i));
            }
            if(streq(name,"send")&&nargs>=1){
                char b[256];val_str(args[0],b,sizeof(b));
                return vint(lib_socket_send(
                    (const unsigned char*)b,slen(b)));
            }
            if(streq(name,"recv")){
                static unsigned char rb[1024];
                int n=lib_socket_recv(rb,sizeof(rb)-1,2000);
                if(n<=0)return vstr("");
                rb[n]=0;
                return vstr((const char*)rb);
            }
            if(streq(name,"close")){lib_socket_close();return vnone();}
        }
        if(streq(mod,"xml")&&nargs>=1){
            char b[256];val_str(args[0],b,sizeof(b));
            char out[128];
            if(streq(name,"root")){
                if(lib_xml_root(b,out,sizeof(out)))return vstr(out);
                return vstr("");
            }
            if(streq(name,"valid"))return vint(lib_xml_valid(b));
            if(nargs>=2){
                char tag[64];val_str(args[1],tag,sizeof(tag));
                if(streq(name,"text")){
                    if(lib_xml_text(b,tag,out,sizeof(out)))
                        return vstr(out);
                    return vstr("");
                }
                if(streq(name,"count"))
                    return vint(lib_xml_count(b,tag));
            }
        }
        if(streq(mod,"image")&&nargs>=1){
            char b[128];val_str(args[0],b,sizeof(b));
            if(streq(name,"info")){
                static unsigned char fb[8192];
                char path[160];
                if(starts(b,"/mnt/jrk/"))scpy(path,b,sizeof(path));
                else{scpy(path,"/mnt/jrk/",sizeof(path));
                     scat(path,b,sizeof(path));}
                int len=fs_jrk_read_bin(path,fb,sizeof(fb));
                if(len<0)return vstr("");
                struct lib_image_info info;
                if(!lib_image_parse(fb,len,&info))return vstr("?");
                char out[64];
                lib_snprintf(out,sizeof(out),"%s %dx%d",
                             info.format,info.width,info.height);
                return vstr(out);
            }
        }
        if(pip_is_installed(mod)){
            if(streq(name,"__version__")||streq(name,"version"))
                return vstr(pip_module_version(mod));
            if(streq(name,"help")||streq(name,"__doc__"))
                return vstr(pip_module_desc(mod));
            py_err("AttributeError",name);return vnone();
        }
        py_err("AttributeError",name);return vnone();
    }
    /* funkcje wbudowane */
    if(streq(name,"print")){
        for(int i=0;i<nargs;i++){char b[256];
            val_str(args[i],b,sizeof(b));
            if(i)kputs(" ");kputs(b);}
        kputs("\n");return vnone();
    }
    if(streq(name,"len")&&nargs>=1){
        struct Val v=args[0];
        if(v.t==T_STR)return vint(slen(v.s));
        if(v.t==T_LIST)return vint(list_len[v.idx]);
        if(v.t==T_DICT)return vint(dict_len[v.idx]);
        return vint(0);
    }
    if(streq(name,"str")&&nargs>=1){char b[256];val_str(args[0],b,sizeof(b));return vstr(b);}
    if(streq(name,"int")&&nargs>=1){
        if(args[0].t==T_STR){i64 v=0;int neg=0;const char *p=args[0].s;
            if(*p=='-'){neg=1;p++;}
            while(isdig(*p)){v=v*10+(*p-'0');p++;}
            return vint(neg?-v:v);}
        return vint(args[0].t==T_DEC?divmod_i(args[0].i,1000,0):args[0].i);
    }
    if(streq(name,"range")){
        i64 lo=0,hi=0,step=1;
        if(nargs==1)hi=args[0].i;
        else if(nargs>=2){lo=args[0].i;hi=args[1].i;
            if(nargs>2)step=args[2].i;}
        struct Val l=vlist();
        if(step>0)for(i64 i=lo;i<hi&&list_len[l.idx]<32;i+=step)
            lists[l.idx][list_len[l.idx]++]=vint(i);
        if(step<0)for(i64 i=lo;i>hi&&list_len[l.idx]<32;i+=step)
            lists[l.idx][list_len[l.idx]++]=vint(i);
        return l;
    }
    if(streq(name,"abs")&&nargs>=1)
        return args[0].t==T_DEC?vdec(args[0].i<0?-args[0].i:args[0].i)
                                :vint(args[0].i<0?-args[0].i:args[0].i);
    if((streq(name,"min")||streq(name,"max"))&&nargs>=1){
        struct Val best=args[0];
        if(nargs==1&&args[0].t==T_LIST){
            for(int i=0;i<list_len[args[0].idx];i++){
                struct Val e=lists[args[0].idx][i];
                if(i==0||(streq(name,"min")?e.i<best.i:e.i>best.i))best=e;
            }
            return best;
        }
        for(int i=1;i<nargs;i++)
            if(streq(name,"min")?args[i].i<best.i:args[i].i>best.i)best=args[i];
        return best;
    }
    if(streq(name,"sum")&&nargs>=1&&args[0].t==T_LIST){
        i64 s=0;for(int i=0;i<list_len[args[0].idx];i++)s+=lists[args[0].idx][i].i;
        return vint(s);
    }
    if(streq(name,"sorted")&&nargs>=1&&args[0].t==T_LIST){
        struct Val l=vlist();
        for(int i=0;i<list_len[args[0].idx];i++)
            lists[l.idx][list_len[l.idx]++]=lists[args[0].idx][i];
        for(int i=0;i<list_len[l.idx];i++)
            for(int j=i+1;j<list_len[l.idx];j++)
                if(lists[l.idx][j].i<lists[l.idx][i].i){
                    struct Val t=lists[l.idx][i];
                    lists[l.idx][i]=lists[l.idx][j];lists[l.idx][j]=t;}
        return l;
    }
    if(streq(name,"type")&&nargs>=1){
        const char *tn[]={"NoneType","int","float","str","list","dict","bool","module"};
        return vstr(tn[args[0].t]);
    }
    if(streq(name,"open")&&nargs>=1&&args[0].t==T_STR){
        /* open(sciezka).read() przez slownik z trescia */
        static char content[2048];
        int n=fs_jrk_read(args[0].s,content,sizeof(content));
        struct Val d=vdict();
        scpy(dict_keys[d.idx][0],"content",32);
        dict_vals[d.idx][0]=vstr(n>=0?content:"");
        dict_len[d.idx]=1;
        return d;
    }
    /* funkcja uzytkownika */
    for(int i=0;i<nfuncs;i++)if(streq(funcs[i].name,name)){
        /* zapisz zmienne parametrow (prosty zakres globalny) */
        struct Val saved[6];int had[6];
        for(int p=0;p<funcs[i].nparams;p++){
            int vi=var_find(funcs[i].params[p]);
            had[p]=vi>=0;if(vi>=0)saved[p]=var_vals[vi];
            var_set(funcs[i].params[p],p<nargs?args[p]:vnone());
        }
        struct Val ret=vnone();
        exec_block(funcs[i].body_start,funcs[i].body_end,
                   src_indent[funcs[i].body_start],&ret);
        for(int p=0;p<funcs[i].nparams;p++)
            if(had[p])var_set(funcs[i].params[p],saved[p]);
        return ret;
    }
    py_err("NameError",name);
    return vnone();
}

/* ---------- wykonawca instrukcji (bloki przez wciecia) ---------- */
enum{EX_OK,EX_RETURN,EX_BREAK,EX_CONTINUE};
static int block_end(int start,int end,int indent){
    int i=start;
    while(i<end){
        if(src_lines[i][0]==0){i++;continue;}
        if(src_indent[i]<=indent)break;
        i++;
    }
    return i;
}
static void trim(char *s){
    int n=slen(s);
    while(n>0&&(s[n-1]==' '||s[n-1]=='\t'||s[n-1]=='\r'))s[--n]=0;
}
static int exec_stmt(char *line,int idx,int end,int indent,struct Val *ret,int *next);
static int exec_block(int start,int end,int indent,struct Val *ret){
    int i=start;
    while(i<end&&!py_error){
        if(src_lines[i][0]==0){i++;continue;}
        if(src_indent[i]<indent)break;
        int next=i+1;
        int rc=exec_stmt(src_lines[i],i,end,indent,ret,&next);
        if(rc!=EX_OK)return rc;
        i=next;
    }
    return EX_OK;
}
static int exec_stmt(char *line,int idx,int end,int indent,struct Val *ret,int *next){
    *next=idx+1;
    if(line[0]=='#')return EX_OK;
    if(starts(line,"import ")){
        const char *p=line+7;
        while(*p){
            while(*p==' ')p++;
            char name[32];int n=0;
            while((isalpha_(*p)||isdig(*p))&&n<31)name[n++]=*p++;
            name[n]=0;
            if(name[0]){
                if(streq(name,"math")||streq(name,"random")||
                   streq(name,"time")||streq(name,"os")||
                   streq(name,"sys")||streq(name,"json")||
                   streq(name,"string")||streq(name,"armanios")||
                   streq(name,"hashlib")||streq(name,"base64")||
                   streq(name,"sqlite3")||streq(name,"urllib")||
                   streq(name,"socket")||streq(name,"ssl")||
                   streq(name,"xml")||streq(name,"image")||
                   pip_is_installed(name))
                    var_set(name,vmod(name));
                else py_err("ModuleNotFoundError",name);
            }
            while(*p&&*p!=',')p++;
            if(*p==',')p++;
        }
        return EX_OK;
    }
    if(starts(line,"from ")){
        /* from math import sqrt -> sqrt jako funkcja modulu (alias) */
        char mod[32];int n=0;const char *p=line+5;
        while((isalpha_(*p)||isdig(*p))&&n<31)mod[n++]=*p++;
        mod[n]=0;
        var_set(mod,vmod(mod));
        return EX_OK;
    }
    if(starts(line,"def ")){
        const char *p=line+4;char name[32];int n=0;
        while((isalpha_(*p)||isdig(*p))&&n<31)name[n++]=*p++;
        name[n]=0;
        if(nfuncs<16){
            struct Func *f=&funcs[nfuncs++];
            scpy(f->name,name,32);f->nparams=0;
            while(*p&&*p!='(')p++;
            if(*p=='(')p++;
            while(*p&&*p!=')'&&f->nparams<6){
                while(*p==' ')p++;
                int m=0;
                while((isalpha_(*p)||isdig(*p))&&m<31)
                    f->params[f->nparams][m++]=*p++;
                f->params[f->nparams][m]=0;
                if(m)f->nparams++;
                while(*p&&*p!=','&&*p!=')')p++;
                if(*p==',')p++;
            }
            f->body_start=idx+1;
            f->body_end=block_end(idx+1,end,indent);
            *next=f->body_end;
        }
        return EX_OK;
    }
    if(starts(line,"if ")||starts(line,"elif ")){
        const char *cond=line+(line[0]=='i'?3:5);
        char cbuf[160];scpy(cbuf,cond,sizeof(cbuf));trim(cbuf);
        int l=slen(cbuf);if(l&&cbuf[l-1]==':')cbuf[l-1]=0;
        int body=idx+1,bend=block_end(body,end,indent);
        int taken=truthy(eval_str(cbuf));
        if(taken){
            int rc=exec_block(body,bend,body<end?src_indent[body]:indent+1,ret);
            /* pomin elif/else */
            int j=bend;
            while(j<end&&(starts(src_lines[j],"elif ")||
                          streq(src_lines[j],"else:")))
                j=block_end(j+1,end,indent);
            *next=j;
            return rc;
        }
        *next=bend;
        if(bend<end&&starts(src_lines[bend],"elif "))
            return exec_stmt(src_lines[bend],bend,end,indent,ret,next);
        if(bend<end&&streq(src_lines[bend],"else:")){
            int eb=block_end(bend+1,end,indent);
            int rc=exec_block(bend+1,eb,
                bend+1<end?src_indent[bend+1]:indent+1,ret);
            *next=eb;return rc;
        }
        return EX_OK;
    }
    if(streq(line,"else:")){
        int eb=block_end(idx+1,end,indent);
        int rc=exec_block(idx+1,eb,idx+1<end?src_indent[idx+1]:indent+1,ret);
        *next=eb;return rc;
    }
    if(starts(line,"while ")){
        char cbuf[160];scpy(cbuf,line+6,sizeof(cbuf));trim(cbuf);
        int l=slen(cbuf);if(l&&cbuf[l-1]==':')cbuf[l-1]=0;
        int body=idx+1,bend=block_end(body,end,indent);
        int guard=0;
        while(truthy(eval_str(cbuf))&&!py_error&&guard++<10000){
            int rc=exec_block(body,bend,body<end?src_indent[body]:indent+1,ret);
            if(rc==EX_BREAK)break;
            if(rc==EX_RETURN){*next=bend;return rc;}
        }
        *next=bend;return EX_OK;
    }
    if(starts(line,"for ")){
        /* for x in <wyrazenie>: */
        const char *p=line+4;char var[32];int n=0;
        while(*p==' ')p++;
        while((isalpha_(*p)||isdig(*p))&&n<31)var[n++]=*p++;
        var[n]=0;
        while(*p==' ')p++;
        if(starts(p,"in "))p+=3;
        char ebuf[160];scpy(ebuf,p,sizeof(ebuf));trim(ebuf);
        int l=slen(ebuf);if(l&&ebuf[l-1]==':')ebuf[l-1]=0;
        struct Val seq=eval_str(ebuf);
        int body=idx+1,bend=block_end(body,end,indent);
        if(seq.t==T_LIST){
            for(int i=0;i<list_len[seq.idx]&&!py_error;i++){
                var_set(var,lists[seq.idx][i]);
                int rc=exec_block(body,bend,
                    body<end?src_indent[body]:indent+1,ret);
                if(rc==EX_BREAK)break;
                if(rc==EX_RETURN){*next=bend;return rc;}
            }
        }else if(seq.t==T_STR){
            for(int i=0;seq.s[i]&&!py_error;i++){
                char b[2]={seq.s[i],0};var_set(var,vstr(b));
                int rc=exec_block(body,bend,
                    body<end?src_indent[body]:indent+1,ret);
                if(rc==EX_BREAK)break;
                if(rc==EX_RETURN){*next=bend;return rc;}
            }
        }
        *next=bend;return EX_OK;
    }
    if(streq(line,"break"))return EX_BREAK;
    if(streq(line,"continue"))return EX_CONTINUE;
    if(streq(line,"pass"))return EX_OK;
    if(starts(line,"return")){
        const char *p=line+6;while(*p==' ')p++;
        *ret=*p?eval_str(p):vnone();
        return EX_RETURN;
    }
    /* przypisanie: nazwa = wyrazenie / nazwa += ... / nazwa[i] = ... */
    {
        const char *p=line;char name[32];int n=0;
        while((isalpha_(*p)||isdig(*p))&&n<31)name[n++]=*p++;
        name[n]=0;
        const char *q=p;while(*q==' ')q++;
        if(name[0]&&*q=='='&&q[1]!='='){
            var_set(name,eval_str(q+1));return EX_OK;
        }
        if(name[0]&&(*q=='+'||*q=='-'||*q=='*')&&q[1]=='='){
            int vi=var_find(name);
            struct Val cur=vi>=0?var_vals[vi]:vint(0);
            char op[2]={*q,0};
            var_set(name,apply_op(op,cur,eval_str(q+2)));
            return EX_OK;
        }
        if(name[0]&&*q=='['){
            /* lista[i] = v */
            const char *close=q;
            while(*close&&*close!=']')close++;
            if(*close==']'){
                const char *r=close+1;while(*r==' ')r++;
                if(*r=='='&&r[1]!='='){
                    char ibuf[64];int l=close-(q+1);if(l>63)l=63;
                    for(int i=0;i<l;i++)ibuf[i]=q[1+i];ibuf[l]=0;
                    struct Val ix=eval_str(ibuf);
                    int vi=var_find(name);
                    if(vi>=0&&var_vals[vi].t==T_LIST){
                        i64 ii=ix.i;
                        if(ii<0)ii+=list_len[var_vals[vi].idx];
                        if(ii>=0&&ii<list_len[var_vals[vi].idx])
                            lists[var_vals[vi].idx][ii]=eval_str(r+1);
                    }else if(vi>=0&&var_vals[vi].t==T_DICT){
                        char kb[32];val_str(ix,kb,sizeof(kb));
                        int id=var_vals[vi].idx,found=-1;
                        for(int i=0;i<dict_len[id];i++)
                            if(streq(dict_keys[id][i],kb))found=i;
                        if(found<0&&dict_len[id]<16){
                            found=dict_len[id]++;
                            scpy(dict_keys[id][found],kb,32);
                        }
                        if(found>=0)dict_vals[id][found]=eval_str(r+1);
                    }
                    return EX_OK;
                }
            }
        }
    }
    /* wyrazenie jako instrukcja (np. print(...)) */
    {
        struct Val v=eval_str(line);
        (void)v;
    }
    return EX_OK;
}

static char src_buf[8192];
static int run_source(char *src){
    scpy(src_buf,src,sizeof(src_buf));
    nlines=0;
    char *p=src_buf;
    while(*p&&nlines<160){
        int indent=0;
        while(*p==' '){indent++;p++;}
        while(*p=='\t'){indent+=4;p++;}
        src_lines[nlines]=p;
        src_indent[nlines]=indent;
        while(*p&&*p!='\n')p++;
        if(*p=='\n')*p++=0;
        trim(src_lines[nlines]);
        nlines++;
    }
    py_error=0;
    struct Val ret=vnone();
    exec_block(0,nlines,0,&ret);
    return py_error?1:0;
}
static void py_reset(void){
    nvars=0;nfuncs=0;nlists=0;ndicts=0;strused=0;py_error=0;
    var_set("armanios",vmod("armanios"));
    rng_state=12345+(unsigned)drivers_uptime_seconds();
}
static const char *demo_src =
    "import math, armanios\n"
    "print('ArmaniOS Python', armanios.version())\n"
    "for i in range(5):\n"
    "    print(i, i*i, math.sqrt(i*i))\n";
static int cmd_python_repl(void){
    kputs("Python ArmaniOS 1.3 (podzbior, biblioteki: math random "
          "time os sys json string hashlib base64 sqlite3 urllib "
          "socket ssl xml image armanios)\n");
    kputs("Wpisz kod, 'exit()' konczy REPL.\n");
    py_reset();
    char line[128];
    for(;;){
        kputs(">>> ");
        int n=0;
        for(;;){
            int c=serial_getc();
            if(c=='\r'||c=='\n'){serial_putc('\r');serial_putc('\n');break;}
            if((c==0x7f||c==0x08)&&n>0){n--;kputs("\b \b");continue;}
            if(c>=32&&c<127&&n<127){line[n++]=(char)c;serial_putc((char)c);}
        }
        line[n]=0;
        if(streq(line,"exit()")||streq(line,"quit()")||streq(line,"exit"))
            break;
        if(!line[0])continue;
        /* blok: linie z wcieciem po ':' zbieramy do pustej linii */
        char src[2048];scpy(src,line,sizeof(src));scat(src,"\n",sizeof(src));
        int l=slen(line);
        if(l&&line[l-1]==':'){
            for(;;){
                kputs("... ");
                int m=0;char cont[128];
                for(;;){
                    int c=serial_getc();
                    if(c=='\r'||c=='\n'){serial_putc('\r');serial_putc('\n');break;}
                    if((c==0x7f||c==0x08)&&m>0){m--;kputs("\b \b");continue;}
                    if(c>=32&&c<127&&m<127){cont[m++]=(char)c;serial_putc((char)c);}
                }
                cont[m]=0;
                if(!cont[0])break;
                scat(src,cont,sizeof(src));scat(src,"\n",sizeof(src));
            }
        }
        /* zachowaj zmienne miedzy liniami REPL: nie resetuj */
        {
            int save_vars=nvars;
            run_source(src);
            (void)save_vars;
        }
    }
    kputs("python: koniec REPL\n");
    return 1;
}
int python_handle(const char *line){
    if(streq(line,"python")||streq(line,"python3")||streq(line,"py"))
        return cmd_python_repl();
    if(streq(line,"python --version")||streq(line,"python -V")){
        kputs("Python ArmaniOS 1.3 (natywny podzbior, kernel C)\n");
        return 1;
    }
    if(streq(line,"python help")||streq(line,"python --help")){
        kputs("python - REPL; python -c \"kod\"; python plik.py "
              "(JRK /mnt/jrk lub /home/armani/demo.py)\n");
        kputs("Biblioteki: math random time os sys json string "
              "hashlib base64 sqlite3 urllib socket ssl xml image "
              "armanios (biblioteki agenta: agents lib, systemowe: "
              "libs list)\n");
        return 1;
    }
    if(starts(line,"python -c ")){
        const char *code=line+10;
        char buf[512];scpy(buf,code,sizeof(buf));trim(buf);
        int l=slen(buf);
        if(l>=2&&((buf[0]=='"'&&buf[l-1]=='"')||
                  (buf[0]=='\''&&buf[l-1]=='\''))){
            buf[l-1]=0;
            /* przesun w lewo o 1 */
            for(int i=0;buf[i];i++)buf[i]=buf[i+1];
        }
        /* sredniki jako separatory instrukcji */
        for(int i=0;buf[i];i++)if(buf[i]==';')buf[i]='\n';
        py_reset();
        run_source(buf);
        return 1;
    }
    if(starts(line,"python ")){
        const char *path=line+7;
        static char content[4096];
        if(streq(path,"/home/armani/demo.py")||streq(path,"demo.py")){
            py_reset();run_source((char*)demo_src);return 1;
        }
        int n=fs_jrk_read(path,content,sizeof(content));
        if(n<0){
            kputs("python: brak pliku '");kputs(path);
            kputs("' (JRK zamontowany? sudo mkfs.jrk; sudo mount "
                  "/dev/ram0 /mnt/jrk)\n");
            return 1;
        }
        for(int i=0;content[i];i++)if(content[i]==';'&&content[i+1]==' ')
            content[i]='\n';
        py_reset();run_source(content);
        return 1;
    }
    return 0;
}
