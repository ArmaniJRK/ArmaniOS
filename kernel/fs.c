/* Systemy plikow + JRK + Brave. Patrz fs.h i README (format JRK). */
#include "fs.h"
#include "tasks.h"
#include "drivers.h"
#include "users.h"
#include "security.h"
#include "arch.h"
#include "desktop.h"
#include "crypto.h"
#include "netstack.h"
#include "tornet.h"

typedef unsigned int u32; typedef unsigned char u8;
typedef unsigned long long u64;
static int streq(const char *a,const char *b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int starts(const char *s,const char *p){while(*p){if(*s++!=*p++)return 0;}return 1;}
static int slen(const char *s){int n=0;while(s[n])n++;return n;}
static void scpy(char *d,const char *s,int m){int i=0;while(s[i]&&i<m-1){d[i]=s[i];i++;}d[i]=0;}
static void scat(char *d,const char *s,int m){int n=slen(d);scpy(d+n,s,m-n);}
static void num(char *d,u64 v){char t[24];int n=0;if(!v)t[n++]='0';while(v){u64 q=0;unsigned r=0;for(int i=63;i>=0;i--){r=(r<<1)|((v>>i)&1);if(r>=10){r-=10;q|=(u64)1<<i;}}t[n++]='0'+r;v=q;}int i=0;while(n)d[i++]=t[--n];d[i]=0;}
static int memeq(const u8 *p,const char *s,int n){for(int i=0;i<n;i++)if(p[i]!=(u8)s[i])return 0;return 1;}
static u32 rd32(const u8 *p){return p[0]|p[1]<<8|(u32)p[2]<<16|(u32)p[3]<<24;}

/* ---------- wykrywanie FS po sygnaturach ---------- */
static int read_at(unsigned base,unsigned off,u8 *buf){ /* 512B od base+off */
    return drivers_disk_read_sector(base+off/512,buf);
}
const char *fs_detect_at(unsigned lba){
    static u8 sec[512];
    struct disk_info d; drivers_disk_info(&d);
    if(!d.present||!d.readable) return 0;
    if(!read_at(lba,0,sec)) return 0;
    if(memeq(sec,"JRK1",4)) return "JRK";
    if(memeq(sec+3,"EXFAT   ",8)) return "exFAT";
    if(memeq(sec+3,"NTFS    ",8)) return "NTFS";
    if(memeq(sec,"XFSB",4)) return "XFS";
    if(memeq(sec,"hsqs",4)) return "squashfs";
    if(memeq(sec+82,"FAT32   ",8)) return "FAT32";
    if(memeq(sec+54,"FAT12   ",8)) return "FAT12";
    if(memeq(sec+54,"FAT16   ",8)) return "FAT16";
    if(memeq(sec+54,"FAT     ",8)) return "FAT";
    if(sec[510]==0x55&&sec[511]==0xAA&&sec[0]==0xEB) return "FAT (boot sector)";
    /* offset 1024: ext superblock(+56 magic), HFS+, F2FS */
    if(read_at(lba,1024,sec)){
        if(sec[56]==0x53&&sec[57]==0xEF){
            u32 feat=rd32(sec+96);
            return (feat&0x40)?"ext4":(feat&0x4)?"ext3":"ext2";
        }
        if(memeq(sec,"H+",2)||memeq(sec,"HX",2)) return "HFS+";
        if(rd32(sec)==0xF2F52010u) return "F2FS";
    }
    if(read_at(lba,32*512,sec)&&memeq(sec+32,"NXSB",4)) return "APFS";
    if(read_at(lba,65536,sec)&&memeq(sec+64,"_BHRfS_M",8)) return "btrfs";
    /* ISO9660/UDF: deskryptor w sektorze logicznym 16 (2048B) */
    if(read_at(lba,32768,sec)){
        if(memeq(sec+1,"CD001",5)) return "ISO9660";
        if(memeq(sec+1,"NSR0",4)||memeq(sec+1,"BEA01",5)) return "UDF";
    }
    return 0;
}
static const char *known_fs[]={
 "FAT12","FAT16","FAT32","exFAT","NTFS","ext2","ext3","ext4",
 "ISO9660","UDF","HFS+","APFS","btrfs","XFS","F2FS","squashfs",
 "JRK (domyslny ArmaniOS)","ramfs/tmpfs (RAM kernela)"};
static void cmd_fs_list(void){
    kputs("Znane systemy plikow (wykrywanie po sygnaturach):\n");
    for(unsigned i=0;i<sizeof(known_fs)/sizeof(known_fs[0]);i++){
        kputs("  ");kputs(known_fs[i]);kputs("\n");}
    kputs("Zapis/odczyt plikow: JRK (ramdysk). Obce FS: wykrywanie\n"
          "+ metadane partycji, bez zapisu (uczciwie, bez udawania).\n");
}
static void cmd_blkid(void){
    struct disk_info d; drivers_disk_info(&d);
    kputs("blkid:\n");
    kputs(fs_jrk_persistent()?"  /dev/sda3: TYPE=\"JRK\" LABEL=\"ARMANIOS\" (dysk, /mnt/jrk, trwaly, szyfrowany ChaCha20)\n"
        :"  /dev/ram0: TYPE=\"JRK\" LABEL=\"ARMANIOS\" (ramdysk, /mnt/jrk, szyfrowany ChaCha20)\n");
    kputs("  /dev/root: TYPE=\"ramfs\" (drzewo folderow w RAM)\n");
    if(!d.present){kputs("  dysk: brak (ATA/virtio-blk niewykryty)\n");return;}
    if(!d.readable){kputs("  /dev/sda: ");kputs(d.model);
        kputs(" (odczyt sektorow niedostepny, FS nie wykryto)\n");return;}
    static u8 sec[512];
    if(!drivers_disk_read_sector(0,sec)){kputs("  /dev/sda: blad odczytu\n");return;}
    const char *whole=fs_detect_at(0);
    if(whole){kputs("  /dev/sda: TYPE=\"");kputs(whole);kputs("\"\n");}
    int any=0;
    for(int p=0;p<4;p++){
        const u8 *e=sec+446+p*16; unsigned type=e[4],start=rd32(e+8),size=rd32(e+12);
        if(!type||!size)continue; any=1;
        char nb[24]; kputs("  /dev/sda");num(nb,p+1);kputs(nb);
        kputs(": TYPE=\"");
        const char *fs=(type==0xEE)?0:fs_detect_at(start);
        kputs(fs?fs:"nieznany"); kputs("\"");
        kputs(" LBA=");num(nb,start);kputs(nb);
        kputs(" rozmiar=");num(nb,size>>11);kputs(nb);kputs("MiB\n");
    }
    if(!any&&!whole)kputs("  /dev/sda: brak partycji i sygnatury FS\n");
}

/* ---------- JRK: format on-disk (README) ----------
   Blok 512B. Ramdysk 512 blokow (256 KiB) w RAM.
   Blok 0: superblock: magic "JRK1", wersja, rozmiar bloku,
           liczba blokow, liczba inode, pierwszy blok danych,
           etykieta "ARMANIOS", suma kontrolna.
   Blok 1: bitmapa blokow danych.
   Bloki 2..9: tablica inode (64 inode x 64B).
   Od bloku 10: dane plikow (ciagle bloki, bez fragmentacji).
   Inode 64B: mode u32 (Unix: typ+uprawnienia), uid u16, gid u16,
     size u32, mtime u32 (sekundy uptime/RTC), dos_attr u8,
     parent u8, first_block u16, nblocks u16, name[24] (dluga
     nazwa), dos_name[12] (alias 8.3 DOS, wielkie litery). */
#define JRK_BLOCKS 512
#define JRK_INODES 64
#define JRK_DATA0 10
static u8 jrk_disk[JRK_BLOCKS*512];
static int jrk_formatted, jrk_mounted;
static unsigned jrk_nonce_counter=1;
/* Trwalosc (5.4): JRK wczytany z partycji dysku master
   (MBR typ 0x4A) + write-through tylko zmienionych sektorow
   (hash FNV per sektor porownywany z ostatnio zapisanym). */
static int jrk_persistent;
static int jrk_backing_drive;
static unsigned jrk_backing_lba;
static u32 jrk_synced_hash[JRK_BLOCKS];
static int jrk_synced_valid;
static u32 jrk_sector_hash(unsigned idx){
    u32 h=2166136261u; const u8 *s=jrk_disk+idx*512;
    for(int i=0;i<512;i++){h^=s[i];h*=16777619u;}
    return h;
}
int fs_jrk_sync(void){
    if(!jrk_persistent||!jrk_formatted)return 0;
    int written=0;
    for(unsigned i=0;i<JRK_BLOCKS;i++){
        u32 h=jrk_sector_hash(i);
        if(jrk_synced_valid&&h==jrk_synced_hash[i])continue;
        if(!drivers_disk_write_sector_drive(jrk_backing_drive,
                jrk_backing_lba+i,jrk_disk+i*512)){
            kputs("jrk: BLAD zapisu sektora na dysk (trwalosc)\n");
            return -1;
        }
        jrk_synced_hash[i]=h; written++;
    }
    jrk_synced_valid=1;
    return written;
}
int fs_jrk_persistent(void){return jrk_persistent;}
int fs_jrk_mounted(void){return jrk_mounted;}
unsigned fs_jrk_backing_lba(void){return jrk_backing_lba;}
void fs_jrk_detach_backing(void){
    jrk_persistent=0; jrk_synced_valid=0;
}
struct jrk_inode{ u32 mode; unsigned uid,gid; u32 size; u32 mtime;
    u8 dos_attr; u8 parent; unsigned first,nblocks;
    char name[32]; char dos[16]; u32 nonce; u8 flags; };
/* Flagi domyslne wg rozszerzenia: .deb = instalacja getit/apt,
   .sh = wykonywalny program shella armash. */
static int name_has_ext(const char *name,const char *ext){
    int n=0,e=0; while(name[n])n++; while(ext[e])e++;
    if(n<e)return 0;
    for(int i=0;i<e;i++){char a=name[n-e+i],b=ext[i];
        if(a>='A'&&a<='Z')a+=32; if(a!=b)return 0;}
    return 1;
}
static u8 default_flags(const char *name){
    if(name_has_ext(name,".deb"))return FS_JRK_FLAG_INSTALL;
    if(name_has_ext(name,".sh"))return FS_JRK_FLAG_EXEC;
    if(name_has_ext(name,".exe"))return FS_JRK_FLAG_EXE;
    return 0;
}
static void print_flags(u8 flags){
    if(flags&FS_JRK_FLAG_INSTALL)
        kputs("  [flaga: instalacja przez getit/apt]");
    if(flags&FS_JRK_FLAG_EXEC)
        kputs("  [flaga: wykonywalny .sh]");
    if(flags&FS_JRK_FLAG_EXE)
        kputs("  [EXE: instalator Windows, flaga instalatora .exe]");
}
static u32 jrk_rd32(unsigned off){return rd32(jrk_disk+off);}
static void jrk_wr32(unsigned off,u32 v){jrk_disk[off]=v;jrk_disk[off+1]=v>>8;jrk_disk[off+2]=v>>16;jrk_disk[off+3]=v>>24;}
static void inode_load(int i,struct jrk_inode *o){
    const u8 *p=jrk_disk+2*512+i*64;
    o->mode=rd32(p); o->uid=p[4]|p[5]<<8; o->gid=p[6]|p[7]<<8;
    o->size=rd32(p+8); o->mtime=rd32(p+12); o->dos_attr=p[16];
    o->parent=p[17]; o->first=p[18]|p[19]<<8; o->nblocks=p[20]|p[21]<<8;
    for(int k=0;k<24;k++)o->name[k]=p[22+k];
    o->name[23]=0;
    for(int k=0;k<12;k++)o->dos[k]=p[46+k];
    o->dos[11]=0; o->nonce=rd32(p+57); o->flags=p[61];
}
static void inode_save(int i,const struct jrk_inode *o){
    u8 *p=jrk_disk+2*512+i*64;
    for(int k=0;k<64;k++)p[k]=0;
    p[0]=o->mode;p[1]=o->mode>>8;p[2]=o->mode>>16;p[3]=o->mode>>24;
    p[4]=o->uid;p[5]=o->uid>>8;p[6]=o->gid;p[7]=o->gid>>8;
    p[8]=o->size;p[9]=o->size>>8;p[10]=o->size>>16;p[11]=o->size>>24;
    p[12]=o->mtime;p[13]=o->mtime>>8;p[14]=o->mtime>>16;p[15]=o->mtime>>24;
    p[16]=o->dos_attr;p[17]=o->parent;
    p[18]=o->first;p[19]=o->first>>8;p[20]=o->nblocks;p[21]=o->nblocks>>8;
    for(int k=0;k<23&&o->name[k];k++)p[22+k]=o->name[k];
    for(int k=0;k<11&&o->dos[k];k++)p[46+k]=o->dos[k];
    p[57]=o->nonce;p[58]=o->nonce>>8;p[59]=o->nonce>>16;p[60]=o->nonce>>24;
    p[61]=o->flags;
}
static void dos_alias(const char *name,char *out){
    int i=0,o=0; /* 8 znakow nazwy + . + 3 rozszerzenia, wielkie */
    while(name[i]&&name[i]!='.'&&o<8){
        char c=name[i++]; if(c>='a'&&c<='z')c-=32;
        if(c==' '||c=='-')c='_'; out[o++]=c;}
    while(name[i]&&name[i]!='.')i++;
    if(name[i]=='.'){out[o++]='.';i++;int e=0;
        while(name[i]&&e<3){char c=name[i++];if(c>='a'&&c<='z')c-=32;out[o++]=c;e++;}}
    out[o]=0;
}
static u32 jrk_checksum(void){u32 s=0;for(int i=0;i<508;i++)s=s*33+jrk_disk[i];return s;}
/* Pola superbloku poza formatem v1: +40 licznik nonce (zeby
   ChaCha nie uzywala tego samego nonce po reboot), +60 "CRY1"
   +64 weryfikator klucza crypto (32B). Suma kontrolna liczona
   od nowa przy kazdej zmianie. */
static void jrk_super_touch(void){jrk_wr32(508,jrk_checksum());}
static unsigned jrk_next_nonce(void){
    unsigned n=jrk_nonce_counter++;
    if(jrk_formatted){jrk_wr32(40,jrk_nonce_counter);jrk_super_touch();}
    return n;
}
int fs_jrk_crypto_verifier(unsigned char out[32]){
    if(!jrk_formatted||!memeq(jrk_disk+60,"CRY1",4))return 0;
    for(int i=0;i<32;i++)out[i]=jrk_disk[64+i];
    return 1;
}
void fs_jrk_set_crypto_verifier(const unsigned char v[32]){
    if(!jrk_formatted)return;
    jrk_disk[60]='C';jrk_disk[61]='R';jrk_disk[62]='Y';jrk_disk[63]='1';
    for(int i=0;i<32;i++)jrk_disk[64+i]=v[i];
    jrk_super_touch();
    fs_jrk_sync();
}
static int cmd_mkfs_jrk(void){
    for(unsigned i=0;i<sizeof(jrk_disk);i++)jrk_disk[i]=0;
    jrk_disk[0]='J';jrk_disk[1]='R';jrk_disk[2]='K';jrk_disk[3]='1';
    jrk_wr32(4,1);            /* wersja formatu */
    jrk_wr32(8,512);          /* rozmiar bloku */
    jrk_wr32(12,JRK_BLOCKS);
    jrk_wr32(16,JRK_INODES);
    jrk_wr32(20,JRK_DATA0);
    const char *label="ARMANIOS";
    for(int i=0;label[i];i++)jrk_disk[24+i]=label[i];
    /* bitmapa: bloki systemowe zajete */
    for(int b=0;b<JRK_DATA0;b++)jrk_disk[512+b/8]|=1<<(b%8);
    struct jrk_inode root; for(int i=0;i<(int)sizeof(root);i++)((u8*)&root)[i]=0;
    root.mode=0040755; root.uid=0; root.gid=0; root.dos_attr=0x10;
    root.parent=0; scpy(root.name,"/",32); scpy(root.dos,"/",16);
    inode_save(0,&root);
    jrk_wr32(508,jrk_checksum());
    jrk_formatted=1; jrk_mounted=0;
    jrk_nonce_counter=1;
    fs_jrk_sync();
    kputs("mkfs.jrk: utworzono JRK v1 na /dev/ram0 (256 KiB, blok 512B,\n"
          "  64 inode, etykieta ARMANIOS, kompatybilny DOS 8.3 + Unix)\n");
    security_event("jrk: mkfs.jrk na ramdysku");
    return 1;
}
static int jrk_valid(void){
    return jrk_formatted&&memeq(jrk_disk,"JRK1",4)&&
           jrk_rd32(508)==jrk_checksum();
}
static int cmd_fsck_jrk(void){
    if(!jrk_formatted){kputs("fsck.jrk: brak JRK (najpierw: sudo mkfs.jrk)\n");return 1;}
    int err=0;
    if(!memeq(jrk_disk,"JRK1",4)){kputs("fsck.jrk: BLAD magic superbloku\n");err++;}
    if(jrk_rd32(508)!=jrk_checksum()){kputs("fsck.jrk: BLAD sumy kontrolnej superbloku\n");err++;}
    int files=0,dirs=0;
    for(int i=0;i<JRK_INODES;i++){
        struct jrk_inode in; inode_load(i,&in);
        if(!in.mode)continue;
        if((in.mode&0170000)==0040000)dirs++;else files++;
        if(in.nblocks){
            for(unsigned b=in.first;b<in.first+in.nblocks;b++)
                if(!(jrk_disk[512+b/8]&(1<<(b%8)))){
                    kputs("fsck.jrk: BLAD bitmapy (blok wolny, inode zajety)\n");err++;break;}
        }
    }
    char nb[24];
    kputs("fsck.jrk: ");kputs(err?"ZNALEZIONO BLEDY":"OK");
    kputs(" (katalogow: ");num(nb,dirs);kputs(nb);
    kputs(", plikow: ");num(nb,files);kputs(nb);kputs(")\n");
    return 1;
}
static int find_inode(const char *name,int parent){
    for(int i=1;i<JRK_INODES;i++){
        struct jrk_inode in; inode_load(i,&in);
        if(in.mode&&in.parent==parent&&streq(in.name,name))return i;
    }
    return -1;
}
static int free_inode(void){
    for(int i=1;i<JRK_INODES;i++){struct jrk_inode in;inode_load(i,&in);
        if(!in.mode)return i;}
    return -1;
}
static int alloc_blocks(unsigned n){
    for(unsigned start=JRK_DATA0;start+n<=JRK_BLOCKS;start++){
        int ok=1;
        for(unsigned b=start;b<start+n;b++)
            if(jrk_disk[512+b/8]&(1<<(b%8)))ok=0;
        if(ok){for(unsigned b=start;b<start+n;b++)jrk_disk[512+b/8]|=1<<(b%8);
            return (int)start;}
    }
    return -1;
}
static void free_blocks(unsigned first,unsigned n){
    for(unsigned b=first;b<first+n;b++)jrk_disk[512+b/8]&=~(1<<(b%8));
}
/* sciezka wzgledem /mnt/jrk -> inode katalogu nadrzednego + nazwa */
static int split_jrk_path(const char *path,char *name,int max){
    if(!starts(path,"/mnt/jrk"))return -2;
    const char *rest=path+8;
    if(*rest=='/')rest++;
    if(!*rest){name[0]=0;return 0;}
    /* tylko jeden poziom katalogow (uczciwie) */
    const char *slash=0;
    for(const char *p=rest;*p;p++)if(*p=='/')slash=p;
    if(!slash){scpy(name,rest,max);return 0;}
    char dir[32]; int dl=slash-rest; if(dl>31)dl=31;
    for(int i=0;i<dl;i++)dir[i]=rest[i]; dir[dl]=0;
    int di=find_inode(dir,0);
    if(di<0)return -1;
    scpy(name,slash+1,max);
    return di;
}
static void mode_str(u32 mode,char *out){
    out[0]=(mode&0170000)==0040000?'d':'-';
    const char *r="rwxrwxrwx";
    for(int i=0;i<9;i++)out[1+i]=(mode&(0400>>i))?r[i]:'-';
    out[10]=0;
}
static int jrk_ls(const char *path){
    if(crypto_locked()){kputs("ls: system zablokowany (crypto lock) - crypto unlock <haslo>\n");return 1;}
    if(!jrk_mounted){kputs("ls: /mnt/jrk nie zamontowany (sudo mount /dev/ram0 /mnt/jrk)\n");return 1;}
    char name[32]; int parent=split_jrk_path(path,name,sizeof(name));
    if(parent==-2)return 0;
    int dir=parent;
    if(name[0]){
        int idx=find_inode(name,parent);
        if(idx<0){kputs("ls: brak '");kputs(path);kputs("' na JRK\n");return 1;}
        struct jrk_inode in;inode_load(idx,&in);
        if((in.mode&0170000)!=0040000){
            char ms[12],nb[24];mode_str(in.mode,ms);
            kputs(ms);kputs(" ");num(nb,in.size);kputs(nb);
            kputs(" ");kputs(path);kputs(" [DOS: ");kputs(in.dos);kputs("]");
            print_flags(in.flags);kputs("\n");
            return 1;
        }
        dir=idx;
    }
    kputs(path);kputs(" (JRK):\n");
    int any=0;
    for(int i=1;i<JRK_INODES;i++){
        struct jrk_inode in;inode_load(i,&in);
        if(!in.mode||in.parent!=dir)continue; any=1;
        char ms[12],nb[24];mode_str(in.mode,ms);
        kputs("  ");kputs(ms);kputs(" ");
        num(nb,in.uid);kputs(nb);kputs(":");
        num(nb,in.gid);kputs(nb);kputs(" ");
        num(nb,in.size);kputs(nb);kputs(" ");
        kputs(in.name);kputs("  [DOS: ");kputs(in.dos);kputs("]");
        print_flags(in.flags);kputs("\n");
    }
    if(!any)kputs("  (pusto)\n");
    return 1;
}
static int jrk_cat(const char *path){
    if(!starts(path,"/mnt/jrk/"))return 0;
    if(crypto_locked()){kputs("cat: system zablokowany (crypto lock) - JRK niedostepny\n");return 1;}
    if(!jrk_mounted){kputs("cat: /mnt/jrk nie zamontowany\n");return 1;}
    char name[32];int parent=split_jrk_path(path,name,sizeof(name));
    int idx=parent>=0?find_inode(name,parent):-1;
    if(idx<0){kputs("cat: brak '");kputs(path);kputs("' na JRK\n");return 1;}
    struct jrk_inode in;inode_load(idx,&in);
    if((in.mode&0170000)==0040000){kputs("cat: to katalog\n");return 1;}
    static u8 plain[8192];
    u32 n=in.size; if(n>sizeof(plain))n=sizeof(plain);
    for(u32 i=0;i<n;i++)plain[i]=jrk_disk[in.first*512+i];
    crypto_crypt(plain,(int)n,in.nonce); /* deszyfruj kopie */
    for(u32 i=0;i<n;i++){char c[2]={(char)plain[i],0};kputs(c);}
    if(n&&plain[n-1]!='\n')kputs("\n");
    return 1;
}
static int jrk_write(const char *path,const char *text,int is_dir){
    if(crypto_locked()){kputs("jrk: system zablokowany (crypto lock)\n");return 1;}
    if(!jrk_mounted){kputs("jrk: nie zamontowany (sudo mount /dev/ram0 /mnt/jrk)\n");return 1;}
    char name[32];int parent=split_jrk_path(path,name,sizeof(name));
    if(parent<0||!name[0]){kputs("jrk: zla sciezka '");kputs(path);kputs("'\n");return 1;}
    int idx=find_inode(name,parent);
    if(idx<0){idx=free_inode();if(idx<0){kputs("jrk: brak wolnych inode\n");return 1;}}
    struct jrk_inode in;inode_load(idx,&in);
    if(in.nblocks)free_blocks(in.first,in.nblocks);
    unsigned size=is_dir?0:(unsigned)slen(text);
    unsigned nb=is_dir?0:(size+511)/512; if(!is_dir&&nb==0)nb=1;
    int first=nb?alloc_blocks(nb):0;
    if(nb&&(first<0)){kputs("jrk: brak miejsca na ramdysku\n");return 1;}
    if(nb)for(unsigned i=0;i<size;i++)jrk_disk[first*512+i]=text[i];
    in.nonce=jrk_next_nonce();
    if(nb)crypto_crypt(jrk_disk+first*512,(int)size,in.nonce);
    in.mode=is_dir?0040755:((name_has_ext(name,".sh")||name_has_ext(name,".exe"))?0100755:0100644);
    in.flags=is_dir?0:default_flags(name);
    in.uid=users_is_root()?0:1000; in.gid=in.uid;
    in.size=size; in.mtime=(u32)drivers_uptime_seconds();
    in.dos_attr=is_dir?0x10:0x20; in.parent=(u8)parent;
    in.first=(unsigned)first; in.nblocks=nb;
    scpy(in.name,name,32); dos_alias(name,in.dos);
    inode_save(idx,&in);
    fs_jrk_sync();
    kputs(is_dir?"mkdir: utworzono katalog ":"zapisz: zapisano ");
    kputs(path);kputs(" [DOS: ");kputs(in.dos);kputs("]");
    print_flags(in.flags);kputs("\n");
    return 1;
}


int fs_jrk_read(const char *path,char *buf,int max){
    if(crypto_locked())return -1;
    if(!jrk_mounted||!starts(path,"/mnt/jrk/"))return -1;
    char name[32];int parent=split_jrk_path(path,name,sizeof(name));
    int idx=parent>=0?find_inode(name,parent):-1;
    if(idx<0)return -1;
    struct jrk_inode in;inode_load(idx,&in);
    if((in.mode&0170000)==0040000)return -1;
    int n=(int)in.size; if(n>max-1)n=max-1;
    for(int i=0;i<n;i++)buf[i]=(char)jrk_disk[in.first*512+i];
    crypto_crypt((u8*)buf,n,in.nonce);
    buf[n]=0; return n;
}
int fs_jrk_write(const char *path,const char *text){
    if(crypto_locked())return -1;
    if(!jrk_mounted)return -1;
    /* cichy zapis dla Pythona (bez komunikatu zapisz:) */
    char name[32];int parent=split_jrk_path(path,name,sizeof(name));
    if(parent<0||!name[0])return -1;
    int idx=find_inode(name,parent);
    if(idx<0){idx=free_inode();if(idx<0)return -1;}
    struct jrk_inode in;inode_load(idx,&in);
    if(in.nblocks)free_blocks(in.first,in.nblocks);
    unsigned size=(unsigned)slen(text);
    unsigned nb=(size+511)/512; if(nb==0)nb=1;
    int first=alloc_blocks(nb); if(first<0)return -1;
    for(unsigned i=0;i<size;i++)jrk_disk[first*512+i]=text[i];
    in.nonce=jrk_next_nonce();
    crypto_crypt(jrk_disk+first*512,(int)size,in.nonce);
    in.mode=(name_has_ext(name,".sh")||name_has_ext(name,".exe"))?0100755:0100644;
    in.flags=default_flags(name);
    in.uid=users_is_root()?0:1000; in.gid=in.uid;
    in.size=size; in.mtime=(u32)drivers_uptime_seconds();
    in.dos_attr=0x20; in.parent=(u8)parent;
    in.first=(unsigned)first; in.nblocks=nb;
    scpy(in.name,name,32); dos_alias(name,in.dos);
    inode_save(idx,&in); fs_jrk_sync(); return (int)size;
}
int fs_jrk_list(const char *path,char names[][32],int max){
    if(!jrk_mounted)return -1;
    char name[32];int parent=split_jrk_path(path,name,sizeof(name));
    if(parent==-2)return -1;
    int dir=parent;
    if(name[0]){
        int idx=find_inode(name,parent); if(idx<0)return -1;
        struct jrk_inode in;inode_load(idx,&in);
        if((in.mode&0170000)!=0040000)return -1;
        dir=idx;
    }
    int n=0;
    for(int i=1;i<JRK_INODES&&n<max;i++){
        struct jrk_inode in;inode_load(i,&in);
        if(!in.mode||in.parent!=dir)continue;
        scpy(names[n++],in.name,32);
    }
    return n;
}

int fs_jrk_flags(const char *path){
    if(!jrk_mounted||!starts(path,"/mnt/jrk/"))return -1;
    char name[32];int parent=split_jrk_path(path,name,sizeof(name));
    int idx=parent>=0?find_inode(name,parent):-1;
    if(idx<0)return -1;
    struct jrk_inode in;inode_load(idx,&in);
    if((in.mode&0170000)==0040000)return -1;
    return in.flags;
}
int fs_jrk_set_exec(const char *path,int on){
    if(!jrk_mounted||!starts(path,"/mnt/jrk/"))return -1;
    char name[32];int parent=split_jrk_path(path,name,sizeof(name));
    int idx=parent>=0?find_inode(name,parent):-1;
    if(idx<0)return -1;
    struct jrk_inode in;inode_load(idx,&in);
    if(on){in.flags|=FS_JRK_FLAG_EXEC;in.mode|=0111;}
    else{in.flags&=~FS_JRK_FLAG_EXEC;in.mode&=~0111;}
    inode_save(idx,&in); fs_jrk_sync(); return in.flags;
}
int fs_jrk_write_bin(const char *path,const unsigned char *data,int len){
    if(crypto_locked()||!jrk_mounted||len<0)return -1;
    char name[32];int parent=split_jrk_path(path,name,sizeof(name));
    if(parent<0||!name[0])return -1;
    int idx=find_inode(name,parent);
    if(idx<0){idx=free_inode();if(idx<0)return -1;}
    struct jrk_inode in;inode_load(idx,&in);
    if(in.nblocks)free_blocks(in.first,in.nblocks);
    unsigned nb=((unsigned)len+511)/512; if(nb==0)nb=1;
    int first=alloc_blocks(nb); if(first<0)return -1;
    for(int i=0;i<len;i++)jrk_disk[first*512+i]=data[i];
    in.nonce=jrk_next_nonce();
    crypto_crypt(jrk_disk+first*512,len,in.nonce);
    in.mode=(name_has_ext(name,".sh")||name_has_ext(name,".exe"))?0100755:0100644;
    in.flags=default_flags(name);
    in.uid=users_is_root()?0:1000; in.gid=in.uid;
    in.size=(u32)len; in.mtime=(u32)drivers_uptime_seconds();
    in.dos_attr=0x20; in.parent=(u8)parent;
    in.first=(unsigned)first; in.nblocks=nb;
    scpy(in.name,name,32); dos_alias(name,in.dos);
    inode_save(idx,&in); fs_jrk_sync();
    return len;
}

int fs_jrk_read_bin(const char *path,unsigned char *buf,int max){
    if(crypto_locked()||!jrk_mounted||!starts(path,"/mnt/jrk/"))return -1;
    char name[32];int parent=split_jrk_path(path,name,sizeof(name));
    int idx=parent>=0?find_inode(name,parent):-1;
    if(idx<0)return -1;
    struct jrk_inode in;inode_load(idx,&in);
    if((in.mode&0170000)==0040000)return -1;
    int n=(int)in.size; if(n>max)n=max;
    for(int i=0;i<n;i++)buf[i]=jrk_disk[in.first*512+i];
    crypto_crypt(buf,n,in.nonce);
    return n;
}

void fs_jrk_transform(void (*fn)(unsigned char *data, int len, unsigned seed)){
    if(!jrk_formatted)return;
    for(int i=1;i<JRK_INODES;i++){
        struct jrk_inode in;inode_load(i,&in);
        if(!in.mode||!in.nblocks||!in.size)continue;
        if((in.mode&0170000)==0040000)continue;
        fn(jrk_disk+in.first*512,(int)in.size,in.nonce);
    }
    fs_jrk_sync();
}

/* ---------- Brave (GUI, strony lokalne) ---------- */
#define BRAVE_DEFAULT_HOMEPAGE "https://pl.xhamster.com"
static char brave_homepage[128]=BRAVE_DEFAULT_HOMEPAGE;
static char brave_url[128]=BRAVE_DEFAULT_HOMEPAGE;
static int brave_tabs=1;
static char brave_page[4096];   /* cialo strony http (RAM) */
static int brave_status;
const char *brave_current_url(void){return brave_url;}
const char *brave_homepage_url(void){return brave_homepage;}
int brave_homepage_set(const char *url){
    if(!url||!url[0])return 0;
    scpy(brave_homepage,url,sizeof(brave_homepage));
    return 1;
}
int brave_tab_count(void){return brave_tabs;}
int brave_gui_lines(char lines[][72],int max){
    int i=0;
    /* Pasek zakladek jak w prawdziwym Brave */
    scpy(lines[i],"[Brave] Welcome to Brave  x  +",72);
    if(brave_tabs>1){scat(lines[i],"  (zakladek: ",72);char nb[24];num(nb,brave_tabs);scat(lines[i],nb,72);scat(lines[i],")",72);}
    i++;
    /* Pasek adresu: wstecz/dalej/odswiez, Shields, adres, ikony */
    scpy(lines[i],"< > (odswiez) [Shields] ",72);scat(lines[i],brave_url,72);i++;
    scpy(lines[i],"Ikony: [Shields] [Rewards] [VPN] [menu]  Transport: ",72);
    scat(lines[i],net_transport_name(),72);
    scat(lines[i],net_transport_is_tor()?" (Tor przez tornet SOCKS5)":"",72);i++;
    if(streq(brave_url,"brave://welcome")||streq(brave_url,"about:armanios")){
        scpy(lines[i++],"        [pomaranczowa glowa lwa Brave]",72);
        scpy(lines[i++],"        Privacy. By Default.",72);
        scpy(lines[i++],"Get Brave protection on every link you click. Just set",72);
        scpy(lines[i++],"Brave as default and browse. Privately.",72);
        scpy(lines[i++],"        [ Set Brave as default browser ]",72);
        scpy(lines[i++],"        Skip",72);
        scpy(lines[i++],"Strony: brave://welcome, about:armanios, http/https,",72);
        scpy(lines[i++],"file:///etc/os-release, http://host/ (stack TCP/IP)",72);
    }else if(starts(brave_url,"file://")){
        scpy(lines[i],"Plik lokalny: ",72);scat(lines[i],brave_url+7,72);i++;
        scpy(lines[i++],"(tresc: cat <plik> w terminalu)",72);
    }else if(starts(brave_url,"http://")||starts(brave_url,"https://")){
        scpy(lines[i],"HTTP ",72);
        { char nb[12]; num(nb,(u64)brave_status); scat(lines[i],nb,72); }
        scat(lines[i],starts(brave_url,"https://")?" (TLS 1.3, cert. niezweryfikowany)":" (stack TCP/IP)",72); i++;
        /* pierwsze linie ciala strony */
        const char *p=brave_page;
        while(*p&&i<max-1){
            int n=0; lines[i][0]=0;
            while(p[n]&&p[n]!='\n'&&n<70)n++;
            for(int k=0;k<n;k++)lines[i][k]=p[k]=='\r'?' ':p[k];
            lines[i][n]=0; i++;
            p+=n; if(*p=='\n')p++;
        }
    }else{
        scpy(lines[i++],"Adresy: http://, https:// (TLS 1.3), .onion (Tor)",72);
        scpy(lines[i++],"Strony lokalne: brave://welcome, file:///etc/os-release",72);
    }
    scpy(lines[i++],"Komendy: brave home, brave homepage [adres], brave tab",72);
    return i<max?i:max;
}
static void brave_navigate(const char *args){
        scpy(brave_url,args,sizeof(brave_url));
        if(starts(args,"http://")||starts(args,"https://")){
            brave_status=0; brave_page[0]=0;
            int https=starts(args,"https://");
            int onion=0;
            for(int i=0;args[i];i++)
                if(starts(args+i,".onion/")||starts(args+i,".onion:")||
                   (starts(args+i,".onion")&&!args[i+6]))onion=1;
            int via_tor=onion||net_transport_is_tor();
            int n=via_tor
                ?(https?tornet_https_get(args,brave_page,
                                         (int)sizeof(brave_page),
                                         &brave_status)
                       :tornet_http_get(args,brave_page,
                                        (int)sizeof(brave_page),
                                        &brave_status))
                :(https?netstack_https_get(args,brave_page,
                                           (int)sizeof(brave_page),
                                           &brave_status)
                       :netstack_http_get(args,brave_page,
                                          (int)sizeof(brave_page),
                                          &brave_status));
            if(n<0)kputs(via_tor
                ?"brave: nie udalo sie pobrac przez Tor "
                 "(demon Tor SOCKS5? tornet circuit)\n"
                :"brave: nie udalo sie pobrac strony "
                 "(DNS/TCP/TLS/timeout)\n");
            else if(via_tor)
                kputs("brave: pobrano przez Tor (tornet SOCKS5)\n");
        }
}
static int cmd_brave(const char *args){
    if(args&&streq(args,"tab")){brave_tabs++;kputs("brave: nowa zakladka\n");}
    else if(args&&streq(args,"home")){
        kputs("brave: strona domowa ");kputs(brave_homepage);kputs("\n");
        brave_navigate(brave_homepage);
    }
    else if(args&&streq(args,"homepage")){
        kputs("brave homepage: ");kputs(brave_homepage);kputs("\n");
        kputs("brave home otwiera strone domowa; "
              "brave homepage <adres> zmienia ja\n");
    }
    else if(args&&starts(args,"homepage ")){
        const char *url=args+9;
        if(streq(url,"reset"))url=BRAVE_DEFAULT_HOMEPAGE;
        brave_homepage_set(url);
        kputs("brave homepage: ");kputs(brave_homepage);kputs("\n");
    }
    else if(args&&args[0]&&!streq(args,"gui")){
        brave_navigate(args);
    }
    desktop_open_app(7);
    char lines[16][72];int n=brave_gui_lines(lines,16);
    kputs("+-- Brave (przegladarka GUI) --+\n");
    for(int i=0;i<n;i++){kputs(lines[i]);kputs("\n");}
    kputs("'desktop' rysuje okno Brave na pulpicie/framebufferze\n");
    return 1;
}

int fs_handle(const char *line){
    if(streq(line,"blkid")){cmd_blkid();return 1;}
    if(streq(line,"fs")||streq(line,"fs list")){cmd_fs_list();return 1;}
    if(streq(line,"fs detect")||streq(line,"fs blkid")){cmd_blkid();return 1;}
    if(streq(line,"mkfs.jrk")||starts(line,"mkfs.jrk ")){return cmd_mkfs_jrk();}
    if(streq(line,"fsck.jrk")||starts(line,"fsck.jrk ")){return cmd_fsck_jrk();}
    if(streq(line,"mount")){
        if(jrk_mounted&&jrk_persistent){
            char nb[24];kputs("/dev/sda3 on /mnt/jrk type JRK (rw,dysk LBA=");
            num(nb,jrk_backing_lba);kputs(nb);kputs(", trwaly po reboot)\n");
        }
        else if(jrk_mounted)kputs("/dev/ram0 on /mnt/jrk type JRK (rw,ramdysk)\n");
        else kputs("mount: nic nie zamontowane (sudo mount /dev/ram0 /mnt/jrk)\n");
        kputs("ramfs on / type ramfs (drzewo folderow w RAM)\n");
        return 1;
    }
    if(starts(line,"mount ")){
        if(!jrk_valid()){kputs("mount: brak JRK na /dev/ram0 (najpierw: sudo mkfs.jrk)\n");return 1;}
        jrk_mounted=1;
        kputs(jrk_persistent?"mount: JRK z dysku zamontowany na /mnt/jrk (rw, trwaly)\n"
            :"mount: /dev/ram0 (JRK) zamontowany na /mnt/jrk (rw)\n");
        security_event("jrk: mount /mnt/jrk");
        return 1;
    }
    if(streq(line,"umount")||starts(line,"umount ")){
        jrk_mounted=0;kputs(jrk_persistent?"umount: /mnt/jrk odmontowany (dane zapisane na dysku)\n"
            :"umount: /mnt/jrk odmontowany (dane zostaja w RAM do reboot)\n");
        return 1;
    }
    if(starts(line,"ls /mnt/jrk"))return jrk_ls(line+3);
    if(starts(line,"cat /mnt/jrk/"))return jrk_cat(line+4);
    if(starts(line,"zapisz /mnt/jrk/")){
        const char *p=line+7; const char *sp=p;
        while(*sp&&*sp!=' ')sp++;
        char path[64];int l=sp-p;if(l>63)l=63;
        for(int i=0;i<l;i++)path[i]=p[i];path[l]=0;
        return jrk_write(path,*sp?sp+1:"",0);
    }
    if(starts(line,"touch /mnt/jrk/"))return jrk_write(line+6,"",0);
    if(starts(line,"mkdir /mnt/jrk/"))return jrk_write(line+6,"",1);
    if(starts(line,"rm /mnt/jrk/")){
        char name[32];int parent=split_jrk_path(line+3,name,sizeof(name));
        int idx=parent>=0?find_inode(name,parent):-1;
        if(idx<0){kputs("rm: brak pliku na JRK\n");return 1;}
        struct jrk_inode in;inode_load(idx,&in);
        if(in.nblocks)free_blocks(in.first,in.nblocks);
        in.mode=0;in.name[0]=0;inode_save(idx,&in);fs_jrk_sync();
        kputs("rm: usunieto ");kputs(line+3);kputs("\n");return 1;
    }
    if(starts(line,"chmod ")){
        /* chmod +x|-x /mnt/jrk/<plik> (flaga wykonywalnosci .sh) */
        const char *p=line+6; int on=-1;
        if(starts(p,"+x ")) {on=1;p+=3;}
        else if(starts(p,"-x ")){on=0;p+=3;}
        else if(starts(p,"755 ")){on=1;p+=4;}
        else if(starts(p,"644 ")){on=0;p+=4;}
        if(on<0||!starts(p,"/mnt/jrk/")){
            kputs("uzycie: chmod +x|-x /mnt/jrk/<plik>\n");return 1;}
        if(fs_jrk_set_exec(p,on)<0){
            kputs("chmod: brak pliku na JRK (zamontowany?)\n");return 1;}
        kputs("chmod: ");kputs(p);
        kputs(on?" wykonywalny (flaga .sh)\n":" niewykonywalny\n");
        return 1;
    }
    if(streq(line,"brave"))return cmd_brave(0);
    if(starts(line,"brave "))return cmd_brave(line+6);
    if(streq(line,"przegladarka"))return cmd_brave(0);
    if(starts(line,"przegladarka "))return cmd_brave(line+13);
    return 0;
}

/* Instalator GUI: swiezy JRK z plikiem instalacji, eksport sektorow
   na dysk docelowy (partycja JRK za ESP). */
int fs_jrk_prepare_install(const char *user, const char *lang) {
    /* Swiezy JRK dla dysku docelowego: odetnij backing dysku
       master, zeby mkfs/zapisy nie nadpisaly zainstalowanego
       systemu, z ktorego ewentualnie bootujemy. */
    fs_jrk_detach_backing();
    cmd_mkfs_jrk();
    jrk_mounted = 1;
    char txt[128]; txt[0] = 0;
    scat(txt, "ArmaniOS zainstalowany z live.\nUzytkownik: ", 128);
    scat(txt, user, 128);
    scat(txt, "\nJezyk: ", 128); scat(txt, lang, 128);
    scat(txt, "\nSystem plikow: JRK (DOS 8.3 + Unix)\n", 128);
    if (fs_jrk_write("/mnt/jrk/instalacja.txt", txt) < 0) return 0;
    if (fs_jrk_write("/mnt/jrk/czytaj.txt",
        "Witaj w zainstalowanym ArmaniOS.\n") < 0) return 0;
    return jrk_valid();
}
int fs_jrk_export_sector(unsigned idx, unsigned char buf[512]) {
    if (idx >= JRK_BLOCKS) return 0;
    for (int i = 0; i < 512; i++) buf[i] = jrk_disk[idx * 512 + i];
    return 1;
}

/* Wczytaj zainstalowany JRK z dysku master: partycja MBR typu
   0x4A (instalator), awaryjnie JRK pod stalym LBA 12288 (uklad
   instalatora). Walidacja magic + suma kontrolna superbloku. */
int fs_jrk_load_installed(void){
    static u8 mbr[512];
    struct disk_info d; drivers_disk_info_n(0,&d);
    if(!d.present||!d.readable)return 0;
    unsigned lba=0; int found=0;
    if(drivers_disk_read_sector_drive(0,0,mbr)&&
       mbr[510]==0x55&&mbr[511]==0xAA){
        for(int p=0;p<4;p++){
            const u8 *e=mbr+446+p*16;
            if(e[4]==0x4A&&rd32(e+12)>=JRK_BLOCKS){
                lba=rd32(e+8); found=1; break;
            }
        }
    }
    if(!found&&d.sectors>12288+JRK_BLOCKS)lba=12288;
    if(!lba)return 0;
    for(unsigned i=0;i<JRK_BLOCKS;i++)
        if(!drivers_disk_read_sector_drive(0,lba+i,jrk_disk+i*512))
            return 0;
    if(!memeq(jrk_disk,"JRK1",4)||jrk_rd32(508)!=jrk_checksum()){
        for(unsigned i=0;i<sizeof(jrk_disk);i++)jrk_disk[i]=0;
        jrk_formatted=0; jrk_mounted=0;
        return 0;
    }
    jrk_formatted=1; jrk_mounted=1;
    jrk_persistent=1; jrk_backing_drive=0; jrk_backing_lba=lba;
    unsigned stored_nonce=jrk_rd32(40);
    if(stored_nonce>=jrk_nonce_counter)
        jrk_nonce_counter=stored_nonce+1;
    for(unsigned i=0;i<JRK_BLOCKS;i++)
        jrk_synced_hash[i]=jrk_sector_hash(i);
    jrk_synced_valid=1;
    char nb[24];
    kputs("jrk: zainstalowany JRK wczytany z /dev/sda (LBA=");
    num(nb,lba);kputs(nb);
    kputs("), /mnt/jrk zamontowany, zapisy trafiaja na dysk\n");
    return 1;
}
