/* Sterowniki urzadzen systemowych ArmaniOS.
   Rejestr w stylu Linuksa + podstawowe sterowniki: CPU, PCI,
   GPU/display, USB, timer, RTC, klawiatura PS/2, dysk ATA
   (x86_64) oraz CPU, virtio-mmio, timer i RTC (ARM/ARM64).
   Kazdy sterownik realnie wykrywa sprzet w QEMU albo uczciwie
   raportuje jego brak - nic nie jest udawane.

   Zasada Armaniego (bez dublowania, zawsze najnowszy):
   - jedno urzadzenie = jeden aktywny sterownik w rejestrze,
   - rejestracja nowszej wersji zastępuje stara (stara wykluczona),
   - rejestracja starszej/rownej wersji = duplikat, odrzucona.
   Kernel ma jedna wersje (KERNEL_VERSION) - aktualizujemy go
   w miejscu, nigdy nie ma dwoch kerneli naraz. */
#include "drivers.h"
#include "arch.h"
#include "input.h"
#include "bootinfo.h"
#include "amd.h"
#include "persist.h"
#include "wifi.h"
/* Prywatny dzwiek startowy (glos Armaniego): private/ jest w
   .gitignore, wiec asset nie trafia do publicznego repo. Bez
   pliku kernel buduje sie normalnie i raportuje jego brak. */
#if defined(__has_include)
# if __has_include("../private/startup_voice.h")
#  include "../private/startup_voice.h"
#  define STARTUP_VOICE_PRESENT 1
# endif
#endif
#ifndef STARTUP_VOICE_PRESENT
# define STARTUP_VOICE_PRESENT 0
# define STARTUP_VOICE_RATE 22050
# define STARTUP_VOICE_SAMPLES 0
static const unsigned char startup_voice_adpcm[1]
    __attribute__((unused)) = {0};
#endif

typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long long u64;

/* ---------- drobne narzedzia ---------- */
/* Kontroler USB: wypelniany przez probe_usb (obie architektury),
   czytany przez usb-modeswitch/adb (kernel 2.9). */
static struct usb_info g_usb;
/* Karta dzwiekowa + PC speaker (3.0): wypelniane przez probe_sound. */
static struct sound_info g_sound = {0, 0, 0, 0, 0, 0, 70, 0, "", ""};
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *dst, const char *src, int max) {
    int i = 0;
    while (src[i] && i < max - 1) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void scat(char *dst, const char *src, int max) {
    int n = slen(dst);
    scpy(dst + n, src, max - n);
}
/* Dzielenie 64-bit przez mala liczbe bez libgcc (ARM 32-bit
   nie ma instrukcji dzielenia 64-bit). Zwraca reszte. */
static int divmod_small(u64 *v, int base) {
    u64 q = 0;
    u32 rem = 0;
    for (int i = 63; i >= 0; i--) {
        rem = (rem << 1) | (u32)((*v >> i) & 1);
        if (rem >= (u32)base) {
            rem -= (u32)base;
            q |= (u64)1 << i;
        }
    }
    *v = q;
    return (int)rem;
}
static void num_str(char *dst, u64 v, int base, int width) {
    char tmp[24]; int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v) {
        int d = divmod_small(&v, base);
        tmp[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
    }
    int i = 0;
    while (width > n) { dst[i++] = base == 16 ? '0' : ' '; width--; }
    while (n) dst[i++] = tmp[--n];
    dst[i] = 0;
}
static void kputnum(u64 v) { char b[24]; num_str(b, v, 10, 0); kputs(b); }
static void kputhex(u64 v, int width) {
    char b[24]; kputs("0x"); num_str(b, v, 16, width); kputs(b);
}

/* ---------- dmesg: bufor logu kernela ---------- */
#define DMESG_LINES 64
#define DMESG_LEN 112
static char dmesg_buf[DMESG_LINES][DMESG_LEN];
static int dmesg_count;

static void dmesg_log(const char *msg) {
    if (dmesg_count < DMESG_LINES) {
        char *line = dmesg_buf[dmesg_count];
        line[0] = 0;
        scat(line, "[    ", DMESG_LEN);
        char nb[16]; num_str(nb, (u64)dmesg_count, 10, 3);
        scat(line, nb, DMESG_LEN);
        scat(line, "] ", DMESG_LEN);
        scat(line, msg, DMESG_LEN);
        dmesg_count++;
    }
    kputs(msg);
    kputs("\n");
}

/* ---------- rejestr sterownikow (newest-wins, bez dublowania) ---------- */
#define MAX_DRIVERS 48
struct driver {
    char name[24];        /* unikalna nazwa = urzadzenie/klasa */
    char cls[16];         /* cpu/pci/gpu/usb/timer/rtc/input/disk/audio */
    u32 version;          /* (major<<16)|minor */
    int (*probe)(char *detail, int max); /* 1 = wykryto/inicjalizacja OK */
    int active;           /* probe zakonczony sukcesem */
    int enabled;          /* menedzer urzadzen: wlaczony */
    u32 checksum;         /* suma kontrolna wpisu (integralnosc) */
    char detail[96];
    char source[72];      /* sterownik z .inf: Provider/Class/HWID */
};
static struct driver registry[MAX_DRIVERS];
static int registry_count;

static void ver_str(char *dst, u32 v) {
    char a[12], b[12];
    num_str(a, v >> 16, 10, 0);
    num_str(b, v & 0xFFFF, 10, 0);
    dst[0] = 0; scat(dst, a, 24); scat(dst, ".", 24); scat(dst, b, 24);
}

/* Suma kontrolna wpisu sterownika (FNV-1a: nazwa+klasa+wersja+
   adres probe). Rejestracja z niezgodna suma jest odrzucana. */
static u32 driver_checksum(const char *name, const char *cls, u32 version,
                           int (*probe)(char *, int)) {
    u32 h = 2166136261u;
    for (const char *p = name; *p; p++) { h ^= (u8)*p; h *= 16777619u; }
    for (const char *p = cls; *p; p++) { h ^= (u8)*p; h *= 16777619u; }
    for (int i = 0; i < 4; i++) { h ^= (version >> (8 * i)) & 0xFF; h *= 16777619u; }
    unsigned long pa = (unsigned long)probe;
    for (int i = 0; i < (int)sizeof(pa); i++) { h ^= (pa >> (8 * i)) & 0xFF; h *= 16777619u; }
    return h;
}

/* Rejestracja sterownika. Zwraca 1, jesli wpis jest aktywny
   w rejestrze po operacji. Duplikat starszy/rowny: odrzucony.
   Nowszy: zastępuje stary, ktory zostaje wykluczony. */
static int register_driver_ex(const char *name, const char *cls, u32 version,
                              int (*probe)(char *, int), u32 expected_sum) {
    char msg[DMESG_LEN], v1[24], v2[24];
    u32 sum = driver_checksum(name, cls, version, probe);
    if (expected_sum && expected_sum != sum) {
        msg[0] = 0;
        scat(msg, "drivers: INTEGRALNOSC ", DMESG_LEN);
        scat(msg, name, DMESG_LEN);
        scat(msg, " suma kontrolna niezgodna - rejestracja odrzucona",
             DMESG_LEN);
        dmesg_log(msg);
        return 0;
    }
    for (int i = 0; i < registry_count; i++) {
        if (!streq(registry[i].name, name)) continue;
        ver_str(v1, registry[i].version);
        ver_str(v2, version);
        if (version <= registry[i].version) {
            msg[0] = 0;
            scat(msg, "drivers: duplikat ", DMESG_LEN);
            scat(msg, name, DMESG_LEN); scat(msg, " v", DMESG_LEN);
            scat(msg, v2, DMESG_LEN);
            scat(msg, " odrzucony (aktywny v", DMESG_LEN);
            scat(msg, v1, DMESG_LEN);
            scat(msg, ", bez dublowania)", DMESG_LEN);
            dmesg_log(msg);
            return 0;
        }
        msg[0] = 0;
        scat(msg, "drivers: aktualizacja ", DMESG_LEN);
        scat(msg, name, DMESG_LEN); scat(msg, " v", DMESG_LEN);
        scat(msg, v1, DMESG_LEN); scat(msg, " -> v", DMESG_LEN);
        scat(msg, v2, DMESG_LEN);
        scat(msg, " (stary wykluczony)", DMESG_LEN);
        dmesg_log(msg);
        scpy(registry[i].cls, cls, sizeof(registry[i].cls));
        registry[i].version = version;
        registry[i].probe = probe;
        registry[i].checksum = sum;
        registry[i].active = 0; registry[i].enabled = 1;
        registry[i].detail[0] = 0; registry[i].source[0] = 0;
        return 1;
    }
    if (registry_count >= MAX_DRIVERS) return 0;
    struct driver *d = &registry[registry_count++];
    scpy(d->name, name, sizeof(d->name));
    scpy(d->cls, cls, sizeof(d->cls));
    d->version = version;
    d->probe = probe; d->checksum = sum; d->active = 0; d->enabled = 1;
    d->detail[0] = 0; d->source[0] = 0;
    return 1;
}
static int register_driver(const char *name, const char *cls, u32 version,
                           int (*probe)(char *, int)) {
    return register_driver_ex(name, cls, version, probe,
                              driver_checksum(name, cls, version, probe));
}

/* Sterownik zainstalowany z pliku .inf: nie ma kodu kernela,
   wpis w rejestrze niesie Provider/Class/HWID w polu source. */
static int probe_inf(char *detail, int max) {
    scpy(detail, "sterownik z pliku .inf (rejestr RAM)", max);
    return 1;
}
static void probe_one(int i) {
    struct driver *d = &registry[i];
    char msg[DMESG_LEN], v[24];
    ver_str(v, d->version);
    d->detail[0] = 0;
    d->active = (d->enabled && d->probe) ? d->probe(d->detail, sizeof(d->detail)) : 0;
    if (d->active && d->probe == probe_inf && d->source[0])
        scpy(d->detail, d->source, sizeof(d->detail));
    if (!d->enabled) scpy(d->detail, "wylaczony w menedzerze urzadzen", sizeof(d->detail));
    msg[0] = 0;
    scat(msg, d->name, DMESG_LEN);
    scat(msg, " v", DMESG_LEN); scat(msg, v, DMESG_LEN);
    scat(msg, d->active ? ": " : ": brak - ", DMESG_LEN);
    scat(msg, d->detail, DMESG_LEN);
    dmesg_log(msg);
}
static void probe_all(void) {
    for (int i = 0; i < registry_count; i++) probe_one(i);
}

/* API dla security/auto-update. */
unsigned drivers_version_of(const char *name) {
    for (int i = 0; i < registry_count; i++)
        if (streq(registry[i].name, name)) return registry[i].version;
    return 0;
}
int drivers_try_update(const char *name, unsigned version) {
    for (int i = 0; i < registry_count; i++) {
        if (!streq(registry[i].name, name)) continue;
        if (!register_driver(name, registry[i].cls, version,
                             registry[i].probe))
            return 0;   /* starsza/rowna albo integralnosc: odrzucona */
        probe_one(i);   /* nowsza: prze-sonduj, jeden aktywny wpis */
        return 1;
    }
    return 0;
}
void drivers_integrity(int *ok, int *total) {
    *ok = 0; *total = registry_count;
    for (int i = 0; i < registry_count; i++)
        if (registry[i].checksum ==
            driver_checksum(registry[i].name, registry[i].cls,
                            registry[i].version, registry[i].probe))
            (*ok)++;
}

/* ==================================================================
   x86_64: porty IO, CPUID, PCI, VGA, USB, PIT/TSC, RTC CMOS,
   klawiatura PS/2 (i8042), dysk ATA PIO.
   ================================================================== */
#ifdef ARCH_X86_64
static inline void outb(u16 port, u8 v) {
    __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port));
}
static inline u8 inb(u16 port) {
    u8 v; __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port)); return v;
}
static inline void outw(u16 port, u16 v) {
    __asm__ volatile("outw %0, %1" :: "a"(v), "Nd"(port));
}
static inline u16 inw(u16 port) {
    u16 v; __asm__ volatile("inw %1, %0" : "=a"(v) : "Nd"(port)); return v;
}
static inline void outl(u16 port, u32 v) {
    __asm__ volatile("outl %0, %1" :: "a"(v), "Nd"(port));
}
static inline u32 inl(u16 port) {
    u32 v; __asm__ volatile("inl %1, %0" : "=a"(v) : "Nd"(port)); return v;
}
static void io_wait(void) { outb(0x80, 0); }

/* --- CPU --- */
static char cpu_vendor[16], cpu_brand[64];
static int cpu_logical = 1, cpu_family, cpu_model, cpu_stepping;
static void cpuid(u32 leaf, u32 *a, u32 *b, u32 *c, u32 *d) {
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
                     : "a"(leaf), "c"(0));
}
static int probe_cpu(char *detail, int max) {
    u32 a, b, c, d;
    cpuid(0, &a, &b, &c, &d);
    u32 maxleaf = a;
    u32 regs[3] = {b, d, c};
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 4; j++)
            cpu_vendor[i * 4 + j] = (char)(regs[i] >> (8 * j));
    cpu_vendor[12] = 0;
    cpu_brand[0] = 0;
    cpuid(0x80000000, &a, &b, &c, &d);
    if (a >= 0x80000004) {
        for (int leaf = 0; leaf < 3; leaf++) {
            cpuid(0x80000002 + (u32)leaf, &a, &b, &c, &d);
            u32 r[4] = {a, b, c, d};
            for (int i = 0; i < 4; i++)
                for (int j = 0; j < 4; j++)
                    cpu_brand[leaf * 16 + i * 4 + j] =
                        (char)(r[i] >> (8 * j));
        }
        cpu_brand[48] = 0;
        /* przytnij wiodace spacje */
        int s = 0; while (cpu_brand[s] == ' ') s++;
        if (s) { int i = 0; while (cpu_brand[s + i]) { cpu_brand[i] = cpu_brand[s + i]; i++; } cpu_brand[i] = 0; }
    }
    if (maxleaf >= 1) {
        cpuid(1, &a, &b, &c, &d);
        cpu_stepping = (int)(a & 0xF);
        cpu_model = (int)((a >> 4) & 0xF) + (int)(((a >> 16) & 0xF) << 4);
        cpu_family = (int)((a >> 8) & 0xF) + (int)(((a >> 20) & 0xFF));
        cpu_logical = (int)((b >> 16) & 0xFF);
        if (cpu_logical < 1) cpu_logical = 1;
    }
    detail[0] = 0;
    scat(detail, cpu_brand[0] ? cpu_brand : cpu_vendor, max);
    return 1;
}

/* --- PCI (mechanizm #1: porty 0xCF8/0xCFC) --- */
#define MAX_PCI 32
struct pci_dev {
    u8 bus, slot, func;
    u16 vendor, device;
    u8 class_code, subclass, prog_if;
    u32 bar[6];
};
static struct pci_dev pci_devs[MAX_PCI];
static int pci_count;

static u32 pci_read(u8 bus, u8 slot, u8 func, u8 off) {
    outl(0xCF8, 0x80000000u | ((u32)bus << 16) | ((u32)slot << 11) |
                ((u32)func << 8) | (off & 0xFC));
    return inl(0xCFC);
}
static void pci_write(u8 bus, u8 slot, u8 func, u8 off, u32 v) {
    outl(0xCF8, 0x80000000u | ((u32)bus << 16) | ((u32)slot << 11) |
                ((u32)func << 8) | (off & 0xFC));
    outl(0xCFC, v);
}
static int probe_pci(char *detail, int max) {
    pci_count = 0;
    for (int bus = 0; bus < 4 && pci_count < MAX_PCI; bus++)
        for (int slot = 0; slot < 32 && pci_count < MAX_PCI; slot++)
            for (int func = 0; func < 8 && pci_count < MAX_PCI; func++) {
                u32 id = pci_read((u8)bus, (u8)slot, (u8)func, 0);
                if ((id & 0xFFFF) == 0xFFFF) {
                    if (func == 0) break;
                    continue;
                }
                struct pci_dev *p = &pci_devs[pci_count++];
                p->bus = (u8)bus; p->slot = (u8)slot; p->func = (u8)func;
                p->vendor = (u16)id; p->device = (u16)(id >> 16);
                u32 cls = pci_read((u8)bus, (u8)slot, (u8)func, 0x08);
                p->class_code = (u8)(cls >> 24);
                p->subclass = (u8)(cls >> 16);
                p->prog_if = (u8)(cls >> 8);
                for (int i = 0; i < 6; i++)
                    p->bar[i] = pci_read((u8)bus, (u8)slot, (u8)func,
                                         (u8)(0x10 + 4 * i));
                if (func == 0) {
                    u32 hdr = pci_read((u8)bus, (u8)slot, 0, 0x0C);
                    if (!((hdr >> 16) & 0x80)) break; /* single-function */
                }
            }
    char nb[12]; num_str(nb, (u64)pci_count, 10, 0);
    detail[0] = 0;
    scat(detail, "urzadzen PCI: ", max); scat(detail, nb, max);
    return pci_count > 0;
}
static const char *pci_class_name(u8 cls, u8 sub) {
    switch (cls) {
    case 0x00: return "urzadzenie sprzed PCI 2.0";
    case 0x01: return sub == 0x01 ? "kontroler IDE" :
                      sub == 0x06 ? "kontroler SATA" :
                      sub == 0x08 ? "kontroler NVMe" : "pamiec masowa";
    case 0x02: return sub == 0x80 ? "sieciowa inna (WLAN?)" :
                      "karta sieciowa (Ethernet)";
    case 0x0D: return sub == 0x11 ? "Bluetooth" :
                      "kontroler bezprzewodowy (WLAN/BT)";
    case 0x03: return sub == 0x00 ? "VGA (GPU)" : "kontroler wyswietlania";
    case 0x04: return sub == 0x01 ? "audio AC97" : sub == 0x03 ? "audio Intel HDA" : "multimedia/audio";
    case 0x06: return sub == 0x00 ? "most hosta" :
                      sub == 0x01 ? "most ISA" : "most";
    case 0x0C: return sub == 0x03 ? "kontroler USB (UHCI/OHCI/EHCI/xHCI)" :
                      sub == 0x00 ? "FireWire/IEEE1394" :
                      sub == 0x05 ? "SMBus" : "magistrala szeregowa";
    case 0x08: return sub == 0x05 ? "SD Host Controller" :
                      "urzadzenie systemowe (m.in. Thunderbolt/TPM)";
    default: return "inne";
    }
}

/* --- GPU/display: wykrycie VGA przez PCI (bez akceleracji) --- */
static int probe_gpu(char *detail, int max) {
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->class_code != 0x03) continue;
        char vb[12], db[12], fb[16];
        num_str(vb, p->vendor, 16, 4);
        num_str(db, p->device, 16, 4);
        num_str(fb, p->bar[0] & ~0xFu, 16, 8);
        detail[0] = 0;
        scat(detail, p->vendor == 0x10DE ? "NVIDIA GPU VGA/SVGA " :
                     (p->vendor == 0x1002 || p->vendor == 0x1022) ?
                         "AMD/ATI GPU VGA/SVGA " :
                     p->vendor == 0x8086 ? "Intel GPU VGA/SVGA " :
                     "GPU VGA/SVGA ", max);
        scat(detail, vb, max);
        scat(detail, ":", max); scat(detail, db, max);
        scat(detail, " framebuffer 0x", max); scat(detail, fb, max);
        scat(detail, " (tylko wykrycie, brak akceleracji)", max);
        return 1;
    }
    scpy(detail, "brak urzadzenia VGA na PCI, konsola serial", max);
    return 0;
}

/* --- USB: kontrolery z PCI + status portow UHCI root hub --- */
static const char *usb_kind(u8 prog_if) {
    switch (prog_if) {
    case 0x00: return "UHCI USB 1.1";
    case 0x10: return "OHCI USB 1.1";
    case 0x20: return "EHCI USB 2.0";
    case 0x30: return "xHCI USB 3.x";
    default: return "USB";
    }
}
static int probe_usb(char *detail, int max) {
    int found = 0;
    detail[0] = 0;
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->class_code != 0x0C || p->subclass != 0x03) continue;
        if (found) scat(detail, ", ", max);
        scat(detail, usb_kind(p->prog_if), max);
        found++;
    }
    g_usb.present = found > 0;
    scpy(g_usb.name, detail, 48);
    if (!found) {
        scpy(detail, "brak kontrolera USB na PCI", max);
        scpy(g_usb.name, detail, 48);
        return 0;
    }
    scat(detail, " (enumeracja: lsusb)", max);
    return 1;
}
/* --- USB host (5.4): UHCI enumeracja + EHCI/xHCI porty ---
   UHCI: prawdziwy sterownik hosta - reset kontrolera i portow,
   frame list, QH/TD, transfery kontrolne endpoint 0
   (GET_DESCRIPTOR device/config/string, SET_ADDRESS,
   SET_CONFIGURATION), identyfikacja klasy (HID/mass storage/
   hub/CDC). EHCI/xHCI: odczyt statusu portow z MMIO (bez
   transferow - uczciwie). OHCI: tylko wykrycie kontrolera. */
struct usb_dev_info {
    int used, port, addr, low_speed;
    unsigned vid, pid;
    int cls, sub, proto, config;
    char manufacturer[32], product[40];
};
#define MAX_USB_DEVS 8
static struct usb_dev_info usb_devs[MAX_USB_DEVS];
static int usb_dev_count;

static u64 usb_rdtsc(void) {
    u32 lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}
static void usb_delay_ms(int ms) {
    u64 start = usb_rdtsc();
    u64 ticks = (u64)ms * 1000000u;  /* zakladamy >=1 GHz TSC */
    while (usb_rdtsc() - start < ticks) { }
}
struct uhci_td {
    volatile u32 link, status, token, buffer;
    u32 pad[4];
} __attribute__((aligned(16)));
struct uhci_qh {
    volatile u32 head, elem;
    u32 pad[2];
} __attribute__((aligned(16)));
static u32 uhci_frame_list[1024] __attribute__((aligned(4096)));
static struct uhci_qh uhci_qh;
static struct uhci_td uhci_tds[48];
static u8 uhci_setup_buf[8] __attribute__((aligned(16)));
static u8 uhci_data_buf[512] __attribute__((aligned(16)));
static u32 phys32(const void *p) {
    return (u32)(unsigned long)p;  /* identity mapping 0..4GiB */
}
/* Transfer kontrolny EP0. Zwraca bajty danych albo -1. */
static int uhci_control(u16 io, int addr, int low_speed,
                        const u8 setup[8], u8 *data, int len, int in) {
    for (int i = 0; i < 8; i++) uhci_setup_buf[i] = setup[i];
    int chunk = low_speed ? 8 : 64;
    int ndata = len ? (len + chunk - 1) / chunk : 0;
    int ntd = 1 + ndata + 1;
    if (ntd > 48) return -1;
    for (int i = 0; i < ntd; i++) {
        struct uhci_td *td = &uhci_tds[i];
        td->link = (i + 1 < ntd)
            ? (phys32(&uhci_tds[i + 1]) | 4)   /* depth-first */
            : 1;                               /* terminate */
        td->status = (3u << 27) |              /* 3 bledy */
                     (low_speed ? (1u << 26) : 0) |
                     (1u << 23);               /* active */
        int pid, toggle, tlen;
        const u8 *buf;
        if (i == 0) {                          /* SETUP */
            pid = 0x2D; toggle = 0; tlen = 8; buf = uhci_setup_buf;
        } else if (i <= ndata) {               /* DATA */
            int off = (i - 1) * chunk;
            tlen = len - off > chunk ? chunk : len - off;
            pid = in ? 0x69 : 0xE1;
            toggle = i & 1;
            buf = data + off;
            if (!in)
                for (int k = 0; k < tlen; k++)
                    uhci_data_buf[off + k] = data[off + k];
            buf = uhci_data_buf + off;
        } else {                               /* STATUS */
            pid = in ? 0xE1 : 0x69;
            toggle = 1; tlen = 0; buf = uhci_data_buf;
        }
        td->token = (u32)pid | ((u32)addr << 8) |
                    ((u32)toggle << 19) |
                    ((u32)(tlen ? tlen - 1 : 0x7FF) << 21);
        td->buffer = phys32(buf);
    }
    uhci_qh.head = 1;
    uhci_qh.elem = phys32(&uhci_tds[0]);
    /* czekaj na ostatni TD (timeout ~0.5 s TSC) */
    u64 start = usb_rdtsc();
    while (uhci_tds[ntd - 1].status & (1u << 23)) {
        if (usb_rdtsc() - start > 500000000ull) return -1;
    }
    int total = 0;
    for (int i = 0; i < ntd; i++) {
        u32 st = uhci_tds[i].status;
        if (st & 0x7E0000u) return -1;         /* bity bledow */
        if (i >= 1 && i <= ndata) {
            int act = (int)(st & 0x7FF);
            total += act == 0x7FF ? 0 : act + 1;
        }
    }
    if (in && total > 0)
        for (int i = 0; i < total && i < len; i++) data[i] = uhci_data_buf[i];
    (void)io;
    return total;
}
static int uhci_get_desc(u16 io, int addr, int low, int type, int idx,
                         u8 *buf, int len) {
    u8 setup[8] = {0x80, 6, (u8)idx, (u8)type,
                   0x09, 0x04, (u8)len, (u8)(len >> 8)};
    if (type != 3) { setup[4] = 0; setup[5] = 0; }
    return uhci_control(io, addr, low, setup, buf, len, 1);
}
static void usb_string(u16 io, int addr, int low, int idx,
                       char *dst, int max) {
    dst[0] = 0;
    if (!idx) return;
    static u8 buf[128];
    int n = uhci_get_desc(io, addr, low, 3, idx, buf, 128);
    if (n < 4) return;
    int slen2 = buf[0] < n ? buf[0] : n;
    int o = 0;
    for (int i = 2; i + 1 < slen2 && o < max - 1; i += 2)
        dst[o++] = (buf[i] >= 32 && buf[i] < 127) ? (char)buf[i] : '?';
    dst[o] = 0;
}
static const char *usb_class_name(int cls) {
    switch (cls) {
    case 0: return "per-interface";
    case 1: return "audio";
    case 2: return "CDC/comm";
    case 3: return "HID";
    case 6: return "image/PTP";
    case 7: return "printer";
    case 8: return "mass storage";
    case 9: return "hub";
    case 10: return "CDC data";
    case 14: return "video";
    case 224: return "wireless";
    case 255: return "vendor-specific";
    default: return "inna";
    }
}
static void uhci_enumerate_device(u16 io, int low, int port,
                                  int depth);
static void uhci_enumerate_device(u16 io, int low, int port,
                                  int depth) {

static u8 desc[256];
int n = uhci_get_desc(io, 0, low, 1, 0, desc, 8);
if (n < 8) return;
int addr = 2 + usb_dev_count;
u8 set_addr[8] = {0, 5, (u8)addr, 0, 0, 0, 0, 0};
if (uhci_control(io, 0, low, set_addr, desc, 0, 0) < 0)
    return;
usb_delay_ms(10);
n = uhci_get_desc(io, addr, low, 1, 0, desc, 18);
if (n < 18) return;
struct usb_dev_info *d = &usb_devs[usb_dev_count];
d->used = 1; d->port = port; d->addr = addr;
d->low_speed = low;
d->vid = desc[8] | (desc[9] << 8);
d->pid = desc[10] | (desc[11] << 8);
d->cls = desc[4]; d->sub = desc[5]; d->proto = desc[6];
d->config = 0;
d->manufacturer[0] = d->product[0] = 0;
int i_man = desc[14], i_prod = desc[15];
/* konfiguracja: naglowek + calosc, klasy interfejsow */
n = uhci_get_desc(io, addr, low, 2, 0, desc, 9);
if (n >= 9) {
    int total = desc[2] | (desc[3] << 8);
    if (total > 256) total = 256;
    d->config = desc[5];
    n = uhci_get_desc(io, addr, low, 2, 0, desc, total);
    if (n > 9 && d->cls == 0) {
        for (int q = 9; q + 2 <= n; ) {
            int l = desc[q], ty = desc[q + 1];
            if (l < 2) break;
            if (ty == 4 && q + 9 <= n) {
                d->cls = desc[q + 5];
                d->sub = desc[q + 6];
                d->proto = desc[q + 7];
                break;
            }
            q += l;
        }
    }
    u8 set_cfg[8] = {0, 9, (u8)d->config, 0, 0, 0, 0, 0};
    uhci_control(io, addr, low, set_cfg, desc, 0, 0);
}
usb_string(io, addr, low, i_man, d->manufacturer, 32);
usb_string(io, addr, low, i_prod, d->product, 40);
if (usb_dev_count < MAX_USB_DEVS) usb_dev_count++;
/* Hub: enumeruj urzadzenia na portach downstream
   (GET_STATUS/SET_FEATURE PORT_RESET, klasa hub). */
if (d->cls == 9 && depth < 2) {
    static u8 hubdesc[16];
    u8 get_hub[8] = {0xA0, 6, 0, 0x29, 0, 0, 16, 0};
    int hn = uhci_control(io, addr, low, get_hub, hubdesc, 16, 1);
    int nports = hn >= 3 ? hubdesc[2] : 0;
    for (int hp = 1; hp <= nports && hp <= 8; hp++) {
        static u8 pstat[4];
        u8 get_st[8] = {0xA3, 0, 0, 0, (u8)hp, 0, 4, 0};
        if (uhci_control(io, addr, low, get_st, pstat, 4, 1) < 4)
            continue;
        unsigned ps = pstat[0] | (pstat[1] << 8);
        if (!(ps & 1)) continue;          /* brak polaczenia */
        u8 set_rst[8] = {0x23, 3, 4, 0, (u8)hp, 0, 0, 0};
        uhci_control(io, addr, low, set_rst, pstat, 0, 0);
        usb_delay_ms(50);
        if (uhci_control(io, addr, low, get_st, pstat, 4, 1) < 4)
            continue;
        ps = pstat[0] | (pstat[1] << 8);
        /* wyczysc zmiany: C_PORT_CONNECTION=16, C_PORT_RESET=20 */
        u8 clr1[8] = {0x23, 1, 16, 0, (u8)hp, 0, 0, 0};
        u8 clr2[8] = {0x23, 1, 20, 0, (u8)hp, 0, 0, 0};
        uhci_control(io, addr, low, clr1, pstat, 0, 0);
        uhci_control(io, addr, low, clr2, pstat, 0, 0);
        if (!(ps & 1) || !(ps & 2)) continue;
        int dlow = (ps & 0x200) ? 1 : 0;
        uhci_enumerate_device(io, dlow, hp, depth + 1);
    }
}
}
static void uhci_enumerate(struct pci_dev *p) {
    if (!(p->bar[4] & 1)) return;
    u16 io = (u16)(p->bar[4] & ~0x1Fu);
    /* bus mastering + IO enable */
    u32 cmd = pci_read(p->bus, p->slot, p->func, 0x04);
    pci_write(p->bus, p->slot, p->func, 0x04, cmd | 0x5);
    /* reset kontrolera */
    outw(io + 0x00, 0x0002);                  /* HCRESET */
    for (int i = 0; i < 100000 && (inw(io + 0x00) & 2); i++) { }
    outw(io + 0x00, 0x0004);                  /* global reset */
    usb_delay_ms(50);
    outw(io + 0x00, 0);
    outw(io + 0x04, 0);                       /* bez przerwan */
    outw(io + 0x06, 0);                       /* FRNUM */
    for (int i = 0; i < 1024; i++)
        uhci_frame_list[i] = phys32(&uhci_qh) | 2;
    uhci_qh.head = 1; uhci_qh.elem = 1;
    outl(io + 0x08, phys32(uhci_frame_list));  /* FLBASEADD */
    outw(io + 0x02, 0xFFFF);                  /* wyczysc status */
    outw(io + 0x00, 0x0081);                  /* run + 64B max packet */
    usb_delay_ms(10);
    for (int port = 0; port < 2; port++) {
        u16 pio = (u16)(io + 0x10 + 2 * port);
        u16 st = inw(pio);
        if (!(st & 1)) continue;              /* brak urzadzenia */
        /* reset portu */
        outw(pio, (u16)((st & ~0x000A) | 0x0200));
        usb_delay_ms(50);
        outw(pio, (u16)(inw(pio) & ~0x0200));
        usb_delay_ms(10);
        st = inw(pio);
        outw(pio, (u16)(st | 0x0004));        /* enable */
        usb_delay_ms(10);
        st = inw(pio);
        if (!(st & 1) || !(st & 4)) continue;
        uhci_enumerate_device(io, (st & 0x0100) ? 1 : 0, port + 1, 0);
    }
}
static void usb_rescan(void) {
    usb_dev_count = 0;
    for (int i = 0; i < MAX_USB_DEVS; i++) usb_devs[i].used = 0;
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->class_code == 0x0C && p->subclass == 0x03 &&
            p->prog_if == 0x00)
            uhci_enumerate(p);
    }
}
static void ehci_xhci_ports(struct pci_dev *p) {
    if (p->bar[0] & 1) {
        kputs("  (BAR0 IO, status portow MMIO niedostepny)\n");
        return;
    }
    u32 base = p->bar[0] & ~0xFu;
    if (!base) {  /* identity mapping obejmuje 0..4GiB */
        kputs("  (BAR0 MMIO nieprzydzielony: ");
        kputhex(p->bar[0], 8); kputs(")\n");
        return;
    }
    volatile u32 *mmio = (volatile u32 *)(unsigned long)base;
    u32 caplen = mmio[0] & 0xFF;
    if (p->prog_if == 0x20) {                 /* EHCI */
        u32 params = mmio[1];                 /* HCSPARAMS */
        int ports = (int)(params & 0xF);
        volatile u32 *op = (volatile u32 *)((unsigned long)base + caplen);
        for (int i = 0; i < ports && i < 8; i++) {
            u32 ps = op[(0x44 + 4 * i) / 4];
            kputs("  port "); kputnum((u64)i + 1);
            kputs(": PORTSC="); kputhex(ps, 8);
            kputs(ps & 1 ? " urzadzenie podlaczone" : " pusty");
            kputs(ps & 4 ? ", wlaczony" : "");
            kputs(ps & 0x2000 ? ", wlasciciel companion (UHCI/OHCI)" : "");
            kputs("\n");
        }
        kputs("  (EHCI: status portow z MMIO; transfery EHCI "
              "niezaimplementowane)\n");
    } else if (p->prog_if == 0x30) {          /* xHCI */
        u32 params = mmio[1];                 /* HCSPARAMS1 */
        int ports = (int)(params >> 24);
        volatile u32 *op = (volatile u32 *)((unsigned long)base + caplen);
        for (int i = 0; i < ports && i < 8; i++) {
            u32 ps = op[(0x400 + 0x10 * i) / 4];
            kputs("  port "); kputnum((u64)i + 1);
            kputs(": PORTSC="); kputhex(ps, 8);
            kputs(ps & 1 ? " urzadzenie podlaczone" : " pusty");
            kputs(ps & 2 ? ", wlaczony" : "");
            kputs(", predkosc="); kputnum((ps >> 10) & 0xF);
            kputs("\n");
        }
        kputs("  (xHCI: status portow z MMIO; transfery xHCI "
              "niezaimplementowane)\n");
    }
}
static void lsusb_x86(void) {
    usb_rescan();
    int found = 0;
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->class_code != 0x0C || p->subclass != 0x03) continue;
        found++;
        kputs("Bus "); kputnum(p->bus);
        kputs(" kontroler "); kputs(usb_kind(p->prog_if));
        kputs(" "); kputhex(p->vendor, 4); kputs(":");
        kputhex(p->device, 4);
        kputs(" na "); kputnum(p->bus); kputs(":");
        kputnum(p->slot); kputs("."); kputnum(p->func);
        kputs("\n");
        if (p->prog_if == 0x00 && (p->bar[4] & 1)) {
            u16 io = (u16)(p->bar[4] & ~0x1Fu);
            for (int port = 0; port < 2; port++) {
                u16 st = inw((u16)(io + 0x10 + 2 * port));
                kputs("  port "); kputnum((u64)port + 1);
                kputs(": PORTSC="); kputhex(st, 4);
                kputs(st & 1 ? " urzadzenie podlaczone" : " pusty");
                kputs(st & 4 ? ", wlaczony" : "");
                kputs(st & 0x100 ? ", low-speed" : ", full-speed");
                kputs("\n");
            }
        } else if (p->prog_if == 0x20 || p->prog_if == 0x30) {
            ehci_xhci_ports(p);
        } else {
            kputs("  (OHCI: wykrycie kontrolera, enumeracja "
                  "niezaimplementowana)\n");
        }
    }
    if (!found) { kputs("brak kontrolera USB\n"); return; }
    if (!usb_dev_count) {
        kputs("Urzadzenia USB: brak (UHCI enumeracja: nic na "
              "portach root hub)\n");
        return;
    }
    kputs("Urzadzenia USB (enumeracja UHCI, deskryptory EP0):\n");
    for (int i = 0; i < usb_dev_count; i++) {
        struct usb_dev_info *d = &usb_devs[i];
        kputs("  Bus 001 Device "); kputnum((u64)d->addr);
        kputs(": ID "); kputhex(d->vid, 4); kputs(":");
        kputhex(d->pid, 4);
        if (d->manufacturer[0] || d->product[0]) {
            kputs(" "); kputs(d->manufacturer);
            kputs(" "); kputs(d->product);
        }
        kputs("\n    port "); kputnum((u64)d->port);
        kputs(d->low_speed ? ", low-speed" : ", full-speed");
        kputs(", klasa "); kputnum((u64)d->cls);
        kputs(" ("); kputs(usb_class_name(d->cls)); kputs(")");
        kputs(", sub "); kputnum((u64)d->sub);
        kputs(", proto "); kputnum((u64)d->proto);
        kputs(", konfiguracja "); kputnum((u64)d->config);
        kputs(" ustawiona\n");
    }
}

/* --- Timer: PIT + TSC --- */
static u64 rdtsc(void) {
    u32 lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}
static u64 tsc_start;
static int probe_timer(char *detail, int max) {
    /* PIT kanal 0, tryb 2, dzielnik 11932 (~100 Hz) */
    outb(0x43, 0x34);
    outb(0x40, 0x9C); io_wait();
    outb(0x40, 0x2E); io_wait();
    tsc_start = rdtsc();
    scpy(detail, "PIT 8254 (~100 Hz) + TSC", max);
    return 1;
}

/* --- RTC CMOS --- */
static u8 cmos_read(u8 reg) {
    outb(0x70, reg); io_wait();
    return inb(0x71);
}
static int bcd(u8 v) { return (v >> 4) * 10 + (v & 0xF); }
static int rtc_fields(int *y, int *mo, int *d, int *h, int *mi, int *s) {
    int tries = 0;
    while ((cmos_read(0x0A) & 0x80) && tries++ < 100000) { }
    *s = bcd(cmos_read(0x00)); *mi = bcd(cmos_read(0x02));
    *h = bcd(cmos_read(0x04)); *d = bcd(cmos_read(0x07));
    *mo = bcd(cmos_read(0x08)); *y = 2000 + bcd(cmos_read(0x09));
    return *mo >= 1 && *mo <= 12 && *d >= 1 && *d <= 31;
}
static int probe_rtc(char *detail, int max) {
    int y, mo, d, h, mi, s;
    if (!rtc_fields(&y, &mo, &d, &h, &mi, &s)) {
        scpy(detail, "RTC CMOS nie odpowiada sensownie", max);
        return 0;
    }
    char nb[12];
    detail[0] = 0;
    scat(detail, "RTC CMOS, ", max);
    num_str(nb, (u64)y, 10, 0); scat(detail, nb, max);
    scat(detail, "-", max);
    num_str(nb, (u64)mo, 10, 2); scat(detail, nb, max);
    scat(detail, "-", max);
    num_str(nb, (u64)d, 10, 2); scat(detail, nb, max);
    return 1;
}

/* --- Klawiatura PS/2 (i8042) --- */
static int ps2_wait_write(void) {
    for (int i = 0; i < 100000; i++)
        if (!(inb(0x64) & 0x02)) return 1;
    return 0;
}
static int ps2_wait_read(void) {
    for (int i = 0; i < 100000; i++)
        if (inb(0x64) & 0x01) return 1;
    return 0;
}
static int probe_ps2(char *detail, int max) {
    if (input_kbd_ready()) {
        scpy(detail, "klawiatura PS/2 (i8042, polling, scancodes "
                     "set 1 -> shell, rownolegle z serialem)", max);
        return 1;
    }
    /* oproznij bufor, self-test kontrolera 0xAA -> 0x55 */
    while (inb(0x64) & 0x01) (void)inb(0x60);
    if (!ps2_wait_write()) {
        scpy(detail, "i8042 nie odpowiada", max);
        return 0;
    }
    outb(0x64, 0xAA);
    if (!ps2_wait_read()) {
        scpy(detail, "i8042: brak odpowiedzi na self-test", max);
        return 0;
    }
    u8 r = inb(0x60);
    if (r != 0x55) {
        char nb[12]; num_str(nb, r, 16, 2);
        detail[0] = 0;
        scat(detail, "i8042 self-test zwrocil 0x", max);
        scat(detail, nb, max);
        return 0;
    }
    /* wlacz pierwszy port PS/2 */
    if (ps2_wait_write()) outb(0x64, 0xAE);
    scpy(detail, "i8042 self-test OK, klawiatura PS/2 wlaczona "
                 "(shell z klawiatury i serialu)", max);
    return 1;
}

/* --- Dysk ATA PIO (primary master, IDENTIFY) --- */
static char ata_model[2][44];
static u32 ata_sectors[2];
static int ata_present[2];
static int ata_wait_bsy(void) {
    for (int i = 0; i < 1000000; i++)
        if (!(inb(0x1F7) & 0x80)) return 1;
    return 0;
}
static int probe_ata_drive(int drive) {
    outb(0x1F6, drive ? 0xB0 : 0xA0); io_wait(); io_wait(); io_wait(); io_wait();
    outb(0x1F2, 0); outb(0x1F3, 0); outb(0x1F4, 0); outb(0x1F5, 0);
    outb(0x1F7, 0xEC); /* IDENTIFY */
    u8 st = inb(0x1F7);
    if (st == 0) return 0;
    if (!ata_wait_bsy()) return 0;
    if (inb(0x1F4) || inb(0x1F5)) return 0;
    int drq = 0;
    for (int i = 0; i < 1000000; i++) {
        st = inb(0x1F7);
        if (st & 0x01) break;
        if (st & 0x08) { drq = 1; break; }
    }
    if (!drq) return 0;
    u16 words[256];
    for (int i = 0; i < 256; i++) words[i] = inw(0x1F0);
    for (int i = 0; i < 20; i++) {
        ata_model[drive][i * 2] = (char)(words[27 + i] >> 8);
        ata_model[drive][i * 2 + 1] = (char)(words[27 + i] & 0xFF);
    }
    ata_model[drive][40] = 0;
    for (int i = 39; i >= 0 && ata_model[drive][i] == ' '; i--) ata_model[drive][i] = 0;
    u32 sectors = (u32)words[60] | ((u32)words[61] << 16);
    ata_sectors[drive] = sectors; ata_present[drive] = 1;
    return 1;
}

static int probe_ata(char *detail, int max) {
    int ok0 = probe_ata_drive(0);
    int ok1 = probe_ata_drive(1);
    if (!ok0 && !ok1) {
        scpy(detail, "brak dysku ATA primary master/slave", max);
        return 0;
    }
    char nb[16]; detail[0] = 0;
    if (ok0) {
        num_str(nb, ata_sectors[0] >> 11, 10, 0);
        scat(detail, ata_model[0], max); scat(detail, ", ", max);
        scat(detail, nb, max); scat(detail, " MiB", max);
    }
    if (ok1) {
        num_str(nb, ata_sectors[1] >> 11, 10, 0);
        scat(detail, ok0 ? " + slave " : "", max);
        scat(detail, ata_model[1], max); scat(detail, ", ", max);
        scat(detail, nb, max); scat(detail, " MiB", max);
    }
    scat(detail, " (ATA PIO, odczyt+zapis sektorow)", max);
    return 1;
}
/* --- Karta sieciowa: wykrycie PCI + MAC (e1000/rtl8139/virtio) ---
   TX/RX ramek e1000/virtio-net na koncu pliku (3.7), stack
   TCP/IP w kernel/netstack.c. */
static struct net_info g_net;
static int probe_net(char *detail, int max) {
    g_net.present = 0; g_net.link = 0; g_net.mac_valid = 0;
    g_net.vendor = 0; g_net.device = 0; g_net.name[0] = 0;
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->class_code != 0x02 || p->subclass != 0x00) continue;
        g_net.present = 1;
        g_net.vendor = p->vendor; g_net.device = p->device;
        const char *kind = "karta sieciowa PCI";
        if (p->vendor == 0x8086) kind = "e1000 (Intel)";
        else if (p->vendor == 0x10EC) kind = "rtl8139 (Realtek)";
        else if (p->vendor == 0x1AF4) kind = "virtio-net (PCI)";
        else if (p->vendor == 0x1022) kind = "pcnet (AMD)";
        else if (p->vendor == 0x10EC && p->device == 0x8029)
            kind = "NE2000 (Realtek RTL8029)";
        else if (p->vendor == 0x10B7) kind = "3Com Ethernet";
        else if (p->vendor == 0x1011) kind = "DEC Tulip Ethernet";
        char vb[12], db[12];
        num_str(vb, p->vendor, 16, 4); num_str(db, p->device, 16, 4);
        g_net.name[0] = 0;
        scat(g_net.name, kind, 40); scat(g_net.name, " ", 40);
        scat(g_net.name, vb, 40); scat(g_net.name, ":", 40);
        scat(g_net.name, db, 40);
        if (p->vendor == 0x8086 && !(p->bar[0] & 1)) {
            /* e1000: BAR0 MMIO, RAL0=0x5400 RAH0=0x5404, STATUS=0x8 */
            volatile u32 *mmio = (volatile u32 *)(unsigned long)(p->bar[0] & ~0xFu);
            u32 ral = mmio[0x5400 / 4], rah = mmio[0x5404 / 4];
            g_net.mac[0] = (u8)ral; g_net.mac[1] = (u8)(ral >> 8);
            g_net.mac[2] = (u8)(ral >> 16); g_net.mac[3] = (u8)(ral >> 24);
            g_net.mac[4] = (u8)rah; g_net.mac[5] = (u8)(rah >> 8);
            g_net.mac_valid = (ral || rah);
            g_net.link = (mmio[0x8 / 4] & 0x2) != 0; /* STATUS.LU */
        } else if (p->vendor == 0x10EC && (p->bar[0] & 1)) {
            u16 io = (u16)(p->bar[0] & ~0x3u);
            for (int b = 0; b < 6; b++) g_net.mac[b] = inb((u16)(io + b));
            g_net.mac_valid = 1;
            g_net.link = 1; /* rtl8139: link zakladamy, brak odczytu PHY */
        }
        detail[0] = 0;
        scat(detail, g_net.name, max);
        scat(detail, g_net.mac_valid ? ", MAC odczytany" : ", MAC nieodczytany", max);
        scat(detail, g_net.link ? ", link UP" : ", link DOWN/nieznany", max);
        scat(detail, " (TX/RX ramek: stack TCP/IP)", max);
        return 1;
    }
    scpy(detail, "brak karty sieciowej na PCI", max);
    return 0;
}

/* --- Bluetooth i WLAN: wykrywanie PCI (klasa + vendor ID) ---
   Bluetooth: klasa 0x0D/0x11; WLAN: klasa 0x02/0x80 albo 0x0D
   z vendorami Wi-Fi (Intel/Broadcom/Atheros/Realtek/Marvell/
   MediaTek/Ralink). Samo wykrycie - bez stacku HCI/802.11. */
static struct radio_info g_bt, g_wlan;
static const char *vendor_name(u16 v) {
    switch (v) {
    case 0x8086: return "Intel";
    case 0x14E4: return "Broadcom";
    case 0x168C: return "Qualcomm Atheros";
    case 0x17CB: return "Qualcomm";
    case 0x10EC: return "Realtek";
    case 0x11AB: return "Marvell";
    case 0x14C3: return "MediaTek";
    case 0x1814: return "Ralink";
    case 0x1022: return "AMD";
    case 0x10DE: return "NVIDIA";
    case 0x1002: return "AMD/ATI";
    case 0x144D: return "Samsung";
    case 0x15B7: return "SanDisk/WD";
    case 0x1C5C: return "SK hynix";
    case 0x1344: return "Micron";
    case 0x1B21: return "ASMedia";
    case 0x1106: return "VIA";
    case 0x1102: return "Creative";
    case 0x10B7: return "3Com";
    case 0x1011: return "DEC";
    case 0x5333: return "S3";
    case 0x102B: return "Matrox";
    case 0x121A: return "3dfx";
    case 0x1B36: return "Red Hat/QEMU";
    case 0x1AF4: return "virtio";
    default: return "nieznany vendor";
    }
}
static int is_wifi_vendor(u16 v) {
    return v == 0x8086 || v == 0x14E4 || v == 0x168C || v == 0x17CB ||
           v == 0x10EC || v == 0x11AB || v == 0x14C3 || v == 0x1814;
}
static void radio_fill(struct radio_info *r, struct pci_dev *p,
                       const char *kind) {
    char vb[12], db[12];
    num_str(vb, p->vendor, 16, 4); num_str(db, p->device, 16, 4);
    r->present = 1; r->vendor = p->vendor; r->device = p->device;
    r->name[0] = 0;
    scat(r->name, kind, 48); scat(r->name, " ", 48);
    scat(r->name, vendor_name(p->vendor), 48);
    scat(r->name, " ", 48); scat(r->name, vb, 48);
    scat(r->name, ":", 48); scat(r->name, db, 48);
}
static int probe_bluetooth(char *detail, int max) {
    g_bt.present = 0; g_bt.name[0] = 0;
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->class_code == 0x0D && p->subclass == 0x11) {
            radio_fill(&g_bt, p, "Bluetooth");
            detail[0] = 0;
            scat(detail, g_bt.name, max);
            scat(detail, " (wsparcie BT 4/5.x, wykryty PCI, brak stacku HCI)", max);
            return 1;
        }
    }
    scpy(detail, "brak adaptera Bluetooth 4/5.x (PCI 0x0D/0x11 i USB "
                 "niewykryte; QEMU go nie udostepnia)", max);
    return 0;
}
static int probe_wlan(char *detail, int max) {
    g_wlan.present = 0; g_wlan.name[0] = 0;
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        int wlan_class = (p->class_code == 0x02 && p->subclass == 0x80) ||
                         (p->class_code == 0x0D && p->subclass != 0x11);
        if (wlan_class && is_wifi_vendor(p->vendor)) {
            const char *gen = "Wi-Fi (802.11)";
            if (p->vendor == 0x8086 && p->device == 0x2723) gen = "Wi-Fi 6";
            else if (p->vendor == 0x8086 && p->device == 0x2725) gen = "Wi-Fi 6E";
            else if (p->vendor == 0x8086 && p->device == 0x272B) gen = "Wi-Fi 7";
            radio_fill(&g_wlan, p, gen);
            detail[0] = 0;
            scat(detail, g_wlan.name, max);
            scat(detail, " (wsparcie Wi-Fi 6/6E/7, wykryta PCI, brak stacku 802.11)", max);
            return 1;
        }
    }
    scpy(detail, "brak karty WLAN/Wi-Fi 6/6E/7 (PCI/USB niewykryta; "
                 "QEMU jej nie udostepnia)", max);
    return 0;
}
static int probe_ps2mouse(char *detail, int max) {
    if (input_mouse_ready()) {
        scpy(detail, "mysz PS/2 (i8042 AUX, pakiety 3-bajtowe, "
                     "kursor+klik na pulpicie)", max);
        return 1;
    }
    scpy(detail, "mysz PS/2 nie odpowiada na inicjalizacje", max);
    return 0;
}
/* --- Dzwiek: AC97 / Intel HDA na PCI + PC speaker (3.0) --- */
static int probe_sound(char *detail, int max) {
    int vol = g_sound.volume, muted = g_sound.muted;
    g_sound.present = 0; g_sound.pc_speaker = 1;
    g_sound.vendor = 0; g_sound.device = 0;
    g_sound.bar0 = 0; g_sound.bar1 = 0;
    g_sound.kind[0] = 0; g_sound.name[0] = 0;
    g_sound.volume = vol; g_sound.muted = muted;
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->class_code != 0x04) continue;
        const char *kind = "multimedia PCI";
        if (p->subclass == 0x01) kind = "AC97";
        else if (p->subclass == 0x03) kind = "Intel HDA";
        else if (p->vendor == 0x8086 &&
                 (p->device == 0x2415 || p->device == 0x2425 ||
                  p->device == 0x2445)) kind = "AC97";
        else if (p->vendor == 0x8086 &&
                 (p->device == 0x2668 || p->device == 0x27D8 ||
                  p->device == 0x293E || p->device == 0x3A3E))
            kind = "Intel HDA";
        g_sound.present = 1;
        g_sound.vendor = p->vendor; g_sound.device = p->device;
        g_sound.bar0 = p->bar[0]; g_sound.bar1 = p->bar[1];
        scpy(g_sound.kind, kind, sizeof(g_sound.kind));
        /* wlacz dekodowanie IO/MMIO i bus mastering (DMA AC97) */
        u32 cmd = pci_read(p->bus, p->slot, p->func, 0x04);
        pci_write(p->bus, p->slot, p->func, 0x04,
                  cmd | 0x0007u); /* IO + MEM + BUS MASTER */
        char vb[12], db[12];
        num_str(vb, p->vendor, 16, 4); num_str(db, p->device, 16, 4);
        g_sound.name[0] = 0;
        scat(g_sound.name, kind, sizeof(g_sound.name));
        scat(g_sound.name, " ", sizeof(g_sound.name));
        scat(g_sound.name, vendor_name(p->vendor), sizeof(g_sound.name));
        scat(g_sound.name, " ", sizeof(g_sound.name));
        scat(g_sound.name, vb, sizeof(g_sound.name));
        scat(g_sound.name, ":", sizeof(g_sound.name));
        scat(g_sound.name, db, sizeof(g_sound.name));
        detail[0] = 0;
        scat(detail, g_sound.name, max);
        scat(detail, " + PC speaker (PIT kanal 2); test: aplay test", max);
        return 1;
    }
    scpy(detail, "brak karty AC97/HDA na PCI; PC speaker "
                 "(PIT kanal 2) dostepny, test: aplay test", max);
    return 1; /* PC speaker jest zawsze na x86/QEMU */
}

/* --- Sprzet sprzed 30 lat i aktualne nowinki (3.1) ---
   Legacy: ISA, COM/LPT, floppy, Sound Blaster 16, NE2000.
   Modern: NVMe, xHCI (sterownik usb), Thunderbolt, TPM 2.0,
   UEFI Secure Boot. Wykrywanie jest prawdziwe (PCI/IO/MMIO),
   obsluga protokolu ograniczona do wykrycia tam, gdzie kernel
   nie ma jeszcze kolejki/transferow - raportowane wprost. */
static int legacy_com1(void) {
    u8 old = inb(0x3FF);
    outb(0x3FF, 0xA5);
    int ok = inb(0x3FF) == 0xA5;
    outb(0x3FF, old);
    return ok;
}
static int probe_legacy(char *detail, int max) {
    int isa = 0, vga = 0;
    for (int i = 0; i < pci_count; i++) {
        if (pci_devs[i].class_code == 0x06 &&
            pci_devs[i].subclass == 0x01) isa = 1;
        if (pci_devs[i].class_code == 0x03) vga = 1;
    }
    int com = legacy_com1();
    int lpt = inb(0x379) != 0xFF;
    detail[0] = 0;
    scat(detail, isa ? "most ISA, " : "ISA (porty IO), ", max);
    scat(detail, com ? "COM1 0x3F8, " : "COM1 brak, ", max);
    scat(detail, lpt ? "LPT1 0x378, " : "LPT1 brak, ", max);
    scat(detail, "PS/2, ATA/IDE, RTC CMOS", max);
    scat(detail, vga ? ", VGA/SVGA" : "", max);
    scat(detail, " (sprzet legacy ~1996)", max);
    return isa || com;
}
static int fdc_version(void) {
    for (int i = 0; i < 100000; i++)
        if (inb(0x3F4) & 0x80) {
            outb(0x3F5, 0x10); /* VERSION */
            for (int j = 0; j < 100000; j++)
                if (inb(0x3F4) & 0x80) return inb(0x3F5);
            return -1;
        }
    return -1;
}
static int probe_floppy(char *detail, int max) {
    int v = fdc_version();
    if (v < 0) {
        scpy(detail, "brak kontrolera floppy FDC 0x3F0", max);
        return 0;
    }
    char nb[12]; num_str(nb, (u64)v, 16, 2);
    detail[0] = 0;
    scat(detail, "kontroler floppy FDC 0x3F0, wersja 0x", max);
    scat(detail, nb, max);
    scat(detail, " (1.44 MiB, wykrycie; odczyt sektorow: brak)", max);
    return 1;
}
static int sb16_dsp_version(int *major, int *minor) {
    outb(0x226, 1);
    for (int i = 0; i < 10000; i++) io_wait();
    outb(0x226, 0);
    int ready = 0;
    for (int i = 0; i < 100000; i++)
        if (inb(0x22E) & 0x80) { ready = 1; break; }
    if (!ready || inb(0x22A) != 0xAA) return 0;
    for (int i = 0; i < 100000 && (inb(0x22C) & 0x80); i++) { }
    outb(0x22C, 0xE1); /* DSP version */
    int got = 0;
    for (int i = 0; i < 100000 && got < 2; i++)
        if (inb(0x22E) & 0x80) {
            if (got == 0) *major = inb(0x22A);
            else *minor = inb(0x22A);
            got++;
        }
    return got == 2;
}
static int probe_sb16(char *detail, int max) {
    int major = 0, minor = 0;
    if (!sb16_dsp_version(&major, &minor)) {
        scpy(detail, "brak Sound Blaster 16 ISA 0x220 (DSP nie odpowiada)", max);
        return 0;
    }
    char nb[12]; detail[0] = 0;
    scat(detail, "Sound Blaster 16 ISA 0x220, DSP v", max);
    num_str(nb, (u64)major, 10, 0); scat(detail, nb, max);
    scat(detail, ".", max);
    num_str(nb, (u64)minor, 10, 0); scat(detail, nb, max);
    scat(detail, " (wykrycie; PCM DMA: brak)", max);
    return 1;
}
static int probe_ne2000(char *detail, int max) {
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->vendor == 0x10EC && p->device == 0x8029) {
            scpy(detail, "NE2000 PCI (Realtek RTL8029 10ec:8029, "
                         "wykrycie; TX/RX NE2000: kolejny etap)", max);
            return 1;
        }
    }
    /* NE2000 ISA zwykle 0x300: rejestr CR, bity RD2/RD1/RD0=010 */
    u8 cr = inb(0x300);
    if (cr != 0xFF && (cr & 0x38) == 0x20) {
        scpy(detail, "NE2000 ISA 0x300 (sygnatura CR, wykrycie; "
                     "TX/RX NE2000: kolejny etap)", max);
        return 1;
    }
    scpy(detail, "brak NE2000 PCI/ISA 0x300", max);
    return 0;
}
static int probe_nvme(char *detail, int max) {
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->class_code == 0x01 && p->subclass == 0x08) {
            char vb[12], db[12];
            num_str(vb, p->vendor, 16, 4); num_str(db, p->device, 16, 4);
            detail[0] = 0;
            scat(detail, "NVMe ", max);
            scat(detail, vendor_name(p->vendor), max);
            scat(detail, " ", max); scat(detail, vb, max);
            scat(detail, ":", max); scat(detail, db, max);
            scat(detail, " (PCIe, wykrycie; kolejki admin/IO: brak)", max);
            return 1;
        }
    }
    scpy(detail, "brak dysku NVMe na PCI", max);
    return 0;
}
static int probe_thunderbolt(char *detail, int max) {
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        int known = (p->vendor == 0x8086 &&
                     ((p->device >= 0x1500 && p->device <= 0x15FF) ||
                      (p->device >= 0x1130 && p->device <= 0x113F) ||
                      p->device == 0x9A1B || p->device == 0xA73E)) ||
                    p->vendor == 0x106B;
        if (known) {
            char vb[12], db[12];
            num_str(vb, p->vendor, 16, 4); num_str(db, p->device, 16, 4);
            detail[0] = 0;
            scat(detail, "Thunderbolt/USB4 ", max);
            scat(detail, vendor_name(p->vendor), max);
            scat(detail, " ", max); scat(detail, vb, max);
            scat(detail, ":", max); scat(detail, db, max);
            scat(detail, " (wykrycie PCI; tunelowanie: brak)", max);
            return 1;
        }
    }
    scpy(detail, "brak kontrolera Thunderbolt/USB4 na PCI", max);
    return 0;
}
static int probe_tpm(char *detail, int max) {
    volatile u32 *tis = (volatile u32 *)(unsigned long)0xFED40000ULL;
    u32 did_vid = tis[0xF00 / 4];
    if (did_vid == 0xFFFFFFFFu || did_vid == 0) {
        scpy(detail, "brak TPM 2.0 TIS 0xFED40000", max);
        return 0;
    }
    char vb[12], db[12];
    num_str(vb, did_vid & 0xFFFF, 16, 4);
    num_str(db, did_vid >> 16, 16, 4);
    detail[0] = 0;
    scat(detail, "TPM TIS 0xFED40000, VID:DID ", max);
    scat(detail, vb, max); scat(detail, ":", max); scat(detail, db, max);
    scat(detail, " (wykrycie; komendy TPM: brak)", max);
    return 1;
}
static int probe_secureboot(char *detail, int max) {
    if (g_boot_info && g_boot_info->magic == BOOTINFO_MAGIC &&
        g_boot_info->boot_type == BOOT_TYPE_UEFI) {
        scpy(detail, "UEFI przez HOOD; Secure Boot: stan nie "
                     "przekazany kernelowi (wsparcie rejestru)", max);
        return 1;
    }
    if (g_boot_info && g_boot_info->magic == BOOTINFO_MAGIC &&
        g_boot_info->boot_type == BOOT_TYPE_BIOS) {
        scpy(detail, "BIOS legacy przez HOOD; UEFI Secure Boot "
                     "niedostepny w tym boocie", max);
        return 0;
    }
    scpy(detail, "boot QEMU -kernel; UEFI Secure Boot nieznany", max);
    return 0;
}
#endif /* ARCH_X86_64 */

/* ==================================================================
   ARM / ARM64: CPU MIDR, virtio-mmio, generic timer, RTC PL031.
   QEMU virt nie ma PCI ani USB - raportujemy to wprost.
   ================================================================== */
#if defined(ARCH_ARM) || defined(ARCH_ARM64)
static u32 mmio32(u64 addr) { return *(volatile u32 *)(unsigned long)addr; }

static u32 cpu_midr;
static int probe_cpu(char *detail, int max) {
#ifdef ARCH_ARM64
    u64 v;
    __asm__ volatile("mrs %0, midr_el1" : "=r"(v));
    cpu_midr = (u32)v;
#else
    __asm__ volatile("mrc p15, 0, %0, c0, c0, 0" : "=r"(cpu_midr));
#endif
    char nb[12]; num_str(nb, cpu_midr, 16, 8);
    detail[0] = 0;
    scat(detail, "MIDR 0x", max); scat(detail, nb, max);
    scat(detail, " (implementer 0x", max);
    num_str(nb, cpu_midr >> 24, 16, 2); scat(detail, nb, max);
    scat(detail, ", part 0x", max);
    num_str(nb, (cpu_midr >> 4) & 0xFFF, 16, 3); scat(detail, nb, max);
    scat(detail, ")", max);
    return 1;
}

/* virtio-mmio: 32 sloty od 0x0a000000 co 0x200, magic "virt" */
#define VIRTIO_BASE 0x0a000000ULL
static int virtio_found[32];
static int virtio_count;
static const char *virtio_name(u32 id) {
    switch (id) {
    case 1: return "virtio-net";
    case 2: return "virtio-blk (dysk)";
    case 3: return "virtio-console";
    case 16: return "virtio-gpu";
    case 18: return "virtio-input";
    case 25: return "virtio-sound";
    case 26: return "virtio-fs";
    case 27: return "virtio-rng";
    case 28: return "virtio-vsock";
    case 29: return "virtio-iommu";
    case 30: return "virtio-mem";
    default: return "virtio-inne";
    }
}
static int probe_virtio(char *detail, int max) {
    virtio_count = 0;
    for (int i = 0; i < 32; i++) {
        u64 base = VIRTIO_BASE + (u64)i * 0x200;
        virtio_found[i] = 0;
        if (mmio32(base) != 0x74726976) continue; /* "virt" */
        u32 devid = mmio32(base + 0x08);
        if (devid == 0) continue;
        virtio_found[i] = (int)devid;
        virtio_count++;
    }
    char nb[12]; num_str(nb, (u64)virtio_count, 10, 0);
    detail[0] = 0;
    scat(detail, "urzadzen virtio-mmio: ", max); scat(detail, nb, max);
    scat(detail, " (brak PCI na QEMU virt)", max);
    return 1;
}
static int probe_gpu(char *detail, int max) {
    for (int i = 0; i < 32; i++)
        if (virtio_found[i] == 16) {
            scpy(detail, "virtio-gpu wykryte (tylko wykrycie, "
                         "konsola serial)", max);
            return 1;
        }
    scpy(detail, "brak GPU (QEMU virt bez virtio-gpu), konsola serial PL011",
         max);
    return 0;
}
static int probe_usb(char *detail, int max) {
    g_usb.present = 0;
    scpy(detail, "brak kontrolera USB na QEMU virt", max);
    scpy(g_usb.name, detail, 48);
    return 0;
}
static int probe_disk(char *detail, int max) {
    for (int i = 0; i < 32; i++)
        if (virtio_found[i] == 2) {
            scpy(detail, "virtio-blk wykryte (tylko wykrycie, "
                         "bez odczytu sektorow)", max);
            return 1;
        }
    scpy(detail, "brak dysku virtio-blk", max);
    return 0;
}

/* generic timer */
static u64 timer_freq, timer_start;
static u64 timer_now(void) {
#ifdef ARCH_ARM64
    u64 v; __asm__ volatile("mrs %0, cntpct_el0" : "=r"(v)); return v;
#else
    u32 lo, hi;
    __asm__ volatile("mrrc p15, 0, %0, %1, c14" : "=r"(lo), "=r"(hi));
    return ((u64)hi << 32) | lo;
#endif
}
static int probe_timer(char *detail, int max) {
#ifdef ARCH_ARM64
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(timer_freq));
#else
    u32 f;
    __asm__ volatile("mrc p15, 0, %0, c14, c0, 0" : "=r"(f));
    timer_freq = f;
#endif
    timer_start = timer_now();
    char nb[16]; { u64 f = timer_freq; divmod_small(&f, 1000); divmod_small(&f, 1000); num_str(nb, f, 10, 0); }
    detail[0] = 0;
    scat(detail, "ARM generic timer, ", max);
    scat(detail, nb, max); scat(detail, " MHz", max);
    return timer_freq > 0;
}

/* RTC PL031 na 0x09010000: rejestr DR = sekundy od epoch */
static int probe_rtc(char *detail, int max) {
    u32 epoch = mmio32(0x09010000ULL);
    char nb[16]; num_str(nb, epoch, 10, 0);
    detail[0] = 0;
    scat(detail, "RTC PL031, epoch ", max); scat(detail, nb, max);
    return epoch > 1000000000u;
}
static u32 rtc_epoch(void) { return mmio32(0x09010000ULL); }

/* --- virtio-net (mmio): wykrycie + MAC z config space --- */
static struct net_info g_net;
static int probe_net(char *detail, int max) {
    g_net.present = 0; g_net.link = 0; g_net.mac_valid = 0;
    g_net.vendor = 0x1AF4; g_net.device = 1; g_net.name[0] = 0;
    for (int i = 0; i < 32; i++) {
        if (virtio_found[i] != 1) continue;
        u64 base = VIRTIO_BASE + (u64)i * 0x200;
        g_net.present = 1;
        scpy(g_net.name, "virtio-net (mmio)", 40);
        /* config: MAC pod base+0x100 (virtio-net config) */
        volatile u8 *cfg = (volatile u8 *)(unsigned long)(base + 0x100);
        for (int b = 0; b < 6; b++) g_net.mac[b] = cfg[b];
        g_net.mac_valid = 1;
        g_net.link = 1;
        scpy(detail, "virtio-net (mmio), MAC odczytany, link UP "
                     "(TX/RX ramek: stack TCP/IP)", max);
        return 1;
    }
    scpy(detail, "brak virtio-net (dodaj -device virtio-net-device)", max);
    return 0;
}

static struct radio_info g_bt, g_wlan;
static int probe_bluetooth(char *detail, int max) {
    g_bt.present = 0; g_bt.name[0] = 0;
    scpy(detail, "brak adaptera Bluetooth na QEMU virt "
                 "(brak PCI/USB, virtio-bt nie istnieje)", max);
    return 0;
}
static int probe_wlan(char *detail, int max) {
    g_wlan.present = 0; g_wlan.name[0] = 0;
    scpy(detail, "brak karty WLAN/Wi-Fi na QEMU virt "
                 "(brak PCI/USB)", max);
    return 0;
}
static int probe_sound(char *detail, int max) {
    int vol = g_sound.volume, muted = g_sound.muted;
    g_sound.present = 0; g_sound.pc_speaker = 0;
    g_sound.vendor = 0; g_sound.device = 0;
    g_sound.bar0 = 0; g_sound.bar1 = 0;
    g_sound.kind[0] = 0; g_sound.name[0] = 0;
    g_sound.volume = vol; g_sound.muted = muted;
    for (int i = 0; i < 32; i++)
        if (virtio_found[i] == 25) {   /* virtio-sound */
            g_sound.present = 1;
            g_sound.vendor = 0x1AF4; g_sound.device = 25;
            scpy(g_sound.kind, "virtio-sound", sizeof(g_sound.kind));
            scpy(g_sound.name, "virtio-sound (mmio)",
                 sizeof(g_sound.name));
            scpy(detail, "virtio-sound wykryte (tylko wykrycie, "
                         "bez kolejki PCM)", max);
            return 1;
        }
    scpy(detail, "brak karty dzwiekowej (QEMU virt bez "
                 "virtio-sound, brak PC speakera)", max);
    return 0;
}

/* Legacy/modern na ARM/ARM64 (3.1): QEMU virt ma virtio, nie ISA/PCI. */
static int probe_legacy(char *detail, int max) {
    scpy(detail, "brak ISA/COM/LPT/PS/2 na QEMU virt (legacy x86)", max);
    return 0;
}
static int probe_floppy(char *detail, int max) {
    scpy(detail, "brak kontrolera floppy na QEMU virt", max); return 0;
}
static int probe_sb16(char *detail, int max) {
    scpy(detail, "brak Sound Blaster 16 ISA na QEMU virt", max); return 0;
}
static int probe_ne2000(char *detail, int max) {
    scpy(detail, "brak NE2000 PCI/ISA na QEMU virt", max); return 0;
}
static int probe_nvme(char *detail, int max) {
    scpy(detail, "brak NVMe PCI na QEMU virt (dysk: virtio-blk)", max);
    return 0;
}
static int probe_thunderbolt(char *detail, int max) {
    scpy(detail, "brak Thunderbolt/USB4 na QEMU virt", max); return 0;
}
static int probe_tpm(char *detail, int max) {
    scpy(detail, "brak TPM 2.0 TIS na QEMU virt", max); return 0;
}
static int probe_secureboot(char *detail, int max) {
    scpy(detail, "UEFI Secure Boot: brak danych firmware na QEMU virt", max);
    return 0;
}
#endif /* ARM/ARM64 */

/* ---------- inicjalizacja ---------- */
#ifdef ARCH_X86_64
static int probe_amd_cpu(char *detail, int max) {
    if (!amd_is_amd()) { scpy(detail, "CPU nie AMD (vendor CPUID inny)", max); return 0; }
    scpy(detail, amd_svm_available() ? "AMD64, SVM/AMD-V dostepne (amd-info cpu)"
                                     : "AMD64, SVM niedostepne (amd-info cpu)", max);
    return 1;
}
static int probe_amdgpu(char *detail, int max) {
    if (!amd_gpu_count()) { scpy(detail, "brak GPU AMD/ATI na PCI", max); return 0; }
    scpy(detail, "GPU AMD/ATI wykryte, sterownik wykrywania (amd-gpu)", max);
    return 1;
}
static int probe_amd_chipset(char *detail, int max) {
    if (!amd_chipset_count()) { scpy(detail, "brak chipsetu AMD na PCI", max); return 0; }
    scpy(detail, "chipset AMD wykryty na PCI (amd-info chipset)", max);
    return 1;
}
#endif
void drivers_init(void) {
    char msg[DMESG_LEN];
    msg[0] = 0;
    scat(msg, "ArmaniOS kernel ROBIN ", DMESG_LEN);
    scat(msg, KERNEL_VERSION, DMESG_LEN);
    scat(msg, " (jeden kernel, aktualizowany w miejscu)", DMESG_LEN);
    dmesg_log(msg);

    register_driver("cpu", "cpu", (1u << 16) | 2, probe_cpu);
#ifdef ARCH_X86_64
    register_driver("amd-cpu", "cpu", (1u << 16) | 0, probe_amd_cpu);
    register_driver("amdgpu", "gpu", (1u << 16) | 0, probe_amdgpu);
    register_driver("amd-chipset", "chipset", (1u << 16) | 0, probe_amd_chipset);
#endif
#ifdef ARCH_X86_64
    register_driver("pci", "bus", (1u << 16) | 1, probe_pci);
    register_driver("gpu", "gpu", (1u << 16) | 0, probe_gpu);
    register_driver("usb", "usb", (1u << 16) | 1, probe_usb);
    register_driver("timer", "timer", (1u << 16) | 0, probe_timer);
    register_driver("rtc", "rtc", (1u << 16) | 0, probe_rtc);
    register_driver("ps2kbd", "input", (1u << 16) | 1, probe_ps2);
    register_driver("ps2mouse", "input", (1u << 16) | 0, probe_ps2mouse);
    register_driver("ata", "disk", (1u << 16) | 0, probe_ata);
    register_driver("ethernet", "net", (2u << 16) | 0, probe_net);
    register_driver("bluetooth", "radio", (1u << 16) | 0, probe_bluetooth);
    register_driver("wlan", "radio", (1u << 16) | 0, probe_wlan);
    register_driver("sound", "audio", (1u << 16) | 0, probe_sound);
    register_driver("legacy", "bus", (1u << 16) | 0, probe_legacy);
    register_driver("floppy", "disk", (1u << 16) | 0, probe_floppy);
    register_driver("sb16", "audio", (1u << 16) | 0, probe_sb16);
    register_driver("ne2000", "net", (1u << 16) | 0, probe_ne2000);
    register_driver("nvme", "disk", (1u << 16) | 0, probe_nvme);
    register_driver("thunderbolt", "bus", (1u << 16) | 0, probe_thunderbolt);
    register_driver("tpm", "security", (1u << 16) | 0, probe_tpm);
    register_driver("secureboot", "security", (1u << 16) | 0, probe_secureboot);
#else
    register_driver("virtio", "bus", (1u << 16) | 0, probe_virtio);
    register_driver("gpu", "gpu", (1u << 16) | 0, probe_gpu);
    register_driver("usb", "usb", (1u << 16) | 0, probe_usb);
    register_driver("timer", "timer", (1u << 16) | 0, probe_timer);
    register_driver("rtc", "rtc", (1u << 16) | 0, probe_rtc);
    register_driver("disk", "disk", (1u << 16) | 0, probe_disk);
    register_driver("ethernet", "net", (2u << 16) | 0, probe_net);
    register_driver("bluetooth", "radio", (1u << 16) | 0, probe_bluetooth);
    register_driver("wlan", "radio", (1u << 16) | 0, probe_wlan);
    register_driver("sound", "audio", (1u << 16) | 0, probe_sound);
    register_driver("legacy", "bus", (1u << 16) | 0, probe_legacy);
    register_driver("floppy", "disk", (1u << 16) | 0, probe_floppy);
    register_driver("sb16", "audio", (1u << 16) | 0, probe_sb16);
    register_driver("ne2000", "net", (1u << 16) | 0, probe_ne2000);
    register_driver("nvme", "disk", (1u << 16) | 0, probe_nvme);
    register_driver("thunderbolt", "bus", (1u << 16) | 0, probe_thunderbolt);
    register_driver("tpm", "security", (1u << 16) | 0, probe_tpm);
    register_driver("secureboot", "security", (1u << 16) | 0, probe_secureboot);
#endif
    /* Demonstracja/test reguly bez dublowania: proba rejestracji
       starszej wersji cpu ma zostac odrzucona, aktywna zostaje
       tylko jedna, najnowsza. */
    register_driver("cpu", "cpu", (1u << 16) | 0, probe_cpu);
    /* Demonstracja integralnosci: nowsza wersja cpu ze zla suma
       kontrolna ma zostac odrzucona, aktywna zostaje v1.2. */
    register_driver_ex("cpu", "cpu", (9u << 16) | 9, probe_cpu, 0xDEADBEEF);

    probe_all();
    {
        char sum[96];
        drivers_hardware_summary(sum, sizeof(sum));
        char msg2[DMESG_LEN]; msg2[0] = 0;
        scat(msg2, "sprzet (live): ", DMESG_LEN);
        scat(msg2, sum, DMESG_LEN);
        dmesg_log(msg2);
    }
}

/* ---------- komendy shella ---------- */
static void cmd_lscpu(void) {
#ifdef ARCH_X86_64
    kputs("Architektura: x86_64\n");
    kputs("Vendor: "); kputs(cpu_vendor); kputs("\n");
    if (cpu_brand[0]) { kputs("Model: "); kputs(cpu_brand); kputs("\n"); }
    kputs("Family/Model/Stepping: ");
    kputnum((u64)cpu_family); kputs("/");
    kputnum((u64)cpu_model); kputs("/");
    kputnum((u64)cpu_stepping); kputs("\n");
    kputs("Procesory logiczne (CPUID): ");
    kputnum((u64)cpu_logical); kputs("\n");
#else
    kputs("Architektura: "); kputs(arch_name()); kputs("\n");
    kputs("MIDR: "); kputhex(cpu_midr, 8); kputs("\n");
    kputs("Implementer: "); kputhex(cpu_midr >> 24, 2);
    kputs("  Part: "); kputhex((cpu_midr >> 4) & 0xFFF, 3);
    kputs("  Revision: "); kputnum(cpu_midr & 0xF); kputs("\n");
#endif
}

static void cmd_lspci(void) {
#ifdef ARCH_X86_64
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        kputnum(p->bus); kputs(":");
        char nb[12]; num_str(nb, p->slot, 16, 2); kputs(nb);
        kputs("."); kputnum(p->func); kputs(" ");
        kputs(pci_class_name(p->class_code, p->subclass));
        kputs(" "); kputhex(p->vendor, 4); kputs(":");
        kputhex(p->device, 4);
        kputs(" (klasa "); kputhex(p->class_code, 2);
        kputs("/"); kputhex(p->subclass, 2); kputs(")\n");
    }
    if (!pci_count) kputs("brak urzadzen PCI\n");
#else
    kputs("brak magistrali PCI na QEMU virt; urzadzenia virtio-mmio:\n");
    int any = 0;
    for (int i = 0; i < 32; i++) {
        if (!virtio_found[i]) continue;
        any = 1;
        kputs("  slot "); kputnum((u64)i);
        kputs(" @ "); kputhex(VIRTIO_BASE + (u64)i * 0x200, 8);
        kputs(" "); kputs(virtio_name((u32)virtio_found[i]));
        kputs(" (id "); kputnum((u64)virtio_found[i]); kputs(")\n");
    }
    if (!any) kputs("  (brak - dodaj np. -device virtio-blk-device)\n");
#endif
}

static void cmd_lsmod(void) {
    kputs("Sterownik    Klasa   Wersja  Stan     Szczegoly\n");
    for (int i = 0; i < registry_count; i++) {
        struct driver *d = &registry[i];
        char v[24]; ver_str(v, d->version);
        kputs(d->name);
        for (int n = slen(d->name); n < 13; n++) kputs(" ");
        kputs(d->cls);
        for (int n = slen(d->cls); n < 8; n++) kputs(" ");
        kputs(v);
        for (int n = slen(v); n < 8; n++) kputs(" ");
        kputs(d->active ? "aktywny  " : "brak     ");
        kputs(d->detail);
        kputs("\n");
    }
    kputs("Zasada: jeden sterownik na urzadzenie, najnowszy wygrywa, "
          "duplikaty odrzucane.\n");
}


/* ---------- strefa czasowa zegara (4.7) ----------
   RTC (CMOS x86_64 / PL031 ARM) i NTP trzymaja UTC. Zegar
   systemu pokazuje czas lokalny wybranej strefy; domyslnie
   Europe/Warsaw (CET/CEST, regula EU). Lista stref z regulami
   czasu letniego: EU (ostatnia niedziela III-X), US (2. niedziela
   III - 1. niedziela XI), AU/NZ (polkula poludniowa). Wybor
   zyje w RAM (system live), zmiana przez GUI Zegar albo
   'sudo timezone set <strefa>' / 'sudo clock set <strefa>'. */
enum { DST_NONE = 0, DST_EU = 1, DST_US = 2, DST_AU = 3, DST_NZ = 4 };
struct tz_zone {
    const char *name;
    int std_min;              /* przesuniecie standardowe, minuty */
    int dst_min;              /* przesuniecie letnie (=std: brak) */
    int rule;                 /* DST_* */
    const char *abbr_std, *abbr_dst;
};
static const struct tz_zone tz_zones[] = {
    { "Europe/Warsaw",      60, 120, DST_EU, "CET",  "CEST" },
    { "Europe/Berlin",      60, 120, DST_EU, "CET",  "CEST" },
    { "Europe/Paris",       60, 120, DST_EU, "CET",  "CEST" },
    { "Europe/London",       0,  60, DST_EU, "GMT",  "BST"  },
    { "Europe/Kyiv",       120, 180, DST_EU, "EET",  "EEST" },
    { "Europe/Moscow",     180, 180, DST_NONE, "MSK", "MSK" },
    { "UTC",                 0,   0, DST_NONE, "UTC", "UTC" },
    { "Africa/Johannesburg",120,120, DST_NONE, "SAST","SAST" },
    { "Asia/Dubai",        240, 240, DST_NONE, "GST", "GST"  },
    { "Asia/Kolkata",      330, 330, DST_NONE, "IST", "IST"  },
    { "Asia/Singapore",    480, 480, DST_NONE, "SGT", "SGT"  },
    { "Asia/Tokyo",        540, 540, DST_NONE, "JST", "JST"  },
    { "Australia/Sydney",  600, 660, DST_AU, "AEST", "AEDT" },
    { "Pacific/Auckland",  720, 780, DST_NZ, "NZST", "NZDT" },
    { "America/New_York", -300,-240, DST_US, "EST",  "EDT"  },
    { "America/Chicago",  -360,-300, DST_US, "CST",  "CDT"  },
    { "America/Denver",   -420,-360, DST_US, "MST",  "MDT"  },
    { "America/Los_Angeles",-480,-420,DST_US,"PST",  "PDT"  },
    { "America/Sao_Paulo",-180,-180, DST_NONE, "BRT", "BRT"  },
};
#define NTZ ((int)(sizeof(tz_zones) / sizeof(tz_zones[0])))
static int tz_current = 0;    /* Europe/Warsaw domyslnie */
static unsigned tz_synced_epoch;      /* czas UTC z NTP (RAM) */
static unsigned long long tz_synced_uptime;
static int tz_synced;

/* Dni od 1970-01-01 dla daty cywilnej (algorytm Hinnanta). */
static int tz_days_from_civil(int y, int m, int d) {
    y -= m <= 2;
    int era = (y >= 0 ? y : y - 399) / 400;
    int yoe = y - era * 400;
    int mp = m > 2 ? m - 3 : m + 9;
    int doy = (153 * mp + 2) / 5 + d - 1;
    int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}
static void tz_civil_from_days(int z, int *y, int *m, int *d) {
    z += 719468;
    int era = (z >= 0 ? z : z - 146096) / 146097;
    int doe = z - era * 146097;
    int yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int yy = yoe + era * 400;
    int doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = yy + (*m <= 2);
}
/* Dzien tygodnia: 0=niedziela (1970-01-01 byl czwartek). */
static int tz_weekday(int days) {
    int w = (days + 4) % 7;
    return w < 0 ? w + 7 : w;
}
/* Epoch UTC poczatku/konca DST w danym roku dla strefy. */
static unsigned tz_transition(const struct tz_zone *z, int year,
                              int start) {
    int month, day, hour_utc;
    switch (z->rule) {
    case DST_EU:   /* ostatnia niedziela III / X, 01:00 UTC */
        month = start ? 3 : 10;
        day = 31;
        while (tz_weekday(tz_days_from_civil(year, month, day)) != 0)
            day--;
        hour_utc = 1;
        break;
    case DST_US:   /* 2. niedziela III 02:00 std / 1. niedziela XI 02:00 dst */
        month = start ? 3 : 11;
        day = 1;
        while (tz_weekday(tz_days_from_civil(year, month, day)) != 0)
            day++;
        if (start) day += 7;
        hour_utc = 2 - (start ? z->std_min : z->dst_min) / 60;
        break;
    case DST_AU:   /* 1. niedziela X 02:00 std / 1. niedziela IV 03:00 dst */
        month = start ? 10 : 4;
        day = 1;
        while (tz_weekday(tz_days_from_civil(year, month, day)) != 0)
            day++;
        hour_utc = (start ? 2 : 3) -
                   (start ? z->std_min : z->dst_min) / 60;
        break;
    default:       /* DST_NZ: ostatnia niedziela IX 02:00 std /
                      1. niedziela IV 03:00 dst */
        if (start) {
            month = 9; day = 30;
            while (tz_weekday(tz_days_from_civil(year, month, day)) != 0)
                day--;
        } else {
            month = 4; day = 1;
            while (tz_weekday(tz_days_from_civil(year, month, day)) != 0)
                day++;
        }
        hour_utc = (start ? 2 : 3) -
                   (start ? z->std_min : z->dst_min) / 60;
        break;
    }
    return (unsigned)tz_days_from_civil(year, month, day) * 86400u +
           (unsigned)(hour_utc * 3600);
}
static int tz_is_dst_at(const struct tz_zone *z, unsigned epoch) {
    if (z->rule == DST_NONE || z->dst_min == z->std_min) return 0;
    int y, m, d;
    tz_civil_from_days((int)(epoch / 86400u), &y, &m, &d);
    unsigned start = tz_transition(z, y, 1);
    unsigned end = tz_transition(z, y, 0);
    if (start < end)          /* polkula polnocna */
        return epoch >= start && epoch < end;
    return epoch >= start || epoch < end;  /* poludniowa */
}
int drivers_utc_epoch(unsigned *epoch) {
    if (tz_synced) {
        *epoch = tz_synced_epoch +
                 (unsigned)(drivers_uptime_seconds() -
                            tz_synced_uptime);
        return 1;
    }
#ifdef ARCH_X86_64
    int y, mo, d, h, mi, s;
    if (!rtc_fields(&y, &mo, &d, &h, &mi, &s)) return 0;
    *epoch = (unsigned)tz_days_from_civil(y, mo, d) * 86400u +
             (unsigned)(h * 3600 + mi * 60 + s);
    return 1;
#else
    *epoch = rtc_epoch();
    return *epoch > 1000000000u;
#endif
}
void drivers_set_utc_epoch(unsigned epoch) {
    tz_synced_epoch = epoch;
    tz_synced_uptime = drivers_uptime_seconds();
    tz_synced = 1;
}
int drivers_timezone_count(void) { return NTZ; }
const char *drivers_timezone_name_at(int i) {
    return i >= 0 && i < NTZ ? tz_zones[i].name : "?";
}
const char *drivers_timezone_name(void) {
    return tz_zones[tz_current].name;
}
int drivers_timezone_set(const char *name) {
    for (int i = 0; i < NTZ; i++)
        if (streq(name, tz_zones[i].name)) { tz_current = i; return 1; }
    return 0;
}
static int tz_offset_at_idx(int i, unsigned epoch, int *is_dst) {
    const struct tz_zone *z = &tz_zones[i];
    int dst = tz_is_dst_at(z, epoch);
    if (is_dst) *is_dst = dst;
    return dst ? z->dst_min : z->std_min;
}
int drivers_timezone_offset_at(int i) {
    unsigned epoch = 0;
    drivers_utc_epoch(&epoch);
    return i >= 0 && i < NTZ ? tz_offset_at_idx(i, epoch, 0) : 0;
}
int drivers_timezone_offset_minutes(void) {
    return drivers_timezone_offset_at(tz_current);
}
int drivers_timezone_is_dst(void) {
    unsigned epoch = 0; int dst = 0;
    drivers_utc_epoch(&epoch);
    tz_offset_at_idx(tz_current, epoch, &dst);
    return dst;
}
const char *drivers_timezone_abbr_at(int i) {
    if (i < 0 || i >= NTZ) return "?";
    unsigned epoch = 0; int dst = 0;
    drivers_utc_epoch(&epoch);
    tz_offset_at_idx(i, epoch, &dst);
    return dst ? tz_zones[i].abbr_dst : tz_zones[i].abbr_std;
}
const char *drivers_timezone_abbr(void) {
    return drivers_timezone_abbr_at(tz_current);
}
int drivers_format_epoch(char *dst, int max, unsigned epoch, int local) {
    dst[0] = 0;
    int off = local ? tz_offset_at_idx(tz_current, epoch, 0) : 0;
    int shifted = (int)epoch + off * 60;
    int days = shifted / 86400;
    int rem = shifted - days * 86400;
    if (rem < 0) { rem += 86400; days--; }
    int y, mo, d;
    tz_civil_from_days(days, &y, &mo, &d);
    char nb[12];
    int hh = rem / 3600, mm = (rem % 3600) / 60, ss = rem % 60;
    num_str(nb, (u64)y, 10, 0); scat(dst, nb, max); scat(dst, "-", max);
    if (mo < 10) scat(dst, "0", max);
    num_str(nb, (u64)mo, 10, 0); scat(dst, nb, max); scat(dst, "-", max);
    if (d < 10) scat(dst, "0", max);
    num_str(nb, (u64)d, 10, 0); scat(dst, nb, max); scat(dst, " ", max);
    if (hh < 10) scat(dst, "0", max);
    num_str(nb, (u64)hh, 10, 0); scat(dst, nb, max); scat(dst, ":", max);
    if (mm < 10) scat(dst, "0", max);
    num_str(nb, (u64)mm, 10, 0); scat(dst, nb, max); scat(dst, ":", max);
    if (ss < 10) scat(dst, "0", max);
    num_str(nb, (u64)ss, 10, 0); scat(dst, nb, max);
    return 1;
}

static void print_date(void) {
    unsigned epoch;
    if (!drivers_utc_epoch(&epoch)) {
        kputs("RTC niedostepny\n");
        return;
    }
    char dt[32], utc[32];
    drivers_format_epoch(dt, 32, epoch, 1);
    drivers_format_epoch(utc, 32, epoch, 0);
    kputs(dt); kputs(" "); kputs(drivers_timezone_abbr());
    kputs(" ("); kputs(drivers_timezone_name()); kputs(")\n");
    kputs("UTC: "); kputs(utc);
    kputs(" (RTC/NTP w UTC; strefa: clock gui, zmiana: "
          "sudo timezone set <strefa>; NTP: ntp sync)\n");
}

static void print_uptime(void) {
#ifdef ARCH_X86_64
    kputs("TSC od startu kernela: ");
    kputnum(rdtsc() - tsc_start);
    kputs(" cykli (PIT ~100 Hz zaprogramowany)\n");
#else
    u64 ticks = timer_now() - timer_start;
    kputs("Uptime: ");
    u64 secs = 0;
    if (timer_freq) while (ticks >= timer_freq) { ticks -= timer_freq; secs++; }
    kputnum(secs);
    kputs(" s (generic timer)\n");
#endif
}

static void cmd_bluetoothctl(const char *args) {
    (void)args;
    kputs("bluetoothctl (ArmaniOS):\n");
    if (!g_bt.present) {
        kputs("  No default controller available\n");
        kputs("  brak adaptera Bluetooth (wykrywanie PCI/USB: lsmod, "
              "lspci, lsusb); QEMU go nie udostepnia, stacku HCI "
              "nie ma - nic nie udaje parowania\n");
        return;
    }
    kputs("  Controller: "); kputs(g_bt.name); kputs("\n");
    kputs("  Powered: no (brak stacku HCI - samo wykrycie PCI)\n");
}
static char wifi_want_ssid[33];
static void cmd_iw(const char *args) {
    while (*args == ' ') args++;
    if (streq(args, "selftest")) {
        int err = wifi_selftest();
        kputs("iw selftest: parser beaconow 802.11 (SSID/kanal/RSN) + "
              "WPA2-PSK PMK (PBKDF2-HMAC-SHA1, wektor 802.11i): ");
        kputs(err ? "BLAD\n" : "OK\n");
        return;
    }
    if (starts(args, "connect ")) {
        const char *ssid = args + 8;
        char name[33]; int i = 0;
        while (ssid[i] && ssid[i] != ' ' && i < 32) {
            name[i] = ssid[i]; i++;
        }
        name[i] = 0;
        const char *pass = ssid + i;
        while (*pass == ' ') pass++;
        scpy(wifi_want_ssid, name, sizeof(wifi_want_ssid));
        if (*pass) {
            unsigned char pmk[32];
            wifi_wpa2_pmk(pass, name, pmk);
            kputs("iw: PMK WPA2-PSK dla SSID '"); kputs(name);
            kputs("' wyprowadzony (PBKDF2-HMAC-SHA1 4096, "
                  "nie wypisuje klucza)\n");
            for (int k = 0; k < 32; k++) pmk[k] = 0;
        }
        if (!g_wlan.present) {
            kputs("iw: brak karty WLAN - asocjacja niemozliwa "
                  "(QEMU nie udostepnia Wi-Fi; zadany SSID "
                  "zapamietany)\n");
        } else {
            kputs("iw: karta wykryta, ale brak sterownika MAC/"
                  "firmware producenta - asocjacja niedostepna "
                  "(uczciwie, bez udawania polaczenia)\n");
        }
        return;
    }
    if (streq(args, "disconnect")) {
        wifi_want_ssid[0] = 0;
        kputs("iw: rozlaczono (zadany SSID wyczyszczony)\n");
        return;
    }
    if (!g_wlan.present) {
        kputs("iw: brak interfejsu WLAN (phy0/wlan0 nie istnieje)\n");
        kputs("    karta Wi-Fi niewykryta na PCI/USB (lsmod: wlan, "
              "lspci); QEMU jej nie udostepnia\n");
        kputs("    parser 802.11 + WPA2-PSK dzialaja: iw selftest; "
              "skan radiowy wymaga karty i sterownika MAC\n");
        if (wifi_want_ssid[0]) {
            kputs("    zadany SSID: "); kputs(wifi_want_ssid);
            kputs(" (oczekuje na karte)\n");
        }
        return;
    }
    kputs("phy0\n");
    kputs("    Interface wlan0\n");
    kputs("        type managed\n");
    kputs("        karta: "); kputs(g_wlan.name); kputs("\n");
    if (starts(args, "scan"))
        kputs("        skan: brak sterownika MAC/firmware - "
              "beaconow nie odbieram (parser: iw selftest)\n");
    else
        kputs("        (wykrywanie PCI dziala; sterownik MAC/"
              "firmware brak - skan/asocjacja niedostepne)\n");
    if (wifi_want_ssid[0]) {
        kputs("        zadany SSID: "); kputs(wifi_want_ssid);
        kputs("\n");
    }
}


/* ---------- dzwiek: glosnosc, test tonu (3.0) ---------- */
void drivers_sound_info(struct sound_info *out) {
    out->present = g_sound.present;
    out->pc_speaker = g_sound.pc_speaker;
    out->vendor = g_sound.vendor; out->device = g_sound.device;
    out->bar0 = g_sound.bar0; out->bar1 = g_sound.bar1;
    out->volume = g_sound.volume; out->muted = g_sound.muted;
    scpy(out->kind, g_sound.kind, sizeof(out->kind));
    scpy(out->name, g_sound.name, sizeof(out->name));
}
#ifdef ARCH_X86_64
static void ac97_set_volume(void) {
    if (!g_sound.present || !streq(g_sound.kind, "AC97")) return;
    if (!(g_sound.bar0 & 1)) return;
    u16 nam = (u16)(g_sound.bar0 & ~0x3u);
    unsigned att = g_sound.muted ? 0x8000u :
        (unsigned)((100 - g_sound.volume) * 31 / 100);
    u16 v = g_sound.muted ? (u16)0x8000 :
        (u16)((att << 8) | att);
    outw(nam + 0x02, v);            /* master volume */
    outw(nam + 0x18, v);            /* PCM out volume */
}
#endif
int drivers_sound_set_volume(int volume) {
    if (volume < 0) return g_sound.volume;
    if (volume > 100) volume = 100;
    g_sound.volume = volume;
    if (volume > 0) g_sound.muted = 0;
#ifdef ARCH_X86_64
    ac97_set_volume();
#endif
    return g_sound.volume;
}
int drivers_sound_set_mute(int muted) {
    g_sound.muted = muted ? 1 : 0;
#ifdef ARCH_X86_64
    ac97_set_volume();
#endif
    return g_sound.muted;
}
#ifdef ARCH_X86_64
static void pc_speaker_tone(unsigned freq) {
    if (!freq) return;
    unsigned div = 1193182u / freq;
    outb(0x43, 0xB6);               /* PIT kanal 2, tryb 3 */
    outb(0x42, (u8)div); io_wait();
    outb(0x42, (u8)(div >> 8)); io_wait();
    outb(0x61, (u8)(inb(0x61) | 0x03));
    for (volatile unsigned i = 0; i < 30000000u; i++) { }
    outb(0x61, (u8)(inb(0x61) & ~0x03));
}
/* AC97 PCM-out DMA: jeden bufor 48 kHz 16-bit stereo, ton 440 Hz. */
struct ac97_bd { u32 addr; u16 len; u16 flags; };
static struct ac97_bd ac97_bdl[32] __attribute__((aligned(8)));
static short ac97_samples[24000] __attribute__((aligned(16)));
static int ac97_play_tone(void) {
    if (!(g_sound.bar0 & 1) || !(g_sound.bar1 & 1)) return 0;
    u16 nam = (u16)(g_sound.bar0 & ~0x3u);
    u16 nabm = (u16)(g_sound.bar1 & ~0x3u);
    outw(nam + 0x00, 0);            /* reset miksera */
    for (volatile unsigned i = 0; i < 100000; i++) { }
    ac97_set_volume();
    u16 ext = inw(nam + 0x28);     /* extended audio ID */
    if (ext & 1) {                  /* VRA: zmienna czestotliwosc */
        outw(nam + 0x2A, (u16)(inw(nam + 0x2A) | 1));
        outw(nam + 0x2C, 48000);    /* PCM front DAC rate */
    }
    int amp = g_sound.muted ? 0 : g_sound.volume * 120;
    for (int i = 0; i < 12000; i++) {
        int phase = (i * 440) % 48000;
        int tri = phase < 24000 ? phase : 48000 - phase;
        short v = (short)((tri - 12000) * amp / 12000);
        ac97_samples[i * 2] = v;
        ac97_samples[i * 2 + 1] = v;
    }
    for (int i = 0; i < 32; i++) {
        ac97_bdl[i].addr = 0; ac97_bdl[i].len = 0; ac97_bdl[i].flags = 0;
    }
    ac97_bdl[0].addr = (u32)(unsigned long)ac97_samples;
    ac97_bdl[0].len = 24000;        /* probek 16-bit (stereo) */
    ac97_bdl[0].flags = 0x8000;     /* IOC */
    outb(nabm + 0x1B, 0x02);        /* PCM out: reset kanalu */
    for (int i = 0; i < 100000 && (inb(nabm + 0x1B) & 0x02); i++) { }
    outw(nabm + 0x16, 0x001C);      /* wyczysc status */
    outl(nabm + 0x10, (u32)(unsigned long)ac97_bdl);
    outb(nabm + 0x15, 0);           /* LVI = 0 */
    outb(nabm + 0x1B, 0x01);        /* RUN */
    int done = 0;
    for (unsigned i = 0; i < 200000000u; i++) {
        u16 sr = inw(nabm + 0x16);
        if (sr & 0x0001) { done = 1; break; }   /* DCH: koniec DMA */
    }
    outb(nabm + 0x1B, 0x00);
    return done;
}
/* Odtwarzanie PCM 48 kHz 16-bit stereo przez AC97 DMA, porcjami
   po 12000 ramek (bufor ac97_samples), glosnosc/mute respektowane.
   Zwraca 1, gdy DMA potwierdzilo koniec (DCH) wszystkich porcji. */
int drivers_sound_play_pcm(const short *stereo, int frames) {
    if (!stereo || frames <= 0) return 0;
    if (g_sound.muted) return 1;
    if (!(g_sound.bar0 & 1) || !(g_sound.bar1 & 1)) return 0;
    u16 nam = (u16)(g_sound.bar0 & ~0x3u);
    u16 nabm = (u16)(g_sound.bar1 & ~0x3u);
    outw(nam + 0x00, 0);
    for (volatile unsigned i = 0; i < 100000; i++) { }
    ac97_set_volume();
    u16 ext = inw(nam + 0x28);
    if (ext & 1) {
        outw(nam + 0x2A, (u16)(inw(nam + 0x2A) | 1));
        outw(nam + 0x2C, 48000);
    }
    int done_all = 1;
    for (int base = 0; base < frames; base += 12000) {
        int chunk = frames - base;
        if (chunk > 12000) chunk = 12000;
        for (int i = 0; i < chunk * 2; i++)
            ac97_samples[i] = (short)(stereo[base * 2 + i] *
                                      g_sound.volume / 100);
        for (int i = 0; i < 32; i++) {
            ac97_bdl[i].addr = 0; ac97_bdl[i].len = 0;
            ac97_bdl[i].flags = 0;
        }
        ac97_bdl[0].addr = (u32)(unsigned long)ac97_samples;
        ac97_bdl[0].len = (u16)(chunk * 2);
        ac97_bdl[0].flags = 0x8000;
        outb(nabm + 0x1B, 0x02);
        for (int i = 0; i < 100000 && (inb(nabm + 0x1B) & 0x02); i++) { }
        outw(nabm + 0x16, 0x001C);
        outl(nabm + 0x10, (u32)(unsigned long)ac97_bdl);
        outb(nabm + 0x15, 0);
        outb(nabm + 0x1B, 0x01);
        int done = 0;
        for (unsigned i = 0; i < 400000000u; i++) {
            if (inw(nabm + 0x16) & 0x0001) { done = 1; break; }
        }
        outb(nabm + 0x1B, 0x00);
        if (!done) { done_all = 0; break; }
    }
    return done_all;
}
#endif
#ifndef ARCH_X86_64
int drivers_sound_play_pcm(const short *stereo, int frames) {
    (void)stereo; (void)frames; return 0;
}
#endif

/* ---------- dzwiek startowy: glos Armaniego (4.3) ----------
   Prywatny asset IMA ADPCM mono 22050 Hz (private/, poza repo),
   dekodowany w kernelu, resampling do 48 kHz stereo i kolejka
   DMA AC97 uzupelniana z petli glownej (poll), wiec boot i shell
   nie blokuja sie na czas nagrania. Domyslnie wlaczony;
   startup-sound off|on|play|status, mute tez zatrzymuje. */
static int startup_enabled = 1;
int drivers_startup_sound_enabled(void) { return startup_enabled; }
void drivers_startup_sound_set_enabled(int on) {
    startup_enabled = on ? 1 : 0;
}
static int startup_playing;
static int startup_finished;
#ifdef ARCH_X86_64
/* Pelny ring BDL AC97 ma 32 wpisy: LVI musi isc w kolo przez
   31->0, inaczej DMA po ostatnim buforze wchodzi w puste wpisy. */
#define VOICE_BUFS 32
#define VOICE_FRAMES 2048
static short voice_buf[VOICE_BUFS][VOICE_FRAMES * 2]
    __attribute__((aligned(16)));
static const short adpcm_step[89] = {
    7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,
    60,66,73,80,88,97,107,118,130,143,157,173,190,209,230,253,279,
    307,337,371,408,449,494,544,598,658,724,796,876,963,1060,1166,
    1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,
    4026,4428,4871,5358,5894,6484,7132,7845,8630,9493,10442,11487,
    12635,13899,15289,16818,18500,20350,22385,24623,27086,29794,32767};
static const signed char adpcm_idx[8] = {-1,-1,-1,-1,2,4,6,8};
static int voice_pred, voice_index;
static unsigned voice_decoded;      /* indeks ostatniej probki s1 */
static int voice_s0, voice_s1;
static unsigned voice_out_frame;    /* ramki 48 kHz wygenerowane */
static int voice_next_bd;           /* najstarszy bufor do refill */
static int voice_queued;            /* bufory w kolejce DMA */
static int voice_eof_filled;
static int voice_decode_next(void) {
    unsigned i = voice_decoded + 1;
    if (i >= (unsigned)STARTUP_VOICE_SAMPLES) return 0;
    unsigned char b = startup_voice_adpcm[i / 2];
    int n = (i & 1) ? (b >> 4) : (b & 15);
    int step = adpcm_step[voice_index];
    int diff = step >> 3;
    if (n & 4) diff += step;
    if (n & 2) diff += step >> 1;
    if (n & 1) diff += step >> 2;
    voice_pred += (n & 8) ? -diff : diff;
    if (voice_pred > 32767) voice_pred = 32767;
    if (voice_pred < -32768) voice_pred = -32768;
    voice_index += adpcm_idx[n & 7];
    if (voice_index < 0) voice_index = 0;
    if (voice_index > 88) voice_index = 88;
    voice_decoded = i;
    return voice_pred;
}
static unsigned voice_total_frames(void) {
    return (unsigned)(((unsigned long long)STARTUP_VOICE_SAMPLES *
                       48000u) / STARTUP_VOICE_RATE);
}
/* Wypelnia bufor bd; zwraca liczbe ramek (0 = koniec nagrania). */
static int voice_fill(int bd) {
    unsigned total = voice_total_frames();
    int frames = 0;
    for (int f = 0; f < VOICE_FRAMES; f++) {
        if (voice_out_frame >= total) break;
        unsigned long long pos =
            (unsigned long long)voice_out_frame * STARTUP_VOICE_RATE;
        unsigned src = (unsigned)(pos / 48000u);
        unsigned frac = (unsigned)(pos % 48000u);
        while (voice_decoded < src + 1) {
            voice_s0 = voice_s1;
            voice_s1 = voice_decode_next();
        }
        int v = voice_s0 + (int)(((long long)(voice_s1 - voice_s0) *
                                  (long long)frac) / 48000);
        if (v > 32767) v = 32767;
        if (v < -32768) v = -32768;
        voice_buf[bd][f * 2] = (short)v;
        voice_buf[bd][f * 2 + 1] = (short)v;
        voice_out_frame++;
        frames++;
    }
    ac97_bdl[bd].addr = (u32)(unsigned long)voice_buf[bd];
    ac97_bdl[bd].len = (u16)(frames * 2);
    ac97_bdl[bd].flags = 0x8000;    /* IOC */
    return frames;
}
static int ac97_init_pcm(void) {
    if (!g_sound.present || !streq(g_sound.kind, "AC97")) return 0;
    if (!(g_sound.bar0 & 1) || !(g_sound.bar1 & 1)) return 0;
    u16 nam = (u16)(g_sound.bar0 & ~0x3u);
    outw(nam + 0x00, 0);            /* reset miksera */
    for (volatile unsigned i = 0; i < 100000; i++) { }
    ac97_set_volume();
    u16 ext = inw(nam + 0x28);     /* extended audio ID */
    if (ext & 1) {                  /* VRA: zmienna czestotliwosc */
        outw(nam + 0x2A, (u16)(inw(nam + 0x2A) | 1));
        outw(nam + 0x2C, 48000);    /* PCM front DAC rate */
    }
    return 1;
}
static void voice_dma_start(int last_bd) {
    u16 nabm = (u16)(g_sound.bar1 & ~0x3u);
    outb(nabm + 0x1B, 0x02);        /* PCM out: reset kanalu */
    for (int i = 0; i < 100000 && (inb(nabm + 0x1B) & 0x02); i++) { }
    outw(nabm + 0x16, 0x001C);      /* wyczysc status */
    outl(nabm + 0x10, (u32)(unsigned long)ac97_bdl);
    outb(nabm + 0x15, (u8)last_bd); /* LVI */
    outb(nabm + 0x1B, 0x01);        /* RUN */
}
static void startup_sound_stop(void) {
    if (startup_playing && (g_sound.bar1 & 1)) {
        u16 nabm = (u16)(g_sound.bar1 & ~0x3u);
        outb(nabm + 0x1B, 0x00);
    }
    startup_playing = 0;
}
static void shutdown_sound_stop(void);  /* wspolny BDL AC97 */
static int startup_sound_play(void) {
    if (!STARTUP_VOICE_PRESENT || !STARTUP_VOICE_SAMPLES) return 0;
    if (g_sound.muted || g_sound.volume == 0) return 0;
    startup_sound_stop();
    shutdown_sound_stop();
    if (!ac97_init_pcm()) return 0;
    voice_pred = 0; voice_index = 0;
    voice_decoded = 0; voice_s0 = 0; voice_s1 = 0;
    /* probka 0: dekoder od stanu zerowego */
    voice_decoded = (unsigned)-1;
    voice_s0 = voice_decode_next();
    voice_s1 = voice_decode_next();
    voice_out_frame = 0;
    voice_eof_filled = 0;
    voice_queued = 0;
    int last = 0;
    for (int i = 0; i < 32; i++) {
        ac97_bdl[i].addr = 0; ac97_bdl[i].len = 0; ac97_bdl[i].flags = 0;
    }
    for (int bd = 0; bd < VOICE_BUFS; bd++) {
        if (!voice_fill(bd)) { voice_eof_filled = 1; break; }
        last = bd;
        voice_queued++;
    }
    if (!voice_queued) return 0;
    voice_next_bd = 0;
    startup_finished = 0;
    startup_playing = 1;
    voice_dma_start(last);
    return 1;
}
void drivers_startup_sound_poll(void) {
    if (!startup_playing) return;
    if (!startup_enabled || g_sound.muted || g_sound.volume == 0) {
        startup_sound_stop();
        return;
    }
    if (!(g_sound.bar1 & 1)) { startup_playing = 0; return; }
    u16 nabm = (u16)(g_sound.bar1 & ~0x3u);
    u16 sr = inw(nabm + 0x16);
    if (sr & 0x0001) {              /* DCH: DMA zatrzymane */
        if (voice_eof_filled) {
            startup_playing = 0;
            startup_finished = 1;
            outb(nabm + 0x1B, 0x00);
            return;
        }
        /* underrun (poll za rzadko): kolejka od nowa od biezacej
           pozycji dekodera, bez powtarzania od poczatku */
        voice_queued = 0;
        int last = 0;
        for (int bd = 0; bd < VOICE_BUFS; bd++) {
            if (!voice_fill(bd)) { voice_eof_filled = 1; break; }
            last = bd;
            voice_queued++;
        }
        if (!voice_queued) {
            startup_playing = 0;
            startup_finished = 1;
            return;
        }
        voice_next_bd = 0;
        voice_dma_start(last);
        return;
    }
    int civ = inb(nabm + 0x14) & 31;    /* biezacy bufor DMA */
    int guard = 0;
    while (voice_queued > 0 && voice_next_bd != civ && guard++ < 32) {
        int bd = voice_next_bd;
        voice_next_bd = (voice_next_bd + 1) % VOICE_BUFS;
        voice_queued--;
        if (voice_eof_filled) continue;
        if (voice_fill(bd)) {
            outb(nabm + 0x15, (u8)bd);  /* LVI: nowy ostatni */
            voice_queued++;
        } else {
            voice_eof_filled = 1;
        }
    }
}
#else
static void startup_sound_stop(void) { startup_playing = 0; }
static int startup_sound_play(void) { return 0; }
void drivers_startup_sound_poll(void) { }
#endif
void drivers_startup_sound_boot(void) {
    if (!startup_enabled) {
        kputs("startup-sound: wylaczony (startup-sound on)\n");
        return;
    }
    if (!STARTUP_VOICE_PRESENT) {
        kputs("startup-sound: brak prywatnego zasobu glosu "
              "(private/startup_voice.h, tools/make_startup_voice.py)\n");
        return;
    }
    if (startup_sound_play()) {
        kputs("startup-sound: glos Armaniego przy starcie systemu "
              "(AC97, startup-sound off wycisza)\n");
    } else {
        kputs("startup-sound: glos gotowy, ale brak AC97 albo "
              "wyciszenie - nic nie gra (uczciwie)\n");
    }
}
static void startup_sound_status(void) {
    kputs("startup-sound: ");
    kputs(startup_enabled ? "wlaczony" : "wylaczony");
    kputs(", domyslnie wlaczony przy boot\n");
    if (STARTUP_VOICE_PRESENT) {
        kputs("  zasob: prywatny glos Armaniego, ");
        kputnum((u64)(STARTUP_VOICE_SAMPLES / STARTUP_VOICE_RATE));
        kputs(" s, ADPCM mono ");
        kputnum((u64)STARTUP_VOICE_RATE);
        kputs(" Hz (private/, poza publicznym repo)\n");
    } else {
        kputs("  zasob: brak private/startup_voice.h "
              "(tools/make_startup_voice.py <plik-audio>)\n");
    }
    kputs("  stan: ");
    if (startup_playing) {
#ifdef ARCH_X86_64
        unsigned total = voice_total_frames();
        unsigned pct = total ? voice_out_frame * 100u / total : 0;
        kputs("odtwarzanie przez AC97, okolo ");
        kputnum((u64)pct);
        kputs("%\n");
#else
        kputs("odtwarzanie\n");
#endif
    } else if (startup_finished) kputs("zakonczone\n");
    else kputs("nie gra\n");
    kputs("  komendy: startup-sound on|off|play|stop|status; "
          "mute: sound mute\n");
}
static int startup_sound_handle(const char *line) {
    if (!streq(line, "startup-sound") &&
        !starts(line, "startup-sound ")) return 0;
    const char *arg = line + 13;
    while (*arg == ' ') arg++;
    if (!*arg || streq(arg, "status")) {
        startup_sound_status();
        return 1;
    }
    if (streq(arg, "on")) {
        startup_enabled = 1; persist_save();
        if (!startup_playing && startup_sound_play())
            kputs("startup-sound: wlaczony i odtwarza glos Armaniego\n");
        else
            kputs("startup-sound: wlaczony (przy nastepnym boot; "
                  "brak AC97/wyciszenie/zasobu = cisza)\n");
        return 1;
    }
    if (streq(arg, "off")) {
        startup_enabled = 0; persist_save();
        startup_sound_stop();
        kputs("startup-sound: wylaczony i zatrzymany\n");
        return 1;
    }
    if (streq(arg, "play")) {
        startup_enabled = 1;
        if (startup_sound_play())
            kputs("startup-sound: odtwarzam glos Armaniego przez AC97\n");
        else
            kputs("startup-sound: nie gra (brak AC97, wyciszenie "
                  "albo brak prywatnego zasobu)\n");
        return 1;
    }
    if (streq(arg, "stop")) {
        startup_sound_stop();
        kputs("startup-sound: zatrzymany (nadal wlaczony przy boot)\n");
        return 1;
    }
    kputs("uzycie: startup-sound on|off|play|stop|status\n");
    return 1;
}

/* ---------- dzwiek zamykania: glos sowy (6.5) ----------
   Syntezowane pohukiwanie (hu-hu): dwa tony 392 i 349 Hz
   z obwiednia attack/release i lekka druga harmoniczna,
   48 kHz stereo przez AC97 DMA (jak glos startowy, wspolny
   BDL - odtwarzanie jednego zatrzymuje drugie). Domyslnie
   wlaczony; shutdown-sound on|off|play|stop|status, mute
   respektowany, ustawienie trwale na JRK (persist.c).
   play/on graja w tle (poll z petli glownej, stop dziala),
   a halt/shutdown/reboot czekaja na koniec DMA z timeoutem,
   zeby sowa zdazyla pohukac przed zatrzymaniem/resetem.
   Bez AC97 (ARM/ARM64) komenda dziala i uczciwie raportuje
   brak urzadzenia - nic nie udaje dzwieku. */
static int shutdown_enabled = 1;
int drivers_shutdown_sound_enabled(void) { return shutdown_enabled; }
void drivers_shutdown_sound_set_enabled(int on) {
    shutdown_enabled = on ? 1 : 0;
}
static int shutdown_playing;
static int shutdown_finished;
#ifdef ARCH_X86_64
#define OWL_FRAMES 43200            /* 0,9 s przy 48 kHz */
static short owl_samples[OWL_FRAMES * 2]
    __attribute__((aligned(16)));
/* Sinus przyblizony parabola: x w -1000..1000 (faza trojkata),
   wynik -1000..1000; miekki ton bez libm. */
static int owl_wave(int t, int freq) {
    int phase = (t * freq) % 48000;
    int tri = phase < 24000 ? phase : 48000 - phase;
    int x = (tri - 12000) * 1000 / 12000;
    return x * (3000 - x * x / 1000) / 2000;
}
static void owl_render(void) {
    int amp = g_sound.volume * 110; /* jak ton testowy AC97 */
    for (int f = 0; f < OWL_FRAMES; f++) {
        int t, len, freq;
        if (f < 14400) {            /* pierwsze hu: 0,30 s */
            t = f; len = 14400; freq = 392;
        } else if (f < 21600) {     /* pauza 0,15 s */
            owl_samples[f * 2] = 0;
            owl_samples[f * 2 + 1] = 0;
            continue;
        } else {                    /* drugie hu: 0,45 s, nizej */
            t = f - 21600; len = 21600; freq = 349;
        }
        int env = 1000;             /* obwiednia w promilach */
        if (t < 2400) env = t * 1000 / 2400;
        if (len - t < 4800) env = (len - t) * 1000 / 4800;
        int y = (owl_wave(t, freq) * 4 +
                 owl_wave(t, freq * 2)) / 5;
        short v = (short)((amp * y / 1000) * env / 1000);
        owl_samples[f * 2] = v;
        owl_samples[f * 2 + 1] = v;
    }
}
static void shutdown_sound_stop(void) {
    if (shutdown_playing && (g_sound.bar1 & 1)) {
        u16 nabm = (u16)(g_sound.bar1 & ~0x3u);
        outb(nabm + 0x1B, 0x00);
    }
    shutdown_playing = 0;
}
static int shutdown_sound_play(void) {
    if (g_sound.muted || g_sound.volume == 0) return 0;
    startup_sound_stop();
    shutdown_sound_stop();
    if (!ac97_init_pcm()) return 0;
    owl_render();
    for (int i = 0; i < 32; i++) {
        ac97_bdl[i].addr = 0; ac97_bdl[i].len = 0; ac97_bdl[i].flags = 0;
    }
    /* 3 bufory po 0,30 s: len wpisu BDL to probki 16-bit,
       calosc (86400) nie zmiescilaby sie w u16. */
    for (int bd = 0; bd < 3; bd++) {
        ac97_bdl[bd].addr = (u32)(unsigned long)
            &owl_samples[bd * 14400 * 2];
        ac97_bdl[bd].len = 14400 * 2;
        ac97_bdl[bd].flags = 0x8000;    /* IOC */
    }
    shutdown_finished = 0;
    shutdown_playing = 1;
    voice_dma_start(2);
    return 1;
}
void drivers_shutdown_sound_poll(void) {
    if (!shutdown_playing) return;
    if (!shutdown_enabled || g_sound.muted || g_sound.volume == 0) {
        shutdown_sound_stop();
        return;
    }
    if (!(g_sound.bar1 & 1)) { shutdown_playing = 0; return; }
    u16 nabm = (u16)(g_sound.bar1 & ~0x3u);
    if (inw(nabm + 0x16) & 0x0001) {    /* DCH: koniec DMA */
        shutdown_playing = 0;
        shutdown_finished = 1;
        outb(nabm + 0x1B, 0x00);
    }
}
#else
static void shutdown_sound_stop(void) { shutdown_playing = 0; }
static int shutdown_sound_play(void) { return 0; }
void drivers_shutdown_sound_poll(void) { }
#endif
void drivers_shutdown_sound_before_power(const char *what) {
    if (!shutdown_enabled) {
        kputs("shutdown-sound: wylaczony - sowa milczy przed ");
        kputs(what); kputs(" (shutdown-sound on wlaczy)\n");
        return;
    }
    if (g_sound.muted || g_sound.volume == 0) {
        kputs("shutdown-sound: wyciszenie (mute) - sowa milczy "
              "przed ");
        kputs(what); kputs("\n");
        return;
    }
    if (!shutdown_sound_play()) {
        kputs("shutdown-sound: brak AC97 na tej architekturze - "
              "sowa nie pohuka przed ");
        kputs(what); kputs(" (uczciwie, nic nie gra)\n");
        return;
    }
    kputs("shutdown-sound: sowa pohukuje przed ");
    kputs(what);
    kputs(" (AC97, 392+349 Hz)...\n");
    /* Czekamy na koniec DMA (0,9 s), ale z timeoutem: zawieszona
       karta nie moze zablokowac zamykania systemu. */
    unsigned long long t0 = drivers_net_ms();
    unsigned guard = 0;
    while (shutdown_playing && guard++ < 200000000u &&
           drivers_net_ms() - t0 < 3000)
        drivers_shutdown_sound_poll();
    if (shutdown_finished) {
        kputs("shutdown-sound: pohukiwanie zakonczone "
              "(DMA AC97), zamykam system\n");
    } else {
        shutdown_sound_stop();
        kputs("shutdown-sound: DMA AC97 nie potwierdzilo konca "
              "(timeout) - zamykam system mimo to\n");
    }
}
static void shutdown_sound_status(void) {
    kputs("shutdown-sound: ");
    kputs(shutdown_enabled ? "wlaczony" : "wylaczony");
    kputs(", domyslnie wlaczony przy zamykaniu\n");
    kputs("  dzwiek: syntezowane pohukiwanie sowy (hu-hu), "
          "392+349 Hz z obwiednia, 0,9 s, AC97 48 kHz\n");
    kputs("  urzadzenie: ");
    if (g_sound.present && streq(g_sound.kind, "AC97"))
        kputs("AC97 obecne\n");
    else
        kputs("brak AC97 na tej architekturze - komenda dziala, "
              "ale nic nie gra (uczciwie)\n");
    kputs("  stan: ");
    if (shutdown_playing) kputs("pohukiwanie przez AC97\n");
    else if (shutdown_finished) kputs("zakonczone\n");
    else kputs("nie gra\n");
    kputs("  gra przed halt/shutdown/reboot; mute: sound mute\n");
    kputs("  komendy: shutdown-sound on|off|play|stop|status\n");
}
static int shutdown_sound_handle(const char *line) {
    if (!streq(line, "shutdown-sound") &&
        !starts(line, "shutdown-sound ")) return 0;
    const char *arg = line + 14;
    while (*arg == ' ') arg++;
    if (!*arg || streq(arg, "status")) {
        shutdown_sound_status();
        return 1;
    }
    if (streq(arg, "on")) {
        shutdown_enabled = 1; persist_save();
        if (!shutdown_playing && shutdown_sound_play())
            kputs("shutdown-sound: wlaczony i sowa pohukuje\n");
        else
            kputs("shutdown-sound: wlaczony (przy zamykaniu; "
                  "brak AC97/wyciszenie = cisza)\n");
        return 1;
    }
    if (streq(arg, "off")) {
        shutdown_enabled = 0; persist_save();
        shutdown_sound_stop();
        kputs("shutdown-sound: wylaczony i zatrzymany\n");
        return 1;
    }
    if (streq(arg, "play")) {
        shutdown_enabled = 1; persist_save();
        if (shutdown_sound_play())
            kputs("shutdown-sound: sowa pohukuje przez AC97 "
                  "(392+349 Hz)\n");
        else
            kputs("shutdown-sound: nie gra (brak AC97 albo "
                  "wyciszenie - uczciwie)\n");
        return 1;
    }
    if (streq(arg, "stop")) {
        shutdown_sound_stop();
        kputs(shutdown_enabled ?
              "shutdown-sound: zatrzymany (nadal wlaczony "
              "przy zamykaniu)\n" :
              "shutdown-sound: zatrzymany (i wylaczony)\n");
        return 1;
    }
    kputs("uzycie: shutdown-sound on|off|play|stop|status\n");
    return 1;
}
static void sound_status(void) {
    kputs("sound: ");
    if (g_sound.present) {
        kputs(g_sound.name);
        kputs(" [sterownik sound v");
        char v[24]; ver_str(v, drivers_version_of("sound")); kputs(v);
        kputs("]");
    } else kputs("brak karty dzwiekowej");
    if (g_sound.pc_speaker) kputs(" + PC speaker");
    kputs("\n  glosnosc: "); kputnum((u64)g_sound.volume);
    kputs("%"); kputs(g_sound.muted ? " [mute]\n" : "\n");
    kputs("  test: aplay test | speaker-test; mikser: alsamixer [0-100|mute|unmute]\n");
}
static int sound_test(void) {
    if (g_sound.muted) {
        kputs("aplay: wyciszone (alsamixer unmute)\n");
        return 1;
    }
#ifdef ARCH_X86_64
    if (g_sound.present && streq(g_sound.kind, "AC97")) {
        kputs("aplay: ton testowy 440 Hz przez AC97 DMA (48 kHz)...\n");
        if (ac97_play_tone()) {
            kputs("aplay: AC97 DMA zakonczone (DCH), ton wyslany do karty\n");
            return 1;
        }
        kputs("aplay: AC97 DMA nie potwierdzilo konca, probuje PC speaker\n");
    }
    if (g_sound.present && streq(g_sound.kind, "Intel HDA"))
        kputs("aplay: Intel HDA wykryte, kolejka PCM HDA jeszcze "
              "niezaimplementowana - ton przez PC speaker\n");
    if (g_sound.pc_speaker) {
        kputs("aplay: ton testowy 880 Hz przez PC speaker...\n");
        pc_speaker_tone(880);
        kputs("aplay: PC speaker zakonczony\n");
        return 1;
    }
#endif
    kputs("aplay: brak urzadzenia dzwiekowego na tej architekturze "
          "(uczciwie, nic nie gra)\n");
    return 1;
}
static int parse_small_int(const char *s) {
    int v = 0, any = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s++ - '0'); any = 1; }
    return any && !*s ? v : -1;
}
static int sound_handle(const char *line) {
    if (startup_sound_handle(line)) return 1;
    if (shutdown_sound_handle(line)) return 1;
    if (streq(line, "sound") || streq(line, "sound status") ||
        streq(line, "aplay") || streq(line, "aplay -l") ||
        streq(line, "alsamixer")) {
        sound_status();
        if (streq(line, "alsamixer")) {
            kputs("alsamixer: Master [");
            int bars = g_sound.muted ? 0 : g_sound.volume / 5;
            for (int i = 0; i < 20; i++) kputs(i < bars ? "#" : "-");
            kputs("] "); kputnum((u64)g_sound.volume); kputs("%\n");
        }
        return 1;
    }
    if (streq(line, "sound test") || streq(line, "aplay test") ||
        streq(line, "speaker-test")) return sound_test();
    const char *arg = 0;
    if (starts(line, "sound volume ")) arg = line + 13;
    else if (starts(line, "alsamixer ")) arg = line + 10;
    else if (starts(line, "sound ")) arg = line + 6;
    if (arg) {
        if (streq(arg, "mute")) {
            drivers_sound_set_mute(1); persist_save();
            sound_status(); return 1;
        }
        if (streq(arg, "unmute")) {
            drivers_sound_set_mute(0); persist_save();
            sound_status(); return 1;
        }
        int v = parse_small_int(arg);
        if (v >= 0 && v <= 100) {
            drivers_sound_set_volume(v); persist_save();
            sound_status(); return 1;
        }
    }
    if (starts(line, "sound") || starts(line, "alsamixer") ||
        starts(line, "aplay")) {
        kputs("uzycie: sound [status|test|volume 0-100|mute|unmute], "
              "alsamixer [0-100|mute|unmute], aplay [test|-l]\n");
        return 1;
    }
    return 0;
}

/* ---------- wykrywanie sprzetu i .inf (3.0) ---------- */
void drivers_hardware_summary(char *dst, int max) {
    int active = 0;
    for (int i = 0; i < registry_count; i++)
        if (registry[i].active) active++;
    char nb[12]; dst[0] = 0;
    scat(dst, "wykryto ", max);
    num_str(nb, (u64)active, 10, 0); scat(dst, nb, max);
    scat(dst, "/", max);
    num_str(nb, (u64)registry_count, 10, 0); scat(dst, nb, max);
    scat(dst, " urzadzen, sterowniki dobrane (newest-wins)", max);
#ifdef ARCH_X86_64
    scat(dst, ", PCI: ", max);
    num_str(nb, (u64)pci_count, 10, 0); scat(dst, nb, max);
#else
    scat(dst, ", virtio-mmio: ", max);
    num_str(nb, (u64)virtio_count, 10, 0); scat(dst, nb, max);
#endif
}
int drivers_hardware_lines(char lines[][72], int max) {
    int i = 0;
    if (i < max) scpy(lines[i++], "Wykryty sprzet i dobrane sterowniki", 72);
    if (i < max) {
        char sum[96]; drivers_hardware_summary(sum, sizeof(sum));
        scpy(lines[i++], sum, 72);
    }
    for (int k = 0; k < registry_count && i < max - 2; k++) {
        struct driver *d = &registry[k];
        char v[24]; ver_str(v, d->version);
        lines[i][0] = 0;
        scat(lines[i], d->active ? "[x] " : "[ ] ", 72);
        scat(lines[i], d->name, 72);
        scat(lines[i], " (", 72); scat(lines[i], d->cls, 72);
        scat(lines[i], " v", 72); scat(lines[i], v, 72);
        scat(lines[i], ") ", 72); scat(lines[i], d->detail, 72);
        i++;
    }
    if (i < max) scpy(lines[i++],
        "Ponowne wykrywanie: devmgr rescan; sterownik .inf: "
        "sudo devmgr inf <plik.inf>", 72);
    return i;
}
void drivers_rescan(void) {
    dmesg_log("sprzet: ponowne wykrywanie (PCI/USB/PS2/dyski/siec/dzwiek)");
    probe_all();
    char sum[96]; drivers_hardware_summary(sum, sizeof(sum));
    char msg[DMESG_LEN]; msg[0] = 0;
    scat(msg, "sprzet: ", DMESG_LEN); scat(msg, sum, DMESG_LEN);
    dmesg_log(msg);
}
int drivers_match_pci(unsigned vendor, unsigned device) {
#ifdef ARCH_X86_64
    for (int i = 0; i < pci_count; i++)
        if (pci_devs[i].vendor == vendor &&
            pci_devs[i].device == device) return 1;
#else
    (void)vendor; (void)device;
#endif
    return 0;
}
int drivers_register_inf(const char *name, const char *cls,
                         unsigned version, const char *detail) {
    if (!register_driver(name, cls, version, probe_inf)) return 0;
    for (int i = 0; i < registry_count; i++)
        if (streq(registry[i].name, name)) {
            scpy(registry[i].source, detail, sizeof(registry[i].source));
            probe_one(i);
            return 1;
        }
    return 0;
}
static int hardware_handle(const char *line) {
    if (streq(line, "hardware") || streq(line, "sprzet") ||
        streq(line, "lshw")) {
        static char lines[48][72];
        int n = drivers_hardware_lines(lines, 48);
        for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
        return 1;
    }
    return 0;
}

int drivers_handle(const char *line) {
    if (sound_handle(line)) return 1;
    if (hardware_handle(line)) return 1;
    if (streq(line, "bluetoothctl") || starts(line, "bluetoothctl ")) {
        cmd_bluetoothctl(line + 12); return 1;
    }
    if (streq(line, "iw") || starts(line, "iw ")) {
        cmd_iw(line + 2); return 1;
    }
    if (streq(line, "wifi") || starts(line, "wifi ")) {
        cmd_iw(line + 4); return 1;
    }
    if (streq(line, "lscpu")) { cmd_lscpu(); return 1; }
    if (streq(line, "lspci")) { cmd_lspci(); return 1; }
    if (streq(line, "usb") || starts(line, "usb ")) {
#ifdef ARCH_X86_64
        lsusb_x86();
#else
        kputs("usb: brak kontrolera USB na QEMU virt (UHCI tylko x86_64)\n");
#endif
        return 1;
    }
    if (streq(line, "lsusb")) {
#ifdef ARCH_X86_64
        lsusb_x86();
#else
        kputs("brak kontrolera USB na QEMU virt\n");
#endif
        return 1;
    }
    if (streq(line, "lsmod")) { cmd_lsmod(); return 1; }
    if (streq(line, "dmesg")) {
        for (int i = 0; i < dmesg_count; i++) {
            kputs(dmesg_buf[i]);
            kputs("\n");
        }
        return 1;
    }
    if (streq(line, "date")) { print_date(); return 1; }
    if (streq(line, "uptime")) { print_uptime(); return 1; }
    return 0;
}

/* ---------- API pulpitu/monitora/sieci (0.5) ---------- */
void drivers_net_info(struct net_info *out) {
    /* recznie: ARM32 bez libgcc nie ma __aeabi_memcpy4 */
    out->present = g_net.present; out->link = g_net.link;
    out->vendor = g_net.vendor; out->device = g_net.device;
    out->mac_valid = g_net.mac_valid;
    for (int i = 0; i < 6; i++) out->mac[i] = g_net.mac[i];
    scpy(out->name, g_net.name, 40);
}
void drivers_usb_info(struct usb_info *out) {
    out->present = g_usb.present;
    scpy(out->name, g_usb.name, 48);
}
/* macchanger (2.9): adres staly zapamietany przy pierwszej
   zmianie; nadpisanie zyje w rejestrze kernela (ifconfig/net
   widza nowy MAC), sprzetowego zapisu do karty nie ma. */
static unsigned char mac_permanent[6];
static int mac_permanent_known;
int drivers_mac_permanent(unsigned char mac[6]) {
    if (!mac_permanent_known) {
        if (!g_net.present || !g_net.mac_valid) return 0;
        for (int i = 0; i < 6; i++) mac_permanent[i] = g_net.mac[i];
        mac_permanent_known = 1;
    }
    for (int i = 0; i < 6; i++) mac[i] = mac_permanent[i];
    return 1;
}
int drivers_set_mac(const unsigned char mac[6]) {
    if (!g_net.present) return 0;
    unsigned char perm[6];
    if (!drivers_mac_permanent(perm)) return 0;
    const unsigned char *src = mac ? mac : perm;
    for (int i = 0; i < 6; i++) g_net.mac[i] = src[i];
    g_net.mac_valid = 1;
    return 1;
}
void drivers_bluetooth_info(struct radio_info *out) {
    out->present = g_bt.present; out->vendor = g_bt.vendor;
    out->device = g_bt.device; scpy(out->name, g_bt.name, 48);
}
void drivers_wlan_info(struct radio_info *out) {
    out->present = g_wlan.present; out->vendor = g_wlan.vendor;
    out->device = g_wlan.device; scpy(out->name, g_wlan.name, 48);
}
void drivers_counts(int *active, int *total) {
    *active = 0; *total = registry_count;
    for (int i = 0; i < registry_count; i++)
        if (registry[i].active) (*active)++;
}
const char *drivers_cpu_name(void) {
#ifdef ARCH_X86_64
    return cpu_brand[0] ? cpu_brand : cpu_vendor;
#else
    return "ARM (MIDR, patrz lscpu)";
#endif
}
unsigned drivers_fb_bar(void) {
#ifdef ARCH_X86_64
    for (int i = 0; i < pci_count; i++)
        if (pci_devs[i].class_code == 0x03)
            return pci_devs[i].bar[0] & ~0xFu;
#endif
    return 0;
}
unsigned long long drivers_uptime_seconds(void) {
#ifdef ARCH_X86_64
    /* RTC: roznica sekund od pierwszego odczytu (probe rtc). */
    static long long start = -1;
    int y, mo, d, h, mi, sec;
    if (!rtc_fields(&y, &mo, &d, &h, &mi, &sec)) return 0;
    long long now = ((long long)y * 372 + mo * 31 + d) * 86400
                    + h * 3600 + mi * 60 + sec;
    if (start < 0) start = now;
    return (unsigned long long)(now - start);
#else
    if (!timer_freq) return 0;
    u64 ticks = timer_now() - timer_start, secs = 0;
    while (ticks >= timer_freq) { ticks -= timer_freq; secs++; }
    return secs;
#endif
}

/* ---------- dyski i czas (0.6) ---------- */
void drivers_disk_info(struct disk_info *out) {
    out->present = 0; out->readable = 0; out->sectors = 0;
    out->model[0] = 0; out->kind[0] = 0;
#ifdef ARCH_X86_64
    if (ata_present[0]) {
        out->present = 1; out->readable = 1;
        out->sectors = ata_sectors[0];
        scpy(out->model, ata_model[0], 44);
        scpy(out->kind, "ATA PIO", 24);
    }
#else
    for (int i = 0; i < 32; i++)
        if (virtio_found[i] == 2) {
            u64 base = VIRTIO_BASE + (u64)i * 0x200;
            /* virtio-blk config: capacity (sektory) pod base+0x100 */
            u32 lo = mmio32(base + 0x100), hi = mmio32(base + 0x104);
            out->present = 1; out->readable = 0;
            out->sectors = hi ? 0xFFFFFFFFu : lo;
            scpy(out->model, "virtio-blk (QEMU virt)", 44);
            scpy(out->kind, "virtio-blk", 24);
            break;
        }
#endif
}
int drivers_disk_read_sector(unsigned lba, unsigned char buf[512]) {
    return drivers_disk_read_sector_drive(0, lba, buf);
}
int drivers_disk_read_sector_drive(int drive, unsigned lba,
                                   unsigned char buf[512]) {
#ifdef ARCH_X86_64
    if (drive < 0 || drive > 1 || !ata_present[drive]) return 0;
    if (!ata_wait_bsy()) return 0;
    outb(0x1F6, (u8)((drive ? 0xF0 : 0xE0) | ((lba >> 24) & 0x0F)));
    io_wait(); io_wait(); io_wait(); io_wait();
    outb(0x1F2, 1);                              /* 1 sektor */
    outb(0x1F3, (u8)lba);
    outb(0x1F4, (u8)(lba >> 8));
    outb(0x1F5, (u8)(lba >> 16));
    outb(0x1F7, 0x20);                           /* READ SECTORS */
    int drq = 0;
    for (int i = 0; i < 1000000; i++) {
        u8 st = inb(0x1F7);
        if (st & 0x01) return 0;                 /* ERR */
        if (!(st & 0x80) && (st & 0x08)) { drq = 1; break; }
    }
    if (!drq) return 0;
    for (int i = 0; i < 256; i++) {
        u16 w = inw(0x1F0);
        buf[i * 2] = (u8)w; buf[i * 2 + 1] = (u8)(w >> 8);
    }
    return 1;
#else
    (void)drive; (void)lba; (void)buf;
    return 0; /* virtio-blk: kolejki niezaimplementowane, uczciwie */
#endif
}
void drivers_disk_info_n(int drive, struct disk_info *out) {
    out->present = 0; out->readable = 0; out->sectors = 0;
    out->model[0] = 0; out->kind[0] = 0;
#ifdef ARCH_X86_64
    if (drive >= 0 && drive <= 1 && ata_present[drive]) {
        out->present = 1; out->readable = 1;
        out->sectors = ata_sectors[drive];
        scpy(out->model, ata_model[drive], 44);
        scpy(out->kind, drive ? "ATA PIO slave" : "ATA PIO master", 24);
    }
#else
    if (drive == 0) drivers_disk_info(out);
#endif
}
int drivers_disk_write_sector_drive(int drive, unsigned lba,
                                    const unsigned char buf[512]) {
#ifdef ARCH_X86_64
    if (drive < 0 || drive > 1 || !ata_present[drive]) return 0;
    if (!ata_wait_bsy()) return 0;
    outb(0x1F6, (u8)((drive ? 0xF0 : 0xE0) | ((lba >> 24) & 0x0F)));
    io_wait(); io_wait(); io_wait(); io_wait();
    outb(0x1F2, 1);
    outb(0x1F3, (u8)lba);
    outb(0x1F4, (u8)(lba >> 8));
    outb(0x1F5, (u8)(lba >> 16));
    outb(0x1F7, 0x30);                           /* WRITE SECTORS */
    int drq = 0;
    for (int i = 0; i < 1000000; i++) {
        u8 st = inb(0x1F7);
        if (st & 0x01) return 0;
        if (!(st & 0x80) && (st & 0x08)) { drq = 1; break; }
    }
    if (!drq) return 0;
    for (int i = 0; i < 256; i++)
        outw(0x1F0, (u16)(buf[i * 2] | (buf[i * 2 + 1] << 8)));
    outb(0x1F7, 0xE7);                           /* FLUSH CACHE */
    return ata_wait_bsy() && !(inb(0x1F7) & 0x01);
#else
    (void)drive; (void)lba; (void)buf;
    return 0;
#endif
}
int drivers_datetime_str(char *dst, int max) {
    /* Pasek/monitor: czas lokalny wybranej strefy "YYYY-MM-DD HH:MM". */
    unsigned epoch;
    dst[0] = 0;
    if (!drivers_utc_epoch(&epoch)) return 0;
    char full[32];
    drivers_format_epoch(full, 32, epoch, 1);
    full[16] = 0;               /* bez sekund */
    scpy(dst, full, max);
    return 1;
}

/* --- menedzer urzadzen (1.1) --- */
int drivers_device_lines(char lines[][72], int max) {
    int i = 0;
    scpy(lines[i++], "Menedzer urzadzen", 72);
    scpy(lines[i++], "URZADZENIE KLASA  WER  STAN", 72);
    for (int k = 0; k < registry_count && i < max - 2; k++) {
        struct driver *d = &registry[k];
        char v[24]; ver_str(v, d->version);
        lines[i][0] = 0;
        scat(lines[i], d->name, 72);
        for (int n = slen(lines[i]); n < 11; n++) scat(lines[i], " ", 72);
        scat(lines[i], d->cls, 72);
        for (int n = slen(lines[i]); n < 18; n++) scat(lines[i], " ", 72);
        scat(lines[i], v, 72);
        for (int n = slen(lines[i]); n < 23; n++) scat(lines[i], " ", 72);
        scat(lines[i], !d->enabled ? "WYLACZONE" :
             d->active ? "aktywne" : "brak", 72);
        scat(lines[i], " - ", 72);
        scat(lines[i], d->detail, 72);
        i++;
    }
    scpy(lines[i++], "Wlacz/wylacz: sudo devmgr enable|disable <nazwa>", 72);
    scpy(lines[i++], "Krytyczne (cpu/timer/rtc/dysk) nie do wylaczenia", 72);
    return i;
}
int drivers_set_enabled(const char *name, int on) {
    for (int i = 0; i < registry_count; i++) {
        if (!streq(registry[i].name, name)) continue;
        if (!on && (streq(name, "cpu") || streq(name, "timer") ||
                    streq(name, "rtc") || streq(name, "ata") ||
                    streq(name, "disk") || streq(name, "pci") ||
                    streq(name, "virtio")))
            return 0;
        registry[i].enabled = on;
        probe_one(i);
        return 1;
    }
    return 0;
}

/* ==================================================================
   Warstwa ramkowa NIC (kernel ROBIN 3.7): prawdziwy TX/RX ramek
   Ethernet dla stacku TCP/IP (kernel/netstack.c).
   x86_64: Intel e1000 (PCI MMIO, pierscienie DMA, polling).
   ARM/ARM64: virtio-net mmio (legacy v1 i modern v2, kolejki
   RX/TX, polling). Bufory DMA w .bss kernela; adres fizyczny =
   wirtualny (mapowanie tozsamosciowe na obu architekturach).
   ================================================================== */
#define NIC_RX_N 16
#define NIC_TX_N 8
#define NIC_BUF 2048
static int nic_ready;
static unsigned long long nic_rx_pkts, nic_tx_pkts;

unsigned long long drivers_net_ms(void) {
#ifdef ARCH_X86_64
    /* TSC przyblizenie 2 GHz - wystarcza na timeouty stacku */
    return (rdtsc() - tsc_start) / 2000000ULL;
#else
    if (!timer_freq) return 0;
    u64 ticks = timer_now() - timer_start;
    u64 secs = 0;
    while (ticks >= timer_freq) { ticks -= timer_freq; secs++; }
    /* reszta: ticks < freq; ms = ticks*1000/freq bez 64-bit dzielenia
       przez duza liczbe: freq zwykle 62.5 MHz, ticks*1000 miesci sie */
    u64 ms = 0, rem = ticks;
    u64 step = timer_freq / 1000;
    if (step) while (rem >= step) { rem -= step; ms++; }
    return secs * 1000 + ms;
#endif
}
void drivers_net_stats(unsigned long long *rx, unsigned long long *tx) {
    *rx = nic_rx_pkts; *tx = nic_tx_pkts;
}

#ifdef ARCH_X86_64
/* --- e1000 --- */
struct e1000_rx_desc {
    u64 addr; u16 len; u16 csum; u8 status; u8 errors; u16 special;
} __attribute__((packed));
struct e1000_tx_desc {
    u64 addr; u16 len; u8 cso; u8 cmd; u8 status; u8 css; u16 special;
} __attribute__((packed));
static volatile u32 *e1000_mmio;
static struct e1000_rx_desc e1000_rx[NIC_RX_N] __attribute__((aligned(16)));
static struct e1000_tx_desc e1000_tx[NIC_TX_N] __attribute__((aligned(16)));
static u8 e1000_rx_buf[NIC_RX_N][NIC_BUF] __attribute__((aligned(16)));
static u8 e1000_tx_buf[NIC_TX_N][NIC_BUF] __attribute__((aligned(16)));
static int e1000_rx_cur, e1000_tx_cur;
#define E1000_REG(off) (e1000_mmio[(off) / 4])

static int e1000_init(void) {
    for (int i = 0; i < pci_count; i++) {
        struct pci_dev *p = &pci_devs[i];
        if (p->class_code != 0x02 || p->subclass != 0x00) continue;
        if (p->vendor != 0x8086 || (p->bar[0] & 1)) continue;
        /* wlacz dostep do pamieci + bus mastering (DMA) */
        u32 cmd = pci_read(p->bus, p->slot, p->func, 0x04);
        pci_write(p->bus, p->slot, p->func, 0x04, cmd | 0x6);
        e1000_mmio = (volatile u32 *)(unsigned long)(p->bar[0] & ~0xFu);
        E1000_REG(0xD8) = 0xFFFFFFFFu;          /* IMC: bez przerwan */
        E1000_REG(0x00) |= (1u << 26);          /* CTRL.RST */
        unsigned long long t0 = drivers_net_ms();
        while ((E1000_REG(0x00) & (1u << 26)) &&
               drivers_net_ms() - t0 < 100) { }
        E1000_REG(0xD8) = 0xFFFFFFFFu;
        E1000_REG(0x00) |= (1u << 6) | (1u << 5); /* SLU + ASDE */
        for (int m = 0; m < 128; m++) E1000_REG(0x5200 + 4 * m) = 0;
        /* MAC z rejestru kernela (macchanger tez dziala) */
        u32 ral = (u32)g_net.mac[0] | ((u32)g_net.mac[1] << 8) |
                  ((u32)g_net.mac[2] << 16) | ((u32)g_net.mac[3] << 24);
        u32 rah = (u32)g_net.mac[4] | ((u32)g_net.mac[5] << 8) |
                  (1u << 31);
        E1000_REG(0x5400) = ral; E1000_REG(0x5404) = rah;
        for (int d = 0; d < NIC_RX_N; d++) {
            e1000_rx[d].addr = (u64)(unsigned long)e1000_rx_buf[d];
            e1000_rx[d].status = 0;
        }
        for (int d = 0; d < NIC_TX_N; d++) {
            e1000_tx[d].addr = (u64)(unsigned long)e1000_tx_buf[d];
            e1000_tx[d].status = 1;
        }
        E1000_REG(0x2800) = (u32)(unsigned long)e1000_rx;   /* RDBAL */
        E1000_REG(0x2804) = 0;                              /* RDBAH */
        E1000_REG(0x2808) = NIC_RX_N * 16;                  /* RDLEN */
        E1000_REG(0x2810) = 0;                              /* RDH */
        E1000_REG(0x2818) = NIC_RX_N - 1;                   /* RDT */
        E1000_REG(0x3800) = (u32)(unsigned long)e1000_tx;   /* TDBAL */
        E1000_REG(0x3804) = 0;                              /* TDBAH */
        E1000_REG(0x3808) = NIC_TX_N * 16;                  /* TDLEN */
        E1000_REG(0x3810) = 0;                              /* TDH */
        E1000_REG(0x3818) = 0;                              /* TDT */
        e1000_rx_cur = 0; e1000_tx_cur = 0;
        /* RCTL: EN|BAM|UPE|MPE|SECRC, bufor 2048 */
        E1000_REG(0x0100) = (1u << 1) | (1u << 3) | (1u << 4) |
                            (1u << 15) | (1u << 26);
        /* TCTL: EN|PSP|CT=0x10|COLD=0x40 */
        E1000_REG(0x0400) = (1u << 1) | (1u << 3) | (0x10u << 4) |
                            (0x40u << 12);
        E1000_REG(0x0410) = 10 | (8u << 10) | (6u << 20);   /* TIPG */
        g_net.link = (E1000_REG(0x08) & 0x2) != 0;
        return 1;
    }
    return 0;
}
static int nic_hw_init(void) { return e1000_init(); }
static int nic_send_raw(const u8 *frame, int len) {
    if (len > NIC_BUF) return 0;
    int d = e1000_tx_cur;
    for (int i = 0; i < len; i++) e1000_tx_buf[d][i] = frame[i];
    e1000_tx[d].len = (u16)len;
    e1000_tx[d].cso = 0; e1000_tx[d].css = 0; e1000_tx[d].special = 0;
    e1000_tx[d].cmd = 0x0B;             /* EOP | IFCS | RS */
    e1000_tx[d].status = 0;
    __sync_synchronize();
    e1000_tx_cur = (d + 1) % NIC_TX_N;
    E1000_REG(0x3818) = (u32)e1000_tx_cur;      /* TDT */
    unsigned long long t0 = drivers_net_ms();
    while (!(e1000_tx[d].status & 1)) {
        if (drivers_net_ms() - t0 > 1000) return 0;
    }
    return 1;
}
static int nic_recv_raw(u8 *buf, int max) {
    int d = e1000_rx_cur;
    if (!(e1000_rx[d].status & 1)) return 0;    /* DD */
    int len = e1000_rx[d].len;
    if (len > max) len = max;
    for (int i = 0; i < len; i++) buf[i] = e1000_rx_buf[d][i];
    e1000_rx[d].status = 0;
    __sync_synchronize();
    E1000_REG(0x2818) = (u32)d;                 /* RDT: oddaj bufor */
    e1000_rx_cur = (d + 1) % NIC_RX_N;
    return len;
}
#else
/* --- virtio-net mmio (legacy v1 + modern v2) --- */
#define VQ_N 8
struct vring_desc { u64 addr; u32 len; u16 flags; u16 next; };
struct vring_avail { u16 flags; u16 idx; u16 ring[VQ_N]; u16 used_event; };
struct vring_used_elem { u32 id; u32 len; };
struct vring_used { u16 flags; u16 idx; struct vring_used_elem ring[VQ_N]; };
struct virtq {
    struct vring_desc desc[VQ_N];
    struct vring_avail avail;
    u8 pad[4096 - sizeof(struct vring_desc) * VQ_N -
           sizeof(struct vring_avail)];
    struct vring_used used;
} __attribute__((aligned(4096)));
static struct virtq vq_rx, vq_tx;
static u8 vnet_rx_buf[VQ_N][NIC_BUF] __attribute__((aligned(16)));
static u8 vnet_tx_buf[VQ_N][NIC_BUF] __attribute__((aligned(16)));
static u64 vnet_base;
static int vnet_modern;
static u16 vq_rx_used_seen, vq_tx_used_seen;
/* virtio_net_hdr: legacy 10 B, modern (VERSION_1) 12 B
   (z num_buffers) - QEMU oczekuje 12 przy transporcie v2. */
static int vnet_hdr(void) { return vnet_modern ? 12 : 10; }

static void vnet_w32(u32 off, u32 v) {
    *(volatile u32 *)(unsigned long)(vnet_base + off) = v;
}
static u32 vnet_r32(u32 off) {
    return *(volatile u32 *)(unsigned long)(vnet_base + off);
}
static void vq_setup(int q, struct virtq *vq) {
    for (int i = 0; i < VQ_N; i++) {
        vq->desc[i].addr = 0; vq->desc[i].len = 0;
        vq->desc[i].flags = 0; vq->desc[i].next = 0;
    }
    vq->avail.flags = 0; vq->avail.idx = 0;
    vq->used.flags = 0; vq->used.idx = 0;
    vnet_w32(0x30, (u32)q);                     /* QueueSel */
    u32 maxq = vnet_r32(0x34);                  /* QueueNumMax */
    (void)maxq;
    vnet_w32(0x38, VQ_N);                       /* QueueNum */
    if (!vnet_modern) {
        vnet_w32(0x3C, 4096);                   /* QueueAlign */
        vnet_w32(0x40, (u32)((unsigned long)vq >> 12)); /* QueuePFN */
    } else {
        vnet_w32(0x44, 0);                      /* QueueReady=0 */
        u64 d = (unsigned long)vq->desc;
        u64 a = (unsigned long)&vq->avail;
        u64 u = (unsigned long)&vq->used;
        vnet_w32(0x80, (u32)d); vnet_w32(0x84, (u32)(d >> 32));
        vnet_w32(0x90, (u32)a); vnet_w32(0x94, (u32)(a >> 32));
        vnet_w32(0xA0, (u32)u); vnet_w32(0xA4, (u32)(u >> 32));
        vnet_w32(0x44, 1);                      /* QueueReady=1 */
    }
}
static void vq_push(struct virtq *vq, int q, int desc_id) {
    vq->avail.ring[vq->avail.idx % VQ_N] = (u16)desc_id;
    __sync_synchronize();
    vq->avail.idx++;
    __sync_synchronize();
    vnet_w32(0x50, (u32)q);                     /* QueueNotify */
}
static int virtio_net_init(void) {
    for (int i = 0; i < 32; i++) {
        if (virtio_found[i] != 1) continue;
        vnet_base = VIRTIO_BASE + (u64)i * 0x200;
        u32 ver = vnet_r32(0x04);               /* Version */
        vnet_modern = (ver >= 2);
        vnet_w32(0x70, 0);                      /* Status: reset */
        vnet_w32(0x70, 1);                      /* ACKNOWLEDGE */
        vnet_w32(0x70, 1 | 2);                  /* + DRIVER */
        if (!vnet_modern) {
            (void)vnet_r32(0x10);               /* HostFeatures */
            vnet_w32(0x20, 0);                  /* GuestFeatures: brak */
            vnet_w32(0x28, 4096);               /* GuestPageSize */
        } else {
            vnet_w32(0x14, 0); (void)vnet_r32(0x10);
            vnet_w32(0x24, 0); vnet_w32(0x20, 0);
            vnet_w32(0x24, 1); vnet_w32(0x20, 1); /* VERSION_1 */
            vnet_w32(0x70, 1 | 2 | 8);          /* FEATURES_OK */
            if (!(vnet_r32(0x70) & 8)) return 0;
        }
        vq_setup(0, &vq_rx);
        vq_setup(1, &vq_tx);
        for (int d = 0; d < VQ_N; d++) {
            vq_rx.desc[d].addr = (u64)(unsigned long)vnet_rx_buf[d];
            vq_rx.desc[d].len = NIC_BUF;
            vq_rx.desc[d].flags = 2;            /* WRITE */
            vq_push(&vq_rx, 0, d);
        }
        vq_rx_used_seen = 0; vq_tx_used_seen = 0;
        vnet_w32(0x70, 1 | 2 | (vnet_modern ? 8 : 0) | 4); /* DRIVER_OK */
        g_net.link = 1;
        return 1;
    }
    return 0;
}
static int nic_hw_init(void) { return virtio_net_init(); }
static int nic_send_raw(const u8 *frame, int len) {
    int hdr = vnet_hdr();
    if (len + hdr > NIC_BUF) return 0;
    static int tx_desc;
    int d = tx_desc; tx_desc = (tx_desc + 1) % VQ_N;
    for (int i = 0; i < hdr; i++) vnet_tx_buf[d][i] = 0;
    for (int i = 0; i < len; i++) vnet_tx_buf[d][hdr + i] = frame[i];
    vq_tx.desc[d].addr = (u64)(unsigned long)vnet_tx_buf[d];
    vq_tx.desc[d].len = (u32)(hdr + len);
    vq_tx.desc[d].flags = 0;
    __sync_synchronize();
    vq_push(&vq_tx, 1, d);
    unsigned long long t0 = drivers_net_ms();
    while (vq_tx.used.idx == vq_tx_used_seen) {
        if (drivers_net_ms() - t0 > 1000) return 0;
    }
    vq_tx_used_seen = vq_tx.used.idx;
    return 1;
}
static int nic_recv_raw(u8 *buf, int max) {
    if (vq_rx.used.idx == vq_rx_used_seen) return 0;
    struct vring_used_elem *e =
        &vq_rx.used.ring[vq_rx_used_seen % VQ_N];
    int d = (int)e->id;
    int hdr = vnet_hdr();
    int len = (int)e->len - hdr;
    if (len < 0) len = 0;
    if (len > max) len = max;
    for (int i = 0; i < len; i++) buf[i] = vnet_rx_buf[d][hdr + i];
    vq_rx_used_seen++;
    __sync_synchronize();
    vq_push(&vq_rx, 0, d);                      /* oddaj bufor */
    return len;
}
#endif

/* API warstwy ramkowej dla stacku TCP/IP. */
int drivers_net_hw_init(void) {
    if (nic_ready) return 1;
    if (!g_net.present) return 0;
    nic_ready = nic_hw_init();
    return nic_ready;
}
void drivers_net_debug(char *out, int max) {
    out[0] = 0;
#if defined(__x86_64__)
    scpy(out, "e1000 mmio", max);
#else
    char nb[24];
    scat(out, "virtio-net mmio v", max);
    num_str(nb, vnet_modern ? 2 : 1, 10, 0); scat(out, nb, max);
    scat(out, " status=", max);
    num_str(nb, vnet_base ? vnet_r32(0x70) : 0, 10, 0); scat(out, nb, max);
    scat(out, " qmax=", max);
    if (vnet_base) { vnet_w32(0x30, 1); num_str(nb, vnet_r32(0x34), 10, 0); }
    else num_str(nb, 0, 10, 0);
    scat(out, nb, max);
    scat(out, " tx avail/used=", max);
    num_str(nb, vq_tx.avail.idx, 10, 0); scat(out, nb, max);
    scat(out, "/", max);
    num_str(nb, vq_tx.used.idx, 10, 0); scat(out, nb, max);
    scat(out, " rx avail/used=", max);
    num_str(nb, vq_rx.avail.idx, 10, 0); scat(out, nb, max);
    scat(out, "/", max);
    num_str(nb, vq_rx.used.idx, 10, 0); scat(out, nb, max);
#endif
}
int drivers_net_send(const unsigned char *frame, int len) {
    if (!drivers_net_hw_init()) return 0;
    if (!nic_send_raw(frame, len)) return 0;
    nic_tx_pkts++;
    return 1;
}
int drivers_net_recv(unsigned char *buf, int max) {
    if (!drivers_net_hw_init()) return 0;
    int n = nic_recv_raw(buf, max);
    if (n > 0) nic_rx_pkts++;
    return n;
}
