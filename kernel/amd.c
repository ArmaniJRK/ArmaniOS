/* Wsparcie systemu AMD64 (kernel ROBIN 5.3).
   Wykrywanie procesora AMD przez CPUID (vendor, rodzina/model,
   marka, long mode, NX, SVM/AMD-V i funkcje SVM, topologia,
   cache), skan PCI w poszukiwaniu GPU AMD/ATI (vendor 1002)
   i chipsetu/CPU AMD (vendor 1022), programy amd-info,
   amd-gpu i alias amd64. Biblioteki: libamd, libamd-cpu,
   libamdgpu, libhip (rejestr libs, API w amd.h).
   Uczciwie: to wykrywanie i raport - kernel nie ma sterownika
   akceleracji amdgpu, ROCm/HIP ani ladowania mikrokodu AMD;
   grafika dziala przez framebuffer/VGA jak dotad. Na ARM/ARM64
   AMD64 nie wystepuje i programy mowia to wprost. */
#include "amd.h"
#include "drivers.h"
#include "arch.h"

typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

static int streq(const char *a, const char *b) {
    int i = 0; while (a[i] && a[i] == b[i]) i++; return a[i] == b[i];
}
static int starts(const char *s, const char *p) {
    int i = 0; while (p[i]) { if (s[i] != p[i]) return 0; i++; }
    return 1;
}
#ifdef ARCH_X86_64
static void putnum(int v) {
    char b[16]; int n = 0, neg = v < 0;
    unsigned u = neg ? (unsigned)(-v) : (unsigned)v;
    if (!u) b[n++] = '0';
    char t[16]; int m = 0;
    while (u) { t[m++] = (char)('0' + u % 10); u /= 10; }
    if (neg) b[n++] = '-';
    while (m) b[n++] = t[--m];
    b[n] = 0; kputs(b);
}
static void puthex(u32 v, int digits) {
    const char *h = "0123456789abcdef";
    kputs("0x");
    for (int i = digits - 1; i >= 0; i--) {
        char c[2] = { h[(v >> (4 * i)) & 15], 0 }; kputs(c);
    }
}

static void cpuid(u32 leaf, u32 sub, u32 *a, u32 *b, u32 *c, u32 *d) {
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
                     : "a"(leaf), "c"(sub));
}
static void cpu_vendor(char out[16]) {
    u32 a, b, c, d; cpuid(0, 0, &a, &b, &c, &d);
    u32 r[3] = { b, d, c };
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 4; j++) out[i * 4 + j] = (char)(r[i] >> (8 * j));
    out[12] = 0;
}
static void cpu_brand(char out[64]) {
    u32 a, b, c, d; out[0] = 0;
    cpuid(0x80000000, 0, &a, &b, &c, &d);
    if (a < 0x80000004) return;
    for (int leaf = 0; leaf < 3; leaf++) {
        cpuid(0x80000002 + (u32)leaf, 0, &a, &b, &c, &d);
        u32 r[4] = { a, b, c, d };
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 4; j++)
                out[leaf * 16 + i * 4 + j] = (char)(r[i] >> (8 * j));
    }
    out[48] = 0;
    int s = 0; while (out[s] == ' ') s++;
    if (s) { int i = 0; while (out[s + i]) { out[i] = out[s + i]; i++; } out[i] = 0; }
}
int amd_is_amd(void) {
    char v[16]; cpu_vendor(v); return streq(v, "AuthenticAMD");
}
int amd_svm_available(void) {
    u32 a, b, c, d;
    cpuid(0x80000000, 0, &a, &b, &c, &d);
    if (a < 0x80000001) return 0;
    cpuid(0x80000001, 0, &a, &b, &c, &d);
    return (int)((c >> 2) & 1);
}

/* --- PCI (mechanizm #1) --- */
static inline void outl(u16 port, u32 v) {
    __asm__ volatile("outl %0, %1" :: "a"(v), "Nd"(port));
}
static inline u32 inl(u16 port) {
    u32 v; __asm__ volatile("inl %1, %0" : "=a"(v) : "Nd"(port)); return v;
}
static u32 pci_read(int bus, int slot, int func, int off) {
    outl(0xCF8, 0x80000000u | ((u32)bus << 16) | ((u32)slot << 11) |
                ((u32)func << 8) | (u32)(off & 0xFC));
    return inl(0xCFC);
}
struct amd_pci { int bus, slot, func; u16 vendor, device; u8 cls, sub; };
static int amd_pci_scan(struct amd_pci *out, int max) {
    int n = 0;
    for (int bus = 0; bus < 8; bus++)
        for (int slot = 0; slot < 32; slot++)
            for (int func = 0; func < 8; func++) {
                u32 id = pci_read(bus, slot, func, 0);
                u16 vendor = (u16)id;
                if (vendor != 0x1002 && vendor != 0x1022) continue;
                if (n < max) {
                    u32 cl = pci_read(bus, slot, func, 8);
                    out[n].bus = bus; out[n].slot = slot; out[n].func = func;
                    out[n].vendor = vendor; out[n].device = (u16)(id >> 16);
                    out[n].cls = (u8)(cl >> 24); out[n].sub = (u8)(cl >> 16);
                }
                n++;
            }
    return n;
}
int amd_gpu_count(void) {
    struct amd_pci devs[32]; int n = amd_pci_scan(devs, 32), g = 0;
    if (n > 32) n = 32;
    for (int i = 0; i < n; i++)
        if (devs[i].vendor == 0x1002 && devs[i].cls == 0x03) g++;
    return g;
}
int amd_chipset_count(void) {
    struct amd_pci devs[32]; int n = amd_pci_scan(devs, 32), g = 0;
    if (n > 32) n = 32;
    for (int i = 0; i < n; i++)
        if (devs[i].vendor == 0x1022) g++;
    return g;
}

static void feat(const char *name, int on) {
    kputs(on ? "  [x] " : "  [ ] "); kputs(name); kputs("\n");
}
static void amd_cpu_report(void) {
    char vendor[16], brand[64];
    cpu_vendor(vendor); cpu_brand(brand);
    u32 a, b, c, d;
    kputs("AMD64 / procesor:\n");
    kputs("  vendor CPUID: "); kputs(vendor);
    kputs(amd_is_amd() ? " (AMD)\n" : " (nie AMD)\n");
    if (brand[0]) { kputs("  marka: "); kputs(brand); kputs("\n"); }
    cpuid(1, 0, &a, &b, &c, &d);
    int family = (int)((a >> 8) & 0xF) + (int)((a >> 20) & 0xFF);
    int model = (int)((a >> 4) & 0xF) + (int)(((a >> 16) & 0xF) << 4);
    kputs("  rodzina "); putnum(family);
    kputs(" model "); putnum(model);
    kputs(" stepping "); putnum((int)(a & 0xF));
    kputs(", watki logiczne "); putnum(((b >> 16) & 0xFF) ? (int)((b >> 16) & 0xFF) : 1);
    kputs("\n");
    u32 maxext; cpuid(0x80000000, 0, &maxext, &b, &c, &d);
    u32 ec = 0, ed = 0;
    if (maxext >= 0x80000001) cpuid(0x80000001, 0, &a, &b, &ec, &ed);
    feat("AMD64 long mode (LM)", (int)((ed >> 29) & 1));
    feat("NX (no-execute)", (int)((ed >> 20) & 1));
    feat("SVM / AMD-V (wirtualizacja)", (int)((ec >> 2) & 1));
    feat("3DNow!", (int)((ed >> 31) & 1));
    cpuid(1, 0, &a, &b, &c, &d);
    feat("SSE3/SSSE3/SSE4.1/SSE4.2",
         (int)((c & 1) && ((c >> 9) & 1) && ((c >> 19) & 1) && ((c >> 20) & 1)));
    feat("AVX", (int)((c >> 28) & 1));
    feat("AES-NI", (int)((c >> 25) & 1));
    feat("x2APIC", (int)((c >> 21) & 1));
    if (maxext >= 0x80000008) {
        cpuid(0x80000008, 0, &a, &b, &c, &d);
        kputs("  rdzenie fizyczne (CPUID 80000008): ");
        putnum((int)(c & 0xFF) + 1); kputs("\n");
    }
    if (maxext >= 0x80000005) {
        cpuid(0x80000005, 0, &a, &b, &c, &d);
        kputs("  cache L1d "); putnum((int)(c >> 24));
        kputs(" KiB, L1i "); putnum((int)(d >> 24)); kputs(" KiB\n");
    }
    if (maxext >= 0x80000006) {
        cpuid(0x80000006, 0, &a, &b, &c, &d);
        kputs("  cache L2 "); putnum((int)(c >> 16)); kputs(" KiB\n");
    }
    if ((ec >> 2) & 1) {
        if (maxext >= 0x8000000A) {
            cpuid(0x8000000A, 0, &a, &b, &c, &d);
            kputs("  SVM: rewizja "); putnum((int)(a & 0xFF));
            kputs(", ASID "); putnum((int)b);
            kputs(", nested paging "); kputs((d & 1) ? "tak" : "nie");
            kputs(", LBR virtualization "); kputs(((d >> 1) & 1) ? "tak" : "nie");
            kputs("\n");
        }
        kputs("  SVM wykryte; kernel nie uruchamia gosci SVM "
              "(hypervisor to osobny etap).\n");
    }
}
static const char *pci_kind(struct amd_pci *p) {
    if (p->vendor == 0x1002 && p->cls == 0x03) return "AMD/ATI GPU";
    if (p->vendor == 0x1002 && p->cls == 0x04) return "AMD/ATI audio HDMI/DP";
    if (p->vendor == 0x1022 && p->cls == 0x06) return "AMD chipset/host bridge";
    if (p->vendor == 0x1022 && p->cls == 0x0C) return "AMD USB/kontroler";
    if (p->vendor == 0x1022 && p->cls == 0x01) return "AMD SATA/NVMe kontroler";
    if (p->vendor == 0x1022) return "AMD urzadzenie PCI";
    return "AMD/ATI urzadzenie PCI";
}
static void amd_pci_report(int gpu_only) {
    struct amd_pci devs[32];
    int total = amd_pci_scan(devs, 32);
    int n = total > 32 ? 32 : total, shown = 0;
    kputs(gpu_only ? "AMD GPU (PCI vendor 1002, klasa display):\n"
                   : "AMD GPU i chipset (PCI vendor 1002/1022):\n");
    for (int i = 0; i < n; i++) {
        if (gpu_only && !(devs[i].vendor == 0x1002 && devs[i].cls == 0x03))
            continue;
        kputs("  "); puthex((u32)devs[i].bus, 2); kputs(":");
        puthex((u32)devs[i].slot, 2); kputs("."); putnum(devs[i].func);
        kputs(" "); kputs(pci_kind(&devs[i]));
        kputs(" ["); puthex(devs[i].vendor, 4); kputs(":");
        puthex(devs[i].device, 4); kputs("]\n");
        shown++;
    }
    if (!shown)
        kputs(gpu_only ? "  brak GPU AMD na PCI (QEMU: VGA std/virtio)\n"
                       : "  brak urzadzen AMD na PCI\n");
    kputs("  sterownik: wykrywanie (amdgpu akceleracja/ROCm: brak, "
          "grafika przez framebuffer/VGA)\n");
}
#else
int amd_is_amd(void) { return 0; }
int amd_svm_available(void) { return 0; }
int amd_gpu_count(void) { return 0; }
int amd_chipset_count(void) { return 0; }
static void amd_cpu_report(void) {
    kputs("AMD64: architektura "); kputs(arch_name());
    kputs(" - procesor AMD64 tu nie wystepuje.\n");
}
static void amd_pci_report(int gpu_only) {
    (void)gpu_only;
    kputs("AMD GPU/chipset: brak PCI AMD na tej architekturze.\n");
}
#endif

int amd_handle(const char *line) {
    if (streq(line, "amd-info") || streq(line, "amd64")) {
        amd_cpu_report(); amd_pci_report(0); return 1;
    }
    if (starts(line, "amd-info ") || starts(line, "amd64 ")) {
        const char *arg = line + (line[3] == '-' ? 9 : 6);
        if (streq(arg, "cpu")) amd_cpu_report();
        else if (streq(arg, "svm")) {
            kputs("SVM / AMD-V: ");
            kputs(amd_svm_available() ? "dostepne wg CPUID\n"
                                      : "niedostepne wg CPUID\n");
        } else if (streq(arg, "gpu")) amd_pci_report(1);
        else if (streq(arg, "chipset")) amd_pci_report(0);
        else if (streq(arg, "all")) { amd_cpu_report(); amd_pci_report(0); }
        else kputs("uzycie: amd-info [cpu|svm|gpu|chipset|all]\n");
        return 1;
    }
    if (streq(line, "amd-gpu")) { amd_pci_report(1); return 1; }
    if (starts(line, "amd-gpu ")) {
        const char *arg = line + 8;
        if (streq(arg, "list") || streq(arg, "status")) amd_pci_report(1);
        else kputs("uzycie: amd-gpu [list|status]\n");
        return 1;
    }
    return 0;
}
