/* ArmaniOS - rejestr platform (ROBIN 7.8).
   Wsparcie dla innych platform niz amd64: kernel ROBIN dziala
   na x86_64, ARM (32-bit) i ARM64, a instalowalne wydanie
   Linux (Debian 13, LXDE, aptitude, VLC, GIMP, Calamares,
   agenci) buduje sie skryptem linux/build-iso.sh dla amd64,
   arm64, armhf i riscv64. Brave z oficjalnego repo jest na
   amd64 i arm64; na armhf/riscv64 przegladarka to Chromium
   z Debiana. Uczciwie: obrazy armhf/riscv64 bootuja tylko na
   sprzecie z UEFI/U-Boot zgodnym z Debianem (np. Raspberry Pi
   wymaga firmware producenta), a kernel ROBIN nie ma jeszcze
   portu riscv64. */
#include "platform.h"
#include "arch.h"

struct platform {
    const char *arch;       /* nazwa Debian/getit */
    const char *aliases;
    const char *robin;      /* kernel ROBIN */
    const char *linux;      /* instalowalne wydanie Linux */
    const char *browser;
    const char *boot;
};

static const struct platform platforms[] = {
    { "amd64", "x86_64 x64",
      "pelny: GUI framebuffer, ring 3/ELF, HOOD BIOS+UEFI, instalator",
      "ISO live + Calamares (laptop/VM), LXDE+XFCE, aptitude",
      "Brave (oficjalne repo, wtyczki Chromium)",
      "BIOS El Torito + UEFI, Secure Boot trzeba wylaczyc" },
    { "arm64", "aarch64 armv8",
      "pulpit tekstowy QEMU virt, fallback kernela dla ring 3",
      "ISO live UEFI + Calamares, LXDE+XFCE, aptitude",
      "Brave (oficjalne repo arm64, wtyczki Chromium)",
      "UEFI (laptopy ARM, VM, SBC z UEFI/U-Boot)" },
    { "armhf", "arm armv7 armv7l",
      "ARM 32-bit: pulpit tekstowy QEMU virt Cortex-A15",
      "obraz live + Calamares, LXDE, aptitude (lekkie SBC)",
      "Chromium z Debiana (Brave nie wydaje armhf)",
      "UEFI/U-Boot; Raspberry Pi wymaga firmware producenta" },
    { "riscv64", "riscv rv64",
      "brak portu kernela ROBIN (plan)",
      "obraz live eksperymentalny + Calamares, LXDE, aptitude",
      "Chromium z Debiana (Brave nie wydaje riscv64)",
      "UEFI/U-Boot zgodne z Debianem riscv64" },
    { "i386", "x86 i686",
      "tylko HOOD BIOS stage1/stage2, kernel wymaga x86_64",
      "brak: Debian 13 nie wydaje juz instalatora i386",
      "brak wspolczesnej przegladarki",
      "legacy BIOS, sprzet 30-letni przez HOOD" },
};
#define NPLATFORMS (sizeof(platforms) / sizeof(platforms[0]))

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) return 0;
    }
    return 1;
}
static int word_in(const char *words, const char *w) {
    while (*words) {
        const char *p = w;
        while (*words && *words != ' ' && *p && *words == *p) {
            words++; p++;
        }
        if (!*p && (!*words || *words == ' ')) return 1;
        while (*words && *words != ' ') words++;
        while (*words == ' ') words++;
    }
    return 0;
}

static const struct platform *find_platform(const char *name) {
    unsigned i;
    for (i = 0; i < NPLATFORMS; i++) {
        if (streq(name, platforms[i].arch) ||
            word_in(platforms[i].aliases, name))
            return &platforms[i];
    }
    return 0;
}

static void show_platform(const struct platform *p) {
    kputs("platforma "); kputs(p->arch);
    kputs(" (aliasy: "); kputs(p->aliases); kputs(")\n");
    kputs("  kernel ROBIN: "); kputs(p->robin); kputs("\n");
    kputs("  wydanie Linux: "); kputs(p->linux); kputs("\n");
    kputs("  przegladarka: "); kputs(p->browser); kputs("\n");
    kputs("  boot: "); kputs(p->boot); kputs("\n");
}

int platform_handle(const char *line) {
    const char *arg = 0;
    if (streq(line, "platform") || streq(line, "platforms") ||
        streq(line, "platform list") || streq(line, "platforms list")) {
        unsigned i;
        kputs("Platformy ArmaniOS (kernel ROBIN + wydanie Linux):\n");
        for (i = 0; i < NPLATFORMS; i++) show_platform(&platforms[i]);
        kputs("Budowa ISO: linux/build-iso.sh <amd64|arm64|armhf|riscv64>\n");
        return 1;
    }
    if (starts(line, "platform show ")) arg = line + 14;
    else if (starts(line, "platforms show ")) arg = line + 15;
    else if (starts(line, "platform ")) arg = line + 9;
    else if (starts(line, "platforms ")) arg = line + 10;
    else return 0;

    if (streq(arg, "current") || streq(arg, "biezaca")) {
        const struct platform *p = find_platform(arch_name());
        kputs("biezaca architektura kernela ROBIN: ");
        kputs(arch_name()); kputs("\n");
        if (p) show_platform(p);
        return 1;
    }
    if (streq(arg, "test")) {
        unsigned i;
        int ok = find_platform("x86_64") && find_platform("aarch64") &&
                 find_platform("arm") && find_platform("riscv64") &&
                 !find_platform("sparc");
        for (i = 0; i < NPLATFORMS; i++)
            if (!platforms[i].robin[0] || !platforms[i].linux[0]) ok = 0;
        kputs(ok ? "platform test: PASS (amd64/arm64/armhf/riscv64/i386, "
                   "aliasy x86_64/aarch64/arm OK)\n"
                 : "platform test: FAIL\n");
        return 1;
    }
    {
        const struct platform *p = find_platform(arg);
        if (!p) {
            kputs("platform: nieznana platforma; dostepne: "
                  "amd64 arm64 armhf riscv64 i386\n");
            return 1;
        }
        show_platform(p);
        return 1;
    }
}
