/* Userspace x86_64 (ROBIN 6.7): mapa pamieci, alokator stron,
   IDT wyjatkow, GDT/TSS, ring 3, syscall int 0x80, loader ELF64.
   Szczegoly i ograniczenia: kernel/usermode.h. */
#include "arch.h"
#include "bootinfo.h"
#include "fs.h"
#include "security.h"
#include "usermode.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

static int starts(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) return 0;
    }
    return 1;
}

#ifdef ARCH_X86_64
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void put_u64(u64 v) {
    char buf[24];
    int n = 0;
    if (!v) { kputs("0"); return; }
    while (v) { buf[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) {
        char c[2] = { buf[--n], 0 };
        kputs(c);
    }
}
static void put_hex64(u64 v) {
    const char *digits = "0123456789abcdef";
    char buf[19] = "0x0000000000000000";
    for (int i = 17; i >= 2; i--) { buf[i] = digits[v & 0xf]; v >>= 4; }
    kputs(buf);
}
static void mem_zero(void *dst, u64 n) {
    u8 *d = (u8 *)dst;
    for (u64 i = 0; i < n; i++) d[i] = 0;
}

#endif

#ifndef ARCH_X86_64
/* ARM/ARM64: brak ring 3/ELF x86_64, raport uczciwie. */
void usermode_init(void) {
    kputs("usermode: brak ring 3/ELF na tej architekturze "
          "(tylko x86_64), konsola serial\n");
}
int usermode_handle(const char *line) {
    if (!starts(line, "usermode") && !starts(line, "elf")) return 0;
    kputs("usermode: ring 3, IDT, alokator stron i loader ELF64 "
          "sa tylko na x86_64; ta architektura: ");
    kputs(arch_name());
    kputs("\n");
    return 1;
}
void usermode_mem_stats(u64 *total_kib, u64 *free_kib) {
    if (total_kib) *total_kib = 0;
    if (free_kib) *free_kib = 0;
}
int usermode_memory_regions(void) { return 0; }
int usermode_ring3_ready(void) { return 0; }
int usermode_wx_verify(void) { return 0; }
void usermode_syscall_stats(u64 *allowed, u64 *denied) {
    if (allowed) *allowed = 0;
    if (denied) *denied = 0;
}
int usermode_run_elf_io(const unsigned char *elf, int elf_len,
                        const char *name,
                        const char *input, int input_len,
                        char *output, int output_cap,
                        int *output_len) {
    (void)elf; (void)elf_len; (void)name; (void)input;
    (void)input_len; (void)output; (void)output_cap;
    if (output_len) *output_len = 0;
    return -2;
}
#else

/* ---------- mapa pamieci fizycznej ---------- */
#define MAX_REGIONS BOOTINFO_MAX_MEM_REGIONS
static struct boot_mem_region regions[MAX_REGIONS];
static int region_count;
static const char *map_source = "brak";
static u64 usable_total;       /* bajty RAM typu usable (<4 GiB) */

extern char _load_start, _bss_end;

static void add_region(u64 base, u64 length, u32 type, u32 attrs) {
    if (!length || region_count >= MAX_REGIONS) return;
    regions[region_count].base = base;
    regions[region_count].length = length;
    regions[region_count].type = type;
    regions[region_count].attrs = attrs;
    region_count++;
}

static u32 rd32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) |
           ((u32)p[3] << 24);
}
static u64 rd64(const u8 *p) {
    return (u64)rd32(p) | ((u64)rd32(p + 4) << 32);
}

static void parse_memory_map(void) {
    region_count = 0;
    usable_total = 0;
    if (g_boot_info && g_boot_info->magic == BOOTINFO_MAGIC &&
        g_boot_info->version >= 2 && g_boot_info->mem_region_count) {
        int n = (int)g_boot_info->mem_region_count;
        if (n > MAX_REGIONS) n = MAX_REGIONS;
        for (int i = 0; i < n; i++)
            add_region(g_boot_info->mem_regions[i].base,
                       g_boot_info->mem_regions[i].length,
                       g_boot_info->mem_regions[i].type,
                       g_boot_info->mem_regions[i].attrs);
        map_source = g_boot_info->boot_type == BOOT_TYPE_UEFI
                         ? "UEFI GetMemoryMap (HOOD, bootinfo v2)"
                         : "BIOS E820 (HOOD, bootinfo v2)";
    } else if (g_boot_info && !(g_boot_info->magic == BOOTINFO_MAGIC)) {
        /* QEMU -kernel: EBX wskazuje strukture Multiboot1. */
        const u8 *mb = (const u8 *)g_boot_info;
        u32 flags = rd32(mb);
        if (flags & (1u << 6)) {
            u32 mmap_len = rd32(mb + 44);
            u32 mmap_addr = rd32(mb + 48);
            if (mmap_addr >= 0x1000 && mmap_addr < 0x40000000u &&
                mmap_len > 0 && mmap_len < 65536) {
                const u8 *p = (const u8 *)(u64)mmap_addr;
                const u8 *end = p + mmap_len;
                while (p + 24 <= end) {
                    u32 size = rd32(p);
                    if (size < 20) break;
                    add_region(rd64(p + 4), rd64(p + 12),
                               rd32(p + 20), 0);
                    p += size + 4;
                }
                if (region_count) map_source = "Multiboot mmap (QEMU -kernel)";
            }
        }
        if (!region_count && (flags & 1u)) {
            u32 upper_kib = rd32(mb + 8);
            if (upper_kib > 1024) {
                add_region(0x100000, (u64)(upper_kib - 1024) * 1024,
                           BOOT_MEM_USABLE, 0);
                map_source = "Multiboot mem_upper (QEMU -kernel)";
            }
        }
    }
    if (!region_count) {
        /* Brak mapy z firmware: konserwatywne zalozenie QEMU,
           raportowane wprost, nie udaje danych z firmware. */
        add_region(0x100000, 127ull * 1024 * 1024, BOOT_MEM_USABLE, 0);
        map_source = "brak mapy firmware: zalozenie 128 MiB RAM";
    }
    for (int i = 0; i < region_count; i++) {
        if (regions[i].type != BOOT_MEM_USABLE) continue;
        u64 base = regions[i].base, len = regions[i].length;
        if (base >= 0x100000000ull) continue;
        if (base + len > 0x100000000ull) len = 0x100000000ull - base;
        usable_total += len;
    }
}

/* ---------- bitmapowy alokator stron 4 KiB (<4 GiB) ---------- */
#define PAGE_SIZE 4096ull
#define MAX_PAGES (0x100000000ull / PAGE_SIZE)   /* 1M stron */
static u8 page_bitmap[MAX_PAGES / 8];            /* 128 KiB BSS */
static u64 pages_free_count;
static int allocator_ready;

static int page_used(u64 idx) {
    return (page_bitmap[idx / 8] >> (idx % 8)) & 1;
}
static void page_set(u64 idx, int used) {
    if (used) page_bitmap[idx / 8] |= (u8)(1u << (idx % 8));
    else page_bitmap[idx / 8] &= (u8)~(1u << (idx % 8));
}
static void reserve_range(u64 base, u64 length) {
    if (!length) return;
    u64 first = base / PAGE_SIZE;
    u64 last = (base + length - 1) / PAGE_SIZE;
    if (last >= MAX_PAGES) last = MAX_PAGES - 1;
    for (u64 i = first; i <= last; i++) {
        if (!page_used(i)) pages_free_count--;
        page_set(i, 1);
    }
}

static void allocator_init(void) {
    for (u64 i = 0; i < sizeof(page_bitmap); i++) page_bitmap[i] = 0xff;
    pages_free_count = 0;
    for (int r = 0; r < region_count; r++) {
        if (regions[r].type != BOOT_MEM_USABLE) continue;
        u64 base = regions[r].base, len = regions[r].length;
        if (base >= 0x100000000ull) continue;
        if (base + len > 0x100000000ull) len = 0x100000000ull - base;
        u64 first = (base + PAGE_SIZE - 1) / PAGE_SIZE;
        u64 last = (base + len) / PAGE_SIZE;   /* wylacznie */
        for (u64 i = first; i < last && i < MAX_PAGES; i++) {
            if (page_used(i)) { page_set(i, 0); pages_free_count++; }
        }
    }
    reserve_range(0, 0x100000);                    /* pierwszy MiB */
    reserve_range((u64)&_load_start,
                  (u64)(&_bss_end - &_load_start)); /* kernel + BSS */
    if (g_boot_info && g_boot_info->magic == BOOTINFO_MAGIC)
        reserve_range((u64)g_boot_info, sizeof(struct boot_info));
    allocator_ready = 1;
}

/* Alokacja ciaglych stron ponizej 1 GiB (kernel adresuje je
   identycznie przez wlasne tablice stron), zerowane. 0 = brak. */
static u64 alloc_pages(u64 count) {
    if (!allocator_ready || !count) return 0;
    u64 limit = 0x40000000ull / PAGE_SIZE;
    u64 run = 0, start = 0;
    for (u64 i = 0; i < limit; i++) {
        if (page_used(i)) { run = 0; continue; }
        if (!run) start = i;
        if (++run == count) {
            for (u64 j = start; j < start + count; j++) page_set(j, 1);
            pages_free_count -= count;
            mem_zero((void *)(start * PAGE_SIZE), count * PAGE_SIZE);
            return start * PAGE_SIZE;
        }
    }
    return 0;
}
static void free_pages(u64 addr, u64 count) {
    u64 first = addr / PAGE_SIZE;
    for (u64 i = first; i < first + count && i < MAX_PAGES; i++) {
        if (page_used(i)) { page_set(i, 0); pages_free_count++; }
    }
}

/* ---------- tablice stron kernela (identity 4 GiB, supervisor) --- */
#define PTE_P  0x1ull
#define PTE_RW 0x2ull
#define PTE_US 0x4ull
#define PTE_PS 0x80ull
#define PTE_NX (1ull << 63)
static u64 *kernel_pml4, *kernel_pdpt, *kernel_pd[4];
static u64 kernel_cr3;
static int smap_enabled, smep_enabled;

static void write_cr3(u64 v) {
    __asm__ volatile("mov %0, %%cr3" :: "r"(v) : "memory");
}

static int nx_supported;
static u64 *kernel_pt[8];   /* PT dla pierwszych 16 MiB (obraz kernela) */
static int kernel_pt_count;

static int page_tables_init(void) {
    /* NX, jesli CPU zglasza (CPUID 80000001h EDX.20). */
    u32 eax, ebx, ecx, edx;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx),
                     "=d"(edx) : "a"(0x80000000u));
    nx_supported = 0;
    if (eax >= 0x80000001u) {
        __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx),
                         "=d"(edx) : "a"(0x80000001u));
        nx_supported = (edx >> 20) & 1;
    }
    u64 nx = nx_supported ? PTE_NX : 0;
    kernel_pml4 = (u64 *)alloc_pages(1);
    kernel_pdpt = (u64 *)alloc_pages(1);
    if (!kernel_pml4 || !kernel_pdpt) return 0;
    for (int i = 0; i < 4; i++) {
        kernel_pd[i] = (u64 *)alloc_pages(1);
        if (!kernel_pd[i]) return 0;
        for (int j = 0; j < 512; j++)
            kernel_pd[i][j] = ((u64)i * 512 + (u64)j) * 0x200000ull |
                              PTE_P | PTE_RW | PTE_PS | nx;
        kernel_pdpt[i] = (u64)kernel_pd[i] | PTE_P | PTE_RW;
    }
    /* Jednolite W^X (7.1): zakres obrazu kernela mapowany
       stronami 4 KiB - .text RO+X, .rodata RO+NX, .data/.bss/
       stos RW+NX; reszta identycznie RW+NX (MMIO). Zadna strona
       nie jest jednoczesnie zapisywalna i wykonywalna, a strony
       kernela sa supervisor (bez PTE_US) takze w PML4 procesu. */
    extern char _text_start, _rodata_start, _rodata_end, _bss_end;
    u64 img_end = ((u64)&_bss_end + 0x1fffffull) & ~0x1fffffull;
    kernel_pt_count = (int)(img_end / 0x200000ull);
    if (kernel_pt_count > 8) kernel_pt_count = 8;
    for (int t = 0; t < kernel_pt_count; t++) {
        kernel_pt[t] = (u64 *)alloc_pages(1);
        if (!kernel_pt[t]) return 0;
        for (int i = 0; i < 512; i++) {
            u64 addr = ((u64)t << 21) + ((u64)i << 12);
            u64 flags;
            if (addr >= (u64)&_text_start && addr < (u64)&_rodata_start)
                flags = PTE_P;                 /* kod: RO+X */
            else if (addr >= (u64)&_rodata_start &&
                     addr < (u64)&_rodata_end)
                flags = PTE_P | nx;            /* rodata: RO+NX */
            else
                flags = PTE_P | PTE_RW | nx;   /* dane/stos/MMIO */
            kernel_pt[t][i] = addr | flags;
        }
        kernel_pd[0][t] = (u64)kernel_pt[t] | PTE_P | PTE_RW;
    }
    kernel_pml4[0] = (u64)kernel_pdpt | PTE_P | PTE_RW;
    kernel_cr3 = (u64)kernel_pml4;
    write_cr3(kernel_cr3);
    return 1;
}

/* Weryfikacja W^X: zadna strona kernela W+X, kod RO+X,
   rodata/dane NX, duze strony NX, wszystko supervisor. */
int usermode_wx_verify(void) {
    if (!nx_supported || !kernel_pt_count) return 0;
    extern char _text_start, _rodata_start, _rodata_end;
    for (int t = 0; t < kernel_pt_count; t++)
        for (int i = 0; i < 512; i++) {
            u64 pte = kernel_pt[t][i];
            u64 addr = ((u64)t << 21) + ((u64)i << 12);
            if (pte & PTE_US) return 0;
            if ((pte & PTE_RW) && !(pte & PTE_NX)) return 0;
            if (addr >= (u64)&_text_start && addr < (u64)&_rodata_start &&
                ((pte & PTE_RW) || (pte & PTE_NX))) return 0;
            if (addr >= (u64)&_rodata_start && !(pte & PTE_NX))
                return 0;
        }
    for (int g = 0; g < 4; g++)
        for (int j = 0; j < 512; j++) {
            if (g == 0 && j < kernel_pt_count) continue;
            u64 pde = kernel_pd[g][j];
            if (!(pde & PTE_NX) || (pde & PTE_US)) return 0;
        }
    return 1;
}

/* Self-test translacji: wpis dla adresu kernela obecny,
   supervisor, kod RO+X w PT 4 KiB. */
static int translation_selftest(void) {
    u64 va = (u64)&_load_start;
    u64 pd_idx = (va >> 21) & 511;
    if (!(kernel_pd[0][pd_idx] & PTE_P)) return 0;
    if (pd_idx < (u64)kernel_pt_count) {
        u64 pte = kernel_pt[pd_idx][(va >> 12) & 511];
        return (pte & PTE_P) && !(pte & PTE_US) &&
               (pte & 0x000ffffffffff000ull) == (va & ~0xfffull);
    }
    return 1;
}

/* ---------- GDT z user code/data + TSS ---------- */
struct __attribute__((packed)) desc_ptr {
    u16 limit;
    u64 base;
};
static u64 gdt[7];
static u8 tss[104];
static u8 kernel_trap_stack[16384] __attribute__((aligned(16)));

static u64 make_desc(u32 base, u32 limit, u8 access, u8 flags) {
    return (u64)(limit & 0xffff) | ((u64)(base & 0xffffff) << 16) |
           ((u64)access << 40) | ((u64)(limit >> 16) << 48) |
           ((u64)(flags & 0xf) << 52) | ((u64)(base >> 24) << 56);
}

static void gdt_tss_init(void) {
    gdt[0] = 0;
    gdt[1] = make_desc(0, 0xfffff, 0x9a, 0xa);  /* kernel code 64 */
    gdt[2] = make_desc(0, 0xfffff, 0x92, 0xc);  /* kernel data */
    gdt[3] = make_desc(0, 0xfffff, 0xfa, 0xa);  /* user code 64 DPL3 */
    gdt[4] = make_desc(0, 0xfffff, 0xf2, 0xc);  /* user data DPL3 */
    mem_zero(tss, sizeof(tss));
    u64 rsp0 = (u64)(kernel_trap_stack + sizeof(kernel_trap_stack));
    for (int i = 0; i < 8; i++) tss[4 + i] = (u8)(rsp0 >> (8 * i));
    tss[102] = 104;                              /* IOPB offset */
    u64 tss_base = (u64)tss;
    gdt[5] = make_desc((u32)tss_base, sizeof(tss) - 1, 0x89, 0);
    gdt[6] = tss_base >> 32;
    struct desc_ptr ptr = { sizeof(gdt) - 1, (u64)gdt };
    __asm__ volatile(
        "lgdt %0\n"
        "pushq $0x08\n"
        "lea 1f(%%rip), %%rax\n"
        "pushq %%rax\n"
        "lretq\n"
        "1:\n"
        "mov $0x10, %%ax\n"
        "mov %%ax, %%ds\n"
        "mov %%ax, %%es\n"
        "mov %%ax, %%ss\n"
        "mov $0x28, %%ax\n"
        "ltr %%ax\n"
        :: "m"(ptr) : "rax", "memory");
}

/* ---------- IDT wyjatkow 0-31 + int 0x80 ---------- */
static u64 idt[256 * 2];
extern u64 usermode_isr_table[32];
extern u64 usermode_irq_table[16];
extern void usermode_syscall_stub(void);

static void idt_set(int vector, u64 handler, u8 dpl) {
    u64 *e = &idt[vector * 2];
    e[0] = (handler & 0xffff) | (0x08ull << 16) |
           ((u64)(0x8e | (dpl << 5)) << 40) |
           ((handler >> 16) << 48);
    e[1] = handler >> 32;
}

static void idt_init(void) {
    mem_zero(idt, sizeof(idt));
    for (int i = 0; i < 32; i++)
        idt_set(i, usermode_isr_table[i], 0);
    for (int i = 0; i < 16; i++)
        idt_set(32 + i, usermode_irq_table[i], 0);
    idt_set(0x80, (u64)usermode_syscall_stub, 3);
    /* Remap legacy PIC: IRQ0-7 -> 32-39, IRQ8-15 -> 40-47
       (domyslnie IRQ0 timera trafia w wektor 8 = double fault).
       Wszystkie linie zamaskowane: wejscie nadal pollingiem. */
    {
        static const struct { unsigned short port; u8 val; } seq[] = {
            {0x20,0x11},{0xa0,0x11},{0x21,0x20},{0xa1,0x28},
            {0x21,0x04},{0xa1,0x02},{0x21,0x01},{0xa1,0x01},
            {0x21,0xff},{0xa1,0xff}
        };
        for (unsigned i = 0; i < sizeof(seq)/sizeof(seq[0]); i++)
            __asm__ volatile("outb %0, %1" ::
                             "a"(seq[i].val), "Nd"(seq[i].port));
    }
    struct desc_ptr ptr = { sizeof(idt) - 1, (u64)idt };
    __asm__ volatile("lidt %0" :: "m"(ptr) : "memory");
}

/* NXE + SMEP/SMAP, jesli CPU je zgłasza (CPUID.7.0:EBX). */
static void cpu_protection_init(void) {
    u32 eax, ebx, ecx, edx;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx),
                     "=d"(edx) : "a"(0));
    u32 max_leaf = eax;
    smep_enabled = smap_enabled = 0;
    if (max_leaf >= 7) {
        __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx),
                         "=d"(edx) : "a"(7), "c"(0));
        smep_enabled = (ebx >> 7) & 1;
        smap_enabled = (ebx >> 20) & 1;
    }
    u64 efer;
    __asm__ volatile("rdmsr" : "=A"(efer) : "c"(0xc0000080u));
    efer |= 1ull << 11;                          /* NXE */
    __asm__ volatile("wrmsr" :: "A"(efer), "c"(0xc0000080u));
    u64 cr4;
    __asm__ volatile("mov %%cr4, %0" : "=r"(cr4));
    if (smep_enabled) cr4 |= 1ull << 20;
    if (smap_enabled) cr4 |= 1ull << 21;
    __asm__ volatile("mov %0, %%cr4" :: "r"(cr4) : "memory");
    /* CR0.WP: supervisor tez respektuje read-only stron kodu. */
    u64 cr0;
    __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
    cr0 |= 1ull << 16;
    __asm__ volatile("mov %0, %%cr0" :: "r"(cr0) : "memory");
}

/* ---------- pulapki: syscall int 0x80 i wyjatki ---------- */
struct trap_frame {
    /* kolejnosc push w usermode_trap_common: rax pierwszy
       (najglebiej), r15 ostatni (na wierzchu ramki) */
    u64 r15, r14, r13, r12, r11, r10, r9, r8;
    u64 rbp, rdi, rsi, rdx, rcx, rbx, rax;
    u64 vector, error, rip, cs, rflags, user_rsp, user_ss;
};
u64 usermode_saved_rsp;
int usermode_result;
int usermode_trap_action;      /* 0=iretq, 1=powrot do kernela */
static u64 fault_vector, fault_error, fault_rip, fault_cr2;
static int process_running;
static int ring3_ready;

#define USER_BASE 0x40000000ull          /* 1 GiB, osobny PD procesu */
#define USER_SIZE 0x1e0000ull            /* kod/dane ELF: <1.875 MiB */
/* Stos: 16 stron RW/NX na gorze regionu, pod nim 64 KiB guard
   page (niezmapowane) oddzielajace stos od segmentow ELF. */
#define USER_STACK_TOP (USER_BASE + 0x200000ull)
#define USER_STACK_PAGES 16
/* Filtr syscalli (7.1): allowlista read/write/exit, limit
   wywolan i bajtow write na proces, audyt odmow. */
#define SYSCALL_MAX_CALLS 100000ull
#define SYSCALL_MAX_WRITE 1048576ull
static u64 syscall_allowed_total, syscall_denied_total;
static u64 process_syscalls, process_write_bytes;
void usermode_syscall_stats(u64 *allowed, u64 *denied) {
    if (allowed) *allowed = syscall_allowed_total;
    if (denied) *denied = syscall_denied_total;
}
static u64 *process_pt;                  /* PT dla USER_BASE..+2MiB */

static int user_range_mapped(u64 addr, u64 len) {
    if (!process_pt || addr < USER_BASE ||
        addr + len < addr || addr + len > USER_BASE + 0x200000ull)
        return 0;
    u64 first = (addr - USER_BASE) / PAGE_SIZE;
    u64 last = (addr + len - 1 - USER_BASE) / PAGE_SIZE;
    if (!len) return 1;
    for (u64 i = first; i <= last; i++) {
        u64 pte = process_pt[i];
        if (!(pte & PTE_P) || !(pte & PTE_US)) return 0;
    }
    return 1;
}

/* Kanal I/O procesu (ROBIN 6.7): read=0 z bufora kernela,
   write=1 przechwytywany do bufora kernela (runtime przegladarki). */
static const char *io_input;
static u64 io_input_len, io_input_pos;
static char *io_output;
static u64 io_output_cap, io_output_len;
static int io_capture;

static int user_range_writable(u64 addr, u64 len) {
    if (!user_range_mapped(addr, len)) return 0;
    if (!len) return 1;
    u64 first = (addr - USER_BASE) / PAGE_SIZE;
    u64 last = (addr + len - 1 - USER_BASE) / PAGE_SIZE;
    for (u64 i = first; i <= last; i++)
        if (!(process_pt[i] & PTE_RW)) return 0;
    return 1;
}
static void copy_to_user(u64 user_addr, const char *src, u64 len) {
    char *dst = (char *)user_addr;
    if (smap_enabled) __asm__ volatile("stac" ::: "memory");
    for (u64 i = 0; i < len; i++) dst[i] = src[i];
    if (smap_enabled) __asm__ volatile("clac" ::: "memory");
}
static void copy_from_user(char *dst, u64 user_addr, u64 len) {
    const char *src = (const char *)user_addr;
    if (smap_enabled) __asm__ volatile("stac" ::: "memory");
    for (u64 i = 0; i < len; i++) dst[i] = src[i];
    if (smap_enabled) __asm__ volatile("clac" ::: "memory");
}

void usermode_trap_handler(struct trap_frame *f) {
    usermode_trap_action = 0;
    if (f->vector == 0x80) {
        if (!process_running || (f->cs & 3) != 3) {
            syscall_denied_total++;
            f->rax = (u64)-1;
            return;
        }
        if (++process_syscalls > SYSCALL_MAX_CALLS) {
            syscall_denied_total++;
            security_event("filtr syscalli: limit wywolan procesu, "
                           "proces zakonczony");
            usermode_result = -125;      /* ECANCELED */
            usermode_trap_action = 1;
            return;
        }
        if (f->rax != 0 && f->rax != 1 && f->rax != 60) {
            syscall_denied_total++;
            if (syscall_denied_total <= 8 ||
                (syscall_denied_total & 0xff) == 0)
                security_event("filtr syscalli: odrzucono syscall "
                               "spoza allowlisty read/write/exit");
            f->rax = (u64)-38;           /* ENOSYS */
            return;
        }
        syscall_allowed_total++;
        if (f->rax == 0) {               /* read(fd, buf, len) */
            if (f->rdi != 0 || f->rdx > 65536 ||
                !user_range_writable(f->rsi, f->rdx)) {
                f->rax = (u64)-14;       /* EFAULT */
                return;
            }
            u64 avail = io_input_pos < io_input_len
                            ? io_input_len - io_input_pos : 0;
            u64 n = f->rdx < avail ? f->rdx : avail;
            if (n) copy_to_user(f->rsi, io_input + io_input_pos, n);
            io_input_pos += n;
            f->rax = n;
            return;
        }
        if (f->rax == 1) {               /* write(fd, buf, len) */
            if ((f->rdi != 1 && f->rdi != 2) || f->rdx > 65536 ||
                !user_range_mapped(f->rsi, f->rdx)) {
                f->rax = (u64)-14;       /* EFAULT */
                return;
            }
            if (process_write_bytes + f->rdx > SYSCALL_MAX_WRITE) {
                syscall_denied_total++;
                security_event("filtr syscalli: limit bajtow write "
                               "procesu przekroczony");
                f->rax = (u64)-28;       /* ENOSPC */
                return;
            }
            process_write_bytes += f->rdx;
            u64 done = 0;
            while (done < f->rdx) {
                char buf[129];
                u64 chunk = f->rdx - done;
                if (chunk > 128) chunk = 128;
                copy_from_user(buf, f->rsi + done, chunk);
                buf[chunk] = 0;
                if (io_capture) {
                    for (u64 i = 0; i < chunk; i++)
                        if (io_output_len + 1 < io_output_cap)
                            io_output[io_output_len++] = buf[i];
                    if (io_output_cap)
                        io_output[io_output_len] = 0;
                } else kputs(buf);
                done += chunk;
            }
            f->rax = f->rdx;
            return;
        }
        if (f->rax == 60) {              /* exit(code) */
            usermode_result = (int)(f->rdi & 0xff);
            usermode_trap_action = 1;
            return;
        }
        f->rax = (u64)-38;               /* ENOSYS */
        return;
    }
    if (f->vector >= 32 && f->vector < 48) {
        /* Sprzetowe IRQ (PIC zremapowany): tylko EOI i powrot,
           obsluga urzadzen nadal pollingiem w kernelu. */
        if (f->vector >= 40)
            __asm__ volatile("outb %0, %1" :: "a"((u8)0x20),
                             "Nd"((unsigned short)0xa0));
        __asm__ volatile("outb %0, %1" :: "a"((u8)0x20),
                         "Nd"((unsigned short)0x20));
        return;
    }
    /* Wyjatek CPU. */
    if ((f->cs & 3) == 3 && process_running) {
        fault_vector = f->vector;
        fault_error = f->error;
        fault_rip = f->rip;
        fault_cr2 = 0;
        if (f->vector == 14)
            __asm__ volatile("mov %%cr2, %0" : "=r"(fault_cr2));
        usermode_result = -(128 + (int)f->vector);
        usermode_trap_action = 1;
        return;
    }
    kputs("\nKERNEL EXCEPTION #");
    put_u64(f->vector);
    kputs(" error=");
    put_hex64(f->error);
    kputs(" rip=");
    put_hex64(f->rip);
    if (f->vector == 14) {
        u64 cr2;
        __asm__ volatile("mov %%cr2, %0" : "=r"(cr2));
        kputs(" cr2=");
        put_hex64(cr2);
    }
    kputs("\nCPU zatrzymany (wyjatek kernela, IDT ROBIN 6.7)\n");
    arch_halt();
}

/* ---------- proces ELF64: osobna przestrzen adresowa ---------- */
#define MAX_PROCESS_PAGES 384
static u64 process_allocs[MAX_PROCESS_PAGES];
static int process_alloc_count;

static u64 process_alloc_page(void) {
    if (process_alloc_count >= MAX_PROCESS_PAGES) return 0;
    u64 page = alloc_pages(1);
    if (!page) return 0;
    process_allocs[process_alloc_count++] = page;
    return page;
}
static void process_cleanup(void) {
    /* Zerowanie stron procesu przed zwolnieniem: dane procesu
       (dokumenty, klucze) nie zostaja w wolnej pamieci. */
    for (int i = 0; i < process_alloc_count; i++) {
        mem_zero((void *)process_allocs[i], PAGE_SIZE);
        free_pages(process_allocs[i], 1);
    }
    process_alloc_count = 0;
    process_pt = 0;
}

static int map_user_page(u64 va, u64 phys, int writable, int executable) {
    u64 idx = (va - USER_BASE) / PAGE_SIZE;
    if (idx >= 512) return 0;
    u64 old = process_pt[idx];
    if (old & PTE_P) {
        if ((old & ~0xfffull) != phys) return 0;
        /* Laczenie flag segmentow na tej samej stronie bez RWX. */
        int w = (old & PTE_RW) || writable;
        int x = !(old & PTE_NX) || executable;
        if (w && x) return 0;
        process_pt[idx] = phys | PTE_P | PTE_US |
                          (w ? PTE_RW : 0) | (x ? 0 : PTE_NX);
        return 1;
    }
    process_pt[idx] = phys | PTE_P | PTE_US |
                      (writable ? PTE_RW : 0) |
                      (executable ? 0 : PTE_NX);
    return 1;
}

static u64 user_va_to_phys(u64 va) {
    u64 idx = (va - USER_BASE) / PAGE_SIZE;
    if (idx >= 512 || !(process_pt[idx] & PTE_P)) return 0;
    return (process_pt[idx] & ~0xfffull) + (va & 0xfffull);
}

static u16 elf16(const u8 *p) { return (u16)(p[0] | (p[1] << 8)); }
static u32 elf32(const u8 *p) { return rd32(p); }
static u64 elf64(const u8 *p) { return rd64(p); }

/* Loader statycznych ELF64 ET_EXEC x86_64 (PT_LOAD).
   Zwraca entry albo 0; komunikat bledu przez err. */
static u64 elf_load(const u8 *elf, u64 len, const char **err) {
    if (len < 64 || elf[0] != 0x7f || elf[1] != 'E' ||
        elf[2] != 'L' || elf[3] != 'F') { *err = "brak sygnatury ELF"; return 0; }
    if (elf[4] != 2 || elf[5] != 1) { *err = "tylko ELF64 little-endian"; return 0; }
    if (elf16(elf + 16) != 2) { *err = "tylko ET_EXEC (bez PIE)"; return 0; }
    if (elf16(elf + 18) != 62) { *err = "tylko x86_64 (e_machine=62)"; return 0; }
    u64 entry = elf64(elf + 24);
    u64 phoff = elf64(elf + 32);
    u16 phentsize = elf16(elf + 54);
    u16 phnum = elf16(elf + 56);
    if (!phnum || phnum > 16 || phentsize < 56 ||
        phoff + (u64)phnum * phentsize > len) {
        *err = "zle naglowki programow (phdr)";
        return 0;
    }
    if (entry < USER_BASE || entry >= USER_BASE + USER_SIZE) {
        *err = "entry poza przestrzenia procesu";
        return 0;
    }
    int loads = 0;
    for (int i = 0; i < phnum; i++) {
        const u8 *ph = elf + phoff + (u64)i * phentsize;
        u32 ptype = elf32(ph);
        if (ptype == 3) {                /* PT_INTERP */
            *err = "PT_INTERP odrzucony (tylko statyczny ELF, "
                   "bez dynamic linking)";
            return 0;
        }
        if (ptype == 0x6474e551u &&      /* PT_GNU_STACK */
            (elf32(ph + 4) & 1)) {
            *err = "wykonywalny stos (PT_GNU_STACK X) odrzucony";
            return 0;
        }
        if (ptype != 1) continue;        /* tylko PT_LOAD */
        u32 flags = elf32(ph + 4);
        u64 offset = elf64(ph + 8), vaddr = elf64(ph + 16);
        u64 filesz = elf64(ph + 32), memsz = elf64(ph + 40);
        if (filesz > memsz || offset + filesz > len ||
            vaddr < USER_BASE || vaddr + memsz < vaddr ||
            vaddr + memsz > USER_BASE + USER_SIZE) {
            *err = "segment PT_LOAD poza zakresem procesu";
            return 0;
        }
        if ((flags & 2) && (flags & 1)) {
            *err = "segment RWX odrzucony (W^X)";
            return 0;
        }
        loads++;
        u64 first = vaddr & ~0xfffull;
        u64 last = (vaddr + memsz + 0xfff) & ~0xfffull;
        for (u64 va = first; va < last; va += PAGE_SIZE) {
            u64 idx = (va - USER_BASE) / PAGE_SIZE;
            u64 phys = (process_pt[idx] & PTE_P)
                           ? (process_pt[idx] & ~0xfffull)
                           : process_alloc_page();
            if (!phys || !map_user_page(va, phys, flags & 2, flags & 1)) {
                *err = "brak stron / konflikt mapowania segmentu";
                return 0;
            }
        }
        for (u64 j = 0; j < filesz; j++) {
            u64 phys = user_va_to_phys(vaddr + j);
            if (!phys) { *err = "kopiowanie segmentu poza mapa"; return 0; }
            ((u8 *)phys)[0] = elf[offset + j];
        }
    }
    if (!loads) { *err = "brak segmentow PT_LOAD"; return 0; }
    if (!user_range_mapped(entry, 1)) {
        *err = "entry nie jest zmapowane";
        return 0;
    }
    {
        u64 idx = (entry - USER_BASE) / PAGE_SIZE;
        if (process_pt[idx] & PTE_NX) {
            *err = "entry w segmencie niewykonywalnym (NX) odrzucone";
            return 0;
        }
    }
    return entry;
}

extern int usermode_enter(u64 entry, u64 user_rsp);

/* Uruchom ELF w ring 3; zwraca kod exit (>=0) albo -(128+wektor)
   po wyjatku procesu. Komunikaty wypisuje sam. */
static int elf_run_io(const u8 *elf, u64 len, const char *name,
                      const char *input, u64 input_len,
                      char *output, u64 output_cap, u64 *output_len,
                      int quiet) {
    const char *err = "";
    process_alloc_count = 0;
    u64 pml4 = process_alloc_page();
    u64 pdpt = process_alloc_page();
    u64 pd = process_alloc_page();
    u64 pt = process_alloc_page();
    if (!pml4 || !pdpt || !pd || !pt) {
        kputs("usermode: brak stron na tablice procesu\n");
        process_cleanup();
        return -1;
    }
    process_pt = (u64 *)pt;
    u64 *ppml4 = (u64 *)pml4, *ppdpt = (u64 *)pdpt, *ppd = (u64 *)pd;
    ppdpt[0] = (u64)kernel_pd[0] | PTE_P | PTE_RW;
    ppdpt[1] = pd | PTE_P | PTE_RW | PTE_US;
    ppdpt[2] = (u64)kernel_pd[2] | PTE_P | PTE_RW;
    ppdpt[3] = (u64)kernel_pd[3] | PTE_P | PTE_RW;
    ppd[0] = pt | PTE_P | PTE_RW | PTE_US;
    ppml4[0] = pdpt | PTE_P | PTE_RW | PTE_US;

    u64 entry = elf_load(elf, len, &err);
    if (!entry) {
        kputs("usermode: ELF odrzucony: ");
        kputs(err);
        kputs("\n");
        process_cleanup();
        return -1;
    }
    /* Stos procesu: 16 stron RW/NX na gorze regionu, pod nimi
       guard page; poczatkowy rsp losowany (ASLR stosu). */
    for (u64 va = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
         va < USER_STACK_TOP; va += PAGE_SIZE) {
        u64 phys = process_alloc_page();
        if (!phys || !map_user_page(va, phys, 1, 0)) {
            kputs("usermode: brak stron na stos procesu\n");
            process_cleanup();
            return -1;
        }
    }
    if (!quiet) {
        kputs("usermode: start ELF ");
        kputs(name);
        kputs(" ring 3, entry=");
        put_hex64(entry);
        kputs("\n");
        security_event("usermode: start procesu ELF ring 3");
    }
    io_input = input;
    io_input_len = input_len;
    io_input_pos = 0;
    io_output = output;
    io_output_cap = output_cap;
    io_output_len = 0;
    io_capture = output != 0;
    if (output && output_cap) output[0] = 0;
    fault_vector = fault_error = fault_rip = fault_cr2 = 0;
    process_syscalls = 0;
    process_write_bytes = 0;
    process_running = 1;
    security_ibpb();
    write_cr3(pml4);
    u64 stack_aslr = (security_random_u64() & 0x3ff) << 4;
    int result = usermode_enter(entry,
                                USER_STACK_TOP - 16 - stack_aslr);
    write_cr3(kernel_cr3);
    security_ibpb();
    process_running = 0;
    if (output_len) *output_len = io_output_len;
    io_capture = 0;
    io_input = 0;
    io_output = 0;
    process_cleanup();
    if (result >= 0) {
        if (!quiet) {
            kputs("usermode: proces zakonczony exit=");
            put_u64((u64)result);
            kputs(" (powrot do kernela)\n");
            security_event("usermode: proces ELF zakonczony (exit)");
        }
    } else {
        kputs("usermode: wyjatek procesu #");
        put_u64(fault_vector);
        kputs(" error=");
        put_hex64(fault_error);
        kputs(" rip=");
        put_hex64(fault_rip);
        if (fault_vector == 14) {
            kputs(" cr2=");
            put_hex64(fault_cr2);
        }
        kputs(" - proces zakonczony, kernel dziala dalej\n");
        security_event("usermode: wyjatek procesu ELF, odzyskano kernel");
    }
    return result;
}

static int elf_run(const u8 *elf, u64 len, const char *name) {
    return elf_run_io(elf, len, name, 0, 0, 0, 0, 0, 0);
}

int usermode_run_elf_io(const unsigned char *elf, int elf_len,
                        const char *name,
                        const char *input, int input_len,
                        char *output, int output_cap,
                        int *output_len) {
    u64 out_len = 0;
    if (!ring3_ready || !elf || elf_len <= 0) return -2;
    int r = elf_run_io(elf, (u64)elf_len, name,
                       input, input_len > 0 ? (u64)input_len : 0,
                       output, output_cap > 0 ? (u64)output_cap : 0,
                       &out_len, 1);
    if (output_len) *output_len = (int)out_len;
    return r;
}

/* ---------- wbudowane ELF testowe (probe) ---------- */
#ifdef USERMODE_SELFTEST
#include "usermode_probe.h"
#endif

#ifndef USERMODE_SELFTEST
static u8 elf_buf[8192];
static void put16(u8 *p, u16 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
static void put32(u8 *p, u32 v) {
    for (int i = 0; i < 4; i++) p[i] = (u8)(v >> (8 * i));
}
static void put64(u8 *p, u64 v) {
    for (int i = 0; i < 8; i++) p[i] = (u8)(v >> (8 * i));
}

/* Zbuduj minimalny statyczny ELF64 ET_EXEC: jeden PT_LOAD R+X
   pod USER_BASE, kod po naglowkach. fault=1: UD2 zamiast write. */
static u64 build_probe_elf(int fault) {
    static const char msg[] =
        "ELF ring3: write przez syscall int 0x80 dziala\n";
    mem_zero(elf_buf, sizeof(elf_buf));
    elf_buf[0] = 0x7f; elf_buf[1] = 'E'; elf_buf[2] = 'L'; elf_buf[3] = 'F';
    elf_buf[4] = 2; elf_buf[5] = 1; elf_buf[6] = 1;
    put16(elf_buf + 16, 2);              /* ET_EXEC */
    put16(elf_buf + 18, 62);             /* x86_64 */
    put32(elf_buf + 20, 1);
    u64 code_off = 120;                  /* 64 ehdr + 56 phdr */
    put64(elf_buf + 24, USER_BASE + code_off);
    put64(elf_buf + 32, 64);             /* phoff */
    put16(elf_buf + 52, 64);
    put16(elf_buf + 54, 56);
    put16(elf_buf + 56, 1);
    u8 *code = elf_buf + code_off;
    u64 n = 0;
    if (fault) {
        code[n++] = 0x0f; code[n++] = 0x0b;          /* ud2 */
    } else {
        code[n++] = 0xb8; put32(code + n, 1); n += 4;   /* mov eax,1 */
        code[n++] = 0xbf; put32(code + n, 1); n += 4;   /* mov edi,1 */
        code[n++] = 0x48; code[n++] = 0x8d; code[n++] = 0x35;
        u64 lea_end = code_off + n + 4;
        u64 msg_off = code_off + 37;     /* stala dlugosc kodu ponizej */
        put32(code + n, (u32)(msg_off - lea_end)); n += 4;
        code[n++] = 0xba; put32(code + n, sizeof(msg) - 1); n += 4;
        code[n++] = 0xcd; code[n++] = 0x80;             /* int 0x80 */
    }
    code[n++] = 0xb8; put32(code + n, 60); n += 4;      /* mov eax,60 */
    code[n++] = 0xbf; put32(code + n, 42); n += 4;      /* mov edi,42 */
    code[n++] = 0xcd; code[n++] = 0x80;
    code[n++] = 0x0f; code[n++] = 0x0b;
    u64 total = code_off + n;
    if (!fault) {
        for (u64 i = 0; i < sizeof(msg) - 1; i++)
            elf_buf[code_off + 37 + i] = (u8)msg[i];
        total = code_off + 37 + sizeof(msg) - 1;
    }
    u8 *ph = elf_buf + 64;
    put32(ph, 1);                        /* PT_LOAD */
    put32(ph + 4, 5);                    /* R+X */
    put64(ph + 8, 0);
    put64(ph + 16, USER_BASE);
    put64(ph + 24, USER_BASE);
    put64(ph + 32, total);
    put64(ph + 40, total);
    put64(ph + 48, 0x1000);
    return total;
}

#endif

static int run_probe(int fault) {
#ifdef USERMODE_SELFTEST
    if (fault)
        return elf_run(usermode_probe_fault_elf,
                       sizeof(usermode_probe_fault_elf), "probe-fault");
    return elf_run(usermode_probe_elf, sizeof(usermode_probe_elf),
                   "probe");
#else
    u64 len = build_probe_elf(fault);
    return elf_run(elf_buf, len, fault ? "probe-fault" : "probe");
#endif
}

static int usermode_test(void) {
    int ok = 1;
    int r = run_probe(0);
    if (r != 42) { ok = 0; kputs("usermode test: FAIL exit probe\n"); }
    r = run_probe(1);
    if (r != -(128 + 6)) {
        ok = 0;
        kputs("usermode test: FAIL odzyskanie po UD2 (#6)\n");
    }
    kputs(ok ? "usermode test: PASS (ELF write/exit=42, "
               "UD2 zakonczyl proces, kernel dziala)\n"
             : "usermode test: FAIL\n");
    return ok;
}

/* ---------- init i komendy ---------- */

void usermode_init(void) {
    parse_memory_map();
    allocator_init();
    cpu_protection_init();
    int tables = page_tables_init();
    gdt_tss_init();
    idt_init();
    ring3_ready = tables && translation_selftest();
    kputs("memory: mapa ");
    kputs(map_source);
    kputs(", regionow ");
    put_u64((u64)region_count);
    kputs(", RAM uzyteczna ");
    put_u64(usable_total / (1024 * 1024));
    kputs(" MiB\n");
    kputs("memory: alokator stron 4 KiB (bitmapa <4 GiB), wolnych ");
    put_u64(pages_free_count);
    kputs(" stron (");
    put_u64(pages_free_count * 4 / 1024);
    kputs(" MiB), kernel zarezerwowany\n");
    kputs("idt: wyjatki CPU 0-31 + int 0x80; gdt: user code/data "
          "+ TSS; ring 3 ");
    kputs(ring3_ready ? "gotowy" : "NIEGOTOWY");
    kputs(", SMEP=");
    kputs(smep_enabled ? "on" : "off");
    kputs(" SMAP=");
    kputs(smap_enabled ? "on" : "off");
    kputs(", translacja stron ");
    kputs(translation_selftest() ? "OK" : "BLAD");
    kputs("\n");
#ifdef USERMODE_SELFTEST
    kputs("usermode: USERMODE_SELFTEST, probe ELF z Makefile\n");
    usermode_test();
#endif
}

static void print_status(void) {
    kputs("usermode (ROBIN 7.1, x86_64):\n");
    kputs("  mapa pamieci: ");
    kputs(map_source);
    kputs(", regionow ");
    put_u64((u64)region_count);
    kputs(", RAM uzyteczna ");
    put_u64(usable_total / (1024 * 1024));
    kputs(" MiB\n");
    kputs("  alokator stron: 4 KiB, bitmapa ponizej 4 GiB, wolnych ");
    put_u64(pages_free_count);
    kputs(" stron\n");
    kputs("  IDT: wyjatki 0-31, syscall int 0x80 (read=0, write=1, exit=60)\n");
    kputs("  ring 3: GDT user code/data + TSS, osobne PML4 procesu, "
          "W^X/NX, SMEP=");
    kputs(smep_enabled ? "on" : "off");
    kputs(" SMAP=");
    kputs(smap_enabled ? "on" : "off");
    kputs("\n  ELF: statyczny ELF64 ET_EXEC x86_64, PT_LOAD, "
          "jeden proces naraz, bez schedulera/PIE/dynamic linking\n");
    kputs("  hardening: W^X kernela ");
    kputs(usermode_wx_verify() ? "zweryfikowane" : "BLAD");
    kputs(", guard page + ASLR stosu, filtr syscalli "
          "read/write/exit z limitami, zerowanie stron procesu\n");
    kputs("  komendy: usermode status|memory|test|run [plik.elf]|fault\n");
}

static void print_memory(void) {
    kputs("mapa pamieci fizycznej (");
    kputs(map_source);
    kputs("):\n");
    for (int i = 0; i < region_count; i++) {
        kputs("  ");
        put_hex64(regions[i].base);
        kputs(" - ");
        put_hex64(regions[i].base + regions[i].length);
        kputs(" typ ");
        put_u64(regions[i].type);
        kputs(regions[i].type == BOOT_MEM_USABLE ? " usable" :
              regions[i].type == BOOT_MEM_ACPI ? " ACPI" :
              regions[i].type == BOOT_MEM_NVS ? " NVS" :
              regions[i].type == BOOT_MEM_BAD ? " bad" : " reserved");
        kputs(" (");
        put_u64(regions[i].length / 1024);
        kputs(" KiB)\n");
    }
    kputs("alokator: wolnych ");
    put_u64(pages_free_count);
    kputs(" stron 4 KiB\n");
}

static u8 file_buf[32768];

int usermode_handle(const char *line) {
    const char *arg = 0;
    if (starts(line, "usermode")) arg = line + 8;
    else if (starts(line, "elf")) arg = line + 3;
    else return 0;
    if (*arg && *arg != ' ') return 0;
    while (*arg == ' ') arg++;
    if (!*arg || streq(arg, "status")) { print_status(); return 1; }
    if (streq(arg, "memory") || streq(arg, "mapa")) {
        print_memory();
        return 1;
    }
    if (!ring3_ready) {
        kputs("usermode: ring 3 niegotowy (alokator/tablice stron)\n");
        return 1;
    }
    if (streq(arg, "test")) { usermode_test(); return 1; }
    if (streq(arg, "fault")) { run_probe(1); return 1; }
    if (streq(arg, "run")) { run_probe(0); return 1; }
    if (starts(arg, "run ")) {
        const char *path = arg + 4;
        while (*path == ' ') path++;
        int len = fs_jrk_read_bin(path, file_buf, sizeof(file_buf));
        if (len <= 0) {
            kputs("usermode: nie moge odczytac ELF z JRK: ");
            kputs(path);
            kputs(" (zamontuj JRK: mkfs.jrk/mount)\n");
            return 1;
        }
        elf_run(file_buf, (u64)len, path);
        return 1;
    }
    kputs("usermode: status|memory|test|run [plik.elf]|fault "
          "(pomoc: usermode -help)\n");
    return 1;
}

void usermode_mem_stats(u64 *total_kib, u64 *free_kib) {
    if (total_kib) *total_kib = usable_total / 1024;
    if (free_kib) *free_kib = pages_free_count * 4;
}
int usermode_memory_regions(void) { return region_count; }
int usermode_ring3_ready(void) { return ring3_ready; }
#endif
