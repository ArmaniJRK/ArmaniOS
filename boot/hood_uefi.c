/* HOOD UEFI: aplikacja BOOTX64.EFI, menu startowe w stylu GRUB
   (konsola UEFI + serial COM1), lista dyskow BlockIo z firmware,
   ladowanie osadzonego kernela ArmaniOS pod 0x100000,
   ExitBootServices i skok do wejscia 64-bit kernela.
   Bez gnu-efi: minimalne definicje struktur UEFI. */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef u64 EFI_STATUS;
typedef void *EFI_HANDLE;

#define EFI_SUCCESS 0
#define EFI_NOT_READY 0x8000000000000006ULL

struct efi_guid {
    u32 a; u16 b; u16 c; u8 d[8];
};

struct efi_input_key { u16 scan; u16 unicode; };

struct efi_simple_text_input {
    void *reset;
    EFI_STATUS (*read_key)(struct efi_simple_text_input *, struct efi_input_key *);
    void *wait_for_key;
};

struct efi_simple_text_output {
    void *reset;
    EFI_STATUS (*output_string)(struct efi_simple_text_output *, u16 *);
    void *test_string, *query_mode, *set_mode, *set_attribute;
    void *clear_screen, *set_cursor, *enable_cursor;
    void *mode;
};

struct efi_boot_services {
    char _pad0[24];                       /* sygnatura, rewizja */
    void *raise_tpl, *restore_tpl;        /* 24, 32 */
    void *allocate_pages;                 /* 40 */
    void *free_pages;                     /* 48 */
    void *get_memory_map;                 /* 56 */
    void *allocate_pool;                  /* 64 */
    void *free_pool;                      /* 72 */
    void *create_event, *set_timer, *wait_for_event, *signal_event;
    void *close_event, *check_event;
    void *install_protocol, *reinstall_protocol, *uninstall_protocol;
    void *handle_protocol;                /* 152 */
    void *_reserved;
    void *register_protocol_notify;
    void *locate_handle;                  /* 176 */
    void *locate_device_path, *install_config_table;
    void *load_image, *start_image, *exit, *unload_image;
    EFI_STATUS (*exit_boot_services)(EFI_HANDLE, u64);   /* 232 */
    void *get_next_monotonic_count, *stall, *set_watchdog_timer;
    void *connect_controller, *disconnect_controller;
    void *open_protocol, *close_protocol, *open_protocol_info;
    void *protocols_per_handle, *locate_handle_buffer;   /* 312 */
    void *locate_protocol, *install_multiple, *uninstall_multiple;
    void *calculate_crc32, *copy_mem, *set_mem, *create_event_ex;
};

/* Dokladne offsety wedlug specyfikacji UEFI (BootServices):
   AllocatePages 40, GetMemoryMap 56, AllocatePool 64,
   HandleProtocol 152, LocateHandle 176, ExitBootServices 232,
   LocateHandleBuffer 312. Powyzsza struktura je odwzorowuje;
   uzywane funkcje wywolujemy przez wskazniki z offsetow. */

struct efi_system_table {
    char _pad0[24];
    u16 *firmware_vendor;
    u32 firmware_revision;
    u32 _pad1;
    void *console_in_handle;
    struct efi_simple_text_input *con_in;
    void *console_out_handle;
    struct efi_simple_text_output *con_out;
    void *standard_error_handle;
    struct efi_simple_text_output *std_err;
    void *runtime_services;
    struct efi_boot_services *boot_services;
};

struct efi_block_io_media {
    u32 media_id;
    u8 removable, media_present, logical_partition, read_only, write_caching;
    u32 block_size;
    u32 io_align;
    u64 last_block;
};

struct efi_block_io {
    u64 revision;
    struct efi_block_io_media *media;
    void *reset, *read_blocks, *write_blocks, *flush_blocks;
};

typedef EFI_STATUS (*alloc_pages_fn)(int, int, u64, u64 *);
typedef EFI_STATUS (*get_memmap_fn)(u64 *, void *, u64 *, u64 *, u32 *);
typedef EFI_STATUS (*alloc_pool_fn)(int, u64, void **);
typedef EFI_STATUS (*handle_protocol_fn)(EFI_HANDLE, struct efi_guid *, void **);
typedef EFI_STATUS (*locate_handle_buffer_fn)(int, struct efi_guid *, void *,
                                              u64 *, EFI_HANDLE **);

static struct efi_system_table *ST;
static EFI_HANDLE image_handle;

/* --- serial COM1 --- */
static inline void outb(u16 port, u8 v) {
    __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port));
}
static inline u8 inb(u16 port) {
    u8 v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}

static void serial_init(void) {
    outb(0x3f9, 0x00); outb(0x3fb, 0x80); outb(0x3f8, 0x01);
    outb(0x3f9, 0x00); outb(0x3fb, 0x03); outb(0x3fa, 0xc7);
    outb(0x3fc, 0x0b);
}

static void putc(char c) {
    /* Konsola UEFI: na maszynie graficzna, w QEMU headless
       OVMF kieruje ja na serial. Bezposredni COM1 tylko jako
       fallback, inaczej znaki by sie podwajaly. */
    if (!(ST && ST->con_out)) {
        while ((inb(0x3fd) & 0x20) == 0) { }
        outb(0x3f8, (u8)c);
        return;
    }
    if (ST && ST->con_out) {
        u16 buf[3] = { (u16)c, 0, 0 };
        if (c == '\n') { buf[0] = '\r'; buf[1] = '\n'; }
        ST->con_out->output_string(ST->con_out, buf);
    }
}

static void puts_(const char *s) {
    while (*s) {
        if (*s == '\n') putc('\r');
        putc(*s++);
    }
}

static void put_u64(u64 v) {
    char buf[24];
    int n = 0;
    if (!v) { putc('0'); return; }
    while (v) { buf[n++] = (char)('0' + v % 10); v /= 10; }
    while (n) putc(buf[--n]);
}

/* --- bootinfo (uklad jak kernel/bootinfo.h) --- */
struct boot_disk { u64 blocks; u32 block_size; u32 kind; };
struct boot_mem_region { u64 base, length; u32 type, attrs; };
struct boot_info {
    u32 magic, version, boot_type, boot_drive, disk_count, reserved;
    struct boot_disk disks[8];
    char loader[24];
    char cmdline[64];
    u32 mem_region_count, mem_reserved;
    struct boot_mem_region mem_regions[64];
};

static struct boot_info bootinfo;
static char cmdline[64] = "live";
static int selection = 1;

/* osadzony kernel (generowane: build/kernel_blob.h) */
#include "kernel_blob.h"

static void query_disks(void) {
    bootinfo.disk_count = 0;
    struct efi_guid block_io_guid = {
        0x964e5b21, 0x6459, 0x11d2,
        { 0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b }
    };
    locate_handle_buffer_fn locate =
        (locate_handle_buffer_fn)ST->boot_services->locate_handle_buffer;
    handle_protocol_fn handle_protocol =
        (handle_protocol_fn)ST->boot_services->handle_protocol;
    u64 count = 0;
    EFI_HANDLE *handles = 0;
    /* ByProtocol = 2 */
    if (locate(2, &block_io_guid, 0, &count, &handles) != EFI_SUCCESS)
        return;
    for (u64 i = 0; i < count && bootinfo.disk_count < 8; i++) {
        struct efi_block_io *bio = 0;
        if (handle_protocol(handles[i], &block_io_guid, (void **)&bio)
                != EFI_SUCCESS || !bio || !bio->media)
            continue;
        if (!bio->media->media_present)
            continue;
        struct boot_disk *d = &bootinfo.disks[bootinfo.disk_count++];
        d->blocks = bio->media->last_block + 1;
        d->block_size = bio->media->block_size;
        d->kind = 0;
    }
}

static void fill_bootinfo(void) {
    bootinfo.magic = 0x484f4f44;
    bootinfo.version = 2;  /* v2: mapa pamieci */
    bootinfo.boot_type = 2; /* UEFI */
    bootinfo.boot_drive = 0;
    const char *name = "HOOD UEFI";
    for (int i = 0; i < 24; i++) bootinfo.loader[i] = name[i] ? name[i] : 0;
    for (int i = 0; i < 64; i++) bootinfo.cmdline[i] = cmdline[i];
}

/* Klawisz: serial albo konsola UEFI. 0 = brak, 0x80/0x81 strzalki. */
static int poll_key(void) {
    if (inb(0x3fd) & 0x01) {
        int c = inb(0x3f8);
        if (c == 0x1b) {
            /* sekwencja ESC [ A/B */
            for (int i = 0; i < 100000 && !(inb(0x3fd) & 1); i++) { }
            if (!(inb(0x3fd) & 1)) return 0;
            if (inb(0x3f8) != '[') return 0;
            for (int i = 0; i < 100000 && !(inb(0x3fd) & 1); i++) { }
            if (!(inb(0x3fd) & 1)) return 0;
            c = inb(0x3f8);
            if (c == 'A') return 0x80;
            if (c == 'B') return 0x81;
            return 0;
        }
        return c;
    }
    if (ST->con_in) {
        struct efi_input_key key;
        if (ST->con_in->read_key(ST->con_in, &key) == EFI_SUCCESS) {
            if (key.scan == 1) return 0x80;   /* up */
            if (key.scan == 2) return 0x81;   /* down */
            if (key.unicode) return key.unicode;
        }
    }
    return 0;
}

/* Pauza ok. 10 ms bez BootServices Stall (dziala tez po nich). */
static void delay_10ms(void) {
    for (volatile u64 i = 0; i < 1300000; i++) { }
}

static void print_menu(void) {
    puts_("\n====================================\n");
    puts_("  HOOD - program startowy ArmaniOS\n");
    puts_("====================================\n");
    puts_(selection == 1 ? " >  1. ArmaniOS Live\n" : "    1. ArmaniOS Live\n");
    puts_(selection == 2 ? " >  2. Informacje HOOD (dyski)\n"
                         : "    2. Informacje HOOD (dyski)\n");
    puts_(selection == 3 ? " >  3. Wylacz (halt)\n" : "    3. Wylacz (halt)\n");
    puts_("W live: ikona Zainstaluj ArmaniOS (instalator GUI)\n");
    puts_("Strzalki/cyfry + Enter, 'e' = edycja argumentow wpisu\n");
    puts_("argumenty: ");
    puts_(cmdline);
    puts_("\n");
}

static void show_info(void) {
    puts_("\nHOOD informacje (UEFI):\n");
    puts_("dyski widziane przez firmware (BlockIo): ");
    put_u64(bootinfo.disk_count);
    puts_("\n");
    for (u32 i = 0; i < bootinfo.disk_count; i++) {
        puts_("  dysk ");
        put_u64(i);
        puts_(" (UEFI BlockIo): ");
        put_u64(bootinfo.disks[i].blocks);
        puts_(" blokow x ");
        put_u64(bootinfo.disks[i].block_size);
        puts_(" B\n");
    }
    puts_("Kernel nie ma sterownika dysku; to dane z firmware.\n");
    puts_("Nacisnij klawisz, aby wrocic do menu...\n");
    while (!poll_key()) delay_10ms();
}

static void edit_cmdline(void) {
    puts_("argumenty wpisu (Enter zatwierdza): ");
    int n = 0;
    for (;;) {
        int c = poll_key();
        if (!c) { delay_10ms(); continue; }
        if (c == '\r' || c == '\n') break;
        if ((c == 0x08 || c == 0x7f) && n > 0) {
            n--;
            puts_("\b \b");
            continue;
        }
        if (c >= 32 && c < 127 && n < 63) {
            cmdline[n++] = (char)c;
            putc((char)c);
        }
    }
    cmdline[n] = 0;
    puts_("\n");
}

static void do_halt(void) {
    puts_("HOOD: zatrzymuje CPU. Czesc!\n");
    for (;;) __asm__ volatile("cli; hlt");
}

static void boot_live(void) {
    puts_("HOOD: laduje ArmaniOS Live (UEFI)...\n");
    fill_bootinfo();

    /* naglowek HOOD w obrazie kernela: offsety wejsc, rozmiar RAM */
    const u32 *hdr = (const u32 *)kernel_blob;
    u32 entry64_off = hdr[2];
    u32 total_size = hdr[3];
    u64 pages = (total_size + 0x20000 + 4095) / 4096;
    u64 addr = 0x100000;
    alloc_pages_fn alloc_pages =
        (alloc_pages_fn)ST->boot_services->allocate_pages;
    /* AllocateAddress=2, EfiLoaderData=2 */
    if (alloc_pages(2, 2, pages, &addr) != EFI_SUCCESS) {
        puts_("HOOD: nie moge zajac pamieci pod 0x100000\n");
        do_halt();
    }
    u8 *dst = (u8 *)0x100000;
    for (u64 i = 0; i < pages * 4096; i++) dst[i] = 0;
    for (u64 i = 0; i < kernel_blob_len; i++) dst[i] = kernel_blob[i];

    /* mapa pamieci + ExitBootServices (klucz moze sie zmieniac) */
    get_memmap_fn get_memmap =
        (get_memmap_fn)ST->boot_services->get_memory_map;
    static u8 memmap[16384];
    for (int tries = 0; tries < 8; tries++) {
        u64 size = sizeof(memmap), key = 0, desc_size = 0;
        u32 desc_ver = 0;
        if (get_memmap(&size, memmap, &key, &desc_size, &desc_ver)
                != EFI_SUCCESS)
            break;
        /* bootinfo v2: konwersja deskryptorow UEFI na regiony
           E820-podobne (1=usable). BootServicesCode/Data po
           ExitBootServices sa wolne; Loader/Runtime/ACPI nie. */
        bootinfo.mem_region_count = 0;
        if (desc_size >= 40) {
            for (u64 off = 0; off + desc_size <= size &&
                 bootinfo.mem_region_count < 64; off += desc_size) {
                const u8 *d = memmap + off;
                u32 type = *(const u32 *)d;
                u64 base = *(const u64 *)(d + 8);
                u64 pages = *(const u64 *)(d + 24);
                u64 attrs = *(const u64 *)(d + 32);
                if (!pages) continue;
                struct boot_mem_region *r =
                    &bootinfo.mem_regions[bootinfo.mem_region_count++];
                r->base = base;
                r->length = pages * 4096;
                r->attrs = (u32)attrs;
                r->type = (type == 7 || type == 3 || type == 4) ? 1 :
                          type == 9 ? 3 : type == 10 ? 4 : 2;
            }
        }
        if (ST->boot_services->exit_boot_services(image_handle, key)
                == EFI_SUCCESS)
            goto exited;
    }
    puts_("HOOD: ExitBootServices nie wyszlo\n");
    do_halt();
exited:
    /* Od teraz tylko serial; skok do kernela (SysV: RDI=bootinfo). */
    u64 entry = 0x100000 + entry64_off;
    __asm__ volatile(
        "cli\n"
        "mov %0, %%rdi\n"
        "jmp *%1\n"
        :: "r"(&bootinfo), "r"(entry) : "rdi");
    do_halt();
}

EFI_STATUS efi_main(EFI_HANDLE image, struct efi_system_table *st) {
    image_handle = image;
    ST = st;
    serial_init();
    query_disks();
    fill_bootinfo();

    int timeout_on = 1;
    for (;;) {
        print_menu();
        int elapsed_ms = 0;
        int last_sec = 6;
        int key = 0;
        while (!key) {
            key = poll_key();
            if (key) break;
            delay_10ms();
            if (timeout_on) {
                elapsed_ms += 10;
                int remain = 5 - elapsed_ms / 1000;
                if (remain != last_sec && remain >= 0) {
                    last_sec = remain;
                    puts_("HOOD: start domyslny za ");
                    put_u64((u64)remain);
                    puts_("\n");
                }
                if (elapsed_ms >= 5000) {
                    puts_("HOOD: timeout, startuje ArmaniOS Live\n");
                    boot_live();
                }
            }
        }
        timeout_on = 0;
        if (key == '\r' || key == '\n') {
            if (selection == 1) boot_live();
            else if (selection == 2) show_info();
            else do_halt();
        } else if (key == '1') {
            boot_live();
        } else if (key == '2') {
            show_info();
        } else if (key == '3') {
            do_halt();
        } else if (key == 'e' || key == 'E') {
            edit_cmdline();
        } else if (key == 0x80 && selection > 1) {
            selection--;
        } else if (key == 0x81 && selection < 3) {
            selection++;
        }
    }
}
