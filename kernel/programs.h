#ifndef PROGRAMS_H
#define PROGRAMS_H
/* Zarzadzanie dyskami GUI w stylu Acronis Disk Director oraz
   aplikacja Programy (sklep): lista programow do instalacji i
   aktualizacji dla getit i python-pip (kernel 1.9, dyski 5.9).
   Dysk live: symulacja bezpieczna; sdb: prawdziwe edycje MBR
   z weryfikacja; ram0: prawdziwy format JRK. Pakiety pip to
   moduly dla natywnego Pythona w RAM/JRK (uczciwie: nie pelne
   biblioteki). */
void kputs(const char *s);
int programs_handle(const char *line);
/* Linie okien GUI (tekstowo i na framebufferze). */
int diskdirector_lines(char lines[][72], int max_lines);
int programs_gui_lines(char lines[][72], int max_lines);
/* Dane partycji dysku master do graficznego paska partycji. */
struct dd_part {
    char label[24];   /* "p1 Linux" */
    char fs[16];
    char name[24];    /* etykieta (rejestr RAM) albo "-" */
    unsigned sectors;
    unsigned start;   /* LBA poczatku */
    unsigned type;    /* typ MBR */
    int boot;
    int slot;         /* 1..4 */
};
int diskdirector_selected_disk(void);
int diskdirector_selected_part(void);
int diskdirector_pending_count(void);
void diskdirector_pending_line(int i, char *dst, int max);
int diskdirector_partitions(struct dd_part *out, int max_parts,
                            unsigned *disk_sectors);
/* pip: rejestr zainstalowanych modulow Pythona. */
int pip_is_installed(const char *import_name);
const char *pip_module_version(const char *import_name);
const char *pip_module_desc(const char *import_name);
struct pip_info {
    const char *name, *import_name, *version, *update_version, *desc;
    int installed, upgraded;
};
int pip_package_exists(const char *name);
int pip_ensure_package(const char *name);
int pip_count(void);
void pip_info_at(int i, struct pip_info *out);
#endif
