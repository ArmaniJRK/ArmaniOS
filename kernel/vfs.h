#ifndef VFS_H
#define VFS_H

/* Domyslne drzewo folderow ArmaniOS (kernel 0.9).
   Kernel nie ma filesystemu dyskowego, wiec drzewo jest wirtualne
   i zyje w RAM: katalogi /, /bin, /usr/bin, /etc, /home/armani,
   /root, /var/log, /proc, /dev, /opt, /usr/share/applications.
   Programy sa schowane w folderach (/bin = systemowe kernela,
   /usr/bin = pakiety getit), pulpit pokazuje tylko ikony
   aplikacji z /usr/share/applications. Pliki wirtualne maja
   prawdziwa zawartosc generowana przez kernel (/etc/os-release,
   /proc/cpuinfo, /proc/meminfo, /var/log/audit.log). */

void kputs(const char *s);

/* Komendy: ls [sciezka], cd [sciezka], pwd, tree [sciezka],
   cat <plik>. Zwraca 1, jesli linia byla jedna z nich. */
int vfs_handle(const char *line);

/* Linie okna aplikacji GUI "Pliki" (menedzer plikow): drzewo
   folderow + zawartosc /bin. Zwraca liczbe linii. */
int vfs_gui_lines(char lines[][72], int max_lines);

/* Biezacy katalog shella (np. "/home/armani"). */
const char *vfs_cwd(void);
int vfs_list(const char *path, char names[][32], int max);

#endif
