#ifndef HOOD_H
#define HOOD_H

/* HOOD - program startowy ArmaniOS w stylu GRUB.
   Bootloader HOOD (BIOS/UEFI) pokazuje menu wyboru wpisu,
   a komenda "hood" w shellu pokazuje to, co firmware widzialo
   przy starcie: typ bootu, dyski i wpisy menu.
   hood w shellu raportuje dane z bootinfo; dysk ATA wykrywa
   osobno sterownik ata (tylko IDENTIFY, patrz drivers.c). */

/* Obsluga komendy "hood ...". Zwraca 1, jesli linia byla komenda hood. */
int hood_handle(const char *line);

#endif
