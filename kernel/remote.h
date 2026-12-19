#ifndef REMOTE_H
#define REMOTE_H
/* Programy zdalnego dostepu i USB (kernel 2.9):
   Remmina GUI (RDP/VNC/SSH/SPICE), PuTTY (SSH/telnet/serial),
   usb-modeswitch (tryby modemow USB), macchanger (MAC wlasnej
   karty, sudo + audyt), adb (Android Debug Bridge).
   UCZCIWIE: kernel nie ma stacku TCP/IP ani hosta USB dla
   urzadzen Android/modemow, wiec polaczenia sieciowe RDP/VNC/
   telnet i prawdziwe urzadzenia USB sa niedostepne - programy
   raportuja to wprost. Dziala: lista profili/sesji, SSH przez
   istniejacy transport loopback (ssh armani@localhost),
   zmiana MAC w rejestrze kernela (ifconfig ja widzi) z
   przywracaniem adresu stalego, reguly usb-modeswitch. */
void kputs(const char *s);
int remote_handle(const char *line);
int remmina_gui_lines(char lines[][72], int max_lines);
int putty_gui_lines(char lines[][72], int max_lines);
#endif
