#ifndef TASKS_H
#define TASKS_H
/* Zadania/procesy, menedzer urzadzen i transport sieciowy (1.1).
   Kernel jest jednordzeniowy i kooperacyjny: zadania systemowe to
   wpisy modelu procesow (PID/stan/priorytet), nie osobne watki. */
void kputs(const char *s);
int tasks_handle(const char *line);      /* ps/top/kill/taskmgr/devmgr */
int tasks_gui_lines(char lines[][72], int max);
int devices_gui_lines(char lines[][72], int max);
int tasks_count_running(void);
int tasks_selected_pid(void); /* zaznaczony proces GUI */
/* Transport: 0=http 1=https 2=tor */
int net_transport_handle(const char *args); /* net transport ... */
const char *net_transport_name(void);
int net_transport_is_tor(void);
#endif
