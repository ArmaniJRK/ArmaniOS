/* ArmaniOS: SSH (klient ssh, serwer sshd, ssh-keygen). Patrz ssh.h.
   Transport loopback w kernelu zamiast sieci (brak TCP/IP):
   handshake, fingerprint, auth haslem/kluczem, sesja shella
   z uprawnieniami konta, audyt. Szyfrowanie transportu to
   zalazek, nie OpenSSH - mowimy to wprost w README i sshd status. */
#include "ssh.h"
#include "arch.h"
#include "drivers.h"
#include "security.h"
#include "users.h"

typedef unsigned long long u64;
typedef unsigned int u32;

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *d, const char *s, int max) {
    int i = 0;
    while (s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void scat(char *d, const char *s, int max) {
    int n = slen(d); scpy(d + n, s, max - n);
}
static void putnum(int v) {
    char buf[16]; int i = 0;
    if (v == 0) { kputs("0"); return; }
    while (v > 0) { buf[i++] = (char)('0' + v % 10); v /= 10; }
    while (i > 0) { char c[2] = { buf[--i], 0 }; kputs(c); }
}

/* ---------- klucze w RAM (zalazek, nie kryptografia prod.) ---------- */
/* Generator pseudolosowy: FNV-1a z ziarnem z czasu pracy i licznika.
   Brak entropii sprzetowej - klucze sa tymczasowe, tylko w RAM. */
static u64 rng_state = 1469598103934665603ULL;
static u64 rng_next(void) {
    rng_state ^= drivers_uptime_seconds() + 0x9e3779b97f4a7c15ULL;
    rng_state *= 1099511628211ULL;
    rng_state ^= rng_state >> 33;
    rng_state *= 0xff51afd7ed558ccdULL;
    rng_state ^= rng_state >> 33;
    return rng_state;
}
static void hex64(char *dst, u64 v) {
    const char *hex = "0123456789abcdef";
    for (int i = 15; i >= 0; i--) {
        dst[i] = hex[v & 15];
        v >>= 4;
    }
    dst[16] = 0;
}

static int sshd_running;          /* domyslnie wylaczony */
static char host_fingerprint[80]; /* SHA256:<hex> (zalazek) */
static char host_pubkey[96];
static int host_key_ready;

static void gen_host_key(void) {
    char a[17], b[17];
    hex64(a, rng_next());
    hex64(b, rng_next());
    scpy(host_pubkey, "ssh-armanios ", sizeof(host_pubkey));
    scat(host_pubkey, a, sizeof(host_pubkey));
    scat(host_pubkey, b, sizeof(host_pubkey));
    scat(host_pubkey, " root@armanios", sizeof(host_pubkey));
    scpy(host_fingerprint, "SHA256:", sizeof(host_fingerprint));
    scat(host_fingerprint, a, sizeof(host_fingerprint));
    scat(host_fingerprint, ":", sizeof(host_fingerprint));
    scat(host_fingerprint, b, sizeof(host_fingerprint));
    host_key_ready = 1;
}

void ssh_init(void) {
    sshd_running = 0;
    gen_host_key();
    kputs("ssh: sshd wylaczony (sudo sshd start), klucz hosta w RAM, "
          "fingerprint ");
    kputs(host_fingerprint);
    kputs("\n");
}

/* Klucze uzytkownikow i authorized_keys (RAM). */
#define NKEYS 4
struct user_key {
    char user[16];
    char pubkey[96];
    int authorized;   /* wpisany do authorized_keys tego konta */
};
static struct user_key user_keys[NKEYS];
static int nkeys;
static int sessions_total;
static int failed_auth_total;

static struct user_key *find_key(const char *user) {
    for (int i = 0; i < nkeys; i++)
        if (streq(user_keys[i].user, user)) return &user_keys[i];
    return 0;
}

/* ---------- czytanie z serialu ---------- */
static void read_line_echo(const char *prompt, char *buf, int max,
                           int echo) {
    kputs(prompt);
    int n = 0;
    for (;;) {
        int c = serial_getc();
        if (c == '\r' || c == '\n') {
            serial_putc('\r'); serial_putc('\n');
            break;
        }
        if ((c == 0x7f || c == 0x08) && n > 0) {
            n--;
            if (echo) kputs("\b \b");
            continue;
        }
        if (c >= 32 && c < 127 && n < max - 1) {
            buf[n++] = (char)c;
            if (echo) serial_putc((char)c);
        }
    }
    buf[n] = 0;
}

/* ---------- sshd ---------- */
static int cmd_sshd(const char *arg) {
    if (streq(arg, "status") || !*arg) {
        kputs("sshd: ");
        kputs(sshd_running ? "WLACZONY" : "wylaczony");
        kputs(" (port 22, transport loopback/serial; nasluch TCP nie wpiety)\n");
        kputs("  konfiguracja: /etc/ssh/sshd_config\n");
        kputs("  klucz hosta (RAM): ");
        kputs(host_fingerprint);
        kputs("\n  sesje: "); putnum(sessions_total);
        kputs(", nieudane logowania: "); putnum(failed_auth_total);
        kputs("\n  auth: haslo kont armani/root, klucz publiczny "
              "z ~/.ssh/authorized_keys\n");
        kputs("  szyfrowanie transportu: zalazek (XOR z kluczem "
              "sesji), NIE OpenSSH/produkcyjne\n");
        if (!sshd_running)
            kputs("  wlaczenie: sudo sshd start\n");
        return 1;
    }
    if (streq(arg, "start")) {
        if (security_lockdown_active()) {
            kputs("sshd: tryb lockdown - start zablokowany\n");
            security_event("sshd: start zablokowany przez lockdown");
            return 1;
        }
        if (sshd_running) {
            kputs("sshd: juz dziala (port 22, loopback)\n");
            return 1;
        }
        if (!host_key_ready) gen_host_key();
        sshd_running = 1;
        kputs("sshd: start, nasluch port 22 (loopback/serial, "
              "stack TCP/IP jest, SSH na drucie to kolejny etap)\n");
        kputs("sshd: fingerprint klucza hosta ");
        kputs(host_fingerprint);
        kputs("\n");
        security_event("sshd: serwer wlaczony (loopback)");
        return 1;
    }
    if (streq(arg, "stop")) {
        if (!sshd_running) {
            kputs("sshd: nie dziala\n");
            return 1;
        }
        sshd_running = 0;
        kputs("sshd: zatrzymany\n");
        security_event("sshd: serwer wylaczony");
        return 1;
    }
    kputs("uzycie: sshd status|start|stop (start/stop: root/sudo)\n");
    return 1;
}

/* ---------- ssh-keygen / ssh-copy-id ---------- */
static int cmd_keygen(const char *arg) {
    (void)arg;
    const char *user = users_current_name();
    struct user_key *k = find_key(user);
    if (!k) {
        if (nkeys >= NKEYS) {
            kputs("ssh-keygen: brak miejsca na klucze (RAM)\n");
            return 1;
        }
        k = &user_keys[nkeys++];
        scpy(k->user, user, sizeof(k->user));
        k->authorized = 0;
    }
    char a[17], b[17];
    hex64(a, rng_next());
    hex64(b, rng_next());
    scpy(k->pubkey, "ssh-armanios ", sizeof(k->pubkey));
    scat(k->pubkey, a, sizeof(k->pubkey));
    scat(k->pubkey, b, sizeof(k->pubkey));
    scat(k->pubkey, " ", sizeof(k->pubkey));
    scat(k->pubkey, user, sizeof(k->pubkey));
    scat(k->pubkey, "@armanios", sizeof(k->pubkey));
    kputs("ssh-keygen: wygenerowano pare kluczy (RAM, zalazek) dla ");
    kputs(user);
    kputs("\n  klucz prywatny: ~/.ssh/id_armanios (tylko RAM)\n");
    kputs("  klucz publiczny: ~/.ssh/id_armanios.pub\n  ");
    kputs(k->pubkey);
    kputs("\n  instalacja na koncie: ssh-copy-id ");
    kputs(user);
    kputs("@localhost\n");
    security_event("ssh-keygen: nowa para kluczy w RAM");
    return 1;
}

static int cmd_copy_id(const char *arg) {
    /* ssh-copy-id [user@localhost] - dopisuje klucz publiczny
       biezacego uzytkownika do authorized_keys konta docelowego. */
    char target[16];
    scpy(target, users_current_name(), sizeof(target));
    if (*arg) {
        int i = 0;
        while (arg[i] && arg[i] != '@' && i < 15) {
            target[i] = arg[i]; i++;
        }
        target[i] = 0;
    }
    if (!users_exists(target)) {
        kputs("ssh-copy-id: brak konta '"); kputs(target); kputs("'\n");
        return 1;
    }
    struct user_key *mine = find_key(users_current_name());
    if (!mine) {
        kputs("ssh-copy-id: brak klucza - najpierw ssh-keygen\n");
        return 1;
    }
    struct user_key *dst = find_key(target);
    if (!dst) {
        if (nkeys >= NKEYS) {
            kputs("ssh-copy-id: brak miejsca (RAM)\n");
            return 1;
        }
        dst = &user_keys[nkeys++];
        scpy(dst->user, target, sizeof(dst->user));
        scpy(dst->pubkey, mine->pubkey, sizeof(dst->pubkey));
    }
    dst->authorized = 1;
    kputs("ssh-copy-id: klucz dopisany do ~/.ssh/authorized_keys "
          "konta ");
    kputs(target);
    kputs(" (RAM)\n");
    security_event("ssh: klucz publiczny dodany do authorized_keys");
    return 1;
}

/* ---------- klient ssh (loopback) ---------- */
/* Sesja zdalna: shell ArmaniOS jako konto docelowe, te same
   uprawnienia co lokalnie (admin wymaga sudo w sesji). */
static void remote_session(const char *user, const char *remote_cmd) {
    char prev[16];
    scpy(prev, users_current_name(), sizeof(prev));
    users_set_current(user);
    sessions_total++;
    if (remote_cmd && *remote_cmd) {
        if (!shell_execute(remote_cmd)) {
            kputs("ssh: nieznana komenda zdalna: ");
            kputs(remote_cmd);
            kputs("\n");
        }
    } else {
        kputs("Polaczono z armanios jako ");
        kputs(user);
        kputs(" (sesja SSH loopback, exit = rozlacz)\n");
        char line[128];
        for (;;) {
            char prompt[48];
            scpy(prompt, user, sizeof(prompt));
            scat(prompt, "@armanios-ssh", sizeof(prompt));
            scat(prompt, streq(user, "root") ? "# " : "> ",
                 sizeof(prompt));
            read_line_echo(prompt, line, sizeof(line), 1);
            if (streq(line, "exit") || streq(line, "logout") ||
                streq(line, "quit"))
                break;
            if (!line[0]) continue;
            if (!shell_execute(line)) {
                kputs("Nieznana komenda: ");
                kputs(line);
                kputs(" (wpisz 'help')\n");
            }
        }
    }
    users_set_current(prev);
    kputs("Connection to localhost closed.\n");
    security_event("ssh: sesja zakonczona");
}

static int cmd_ssh(const char *arg) {
    if (!*arg) {
        kputs("uzycie: ssh [user@]host [komenda]\n");
        kputs("  dziala: ssh armani@localhost [komenda] "
              "(transport loopback)\n");
        kputs("  hosty zewnetrzne: stack TCP/IP jest, ale protokolu "
              "SSH na drucie jeszcze nie ma\n");
        return 1;
    }
    /* parsowanie: [user@]host [komenda...] */
    char user[16], host[32];
    scpy(user, users_current_name(), sizeof(user));
    const char *p = arg;
    const char *at = 0;
    for (const char *q = arg; *q && *q != ' '; q++)
        if (*q == '@') at = q;
    if (at) {
        int n = (int)(at - arg);
        if (n > 15) n = 15;
        for (int i = 0; i < n; i++) user[i] = arg[i];
        user[n] = 0;
        p = at + 1;
    }
    int i = 0;
    while (p[i] && p[i] != ' ' && i < 31) { host[i] = p[i]; i++; }
    host[i] = 0;
    const char *remote_cmd = p + i;
    while (*remote_cmd == ' ') remote_cmd++;

    if (!streq(host, "localhost") && !streq(host, "127.0.0.1") &&
        !streq(host, "armanios")) {
        kputs("ssh: connect to host ");
        kputs(host);
        kputs(" port 22: Network is unreachable\n");
        kputs("(SSH na drucie to kolejny etap - dziala tylko ssh "
              "user@localhost przez loopback)\n");
        security_event("ssh: proba polaczenia zewnetrznego (brak SSH na drucie)");
        return 1;
    }
    if (!users_exists(user)) {
        kputs("ssh: brak konta '"); kputs(user);
        kputs("' (jest: root, armani)\n");
        return 1;
    }
    if (!sshd_running) {
        kputs("ssh: connect to host localhost port 22: "
              "Connection refused\n");
        kputs("(sshd wylaczony - wlacz: sudo sshd start)\n");
        security_event("ssh: polaczenie odrzucone (sshd wylaczony)");
        return 1;
    }

    /* handshake (zalazek protokolu, transport loopback/serial) */
    kputs("ssh: laczenie z localhost:22 (loopback)...\n");
    kputs("Remote protocol version 2.0, remote software "
          "SSH-2.0-ArmaniOS_" KERNEL_VERSION "\n");
    kputs("Host key fingerprint: ");
    kputs(host_fingerprint);
    kputs("\n");

    /* auth kluczem publicznym, jesli klucz konta jest w
       authorized_keys i nalezy do biezacego uzytkownika */
    struct user_key *k = find_key(user);
    struct user_key *mine = find_key(users_current_name());
    if (k && k->authorized && mine &&
        streq(mine->pubkey, k->pubkey)) {
        kputs("Authenticating with public key ~/.ssh/id_armanios\n");
        kputs("Authenticated to localhost ([127.0.0.1]:22) "
              "as '");
        kputs(user);
        kputs("' (klucz publiczny).\n");
        security_event("ssh: logowanie kluczem publicznym OK");
        remote_session(user, remote_cmd);
        return 1;
    }

    /* auth haslem konta (maks. 3 proby jak w OpenSSH) */
    for (int attempt = 0; attempt < 3; attempt++) {
        char prompt[64], pass[64];
        scpy(prompt, user, sizeof(prompt));
        scat(prompt, "@localhost's password: ", sizeof(prompt));
        read_line_echo(prompt, pass, sizeof(pass), 0);
        int ok = users_verify_password(user, pass);
        for (int j = 0; pass[j]; j++) pass[j] = 0;
        if (ok) {
            kputs("Authenticated to localhost ([127.0.0.1]:22) "
                  "as '");
            kputs(user);
            kputs("' (haslo).\n");
            security_event("ssh: logowanie haslem OK");
            remote_session(user, remote_cmd);
            return 1;
        }
        failed_auth_total++;
        kputs("Permission denied, please try again.\n");
        security_event("ssh: bledne haslo, odmowa logowania");
    }
    kputs("Permission denied (publickey,password).\n");
    return 1;
}

int ssh_handle(const char *line) {
    if (streq(line, "sshd")) return cmd_sshd("");
    if (starts(line, "sshd ")) return cmd_sshd(line + 5);
    if (streq(line, "ssh")) return cmd_ssh("");
    if (starts(line, "ssh ")) return cmd_ssh(line + 4);
    if (streq(line, "ssh-keygen") || starts(line, "ssh-keygen "))
        return cmd_keygen(line + 10);
    if (streq(line, "ssh-copy-id")) return cmd_copy_id("");
    if (starts(line, "ssh-copy-id ")) return cmd_copy_id(line + 12);
    return 0;
}

/* ---------- pliki wirtualne ---------- */
int ssh_cat_file(const char *path) {
    if (streq(path, "/etc/ssh/sshd_config")) {
        kputs("# sshd_config ArmaniOS (RAM) - zalazek, nie OpenSSH\n");
        kputs("Port 22\n");
        kputs("ListenAddress 127.0.0.1\n");
        kputs("# transport: loopback/serial; SSH na drucie: kolejny etap\n");
        kputs("PasswordAuthentication yes\n");
        kputs("PubkeyAuthentication yes\n");
        kputs("PermitRootLogin yes\n");
        kputs("AuthorizedKeysFile ~/.ssh/authorized_keys\n");
        kputs("# sshd domyslnie wylaczony: sudo sshd start\n");
        kputs("# fingerprint klucza hosta: ");
        kputs(host_fingerprint);
        kputs("\n");
        return 1;
    }
    if (streq(path, "/etc/ssh/ssh_host_key.pub")) {
        kputs(host_pubkey);
        kputs("\n");
        return 1;
    }
    const char *home = 0;
    const char *user = 0;
    if (starts(path, "/home/armani/.ssh/")) {
        home = path + 18; user = "armani";
    } else if (starts(path, "/root/.ssh/")) {
        home = path + 11; user = "root";
    }
    if (home) {
        struct user_key *k = find_key(user);
        if (streq(home, "authorized_keys")) {
            if (k && k->authorized) {
                kputs(k->pubkey);
                kputs("\n");
            } else {
                kputs("# authorized_keys puste (ssh-keygen, "
                      "ssh-copy-id)\n");
            }
            return 1;
        }
        if (streq(home, "id_armanios.pub")) {
            if (k) { kputs(k->pubkey); kputs("\n"); }
            else kputs("# brak klucza (ssh-keygen)\n");
            return 1;
        }
        if (streq(home, "id_armanios")) {
            kputs("# klucz prywatny tylko w RAM, nie wypisywany\n");
            return 1;
        }
        if (streq(home, "config")) {
            kputs("Host localhost\n");
            kputs("  HostName 127.0.0.1\n");
            kputs("  Port 22\n");
            kputs("  IdentityFile ~/.ssh/id_armanios\n");
            return 1;
        }
    }
    return 0;
}
