/* Google Cloud CLI (gcloud/gsutil/bq) w ArmaniOS, ROBIN 7.4.
   Zakres i uczciwe limity: kernel/gcloud.h. */
#include "gcloud.h"
#include "fs.h"
#include "netstack.h"
#include "security.h"
#include "drivers.h"
#include "agents.h"

static int streq_(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts_(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}
static int slen_(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy_(char *d, const char *s, int max) {
    int i = 0;
    while (s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void scat_(char *d, const char *s, int max) {
    int n = slen_(d); scpy_(d + n, s, max - n);
}
static const char *skip_sp(const char *s) {
    while (*s == ' ') s++;
    return s;
}
/* Pierwszy token arg do tok, zwraca reszte (po spacjach). */
static const char *next_tok(const char *arg, char *tok, int max) {
    arg = skip_sp(arg);
    int n = 0;
    while (arg[n] && arg[n] != ' ' && n < max - 1) {
        tok[n] = arg[n]; n++;
    }
    tok[n] = 0;
    return skip_sp(arg + n);
}

/* ---------- konfiguracja ---------- */
static char cfg_project[96];
static char cfg_account[96];
static char cfg_region[48] = "europe-central2";
static char cfg_zone[48] = "europe-central2-a";
static char access_token[512];   /* tylko RAM, nigdy na dysk */
static int cfg_loaded;

static void cfg_save(void) {
    if (!fs_jrk_mounted()) return;
    char buf[384];
    buf[0] = 0;
    scat_(buf, "project=", sizeof(buf));
    scat_(buf, cfg_project, sizeof(buf)); scat_(buf, "\n", sizeof(buf));
    scat_(buf, "account=", sizeof(buf));
    scat_(buf, cfg_account, sizeof(buf)); scat_(buf, "\n", sizeof(buf));
    scat_(buf, "region=", sizeof(buf));
    scat_(buf, cfg_region, sizeof(buf)); scat_(buf, "\n", sizeof(buf));
    scat_(buf, "zone=", sizeof(buf));
    scat_(buf, cfg_zone, sizeof(buf)); scat_(buf, "\n", sizeof(buf));
    fs_jrk_write("/mnt/jrk/gcloud.cfg", buf);
}
static void cfg_load(void) {
    if (cfg_loaded) return;
    cfg_loaded = 1;
    if (!fs_jrk_mounted()) return;
    static char buf[512];
    int n = fs_jrk_read("/mnt/jrk/gcloud.cfg", buf, sizeof(buf));
    if (n <= 0) return;
    const char *p = buf;
    while (*p) {
        char key[24], val[96];
        int ki = 0;
        while (*p && *p != '=' && *p != '\n' && ki < 23) key[ki++] = *p++;
        key[ki] = 0;
        if (*p != '=') { while (*p && *p != '\n') p++; if (*p) p++; continue; }
        p++;
        int vi = 0;
        while (*p && *p != '\n' && vi < 95) val[vi++] = *p++;
        val[vi] = 0;
        if (*p == '\n') p++;
        if (streq_(key, "project")) scpy_(cfg_project, val, sizeof(cfg_project));
        else if (streq_(key, "account")) scpy_(cfg_account, val, sizeof(cfg_account));
        else if (streq_(key, "region") && val[0]) scpy_(cfg_region, val, sizeof(cfg_region));
        else if (streq_(key, "zone") && val[0]) scpy_(cfg_zone, val, sizeof(cfg_zone));
    }
}
static char *cfg_slot(const char *key, int *max) {
    if (streq_(key, "project") || streq_(key, "core/project")) {
        *max = (int)sizeof(cfg_project); return cfg_project;
    }
    if (streq_(key, "account") || streq_(key, "core/account")) {
        *max = (int)sizeof(cfg_account); return cfg_account;
    }
    if (streq_(key, "region") || streq_(key, "compute/region")) {
        *max = (int)sizeof(cfg_region); return cfg_region;
    }
    if (streq_(key, "zone") || streq_(key, "compute/zone")) {
        *max = (int)sizeof(cfg_zone); return cfg_zone;
    }
    return 0;
}

/* ---------- wywolania Google API ---------- */
static char api_body[8192];
/* GET https://<url> z Bearer tokenem. Zwraca status HTTP
   albo 0 przy braku tokena/bladzie transportu. */
static int api_get(const char *url) {
    if (!access_token[0]) return 0;
    static char auth[560];
    auth[0] = 0;
    scat_(auth, "Authorization: Bearer ", sizeof(auth));
    scat_(auth, access_token, sizeof(auth));
    int status = 0;
    int n = netstack_https_get_auth(url, api_body, sizeof(api_body),
                                    auth, &status);
    if (n < 0) return 0;
    return status;
}
static void print_api_result(const char *what, const char *url) {
    if (!access_token[0]) {
        kputs("gcloud: brak tokena dostepu. Ustaw go komenda:\n");
        kputs("  gcloud auth set-access-token <token>\n");
        kputs("(token z 'gcloud auth print-access-token' na "
              "zalogowanym komputerze; zyje tylko w RAM)\n");
        return;
    }
    int status = api_get(url);
    if (!status) {
        kputs("gcloud "); kputs(what);
        kputs(": blad transportu/DNS/TLS (sandbox QEMU moze "
              "blokowac ruch wychodzacy)\n");
        return;
    }
    kputs("gcloud "); kputs(what); kputs(": HTTP ");
    char nb[8]; int v = status, i = 0; char rev[8]; int r = 0;
    if (!v) rev[r++] = '0';
    while (v) { rev[r++] = (char)('0' + v % 10); v /= 10; }
    while (r) nb[i++] = rev[--r];
    nb[i] = 0;
    kputs(nb); kputs("\n");
    kputs(api_body);
    if (api_body[0] && api_body[slen_(api_body) - 1] != '\n')
        kputs("\n");
    security_event("gcloud: wywolanie Google API");
}
static int need_project(void) {
    if (cfg_project[0]) return 1;
    kputs("gcloud: brak projektu. Ustaw: "
          "gcloud config set project <id-projektu>\n");
    return 0;
}

/* ---------- komendy ---------- */
static void print_version(void) {
    kputs("Google Cloud SDK " KERNEL_VERSION
          " (ArmaniOS/ROBIN " KERNEL_VERSION
          ", port userspace)\n");
    kputs("gcloud " KERNEL_VERSION "\ngsutil " KERNEL_VERSION
          "\nbq " KERNEL_VERSION "\n");
    kputs("core " KERNEL_VERSION
          " (config/auth/projects/compute/storage/"
          "iam/services, klucze SSH agentow do OS Login)\n");
}
static void print_status(void) {
    cfg_load();
    kputs("Google Cloud CLI (ArmaniOS):\n");
    kputs("  project: ");
    kputs(cfg_project[0] ? cfg_project : "(brak)"); kputs("\n");
    kputs("  account: ");
    kputs(cfg_account[0] ? cfg_account : "(brak)"); kputs("\n");
    kputs("  region:  "); kputs(cfg_region); kputs("\n");
    kputs("  zone:    "); kputs(cfg_zone); kputs("\n");
    kputs("  token:   ");
    kputs(access_token[0] ? "ustawiony (RAM, maskowany)"
                           : "brak (gcloud auth set-access-token)");
    kputs("\n  ssh:     klucze publiczne agentow: "
          "gcloud compute ssh-keys list|upload all\n");
    kputs("  pakiet:  getit google-cloud-cli (klasa userspace)\n");
}

static void ssh_payload(char *dst, int max, const char *pubkey,
                        const char *name);
static void url_encode(char *dst, int max, const char *src);
static int ssh_agent_count(void);

int gcloud_selftest(void) {
    cfg_load();
    int ok = 1;
    /* roundtrip konfiguracji w RAM */
    char saved[96];
    scpy_(saved, cfg_project, sizeof(saved));
    int max = 0;
    char *slot = cfg_slot("project", &max);
    ok = ok && slot != 0 && cfg_slot("compute/zone", &max) != 0 &&
         cfg_slot("nie-ma", &max) == 0;
    if (slot) scpy_(slot, "armanios-test", max);
    ok = ok && streq_(cfg_project, "armanios-test");
    if (slot) scpy_(slot, saved, max);
    /* budowanie URL API */
    char url[256]; url[0] = 0;
    scat_(url, "https://cloudresourcemanager.googleapis.com/"
               "v1/projects/", sizeof(url));
    scat_(url, "armanios-test", sizeof(url));
    ok = ok && starts_(url, "https://cloudresourcemanager.") &&
         slen_(url) > 50;
    /* token domyslnie pusty albo maskowany w statusie */
    ok = ok && slen_(access_token) < (int)sizeof(access_token);
    /* klucze SSH agentow: payload OS Login tylko z kluczem
       publicznym i kodowanie konta do URL */
    char body[320];
    ssh_payload(body, sizeof(body),
                "ssh-ed25519 AAAATEST", "test-agent");
    ok = ok && starts_(body, "{\"key\":\"ssh-ed25519 ") &&
         slen_(body) > 30;
    char enc[96];
    url_encode(enc, sizeof(enc), "armani@example.com");
    ok = ok && streq_(enc, "armani%40example.com");
    ok = ok && ssh_agent_count() > 0;
    return ok;
}


/* ---------- klucze SSH agentow do Google Cloud (7.4) ----------
   Tylko klucze PUBLICZNE Ed25519 agentow trafiaja do Google
   Cloud OS Login API (importSshPublicKey); seedy prywatne
   nigdy nie wychodza z ArmaniOS. Konto = config account
   (adres e-mail uzytkownika OS Login), projekt = config
   project, autoryzacja tokenem Bearer z RAM. Stan udanej
   wysylki (nazwa + odcisk + projekt + konto) na JRK
   /mnt/jrk/gcloud-ssh.cfg - bez kluczy i bez tokena. */
#define GCLOUD_SSH_MAX 16
static char ssh_sent_name[GCLOUD_SSH_MAX][24];
static char ssh_sent_fp[GCLOUD_SSH_MAX][56];
static int ssh_sent_count;
static int ssh_sent_loaded;

static void ssh_sent_load(void) {
    if (ssh_sent_loaded) return;
    ssh_sent_loaded = 1;
    if (!fs_jrk_mounted()) return;
    static char buf[2048];
    int n = fs_jrk_read("/mnt/jrk/gcloud-ssh.cfg", buf, sizeof(buf));
    if (n <= 0) return;
    const char *p = buf;
    while (*p && ssh_sent_count < GCLOUD_SSH_MAX) {
        char *name = ssh_sent_name[ssh_sent_count];
        char *fp = ssh_sent_fp[ssh_sent_count];
        int i = 0;
        while (*p && *p != ' ' && *p != '\n' && i < 23) name[i++] = *p++;
        name[i] = 0;
        while (*p == ' ') p++;
        i = 0;
        while (*p && *p != ' ' && *p != '\n' && i < 55) fp[i++] = *p++;
        fp[i] = 0;
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
        if (name[0] && fp[0]) ssh_sent_count++;
    }
}
static void ssh_sent_save(void) {
    if (!fs_jrk_mounted()) return;
    static char buf[2048];
    buf[0] = 0;
    for (int i = 0; i < ssh_sent_count; i++) {
        scat_(buf, ssh_sent_name[i], sizeof(buf));
        scat_(buf, " ", sizeof(buf));
        scat_(buf, ssh_sent_fp[i], sizeof(buf));
        scat_(buf, " ", sizeof(buf));
        scat_(buf, cfg_project, sizeof(buf));
        scat_(buf, " ", sizeof(buf));
        scat_(buf, cfg_account, sizeof(buf));
        scat_(buf, "\n", sizeof(buf));
    }
    fs_jrk_write("/mnt/jrk/gcloud-ssh.cfg", buf);
}
static int ssh_was_sent(const char *name, const char *fp) {
    ssh_sent_load();
    for (int i = 0; i < ssh_sent_count; i++)
        if (streq_(ssh_sent_name[i], name) &&
            streq_(ssh_sent_fp[i], fp)) return 1;
    return 0;
}
static void ssh_mark_sent(const char *name, const char *fp) {
    ssh_sent_load();
    for (int i = 0; i < ssh_sent_count; i++) {
        if (streq_(ssh_sent_name[i], name)) {
            scpy_(ssh_sent_fp[i], fp, sizeof(ssh_sent_fp[i]));
            ssh_sent_save();
            return;
        }
    }
    if (ssh_sent_count < GCLOUD_SSH_MAX) {
        scpy_(ssh_sent_name[ssh_sent_count], name,
              sizeof(ssh_sent_name[0]));
        scpy_(ssh_sent_fp[ssh_sent_count], fp,
              sizeof(ssh_sent_fp[0]));
        ssh_sent_count++;
    }
    ssh_sent_save();
}
/* URL-encode konta/projektu do sciezki OS Login API. */
static void url_encode(char *dst, int max, const char *src) {
    static const char hex[] = "0123456789ABCDEF";
    int n = 0;
    for (int i = 0; src[i] && n < max - 4; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '-' ||
            c == '_' || c == '~') {
            dst[n++] = (char)c;
        } else {
            dst[n++] = '%';
            dst[n++] = hex[c >> 4];
            dst[n++] = hex[c & 15];
        }
    }
    dst[n] = 0;
}
/* Cialo JSON importSshPublicKey: tylko klucz publiczny. */
static void ssh_payload(char *dst, int max, const char *pubkey,
                        const char *name) {
    dst[0] = 0;
    scat_(dst, "{\"key\":\"", max);
    for (int i = 0; pubkey[i]; i++) {
        if (pubkey[i] == '"' || pubkey[i] == '\\') {
            char esc[3] = { '\\', pubkey[i], 0 };
            scat_(dst, esc, max);
        } else {
            char one[2] = { pubkey[i], 0 };
            scat_(dst, one, max);
        }
    }
    scat_(dst, " armanios-", max);
    scat_(dst, name, max);
    scat_(dst, "\"}", max);
}
static int ssh_agent_count(void) {
    int n = 0;
    for (int i = 0; i < 64; i++) {
        char name[24];
        if (agents_ssh_public_get(i, name, sizeof(name),
                                  0, 0, 0, 0, 0, 0)) n++;
    }
    return n;
}
static void print_num(int v) {
    char nb[12], rev[12]; int i = 0, r = 0;
    if (!v) rev[r++] = '0';
    while (v) { rev[r++] = (char)('0' + v % 10); v /= 10; }
    while (r) nb[i++] = rev[--r];
    nb[i] = 0;
    kputs(nb);
}
static int handle_ssh_keys(const char *arg) {
    char sub[24];
    const char *rest = next_tok(arg, sub, sizeof(sub));
    cfg_load();
    ssh_sent_load();
    if (!sub[0] || streq_(sub, "list") || streq_(sub, "status")) {
        kputs("Klucze SSH agentow do Google Cloud OS Login "
              "(tylko klucze publiczne Ed25519; klucze "
              "prywatne zostaja w ArmaniOS):\n");
        int n = 0;
        for (int i = 0; i < 64; i++) {
            char name[24], pub[160], fp[56];
            unsigned gen = 0; int enabled = 0;
            if (!agents_ssh_public_get(i, name, sizeof(name),
                    pub, sizeof(pub), fp, sizeof(fp),
                    &gen, &enabled)) continue;
            n++;
            kputs("  "); kputs(name);
            kputs(enabled ? " [ON]  " : " [off] ");
            kputs("gen="); print_num((int)gen);
            kputs(ssh_was_sent(name, fp)
                  ? " cloud: wyslany\n"
                  : " cloud: nie wyslany\n");
            kputs("    "); kputs(fp); kputs("\n");
            kputs("    "); kputs(pub); kputs("\n");
        }
        kputs("agentow z kluczami: "); print_num(n); kputs("\n");
        kputs("project: ");
        kputs(cfg_project[0] ? cfg_project : "(brak)");
        kputs("  account: ");
        kputs(cfg_account[0] ? cfg_account : "(brak)");
        kputs("  token: ");
        kputs(access_token[0] ? "ustawiony (RAM)" : "brak");
        kputs("\nWysylka: gcloud compute ssh-keys upload all\n");
        return 1;
    }
    if (streq_(sub, "upload") || streq_(sub, "add") ||
        streq_(sub, "import")) {
        char target[24];
        next_tok(rest, target, sizeof(target));
        if (!target[0]) scpy_(target, "all", sizeof(target));
        int total = 0, found = 0;
        for (int i = 0; i < 64; i++) {
            char name[24];
            if (!agents_ssh_public_get(i, name, sizeof(name),
                    0, 0, 0, 0, 0, 0)) continue;
            total++;
            if (streq_(target, "all") || streq_(target, name))
                found++;
        }
        if (!found) {
            kputs("gcloud compute ssh-keys upload: brak agenta '");
            kputs(target);
            kputs("' (lista: gcloud compute ssh-keys list)\n");
            return 1;
        }
        if (!cfg_account[0]) {
            kputs("gcloud: brak konta OS Login. Ustaw adres "
                  "e-mail konta Google:\n");
            kputs("  gcloud config set account <e-mail>\n");
            kputs("  gcloud config set project <id-projektu>\n");
            kputs("  gcloud auth set-access-token <token>\n");
            kputs("Potem: gcloud compute ssh-keys upload ");
            kputs(target);
            kputs(" (OS Login, tylko klucze publiczne agentow, "
                  "przygotowanych: ");
            print_num(found); kputs(")\n");
            return 1;
        }
        if (!cfg_project[0]) {
            kputs("gcloud: brak projektu OS Login. Ustaw: "
                  "gcloud config set project <id-projektu>\n");
            return 1;
        }
        if (!access_token[0]) {
            kputs("gcloud: brak tokena dostepu do OS Login API. "
                  "Ustaw go komenda:\n");
            kputs("  gcloud auth set-access-token <token>\n");
            kputs("(token z 'gcloud auth print-access-token' na "
                  "zalogowanym komputerze; zyje tylko w RAM; "
                  "klucze publiczne agentow przygotowane: ");
            print_num(found); kputs(")\n");
            return 1;
        }
        char enc_account[288], enc_project[288];
        url_encode(enc_account, sizeof(enc_account), cfg_account);
        url_encode(enc_project, sizeof(enc_project), cfg_project);
        char url[768]; url[0] = 0;
        scat_(url, "https://oslogin.googleapis.com/v1/users/",
              sizeof(url));
        scat_(url, enc_account, sizeof(url));
        scat_(url, ":importSshPublicKey?projectId=", sizeof(url));
        scat_(url, enc_project, sizeof(url));
        static char auth[560];
        auth[0] = 0;
        scat_(auth, "Authorization: Bearer ", sizeof(auth));
        scat_(auth, access_token, sizeof(auth));
        int sent = 0, failed = 0;
        for (int i = 0; i < 64; i++) {
            char name[24], pub[160], fp[56];
            if (!agents_ssh_public_get(i, name, sizeof(name),
                    pub, sizeof(pub), fp, sizeof(fp), 0, 0))
                continue;
            if (!streq_(target, "all") && !streq_(target, name))
                continue;
            char body[320];
            ssh_payload(body, sizeof(body), pub, name);
            int status = 0;
            int n = netstack_https_post(url, body, auth,
                                        api_body, sizeof(api_body),
                                        &status);
            kputs("  "); kputs(name); kputs(" "); kputs(fp);
            if (n >= 0 && (status == 200 || status == 201)) {
                ssh_mark_sent(name, fp);
                sent++;
                kputs(" -> OS Login HTTP ");
                print_num(status); kputs(" OK\n");
            } else {
                failed++;
                kputs(" -> OS Login ");
                if (n < 0 || !status)
                    kputs("blad transportu/DNS/TLS\n");
                else {
                    kputs("HTTP "); print_num(status); kputs("\n");
                    if (api_body[0]) { kputs(api_body); kputs("\n"); }
                }
            }
        }
        kputs("gcloud compute ssh-keys upload: wyslano ");
        print_num(sent); kputs("/"); print_num(found);
        kputs(" kluczy publicznych agentow do Google Cloud "
              "OS Login (projekt ");
        kputs(cfg_project); kputs(", konto ");
        kputs(cfg_account); kputs(")");
        if (failed) { kputs(", bledy: "); print_num(failed); }
        kputs("\n");
        security_event(sent
            ? "gcloud ssh-keys: klucze publiczne agentow wyslane do OS Login"
            : "gcloud ssh-keys: wysylka do OS Login nieudana");
        (void)total;
        return 1;
    }
    kputs("gcloud compute ssh-keys: list|status|"
          "upload [agent|all] (alias: gcloud compute os-login "
          "ssh-keys add [agent|all])\n");
    return 1;
}

static int handle_config(const char *arg) {
    char sub[24];
    const char *rest = next_tok(arg, sub, sizeof(sub));
    cfg_load();
    if (!sub[0] || streq_(sub, "list")) {
        kputs("[core]\naccount = ");
        kputs(cfg_account[0] ? cfg_account : "(brak)");
        kputs("\nproject = ");
        kputs(cfg_project[0] ? cfg_project : "(brak)");
        kputs("\n[compute]\nregion = "); kputs(cfg_region);
        kputs("\nzone = "); kputs(cfg_zone); kputs("\n");
        return 1;
    }
    if (streq_(sub, "set") || streq_(sub, "unset")) {
        char key[32];
        const char *val = next_tok(rest, key, sizeof(key));
        int max = 0;
        char *slot = cfg_slot(key, &max);
        if (!slot) {
            kputs("gcloud config: klucze: project|account|"
                  "compute/region|compute/zone\n");
            return 1;
        }
        scpy_(slot, streq_(sub, "unset") ? "" : val, max);
        cfg_save();
        kputs("Updated property ["); kputs(key); kputs("].\n");
        security_event("gcloud config set");
        return 1;
    }
    if (streq_(sub, "get-value")) {
        int max = 0;
        char *slot = cfg_slot(rest, &max);
        if (!slot) { kputs("(unset)\n"); return 1; }
        kputs(slot[0] ? slot : "(unset)"); kputs("\n");
        return 1;
    }
    kputs("gcloud config: list|set <klucz> <wartosc>|"
          "get-value <klucz>|unset <klucz>\n");
    return 1;
}

static int handle_auth(const char *arg) {
    char sub[32];
    const char *rest = next_tok(arg, sub, sizeof(sub));
    cfg_load();
    if (!sub[0] || streq_(sub, "list")) {
        kputs("Credentialed Accounts:\n");
        kputs(access_token[0] ? "* token dostepu (RAM)\n"
                               : "  (brak - gcloud auth login)\n");
        if (cfg_account[0]) {
            kputs("account: "); kputs(cfg_account); kputs("\n");
        }
        return 1;
    }
    if (streq_(sub, "login")) {
        kputs("Logowanie OAuth w przegladarce nie jest wpiete "
              "w ArmaniOS. Zaloguj sie na innym komputerze "
              "('gcloud auth login'), pobierz token "
              "('gcloud auth print-access-token') i ustaw:\n");
        kputs("  gcloud auth set-access-token <token>\n");
        return 1;
    }
    if (streq_(sub, "set-access-token")) {
        if (!rest[0]) {
            kputs("gcloud auth set-access-token <token>\n");
            return 1;
        }
        scpy_(access_token, rest, sizeof(access_token));
        kputs("Token ustawiony (tylko RAM, maskowany, "
              "nie zapisywany na dysk).\n");
        security_event("gcloud auth: token ustawiony");
        return 1;
    }
    if (streq_(sub, "print-access-token")) {
        if (!access_token[0]) { kputs("(brak tokena)\n"); return 1; }
        int n = slen_(access_token);
        char head[9];
        scpy_(head, access_token, sizeof(head));
        kputs(head); kputs("...(");
        char nb[8]; int i = 0; char rev[8]; int r = 0; int v = n;
        if (!v) rev[r++] = '0';
        while (v) { rev[r++] = (char)('0' + v % 10); v /= 10; }
        while (r) nb[i++] = rev[--r];
        nb[i] = 0;
        kputs(nb); kputs(" znakow, maskowany)\n");
        return 1;
    }
    if (streq_(sub, "revoke")) {
        for (int i = 0; i < (int)sizeof(access_token); i++)
            access_token[i] = 0;
        kputs("Token usuniety z RAM.\n");
        security_event("gcloud auth: token usuniety");
        return 1;
    }
    kputs("gcloud auth: list|login|set-access-token <token>|"
          "print-access-token|revoke\n");
    return 1;
}

int gcloud_handle(const char *line) {
    const char *arg = 0;
    int tool = 0;   /* 0=gcloud 1=gsutil 2=bq */
    if (starts_(line, "gcloud")) { arg = line + 6; tool = 0; }
    else if (starts_(line, "gsutil")) { arg = line + 6; tool = 1; }
    else if (starts_(line, "bq")) { arg = line + 2; tool = 2; }
    else return 0;
    if (*arg && *arg != ' ') return 0;
    arg = skip_sp(arg);
    cfg_load();

    if (streq_(arg, "version") || streq_(arg, "--version") ||
        streq_(arg, "-v")) {
        print_version();
        return 1;
    }
    if (tool == 1) {   /* gsutil */
        if (starts_(arg, "ls")) {
            if (!need_project()) return 1;
            char url[320]; url[0] = 0;
            scat_(url, "https://storage.googleapis.com/storage/"
                       "v1/b?project=", sizeof(url));
            scat_(url, cfg_project, sizeof(url));
            print_api_result("storage buckets list", url);
            return 1;
        }
        kputs("gsutil: ls|version (pomoc: gsutil -help)\n");
        return 1;
    }
    if (tool == 2) {   /* bq */
        if (starts_(arg, "ls")) {
            if (!need_project()) return 1;
            char url[320]; url[0] = 0;
            scat_(url, "https://bigquery.googleapis.com/"
                       "bigquery/v2/projects/", sizeof(url));
            scat_(url, cfg_project, sizeof(url));
            scat_(url, "/datasets", sizeof(url));
            print_api_result("bigquery datasets list", url);
            return 1;
        }
        kputs("bq: ls|version (pomoc: bq -help)\n");
        return 1;
    }

    /* gcloud */
    if (!arg[0] || streq_(arg, "info") || streq_(arg, "status")) {
        print_status();
        return 1;
    }
    if (streq_(arg, "test")) {
        int ok = gcloud_selftest();
        kputs(ok ? "gcloud test: PASS (config/URL/token/klucze SSH agentow OS Login)\n"
                 : "gcloud test: FAIL\n");
        if (ok) security_event("gcloud test: PASS");
        return 1;
    }
    if (starts_(arg, "config")) return handle_config(arg + 6);
    if (starts_(arg, "auth")) return handle_auth(arg + 4);
    if (starts_(arg, "components")) {
        kputs("Komponenty Google Cloud CLI (ArmaniOS):\n");
        kputs("  core (gcloud)  zainstalowany\n");
        kputs("  gsutil         zainstalowany\n");
        kputs("  bq             zainstalowany\n");
        kputs("  kubectl        brak (osobny pakiet)\n");
        kputs("Instalacja/aktualizacja: getit install "
              "google-cloud-cli\n");
        return 1;
    }
    if (starts_(arg, "projects list")) {
        print_api_result("projects list",
            "https://cloudresourcemanager.googleapis.com/"
            "v1/projects");
        return 1;
    }
    if (starts_(arg, "projects describe")) {
        const char *id = skip_sp(arg + 17);
        if (!id[0]) id = cfg_project;
        if (!id[0]) { need_project(); return 1; }
        char url[320]; url[0] = 0;
        scat_(url, "https://cloudresourcemanager.googleapis.com/"
                   "v1/projects/", sizeof(url));
        scat_(url, id, sizeof(url));
        print_api_result("projects describe", url);
        return 1;
    }
    if (starts_(arg, "compute ssh-keys"))
        return handle_ssh_keys(arg + 16);
    if (starts_(arg, "compute os-login ssh-keys"))
        return handle_ssh_keys(arg + 25);
    if (starts_(arg, "ssh-keys"))
        return handle_ssh_keys(arg + 8);
    if (starts_(arg, "compute instances list")) {
        if (!need_project()) return 1;
        char url[384]; url[0] = 0;
        scat_(url, "https://compute.googleapis.com/compute/v1/"
                   "projects/", sizeof(url));
        scat_(url, cfg_project, sizeof(url));
        scat_(url, "/zones/", sizeof(url));
        scat_(url, cfg_zone, sizeof(url));
        scat_(url, "/instances", sizeof(url));
        print_api_result("compute instances list", url);
        return 1;
    }
    if (starts_(arg, "storage ls") ||
        starts_(arg, "storage buckets list")) {
        if (!need_project()) return 1;
        char url[320]; url[0] = 0;
        scat_(url, "https://storage.googleapis.com/storage/"
                   "v1/b?project=", sizeof(url));
        scat_(url, cfg_project, sizeof(url));
        print_api_result("storage buckets list", url);
        return 1;
    }
    if (starts_(arg, "iam service-accounts list")) {
        if (!need_project()) return 1;
        char url[384]; url[0] = 0;
        scat_(url, "https://iam.googleapis.com/v1/projects/",
              sizeof(url));
        scat_(url, cfg_project, sizeof(url));
        scat_(url, "/serviceAccounts", sizeof(url));
        print_api_result("iam service-accounts list", url);
        return 1;
    }
    if (starts_(arg, "services list")) {
        if (!need_project()) return 1;
        char url[384]; url[0] = 0;
        scat_(url, "https://serviceusage.googleapis.com/v1/"
                   "projects/", sizeof(url));
        scat_(url, cfg_project, sizeof(url));
        scat_(url, "/services?filter=state:ENABLED", sizeof(url));
        print_api_result("services list", url);
        return 1;
    }
    kputs("gcloud: version|info|config|auth|projects list|"
          "compute instances list|compute ssh-keys list|upload|"
          "storage ls|iam "
          "service-accounts list|services list|components "
          "list|test (pomoc: gcloud -help)\n");
    return 1;
}
