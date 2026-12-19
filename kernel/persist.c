/* Trwalosc po instalacji (ROBIN 5.4) - patrz persist.h. */
#include "persist.h"
#include "fs.h"
#include "users.h"
#include "agents.h"
#include "desktop.h"
#include "drivers.h"
#include "locale.h"
#include "crypto.h"
#include "security.h"
#include "libs.h"
#include "selinux.h"

typedef unsigned int u32;
typedef unsigned long long u64;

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
static void num_str(char *dst, u64 v) {
    char tmp[24]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + (int)(v % 10)); v /= 10; }
    int i = 0; while (n) dst[i++] = tmp[--n]; dst[i] = 0;
}
static void hex64(char *dst, u64 v) {
    const char *H = "0123456789abcdef";
    for (int i = 15; i >= 0; i--) { dst[i] = H[v & 15]; v >>= 4; }
    dst[16] = 0;
}
static int parse_u64(const char *s, u64 *out) {
    u64 v = 0; int any = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (u64)(*s++ - '0'); any = 1; }
    if (!any) return 0;
    *out = v; return 1;
}
static int parse_hex64(const char *s, u64 *out) {
    u64 v = 0; int n = 0;
    while (n < 16) {
        char c = s[n]; int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        v = (v << 4) | (u64)d; n++;
    }
    if (n != 16) return 0;
    *out = v; return 1;
}
static u32 fnv(const char *s, int len) {
    u32 h = 2166136261u;
    for (int i = 0; i < len; i++) { h ^= (unsigned char)s[i]; h *= 16777619u; }
    return h;
}

static int persist_loading;
static int persist_loaded_once;

int persist_installed(void) { return fs_jrk_persistent(); }

/* ---------- zapis ---------- */
static char cfg_buf[8192];
static void cfg_line(const char *key, const char *val) {
    scat(cfg_buf, key, (int)sizeof(cfg_buf));
    scat(cfg_buf, "=", (int)sizeof(cfg_buf));
    scat(cfg_buf, val, (int)sizeof(cfg_buf));
    scat(cfg_buf, "\n", (int)sizeof(cfg_buf));
}
static void cfg_num(const char *key, u64 v) {
    char nb[24]; num_str(nb, v); cfg_line(key, nb);
}
static int cfg_finish_write(const char *path) {
    /* suma kontrolna wszystkiego przed linia checksum= */
    char nb[24]; num_str(nb, fnv(cfg_buf, slen(cfg_buf)));
    cfg_line("checksum", nb);
    return fs_jrk_write(path, cfg_buf) >= 0;
}

int persist_save(void) {
    if (persist_loading) return 0;
    if (!fs_jrk_mounted() || crypto_locked()) return 0;
    selinux_internal_set(1);
    /* system.cfg: konta, ustawienia */
    cfg_buf[0] = 0;
    cfg_line("format", "armanios-system-1");
    cfg_num("kernel", 55);
    cfg_line("current_user", users_current_name());
    for (int i = 0; i < users_count(); i++) {
        char name[24]; int uid, sudo; u64 hash;
        if (!users_get(i, name, sizeof(name), &uid, &sudo, &hash))
            continue;
        char line[96], nb[24], hb[20];
        line[0] = 0;
        scat(line, name, 96); scat(line, ":", 96);
        num_str(nb, (u64)uid); scat(line, nb, 96); scat(line, ":", 96);
        num_str(nb, (u64)sudo); scat(line, nb, 96); scat(line, ":", 96);
        hex64(hb, hash); scat(line, hb, 96);
        cfg_line("user", line);
    }
    cfg_line("language", locale_language_code());
    cfg_line("keyboard", locale_keyboard_code());
    cfg_line("timezone", drivers_timezone_name());
    cfg_num("wallpaper", (u64)desktop_wallpaper_on());
    {
        struct sound_info si; drivers_sound_info(&si);
        cfg_num("volume", (u64)si.volume);
        cfg_num("mute", (u64)si.muted);
    }
    cfg_num("startup_sound", (u64)drivers_startup_sound_enabled());
    cfg_num("shutdown_sound", (u64)drivers_shutdown_sound_enabled());
    cfg_line("brave_homepage", brave_homepage_url());
    cfg_num("brave_shields", (u64)brave_shields_on());
    cfg_num("brave_rewards", (u64)brave_rewards_on());
    cfg_num("brave_vpn", (u64)brave_vpn_on());
    cfg_num("brave_zoom", (u64)brave_zoom_pct());
    cfg_num("brave_bookmarks_bar", (u64)brave_bookmarks_bar_on());
    cfg_num("brave_default", (u64)brave_default_browser());
    cfg_line("brave_search", brave_search_engine_name());
    for (int i = 0; i < brave_bookmark_count(); i++)
        cfg_line("brave_bookmark", brave_bookmark_at(i));
    cfg_line("selinux_mode", selinux_config_mode_name());
    for (int i = 0; i < selinux_boolean_count(); i++) {
        char name[40]; int on;
        if (!selinux_boolean_get(i, name, sizeof(name), &on))
            continue;
        char line[64]; line[0] = 0;
        scat(line, name, 64); scat(line, ":", 64);
        scat(line, on ? "on" : "off", 64);
        cfg_line("selinux_boolean", line);
    }
    for (int i = 0; i < selinux_label_count(); i++) {
        char path[96], context[80]; int recursive;
        if (!selinux_label_get(i, path, sizeof(path), context,
                               sizeof(context), &recursive))
            continue;
        char line[192], nb[24]; line[0] = 0;
        scat(line, path, 192); scat(line, "|", 192);
        scat(line, context, 192); scat(line, "|", 192);
        num_str(nb, (u64)recursive); scat(line, nb, 192);
        cfg_line("selinux_file", line);
    }
    if (!cfg_finish_write("/mnt/jrk/system.cfg")) {
        selinux_internal_set(0);
        return 0;
    }
    /* agenci.cfg: rejestr agentow + klucze SSH Ed25519
       (publiczny jawny, seed prywatny zawiniety kluczem crypto)
       + dostawca/model (klucze API nigdy na dysk) */
    cfg_buf[0] = 0;
    cfg_line("format", "armanios-agenci-1");
    for (int i = 0; i < agents_export_count(); i++) {
        char name[24], kind[16];
        int role, enabled, builtin; unsigned perms;
        if (!agents_export_get(i, name, sizeof(name), kind,
                               sizeof(kind), &role, &enabled,
                               &perms, &builtin))
            continue;
        char line[128], nb[24];
        line[0] = 0;
        scat(line, name, 128); scat(line, "|", 128);
        scat(line, kind, 128); scat(line, "|", 128);
        num_str(nb, (u64)role); scat(line, nb, 128); scat(line, "|", 128);
        num_str(nb, (u64)enabled); scat(line, nb, 128); scat(line, "|", 128);
        num_str(nb, perms); scat(line, nb, 128); scat(line, "|", 128);
        num_str(nb, (u64)builtin); scat(line, nb, 128);
        cfg_line("agent", line);
    }
    for (int i = 0; i < agents_export_count(); i++) {
        char name[24], pub_b64[48], wrapped_b64[48];
        unsigned generation, created;
        unsigned char pub[32], wrapped[32];
        if (!agents_ssh_export_get(i, name, sizeof(name),
                                   &generation, &created,
                                   pub, wrapped))
            continue;
        lib_base64_encode(pub, 32, pub_b64, sizeof(pub_b64));
        lib_base64_encode(wrapped, 32, wrapped_b64,
                          sizeof(wrapped_b64));
        for (int j = 0; j < 32; j++) wrapped[j] = 0;
        char line[192], nb[24];
        line[0] = 0;
        scat(line, name, 192); scat(line, "|", 192);
        num_str(nb, generation); scat(line, nb, 192); scat(line, "|", 192);
        num_str(nb, created); scat(line, nb, 192); scat(line, "|", 192);
        scat(line, pub_b64, 192); scat(line, "|", 192);
        scat(line, wrapped_b64, 192);
        cfg_line("agent_ssh", line);
    }
    if (agents_provider_id_export()[0]) {
        cfg_line("provider", agents_provider_id_export());
        cfg_line("provider_model", agents_provider_model_export());
        cfg_line("provider_endpoint",
                 agents_provider_endpoint_export());
    }
    cfg_line("api_keys", "RAM-only-nigdy-na-dysk");
    cfg_line("agent_ssh_private", "seed-zawiniety-kluczem-crypto");
    if (!cfg_finish_write("/mnt/jrk/agenci.cfg")) {
        selinux_internal_set(0);
        return 0;
    }
    agents_ssh_mark_saved();
    fs_jrk_sync();
    selinux_internal_set(0);
    return 1;
}

/* ---------- odczyt ---------- */
static int cfg_verify(const char *buf, int len) {
    /* ostatnia linia checksum=<fnv poprzedzajacej tresci> */
    const char *ck = 0;
    for (int i = 0; i + 9 < len; i++)
        if (starts(buf + i, "checksum=") &&
            (i == 0 || buf[i - 1] == '\n'))
            ck = buf + i;
    if (!ck) return 0;
    u64 want;
    if (!parse_u64(ck + 9, &want)) return 0;
    return fnv(buf, (int)(ck - buf)) == (u32)want;
}
/* Kopiuj wartosc klucza z linii key=value do dst; 1 = znaleziono. */
static int cfg_get(const char *buf, const char *key, char *dst, int max) {
    int kl = slen(key);
    for (const char *p = buf; *p; p++) {
        if ((p == buf || p[-1] == '\n') && starts(p, key) &&
            p[kl] == '=') {
            const char *v = p + kl + 1;
            int i = 0;
            while (v[i] && v[i] != '\n' && i < max - 1) {
                dst[i] = v[i]; i++;
            }
            dst[i] = 0;
            return 1;
        }
    }
    return 0;
}
/* Iteracja po wszystkich liniach danego klucza. */
static const char *cfg_next(const char *buf, const char *from,
                            const char *key, char *dst, int max) {
    int kl = slen(key);
    for (const char *p = from; *p; p++) {
        if ((p == buf || p[-1] == '\n') && starts(p, key) &&
            p[kl] == '=') {
            const char *v = p + kl + 1;
            int i = 0;
            while (v[i] && v[i] != '\n' && i < max - 1) {
                dst[i] = v[i]; i++;
            }
            dst[i] = 0;
            while (*v && *v != '\n') v++;
            return *v ? v + 1 : v;
        }
    }
    return 0;
}
static int split_fields(char *line, char sep, char *fields[], int maxf) {
    int n = 0;
    fields[n++] = line;
    for (char *p = line; *p && n < maxf; p++)
        if (*p == sep) { *p = 0; fields[n++] = p + 1; }
    return n;
}

int persist_load(void) {
    if (!fs_jrk_mounted() || crypto_locked()) return 0;
    selinux_internal_set(1);
    static char buf[8192];
    int applied = 0;
    persist_loading = 1;
    int len = fs_jrk_read("/mnt/jrk/system.cfg", buf, sizeof(buf));
    if (len > 0 && cfg_verify(buf, len)) {
        char val[160];
        const char *from = buf;
        char line[128];
        while ((from = cfg_next(buf, from, "user", line,
                                sizeof(line))) != 0) {
            char *f[4];
            if (split_fields(line, ':', f, 4) != 4) continue;
            u64 uid, sudo, hash;
            if (parse_u64(f[1], &uid) && parse_u64(f[2], &sudo) &&
                parse_hex64(f[3], &hash))
                if (users_import(f[0], (int)uid, (int)sudo, hash))
                    applied++;
        }
        if (cfg_get(buf, "language", val, sizeof(val)))
            locale_language_set(val);
        if (cfg_get(buf, "keyboard", val, sizeof(val)))
            locale_keyboard_set(val);
        if (cfg_get(buf, "timezone", val, sizeof(val)))
            drivers_timezone_set(val);
        if (cfg_get(buf, "wallpaper", val, sizeof(val)))
            desktop_wallpaper_set(streq(val, "1"));
        if (cfg_get(buf, "volume", val, sizeof(val))) {
            u64 v; if (parse_u64(val, &v))
                drivers_sound_set_volume((int)v);
        }
        if (cfg_get(buf, "mute", val, sizeof(val)))
            drivers_sound_set_mute(streq(val, "1"));
        if (cfg_get(buf, "startup_sound", val, sizeof(val)))
            drivers_startup_sound_set_enabled(streq(val, "1"));
        if (cfg_get(buf, "shutdown_sound", val, sizeof(val)))
            drivers_shutdown_sound_set_enabled(streq(val, "1"));
        if (cfg_get(buf, "brave_homepage", val, sizeof(val)))
            brave_homepage_set(val);
        {
            int shields = 1, rewards = 0, vpn = 0, zoom = 100;
            int bar = 1, def = 0;
            char search[16]; search[0] = 0;
            u64 v;
            if (cfg_get(buf, "brave_shields", val, sizeof(val)))
                shields = streq(val, "1");
            if (cfg_get(buf, "brave_rewards", val, sizeof(val)))
                rewards = streq(val, "1");
            if (cfg_get(buf, "brave_vpn", val, sizeof(val)))
                vpn = streq(val, "1");
            if (cfg_get(buf, "brave_zoom", val, sizeof(val)) &&
                parse_u64(val, &v)) zoom = (int)v;
            if (cfg_get(buf, "brave_bookmarks_bar", val, sizeof(val)))
                bar = streq(val, "1");
            if (cfg_get(buf, "brave_default", val, sizeof(val)))
                def = streq(val, "1");
            cfg_get(buf, "brave_search", search, sizeof(search));
            brave_settings_import(shields, rewards, vpn, zoom, bar,
                                  def, search);
            const char *bf = buf;
            char bline[160];
            while ((bf = cfg_next(buf, bf, "brave_bookmark", bline,
                                  sizeof(bline))) != 0)
                brave_bookmark_import(bline);
        }
        if (cfg_get(buf, "selinux_mode", val, sizeof(val)))
            selinux_import_mode(val);
        {
            const char *sf = buf;
            char sline[224];
            while ((sf = cfg_next(buf, sf, "selinux_boolean",
                                  sline, sizeof(sline))) != 0) {
                char *f[2];
                if (split_fields(sline, ':', f, 2) == 2)
                    selinux_boolean_import(f[0],
                                           streq(f[1], "on"));
            }
            sf = buf;
            while ((sf = cfg_next(buf, sf, "selinux_file",
                                  sline, sizeof(sline))) != 0) {
                char *f[3];
                if (split_fields(sline, '|', f, 3) == 3)
                    selinux_label_import(f[0], f[1],
                                         streq(f[2], "1"));
            }
        }
        if (cfg_get(buf, "current_user", val, sizeof(val)) &&
            users_exists(val))
            users_set_current(val);
        kputs("persist: system.cfg zastosowany (konta, jezyk, "
              "klawiatura, strefa, tapeta, dzwiek)\n");
    } else if (len > 0) {
        kputs("persist: system.cfg odrzucony (suma kontrolna) - "
              "ustawienia domyslne\n");
        security_event("persist: system.cfg zla suma kontrolna");
    }
    int ssh_repaired = 0;
    len = fs_jrk_read("/mnt/jrk/agenci.cfg", buf, sizeof(buf));
    if (len > 0 && cfg_verify(buf, len)) {
        char line[224];
        const char *from = buf;
        int nag = 0, nssh = 0, ssh_failed = 0;
        while ((from = cfg_next(buf, from, "agent", line,
                                sizeof(line))) != 0) {
            char *f[6];
            if (split_fields(line, '|', f, 6) != 6) continue;
            u64 role, enabled, perms, builtin;
            if (parse_u64(f[2], &role) && parse_u64(f[3], &enabled) &&
                parse_u64(f[4], &perms) && parse_u64(f[5], &builtin))
                if (agents_import(f[0], f[1], (int)role, (int)enabled,
                                  (unsigned)perms, (int)builtin))
                    nag++;
        }
        from = buf;
        while ((from = cfg_next(buf, from, "agent_ssh", line,
                                sizeof(line))) != 0) {
            char *f[5];
            if (split_fields(line, '|', f, 5) != 5) {
                ssh_failed++;
                continue;
            }
            u64 generation, created;
            unsigned char pub[32], wrapped[32];
            if (!parse_u64(f[1], &generation) ||
                !parse_u64(f[2], &created) ||
                lib_base64_decode(f[3], pub, sizeof(pub)) != 32 ||
                lib_base64_decode(f[4], wrapped,
                                  sizeof(wrapped)) != 32) {
                ssh_failed++;
                continue;
            }
            if (agents_ssh_import(f[0], (unsigned)generation,
                                  (unsigned)created, pub, wrapped))
                nssh++;
            else
                ssh_failed++;
            for (int j = 0; j < 32; j++) wrapped[j] = 0;
        }
        ssh_repaired = agents_ssh_ensure_all() + ssh_failed;
        if (ssh_failed)
            security_event("persist: czesc kluczy SSH agentow "
                           "odrzucona/naprawiona");
        char prov[32], model[64];
        if (cfg_get(buf, "provider", prov, sizeof(prov))) {
            model[0] = 0;
            cfg_get(buf, "provider_model", model, sizeof(model));
            agents_provider_import(prov, model);
            char ep[128]; ep[0] = 0;
            if (cfg_get(buf, "provider_endpoint", ep, sizeof(ep)))
                agents_provider_endpoint_import(ep);
        }
        char nb[24]; num_str(nb, (u64)nag);
        kputs("persist: agenci.cfg zastosowany (agentow: ");
        kputs(nb); kputs(", klucze SSH: ");
        num_str(nb, (u64)nssh); kputs(nb);
        kputs(", klucze API tylko RAM)\n");
        applied += nag + nssh;
    } else if (len > 0) {
        kputs("persist: agenci.cfg odrzucony (suma kontrolna)\n");
        security_event("persist: agenci.cfg zla suma kontrolna");
    }
    persist_loading = 0;
    selinux_internal_set(0);
    if (applied) persist_loaded_once = 1;
    /* Stara konfiguracja bez kluczy SSH albo odrzucony klucz:
       zapisz naprawiony stan, zeby tozsamosc agentow byla trwala. */
    if (ssh_repaired && fs_jrk_mounted() && !crypto_locked())
        persist_save();
    return applied > 0;
}

void persist_boot(void) {
    if (!fs_jrk_load_installed()) {
        kputs("persist: brak zainstalowanego JRK na dysku - "
              "wersja live, stan w RAM (instalator: Zainstaluj "
              "ArmaniOS)\n");
        return;
    }
    if (!crypto_check_persisted_verifier()) {
        kputs("persist: konfiguracja czeka na crypto unlock\n");
        return;
    }
    if (!persist_load())
        kputs("persist: JRK z dysku bez konfiguracji "
              "(persist save zapisze biezacy stan)\n");
    else
        security_event("persist: konfiguracja wczytana z JRK dysku");
}

int persist_prepare_install(const char *user, const char *password) {
    /* Konto z instalatora staje sie prawdziwym kontem z haslem
       (hash w system.cfg na JRK), biezace po pierwszym boot. */
    if (!users_ensure(user, password, 1)) return 0;
    users_set_current(user);
    unsigned char verifier[32];
    crypto_export_verifier(verifier);
    fs_jrk_set_crypto_verifier(verifier);
    return persist_save();
}

/* ---------- komendy ---------- */
static void persist_status(void) {
    kputs("persist (trwalosc po instalacji):\n");
    if (fs_jrk_persistent()) {
        char nb[24]; num_str(nb, fs_jrk_backing_lba());
        kputs("  tryb: ZAINSTALOWANY - JRK na /dev/sda LBA=");
        kputs(nb);
        kputs(", /mnt/jrk zamontowany, zapisy write-through\n");
    } else if (fs_jrk_mounted()) {
        kputs("  tryb: live z JRK w RAM - konfiguracja zapisywana "
              "do RAM, zniknie po reboot\n");
    } else {
        kputs("  tryb: live (RAM) - brak JRK; po instalacji konta/"
              "ustawienia/agenci przezywaja reboot\n");
    }
    kputs("  pliki: /mnt/jrk/system.cfg (konta+hashe, jezyk, "
          "klawiatura, strefa, tapeta, dzwiek, SELinux),\n");
    kputs("         /mnt/jrk/agenci.cfg (agenci+klucze SSH Ed25519 "
          "szyfrowane+dostawca/model; klucze API tylko RAM)\n");
    kputs("  biezace: uzytkownik "); kputs(users_current_name());
    kputs(", jezyk "); kputs(locale_language_code());
    kputs(", klawiatura "); kputs(locale_keyboard_code());
    kputs(", strefa "); kputs(drivers_timezone_name());
    kputs(", tapeta "); kputs(desktop_wallpaper_on() ? "on" : "off");
    kputs("\n  komendy: persist status|save|load|sync "
          "(save/load: sudo)\n");
    (void)persist_loaded_once;
}
int persist_handle(const char *line) {
    const char *a = 0;
    if (streq(line, "persist") || streq(line, "trwalosc")) a = "";
    else if (starts(line, "persist ")) a = line + 8;
    else if (starts(line, "trwalosc ")) a = line + 9;
    else return 0;
    if (!*a || streq(a, "status")) { persist_status(); return 1; }
    if (streq(a, "save")) {
        if (persist_save())
            kputs(fs_jrk_persistent()
                ? "persist: zapisano system.cfg+agenci.cfg na dysk JRK\n"
                : "persist: zapisano do JRK w RAM (live, nie przezyje "
                  "reboot)\n");
        else
            kputs("persist: nie zapisano (JRK niezamontowany albo "
                  "crypto lock)\n");
        return 1;
    }
    if (streq(a, "load")) {
        kputs(persist_load()
            ? "persist: wczytano konfiguracje z JRK\n"
            : "persist: brak konfiguracji do wczytania\n");
        return 1;
    }
    if (streq(a, "sync")) {
        int n = fs_jrk_sync();
        char nb[24]; num_str(nb, (u64)(n < 0 ? 0 : n));
        kputs("persist: sync JRK na dysk, zapisanych sektorow: ");
        kputs(nb); kputs("\n");
        return 1;
    }
    kputs("uzycie: persist status|save|load|sync\n");
    return 1;
}
