/* SELinux MAC dla ArmaniOS (ROBIN 6.4) - patrz selinux.h.
   Polityka targeted: podmioty unconfined_t (czlowiek),
   sysadm_t (root/sudo), agent_t / agent_admin_t /
   agent_observer_t (agenci AI wg roli), kernel_t (wewnetrzne
   operacje kernela). Obiekty maja typy z file_contexts albo
   etykiete nadana chcon. Odmowy trafiaja do AVC audit
   (ausearch) i security log. Uczciwy zakres: natywny silnik
   ArmaniOS zgodny z interfejsem SELinux userspace 3.12, bez
   binarnej polityki Linux, bez MLS kategorii poza s0 i bez
   xattr na JRK (etykiety w rejestrze + system.cfg). */
#include "selinux.h"
#include "users.h"
#include "agents.h"
#include "agentlib.h"
#include "security.h"
#include "fs.h"
#include "persist.h"
#include "vfs.h"
#include "drivers.h"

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
static int contains(const char *s, const char *sub) {
    int sl = slen(sub);
    for (int i = 0; s[i]; i++) {
        int same = 1;
        for (int k = 0; k < sl; k++)
            if (s[i + k] != sub[k]) same = 0;
        if (same) return 1;
    }
    return 0;
}
static int ends_with(const char *s, const char *suffix) {
    int n = slen(s), m = slen(suffix);
    if (n < m) return 0;
    return streq(s + n - m, suffix);
}
static void num_str(char *dst, u64 v) {
    char tmp[24]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + (int)(v % 10)); v /= 10; }
    int i = 0; while (n) dst[i++] = tmp[--n]; dst[i] = 0;
}
static void kputnum(u64 v) { char nb[24]; num_str(nb, v); kputs(nb); }
static int lower_eq(const char *a, const char *b) {
    while (*a && *b) {
        char x = *a++, y = *b++;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
    }
    return *a == *b;
}

/* ---------- tryby, booleany, etykiety, AVC ---------- */
enum se_mode { SE_DISABLED = 0, SE_PERMISSIVE = 1, SE_ENFORCING = 2 };
static int se_mode = SE_ENFORCING;
static int se_config_mode = SE_ENFORCING;
static int se_internal;
static unsigned se_allowed, se_denied, se_permissive_denied;
static unsigned se_avc_seq;

struct se_boolean { const char *name; int on; const char *desc; };
static struct se_boolean booleans[] = {
    { "agent_network", 1,
      "agent_t/agent_admin_t: polaczenia sieciowe" },
    { "agent_code", 1,
      "agent_t/agent_admin_t: zapis kodu na JRK" },
    { "agent_disks", 1,
      "agent_t/agent_admin_t: operacje dyskowe Disk Director" },
    { "agent_getit", 1,
      "agent_t/agent_admin_t: getit/apt update i instalacje" },
    { "agent_observer_network", 0,
      "agent_observer_t: polaczenia sieciowe (domyslnie nie)" },
    { "unconfined_read_secret", 0,
      "unconfined_t: odczyt secret_t/system_cfg_t (domyslnie nie)" },
    { "brave_network", 1,
      "brave_t: HTTP/HTTPS/Tor przez stack sieciowy" },
};
#define NBOOLEANS (int)(sizeof(booleans) / sizeof(booleans[0]))

static int boolean_on(const char *name) {
    for (int i = 0; i < NBOOLEANS; i++)
        if (streq(booleans[i].name, name)) return booleans[i].on;
    return 0;
}

#define SE_MAX_LABELS 32
struct se_label {
    char path[96];
    char context[80];
    int recursive;
    int used;
};
static struct se_label labels[SE_MAX_LABELS];

#define SE_AVC_LINES 32
static char avc_log[SE_AVC_LINES][224];
static int avc_count;

static const char *mode_name_of(int mode) {
    if (mode == SE_ENFORCING) return "Enforcing";
    if (mode == SE_PERMISSIVE) return "Permissive";
    return "Disabled";
}
const char *selinux_mode_name(void) { return mode_name_of(se_mode); }
const char *selinux_config_mode_name(void) {
    return mode_name_of(se_config_mode);
}
int selinux_enforcing(void) { return se_mode == SE_ENFORCING; }
void selinux_internal_set(int on) { se_internal = on ? 1 : 0; }

static int parse_mode(const char *s, int *mode) {
    if (lower_eq(s, "enforcing") || streq(s, "1")) {
        *mode = SE_ENFORCING; return 1;
    }
    if (lower_eq(s, "permissive") || streq(s, "0")) {
        *mode = SE_PERMISSIVE; return 1;
    }
    if (lower_eq(s, "disabled")) { *mode = SE_DISABLED; return 1; }
    return 0;
}

/* ---------- konteksty: typy/uzytkownicy/role ---------- */
static const char *se_types[] = {
    "kernel_t", "unconfined_t", "sysadm_t", "armash_t",
    "agent_t", "agent_admin_t", "agent_observer_t",
    "brave_t", "tor_t", "sshd_t", "getit_t", "installer_t",
    "desktop_t", "python_t", "default_t", "etc_t",
    "passwd_file_t", "shadow_t", "sudoers_t", "selinux_config_t",
    "selinuxfs_t", "bin_t", "usr_t", "man_t", "desktop_file_t",
    "home_t", "user_home_t", "admin_home_t", "ssh_home_t",
    "ssh_private_t", "sshd_key_t", "var_log_t", "proc_t",
    "sysfs_t", "device_t", "jrk_t", "system_cfg_t",
    "agent_cfg_t", "secret_t", "config_t", "package_t",
    "package_cache_t", "source_t", "shell_exec_t",
    "python_exec_t", "wine_exec_t", "network_t", "disk_t",
    "crypto_t", "security_t", "agent_mgmt_t", "tmp_t",
};
#define NTYPES (int)(sizeof(se_types) / sizeof(se_types[0]))
static const char *se_users[] = {
    "system_u", "root", "armani_u", "user_u", "agent_u",
    "unconfined_u",
};
static const char *se_roles[] = {
    "system_r", "sysadm_r", "user_r", "agent_r", "object_r",
    "unconfined_r",
};
static int in_list(const char **list, int n, const char *s) {
    for (int i = 0; i < n; i++) if (streq(list[i], s)) return 1;
    return 0;
}
static int valid_level(const char *s) {
    /* s0 albo s0-s0:c0.c1023 (MLS tylko s0 w ArmaniOS) */
    if (!starts(s, "s0")) return 0;
    s += 2;
    if (!*s) return 1;
    if (starts(s, "-s0")) s += 3;
    if (!*s) return 1;
    return starts(s, ":c0.c1023") && !s[9];
}
/* Rozbij kontekst user:role:type:level; 1 = poprawny. */
static int parse_context(const char *ctx, char *user, int umax,
                         char *role, int rmax, char *type, int tmax,
                         char *level, int lmax) {
    char tmp[96]; scpy(tmp, ctx, sizeof(tmp));
    char *parts[4]; int n = 0;
    parts[n++] = tmp;
    for (char *p = tmp; *p && n < 4; p++)
        if (*p == ':') { *p = 0; parts[n++] = p + 1; }
    if (n != 4) return 0;
    if (!in_list(se_users, (int)(sizeof(se_users) /
                 sizeof(se_users[0])), parts[0])) return 0;
    if (!in_list(se_roles, (int)(sizeof(se_roles) /
                 sizeof(se_roles[0])), parts[1])) return 0;
    if (!in_list(se_types, NTYPES, parts[2])) return 0;
    if (!valid_level(parts[3])) return 0;
    if (user) scpy(user, parts[0], umax);
    if (role) scpy(role, parts[1], rmax);
    if (type) scpy(type, parts[2], tmax);
    if (level) scpy(level, parts[3], lmax);
    return 1;
}
static int valid_context(const char *ctx) {
    return parse_context(ctx, 0, 0, 0, 0, 0, 0, 0, 0);
}
static void make_context(char *buf, int max, const char *user,
                         const char *role, const char *type) {
    buf[0] = 0;
    scat(buf, user, max); scat(buf, ":", max);
    scat(buf, role, max); scat(buf, ":", max);
    scat(buf, type, max); scat(buf, ":s0", max);
}

/* Domyslny kontekst obiektu wg file_contexts polityki targeted. */
static const char *default_type_for_path(const char *path) {
    if (streq(path, "/mnt/jrk/system.cfg")) return "system_cfg_t";
    if (streq(path, "/mnt/jrk/agenci.cfg")) return "agent_cfg_t";
    if (streq(path, "/mnt/jrk/getit-cache.txt"))
        return "package_cache_t";
    if (streq(path, "/etc/passwd")) return "passwd_file_t";
    if (streq(path, "/etc/shadow")) return "shadow_t";
    if (streq(path, "/etc/sudoers")) return "sudoers_t";
    if (starts(path, "/etc/selinux")) return "selinux_config_t";
    if (starts(path, "/sys/fs/selinux")) return "selinuxfs_t";
    if (starts(path, "/etc/ssh/")) {
        if (contains(path, "key") && !ends_with(path, ".pub"))
            return "sshd_key_t";
        return "etc_t";
    }
    if (contains(path, "/.ssh/")) {
        if ((contains(path, "id_") || contains(path, "private")) &&
            !ends_with(path, ".pub"))
            return "ssh_private_t";
        return "ssh_home_t";
    }
    if (starts(path, "/bin/") || streq(path, "/bin") ||
        starts(path, "/usr/bin/") || streq(path, "/usr/bin"))
        return "bin_t";
    if (starts(path, "/usr/share/man")) return "man_t";
    if (starts(path, "/usr/share/applications"))
        return "desktop_file_t";
    if (starts(path, "/usr")) return "usr_t";
    if (starts(path, "/etc")) return "etc_t";
    if (starts(path, "/var/log")) return "var_log_t";
    if (starts(path, "/proc")) return "proc_t";
    if (starts(path, "/sys")) return "sysfs_t";
    if (starts(path, "/dev")) return "device_t";
    if (streq(path, "/root") || starts(path, "/root/"))
        return "admin_home_t";
    if (starts(path, "/home")) return "user_home_t";
    if (starts(path, "/mnt/jrk")) {
        if (ends_with(path, ".sh")) return "shell_exec_t";
        if (ends_with(path, ".py")) return "python_exec_t";
        if (ends_with(path, ".c") || ends_with(path, ".h"))
            return "source_t";
        if (ends_with(path, ".deb")) return "package_t";
        if (ends_with(path, ".exe") || ends_with(path, ".com"))
            return "wine_exec_t";
        if (ends_with(path, ".cfg")) return "config_t";
        return "jrk_t";
    }
    if (streq(path, "/")) return "default_t";
    return "default_t";
}
static void default_context_for_path(const char *path, char *buf,
                                     int max) {
    make_context(buf, max, "system_u", "object_r",
                 default_type_for_path(path));
}
void selinux_path_context(const char *path, char *buf, int max) {
    /* etykieta chcon: dokladna albo prefiksowa (-R), najdluzsza */
    int best = -1, best_len = -1;
    for (int i = 0; i < SE_MAX_LABELS; i++) {
        if (!labels[i].used) continue;
        int match = streq(labels[i].path, path);
        if (!match && labels[i].recursive &&
            starts(path, labels[i].path) &&
            path[slen(labels[i].path)] == '/')
            match = 1;
        if (match && slen(labels[i].path) > best_len) {
            best = i; best_len = slen(labels[i].path);
        }
    }
    if (best >= 0) { scpy(buf, labels[best].context, max); return; }
    default_context_for_path(path, buf, max);
}

/* ---------- podmiot: czlowiek / root / agent ---------- */
struct se_subject {
    char context[80];
    char type[32];
    char name[32];      /* konto albo agent */
    int is_agent;
    int role;           /* agents: 1 obserwator 2 operator 3 admin */
};
static void current_subject(struct se_subject *s) {
    s->is_agent = 0; s->role = 0;
    if (se_internal) {
        scpy(s->name, "kernel", sizeof(s->name));
        scpy(s->type, "kernel_t", sizeof(s->type));
        make_context(s->context, sizeof(s->context),
                     "system_u", "system_r", "kernel_t");
        return;
    }
    const char *agent = agent_api_current();
    if (agent && agent[0]) {
        s->is_agent = 1;
        scpy(s->name, agent, sizeof(s->name));
        s->role = 2;
        for (int i = 0; i < agents_export_count(); i++) {
            char name[24], kind[16];
            int role, enabled, builtin; unsigned perms;
            if (agents_export_get(i, name, sizeof(name), kind,
                                  sizeof(kind), &role, &enabled,
                                  &perms, &builtin) &&
                streq(name, agent)) {
                s->role = role;
                break;
            }
        }
        const char *type = s->role == 3 ? "agent_admin_t"
                         : s->role == 1 ? "agent_observer_t"
                                        : "agent_t";
        scpy(s->type, type, sizeof(s->type));
        make_context(s->context, sizeof(s->context),
                     "agent_u", "agent_r", type);
        return;
    }
    scpy(s->name, users_current_name(), sizeof(s->name));
    if (users_is_root()) {
        scpy(s->type, "sysadm_t", sizeof(s->type));
        make_context(s->context, sizeof(s->context),
                     "root", "sysadm_r", "sysadm_t");
    } else {
        char user[32];
        scpy(user, s->name, sizeof(user));
        scat(user, "_u", sizeof(user));
        if (!in_list(se_users, (int)(sizeof(se_users) /
                     sizeof(se_users[0])), user))
            scpy(user, "user_u", sizeof(user));
        scpy(s->type, "unconfined_t", sizeof(s->type));
        make_context(s->context, sizeof(s->context),
                     user, "unconfined_r", "unconfined_t");
    }
}
void selinux_current_context(char *buf, int max) {
    struct se_subject s; current_subject(&s);
    scpy(buf, s.context, max);
}

/* ---------- polityka targeted: decyzja MAC ---------- */
static int is_secret_type(const char *t) {
    return streq(t, "secret_t") || streq(t, "system_cfg_t") ||
           streq(t, "agent_cfg_t") || streq(t, "shadow_t") ||
           streq(t, "ssh_private_t") || streq(t, "sshd_key_t");
}
static int is_read_perm(const char *p) {
    return streq(p, "read") || streq(p, "getattr") ||
           streq(p, "search") || streq(p, "list") ||
           streq(p, "status");
}
static int is_write_perm(const char *p) {
    return streq(p, "write") || streq(p, "create") ||
           streq(p, "unlink") || streq(p, "setattr") ||
           streq(p, "append") || streq(p, "rename") ||
           streq(p, "install") || streq(p, "manage");
}
/* 1 = allow wg polityki (bez trybu), 0 = deny. */
static int policy_allow(const struct se_subject *s,
                        const char *otype, const char *tclass,
                        const char *perm) {
    const char *st = s->type;
    if (streq(st, "kernel_t") || streq(st, "sysadm_t")) return 1;
    if (streq(st, "unconfined_t")) {
        if (is_secret_type(otype)) {
            if (is_read_perm(perm) &&
                boolean_on("unconfined_read_secret")) return 1;
            return 0;
        }
        /* zmiana polityki tylko sysadm_t (sudo/root) */
        if (streq(tclass, "security") &&
            (streq(perm, "setenforce") || streq(perm, "setbool") ||
             streq(perm, "relabel")))
            return 0;
        return 1;
    }
    if (streq(st, "agent_observer_t")) {
        if (is_secret_type(otype)) return 0;
        if (streq(tclass, "network"))
            return boolean_on("agent_observer_network") &&
                   streq(perm, "connect");
        if (streq(tclass, "security") && streq(perm, "audit"))
            return 0;
        if (!is_read_perm(perm)) return 0;
        if (streq(otype, "config_t")) return 0;
        return 1;
    }
    if (streq(st, "agent_t")) {
        if (is_secret_type(otype)) return 0;
        if (streq(tclass, "security")) return is_read_perm(perm);
        if (streq(tclass, "agent")) return 0;
        if (streq(tclass, "crypto")) return is_read_perm(perm);
        if (streq(tclass, "network"))
            return boolean_on("agent_network");
        if (streq(tclass, "disk"))
            return is_read_perm(perm) || boolean_on("agent_disks");
        if (streq(tclass, "package"))
            return is_read_perm(perm) || boolean_on("agent_getit");
        if (streq(tclass, "process"))
            return is_read_perm(perm);
        /* pliki */
        if (is_read_perm(perm))
            return !streq(otype, "config_t") &&
                   !streq(otype, "admin_home_t");
        if (is_write_perm(perm) || streq(perm, "execute")) {
            if (streq(otype, "source_t") ||
                streq(otype, "python_exec_t") ||
                streq(otype, "shell_exec_t"))
                return boolean_on("agent_code");
            return streq(otype, "jrk_t") ||
                   streq(otype, "user_home_t") ||
                   streq(otype, "tmp_t") ||
                   (streq(otype, "package_cache_t") &&
                    boolean_on("agent_getit"));
        }
        return 0;
    }
    if (streq(st, "agent_admin_t")) {
        if (is_secret_type(otype)) return 0;
        /* polityka SELinux i zarzadzanie agentami: tylko czlowiek */
        if (streq(tclass, "security") &&
            (streq(perm, "setenforce") || streq(perm, "setbool") ||
             streq(perm, "relabel")))
            return 0;
        if (streq(tclass, "agent")) return 0;
        if (streq(tclass, "network"))
            return boolean_on("agent_network");
        if (streq(tclass, "disk"))
            return is_read_perm(perm) || boolean_on("agent_disks");
        if (streq(tclass, "package"))
            return is_read_perm(perm) || boolean_on("agent_getit");
        return 1;
    }
    return 0;   /* nieznany podmiot: deny (deny_unknown) */
}

static void avc_audit(const struct se_subject *s,
                      const char *tcontext, const char *tclass,
                      const char *perm, const char *comm,
                      const char *target, int permissive) {
    char *line = avc_log[avc_count % SE_AVC_LINES];
    char nb[24];
    line[0] = 0;
    scat(line, "type=AVC msg=audit(", sizeof(avc_log[0]));
    num_str(nb, drivers_uptime_seconds());
    scat(line, nb, sizeof(avc_log[0]));
    scat(line, ".000:", sizeof(avc_log[0]));
    num_str(nb, ++se_avc_seq);
    scat(line, nb, sizeof(avc_log[0]));
    scat(line, "): avc: denied { ", sizeof(avc_log[0]));
    scat(line, perm, sizeof(avc_log[0]));
    scat(line, " } for comm=\"", sizeof(avc_log[0]));
    scat(line, comm, sizeof(avc_log[0]));
    scat(line, "\" name=\"", sizeof(avc_log[0]));
    scat(line, target, sizeof(avc_log[0]));
    scat(line, "\" scontext=", sizeof(avc_log[0]));
    scat(line, s->context, sizeof(avc_log[0]));
    scat(line, " tcontext=", sizeof(avc_log[0]));
    scat(line, tcontext, sizeof(avc_log[0]));
    scat(line, " tclass=", sizeof(avc_log[0]));
    scat(line, tclass, sizeof(avc_log[0]));
    scat(line, permissive ? " permissive=1" : " permissive=0",
         sizeof(avc_log[0]));
    avc_count++;
    char ev[112];
    ev[0] = 0;
    scat(ev, "selinux AVC denied { ", sizeof(ev));
    scat(ev, perm, sizeof(ev));
    scat(ev, " } ", sizeof(ev));
    scat(ev, s->type, sizeof(ev));
    scat(ev, " -> ", sizeof(ev));
    scat(ev, tcontext, sizeof(ev));
    scat(ev, permissive ? " (permissive)" : " (enforcing)",
         sizeof(ev));
    security_event(ev);
}

/* Sprawdzenie dostepu z trybem i audytem. verbose=1 wypisuje
   odmowe na konsole. Zwraca 1 = dostep dozwolony. */
static int check_access(const char *tcontext, const char *tclass,
                        const char *perm, const char *comm,
                        const char *target, int verbose) {
    if (se_mode == SE_DISABLED || se_internal) return 1;
    struct se_subject s; current_subject(&s);
    char otype[32];
    if (!parse_context(tcontext, 0, 0, 0, 0, otype,
                       sizeof(otype), 0, 0))
        scpy(otype, "default_t", sizeof(otype));
    if (policy_allow(&s, otype, tclass, perm)) {
        se_allowed++;
        return 1;
    }
    if (se_mode == SE_PERMISSIVE) {
        se_permissive_denied++;
        avc_audit(&s, tcontext, tclass, perm, comm, target, 1);
        if (verbose) {
            kputs("SELinux: AVC denied { "); kputs(perm);
            kputs(" } "); kputs(s.context); kputs(" -> ");
            kputs(tcontext); kputs(" (permissive: dozwolone, "
                                   "audyt: ausearch)\n");
        }
        return 1;
    }
    se_denied++;
    avc_audit(&s, tcontext, tclass, perm, comm, target, 0);
    if (verbose) {
        kputs("SELinux: odmowa AVC { "); kputs(perm);
        kputs(" } dla "); kputs(comm); kputs(" (");
        kputs(s.context); kputs(" -> "); kputs(tcontext);
        kputs(", tclass="); kputs(tclass);
        kputs(") - audyt: ausearch, tryb: getenforce\n");
    }
    return 0;
}

int selinux_file_check(const char *path, const char *perm) {
    if (!path || !path[0]) return 1;
    char ctx[80];
    selinux_path_context(path, ctx, sizeof(ctx));
    const char *tclass = ends_with(path, "/") ||
                         streq(path, "/mnt/jrk") ? "dir" : "file";
    return check_access(ctx, tclass, perm, "file", path, 1);
}

/* ---------- klasyfikacja komend shella ---------- */
static const char *next_token(const char *p, char *out, int max) {
    while (*p == ' ') p++;
    int i = 0;
    if (*p == '"' || *p == '\'') {
        char q = *p++;
        while (*p && *p != q && i < max - 1) out[i++] = *p++;
        if (*p == q) p++;
    } else {
        while (*p && *p != ' ' && i < max - 1) out[i++] = *p++;
        while (*p && *p != ' ') p++;
    }
    out[i] = 0;
    while (*p == ' ') p++;
    return p;
}
static void resolve_path(const char *arg, char *out, int max) {
    if (!arg || !arg[0]) { scpy(out, vfs_cwd(), max); return; }
    if (arg[0] == '/') { scpy(out, arg, max); return; }
    if (starts(arg, "~/")) {
        scpy(out, "/home/armani/", max);
        scat(out, arg + 2, max);
        return;
    }
    if (streq(arg, "~")) { scpy(out, "/home/armani", max); return; }
    scpy(out, vfs_cwd(), max);
    if (!streq(out, "/")) scat(out, "/", max);
    scat(out, arg, max);
}
static int check_path_command(const char *comm, const char *arg,
                              const char *perm) {
    char path[128], ctx[80];
    resolve_path(arg, path, sizeof(path));
    selinux_path_context(path, ctx, sizeof(ctx));
    return check_access(ctx, "file", perm, comm, path, 1);
}
static int check_typed(const char *comm, const char *type,
                       const char *tclass, const char *perm,
                       const char *target) {
    char ctx[80];
    make_context(ctx, sizeof(ctx), "system_u", "object_r", type);
    return check_access(ctx, tclass, perm, comm, target, 1);
}

int selinux_check_command(const char *line) {
    if (se_mode == SE_DISABLED || se_internal) return 1;
    /* sudo: bramka zadziala na komendzie wewnetrznej jako
       sysadm_t po hasle; pomoc zawsze dostepna. */
    if (starts(line, "sudo ") || starts(line, "man") ||
        starts(line, "help") || contains(line, " -help") ||
        contains(line, " --help"))
        return 1;
    char word[32];
    const char *rest = next_token(line, word, sizeof(word));
    char arg[128];
    const char *rest2 = next_token(rest, arg, sizeof(arg));

    /* odczyt statusu SELinux: kazdy podmiot */
    if (streq(word, "sestatus") || streq(word, "getenforce") ||
        streq(word, "matchpathcon") || streq(word, "getsebool"))
        return 1;
    if (streq(word, "ausearch"))
        return check_typed(word, "security_t", "security",
                           "audit", "avc");
    if (streq(word, "semanage"))
        return check_typed(word, "security_t", "security",
                           "read", "semanage");
    /* mutacje polityki sprawdza selinux_handle (sysadm_t) */
    if (streq(word, "setenforce") || streq(word, "chcon") ||
        streq(word, "restorecon") || streq(word, "setsebool") ||
        streq(word, "selinux"))
        return 1;

    /* pliki: odczyt/zapis/usuwanie */
    if (streq(word, "cat") || streq(word, "head") ||
        streq(word, "tail") || streq(word, "nano") ||
        streq(word, "msedit") || streq(word, "atom")) {
        if (arg[0] && arg[0] != '-')
            return check_path_command(word, arg, "read");
        return 1;
    }
    if (streq(word, "zapisz") || streq(word, "touch") ||
        streq(word, "mkdir"))
        return arg[0] ? check_path_command(word, arg, "write") : 1;
    if (streq(word, "rm"))
        return arg[0] ? check_path_command(word, arg, "unlink") : 1;
    if (streq(word, "chmod")) {
        char path[128];
        next_token(rest2, path, sizeof(path));
        return path[0] ? check_path_command(word, path, "setattr")
                       : 1;
    }
    if (streq(word, "ls") || streq(word, "cd") ||
        streq(word, "tree")) {
        if (arg[0] && arg[0] != '-')
            return check_path_command(word, arg, "search");
        return 1;
    }
    if (streq(word, "kod") || streq(word, "code")) {
        char path[128];
        next_token(rest2, path, sizeof(path));
        if (!path[0]) return 1;
        return check_path_command(word, path,
            (streq(arg, "show") || streq(arg, "pokaz") ||
             streq(arg, "list")) ? "read" : "write");
    }
    if (streq(word, "cython") || streq(word, "c2py")) {
        if (arg[0] && arg[0] != '-' && !streq(arg, "sample") &&
            !streq(arg, "test") && !streq(arg, "status") &&
            !check_path_command(word, arg, "read"))
            return 0;
        const char *o = line;
        while (*o) {
            if (starts(o, " -o ")) {
                char out[128];
                next_token(o + 4, out, sizeof(out));
                return check_path_command(word, out, "write");
            }
            o++;
        }
        return 1;
    }
    if (streq(word, "busybox")) {
        char path[128];
        next_token(rest2, path, sizeof(path));
        if (streq(arg, "cat"))
            return path[0] ? check_path_command(word, path, "read")
                           : 1;
        if (streq(arg, "cp") || streq(arg, "mv")) {
            char dst[128];
            const char *r3 = next_token(rest2, path, sizeof(path));
            next_token(r3, dst, sizeof(dst));
            if (path[0] && !check_path_command(word, path, "read"))
                return 0;
            return dst[0] ? check_path_command(word, dst, "write")
                          : 1;
        }
        if (streq(arg, "rm") || streq(arg, "mkdir"))
            return path[0] ? check_path_command(word, path,
                streq(arg, "rm") ? "unlink" : "write") : 1;
        return 1;
    }
    if (streq(word, "mc")) {
        char path[128];
        const char *r3 = next_token(rest2, path, sizeof(path));
        if (streq(arg, "view") || streq(arg, "rm"))
            return path[0] ? check_path_command(word, path,
                streq(arg, "rm") ? "unlink" : "read") : 1;
        if (streq(arg, "cp") || streq(arg, "mv")) {
            char dst[128];
            next_token(r3, dst, sizeof(dst));
            if (path[0] && !check_path_command(word, path, "read"))
                return 0;
            return dst[0] ? check_path_command(word, dst, "write")
                          : 1;
        }
        return 1;
    }

    /* operacje systemowe wg klasy polityki */
    if (streq(word, "security") &&
        (starts(rest, "lockdown") || starts(rest, "auto-update")))
        return check_typed(word, "security_t", "security",
                           "manage", line);
    if (streq(word, "update") &&
        (starts(rest, "apply") || starts(rest, "auto")))
        return check_typed(word, "security_t", "security",
                           "manage", line);
    if (streq(word, "agents") &&
        (starts(rest, "enable") || starts(rest, "disable") ||
         starts(rest, "revoke") || starts(rest, "add") ||
         starts(rest, "remove") || starts(rest, "delete") ||
         starts(rest, "usun") || starts(rest, "perm") ||
         starts(rest, "exec") || starts(rest, "provider") ||
         starts(rest, "apikey") || starts(rest, "endpoint") ||
         starts(rest, "gui plus") || starts(rest, "gui minus") ||
         starts(rest, "gui perm-") || starts(rest, "gui toggle") ||
         starts(rest, "ssh regen") ||
         (starts(rest, "grant ") && !starts(rest, "grant list") &&
          !starts(rest, "grant show") &&
          !starts(rest, "grant status"))))
        return check_typed(word, "agent_mgmt_t", "agent",
                           "manage", line);
    if ((streq(word, "getit") || streq(word, "apt")) &&
        (starts(rest, "install") || starts(rest, "remove") ||
         starts(rest, "upgrade") || starts(rest, "update") ||
         starts(rest, "sources add") ||
         starts(rest, "sources remove")))
        return check_typed(word, "package_t", "package",
                           "install", line);
    if ((streq(word, "disks") || streq(word, "dyski") ||
         streq(word, "diskdirector") || streq(word, "acronis")) &&
        (starts(rest, "op") || starts(rest, "apply") ||
         starts(rest, "gui plus") || starts(rest, "gui minus")))
        return check_typed(word, "disk_t", "disk", "write", line);
    if (streq(word, "crypto") &&
        (starts(rest, "lock") || starts(rest, "unlock") ||
         starts(rest, "passwd")))
        return check_typed(word, "crypto_t", "crypto",
                           "manage", line);
    if (streq(word, "halt") || streq(word, "shutdown") ||
        streq(word, "reboot") ||
        streq(word, "kill") ||
        (streq(word, "taskmgr") && starts(rest, "kill")))
        return check_typed(word, "kernel_t", "process",
                           "signal", line);
    if (streq(word, "installer") || streq(word, "instalator") ||
        streq(word, "rufus") || streq(word, "armanirufus") ||
        streq(word, "pendrive")) {
        if (contains(line, "run") || contains(line, "write") ||
            contains(line, "install") || contains(line, "INSTALUJ") ||
            contains(line, "ZAPISZ"))
            return check_typed(word, "disk_t", "disk",
                               "write", line);
        return 1;
    }
    if (streq(word, "curl") || streq(word, "wget") ||
        streq(word, "ping") || streq(word, "ping6") ||
        streq(word, "nslookup") || streq(word, "host") ||
        streq(word, "dig") || streq(word, "dhclient") ||
        streq(word, "udhcpc") ||
        ((streq(word, "brave") || streq(word, "przegladarka")) &&
         (starts(rest, "http") || streq(rest, "home") ||
          starts(rest, "download") || starts(rest, "search"))) ||
        (streq(word, "tornet") && starts(rest, "curl")))
        return check_typed(word, "network_t", "network",
                           "connect", line);
    if ((streq(word, "tor") || streq(word, "tordaemon") ||
         streq(word, "sshd")) &&
        (starts(rest, "start") || starts(rest, "stop") ||
         starts(rest, "restart") || starts(rest, "upstream")))
        return check_typed(word, "security_t", "security",
                           "manage", line);
    if (streq(word, "devmgr") &&
        (starts(rest, "enable") || starts(rest, "disable") ||
         starts(rest, "rescan") || starts(rest, "inf")))
        return check_typed(word, "device_t", "system",
                           "manage", line);
    (void)rest2;
    return 1;
}

/* ---------- komendy ---------- */
static void print_sestatus(int verbose) {
    struct se_subject s; current_subject(&s);
    kputs("SELinux status:                 ");
    kputs(se_mode == SE_DISABLED ? "disabled\n" : "enabled\n");
    kputs("SELinuxfs mount:                /sys/fs/selinux\n");
    kputs("SELinux root directory:         /etc/selinux\n");
    kputs("Loaded policy name:             targeted\n");
    kputs("Current mode:                   ");
    kputs(selinux_mode_name()); kputs("\n");
    kputs("Mode from config file:          ");
    kputs(selinux_config_mode_name()); kputs("\n");
    kputs("Policy MLS status:              enabled (s0)\n");
    kputs("Policy deny_unknown status:     allowed\n");
    kputs("Memory protection checking:     actual (secure)\n");
    kputs("Max kernel policy version:      33\n");
    kputs("Userspace:                      SELinux 3.12 "
          "(interfejs; silnik natywny ArmaniOS)\n");
    kputs("Kernel:                         ROBIN ");
    kputs(KERNEL_VERSION); kputs("\n");
    kputs("Current context:                ");
    kputs(s.context); kputs("\n");
    kputs("AVC allowed/denied/permissive:  ");
    kputnum(se_allowed); kputs("/");
    kputnum(se_denied); kputs("/");
    kputnum(se_permissive_denied); kputs("\n");
    if (verbose) {
        int nlabels = 0;
        for (int i = 0; i < SE_MAX_LABELS; i++)
            if (labels[i].used) nlabels++;
        kputs("File labels (chcon):           ");
        kputnum((u64)nlabels); kputs("\n");
        kputs("Booleans:                       ");
        kputnum((u64)NBOOLEANS);
        kputs(" (getsebool -a)\n");
        kputs("Persistence:                    ");
        kputs(fs_jrk_persistent()
            ? "JRK dysku (system.cfg, trwale po reboot)\n"
            : fs_jrk_mounted()
                ? "JRK RAM live (zniknie po reboot)\n"
                : "RAM live (brak JRK, zniknie po reboot)\n");
        kputs("Policy types:                   ");
        kputnum((u64)NTYPES); kputs(" (selinux policy)\n");
    }
}
static int require_sysadm(const char *comm, const char *perm) {
    struct se_subject s; current_subject(&s);
    if (streq(s.type, "sysadm_t") || streq(s.type, "kernel_t"))
        return 1;
    char ctx[80];
    make_context(ctx, sizeof(ctx), "system_u", "object_r",
                 "security_t");
    if (se_mode == SE_DISABLED) {
        kputs(comm);
        kputs(": wymaga root/sudo (sysadm_t), jestes ");
        kputs(s.context); kputs("\n");
        security_event("selinux: odmowa zmiany polityki bez sysadm");
        return 0;
    }
    return check_access(ctx, "security", perm, comm, comm, 1);
}
static void save_config_note(void) {
    if (persist_save())
        kputs(fs_jrk_persistent()
            ? " (zapisano na JRK dysku, trwale po reboot)\n"
            : " (zapisano do JRK RAM live)\n");
    else
        kputs(" (RAM live, brak JRK do zapisu)\n");
}
static int cmd_setenforce(const char *arg) {
    int mode;
    if (!arg[0] || !parse_mode(arg, &mode)) {
        kputs("uzycie: sudo setenforce "
              "Enforcing|Permissive|Disabled|1|0\n");
        return 1;
    }
    if (!require_sysadm("setenforce", "setenforce")) return 1;
    if (security_lockdown_active() && mode != SE_ENFORCING) {
        kputs("setenforce: tryb lockdown - nie wolno oslabic "
              "SELinux (najpierw sudo security lockdown off)\n");
        security_event("selinux setenforce: ODMOWA (lockdown)");
        return 1;
    }
    se_mode = mode;
    se_config_mode = mode;
    kputs("SELinux: tryb ");
    kputs(selinux_mode_name());
    security_event(mode == SE_ENFORCING
        ? "selinux setenforce: Enforcing"
        : mode == SE_PERMISSIVE
            ? "selinux setenforce: Permissive"
            : "selinux setenforce: Disabled");
    save_config_note();
    return 1;
}
static int set_label(const char *path, const char *context,
                     int recursive) {
    int slot = -1;
    for (int i = 0; i < SE_MAX_LABELS; i++) {
        if (labels[i].used && streq(labels[i].path, path)) {
            slot = i; break;
        }
        if (!labels[i].used && slot < 0) slot = i;
    }
    if (slot < 0) return 0;
    scpy(labels[slot].path, path, sizeof(labels[slot].path));
    scpy(labels[slot].context, context,
         sizeof(labels[slot].context));
    labels[slot].recursive = recursive;
    labels[slot].used = 1;
    return 1;
}
static int cmd_chcon(const char *args) {
    /* chcon [-R] [-t type|-u user|-r role|-l level|kontekst] sciezka */
    char tok[128], path[128], user[32], role[32], type[32],
         level[32];
    int recursive = 0, have_type = 0;
    user[0] = role[0] = type[0] = level[0] = path[0] = 0;
    const char *p = args;
    while (*p) {
        p = next_token(p, tok, sizeof(tok));
        if (!tok[0]) break;
        if (streq(tok, "-R") || streq(tok, "--recursive")) {
            recursive = 1;
        } else if (streq(tok, "-t")) {
            p = next_token(p, type, sizeof(type)); have_type = 1;
        } else if (streq(tok, "-u")) {
            p = next_token(p, user, sizeof(user));
        } else if (streq(tok, "-r")) {
            p = next_token(p, role, sizeof(role));
        } else if (streq(tok, "-l")) {
            p = next_token(p, level, sizeof(level));
        } else if (contains(tok, ":") && !path[0] &&
                   valid_context(tok)) {
            parse_context(tok, user, sizeof(user), role,
                          sizeof(role), type, sizeof(type),
                          level, sizeof(level));
            have_type = 1;
        } else if (!path[0]) {
            resolve_path(tok, path, sizeof(path));
        } else {
            kputs("chcon: za duzo argumentow\n");
            return 1;
        }
    }
    if (!path[0] || (!have_type && !user[0] && !role[0] &&
                      !level[0])) {
        kputs("uzycie: sudo chcon [-R] -t <typ> <sciezka> | "
              "sudo chcon <user:role:type:s0> <sciezka>\n");
        return 1;
    }
    if (!require_sysadm("chcon", "relabel")) return 1;
    char cur[80], cu[32], cr[32], ct[32], cl[32], ctx[96];
    selinux_path_context(path, cur, sizeof(cur));
    parse_context(cur, cu, sizeof(cu), cr, sizeof(cr), ct,
                  sizeof(ct), cl, sizeof(cl));
    if (user[0]) scpy(cu, user, sizeof(cu));
    if (role[0]) scpy(cr, role, sizeof(cr));
    if (type[0]) scpy(ct, type, sizeof(ct));
    if (level[0]) scpy(cl, level, sizeof(cl));
    ctx[0] = 0;
    scat(ctx, cu, sizeof(ctx)); scat(ctx, ":", sizeof(ctx));
    scat(ctx, cr, sizeof(ctx)); scat(ctx, ":", sizeof(ctx));
    scat(ctx, ct, sizeof(ctx)); scat(ctx, ":", sizeof(ctx));
    scat(ctx, cl, sizeof(ctx));
    if (!valid_context(ctx)) {
        kputs("chcon: nieprawidlowy kontekst '"); kputs(ctx);
        kputs("' (typy: selinux policy)\n");
        security_event("selinux chcon: nieprawidlowy kontekst");
        return 1;
    }
    if (!set_label(path, ctx, recursive)) {
        kputs("chcon: brak miejsca w rejestrze etykiet\n");
        return 1;
    }
    kputs("chcon: "); kputs(path); kputs(" -> "); kputs(ctx);
    if (recursive) kputs(" (rekurencyjnie)");
    security_event("selinux chcon: zmieniono etykiete pliku");
    save_config_note();
    return 1;
}
static int cmd_restorecon(const char *args) {
    char tok[128], path[128];
    int verbose = 0, recursive = 0;
    path[0] = 0;
    const char *p = args;
    while (*p) {
        p = next_token(p, tok, sizeof(tok));
        if (!tok[0]) break;
        if (streq(tok, "-v") || streq(tok, "--verbose"))
            verbose = 1;
        else if (streq(tok, "-R") || streq(tok, "--recursive"))
            recursive = 1;
        else if (!path[0]) resolve_path(tok, path, sizeof(path));
    }
    if (!path[0]) {
        kputs("uzycie: sudo restorecon [-v] [-R] <sciezka>\n");
        return 1;
    }
    if (!require_sysadm("restorecon", "relabel")) return 1;
    char before[80], after[80];
    selinux_path_context(path, before, sizeof(before));
    int removed = 0;
    for (int i = 0; i < SE_MAX_LABELS; i++) {
        if (!labels[i].used) continue;
        if (streq(labels[i].path, path) ||
            (recursive && starts(labels[i].path, path) &&
             labels[i].path[slen(path)] == '/')) {
            labels[i].used = 0;
            removed++;
        }
    }
    default_context_for_path(path, after, sizeof(after));
    if (verbose || removed) {
        kputs("Relabeled "); kputs(path); kputs(" from ");
        kputs(before); kputs(" to "); kputs(after); kputs("\n");
    } else {
        kputs("restorecon: "); kputs(path); kputs(" ma juz ");
        kputs(after); kputs("\n");
    }
    security_event("selinux restorecon: przywrocono etykiete");
    save_config_note();
    return 1;
}
static void print_booleans(void) {
    for (int i = 0; i < NBOOLEANS; i++) {
        kputs(booleans[i].name);
        kputs(booleans[i].on ? " --> on\n" : " --> off\n");
    }
}
static int cmd_getsebool(const char *arg) {
    if (!arg[0] || streq(arg, "-a")) { print_booleans(); return 1; }
    for (int i = 0; i < NBOOLEANS; i++)
        if (streq(booleans[i].name, arg)) {
            kputs(arg);
            kputs(booleans[i].on ? " --> on\n" : " --> off\n");
            return 1;
        }
    kputs("getsebool: brak booleana '"); kputs(arg);
    kputs("' (lista: getsebool -a)\n");
    return 1;
}
static int cmd_setsebool(const char *args) {
    char name[64], val[16];
    const char *p = next_token(args, name, sizeof(name));
    if (streq(name, "-P")) p = next_token(p, name, sizeof(name));
    next_token(p, val, sizeof(val));
    int on;
    if (lower_eq(val, "on") || streq(val, "1") ||
        lower_eq(val, "true")) on = 1;
    else if (lower_eq(val, "off") || streq(val, "0") ||
             lower_eq(val, "false")) on = 0;
    else {
        kputs("uzycie: sudo setsebool [-P] <boolean> on|off\n");
        return 1;
    }
    if (!require_sysadm("setsebool", "setbool")) return 1;
    if (security_lockdown_active() &&
        streq(name, "unconfined_read_secret") && on) {
        kputs("setsebool: tryb lockdown - nie wolno wlaczyc "
              "unconfined_read_secret\n");
        security_event("selinux setsebool: ODMOWA (lockdown)");
        return 1;
    }
    for (int i = 0; i < NBOOLEANS; i++)
        if (streq(booleans[i].name, name)) {
            booleans[i].on = on;
            kputs(name); kputs(on ? " --> on" : " --> off");
            security_event("selinux setsebool: zmieniono boolean");
            save_config_note();
            return 1;
        }
    kputs("setsebool: brak booleana '"); kputs(name);
    kputs("' (lista: getsebool -a)\n");
    return 1;
}
static void print_policy(void) {
    kputs("SELinux targeted policy (ArmaniOS, userspace 3.12):\n");
    kputs("  allow kernel_t *:* *;\n");
    kputs("  allow sysadm_t *:* *;\n");
    kputs("  allow unconfined_t *:file read/write/execute "
          "(poza secret_t/system_cfg_t/agent_cfg_t/shadow_t/"
          "ssh_private_t);\n");
    kputs("  allow agent_observer_t *:file read/getattr/search "
          "(poza secret/config; siec: boolean "
          "agent_observer_network);\n");
    kputs("  allow agent_t jrk_t/user_home_t:file read/write; "
          "source_t/python_exec_t/shell_exec_t:file write "
          "(boolean agent_code);\n");
    kputs("  allow agent_t network_t:network connect "
          "(boolean agent_network);\n");
    kputs("  allow agent_t disk_t:disk write "
          "(boolean agent_disks); package_t:package install "
          "(boolean agent_getit);\n");
    kputs("  allow agent_admin_t *:system/package/disk/crypto "
          "manage (poza secret i polityka SELinux);\n");
    kputs("  neverallow agent_t/agent_admin_t/"
          "agent_observer_t secret_t:file read/write;\n");
    kputs("  neverallow agent_t/agent_admin_t/"
          "agent_observer_t security_t:security "
          "setenforce/setbool/relabel;\n");
    kputs("  neverallow agent_t/agent_admin_t/"
          "agent_observer_t agent_mgmt_t:agent manage;\n");
    kputs("Typy ("); kputnum((u64)NTYPES); kputs("):");
    for (int i = 0; i < NTYPES; i++) {
        kputs(i % 4 == 0 ? "\n  " : " ");
        kputs(se_types[i]);
    }
    kputs("\nBooleany: getsebool -a; file_contexts: "
          "semanage fcontext -l\n");
}
static void print_file_contexts(void) {
    static const char *rules[] = {
        "/mnt/jrk/system.cfg    system_u:object_r:system_cfg_t:s0",
        "/mnt/jrk/agenci.cfg    system_u:object_r:agent_cfg_t:s0",
        "/mnt/jrk/getit-cache.txt system_u:object_r:package_cache_t:s0",
        "/mnt/jrk(/.*)?\\.sh    system_u:object_r:shell_exec_t:s0",
        "/mnt/jrk(/.*)?\\.py    system_u:object_r:python_exec_t:s0",
        "/mnt/jrk(/.*)?\\.(c|h) system_u:object_r:source_t:s0",
        "/mnt/jrk(/.*)?         system_u:object_r:jrk_t:s0",
        "/bin(/.*)?             system_u:object_r:bin_t:s0",
        "/usr/bin(/.*)?         system_u:object_r:bin_t:s0",
        "/etc/passwd            system_u:object_r:passwd_file_t:s0",
        "/etc/shadow            system_u:object_r:shadow_t:s0",
        "/etc/sudoers           system_u:object_r:sudoers_t:s0",
        "/etc/selinux(/.*)?     system_u:object_r:selinux_config_t:s0",
        "/etc(/.*)?             system_u:object_r:etc_t:s0",
        "/home(/.*)?            system_u:object_r:user_home_t:s0",
        "/root(/.*)?            system_u:object_r:admin_home_t:s0",
        "/var/log(/.*)?         system_u:object_r:var_log_t:s0",
        "/proc(/.*)?            system_u:object_r:proc_t:s0",
        "/sys/fs/selinux(/.*)?  system_u:object_r:selinuxfs_t:s0",
        "/dev(/.*)?             system_u:object_r:device_t:s0",
    };
    for (unsigned i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        kputs(rules[i]); kputs("\n");
    }
    for (int i = 0; i < SE_MAX_LABELS; i++)
        if (labels[i].used) {
            kputs(labels[i].path);
            kputs(labels[i].recursive ? " (-R)  " : "  ");
            kputs(labels[i].context); kputs("  [chcon]\n");
        }
}
static void print_contexts(void) {
    struct se_subject s; current_subject(&s);
    kputs("Konteksty podmiotow (procesy/agenci):\n");
    kputs("  system_u:system_r:kernel_t:s0 kernel\n");
    kputs("  root:sysadm_r:sysadm_t:s0 armash (root/sudo)\n");
    kputs("  armani_u:unconfined_r:unconfined_t:s0 armash\n");
    for (int i = 0; i < agents_export_count(); i++) {
        char name[24], kind[16];
        int role, enabled, builtin; unsigned perms;
        if (!agents_export_get(i, name, sizeof(name), kind,
                               sizeof(kind), &role, &enabled,
                               &perms, &builtin))
            continue;
        const char *type = role == 3 ? "agent_admin_t"
                         : role == 1 ? "agent_observer_t"
                                     : "agent_t";
        char ctx[80];
        make_context(ctx, sizeof(ctx), "agent_u", "agent_r", type);
        kputs("  "); kputs(ctx); kputs(" agent:");
        kputs(name); kputs(enabled ? " [ON]\n" : " [off]\n");
    }
    kputs("  system_u:system_r:brave_t:s0 brave\n");
    kputs("  system_u:system_r:tor_t:s0 tor\n");
    kputs("  system_u:system_r:sshd_t:s0 sshd\n");
    kputs("Biezacy: "); kputs(s.context); kputs(" (");
    kputs(s.name); kputs(")\n");
    kputs("Konteksty plikow: ls -Z <sciezka>, "
          "matchpathcon <sciezka>\n");
}
static void print_avc(void) {
    if (!avc_count) {
        kputs("ausearch: brak odmow AVC w tej sesji\n");
        return;
    }
    int start = avc_count > SE_AVC_LINES
                    ? avc_count - SE_AVC_LINES : 0;
    for (int i = start; i < avc_count; i++) {
        kputs(avc_log[i % SE_AVC_LINES]); kputs("\n");
    }
}
static int cmd_ls_z(const char *arg) {
    char path[128];
    if (!arg[0]) {
        static const char *roots[] = {
            "/", "/bin", "/etc", "/etc/selinux", "/home/armani",
            "/root", "/var/log", "/proc", "/dev", "/mnt/jrk",
            "/mnt/jrk/system.cfg", "/mnt/jrk/agenci.cfg",
        };
        for (unsigned i = 0; i < sizeof(roots) / sizeof(roots[0]);
             i++) {
            char ctx[80];
            selinux_path_context(roots[i], ctx, sizeof(ctx));
            kputs(ctx); kputs(" "); kputs(roots[i]); kputs("\n");
        }
        return 1;
    }
    resolve_path(arg, path, sizeof(path));
    if (streq(path, "/mnt/jrk")) {
        char ctx[80];
        selinux_path_context(path, ctx, sizeof(ctx));
        kputs(ctx); kputs(" "); kputs(path); kputs("/\n");
        char names[32][32];
        int n = fs_jrk_list(path, names, 32);
        if (n < 0) {
            kputs("ls -Z: JRK niezamontowany "
                  "(sudo mkfs.jrk; sudo mount /dev/ram0 /mnt/jrk)\n");
            return 1;
        }
        for (int i = 0; i < n; i++) {
            char full[128];
            scpy(full, "/mnt/jrk/", sizeof(full));
            scat(full, names[i], sizeof(full));
            selinux_path_context(full, ctx, sizeof(ctx));
            kputs(ctx); kputs(" "); kputs(names[i]); kputs("\n");
        }
        return 1;
    }
    char ctx[80];
    selinux_path_context(path, ctx, sizeof(ctx));
    kputs(ctx); kputs(" "); kputs(path); kputs("\n");
    return 1;
}
static int cmd_ps_z(void) {
    kputs("LABEL                             PID CMD\n");
    kputs("system_u:system_r:kernel_t:s0     1 kernel\n");
    struct se_subject s; current_subject(&s);
    kputs(s.context); kputs(" 2 armash\n");
    for (int i = 0; i < agents_export_count(); i++) {
        char name[24], kind[16];
        int role, enabled, builtin; unsigned perms;
        if (!agents_export_get(i, name, sizeof(name), kind,
                               sizeof(kind), &role, &enabled,
                               &perms, &builtin))
            continue;
        const char *type = role == 3 ? "agent_admin_t"
                         : role == 1 ? "agent_observer_t"
                                     : "agent_t";
        char ctx[80], nb[24];
        make_context(ctx, sizeof(ctx), "agent_u", "agent_r", type);
        kputs(ctx); kputs(" ");
        num_str(nb, (u64)(10 + i)); kputs(nb);
        kputs(" agent:"); kputs(name);
        kputs(enabled ? "\n" : " [off]\n");
    }
    kputs("system_u:system_r:brave_t:s0      30 brave\n");
    kputs("system_u:system_r:tor_t:s0        31 tor\n");
    kputs("system_u:system_r:sshd_t:s0       32 sshd\n");
    return 1;
}
static int cmd_selinux_test(void) {
    int ok = 0, total = 0;
    struct se_subject agent = { "", "agent_t", "test", 1, 2 };
    struct se_subject observer = { "", "agent_observer_t",
                                   "test", 1, 1 };
    struct se_subject admin = { "", "agent_admin_t", "test", 1, 3 };
    struct se_subject user = { "", "unconfined_t", "armani", 0, 0 };
    struct se_subject sysadm = { "", "sysadm_t", "root", 0, 0 };
    total++; if (valid_context("agent_u:agent_r:agent_t:s0")) ok++;
    total++; if (!valid_context("agent_u:agent_r:zly_t:s0")) ok++;
    total++; if (!policy_allow(&agent, "system_cfg_t", "file",
                               "read")) ok++;
    total++; if (policy_allow(&agent, "jrk_t", "file", "write"))
        ok++;
    total++; if (!policy_allow(&observer, "jrk_t", "file",
                               "write")) ok++;
    total++; if (policy_allow(&observer, "jrk_t", "file", "read"))
        ok++;
    total++; if (!policy_allow(&admin, "security_t", "security",
                               "setenforce")) ok++;
    total++; if (!policy_allow(&user, "secret_t", "file", "read") ||
                 boolean_on("unconfined_read_secret")) ok++;
    total++; if (policy_allow(&sysadm, "secret_t", "file", "read"))
        ok++;
    char ctx[80];
    selinux_path_context("/mnt/jrk/system.cfg", ctx, sizeof(ctx));
    total++; if (contains(ctx, "system_cfg_t")) ok++;
    selinux_path_context("/bin/sestatus", ctx, sizeof(ctx));
    total++; if (contains(ctx, "bin_t")) ok++;
    kputs("selinux test: "); kputnum((u64)ok); kputs("/");
    kputnum((u64)total);
    kputs(ok == total ? " PASS (konteksty, polityka targeted, "
                         "secret, agenci)\n" : " FAIL\n");
    return 1;
}

int selinux_handle(const char *line) {
    char word[32];
    const char *rest = next_token(line, word, sizeof(word));
    if (streq(word, "sestatus")) {
        print_sestatus(contains(rest, "-v") ||
                       contains(rest, "--verbose"));
        return 1;
    }
    if (streq(word, "getenforce")) {
        kputs(selinux_mode_name()); kputs("\n");
        return 1;
    }
    if (streq(word, "setenforce")) return cmd_setenforce(rest);
    if (streq(word, "chcon")) return cmd_chcon(rest);
    if (streq(word, "restorecon")) return cmd_restorecon(rest);
    if (streq(word, "getsebool")) return cmd_getsebool(rest);
    if (streq(word, "setsebool")) return cmd_setsebool(rest);
    if (streq(word, "ausearch")) { print_avc(); return 1; }
    if (streq(word, "matchpathcon")) {
        if (!rest[0]) {
            kputs("uzycie: matchpathcon <sciezka>\n");
            return 1;
        }
        char path[128], ctx[80];
        resolve_path(rest, path, sizeof(path));
        default_context_for_path(path, ctx, sizeof(ctx));
        kputs(path); kputs(" "); kputs(ctx); kputs("\n");
        return 1;
    }
    if (streq(word, "semanage")) {
        if (starts(rest, "fcontext")) { print_file_contexts(); return 1; }
        if (starts(rest, "boolean")) {
            for (int i = 0; i < NBOOLEANS; i++) {
                kputs(booleans[i].name);
                kputs(booleans[i].on ? " (on)   " : " (off)  ");
                kputs(booleans[i].desc); kputs("\n");
            }
            return 1;
        }
        if (starts(rest, "user")) {
            kputs("system_u  system_r\n");
            kputs("root      sysadm_r\n");
            kputs("armani_u  unconfined_r\n");
            kputs("agent_u   agent_r\n");
            kputs("user_u    user_r\n");
            return 1;
        }
        kputs("uzycie: semanage fcontext -l | boolean -l | "
              "user -l\n");
        return 1;
    }
    if (streq(word, "ls") &&
        (streq(rest, "-Z") || starts(rest, "-Z ")))
        return cmd_ls_z(streq(rest, "-Z") ? "" : rest + 3);
    if (streq(word, "id") && streq(rest, "-Z")) {
        struct se_subject s; current_subject(&s);
        kputs("context="); kputs(s.context); kputs("\n");
        return 1;
    }
    if (streq(word, "ps") && streq(rest, "-Z"))
        return cmd_ps_z();
    if (streq(word, "selinux")) {
        if (!rest[0] || streq(rest, "status")) {
            print_sestatus(1); return 1;
        }
        if (streq(rest, "policy")) { print_policy(); return 1; }
        if (streq(rest, "contexts")) { print_contexts(); return 1; }
        if (streq(rest, "booleans")) { print_booleans(); return 1; }
        if (streq(rest, "audit")) { print_avc(); return 1; }
        if (streq(rest, "test")) return cmd_selinux_test();
        if (starts(rest, "config ")) {
            int mode;
            if (!parse_mode(rest + 7, &mode)) {
                kputs("uzycie: sudo selinux config "
                      "enforcing|permissive|disabled\n");
                return 1;
            }
            return cmd_setenforce(rest + 7);
        }
        if (streq(rest, "relabel")) {
            if (!require_sysadm("restorecon", "relabel")) return 1;
            for (int i = 0; i < SE_MAX_LABELS; i++)
                labels[i].used = 0;
            kputs("selinux: relabel - etykiety chcon usuniete, "
                  "obowiazuja file_contexts");
            security_event("selinux relabel: file_contexts");
            save_config_note();
            return 1;
        }
        kputs("uzycie: selinux status|policy|contexts|booleans|"
              "audit|test|config <tryb>|relabel\n");
        kputs("komendy: sestatus, getenforce, setenforce, chcon, "
              "restorecon, getsebool, setsebool, semanage, "
              "ausearch, matchpathcon, ls -Z, id -Z, ps -Z\n");
        return 1;
    }
    return 0;
}

int selinux_cat_file(const char *path) {
    if (streq(path, "/etc/selinux/config")) {
        kputs("# SELinux ArmaniOS (polityka targeted)\n");
        kputs("SELINUX=");
        kputs(se_config_mode == SE_ENFORCING ? "enforcing\n"
              : se_config_mode == SE_PERMISSIVE ? "permissive\n"
                                                : "disabled\n");
        kputs("SELINUXTYPE=targeted\n");
        kputs("# zmiana: sudo setenforce Enforcing|Permissive|"
              "Disabled\n");
        return 1;
    }
    if (streq(path, "/etc/selinux/targeted/contexts/files/"
                    "file_contexts")) {
        print_file_contexts();
        return 1;
    }
    if (streq(path, "/sys/fs/selinux/enforce")) {
        kputs(se_mode == SE_ENFORCING ? "1\n" : "0\n");
        return 1;
    }
    if (streq(path, "/sys/fs/selinux/policyvers")) {
        kputs("33\n");
        return 1;
    }
    if (streq(path, "/sys/fs/selinux/mls")) {
        kputs("1\n");
        return 1;
    }
    return 0;
}

void selinux_init(void) {
    se_mode = SE_ENFORCING;
    se_config_mode = SE_ENFORCING;
    kputs("selinux: targeted policy, tryb Enforcing "
          "(userspace 3.12, silnik natywny MAC; sestatus)\n");
    security_event("selinux_init: targeted Enforcing");
}

/* ---------- trwalosc (persist.c) ---------- */
int selinux_import_mode(const char *mode) {
    int m;
    if (!parse_mode(mode, &m)) return 0;
    se_mode = m;
    se_config_mode = m;
    return 1;
}
int selinux_boolean_count(void) { return NBOOLEANS; }
int selinux_boolean_get(int i, char *name, int nmax, int *on) {
    if (i < 0 || i >= NBOOLEANS) return 0;
    scpy(name, booleans[i].name, nmax);
    *on = booleans[i].on;
    return 1;
}
int selinux_boolean_import(const char *name, int on) {
    for (int i = 0; i < NBOOLEANS; i++)
        if (streq(booleans[i].name, name)) {
            booleans[i].on = on ? 1 : 0;
            return 1;
        }
    return 0;
}
int selinux_label_count(void) {
    int n = 0;
    for (int i = 0; i < SE_MAX_LABELS; i++)
        if (labels[i].used) n++;
    return n;
}
int selinux_label_get(int i, char *path, int pmax,
                      char *context, int cmax, int *recursive) {
    int seen = 0;
    for (int k = 0; k < SE_MAX_LABELS; k++) {
        if (!labels[k].used) continue;
        if (seen++ != i) continue;
        scpy(path, labels[k].path, pmax);
        scpy(context, labels[k].context, cmax);
        *recursive = labels[k].recursive;
        return 1;
    }
    return 0;
}
int selinux_label_import(const char *path, const char *context,
                         int recursive) {
    if (!valid_context(context)) return 0;
    return set_label(path, context, recursive);
}
