/* Cython: tlumaczenie C na Python (kernel ROBIN 6.0).
   Glowna nazwa komendy: cython; alias: c2py (stara nazwa).
   Translator podzbioru C, linia po linii, z wcieciami
   z klamer. Obsluguje: #include/#define, funkcje i prototypy,
   deklaracje (tez tablice i wiele zmiennych naraz), if/else,
   for (range), while, switch/case, break/continue, return,
   printf (%d/%s/%f/%c/%% -> f-string), puts/putchar,
   operatory &&/||/!, true/false/NULL, rzutowania (int)x,
   komentarze // i blokowe. Poza podzbiorem (struct/enum/
   typedef/wskazniki/goto/do-while) zostawia komentarz TODO
   w wyniku zamiast udawac poprawne tlumaczenie. */
#include "cython.h"
#include "libs.h"
#include "fs.h"
#include "drivers.h"

static int streq(const char *a, const char *b) {
    int i = 0; while (a[i] && a[i] == b[i]) i++; return a[i] == b[i];
}
static int starts(const char *s, const char *p) {
    int i = 0; while (p[i]) { if (s[i] != p[i]) return 0; i++; }
    return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int is_space(char c) { return c == ' ' || c == '\t' || c == '\r'; }
static int is_alpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int is_alnum(char c) {
    return is_alpha(c) || (c >= '0' && c <= '9');
}
static void putnum(int v) {
    char b[16]; lib_itoa(v, b, sizeof(b)); kputs(b);
}

/* ---------- bufory ---------- */
#define SRC_MAX 8192
#define OUT_MAX 16384
#define LINE_MAX_C 512
static char src_buf[SRC_MAX];
static char out_buf[OUT_MAX];
static int out_len;
static int out_lines;

static void out_add(const char *s) {
    int n = slen(s);
    if (out_len + n >= OUT_MAX - 1) n = OUT_MAX - 1 - out_len;
    if (n <= 0) return;
    lib_memcpy(out_buf + out_len, s, n);
    out_len += n;
    out_buf[out_len] = 0;
}
static void out_indent(int depth) {
    for (int i = 0; i < depth; i++) out_add("    ");
}
static void out_line(int depth, const char *s) {
    out_indent(depth);
    out_add(s);
    out_add("\n");
    out_lines++;
}

/* ---------- pomocnicze na tekscie ---------- */
/* Przytnij biale znaki z obu stron (w miejscu), zwroc poczatek. */
static char *trim(char *s) {
    while (is_space(*s)) s++;
    int n = slen(s);
    while (n > 0 && is_space(s[n - 1])) s[--n] = 0;
    return s;
}
/* Czy slowo w s zaczyna sie od word i konczy granica slowa. */
static int word_is(const char *s, const char *word) {
    int n = slen(word);
    if (lib_strncmp(s, word, n) != 0) return 0;
    return !is_alnum(s[n]);
}
/* Podziel po separatorze na poziomie 0 (poza nawiasami i
   stringami). Modyfikuje buf, zwraca liczbe czesci. */
static int split_top(char *buf, char sep, char **parts, int max_parts) {
    int n = 0, depth = 0, in_str = 0, in_chr = 0;
    parts[n++] = buf;
    for (int i = 0; buf[i]; i++) {
        char c = buf[i];
        if (in_str) {
            if (c == '\\') i++;
            else if (c == '"') in_str = 0;
            continue;
        }
        if (in_chr) {
            if (c == '\\') i++;
            else if (c == '\'') in_chr = 0;
            continue;
        }
        if (c == '"') in_str = 1;
        else if (c == '\'') in_chr = 1;
        else if (c == '(' || c == '[' || c == '{') depth++;
        else if (c == ')' || c == ']' || c == '}') depth--;
        else if (c == sep && depth == 0 && n < max_parts) {
            buf[i] = 0;
            parts[n++] = buf + i + 1;
        }
    }
    return n;
}
/* Zawartosc nawiasow od pierwszego '(' w s; zwraca wskaznik
   za zamykajacym ')' albo 0. Wynik w dst. */
static const char *paren_content(const char *s, char *dst, int max) {
    const char *p = s;
    while (*p && *p != '(') p++;
    if (!*p) return 0;
    p++;
    int depth = 1, n = 0, in_str = 0, in_chr = 0;
    while (*p) {
        char c = *p;
        if (in_str) {
            if (c == '\\' && p[1]) {
                if (n < max - 2) { dst[n++] = c; dst[n++] = p[1]; }
                p += 2; continue;
            }
            if (c == '"') in_str = 0;
        } else if (in_chr) {
            if (c == '\\' && p[1]) {
                if (n < max - 2) { dst[n++] = c; dst[n++] = p[1]; }
                p += 2; continue;
            }
            if (c == '\'') in_chr = 0;
        } else if (c == '"') in_str = 1;
        else if (c == '\'') in_chr = 1;
        else if (c == '(') depth++;
        else if (c == ')') {
            depth--;
            if (depth == 0) { dst[n] = 0; return p + 1; }
        }
        if (n < max - 1) dst[n++] = c;
        p++;
    }
    dst[n] = 0;
    return 0;
}

/* ---------- tlumaczenie wyrazenia ---------- */
static const char *cast_types[] = {
    "int", "long", "short", "char", "float", "double",
    "unsigned", "signed", "size_t", 0
};
static int is_cast_type(const char *w) {
    for (int i = 0; cast_types[i]; i++)
        if (streq(w, cast_types[i])) return 1;
    return 0;
}

/* Wyrazenie C -> Python: operatory logiczne, true/false/NULL,
   rzutowania, literaly znakowe, -> na ., strlen na len. */
static void expr_py(const char *in, char *out, int max) {
    int o = 0;
    int n = slen(in);
    for (int i = 0; i < n; i++) {
        char c = in[i];
        if (o >= max - 16) break;
        if (c == '"') {  /* string: kopiuj 1:1 */
            out[o++] = c; i++;
            while (i < n && in[i] != '"') {
                if (in[i] == '\\' && i + 1 < n) {
                    out[o++] = in[i]; out[o++] = in[i + 1]; i += 2;
                } else out[o++] = in[i++];
            }
            if (i < n) out[o++] = in[i];
            continue;
        }
        if (c == '\'') {  /* literal znakowy -> string */
            out[o++] = '"'; i++;
            while (i < n && in[i] != '\'') {
                if (in[i] == '\\' && i + 1 < n) {
                    out[o++] = in[i]; out[o++] = in[i + 1]; i += 2;
                } else if (in[i] == '"') {
                    out[o++] = '\\'; out[o++] = '"'; i++;
                } else out[o++] = in[i++];
            }
            out[o++] = '"';
            continue;
        }
        if ((c == '&' && in[i + 1] == '&') ||
            (c == '|' && in[i + 1] == '|')) {
            const char *op = c == '&' ? " and " : " or ";
            while (o > 0 && out[o - 1] == ' ') o--;
            lib_strcpy(out + o, op, max - o); o += slen(op);
            i += 2;
            while (i < n && is_space(in[i])) i++;
            i--;
            continue;
        }
        if (c == '!' && in[i + 1] != '=') {
            lib_strcpy(out + o, "not ", max - o); o += 4;
            i++;
            while (i < n && is_space(in[i])) i++;
            i--;
            continue;
        }
        if (c == '-' && in[i + 1] == '>') {
            out[o++] = '.'; i++;
            continue;
        }
        if (c == '(') {  /* rzutowanie (int)x -> int(x) */
            char w[24]; int wn = 0, j = i + 1;
            while (j < n && is_space(in[j])) j++;
            while (j < n && is_alpha(in[j]) && wn < 23) w[wn++] = in[j++];
            w[wn] = 0;
            int k = j;
            while (k < n && (is_space(in[k]) || in[k] == '*')) k++;
            if (wn > 0 && is_cast_type(w) && in[k] == ')') {
                const char *fn = streq(w, "float") ||
                    streq(w, "double") ? "float" :
                    streq(w, "char") ? "chr" : "int";
                lib_strcpy(out + o, fn, max - o); o += slen(fn);
                out[o++] = '(';
                i = k;  /* za ')' idzie operand */
                /* operand: identyfikator, liczba albo nawias */
                int m = i + 1;
                while (m < n && is_space(in[m])) m++;
                if (in[m] == '(') {
                    int depth = 0;
                    while (m < n) {
                        out[o++] = in[m];
                        if (in[m] == '(') depth++;
                        else if (in[m] == ')') {
                            depth--;
                            if (depth == 0) { m++; break; }
                        }
                        m++;
                    }
                } else {
                    while (m < n && (is_alnum(in[m]) || in[m] == '.'))
                        out[o++] = in[m++];
                }
                out[o++] = ')';
                i = m - 1;
                continue;
            }
            out[o++] = c;
            continue;
        }
        if (is_alpha(c)) {
            char w[40]; int wn = 0;
            while (i < n && is_alnum(in[i]) && wn < 39) w[wn++] = in[i++];
            w[wn] = 0; i--;
            const char *rep = w;
            if (streq(w, "true")) rep = "True";
            else if (streq(w, "false")) rep = "False";
            else if (streq(w, "NULL")) rep = "None";
            else if (streq(w, "strlen")) rep = "len";
            else if (streq(w, "sizeof")) rep = "len";
            lib_strcpy(out + o, rep, max - o); o += slen(rep);
            continue;
        }
        out[o++] = c;
    }
    out[o] = 0;
}

/* ---------- typy i deklaracje ---------- */
static const char *type_words[] = {
    "int", "long", "short", "char", "float", "double", "void",
    "unsigned", "signed", "size_t", "bool", "_Bool",
    "const", "static", "extern", "volatile", "register",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t", 0
};
static int is_type_word(const char *w) {
    for (int i = 0; type_words[i]; i++)
        if (streq(w, type_words[i])) return 1;
    return 0;
}
/* Zdejmij slowa typow z poczatku; zwroc reszte i ustaw flagi.
   Zwraca 0, gdy na poczatku nie ma typu. */
static const char *strip_types(const char *s, int *is_float,
                               int *is_char, int *is_ptr) {
    const char *p = s;
    int any = 0;
    *is_float = 0; *is_char = 0; *is_ptr = 0;
    for (;;) {
        while (is_space(*p)) p++;
        char w[24]; int wn = 0;
        const char *q = p;
        while (is_alpha(*q) && wn < 23) w[wn++] = *q++;
        w[wn] = 0;
        if (wn == 0 || !is_type_word(w)) break;
        if (streq(w, "float") || streq(w, "double")) *is_float = 1;
        if (streq(w, "char")) *is_char = 1;
        any = 1;
        p = q;
    }
    if (!any) return 0;
    while (is_space(*p)) p++;
    while (*p == '*') { *is_ptr = 1; p++; while (is_space(*p)) p++; }
    return p;
}

/* Jedna deklaracja zmiennej (bez typu) -> linia Pythona. */
static void decl_one(char *d, int is_float, int is_char, int is_ptr,
                     int depth) {
    d = trim(d);
    if (!*d) return;
    /* nazwa */
    char name[48]; int nn = 0;
    while (is_alnum(*d) && nn < 47) name[nn++] = *d++;
    name[nn] = 0;
    if (nn == 0) return;
    while (is_space(*d)) d++;
    char line[LINE_MAX_C];
    if (*d == '(') {  /* prototyp funkcji */
        lib_snprintf(line, sizeof(line),
                     "# prototyp: %s(...) (definicja nizej)", name);
        out_line(depth, line);
        return;
    }
    int is_array = 0;
    char arr_size[32]; arr_size[0] = 0;
    if (*d == '[') {
        is_array = 1;
        d++;
        int an = 0;
        while (*d && *d != ']' && an < 31) arr_size[an++] = *d++;
        arr_size[an] = 0;
        if (*d == ']') d++;
        while (is_space(*d)) d++;
    }
    char init_py[LINE_MAX_C];
    init_py[0] = 0;
    if (*d == '=') {
        d++;
        char *init = trim(d);
        if (init[0] == '{') {  /* inicjalizator tablicy */
            int ln = slen(init);
            if (ln > 0 && init[ln - 1] == '}') init[ln - 1] = 0;
            char inner[LINE_MAX_C];
            expr_py(init + 1, inner, sizeof(inner));
            lib_snprintf(init_py, sizeof(init_py), "[%s]", inner);
        } else {
            expr_py(init, init_py, sizeof(init_py));
        }
    }
    if (init_py[0]) {
        lib_snprintf(line, sizeof(line), "%s = %s", name, init_py);
    } else if (is_array) {
        char *sz = trim(arr_size);
        if (is_char)
            lib_snprintf(line, sizeof(line), "%s = \"\"", name);
        else if (*sz)
            lib_snprintf(line, sizeof(line), "%s = [0] * %s",
                         name, sz);
        else
            lib_snprintf(line, sizeof(line), "%s = []", name);
    } else if (is_ptr) {
        lib_snprintf(line, sizeof(line), "%s = None", name);
    } else if (is_char) {
        lib_snprintf(line, sizeof(line), "%s = \"\"", name);
    } else if (is_float) {
        lib_snprintf(line, sizeof(line), "%s = 0.0", name);
    } else {
        lib_snprintf(line, sizeof(line), "%s = 0", name);
    }
    out_line(depth, line);
}

/* ---------- printf / puts ---------- */
/* printf("fmt", a, b) -> print(f"...{a}...{b}") */
static void printf_py(char *args, int depth) {
    char *parts[12];
    int np = split_top(args, ',', parts, 12);
    char *fmt = trim(parts[0]);
    char line[LINE_MAX_C];
    if (fmt[0] != '"') {  /* printf(zmienna) */
        char e[256]; expr_py(fmt, e, sizeof(e));
        lib_snprintf(line, sizeof(line), "print(%s, end=\"\")", e);
        out_line(depth, line);
        return;
    }
    /* zawartosc formatu bez cudzyslowow */
    char f[320]; int fn = 0;
    for (int i = 1; fmt[i] && fmt[i] != '"' && fn < 319; i++) {
        if (fmt[i] == '\\' && fmt[i + 1]) {
            f[fn++] = fmt[i]; f[fn++] = fmt[i + 1]; i++;
        } else f[fn++] = fmt[i];
    }
    f[fn] = 0;
    int newline = 0;
    if (fn >= 2 && f[fn - 2] == '\\' && f[fn - 1] == 'n') {
        f[fn - 2] = 0; newline = 1;
    }
    char body[LINE_MAX_C]; int bn = 0;
    int argi = 1;
    for (int i = 0; f[i] && bn < LINE_MAX_C - 40; i++) {
        if (f[i] == '%' && f[i + 1] == '%') { body[bn++] = '%'; i++; continue; }
        if (f[i] == '%') {
            /* pomin flagi/szerokosc, np. %-10d, %.2f */
            int j = i + 1;
            while (f[j] && (f[j] == '-' || f[j] == '+' ||
                   f[j] == ' ' || f[j] == '#' ||
                   (f[j] >= '0' && f[j] <= '9') || f[j] == '.'))
                j++;
            char spec = f[j];
            if ((spec == 'd' || spec == 'i' || spec == 'u' ||
                 spec == 'f' || spec == 's' || spec == 'c' ||
                 spec == 'x' || spec == 'X' || spec == 'g') &&
                argi < np) {
                char e[160];
                expr_py(trim(parts[argi++]), e, sizeof(e));
                body[bn++] = '{';
                int en = slen(e);
                lib_memcpy(body + bn, e, en); bn += en;
                if (spec == 'f' || spec == 'g') {
                    lib_memcpy(body + bn, ":.6f", 5); bn += 5;
                } else if (spec == 'x') {
                    lib_memcpy(body + bn, ":x", 2); bn += 2;
                }
                body[bn++] = '}';
                i = j;
                continue;
            }
            body[bn++] = f[i];
            continue;
        }
        if (f[i] == '{' || f[i] == '}') body[bn++] = f[i];
        body[bn++] = f[i];
    }
    body[bn] = 0;
    if (np > 1)
        lib_snprintf(line, sizeof(line), "print(f\"%s\"%s)", body,
                     newline ? "" : ", end=\"\"");
    else
        lib_snprintf(line, sizeof(line), "print(\"%s\"%s)", body,
                     newline ? "" : ", end=\"\"");
    out_line(depth, line);
}

/* ---------- for -> range ---------- */
/* Zwraca 1, gdy udalo sie range; inaczej 0 (fallback while). */
static int for_range(char *inside, int depth) {
    char *parts[4];
    int np = split_top(inside, ';', parts, 4);
    if (np != 3) return 0;
    char *init = trim(parts[0]);
    char *cond = trim(parts[1]);
    char *step = trim(parts[2]);
    /* init: [typ] var = start */
    int fl, ch, ptr;
    const char *rest = strip_types(init, &fl, &ch, &ptr);
    if (rest) init = (char *)rest;
    char var[48]; int vn = 0;
    while (is_alnum(*init) && vn < 47) var[vn++] = *init++;
    var[vn] = 0;
    while (is_space(*init)) init++;
    if (!vn || *init != '=') return 0;
    char start[96]; expr_py(trim(init + 1), start, sizeof(start));
    /* cond: var < end / <= / > / >= / != */
    char *c = cond;
    char cvar[48]; int cn = 0;
    while (is_alnum(*c) && cn < 47) cvar[cn++] = *c++;
    cvar[cn] = 0;
    if (!streq(cvar, var)) return 0;
    while (is_space(*c)) c++;
    char op[3]; int on = 0;
    while ((*c == '<' || *c == '>' || *c == '!' || *c == '=') && on < 2)
        op[on++] = *c++;
    op[on] = 0;
    char end[96]; expr_py(trim(c), end, sizeof(end));
    /* step: var++ / ++var / var-- / var += k / var -= k */
    int step_val = 0;  /* 0 = nieznany */
    char step_txt[32]; step_txt[0] = 0;
    char *s = step;
    if (starts(s, "++") || starts(s, "--"))
        step_val = s[0] == '+' ? 1 : -1;
    else {
        while (is_alnum(*s)) s++;
        while (is_space(*s)) s++;
        if (starts(s, "++")) step_val = 1;
        else if (starts(s, "--")) step_val = -1;
        else if (starts(s, "+=")) {
            expr_py(trim(s + 2), step_txt, sizeof(step_txt));
            step_val = 2;  /* dodatni, wartosc w step_txt */
        } else if (starts(s, "-=")) {
            char tmp[32]; expr_py(trim(s + 2), tmp, sizeof(tmp));
            lib_snprintf(step_txt, sizeof(step_txt), "-%s", tmp);
            step_val = -2;
        }
    }
    if (step_val == 0) return 0;
    char line[LINE_MAX_C];
    char end_adj[128];
    if (streq(op, "<") && step_val > 0) {
        if (step_val == 1)
            lib_snprintf(line, sizeof(line),
                         "for %s in range(%s, %s):", var, start, end);
        else
            lib_snprintf(line, sizeof(line),
                         "for %s in range(%s, %s, %s):",
                         var, start, end, step_txt);
    } else if (streq(op, "<=") && step_val > 0) {
        lib_snprintf(end_adj, sizeof(end_adj), "%s + 1", end);
        if (step_val == 1)
            lib_snprintf(line, sizeof(line),
                         "for %s in range(%s, %s):", var, start, end_adj);
        else
            lib_snprintf(line, sizeof(line),
                         "for %s in range(%s, %s, %s):",
                         var, start, end_adj, step_txt);
    } else if (streq(op, ">") && step_val < 0) {
        if (step_val == -1)
            lib_snprintf(line, sizeof(line),
                         "for %s in range(%s, %s, -1):", var, start, end);
        else
            lib_snprintf(line, sizeof(line),
                         "for %s in range(%s, %s, %s):",
                         var, start, end, step_txt);
    } else if (streq(op, ">=") && step_val < 0) {
        lib_snprintf(end_adj, sizeof(end_adj), "%s - 1", end);
        if (step_val == -1)
            lib_snprintf(line, sizeof(line),
                         "for %s in range(%s, %s, -1):",
                         var, start, end_adj);
        else
            lib_snprintf(line, sizeof(line),
                         "for %s in range(%s, %s, %s):",
                         var, start, end_adj, step_txt);
    } else return 0;
    out_line(depth, line);
    return 1;
}

/* ---------- glowny translator ---------- */
static int has_main;
#define MAX_DEPTH 24
static char block_kind[MAX_DEPTH];   /* 'b' blok, 's' switch */
static int switch_first[MAX_DEPTH];
static char switch_var[MAX_DEPTH][64];

static void translate(const char *src) {
    out_len = 0; out_lines = 0; out_buf[0] = 0;
    has_main = 0;
    out_add("# Przetlumaczono z C przez Cython (ArmaniOS, kernel ROBIN ");
    out_add(KERNEL_VERSION);
    out_add(")\n");
    out_add("# Podzbior C: funkcje, if/for/while/switch, printf, tablice.\n");
    int depth = 0;
    int pending_indent = 0;   /* naglowek bez klamry: 1 linia */
    int in_block_comment = 0;
    int skip_depth = -1;      /* struct/enum: pomin do klamry */
    const char *p = src;
    while (*p) {
        /* jedna linia zrodla */
        char raw[LINE_MAX_C]; int rn = 0;
        while (*p && *p != '\n') {
            if (rn < LINE_MAX_C - 1) raw[rn++] = *p;
            p++;
        }
        if (*p == '\n') p++;
        raw[rn] = 0;
        char *line = trim(raw);
        /* komentarze blokowe */
        if (in_block_comment) {
            char *end = (char *)lib_strstr(line, "*/");
            if (!end) continue;
            in_block_comment = 0;
            line = trim(end + 2);
            if (!*line) continue;
        }
        if (starts(line, "/*")) {
            char *end = (char *)lib_strstr(line + 2, "*/");
            char comment[LINE_MAX_C];
            if (end) {
                *end = 0;
                lib_snprintf(comment, sizeof(comment), "#%s", line + 2);
                out_line(depth, trim(comment));
                line = trim(end + 2);
                if (!*line) continue;
            } else {
                lib_snprintf(comment, sizeof(comment), "#%s", line + 2);
                out_line(depth, trim(comment));
                in_block_comment = 1;
                continue;
            }
        }
        if (!*line) { out_add("\n"); continue; }
        if (starts(line, "//")) {
            char comment[LINE_MAX_C];
            lib_snprintf(comment, sizeof(comment), "#%s", line + 2);
            out_line(depth, comment);
            continue;
        }
        /* pominiecie struct/enum/typedef z klamra */
        if (skip_depth >= 0) {
            for (int i = 0; line[i]; i++) {
                if (line[i] == '{') skip_depth++;
                else if (line[i] == '}') skip_depth--;
            }
            if (skip_depth <= 0) skip_depth = -1;
            continue;
        }
        /* preprocesor */
        if (line[0] == '#') {
            char out[LINE_MAX_C];
            if (starts(line, "#include")) {
                if (lib_strstr(line, "math.h"))
                    out_line(0, "import math");
                else if (lib_strstr(line, "stdlib.h"))
                    out_line(0, "import sys");
                else {
                    lib_snprintf(out, sizeof(out), "# %s", line);
                    out_line(0, out);
                }
            } else if (starts(line, "#define")) {
                char *d = trim(line + 7);
                char name[48]; int nn = 0;
                while (is_alnum(*d) && nn < 47) name[nn++] = *d++;
                name[nn] = 0;
                d = trim(d);
                if (*d && *d != '(') {
                    char e[256]; expr_py(d, e, sizeof(e));
                    lib_snprintf(out, sizeof(out), "%s = %s", name, e);
                    out_line(0, out);
                } else {
                    lib_snprintf(out, sizeof(out),
                                 "# TODO makro: %s", line);
                    out_line(0, out);
                }
            } else {
                lib_snprintf(out, sizeof(out), "# %s", line);
                out_line(0, out);
            }
            continue;
        }
        /* zamkniecie bloku / else / case */
        int cur_depth = depth + (pending_indent ? 1 : 0);
        if (line[0] == '}') {
            if (depth > 0) depth--;
            pending_indent = 0;
            line = trim(line + 1);
            if (!*line || streq(line, ";")) continue;
            cur_depth = depth;
            /* dalej obsluguje else/while ponizej */
        }
        /* zdejmij koncowa klamre otwierajaca i srednik */
        int opens_block = 0;
        int ln = slen(line);
        if (ln > 0 && line[ln - 1] == '{') {
            opens_block = 1;
            line[--ln] = 0;
            line = trim(line);
        }
        if (ln > 0 && line[ln - 1] == ';' && !word_is(line, "for")) {
            line[--ln] = 0;
            line = trim(line);
        }
        if (!*line) {
            if (opens_block) {
                if (depth < MAX_DEPTH) block_kind[depth] = 'b';
                depth++;
            }
            continue;
        }
        char out[LINE_MAX_C];
        char inside[LINE_MAX_C];
        /* struct/enum/union/typedef */
        if (word_is(line, "struct") || word_is(line, "enum") ||
            word_is(line, "union") || word_is(line, "typedef")) {
            lib_snprintf(out, sizeof(out),
                         "# TODO poza podzbiorem Cython: %s", line);
            out_line(cur_depth, out);
            if (opens_block) skip_depth = 1;
            pending_indent = 0;
            continue;
        }
        /* switch / case / default */
        if (word_is(line, "switch")) {
            if (!paren_content(line, inside, sizeof(inside)))
                inside[0] = 0;
            char e[256]; expr_py(trim(inside), e, sizeof(e));
            lib_snprintf(out, sizeof(out), "_cython_switch = %s", e);
            out_line(cur_depth, out);
            if (depth < MAX_DEPTH) {
                block_kind[depth] = 's';
                switch_first[depth] = 1;
                lib_strcpy(switch_var[depth], "_cython_switch",
                           sizeof(switch_var[depth]));
            }
            depth++;
            pending_indent = 0;
            continue;
        }
        if (word_is(line, "case") || word_is(line, "default")) {
            int sw = depth - 1;
            if (sw < 0 || block_kind[sw] != 's') sw = depth;
            if (word_is(line, "default")) {
                out_line(sw, "else:");
            } else {
                char *v = trim(line + 4);
                int vl = slen(v);
                if (vl > 0 && v[vl - 1] == ':') v[--vl] = 0;
                char e[128]; expr_py(trim(v), e, sizeof(e));
                lib_snprintf(out, sizeof(out), "%s _cython_switch == %s:",
                             (sw < MAX_DEPTH && switch_first[sw]) ?
                                 "if" : "elif", e);
                out_line(sw, out);
            }
            if (sw < MAX_DEPTH) switch_first[sw] = 0;
            pending_indent = 0;
            continue;
        }
        /* if / else if / else */
        if (word_is(line, "if") || word_is(line, "else")) {
            const char *kw = "else:";
            if (word_is(line, "else")) {
                char *rest = trim(line + 4);
                if (word_is(rest, "if")) {
                    paren_content(rest, inside, sizeof(inside));
                    char e[384]; expr_py(trim(inside), e, sizeof(e));
                    lib_snprintf(out, sizeof(out), "elif %s:", e);
                    kw = out;
                }
            } else {
                paren_content(line, inside, sizeof(inside));
                char e[384]; expr_py(trim(inside), e, sizeof(e));
                lib_snprintf(out, sizeof(out), "if %s:", e);
                kw = out;
            }
            out_line(cur_depth, kw);
            if (opens_block) {
                if (depth < MAX_DEPTH) block_kind[depth] = 'b';
                depth++;
                pending_indent = 0;
            } else pending_indent = 1;
            continue;
        }
        /* while / do */
        if (word_is(line, "while")) {
            paren_content(line, inside, sizeof(inside));
            char e[384]; expr_py(trim(inside), e, sizeof(e));
            lib_snprintf(out, sizeof(out), "while %s:", e);
            out_line(cur_depth, out);
            if (opens_block) {
                if (depth < MAX_DEPTH) block_kind[depth] = 'b';
                depth++;
                pending_indent = 0;
            } else pending_indent = 1;
            continue;
        }
        if (word_is(line, "do")) {
            out_line(cur_depth, "while True:  # do-while z C");
            if (opens_block) {
                if (depth < MAX_DEPTH) block_kind[depth] = 'b';
                depth++;
            }
            pending_indent = 0;
            continue;
        }
        /* for */
        if (word_is(line, "for")) {
            paren_content(line, inside, sizeof(inside));
            char inside_copy[LINE_MAX_C];
            lib_strcpy(inside_copy, inside, sizeof(inside_copy));
            if (!for_range(inside_copy, cur_depth)) {
                /* fallback: init + while + komentarz kroku */
                char *parts[4];
                char tmp[LINE_MAX_C];
                lib_strcpy(tmp, inside, sizeof(tmp));
                int np = split_top(tmp, ';', parts, 4);
                if (np == 3) {
                    char init_py[256];
                    char *init = trim(parts[0]);
                    int fl, ch, ptr;
                    const char *rest = strip_types(init, &fl, &ch, &ptr);
                    expr_py(rest ? rest : init, init_py,
                            sizeof(init_py));
                    out_line(cur_depth, init_py);
                    char e[256];
                    expr_py(trim(parts[1]), e, sizeof(e));
                    lib_snprintf(out, sizeof(out), "while %s:", e);
                    out_line(cur_depth, out);
                    lib_snprintf(out, sizeof(out),
                                 "# krok petli C: %s (dodaj na koncu)",
                                 trim(parts[2]));
                    out_line(cur_depth + 1, out);
                } else {
                    lib_snprintf(out, sizeof(out),
                                 "# TODO for: %s", line);
                    out_line(cur_depth, out);
                }
            }
            if (opens_block) {
                if (depth < MAX_DEPTH) block_kind[depth] = 'b';
                depth++;
                pending_indent = 0;
            } else pending_indent = 1;
            continue;
        }
        /* return / break / continue */
        if (word_is(line, "return")) {
            char *rest = trim(line + 6);
            if (*rest) {
                char e[384]; expr_py(rest, e, sizeof(e));
                lib_snprintf(out, sizeof(out), "return %s", e);
            } else lib_strcpy(out, "return", sizeof(out));
            out_line(cur_depth, out);
            pending_indent = 0;
            continue;
        }
        if (streq(line, "break")) {
            int in_switch = depth > 0 &&
                block_kind[depth - 1] == 's';
            out_line(cur_depth, in_switch ? "pass  # break switcha"
                                          : "break");
            pending_indent = 0;
            continue;
        }
        if (streq(line, "continue")) {
            out_line(cur_depth, "continue");
            pending_indent = 0;
            continue;
        }
        /* printf / puts / putchar */
        if (word_is(line, "printf") || word_is(line, "fprintf")) {
            paren_content(line, inside, sizeof(inside));
            printf_py(inside, cur_depth);
            pending_indent = 0;
            continue;
        }
        if (word_is(line, "puts")) {
            paren_content(line, inside, sizeof(inside));
            char e[384]; expr_py(trim(inside), e, sizeof(e));
            lib_snprintf(out, sizeof(out), "print(%s)", e);
            out_line(cur_depth, out);
            pending_indent = 0;
            continue;
        }
        if (word_is(line, "putchar")) {
            paren_content(line, inside, sizeof(inside));
            char e[384]; expr_py(trim(inside), e, sizeof(e));
            lib_snprintf(out, sizeof(out),
                         "print(%s, end=\"\")", e);
            out_line(cur_depth, out);
            pending_indent = 0;
            continue;
        }
        /* funkcja albo deklaracja (zaczyna sie od typu) */
        {
            int is_float, is_char, is_ptr;
            const char *rest = strip_types(line, &is_float,
                                           &is_char, &is_ptr);
            if (rest && *rest) {
                /* nazwa funkcji? rest = nazwa(...) */
                char name[48]; int nn = 0;
                const char *q = rest;
                while (is_alnum(*q) && nn < 47) name[nn++] = *q++;
                name[nn] = 0;
                while (is_space(*q)) q++;
                if (nn > 0 && *q == '(' &&
                    (opens_block || depth == 0)) {
                    char params[LINE_MAX_C];
                    const char *after = paren_content(rest, params,
                                                      sizeof(params));
                    (void)after;
                    if (!opens_block) {  /* prototyp */
                        lib_snprintf(out, sizeof(out),
                                     "# prototyp: %s(...)", name);
                        out_line(cur_depth, out);
                        pending_indent = 0;
                        continue;
                    }
                    /* parametry: same nazwy */
                    char py_params[256]; int pp = 0;
                    py_params[0] = 0;
                    char *pparts[12];
                    char pcopy[LINE_MAX_C];
                    lib_strcpy(pcopy, params, sizeof(pcopy));
                    int np = split_top(pcopy, ',', pparts, 12);
                    for (int i = 0; i < np; i++) {
                        char *prm = trim(pparts[i]);
                        if (!*prm || streq(prm, "void")) continue;
                        int pf, pc, pptr;
                        const char *pr = strip_types(prm, &pf, &pc,
                                                     &pptr);
                        const char *nm = pr ? pr : prm;
                        char pname[48]; int pn = 0;
                        while (is_alnum(*nm) && pn < 47)
                            pname[pn++] = *nm++;
                        pname[pn] = 0;
                        if (!pn) continue;
                        if (pp > 0) {
                            lib_strcpy(py_params + pp, ", ",
                                       (int)sizeof(py_params) - pp);
                            pp += 2;
                        }
                        lib_strcpy(py_params + pp, pname,
                                   (int)sizeof(py_params) - pp);
                        pp += pn;
                    }
                    lib_snprintf(out, sizeof(out), "def %s(%s):",
                                 name, py_params);
                    out_line(cur_depth, out);
                    if (streq(name, "main")) has_main = 1;
                    if (depth < MAX_DEPTH) block_kind[depth] = 'b';
                    depth++;
                    pending_indent = 0;
                    continue;
                }
                /* deklaracje zmiennych, moze kilka po przecinku */
                char dcopy[LINE_MAX_C];
                lib_strcpy(dcopy, rest, sizeof(dcopy));
                char *dparts[12];
                int nd = split_top(dcopy, ',', dparts, 12);
                for (int i = 0; i < nd; i++)
                    decl_one(dparts[i], is_float, is_char, is_ptr,
                             cur_depth);
                pending_indent = 0;
                continue;
            }
        }
        /* ++/-- jako instrukcja */
        {
            char *s = line;
            int delta = 0;
            char name[48]; int nn = 0;
            if (starts(s, "++") || starts(s, "--")) {
                delta = s[0] == '+' ? 1 : -1;
                s += 2;
                while (is_alnum(*s) && nn < 47) name[nn++] = *s++;
            } else {
                while (is_alnum(*s) && nn < 47) name[nn++] = *s++;
                if (starts(s, "++")) delta = 1;
                else if (starts(s, "--")) delta = -1;
                else nn = 0;
            }
            name[nn] = 0;
            if (delta && nn) {
                lib_snprintf(out, sizeof(out), "%s %s= 1", name,
                             delta > 0 ? "+" : "-");
                out_line(cur_depth, out);
                pending_indent = 0;
                continue;
            }
        }
        /* zwykla instrukcja / przypisanie / wywolanie */
        {
            char e[LINE_MAX_C];
            expr_py(line, e, sizeof(e));
            out_line(cur_depth, e);
            if (opens_block) {
                if (depth < MAX_DEPTH) block_kind[depth] = 'b';
                depth++;
            }
            pending_indent = 0;
        }
    }
    if (has_main) {
        out_add("\nif __name__ == \"__main__\":\n    main()\n");
        out_lines += 2;
    }
}

/* ---------- wbudowany przyklad i test ---------- */
static const char sample_c[] =
    "#include <stdio.h>\n"
    "\n"
    "int dodaj(int a, int b) {\n"
    "    return a + b;\n"
    "}\n"
    "\n"
    "int main(void) {\n"
    "    int suma = 0;\n"
    "    int liczby[3] = {1, 2, 3};\n"
    "    for (int i = 0; i < 10; i++) {\n"
    "        suma += dodaj(i, liczby[0]);\n"
    "        printf(\"i=%d suma=%d\\n\", i, suma);\n"
    "    }\n"
    "    if (suma > 20 && suma != 0) {\n"
    "        puts(\"duza suma\");\n"
    "    } else {\n"
    "        puts(\"mala suma\");\n"
    "    }\n"
    "    return 0;\n"
    "}\n";

static const char sample2_c[] =
    "#define LIMIT 5\n"
    "int main(void) {\n"
    "    int n = 0;\n"
    "    while (n < LIMIT) {\n"
    "        n++;\n"
    "    }\n"
    "    switch (n) {\n"
    "        case 5:\n"
    "            printf(\"piec %s\\n\", \"OK\");\n"
    "            break;\n"
    "        default:\n"
    "            puts(\"inne\");\n"
    "            break;\n"
    "    }\n"
    "    return n;\n"
    "}\n";

static int check_contains(const char *what, const char *needle,
                          int *passed, int *total) {
    (*total)++;
    if (lib_strstr(out_buf, needle)) {
        (*passed)++;
        kputs("  OK   "); kputs(what); kputs("\n");
        return 1;
    }
    kputs("  FAIL "); kputs(what); kputs(" (brak: ");
    kputs(needle); kputs(")\n");
    return 0;
}

static void run_test(void) {
    int passed = 0, total = 0;
    kputs("cython test: tlumaczenie przykladu 1\n");
    translate(sample_c);
    check_contains("funkcja dodaj", "def dodaj(a, b):",
                   &passed, &total);
    check_contains("main", "def main():", &passed, &total);
    check_contains("tablica", "liczby = [1, 2, 3]",
                   &passed, &total);
    check_contains("for range", "for i in range(0, 10):",
                   &passed, &total);
    check_contains("printf f-string",
                   "print(f\"i={i} suma={suma}\")", &passed, &total);
    check_contains("if z and", "if suma > 20 and suma != 0:",
                   &passed, &total);
    check_contains("else", "else:", &passed, &total);
    check_contains("puts", "print(\"duza suma\")", &passed, &total);
    check_contains("start main", "if __name__ == \"__main__\":",
                   &passed, &total);
    kputs("cython test: tlumaczenie przykladu 2\n");
    translate(sample2_c);
    check_contains("define", "LIMIT = 5", &passed, &total);
    check_contains("while", "while n < LIMIT:", &passed, &total);
    check_contains("inkrementacja", "n += 1", &passed, &total);
    check_contains("switch case", "if _cython_switch == 5:",
                   &passed, &total);
    check_contains("printf %s", "print(f\"piec {\"OK\"}\")",
                   &passed, &total);
    check_contains("switch default", "else:", &passed, &total);
    kputs("cython test: ");
    putnum(passed); kputs("/"); putnum(total);
    kputs(passed == total ? " PASS\n" : " FAIL\n");
}

/* ---------- komendy ---------- */
static void print_status(void) {
    kputs("Cython: tlumaczenie C na Python (kernel ROBIN ");
    kputs(KERNEL_VERSION);
    kputs(")\n");
    kputs("  cython plik.c            - przetlumacz plik z JRK na ekran\n");
    kputs("  cython plik.c -o plik.py - zapisz wynik na JRK\n");
    kputs("  cython sample            - wbudowany przyklad C -> Python\n");
    kputs("  cython test              - autotest translatora\n");
    kputs("alias: c2py (stara nazwa, te same komendy)\n");
    kputs("podzbior: funkcje, deklaracje/tablice, if/else, for->range,\n");
    kputs("while, switch/case, printf->print(f\"...\"), puts, &&/||/!,\n");
    kputs("true/false/NULL, rzutowania; struct/enum/typedef = TODO.\n");
    kputs("wynik to standardowy Python (f-stringi, __main__); natywny\n");
    kputs("python ArmaniOS to podzbior bez f-stringow, wiec nie kazdy\n");
    kputs("wynik uruchomi sie w systemie - cel: CPython.\n");
}

static void jrk_path(const char *arg, char *dst, int max) {
    if (starts(arg, "/mnt/jrk/"))
        lib_strcpy(dst, arg, max);
    else
        lib_snprintf(dst, max, "/mnt/jrk/%s", arg);
}

int cython_handle(const char *line) {
    /* glowna nazwa: cython; alias: c2py (stara nazwa) */
    int is_alias = streq(line, "c2py") || starts(line, "c2py ");
    if (!streq(line, "cython") && !starts(line, "cython ") &&
        !is_alias) return 0;
    const char *arg = (streq(line, "cython") || streq(line, "c2py"))
                      ? "" : line + (is_alias ? 5 : 7);
    while (is_space(*arg)) arg++;
    if (!*arg || streq(arg, "status")) { print_status(); return 1; }
    if (streq(arg, "test")) { run_test(); return 1; }
    if (streq(arg, "sample") || streq(arg, "przyklad")) {
        kputs("--- przyklad.c ---\n");
        kputs(sample_c);
        translate(sample_c);
        kputs("--- przyklad.py (Cython) ---\n");
        kputs(out_buf);
        return 1;
    }
    /* cython plik.c [-o plik.py] */
    char args_copy[256];
    lib_strcpy(args_copy, arg, sizeof(args_copy));
    char *toks[6];
    int nt = split_top(args_copy, ' ', toks, 6);
    const char *in_name = 0;
    const char *out_name = 0;
    for (int i = 0; i < nt; i++) {
        char *t = trim(toks[i]);
        if (!*t) continue;
        if (streq(t, "-o") || streq(t, "--output")) {
            if (i + 1 < nt) out_name = trim(toks[++i]);
        } else if (!in_name) in_name = t;
    }
    if (!in_name) { print_status(); return 1; }
    char path[128];
    jrk_path(in_name, path, sizeof(path));
    int len = fs_jrk_read(path, src_buf, sizeof(src_buf));
    if (len < 0) {
        if (streq(in_name, "przyklad.c") || streq(in_name, "sample.c")) {
            lib_strcpy(src_buf, sample_c, sizeof(src_buf));
            len = slen(src_buf);
        } else {
            kputs("cython: brak pliku ");
            kputs(path);
            kputs(" (JRK zamontowany? zapisz plik: zapisz ");
            kputs(in_name);
            kputs(" <kod C> albo cython sample)\n");
            return 1;
        }
    }
    translate(src_buf);
    if (out_name) {
        char opath[128];
        jrk_path(out_name, opath, sizeof(opath));
        if (fs_jrk_write(opath, out_buf) < 0) {
            kputs("cython: nie udalo sie zapisac ");
            kputs(opath);
            kputs(" (JRK niezamontowany albo zablokowany)\n");
            return 1;
        }
        kputs("cython: ");
        kputs(path);
        kputs(" -> ");
        kputs(opath);
        kputs(" (");
        putnum(out_lines);
        kputs(" linii Pythona)\n");
        kputs("wynik: standardowy Python (CPython); natywny python\n");
        kputs("ArmaniOS nie obsluguje f-stringow/__name__.\n");
    } else {
        kputs(out_buf);
    }
    return 1;
}
