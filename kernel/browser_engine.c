/* Silnik HTML/CSS/JavaScript ArmaniOS (ROBIN 6.7).
   Czysty freestanding C bez libc: ten sam plik dziala w procesie
   userspace ring 3 (user/browser_runtime.c) i w kernelu jako
   fallback ARM/ARM64. Zakres uczciwie: DOM, kaskada CSS dla
   selektorow tag/.klasa/#id/potomek, layout blokowy z zawijaniem,
   JavaScript: zmienne, funkcje, if/while/for, operatory, stringi,
   console/alert, document.getElementById/querySelector, mutacje
   textContent/innerHTML/class/style, onclick/addEventListener,
   setTimeout (natychmiast). Bez JIT, modulow, fetch/XHR, canvas,
   obrazow/wideo i zasobow zewnetrznych pobieranych przez silnik. */
#include "browser_engine.h"

typedef unsigned int u32;

#define MAX_NODES 256
#define MAX_RULES 96
#define MAX_SCRIPTS 12
#define SCRIPT_LEN 1536
#define CSS_LEN 8192
#define MAX_CONSOLE 16
#define MAX_VARS 96
#define MAX_FUNCS 24
#define MAX_FRAMES 8
#define FRAME_VARS 24
#define LAYOUT_WIDTH 68
#define MAX_LINES 256

/* ---------- drobne narzedzia (bez libc) ---------- */
static int be_len(const char *s) { int n = 0; while (s && s[n]) n++; return n; }
static int be_eq(const char *a, const char *b) {
    int i = 0; while (a[i] && a[i] == b[i]) i++; return a[i] == b[i];
}
static int be_eqn(const char *a, const char *b, int n) {
    for (int i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}
static int be_starts(const char *s, const char *p) {
    int i = 0; while (p[i]) { if (s[i] != p[i]) return 0; i++; } return 1;
}
static void be_copy(char *d, const char *s, int max) {
    int i = 0; if (max <= 0) return;
    while (s && s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void be_copyn(char *d, const char *s, int n, int max) {
    int i = 0; if (max <= 0) return;
    while (i < n && s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void be_cat(char *d, const char *s, int max) {
    int n = be_len(d); be_copy(d + n, s, max - n);
}
static int be_lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int be_is_space(int c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}
static int be_is_alpha(int c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}
static int be_is_digit(int c) { return c >= '0' && c <= '9'; }
static int be_is_alnum(int c) { return be_is_alpha(c) || be_is_digit(c); }
static void be_lower_copy(char *d, const char *s, int n, int max) {
    int i = 0; if (max <= 0) return;
    while (i < n && s[i] && i < max - 1) { d[i] = (char)be_lower(s[i]); i++; }
    d[i] = 0;
}
static int be_atoi(const char *s) {
    int i = 0, neg = 0, v = 0;
    while (be_is_space(s[i])) i++;
    if (s[i] == '-') { neg = 1; i++; } else if (s[i] == '+') i++;
    while (be_is_digit(s[i])) v = v * 10 + (s[i++] - '0');
    return neg ? -v : v;
}
static void be_itoa(int v, char *d, int max) {
    char t[16]; int n = 0, neg = v < 0;
    unsigned u = neg ? (unsigned)(-(v + 1)) + 1u : (unsigned)v;
    if (!u) t[n++] = '0';
    while (u) { t[n++] = (char)('0' + (u % 10)); u /= 10; }
    int i = 0;
    if (neg && i < max - 1) d[i++] = '-';
    while (n && i < max - 1) d[i++] = t[--n];
    if (max > 0) d[i] = 0;
}
static int be_contains_word(const char *list, const char *word) {
    int wl = be_len(word);
    for (int i = 0; list[i]; i++) {
        if ((i == 0 || be_is_space(list[i - 1])) &&
            be_eqn(list + i, word, wl) &&
            (list[i + wl] == 0 || be_is_space(list[i + wl])))
            return 1;
    }
    return 0;
}

/* ---------- DOM ---------- */
struct dom_node {
    char tag[16];
    char id[32];
    char cls[64];
    char href[128];      /* href albo src */
    char style[160];
    char onclick[224];
    char text[160];      /* #text albo value/placeholder/alt */
    char type[16];
    int parent, first_child, next_sibling, last_child;
};
static struct dom_node nodes[MAX_NODES];
static int node_count;
static char doc_title[128];
static char css_buf[CSS_LEN];
static int css_len;
static char scripts[MAX_SCRIPTS][SCRIPT_LEN];
static int script_count, external_scripts;
static char console_lines[MAX_CONSOLE][160];
static int console_count;
static int js_errors;
static char js_error_text[160];

static int node_new(const char *tag, int parent) {
    if (node_count >= MAX_NODES) return -1;
    int idx = node_count++;
    struct dom_node *n = &nodes[idx];
    for (unsigned i = 0; i < sizeof(*n); i++) ((char *)n)[i] = 0;
    be_copy(n->tag, tag, sizeof(n->tag));
    n->parent = parent;
    n->first_child = n->next_sibling = n->last_child = -1;
    if (parent >= 0) {
        if (nodes[parent].first_child < 0)
            nodes[parent].first_child = idx;
        else
            nodes[nodes[parent].last_child].next_sibling = idx;
        nodes[parent].last_child = idx;
    }
    return idx;
}
static int find_tag(const char *tag) {
    for (int i = 0; i < node_count; i++)
        if (be_eq(nodes[i].tag, tag)) return i;
    return -1;
}
static int find_id(const char *id) {
    for (int i = 0; i < node_count; i++)
        if (nodes[i].id[0] && be_eq(nodes[i].id, id)) return i;
    return -1;
}
static void node_text_recursive(int idx, char *out, int max) {
    if (idx < 0) return;
    if (be_eq(nodes[idx].tag, "#text")) {
        if (out[0]) be_cat(out, " ", max);
        be_cat(out, nodes[idx].text, max);
        return;
    }
    for (int c = nodes[idx].first_child; c >= 0; c = nodes[c].next_sibling)
        node_text_recursive(c, out, max);
}
static void node_set_text(int idx, const char *text) {
    nodes[idx].first_child = nodes[idx].last_child = -1;
    int t = node_new("#text", idx);
    if (t >= 0) be_copy(nodes[t].text, text, sizeof(nodes[t].text));
}
static int node_detached(int idx) {
    while (idx > 0) {
        if (nodes[idx].parent == -2) return 1;
        idx = nodes[idx].parent;
    }
    return 0;
}

/* Dekodowanie encji HTML w miejscu do bufora docelowego. */
static void decode_entities(const char *s, int n, char *out, int max) {
    int o = 0;
    for (int i = 0; i < n && o < max - 1; i++) {
        if (s[i] == '&') {
            struct { const char *name; char ch; } ents[] = {
                { "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' },
                { "&quot;", '"' }, { "&apos;", '\'' }, { "&#39;", '\'' },
                { "&nbsp;", ' ' }, { "&copy;", 'C' }, { "&reg;", 'R' },
            };
            int matched = 0;
            for (unsigned e = 0; e < sizeof(ents) / sizeof(ents[0]); e++) {
                int el = be_len(ents[e].name);
                if (i + el <= n && be_eqn(s + i, ents[e].name, el)) {
                    out[o++] = ents[e].ch;
                    i += el - 1;
                    matched = 1;
                    break;
                }
            }
            if (matched) continue;
            if (i + 2 < n && s[i + 1] == '#') {
                int v = 0, j = i + 2;
                while (j < n && be_is_digit(s[j])) v = v * 10 + (s[j++] - '0');
                if (j < n && s[j] == ';' && v > 0 && v < 128) {
                    out[o++] = (char)v;
                    i = j;
                    continue;
                }
            }
        }
        out[o++] = s[i];
    }
    out[o] = 0;
}
static void collapse_space(char *s) {
    int r = 0, w = 0, pending = 0;
    while (s[r]) {
        if (be_is_space(s[r])) { pending = w > 0; r++; continue; }
        if (pending) { s[w++] = ' '; pending = 0; }
        s[w++] = s[r++];
    }
    s[w] = 0;
}

static int is_void_tag(const char *tag) {
    const char *v[] = { "br", "hr", "img", "input", "meta", "link",
                        "area", "base", "col", "embed", "source", "track", "wbr" };
    for (unsigned i = 0; i < sizeof(v) / sizeof(v[0]); i++)
        if (be_eq(tag, v[i])) return 1;
    return 0;
}

/* Parser HTML zakresu [s, s+len) pod rodzicem parent.
   collect=1: zbieraj <style>/<script>/<title> (dokument glowny). */
static void parse_html(const char *s, int len, int parent, int collect) {
    int stack[64];
    int depth = 0;
    stack[depth++] = parent;
    int i = 0;
    while (i < len) {
        if (s[i] != '<') {
            int start = i;
            while (i < len && s[i] != '<') i++;
            char buf[256];
            decode_entities(s + start, i - start, buf, sizeof(buf));
            int in_pre = 0;
            for (int d = 0; d < depth; d++)
                if (be_eq(nodes[stack[d]].tag, "pre")) in_pre = 1;
            if (!in_pre) collapse_space(buf);
            if (buf[0]) {
                /* dlugi tekst dziel na wezly #text */
                int off = 0, bl = be_len(buf);
                while (off < bl) {
                    int t = node_new("#text", stack[depth - 1]);
                    if (t < 0) break;
                    be_copyn(nodes[t].text, buf + off, 159,
                             sizeof(nodes[t].text));
                    off += be_len(nodes[t].text);
                    if (!nodes[t].text[0]) break;
                }
            }
            continue;
        }
        if (i + 3 < len && be_eqn(s + i, "<!--", 4)) {
            i += 4;
            while (i + 2 < len && !be_eqn(s + i, "-->", 3)) i++;
            i += 3;
            continue;
        }
        if (i + 1 < len && (s[i + 1] == '!' || s[i + 1] == '?')) {
            while (i < len && s[i] != '>') i++;
            i++;
            continue;
        }
        int closing = 0;
        i++;
        if (i < len && s[i] == '/') { closing = 1; i++; }
        while (i < len && be_is_space(s[i])) i++;
        int name_start = i;
        while (i < len && (be_is_alnum(s[i]) || s[i] == '-' || s[i] == ':')) i++;
        char tag[16];
        be_lower_copy(tag, s + name_start, i - name_start, sizeof(tag));
        if (!tag[0]) continue;
        if (closing) {
            while (i < len && s[i] != '>') i++;
            i++;
            for (int d = depth - 1; d >= 1; d--) {
                if (be_eq(nodes[stack[d]].tag, tag)) { depth = d; break; }
            }
            continue;
        }
        /* atrybuty */
        char id[32] = "", cls[64] = "", href[128] = "", style[160] = "";
        char onclick[224] = "", value[160] = "", type[16] = "";
        int self_close = 0;
        while (i < len && s[i] != '>') {
            while (i < len && be_is_space(s[i])) i++;
            if (i < len && s[i] == '/') { self_close = 1; i++; continue; }
            if (i >= len || s[i] == '>') break;
            int as = i;
            while (i < len && !be_is_space(s[i]) && s[i] != '=' &&
                   s[i] != '>' && s[i] != '/') i++;
            char aname[32];
            be_lower_copy(aname, s + as, i - as, sizeof(aname));
            while (i < len && be_is_space(s[i])) i++;
            char aval[224] = "";
            if (i < len && s[i] == '=') {
                i++;
                while (i < len && be_is_space(s[i])) i++;
                if (i < len && (s[i] == '"' || s[i] == '\'')) {
                    char q = s[i++];
                    int vs = i;
                    while (i < len && s[i] != q) i++;
                    decode_entities(s + vs, i - vs, aval, sizeof(aval));
                    if (i < len) i++;
                } else {
                    int vs = i;
                    while (i < len && !be_is_space(s[i]) && s[i] != '>') i++;
                    decode_entities(s + vs, i - vs, aval, sizeof(aval));
                }
            }
            if (be_eq(aname, "id")) be_copy(id, aval, sizeof(id));
            else if (be_eq(aname, "class")) be_copy(cls, aval, sizeof(cls));
            else if (be_eq(aname, "href") || be_eq(aname, "src"))
                be_copy(href, aval, sizeof(href));
            else if (be_eq(aname, "style")) be_copy(style, aval, sizeof(style));
            else if (be_eq(aname, "onclick"))
                be_copy(onclick, aval, sizeof(onclick));
            else if (be_eq(aname, "value") || be_eq(aname, "placeholder") ||
                     be_eq(aname, "alt"))
                be_copy(value, aval, sizeof(value));
            else if (be_eq(aname, "type")) be_copy(type, aval, sizeof(type));
        }
        if (i < len && s[i] == '>') i++;

        if (be_eq(tag, "script") || be_eq(tag, "style") ||
            be_eq(tag, "title")) {
            /* tresc surowa do zamkniecia */
            char close_tag[24] = "</";
            be_cat(close_tag, tag, sizeof(close_tag));
            int cs = i, ce = len;
            for (int j = i; j + be_len(close_tag) <= len; j++) {
                int ok = 1;
                for (int k = 0; close_tag[k]; k++)
                    if (be_lower(s[j + k]) != close_tag[k]) { ok = 0; break; }
                if (ok) { ce = j; break; }
            }
            if (collect && be_eq(tag, "style")) {
                int n = ce - cs;
                if (css_len + n < CSS_LEN - 2) {
                    for (int k = 0; k < n; k++) css_buf[css_len++] = s[cs + k];
                    css_buf[css_len++] = '\n';
                    css_buf[css_len] = 0;
                }
            } else if (collect && be_eq(tag, "script")) {
                if (href[0]) external_scripts++;
                else if (script_count < MAX_SCRIPTS) {
                    be_copyn(scripts[script_count], s + cs, ce - cs,
                             SCRIPT_LEN);
                    script_count++;
                }
            } else if (collect && be_eq(tag, "title")) {
                decode_entities(s + cs, ce - cs, doc_title,
                                sizeof(doc_title));
                collapse_space(doc_title);
            }
            i = ce;
            while (i < len && s[i] != '>') i++;
            if (i < len) i++;
            continue;
        }

        int idx = node_new(tag, stack[depth - 1]);
        if (idx < 0) return;
        be_copy(nodes[idx].id, id, sizeof(nodes[idx].id));
        be_copy(nodes[idx].cls, cls, sizeof(nodes[idx].cls));
        be_copy(nodes[idx].href, href, sizeof(nodes[idx].href));
        be_copy(nodes[idx].style, style, sizeof(nodes[idx].style));
        be_copy(nodes[idx].onclick, onclick, sizeof(nodes[idx].onclick));
        be_copy(nodes[idx].text, value, sizeof(nodes[idx].text));
        be_copy(nodes[idx].type, type, sizeof(nodes[idx].type));
        if (!self_close && !is_void_tag(tag) && depth < 63)
            stack[depth++] = idx;
    }
}

/* ---------- CSS: kaskada ---------- */
struct style_props {
    int has_fg, has_bg, has_bold, has_italic, has_underline;
    int has_align, has_display, has_size;
    u32 fg, bg;
    int bold, italic, underline, align, display_none, size;
};
struct css_rule {
    char selector[80];
    struct style_props props;
    int specificity, order;
};
static struct css_rule rules[MAX_RULES];
static int rule_count;

static u32 parse_color(const char *s, int *ok) {
    *ok = 1;
    while (be_is_space(*s)) s++;
    struct { const char *name; u32 rgb; } names[] = {
        { "black", 0x000000 }, { "white", 0xFFFFFF }, { "red", 0xFF0000 },
        { "green", 0x008000 }, { "lime", 0x00FF00 }, { "blue", 0x0000FF },
        { "navy", 0x000080 }, { "yellow", 0xFFFF00 }, { "orange", 0xFFA500 },
        { "purple", 0x800080 }, { "pink", 0xFFC0CB }, { "gray", 0x808080 },
        { "grey", 0x808080 }, { "silver", 0xC0C0C0 }, { "maroon", 0x800000 },
        { "teal", 0x008080 }, { "cyan", 0x00FFFF }, { "magenta", 0xFF00FF },
        { "brown", 0xA52A2A }, { "gold", 0xFFD700 }, { "transparent", 0xFFFFFF },
    };
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (be_eq(s, names[i].name)) return names[i].rgb;
    if (s[0] == '#') {
        u32 v = 0; int digits = 0;
        for (int i = 1; s[i]; i++) {
            int c = be_lower(s[i]), d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else break;
            v = (v << 4) | (u32)d;
            digits++;
        }
        if (digits == 3)
            return (((v >> 8) & 0xf) * 17 << 16) |
                   (((v >> 4) & 0xf) * 17 << 8) | ((v & 0xf) * 17);
        if (digits == 6) return v;
        *ok = 0; return 0;
    }
    if (be_starts(s, "rgb(")) {
        int vals[3] = { 0, 0, 0 }, vi = 0;
        const char *p = s + 4;
        while (*p && vi < 3) {
            while (*p && !be_is_digit(*p) && *p != '-') p++;
            if (!*p) break;
            vals[vi++] = be_atoi(p);
            while (*p && (be_is_digit(*p) || *p == '-')) p++;
        }
        for (int i = 0; i < 3; i++) {
            if (vals[i] < 0) vals[i] = 0;
            if (vals[i] > 255) vals[i] = 255;
        }
        return ((u32)vals[0] << 16) | ((u32)vals[1] << 8) | (u32)vals[2];
    }
    *ok = 0;
    return 0;
}

static void trim_inplace(char *s) {
    int start = 0;
    while (be_is_space(s[start])) start++;
    int end = be_len(s);
    while (end > start && be_is_space(s[end - 1])) end--;
    int w = 0;
    for (int i = start; i < end; i++) s[w++] = s[i];
    s[w] = 0;
    for (int i = 0; s[i]; i++) s[i] = (char)be_lower(s[i]);
}

/* Jedna deklaracja "wlasciwosc: wartosc" do props. */
static void css_declaration(struct style_props *p, char *decl) {
    char *colon = 0;
    for (int i = 0; decl[i]; i++) if (decl[i] == ':') { colon = decl + i; break; }
    if (!colon) return;
    *colon = 0;
    char *prop = decl, *val = colon + 1;
    trim_inplace(prop);
    /* wartosc: przytnij, male litery (kolory/nazwy), usun !important */
    int vs = 0;
    while (be_is_space(val[vs])) vs++;
    val += vs;
    int ve = be_len(val);
    while (ve > 0 && be_is_space(val[ve - 1])) val[--ve] = 0;
    if (ve > 10 && be_eq(val + ve - 10, "!important")) {
        val[ve - 10] = 0;
        ve = be_len(val);
        while (ve > 0 && be_is_space(val[ve - 1])) val[--ve] = 0;
    }
    char low[96];
    be_copy(low, val, sizeof(low));
    for (int i = 0; low[i]; i++) low[i] = (char)be_lower(low[i]);

    if (be_eq(prop, "color")) {
        int ok; u32 c = parse_color(low, &ok);
        if (ok) { p->has_fg = 1; p->fg = c; }
    } else if (be_eq(prop, "background") || be_eq(prop, "background-color")) {
        /* z shorthand background bierz pierwszy token-kolor */
        char tok[96]; be_copy(tok, low, sizeof(tok));
        for (int i = 0; tok[i]; i++) if (be_is_space(tok[i])) tok[i] = 0;
        int ok; u32 c = parse_color(tok, &ok);
        if (!ok && be_starts(low, "rgb(")) c = parse_color(low, &ok);
        if (ok) { p->has_bg = 1; p->bg = c; }
    } else if (be_eq(prop, "font-weight")) {
        p->has_bold = 1;
        p->bold = be_eq(low, "bold") || be_eq(low, "bolder") ||
                  be_atoi(low) >= 600;
    } else if (be_eq(prop, "font-style")) {
        p->has_italic = 1;
        p->italic = be_eq(low, "italic") || be_eq(low, "oblique");
    } else if (be_eq(prop, "text-decoration") ||
               be_eq(prop, "text-decoration-line")) {
        p->has_underline = 1;
        p->underline = be_contains_word(low, "underline");
    } else if (be_eq(prop, "text-align")) {
        p->has_align = 1;
        p->align = be_eq(low, "center") ? 1 : be_eq(low, "right") ? 2 : 0;
    } else if (be_eq(prop, "display")) {
        p->has_display = 1;
        p->display_none = be_eq(low, "none");
    } else if (be_eq(prop, "visibility")) {
        p->has_display = 1;
        p->display_none = be_eq(low, "hidden") || be_eq(low, "collapse");
    } else if (be_eq(prop, "font-size")) {
        int px = be_atoi(low);
        p->has_size = 1;
        if (be_contains_word(low, "xx-large") || px >= 32) p->size = 3;
        else if (be_contains_word(low, "x-large") || be_eq(low, "large") ||
                 px >= 20) p->size = 2;
        else if (be_eq(low, "small") || be_eq(low, "x-small") ||
                 (px > 0 && px < 13)) p->size = 0;
        else p->size = 1;
    }
}
static void css_parse_declarations(const char *s, struct style_props *p) {
    char buf[512];
    be_copy(buf, s, sizeof(buf));
    int start = 0;
    for (int i = 0;; i++) {
        if (buf[i] == ';' || buf[i] == 0) {
            char save = buf[i];
            buf[i] = 0;
            if (buf[start]) css_declaration(p, buf + start);
            if (!save) break;
            start = i + 1;
        }
    }
}
static int selector_specificity(const char *sel) {
    int spec = 0;
    for (int i = 0; sel[i]; i++) {
        if (sel[i] == '#') spec += 100;
        else if (sel[i] == '.') spec += 10;
        else if ((i == 0 || be_is_space(sel[i - 1])) &&
                 be_is_alpha(sel[i])) spec += 1;
    }
    return spec;
}
static void css_parse_stylesheet(void) {
    rule_count = 0;
    int i = 0;
    while (i < css_len) {
        /* komentarze */
        if (i + 1 < css_len && css_buf[i] == '/' && css_buf[i + 1] == '*') {
            i += 2;
            while (i + 1 < css_len && !(css_buf[i] == '*' && css_buf[i + 1] == '/')) i++;
            i += 2;
            continue;
        }
        int sel_start = i;
        while (i < css_len && css_buf[i] != '{' && css_buf[i] != '}') i++;
        if (i >= css_len) break;
        if (css_buf[i] == '}') { i++; continue; }
        char selectors[256];
        be_copyn(selectors, css_buf + sel_start, i - sel_start,
                 sizeof(selectors));
        i++;
        int decl_start = i;
        int depth = 1;
        while (i < css_len && depth > 0) {
            if (css_buf[i] == '{') depth++;
            else if (css_buf[i] == '}' && --depth == 0) break;
            i++;
        }
        char decls[512];
        be_copyn(decls, css_buf + decl_start, i - decl_start, sizeof(decls));
        if (i < css_len) i++;
        trim_inplace(selectors);
        if (selectors[0] == '@') continue;   /* @media/@font-face: pomijane */
        /* lista selektorow po przecinku */
        int start = 0;
        for (int j = 0;; j++) {
            if (selectors[j] == ',' || selectors[j] == 0) {
                char save = selectors[j];
                selectors[j] = 0;
                char *sel = selectors + start;
                while (be_is_space(*sel)) sel++;
                int e = be_len(sel);
                while (e > 0 && be_is_space(sel[e - 1])) sel[--e] = 0;
                if (sel[0] && rule_count < MAX_RULES) {
                    struct css_rule *r = &rules[rule_count];
                    be_copy(r->selector, sel, sizeof(r->selector));
                    for (unsigned k = 0; k < sizeof(r->props); k++)
                        ((char *)&r->props)[k] = 0;
                    css_parse_declarations(decls, &r->props);
                    r->specificity = selector_specificity(sel);
                    r->order = rule_count;
                    rule_count++;
                }
                if (!save) break;
                start = j + 1;
            }
        }
    }
}

/* Dopasowanie prostego selektora zlozonego: tag.klasa#id, *, .klasa. */
static int match_compound(int idx, const char *sel, int len) {
    int i = 0;
    if (i < len && (be_is_alpha(sel[i]) || sel[i] == '*')) {
        int start = i;
        while (i < len && (be_is_alnum(sel[i]) || sel[i] == '-' || sel[i] == '*')) i++;
        char tag[16];
        be_copyn(tag, sel + start, i - start, sizeof(tag));
        if (!be_eq(tag, "*") && !be_eq(nodes[idx].tag, tag)) return 0;
    }
    while (i < len) {
        char kind = sel[i++];
        int start = i;
        while (i < len && (be_is_alnum(sel[i]) || sel[i] == '-' || sel[i] == '_')) i++;
        char name[64];
        be_copyn(name, sel + start, i - start, sizeof(name));
        if (kind == '.') {
            if (!be_contains_word(nodes[idx].cls, name)) return 0;
        } else if (kind == '#') {
            if (!be_eq(nodes[idx].id, name)) return 0;
        } else if (kind == ':') {
            /* pseudo-klasy (:hover itd.) ignorowane w layoutcie */
        } else if (kind == '[') {
            while (i < len && sel[i] != ']') i++;
            if (i < len) i++;
        }
    }
    return 1;
}
static int match_selector(int idx, const char *sel) {
    /* potomek: ostatni skladnik na wezle, wczesniejsze na przodkach */
    int parts_start[6], parts_len[6], parts = 0;
    int i = 0, sl = be_len(sel);
    while (i < sl && parts < 6) {
        while (i < sl && (be_is_space(sel[i]) || sel[i] == '>')) i++;
        if (i >= sl) break;
        int start = i;
        while (i < sl && !be_is_space(sel[i]) && sel[i] != '>') i++;
        parts_start[parts] = start;
        parts_len[parts] = i - start;
        parts++;
    }
    if (!parts) return 0;
    if (!match_compound(idx, sel + parts_start[parts - 1],
                        parts_len[parts - 1]))
        return 0;
    int ancestor = nodes[idx].parent;
    for (int p = parts - 2; p >= 0; p--) {
        int found = 0;
        while (ancestor > 0) {
            if (match_compound(ancestor, sel + parts_start[p], parts_len[p])) {
                found = 1;
                ancestor = nodes[ancestor].parent;
                break;
            }
            ancestor = nodes[ancestor].parent;
        }
        if (!found) return 0;
    }
    return 1;
}

struct computed_style {
    u32 fg, bg;
    int bold, italic, underline, align, display_none, size;
};
static void apply_props(struct computed_style *cs,
                        const struct style_props *p) {
    if (p->has_fg) cs->fg = p->fg;
    if (p->has_bg) cs->bg = p->bg;
    if (p->has_bold) cs->bold = p->bold;
    if (p->has_italic) cs->italic = p->italic;
    if (p->has_underline) cs->underline = p->underline;
    if (p->has_align) cs->align = p->align;
    if (p->has_display) cs->display_none = p->display_none;
    if (p->has_size) cs->size = p->size;
}
static void compute_style(int idx, const struct computed_style *parent,
                          struct computed_style *out) {
    *out = *parent;
    out->display_none = 0;
    const char *tag = nodes[idx].tag;
    /* style domyslne UA */
    if (tag[0] == 'h' && tag[1] >= '1' && tag[1] <= '6' && !tag[2]) {
        out->bold = 1;
        out->size = tag[1] == '1' ? 3 : tag[1] == '2' ? 2 : 1;
    }
    if (be_eq(tag, "b") || be_eq(tag, "strong") || be_eq(tag, "th"))
        out->bold = 1;
    if (be_eq(tag, "i") || be_eq(tag, "em")) out->italic = 1;
    if (be_eq(tag, "a")) { out->fg = 0x1A0DAB; out->underline = 1; }
    if (be_eq(tag, "center")) out->align = 1;
    /* reguly w kolejnosci specyficznosc, potem zrodlo */
    int applied_spec[MAX_RULES];
    for (int r = 0; r < rule_count; r++) applied_spec[r] = -1;
    for (int pass = 0; pass < rule_count; pass++) {
        int best = -1;
        for (int r = 0; r < rule_count; r++) {
            if (applied_spec[r] >= 0) continue;
            if (!match_selector(idx, rules[r].selector)) {
                applied_spec[r] = 0;
                continue;
            }
            if (best < 0 ||
                rules[r].specificity < rules[best].specificity ||
                (rules[r].specificity == rules[best].specificity &&
                 rules[r].order < rules[best].order))
                best = r;
        }
        if (best < 0) break;
        applied_spec[best] = 1;
        apply_props(out, &rules[best].props);
    }
    if (nodes[idx].style[0]) {
        struct style_props p;
        for (unsigned k = 0; k < sizeof(p); k++) ((char *)&p)[k] = 0;
        css_parse_declarations(nodes[idx].style, &p);
        apply_props(out, &p);
    }
}

/* ---------- JavaScript: interpreter podzbioru ---------- */
enum { V_UNDEF, V_NULL, V_BOOL, V_NUM, V_STR, V_NODE, V_DOCUMENT,
       V_CONSOLE, V_WINDOW, V_FUNC, V_STYLE, V_CLASSLIST, V_MATH,
       V_STORAGE };
struct js_value {
    int type;
    int num;
    int node;
    char str[160];
};
struct js_var {
    char name[32];
    struct js_value value;
    int used;
};
struct js_func {
    char name[32];
    char params[4][32];
    int param_count;
    char body[1200];
    int used;
};
static struct js_var js_globals[MAX_VARS];
static struct js_var js_frames[MAX_FRAMES][FRAME_VARS];
static int js_frame_depth;
static struct js_func js_funcs[MAX_FUNCS];
static const char *js_src;
static int js_pos, js_len, js_steps;
static int js_return_flag, js_break_flag, js_continue_flag;
static struct js_value js_return_value;
static int js_call_depth;

static struct js_value v_undef(void) {
    struct js_value v; v.type = V_UNDEF; v.num = 0; v.node = -1; v.str[0] = 0;
    return v;
}
static struct js_value v_num(int n) {
    struct js_value v = v_undef(); v.type = V_NUM; v.num = n; return v;
}
static struct js_value v_bool(int b) {
    struct js_value v = v_undef(); v.type = V_BOOL; v.num = b ? 1 : 0; return v;
}
static struct js_value v_str(const char *s) {
    struct js_value v = v_undef(); v.type = V_STR;
    be_copy(v.str, s, sizeof(v.str)); return v;
}
static struct js_value v_node(int idx) {
    struct js_value v = v_undef();
    v.type = idx >= 0 ? V_NODE : V_NULL; v.node = idx; return v;
}
static struct js_value v_typed(int type, int node) {
    struct js_value v = v_undef(); v.type = type; v.node = node; return v;
}
static int v_truthy(struct js_value v) {
    if (v.type == V_UNDEF || v.type == V_NULL) return 0;
    if (v.type == V_BOOL || v.type == V_NUM) return v.num != 0;
    if (v.type == V_STR) return v.str[0] != 0;
    return 1;
}
static int v_to_num(struct js_value v) {
    if (v.type == V_NUM || v.type == V_BOOL) return v.num;
    if (v.type == V_STR) return be_atoi(v.str);
    return 0;
}
static void v_to_str(struct js_value v, char *out, int max) {
    if (v.type == V_STR) be_copy(out, v.str, max);
    else if (v.type == V_NUM) be_itoa(v.num, out, max);
    else if (v.type == V_BOOL) be_copy(out, v.num ? "true" : "false", max);
    else if (v.type == V_NULL) be_copy(out, "null", max);
    else if (v.type == V_NODE) {
        be_copy(out, "[object HTMLElement ", max);
        be_cat(out, nodes[v.node].tag, max);
        be_cat(out, "]", max);
    } else if (v.type == V_DOCUMENT) be_copy(out, "[object Document]", max);
    else if (v.type == V_FUNC) {
        be_copy(out, "function ", max); be_cat(out, v.str, max);
        be_cat(out, "() {}", max);
    } else be_copy(out, "undefined", max);
}
static void console_push(const char *s) {
    if (console_count < MAX_CONSOLE)
        be_copy(console_lines[console_count++], s, 160);
}
static void js_fail(const char *msg) {
    js_errors++;
    be_copy(js_error_text, msg, sizeof(js_error_text));
}

static struct js_var *var_find(const char *name, int create_global) {
    if (js_frame_depth > 0) {
        struct js_var *frame = js_frames[js_frame_depth - 1];
        for (int i = 0; i < FRAME_VARS; i++)
            if (frame[i].used && be_eq(frame[i].name, name)) return &frame[i];
    }
    for (int i = 0; i < MAX_VARS; i++)
        if (js_globals[i].used && be_eq(js_globals[i].name, name))
            return &js_globals[i];
    if (!create_global) return 0;
    for (int i = 0; i < MAX_VARS; i++) {
        if (!js_globals[i].used) {
            js_globals[i].used = 1;
            be_copy(js_globals[i].name, name, sizeof(js_globals[i].name));
            js_globals[i].value = v_undef();
            return &js_globals[i];
        }
    }
    return 0;
}
static void var_set_local(const char *name, struct js_value value) {
    if (js_frame_depth > 0) {
        struct js_var *frame = js_frames[js_frame_depth - 1];
        for (int i = 0; i < FRAME_VARS; i++) {
            if (frame[i].used && be_eq(frame[i].name, name)) {
                frame[i].value = value; return;
            }
        }
        for (int i = 0; i < FRAME_VARS; i++) {
            if (!frame[i].used) {
                frame[i].used = 1;
                be_copy(frame[i].name, name, sizeof(frame[i].name));
                frame[i].value = value;
                return;
            }
        }
    }
    struct js_var *v = var_find(name, 1);
    if (v) v->value = value;
}
static struct js_func *func_find(const char *name) {
    for (int i = 0; i < MAX_FUNCS; i++)
        if (js_funcs[i].used && be_eq(js_funcs[i].name, name))
            return &js_funcs[i];
    return 0;
}

static void js_skip(void) {
    for (;;) {
        while (js_pos < js_len && be_is_space(js_src[js_pos])) js_pos++;
        if (js_pos + 1 < js_len && js_src[js_pos] == '/' &&
            js_src[js_pos + 1] == '/') {
            while (js_pos < js_len && js_src[js_pos] != '\n') js_pos++;
            continue;
        }
        if (js_pos + 1 < js_len && js_src[js_pos] == '/' &&
            js_src[js_pos + 1] == '*') {
            js_pos += 2;
            while (js_pos + 1 < js_len &&
                   !(js_src[js_pos] == '*' && js_src[js_pos + 1] == '/'))
                js_pos++;
            js_pos += 2;
            continue;
        }
        break;
    }
}
static int js_peek(const char *tok) {
    js_skip();
    int n = be_len(tok);
    if (js_pos + n > js_len) return 0;
    if (!be_eqn(js_src + js_pos, tok, n)) return 0;
    /* slowo kluczowe nie moze byc prefiksem identyfikatora */
    if (be_is_alpha(tok[n - 1]) && js_pos + n < js_len &&
        be_is_alnum(js_src[js_pos + n]))
        return 0;
    return 1;
}
static int js_eat(const char *tok) {
    if (!js_peek(tok)) return 0;
    js_pos += be_len(tok);
    return 1;
}
static void js_ident(char *out, int max) {
    js_skip();
    int start = js_pos;
    while (js_pos < js_len && be_is_alnum(js_src[js_pos])) js_pos++;
    be_copyn(out, js_src + start, js_pos - start, max);
}
/* Pomin zbalansowane { } od biezacej pozycji (na '{'). */
static void js_skip_block(void) {
    int depth = 0;
    while (js_pos < js_len) {
        char c = js_src[js_pos++];
        if (c == '"' || c == '\'' || c == '`') {
            while (js_pos < js_len && js_src[js_pos] != c) {
                if (js_src[js_pos] == '\\') js_pos++;
                js_pos++;
            }
            if (js_pos < js_len) js_pos++;
            continue;
        }
        if (c == '{') depth++;
        else if (c == '}' && --depth == 0) return;
    }
}
static void js_skip_statement(void) {
    int depth = 0;
    while (js_pos < js_len) {
        char c = js_src[js_pos];
        if (c == '"' || c == '\'' || c == '`') {
            js_pos++;
            while (js_pos < js_len && js_src[js_pos] != c) {
                if (js_src[js_pos] == '\\') js_pos++;
                js_pos++;
            }
            if (js_pos < js_len) js_pos++;
            continue;
        }
        if (c == '(' || c == '[' || c == '{') depth++;
        else if (c == ')' || c == ']' || c == '}') {
            if (depth == 0) return;
            depth--;
        } else if (c == ';' && depth == 0) { js_pos++; return; }
        js_pos++;
    }
}

static struct js_value js_expr(void);
static void js_skip_statement_or_block(void);
static void js_statements(int in_block);
static struct js_value js_call_function(struct js_func *fn,
                                       struct js_value *args, int nargs,
                                       struct js_value this_value);
static void js_run_source(const char *src, int len);

/* Serializacja dzieci do innerHTML (uproszczona). */
static void node_inner_html(int idx, char *out, int max) {
    out[0] = 0;
    for (int c = nodes[idx].first_child; c >= 0; c = nodes[c].next_sibling) {
        if (be_eq(nodes[c].tag, "#text")) {
            be_cat(out, nodes[c].text, max);
        } else {
            be_cat(out, "<", max);
            be_cat(out, nodes[c].tag, max);
            be_cat(out, ">", max);
            char inner[256];
            node_inner_html(c, inner, sizeof(inner));
            be_cat(out, inner, max);
            be_cat(out, "</", max);
            be_cat(out, nodes[c].tag, max);
            be_cat(out, ">", max);
        }
    }
}
static int query_selector(const char *sel) {
    /* #id, .klasa, tag, tag.klasa, potomek (ostatni skladnik) */
    char buf[80];
    be_copy(buf, sel, sizeof(buf));
    trim_inplace(buf);
    for (int i = 0; i < node_count; i++) {
        if (nodes[i].tag[0] == '#') continue;
        if (match_selector(i, buf)) return i;
    }
    return -1;
}
static void style_set_property(int idx, const char *camel,
                               const char *value) {
    /* camelCase -> kebab-case, zastap istniejaca deklaracje */
    char prop[48];
    int w = 0;
    for (int i = 0; camel[i] && w < 46; i++) {
        if (camel[i] >= 'A' && camel[i] <= 'Z') {
            prop[w++] = '-';
            prop[w++] = (char)(camel[i] + 32);
        } else prop[w++] = camel[i];
    }
    prop[w] = 0;
    char kept[160] = "";
    char buf[160];
    be_copy(buf, nodes[idx].style, sizeof(buf));
    int start = 0;
    for (int i = 0;; i++) {
        if (buf[i] == ';' || buf[i] == 0) {
            char save = buf[i];
            buf[i] = 0;
            char *decl = buf + start;
            while (be_is_space(*decl)) decl++;
            if (decl[0] && !be_starts(decl, prop)) {
                if (kept[0]) be_cat(kept, "; ", sizeof(kept));
                be_cat(kept, decl, sizeof(kept));
            }
            if (!save) break;
            start = i + 1;
        }
    }
    if (kept[0]) be_cat(kept, "; ", sizeof(kept));
    be_cat(kept, prop, sizeof(kept));
    be_cat(kept, ": ", sizeof(kept));
    be_cat(kept, value, sizeof(kept));
    be_copy(nodes[idx].style, kept, sizeof(nodes[idx].style));
}
static void style_get_property(int idx, const char *camel,
                               char *out, int max) {
    char prop[48];
    int w = 0;
    for (int i = 0; camel[i] && w < 46; i++) {
        if (camel[i] >= 'A' && camel[i] <= 'Z') {
            prop[w++] = '-';
            prop[w++] = (char)(camel[i] + 32);
        } else prop[w++] = camel[i];
    }
    prop[w] = 0;
    out[0] = 0;
    const char *s = nodes[idx].style;
    int pl = be_len(prop);
    for (int i = 0; s[i]; i++) {
        if ((i == 0 || s[i - 1] == ';' || be_is_space(s[i - 1])) &&
            be_eqn(s + i, prop, pl)) {
            const char *p = s + i + pl;
            while (be_is_space(*p)) p++;
            if (*p == ':') {
                p++;
                while (be_is_space(*p)) p++;
                int n = 0;
                while (p[n] && p[n] != ';') n++;
                be_copyn(out, p, n, max);
                return;
            }
        }
    }
}

/* Odczyt wlasciwosci obiektu (document/window/console/element/string). */
static struct js_value js_member_get(struct js_value obj, const char *prop) {
    char buf[256];
    if (obj.type == V_DOCUMENT) {
        if (be_eq(prop, "title")) return v_str(doc_title);
        if (be_eq(prop, "body")) return v_node(find_tag("body"));
        if (be_eq(prop, "documentElement")) return v_node(find_tag("html"));
        if (be_eq(prop, "head")) return v_node(find_tag("head"));
        struct js_value f = v_typed(V_FUNC, -1);
        be_copy(f.str, prop, sizeof(f.str));
        f.node = -100;   /* metoda document */
        return f;
    }
    if (obj.type == V_WINDOW) {
        struct js_var *v = var_find(prop, 0);
        if (v) return v->value;
        if (be_eq(prop, "document")) return v_typed(V_DOCUMENT, -1);
        if (be_eq(prop, "console")) return v_typed(V_CONSOLE, -1);
        if (be_eq(prop, "localStorage")) return v_typed(V_STORAGE, -1);
        struct js_value f = v_typed(V_FUNC, -1);
        be_copy(f.str, prop, sizeof(f.str));
        f.node = -101;
        return f;
    }
    if (obj.type == V_CONSOLE || obj.type == V_MATH ||
        obj.type == V_STORAGE) {
        struct js_value f = v_typed(V_FUNC, -1);
        be_copy(f.str, prop, sizeof(f.str));
        f.node = obj.type == V_CONSOLE ? -102 :
                 obj.type == V_MATH ? -103 : -104;
        return f;
    }
    if (obj.type == V_NODE && obj.node >= 0) {
        int idx = obj.node;
        if (be_eq(prop, "textContent") || be_eq(prop, "innerText")) {
            buf[0] = 0;
            node_text_recursive(idx, buf, sizeof(buf));
            collapse_space(buf);
            return v_str(buf);
        }
        if (be_eq(prop, "innerHTML")) {
            node_inner_html(idx, buf, sizeof(buf));
            return v_str(buf);
        }
        if (be_eq(prop, "id")) return v_str(nodes[idx].id);
        if (be_eq(prop, "className")) return v_str(nodes[idx].cls);
        if (be_eq(prop, "tagName")) {
            be_copy(buf, nodes[idx].tag, sizeof(buf));
            for (int i = 0; buf[i]; i++)
                if (buf[i] >= 'a' && buf[i] <= 'z') buf[i] -= 32;
            return v_str(buf);
        }
        if (be_eq(prop, "href") || be_eq(prop, "src"))
            return v_str(nodes[idx].href);
        if (be_eq(prop, "value")) return v_str(nodes[idx].text);
        if (be_eq(prop, "style")) return v_typed(V_STYLE, idx);
        if (be_eq(prop, "classList")) return v_typed(V_CLASSLIST, idx);
        if (be_eq(prop, "parentElement") || be_eq(prop, "parentNode"))
            return v_node(nodes[idx].parent > 0 ? nodes[idx].parent : -1);
        if (be_eq(prop, "children") || be_eq(prop, "childNodes")) {
            int n = 0;
            for (int c = nodes[idx].first_child; c >= 0;
                 c = nodes[c].next_sibling) n++;
            return v_num(n);
        }
        struct js_value f = v_typed(V_FUNC, idx);
        be_copy(f.str, prop, sizeof(f.str));
        return f;
    }
    if (obj.type == V_STYLE && obj.node >= 0) {
        style_get_property(obj.node, prop, buf, sizeof(buf));
        return v_str(buf);
    }
    if (obj.type == V_CLASSLIST && obj.node >= 0) {
        struct js_value f = v_typed(V_FUNC, obj.node);
        be_copy(f.str, prop, sizeof(f.str));
        f.num = 1;   /* znacznik classList */
        return f;
    }
    if (obj.type == V_STR) {
        if (be_eq(prop, "length")) return v_num(be_len(obj.str));
        struct js_value f = v_typed(V_FUNC, -105);
        be_copy(f.str, prop, sizeof(f.str));
        /* zachowaj string w osobnym polu przez node=-105 i num=dlugosc;
           sam string przekazywany jest przez js_string_this */
        return f;
    }
    return v_undef();
}
static char js_string_this[160];
/* Ostatnie lvalue z parsowania wyrazenia: 1=zmienna, 2=obj.prop.
   Pozwala na przypisania document.getElementById('x').textContent=...
   oraz el.style.color=... po lancuchu wywolan. */
static int js_lv_kind;
static struct js_value js_lv_obj;
static char js_lv_prop[48];
static char js_lv_var[48];

static void js_member_set(struct js_value obj, const char *prop,
                          struct js_value value) {
    char buf[256];
    v_to_str(value, buf, sizeof(buf));
    if (obj.type == V_DOCUMENT && be_eq(prop, "title")) {
        be_copy(doc_title, buf, sizeof(doc_title));
        return;
    }
    if (obj.type == V_WINDOW) {
        struct js_var *v = var_find(prop, 1);
        if (v) v->value = value;
        return;
    }
    if (obj.type == V_STYLE && obj.node >= 0) {
        style_set_property(obj.node, prop, buf);
        return;
    }
    if (obj.type != V_NODE || obj.node < 0) return;
    int idx = obj.node;
    if (be_eq(prop, "textContent") || be_eq(prop, "innerText")) {
        node_set_text(idx, buf);
    } else if (be_eq(prop, "innerHTML")) {
        nodes[idx].first_child = nodes[idx].last_child = -1;
        parse_html(buf, be_len(buf), idx, 0);
    } else if (be_eq(prop, "id")) {
        be_copy(nodes[idx].id, buf, sizeof(nodes[idx].id));
    } else if (be_eq(prop, "className")) {
        be_copy(nodes[idx].cls, buf, sizeof(nodes[idx].cls));
    } else if (be_eq(prop, "href") || be_eq(prop, "src")) {
        be_copy(nodes[idx].href, buf, sizeof(nodes[idx].href));
    } else if (be_eq(prop, "value")) {
        be_copy(nodes[idx].text, buf, sizeof(nodes[idx].text));
    } else if (be_eq(prop, "onclick") && value.type == V_FUNC) {
        be_copy(nodes[idx].onclick, value.str, sizeof(nodes[idx].onclick));
        be_cat(nodes[idx].onclick, "()", sizeof(nodes[idx].onclick));
    }
}

/* Wywolanie metody wbudowanej; fn.node koduje rodzaj obiektu. */
static struct js_value js_call_builtin(struct js_value fn,
                                       struct js_value *args, int nargs) {
    char buf[256], buf2[256];
    const char *name = fn.str;
    if (fn.node == -102) {                    /* console.* */
        buf[0] = 0;
        for (int i = 0; i < nargs; i++) {
            if (i) be_cat(buf, " ", sizeof(buf));
            v_to_str(args[i], buf2, sizeof(buf2));
            be_cat(buf, buf2, sizeof(buf));
        }
        console_push(buf);
        return v_undef();
    }
    if (fn.node == -101) {                    /* window.* */
        if (be_eq(name, "alert")) {
            if (nargs) v_to_str(args[0], buf, sizeof(buf));
            else buf[0] = 0;
            char line[192] = "alert: ";
            be_cat(line, buf, sizeof(line));
            console_push(line);
            return v_undef();
        }
        if (be_eq(name, "setTimeout") || be_eq(name, "setInterval")) {
            if (nargs && args[0].type == V_FUNC) {
                struct js_func *f = func_find(args[0].str);
                if (f) js_call_function(f, 0, 0, v_typed(V_WINDOW, -1));
            } else if (nargs && args[0].type == V_STR) {
                js_run_source(args[0].str, be_len(args[0].str));
            }
            return v_num(1);
        }
        if (be_eq(name, "parseInt") && nargs) return v_num(v_to_num(args[0]));
        if (be_eq(name, "String") && nargs) {
            v_to_str(args[0], buf, sizeof(buf));
            return v_str(buf);
        }
        if (be_eq(name, "Number") && nargs) return v_num(v_to_num(args[0]));
        return v_undef();
    }
    if (fn.node == -103) {                    /* Math.* */
        int a = nargs ? v_to_num(args[0]) : 0;
        int b = nargs > 1 ? v_to_num(args[1]) : 0;
        if (be_eq(name, "floor") || be_eq(name, "round") ||
            be_eq(name, "ceil")) return v_num(a);
        if (be_eq(name, "abs")) return v_num(a < 0 ? -a : a);
        if (be_eq(name, "max")) return v_num(a > b ? a : b);
        if (be_eq(name, "min")) return v_num(a < b ? a : b);
        if (be_eq(name, "pow")) {
            int r = 1;
            for (int i = 0; i < b && i < 31; i++) r *= a;
            return v_num(r);
        }
        if (be_eq(name, "sqrt")) {
            int r = 0;
            while ((r + 1) * (r + 1) <= a) r++;
            return v_num(r);
        }
        return v_num(0);
    }
    if (fn.node == -104) {                    /* localStorage */
        if (be_eq(name, "setItem") && nargs >= 2) {
            char key[64] = "ls:";
            v_to_str(args[0], buf, sizeof(buf));
            be_cat(key, buf, sizeof(key));
            struct js_var *v = var_find(key, 1);
            if (v) v->value = args[1];
            return v_undef();
        }
        if (be_eq(name, "getItem") && nargs) {
            char key[64] = "ls:";
            v_to_str(args[0], buf, sizeof(buf));
            be_cat(key, buf, sizeof(key));
            struct js_var *v = var_find(key, 0);
            return v ? v->value : v_typed(V_NULL, -1);
        }
        if (be_eq(name, "removeItem") && nargs) {
            char key[64] = "ls:";
            v_to_str(args[0], buf, sizeof(buf));
            be_cat(key, buf, sizeof(key));
            struct js_var *v = var_find(key, 0);
            if (v) v->used = 0;
        }
        return v_undef();
    }
    if (fn.node == -100) {                    /* document.* */
        if (be_eq(name, "getElementById") && nargs) {
            v_to_str(args[0], buf, sizeof(buf));
            return v_node(find_id(buf));
        }
        if (be_eq(name, "querySelector") && nargs) {
            v_to_str(args[0], buf, sizeof(buf));
            return v_node(query_selector(buf));
        }
        if (be_eq(name, "querySelectorAll") && nargs) {
            v_to_str(args[0], buf, sizeof(buf));
            return v_node(query_selector(buf));
        }
        if (be_eq(name, "getElementsByClassName") && nargs) {
            v_to_str(args[0], buf, sizeof(buf));
            for (int i = 0; i < node_count; i++)
                if (be_contains_word(nodes[i].cls, buf)) return v_node(i);
            return v_node(-1);
        }
        if (be_eq(name, "getElementsByTagName") && nargs) {
            v_to_str(args[0], buf, sizeof(buf));
            for (int i = 0; buf[i]; i++) buf[i] = (char)be_lower(buf[i]);
            return v_node(find_tag(buf));
        }
        if (be_eq(name, "createElement") && nargs) {
            v_to_str(args[0], buf, sizeof(buf));
            for (int i = 0; buf[i]; i++) buf[i] = (char)be_lower(buf[i]);
            return v_node(node_new(buf, -2));
        }
        if (be_eq(name, "write") || be_eq(name, "writeln")) {
            buf[0] = 0;
            for (int i = 0; i < nargs; i++) {
                v_to_str(args[i], buf2, sizeof(buf2));
                be_cat(buf, buf2, sizeof(buf));
            }
            int body = find_tag("body");
            if (body >= 0) parse_html(buf, be_len(buf), body, 0);
            return v_undef();
        }
        if (be_eq(name, "addEventListener")) return v_undef();
        return v_undef();
    }
    if (fn.node == -105) {                    /* string.* */
        const char *s = js_string_this;
        if (be_eq(name, "toUpperCase")) {
            be_copy(buf, s, sizeof(buf));
            for (int i = 0; buf[i]; i++)
                if (buf[i] >= 'a' && buf[i] <= 'z') buf[i] -= 32;
            return v_str(buf);
        }
        if (be_eq(name, "toLowerCase")) {
            be_copy(buf, s, sizeof(buf));
            for (int i = 0; buf[i]; i++) buf[i] = (char)be_lower(buf[i]);
            return v_str(buf);
        }
        if (be_eq(name, "trim")) {
            be_copy(buf, s, sizeof(buf));
            int start = 0;
            while (be_is_space(buf[start])) start++;
            int e = be_len(buf);
            while (e > start && be_is_space(buf[e - 1])) buf[--e] = 0;
            return v_str(buf + start);
        }
        if (be_eq(name, "includes") || be_eq(name, "indexOf")) {
            if (!nargs) return be_eq(name, "includes") ? v_bool(0) : v_num(-1);
            v_to_str(args[0], buf, sizeof(buf));
            int nl = be_len(buf);
            for (int i = 0; s[i]; i++)
                if (be_eqn(s + i, buf, nl))
                    return be_eq(name, "includes") ? v_bool(1) : v_num(i);
            return be_eq(name, "includes") ? v_bool(0) : v_num(-1);
        }
        if (be_eq(name, "slice") || be_eq(name, "substring") ||
            be_eq(name, "substr")) {
            int sl = be_len(s);
            int from = nargs ? v_to_num(args[0]) : 0;
            int to = nargs > 1 ? v_to_num(args[1]) : sl;
            if (be_eq(name, "substr") && nargs > 1) to = from + to;
            if (from < 0) from = sl + from;
            if (to < 0) to = sl + to;
            if (from < 0) from = 0;
            if (to > sl) to = sl;
            if (to < from) to = from;
            be_copyn(buf, s + from, to - from, sizeof(buf));
            return v_str(buf);
        }
        if (be_eq(name, "charAt") && nargs) {
            int i = v_to_num(args[0]);
            buf[0] = (i >= 0 && i < be_len(s)) ? s[i] : 0;
            buf[1] = 0;
            return v_str(buf);
        }
        if (be_eq(name, "replace") && nargs >= 2) {
            v_to_str(args[0], buf, sizeof(buf));
            v_to_str(args[1], buf2, sizeof(buf2));
            int nl = be_len(buf);
            for (int i = 0; s[i]; i++) {
                if (be_eqn(s + i, buf, nl)) {
                    char out[256] = "";
                    be_copyn(out, s, i, sizeof(out));
                    be_cat(out, buf2, sizeof(out));
                    be_cat(out, s + i + nl, sizeof(out));
                    return v_str(out);
                }
            }
            return v_str(s);
        }
        return v_undef();
    }
    if (fn.node >= 0 && fn.num == 1) {        /* classList.* */
        int idx = fn.node;
        if (!nargs) return v_undef();
        v_to_str(args[0], buf, sizeof(buf));
        int has = be_contains_word(nodes[idx].cls, buf);
        if (be_eq(name, "contains")) return v_bool(has);
        if (be_eq(name, "add") && !has) {
            if (nodes[idx].cls[0]) be_cat(nodes[idx].cls, " ",
                                           sizeof(nodes[idx].cls));
            be_cat(nodes[idx].cls, buf, sizeof(nodes[idx].cls));
        } else if ((be_eq(name, "remove") && has) ||
                   (be_eq(name, "toggle") && has)) {
            char kept[64] = "";
            char list[64];
            be_copy(list, nodes[idx].cls, sizeof(list));
            int start = 0;
            for (int i = 0;; i++) {
                if (be_is_space(list[i]) || list[i] == 0) {
                    char save = list[i];
                    list[i] = 0;
                    if (list[start] && !be_eq(list + start, buf)) {
                        if (kept[0]) be_cat(kept, " ", sizeof(kept));
                        be_cat(kept, list + start, sizeof(kept));
                    }
                    if (!save) break;
                    start = i + 1;
                }
            }
            be_copy(nodes[idx].cls, kept, sizeof(nodes[idx].cls));
        } else if (be_eq(name, "toggle") && !has) {
            if (nodes[idx].cls[0]) be_cat(nodes[idx].cls, " ",
                                           sizeof(nodes[idx].cls));
            be_cat(nodes[idx].cls, buf, sizeof(nodes[idx].cls));
        }
        return v_undef();
    }
    if (fn.node >= 0) {                       /* element.* */
        int idx = fn.node;
        if (be_eq(name, "setAttribute") && nargs >= 2) {
            v_to_str(args[0], buf, sizeof(buf));
            v_to_str(args[1], buf2, sizeof(buf2));
            if (be_eq(buf, "id")) be_copy(nodes[idx].id, buf2, 32);
            else if (be_eq(buf, "class")) be_copy(nodes[idx].cls, buf2, 64);
            else if (be_eq(buf, "href") || be_eq(buf, "src"))
                be_copy(nodes[idx].href, buf2, 128);
            else if (be_eq(buf, "style")) be_copy(nodes[idx].style, buf2, 160);
            else if (be_eq(buf, "value")) be_copy(nodes[idx].text, buf2, 160);
            else if (be_eq(buf, "onclick"))
                be_copy(nodes[idx].onclick, buf2, 224);
            return v_undef();
        }
        if (be_eq(name, "getAttribute") && nargs) {
            v_to_str(args[0], buf, sizeof(buf));
            if (be_eq(buf, "id")) return v_str(nodes[idx].id);
            if (be_eq(buf, "class")) return v_str(nodes[idx].cls);
            if (be_eq(buf, "href") || be_eq(buf, "src"))
                return v_str(nodes[idx].href);
            if (be_eq(buf, "style")) return v_str(nodes[idx].style);
            if (be_eq(buf, "value")) return v_str(nodes[idx].text);
            return v_typed(V_NULL, -1);
        }
        if (be_eq(name, "appendChild") && nargs && args[0].type == V_NODE) {
            int child = args[0].node;
            nodes[child].parent = idx;
            nodes[child].next_sibling = -1;
            if (nodes[idx].first_child < 0) nodes[idx].first_child = child;
            else nodes[nodes[idx].last_child].next_sibling = child;
            nodes[idx].last_child = child;
            return args[0];
        }
        if (be_eq(name, "remove")) {
            nodes[idx].parent = -2;
            return v_undef();
        }
        if (be_eq(name, "addEventListener") && nargs >= 2) {
            v_to_str(args[0], buf, sizeof(buf));
            if (be_eq(buf, "click") && args[1].type == V_FUNC) {
                be_copy(nodes[idx].onclick, args[1].str, 224);
                be_cat(nodes[idx].onclick, "()", 224);
            }
            return v_undef();
        }
        if (be_eq(name, "click")) {
            if (nodes[idx].onclick[0])
                js_run_source(nodes[idx].onclick,
                              be_len(nodes[idx].onclick));
            return v_undef();
        }
        if (be_eq(name, "querySelector") && nargs) {
            v_to_str(args[0], buf, sizeof(buf));
            return v_node(query_selector(buf));
        }
        if (be_eq(name, "focus") || be_eq(name, "blur")) return v_undef();
        return v_undef();
    }
    return v_undef();
}

/* Parsowanie deklaracji funkcji od "function"; name_out puste =
   wyrazenie anonimowe (generowana nazwa __fnN). Zwraca nazwe. */
static int js_anon_counter;
static void js_parse_function(char *name_out, int max) {
    js_eat("function");
    char name[32] = "";
    js_skip();
    if (js_pos < js_len && be_is_alpha(js_src[js_pos]))
        js_ident(name, sizeof(name));
    if (!name[0]) {
        be_copy(name, "__fn", sizeof(name));
        char nb[12];
        be_itoa(js_anon_counter++, nb, sizeof(nb));
        be_cat(name, nb, sizeof(name));
    }
    struct js_func *fn = func_find(name);
    if (!fn) {
        for (int i = 0; i < MAX_FUNCS; i++)
            if (!js_funcs[i].used) { fn = &js_funcs[i]; break; }
    }
    if (!fn) { js_fail("za duzo funkcji JS"); return; }
    fn->used = 1;
    be_copy(fn->name, name, sizeof(fn->name));
    fn->param_count = 0;
    js_eat("(");
    while (!js_peek(")") && js_pos < js_len) {
        char param[32];
        js_ident(param, sizeof(param));
        if (param[0] && fn->param_count < 4)
            be_copy(fn->params[fn->param_count++], param, 32);
        if (!js_eat(",")) break;
    }
    js_eat(")");
    js_skip();
    if (js_pos < js_len && js_src[js_pos] == '{') {
        int start = js_pos;
        js_skip_block();
        /* cialo bez zewnetrznych nawiasow */
        be_copyn(fn->body, js_src + start + 1, js_pos - start - 2,
                 sizeof(fn->body));
    } else fn->body[0] = 0;
    be_copy(name_out, name, max);
}

static struct js_value js_call_function(struct js_func *fn,
                                       struct js_value *args, int nargs,
                                       struct js_value this_value) {
    if (!fn || js_call_depth >= MAX_FRAMES) {
        js_fail("przekroczona glebokosc wywolan JS");
        return v_undef();
    }
    const char *save_src = js_src;
    int save_pos = js_pos, save_len = js_len;
    int save_return = js_return_flag;
    struct js_value save_retval = js_return_value;
    js_frame_depth++;
    js_call_depth++;
    struct js_var *frame = js_frames[js_frame_depth - 1];
    for (int i = 0; i < FRAME_VARS; i++) frame[i].used = 0;
    for (int i = 0; i < fn->param_count; i++)
        var_set_local(fn->params[i],
                      i < nargs ? args[i] : v_undef());
    var_set_local("this", this_value);
    js_return_flag = 0;
    js_run_source(fn->body, be_len(fn->body));
    struct js_value result = js_return_flag ? js_return_value : v_undef();
    js_return_flag = save_return;
    js_return_value = save_retval;
    js_frame_depth--;
    js_call_depth--;
    js_src = save_src;
    js_pos = save_pos;
    js_len = save_len;
    return result;
}

static struct js_value js_primary(void) {
    js_skip();
    if (js_pos >= js_len) return v_undef();
    char c = js_src[js_pos];
    if (be_is_digit(c) || (c == '.' && be_is_digit(js_src[js_pos + 1]))) {
        int v = 0;
        while (js_pos < js_len && be_is_digit(js_src[js_pos]))
            v = v * 10 + (js_src[js_pos++] - '0');
        if (js_pos < js_len && js_src[js_pos] == '.') {
            js_pos++;
            while (js_pos < js_len && be_is_digit(js_src[js_pos])) js_pos++;
        }
        return v_num(v);
    }
    if (c == '"' || c == '\'' || c == '`') {
        char quote = c;
        js_pos++;
        char buf[256];
        int w = 0;
        while (js_pos < js_len && js_src[js_pos] != quote) {
            if (quote == '`' && js_src[js_pos] == '$' &&
                js_pos + 1 < js_len && js_src[js_pos + 1] == '{') {
                js_pos += 2;
                struct js_value v = js_expr();
                js_eat("}");
                char vb[160];
                v_to_str(v, vb, sizeof(vb));
                for (int i = 0; vb[i] && w < 254; i++) buf[w++] = vb[i];
                continue;
            }
            if (js_src[js_pos] == '\\' && js_pos + 1 < js_len) {
                js_pos++;
                char e = js_src[js_pos++];
                buf[w++] = e == 'n' ? '\n' : e == 't' ? '\t' :
                           e == 'r' ? '\r' : e;
                continue;
            }
            if (w < 254) buf[w++] = js_src[js_pos];
            js_pos++;
        }
        if (js_pos < js_len) js_pos++;
        buf[w] = 0;
        return v_str(buf);
    }
    if (c == '(') {
        js_pos++;
        struct js_value v = js_expr();
        js_eat(")");
        return v;
    }
    if (c == '[') {
        /* tablica: zwracamy pierwszy element + dlugosc w num;
           pelne tablice poza zakresem silnika */
        js_pos++;
        struct js_value first = v_undef();
        int count = 0;
        while (!js_peek("]") && js_pos < js_len) {
            struct js_value v = js_expr();
            if (count == 0) first = v;
            count++;
            if (!js_eat(",")) break;
        }
        js_eat("]");
        if (first.type == V_UNDEF && count == 0) return v_num(0);
        return first;
    }
    if (c == '{') {
        js_skip_block();
        return v_undef();
    }
    if (be_is_alpha(c)) {
        char name[48];
        js_ident(name, sizeof(name));
        if (be_eq(name, "true")) return v_bool(1);
        if (be_eq(name, "false")) return v_bool(0);
        if (be_eq(name, "null")) return v_typed(V_NULL, -1);
        if (be_eq(name, "undefined")) return v_undef();
        if (be_eq(name, "document")) return v_typed(V_DOCUMENT, -1);
        if (be_eq(name, "window") || be_eq(name, "self"))
            return v_typed(V_WINDOW, -1);
        if (be_eq(name, "console")) return v_typed(V_CONSOLE, -1);
        if (be_eq(name, "Math")) return v_typed(V_MATH, -1);
        if (be_eq(name, "localStorage")) return v_typed(V_STORAGE, -1);
        if (be_eq(name, "function")) {
            js_pos -= 8;
            char fname[32];
            js_parse_function(fname, sizeof(fname));
            struct js_value f = v_typed(V_FUNC, -200);
            be_copy(f.str, fname, sizeof(f.str));
            return f;
        }
        struct js_var *v = var_find(name, 0);
        if (v) {
            js_lv_kind = 1;
            be_copy(js_lv_var, name, sizeof(js_lv_var));
            return v->value;
        }
        struct js_func *fn = func_find(name);
        if (fn) {
            struct js_value f = v_typed(V_FUNC, -200);
            be_copy(f.str, name, sizeof(f.str));
            return f;
        }
        /* wbudowane globalne jako funkcje */
        if (be_eq(name, "alert") || be_eq(name, "setTimeout") ||
            be_eq(name, "setInterval") || be_eq(name, "parseInt") ||
            be_eq(name, "String") || be_eq(name, "Number")) {
            struct js_value f = v_typed(V_FUNC, -101);
            be_copy(f.str, name, sizeof(f.str));
            return f;
        }
        return v_undef();
    }
    js_pos++;
    return v_undef();
}

static struct js_value js_postfix(void) {
    struct js_value v = js_primary();
    for (;;) {
        js_skip();
        if (js_pos < js_len && js_src[js_pos] == '.' &&
            !(js_pos + 1 < js_len && be_is_digit(js_src[js_pos + 1]))) {
            js_pos++;
            char prop[48];
            js_ident(prop, sizeof(prop));
            if (v.type == V_STR) be_copy(js_string_this, v.str,
                                         sizeof(js_string_this));
            js_lv_kind = 2;
            js_lv_obj = v;
            be_copy(js_lv_prop, prop, sizeof(js_lv_prop));
            v = js_member_get(v, prop);
            continue;
        }
        if (js_pos < js_len && js_src[js_pos] == '[') {
            js_pos++;
            struct js_value idx = js_expr();
            js_eat("]");
            if (v.type == V_STR) {
                int i = v_to_num(idx);
                char buf[2] = { 0, 0 };
                if (i >= 0 && i < be_len(v.str)) buf[0] = v.str[i];
                v = v_str(buf);
            } else if (idx.type == V_STR) {
                if (v.type == V_STR)
                    be_copy(js_string_this, v.str, sizeof(js_string_this));
                v = js_member_get(v, idx.str);
            } else v = v_undef();
            continue;
        }
        if (js_pos < js_len && js_src[js_pos] == '(') {
            js_pos++;
            struct js_value args[6];
            int nargs = 0;
            while (!js_peek(")") && js_pos < js_len) {
                struct js_value a = js_expr();
                if (nargs < 6) args[nargs++] = a;
                if (!js_eat(",")) break;
            }
            js_eat(")");
            if (v.type == V_FUNC && v.node == -200) {
                struct js_func *fn = func_find(v.str);
                v = fn ? js_call_function(fn, args, nargs,
                                          v_typed(V_WINDOW, -1))
                       : v_undef();
            } else if (v.type == V_FUNC) {
                v = js_call_builtin(v, args, nargs);
            } else {
                js_fail("wywolanie nie-funkcji w JS");
                v = v_undef();
            }
            js_lv_kind = 0;
            continue;
        }
        break;
    }
    return v;
}
static struct js_value js_unary(void) {
    if (js_eat("!")) return v_bool(!v_truthy(js_unary()));
    if (js_eat("-")) return v_num(-v_to_num(js_unary()));
    if (js_eat("+")) return v_num(v_to_num(js_unary()));
    if (js_peek("typeof")) {
        js_eat("typeof");
        struct js_value v = js_unary();
        const char *t = v.type == V_NUM ? "number" :
                        v.type == V_STR ? "string" :
                        v.type == V_BOOL ? "boolean" :
                        v.type == V_FUNC ? "function" :
                        v.type == V_UNDEF ? "undefined" : "object";
        return v_str(t);
    }
    return js_postfix();
}
static struct js_value js_binary_level(int level) {
    if (level > 5) return js_unary();
    struct js_value left = js_binary_level(level + 1);
    for (;;) {
        if (++js_steps > 400000) { js_fail("limit krokow JS"); return left; }
        const char *op = 0;
        if (level == 0) { if (js_peek("||")) op = "||"; }
        else if (level == 1) { if (js_peek("&&")) op = "&&"; }
        else if (level == 2) {
            if (js_peek("===")) op = "===";
            else if (js_peek("!==")) op = "!==";
            else if (js_peek("==")) op = "==";
            else if (js_peek("!=")) op = "!=";
        } else if (level == 3) {
            if (js_peek("<=")) op = "<=";
            else if (js_peek(">=")) op = ">=";
            else if (js_peek("<")) op = "<";
            else if (js_peek(">")) op = ">";
        } else if (level == 4) {
            if (js_peek("+") && !js_peek("++") && !js_peek("+=")) op = "+";
            else if (js_peek("-") && !js_peek("--") && !js_peek("-=")) op = "-";
        } else {
            if (js_peek("*")) op = "*";
            else if (js_peek("/")) op = "/";
            else if (js_peek("%")) op = "%";
        }
        if (!op) break;
        js_eat(op);
        if (be_eq(op, "&&") && !v_truthy(left)) {
            /* krotkie spiecie: pomin prawa strone */
            (void)js_binary_level(level + 1);
            left = v_bool(0);
            continue;
        }
        if (be_eq(op, "||") && v_truthy(left)) {
            (void)js_binary_level(level + 1);
            continue;
        }
        struct js_value right = js_binary_level(level + 1);
        if (be_eq(op, "&&")) left = right;
        else if (be_eq(op, "||")) left = right;
        else if (be_eq(op, "+")) {
            if (left.type == V_STR || right.type == V_STR) {
                char a[192], b[192], out[256];
                v_to_str(left, a, sizeof(a));
                v_to_str(right, b, sizeof(b));
                be_copy(out, a, sizeof(out));
                be_cat(out, b, sizeof(out));
                left = v_str(out);
            } else left = v_num(v_to_num(left) + v_to_num(right));
        }
        else if (be_eq(op, "-")) left = v_num(v_to_num(left) - v_to_num(right));
        else if (be_eq(op, "*")) left = v_num(v_to_num(left) * v_to_num(right));
        else if (be_eq(op, "/")) {
            int d = v_to_num(right);
            left = v_num(d ? v_to_num(left) / d : 0);
        }
        else if (be_eq(op, "%")) {
            int d = v_to_num(right);
            left = v_num(d ? v_to_num(left) % d : 0);
        }
        else if (be_eq(op, "==") || be_eq(op, "===")) {
            if (left.type == V_STR || right.type == V_STR) {
                char a[192], b[192];
                v_to_str(left, a, sizeof(a));
                v_to_str(right, b, sizeof(b));
                left = v_bool(be_eq(a, b));
            } else if (left.type == V_NODE || right.type == V_NODE) {
                left = v_bool(left.type == right.type &&
                              left.node == right.node);
            } else left = v_bool(v_to_num(left) == v_to_num(right));
        }
        else if (be_eq(op, "!=") || be_eq(op, "!==")) {
            if (left.type == V_STR || right.type == V_STR) {
                char a[192], b[192];
                v_to_str(left, a, sizeof(a));
                v_to_str(right, b, sizeof(b));
                left = v_bool(!be_eq(a, b));
            } else left = v_bool(v_to_num(left) != v_to_num(right));
        }
        else if (be_eq(op, "<")) left = v_bool(v_to_num(left) < v_to_num(right));
        else if (be_eq(op, ">")) left = v_bool(v_to_num(left) > v_to_num(right));
        else if (be_eq(op, "<=")) left = v_bool(v_to_num(left) <= v_to_num(right));
        else if (be_eq(op, ">=")) left = v_bool(v_to_num(left) >= v_to_num(right));
    }
    return left;
}

/* Przypisanie na podstawie js_lv_* ustawionego przez parser:
   zmienna, obj.prop takze po lancuchu wywolan metod. */
static struct js_value js_expr(void) {
    js_lv_kind = 0;
    struct js_value v = js_binary_level(0);
    const char *assign_op = 0;
    if (js_peek("+=")) assign_op = "+=";
    else if (js_peek("-=")) assign_op = "-=";
    else if (js_peek("++")) assign_op = "++";
    else if (js_peek("--")) assign_op = "--";
    else if (js_peek("=") && !js_peek("==")) assign_op = "=";
    if (assign_op && js_lv_kind) {
        int kind = js_lv_kind;
        struct js_value obj = js_lv_obj;
        char prop[48], var[48];
        be_copy(prop, js_lv_prop, sizeof(prop));
        be_copy(var, js_lv_var, sizeof(var));
        js_eat(assign_op);
        struct js_value rhs = v_undef();
        if (!be_eq(assign_op, "++") && !be_eq(assign_op, "--"))
            rhs = js_expr();
        if (be_eq(assign_op, "+=") || be_eq(assign_op, "-=")) {
            if (v.type == V_STR || rhs.type == V_STR) {
                char a[192], b[192], out[256];
                v_to_str(v, a, sizeof(a));
                v_to_str(rhs, b, sizeof(b));
                be_copy(out, a, sizeof(out));
                be_cat(out, b, sizeof(out));
                rhs = v_str(out);
            } else {
                rhs = v_num(v_to_num(v) +
                            (be_eq(assign_op, "+=") ? 1 : -1) *
                            v_to_num(rhs));
            }
        } else if (be_eq(assign_op, "++") || be_eq(assign_op, "--")) {
            rhs = v_num(v_to_num(v) + (be_eq(assign_op, "++") ? 1 : -1));
        }
        if (kind == 2) js_member_set(obj, prop, rhs);
        else {
            struct js_var *varp = var_find(var, 1);
            if (varp) varp->value = rhs;
        }
        return rhs;
    }
    if (assign_op && !js_lv_kind) {
        /* przypisanie do nieistniejacej zmiennej globalnej: x = ... */
        js_skip();
    }
    if (js_eat("?")) {
        struct js_value a = js_expr();
        js_eat(":");
        struct js_value b = js_expr();
        return v_truthy(v) ? a : b;
    }
    return v;
}

static void js_statement(void) {
    js_skip();
    if (js_pos >= js_len) return;
    if (++js_steps > 400000) { js_fail("limit krokow JS"); js_pos = js_len; return; }
    if (js_eat(";")) return;
    if (js_pos < js_len && js_src[js_pos] == '{') {
        js_pos++;
        js_statements(1);
        js_eat("}");
        return;
    }
    if (js_peek("var") || js_peek("let") || js_peek("const")) {
        js_ident((char[48]){0}, 48);
        for (;;) {
            char name[48];
            js_ident(name, sizeof(name));
            struct js_value value = v_undef();
            if (js_eat("=")) value = js_expr();
            if (name[0]) var_set_local(name, value);
            if (!js_eat(",")) break;
        }
        js_eat(";");
        return;
    }
    if (js_peek("function")) {
        char name[32];
        js_parse_function(name, sizeof(name));
        return;
    }
    if (js_eat("if")) {
        js_eat("(");
        struct js_value cond = js_expr();
        js_eat(")");
        if (v_truthy(cond)) {
            js_statement();
            if (js_eat("else")) js_skip_statement_or_block();
        } else {
            js_skip_statement_or_block();
            if (js_eat("else")) js_statement();
        }
        return;
    }
    if (js_eat("while")) {
        int cond_start = js_pos;
        for (int iter = 0; iter < 10000; iter++) {
            js_pos = cond_start;
            js_eat("(");
            struct js_value cond = js_expr();
            js_eat(")");
            if (!v_truthy(cond)) {
                js_skip_statement_or_block();
                break;
            }
            int body_start = js_pos;
            js_break_flag = js_continue_flag = 0;
            js_statement();
            if (js_return_flag || js_break_flag) break;
            js_pos = body_start;
            js_skip_statement_or_block();
            if (++js_steps > 400000) { js_fail("limit krokow JS"); break; }
        }
        js_break_flag = js_continue_flag = 0;
        return;
    }
    if (js_eat("for")) {
        js_eat("(");
        if (!js_peek(";")) {
            if (js_peek("var") || js_peek("let") || js_peek("const")) {
                js_ident((char[48]){0}, 48);
                char name[48];
                js_ident(name, sizeof(name));
                struct js_value value = v_undef();
                if (js_eat("=")) value = js_expr();
                if (name[0]) var_set_local(name, value);
            } else (void)js_expr();
        }
        js_eat(";");
        int cond_start = js_pos;
        /* znajdz poczatek kroku i ciala */
        int depth = 0, step_start = -1, body_start = -1;
        for (int i = js_pos; i < js_len; i++) {
            char c = js_src[i];
            if (c == '(' || c == '[') depth++;
            else if (c == ')' || c == ']') {
                if (depth == 0) { body_start = i + 1; break; }
                depth--;
            } else if (c == ';' && depth == 0 && step_start < 0)
                step_start = i + 1;
        }
        if (body_start < 0) { js_pos = js_len; return; }
        for (int iter = 0; iter < 10000; iter++) {
            js_pos = cond_start;
            struct js_value cond = v_bool(1);
            if (!js_peek(";")) cond = js_expr();
            if (!v_truthy(cond)) break;
            js_pos = body_start;
            js_break_flag = js_continue_flag = 0;
            js_statement();
            if (js_return_flag || js_break_flag) break;
            if (step_start >= 0) {
                js_pos = step_start;
                if (!js_peek(")")) (void)js_expr();
            }
            if (++js_steps > 400000) { js_fail("limit krokow JS"); break; }
        }
        js_pos = body_start;
        js_skip_statement_or_block();
        js_break_flag = js_continue_flag = 0;
        return;
    }
    if (js_eat("return")) {
        if (!js_peek(";") && !js_peek("}") && js_pos < js_len)
            js_return_value = js_expr();
        else js_return_value = v_undef();
        js_return_flag = 1;
        js_eat(";");
        return;
    }
    if (js_eat("break")) { js_break_flag = 1; js_eat(";"); return; }
    if (js_eat("continue")) { js_continue_flag = 1; js_eat(";"); return; }
    if (js_peek("try")) {
        js_eat("try");
        js_statement();
        if (js_eat("catch")) {
            if (js_eat("(")) {
                char name[48];
                js_ident(name, sizeof(name));
                js_eat(")");
            }
            js_skip_statement_or_block();
        }
        if (js_eat("finally")) js_statement();
        return;
    }
    (void)js_expr();
    js_eat(";");
}
/* Pomin jedna instrukcje albo blok { } bez wykonania. */
static void js_skip_statement_or_block(void) {
    js_skip();
    if (js_pos < js_len && js_src[js_pos] == '{') {
        js_skip_block();
        return;
    }
    if (js_peek("if")) {
        js_eat("if");
        js_eat("(");
        int depth = 1;
        while (js_pos < js_len && depth > 0) {
            if (js_src[js_pos] == '(') depth++;
            else if (js_src[js_pos] == ')' && --depth == 0) break;
            js_pos++;
        }
        if (js_pos < js_len) js_pos++;
        js_skip_statement_or_block();
        if (js_eat("else")) js_skip_statement_or_block();
        return;
    }
    js_skip_statement();
}
static void js_statements(int in_block) {
    while (js_pos < js_len) {
        js_skip();
        if (js_pos >= js_len) break;
        if (in_block && js_src[js_pos] == '}') break;
        if (js_return_flag || js_break_flag || js_continue_flag) {
            /* dokonczenie bloku bez wykonania reszty */
            if (in_block) {
                int depth = 1;
                while (js_pos < js_len && depth > 0) {
                    if (js_src[js_pos] == '{') depth++;
                    else if (js_src[js_pos] == '}' && --depth == 0) break;
                    js_pos++;
                }
            }
            break;
        }
        int before = js_pos;
        js_statement();
        if (js_pos == before) js_pos++;   /* zabezpieczenie przed petla */
    }
}
static void js_run_source(const char *src, int len) {
    const char *save_src = js_src;
    int save_pos = js_pos, save_len = js_len;
    js_src = src;
    js_pos = 0;
    js_len = len;
    js_statements(0);
    js_src = save_src;
    js_pos = save_pos;
    js_len = save_len;
}

/* ---------- Layout i render ---------- */
struct out_line {
    char text[LAYOUT_WIDTH + 8];
    u32 fg, bg;
    int bold, italic, underline, align, size;
};
static struct out_line out_lines[MAX_LINES];
static int out_count;
static int link_nodes[64], link_count;
static int button_nodes[64], button_count;
static char cur_text[LAYOUT_WIDTH + 8];
static int cur_len;
static struct computed_style cur_style;
static int cur_started;

static void flush_line(void) {
    if (!cur_started && cur_len == 0) return;
    while (cur_len > 0 && cur_text[cur_len - 1] == ' ') cur_len--;
    cur_text[cur_len] = 0;
    if (out_count < MAX_LINES) {
        struct out_line *l = &out_lines[out_count++];
        be_copy(l->text, cur_text, sizeof(l->text));
        l->fg = cur_style.fg;
        l->bg = cur_style.bg;
        l->bold = cur_style.bold;
        l->italic = cur_style.italic;
        l->underline = cur_style.underline;
        l->align = cur_style.align;
        l->size = cur_style.size;
    }
    cur_len = 0;
    cur_started = 0;
}
static void emit_word(const char *word, const struct computed_style *st) {
    int wl = be_len(word);
    if (wl == 0) return;
    if (!cur_started) {
        cur_style = *st;
        cur_started = 1;
        cur_len = 0;
    } else if (st->fg != cur_style.fg || st->bg != cur_style.bg ||
               st->bold != cur_style.bold || st->size != cur_style.size ||
               st->align != cur_style.align) {
        /* zmiana stylu w linii: zachowaj dominujacy styl poczatku,
           ale pogrubienie/kolor linku przejmuje linie gdy jest pusta
           poza spacja */
        if (cur_len <= 1) cur_style = *st;
    }
    if (cur_len > 0 && cur_text[cur_len - 1] != ' ') {
        if (cur_len + 1 >= LAYOUT_WIDTH) { flush_line(); cur_style = *st; cur_started = 1; }
        else cur_text[cur_len++] = ' ';
    }
    while (wl > 0) {
        int room = LAYOUT_WIDTH - cur_len;
        if (room <= 0) {
            flush_line();
            cur_style = *st;
            cur_started = 1;
            room = LAYOUT_WIDTH;
        }
        int take = wl < room ? wl : room;
        for (int i = 0; i < take; i++) cur_text[cur_len++] = word[i];
        word += take;
        wl -= take;
        if (wl > 0) {
            flush_line();
            cur_style = *st;
            cur_started = 1;
        }
    }
    cur_text[cur_len] = 0;
}
static void emit_text(const char *text, const struct computed_style *st) {
    int i = 0;
    while (text[i]) {
        while (text[i] == ' ') i++;
        if (!text[i]) break;
        int start = i;
        while (text[i] && text[i] != ' ') i++;
        char word[80];
        be_copyn(word, text + start, i - start, sizeof(word));
        emit_word(word, st);
    }
}
static int is_block_tag(const char *tag) {
    static const char *blocks[] = {
        "p", "div", "section", "article", "header", "footer", "nav",
        "main", "aside", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol",
        "li", "table", "tr", "blockquote", "pre", "form", "fieldset",
        "figure", "figcaption", "address", "details", "summary", "hr",
        "body", "html", 0
    };
    for (int i = 0; blocks[i]; i++) if (be_eq(tag, blocks[i])) return 1;
    return 0;
}
static int is_hidden_tag(const char *tag) {
    return be_eq(tag, "head") || be_eq(tag, "script") ||
           be_eq(tag, "style") || be_eq(tag, "title") ||
           be_eq(tag, "meta") || be_eq(tag, "link") ||
           be_eq(tag, "noscript") || be_eq(tag, "template") ||
           be_eq(tag, "svg") || be_eq(tag, "canvas");
}
static int list_counter_stack[16];
static int list_depth;

static void render_node(int idx, const struct computed_style *parent_style) {
    if (idx < 0 || idx >= node_count) return;
    if (node_detached(idx)) return;
    const char *tag = nodes[idx].tag;
    if (be_eq(tag, "#text")) {
        if (nodes[idx].text[0]) emit_text(nodes[idx].text, parent_style);
        return;
    }
    if (is_hidden_tag(tag)) return;
    struct computed_style st;
    compute_style(idx, parent_style, &st);
    if (st.display_none) return;

    if (be_eq(tag, "br")) { flush_line(); return; }
    if (be_eq(tag, "hr")) {
        flush_line();
        cur_style = st;
        cur_started = 1;
        cur_len = 0;
        for (int i = 0; i < 40; i++) cur_text[cur_len++] = '-';
        cur_text[cur_len] = 0;
        flush_line();
        return;
    }
    if (be_eq(tag, "img")) {
        char label[96] = "[obraz";
        if (nodes[idx].text[0]) {
            be_cat(label, ": ", sizeof(label));
            be_cat(label, nodes[idx].text, sizeof(label));
        }
        be_cat(label, "]", sizeof(label));
        emit_text(label, &st);
        return;
    }
    if (be_eq(tag, "a") && nodes[idx].href[0]) {
        if (link_count < 64) link_nodes[link_count++] = idx;
    }
    if (be_eq(tag, "button") ||
        (be_eq(tag, "input") &&
         (be_eq(nodes[idx].type, "submit") ||
          be_eq(nodes[idx].type, "button")))) {
        if (button_count < 64) button_nodes[button_count++] = idx;
        char label[96] = "[ ";
        char inner[160] = "";
        node_text_recursive(idx, inner, sizeof(inner));
        collapse_space(inner);
        if (!inner[0]) be_copy(inner, nodes[idx].text, sizeof(inner));
        if (!inner[0]) be_copy(inner, "Przycisk", sizeof(inner));
        be_cat(label, inner, sizeof(label));
        be_cat(label, " ]", sizeof(label));
        struct computed_style bst = st;
        bst.bold = 1;
        emit_text(label, &bst);
        return;
    }
    if (be_eq(tag, "input") || be_eq(tag, "textarea") ||
        be_eq(tag, "select")) {
        char label[128] = "[";
        be_cat(label, nodes[idx].type[0] ? nodes[idx].type : "text",
               sizeof(label));
        be_cat(label, ": ", sizeof(label));
        be_cat(label, nodes[idx].text[0] ? nodes[idx].text : "____",
               sizeof(label));
        be_cat(label, "]", sizeof(label));
        emit_text(label, &st);
        return;
    }
    int block = is_block_tag(tag);
    if (block) flush_line();
    if (be_eq(tag, "ul") || be_eq(tag, "ol")) {
        if (list_depth < 16) list_counter_stack[list_depth++] = 0;
    }
    if (be_eq(tag, "li")) {
        char marker[16] = "- ";
        if (list_depth > 0) {
            /* numeracja tylko gdy rodzic to ol */
            int p = nodes[idx].parent;
            if (p >= 0 && be_eq(nodes[p].tag, "ol")) {
                be_itoa(++list_counter_stack[list_depth - 1], marker,
                        sizeof(marker));
                be_cat(marker, ". ", sizeof(marker));
            }
        }
        cur_style = st;
        cur_started = 1;
        cur_len = 0;
        for (int i = 0; marker[i]; i++) cur_text[cur_len++] = marker[i];
        cur_text[cur_len] = 0;
    }
    if (be_eq(tag, "pre")) {
        char inner[512] = "";
        node_text_recursive(idx, inner, sizeof(inner));
        int start = 0;
        for (int i = 0;; i++) {
            if (inner[i] == '\n' || inner[i] == 0) {
                char save = inner[i];
                inner[i] = 0;
                flush_line();
                cur_style = st;
                cur_started = 1;
                be_copyn(cur_text, inner + start, LAYOUT_WIDTH,
                         sizeof(cur_text));
                cur_len = be_len(cur_text);
                flush_line();
                if (!save) break;
                start = i + 1;
            }
        }
        return;
    }
    for (int c = nodes[idx].first_child; c >= 0; c = nodes[c].next_sibling)
        render_node(c, &st);
    if (be_eq(tag, "ul") || be_eq(tag, "ol")) {
        if (list_depth > 0) list_depth--;
    }
    if (be_eq(tag, "td") || be_eq(tag, "th")) emit_word("|", &st);
    if (block) flush_line();
}

/* ---------- Punkt wejscia silnika ---------- */
static void out_append(char *out, int cap, int *len, const char *s) {
    for (int i = 0; s[i] && *len < cap - 1; i++) out[(*len)++] = s[i];
    out[*len] = 0;
}
static void out_append_hex6(char *out, int cap, int *len, u32 v) {
    static const char hex[] = "0123456789abcdef";
    char buf[7];
    for (int i = 5; i >= 0; i--) { buf[i] = hex[v & 0xf]; v >>= 4; }
    buf[6] = 0;
    out_append(out, cap, len, buf);
}
static void out_append_int(char *out, int cap, int *len, int v) {
    char buf[16];
    be_itoa(v, buf, sizeof(buf));
    out_append(out, cap, len, buf);
}

int browser_engine_render(const char *html, int html_len,
                          const struct browser_engine_options *options,
                          char *out, int out_cap,
                          struct browser_engine_stats *stats) {
    if (!html || !out || out_cap < 64) return -1;
    /* reset stanu */
    node_count = 0;
    css_len = 0;
    css_buf[0] = 0;
    script_count = 0;
    external_scripts = 0;
    console_count = 0;
    js_errors = 0;
    js_error_text[0] = 0;
    doc_title[0] = 0;
    out_count = 0;
    link_count = 0;
    button_count = 0;
    cur_len = 0;
    cur_started = 0;
    list_depth = 0;
    js_frame_depth = 0;
    js_call_depth = 0;
    js_steps = 0;
    js_return_flag = js_break_flag = js_continue_flag = 0;
    js_anon_counter = 0;
    for (int i = 0; i < MAX_VARS; i++) js_globals[i].used = 0;
    for (int i = 0; i < MAX_FUNCS; i++) js_funcs[i].used = 0;
    for (int i = 0; i < MAX_FRAMES; i++)
        for (int j = 0; j < FRAME_VARS; j++) js_frames[i][j].used = 0;

    int root = node_new("#root", -1);
    parse_html(html, html_len, root, 1);
    css_parse_stylesheet();

    /* skrypty inline po parsowaniu DOM (jak defer na koncu body) */
    for (int i = 0; i < script_count; i++)
        js_run_source(scripts[i], be_len(scripts[i]));

    if (options && options->click_button >= 0) {
        /* znajdz przycisk w kolejnosci dokumentu i kliknij */
        int seen = -1, target = -1;
        for (int i = 0; i < node_count; i++) {
            int is_button = be_eq(nodes[i].tag, "button") ||
                (be_eq(nodes[i].tag, "input") &&
                 (be_eq(nodes[i].type, "submit") ||
                  be_eq(nodes[i].type, "button")));
            if (is_button && ++seen == options->click_button) {
                target = i;
                break;
            }
        }
        if (target >= 0 && nodes[target].onclick[0])
            js_run_source(nodes[target].onclick,
                          be_len(nodes[target].onclick));
    }
    if (options && options->extra_js && options->extra_js[0])
        js_run_source(options->extra_js, be_len(options->extra_js));

    struct computed_style base;
    base.fg = 0x111111;
    base.bg = 0xFFFFFF;
    base.bold = base.italic = base.underline = 0;
    base.align = 0;
    base.display_none = 0;
    base.size = 1;
    int body = find_tag("body");
    render_node(body >= 0 ? body : root, &base);
    flush_line();

    int len = 0;
    out[0] = 0;
    out_append(out, out_cap, &len, "@title ");
    out_append(out, out_cap, &len, doc_title[0] ? doc_title : "(bez tytulu)");
    out_append(out, out_cap, &len, "\n");
    out_append(out, out_cap, &len, "@meta nodes=");
    out_append_int(out, out_cap, &len, node_count);
    out_append(out, out_cap, &len, " rules=");
    out_append_int(out, out_cap, &len, rule_count);
    out_append(out, out_cap, &len, " scripts=");
    out_append_int(out, out_cap, &len, script_count);
    out_append(out, out_cap, &len, " external=");
    out_append_int(out, out_cap, &len, external_scripts);
    out_append(out, out_cap, &len, " links=");
    out_append_int(out, out_cap, &len, link_count);
    out_append(out, out_cap, &len, " buttons=");
    out_append_int(out, out_cap, &len, button_count);
    out_append(out, out_cap, &len, " errors=");
    out_append_int(out, out_cap, &len, js_errors);
    out_append(out, out_cap, &len, "\n");
    for (int i = 0; i < console_count; i++) {
        out_append(out, out_cap, &len, "@console ");
        out_append(out, out_cap, &len, console_lines[i]);
        out_append(out, out_cap, &len, "\n");
    }
    if (js_errors && js_error_text[0]) {
        out_append(out, out_cap, &len, "@console BLAD JS: ");
        out_append(out, out_cap, &len, js_error_text);
        out_append(out, out_cap, &len, "\n");
    }
    for (int i = 0; i < link_count; i++) {
        int idx = link_nodes[i];
        char label[160] = "";
        node_text_recursive(idx, label, sizeof(label));
        collapse_space(label);
        out_append(out, out_cap, &len, "@link ");
        out_append_int(out, out_cap, &len, i);
        out_append(out, out_cap, &len, " ");
        out_append(out, out_cap, &len, nodes[idx].href);
        out_append(out, out_cap, &len, " ");
        out_append(out, out_cap, &len, label[0] ? label : nodes[idx].href);
        out_append(out, out_cap, &len, "\n");
    }
    for (int i = 0; i < button_count; i++) {
        int idx = button_nodes[i];
        char label[160] = "";
        node_text_recursive(idx, label, sizeof(label));
        collapse_space(label);
        if (!label[0]) be_copy(label, nodes[idx].text, sizeof(label));
        out_append(out, out_cap, &len, "@button ");
        out_append_int(out, out_cap, &len, i);
        out_append(out, out_cap, &len, " ");
        out_append(out, out_cap, &len, label[0] ? label : "Przycisk");
        out_append(out, out_cap, &len, "\n");
    }
    for (int i = 0; i < out_count; i++) {
        struct out_line *l = &out_lines[i];
        out_append(out, out_cap, &len, "L ");
        out_append_hex6(out, out_cap, &len, l->fg);
        out_append(out, out_cap, &len, " ");
        out_append_hex6(out, out_cap, &len, l->bg);
        out_append(out, out_cap, &len, " ");
        char flags[8];
        flags[0] = l->bold ? 'b' : '-';
        flags[1] = l->italic ? 'i' : '-';
        flags[2] = l->underline ? 'u' : '-';
        flags[3] = 0;
        out_append(out, out_cap, &len, flags);
        out_append(out, out_cap, &len, " ");
        out_append_int(out, out_cap, &len, l->align);
        out_append(out, out_cap, &len, " ");
        out_append_int(out, out_cap, &len, l->size);
        out_append(out, out_cap, &len, " ");
        out_append(out, out_cap, &len, l->text);
        out_append(out, out_cap, &len, "\n");
    }
    if (stats) {
        stats->nodes = node_count;
        stats->rules = rule_count;
        stats->scripts = script_count;
        stats->external_scripts = external_scripts;
        stats->links = link_count;
        stats->buttons = button_count;
        stats->console_lines = console_count;
        stats->errors = js_errors;
        stats->rendered_lines = out_count;
    }
    return len;
}
