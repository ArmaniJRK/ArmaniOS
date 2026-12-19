/* Jezyk systemu PL/EN i uklady klawiatury (ROBIN 4.8) - locale.h. */
#include "locale.h"

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

struct language { const char *code, *name, *locale; };
static const struct language languages[] = {
    { "pl", "Polski",  "pl_PL.UTF-8" },
    { "en", "English", "en_US.UTF-8" },
};
#define NLANG (int)(sizeof(languages) / sizeof(languages[0]))
static int cur_lang;                /* domyslnie polski */

int locale_language_count(void) { return NLANG; }
const char *locale_language_code_at(int i) {
    return (i >= 0 && i < NLANG) ? languages[i].code : "?";
}
const char *locale_language_name_at(int i) {
    return (i >= 0 && i < NLANG) ? languages[i].name : "?";
}
const char *locale_language_code(void) { return languages[cur_lang].code; }
const char *locale_language_name(void) { return languages[cur_lang].name; }
const char *locale_language_locale(void) {
    return languages[cur_lang].locale;
}
int locale_language_set(const char *code) {
    if (streq(code, "pl") || streq(code, "polski") ||
        streq(code, "pl_PL") || streq(code, "pl-PL")) {
        cur_lang = 0; return 1;
    }
    if (streq(code, "en") || streq(code, "english") ||
        streq(code, "angielski") || streq(code, "en_US") ||
        streq(code, "en-US") || streq(code, "en_GB") ||
        streq(code, "en-GB")) {
        cur_lang = 1; return 1;
    }
    return 0;
}

/* Te same rodzaje ukladu dla jezyka polskiego i angielskiego:
   wybor jezyka nie ogranicza listy ukladow i odwrotnie. */
struct keyboard { const char *code, *name, *short_name; };
static const struct keyboard keyboards[] = {
    { "pl",        "Polski (programisty, QWERTY)",   "PL" },
    { "pl-qwertz", "Polski (maszynistki, QWERTZ)",   "PL-QWERTZ" },
    { "en-us",     "English (US, QWERTY)",           "EN-US" },
    { "en-gb",     "English (UK, QWERTY)",           "EN-GB" },
};
#define NKBD (int)(sizeof(keyboards) / sizeof(keyboards[0]))
static int cur_kbd;                 /* domyslnie pl */

int locale_keyboard_count(void) { return NKBD; }
const char *locale_keyboard_code_at(int i) {
    return (i >= 0 && i < NKBD) ? keyboards[i].code : "?";
}
const char *locale_keyboard_name_at(int i) {
    return (i >= 0 && i < NKBD) ? keyboards[i].name : "?";
}
const char *locale_keyboard_code(void) { return keyboards[cur_kbd].code; }
const char *locale_keyboard_name(void) { return keyboards[cur_kbd].name; }
const char *locale_keyboard_short(void) {
    return keyboards[cur_kbd].short_name;
}
int locale_keyboard_set(const char *code) {
    if (streq(code, "pl") || streq(code, "pl-qwerty") ||
        streq(code, "polski") || streq(code, "programisty")) {
        cur_kbd = 0; return 1;
    }
    if (streq(code, "pl-qwertz") || streq(code, "qwertz") ||
        streq(code, "maszynistki")) {
        cur_kbd = 1; return 1;
    }
    if (streq(code, "en-us") || streq(code, "us") ||
        streq(code, "en") || streq(code, "english-us")) {
        cur_kbd = 2; return 1;
    }
    if (streq(code, "en-gb") || streq(code, "gb") ||
        streq(code, "uk") || streq(code, "english-uk")) {
        cur_kbd = 3; return 1;
    }
    return 0;
}
