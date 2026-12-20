#ifndef LANGUAGES_H
#define LANGUAGES_H
/* Jezyki programowania userspace (ROBIN 6.8): Rust, Kotlin,
   Ruby, JavaScript, Java, Node.js i HTML. Podzbiory jezykow
   wykonywane przez silnik JS Brave w ring 3 (x86_64) albo
   fallback kernela ARM/ARM64; HTML renderuje Brave. */
void kputs(const char *s);
int languages_handle(const char *line);
const char *languages_syntax_for_file(const char *path);
int languages_selftest(void);
#endif
