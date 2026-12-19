#ifndef PYTHON_H
#define PYTHON_H
/* Natywny Python ArmaniOS: interpreter podzbioru Pythona w kernelu
   (kernel jest w C; Python to natywny jezyk skryptowy systemu).
   Biblioteki: math, random, time, os, sys, json, string, armanios. */
void kputs(const char *s);
int python_handle(const char *line); /* python, python -c, python plik.py */
#endif
