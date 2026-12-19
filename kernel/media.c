/* Multimedia: GIMP + VLC + GOM Audio + rejestr kodekow (4.4).
   Zakres uczciwie w media.h: prawdziwe plotno/narzedzia/eksport
   GIMP, rozpoznawanie kontenerow i kodekow, listy odtwarzania
   z osia czasu VLC/GOM; bez dekoderow wideo/audio kompresji. */
#include "media.h"
#include "fs.h"
#include "drivers.h"
#include "security.h"
#include "desktop.h"

typedef unsigned char u8;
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
    int i = 0; while (s[i] && i < max - 1) { d[i] = s[i]; i++; } d[i] = 0;
}
static void scat(char *d, const char *s, int max) {
    int n = slen(d); scpy(d + n, s, max - n);
}
static void num_str(char *dst, int v) {
    char tmp[16]; int n = 0, i = 0;
    if (v < 0) { dst[i++] = '-'; v = -v; }
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    while (n) dst[i++] = tmp[--n];
    dst[i] = 0;
}
static void put_num(int v) { char b[16]; num_str(b, v); kputs(b); }
static int atoi_(const char *s) {
    int v = 0, neg = 0;
    if (*s == '-') { neg = 1; s++; }
    if (*s == '+') s++;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return neg ? -v : v;
}
static int has_ext(const char *name, const char *ext) {
    int n = slen(name), e = slen(ext);
    if (n < e) return 0;
    for (int i = 0; i < e; i++) {
        char a = name[n - e + i], b = ext[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (a != b) return 0;
    }
    return 1;
}
static const char *base_name(const char *path) {
    const char *b = path;
    for (int i = 0; path[i]; i++) if (path[i] == '/') b = path + i + 1;
    return b;
}
/* Podzial argumentow na tokeny (sciezki bez spacji). */
static int tokenize(const char *args, char buf[160], char *tok[8]) {
    scpy(buf, args ? args : "", 160);
    int n = 0; char *p = buf;
    while (*p && n < 8) {
        while (*p == ' ') p++;
        if (!*p) break;
        tok[n++] = p;
        while (*p && *p != ' ') p++;
        if (*p) *p++ = 0;
    }
    return n;
}
static void fmt_time(char *dst, int sec) {
    if (sec < 0) sec = 0;
    char b[16];
    dst[0] = 0;
    num_str(b, sec / 60); scat(dst, b, 24); scat(dst, ":", 24);
    int s = sec % 60;
    if (s < 10) scat(dst, "0", 24);
    num_str(b, s); scat(dst, b, 24);
}

/* ================= rejestr kodekow =================
   Status kazdego kodeka mowi wprost, co kernel umie:
   - "pelny": zapis/odczyt prawdziwy (PPM/BMP/PCM),
   - "naglowek": rozpoznawanie formatu i metadanych,
   - "rejestr": znany kodek, dekodera brak. */
struct codec {
    const char *name;    /* nazwa kanoniczna */
    const char *kind;    /* wideo|audio|obraz */
    const char *ext;     /* typowe rozszerzenia */
    const char *status;  /* pelny|naglowek|rejestr */
    const char *desc;
};
static const struct codec codecs[] = {
    { "h264", "wideo", ".mp4 .mkv .avi .h264", "naglowek",
      "H.264/AVC: parser Annex B NAL + SPS (profil/poziom/"
      "rozdzielczosc, codecs probe); dekodera pikseli BRAK" },
    { "h265", "wideo", ".mp4 .mkv", "rejestr",
      "H.265/HEVC: dekodera brak" },
    { "vp9", "wideo", ".webm .mkv", "rejestr",
      "VP9 (WebM): dekodera brak, kontener WebM rozpoznawany" },
    { "av1", "wideo", ".mp4 .mkv .webm", "rejestr",
      "AV1: dekodera brak" },
    { "mpeg4", "wideo", ".avi .mp4", "rejestr",
      "MPEG-4 Part 2 / DivX / Xvid: dekodera brak" },
    { "theora", "wideo", ".ogv .ogg", "rejestr",
      "Theora (Ogg): dekodera brak" },
    { "aac", "audio", ".m4a .mp4 .aac", "rejestr",
      "AAC: dekodera brak" },
    { "mp3", "audio", ".mp3", "naglowek",
      "MP3: parser ID3v2 + ramek MPEG (bitrate/czestotliwosc/"
      "kanaly/czas, codecs probe); dekodera probek BRAK" },
    { "flac", "audio", ".flac", "naglowek",
      "FLAC: naglowek fLaC rozpoznawany, dekodera brak" },
    { "vorbis", "audio", ".ogg .oga", "rejestr",
      "Vorbis (Ogg): dekodera brak" },
    { "opus", "audio", ".opus .ogg .webm", "rejestr",
      "Opus: dekodera brak" },
    { "ac3", "audio", ".ac3 .mkv", "rejestr",
      "Dolby Digital AC-3: dekodera brak" },
    { "pcm", "audio", ".wav", "naglowek",
      "PCM/WAV: naglowek RIFF czytany (kanaly, probkowanie); "
      "ton testowy gra AC97 (aplay test)" },
    { "png", "obraz", ".png", "naglowek",
      "PNG: naglowek i wymiary (libpng), bez dekodowania pikseli" },
    { "jpeg", "obraz", ".jpg .jpeg", "naglowek",
      "JPEG: naglowek i wymiary (libjpeg), bez dekodowania" },
    { "bmp", "obraz", ".bmp", "pelny",
      "BMP 24-bit: zapis z GIMP prawdziwy" },
    { "ppm", "obraz", ".ppm .pgm", "pelny",
      "PPM/PGM (P6/P3): zapis i odczyt w GIMP prawdziwy" },
    { "gif", "obraz", ".gif", "naglowek",
      "GIF: naglowek GIF8 rozpoznawany" },
    { "xcf", "obraz", ".xcf", "rejestr",
      "XCF (projekt GIMP): formatu brak, eksportuj PPM/BMP" },
};
#define NCODECS (int)(sizeof(codecs) / sizeof(codecs[0]))

static const struct codec *codec_find(const char *name) {
    for (int i = 0; i < NCODECS; i++)
        if (streq(name, codecs[i].name)) return &codecs[i];
    if (streq(name, "avc")) return &codecs[0];
    if (streq(name, "hevc")) return &codecs[1];
    if (streq(name, "jpg")) return &codecs[14];
    if (streq(name, "wav")) return &codecs[12];
    return 0;
}
static void codec_print(const struct codec *c) {
    kputs("  "); kputs(c->name); kputs(" ["); kputs(c->kind);
    kputs("] "); kputs(c->ext); kputs(" - status: ");
    kputs(c->status); kputs("\n    "); kputs(c->desc); kputs("\n");
}

/* Rozpoznawanie kontenera/kodeka po naglowku pliku; zwraca
   nazwe kontenera, codec_out dostaje zgadywany kodek. */
static const char *detect_format(const u8 *d, int len,
                                 const char *name,
                                 char *codec_out, int cmax) {
    scpy(codec_out, "nieznany", cmax);
    if (len >= 12 && d[0] == 'R' && d[1] == 'I' && d[2] == 'F' &&
        d[3] == 'F' && d[8] == 'W' && d[9] == 'A') {
        scpy(codec_out, "pcm", cmax); return "WAV (RIFF)";
    }
    if (len >= 12 && d[4] == 'f' && d[5] == 't' && d[6] == 'y' &&
        d[7] == 'p') {
        scpy(codec_out, has_ext(name, ".m4a") ? "aac" : "h264", cmax);
        return "MP4/MOV (ftyp)";
    }
    if (len >= 4 && d[0] == 0x1A && d[1] == 0x45 && d[2] == 0xDF &&
        d[3] == 0xA3) {
        scpy(codec_out, has_ext(name, ".webm") ? "vp9" : "h264", cmax);
        return has_ext(name, ".webm") ? "WebM (EBML)" : "MKV (EBML)";
    }
    if (len >= 4 && d[0] == 'f' && d[1] == 'L' && d[2] == 'a' &&
        d[3] == 'C') {
        scpy(codec_out, "flac", cmax); return "FLAC";
    }
    if (len >= 4 && d[0] == 'O' && d[1] == 'g' && d[2] == 'g' &&
        d[3] == 'S') {
        scpy(codec_out, "vorbis/opus", cmax); return "Ogg";
    }
    if (len >= 3 && d[0] == 'I' && d[1] == 'D' && d[2] == '3') {
        scpy(codec_out, "mp3", cmax); return "MP3 (ID3)";
    }
    if (len >= 2 && d[0] == 0xFF && (d[1] & 0xE0) == 0xE0) {
        scpy(codec_out, "mp3/aac", cmax); return "MP3/AAC (frame sync)";
    }
    if (len >= 8 && d[0] == 0x89 && d[1] == 'P' && d[2] == 'N' &&
        d[3] == 'G') {
        scpy(codec_out, "png", cmax); return "PNG";
    }
    if (len >= 3 && d[0] == 0xFF && d[1] == 0xD8 && d[2] == 0xFF) {
        scpy(codec_out, "jpeg", cmax); return "JPEG";
    }
    if (len >= 2 && d[0] == 'B' && d[1] == 'M') {
        scpy(codec_out, "bmp", cmax); return "BMP";
    }
    if (len >= 2 && d[0] == 'P' && d[1] >= '1' && d[1] <= '6') {
        scpy(codec_out, "ppm", cmax); return "PPM/PGM";
    }
    if (len >= 4 && d[0] == 'G' && d[1] == 'I' && d[2] == 'F') {
        scpy(codec_out, "gif", cmax); return "GIF";
    }
    if (len >= 12 && d[0] == 'R' && d[1] == 'I' && d[8] == 'A' &&
        d[9] == 'V') {
        scpy(codec_out, "mpeg4", cmax); return "AVI (RIFF)";
    }
    /* po rozszerzeniu, gdy naglowka brak/nieznany */
    if (has_ext(name, ".mp4") || has_ext(name, ".mkv") ||
        has_ext(name, ".mov")) { scpy(codec_out, "h264", cmax); return "wideo (rozszerzenie)"; }
    if (has_ext(name, ".webm")) { scpy(codec_out, "vp9", cmax); return "WebM (rozszerzenie)"; }
    if (has_ext(name, ".avi")) { scpy(codec_out, "mpeg4", cmax); return "AVI (rozszerzenie)"; }
    if (has_ext(name, ".mp3")) { scpy(codec_out, "mp3", cmax); return "MP3 (rozszerzenie)"; }
    if (has_ext(name, ".flac")) { scpy(codec_out, "flac", cmax); return "FLAC (rozszerzenie)"; }
    if (has_ext(name, ".ogg") || has_ext(name, ".opus")) { scpy(codec_out, "vorbis/opus", cmax); return "Ogg (rozszerzenie)"; }
    if (has_ext(name, ".m4a") || has_ext(name, ".aac")) { scpy(codec_out, "aac", cmax); return "AAC (rozszerzenie)"; }
    if (has_ext(name, ".wav")) { scpy(codec_out, "pcm", cmax); return "WAV (rozszerzenie)"; }
    if (has_ext(name, ".png")) { scpy(codec_out, "png", cmax); return "PNG (rozszerzenie)"; }
    if (has_ext(name, ".jpg") || has_ext(name, ".jpeg")) { scpy(codec_out, "jpeg", cmax); return "JPEG (rozszerzenie)"; }
    return "nieznany";
}


/* ---------- parser MP3 (ramki MPEG audio) ----------
   Prawdziwe parsowanie naglowkow ramek i ID3v2: wersja, warstwa,
   bitrate, czestotliwosc, kanaly, dlugosc ramki, liczba ramek,
   szacowany czas. Dekodowanie probek (Huffman/IMDCT/polyphase)
   NIE jest zaimplementowane - raport uczciwie. */
struct mp3_info {
    int frames, bitrate_kbps, sample_rate, channels, version, layer;
    int duration_ms, xing, id3_bytes;
};
static const int mp3_bitrates_v1_l3[16] =
    {0,32,40,48,56,64,80,96,112,128,160,192,224,256,320,0};
static const int mp3_bitrates_v2_l3[16] =
    {0,8,16,24,32,40,48,56,64,80,96,112,128,144,160,0};
static int mp3_parse(const u8 *d, int len, struct mp3_info *out) {
    for (int i = 0; i < (int)sizeof(*out); i++) ((u8 *)out)[i] = 0;
    int p = 0;
    if (len >= 10 && d[0] == 'I' && d[1] == 'D' && d[2] == '3') {
        int sz = ((d[6] & 0x7F) << 21) | ((d[7] & 0x7F) << 14) |
                 ((d[8] & 0x7F) << 7) | (d[9] & 0x7F);
        out->id3_bytes = 10 + sz;
        p = out->id3_bytes;
    }
    /* znajdz pierwszy sync */
    while (p + 4 <= len && !(d[p] == 0xFF && (d[p + 1] & 0xE0) == 0xE0))
        p++;
    long long total_samples = 0;
    while (p + 4 <= len) {
        if (!(d[p] == 0xFF && (d[p + 1] & 0xE0) == 0xE0)) break;
        int ver_bits = (d[p + 1] >> 3) & 3;   /* 3=V1 2=V2 0=V2.5 */
        int layer_bits = (d[p + 1] >> 1) & 3; /* 1=Layer III */
        int br_idx = (d[p + 2] >> 4) & 0xF;
        int sr_idx = (d[p + 2] >> 2) & 3;
        int padding = (d[p + 2] >> 1) & 1;
        int ch_mode = (d[p + 3] >> 6) & 3;
        if (ver_bits == 1 || layer_bits == 0 || br_idx == 0 ||
            br_idx == 15 || sr_idx == 3)
            break;
        int version = ver_bits == 3 ? 1 : ver_bits == 2 ? 2 : 25;
        int layer = 4 - layer_bits;
        static const int sr_v1[3] = {44100, 48000, 32000};
        int sr = sr_v1[sr_idx];
        if (version == 2) sr /= 2;
        if (version == 25) sr /= 4;
        int br;
        if (layer == 3)
            br = version == 1 ? mp3_bitrates_v1_l3[br_idx]
                              : mp3_bitrates_v2_l3[br_idx];
        else
            br = mp3_bitrates_v1_l3[br_idx];  /* przyblizenie L1/L2 */
        if (!br) break;
        int frame_len;
        if (layer == 1)
            frame_len = (12 * br * 1000 / sr + padding) * 4;
        else if (layer == 3 && version != 1)
            frame_len = 72 * br * 1000 / sr + padding;
        else
            frame_len = 144 * br * 1000 / sr + padding;
        if (frame_len < 4) break;
        if (out->frames == 0) {
            out->bitrate_kbps = br; out->sample_rate = sr;
            out->channels = ch_mode == 3 ? 1 : 2;
            out->version = version; out->layer = layer;
            /* Xing/Info w pierwszej ramce */
            for (int i = p; i + 4 <= len && i < p + frame_len; i++)
                if ((d[i] == 'X' && d[i+1] == 'i' && d[i+2] == 'n' &&
                     d[i+3] == 'g') ||
                    (d[i] == 'I' && d[i+1] == 'n' && d[i+2] == 'f' &&
                     d[i+3] == 'o'))
                    out->xing = 1;
        }
        out->frames++;
        total_samples += layer == 1 ? 384 :
                         (layer == 3 && version != 1) ? 576 : 1152;
        if (p + frame_len > len) break;   /* ostatnia, ucieta */
        p += frame_len;
    }
    if (out->sample_rate)
        out->duration_ms =
            (int)(total_samples * 1000 / out->sample_rate);
    return out->frames > 0;
}

/* ---------- parser H.264 (Annex B + SPS) ----------
   Prawdziwe parsowanie jednostek NAL i SPS (Exp-Golomb):
   profil, poziom, rozdzielczosc, ref frames. Dekodowanie
   pikseli (CABAC/CAVLC, predykcja, IDCT) NIE jest
   zaimplementowane - raport uczciwie. */
struct h264_info {
    int nals, sps, pps, idr, slices, profile, level;
    int width, height, ref_frames;
};
struct bitreader { const u8 *d; int len, pos; };
static int br_bit(struct bitreader *b) {
    if (b->pos >= b->len * 8) return 0;
    int v = (b->d[b->pos / 8] >> (7 - b->pos % 8)) & 1;
    b->pos++;
    return v;
}
static int br_bits(struct bitreader *b, int n) {
    int v = 0;
    while (n--) v = (v << 1) | br_bit(b);
    return v;
}
static int br_ue(struct bitreader *b) {
    int zeros = 0;
    while (zeros < 31 && !br_bit(b)) zeros++;
    return (1 << zeros) - 1 + br_bits(b, zeros);
}
static int h264_parse_sps(const u8 *d, int len, struct h264_info *out) {
    /* d = RBSP po naglowku NAL, z emulation prevention */
    static u8 rbsp[256];
    int n = 0;
    for (int i = 0; i < len && n < 256; i++) {
        if (i >= 2 && d[i] == 3 && d[i - 1] == 0 && d[i - 2] == 0)
            continue;
        rbsp[n++] = d[i];
    }
    if (n < 4) return 0;
    struct bitreader b = { rbsp, n, 0 };
    out->profile = br_bits(&b, 8);
    br_bits(&b, 8);                       /* constraint flags */
    out->level = br_bits(&b, 8);
    br_ue(&b);                            /* sps id */
    if (out->profile == 100 || out->profile == 110 ||
        out->profile == 122 || out->profile == 244 ||
        out->profile == 44 || out->profile == 83 ||
        out->profile == 86 || out->profile == 118 ||
        out->profile == 128 || out->profile == 138 ||
        out->profile == 139 || out->profile == 134) {
        int chroma = br_ue(&b);
        if (chroma == 3) br_bit(&b);
        br_ue(&b); br_ue(&b);             /* bit depth luma/chroma */
        br_bit(&b);                       /* qpprime */
        if (br_bit(&b)) {                 /* seq scaling matrix */
            int cnt = chroma != 3 ? 8 : 12;
            for (int i = 0; i < cnt; i++)
                if (br_bit(&b)) {
                    int size = i < 6 ? 16 : 64;
                    int last = 8, next = 8;
                    for (int j = 0; j < size; j++) {
                        if (next) {
                            int delta = br_ue(&b);
                            delta = (delta & 1) ? (delta + 1) / 2
                                                : -(delta / 2);
                            next = (last + delta + 256) % 256;
                        }
                        last = next ? next : last;
                    }
                }
        }
    }
    br_ue(&b);                            /* log2_max_frame_num-4 */
    int poc = br_ue(&b);
    if (poc == 0) br_ue(&b);
    else if (poc == 1) {
        br_bit(&b); br_ue(&b); br_ue(&b);
        int cycles = br_ue(&b);
        for (int i = 0; i < cycles; i++) br_ue(&b);
    }
    out->ref_frames = br_ue(&b);
    br_bit(&b);                           /* gaps */
    int w_mbs = br_ue(&b) + 1;
    int h_map = br_ue(&b) + 1;
    int frame_only = br_bit(&b);
    if (!frame_only) br_bit(&b);          /* mb_adaptive */
    br_bit(&b);                           /* direct_8x8 */
    int crop_l = 0, crop_r = 0, crop_t = 0, crop_b = 0;
    if (br_bit(&b)) {
        crop_l = br_ue(&b); crop_r = br_ue(&b);
        crop_t = br_ue(&b); crop_b = br_ue(&b);
    }
    out->width = w_mbs * 16 - (crop_l + crop_r) * 2;
    out->height = (2 - frame_only) * h_map * 16 -
                  (crop_t + crop_b) * 2 * (2 - frame_only);
    return out->width > 0 && out->height > 0;
}
static int h264_parse(const u8 *d, int len, struct h264_info *out) {
    for (int i = 0; i < (int)sizeof(*out); i++) ((u8 *)out)[i] = 0;
    int p = 0;
    while (p + 4 <= len) {
        /* start code 00 00 01 albo 00 00 00 01 */
        int sc = 0;
        if (d[p] == 0 && d[p + 1] == 0 && d[p + 2] == 1) sc = 3;
        else if (p + 5 <= len && d[p] == 0 && d[p + 1] == 0 &&
                 d[p + 2] == 0 && d[p + 3] == 1) sc = 4;
        if (!sc) { p++; continue; }
        int nal_start = p + sc;
        if (nal_start >= len) break;
        int nal_type = d[nal_start] & 0x1F;
        int next = len;
        for (int q = nal_start + 1; q + 3 <= len; q++)
            if (d[q] == 0 && d[q + 1] == 0 &&
                (d[q + 2] == 1 ||
                 (q + 4 <= len && d[q + 2] == 0 && d[q + 3] == 1))) {
                next = q; break;
            }
        out->nals++;
        if (nal_type == 7) {
            out->sps++;
            h264_parse_sps(d + nal_start + 1,
                           next - nal_start - 1, out);
        } else if (nal_type == 8) out->pps++;
        else if (nal_type == 5) { out->idr++; out->slices++; }
        else if (nal_type == 1) out->slices++;
        p = next;
    }
    return out->nals > 0;
}
static void codecs_probe(const u8 *d, int len, const char *name) {
    struct mp3_info mi;
    struct h264_info hi;
    int is_mp3 = mp3_parse(d, len, &mi);
    int is_h264 = h264_parse(d, len, &hi);
    if (is_h264 && hi.sps) {
        kputs("codecs probe "); kputs(name);
        kputs(": H.264 Annex B, NAL="); put_num(hi.nals);
        kputs(" SPS="); put_num(hi.sps);
        kputs(" PPS="); put_num(hi.pps);
        kputs(" IDR="); put_num(hi.idr);
        kputs(" slice="); put_num(hi.slices);
        kputs("\n  profil "); put_num(hi.profile);
        kputs(" poziom "); put_num(hi.level / 10);
        kputs("."); put_num(hi.level % 10);
        kputs(", rozdzielczosc "); put_num(hi.width);
        kputs("x"); put_num(hi.height);
        kputs(", ref frames "); put_num(hi.ref_frames);
        kputs("\n  DEKODER PIKSELI: BRAK (parser NAL/SPS tylko; "
              "odtwarzanie = os czasu i raport)\n");
        return;
    }
    if (is_mp3) {
        kputs("codecs probe "); kputs(name);
        kputs(": MP3 MPEG-"); put_num(mi.version == 25 ? 2 : mi.version);
        if (mi.version == 25) kputs(".5");
        kputs(" Layer "); put_num(mi.layer);
        kputs(", "); put_num(mi.bitrate_kbps); kputs(" kbps, ");
        put_num(mi.sample_rate); kputs(" Hz, ");
        kputs(mi.channels == 1 ? "mono" : "stereo");
        kputs(", ramek "); put_num(mi.frames);
        kputs(", czas ~"); put_num(mi.duration_ms / 1000);
        kputs("."); put_num((mi.duration_ms % 1000) / 100);
        kputs(" s");
        if (mi.id3_bytes) {
            kputs(", ID3v2 "); put_num(mi.id3_bytes); kputs(" B");
        }
        if (mi.xing) kputs(", Xing/Info");
        kputs("\n  DEKODER PROBEK: BRAK (parser ramek tylko; "
              "odtwarzanie = os czasu i raport)\n");
        return;
    }
    char codec[24];
    const char *cont = detect_format(d, len, name, codec, 24);
    kputs("codecs probe "); kputs(name); kputs(": kontener ");
    kputs(cont); kputs(", kodek "); kputs(codec);
    kputs(" (parser MP3/H.264 nie znalazl ramek/NAL)\n");
}

static int cmd_codecs(const char *args) {
    char buf[160]; char *tok[8];
    int n = tokenize(args, buf, tok);
    if (n == 0 || streq(tok[0], "list")) {
        const char *kind = n > 1 ? tok[1] : 0;
        kputs("Rejestr kodekow ArmaniOS (status: pelny/naglowek/"
              "rejestr=dekodera brak):\n");
        for (int i = 0; i < NCODECS; i++) {
            if (kind && !streq(kind, codecs[i].kind)) continue;
            codec_print(&codecs[i]);
        }
        return 1;
    }
    if (streq(tok[0], "show") && n > 1) {
        const struct codec *c = codec_find(tok[1]);
        if (!c) { kputs("codecs: brak kodeka (codecs list)\n"); return 1; }
        codec_print(c);
        return 1;
    }
    if (streq(tok[0], "detect") && n > 1) {
        static u8 head[256];
        int len = fs_jrk_read_bin(tok[1], head, 256);
        if (len < 0) {
            kputs("codecs detect: brak pliku na JRK (sciezka "
                  "/mnt/jrk/...)\n");
            return 1;
        }
        char codec[24];
        const char *cont = detect_format(head, len, tok[1],
                                         codec, 24);
        kputs("codecs detect "); kputs(tok[1]); kputs(": kontener ");
        kputs(cont); kputs(", kodek "); kputs(codec); kputs("\n");
        return 1;
    }
    if (streq(tok[0], "probe") && n > 1) {
        static u8 data[65536];
        int len = fs_jrk_read_bin(tok[1], data, 65536);
        if (len < 0) {
            kputs("codecs probe: brak pliku na JRK (/mnt/jrk/...)\n");
            return 1;
        }
        codecs_probe(data, len, tok[1]);
        return 1;
    }
    if (streq(tok[0], "test")) {
        static const struct { u8 magic[12]; const char *name;
                              const char *want; } tests[] = {
            { {0,0,0,24,'f','t','y','p','i','s','o','m'}, "a.mp4", "h264" },
            { {0x1A,0x45,0xDF,0xA3,0,0,0,0,0,0,0,0}, "a.mkv", "h264" },
            { {'f','L','a','C',0,0,0,0,0,0,0,0}, "a.flac", "flac" },
            { {'I','D','3',3,0,0,0,0,0,0,0,0}, "a.mp3", "mp3" },
            { {'R','I','F','F',0,0,0,0,'W','A','V','E'}, "a.wav", "pcm" },
            { {'O','g','g','S',0,0,0,0,0,0,0,0}, "a.ogg", "vorbis/opus" },
            { {0x89,'P','N','G',13,10,26,10,0,0,0,0}, "a.png", "png" },
        };
        int ok = 0, total = (int)(sizeof(tests) / sizeof(tests[0]));
        for (int i = 0; i < total; i++) {
            char codec[24];
            detect_format(tests[i].magic, 12, tests[i].name, codec, 24);
            if (streq(codec, tests[i].want)) ok++;
            else {
                kputs("codecs test FAIL "); kputs(tests[i].name);
                kputs(" -> "); kputs(codec); kputs("\n");
            }
        }
        kputs("codecs test: rozpoznawanie naglowkow ");
        put_num(ok); kputs("/"); put_num(total);
        kputs(ok == total ? " OK\n" : " BLAD\n");
        /* parser MP3: 3 ramki MPEG1 L3 128kbps/44100 (417 B) */
        {
            static u8 mp3[417 * 3];
            for (int f = 0; f < 3; f++) {
                mp3[f * 417] = 0xFF; mp3[f * 417 + 1] = 0xFB;
                mp3[f * 417 + 2] = 0x90; mp3[f * 417 + 3] = 0x00;
            }
            struct mp3_info mi;
            int good = mp3_parse(mp3, (int)sizeof(mp3), &mi) &&
                       mi.frames == 3 && mi.bitrate_kbps == 128 &&
                       mi.sample_rate == 44100 && mi.channels == 2;
            kputs("codecs test: parser MP3 (ramki/bitrate/czas) ");
            kputs(good ? "OK\n" : "BLAD\n");
        }
        /* parser H.264: SPS 640x480 profil 66 + PPS + IDR */
        {
            static const u8 stream[] = {
                0,0,0,1, 0x67, 66,0,30,244,5,1,236,128,
                0,0,1, 0x68, 0xCE,0x38,0x80,
                0,0,1, 0x65, 0x88,0x84,0,0,
            };
            struct h264_info hi;
            int good = h264_parse(stream, (int)sizeof(stream), &hi) &&
                       hi.sps == 1 && hi.pps == 1 && hi.idr == 1 &&
                       hi.width == 640 && hi.height == 480 &&
                       hi.profile == 66;
            kputs("codecs test: parser H.264 (NAL/SPS 640x480) ");
            kputs(good ? "OK\n" : "BLAD\n");
        }
        kputs("codecs test: dekodery MP3/H.264 - BRAK "
              "(tylko parsery, uczciwie)\n");
        return 1;
    }
    kputs("codecs: list [wideo|audio|obraz]|show <kodek>|"
          "detect <plik JRK>|probe <plik JRK>|test\n");
    return 1;
}

/* ================= GIMP: edytor grafiki =================
   Plotno do 64x48, dwie warstwy (tlo + gorna z przezroczystoscia
   magenta), narzedzia: pedzel/linia/prostokat/kolo/wypelnienie,
   filtry, cofnij (1 krok), eksport PPM (P6) i BMP 24-bit na JRK,
   odczyt PPM P6/P3 z JRK. Bez XCF i wtyczek - uczciwie. */
#define GIMP_MAX_W 64
#define GIMP_MAX_H 48
static int g_w = 64, g_h = 48;
static u8 g_layer[2][GIMP_MAX_W * GIMP_MAX_H * 3];
static u8 g_undo[GIMP_MAX_W * GIMP_MAX_H * 3];
static int g_undo_layer = -1;
static int g_active_layer;
static u8 g_color[3] = { 0xE5, 0x39, 0x35 };   /* czerwony */
static int g_brush = 1;
static int g_ready;

static void gimp_init(void) {
    if (g_ready) return;
    g_ready = 1;
    for (int i = 0; i < GIMP_MAX_W * GIMP_MAX_H; i++) {
        g_layer[0][i * 3] = 0xF6; g_layer[0][i * 3 + 1] = 0xF7;
        g_layer[0][i * 3 + 2] = 0xEB;
        g_layer[1][i * 3] = 255; g_layer[1][i * 3 + 1] = 0;
        g_layer[1][i * 3 + 2] = 255;   /* przezroczysta */
    }
}
int gimp_canvas_w(void) { gimp_init(); return g_w; }
int gimp_canvas_h(void) { gimp_init(); return g_h; }
unsigned gimp_canvas_pixel(int x, int y) {
    gimp_init();
    if (x < 0 || y < 0 || x >= g_w || y >= g_h) return 0;
    int i = (y * GIMP_MAX_W + x) * 3;
    const u8 *top = &g_layer[1][i];
    const u8 *p = (top[0] == 255 && top[1] == 0 && top[2] == 255)
                      ? &g_layer[0][i] : top;
    return ((unsigned)p[0] << 16) | ((unsigned)p[1] << 8) | p[2];
}
static void gimp_snapshot(void) {
    for (int i = 0; i < GIMP_MAX_W * GIMP_MAX_H * 3; i++)
        g_undo[i] = g_layer[g_active_layer][i];
    g_undo_layer = g_active_layer;
}
static void gimp_set_px(int x, int y) {
    for (int dy = 0; dy < g_brush; dy++)
        for (int dx = 0; dx < g_brush; dx++) {
            int px = x + dx, py = y + dy;
            if (px < 0 || py < 0 || px >= g_w || py >= g_h) continue;
            int i = (py * GIMP_MAX_W + px) * 3;
            g_layer[g_active_layer][i] = g_color[0];
            g_layer[g_active_layer][i + 1] = g_color[1];
            g_layer[g_active_layer][i + 2] = g_color[2];
        }
}
static int parse_color(const char *s, u8 rgb[3]) {
    static const struct { const char *n; u8 r, g, b; } named[] = {
        { "czarny", 0, 0, 0 }, { "bialy", 255, 255, 255 },
        { "czerwony", 0xE5, 0x39, 0x35 }, { "zielony", 0x43, 0xA0, 0x47 },
        { "niebieski", 0x1E, 0x88, 0xE5 }, { "zolty", 0xFD, 0xD8, 0x35 },
        { "pomaranczowy", 0xFB, 0x8C, 0x00 }, { "fioletowy", 0x6D, 0x4A, 0xFF },
        { "rozowy", 0xEC, 0x40, 0x7A }, { "szary", 0x75, 0x75, 0x75 },
        { "brazowy", 0x6D, 0x4C, 0x41 }, { "turkusowy", 0x00, 0x83, 0x8F },
    };
    for (unsigned i = 0; i < sizeof(named) / sizeof(named[0]); i++)
        if (streq(s, named[i].n)) {
            rgb[0] = named[i].r; rgb[1] = named[i].g; rgb[2] = named[i].b;
            return 1;
        }
    if (slen(s) == 6) {   /* rrggbb hex */
        int v[3] = { 0, 0, 0 };
        for (int i = 0; i < 6; i++) {
            char c = s[i]; int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else return 0;
            v[i / 2] = v[i / 2] * 16 + d;
        }
        rgb[0] = (u8)v[0]; rgb[1] = (u8)v[1]; rgb[2] = (u8)v[2];
        return 1;
    }
    return 0;
}
static void gimp_demo(void) {
    gimp_snapshot();
    /* niebo z gradientem, slonce, ziemia, domek - na warstwie tla */
    int saved = g_active_layer; g_active_layer = 0;
    for (int y = 0; y < g_h; y++)
        for (int x = 0; x < g_w; x++) {
            int i = (y * GIMP_MAX_W + x) * 3;
            if (y < g_h * 2 / 3) {
                g_layer[0][i] = (u8)(0x42 + y);
                g_layer[0][i + 1] = (u8)(0x85 + y);
                g_layer[0][i + 2] = 0xF4;
            } else {
                g_layer[0][i] = 0x43; g_layer[0][i + 1] = 0xA0;
                g_layer[0][i + 2] = 0x47;
            }
        }
    g_color[0] = 0xFD; g_color[1] = 0xD8; g_color[2] = 0x35;
    for (int y = -6; y <= 6; y++)
        for (int x = -6; x <= 6; x++)
            if (x * x + y * y <= 36) gimp_set_px(g_w - 12 + x, 10 + y);
    g_color[0] = 0xEF; g_color[1] = 0xEB; g_color[2] = 0xE9;
    for (int y = 0; y < 12; y++)
        for (int x = 0; x < 18; x++) gimp_set_px(10 + x, g_h - 22 + y);
    g_color[0] = 0xC6; g_color[1] = 0x28; g_color[2] = 0x28;
    for (int r = 0; r < 8; r++)
        for (int x = 11 - r; x <= 11 + r; x++)
            gimp_set_px(8 + x, g_h - 30 + r);
    g_color[0] = 0x4E; g_color[1] = 0x34; g_color[2] = 0x2E;
    for (int y = 0; y < 9; y++)
        for (int x = 0; x < 5; x++) gimp_set_px(16 + x, g_h - 13 + y);
    g_active_layer = saved;
}
static int gimp_save(const char *path) {
    static u8 out[64 * 48 * 3 + 256];
    int len = 0;
    if (has_ext(path, ".ppm")) {
        char hdr[32]; hdr[0] = 0;
        scat(hdr, "P6\n", 32);
        char nb[12]; num_str(nb, g_w); scat(hdr, nb, 32);
        scat(hdr, " ", 32); num_str(nb, g_h); scat(hdr, nb, 32);
        scat(hdr, "\n255\n", 32);
        for (int i = 0; hdr[i]; i++) out[len++] = (u8)hdr[i];
        for (int y = 0; y < g_h; y++)
            for (int x = 0; x < g_w; x++) {
                unsigned p = gimp_canvas_pixel(x, y);
                out[len++] = (u8)(p >> 16);
                out[len++] = (u8)(p >> 8);
                out[len++] = (u8)p;
            }
    } else if (has_ext(path, ".bmp")) {
        int row = (g_w * 3 + 3) & ~3;
        int img = row * g_h;
        for (int i = 0; i < 54; i++) out[i] = 0;
        out[0] = 'B'; out[1] = 'M';
        u32 total = (u32)(54 + img);
        out[2] = total; out[3] = total >> 8; out[4] = total >> 16;
        out[10] = 54; out[14] = 40;
        out[18] = (u8)g_w; out[22] = (u8)g_h;
        out[26] = 1; out[28] = 24;
        out[34] = (u8)img; out[35] = (u8)(img >> 8);
        len = 54;
        for (int y = g_h - 1; y >= 0; y--) {
            int start = len;
            for (int x = 0; x < g_w; x++) {
                unsigned p = gimp_canvas_pixel(x, y);
                out[len++] = (u8)p; out[len++] = (u8)(p >> 8);
                out[len++] = (u8)(p >> 16);
            }
            while (len - start < row) out[len++] = 0;
        }
    } else {
        kputs("gimp save: format .ppm albo .bmp (XCF brak - "
              "codecs show xcf)\n");
        return 0;
    }
    if (fs_jrk_write_bin(path, out, len) < 0) {
        kputs("gimp save: zapis na JRK nieudany (mount? sciezka "
              "/mnt/jrk/...)\n");
        return 0;
    }
    kputs("gimp: zapisano "); kputs(path); kputs(" (");
    put_num(len); kputs(" B, "); put_num(g_w); kputs("x");
    put_num(g_h); kputs(")\n");
    security_event("gimp: eksport obrazu na JRK");
    return 1;
}
static int gimp_open_ppm(const char *path) {
    static u8 data[64 * 48 * 3 * 4 + 1024];
    int len = fs_jrk_read_bin(path, data, (int)sizeof(data));
    if (len < 3 || data[0] != 'P' || (data[1] != '6' && data[1] != '3')) {
        kputs("gimp open: tylko PPM P6/P3 z JRK (PNG/JPEG: "
              "naglowek, codecs list obraz)\n");
        return 0;
    }
    int pos = 2, vals[3], vi = 0;
    while (vi < 3 && pos < len) {
        while (pos < len && (data[pos] == ' ' || data[pos] == '\n' ||
               data[pos] == '\r' || data[pos] == '\t')) pos++;
        if (pos < len && data[pos] == '#')
            while (pos < len && data[pos] != '\n') pos++;
        int v = 0, any = 0;
        while (pos < len && data[pos] >= '0' && data[pos] <= '9') {
            v = v * 10 + (data[pos++] - '0'); any = 1;
        }
        if (any) vals[vi++] = v;
    }
    if (vi < 3 || vals[0] < 1 || vals[1] < 1) {
        kputs("gimp open: uszkodzony naglowek PPM\n");
        return 0;
    }
    if (data[1] == '6' && pos < len) pos++;   /* jeden bialy znak */
    gimp_snapshot();
    g_w = vals[0] > GIMP_MAX_W ? GIMP_MAX_W : vals[0];
    g_h = vals[1] > GIMP_MAX_H ? GIMP_MAX_H : vals[1];
    int saved = g_active_layer; g_active_layer = 0;
    for (int y = 0; y < g_h; y++)
        for (int x = 0; x < g_w; x++) {
            int i = (y * GIMP_MAX_W + x) * 3;
            if (data[1] == '6') {
                int src = pos + (y * vals[0] + x) * 3;
                if (src + 2 >= len) break;
                g_layer[0][i] = data[src];
                g_layer[0][i + 1] = data[src + 1];
                g_layer[0][i + 2] = data[src + 2];
            } else {
                for (int c = 0; c < 3; c++) {
                    while (pos < len && (data[pos] < '0' ||
                           data[pos] > '9')) pos++;
                    int v = 0;
                    while (pos < len && data[pos] >= '0' &&
                           data[pos] <= '9')
                        v = v * 10 + (data[pos++] - '0');
                    g_layer[0][i + c] = (u8)(v > 255 ? 255 : v);
                }
            }
        }
    g_active_layer = saved;
    kputs("gimp: otwarto "); kputs(path); kputs(" (");
    put_num(g_w); kputs("x"); put_num(g_h); kputs(")\n");
    return 1;
}
int gimp_gui_lines(char lines[][72], int max_lines) {
    gimp_init();
    int n = 0; char nb[16];
    if (n < max_lines) scpy(lines[n++], "GIMP - edytor grafiki (plotno RAM, warstwy, filtry)", 72);
    if (n < max_lines) {
        scpy(lines[n], "Plotno: ", 72);
        num_str(nb, g_w); scat(lines[n], nb, 72); scat(lines[n], "x", 72);
        num_str(nb, g_h); scat(lines[n], nb, 72);
        scat(lines[n], "  warstwa: ", 72);
        scat(lines[n], g_active_layer ? "gorna (przezroczysta)" : "tlo", 72);
        scat(lines[n], "  pedzel: ", 72);
        num_str(nb, g_brush); scat(lines[n], nb, 72);
        n++;
    }
    if (n < max_lines)
        scpy(lines[n++], "Narzedzia: [Pedzel] [Linia] [Prostokat] [Kolo] [Wypelnienie]", 72);
    if (n < max_lines)
        scpy(lines[n++], "Kolory: czerwony zielony niebieski zolty fioletowy czarny bialy", 72);
    /* podglad ASCII plotna (downsample do 32x10) */
    static const char ramp[] = " .:-=+*#%@";
    for (int ry = 0; ry < 10 && n < max_lines; ry++) {
        lines[n][0] = 0;
        for (int rx = 0; rx < 32; rx++) {
            unsigned p = gimp_canvas_pixel(rx * g_w / 32, ry * g_h / 10);
            int lum = (int)(((p >> 16) & 255) * 3 + ((p >> 8) & 255) * 5 +
                            (p & 255) * 2) / 10;
            char c[2] = { ramp[9 - lum * 9 / 256], 0 };
            scat(lines[n], c, 72);
        }
        n++;
    }
    if (n < max_lines)
        scpy(lines[n++], "gimp demo|fill <kolor>|line x1 y1 x2 y2|rect x y w h|circle cx cy r", 72);
    if (n < max_lines)
        scpy(lines[n++], "gimp filter invert|gray|blur  layer 0|1|merge  undo  save /mnt/jrk/a.ppm", 72);
    return n;
}
static int cmd_gimp(const char *args) {
    gimp_init();
    char buf[160]; char *tok[8];
    int n = tokenize(args, buf, tok);
    if (n == 0 || streq(tok[0], "gui")) {
        desktop_open_app(26);
        char lines[16][72]; int ln = gimp_gui_lines(lines, 16);
        for (int i = 0; i < ln; i++) { kputs(lines[i]); kputs("\n"); }
        kputs("'desktop' rysuje okno GIMP z plotnem na framebufferze\n");
        return 1;
    }
    if (streq(tok[0], "demo") || streq(tok[0], "sample")) {
        gimp_demo();
        kputs("gimp: przykladowy obrazek (niebo, slonce, domek) "
              "na plotnie\n");
        return 1;
    }
    if (streq(tok[0], "new")) {
        gimp_snapshot();
        if (n > 2) {
            g_w = atoi_(tok[1]); g_h = atoi_(tok[2]);
            if (g_w < 8) g_w = 8; if (g_w > GIMP_MAX_W) g_w = GIMP_MAX_W;
            if (g_h < 8) g_h = 8; if (g_h > GIMP_MAX_H) g_h = GIMP_MAX_H;
        }
        for (int i = 0; i < GIMP_MAX_W * GIMP_MAX_H; i++) {
            g_layer[0][i * 3] = 255; g_layer[0][i * 3 + 1] = 255;
            g_layer[0][i * 3 + 2] = 255;
            g_layer[1][i * 3] = 255; g_layer[1][i * 3 + 1] = 0;
            g_layer[1][i * 3 + 2] = 255;
        }
        kputs("gimp: nowe plotno "); put_num(g_w); kputs("x");
        put_num(g_h); kputs("\n");
        return 1;
    }
    if (streq(tok[0], "color") && n > 1) {
        if (!parse_color(tok[1], g_color)) {
            kputs("gimp color: nazwa (czerwony...) albo rrggbb\n");
            return 1;
        }
        kputs("gimp: kolor ustawiony\n");
        return 1;
    }
    if (streq(tok[0], "brush") && n > 1) {
        g_brush = atoi_(tok[1]);
        if (g_brush < 1) g_brush = 1; if (g_brush > 8) g_brush = 8;
        kputs("gimp: rozmiar pedzla "); put_num(g_brush); kputs("\n");
        return 1;
    }
    if (streq(tok[0], "fill")) {
        if (n > 1 && !parse_color(tok[1], g_color)) {
            kputs("gimp fill: nieznany kolor\n"); return 1;
        }
        gimp_snapshot();
        for (int y = 0; y < g_h; y++)
            for (int x = 0; x < g_w; x++) {
                int i = (y * GIMP_MAX_W + x) * 3;
                g_layer[g_active_layer][i] = g_color[0];
                g_layer[g_active_layer][i + 1] = g_color[1];
                g_layer[g_active_layer][i + 2] = g_color[2];
            }
        kputs("gimp: wypelniono warstwe\n");
        return 1;
    }
    if (streq(tok[0], "pixel") && n > 2) {
        gimp_snapshot();
        gimp_set_px(atoi_(tok[1]), atoi_(tok[2]));
        kputs("gimp: piksel namalowany\n");
        return 1;
    }
    if (streq(tok[0], "line") && n > 4) {
        gimp_snapshot();
        int x1 = atoi_(tok[1]), y1 = atoi_(tok[2]);
        int x2 = atoi_(tok[3]), y2 = atoi_(tok[4]);
        int dx = x2 - x1, dy = y2 - y1;
        int steps = dx < 0 ? -dx : dx;
        if ((dy < 0 ? -dy : dy) > steps) steps = dy < 0 ? -dy : dy;
        if (!steps) steps = 1;
        for (int i = 0; i <= steps; i++)
            gimp_set_px(x1 + dx * i / steps, y1 + dy * i / steps);
        kputs("gimp: linia narysowana\n");
        return 1;
    }
    if (streq(tok[0], "rect") && n > 4) {
        gimp_snapshot();
        int x = atoi_(tok[1]), y = atoi_(tok[2]);
        int w = atoi_(tok[3]), h = atoi_(tok[4]);
        int filled = n > 5 && streq(tok[5], "fill");
        for (int yy = y; yy < y + h; yy++)
            for (int xx = x; xx < x + w; xx++)
                if (filled || xx == x || yy == y ||
                    xx == x + w - 1 || yy == y + h - 1)
                    gimp_set_px(xx, yy);
        kputs("gimp: prostokat narysowany\n");
        return 1;
    }
    if (streq(tok[0], "circle") && n > 3) {
        gimp_snapshot();
        int cx = atoi_(tok[1]), cy = atoi_(tok[2]), r = atoi_(tok[3]);
        int filled = n > 4 && streq(tok[4], "fill");
        for (int yy = cy - r; yy <= cy + r; yy++)
            for (int xx = cx - r; xx <= cx + r; xx++) {
                int d = (xx - cx) * (xx - cx) + (yy - cy) * (yy - cy);
                if (filled ? d <= r * r
                           : (d <= r * r && d > (r - 1) * (r - 1)))
                    gimp_set_px(xx, yy);
            }
        kputs("gimp: kolo narysowane\n");
        return 1;
    }
    if (streq(tok[0], "layer") && n > 1) {
        if (streq(tok[1], "merge")) {
            gimp_snapshot();
            for (int i = 0; i < GIMP_MAX_W * GIMP_MAX_H; i++) {
                const u8 *top = &g_layer[1][i * 3];
                if (!(top[0] == 255 && top[1] == 0 && top[2] == 255)) {
                    g_layer[0][i * 3] = top[0];
                    g_layer[0][i * 3 + 1] = top[1];
                    g_layer[0][i * 3 + 2] = top[2];
                }
                g_layer[1][i * 3] = 255; g_layer[1][i * 3 + 1] = 0;
                g_layer[1][i * 3 + 2] = 255;
            }
            g_active_layer = 0;
            kputs("gimp: warstwy polaczone (merge down)\n");
        } else {
            g_active_layer = atoi_(tok[1]) ? 1 : 0;
            kputs("gimp: aktywna warstwa ");
            kputs(g_active_layer ? "gorna\n" : "tlo\n");
        }
        return 1;
    }
    if (streq(tok[0], "filter") && n > 1) {
        gimp_snapshot();
        u8 *lay = g_layer[g_active_layer];
        if (streq(tok[1], "invert")) {
            for (int i = 0; i < GIMP_MAX_W * GIMP_MAX_H * 3; i++)
                lay[i] = (u8)(255 - lay[i]);
        } else if (streq(tok[1], "gray")) {
            for (int i = 0; i < GIMP_MAX_W * GIMP_MAX_H; i++) {
                int v = (lay[i * 3] * 3 + lay[i * 3 + 1] * 5 +
                         lay[i * 3 + 2] * 2) / 10;
                lay[i * 3] = lay[i * 3 + 1] = lay[i * 3 + 2] = (u8)v;
            }
        } else if (streq(tok[1], "blur")) {
            static u8 tmp[GIMP_MAX_W * GIMP_MAX_H * 3];
            for (int i = 0; i < GIMP_MAX_W * GIMP_MAX_H * 3; i++)
                tmp[i] = lay[i];
            for (int y = 1; y < g_h - 1; y++)
                for (int x = 1; x < g_w - 1; x++)
                    for (int c = 0; c < 3; c++) {
                        int sum = 0;
                        for (int dy = -1; dy <= 1; dy++)
                            for (int dx = -1; dx <= 1; dx++)
                                sum += tmp[((y + dy) * GIMP_MAX_W +
                                            x + dx) * 3 + c];
                        lay[(y * GIMP_MAX_W + x) * 3 + c] =
                            (u8)(sum / 9);
                    }
        } else {
            kputs("gimp filter: invert|gray|blur\n");
            return 1;
        }
        kputs("gimp: filtr "); kputs(tok[1]); kputs(" zastosowany\n");
        return 1;
    }
    if (streq(tok[0], "undo")) {
        if (g_undo_layer < 0) { kputs("gimp: brak kroku do cofniecia\n"); return 1; }
        for (int i = 0; i < GIMP_MAX_W * GIMP_MAX_H * 3; i++)
            g_layer[g_undo_layer][i] = g_undo[i];
        g_undo_layer = -1;
        kputs("gimp: cofnieto ostatni krok (undo)\n");
        return 1;
    }
    if (streq(tok[0], "save") && n > 1) { gimp_save(tok[1]); return 1; }
    if (streq(tok[0], "open") && n > 1) { gimp_open_ppm(tok[1]); return 1; }
    if (streq(tok[0], "info") || streq(tok[0], "status")) {
        kputs("gimp: plotno "); put_num(g_w); kputs("x"); put_num(g_h);
        kputs(", warstwa "); kputs(g_active_layer ? "gorna" : "tlo");
        kputs(", pedzel "); put_num(g_brush);
        kputs("\nformaty: zapis PPM/BMP, odczyt PPM; PNG/JPEG "
              "naglowek, XCF brak (codecs list obraz)\n");
        return 1;
    }
    kputs("gimp: gui|demo|new [w h]|color <kolor>|brush <n>|"
          "fill [kolor]|pixel x y|line x1 y1 x2 y2|rect x y w h [fill]|"
          "circle cx cy r [fill]|layer 0|1|merge|"
          "filter invert|gray|blur|undo|open <plik.ppm>|"
          "save <plik.ppm|.bmp>|info\n");
    return 1;
}

/* ================= VLC i GOM Audio: odtwarzacze =================
   Lista odtwarzania, rozpoznawanie kontenera/kodeka po naglowku,
   os czasu (pozycja rosnie z uptime), glosnosc, tempo, napisy/
   sciezki (VLC), equalizer (GOM). Dekoderow kompresji brak -
   status kodeka z rejestru mowi to wprost przy odtwarzaniu. */
#define PL_MAX 8
struct track {
    char name[48];
    char container[24];
    char codec[24];
    int duration;   /* sekundy (szacunek/przyklad) */
};
struct player {
    const char *app;        /* "vlc" / "gom" */
    int app_id;             /* okno pulpitu */
    struct track list[PL_MAX];
    int count, current;
    int state;              /* 0 stop 1 play 2 pauza */
    int pos;                /* pozycja s */
    unsigned long long last_tick;
    int volume;             /* 0..100 */
    int rate100;            /* tempo x100 */
    int subtitles;          /* VLC: -1 off, inaczej nr */
    int audio_track;
    const char *eq;         /* GOM: preset equalizera */
};
static struct player vlc = { "vlc", 27, {{0}}, 0, 0, 0, 0, 0, 80, 100, -1, 0, 0 };
static struct player gom = { "gom", 28, {{0}}, 0, 0, 0, 0, 0, 70, 100, -1, 0, "flat" };

static void player_tick(struct player *p) {
    unsigned long long now = drivers_uptime_seconds();
    if (p->state == 1 && p->count > 0) {
        int delta = (int)(now - p->last_tick) * p->rate100 / 100;
        if (delta > 0) {
            p->pos += delta;
            if (p->pos >= p->list[p->current].duration) {
                if (p->current + 1 < p->count) {
                    p->current++; p->pos = 0;
                } else {
                    p->pos = p->list[p->current].duration;
                    p->state = 0;
                }
            }
        }
    }
    p->last_tick = now;
}
void media_player_state(int which, int *state, int *pos, int *dur,
                        int *volume) {
    struct player *p = which == 27 ? &vlc : &gom;
    player_tick(p);
    *state = p->state; *pos = p->pos; *volume = p->volume;
    *dur = p->count ? p->list[p->current].duration : 0;
}
static void player_add(struct player *p, const char *name,
                       const char *container, const char *codec,
                       int duration) {
    if (p->count >= PL_MAX) return;
    struct track *t = &p->list[p->count++];
    scpy(t->name, base_name(name), 48);
    scpy(t->container, container, 24);
    scpy(t->codec, codec, 24);
    t->duration = duration > 0 ? duration : 180;
}
static void player_sample(struct player *p) {
    p->count = 0; p->current = 0; p->pos = 0; p->state = 0;
    if (p == &vlc) {
        player_add(p, "film-przykladowy.mp4", "MP4/MOV (ftyp)", "h264", 125);
        player_add(p, "koncert.mkv", "MKV (EBML)", "h265", 342);
        player_add(p, "klip.webm", "WebM (EBML)", "vp9", 64);
    } else {
        player_add(p, "utwor-przykladowy.mp3", "MP3 (ID3)", "mp3", 214);
        player_add(p, "album.flac", "FLAC", "flac", 187);
        player_add(p, "radio.ogg", "Ogg", "vorbis/opus", 156);
    }
}
static void player_status(struct player *p) {
    player_tick(p);
    kputs(p->app); kputs(": ");
    kputs(p->state == 1 ? "odtwarzanie" :
          p->state == 2 ? "pauza" : "stop");
    if (p->count) {
        struct track *t = &p->list[p->current];
        char a[24], b[24];
        fmt_time(a, p->pos); fmt_time(b, t->duration);
        kputs(" | "); kputs(t->name); kputs(" ("); kputs(t->container);
        kputs(", kodek "); kputs(t->codec); kputs(") ");
        kputs(a); kputs("/"); kputs(b);
    } else kputs(" | lista pusta (sample/open <plik>)");
    kputs(" | glosnosc "); put_num(p->volume);
    kputs("% tempo "); put_num(p->rate100 / 100); kputs(".");
    put_num((p->rate100 % 100) / 10); kputs("x");
    if (p == &vlc) {
        kputs(" napisy ");
        if (p->subtitles < 0) kputs("off"); else put_num(p->subtitles);
        kputs(" sciezka audio "); put_num(p->audio_track);
    } else {
        kputs(" equalizer "); kputs(p->eq);
    }
    kputs("\n");
}
static void player_play_note(struct player *p) {
    if (!p->count) return;
    struct track *t = &p->list[p->current];
    const struct codec *c = codec_find(t->codec);
    kputs(p->app); kputs(": play "); kputs(t->name);
    kputs(" ("); kputs(t->container); kputs(", "); kputs(t->codec);
    kputs(")\n");
    if (c && streq(c->status, "rejestr"))
        kputs("  uczciwie: dekodera tego kodeka kernel nie ma - "
              "os czasu i raport, bez klatek (codecs list)\n");
    else
        kputs("  uczciwie: naglowek rozpoznany, dekodera probek/"
              "klatek brak - os czasu i raport (codecs list)\n");
}
static int player_gui_lines(struct player *p, char lines[][72],
                            int max_lines) {
    player_tick(p);
    int n = 0; char nb[16];
    if (n < max_lines)
        scpy(lines[n++], p == &vlc
             ? "VLC - odtwarzacz wideo (lista, napisy, sciezki, tempo)"
             : "GOM Audio - odtwarzacz audio (lista, equalizer, tempo)", 72);
    if (n < max_lines) {
        if (p->count) {
            struct track *t = &p->list[p->current];
            scpy(lines[n], p->state == 1 ? "[Play] " :
                 p->state == 2 ? "[Pauza] " : "[Stop] ", 72);
            scat(lines[n], t->name, 72);
            scat(lines[n], " (", 72); scat(lines[n], t->codec, 72);
            scat(lines[n], ")", 72);
        } else scpy(lines[n], "[Stop] lista pusta - sample albo open <plik>", 72);
        n++;
    }
    if (n < max_lines) {   /* pasek postepu */
        int dur = p->count ? p->list[p->current].duration : 0;
        int filled = dur ? p->pos * 30 / dur : 0;
        char a[24], b[24]; fmt_time(a, p->pos); fmt_time(b, dur);
        scpy(lines[n], a, 72); scat(lines[n], " [", 72);
        for (int i = 0; i < 30; i++)
            scat(lines[n], i < filled ? "#" : "-", 72);
        scat(lines[n], "] ", 72); scat(lines[n], b, 72);
        n++;
    }
    if (n < max_lines) {
        scpy(lines[n], "Glosnosc: ", 72);
        num_str(nb, p->volume); scat(lines[n], nb, 72);
        scat(lines[n], "%  tempo: ", 72);
        num_str(nb, p->rate100 / 100); scat(lines[n], nb, 72);
        scat(lines[n], ".", 72);
        num_str(nb, (p->rate100 % 100) / 10); scat(lines[n], nb, 72);
        scat(lines[n], "x", 72);
        if (p == &vlc) {
            scat(lines[n], "  napisy: ", 72);
            if (p->subtitles < 0) scat(lines[n], "off", 72);
            else { num_str(nb, p->subtitles); scat(lines[n], nb, 72); }
        } else {
            scat(lines[n], "  equalizer: ", 72); scat(lines[n], p->eq, 72);
        }
        n++;
    }
    if (n < max_lines) scpy(lines[n++], "Lista odtwarzania:", 72);
    for (int i = 0; i < p->count && n < max_lines; i++) {
        scpy(lines[n], i == p->current ? "> " : "  ", 72);
        num_str(nb, i + 1); scat(lines[n], nb, 72); scat(lines[n], ". ", 72);
        scat(lines[n], p->list[i].name, 72);
        scat(lines[n], " (", 72); scat(lines[n], p->list[i].codec, 72);
        scat(lines[n], ")", 72);
        n++;
    }
    if (n < max_lines)
        scpy(lines[n++], p == &vlc
             ? "vlc play|pause|stop|next|prev|seek <s>|volume <n>|subtitles <n|off>"
             : "gom play|pause|stop|next|prev|seek <s>|volume <n>|eq <preset>", 72);
    if (n < max_lines)
        scpy(lines[n++], "Kodeki: codecs list wideo|audio (status kazdego wprost)", 72);
    return n;
}
int vlc_gui_lines(char lines[][72], int max_lines) {
    return player_gui_lines(&vlc, lines, max_lines);
}
int gom_gui_lines(char lines[][72], int max_lines) {
    return player_gui_lines(&gom, lines, max_lines);
}
static int cmd_player(struct player *p, const char *args) {
    char buf[160]; char *tok[8];
    int n = tokenize(args, buf, tok);
    player_tick(p);
    if (n == 0 || streq(tok[0], "gui")) {
        desktop_open_app(p->app_id);
        char lines[16][72];
        int ln = player_gui_lines(p, lines, 16);
        for (int i = 0; i < ln; i++) { kputs(lines[i]); kputs("\n"); }
        kputs("'desktop' rysuje okno odtwarzacza na framebufferze\n");
        return 1;
    }
    if (streq(tok[0], "sample") || streq(tok[0], "przyklad")) {
        player_sample(p);
        kputs(p->app); kputs(": przykladowa lista odtwarzania (");
        put_num(p->count); kputs(" pozycje)\n");
        player_status(p);
        return 1;
    }
    if ((streq(tok[0], "open") || streq(tok[0], "add")) && n > 1) {
        static u8 head[256];
        int len = fs_jrk_read_bin(tok[1], head, 256);
        char codec[24];
        const char *cont;
        int duration = 180;
        if (len >= 0) {
            cont = detect_format(head, len, tok[1], codec, 24);
            /* szacunek czasu z rozmiaru naglowka niedostepny:
               stala wartosc oznaczona w statusie jako os czasu */
        } else {
            cont = detect_format(head, 0, tok[1], codec, 24);
            kputs(p->app); kputs(": pliku nie ma na JRK, dodaje "
                  "wpis po rozszerzeniu\n");
        }
        player_add(p, tok[1], cont, codec, duration);
        p->current = p->count - 1; p->pos = 0;
        kputs(p->app); kputs(": dodano "); kputs(base_name(tok[1]));
        kputs(" ("); kputs(cont); kputs(", kodek "); kputs(codec);
        kputs(")\n");
        return 1;
    }
    if (streq(tok[0], "play")) {
        if (!p->count) player_sample(p);
        if (n > 1) {
            int idx = atoi_(tok[1]) - 1;
            if (idx >= 0 && idx < p->count) { p->current = idx; p->pos = 0; }
        }
        p->state = 1;
        p->last_tick = drivers_uptime_seconds();
        player_play_note(p);
        player_status(p);
        return 1;
    }
    if (streq(tok[0], "pause")) {
        p->state = p->state == 1 ? 2 : 1;
        p->last_tick = drivers_uptime_seconds();
        player_status(p);
        return 1;
    }
    if (streq(tok[0], "stop")) {
        p->state = 0; p->pos = 0;
        player_status(p);
        return 1;
    }
    if (streq(tok[0], "next") || streq(tok[0], "prev")) {
        if (p->count) {
            p->current += streq(tok[0], "next") ? 1 : -1;
            if (p->current >= p->count) p->current = 0;
            if (p->current < 0) p->current = p->count - 1;
            p->pos = 0;
        }
        player_status(p);
        return 1;
    }
    if (streq(tok[0], "seek") && n > 1) {
        if (tok[1][0] == '+' || tok[1][0] == '-')
            p->pos += atoi_(tok[1]);
        else p->pos = atoi_(tok[1]);
        int dur = p->count ? p->list[p->current].duration : 0;
        if (p->pos < 0) p->pos = 0;
        if (dur && p->pos > dur) p->pos = dur;
        player_status(p);
        return 1;
    }
    if (streq(tok[0], "volume") && n > 1) {
        p->volume = atoi_(tok[1]);
        if (p->volume < 0) p->volume = 0;
        if (p->volume > 100) p->volume = 100;
        drivers_sound_set_volume(p->volume);
        player_status(p);
        return 1;
    }
    if (streq(tok[0], "rate") && n > 1) {
        /* tempo: 50|100|150|200 (procent) */
        p->rate100 = atoi_(tok[1]);
        if (p->rate100 < 25) p->rate100 = 25;
        if (p->rate100 > 400) p->rate100 = 400;
        player_status(p);
        return 1;
    }
    if (p == &vlc && streq(tok[0], "subtitles") && n > 1) {
        p->subtitles = streq(tok[1], "off") ? -1 : atoi_(tok[1]);
        player_status(p);
        return 1;
    }
    if (p == &vlc && streq(tok[0], "audio-track") && n > 1) {
        p->audio_track = atoi_(tok[1]);
        player_status(p);
        return 1;
    }
    if (p == &gom && streq(tok[0], "eq") && n > 1) {
        static const char *presets[] = { "flat", "rock", "pop",
            "jazz", "klasyczna", "bas", "wokal" };
        int found = 0;
        for (unsigned i = 0; i < sizeof(presets) / sizeof(presets[0]); i++)
            if (streq(tok[1], presets[i])) { p->eq = presets[i]; found = 1; }
        if (!found)
            kputs("gom eq: flat|rock|pop|jazz|klasyczna|bas|wokal\n");
        player_status(p);
        return 1;
    }
    if (streq(tok[0], "playlist") || streq(tok[0], "list")) {
        char lines[16][72];
        int ln = player_gui_lines(p, lines, 16);
        for (int i = 0; i < ln; i++) { kputs(lines[i]); kputs("\n"); }
        return 1;
    }
    if (streq(tok[0], "status") || streq(tok[0], "info")) {
        player_status(p);
        return 1;
    }
    if (streq(tok[0], "codecs")) {
        return cmd_codecs(p == &vlc ? "list wideo" : "list audio");
    }
    kputs(p->app);
    kputs(p == &vlc
        ? ": gui|sample|open <plik>|play [nr]|pause|stop|next|prev|"
          "seek <s|+s|-s>|volume <0-100>|rate <50|100|150|200>|"
          "subtitles <n|off>|audio-track <n>|playlist|status|codecs\n"
        : ": gui|sample|open <plik>|play [nr]|pause|stop|next|prev|"
          "seek <s|+s|-s>|volume <0-100>|rate <50|100|150|200>|"
          "eq flat|rock|pop|jazz|klasyczna|bas|wokal|playlist|status|codecs\n");
    return 1;
}

int media_handle(const char *line) {
    if (streq(line, "gimp")) return cmd_gimp("");
    if (starts(line, "gimp ")) return cmd_gimp(line + 5);
    if (streq(line, "vlc")) return cmd_player(&vlc, "");
    if (starts(line, "vlc ")) return cmd_player(&vlc, line + 4);
    if (streq(line, "gom") || streq(line, "gom-audio") ||
        streq(line, "gomaudio")) return cmd_player(&gom, "");
    if (starts(line, "gom-audio ")) return cmd_player(&gom, line + 10);
    if (starts(line, "gomaudio ")) return cmd_player(&gom, line + 9);
    if (starts(line, "gom ")) return cmd_player(&gom, line + 4);
    if (streq(line, "codecs")) return cmd_codecs("");
    if (starts(line, "codecs ")) return cmd_codecs(line + 7);
    if (streq(line, "kodeki")) return cmd_codecs("");
    if (starts(line, "kodeki ")) return cmd_codecs(line + 7);
    return 0;
}
