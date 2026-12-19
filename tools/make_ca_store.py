#!/usr/bin/env python3
"""Generuje kernel/ca_store.h z wybranych rootow CA.

Czyta certyfikaty PEM z systemowego bundle (/etc/ssl/certs,
pakiet ca-certificates/Mozilla) i wyciaga: subject DER (do
dopasowania wystawcy), nazwe CN/O oraz klucz publiczny
(RSA modulus+exponent albo punkt EC P-256/P-384).
Wygenerowany naglowek jest w repo, wiec build go nie wymaga;
skrypt sluzy do odswiezenia magazynu.

Uzycie: python3 tools/make_ca_store.py
"""
import base64
import pathlib
import re
import sys

ROOTS = [
    "ISRG_Root_X1", "ISRG_Root_X2",
    "DigiCert_Global_Root_G2", "DigiCert_Global_Root_G3",
    "DigiCert_TLS_RSA4096_Root_G5", "DigiCert_TLS_ECC_P384_Root_G5",
    "GTS_Root_R1", "GTS_Root_R3", "GTS_Root_R4",
    "GlobalSign_Root_CA_-_R3", "GlobalSign_Root_CA_-_R6",
    "GlobalSign_ECC_Root_CA_-_R4", "GlobalSign_Root_R46",
    "GlobalSign_Root_E46",
    "Amazon_Root_CA_1", "Amazon_Root_CA_2",
    "Amazon_Root_CA_3", "Amazon_Root_CA_4",
    "USERTrust_RSA_Certification_Authority",
    "USERTrust_ECC_Certification_Authority",
    "COMODO_RSA_Certification_Authority",
    "COMODO_ECC_Certification_Authority",
    "Sectigo_Public_Server_Authentication_Root_R46",
    "Sectigo_Public_Server_Authentication_Root_E46",
    "Microsoft_RSA_Root_Certificate_Authority_2017",
    "Microsoft_ECC_Root_Certificate_Authority_2017",
    "Certum_Trusted_Root_CA", "Certum_EC-384_CA",
    "Certainly_Root_R1", "Certainly_Root_E1",
    "Starfield_Root_Certificate_Authority_-_G2",
    "IdenTrust_Commercial_Root_CA_1",
]
CERT_DIR = pathlib.Path("/etc/ssl/certs")
OUT = pathlib.Path(__file__).resolve().parent.parent / "kernel" / "ca_store.h"


def read_tlv(d, p):
    tag = d[p]; p += 1
    if tag & 0x1F == 0x1F:
        while d[p] & 0x80:
            p += 1
        p += 1
    lb = d[p]; p += 1
    if lb & 0x80:
        n = lb & 0x7F
        length = int.from_bytes(d[p:p + n], "big"); p += n
    else:
        length = lb
    return tag, p, length, p + length


def children(d, start, end):
    p = start
    while p < end:
        tag, cs, length, ce = read_tlv(d, p)
        yield tag, p, cs, ce
        p = ce


def oid_str(d, s, e):
    first = d[s]
    parts = [first // 40, first % 40]
    v = 0
    for b in d[s + 1:e]:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(v); v = 0
    return ".".join(map(str, parts))


def parse_cert(der):
    tag, cs, _, ce = read_tlv(der, 0)
    parts = list(children(der, cs, ce))
    tbs = parts[0]
    fields = list(children(der, tbs[2], tbs[3]))
    i = 0
    if fields[0][0] == 0xA0:
        i = 1
    # serial, signature, issuer, validity, subject, spki
    subject = fields[i + 4]
    spki = fields[i + 5]
    subject_der = der[subject[1]:subject[3]]
    # nazwa: CN albo O z subject
    name = ""
    for rdn in children(der, subject[2], subject[3]):
        for atv in children(der, rdn[2], rdn[3]):
            kv = list(children(der, atv[2], atv[3]))
            oid = oid_str(der, kv[0][2], kv[0][3])
            val = der[kv[1][2]:kv[1][3]].decode("utf-8", "replace")
            if oid == "2.5.4.3":
                name = val
            elif oid == "2.5.4.10" and not name:
                name = val
    spki_parts = list(children(der, spki[2], spki[3]))
    alg = list(children(der, spki_parts[0][2], spki_parts[0][3]))
    alg_oid = oid_str(der, alg[0][2], alg[0][3])
    bitstr = der[spki_parts[1][2] + 1:spki_parts[1][3]]
    if alg_oid == "1.2.840.113549.1.1.1":  # RSA
        tag, cs, _, ce = read_tlv(bitstr, 0)
        nums = list(children(bitstr, cs, ce))
        modulus = bitstr[nums[0][2]:nums[0][3]].lstrip(b"\0")
        exponent = int.from_bytes(bitstr[nums[1][2]:nums[1][3]], "big")
        return name, subject_der, ("rsa", modulus, exponent)
    if alg_oid == "1.2.840.10045.2.1":  # EC
        curve_oid = oid_str(der, alg[1][2], alg[1][3])
        curve = {"1.2.840.10045.3.1.7": 256,
                 "1.3.132.0.34": 384}.get(curve_oid)
        if curve is None or bitstr[0] != 4:
            return name, subject_der, None
        size = curve // 8
        return name, subject_der, ("ec", curve,
                                   bitstr[1:1 + size],
                                   bitstr[1 + size:1 + 2 * size])
    return name, subject_der, None


def carr(data):
    return ",".join(str(b) for b in data)


def main():
    entries = []
    for root in ROOTS:
        pem_path = CERT_DIR / (root + ".pem")
        if not pem_path.exists():
            print(f"brak {pem_path}", file=sys.stderr)
            continue
        pem = pem_path.read_text()
        b64 = re.search(r"BEGIN CERTIFICATE-----(.+?)-----END",
                        pem, re.S).group(1)
        der = base64.b64decode(b64)
        name, subject, key = parse_cert(der)
        if key is None:
            print(f"pomijam {root}: nieobslugiwany klucz",
                  file=sys.stderr)
            continue
        entries.append((root, name or root, subject, key))
    lines = [
        "/* Magazyn rootow CA TLS (ROBIN 5.4) - GENEROWANY przez",
        "   tools/make_ca_store.py z systemowego bundle Mozilla",
        "   (ca-certificates). Nie edytuj recznie. Kazdy wpis:",
        "   nazwa, subject DER (dopasowanie wystawcy lancucha),",
        "   klucz publiczny RSA albo EC P-256/P-384. */",
        "#ifndef CA_STORE_H",
        "#define CA_STORE_H",
        "",
        "struct ca_root {",
        "    const char *name;",
        "    const unsigned char *subject; int subject_len;",
        "    int key_type;          /* 1=RSA, 2=EC */",
        "    const unsigned char *key1; int key1_len;",
        "    /* RSA: key1=modulus, exponent; EC: key1=X, key2=Y,",
        "       exponent=krzywa 256/384 */",
        "    const unsigned char *key2; int key2_len;",
        "    unsigned exponent;",
        "};",
        "",
    ]
    for idx, (root, name, subject, key) in enumerate(entries):
        lines.append(f"static const unsigned char ca_subj_{idx}[] = "
                     f"{{{carr(subject)}}};")
        if key[0] == "rsa":
            lines.append(f"static const unsigned char ca_key_{idx}[] = "
                         f"{{{carr(key[1])}}};")
        else:
            lines.append(f"static const unsigned char ca_key_{idx}[] = "
                         f"{{{carr(key[2])}}};")
            lines.append(f"static const unsigned char ca_key2_{idx}[] = "
                         f"{{{carr(key[3])}}};")
    lines.append("")
    lines.append("static const struct ca_root ca_roots[] = {")
    for idx, (root, name, subject, key) in enumerate(entries):
        esc = name.replace('"', "'")
        if key[0] == "rsa":
            lines.append(
                f'    {{ "{esc}", ca_subj_{idx}, '
                f'(int)sizeof(ca_subj_{idx}), 1, ca_key_{idx}, '
                f'(int)sizeof(ca_key_{idx}), 0, 0, {key[2]}u }},')
        else:
            lines.append(
                f'    {{ "{esc}", ca_subj_{idx}, '
                f'(int)sizeof(ca_subj_{idx}), 2, ca_key_{idx}, '
                f'(int)sizeof(ca_key_{idx}), ca_key2_{idx}, '
                f'(int)sizeof(ca_key2_{idx}), {key[1]}u }},')
    lines.append("};")
    lines.append("#define CA_ROOTS_COUNT "
                 "((int)(sizeof(ca_roots) / sizeof(ca_roots[0])))")
    lines.append("")
    lines.append("#endif")
    OUT.write_text("\n".join(lines) + "\n")
    print(f"{OUT}: {len(entries)} rootow CA")


if __name__ == "__main__":
    main()
