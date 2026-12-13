/* keytool.c - keys and scripts that blocks show, written as address fingerprints.
 * The block parser and the candidate rules come from blkscan.c, an earlier tool that is not in this repository;
 * the address text is built as in addrtab.c.
 *
 *   keytool blocks      stdin: blocks, each as u32 height | u32 size | raw block (little-endian)
 *                       stdout: records of 13 bytes: class (1) | key8 (8) | height (u32)
 *       class 1: the address is named by an input of its own kind
 *                (public key in scriptSig -> P2PKH, public key in witness -> P2WPKH,
 *                 last push of a push-only scriptSig -> P2SH, last witness item -> P2WSH;
 *                 a last push that is a witness program, 0x00 0x14 <20> or 0x00 0x20 <32>, counts only when
 *                 the same input has a witness: the push alone shows neither a key nor a script)
 *       class 2: the key is shown another way: any public key in any input or in an output script,
 *                written as its P2PKH and its P2WPKH address. Every public key, wherever it is seen, is also written
 *                as the 3... address that wraps it (P2SH-P2WPKH, the P2SH address of the script 0x00 0x14 <hash of the key>).
 *                A key published in 65 bytes (04, 06, 07) is written in its 33-byte form too: the same three addresses of
 *                02/03 <x>, the prefix taken from the last byte of y. The other way, from 33 bytes to 65, is not done here
 *   keytool h160        stdin: 20-byte hashes of public keys; stdout: 16 bytes each: key8 of P2PKH | key8 of P2WPKH
 *   keytool h160x       the same input; stdout: 24 bytes each: key8 of P2PKH | key8 of P2WPKH | key8 of P2SH-P2WPKH
 *   keytool check-addr  stdin: addr.bin of addrtab (112-byte records); recomputes key8 of every record, prints mismatches
 *
 * key8 = the first 8 bytes of SHA-256 of the address text.
 * Nothing is filtered: every candidate is written once (a small cache drops close repeats).
 * Build: gcc -O2 -Wall -Wno-deprecated-declarations -static -o keytool keytool.c -lcrypto */
#include "common.h"

/* ---- address text ---- */
static const char *B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static int b58check(uint8_t ver, const uint8_t *h20, char *out) {
    uint8_t buf[25]; buf[0] = ver; memcpy(buf + 1, h20, 20); uint8_t c[32]; sha256d(buf, 21, c); memcpy(buf + 21, c, 4);
    uint8_t tmp[40]; int len = 0;
    for (int i = 0; i < 25; i++) {
        int carry = buf[i];
        for (int j = 0; j < len; j++) { carry += 256 * tmp[j]; tmp[j] = carry % 58; carry /= 58; }
        while (carry) { tmp[len++] = carry % 58; carry /= 58; }
    }
    int o = 0; for (int i = 0; i < 25 && buf[i] == 0; i++) out[o++] = '1';
    for (int j = len - 1; j >= 0; j--) out[o++] = B58[tmp[j]];
    out[o] = 0; return o;
}
static const char *B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static uint32_t polymod(const uint8_t *v, int n) {
    uint32_t chk = 1; static const uint32_t G[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    for (int i = 0; i < n; i++) { uint8_t top = chk >> 25; chk = ((chk & 0x1ffffff) << 5) ^ v[i]; for (int k = 0; k < 5; k++) if ((top >> k) & 1) chk ^= G[k]; }
    return chk;
}
static int bech32_v0(const uint8_t *prog, int plen, char *out) {   /* BIP173, version 0, main net */
    const char *hrp = "bc"; uint8_t d[100]; int dn = 0; d[dn++] = 0;
    uint32_t acc = 0; int bits = 0;
    for (int i = 0; i < plen; i++) { acc = (acc << 8) | prog[i]; bits += 8; while (bits >= 5) { bits -= 5; d[dn++] = (acc >> bits) & 31; } }
    if (bits) d[dn++] = (acc << (5 - bits)) & 31;
    int hl = 2; uint8_t e[200]; int en = 0;
    for (int i = 0; i < hl; i++) e[en++] = hrp[i] >> 5;
    e[en++] = 0;
    for (int i = 0; i < hl; i++) e[en++] = hrp[i] & 31;
    for (int i = 0; i < dn; i++) e[en++] = d[i];
    for (int i = 0; i < 6; i++) e[en++] = 0;
    uint32_t pm = polymod(e, en) ^ 1;
    int o = 0; for (int i = 0; i < hl; i++) out[o++] = hrp[i]; out[o++] = '1';
    for (int i = 0; i < dn; i++) out[o++] = B32[d[i]];
    for (int i = 0; i < 6; i++) out[o++] = B32[(pm >> (5 * (5 - i))) & 31];
    out[o] = 0; return o;
}
enum { A_PKH = 5, A_SH = 6, A_WPKH = 7, A_WSH = 8 };      /* the same numbers as the categories of addrtab */
static void key8_of(int kind, const uint8_t *h, uint8_t out[8]) {
    char s[100]; int sl;
    if (kind == A_PKH) sl = b58check(0x00, h, s);
    else if (kind == A_SH) sl = b58check(0x05, h, s);
    else if (kind == A_WPKH) sl = bech32_v0(h, 20, s);
    else sl = bech32_v0(h, 32, s);
    uint8_t hh[32]; SHA256((const uint8_t *)s, (size_t)sl, hh); memcpy(out, hh, 8);
}

/* ---- records out ---- */
static uint64_t *DC; static const uint64_t DCM = (1ULL << 24) - 1;   /* 16M cells: a repeat of the same candidate is not written again */
static uint64_t N_REC = 0, N_DEDUP = 0, N_CAND = 0, N_IN = 0, N_TX = 0, N_OUTKEY = 0;
static void rec(uint8_t cls, int kind, const uint8_t *h, uint32_t ht) {
    uint8_t r[13]; r[0] = cls; key8_of(kind, h, r + 1); memcpy(r + 9, &ht, 4);
    fwrite(r, 1, 13, stdout); N_REC++;
}
/* the 3... address that wraps a key as P2SH-P2WPKH: whoever sees the key can build the script 0x00 0x14 <hash> and its P2SH address */
static void rec_wrap(const uint8_t *h, uint32_t ht) {
    uint8_t rs[22] = {0x00, 0x14}, sh[32] = {0}; memcpy(rs + 2, h, 20); hash160(rs, 22, sh); rec(2, A_SH, sh, ht);
}
/* kind: 'H' hash160 of a push, 'W' sha256 of the last witness item, 'O' hash160 of a public key in an output script,
 * 'c' hash160 of the 33-byte form of a key that was published in 65 bytes.
 * aux as in blkscan: 1 public key form, 2 last push of scriptSig, 4 witness item, 8 key inside a script */
static void emit(uint8_t kind, const uint8_t h[32], uint8_t aux, uint32_t ht) {
    uint64_t key = le64(h) ^ le64(h + 8) ^ ((uint64_t)kind << 56) ^ ((uint64_t)aux << 48);
    uint64_t ix = (key ^ (key >> 29)) & DCM;
    if (DC[ix] == key) { N_DEDUP++; return; }
    DC[ix] = key;
    if (kind == 'W') { rec(1, A_WSH, h, ht); return; }
    if (kind == 'O' || kind == 'c') { rec(2, A_PKH, h, ht); rec(2, A_WPKH, h, ht); rec_wrap(h, ht); return; }
    if (aux & 1) {
        if (aux == 1) { rec(1, A_PKH, h, ht); rec(2, A_WPKH, h, ht); }
        else if (aux == 5) { rec(1, A_WPKH, h, ht); rec(2, A_PKH, h, ht); }
        else { rec(2, A_PKH, h, ht); rec(2, A_WPKH, h, ht); }
        rec_wrap(h, ht);
    } else if ((aux & 2) && !(aux & 8)) rec(1, A_SH, h, ht);
}
/* a key published in 65 bytes shows its 33-byte form as well: prefix 02 or 03 by the last byte of y, then x */
static void short_form(const uint8_t *d, size_t n, uint32_t ht) {
    if (n != 65) return;
    uint8_t c[33], h[32] = {0}; c[0] = (uint8_t)(2 | (d[64] & 1)); memcpy(c + 1, d + 1, 32); hash160(c, 33, h); emit('c', h, 0, ht);
}
static void cand_h160(const uint8_t *d, size_t n, uint8_t aux, uint32_t ht) { uint8_t h[32] = {0}; hash160(d, n, h); N_CAND++; emit('H', h, aux, ht); if (aux & 1) short_form(d, n, ht); }
static void cand_sha(const uint8_t *d, size_t n, uint32_t ht) { uint8_t h[32]; SHA256(d, n, h); N_CAND++; emit('W', h, 0, ht); }
static void interior_keys(const uint8_t *s, size_t n, uint8_t aux, uint32_t ht) {
    size_t i = 0; uint8_t op; const uint8_t *d; size_t dl;
    while (getop(s, n, &i, &op, &d, &dl)) if (valid_pk(d, dl)) cand_h160(d, dl, (uint8_t)(aux | 8 | 1), ht);
}
/* wit: the input has a witness stack of at least one item */
static void do_scriptsig(const uint8_t *s, size_t n, int wit, uint32_t ht) {
    size_t i = 0; uint8_t op; const uint8_t *d, *last = NULL; size_t dl, lastl = 0; int pushonly = 1;
    while (i < n) {
        if (!getop(s, n, &i, &op, &d, &dl)) { pushonly = 0; break; }
        if (op > 0x60) pushonly = 0;
        if (d && dl) { if (valid_pk(d, dl)) cand_h160(d, dl, 1, ht); last = d; lastl = dl; }
        else if (op <= 0x4e) { last = NULL; lastl = 0; }
    }
    if (pushonly && last && lastl && !valid_pk(last, lastl)) {
        uint8_t sub = 48;
        if (lastl == 22 && last[0] == 0 && last[1] == 0x14) sub = 16;
        else if (lastl == 34 && last[0] == 0 && last[1] == 0x20) sub = 32;
        /* a witness program shows nothing by itself; a real P2SH-P2WPKH or P2SH-P2WSH spend always has a witness at this input */
        if (sub != 48 && !wit) return;
        cand_h160(last, lastl, (uint8_t)(2 | sub), ht);
        if (sub == 48) interior_keys(last, lastl, 2, ht);
    }
}
/* an output script that carries a public key itself: pay to public key, bare multisig, any other script with a key push.
 * P2PKH, P2SH and witness programs carry hashes only and are skipped. */
static void do_output(const uint8_t *s, size_t n, uint32_t ht) {
    int wv; const uint8_t *prog; size_t pl;
    if (n == 0 || witness_program(s, n, &wv, &prog, &pl)) return;
    if (n == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) return;
    if (n == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87) return;
    size_t i = 0; uint8_t op; const uint8_t *d; size_t dl;
    while (getop(s, n, &i, &op, &d, &dl)) if (valid_pk(d, dl)) { uint8_t h[32] = {0}; hash160(d, dl, h); N_OUTKEY++; emit('O', h, 0, ht); short_form(d, dl, ht); }
}
static int cs(const uint8_t **p, const uint8_t *e, uint64_t *v) {
    if (*p >= e) return 0;
    uint8_t b = *(*p)++;
    if (b < 253) { *v = b; return 1; }
    int L = b == 253 ? 2 : b == 254 ? 4 : 8; if (e - *p < L) return 0;
    uint64_t x = 0; memcpy(&x, *p, L); *p += L; *v = x; return 1;
}
#define MAXIN 200000
static const uint8_t *SS[MAXIN]; static size_t SSL[MAXIN]; static uint8_t WIT[MAXIN];
/* WIT[i] = 1: input i has a witness stack of at least one item. The stacks start at p; this pass runs ahead of the scriptSigs,
 * so the records keep their order, and the stacks are read again below. */
static void witness_flags(const uint8_t *p, const uint8_t *e, uint64_t nin) {
    memset(WIT, 0, nin);
    for (uint64_t i = 0; i < nin; i++) {
        uint64_t ni, il; if (!cs(&p, e, &ni)) return;
        WIT[i] = ni > 0;
        for (uint64_t k = 0; k < ni; k++) { if (!cs(&p, e, &il) || (uint64_t)(e - p) < il) return; p += il; }
    }
}
/* 1 = the block was read to its last byte */
static int parse_block(const uint8_t *b, size_t n, uint32_t ht) {
    const uint8_t *p = b + 80, *e = b + n; uint64_t ntx;
    if (n < 81 || !cs(&p, e, &ntx)) return 0;
    for (uint64_t t = 0; t < ntx; t++) {
        if (e - p < 4) return 0;
        p += 4;
        int sw = 0; if (e - p >= 2 && p[0] == 0 && p[1] == 1) { sw = 1; p += 2; }
        uint64_t nin; if (!cs(&p, e, &nin) || nin > MAXIN) return 0;
        for (uint64_t i = 0; i < nin; i++) {
            if (e - p < 36) return 0;
            p += 36;
            uint64_t sl; if (!cs(&p, e, &sl) || (uint64_t)(e - p) < sl) return 0;
            SS[i] = p; SSL[i] = sl; p += sl;
            if (e - p < 4) return 0;
            p += 4;
        }
        uint64_t nout; if (!cs(&p, e, &nout)) return 0;
        for (uint64_t o = 0; o < nout; o++) {
            if (e - p < 8) return 0;
            p += 8;
            uint64_t sl; if (!cs(&p, e, &sl) || (uint64_t)(e - p) < sl) return 0;
            do_output(p, sl, ht);
            p += sl;
        }
        N_TX++;
        if (t > 0 && sw) witness_flags(p, e, nin);
        if (t > 0) for (uint64_t i = 0; i < nin; i++) { do_scriptsig(SS[i], SSL[i], sw && WIT[i], ht); N_IN++; }
        if (sw) {
            for (uint64_t i = 0; i < nin; i++) {
                uint64_t ni; if (!cs(&p, e, &ni)) return 0;
                const uint8_t *lastw = NULL; size_t lastl = 0;
                for (uint64_t k = 0; k < ni; k++) {
                    uint64_t il; if (!cs(&p, e, &il) || (uint64_t)(e - p) < il) return 0;
                    if (t > 0) { if (valid_pk(p, il)) cand_h160(p, il, 4 | 1, ht); }
                    lastw = p; lastl = il; p += il;
                }
                if (t > 0 && ni >= 1 && lastw && lastl) {
                    cand_sha(lastw, lastl, ht);
                    if (ni >= 2) interior_keys(lastw, lastl, 4, ht);
                }
            }
        }
        if (e - p < 4) return 0;
        p += 4;
    }
    return p == e ? 1 : 0;
}
static size_t rdall(void *buf, size_t n) { size_t got = 0; while (got < n) { size_t r = fread((uint8_t *)buf + got, 1, n - got, stdin); if (!r) break; got += r; } return got; }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: keytool blocks|h160|h160x|check-addr\n"); return 1; }
    static char ib[1 << 22], ob[1 << 22]; setvbuf(stdin, ib, _IOFBF, sizeof ib); setvbuf(stdout, ob, _IOFBF, sizeof ob);
    if (!strcmp(argv[1], "h160")) {
        uint8_t h[20], o[16]; uint64_t n = 0;
        while (rdall(h, 20) == 20) { key8_of(A_PKH, h, o); key8_of(A_WPKH, h, o + 8); fwrite(o, 1, 16, stdout); n++; }
        fflush(stdout); fprintf(stderr, "DONE hashes=%llu\n", (unsigned long long)n); return ferror(stdout) ? 2 : 0;
    }
    if (!strcmp(argv[1], "h160x")) {            /* the third form: the P2SH address of the script 0x00 0x14 <hash> */
        uint8_t h[20], o[24], rs[22] = {0x00, 0x14}, sh[20]; uint64_t n = 0;
        while (rdall(h, 20) == 20) {
            key8_of(A_PKH, h, o); key8_of(A_WPKH, h, o + 8); memcpy(rs + 2, h, 20); hash160(rs, 22, sh); key8_of(A_SH, sh, o + 16);
            fwrite(o, 1, 24, stdout); n++;
        }
        fflush(stdout); fprintf(stderr, "DONE hashes=%llu\n", (unsigned long long)n); return ferror(stdout) ? 2 : 0;
    }
    if (!strcmp(argv[1], "check-addr")) {
        uint8_t r[112], k[8]; uint64_t n = 0, bad = 0, by[16] = {0};
        while (rdall(r, 112) == 112) {
            int cat = r[0]; if (cat < 5 || cat > 8) { bad++; n++; continue; }
            key8_of(cat, r + 8, k); if (memcmp(k, r + 40, 8)) bad++;
            by[cat]++; n++;
        }
        printf("records=%llu mismatches=%llu p2pkh=%llu p2sh=%llu p2wpkh=%llu p2wsh=%llu\n", (unsigned long long)n, (unsigned long long)bad,
               (unsigned long long)by[5], (unsigned long long)by[6], (unsigned long long)by[7], (unsigned long long)by[8]);
        return bad ? 3 : 0;
    }
    if (strcmp(argv[1], "blocks")) { fprintf(stderr, "unknown mode\n"); return 1; }
    DC = calloc(DCM + 1, 8); if (!DC) die("cache alloc");
    const size_t MAXB = 8u << 20; uint8_t *buf = malloc(MAXB); if (!buf) die("buf");
    uint32_t hd[2]; uint64_t nb = 0, bytes = 0; uint32_t lo = UINT32_MAX, hi = 0;
    for (;;) {
        size_t g = rdall(hd, 8); if (g == 0) break;
        if (g != 8) die("short block header in the stream");
        if (hd[1] > MAXB) die("block too large");
        if (rdall(buf, hd[1]) != hd[1]) die("short block in the stream");
        if (parse_block(buf, hd[1], hd[0]) != 1) { fprintf(stderr, "FATAL: block %u was not read to its end\n", hd[0]); return 3; }
        nb++; bytes += hd[1]; if (hd[0] < lo) lo = hd[0]; if (hd[0] > hi) hi = hd[0];
    }
    fflush(stdout); if (ferror(stdout)) die("write");
    fprintf(stderr, "DONE blocks=%llu heights %u..%u bytes=%llu tx=%llu inputs=%llu candidates=%llu output_keys=%llu records=%llu dedup=%llu\n",
            (unsigned long long)nb, lo, hi, (unsigned long long)bytes, (unsigned long long)N_TX, (unsigned long long)N_IN,
            (unsigned long long)N_CAND, (unsigned long long)N_OUTKEY, (unsigned long long)N_REC, (unsigned long long)N_DEDUP);
    return 0;
}
