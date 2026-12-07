/* addrtab.c - the snapshot by address: the P2PKH/P2SH/P2WPKH/P2WSH outputs of hashrec.bin (written by dumpscan)
 * are grouped by (kind, hash); for each address the address text is built (base58check / bech32)
 * and its fingerprint = the first 8 bytes of SHA256(address text) (a query on a public dataset takes the same SUBSTR(SHA256(a),1,8)).
 * Build: gcc -O2 -Wall -Wno-deprecated-declarations -static -o addrtab addrtab.c -lcrypto
 * Run: addrtab <hashrec.bin> <tmpdir> <outdir> <main|regtest> <t1> <t2>
 *   t1, t2 - height thresholds, "at or below" (t1 = tip - 525,600 for "ten years or more", t2 = 100,000).
 * Output: addr.bin - records of 112 bytes (see struct arec), keys.bin - the 8 bytes of the fingerprint for each address,
 *         addrtab_meta.tsv - totals (addresses, outputs, sums by kind) to compare with summary.tsv of dumpscan. */
#include "common.h"
#include <sys/stat.h>
#include <errno.h>
#include <unistd.h>
enum { C_P2PKH = 5, C_P2SH = 6, C_P2WPKH = 7, C_P2WSH = 8 };
#pragma pack(push, 1)
typedef struct { uint8_t cat; uint8_t h[32]; uint64_t v; uint32_t ht; uint8_t cb; } hrec;            /* 46 bytes */
typedef struct {
    uint8_t cat; uint8_t pad[7];
    uint8_t h[32];
    uint8_t key8[8];
    uint64_t sats, sats_cb, sats_t1, sats_t2;
    uint32_t n, n_cb, n_t1, n_t2, min_ht, max_ht;
    uint8_t pad2[8];
} arec;                                                                                            /* 112 bytes */
#pragma pack(pop)
static const char *B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static int b58check(uint8_t ver, const uint8_t *h20, char *out) {
    uint8_t buf[25]; buf[0] = ver; memcpy(buf + 1, h20, 20); uint8_t c[32]; sha256d(buf, 21, c); memcpy(buf + 21, c, 4);
    uint8_t tmp[40]; int len = 0;                       /* the number in base58, low digits first */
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
static int bech32_v0(const char *hrp, const uint8_t *prog, int plen, char *out) {   /* BIP173, version 0 only */
    uint8_t d[100]; int dn = 0; d[dn++] = 0;
    uint32_t acc = 0; int bits = 0;
    for (int i = 0; i < plen; i++) { acc = (acc << 8) | prog[i]; bits += 8; while (bits >= 5) { bits -= 5; d[dn++] = (acc >> bits) & 31; } }
    if (bits) d[dn++] = (acc << (5 - bits)) & 31;
    int hl = (int)strlen(hrp); uint8_t e[200]; int en = 0;
    for (int i = 0; i < hl; i++) e[en++] = hrp[i] >> 5;
    e[en++] = 0;
    for (int i = 0; i < hl; i++) e[en++] = hrp[i] & 31;
    for (int i = 0; i < dn; i++) e[en++] = d[i];
    for (int i = 0; i < 6; i++) e[en++] = 0;
    uint32_t pm = polymod(e, en) ^ 1;                    /* bech32 (not bech32m) */
    int o = 0; for (int i = 0; i < hl; i++) out[o++] = hrp[i]; out[o++] = '1';
    for (int i = 0; i < dn; i++) out[o++] = B32[d[i]];
    for (int i = 0; i < 6; i++) out[o++] = B32[(pm >> (5 * (5 - i))) & 31];
    out[o] = 0; return o;
}
static int cmp_hrec(const void *a, const void *b) {
    const hrec *x = a, *y = b; int c = memcmp(x->h, y->h, 32); if (c) return c; return (int)x->cat - (int)y->cat;
}
int main(int argc, char **argv) {
    if (argc < 7) { fprintf(stderr, "usage: addrtab <hashrec.bin> <tmpdir> <outdir> <main|regtest> <t1> <t2>\n"); return 1; }
    int main_net = !strcmp(argv[4], "main"); uint32_t T1 = (uint32_t)atol(argv[5]), T2 = (uint32_t)atol(argv[6]);
    const char *hrp = main_net ? "bc" : "bcrt"; uint8_t vpkh = main_net ? 0x00 : 0x6f, vsh = main_net ? 0x05 : 0xc4;
    mkdir(argv[2], 0775); mkdir(argv[3], 0775);
    char p[4096];
    /* pass 1: split into 256 parts by the first byte of the hash */
    FILE *in = fopen(argv[1], "rb"); if (!in) die("open hashrec");
    static char ib[1 << 24]; setvbuf(in, ib, _IOFBF, sizeof ib);
    FILE *part[256]; static char pb[256][1 << 16];
    for (int i = 0; i < 256; i++) { snprintf(p, sizeof p, "%s/p%03d.bin", argv[2], i); part[i] = fopen(p, "wb"); if (!part[i]) die("open part"); setvbuf(part[i], pb[i], _IOFBF, sizeof pb[i]); }
    hrec r; uint64_t nin = 0, cnt_in[16] = {0}, sats_in[16] = {0};
    while (fread(&r, sizeof r, 1, in) == 1) {
        if (r.cat != C_P2PKH && r.cat != C_P2SH && r.cat != C_P2WPKH && r.cat != C_P2WSH) die("bad cat in hashrec");
        fwrite(&r, sizeof r, 1, part[r.h[0]]); nin++; cnt_in[r.cat]++; sats_in[r.cat] += r.v;
    }
    fclose(in); for (int i = 0; i < 256; i++) fclose(part[i]);
    fprintf(stderr, "pass1: records=%llu\n", (unsigned long long)nin);
    /* pass 2: sort a part, one row per address */
    snprintf(p, sizeof p, "%s/addr.bin", argv[3]); FILE *fa = fopen(p, "wb"); if (!fa) die("open addr.bin");
    snprintf(p, sizeof p, "%s/keys.bin", argv[3]); FILE *fk = fopen(p, "wb"); if (!fk) die("open keys.bin");
    static char ab[1 << 22], kb[1 << 20]; setvbuf(fa, ab, _IOFBF, sizeof ab); setvbuf(fk, kb, _IOFBF, sizeof kb);
    uint64_t naddr[16] = {0}, nout[16] = {0}, sats[16] = {0}, xform = 0;
    hrec *A = NULL; size_t cap = 0;
    for (int i = 0; i < 256; i++) {
        snprintf(p, sizeof p, "%s/p%03d.bin", argv[2], i); FILE *f = fopen(p, "rb"); if (!f) die("reopen part");
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET); size_t n = (size_t)sz / sizeof(hrec);
        if (n > cap) { cap = n; A = realloc(A, cap * sizeof(hrec)); if (!A) die("alloc part"); }
        if (n && fread(A, sizeof(hrec), n, f) != n) die("read part"); fclose(f); unlink(p);
        qsort(A, n, sizeof(hrec), cmp_hrec);
        size_t j = 0;
        while (j < n) {
            size_t k = j; arec o; memset(&o, 0, sizeof o); o.cat = A[j].cat; memcpy(o.h, A[j].h, 32); o.min_ht = UINT32_MAX;
            while (k < n && A[k].cat == A[j].cat && !memcmp(A[k].h, A[j].h, 32)) {
                o.n++; o.sats += A[k].v; if (A[k].cb) { o.n_cb++; o.sats_cb += A[k].v; }
                if (A[k].ht <= T1) { o.n_t1++; o.sats_t1 += A[k].v; }
                if (A[k].ht <= T2) { o.n_t2++; o.sats_t2 += A[k].v; }
                if (A[k].ht < o.min_ht) o.min_ht = A[k].ht; if (A[k].ht > o.max_ht) o.max_ht = A[k].ht;
                k++;
            }
            if (k < n && !memcmp(A[k].h, A[j].h, 32)) xform++;      /* the same hash under another kind (P2PKH and P2WPKH of one key) */
            char s[100]; int sl;
            if (o.cat == C_P2PKH) sl = b58check(vpkh, o.h, s);
            else if (o.cat == C_P2SH) sl = b58check(vsh, o.h, s);
            else if (o.cat == C_P2WPKH) sl = bech32_v0(hrp, o.h, 20, s);
            else sl = bech32_v0(hrp, o.h, 32, s);
            uint8_t hh[32]; SHA256((const uint8_t *)s, (size_t)sl, hh); memcpy(o.key8, hh, 8);
            fwrite(&o, sizeof o, 1, fa); fwrite(o.key8, 8, 1, fk);
            naddr[o.cat]++; nout[o.cat] += o.n; sats[o.cat] += o.sats;
            j = k;
        }
    }
    fclose(fa); fclose(fk); free(A);
    snprintf(p, sizeof p, "%s/addrtab_meta.tsv", argv[3]); FILE *fm = fopen(p, "w"); if (!fm) die("open meta");
    fprintf(fm, "cat\taddresses\toutputs\tsats\toutputs_in\tsats_in\n");
    const char *nm[16] = {0}; nm[C_P2PKH] = "p2pkh"; nm[C_P2SH] = "p2sh"; nm[C_P2WPKH] = "p2wpkh"; nm[C_P2WSH] = "p2wsh";
    for (int c = 5; c <= 8; c++) fprintf(fm, "%s\t%llu\t%llu\t%llu\t%llu\t%llu\n", nm[c], (unsigned long long)naddr[c], (unsigned long long)nout[c], (unsigned long long)sats[c], (unsigned long long)cnt_in[c], (unsigned long long)sats_in[c]);
    fprintf(fm, "same_hash_other_type_pairs\t%llu\nt1\t%u\nt2\t%u\nnet\t%s\nrecord_bytes\t%zu\n", (unsigned long long)xform, T1, T2, argv[4], sizeof(arec));
    fclose(fm);
    fprintf(stderr, "done: addresses p2pkh=%llu p2sh=%llu p2wpkh=%llu p2wsh=%llu, same-hash pairs=%llu\n", (unsigned long long)naddr[5], (unsigned long long)naddr[6], (unsigned long long)naddr[7], (unsigned long long)naddr[8], (unsigned long long)xform);
    for (int c = 5; c <= 8; c++) if (nout[c] != cnt_in[c] || sats[c] != sats_in[c]) { fprintf(stderr, "MISMATCH totals cat %d\n", c); return 3; }
    return 0;
}
