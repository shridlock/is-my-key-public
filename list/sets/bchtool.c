/* bchtool.c - keys and scripts that Bitcoin Cash blocks show, as 20-byte hashes with a class and the block height.
 * The block parser is the one of keytool.c. Bitcoin Cash has no SegWit, so a transaction is read in the old form only.
 *
 *   bchtool blocks WATCH.bin HITS.bin PAIRS_FROM PAIRS.bin < stream > records
 *     stream   blocks, each as u32 height | u32 size | raw block (little-endian)
 *     records  26 bytes each: class (1) | hash (20) | height (u32) | flag (1)
 *     WATCH    sorted outpoints to look for among the inputs, 36 bytes each: txid as it stands in a transaction (32) | vout (u32)
 *     HITS     one record of 72 bytes for every input that spends a watched outpoint: outpoint (36) | height (u32) | txid of the spender (32)
 *     PAIRS    for blocks above PAIRS_FROM, every input of class 0 or 8: txid of the spender (32) | class (1) | hash (20)
 *   bchtool check < blocks-stream   only reads every block to its last byte and prints the counts
 *
 * Classes. Nothing here knows which output an input spends, only what the input itself shows.
 *   0  spend of an ordinary address: the input is exactly a signature and a public key. hash = HASH160 of the key
 *   8  spend of a script address: the last push of a push-only input is taken as the script. hash = HASH160 of the script
 *        flag 1: the script is a SegWit wrapper of a key hash (0014 + 20 bytes), flag 2: of a script hash (0020 + 32 bytes)
 *   10 the key hash named by a wrapper of flag 1. The key itself is NOT shown
 *   1  a public key shown another way in an input: flag 0 inside a script of class 8, flag 1 pushed in an input of another form
 *   3  a public key in an output script: flag 1 pay to public key, flag 2 bare multisig, flag 4 after OP_RETURN, flag 0 any other script
 *        flag 8: the last push looks like a signature (spend of pay to public key or of a bare multisig), so most likely no script at all
 * A push counts as a public key when it has the form of one AND is a point of the curve, so a 65-byte Schnorr signature is not taken for a key.
 * Build: gcc -O2 -Wall -Wno-deprecated-declarations -static -I.. -o bchtool bchtool.c -lcrypto   (common.h is one folder up) */
#include "common.h"
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/bn.h>

static EC_GROUP *G; static BN_CTX *BNC; static EC_POINT *PT;
static int real_pk(const uint8_t *d, size_t n) {
    if (!valid_pk(d, n)) return 0;
    if (d[0] == 6 || d[0] == 7) { uint8_t t[65]; memcpy(t, d, 65); t[0] = 4; return EC_POINT_oct2point(G, PT, t, 65, BNC) == 1; }
    return EC_POINT_oct2point(G, PT, d, n, BNC) == 1;
}
static FILE *FHIT, *FPAIR; static uint8_t *WATCH; static size_t NW; static uint32_t PAIRS_FROM = UINT32_MAX;
static uint64_t N_REC, N_IN, N_TX, N_HIT, N_C[16], N_TOKEN_OUT, N_PAIR;
static uint8_t CUR_TXID[32];
static void rec(uint8_t cls, const uint8_t *h20, uint32_t ht, uint8_t flag) {
    uint8_t r[26]; r[0] = cls; memcpy(r + 1, h20, 20); memcpy(r + 21, &ht, 4); r[25] = flag;
    fwrite(r, 1, 26, stdout); N_REC++; N_C[cls & 15]++;
    if ((cls == 0 || cls == 8) && ht > PAIRS_FROM && FPAIR) { fwrite(CUR_TXID, 1, 32, FPAIR); fwrite(r, 1, 21, FPAIR); N_PAIR++; }
}
static void key(uint8_t cls, const uint8_t *pk, size_t n, uint32_t ht, uint8_t flag) { uint8_t h[20]; hash160(pk, n, h); rec(cls, h, ht, flag); }
/* a DER signature with its hash type byte, or a Schnorr signature of 64 bytes with one */
static int looks_like_sig(const uint8_t *d, size_t n) {
    if (n == 65 || n == 64) return 1;
    return n >= 9 && n <= 73 && d[0] == 0x30 && (size_t)d[1] + 3 == n && d[2] == 0x02;
}
#define MAXPUSH 64
static const uint8_t NUMS[17] = {0x81, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
static void do_scriptsig(const uint8_t *s, size_t n, uint32_t ht) {
    size_t i = 0; uint8_t op; const uint8_t *d; size_t dl; int pushonly = 1, np = 0, total = 0;
    const uint8_t *P[MAXPUSH]; size_t PL[MAXPUSH]; const uint8_t *last = NULL; size_t lastl = 0;
    while (i < n) {
        if (!getop(s, n, &i, &op, &d, &dl)) { pushonly = 0; break; }
        if (op > 0x60) pushonly = 0;
        if (op <= 0x4e) { total++; if (d && dl) { if (np < MAXPUSH) { P[np] = d; PL[np] = dl; np++; } last = d; lastl = dl; } else { last = NULL; lastl = 0; } }
        else if (op == 0x4f || (op >= 0x51 && op <= 0x60)) { total++; last = &NUMS[op == 0x4f ? 0 : op - 0x50]; lastl = 1; }   /* OP_1NEGATE and OP_1..OP_16 put one byte on the stack: it can be the script */
    }
    if (pushonly && total == 2 && np == 2 && real_pk(P[1], PL[1]) && looks_like_sig(P[0], PL[0])) { key(0, P[1], PL[1], ht, 0); return; }
    int redeem = pushonly && last && lastl && np < MAXPUSH + 1;
    for (int k = 0; k < np; k++) {
        if (redeem && P[k] == last) continue;
        if (real_pk(P[k], PL[k])) key(1, P[k], PL[k], ht, 1);
    }
    if (!redeem) return;
    if (real_pk(last, lastl)) { key(1, last, lastl, ht, 1); return; }
    if (looks_like_sig(last, lastl)) { N_C[7]++; key(8, last, lastl, ht, 8); return; }   /* kept with a flag: a script of this shape is next to impossible, but it is not dropped */
    uint8_t flag = 0;
    if (lastl == 22 && last[0] == 0 && last[1] == 0x14) flag = 1;
    else if (lastl == 34 && last[0] == 0 && last[1] == 0x20) flag = 2;
    key(8, last, lastl, ht, flag);
    if (flag == 1) rec(10, last + 2, ht, 0);
    if (flag == 0) { size_t j = 0; while (getop(last, lastl, &j, &op, &d, &dl)) if (real_pk(d, dl)) key(1, d, dl, ht, 0); }
}
static void do_output(const uint8_t *s, size_t n, uint32_t ht) {
    if (n == 0) return;
    if (s[0] == 0xef) { N_TOKEN_OUT++; return; }                                              /* token data in front of the script */
    if (n == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) return;
    if (n == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87) return;
    if (n == 35 && s[0] == 0xaa && s[1] == 0x20 && s[34] == 0x87) return;                    /* script address with a 32-byte hash */
    uint8_t flag = 0; int m, nn, nk; const uint8_t *keys[20]; size_t kl[20];
    if ((n == 35 && s[0] == 0x21 && s[34] == 0xac) || (n == 67 && s[0] == 0x41 && s[66] == 0xac)) flag = 1;
    else if (match_multisig(s, n, &m, &nn, keys, kl, 20, &nk)) flag = 2;
    else if (s[0] == 0x6a) flag = 4;
    size_t i = 0; uint8_t op; const uint8_t *d; size_t dl;
    while (getop(s, n, &i, &op, &d, &dl)) if (real_pk(d, dl)) key(3, d, dl, ht, flag);
}
static int cs(const uint8_t **p, const uint8_t *e, uint64_t *v) {
    if (*p >= e) return 0;
    uint8_t b = *(*p)++;
    if (b < 253) { *v = b; return 1; }
    int L = b == 253 ? 2 : b == 254 ? 4 : 8; if (e - *p < L) return 0;
    uint64_t x = 0; memcpy(&x, *p, L); *p += L; *v = x; return 1;
}
static int watched(const uint8_t *op36) {
    size_t lo = 0, hi = NW;
    while (lo < hi) { size_t mid = (lo + hi) / 2; int c = memcmp(WATCH + 36 * mid, op36, 36); if (!c) return 1; if (c < 0) lo = mid + 1; else hi = mid; }
    return 0;
}
#define MAXIN 2000000
static const uint8_t *SSIG[MAXIN], *OP[MAXIN]; static size_t SLEN[MAXIN];
static int parse_block(const uint8_t *b, size_t n, uint32_t ht) {
    const uint8_t *p = b + 80, *e = b + n; uint64_t ntx;
    if (n < 81 || !cs(&p, e, &ntx)) return 0;
    for (uint64_t t = 0; t < ntx; t++) {
        const uint8_t *tx0 = p;
        if (e - p < 4) return 0;
        p += 4;
        uint64_t nin; if (!cs(&p, e, &nin) || nin > MAXIN) return 0;
        for (uint64_t i = 0; i < nin; i++) {
            if (e - p < 36) return 0;
            OP[i] = p; p += 36;
            uint64_t sl; if (!cs(&p, e, &sl) || (uint64_t)(e - p) < sl) return 0;
            SSIG[i] = p; SLEN[i] = sl; p += sl;
            if (e - p < 4) return 0;
            p += 4;
        }
        uint64_t nout; if (!cs(&p, e, &nout)) return 0;
        const uint8_t *outs = p;
        for (uint64_t o = 0; o < nout; o++) {
            if (e - p < 8) return 0;
            p += 8;
            uint64_t sl; if (!cs(&p, e, &sl) || (uint64_t)(e - p) < sl) return 0;
            p += sl;
        }
        if (e - p < 4) return 0;
        p += 4;
        sha256d(tx0, (size_t)(p - tx0), CUR_TXID);
        const uint8_t *q = outs;
        for (uint64_t o = 0; o < nout; o++) { q += 8; uint64_t sl; cs(&q, e, &sl); do_output(q, sl, ht); q += sl; }
        N_TX++;
        if (t > 0) for (uint64_t i = 0; i < nin; i++) {
            do_scriptsig(SSIG[i], SLEN[i], ht); N_IN++;
            if (NW && watched(OP[i])) { fwrite(OP[i], 1, 36, FHIT); fwrite(&ht, 1, 4, FHIT); fwrite(CUR_TXID, 1, 32, FHIT); N_HIT++; }
        }
    }
    return p == e ? 1 : 0;
}
static size_t rdall(void *buf, size_t n) { size_t got = 0; while (got < n) { size_t r = fread((uint8_t *)buf + got, 1, n - got, stdin); if (!r) break; got += r; } return got; }

int main(int argc, char **argv) {
    int check = argc >= 2 && !strcmp(argv[1], "check");
    if (!check && (argc < 6 || strcmp(argv[1], "blocks"))) { fprintf(stderr, "usage: bchtool blocks WATCH.bin HITS.bin PAIRS_FROM PAIRS.bin | bchtool check\n"); return 1; }
    G = EC_GROUP_new_by_curve_name(NID_secp256k1); BNC = BN_CTX_new(); PT = EC_POINT_new(G); if (!G || !BNC || !PT) die("curve");
    static char ib[1 << 22], ob[1 << 22]; setvbuf(stdin, ib, _IOFBF, sizeof ib);
    if (check) { if (!freopen("/dev/null", "wb", stdout)) die("null"); }
    else {
        FILE *f = fopen(argv[2], "rb"); if (!f) die("open watch");
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET); if (sz % 36) die("watch size");
        NW = (size_t)sz / 36; WATCH = malloc(sz ? sz : 1); if (!WATCH || fread(WATCH, 1, sz, f) != (size_t)sz) die("read watch"); fclose(f);
        for (size_t i = 1; i < NW; i++) if (memcmp(WATCH + 36 * (i - 1), WATCH + 36 * i, 36) >= 0) die("watch is not sorted");
        FHIT = fopen(argv[3], "ab"); if (!FHIT) die("open hits");
        PAIRS_FROM = (uint32_t)strtoul(argv[4], NULL, 10); FPAIR = fopen(argv[5], "ab"); if (!FPAIR) die("open pairs");
    }
    setvbuf(stdout, ob, _IOFBF, sizeof ob);
    const size_t MAXB = 256u << 20; uint8_t *buf = malloc(MAXB); if (!buf) die("buf");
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
    if (FHIT && fclose(FHIT)) die("write hits");
    if (FPAIR && fclose(FPAIR)) die("write pairs");
    fprintf(stderr, "DONE blocks=%llu heights %u..%u bytes=%llu tx=%llu inputs=%llu records=%llu c0=%llu c8=%llu c10=%llu c1=%llu c3=%llu sig_only=%llu token_outputs=%llu hits=%llu pairs=%llu\n",
            (unsigned long long)nb, lo, hi, (unsigned long long)bytes, (unsigned long long)N_TX, (unsigned long long)N_IN, (unsigned long long)N_REC,
            (unsigned long long)N_C[0], (unsigned long long)N_C[8], (unsigned long long)N_C[10], (unsigned long long)N_C[1], (unsigned long long)N_C[3],
            (unsigned long long)N_C[7], (unsigned long long)N_TOKEN_OUT, (unsigned long long)N_HIT, (unsigned long long)N_PAIR);
    return 0;
}
