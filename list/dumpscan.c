/* dumpscan.c - reads a snapshot of the set of unspent outputs (bitcoin-cli dumptxoutset, Core v31, metadata format v2)
 * and puts every unspent output into a category by the kind of its scriptPubKey.
 * Format (src/rpc/blockchain.cpp WriteUTXOSnapshot, src/node/utxo_snapshot.h, src/compressor.*):
 *   'utxo' 0xff | u16 version=2 | 4 bytes of network magic | 32 bytes hash of the base block | u64 number of coins
 *   then groups by txid: 32 bytes txid | CompactSize n | n x (CompactSize vout | Coin)
 *   Coin = VARINT(height*2+coinbase) | VARINT(compressed amount) | compressed script (0..5 special, otherwise len+6)
 * Build: gcc -O2 -Wall -Wno-deprecated-declarations -static -o dumpscan dumpscan.c -lcrypto
 * Run: dumpscan <utxo.dat> <outdir> <base_height> [name:height ...] [bloom=LOGM:K]
 *   Thresholds "height <= X" are counted exactly for each category (for example t10:447xxx, y2010:100410).
 * Self-check: hash_serialized_3 is computed again from the full outputs as restored (as Core does,
 *   kernel/coinstats.cpp TxOutSer: outpoint | u32 height*2+cb | CTxOut; inside a txid by rising vout;
 *   double SHA256) - if it equals txoutset_hash of dumptxoutset, the file was read right to the byte. */
#include "common.h"
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/bn.h>
#include <sys/stat.h>

enum { C_P2PK_C, C_P2PK_U, C_P2PK_RAW, C_MS, C_P2TR, C_P2PKH, C_P2SH, C_P2WPKH, C_P2WSH,
       C_P2A, C_WIT_OTHER, C_OPRET, C_EMPTY, C_NONSTD_PK, C_NONSTD, NCAT };
static const char *CN[NCAT] = {"p2pk_compressed","p2pk_uncompressed","p2pk_raw_invalid_or_hybrid","bare_multisig",
  "p2tr","p2pkh","p2sh","p2wpkh","p2wsh","p2a_anchor","witness_other","op_return","empty","nonstandard_with_pubkey","nonstandard"};

#define MAXT 8
static int NT = 0; static char TNAME[MAXT][32]; static uint32_t TH[MAXT];
static uint64_t CNT[NCAT], SUM[NCAT], CNT_CB[NCAT], SUM_CB[NCAT], CNT_T[NCAT][MAXT], SUM_T[NCAT][MAXT];
#define NB 1100
static uint64_t HCNT[NCAT][NB], HSUM[NCAT][NB];
static uint64_t MS_MN[21][21];   /* bare multisig: the number of outputs by m-of-n */
static uint64_t MS_MN_SUM[21][21];
static uint64_t WIT_VER_CNT[17], WIT_VER_SUM[17];

static FILE *IN; static uint64_t POS = 0;
static void rd(void *p, size_t n) { if (fread(p, 1, n, IN) != n) { fprintf(stderr, "short read at %llu\n", (unsigned long long)POS); exit(2); } POS += n; }
static inline uint8_t rb(void) { int c = getc_unlocked(IN); if (c == EOF) { fprintf(stderr, "EOF at %llu\n", (unsigned long long)POS); exit(2); } POS++; return (uint8_t)c; }
static uint64_t rcs(void) { uint8_t b = rb(); if (b < 253) return b; if (b == 253) { uint16_t v; rd(&v, 2); return v; } if (b == 254) { uint32_t v; rd(&v, 4); return v; } uint64_t v; rd(&v, 8); return v; }
static uint64_t rvi(void) { uint64_t n = 0; for (int g = 0; g < 10; g++) { uint8_t b = rb(); n = (n << 7) | (b & 0x7f); if (b & 0x80) n++; else return n; } die("varint too long"); return 0; }
static uint64_t decompress_amount(uint64_t x) {
    if (x == 0) return 0;
    x--; int e = x % 10; x /= 10; uint64_t n = 0;
    if (e < 9) { int d = (x % 9) + 1; x /= 9; n = x * 10 + d; } else { n = x + 1; }
    while (e) { n *= 10; e--; }
    return n;
}
static void hexrev(const uint8_t *b, int n, char *out) { for (int i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[n - 1 - i]); }
static void hexfwd(const uint8_t *b, size_t n, char *out) { for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]); out[2 * n] = 0; }

static EC_GROUP *G; static BN_CTX *BNC;
/* 33 bytes (02/03 || x) -> 65 bytes 04||x||y; 1 = ok */
static int decompress_pk(const uint8_t in33[33], uint8_t out65[65]) {
    EC_POINT *P = EC_POINT_new(G); int ok = 0;
    if (EC_POINT_oct2point(G, P, in33, 33, BNC) == 1 && EC_POINT_point2oct(G, P, POINT_CONVERSION_UNCOMPRESSED, out65, 65, BNC) == 65) ok = 1;
    EC_POINT_free(P); return ok;
}

/* output files */
static FILE *FHASH, *FPK, *FVIS, *FSAMPLE, *FEX;
static int EXN[NCAT];
#define NSAMPLE 3000
typedef struct { uint8_t txid[32]; uint32_t vout; uint64_t v; uint32_t ht; uint8_t cb; uint8_t cat; uint16_t slen; uint8_t s[200]; } samp_t;
static samp_t SAMP[NSAMPLE]; static uint64_t NSEEN = 0, RNG = 0x9e3779b97f4a7c15ULL;
static inline uint64_t xrand(void) { RNG ^= RNG << 13; RNG ^= RNG >> 7; RNG ^= RNG << 17; return RNG; }

static bloom_t BL; static int USE_BLOOM = 0;
static SHA256_CTX HS;                          /* the running hash_serialized_3 */
typedef struct { uint32_t vout; size_t off, len; } gi_t;
static uint8_t *GB = NULL; static size_t GBN = 0, GBC = 0; static gi_t *GI = NULL; static size_t GIN = 0, GIC = 0;
static int cmp_gi(const void *a, const void *b) { uint32_t x = ((const gi_t *)a)->vout, y = ((const gi_t *)b)->vout; return x < y ? -1 : x > y; }
static void grp_add(const uint8_t *txid, uint32_t vout, uint32_t code, uint64_t v, const uint8_t *scr, size_t sl) {
    size_t need = 32 + 4 + 4 + 8 + 9 + sl;
    if (GBN + need > GBC) { GBC = (GBN + need) * 2; GB = realloc(GB, GBC); if (!GB) die("grp alloc"); }
    if (GIN == GIC) { GIC = GIC ? GIC * 2 : 1024; GI = realloc(GI, GIC * sizeof(gi_t)); if (!GI) die("gi alloc"); }
    uint8_t *q = GB + GBN; size_t o = 0;
    memcpy(q + o, txid, 32); o += 32; memcpy(q + o, &vout, 4); o += 4; memcpy(q + o, &code, 4); o += 4; memcpy(q + o, &v, 8); o += 8;
    if (sl < 253) q[o++] = (uint8_t)sl; else { q[o++] = 253; uint16_t s16 = (uint16_t)sl; memcpy(q + o, &s16, 2); o += 2; }
    memcpy(q + o, scr, sl); o += sl;
    GI[GIN].vout = vout; GI[GIN].off = GBN; GI[GIN].len = o; GIN++; GBN += o;
}
static uint64_t GRP_UNSORTED = 0;
static void grp_flush(void) {
    int sorted = 1; for (size_t i = 1; i < GIN; i++) if (GI[i].vout < GI[i - 1].vout) { sorted = 0; break; }
    if (!sorted) { qsort(GI, GIN, sizeof(gi_t), cmp_gi); GRP_UNSORTED++; }
    for (size_t i = 0; i < GIN; i++) SHA256_Update(&HS, GB + GI[i].off, GI[i].len);
    GIN = 0; GBN = 0;
}
static uint64_t PKC_INVALID = 0, PKC_INVALID_SATS = 0;   /* compressed P2PK whose x is not on the curve (cannot be spent) */

static void emit_hash(uint8_t cat, const uint8_t *h, int hl, uint64_t v, uint32_t ht, uint8_t cb) {
    uint8_t rec[46]; memset(rec, 0, 46);
    rec[0] = cat; memcpy(rec + 1, h, hl); memcpy(rec + 33, &v, 8); memcpy(rec + 41, &ht, 4); rec[45] = cb;
    fwrite(rec, 1, 46, FHASH);
    if (USE_BLOOM) bloom_add(&BL, h);
}
static void emit_vis(uint8_t src, const uint8_t *pk, size_t n) { uint8_t rec[21]; rec[0] = src; hash160(pk, n, rec + 1); fwrite(rec, 1, 21, FVIS); }
static void emit_pk(uint8_t cat, const uint8_t *k, int kl, uint64_t v, uint32_t ht, uint8_t cb) {
    uint8_t rec[80]; memset(rec, 0, 80); rec[0] = cat; rec[1] = (uint8_t)kl; memcpy(rec + 2, k, kl);
    memcpy(rec + 67, &v, 8); memcpy(rec + 75, &ht, 4); rec[79] = cb; fwrite(rec, 1, 80, FPK);
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: dumpscan <utxo.dat> <outdir> <base_height> [name:height ...] [bloom=LOGM:K]\n"); return 1; }
    const char *outdir = argv[2]; uint32_t base_h = (uint32_t)atol(argv[3]);
    int bl_logm = 0, bl_k = 0;
    for (int a = 4; a < argc; a++) {
        if (!strncmp(argv[a], "bloom=", 6)) { if (sscanf(argv[a] + 6, "%d:%d", &bl_logm, &bl_k) != 2) die("bad bloom arg"); continue; }
        char *c = strchr(argv[a], ':'); if (!c || NT >= MAXT) die("bad threshold");
        int l = (int)(c - argv[a]); if (l > 31) l = 31; memcpy(TNAME[NT], argv[a], l); TNAME[NT][l] = 0; TH[NT] = (uint32_t)atol(c + 1); NT++;
    }
    if (bl_logm) { bloom_init(&BL, bl_logm, bl_k); USE_BLOOM = 1; }
    SHA256_Init(&HS);
    G = EC_GROUP_new_by_curve_name(NID_secp256k1); BNC = BN_CTX_new(); if (!G || !BNC) die("ec init");
    IN = fopen(argv[1], "rb"); if (!IN) die("open dump");
    static char iobuf[1 << 24]; setvbuf(IN, iobuf, _IOFBF, sizeof iobuf);
    mkdir(outdir, 0775);
    char p[4096];
#define OPENW(F, name) do { snprintf(p, sizeof p, "%s/%s", outdir, name); F = fopen(p, "wb"); if (!F) die("open out " name); } while (0)
    OPENW(FHASH, "hashrec.bin"); OPENW(FPK, "pkrec.bin"); OPENW(FVIS, "viskeys.bin"); OPENW(FSAMPLE, "sample.tsv"); OPENW(FEX, "examples.tsv");
    static char hb1[1 << 22], hb2[1 << 20]; setvbuf(FHASH, hb1, _IOFBF, sizeof hb1); setvbuf(FVIS, hb2, _IOFBF, sizeof hb2);

    /* metadata */
    uint8_t magic[5]; rd(magic, 5);
    if (memcmp(magic, "utxo\xff", 5)) die("bad snapshot magic");
    uint16_t ver; rd(&ver, 2); if (ver != 2) die("snapshot version != 2");
    uint8_t net[4]; rd(net, 4);
    uint8_t base[32]; rd(base, 32);
    uint64_t ncoins; rd(&ncoins, 8);
    char basehex[65]; hexrev(base, 32, basehex); basehex[64] = 0;
    fprintf(stderr, "meta: version=%u net=%02x%02x%02x%02x base=%s coins=%llu\n", ver, net[0], net[1], net[2], net[3], basehex, (unsigned long long)ncoins);

    /* the two duplicated coinbases of BIP30 and the coinbase of the first block: written here as they are shown, kept in chk[] in stored byte order (reversed) */
    const char *chk_hex[3] = {"d5d27987d2a3dfc724e359870c6644b40e497bdc0589a033220fe15429d88599",
                              "e3bf3d07d4b0375638d5f1db5255fe07ba2c4cb067cd81b84ee974b6585fb468",
                              "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"};
    uint8_t chk[3][32];
    for (int c = 0; c < 3; c++) for (int i = 0; i < 32; i++) { unsigned v; sscanf(chk_hex[c] + 2 * (31 - i), "%2x", &v); chk[c][i] = (uint8_t)v; }
    FILE *FCHK; OPENW(FCHK, "special_txids.tsv"); fprintf(FCHK, "txid\tvout\theight\tcoinbase\tsats\n");

    uint64_t got = 0, ngroups = 0, tot_sats = 0, max_ht = 0;
    uint8_t txid[32]; static uint8_t script[10050];
    while (got < ncoins) {
        rd(txid, 32); ngroups++;
        uint64_t n = rcs();
        if (n == 0 || n > 1000000) die("bad coin group size");
        int special = -1; for (int c = 0; c < 3; c++) if (!memcmp(txid, chk[c], 32)) special = c;
        for (uint64_t j = 0; j < n; j++) {
            uint64_t vout = rcs();
            uint64_t code = rvi(); uint32_t ht = (uint32_t)(code >> 1); uint8_t cb = code & 1;
            uint64_t v = decompress_amount(rvi());
            uint64_t ns = rvi(); size_t slen = 0; int cat = -1;
            uint8_t sp[33]; int stype = -1;
            if (ns < 6) {
                stype = (int)ns; int L = (ns < 2) ? 20 : 32; rd(sp + 1, L); sp[0] = (uint8_t)ns;
                if (ns == 0) cat = C_P2PKH; else if (ns == 1) cat = C_P2SH; else if (ns <= 3) cat = C_P2PK_C; else cat = C_P2PK_U;
            } else {
                slen = ns - 6;
                if (slen > 10000) { /* Core replaces such a script with OP_RETURN; these never get into the set */
                    for (size_t q = 0; q < slen; q++) { rb(); }
                    script[0] = 0x6a; slen = 1;
                } else if (slen) rd(script, slen);
            }
            if (cat < 0) {
                const uint8_t *s = script; int wv; const uint8_t *prog; size_t pl;
                if (slen == 0) cat = C_EMPTY;
                else if (s[0] == 0x6a) cat = C_OPRET;
                else if (witness_program(s, slen, &wv, &prog, &pl)) {
                    if (wv == 0 && pl == 20) cat = C_P2WPKH;
                    else if (wv == 0 && pl == 32) cat = C_P2WSH;
                    else if (wv == 1 && pl == 32) cat = C_P2TR;
                    else if (wv == 1 && pl == 2 && prog[0] == 0x4e && prog[1] == 0x73) cat = C_P2A;
                    else cat = C_WIT_OTHER;
                    if (cat == C_WIT_OTHER || cat == C_P2A) { WIT_VER_CNT[wv]++; WIT_VER_SUM[wv] += v; }
                }
                else if (slen == 67 && s[0] == 0x41 && s[66] == 0xac && valid_pk(s + 1, 65)) cat = C_P2PK_RAW;
                else if (slen == 35 && s[0] == 0x21 && s[34] == 0xac && valid_pk(s + 1, 33)) cat = C_P2PK_RAW;
                else if (slen == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) cat = C_P2PKH;
                else if (slen == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87) cat = C_P2SH;
                else {
                    int m, nn, nk; const uint8_t *keys[20]; size_t kl[20];
                    if (match_multisig(s, slen, &m, &nn, keys, kl, 20, &nk)) {
                        cat = C_MS; MS_MN[m][nn]++; MS_MN_SUM[m][nn] += v;
                        for (int q = 0; q < nk; q++) emit_vis(2, keys[q], kl[q]);
                    } else {
                        size_t i = 0; uint8_t op; const uint8_t *d; size_t dl; int haspk = 0;
                        while (getop(s, slen, &i, &op, &d, &dl)) if (valid_pk(d, dl)) { haspk = 1; emit_vis(3, d, dl); }
                        cat = haspk ? C_NONSTD_PK : C_NONSTD;
                    }
                }
            }
            /* records for the table of addresses and for keys */
            switch (cat) {
            case C_P2PKH: emit_hash(cat, stype == 0 ? sp + 1 : script + 3, 20, v, ht, cb); break;
            case C_P2SH:  emit_hash(cat, stype == 1 ? sp + 1 : script + 2, 20, v, ht, cb); break;
            case C_P2WPKH: emit_hash(cat, script + 2, 20, v, ht, cb); break;
            case C_P2WSH: emit_hash(cat, script + 2, 32, v, ht, cb); break;
            case C_P2PK_C: { uint8_t u65[65]; if (!decompress_pk(sp, u65)) { PKC_INVALID++; PKC_INVALID_SATS += v; }
                             emit_pk(cat, sp, 33, v, ht, cb); emit_vis(0, sp, 33); break; }
            case C_P2PK_U: { uint8_t c33[33], u65[65]; c33[0] = (uint8_t)(stype - 2); memcpy(c33 + 1, sp + 1, 32);
                             if (!decompress_pk(c33, u65)) die("decompress failed for P2PK_U");
                             emit_pk(cat, u65, 65, v, ht, cb); emit_vis(1, u65, 65); break; }
            case C_P2PK_RAW: emit_pk(cat, script + 1, (int)(slen - 2), v, ht, cb); emit_vis(4, script + 1, slen - 2); break;
            default: break;
            }
            /* totals */
            CNT[cat]++; SUM[cat] += v; if (cb) { CNT_CB[cat]++; SUM_CB[cat] += v; }
            for (int t = 0; t < NT; t++) if (ht <= TH[t]) { CNT_T[cat][t]++; SUM_T[cat][t] += v; }
            uint32_t bi = ht / 1000; if (bi >= NB) bi = NB - 1; HCNT[cat][bi]++; HSUM[cat][bi] += v;
            tot_sats += v; if (ht > max_ht) max_ht = ht;
            if (special >= 0) { char th[65]; hexrev(txid, 32, th); th[64] = 0; fprintf(FCHK, "%s\t%llu\t%u\t%u\t%llu\n", th, (unsigned long long)vout, ht, cb, (unsigned long long)v); }
            /* the full scriptPubKey, for the examples and the sample */
            uint8_t full[10050]; size_t fl = 0;
            if (stype == 0) { full[0]=0x76; full[1]=0xa9; full[2]=0x14; memcpy(full+3, sp+1, 20); full[23]=0x88; full[24]=0xac; fl = 25; }
            else if (stype == 1) { full[0]=0xa9; full[1]=0x14; memcpy(full+2, sp+1, 20); full[22]=0x87; fl = 23; }
            else if (stype == 2 || stype == 3) { full[0]=0x21; memcpy(full+1, sp, 33); full[34]=0xac; fl = 35; }
            else if (stype == 4 || stype == 5) { uint8_t c33[33]; c33[0]=(uint8_t)(stype-2); memcpy(c33+1, sp+1, 32); full[0]=0x41; decompress_pk(c33, full+1); full[66]=0xac; fl = 67; }
            else { memcpy(full, script, slen); fl = slen; }
            if (EXN[cat] < 5) { char th[65], sh[2 * 10050 + 1]; hexrev(txid, 32, th); th[64] = 0; hexfwd(full, fl > 200 ? 200 : fl, sh);
                fprintf(FEX, "%s\t%s\t%llu\t%llu\t%u\t%u\t%s\n", CN[cat], th, (unsigned long long)vout, (unsigned long long)v, ht, cb, sh); EXN[cat]++; }
            grp_add(txid, (uint32_t)vout, (uint32_t)code, v, full, fl);
            NSEEN++;
            uint64_t slot = NSEEN <= NSAMPLE ? NSEEN - 1 : xrand() % NSEEN;
            if (slot < NSAMPLE) { samp_t *S = &SAMP[slot]; memcpy(S->txid, txid, 32); S->vout = (uint32_t)vout; S->v = v; S->ht = ht; S->cb = cb; S->cat = (uint8_t)cat;
                S->slen = (uint16_t)(fl > 200 ? 200 : fl); memcpy(S->s, full, S->slen); }
            got++;
        }
        grp_flush();
    }
    uint8_t h1[32], h2[32]; SHA256_Final(h1, &HS); SHA256(h1, 32, h2); char hsx[65]; hexrev(h2, 32, hsx); hsx[64] = 0;
    fprintf(stderr, "hash_serialized_3 (recomputed) = %s  groups with vout reordered = %llu\n", hsx, (unsigned long long)GRP_UNSORTED);
    int extra = getc_unlocked(IN);
    fprintf(stderr, "parsed coins=%llu groups=%llu sats=%llu max_height=%llu trailing_bytes=%s pos=%llu\n",
            (unsigned long long)got, (unsigned long long)ngroups, (unsigned long long)tot_sats, (unsigned long long)max_ht, extra == EOF ? "none" : "PRESENT", (unsigned long long)POS);
    fclose(FHASH); fclose(FPK); fclose(FVIS); fclose(FEX); fclose(FCHK);
    fprintf(FSAMPLE, "txid\tvout\tsats\theight\tcoinbase\tcat\tscript_hex\n");
    for (uint64_t i = 0; i < (NSEEN < NSAMPLE ? NSEEN : NSAMPLE); i++) { samp_t *S = &SAMP[i]; char th[65], sh[401]; hexrev(S->txid, 32, th); th[64] = 0; hexfwd(S->s, S->slen, sh);
        fprintf(FSAMPLE, "%s\t%u\t%llu\t%u\t%u\t%s\t%s\n", th, S->vout, (unsigned long long)S->v, S->ht, S->cb, CN[S->cat], sh); }
    fclose(FSAMPLE);
    FILE *F; OPENW(F, "summary.tsv");
    fprintf(F, "cat\tcount\tsats\tcount_coinbase\tsats_coinbase");
    for (int t = 0; t < NT; t++) fprintf(F, "\tcount_le_%s\tsats_le_%s", TNAME[t], TNAME[t]);
    fprintf(F, "\n");
    for (int c = 0; c < NCAT; c++) { fprintf(F, "%s\t%llu\t%llu\t%llu\t%llu", CN[c], (unsigned long long)CNT[c], (unsigned long long)SUM[c], (unsigned long long)CNT_CB[c], (unsigned long long)SUM_CB[c]);
        for (int t = 0; t < NT; t++) fprintf(F, "\t%llu\t%llu", (unsigned long long)CNT_T[c][t], (unsigned long long)SUM_T[c][t]);
        fprintf(F, "\n"); }
    fclose(F);
    OPENW(F, "hist_1000blocks.tsv"); fprintf(F, "cat\tbin_start_height\tcount\tsats\n");
    for (int c = 0; c < NCAT; c++) for (int b = 0; b < NB; b++) if (HCNT[c][b]) fprintf(F, "%s\t%d\t%llu\t%llu\n", CN[c], b * 1000, (unsigned long long)HCNT[c][b], (unsigned long long)HSUM[c][b]);
    fclose(F);
    OPENW(F, "multisig_m_of_n.tsv"); fprintf(F, "m\tn\tcount\tsats\n");
    for (int m = 0; m <= 20; m++) for (int n = 0; n <= 20; n++) if (MS_MN[m][n]) fprintf(F, "%d\t%d\t%llu\t%llu\n", m, n, (unsigned long long)MS_MN[m][n], (unsigned long long)MS_MN_SUM[m][n]);
    fclose(F);
    OPENW(F, "witness_other_versions.tsv"); fprintf(F, "witness_version\tcount\tsats\n");
    for (int w = 0; w <= 16; w++) if (WIT_VER_CNT[w]) fprintf(F, "%d\t%llu\t%llu\n", w, (unsigned long long)WIT_VER_CNT[w], (unsigned long long)WIT_VER_SUM[w]);
    fclose(F);
    OPENW(F, "meta.tsv");
    fprintf(F, "base_hash\t%s\nbase_height_arg\t%u\nversion\t%u\nnetwork_magic\t%02x%02x%02x%02x\ncoins_in_metadata\t%llu\ncoins_parsed\t%llu\ntxid_groups\t%llu\ntotal_sats\t%llu\nmax_coin_height\t%llu\ntrailing_bytes\t%s\nfile_bytes_read\t%llu\n",
            basehex, base_h, ver, net[0], net[1], net[2], net[3], (unsigned long long)ncoins, (unsigned long long)got, (unsigned long long)ngroups,
            (unsigned long long)tot_sats, (unsigned long long)max_ht, extra == EOF ? "none" : "PRESENT", (unsigned long long)POS);
    for (int t = 0; t < NT; t++) fprintf(F, "threshold_%s\t%u\n", TNAME[t], TH[t]);
    fprintf(F, "hash_serialized_3_recomputed\t%s\ngroups_vout_reordered\t%llu\np2pk_compressed_invalid_point_count\t%llu\np2pk_compressed_invalid_point_sats\t%llu\n",
            hsx, (unsigned long long)GRP_UNSORTED, (unsigned long long)PKC_INVALID, (unsigned long long)PKC_INVALID_SATS);
    fclose(F);
    if (USE_BLOOM) { OPENW(F, "bloom.bin"); fwrite(BL.bits, 1, (size_t)1 << (BL.logm - 3), F); fclose(F);
        OPENW(F, "bloom.params"); fprintf(F, "logm %d\nk %d\n", BL.logm, BL.k); fclose(F); }
    if (got != ncoins || extra != EOF) { fprintf(stderr, "MISMATCH: coins or trailing bytes\n"); return 3; }
    return 0;
}
