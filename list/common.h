/* common.h - shared functions of the list tools.
 * Hashes through libcrypto (OpenSSL 3), a Bloom filter (Kirsch-Mitzenmacher over the bytes of the hash itself),
 * script opcodes read as Bitcoin Core does (GetOp), the shape of a public key checked as CPubKey::ValidSize does. */
#ifndef QU_COMMON_H
#define QU_COMMON_H
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <openssl/sha.h>
#include <openssl/ripemd.h>

static void die(const char *m) { fprintf(stderr, "FATAL: %s\n", m); exit(1); }

static inline void sha256_1(const uint8_t *d, size_t n, uint8_t out[32]) { SHA256(d, n, out); }
static inline void sha256d(const uint8_t *d, size_t n, uint8_t out[32]) { uint8_t t[32]; SHA256(d, n, t); SHA256(t, 32, out); }
static inline void hash160(const uint8_t *d, size_t n, uint8_t out[20]) { uint8_t t[32]; SHA256(d, n, t); RIPEMD160(t, 32, out); }

static inline uint64_t le64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static inline uint32_t le32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

/* --- Bloom filter: m = 2^logm bits, k probes; the key is the first 16 bytes of the hash (a hash is random already) --- */
typedef struct { uint8_t *bits; uint64_t mask; int k; int logm; } bloom_t;
static __attribute__((unused)) void bloom_init(bloom_t *b, int logm, int k) {
    b->logm = logm; b->k = k; b->mask = (1ULL << logm) - 1;
    b->bits = calloc((size_t)1 << (logm - 3), 1); if (!b->bits) die("bloom alloc");
}
static inline void bloom_add(bloom_t *b, const uint8_t *h) {
    uint64_t h1 = le64(h), h2 = le64(h + 8) | 1;
    for (int i = 0; i < b->k; i++) { uint64_t ix = (h1 + (uint64_t)i * h2) & b->mask; b->bits[ix >> 3] |= (uint8_t)(1u << (ix & 7)); }
}
static inline int bloom_has(const bloom_t *b, const uint8_t *h) {
    uint64_t h1 = le64(h), h2 = le64(h + 8) | 1;
    for (int i = 0; i < b->k; i++) { uint64_t ix = (h1 + (uint64_t)i * h2) & b->mask; if (!(b->bits[ix >> 3] & (1u << (ix & 7)))) return 0; }
    return 1;
}

/* --- opcodes: as CScript::GetOp; 1 = an opcode was read --- */
static inline int getop(const uint8_t *s, size_t len, size_t *i, uint8_t *op, const uint8_t **data, size_t *dlen) {
    if (*i >= len) return 0;
    uint8_t o = s[(*i)++]; size_t n = 0;
    *data = NULL; *dlen = 0;
    if (o <= 0x4e) {
        if (o < 0x4c) n = o;
        else if (o == 0x4c) { if (len - *i < 1) return 0; n = s[*i]; *i += 1; }
        else if (o == 0x4d) { if (len - *i < 2) return 0; n = (size_t)s[*i] | ((size_t)s[*i + 1] << 8); *i += 2; }
        else { if (len - *i < 4) return 0; n = (size_t)s[*i] | ((size_t)s[*i+1] << 8) | ((size_t)s[*i+2] << 16) | ((size_t)s[*i+3] << 24); *i += 4; }
        if (len - *i < n) return 0;
        *data = s + *i; *dlen = n; *i += n;
    }
    *op = o; return 1;
}
/* CPubKey::ValidSize: 33 bytes with prefix 02/03, or 65 bytes with prefix 04/06/07 */
static inline int valid_pk(const uint8_t *d, size_t n) {
    if (!d || n == 0) return 0;
    if ((d[0] == 2 || d[0] == 3) && n == 33) return 1;
    if ((d[0] == 4 || d[0] == 6 || d[0] == 7) && n == 65) return 1;
    return 0;
}
/* GetScriptNumber for multisig: OP_1..OP_16, or a minimal 1-byte push of 17..20 */
static inline int script_number(uint8_t op, const uint8_t *d, size_t dl, int mn, int mx) {
    int v = -1;
    if (op >= 0x51 && op <= 0x60) v = op - 0x50;
    else if (op == 0x01 && d && dl == 1 && d[0] >= 17 && d[0] < 0x80) v = d[0];
    if (v < mn || v > mx) return -1;
    return v;
}
/* MatchMultisig of Core: OP_m <pubkeys...> OP_n OP_CHECKMULTISIG, n == the number of keys, 1<=m<=n<=20 */
static __attribute__((unused)) int match_multisig(const uint8_t *s, size_t len, int *m, int *n, const uint8_t **keys, size_t *klens, int maxk, int *nk_out) {
    if (len < 1 || s[len - 1] != 0xae) return 0;
    size_t i = 0; uint8_t op; const uint8_t *d; size_t dl;
    if (!getop(s, len, &i, &op, &d, &dl)) return 0;
    int req = script_number(op, d, dl, 1, 20); if (req < 0) return 0;
    int k = 0;
    for (;;) {
        if (!getop(s, len, &i, &op, &d, &dl)) return 0;
        if (valid_pk(d, dl)) { if (k < maxk) { keys[k] = d; klens[k] = dl; } k++; continue; }
        int nk = script_number(op, d, dl, req, 20); if (nk < 0) return 0;
        if (k != nk) return 0;
        if (i + 1 != len) return 0;
        *m = req; *n = nk; *nk_out = k < maxk ? k : maxk; return 1;
    }
}
/* IsWitnessProgram of Core */
static inline int witness_program(const uint8_t *s, size_t len, int *ver, const uint8_t **prog, size_t *plen) {
    if (len < 4 || len > 42) return 0;
    if (s[0] != 0x00 && (s[0] < 0x51 || s[0] > 0x60)) return 0;
    if ((size_t)s[1] + 2 != len) return 0;
    *ver = s[0] ? s[0] - 0x50 : 0; *prog = s + 2; *plen = s[1]; return 1;
}
#endif
