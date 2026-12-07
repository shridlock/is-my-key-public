#!/usr/bin/env python3
"""chains_merge.py - other chains whose keys are Bitcoin keys: one set of fingerprints per chain for the list builder, and the count.
Needs numpy. Reads the yearly files of each chain (rows of 33 bytes: kind 0 hash of a key or 8 hash of a
script | hash 20 | first block | last block | number of spends), keeps the hashes of keys, turns each into the fingerprints of its
P2PKH and P2WPKH Bitcoin addresses (keytool, the same tool the builder uses) and writes <chain>_keys.bin, sorted, no repeats.
Scripts (kind 8) are not taken: a script shown on another chain says nothing certain about a Bitcoin script address.
Then counts, on the table of addresses of a fresh build of the list, what each chain adds:
an address of a key that holds coins, whose key nothing on the Bitcoin chain shows, and whose key spent on that chain.
Run: python chains_merge.py BLOCK    (the table is /srv/keylist/out/addr_table_BLOCK.bin)"""
import glob, json, os, subprocess, sys, time
import numpy as np
sys.path.insert(0, "/srv/keylist/src")
from keylist_build import U8, AREC, isin
KL = "/srv/keylist"; P = "/path/to/first_list/work"; SRC = P + "/other_chains"; OUT = P + "/chains_v2"; H = int(sys.argv[1])
ROW = np.dtype({"names": ["ver", "k1", "k2", "k3"], "formats": ["u1", "<u8", "<u8", "<u4"], "offsets": [0, 1, 9, 17], "itemsize": 33})
CHAINS = [("litecoin", "Litecoin to 2026-06-21"), ("dogecoin", "Dogecoin to 2024-11-13"), ("dash", "Dash to 2023-05-29"), ("zcash", "Zcash to 2022-05-15")]
BCH_LINE = "Bitcoin Cash to block 980,570 (2026-12-06)"
os.makedirs(OUT, exist_ok=True)
def log(*a): print(time.strftime("%H:%M:%SZ", time.gmtime()), *a, flush=True)
def uniq3(parts):
    a = np.concatenate(parts); a = a[np.lexsort((a["k3"], a["k2"], a["k1"]))]
    new = np.zeros(len(a), bool); new[:1] = True
    for k in ("k1", "k2", "k3"): new[1:] |= a[k][1:] != a[k][:-1]
    return a[new]
def forms(h):
    """hashes of keys (k1, k2, k3) -> fingerprints of their P2PKH and P2WPKH addresses, sorted, no repeats; through a file, in pieces"""
    out = []
    for s in range(0, len(h), 20_000_000):
        x = h[s:s + 20_000_000]; raw = np.zeros((len(x), 20), "u1"); raw[:, :8] = np.ascontiguousarray(x["k1"]).view("u1").reshape(-1, 8); raw[:, 8:16] = np.ascontiguousarray(x["k2"]).view("u1").reshape(-1, 8); raw[:, 16:] = np.ascontiguousarray(x["k3"]).view("u1").reshape(-1, 4)
        r = subprocess.run([KL + "/bin/keytool", "h160"], input=raw.tobytes(), stdout=subprocess.PIPE, stderr=subprocess.PIPE); assert r.returncode == 0 and len(r.stdout) == 16 * len(x), r.stderr[-200:]
        out.append(np.unique(np.frombuffer(r.stdout, dtype=U8)))
    return np.unique(np.concatenate(out)) if out else np.zeros(0, U8)

def main():
    res = {"block": H, "chains": {}}; K3 = np.dtype([("k1", "<u8"), ("k2", "<u8"), ("k3", "<u4")])
    for name, line in CHAINS:
        files = sorted(glob.glob("%s/%s_y*.bin" % (SRC, name))); parts = []; rows = 0; scripts = 0
        for f in files:
            r = np.fromfile(f, dtype=ROW); rows += len(r); scripts += int((r["ver"] == 8).sum()); k = r[r["ver"] == 0]; x = np.zeros(len(k), K3)
            for c in ("k1", "k2", "k3"): x[c] = k[c]
            parts.append(uniq3([x])); del r, k, x
        h = uniq3(parts); del parts; keys = forms(h); keys.tofile("%s/%s_keys.bin" % (OUT, name))
        res["chains"][name] = {"line": line, "files": len(files), "rows": int(rows), "script_rows_not_taken": int(scripts), "key_hashes": int(len(h)), "fingerprints": int(len(keys))}
        log(name, json.dumps(res["chains"][name])); del h, keys
    # ---- the count on the fresh table
    A = np.memmap("%s/out/addr_table_%d.bin" % (KL, H), dtype=AREC, mode="r"); m = np.isin(np.array(A["cat"]), [5, 7])
    cat = np.array(A["cat"])[m]; key8 = np.array(A["key8"])[m]; sats = np.array(A["sats"])[m].astype("i8"); del A
    B = lambda x: round(float(sats[x].sum()) / 1e8, 2); cls = lambda x: {"addresses": int(x.sum()), "btc": B(x), "p2pkh": int((x & (cat == 5)).sum()), "p2wpkh": int((x & (cat == 7)).sum())}
    btc = isin(key8, np.fromfile(KL + "/state/prev_btc.bin", dtype=U8))
    bch_old = isin(key8, np.fromfile(KL + "/base/bch_keys.bin", dtype=U8)); bch = isin(key8, np.fromfile(P + "/bch_node/bch_keys_v2.bin", dtype=U8))
    seen = bch.copy(); cnt = {"addresses_of_a_key_with_coins": int(len(cat)), "shown_on_bitcoin": cls(btc), "bitcoin_cash_old_set": cls(~btc & bch_old), "bitcoin_cash_node": cls(~btc & bch), "by_chain": {}}
    anyc = np.zeros(len(cat), bool)
    for name, line in CHAINS:
        f = isin(key8, np.fromfile("%s/%s_keys.bin" % (OUT, name), dtype=U8)); anyc |= f
        cnt["by_chain"][name] = {"key_spent_there": cls(f), "not_shown_on_bitcoin": cls(f & ~btc), "new_beyond_bitcoin_cash_node": cls(f & ~btc & ~bch), "new_beyond_bitcoin_cash_old_set": cls(f & ~btc & ~bch_old), "new_after_the_chains_before_it": cls(f & ~btc & ~seen)}
        seen |= f
    cnt["four_chains_new_beyond_bitcoin_cash_node"] = cls(anyc & ~btc & ~bch); cnt["four_chains_new_beyond_bitcoin_cash_old_set"] = cls(anyc & ~btc & ~bch_old)
    cnt["class_other_chains_all"] = cls(~btc & (bch | anyc)); cnt["top10_new_btc"] = [round(float(x) / 1e8, 2) for x in np.sort(sats[anyc & ~btc & ~bch])[::-1][:10]]
    res["count"] = cnt
    chains = [{"file": "bch_keys_v2.bin", "line": BCH_LINE}] + [{"file": "%s_keys.bin" % n, "line": l} for n, l in CHAINS]
    json.dump(chains, open(OUT + "/chains.json", "w"), indent=1); json.dump(res, open(OUT + "/numbers.json", "w"), indent=1); print(json.dumps(res, indent=1))

if __name__ == "__main__": main()
