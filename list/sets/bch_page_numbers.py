#!/usr/bin/env python3
"""bch_page_numbers.py - what the Bitcoin Cash pass of the node changes for the page. Needs numpy.
Needs: the table of addresses of a fresh build of the list (out/addr_table_<block>.bin, kept by the builder on request),
the builder's sets after that build, and the output of bch_aggregate.py.

An address of kind P2PKH or P2WPKH that holds coins is in the class "key shown on Bitcoin Cash" when nothing on the Bitcoin
chain shows its key (it is not in the builder's Bitcoin-side sets) and the hash of its key is in the Bitcoin Cash set.
  old class     with the set read from the public dataset (to block 845,676), as the published list has it
  new class     with the set of the node: old set + everything above 845,676
  shown also    not in the new class, but the key sits inside a script that was shown on Bitcoin Cash, or in an output script there
Writes bch_keys_v2.bin (fingerprints for the builder), class_bch_<block>.bin for later counts
(37 bytes a row: fingerprint u64 | hash of the key 20 | kind of the Bitcoin address 5 or 7 | satoshi i64) and page_numbers.json.
Run: python bch_page_numbers.py BLOCK"""
import json, os, subprocess, sys
import numpy as np
sys.path.insert(0, "/srv/keylist/src")
from keylist_build import U8, AREC, isin
KL = "/srv/keylist"; P = "/path/to/first_list/work"; D = P + "/bch_node"; H = int(sys.argv[1])
V1 = np.dtype({"names": ["ver", "h", "mn", "mx", "n"], "formats": ["u1", "V20", "<i4", "<i4", "<u4"], "offsets": [0, 1, 21, 25, 29], "itemsize": 33})
V1N = np.dtype({"names": ["ver", "k1", "k2", "k3", "mn", "mx", "n"], "formats": ["u1", "<u8", "<u8", "<u4", "<i4", "<i4", "<u4"], "offsets": [0, 1, 9, 17, 21, 25, 29], "itemsize": 33})
def match(a, b):
    """for rows of a: index of the row of b with the same hash, or -1. b sorted by (k1, k2, k3), no repeats"""
    lo = np.searchsorted(b["k1"], a["k1"], "left"); hi = np.searchsorted(b["k1"], a["k1"], "right"); out = np.full(len(a), -1, "i8")
    for d in range(int((hi - lo).max()) if len(lo) else 0):
        i = lo + d; ok = (i < hi) & (out < 0); j = np.where(ok, i, 0); hit = ok & (b["k2"][j] == a["k2"]) & (b["k3"][j] == a["k3"]); out[hit] = j[hit]
    return out
def forms(h20):
    """hashes of keys -> fingerprints of their P2PKH and P2WPKH addresses, sorted, no repeats"""
    r = subprocess.run([KL + "/bin/keytool", "h160"], input=np.ascontiguousarray(h20).tobytes(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert r.returncode == 0 and len(r.stdout) == 16 * len(h20), r.stderr[-200:]
    return np.unique(np.frombuffer(r.stdout, dtype=U8))

def main():
    res = {"block": H, "table": json.load(open("%s/out/report_%d.json" % (KL, H))).get("block_time")}
    A = np.memmap("%s/out/addr_table_%d.bin" % (KL, H), dtype=AREC, mode="r"); m = np.isin(np.array(A["cat"]), [5, 7])
    cat = np.array(A["cat"])[m]; key8 = np.array(A["key8"])[m]; sats = np.array(A["sats"])[m].astype("i8"); h20 = np.frombuffer(np.array(A["h"])[m].tobytes(), dtype="u1").reshape(-1, 32)[:, :20].copy()
    btc = isin(key8, np.fromfile(KL + "/state/prev_btc.bin", dtype=U8))             # after the build of this block: every reason on the Bitcoin chain
    old_keys = np.fromfile(KL + "/base/bch_keys.bin", dtype=U8)
    v2 = np.fromfile(D + "/bch_spent_merged_v2.bin", dtype=V1); new_keys = forms(v2["h"][v2["ver"] == 0]); new_keys.tofile(D + "/bch_keys_v2.bin")
    more = np.concatenate([np.fromfile(D + "/" + f, dtype=V1)["h"] for f in ("keys_in_scripts.bin", "keys_in_outputs.bin")]); more_keys = forms(more)
    f_old = isin(key8, old_keys); f_new = isin(key8, new_keys); f_more = isin(key8, more_keys)
    B = lambda x: round(float(sats[x].sum()) / 1e8, 2)
    def cls(x): return {"addresses": int(x.sum()), "btc": B(x), "p2pkh": int((x & (cat == 5)).sum()), "p2wpkh": int((x & (cat == 7)).sum())}
    c_old = ~btc & f_old; c_new = ~btc & f_new; add = c_new & ~f_old; lost = c_old & ~f_new; also = ~btc & ~f_new & f_more
    res.update({"addresses_p2pkh_p2wpkh_with_coins": int(len(cat)), "bitcoin_side_open": cls(btc), "fingerprints": {"old_set": int(len(old_keys)), "new_set": int(len(new_keys)), "old_in_new": int(isin(old_keys, new_keys).sum()), "keys_in_scripts_or_outputs": int(len(more_keys))},
                "class_with_old_set": cls(c_old), "class_with_new_set": cls(c_new), "added_by_the_node": cls(add), "in_old_not_in_new": cls(lost),
                "key_shown_only_inside_a_script_or_in_an_output_on_bch": cls(also), "open_on_bitcoin_and_also_on_bch": cls(btc & f_new)})
    v2n = np.fromfile(D + "/bch_spent_merged_v2.bin", dtype=V1N); v2k = v2n[v2n["ver"] == 0]                  # the file is sorted by hash, so this part is too
    ah = np.ascontiguousarray(h20[add]); q = np.zeros(len(ah), dtype=[("k1", "<u8"), ("k2", "<u8"), ("k3", "<u4")])
    q["k1"] = ah[:, :8].copy().view("<u8").ravel(); q["k2"] = ah[:, 8:16].copy().view("<u8").ravel(); q["k3"] = ah[:, 16:20].copy().view("<u4").ravel()
    j = match(q, v2k); ok = j >= 0; lastb = v2k["mx"][j[ok]]
    res["added_by_last_spend_on_bch"] = {"up_to_845676": int((lastb <= 845676).sum()), "above_845676": int((lastb > 845676).sum()), "found_in_set": int(ok.sum())}
    out = np.zeros(int(c_new.sum()), dtype=np.dtype({"names": ["k", "h", "cat", "sats"], "formats": [U8, "V20", "u1", "<i8"], "offsets": [0, 8, 28, 29], "itemsize": 37}))
    out["k"] = key8[c_new]; out["h"] = np.ascontiguousarray(h20[c_new]).view("V20").ravel(); out["cat"] = cat[c_new]; out["sats"] = sats[c_new]; out.tofile(D + "/class_bch_%d.bin" % H)
    top = np.sort(sats[add])[::-1][:10]; res["added_top10_btc"] = [round(float(x) / 1e8, 2) for x in top]
    json.dump(res, open(D + "/page_numbers.json", "w"), indent=1); print(json.dumps(res, indent=1))

if __name__ == "__main__": main()
