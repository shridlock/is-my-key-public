# bch_merge.py - on the build machine. Merges the yearly files of the export from the public dataset of Bitcoin Cash into one set (address -> first and last block of a spend, number of spends)
# and makes a control: from the new set alone it counts again "nobody spent from the address on Bitcoin, and the same key spent on Bitcoin Cash".
# Expected from the earlier count: 103,433 P2PKH + 388 P2WPKH = 103,821 addresses, 129,973.49 BTC. Writes bch_all/bch_spent_merged.bin and a json.
# AREC is the 112-byte record of addrtab with its hash read as four 64-bit numbers. It comes from a module of the first, hand-made list that is not here,
# and so do the table of addresses and keys_open_all.bin: as it stands, this file does not run without them.
import json, sys, glob, numpy as np
sys.path.insert(0, "/path/to/first_list/src")
from analyze import AREC
D = "/path/to/first_list"; OUT = D + "/work"; FORK = 478559
ROW = np.dtype([("ver", "u1"), ("h", "u1", 20), ("mn", "<i4"), ("mx", "<i4"), ("n", "<u4")])
R = np.concatenate([np.fromfile(f, dtype=ROW) for f in sorted(glob.glob(OUT + "/bch_all/y20*.bin"))]); nin = len(R)
def keys(h):
    h = np.ascontiguousarray(h); return h[:, 0:8].copy().view("<u8").ravel(), h[:, 8:16].copy().view("<u8").ravel(), h[:, 16:20].copy().view("<u4").ravel().astype("u8")
k1, k2, k3 = keys(R["h"]); k3 = (k3 << np.uint64(8)) | R["ver"].astype("u8")
o = np.lexsort((k3, k2, k1)); R = R[o]; k1, k2, k3 = k1[o], k2[o], k3[o]; del o
new = np.ones(len(R), bool); new[1:] = (k1[1:] != k1[:-1]) | (k2[1:] != k2[:-1]) | (k3[1:] != k3[:-1]); st = np.flatnonzero(new)
M = np.zeros(len(st), ROW); M["ver"] = R["ver"][st]; M["h"] = R["h"][st]
M["mn"] = np.minimum.reduceat(R["mn"], st); M["mx"] = np.maximum.reduceat(R["mx"], st); M["n"] = np.minimum(np.add.reduceat(R["n"].astype("u8"), st), 2**32 - 1)
k1, k2, k3 = k1[st], k2[st], k3[st]; M.tofile(OUT + "/bch_all/bch_spent_merged.bin")
res = {"rows_in": int(nin), "distinct": int(len(M)), "p2pkh": int((M["ver"] == 0).sum()), "p2sh": int((M["ver"] == 8).sum()), "spends_total": int(R["n"].astype("u8").sum()),
       "min_block": int(M["mn"].min()), "max_block": int(M["mx"].max()), "one_spend": int((M["n"] == 1).sum())}
del R
def find(h32, ver):
    """h32: (n,4) u8 of AREC -> index in M or -1"""
    q1 = h32[:, 0]; q2 = h32[:, 1]; q3 = ((h32[:, 2] & np.uint64(0xffffffff)) << np.uint64(8)) | np.uint64(ver)
    lo = np.searchsorted(k1, q1, "left"); hi = np.searchsorted(k1, q1, "right"); out = np.full(len(q1), -1, "i8"); amb = 0
    for d in range(int((hi - lo).max()) if len(lo) else 0):
        i = lo + d; ok = (i < hi) & (out < 0); i2 = np.where(ok, i, 0); hit = ok & (k2[i2] == q2) & (k3[i2] == q3); out[hit] = i2[hit]
    return out
openk = np.fromfile(OUT + "/keys_open_all.bin", dtype="<u8"); A = np.memmap(D + "/q/addr/addr.bin", dtype=AREC, mode="r")
acc = {}
def add(name, m, sats):
    a = acc.setdefault(name, [0, 0]); a[0] += int(m.sum()); a[1] += int(sats[m].sum())
for s in range(0, len(A), 2_000_000):
    b = np.array(A[s:s + 2_000_000]); cat = b["cat"]; closed = ~np.isin(b["key8"], openk); sats = b["sats"]; h = np.ascontiguousarray(b["h"])
    for cc, nm, ver in ((5, "p2pkh", 0), (7, "p2wpkh", 0), (6, "p2sh", 8)):
        m = (cat == cc) & closed; add(f"{nm}_closed", m, sats)
        if not m.any(): continue
        idx = np.full(len(b), -1, "i8"); idx[m] = find(h[m], ver); hit = idx >= 0
        add(f"{nm}_closed_on_bch", hit, sats); add(f"{nm}_closed_on_bch_has_prefork_coin", hit & (b["min_ht"] < FORK), sats); add(f"{nm}_closed_on_bch_all_prefork", hit & (b["max_ht"] < FORK), sats)
        if cc == 6:
            for lab, lo_ in (("ge1000", 1000), ("ge100", 100), ("ge10", 10)): add(f"p2sh_closed_on_bch_{lab}", hit & (sats >= lo_ * 10**8), sats)
            add("p2sh_closed_on_bch_has_prefork_ge100", hit & (b["min_ht"] < FORK) & (sats >= 100 * 10**8), sats)
    # shown addresses too: how many addresses with coins have their key or script on Bitcoin Cash at all
    for cc, nm, ver in ((5, "p2pkh", 0), (6, "p2sh", 8)):
        m = (cat == cc) & ~closed
        if m.any():
            idx = np.full(len(b), -1, "i8"); idx[m] = find(h[m], ver); add(f"{nm}_open_on_bch", idx >= 0, sats); add(f"{nm}_open", m, sats)
res["control"] = {k: [v[0], round(v[1] / 1e8, 2)] for k, v in sorted(acc.items())}
res["control_sum_p2pkh_p2wpkh"] = [acc["p2pkh_closed_on_bch"][0] + acc["p2wpkh_closed_on_bch"][0], round((acc["p2pkh_closed_on_bch"][1] + acc["p2wpkh_closed_on_bch"][1]) / 1e8, 2)]
json.dump(res, open(OUT + "/bch_all/merge_and_control.json", "w"), indent=1); print(json.dumps(res))
