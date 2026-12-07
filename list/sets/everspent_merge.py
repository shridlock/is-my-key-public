#!/usr/bin/env python3
"""everspent_merge.py - the yearly files of the export from the public dataset of Bitcoin -> one sorted file without repeats, sparing memory.
One array for all rows, sorted in place, written without repeats in pieces. The peak is about 14 GB.
Controls at the end: every address that earlier queries had found spent must be in the set. They read files of the first,
hand-made list, which are not in this repository; those files are only read."""
import os, json, glob, numpy as np, pyarrow.parquet as pq
D = "work"; files = sorted(glob.glob(D + "/everspent/20??.bin")); sizes = [os.path.getsize(f) // 8 for f in files]; N = sum(sizes)
allk = np.empty(N, dtype="<u8"); at = 0
for f, n in zip(files, sizes):
    with open(f, "rb") as fh: got = fh.readinto(memoryview(allk[at:at + n]).cast("B"))
    assert got == n * 8, f; at += n
allk.sort()
uniq = 0
with open(D + "/everspent_sorted.bin.part", "wb") as out:
    prev = None
    for i in range(0, N, 50_000_000):
        c = allk[i:i + 50_000_000]; m = np.empty(len(c), bool); m[0] = (prev is None) or (c[0] != prev); np.not_equal(c[1:], c[:-1], out=m[1:])
        u = c[m]; u.tofile(out); uniq += int(len(u)); prev = c[-1]
os.replace(D + "/everspent_sorted.bin.part", D + "/everspent_sorted.bin")
def found(x):
    out = np.zeros(len(x), bool)
    for i in range(0, len(x), 5_000_000):
        q = x[i:i + 5_000_000]; j = np.searchsorted(allk, q); j[j == N] = 0; out[i:i + 5_000_000] = allk[j] == q
    return out
res = {"rows_by_year": {os.path.basename(f)[:4]: n for f, n in zip(files, sizes)}, "rows_total": N, "unique": uniq, "file_GB": round(uniq * 8 / 1e9, 2)}
ks = []
for f in ("q/old/found_pre2020.parquet", "q/old/found_post2020.parquet", D + "/found_pre2020.parquet", D + "/found_post2020.parquet"):
    t = pq.read_table(f, columns=["k"]); ks.append(np.frombuffer(b"".join(x.as_py() for x in t["k"]), dtype="<u8")); del t
ctl = np.unique(np.concatenate(ks)); del ks; h = found(ctl)
res["control_found_spent"] = {"n": int(len(ctl)), "found": int(h.sum()), "missed": int((~h).sum())}
sp = np.unique(np.fromfile(D + "/keys_open_known.bin", dtype="<u8")); h2 = found(sp)
res["control_list_spent"] = {"n": int(len(sp)), "found": int(h2.sum()), "missed": int((~h2).sum())}
np.array(sp[~h2], "<u8").tofile(D + "/list_spent_not_in_everspent.bin")
closed = np.setdiff1d(np.unique(np.fromfile("q/addr/keys.bin", dtype="<u8")), np.unique(np.fromfile(D + "/keys_open_all.bin", dtype="<u8"))); h3 = found(closed)
res["control_closed"] = {"n": int(len(closed)), "in_everspent": int(h3.sum())}
np.array(closed[h3], "<u8").tofile(D + "/closed_but_in_everspent.bin")
json.dump(res, open(D + "/everspent_merge.json", "w"), indent=1); print(json.dumps({k: v for k, v in res.items() if k != "rows_by_year"}, ensure_ascii=False))
