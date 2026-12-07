#!/usr/bin/env python3
"""bch_aggregate.py - folds the records of the Bitcoin Cash pass into sets and checks them. Needs numpy.
Can run at any moment on what is already written (the answer then covers the blocks read so far).

Two sources per block: the reader (bchtool: what an input itself shows) and, for some blocks, the node's own answer about what
every input spends (getblock verbosity 3). The node's answer exists for: a regular sample (every 250th block and all of
840,000..845,676), every block where the reader and the old set disagreed, and every block above 845,676.
Where the node's answer exists it is the truth for "address spent": the reader's own records of that block are not used for the set.

  set of the node, row format of the old set (kind 0 key or 8 script | hash | first block | last block | count), sorted by hash through both kinds
      kind 0 = ordinary address spent, pay to public key spent (hash of the key), key of a bare multisig spent; kind 8 = script address spent
  control 1   the node's set on blocks up to 845,676 against the old set of 65,907,652 addresses, both ways
  control 2   reader against node on the regular sample (not biased by disagreements) and on all blocks above 845,676: same (block, hash) and same number of inputs
  control 3   every disagreement the run recorded, with what the node says about it
  new set     old set + what the node shows above 845,676
  keys shown another way (inside scripts, in outputs), key hashes named by SegWit wrappers (not shown), pay to public key coins unspent on Bitcoin spent here

Run: python bch_aggregate.py [OUTDIR]"""
import collections, glob, json, os, sys
import numpy as np
REC = os.environ.get("BCH_REC", "/srv/bchnode/out/rec"); Q = "/path/to/first_list"; P = Q + "/work"
OUT = sys.argv[1] if len(sys.argv) > 1 else P + "/bch_node"; CUT = 845676; FORK = 478559; WIN = (840000, 845676); EVERY = 250
R = np.dtype({"names": ["cls", "k1", "k2", "k3", "ht", "flag"], "formats": ["u1", "<u8", "<u8", "<u4", "<u4", "u1"], "offsets": [0, 1, 9, 17, 21, 25], "itemsize": 26})
V1 = np.dtype({"names": ["ver", "k1", "k2", "k3", "mn", "mx", "n"], "formats": ["u1", "<u8", "<u8", "<u4", "<i4", "<i4", "<u4"], "offsets": [0, 1, 9, 17, 21, 25, 29], "itemsize": 33})
T = np.dtype([("k1", "<u8"), ("k2", "<u8"), ("k3", "<u4"), ("cls", "u1"), ("flag", "u1"), ("era", "u1"), ("pad", "u1"), ("mn", "<u4"), ("mx", "<u4"), ("n", "<u8")])
K4 = np.dtype([("ht", "<u4"), ("kind", "u1"), ("k1", "<u8"), ("k2", "<u8"), ("k3", "<u4")])
os.makedirs(OUT, exist_ok=True)
def hexrow(r): return (int(r["k1"]).to_bytes(8, "little") + int(r["k2"]).to_bytes(8, "little") + int(r["k3"]).to_bytes(4, "little")).hex()
def fold(t):
    """rows with the same (hash, class, flag, era) become one: min of mn, max of mx, sum of n"""
    if not len(t): return t
    t = t[np.lexsort((t["era"], t["flag"], t["cls"], t["k3"], t["k2"], t["k1"]))]
    new = np.zeros(len(t), bool); new[0] = True
    for k in ("k1", "k2", "k3", "cls", "flag", "era"): new[1:] |= t[k][1:] != t[k][:-1]
    st = np.flatnonzero(new); out = t[st].copy()
    out["mn"] = np.minimum.reduceat(t["mn"], st); out["mx"] = np.maximum.reduceat(t["mx"], st); out["n"] = np.add.reduceat(t["n"], st)
    return out
def as_table(r, cls=None, flag=None):
    t = np.zeros(len(r), T)
    for k in ("k1", "k2", "k3"): t[k] = r[k]
    t["cls"] = r["cls"] if cls is None else cls; t["flag"] = r["flag"] if flag is None else flag
    t["era"] = r["ht"] > CUT; t["mn"] = r["ht"]; t["mx"] = r["ht"]; t["n"] = 1
    return t
def spans(prefix):
    files = sorted(glob.glob("%s/%s_*.bin" % (REC, prefix)), key=lambda f: int(f.rsplit("_", 2)[1]))
    sp = [(int(f.rsplit("_", 2)[1]), int(f.rsplit("_", 2)[2][:-4])) for f in files]
    for a, b in zip(sp, sp[1:]): assert a[1] + 1 == b[0], "a gap between the files of %s: %s %s" % (prefix, a, b)
    return files, sp
def match(a, b):
    """for rows of a: index of the row of b with the same hash, or -1. b sorted by (k1, k2, k3), no repeats"""
    lo = np.searchsorted(b["k1"], a["k1"], "left"); hi = np.searchsorted(b["k1"], a["k1"], "right"); out = np.full(len(a), -1, "i8")
    for d in range(int((hi - lo).max()) if len(lo) else 0):
        i = lo + d; ok = (i < hi) & (out < 0); j = np.where(ok, i, 0); hit = ok & (b["k2"][j] == a["k2"]) & (b["k3"][j] == a["k3"]); out[hit] = j[hit]
    return out
def counts4(ht, kind, r):
    """(block, kind, hash) -> number of records, as two sorted arrays"""
    a = np.zeros(len(r), K4); a["ht"] = ht; a["kind"] = kind
    for k in ("k1", "k2", "k3"): a[k] = r[k]
    return np.unique(a, return_counts=True)
def to_set(t, ver):
    t = t[np.lexsort((t["k3"], t["k2"], t["k1"]))]
    if not len(t): return np.zeros(0, V1)
    new = np.zeros(len(t), bool); new[0] = True
    for k in ("k1", "k2", "k3"): new[1:] |= t[k][1:] != t[k][:-1]
    st = np.flatnonzero(new); s = np.zeros(len(st), V1); s["ver"] = ver
    for k in ("k1", "k2", "k3"): s[k] = t[k][st]
    s["mn"] = np.minimum.reduceat(t["mn"], st); s["mx"] = np.maximum.reduceat(t["mx"], st); s["n"] = np.minimum(np.add.reduceat(t["n"], st), 2**32 - 1)
    return s
def by_hash(parts):
    """rows of both kinds in one file, sorted by hash and then by kind, as the old set is"""
    m = np.concatenate(parts); return m[np.lexsort((m["ver"], m["k3"], m["k2"], m["k1"]))]

def main():
    res = {}; files, sp = spans("rec"); assert files and sp[0][0] == FORK, "no records from the split yet"
    last = sp[-1][1]; full = last >= CUT; res["blocks_read"] = [sp[0][0], last]
    tab = np.zeros(0, T); buf = []; nbuf = 0; nrec = 0; c2 = collections.Counter(); c3 = collections.Counter(); ex3 = []; asked_n = [0, 0]; other = collections.Counter()
    for f in files:
        r = np.fromfile(f, dtype=R); nrec += len(r)
        e = np.fromfile(f.replace("/rec_", "/exact_"), dtype=R); d = np.fromfile(f.replace("/rec_", "/disc_"), dtype=R)
        asked = np.unique(e["ht"]); asked_n[0] += int((asked <= CUT).sum()); asked_n[1] += int((asked > CUT).sum())
        isk = r["cls"] == 0; iss = (r["cls"] == 8) & (r["flag"] != 8); at = np.isin(r["ht"], asked)
        keep = ~((isk | iss | ((r["cls"] == 8) & (r["flag"] == 8))) & at)                                 # where the node answered, its answer replaces the reader's spends
        parts = [as_table(r[keep])]
        for ec, cls, fl in ((100, 0, 0), (102, 0, 102), (104, 0, 104), (108, 8, 0), (132, 32, 0)):   # 32: a script shown by the spend of a script address with a 32-byte hash, kept apart
            x = e[e["cls"] == ec]
            if len(x): parts.append(as_table(x, cls, fl))
        for c in (199, 198): other[c] += int((e["cls"] == c).sum())
        buf.append(fold(np.concatenate(parts))); nbuf += len(buf[-1])
        if nbuf > 30_000_000: tab = fold(np.concatenate([tab] + buf)); buf = []; nbuf = 0
        # ---- control 2: reader against node, with the number of inputs
        if len(e):
            reg = ((asked % EVERY == 0) | ((asked >= WIN[0]) & (asked <= WIN[1]))) & (asked <= CUT)
            for name, hs in (("regular sample up to 845,676", asked[reg]), ("every block above 845,676", asked[asked > CUT])):
                if not len(hs): continue
                for label, ecs, m in (("ordinary address", (100,), isk), ("script address", (108, 132), iss)):   # the reader takes the last push as the script for both kinds of script address
                    ee = e[np.isin(e["cls"], ecs) & np.isin(e["ht"], hs)]; rr = r[m & np.isin(r["ht"], hs)]
                    ua, ca = counts4(ee["ht"], 0, ee); ub, cb = counts4(rr["ht"], 0, rr)
                    ia = np.isin(ua, ub); ib = np.isin(ub, ua); c2[name, label, "node"] += len(ua); c2[name, label, "reader"] += len(ub); c2[name, label, "both"] += int(ia.sum())
                    c2[name, label, "node_only"] += int((~ia).sum()); c2[name, label, "reader_only"] += int((~ib).sum())
                    if ia.any(): c2[name, label, "both_same_count"] += int((ca[ia] == cb[ib]).sum())      # both sorted the same way, so the matched rows line up
                    c2[name, label, "inputs_node"] += int(ca.sum()); c2[name, label, "inputs_reader"] += int(cb.sum())
                c2[name, "blocks"] += len(hs)
        # ---- control 3: the disagreements of the run, with the node's answer
        if len(d):
            em = {}
            for x in e[np.isin(e["ht"], np.unique(d["ht"]))]: em.setdefault((int(x["ht"]), int(x["k1"]), int(x["k2"]), int(x["k3"])), set()).add(int(x["cls"]))
            askd = set(asked.tolist()); oth = set(np.unique(e["ht"][np.isin(e["cls"], (199, 132))]).tolist())
            for x in d:
                got = em.get((int(x["ht"]), int(x["k1"]), int(x["k2"]), int(x["k3"])))
                what = ",".join(str(c) for c in sorted(got)) if got else ("block not asked" if int(x["ht"]) not in askd else
                       "not among the spends of ordinary kinds; the block spends outputs of other kinds" if int(x["ht"]) in oth else "no such spend in the block")
                c3[int(x["cls"]), int(x["flag"]), what] += 1
                if int(x["cls"]) != 201 and len(ex3) < 12: ex3.append({"what": int(x["cls"]), "kind": int(x["flag"]), "hash": hexrow(x), "block": int(x["ht"]), "node_says": what})
    tab = fold(np.concatenate([tab] + buf)); del buf; tab.tofile(OUT + "/table.bin")
    res["records"] = int(nrec); res["table_rows"] = int(len(tab)); res["blocks_with_node_answer"] = {"up_to_cut": asked_n[0], "above_cut": asked_n[1]}
    res["inputs_node_calls_other_or_unknown"] = {"other_script": other[199], "no_prevout_given": other[198]}
    # ---- sets
    isk = tab["cls"] == 0; iss = (tab["cls"] == 8) & (tab["flag"] != 8); e0 = tab["era"] == 0
    node0 = {0: to_set(tab[isk & e0], 0), 8: to_set(tab[iss & e0], 8)}; node1 = {0: to_set(tab[isk & ~e0], 0), 8: to_set(tab[iss & ~e0], 8)}
    by_hash([to_set(tab[isk], 0), to_set(tab[iss], 8)]).tofile(OUT + "/bch_node_set.bin")
    res["node_set"] = {"keys_up_to_cut": int(len(node0[0])), "scripts_up_to_cut": int(len(node0[8])), "keys_above_cut": int(len(node1[0])), "scripts_above_cut": int(len(node1[8])),
                       "kind0_rows_by_source": {"reader or node, ordinary address": int((isk & (tab["flag"] == 0)).sum()), "node, pay to public key": int((isk & (tab["flag"] == 102)).sum()), "node, bare multisig": int((isk & (tab["flag"] == 104)).sum())}}
    # ---- control 1
    old = np.fromfile(P + "/bch_all/bch_spent_merged.bin", dtype=V1); c1 = {}
    for ver, name in ((0, "keys"), (8, "scripts")):
        oall = old[old["ver"] == ver]; n = node0[ver]; o = oall
        if not full: o = o[o["mx"] <= last]                    # a partial run: only rows whose last spend is in the blocks read
        i = match(o, n); j = match(n, oall); hit = i >= 0
        dd = {"old_set": int(len(o)), "node": int(len(n)), "in_both": int(hit.sum()), "old_only": int((~hit).sum()), "node_only": int((j < 0).sum())}
        if hit.any():
            dd["same_last_block"] = int((o["mx"][hit] == n["mx"][i[hit]]).sum()); dd["same_first_block"] = int((o["mn"][hit] == n["mn"][i[hit]]).sum()); dd["same_count"] = int((o["n"][hit] == n["n"][i[hit]]).sum())
        oo = o[~hit]; oo.tofile(OUT + "/old_only_%d.bin" % ver); n[j < 0].tofile(OUT + "/node_only_%d.bin" % ver)
        if len(oo):
            hb, cb = np.unique(oo["mx"], return_counts=True); top = np.argsort(-cb)[:6]; dd["old_only_by_last_block_top"] = [[int(hb[t]), int(cb[t])] for t in top]
        no = n[j < 0]
        if len(no): dd["node_only_first_block"] = {"earliest": int(no["mn"].min()), "from_block_792000_on": int((no["mn"] >= 792000).sum()), "before_792000": int((no["mn"] < 792000).sum())}
        c1[name] = dd
    res["control1_against_old_set"] = c1; res["control1_covers_whole_range"] = bool(full)
    # ---- control 1b: the keys of the old set that the node did not name, against what the Bitcoin side knows about them
    oo = np.fromfile(OUT + "/old_only_0.bin", dtype=V1)
    if len(oo):
        import subprocess
        sys.path.insert(0, "/srv/keylist/src"); from keylist_build import isin_file
        V = np.fromfile(Q + "/q/scan/viskeys.bin", dtype=np.dtype([("src", "u1"), ("h", "V20")])); b = np.frombuffer(V["h"].tobytes(), dtype="u1").reshape(-1, 20)
        vv = np.zeros(len(V), dtype=[("k1", "<u8"), ("k2", "<u8"), ("k3", "<u4"), ("src", "u1")]); vv["k1"] = b[:, :8].copy().view("<u8").ravel(); vv["k2"] = b[:, 8:16].copy().view("<u8").ravel(); vv["k3"] = b[:, 16:].copy().view("<u4").ravel(); vv["src"] = V["src"]
        vv = vv[np.lexsort((vv["src"], vv["k3"], vv["k2"], vv["k1"]))]; jv = match(oo, vv); inv = jv >= 0
        raw = b"".join(int(r["k1"]).to_bytes(8, "little") + int(r["k2"]).to_bytes(8, "little") + int(r["k3"]).to_bytes(4, "little") for r in oo)
        kk = subprocess.run(["/srv/keylist/bin/keytool", "h160"], input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE); assert kk.returncode == 0
        k8 = np.frombuffer(kk.stdout, dtype="<u8").reshape(-1, 2)[:, 0].copy(); o8 = np.argsort(k8); named = np.zeros(len(k8), bool); named[o8] = isin_file(k8[o8], "/srv/keylist/base/everspent_sorted.bin")
        res["control1b_old_only_keys_on_the_bitcoin_side"] = {"rows": int(len(oo)), "spends_in_old_set": int(oo["n"].sum()), "first_block_equals_last": int((oo["mn"] == oo["mx"]).sum()),
            "key_in_an_unspent_bitcoin_output_978760": int(inv.sum()), "of_them_by_kind_of_output": {str(int(a)): int(c) for a, c in zip(*np.unique(vv["src"][jv[inv]], return_counts=True))},
            "key_named_by_a_bitcoin_input_in_the_public_dataset": int(named.sum()), "either": int((inv | named).sum()), "neither": int((~inv & ~named).sum())}
    # ---- controls 2 and 3 out
    out2 = {}
    for (name, label, *rest), v in sorted(c2.items(), key=str):
        if rest: out2.setdefault(name, {}).setdefault(label, {})[rest[0]] = int(v)
        else: out2.setdefault(name, {})[label] = int(v)
    for name, dct in out2.items():
        for label in ("ordinary address", "script address"):
            x = dct.get(label)
            if x and x["node"]:
                share = x.get("both_same_count", 0) / x["node"]; x["share_same"] = round(share, 6)
                x["verdict"] = "PASS" if (share >= (0.9999 if label == "ordinary address" else 0.999) and x["reader_only"] <= max(1, x["node"] // 10000)) else "LOOK"
    res["control2_reader_against_node"] = out2
    names3 = {201: "old set row not named by the reader at its last block", 202: "reader named a hash the old set does not hold", 203: "reader named a spend outside the old row's blocks"}
    out3 = {}
    for (c, ver, what), v in sorted(c3.items()): out3.setdefault(names3[c], {}).setdefault("kind %d" % ver, {})[what] = int(v)
    res["control3_disagreements"] = out3; res["control3_examples"] = ex3
    plain = sum(v for (c, ver, what), v in c3.items() if c == 201 and what in ("100", "108"))
    res["control3_reader_missed_a_plain_spend"] = int(plain)
    # ---- the new set
    if full:
        parts = []; ns = {}
        for ver in (0, 8):
            o = old[old["ver"] == ver].copy(); n = node1[ver]; i = match(n, o); hit = i >= 0
            o["mx"][i[hit]] = np.maximum(o["mx"][i[hit]], n["mx"][hit]); o["n"][i[hit]] = np.minimum(o["n"][i[hit]].astype("u8") + n["n"][hit], 2**32 - 1)
            ns["keys" if ver == 0 else "scripts"] = {"old": int(len(o)), "seen_again_above_cut": int(hit.sum()), "new_above_cut": int((~hit).sum())}; parts += [o, n[~hit]]
        m = by_hash(parts); m.tofile(OUT + "/bch_spent_merged_v2.bin"); ns["rows"] = int(len(m)); res["new_set"] = ns
        k = m["k1"]; assert (k[1:] >= k[:-1]).all()
    # ---- keys shown another way, and what is not shown
    for cls, fname, label in ((1, "keys_in_scripts.bin", "keys_inside_scripts_or_inputs_of_another_form"), (3, "keys_in_outputs.bin", "keys_in_output_scripts"), (10, "wrapper_key_hashes.bin", "key_hashes_named_by_segwit_wrappers_NOT_shown"),
                              (32, "scripts_shown_by_32byte_script_addresses.bin", "scripts_shown_by_spends_of_script_addresses_with_a_32_byte_hash")):
        t = tab[tab["cls"] == cls]; s = to_set(t, cls); s.tofile(OUT + "/" + fname)
        res[label] = {"hashes": int(len(s)), "by_flag": {str(int(fl)): int((t["flag"] == fl).sum()) for fl in np.unique(t["flag"])}}
    res["inputs_whose_last_push_looks_like_a_signature"] = int(tab["n"][(tab["cls"] == 8) & (tab["flag"] == 8)].sum())
    # ---- pay to public key coins unspent on Bitcoin, spent on Bitcoin Cash
    hf, _ = spans("hits"); H = np.frombuffer(b"".join(open(f, "rb").read() for f in hf), dtype=np.dtype([("txid", "V32"), ("vout", "<u4"), ("ht", "<u4"), ("spender", "V32")]))
    can = {}
    for l in open(Q + "/watched_coins.tsv"):
        f = l.rstrip("\n").split("\t")
        if len(f) >= 7 and f[2] == "P2PK": can[(f[0], int(f[1]))] = (int(f[3]), int(f[4]), int(f[5]), f[6])
    rows = [(bytes(h["txid"])[::-1].hex(), int(h["vout"]), int(h["ht"])) for h in H]; info = [can.get((t, v)) for t, v, _ in rows]; known = [i for i in range(len(rows)) if info[i]]
    def summ(sel): return {"coins": len(sel), "keys_by_first_8_bytes": len({info[i][3] for i in sel}), "btc_on_bitcoin_side": round(sum(info[i][2] for i in sel) / 1e8, 2)}
    early = lambda i: info[i][1] == 1 and info[i][0] <= 100409
    res["p2pk_unspent_on_bitcoin_spent_on_bch"] = {"watched_coins": len(can), "all": summ(known), "above_block_845676": summ([i for i in known if rows[i][2] > CUT]),
        "rewards_2009_2010": summ([i for i in known if early(i)]), "rewards_2009_2010_above_845676": summ([i for i in known if early(i) and rows[i][2] > CUT]), "not_in_list": len(rows) - len(known)}
    with open(OUT + "/p2pk_hits.tsv", "w") as f:
        for i in known: f.write("%s\t%d\t%d\t%d\t%d\t%d\t%s\n" % (rows[i][0], rows[i][1], rows[i][2], info[i][0], info[i][1], info[i][2], info[i][3]))
    json.dump(res, open(OUT + "/aggregate.json", "w"), indent=1); print(json.dumps(res, indent=1))

if __name__ == "__main__": main()
