#!/usr/bin/env python3
"""rebuild_check.py - builds a published list again from the sets of its release and a snapshot of your own node,
and says whether it is the list that the release holds.

keylist_build.py always builds the list for the newest block. This script builds the list for the block of a release
of sets: the files of base/ and state/ as they were after the build of that block. It needs, in the same folder as
keylist_build.py expects (KEYLIST_ROOT):

  base/, state/      the files of the release
  bin/               dumpscan, addrtab and keytool, built from this folder
  src/               this file, keylist_build.py, build_site.py, index.src.html
  work/scan/, work/addr/   the coin set of your node at that block, as dumpscan and addrtab write it:

    bitcoin-cli -rpcclienttimeout=0 -named dumptxoutset /path/utxo.dat rollback=979107
    bin/dumpscan /path/utxo.dat work/scan 979107
    bin/addrtab work/scan/hashrec.bin work/addrtmp work/addr main 453507 100000

The dumptxoutset call rolls the node back to that block, writes the file and brings the node back to the tip.
The node does no other work until then.

  python3 src/rebuild_check.py [--txoutset-hash HASH]     HASH is txoutset_hash as dumptxoutset printed it

What is checked, one line each:
  the snapshot is of the block that state/state.json names, and every coin of it was read
  the set hash that dumpscan computed again from the file is the one the node gave
  the addresses with coins are those of state/prev_addr_keys.bin
  base/history_shown.bin has the size and SHA-256 that state/state.json gives, if the release was built with it
  the list is state/prev_list_keys.bin
  all.bin, cut by build_site.py, has the count and the SHA-256 of state/state.json
The built list is left in out/rebuild/list/. Everything is compared with the files of the release. Set the SHA-256 of all.bin
against the table in the README of the published list yourself.

A release whose state/state.json has "rules" of 2 or more and the same number in "rules_run" and "runs" was built with the
rule of the other address forms (other_forms in keylist_build.py), and this script applies it too. The list of block 979,107
was built before that rule. If, with the same number in "rules_run" and "runs", "rules" is 3 or more and "history_sig" names
a file, the release was built with base/history_shown.bin too, the set of a full pass over the history of the chain, and this
script applies it. The lists of blocks 979,107 and 979,179 were built without it, and the file is not used for them even when
it is in base/.

Why the sets after a build give the list of that build: node_named.bin and node_shown.bin after the build are the
sets the build used. prev_btc.bin after the build is the one before it plus addresses that the build put into the
list for a reason on the Bitcoin chain, so it adds nothing."""
import argparse, hashlib, json, os, subprocess, sys
import numpy as np
import keylist_build as kb
from keylist_build import U8, AREC, BASE, STATE, WORK, OUT, SRC, isin, isin_file, load, jload, other_form_named

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--txoutset-hash", default=""); a = ap.parse_args()
    st = jload(os.path.join(STATE, "state.json")); chains = jload(os.path.join(BASE, "chains.json"))
    if not st or not chains: print("state/state.json and base/chains.json of the release are not there"); return 2
    rel = st["release"]; H = rel["block"]; bad = []
    def check(good, what):
        print("%-5s%s" % ("ok" if good else "FAIL", what), flush=True)
        if not good: bad.append(what)
    m = dict(l.rstrip("\n").split("\t", 1) for l in open(os.path.join(WORK, "scan", "meta.tsv")) if "\t" in l)
    check(st["last_height"] == H and m.get("base_hash") == st["last_hash"], "the snapshot is of block %d: %s" % (H, m.get("base_hash")))
    check(m.get("coins_parsed") == m.get("coins_in_metadata") and m.get("trailing_bytes") == "none", "every coin of the snapshot was read: %s" % m.get("coins_parsed"))
    sethash = m.get("hash_serialized_3_recomputed")
    if a.txoutset_hash: check(sethash == a.txoutset_hash, "the set hash computed again from the file is the one the node gave: %s" % sethash)
    else: print("     the set hash computed again from the file: %s (compare it with txoutset_hash of dumptxoutset)" % sethash)
    A = np.memmap(os.path.join(WORK, "addr", "addr.bin"), dtype=AREC, mode="r"); n = len(A)
    cat = np.empty(n, "u1"); K = np.empty(n, U8); hh = np.empty((n, 32), "u1")
    for s in range(0, n, 4_000_000):
        b = A[s:s + 4_000_000]; cat[s:s + len(b)] = b["cat"]; K[s:s + len(b)] = b["key8"]; hh[s:s + len(b)] = np.frombuffer(b["h"].tobytes(), "u1").reshape(-1, 32)
    del A
    o = np.argsort(K, kind="stable"); K, cat, hh = K[o], cat[o], hh[o]; del o
    check(np.array_equal(K, load(os.path.join(STATE, "prev_addr_keys.bin"))), "addresses with coins: %d, the same as state/prev_addr_keys.bin" % n)
    btc = isin_file(K, os.path.join(BASE, "everspent_sorted.bin"))
    for name in ("node_named.bin", "node_shown.bin", "prev_btc.bin"): btc |= isin(K, load(os.path.join(STATE, name)))
    if st.get("rules", 1) >= 2 and st.get("rules_run") == st.get("runs"):
        if not os.path.exists(os.path.join(kb.BIN, "keytool")): check(False, "bin/keytool is there (this release was built with the rule of the other address forms)"); print("NOT THE SAME: bin/keytool is missing"); return 1
        f_o = other_form_named(cat, K, hh, load(os.path.join(STATE, "node_named.bin")))[0]; btc |= f_o
        print("     the rule of the other address forms: %d addresses" % int(f_o.sum()), flush=True)
    del hh
    hs = st.get("history_sig") if st.get("rules", 1) >= 3 and st.get("rules_run") == st.get("runs") else None
    if hs:                                  # the last build had base/history_shown.bin; a build by older code after it leaves history_sig but did not use the file
        try: hist, sig = kb.load_sorted(os.path.join(BASE, "history_shown.bin"))
        except kb.Stop as e: hist, sig = np.zeros(0, U8), None; print("     " + str(e))
        check(sig == hs, "base/history_shown.bin is the file that state/state.json names: %s" % " ".join(map(str, hs)))
        f_h = isin(K, hist); btc |= f_h; print("     the set of the history pass: %d addresses" % int(f_h.sum()), flush=True)
    keyaddr = (cat == 5) | (cat == 7); other = np.zeros(n, bool)
    for c in chains: other |= isin(K, load(os.path.join(BASE, c["file"]))) & keyaddr       # only addresses of a key, as in keylist_build.py
    L = K[btc | other]
    print("     by the Bitcoin chain %d, by another chain only %d" % (int(btc.sum()), int((other & ~btc).sum())), flush=True)
    check(np.array_equal(L, load(os.path.join(STATE, "prev_list_keys.bin"))), "the list: %d addresses, the same as state/prev_list_keys.bin" % len(L))
    out = os.path.join(OUT, "rebuild"); os.makedirs(out, exist_ok=True); keys = os.path.join(out, "keys_list.bin"); L.tofile(keys)
    lines = [c.get("line") for c in chains]
    r = subprocess.run([sys.executable, os.path.join(SRC, "build_site.py"), keys, "--page-dir", os.path.join(out, "page"), "--data-dir", os.path.join(out, "list"),
                        "--data-url", kb.DATA_URL, "--block", str(H), "--block-time", rel["block_time"], "--repo", kb.PAGE_REPO]
                       + (["--chains", json.dumps(lines)] if all(lines) else []), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode: print(r.stdout[-2000:]); check(False, "build_site.py ran")
    else:
        meta = json.load(open(os.path.join(out, "list", "meta.json"))); sha = hashlib.sha256(open(os.path.join(out, "list", "all.bin"), "rb").read()).hexdigest()
        check(meta["count"] == rel["count"] and sha == meta["sha256"] == rel["sha256"], "all.bin: %d addresses, SHA-256 %s, as in state/state.json" % (meta["count"], sha))
    print("THE SAME LIST" if not bad else "NOT THE SAME: %d of the checks failed" % len(bad))
    return 1 if bad else 0

if __name__ == "__main__": sys.exit(main())
