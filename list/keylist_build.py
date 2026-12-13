#!/usr/bin/env python3
"""keylist_build.py - builds the list of addresses whose key or script is public, from the node on this machine.

One run:
  gates     the node is at the tip, the disk has room
  snapshot  dumptxoutset latest -> a file in the folder the node may write to
  scan      dumpscan (every coin, the set hash recomputed and compared with the node's) -> addrtab (one row per address)
  blocks    every block from the last run to the snapshot block, read from the node, -> keytool -> keys and scripts shown
  list      addresses with coins whose fingerprint is in one of the sets:
              base/everspent_sorted.bin   every address a public dataset names in an input, up to block 978,976 (fixed)
              base/chains.json            the other chains read: for each a file of fingerprints (P2PKH and P2WPKH addresses of keys
                                          that spent on that chain) and the line that names it in the description of the list.
                                          Without this file: base/bch_keys.bin alone, as in the first lists
              base/history_shown.bin      optional, fixed: addresses with coins at block 979,179 whose key or script a full pass over the
                                          history of the chain shows up to block 979,085, in any address form. Without it: as before
              state/prev_btc.bin          every address an earlier list held for a reason on the Bitcoin chain
              state/node_named.bin        addresses named by inputs of their own kind in blocks this node read
              state/node_shown.bin        keys shown another way: in an input of another kind, or in an output script. From the build
                                          for block 979,915 on keytool also writes every key it sees in a block as the 3... address that
                                          wraps it (P2SH-P2WPKH), and a key published in 65 bytes as the three addresses of its 33-byte form.
                                          For a key that sits in an unspent output only its hash is known here: the 3... address of
                                          that hash is kept, the 33-byte form of a 65-byte key is not
            and addresses with coins that have another address form which an input names, in the dataset or in the blocks of this node
            (other_forms): P2PKH, P2WPKH and P2SH-P2WPKH of one key hash; a P2WSH address whose script was spent behind a P2SH
            address, plain or P2SH-P2WSH. The hash of a P2SH address does not give its other forms, so this is found from one side only.
            The nested forms (P2SH-P2WPKH, P2SH-P2WSH) are taken from the dataset alone: in a block a real nested spend shows the key
            or the script itself, and a push of 00 14 <hash> in some other input shows nothing
  site      src/build_site.py cuts the list into pieces
  checks    the new list against the previous one: nothing that still holds coins may leave it, and every address that
            held coins before and is new in the list must be explained by the blocks in between
  push      one commit with all.bin, d/, meta.json to the private inbox repository

  keylist_build.py                   the whole run
  keylist_build.py --mode no-push    stop before the push
  keylist_build.py --mode push-only  push what the last run built
A file state/allow_change_once with a number lifts the limit on the change of the counts for one run; a file state/keep_addr_once keeps
the table of addresses of one run in out/addr_table_<block>.bin. A file state/reread_from_once with a block height makes one run read
the blocks from that height on (after a change of keytool). Blocks an earlier run read are read again. Blocks below 978,755, where the
first run of this script began, were never in the two node sets: all they show goes into them at once, and they grow by that much.
The height must not be below what the node keeps: a run with such a file stops at the gates, before the snapshot.
A fingerprint here is the first 8 bytes of SHA-256 of the address text, kept as a little-endian number."""
import argparse, base64, fcntl, hashlib, http.client, json, os, shutil, struct, subprocess, sys, threading, time
import numpy as np

ROOT = os.environ.get("KEYLIST_ROOT", "/srv/keylist")
BIN, SRC, BASE, STATE, WORK, OUT, LOGD = (os.path.join(ROOT, d) for d in ("bin", "src", "base", "state", "work", "out", "log"))
COOKIE = os.environ.get("KEYLIST_COOKIE", "/srv/btcnode/data/.cookie")
RPC_PORT = int(os.environ.get("KEYLIST_RPC_PORT", "8332"))
DUMP_DIR = os.environ.get("KEYLIST_DUMP_DIR", "/srv/btcnode/dump")
REMOTE = os.environ.get("KEYLIST_REMOTE", "git@github.com:shridlock/key-list-inbox.git")
SSH_KEY = os.path.join(ROOT, ".ssh", "id_ed25519"); KNOWN_HOSTS = os.path.join(ROOT, ".ssh", "known_hosts")
GIT_NAME = "shridlock"; GIT_MAIL = "212235593+shridlock@users.noreply.github.com"
PAGE_REPO = "https://github.com/shridlock/is-my-key-public"; DATA_URL = "../is-my-key-public-data/"
DISK_GUARD_GIB = 250      # another guard on this machine stops its downloads below this much free space
NEED_GIB = 20             # what one run takes at its peak (about 16), with room
OVERLAP = 6               # blocks read again below the last run
MAX_CHANGE = 0.03         # the count of the list and of all addresses may move this much between two runs;
                          # a file state/allow_change_once with a number (0.10) lifts it for one run and is removed after it
RULES = 3                 # 2: another address form of the same key hash or script counts (other_forms); 3: base/history_shown.bin counts.
RULES_MAX_NEW = 20000     # What a new rule adds needs no block to explain it in the first build that has it, up to this many addresses
                          # (block 979,107: 7,869; block 979,179: 13,205). The same holds for the first build after history_shown.bin is replaced
CANARY = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"   # the address of the first block: its key is in the block itself, it must stay listed
U8 = "<u8"
AREC = np.dtype([("cat", "u1"), ("pad", "V7"), ("h", "V32"), ("key8", U8), ("sats", U8), ("sats_cb", U8), ("sats_t1", U8), ("sats_t2", U8),
                 ("n", "<u4"), ("n_cb", "<u4"), ("n_t1", "<u4"), ("n_t2", "<u4"), ("min_ht", "<u4"), ("max_ht", "<u4"), ("pad2", "V8")])
RREC = np.dtype({"names": ["cls", "k", "ht"], "formats": ["u1", U8, "<u4"], "offsets": [0, 1, 9], "itemsize": 13})
CATS = {5: "p2pkh", 6: "p2sh", 7: "p2wpkh", 8: "p2wsh"}
assert AREC.itemsize == 112

def now(): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
def log(*a): print(now(), *a, flush=True)
class Stop(Exception): pass
STEP = "start"
def step(name):
    global STEP; STEP = name; log("=====", name)
def jload(p, default=None):
    try:
        with open(p) as f: return json.load(f)
    except FileNotFoundError: return default
def jsave(p, obj):
    with open(p + ".tmp", "w") as f: json.dump(obj, f, indent=1); f.write("\n")
    os.replace(p + ".tmp", p)
def status(**kw): jsave(os.path.join(STATE, "status.json"), {"ts": int(time.time()), "time": now(), **kw})
def clear(folder):
    """Empties a folder and keeps the folder itself: under the service it is a mount point and cannot be removed."""
    os.makedirs(folder, exist_ok=True)
    for f in os.listdir(folder):
        p = os.path.join(folder, f)
        if os.path.isdir(p) and not os.path.islink(p): shutil.rmtree(p, ignore_errors=True)
        else: os.remove(p)
def run(cmd, **kw):
    log("run:", " ".join(cmd)); r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)
    for line in r.stdout.splitlines()[-25:]: log("   ", line)
    if r.returncode: raise Stop("%s ended with code %d" % (os.path.basename(cmd[0]), r.returncode))
    return r.stdout
def sha256d(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def key8(text): return np.frombuffer(hashlib.sha256(text.encode()).digest()[:8], dtype=U8)[0]
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def p2sh_key8(h20):
    """the fingerprint of the P2SH address of a 20-byte script hash"""
    raw = b"\x05" + h20; raw += sha256d(raw)[:4]; v = int.from_bytes(raw, "big"); s = ""
    while v: v, r = divmod(v, 58); s = B58[r] + s
    return key8(s)

# ---- the node
def rpc(method, params=(), timeout=120):
    with open(COOKIE, "rb") as f: auth = base64.b64encode(f.read().strip()).decode()
    c = http.client.HTTPConnection("127.0.0.1", RPC_PORT, timeout=timeout)
    try:
        c.request("POST", "/", json.dumps({"jsonrpc": "1.0", "id": "keylist", "method": method, "params": list(params)}),
                  {"Authorization": "Basic " + auth, "Content-Type": "text/plain"})
        j = json.loads(c.getresponse().read())
    finally: c.close()
    if j.get("error"): raise Stop("node, %s: %s" % (method, j["error"]))
    return j["result"]

class Probe(threading.Thread):
    """Asks the node for its height once a second and keeps the longest wait: that is how long the snapshot held the node."""
    def __init__(self): super().__init__(daemon=True); self.stop = threading.Event(); self.longest = 0.0; self.calls = 0
    def run(self):
        while not self.stop.is_set():
            t = time.time()
            try: rpc("getblockcount", timeout=1800)
            except Exception: pass
            self.longest = max(self.longest, time.time() - t); self.calls += 1; self.stop.wait(1)

def reread_from():
    """state/reread_from_once: the block height from which this run reads the blocks, or None"""
    p = os.path.join(STATE, "reread_from_once")
    if not os.path.exists(p): return None
    try: return int(open(p).read().strip())
    except (ValueError, OSError) as e: log("reread_from_once is not a readable number, ignored (%s)" % type(e).__name__); return None

def gates():
    step("gates")
    free = shutil.disk_usage(ROOT).free / 2**30
    log("disk: %.0f GiB free, the run needs %d above the guard of %d" % (free, NEED_GIB, DISK_GUARD_GIB))
    if free < DISK_GUARD_GIB + NEED_GIB: raise Stop("not enough disk: %.0f GiB free, need %d" % (free, DISK_GUARD_GIB + NEED_GIB))
    info = rpc("getblockchaininfo")
    log("node: blocks %d, headers %d, pruned from %s, initial download %s" % (info["blocks"], info["headers"], info.get("pruneheight"), info["initialblockdownload"]))
    if info["initialblockdownload"] or info["headers"] - info["blocks"] > 2: raise Stop("the node is not at the tip")
    rr = reread_from()
    if rr is not None and (rr < 0 or rr < (info.get("pruneheight") or 0)):
        raise Stop("reread_from_once asks for block %d, the node keeps blocks from %s: remove the file or write a higher block into it" % (rr, info.get("pruneheight")))
    return info

def clean_dump_dir():
    for f in os.listdir(DUMP_DIR):
        if f.startswith("utxo_keylist_"):
            try: os.remove(os.path.join(DUMP_DIR, f)); log("removed", f)
            except OSError as e: log("could not remove", f, e)

def snapshot():
    step("snapshot")
    clean_dump_dir()
    path = os.path.join(DUMP_DIR, "utxo_keylist_%s.dat" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    p = Probe(); p.start(); t = time.time()
    try: d = rpc("dumptxoutset", [path, "latest"], timeout=7200)
    finally: p.stop.set()
    p.join(timeout=5)
    log("dumptxoutset: block %d %s, coins %d, %.0f s; the longest wait of another call was %.1f s (%d calls)"
        % (d["base_height"], d["base_hash"], d["coins_written"], time.time() - t, p.longest, p.calls))
    hdr = rpc("getblockheader", [d["base_hash"]])
    if hdr["height"] != d["base_height"]: raise Stop("the header of the snapshot block has another height")
    d["block_time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(hdr["time"])); d["freeze_s"] = round(p.longest, 1)
    return d

def scan(d):
    step("scan")
    H = d["base_height"]; sc = os.path.join(WORK, "scan"); os.makedirs(sc, exist_ok=True)
    run(["nice", "-n", "15", os.path.join(BIN, "dumpscan"), d["path"], sc, str(H)])
    os.remove(d["path"]); log("the snapshot file is removed")
    m = dict(l.rstrip("\n").split("\t", 1) for l in open(os.path.join(sc, "meta.tsv")) if "\t" in l)
    ok = (m.get("hash_serialized_3_recomputed") == d["txoutset_hash"] and m.get("coins_parsed") == m.get("coins_in_metadata") == str(d["coins_written"])
          and m.get("trailing_bytes") == "none" and m.get("base_hash") == d["base_hash"])
    log("set hash: recomputed %s, node %s; coins read %s, node %s" % (m.get("hash_serialized_3_recomputed"), d["txoutset_hash"], m.get("coins_parsed"), d["coins_written"]))
    if not ok: raise Stop("the snapshot file does not agree with what the node said")
    ad = os.path.join(WORK, "addr")
    run(["nice", "-n", "15", os.path.join(BIN, "addrtab"), os.path.join(sc, "hashrec.bin"), os.path.join(WORK, "addrtmp"), ad, "main", str(H - 525600), "100000"])
    os.remove(os.path.join(sc, "hashrec.bin")); shutil.rmtree(os.path.join(WORK, "addrtmp"), ignore_errors=True)
    return {"total_sats": int(m["total_sats"]), "coins": int(m["coins_parsed"])}

def blocks(d, st):
    """Walks back from the snapshot block by the links in the headers, so the blocks are those of the snapshot's own chain."""
    step("blocks")
    H = d["base_height"]; last = st["last_height"]; lo = last - OVERLAP + 1
    if H < last: raise Stop("the snapshot block %d is below the last run %d" % (H, last))
    rr = reread_from()                                  # a block height in state/reread_from_once. The file is removed after the commit
    if rr is not None and rr < lo: lo = rr; log("reread_from_once: the blocks are read from %d" % lo)
    out = os.path.join(OUT, "run_new.bin")            # in out/, so that the commit can rename it inside one folder
    with open(out, "wb") as fo:
        p = subprocess.Popen([os.path.join(BIN, "keytool"), "blocks"], stdin=subprocess.PIPE, stdout=fo, stderr=subprocess.PIPE)
        try:
            h, bh, n, size = H, d["base_hash"], 0, 0
            while h >= lo:
                raw = bytes.fromhex(rpc("getblock", [bh, 0]))
                if sha256d(raw[:80])[::-1].hex() != bh: raise Stop("block %d: the hash of the header is not the hash asked for" % h)
                if h == last and bh != st["last_hash"] and lo > last - 100:
                    log("block %d is not the block the last run ended on (a reorganisation): reading 100 blocks below it" % h); lo = last - 100 + 1
                p.stdin.write(struct.pack("<II", h, len(raw))); p.stdin.write(raw); n += 1; size += len(raw)
                bh = raw[4:36][::-1].hex(); h -= 1
            p.stdin.close(); err = p.stderr.read().decode(); rc = p.wait()
        except BaseException:
            p.kill(); raise
    log("keytool:", err.strip())
    if rc or ("DONE blocks=%d heights %d..%d " % (n, lo, H)) not in err: raise Stop("the block pass did not end as expected")
    return {"from": lo, "to": H, "blocks": n, "bytes": size, "file": out}

# ---- sets of fingerprints
def load(p): return np.fromfile(p, dtype=U8) if os.path.exists(p) else np.zeros(0, U8)
def save(p, a):
    np.ascontiguousarray(a, dtype=U8).tofile(p + ".new"); os.replace(p + ".new", p)
def load_sorted(p):
    """a fixed set that must be whole, sorted and with no repeats -> (the set, [name, size, SHA-256 of the file]); without the file (empty, None)"""
    if not os.path.exists(p): return np.zeros(0, U8), None
    b = open(p, "rb").read(); name = os.path.basename(p)
    if len(b) % 8: raise Stop("%s has %d bytes, not a multiple of 8" % (name, len(b)))
    a = np.frombuffer(b, dtype=U8)
    if len(a) > 1 and not (a[1:] > a[:-1]).all(): raise Stop("%s is not sorted, or a fingerprint repeats" % name)
    return a, [name, len(b), hashlib.sha256(b).hexdigest()]
def isin(q, s):
    """q in s; s sorted, no repeats"""
    if not len(s) or not len(q): return np.zeros(len(q), bool)
    j = np.searchsorted(s, q); j[j == len(s)] = 0; return s[j] == q
def merge(old, new):
    """old and new sorted, no repeats -> their union, sorted. Takes about twice the size of old at its peak."""
    add = new[~isin(new, old)]
    if not len(add): return old
    a = np.concatenate([old, add]); a.sort(); return a
def isin_file(qs, path, chunk=1 << 26):
    """the same for a sorted file too large for memory; qs must be sorted"""
    E = np.memmap(path, dtype=U8, mode="r"); out = np.zeros(len(qs), bool)
    for s in range(0, len(E), chunk):
        c = np.array(E[s:s + chunk]); lo = np.searchsorted(qs, c[0], "left"); hi = np.searchsorted(qs, c[-1], "right")
        if hi > lo: out[lo:hi] |= isin(qs[lo:hi], c)
    return out
def vis_keys(path):
    """viskeys.bin of dumpscan (1 byte source, 20 bytes hash of a key that sits in an unspent output) -> its P2PKH and P2WPKH address
    and the 3... address that wraps it (P2SH-P2WPKH)"""
    v = np.fromfile(path, dtype=np.dtype([("src", "u1"), ("h", "V20")]))
    r = subprocess.run([os.path.join(BIN, "keytool"), "h160x"], input=np.ascontiguousarray(v["h"]).tobytes(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode or len(r.stdout) != 24 * len(v): raise Stop("keytool h160x failed")
    return np.unique(np.frombuffer(r.stdout, dtype=U8))

def other_forms(cat, K, hh):
    """For each address with coins, the fingerprints of the other address forms of the same key hash or the same script (0 where none):
      a P2PKH or P2WPKH address: the other of the two, and the P2SH-P2WPKH address of the same 20-byte key hash;
      a P2WSH address: the P2SH address of the same script, plain and as P2SH-P2WSH.
    A spend from one form shows the key or the script of the others. cat, K: kind and fingerprint of each address; hh: its 32 bytes of hash."""
    of1 = np.zeros(len(K), U8); of2 = np.zeros(len(K), U8)
    ik = np.where((cat == 5) | (cat == 7))[0]
    r = subprocess.run([os.path.join(BIN, "keytool"), "h160x"], input=np.ascontiguousarray(hh[ik, :20]).tobytes(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode or len(r.stdout) != 24 * len(ik): raise Stop("keytool h160x failed")
    t = np.frombuffer(r.stdout, dtype=U8).reshape(-1, 3); pk = cat[ik] == 5
    if not np.array_equal(np.where(pk, t[:, 0], t[:, 1]), K[ik]): raise Stop("keytool h160x does not give the fingerprints of the table of addresses")
    of1[ik] = np.where(pk, t[:, 1], t[:, 0]); of2[ik] = t[:, 2]
    for i in np.where(cat == 6)[0][:1000]:
        if p2sh_key8(hh[i, :20].tobytes()) != K[i]: raise Stop("a P2SH fingerprint made here is not the one of the table of addresses")
    rmd = lambda b: hashlib.new("ripemd160", b).digest()
    for i in np.where(cat == 8)[0]:
        p = hh[i].tobytes(); of1[i] = p2sh_key8(rmd(p)); of2[i] = p2sh_key8(rmd(hashlib.sha256(b"\x00\x20" + p).digest()))
    return of1, of2

def other_form_named(cat, K, hh, named):
    """True where another address form of the address is named by an input: in the dataset, or for the first form in the blocks of this node (named)."""
    of1, of2 = other_forms(cat, K, hh); n = len(K)
    q = np.concatenate([of1, of2]); j = np.argsort(q); r = np.zeros(len(q), bool)
    r[j] = isin_file(q[j], os.path.join(BASE, "everspent_sorted.bin")); del j
    r[:n] |= isin(of1, named)       # the nested forms (of2) count only from the dataset: keytool takes the last push of any push-only scriptSig
    r &= q != 0                     # for a P2SH script, so a block can name 00 14 <hash> with no key; a real nested spend shows the key or script itself
    return r[:n] | r[n:], of1, of2

def make_list(d, bl, st):
    step("list")
    A = np.memmap(os.path.join(WORK, "addr", "addr.bin"), dtype=AREC, mode="r"); n = len(A)
    cat = np.empty(n, "u1"); K = np.empty(n, U8); sats = np.empty(n, U8); hh = np.empty((n, 32), "u1")
    for s in range(0, n, 4_000_000):
        b = A[s:s + 4_000_000]; cat[s:s + len(b)] = b["cat"]; K[s:s + len(b)] = b["key8"]; sats[s:s + len(b)] = b["sats"]
        hh[s:s + len(b)] = np.frombuffer(b["h"].tobytes(), "u1").reshape(-1, 32)
    del A
    o = np.argsort(K, kind="stable"); K, cat, sats, hh = K[o], cat[o], sats[o], hh[o]; del o
    if n > 1 and (K[1:] == K[:-1]).any(): log("note: %d addresses share a fingerprint of 8 bytes with another" % int((K[1:] == K[:-1]).sum()))
    R = np.fromfile(bl["file"], dtype=RREC)
    run1 = np.unique(R["k"][R["cls"] == 1]); run2 = np.unique(R["k"][R["cls"] == 2]); del R
    visr = vis_keys(os.path.join(WORK, "scan", "viskeys.bin"))
    named = merge(load(os.path.join(STATE, "node_named.bin")), run1)
    shown = merge(merge(load(os.path.join(STATE, "node_shown.bin")), run2), visr)
    prev_btc = load(os.path.join(STATE, "prev_btc.bin")); chains = jload(os.path.join(BASE, "chains.json")) or [{"file": "bch_keys.bin", "line": None}]
    hist, hsig = load_sorted(os.path.join(BASE, "history_shown.bin"))
    log("sets: this run named %d, shown %d, keys in unspent outputs %d; kept named %d (%.0f MB), shown %d (%.0f MB), earlier lists %d, other chains %d, history pass %d"
        % (len(run1), len(run2), len(visr), len(named), len(named) * 8 / 1e6, len(shown), len(shown) * 8 / 1e6, len(prev_btc), len(chains), len(hist)))
    f_e = isin_file(K, os.path.join(BASE, "everspent_sorted.bin"))
    f_n1 = isin(K, named); f_n2 = isin(K, shown); f_p = isin(K, prev_btc); keyaddr = (cat == 5) | (cat == 7)
    f_o, of1, of2 = other_form_named(cat, K, hh, named); del hh
    f_h = isin(K, hist); del hist                        # an empty set when the file is not there
    btc0 = f_e | f_n1 | f_n2 | f_p; btc = btc0 | f_o | f_h; f_b = np.zeros(n, bool); by_chain = {}
    for c in chains:                                     # only addresses of a key: a script on another chain does not show the keys behind a Bitcoin script address
        f = isin(K, load(os.path.join(BASE, c["file"]))) & keyaddr; name = (c.get("line") or c["file"]).split(" to ")[0]
        by_chain[name] = {"fingerprints": int(os.path.getsize(os.path.join(BASE, c["file"])) // 8), "addresses": [int(f.sum()), round(float(sats[f].sum()) / 1e8, 2)],
                          "not_shown_on_bitcoin": [int((f & ~btc).sum()), round(float(sats[f & ~btc].sum()) / 1e8, 2)], "new_after_the_chains_before_it": [int((f & ~btc & ~f_b).sum()), round(float(sats[f & ~btc & ~f_b].sum()) / 1e8, 2)]}
        f_b |= f
    inlist = btc | f_b
    B = lambda m: round(float(sats[m].sum()) / 1e8, 2)
    rep = {"block": d["base_height"], "block_hash": d["base_hash"], "block_time": d["block_time"], "addresses": int(n), "addresses_btc": B(np.ones(n, bool)),
           "in_list": [int(inlist.sum()), B(inlist)], "not_in_list": [int((~inlist).sum()), B(~inlist)],
           "by_reason": {"dataset_named": [int(f_e.sum()), B(f_e)], "node_named": [int(f_n1.sum()), B(f_n1)], "node_shown": [int(f_n2.sum()), B(f_n2)],
                         "earlier_lists": [int(f_p.sum()), B(f_p)], "other_form": [int(f_o.sum()), B(f_o)], "other_form_only": [int((f_o & ~btc0).sum()), B(f_o & ~btc0)],
                         "history_pass": [int(f_h.sum()), B(f_h)], "history_pass_only": [int((f_h & ~btc0 & ~f_o).sum()), B(f_h & ~btc0 & ~f_o)],
                         "other_chains": [int(f_b.sum()), B(f_b)],
                         "other_chains_only": [int((f_b & ~btc).sum()), B(f_b & ~btc)], "by_chain": by_chain, "node_only": [int(((f_n1 | f_n2) & ~f_e & ~f_p).sum()), B((f_n1 | f_n2) & ~f_e & ~f_p)]},
           "by_kind": {nm: {"addresses": int((cat == c).sum()), "in_list": [int((inlist & (cat == c)).sum()), B(inlist & (cat == c))]} for c, nm in CATS.items()}}
    # ---- the new list against the previous one
    pa = load(os.path.join(STATE, "prev_addr_keys.bin")); pl = load(os.path.join(STATE, "prev_list_keys.bin")); L = K[inlist]
    left = pl[~isin(pl, L)]; left_holding = int(isin(left, K).sum())
    add_m = inlist & ~isin(K, pl); held = add_m & isin(K, pa)
    explained = isin(K, run1) | isin(K, run2) | isin(K, visr) | (f_o & isin(of1, run1))     # the last: its other form was spent from in these blocks
    if st.get("rules", 1) < RULES or st.get("rules_run") != st.get("runs") or hsig != st.get("history_sig"):
        # a rule is new, a build without it ran in between, or history_shown.bin was put in, taken out or replaced since the last
        # build (its name, size and SHA-256 are kept in state.json)
        no = int((f_o & ~btc0 & ~f_b & add_m).sum()); nh = int((f_h & ~btc0 & ~f_o & ~f_b & add_m).sum())
        if no + nh > RULES_MAX_NEW: raise Stop("the new rules add %d addresses at once (other address forms %d, history pass %d), more than %d" % (no + nh, no, nh, RULES_MAX_NEW))
        explained |= f_o | f_h; log("the rules are new in this build or history_shown.bin changed: the other address forms add %d addresses, the history pass %d more;"
                                    " they are taken as explained in this run" % (no, nh))
    sig = [[c["file"], os.path.getsize(os.path.join(BASE, c["file"]))] for c in chains]
    if sig != st.get("chains_sig"):       # the sets of other chains were replaced by hand since the last build: what they add needs no block to explain it, this once
        explained |= f_b & ~btc; log("the sets of other chains changed since the last build; what they add is taken as explained in this run")
    unexpl = held & ~explained
    rep["against_previous"] = {"previous_block": st["last_height"], "previous_list": int(len(pl)), "left_the_list": int(len(left)), "left_but_still_hold_coins": left_holding,
                               "new_in_list": [int(add_m.sum()), B(add_m)], "new_and_held_coins_before": [int(held.sum()), B(held)],
                               "new_and_did_not_hold_coins_before": [int((add_m & ~held).sum()), B(add_m & ~held)],
                               "held_before_and_not_explained_by_blocks": [int(unexpl.sum()), B(unexpl)],
                               "not_explained_and_named_by_dataset": int((unexpl & f_e).sum())}
    rep["canary_listed"] = bool(isin(np.array([key8(CANARY)], U8), L)[0]); rep["chains_sig"] = sig; rep["history_sig"] = hsig
    rep["chains"] = [c["line"] for c in chains] if all(c.get("line") for c in chains) else None
    np.ascontiguousarray(K[unexpl]).tofile(os.path.join(OUT, "unexplained_%d.bin" % d["base_height"]))
    L.tofile(os.path.join(WORK, "keys_list.bin"))
    new_state = {"named": named, "shown": shown, "prev_btc": merge(prev_btc, np.unique(K[btc])), "prev_addr": K, "prev_list": L}
    return rep, new_state

def site(d, rep):
    step("site")
    new = os.path.join(OUT, "new"); shutil.rmtree(new, ignore_errors=True); page = os.path.join(WORK, "page")
    o = run([sys.executable, os.path.join(SRC, "build_site.py"), os.path.join(WORK, "keys_list.bin"), "--page-dir", page, "--data-dir", new,
             "--data-url", DATA_URL, "--block", str(d["base_height"]), "--block-time", d["block_time"], "--repo", PAGE_REPO] + (["--chains", json.dumps(rep["chains"])] if rep.get("chains") else []))
    meta = jload(os.path.join(new, "meta.json")); whole = open(os.path.join(new, "all.bin"), "rb").read()
    names = sorted(os.listdir(os.path.join(new, "d")))
    ok = (meta["block"] == d["base_height"] and meta["count"] * 6 == len(whole) and hashlib.sha256(whole).hexdigest() == meta["sha256"]
          and names == ["%03x.bin" % i for i in range(4096)] and all(os.path.getsize(os.path.join(new, "d", x)) == meta["piece_bytes"] for x in names))
    if not ok: raise Stop("the built folder does not agree with its meta.json")
    shutil.rmtree(page, ignore_errors=True)
    rep["meta"] = meta; return meta

def checks(rep, st, first):
    step("checks")
    bad = []; ap = rep["against_previous"]; rel = st.get("release") or {}; lim = 0.05 if first else MAX_CHANGE
    once = os.path.join(STATE, "allow_change_once")
    if os.path.exists(once):
        try: lim = min(0.5, max(lim, float(open(once).read().strip()))); log("allow_change_once: the counts may move by %.0f%% in this run" % (lim * 100))
        except ValueError: log("allow_change_once does not hold a number, ignored")
    if not rep["canary_listed"]: bad.append("the address of the first block is not in the list")
    if ap["left_but_still_hold_coins"]: bad.append("%d addresses left the list and still hold coins" % ap["left_but_still_hold_coins"])
    if ap["held_before_and_not_explained_by_blocks"][0] and not first:
        bad.append("%d addresses are new in the list, held coins before, and no block in between shows their key" % ap["held_before_and_not_explained_by_blocks"][0])
    for name, new, old in (("the list", rep["meta"]["count"], rel.get("count")), ("all addresses", rep["addresses"], rel.get("addresses"))):
        if old and abs(new - old) > lim * old: bad.append("%s moved from %d to %d, more than %.0f%%" % (name, old, new, lim * 100))
    if rel.get("block") and rep["block"] <= rel["block"]: bad.append("the block %d is not above the previous %d" % (rep["block"], rel["block"]))
    for b in bad: log("CHECK FAILED:", b)
    if bad: raise Stop("; ".join(bad))
    log("checks passed")

def commit(rep, ns, d, bl, st):
    step("commit")
    for name, arr in (("node_named", ns["named"]), ("node_shown", ns["shown"]), ("prev_btc", ns["prev_btc"]), ("prev_addr_keys", ns["prev_addr"]), ("prev_list_keys", ns["prev_list"])):
        save(os.path.join(STATE, name + ".bin"), arr)
    cur = os.path.join(OUT, "current"); old = os.path.join(OUT, "old"); shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(cur): os.rename(cur, old)
    os.rename(os.path.join(OUT, "new"), cur); shutil.rmtree(old, ignore_errors=True)
    st.update({"last_height": d["base_height"], "last_hash": d["base_hash"], "runs": st.get("runs", 0) + 1, "rules": RULES, "rules_run": st.get("runs", 0) + 1, "chains_sig": rep.get("chains_sig"), "history_sig": rep.get("history_sig"),
               "release": {"block": rep["block"], "block_time": rep["block_time"], "count": rep["meta"]["count"], "addresses": rep["addresses"], "sha256": rep["meta"]["sha256"],
                           "built": now(), "pushed": None}})
    jsave(os.path.join(STATE, "state.json"), st)
    jsave(os.path.join(OUT, "report_%d.json" % rep["block"]), rep)
    os.replace(bl["file"], os.path.join(OUT, "run_last.bin"))      # the records of the last block pass, with heights, for a look by hand
    keep = os.path.join(STATE, "keep_addr_once")                   # a file with this name asks to keep the table of addresses of this run (5.8 GB) for counts that need balances
    if os.path.exists(keep):
        shutil.copyfile(os.path.join(WORK, "addr", "addr.bin"), os.path.join(OUT, "addr_table_%d.bin" % rep["block"])); os.remove(keep); log("the table of addresses is kept in out/")
    for once in ("allow_change_once", "reread_from_once"):
        if os.path.exists(os.path.join(STATE, once)): os.remove(os.path.join(STATE, once))

def push(st):
    step("push")
    rel = st.get("release") or {}; cur = os.path.join(OUT, "current"); meta = jload(os.path.join(cur, "meta.json"))
    if not meta or meta["block"] != rel.get("block") or meta["sha256"] != rel.get("sha256"): raise Stop("out/current is not the release in state.json")
    t = os.path.join(WORK, "inbox"); shutil.rmtree(t, ignore_errors=True); os.makedirs(t)
    shutil.copy(os.path.join(cur, "all.bin"), t); shutil.copy(os.path.join(cur, "meta.json"), t); shutil.copytree(os.path.join(cur, "d"), os.path.join(t, "d"))
    env = dict(os.environ, GIT_SSH_COMMAND="ssh -i %s -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=%s" % (SSH_KEY, KNOWN_HOSTS),
               GIT_AUTHOR_NAME=GIT_NAME, GIT_AUTHOR_EMAIL=GIT_MAIL, GIT_COMMITTER_NAME=GIT_NAME, GIT_COMMITTER_EMAIL=GIT_MAIL, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
    g = lambda *a: run(["git", "-C", t, *a], env=env)
    g("init", "-q", "-b", "main"); g("add", "-A")
    g("commit", "-q", "-m", "The list for block {:,}: {:,} addresses".format(meta["block"], meta["count"]))
    g("push", "--force", REMOTE, "main")
    shutil.rmtree(t, ignore_errors=True)
    rel["pushed"] = now(); st["release"] = rel; jsave(os.path.join(STATE, "state.json"), st)
    log("pushed block %d, %d addresses" % (meta["block"], meta["count"]))

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--mode", choices=["full", "no-push", "push-only"], default="full"); a = ap.parse_args()
    a.no_push = a.mode == "no-push"; a.push_only = a.mode == "push-only"
    for p in (STATE, WORK, OUT, LOGD): os.makedirs(p, exist_ok=True)
    lock = open(os.path.join(STATE, "lock"), "w")
    try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError: log("another run holds the lock"); return 1
    st = jload(os.path.join(STATE, "state.json"))
    if not st: log("no state/state.json: the folder is not set up"); return 1
    t0 = time.time(); status(ok=None, step="running", started=now())
    try:
        if not a.push_only:
            clear(WORK)
            first = st.get("runs", 0) == 0
            gates(); d = snapshot(); sc = scan(d); bl = blocks(d, st); rep, ns = make_list(d, bl, st)
            rep["coins"] = sc["coins"]; rep["total_btc"] = round(sc["total_sats"] / 1e8, 2); rep["blocks_read"] = {k: v for k, v in bl.items() if k != "file"}; rep["node_wait_s"] = d["freeze_s"]
            site(d, rep); log("report:", json.dumps(rep)); checks(rep, st, first); commit(rep, ns, d, bl, st)
        if not a.no_push: push(st)
        rel = st["release"]
        status(ok=True, step="done", block=rel["block"], block_time=rel["block_time"], count=rel["count"], pushed=rel.get("pushed"), seconds=int(time.time() - t0))
        log("DONE in %d s" % (time.time() - t0)); return 0
    except Exception as e:
        msg = str(e) if isinstance(e, Stop) else "%s: %s" % (type(e).__name__, e)
        log("STOP at step %s: %s" % (STEP, msg)); status(ok=False, step=STEP, msg=msg[:500])
        if not isinstance(e, Stop):
            import traceback; traceback.print_exc()
        return 2
    finally:
        try: clean_dump_dir()
        except Exception: pass
        try:
            clear(WORK)
            if os.path.exists(os.path.join(OUT, "run_new.bin")): os.remove(os.path.join(OUT, "run_new.bin"))
        except Exception: pass

if __name__ == "__main__": sys.exit(main())
