#!/srv/keylist/venv/bin/python
"""bch_run.py - one-off: runs a Bitcoin Cash node as its child, reads every block from the split on as the node validates it,
writes what the inputs and outputs show (bchtool), prunes the blocks behind, and stops the node at the end.
No block is kept: a block leaves the disk soon after it is read.

  rec/rec_A_B.bin      records of bchtool for blocks A..B
  rec/hits_A_B.bin     inputs that spend a watched outpoint (pay to public key coins still unspent on Bitcoin)
  rec/pairs_A_B.bin    for blocks above PAIRS_FROM: spending txid, class, hash of every input of class 0 or 8
  rec/exact_A_B.bin    what each input spends, taken from the node itself (getblock, verbosity 3): for sampled blocks, for every block
                       where the reader and the old set disagree, and for every block above PAIRS_FROM
  rec/disc_A_B.bin     the rows that disagree: class 201 a row of the old set whose last spend the reader did not name in that block,
                       202 the reader named a hash the old set does not hold, 203 the reader named a spend outside the old row's blocks. flag = kind
  rec/xpairs_A_B.bin   for blocks above PAIRS_FROM, from the node's own answer: spending txid (32) | class (1) | hash (20) | value in satoshi (u64)
  state.json           the next block to read; status.json  what a watcher reads

The node is stopped by this script when: free disk falls under FREE_STOP_GIB; the work is done; any error.
If this script dies, systemd ends the node with it (one unit, one control group)."""
import base64, concurrent.futures, hashlib, http.client, json, os, shutil, signal, struct, subprocess, sys, time
import numpy as np

ROOT = os.environ.get("BCH_ROOT", "/srv/bchnode")
BIN, DATA, OUT = (os.path.join(ROOT, d) for d in ("bin", "data", "out")); REC = os.path.join(OUT, "rec")
RPC_HOST = os.environ.get("BCH_RPC_HOST", "127.0.0.2"); RPC_PORT = int(os.environ.get("BCH_RPC_PORT", "8442"))
START = 478559            # the first block of Bitcoin Cash after the split
PAIRS_FROM = 845676       # the public dataset ends here
FREE_STOP_GIB = 230       # under this much free disk the node is stopped
BATCH = 500
KEEP_BEHIND = 20          # blocks kept below the last one read
TIP_GAP = 10              # blocks left unread at the tip while the chain may still reorganise
SAMPLE_EVERY = 250        # control blocks: every one of these, and every block of the window below
SAMPLE_WINDOW = (840000, 845676)
SAMPLE_MAX_BYTES = 4_000_000   # larger blocks are not taken into the control (their answer as JSON is too heavy)
MAX_BATCH_BYTES = 300_000_000
FETCH_THREADS = 4         # blocks are asked from the node in parallel and handed to the reader in order
FETCH_CHUNK = 32
LOOK_MAX_BYTES = 12_000_000   # a block where the reader and the old set disagree is asked from the node up to this size (the large blocks are where the mass events are)
LOOK_CAP = 200            # at most this many blocks of one batch are asked from the node because of a disagreement
REF = os.path.join(ROOT, "ref", "bch_spent_merged.bin")   # the old set: kind (1) | hash (20) | first block | last block | count, sorted by hash
R = np.dtype({"names": ["cls", "k1", "k2", "k3", "ht", "flag"], "formats": ["u1", "<u8", "<u8", "<u4", "<u4", "u1"], "offsets": [0, 1, 9, 17, 21, 25], "itemsize": 26})
V1 = np.dtype({"names": ["ver", "k1", "k2", "k3", "mn", "mx", "n"], "formats": ["u1", "<u8", "<u8", "<u4", "<i4", "<i4", "<u4"], "offsets": [0, 1, 9, 17, 21, 25, 29], "itemsize": 33})
MAX_BLOCKS_DIR_GIB = 30   # more unread blocks than this on disk: the node's network is paused until the reader catches up
QUIET = ()   # (from, to) pairs in minutes of the UTC day when the node's network is kept off

def now(): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
def log(*a): print(now(), *a, flush=True)
class Stop(Exception): pass
def jsave(p, o):
    with open(p + ".tmp", "w") as f: json.dump(o, f); f.write("\n")
    os.replace(p + ".tmp", p)
def jload(p, d=None):
    try:
        with open(p) as f: return json.load(f)
    except FileNotFoundError: return d
def sha256d(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def h160(b): return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()

_tl = __import__("threading").local()
def rpc(method, params=(), timeout=300):
    """One call to the node. Each thread keeps one connection open: a new connection for every call runs out of local ports
    (each closed one holds its port for a minute), which stopped the first run at block 892,741."""
    with open(os.path.join(DATA, ".cookie"), "rb") as f: auth = base64.b64encode(f.read().strip()).decode()
    body = json.dumps({"jsonrpc": "1.0", "id": "bch", "method": method, "params": list(params)})
    for attempt in (0, 1, 2):
        c = getattr(_tl, "c", None)
        try:
            if c is None:
                c = http.client.HTTPConnection(RPC_HOST, RPC_PORT, timeout=timeout, source_address=(RPC_HOST, 0)); _tl.c = c   # from the same loopback address: the unit lets no other local address in
            elif c.sock is not None: c.sock.settimeout(timeout)
            c.request("POST", "/", body, {"Authorization": "Basic " + auth, "Content-Type": "text/plain", "Connection": "keep-alive"})
            j = json.loads(c.getresponse().read()); break
        except (http.client.HTTPException, ConnectionError, BrokenPipeError, OSError) as e:
            try: c and c.close()
            except Exception: pass
            _tl.c = None
            if attempt == 2: raise
            time.sleep(0.5 * (attempt + 1))
    if j.get("error"): raise Stop("node, %s: %s" % (method, j["error"]))
    return j["result"]

def dir_gib(p):
    t = 0
    for r, _, fs in os.walk(p):
        for f in fs:
            try: t += os.path.getsize(os.path.join(r, f))
            except OSError: pass
    return t / 2**30

# ---- the control: what an input spends, from the node's own answer
def is_pk(b): return (len(b) == 33 and b[0] in (2, 3)) or (len(b) == 65 and b[0] in (4, 6, 7))
def pushes(s):
    """the data pushes of a script, or None if it cannot be read to its end"""
    out = []; i = 0; n = len(s)
    while i < n:
        o = s[i]; i += 1
        if o <= 0x4e:
            if o < 0x4c: l = o
            elif o == 0x4c:
                if n - i < 1: return None
                l = s[i]; i += 1
            elif o == 0x4d:
                if n - i < 2: return None
                l = s[i] | (s[i + 1] << 8); i += 2
            else:
                if n - i < 4: return None
                l = int.from_bytes(s[i:i + 4], "little"); i += 4
            if n - i < l: return None
            out.append(s[i:i + l]); i += l
    return out
def exact_block(blk, ht, pairs=None):
    """records: class 100 P2PKH spent, 108 P2SH spent, 102 pay to public key spent (hash of the key), 104 a key of a bare multisig spent,
    132 a script address with a 32-byte hash spent (HASH160 of the script it shows, so that it can be set against the reader's record),
    199 anything else (first 20 bytes of SHA-256 of the script), 198 no prevout given by the node.
    pairs, if given, gets for every input: txid of the spender | class | hash | value in satoshi"""
    out = bytearray()
    for tx in blk["tx"]:
        txid = bytes.fromhex(tx["txid"])[::-1]
        for vin in tx["vin"]:
            if "coinbase" in vin: continue
            po = vin.get("prevout")
            def rec(c, h, fl=0):
                out.extend(bytes([c]) + h + struct.pack("<I", ht) + bytes([fl]))
                if pairs is not None: pairs.extend(txid + bytes([c]) + h + struct.pack("<Q", int(round(float(po["value"]) * 1e8)) if po else 0))
            if not po: rec(198, b"\0" * 20); continue
            s = bytes.fromhex(po["scriptPubKey"]["hex"])
            if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac": rec(100, s[3:23])
            elif len(s) == 23 and s[:2] == b"\xa9\x14" and s[22] == 0x87: rec(108, s[2:22])
            elif len(s) == 35 and s[:2] == b"\xaa\x20" and s[34] == 0x87:        # a script address with a 32-byte hash: the script it shows is the last push of the input
                ps = pushes(bytes.fromhex(vin.get("scriptSig", {}).get("hex", ""))) or []
                rec(132, h160(ps[-1]) if ps and ps[-1] else hashlib.sha256(s).digest()[:20], 0 if ps and ps[-1] else 1)
            elif len(s) in (35, 67) and s[0] == len(s) - 2 and s[-1] == 0xac and is_pk(s[1:-1]): rec(102, h160(s[1:-1]))
            else:
                ps = pushes(s) or []; keys = [p for p in ps if is_pk(p)]
                if s and s[-1] == 0xae and keys:
                    for k in keys: rec(104, h160(k))
                else: rec(199, hashlib.sha256(s).digest()[:20], 1 if s[:1] == b"\xef" else 0)
    return bytes(out)

class Run:
    def __init__(self):
        self.node = None; self.net = True; self.last_prune = 0; self.state = jload(os.path.join(OUT, "state.json")) or {"next": START, "last_hash": None, "sampled": 0, "exact_missing": 0}
        self.t0 = time.time(); self.done_blocks = 0; self.pool = concurrent.futures.ThreadPoolExecutor(FETCH_THREADS)
        for k in ("old_only_rows", "reader_only_rows", "reader_outside_rows", "looked_blocks", "look_skipped", "exact_errors"): self.state.setdefault(k, 0)
        log("reading the old set"); v = np.fromfile(REF, dtype=V1); self.v = v
        self.om = np.argsort(v["mx"], kind="stable"); self.mx_sorted = v["mx"][self.om]; self.k3v = (v["k3"].astype("u8") << np.uint64(8)) | v["ver"].astype("u8")
        self.vraw = memoryview(np.ascontiguousarray(v).view("u1"))
        log("old set: %d rows, last blocks %d..%d" % (len(v), int(self.mx_sorted[0]), int(self.mx_sorted[-1])))
    def find(self, k1, k2, k3, ver):
        """index of the row of the old set with this hash and kind, or -1"""
        v = self.v; q3 = (k3.astype("u8") << np.uint64(8)) | np.uint64(ver)
        lo = np.searchsorted(v["k1"], k1, "left"); hi = np.searchsorted(v["k1"], k1, "right"); out = np.full(len(k1), -1, "i8")
        for d in range(int((hi - lo).max()) if len(lo) else 0):
            i = lo + d; ok = (i < hi) & (out < 0); j = np.where(ok, i, 0); hit = ok & (v["k2"][j] == k2) & (self.k3v[j] == q3); out[hit] = j[hit]
        return out
    def disagreements(self, a, b, recs):
        """the reader's records of blocks a..b against the old set, both ways. Returns the blocks to ask the node about and the rows that disagree."""
        hi = min(b, PAIRS_FROM); disc = bytearray(); blocks = set(); raw = recs.tobytes()
        sel = {0: (recs["cls"] == 0) & (recs["ht"] <= hi), 8: (recs["cls"] == 8) & (recs["flag"] != 8) & (recs["ht"] <= hi)}
        took = {ver: {raw[26 * i + 21:26 * i + 25] + raw[26 * i + 1:26 * i + 21] for i in np.flatnonzero(m).tolist()} for ver, m in sel.items()}
        i0 = int(np.searchsorted(self.mx_sorted, a, "left")); i1 = int(np.searchsorted(self.mx_sorted, hi, "right")); vr = self.vraw
        for r in self.om[i0:i1].tolist():                                   # rows of the old set whose last spend is in these blocks
            o = 33 * r; ver = vr[o]; mxb = bytes(vr[o + 25:o + 29]); h = bytes(vr[o + 1:o + 21])
            if mxb + h not in took[ver]:
                disc += bytes([201]) + h + mxb + bytes([ver]); blocks.add(struct.unpack("<I", mxb)[0]); self.state["old_only_rows"] += 1
        for ver, m in sel.items():                                           # what the reader named: is it in the old set, inside the row's blocks
            x = recs[m]
            if not len(x): continue
            u = np.zeros(len(x), dtype=[("k1", "<u8"), ("k2", "<u8"), ("k3", "<u4"), ("ht", "<u4")])
            for k in ("k1", "k2", "k3", "ht"): u[k] = x[k]
            u = np.unique(u); j = self.find(u["k1"], u["k2"], u["k3"], ver); js = np.where(j >= 0, j, 0)
            out = (j >= 0) & ((u["ht"].astype("i8") < self.v["mn"][js]) | (u["ht"].astype("i8") > self.v["mx"][js]))
            for c, mm, key in ((202, j < 0, "reader_only_rows"), (203, out, "reader_outside_rows")):
                for row in u[mm]:
                    disc += bytes([c]) + int(row["k1"]).to_bytes(8, "little") + int(row["k2"]).to_bytes(8, "little") + int(row["k3"]).to_bytes(4, "little") + struct.pack("<I", int(row["ht"])) + bytes([ver])
                    blocks.add(int(row["ht"])); self.state[key] += 1
        return sorted(blocks), bytes(disc)
    def status(self, st, **kw):
        jsave(os.path.join(OUT, "status.json"), {"ts": int(time.time()), "time": now(), "state": st, "next": self.state["next"], **kw})
    def start_node(self):
        self.node = subprocess.Popen([os.path.join(BIN, "bitcoind"), "-datadir=" + DATA, "-daemon=0", "-printtoconsole=0"], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        for i in range(600):
            if self.node.poll() is not None: raise Stop("the node ended at start with code %s (see data/debug.log)" % self.node.returncode)
            try: rpc("getblockcount", timeout=10); log("node is up"); return
            except Exception: time.sleep(2)
        raise Stop("the node did not answer in 20 minutes")
    def stop_node(self):
        if not self.node or self.node.poll() is not None: return
        try: rpc("stop", timeout=30)
        except Exception as e: log("stop by RPC failed:", e); self.node.terminate()
        try: self.node.wait(timeout=540)
        except subprocess.TimeoutExpired: self.node.kill()
        log("node stopped, code", self.node.returncode)
    def set_net(self, on, why=""):
        if on != self.net:
            rpc("setnetworkactive", [on]); self.net = on; log("network", "on" if on else "off", why)
    def prune(self, h):
        if h - self.last_prune >= 1000 and h > 0:
            try: rpc("pruneblockchain", [h], timeout=600); self.last_prune = h
            except Stop as e: log("prune:", e)
    def batch(self, a, b):
        KINDS = ("rec", "hits", "pairs", "exact", "disc", "xpairs")
        for f in os.listdir(REC):
            if f.endswith(".part"): os.remove(os.path.join(REC, f))
        names = {k: os.path.join(REC, "%s_%d" % (k, a)) for k in KINDS}       # the last block of the batch is known only after the loop
        ex = bytearray(); xp = bytearray(); prev = self.state["last_hash"]; nbytes = 0; hashes = {}; sizes = {}; asked = set()
        def fetch(h):
            """one block from the node, in a worker thread: the raw block and, where it is wanted, the node's own answer about what each input spends"""
            bh = rpc("getblockhash", [h]); raw = bytes.fromhex(rpc("getblock", [bh, 0], timeout=900)); e = pr = None; err = None; big = False
            after = h > PAIRS_FROM; sample = (not after) and (h % SAMPLE_EVERY == 0 or SAMPLE_WINDOW[0] <= h <= SAMPLE_WINDOW[1])
            if after and len(raw) > 4 * SAMPLE_MAX_BYTES: big = True
            elif after or (sample and len(raw) <= SAMPLE_MAX_BYTES):
                try:
                    pr = bytearray() if after else None; e = exact_block(rpc("getblock", [bh, 3], timeout=900), h, pr)
                except Exception as x: err = "%s: %s" % (type(x).__name__, str(x)[:200]); e = pr = None
            return h, bh, raw, e, pr, err, big, sample
        def ask(h, pairs=None):
            try:
                e = exact_block(rpc("getblock", [hashes[h], 3], timeout=900), h, pairs); ex.extend(e); asked.add(h)
                self.state["exact_missing"] += sum(1 for i in range(0, len(e), 26) if e[i] == 198)
            except Exception as err3:
                self.state["exact_errors"] += 1
                if self.state["exact_errors"] <= 5: log("the node's answer for block %d failed: %s: %s" % (h, type(err3).__name__, str(err3)[:200]))
        with open(names["rec"] + ".part", "wb") as fo:
            p = subprocess.Popen([os.path.join(BIN, "bchtool"), "blocks", os.path.join(OUT, "watch.bin"), names["hits"] + ".part", str(PAIRS_FROM), names["pairs"] + ".part"],
                                 stdin=subprocess.PIPE, stdout=fo, stderr=subprocess.PIPE)
            try:
                heights = list(range(a, b + 1)); full = False
                for c in range(0, len(heights), FETCH_CHUNK):
                    for h, bh, raw, e, pr, err3, big, sample in self.pool.map(fetch, heights[c:c + FETCH_CHUNK]):
                        if full: continue                                   # fetched ahead of the end of the batch: dropped, read again in the next batch
                        if sha256d(raw[:80])[::-1].hex() != bh: raise Stop("block %d: the header does not hash to the hash asked for" % h)
                        if prev and raw[4:36][::-1].hex() != prev: raise Stop("block %d does not follow the block read before it (a reorganisation under the reader)" % h)
                        prev = bh; p.stdin.write(struct.pack("<II", h, len(raw))); p.stdin.write(raw); nbytes += len(raw); hashes[h] = bh; sizes[h] = len(raw)
                        if big: self.state["look_skipped"] += 1
                        if err3:
                            self.state["exact_errors"] += 1
                            if self.state["exact_errors"] <= 5: log("the node's answer for block %d failed: %s" % (h, err3))
                        if e is not None:
                            ex.extend(e); asked.add(h); self.state["exact_missing"] += sum(1 for i in range(0, len(e), 26) if e[i] == 198)
                            if pr is not None: xp.extend(pr)
                            if sample: self.state["sampled"] += 1
                        if nbytes > MAX_BATCH_BYTES: b = h; full = True     # a batch of large blocks ends early, so that its records fit in memory
                    if full: break
                p.stdin.close(); err = p.stderr.read().decode(); rc = p.wait()
            except BaseException:
                p.kill(); raise
        if rc or ("DONE blocks=%d heights %d..%d " % (b - a + 1, a, b)) not in err: raise Stop("bchtool on %d..%d: %s" % (a, b, err.strip()[-300:]))
        disc = b""
        if a <= PAIRS_FROM:
            blocks, disc = self.disagreements(a, b, np.fromfile(names["rec"] + ".part", dtype=R)); todo = [h for h in blocks if h not in asked]
            for h in todo[:LOOK_CAP]:
                if sizes[h] <= LOOK_MAX_BYTES: ask(h); self.state["looked_blocks"] += 1
                else: self.state["look_skipped"] += 1
            self.state["look_skipped"] += max(0, len(todo) - LOOK_CAP)
        with open(names["exact"] + ".part", "wb") as f: f.write(ex)
        with open(names["disc"] + ".part", "wb") as f: f.write(disc)
        with open(names["xpairs"] + ".part", "wb") as f: f.write(xp)
        for k in KINDS: os.replace(names[k] + ".part", os.path.join(REC, "%s_%d_%d.bin" % (k, a, b)))
        self.state["next"] = b + 1; self.state["last_hash"] = prev; jsave(os.path.join(OUT, "state.json"), self.state)
        self.done_blocks += b - a + 1
        return err.strip().split("DONE ", 1)[1], nbytes, b
    def loop(self):
        while True:
            info = rpc("getblockchaininfo"); tip = info["blocks"]; free = shutil.disk_usage(ROOT).free / 2**30
            m = time.gmtime(); minute = m.tm_hour * 60 + m.tm_min; quiet = any(lo <= minute < hi for lo, hi in QUIET)
            nxt = self.state["next"]; blocks_gib = dir_gib(os.path.join(DATA, "blocks"))
            lagging = blocks_gib > MAX_BLOCKS_DIR_GIB and tip > nxt + 2000
            self.status("running", tip=tip, headers=info["headers"], ibd=info["initialblockdownload"], free_gib=round(free, 1), blocks_dir_gib=round(blocks_gib, 1),
                        node_dir_gib=round(dir_gib(DATA), 1), net=self.net, sampled=self.state["sampled"], hours=round((time.time() - self.t0) / 3600, 2))
            if free < FREE_STOP_GIB: raise Stop("disk: %.0f GiB free, under %d" % (free, FREE_STOP_GIB))
            if self.node.poll() is not None: raise Stop("the node ended by itself with code %s" % self.node.returncode)
            self.set_net(not quiet and not lagging, "(quiet window)" if quiet else "(reader is behind, %.0f GiB of blocks wait)" % blocks_gib if lagging else "")
            if tip < START:
                self.prune(tip - 300); time.sleep(15); continue
            if os.path.exists(os.path.join(OUT, "HOLD")):      # the reader waits: blocks from the split on stay on disk, nothing is pruned
                time.sleep(15); continue
            synced = (not info["initialblockdownload"]) and info["headers"] - tip <= 1
            top = tip - (TIP_GAP if synced else 2)
            if nxt > top:
                if synced:
                    hdr = rpc("getblockheader", [self.state["last_hash"]])
                    return {"last_block": nxt - 1, "last_hash": self.state["last_hash"], "last_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(hdr["time"])), "tip": tip}
                time.sleep(10); continue
            b = min(top, nxt + BATCH - 1); t = time.time(); done, nbytes, b = self.batch(nxt, b)
            log("blocks %d..%d of %d, %.0f MB, %.0f s; free %.0f GiB, blocks on disk %.1f GiB | old-only %d, reader-only %d, outside %d, asked %d, skipped %d | %s"
                % (nxt, b, tip, nbytes / 1e6, time.time() - t, free, blocks_gib, self.state["old_only_rows"], self.state["reader_only_rows"], self.state["reader_outside_rows"],
                   self.state["looked_blocks"], self.state["look_skipped"], done[:160]))
            self.prune(self.state["next"] - KEEP_BEHIND)

def main():
    os.makedirs(REC, exist_ok=True); r = Run()
    def on_term(*a): raise Stop("stopped by a signal")
    signal.signal(signal.SIGTERM, on_term)
    try:
        r.start_node(); res = r.loop()
        log("DONE", json.dumps(res)); r.stop_node(); r.status("done", **res, sampled=r.state["sampled"], exact_missing=r.state["exact_missing"]); return 0
    except Exception as e:
        msg = str(e) if isinstance(e, Stop) else "%s: %s" % (type(e).__name__, e)
        log("STOP:", msg)
        if not isinstance(e, Stop):
            import traceback; traceback.print_exc()
        try: r.stop_node()
        finally: r.status("stopped_disk" if msg.startswith("disk:") else "failed", msg=msg[:400])
        return 2

if __name__ == "__main__": sys.exit(main())
