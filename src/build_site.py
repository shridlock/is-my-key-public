#!/usr/bin/env python3
"""Builds the page folder and the list folder from a file of address fingerprints.

  build_site.py KEYS.bin --page-dir OUT/is-my-key-public --data-dir OUT/is-my-key-public-data \\
      --data-url ../is-my-key-public-data/ --block 978760 --block-time 2026-12-04T15:07:55Z --repo https://github.com/OWNER/REPO

KEYS.bin: the first 8 bytes of SHA-256 of each address text, one after another, any order. The list keeps the first 6.
Writes into the list folder:
  all.bin                 the whole list: 6 bytes per address, sorted, no repeats
  d/000.bin .. d/fff.bin  the same list cut by its first 12 bits; every piece has the same size.
                          a piece is a body and 32 bytes of SHA-256 of the body. the body is 4 bytes of count,
                          4 bytes of the block, the fingerprints and zeros. in the file the body is mixed (XOR)
                          with a fixed public stream so that the host cannot compress it
  meta.json               block, block time, count, SHA-256 of all.bin, piece size, and the other chains read for the list
Writes into the page folder:
  index.html              the page, with the hashes of its own script and style in its first lines"""
import argparse, base64, hashlib, json, os, re, struct
import numpy as np

ENTRY = 6
ap = argparse.ArgumentParser()
ap.add_argument("keys"); ap.add_argument("--page-dir", required=True); ap.add_argument("--data-dir", required=True)
ap.add_argument("--data-url", required=True, help="where the list is, as seen from the page, with a slash at the end; empty for the same folder")
ap.add_argument("--block", type=int, required=True); ap.add_argument("--block-time", required=True); ap.add_argument("--repo", required=True)
ap.add_argument("--connect-src", default="'self'", help="what the page may fetch from: 'self' or the address of the list folder")
ap.add_argument("--chains", default="", help='the other chains read for the list, as JSON: ["Bitcoin Cash to block 980,570 (2026-12-06)", "Litecoin to 2026-06-21"]')
ap.add_argument("--template", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.src.html"))
a = ap.parse_args()

keys = np.unique(np.fromfile(a.keys, dtype=">u8") >> np.uint64(8 * (8 - ENTRY)))      # the first 6 bytes as a number, sorted
def raw(k): return np.ascontiguousarray(k.astype(">u8").view("u1").reshape(-1, 8)[:, 8 - ENTRY:]).tobytes()
os.makedirs(os.path.join(a.data_dir, "d"), exist_ok=True); os.makedirs(a.page_dir, exist_ok=True)
whole = raw(keys)
with open(os.path.join(a.data_dir, "all.bin"), "wb") as f: f.write(whole)

first12 = (keys >> np.uint64(8 * ENTRY - 12)).astype(np.int64)
cut = np.searchsorted(first12, np.arange(4097))
sizes = np.diff(cut)
assert sizes.min() >= 1, "an empty piece"
need = 8 + ENTRY * int(sizes.max()) + 32
piece_bytes = -(-int(need * 1.03) // 1024) * 1024           # one size for every piece, with a little room

def mask(name, n):
    """A fixed public stream of bytes for one piece. Mixing the body with it keeps the host from compressing the file."""
    out = b""; i = 0
    while len(out) < n:
        out += hashlib.sha256(("mask %s %d" % (name, i)).encode()).digest(); i += 1
    return np.frombuffer(out[:n], dtype="u1")

for i in range(4096):
    name = "%03x" % i
    entries = raw(keys[cut[i]:cut[i + 1]])
    body = struct.pack(">II", len(entries) // ENTRY, a.block) + entries
    body += b"\0" * (piece_bytes - 32 - len(body))
    mixed = (np.frombuffer(body, dtype="u1") ^ mask(name, len(body))).tobytes()
    with open(os.path.join(a.data_dir, "d", name + ".bin"), "wb") as f: f.write(mixed + hashlib.sha256(body).digest())

meta = {"block": a.block, "block_time": a.block_time, "count": int(len(keys)), "sha256": hashlib.sha256(whole).hexdigest(),
        "entry_bytes": ENTRY, "pieces": 4096, "piece_bytes": piece_bytes,
        "fingerprint": "first 6 bytes of SHA-256 of the address text",
        "piece_format": "body mixed (XOR) with SHA-256('mask NAME I') blocks, then 32 bytes SHA-256 of the body; body = 4 bytes count, 4 bytes block (big-endian), fingerprints, zeros"}
CHAIN_LINE = re.compile(r"^(Bitcoin Cash|Bitcoin SV|eCash|Bitcoin Gold|Bitcoin Diamond|Litecoin|Dogecoin|Dash|Zcash|Stacks) to (block [0-9]{1,3}(,[0-9]{3})* \([0-9]{4}-[0-9]{2}-[0-9]{2}\)|[0-9]{4}-[0-9]{2}-[0-9]{2})$")          # the page and the publishing job accept only lines of this shape
if a.chains:
    chains = json.loads(a.chains); names = [c.split(" to ")[0] for c in chains]
    assert isinstance(chains, list) and 1 <= len(chains) <= 12 and all(isinstance(c, str) and CHAIN_LINE.match(c) for c in chains) and len(set(names)) == len(names), "a line of --chains has another shape"
    meta["chains"] = chains
with open(os.path.join(a.data_dir, "meta.json"), "w") as f: json.dump(meta, f, indent=1); f.write("\n")
open(os.path.join(a.data_dir, ".nojekyll"), "w").close()

page = open(a.template, encoding="utf-8").read().replace("__REPO__", a.repo).replace("__DATA__", a.data_url).replace("__CONNECT__", a.connect_src)
style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
csp = lambda text: "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()
page = page.replace("__SCRIPT_HASH__", csp(script)).replace("__STYLE_HASH__", csp(style))
assert "__" not in re.sub(r"<script>.*?</script>", "", page, flags=re.S) and "__DATA__" not in page, "unfilled placeholder"
with open(os.path.join(a.page_dir, "index.html"), "w", encoding="utf-8") as f: f.write(page)
open(os.path.join(a.page_dir, ".nojekyll"), "w").close()
print(json.dumps({**meta, "piece_min": int(sizes.min()), "piece_max": int(sizes.max()), "piece_mean": round(float(sizes.mean()), 1),
                  "index_sha256": hashlib.sha256(page.encode("utf-8")).hexdigest(), "all_bytes": len(whole)}, indent=1))
