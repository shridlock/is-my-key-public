#!/usr/bin/env python3
"""Builds the site folder from a file of 8-byte address fingerprints.

  build_site.py KEYS.bin OUTDIR --block 978760 --block-time 2026-12-04T15:07:55Z --repo https://github.com/OWNER/REPO

KEYS.bin: the first 8 bytes of SHA-256 of each address text, one after another, any order.
Writes:
  all.bin               the whole list, sorted, no repeats
  d/000.bin .. d/fff.bin  the same list cut by its first 12 bits; every piece has the same size:
                        4 bytes of count, the fingerprints, filler, 32 bytes of SHA-256 of everything before
  meta.json             block, block time, count, SHA-256 of all.bin, piece size
  index.html            the page, with the hashes of its own script and style in its first lines"""
import argparse, base64, hashlib, json, os, re, struct
import numpy as np

ap = argparse.ArgumentParser()
ap.add_argument("keys"); ap.add_argument("outdir")
ap.add_argument("--block", type=int, required=True); ap.add_argument("--block-time", required=True)
ap.add_argument("--repo", required=True); ap.add_argument("--template", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.src.html"))
a = ap.parse_args()

keys = np.unique(np.fromfile(a.keys, dtype=">u8"))          # big-endian: number order = byte order
os.makedirs(os.path.join(a.outdir, "d"), exist_ok=True)
whole = keys.tobytes()
with open(os.path.join(a.outdir, "all.bin"), "wb") as f: f.write(whole)

first12 = (keys >> np.uint64(52)).astype(np.int64)
cut = np.searchsorted(first12, np.arange(4097))
sizes = np.diff(cut)
assert sizes.min() >= 1, "an empty piece"
need = 4 + 8 * int(sizes.max()) + 32
piece_bytes = -(-int(need * 1.03) // 1024) * 1024           # one size for every piece, with a little room

def filler(name, n):
    """Bytes that do not compress and are the same on every build."""
    out = b""; i = 0
    while len(out) < n:
        out += hashlib.sha256(("filler %s %d" % (name, i)).encode()).digest(); i += 1
    return out[:n]

for i in range(4096):
    name = "%03x" % i
    entries = keys[cut[i]:cut[i + 1]].tobytes()
    body = struct.pack(">I", len(entries) // 8) + entries
    body += filler(name, piece_bytes - 32 - len(body))
    with open(os.path.join(a.outdir, "d", name + ".bin"), "wb") as f: f.write(body + hashlib.sha256(body).digest())

meta = {"block": a.block, "block_time": a.block_time, "count": int(len(keys)), "sha256": hashlib.sha256(whole).hexdigest(),
        "pieces": 4096, "piece_bytes": piece_bytes,
        "fingerprint": "first 8 bytes of SHA-256 of the address text",
        "piece_format": "4 bytes count (big-endian), fingerprints, filler, 32 bytes SHA-256 of everything before"}
with open(os.path.join(a.outdir, "meta.json"), "w") as f: json.dump(meta, f, indent=1); f.write("\n")

page = open(a.template, encoding="utf-8").read().replace("__REPO__", a.repo)
style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
csp = lambda text: "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()
page = page.replace("__SCRIPT_HASH__", csp(script)).replace("__STYLE_HASH__", csp(style))
assert "__" not in re.sub(r"<script>.*?</script>", "", page, flags=re.S), "unfilled placeholder"
with open(os.path.join(a.outdir, "index.html"), "w", encoding="utf-8") as f: f.write(page)
open(os.path.join(a.outdir, ".nojekyll"), "w").close()
print(json.dumps({**meta, "piece_min": int(sizes.min()), "piece_max": int(sizes.max()), "piece_mean": round(float(sizes.mean()), 1),
                  "index_sha256": hashlib.sha256(page.encode("utf-8")).hexdigest(), "all_bytes": len(whole)}, indent=1))
