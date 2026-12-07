#!/usr/bin/env python3
"""Tests of offline_check.py. The oracle is the page itself: the script inside its index.html, run by node (page_answers.js).

  python3 -I tests/test_offline_check.py --page INDEX.html --live LIVE_DIR [--old OLD_DIR --real FILE] [--no-network] [--work DIR]

LIVE_DIR      a list as offline_check.py --download wrote it.
OLD_DIR FILE  optional: an older list with its pieces d/, and a file of addresses with the answer each must get from it
              (lines: address, kind, why, 1 or 0). Without them the inputs come from separate encoders and well-known addresses.
--no-network  the run is inside a sandbox with no network but a loopback device. Then --download from the real site must
              fail (a check that the sandbox works), and the system calls of a check are traced with strace when it is there.
What is compared: the title, the address shown and every line of every answer, after three fixed edits of the page text:
'This page takes one address' -> 'This script takes addresses', 'this page / This page / The page' -> '... script',
and ' The field has been cleared.' dropped."""
import argparse, contextlib, hashlib, http.server, importlib.util, io, json, os, random, re, shutil, subprocess, sys, tempfile, threading

sys.dont_write_bytecode = True                 # always read offline_check.py itself, never a cached copy
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument('--page', required=True); ap.add_argument('--live', required=True); ap.add_argument('--old'); ap.add_argument('--real')
ap.add_argument('--no-network', action='store_true'); ap.add_argument('--work')
ap.add_argument('--script', default=os.path.join(HERE, '..', 'offline_check.py'), help='another copy of the script, to see that the tests catch a planted bug')
args = ap.parse_args()
SCRIPT = os.path.abspath(args.script)
assert bool(args.old) == bool(args.real), '--old and --real go together'
work = args.work or tempfile.mkdtemp(prefix='offline_check_test_')
os.makedirs(work, exist_ok=True)
spec = importlib.util.spec_from_file_location('offline_check', SCRIPT); oc = importlib.util.module_from_spec(spec); spec.loader.exec_module(oc)

checks = fails = 0
def ok(cond, what):
    global checks, fails
    checks += 1
    if not cond:
        fails += 1
        if fails <= 40: print('FAIL', what)
section_start = [0, 0]
def section(name):
    print('--', name); section_start[:] = [checks, fails]
def section_end():
    print('   %d checks, %d failed' % (checks - section_start[0], fails - section_start[1]))

# ---------- independent encoders (from BIP 173, 350 and base58check), not the decoders of the script ----------
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'; CH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
def sha(b): return hashlib.sha256(b).digest()
def b58check(payload):
    raw = payload + sha(sha(payload))[:4]; n = int.from_bytes(raw, 'big'); s = ''
    while n: n, r = divmod(n, 58); s = B58[r] + s
    return '1' * (len(raw) - len(raw.lstrip(b'\0'))) + s
def bech_polymod(values):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; c = 1
    for v in values:
        b = c >> 25; c = (c & 0x1ffffff) << 5 ^ v
        for i in range(5): c ^= g[i] if (b >> i) & 1 else 0
    return c
def to5(prog):
    acc = bits = 0; out = []
    for x in prog:
        acc = acc << 8 | x; bits += 8
        while bits >= 5: bits -= 5; out.append(acc >> bits & 31)
    if bits: out.append(acc << (5 - bits) & 31)
    return out
def bech(hrp, data, m):
    exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = bech_polymod(exp + data + [0] * 6) ^ (0x2bc830a3 if m else 1)
    return hrp + '1' + ''.join(CH[d] for d in data + [pm >> 5 * (5 - i) & 31 for i in range(6)])
def segwit(version, prog, m=None, hrp='bc'):
    return bech(hrp, [version] + to5(prog), (version > 0) if m is None else m)

# ---------- the inputs ----------
# Addresses often quoted in public: the first blocks, vanity and burn addresses, the examples of BIP 13 and 173.
WELL_KNOWN = ['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '1HLoD9E4SDFFPDiYfNYnkBLQ85Y51J3Zb1', '1Q2TWHE3GMdB6BZKafqwxXtWAWgFt5Jvm3',
              '12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX', '1BoatSLRHtKNngkdXEeobR76b53LETtpyT', '1CounterpartyXXXXXXXXXXXXXXXUWLpVr',
              '1111111111111111111114oLvT2', '1BitcoinEaterAddressDontSendf59kuE', '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
              'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3']
rng = random.Random(20261206)
rb = lambda n: bytes(rng.getrandbits(8) for _ in range(n))
real = [l.rstrip('\n').split('\t') for l in open(args.real) if not l.startswith('#')] if args.real else []
corpus = []                                   # (input, what it is, the kind the generator meant or None)
def add(text, what, kind=None): corpus.append((text, what, kind))
for a, kind, why, exp in real: add(a, 'real', kind)
for a in WELL_KNOWN: add(a, 'well known')
made = []
for _ in range(800):
    h = rb(20)
    if rng.random() < 0.2: z = rng.randrange(1, 4); h = bytes(z) + h[z:]     # leading zero bytes give leading 1s
    made += [(b58check(b'\x00' + h), 'P2PKH'), (b58check(b'\x05' + h), 'P2SH'), (segwit(0, h), 'P2WPKH'), (segwit(0, rb(32)), 'P2WSH')]
    t = segwit(1, rb(32)); made += [(t, 'P2TR'), (t.upper(), 'P2TR')]
    v, n = rng.randrange(1, 17), rng.randrange(2, 41)
    made.append((segwit(v, rb(n)), 'P2TR' if (v, n) == (1, 32) else 'OTHER'))
    add(b58check(bytes([rng.choice([0x6f, 0xc4, 0x30, 0x32, 0x1e, 0x16, 0x00])]) + rb(rng.choice([19, 20, 21]))), 'made base58, other version or size')
    add(segwit(0, h, m=True), 'made v0 with the bech32m checksum'); add(segwit(1, rb(32), m=False), 'made v1 with the bech32 checksum')
    add(segwit(0, rb(rng.choice([1, 16, 19, 21, 31, 33, 40]))), 'made v0 of a wrong size'); add(segwit(rng.randrange(1, 17), rb(rng.choice([1, 41]))), 'made v1+ of a wrong size')
    add(bech('bc', [rng.randrange(17, 32)] + to5(rb(32)), True), 'made witness version above 16')
    add(segwit(0, h, hrp=rng.choice(['tb', 'bcrt', 'ltc', 'bcx'])), 'made other network'); add(segwit(1, rb(32), hrp='tb'), 'made testnet Taproot')
    add(bech('bc', [0] + to5(h) + [0], False), 'made bad padding, extra group'); d = [0] + to5(rb(32)); d[-1] |= 1; add(bech('bc', d, False), 'made bad padding, bits set')
for a, kind in made: add(a, 'made ' + kind, kind)
SPACES = [' ', '\t', '\xa0', '\u3000', '\ufeff', '\u2028', '\u2009', '\r', '\u0085', '\x1c', '\u200b', '\x00']
for a in [r[0] for r in real] + WELL_KNOWN + [a for a, kind in made[:1400] if kind != 'OTHER']:
    add(a.upper(), 'upper case', None)
    if a.startswith('bc1'):
        i = rng.choice([i for i, c in enumerate(a) if c.isalpha()]); add(a[:i] + a[i].upper() + a[i + 1:], 'mixed case')
    add(rng.choice(SPACES) + a + rng.choice(SPACES), 'with white space around')
    alpha = CH if a[:3].lower() == 'bc1' else B58; i = rng.randrange(3 if a[:3].lower() == 'bc1' else 1, len(a))
    add(a[:i] + rng.choice([c for c in alpha if c != a[i].lower() and c != a[i]]) + a[i + 1:], 'one character changed')
    j = rng.randrange(len(a) - 1); add(a[:j] + a[j + 1] + a[j] + a[j + 2:], 'two characters swapped (or the same)')
    add(a[:-1], 'cut by one character'); add(a[:j] + ' ' + a[j:], 'a space inside'); add(a + rng.choice([',savings', ',label,0.5', ';x']), 'a line of a table')
WORDS = ('abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic '
         'acquire across act action actor actress actual adapt add addict address adjust admit adult advance zoo wrong legal winner thank year').split()
E = chr(0x1F600)                              # one character, two units of UTF-16
for _ in range(500):
    k = rb(32); wif = b58check(b'\x80' + k + b'\x01')
    add(b58check(b'\x80' + k), 'WIF uncompressed'); add(wif, 'WIF compressed')
    add(b58check(b'\xef' + k + b'\x01'), 'WIF testnet (the page does not catch these)')
    add(rng.choice(['p2wpkh:', 'key=', '"', 'my key ']) + wif, 'WIF inside text')
    ver = rng.choice([b'\x04\x88\xad\xe4', b'\x04\x88\xb2\x1e', b'\x04\x35\x83\x94', b'\x04\x35\x87\xcf', b'\x04\xb2\x43\x0c', b'\x04\x9d\x78\x78', b'\x02\xaa\x7e\xd3'])
    x = b58check(ver + rb(74)); add(x, 'extended key'); add('wpkh([d34db33f/84h/0h/0h]' + x + '/0/*)', 'descriptor')
    add(b58check(b'\x01\x42' + bytes([rng.choice([0xc0, 0xe0])]) + rb(36)), 'BIP38 key'); add('S' + ''.join(rng.choice(B58) for _ in range(rng.choice([21, 29]))), 'mini key')
    n = rng.choice([2, 3, 12, 24]); w = [rng.choice(WORDS) for _ in range(n)]
    add(rng.choice([' ', ',', ', ', '-', '/', '\n', '  ', '.', '|', '\u3000']).join(w), 'words x%d' % n)
    hx = rb(rng.choice([32, 33, 64])).hex(); add(rng.choice(['', '0x', 'privkey ']) + (hx.upper() if rng.random() < 0.3 else hx), 'hex')
    m = rng.randrange(1960, 2010)             # the page reads the first 4,000 UTF-16 units: a secret after many emoji may fall outside
    add(E * m + rng.choice([' ', ',']) + rng.choice([wif, hx, ' '.join(w), x]), 'a secret after about 2,000 emoji')
    add(E * m + ' a b c'[:rng.randrange(2, 7)], 'words after many emoji')
for _ in range(1500):
    add(''.join(chr(rng.randrange(0x21, 0x7f)) for _ in range(rng.randrange(1, 111))), 'fuzz ASCII')
    add(rng.choice('13') + ''.join(rng.choice(B58) for _ in range(rng.randrange(24, 36))), 'fuzz base58')
    s = 'bc1' + ''.join(rng.choice(CH) for _ in range(rng.randrange(8, 90))); add(s.upper() if rng.random() < 0.3 else s, 'fuzz bech32')
    add(''.join(rng.choice('1bc qpzA\u00ff\u03a9\u200b\u2028\uff11\u20ac\t\n,;' + E) for _ in range(rng.randrange(1, 60))), 'fuzz unicode and separators')
for s in ['BC1SW50QGDZ25J', 'bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs',
          'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd',
          'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh', 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', 'bc1', 'hello', 'hello world',
          'mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn', '2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc', 'LVg2kJoFNg45Nbpy53h7Fe1wKyeXVRhMH9',
          'BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7\u212aV8F3T4', '\uff11A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '1' * 400000, 'ab' * 64, ' ', '',
          'bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a', '0x742d35Cc6634C0532925a3b844Bc454e4438f44e', '-abc', '--file',
          'x y' + ' ' * 3996 + E, E * 2100 + ' a b', E * 1999 + ' a b', 'a b ' + E * 1998 + 'c', E * 1990 + ' 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ']:
    add(s, 'fixed')
print('inputs:', len(corpus), '| kinds of input:', len(set(w for _, w, _ in corpus)), '| real addresses given:', len(real))

# ---------- answers of the page ----------
def rules(text):
    text = text.replace('This page takes one address and nothing else.', 'This script takes addresses and nothing else.')
    return re.sub(r'\b(this|This|The) page\b', r'\1 script', text.replace(' The field has been cleared.', ''))
inputs_file = os.path.join(work, 'inputs.jsonl')
with open(inputs_file, 'w') as f:
    for text, _, _ in corpus: f.write(json.dumps(text) + '\n')
def page(list_dir, mode):
    out = os.path.join(work, 'page_%s_%s.jsonl' % (os.path.basename(os.path.normpath(list_dir)), mode))
    r = subprocess.run(['node', os.path.join(HERE, 'page_answers.js'), args.page, list_dir, mode, inputs_file], stdout=open(out, 'w'), stderr=subprocess.PIPE, text=True)
    print('   node:', r.stderr.strip().replace('\n', ' | '))
    ok(r.returncode == 0, 'node ran ' + mode)
    return [json.loads(l) for l in open(out)]
def mine(list_dir):
    with contextlib.redirect_stderr(io.StringIO()): whole, info = oc.load(list_dir)
    res = []
    for text, _, _ in corpus:
        t = text.strip(oc.SPACE)
        res.append(oc.answer(t, whole, info) if t else None)
    return res
def same(p, m):
    if p is None or m is None: return p is None and m is None
    return (p['title'], p['which'], [rules(l) for l in p['lines']]) == (m[0], m[1], m[2])

# ---------- 1. real addresses against what was expected for the older list ----------
base = args.old or args.live                  # the list for the tests of the command line
page_old_quick = None
section('1. real addresses given with --real: answer of the page and of the script against the expected answer')
if not args.real: print('   (skipped: no --old and --real)')
else:
    with contextlib.redirect_stderr(io.StringIO()): old_whole, old_info = oc.load(args.old)
    want_title = lambda kind, exp: 'Not in the list' if exp == '0' else 'Script is on chain' if kind in ('P2SH', 'P2WSH') else 'Key is on chain'
    page_old_quick = page(args.old, 'quick')
    tally = {}
    for i, (a, kind, why, exp) in enumerate(real):
        m = oc.answer(a, old_whole, old_info); r = oc.read_address(a)
        good = r is not None and r[0] == kind and m[0] == want_title(kind, exp) and page_old_quick[i]['title'] == want_title(kind, exp)
        ok(good, 'real %s %s %s: script %s, page %s' % (a, kind, exp, m[0], page_old_quick[i]['title']))
        k = '%s, %s' % (kind, why); tally.setdefault(k, [0, 0]); tally[k][0] += 1; tally[k][1] += good
    for k in sorted(tally): print('   %-95s %4d of %4d' % (k, tally[k][1], tally[k][0]))
section_end()

# ---------- 2. the kind the encoders meant ----------
section('2. addresses made by separate encoders: the script reads the kind they were made as')
for text, what, kind in corpus:
    if kind:
        r = oc.read_address(text.strip(oc.SPACE))
        ok(r is not None and r[0] == kind, 'kind %s %s -> %s' % (what, text[:70], r))
section_end()

# ---------- 3. page against script, every input ----------
results = {}
runs = [('old list, page fetches pieces', args.old, 'quick', page_old_quick), ('old list, page with the whole list', args.old, 'whole', None)] if args.old else []
for name, list_dir, mode, page_res in runs + [('live list, page with the whole list', args.live, 'whole', None)]:
    section('3. page against script, ' + name)
    page_res = page_res or page(list_dir, mode); my = mine(list_dir); results[list_dir] = (page_res, my)
    ok(len(page_res) == len(corpus) == len(my), 'one answer per input')
    by_title = {}
    for (text, what, _), p, m in zip(corpus, page_res, my):
        ok(same(p, m), 'differs on %r (%s): page %s | script %s' % (text[:80], what, p, m))
        if p: ok(p['cleared'] == (p['title'] == 'Do not type this'), 'the page clears the field only for a secret')
        t = p['title'] if p else '(empty, no answer)'; by_title[t] = by_title.get(t, 0) + 1
    print('   answers of the page:', json.dumps(by_title, sort_keys=True))
    section_end()
if real:
    p_old, _ = results[args.old]; p_live, _ = results[args.live]
    moved = sum(1 for i in range(len(real)) if p_old[i]['title'] != p_live[i]['title'])
    print('   for information: %d of the %d real addresses get another answer on the live list than on the old one' % (moved, len(real)))

# ---------- 4. the command line, end to end ----------
def run(argv, stdin=b'', env=None, isolated=True):
    r = subprocess.run([sys.executable] + (['-I'] if isolated else []) + [SCRIPT] + argv, input=stdin, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, env=env, cwd=work)
    return r.returncode, r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace')
def blocks(out):
    res = []
    for b in out.strip('\n').split('\n\n') if out.strip() else []:
        lines = b.split('\n') + ['']; res.append((lines[0], lines[1][2:], [l[2:] for l in lines[2:-1]]))
    return res
def list_line(list_dir):
    meta = json.load(open(os.path.join(list_dir, 'meta.json')))
    return 'The list: block {:,} ({}), {:,} addresses, SHA-256 of all.bin {}\n'.format(meta['block'], meta['block_time'][:10], meta['count'], meta['sha256'])
for list_dir in [d for d in (args.old, args.live) if d]:
    section('4. command line, every input that is an address, as one file, ' + os.path.basename(os.path.normpath(list_dir)))
    page_res, _ = results[list_dir]
    rows = [(text, p) for (text, _, _), p in zip(corpus, page_res) if p and p['which'] and '\n' not in text]
    path = os.path.join(work, 'addresses.txt'); open(path, 'w', encoding='utf-8').write('\n'.join(t for t, _ in rows) + '\n')
    code, out, err = run(['--list', list_dir, '--file', path])
    got = blocks(out)
    ok(code == 0 and err == list_line(list_dir) and len(got) == len(rows), 'one answer per address, exit 0, one line about the list on stderr: exit %d, %d answers for %d, err %r' % (code, len(got), len(rows), err[:300]))
    for (text, p), g in zip(rows, got): ok(same(p, g), 'cli differs on %r: page %s | cli %s' % (text, p, g))
    print('   %d addresses, stderr: %s' % (len(rows), err.strip()))
    section_end()

section('4b. command line, inputs that are not addresses, one run each through standard input')
page_res, _ = results[base]
refused = [(text, p) for (text, _, _), p in zip(corpus, page_res) if p and not p['which'] and '\n' not in text and len(text) < 9000]
pick = random.Random(1)
sample = pick.sample([x for x in refused if x[1]['title'] == 'Do not type this'], 200) + pick.sample([x for x in refused if x[1]['title'] != 'Do not type this'], 200)
sample += [x for x in refused if E in x[0] and len(x[0]) > 1900][:40]
for text, p in sample:
    code, out, err = run(['--list', base], text.encode('utf-8', 'surrogatepass'))
    g = blocks(out)
    ok(code == 1 and len(g) == 1 and g[0][1] == '(line 1)' and same(dict(p, which='(line 1)'), g[0]), 'refused %r: page %s | cli %r' % (text[:60], p, out))
    t = text.strip(oc.SPACE)
    if len(t) >= 8: ok(t not in out and t not in err, 'the input is not printed back: %r' % t[:40])
print('   %d inputs: %d secrets, %d not addresses, %d of them long with emoji' % (len(sample), sum(p['title'] == 'Do not type this' for _, p in sample),
      sum(p['title'] != 'Do not type this' for _, p in sample), sum(E in t for t, _ in sample)))
section_end()

section('4c. command line: several inputs, seed words over many arguments or lines, the parsing of arguments, ASCII output')
def printed_back(words, out, err): return any(re.search(r'\b%s\b' % re.escape(w), out + err) for w in set(words))
seed = 'legal winner thank year wave sausage worth useful legal winner thank yellow'.split()
addr = WELL_KNOWN[0]
code, out, err = run(['--list', base] + seed); g = blocks(out)
ok(code == 1 and len(g) == 1 and g[0][0] == 'Do not type this' and g[0][1] == '(arguments %s)' % ', '.join(map(str, range(1, 13))), 'seed as 12 arguments: one warning ' + out)
ok('history of your shell' in out and not printed_back(seed, out, err), 'seed as 12 arguments: shell history named, no word printed back')
code, out, err = run(['--list', base], ('\n'.join(seed[:6]) + '\n' + addr + '\n' + '\n'.join(seed[6:]) + '\n').encode()); g = blocks(out)
ok(code == 1 and len(g) == 2 and g[0][1] == addr and g[1][0] == 'Do not type this' and g[1][1] == '(lines 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13)'
   and 'history' not in out and not printed_back(seed, out, err), 'seed one word per line around an address: the address answered, one warning ' + out)
code, out, err = run([addr, '--list', base] + seed[:4]); g = blocks(out)
ok(code == 1 and [x[0] for x in g] == ['Key is on chain', 'Do not type this'] and not printed_back(seed[:4], out, err), 'fix 1: seed words after an option are read as inputs ' + out + err)
code, out, err = run(['--list', base, '--bogus'] + seed)
ok(code == 2 and out == '' and err == 'The arguments could not be read. See: python3 offline_check.py --help\n', 'fix 1: an unknown option among seed words: nothing printed back ' + err)
code, out, err = run(['--list', base, '-x' + ' '.join(seed)])                  # with a space in it, argparse takes it as an input
ok(code == 1 and blocks(out)[0][0] == 'Do not type this' and not printed_back(seed, out, err), 'fix 1: a seed glued to a dash is refused, not printed back ' + out + err)
code, out, err = run(['--list', base, '--' + ''.join(seed[:4])])
ok(code == 2 and out == '' and 'legalwinner' not in err, 'fix 1: an unknown option made of seed words is not printed back ' + err)
code, out, err = run(['--list', 'legal winner thank year', addr])
ok(code == 1 and out == '' and not printed_back(seed[:4], out, err) and 'No list found' in err, 'fix 1: a seed given as the folder is not printed back ' + err)
code, out, err = run(['--list', base, '--file', 'legal winner thank year'])
ok(code == 1 and out == '' and not printed_back(seed[:4], out, err) and 'could not be read' in err, 'fix 1: a seed given as the file is not printed back ' + err)
code, out, err = run(['--list', base, 'hello', 'world']); g = blocks(out)
ok(code == 1 and [x[0] for x in g] == ['Not a Bitcoin address'] * 2 and [x[1] for x in g] == ['(argument 1)', '(argument 2)'], 'two words: two plain refusals ' + out)
typos = [a[:-1] + ('x' if a[-1] != 'x' else 'y') for a in WELL_KNOWN[:3]]
code, out, err = run(['--list', base] + typos); g = blocks(out)
ok(code == 1 and [x[0] for x in g] == ['Not a Bitcoin address'] * 3, 'fix 2: three addresses with a typo get three own answers ' + out)
testnet = ['tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', 'mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn', '2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc']
code, out, err = run(['--list', base, '--file', '-'], '\n'.join(testnet).encode()); g = blocks(out)
ok(code == 1 and [x[0] for x in g] == ['Not a Bitcoin address'] * 3, 'fix 2: three testnet addresses get three own answers ' + out)
table = '\n'.join(a + ',savings' for a in WELL_KNOWN[:4])
code, out, err = run(['--list', base], table.encode()); g = blocks(out)
ok(code == 1 and [x[0] for x in g] == ['Not a Bitcoin address'] * 4 and [x[1] for x in g] == ['(line %d)' % i for i in range(1, 5)], 'fix 2: lines "address,label" get own answers ' + out)
code, out, err = run(['--list', base], b'legal\nwinner\nxyz12\nthank\nhello world\n'); g = blocks(out)
ok(code == 1 and [x[:2] for x in g] == [('Not a Bitcoin address', '(line 3)'), ('Not a Bitcoin address', '(line 5)'), ('Do not type this', '(lines 1, 2, 4)')],
   'fix 2: three seed words get one warning, the other lines their own answers ' + out)
code, out, err = run(['--list', base, 'legal', 'winner', addr]); g = blocks(out)
ok(code == 1 and [x[0] for x in g] == ['Not a Bitcoin address', 'Not a Bitcoin address', 'Key is on chain'], 'two seed words alone are two plain refusals ' + out)
code, out, err = run(['--list', base] + WELL_KNOWN[:5])
ok(code == 0 and [x[1] for x in blocks(out)] == WELL_KNOWN[:5], 'five addresses as arguments')
code, out, err = run(['--list', base, '--file', '-'], addr.encode())
ok(code == 0 and blocks(out)[0][1] == addr, '--file - reads standard input')
code, out, err = run(['--list', base, addr, '--file', '-'])
ok(code == 2 and 'not both' in err, 'addresses and --file together are refused')
code, out, err = run(['--list', base, '--download', addr])
ok(code == 2 and 'takes no address' in err, '--download with an address is refused, so nobody types an address while online')
code, out, err = run(['--help'])
ok(code == 0 and 'the current folder' in ' '.join(out.split()) and 'this folder' not in ' '.join(out.split()), 'fix 7: the help names the current folder')
taproot = 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0'
code, out, err = run(['--list', base, taproot], env=dict(os.environ, PYTHONIOENCODING='ascii'), isolated=False)
ok(code == 0 and '(bc1p?)' in out and 'Traceback' not in err, 'fix 8: output in ASCII does not crash ' + out + err)
section_end()

# ---------- 5. a damaged, foreign or forged list is refused ----------
section('5. the list: damaged, forged or cut files are refused when downloading and when checking, and a download is all or nothing')
src = os.path.join(work, 'served'); os.makedirs(os.path.join(src, 'good'), exist_ok=True)
meta_raw = open(os.path.join(base, 'meta.json'), 'rb').read(); whole = open(os.path.join(base, 'all.bin'), 'rb').read()
meta = json.loads(meta_raw)
def with_meta(**change): return json.dumps(dict(meta, **change)).encode()
def try_download(meta_bytes, data, url=None):
    if url is None:
        for name, b in (('meta.json', meta_bytes), ('all.bin', data)): open(os.path.join(src, 'good', name), 'wb').write(b)
    dest = tempfile.mkdtemp(dir=work); oc.URL = url or 'file://' + src + '/good/'
    try:
        with contextlib.redirect_stdout(io.StringIO()): oc.download(dest)
        return 'ok', sorted(os.listdir(dest))
    except SystemExit as e:
        return str(e), sorted(os.listdir(dest))
def try_check(meta_bytes, data):
    d = tempfile.mkdtemp(dir=work)
    for name, b in (('meta.json', meta_bytes), ('all.bin', data)): open(os.path.join(d, name), 'wb').write(b)
    return run(['--list', d, addr])
flipped = bytearray(whole); flipped[len(whole) // 2] ^= 1
r = try_download(meta_raw, whole); ok(r == ('ok', ['all.bin', 'meta.json']), 'a good list (served from a file) is taken, no .part file is left ' + str(r))
r = try_download(meta_raw, bytes(flipped)); ok(r[1] == [] and 'did not match' in r[0], 'one flipped bit: thrown away, nothing written ' + str(r))
r = try_download(meta_raw, whole[:-6]); ok(r[1] == [] and 'did not match' in r[0], 'one entry short: thrown away ' + str(r))
r = try_download(with_meta(entry_bytes=8), whole); ok(r[1] == [] and 'not a description' in r[0], 'another format in meta.json ' + str(r))
r = try_download(b'<html>404</html>', whole); ok(r[1] == [] and 'not a description' in r[0], 'an error page for meta.json ' + str(r))
r = try_download(with_meta(block=True), whole); ok(r[1] == [] and 'not a description' in r[0], 'a block that is not a number ' + str(r))
forged = [('count 0 with the SHA-256 of an empty file', with_meta(count=0, sha256=hashlib.sha256(b'').hexdigest()), b''),
          ('count 10^400', b'{"block": 978760, "block_time": "2026-12-04T15:07:55Z", "count": 1' + b'0' * 400 + b', "sha256": "' + meta['sha256'].encode() + b'", "entry_bytes": 6}', whole),
          ('count 2 x 10^8', with_meta(count=2 * 10**8), whole),
          ('a block time with terminal control codes', with_meta(block_time='2026-12-04T15:07:55Z\x1b[2J\x1b]0;x\x07'), whole),
          ('a block time that is not a time', with_meta(block_time='soon'), whole)]
for what, mb, data in forged:
    r = try_download(mb, data); ok(r[1] == [] and 'not a description' in r[0], 'fix 5, download: %s is refused %s' % (what, r))
    code, out, err = try_check(mb, data); ok(code == 1 and out == '' and 'not a description' in err and 'Traceback' not in err, 'fix 5, check: %s is refused %r' % (what, err))
backwards = b''.join(whole[i:i + 6] for i in range(len(whole) - 6, -1, -6))
shuffled = bytearray(whole); cut = len(whole) // 12 * 6; shuffled = bytes(shuffled[cut:] + shuffled[:cut])
for what, data in (('the entries backwards', backwards), ('the entries rotated', shuffled)):
    mb = with_meta(sha256=hashlib.sha256(data).hexdigest())
    r = try_download(mb, data); ok(r[1] == [] and 'did not match' in r[0], 'fix 5, download: %s with a fitting SHA-256 is refused %s' % (what, r))
    code, out, err = try_check(mb, data); ok(code == 1 and out == '' and 'does not match' in err, 'fix 5, check: %s with a fitting SHA-256 is refused %r' % (what, err))
code, out, err = try_check(meta_raw, bytes(flipped)); ok(code == 1 and out == '' and 'does not match' in err, 'a check on a damaged all.bin gives no answer ' + err)
code, out, err = run(['--list', os.path.join(work, 'nothing'), addr]); ok(code == 1 and out == '' and 'No list found' in err, 'no list, no answer ' + err)
# a download cut between its two files: the new all.bin is there, meta.json is still the old one. The check must refuse.
dest = tempfile.mkdtemp(dir=work); oc.URL = 'file://' + src + '/good/'
for name, b in (('meta.json', meta_raw), ('all.bin', whole)): open(os.path.join(src, 'good', name), 'wb').write(b)
with contextlib.redirect_stdout(io.StringIO()): oc.download(dest)
smaller = whole[:-6]
for name, b in (('meta.json', with_meta(count=meta['count'] - 1, sha256=hashlib.sha256(smaller).hexdigest())), ('all.bin', smaller)):
    open(os.path.join(src, 'good', name), 'wb').write(b)
real_replace, calls = os.replace, []
def failing_replace(a, b):
    calls.append(b)
    if b.endswith('meta.json'): raise OSError('cut')
    real_replace(a, b)
os.replace = failing_replace
try:
    with contextlib.redirect_stdout(io.StringIO()): oc.download(dest)
    r = 'ok'
except SystemExit as e:
    r = str(e)
os.replace = real_replace
code, out, err = run(['--list', dest, addr])
ok('could not be written' in r and len(calls) == 2 and code == 1 and out == '' and 'does not match' in err, 'fix 5: a download cut between the two files leaves no answer ' + r + err)
section_end()

# ---------- 6. downloads over HTTP from a local server ----------
section('6. download over HTTP from a server on this computer: a good list, a redirect, a cut reply, a broken reply')
files = {'meta.json': meta_raw, 'all.bin': whole}
class Serve(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        kind, name = self.path.strip('/').split('/', 1)
        if kind == 'junk':
            self.wfile.write(b'this is not HTTP\r\n\r\n'); return
        if kind == 'redirect':
            self.send_response(302); self.send_header('Location', '/good/' + name); self.end_headers(); return
        body = files[name]
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers()
        self.wfile.write(body[:len(body) // 2] if kind == 'cut' and name == 'all.bin' else body)
try:
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Serve)
except OSError as e:
    server = None; ok(not args.no_network, 'a local server must start in the sandbox: %s' % e); print('   (skipped: no loopback here: %s)' % e)
if server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    at = 'http://127.0.0.1:%d/' % server.server_address[1]
    r = try_download(None, None, at + 'good/'); ok(r == ('ok', ['all.bin', 'meta.json']), 'a good list over HTTP is taken ' + str(r))
    r = try_download(None, None, at + 'redirect/'); ok(r[1] == [] and 'did not load' in r[0] and '302' in r[0], 'fix 5: a redirect is not followed ' + str(r))
    r = try_download(None, None, at + 'cut/'); ok(r[1] == [] and ('did not match' in r[0] or 'did not load' in r[0]), 'a reply cut in half: thrown away ' + str(r))
    r = try_download(None, None, at + 'junk/'); ok(r[1] == [] and 'did not load' in r[0], 'fix 5: a reply that is not HTTP gives a message, not a traceback ' + str(r))
    print('   redirect: %s' % try_download(None, None, at + 'redirect/')[0])
    server.shutdown()
section_end()

# ---------- 7. no network ----------
section('7. the network: a check does not load network code; in a sandbox with no network the check works and --download fails')
probe = ('import runpy, sys; sys.argv = ["offline_check.py", "--list", %r, %r]\n'
         'try: runpy.run_path(%r, run_name="__main__")\nexcept SystemExit: pass\n'
         'print("NET", sorted(m for m in ("socket", "ssl", "http.client", "urllib.request") if m in sys.modules))') % (base, addr, SCRIPT)
r = subprocess.run([sys.executable, '-I', '-c', probe], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
ok(r.stdout.strip().endswith('NET []'), 'no socket, ssl, http or urllib module is loaded by a check: ' + r.stdout.strip().splitlines()[-1])
print('   modules for the network loaded by a check:', r.stdout.strip().splitlines()[-1])
if args.no_network:
    devs = [l.split(':')[0].strip() for l in open('/proc/net/dev').read().splitlines()[2:]]
    ok(devs == ['lo'], 'the sandbox has only the loopback device: %s' % devs)
    print('   network devices in the sandbox:', devs)
    code, out, err = run(['--download', '--list', os.path.join(work, 'dl')])
    ok(code == 1 and 'did not load' in err and not os.path.exists(os.path.join(work, 'dl', 'all.bin')), 'positive control: --download fails here: ' + err.strip())
    print('   positive control, --download here says:', err.strip())
    if shutil.which('strace'):
        trace = os.path.join(work, 'strace.txt')
        fifty = [a for a, kind in made if kind != 'OTHER'][:45] + WELL_KNOWN[:5]
        r = subprocess.run(['strace', '-f', '-qq', '-e', 'trace=%network', '-o', trace, sys.executable, '-I', SCRIPT, '--list', args.live] + fifty,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        calls = [l for l in open(trace) if l.strip()]
        ok(r.returncode == 0 and calls == [], 'strace: a check of 50 addresses makes %d network system calls %s' % (len(calls), calls[:3]))
        print('   strace: a check of 50 addresses on the live list made %d network system calls, exit %d' % (len(calls), r.returncode))
        r = subprocess.run(['strace', '-f', '-qq', '-e', 'trace=%network', '-o', trace, sys.executable, '-I', SCRIPT, '--download', '--list', os.path.join(work, 'dl')],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        calls = [l for l in open(trace) if l.strip()]
        ok(any('socket(' in l for l in calls), 'positive control for strace: --download does make network system calls')
        print('   strace, positive control: --download made %d network system calls, the first: %s' % (len(calls), calls[0].strip()[:90] if calls else '-'))
else:
    print('   (not in a sandbox: run again with --no-network inside one)')
section_end()

# ---------- 8. the line about other chains ----------
section('8. the chains in meta.json: the line is shown only when the whole field has the shape the page wants, and as the page shows it')
good = ['Bitcoin Cash to block 980,570 (2026-12-06)', 'Litecoin to 2026-06-21', 'Dogecoin to 2024-11-13', 'Dash to 2023-05-29', 'Zcash to 2022-05-15']
ten = ['Bitcoin Cash', 'Bitcoin SV', 'eCash', 'Bitcoin Gold', 'Bitcoin Diamond', 'Litecoin', 'Dogecoin', 'Dash', 'Zcash', 'Stacks']
ESC, BEL = chr(27), chr(7)
variants = [('right', good, True), ('one chain', ['Stacks to block 1 (2026-01-01)'], True), ('all ten chains', [n + ' to 2026-01-01' for n in ten], True),
            ('no field', None, False), ('an unknown chain', good + ['Ethereum to 2026-01-01'], False), ('a chain twice', good + ['Litecoin to 2025-01-01'], False),
            ('thirteen lines (with only ten names, some repeat)', [n + ' to 2026-01-0%d' % (i // 10 + 1) for i, n in enumerate(ten + ten[:3])], False),
            ('control codes after a right line', good[:1] + ['Litecoin to 2026-06-21' + ESC + '[2J' + ESC + ']0;x' + BEL], False),
            ('control codes before a line', [ESC + '[31mDash to 2023-05-29'], False), ('a line that ends in a new line', ['Dash to 2023-05-29' + chr(10)], False),
            ('an empty list', [], False), ('a string, not a list', 'Dash to 2023-05-29', False), ('a number among the lines', good + [5], False),
            ('a block with wrong thousands', ['Bitcoin Cash to block 1,0000 (2026-12-06)'], False), ('a name in lower case', ['litecoin to 2026-06-21'], False),
            ('a date of another shape', ['Dash to 05/29/2023'], False)]
live_meta = json.load(open(os.path.join(args.live, 'meta.json')))
picked = [a for kind in ('P2PKH', 'P2SH', 'P2WPKH', 'P2WSH') for exp in '10' for a in [r[0] for r in real if r[1] == kind and r[3] == exp][:2]]
probe_inputs = WELL_KNOWN + picked + [taproot, 'hello', 'bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs']
probe_file = os.path.join(work, 'chains_inputs.jsonl'); open(probe_file, 'w').write(''.join(json.dumps(a) + chr(10) for a in probe_inputs))
probe_txt = os.path.join(work, 'chains_inputs.txt'); open(probe_txt, 'w').write(chr(10).join(probe_inputs) + chr(10))
for i, (what, chains, shown) in enumerate(variants):
    d = os.path.join(work, 'chains_%02d' % i); os.makedirs(d, exist_ok=True)
    m = {k: v for k, v in live_meta.items() if k != 'chains'}          # the live list may name its own chains
    if chains is not None: m['chains'] = chains
    json.dump(m, open(os.path.join(d, 'meta.json'), 'w'), indent=1)
    if not os.path.exists(os.path.join(d, 'all.bin')): os.symlink(os.path.abspath(os.path.join(args.live, 'all.bin')), os.path.join(d, 'all.bin'))
    r = subprocess.run(['node', os.path.join(HERE, 'page_answers.js'), args.page, d, 'whole', probe_file], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    page_res = [json.loads(l) for l in r.stdout.splitlines()]
    code, out, err = run(['--list', d, '--file', probe_txt]); got = blocks(out)
    ok(r.returncode == 0 and len(page_res) == len(got) == len(probe_inputs), '%s: one answer per input from both' % what)
    for k, (p, g) in enumerate(zip(page_res, got)): ok(same(dict(p, which=p['which'] or '(line %d)' % (k + 1)), g), '%s: page %s | cli %s' % (what, p, g))
    line = 'Other chains read for this list: ' + ', '.join(chains) + '.' if shown else None
    has = [b for b in got if b[2] and b[2][-1].startswith('Other chains')]
    ok((len(has) > 0) == shown and all(b[2][-1] == line for b in has), '%s: the line is %s' % (what, 'shown' if shown else 'not shown'))
    ok(ESC not in out + err and BEL not in out + err, '%s: no control code reaches the terminal' % what)
    if shown:
        kinds = {(b[0], b[2][-1] == line) for b in got if b[0] in ('Key is on chain', 'Not in the list', 'Script is on chain')}
        want = {('Key is on chain', True), ('Not in the list', True), ('Not in the list', False)} | ({('Script is on chain', False)} if real else set())
        ok(kinds == want, '%s: shown after the block for keys, never for scripts: %s' % (what, sorted(kinds)))
print('   %d forms of the field, each against the page on %d inputs%s' % (len(variants), len(probe_inputs), '' if real else ' (no address with "Script is on chain" among them without --real)'))
section_end()

print('ALL %d CHECKS PASSED' % checks if not fails else 'FAILED %d OF %d CHECKS' % (fails, checks))
sys.exit(1 if fails else 0)
