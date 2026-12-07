// Tests of the page script outside a browser: node test_page.js PAGE_DIR [address=1|0 ...]
// PAGE_DIR holds index.html. The list is found the way the page finds it.
// Loads the script exactly as it stands in index.html (no document there, so the page wiring is skipped).
const fs = require('fs'), path = require('path'), vm = require('vm'), nodeCrypto = require('crypto'), zlib = require('zlib');
const site = process.argv[2];
const html = fs.readFileSync(path.join(site, 'index.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const data = path.join(site, script.match(/const DATA = '([^']*)';/)[1]);
const meta = JSON.parse(fs.readFileSync(path.join(data, 'meta.json'), 'utf8'));
const E = meta.entry_bytes;
const toBuf = b => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
let served = null;                                   // when set, the fake network serves this instead of the file
const ctx = { crypto: globalThis.crypto, TextEncoder, BigInt, Uint8Array, Array, Number, Math, console,
  fetch: async (url) => { const p = path.join(site, url); if (!fs.existsSync(p)) return { ok: false }; const b = served || fs.readFileSync(p); return { ok: true, arrayBuffer: async () => toBuf(b), json: async () => JSON.parse(b.toString()) }; } };
vm.createContext(ctx);
vm.runInContext(script + '\nthis.T = { readAddress, fingerprint, pieceName, contains, isInList, dangerousInput, readPiece, loadListInfo, chainsLine, EXPLAIN, ENTRY };', ctx);
const T = ctx.T;
let bad = 0, n = 0;
const ok = (cond, what) => { n++; if (!cond) { bad++; console.log('FAIL', what); } };
const throws = async (f, what) => { let t = false; try { await f(); } catch (e) { t = true; } ok(t, what); };
const fpRef = a => nodeCrypto.createHash('sha256').update(a, 'utf8').digest().subarray(0, E);
(async () => {
  await T.loadListInfo();                           // the page reads meta.json before it reads any piece
  // 0. the other chains: shown only when every line of the description has the exact shape
  const withChains = c => Buffer.from(JSON.stringify(Object.assign({}, meta, { chains: c })));
  const line = async c => { served = withChains(c); await T.loadListInfo(); served = null; const r = T.chainsLine(); return r; };
  ok(await line(['Bitcoin Cash to block 980,570 (2026-12-06)', 'Litecoin to 2026-06-21']) === 'Other chains read for this list: Bitcoin Cash to block 980,570 (2026-12-06), Litecoin to 2026-06-21.', 'chains line');
  for (const [c, what] of [[undefined, 'no field'], [[], 'empty'], ['Bitcoin Cash to 2026-06-21', 'not a list'], [['Bitcoin Cash to block 980570 (2026-12-06)'], 'no thousands mark'],
      [['Monero to 2026-06-21'], 'a name outside the set'], [['Litecoin to 2026-06-21', 'Litecoin to 2026-06-22'], 'one chain twice'], [['Litecoin to 2026-06-21<b>'], 'markup'],
      [['Litecoin to 2026-06-21\nsee example.org'], 'a second line'], [[' Litecoin to 2026-06-21'], 'a space in front'], [Array(13).fill('Dash to 2023-05-29'), 'too many'], [[42], 'not text']])
    ok(await line(c) === null, 'chains refused: ' + what);
  await T.loadListInfo();                           // back to the description as built
  ok(meta.chains ? T.chainsLine() !== null : T.chainsLine() === null, 'chains of the built list');
  // 1. address forms
  const good = [
    ['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', 'P2PKH'], ['3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', 'P2SH'],
    ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'P2WPKH'], ['BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', 'P2WPKH'],
    ['bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3', 'P2WSH'],
    ['bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', 'P2TR'],
    ['bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y', 'OTHER'],
    ['1111111111111111111114oLvT2', 'P2PKH'], ['bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs', 'OTHER'], ['BC1SW50QGDZ25J', 'OTHER'],
  ];
  for (const [a, t] of good) { const r = await T.readAddress(a); ok(r && r.type === t, 'good ' + a + ' -> ' + (r && r.type)); ok(r && r.text === (/^bc1/i.test(a) ? a.toLowerCase() : a), 'text ' + a); }
  const wrong = [
    '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb', '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLz', '1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf0a',
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh',   // second: v0 with the bech32m checksum
    'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd',                              // v1 with the bech32 checksum
    'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', 'bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',    // testnet, mixed case
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t', 'bc1', 'hello', 'mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn', '2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc',
    'bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4', 'bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj', 'LVg2kJoFNg45Nbpy53h7Fe1wKyeXVRhMH9',
    'BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4',                                             // Kelvin sign in place of K
    ' 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\n', '１A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '', '1'.repeat(400000),
  ];
  const t0 = Date.now();
  for (const a of wrong) { const r = await T.readAddress(a); ok(r === null, 'wrong ' + a.slice(0, 50) + ' -> ' + JSON.stringify(r)); }
  ok(Date.now() - t0 < 2000, 'wrong inputs are refused fast, took ms ' + (Date.now() - t0));
  // 2. the fingerprint equals the reference
  for (const [a] of good) { const r = await T.readAddress(a); const f = await T.fingerprint(r.text); ok(Buffer.from(f).equals(fpRef(r.text)), 'fingerprint ' + a); }
  // 3. search in a sorted run
  ok(T.ENTRY === E, 'the page and the list agree on the entry size');
  const run = new Uint8Array(E * 5); [[0,0,0,0,0,1],[0,0,0,0,1,0],[1,2,3,4,5,6],[200,0,0,0,0,0],[255,255,255,255,255,255]].forEach((e, i) => run.set(e, i * E));
  ok(T.contains(run, new Uint8Array([1,2,3,4,5,6])), 'contains mid'); ok(T.contains(run, new Uint8Array([0,0,0,0,0,1])), 'contains first');
  ok(T.contains(run, new Uint8Array(E).fill(255)), 'contains last'); ok(!T.contains(run, new Uint8Array([1,2,3,4,5,7])), 'not contains');
  ok(!T.contains(new Uint8Array(0), new Uint8Array(E)), 'empty run'); ok(T.pieceName(new Uint8Array([0xab, 0xcd, 0, 0, 0, 0])) === 'abc', 'piece name');
  // 4. things that must not be typed
  const danger = ['abandon ability able about above absent absorb abstract absurd abuse access accident', 'abandon,ability,able,about', 'abandon-ability-able-about',
    '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ', 'KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617', '6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg',
    'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8',
    'wpkh([d34db33f/84h/0h/0h]xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', '0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'];
  danger.push('p2wpkh:KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617', 'key=5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ', '"KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617"',
    'KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ', 'ab'.repeat(64), 'abandon/ability/able/about',
    'tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m');
  for (const d of danger) ok(T.dangerousInput(d), 'danger ' + d.slice(0, 24));
  { const a = 'bc1qxprvfk7xxsh7euy7pkgjzs7hrfhdvav5m3zngqttzp3gx7q76zds5asz0v'; const r = await T.readAddress(a); ok(r && r.type === 'P2WSH', 'an address with xprv inside it is read as an address first'); }
  for (const [a] of good) ok(T.dangerousInput(a) === null, 'address is not dangerous ' + a);
  ok(Object.keys(T.EXPLAIN).join() === 'key,script,taproot,none' && Object.values(T.EXPLAIN).every(e => e.length === 3 && e[2].length >= 2), 'four explanations');
  for (const k of ['key', 'script', 'taproot', 'none']) ok(html.includes('data-explain="' + k + '"'), 'button for ' + k);
  // 5. piece files: every one has the declared size; a cut, damaged or foreign piece is refused
  const all = fs.readFileSync(path.join(data, 'all.bin')); const cnt = all.length / E;
  ok(cnt === meta.count && nodeCrypto.createHash('sha256').update(all).digest('hex') === meta.sha256, 'all.bin matches meta');
  let total = 0, sameSize = true; const gz = new Set();
  for (let i = 0; i < 4096; i++) { const name = i.toString(16).padStart(3, '0'); const f = fs.readFileSync(path.join(data, 'd', name + '.bin')); if (f.length !== meta.piece_bytes) sameSize = false;
    const list = await T.readPiece(toBuf(f), name, meta.piece_bytes, meta.block); total += list.length / E; gz.add(zlib.gzipSync(f, { level: 9 }).length); if (i % 512 === 0) ok(Buffer.from(list).equals(all.subarray((total - list.length / E) * E, total * E)), 'piece ' + name + ' equals its part of all.bin'); }
  ok(sameSize, 'all pieces have one size'); ok(gz.size === 1, 'all pieces have one size after gzip too, sizes seen: ' + [...gz].join(',')); ok(total === cnt, 'pieces together hold every entry: ' + total + ' of ' + cnt);
  const p0 = fs.readFileSync(path.join(data, 'd', '0a7.bin'));
  await throws(() => T.readPiece(toBuf(p0.subarray(0, p0.length - E)), '0a7', meta.piece_bytes, meta.block), 'cut piece refused');
  await throws(() => T.readPiece(toBuf(p0.subarray(0, p0.length - E)), '0a7', p0.length - E, meta.block), 'cut piece refused even if the size is declared to match');
  await throws(() => T.readPiece(toBuf(p0), '0a7', meta.piece_bytes, meta.block + 1), 'piece of another list refused');
  const flip = Buffer.from(p0); flip[100] ^= 1; await throws(() => T.readPiece(toBuf(flip), '0a7', meta.piece_bytes, meta.block), 'damaged piece refused');
  await throws(() => T.readPiece(toBuf(p0), '0a8', meta.piece_bytes, meta.block), 'foreign piece refused');
  await throws(() => T.readPiece(toBuf(Buffer.from('<!doctype html><html><body>Not found</body></html>')), '0a7', meta.piece_bytes, meta.block), 'html body refused');
  await throws(() => T.readPiece(toBuf(Buffer.alloc(0)), '0a7', meta.piece_bytes, meta.block), 'empty body refused');
  served = Buffer.from('<html>error page with status 200</html>'.repeat(600)); await throws(() => T.isInList(new Uint8Array(all.subarray(0, E))), 'a 200 reply with junk gives no answer'); served = null;
  // 6. real data: sampled fingerprints are found through their piece, a changed one agrees with the whole list
  let prev = null, sorted = true;
  for (let i = 0; i < cnt; i += 997) { const f = new Uint8Array(all.subarray(i * E, i * E + E)); if (prev && Buffer.compare(Buffer.from(prev), Buffer.from(f)) >= 0) sorted = false; prev = f;
    if (i % (997 * 40) === 0) { ok(await T.isInList(f), 'real found ' + i); const g = Uint8Array.from(f); g[E - 1] ^= 1; const inAll = T.contains(new Uint8Array(all.buffer, all.byteOffset, all.length), g); ok((await T.isInList(g)) === inAll, 'piece and whole agree ' + i); } }
  ok(sorted, 'all.bin is sorted');
  // 7. known addresses (expectations come from the command line: address=1 or address=0)
  for (const kv of process.argv.slice(3)) { const [a, want] = kv.split('='); const r = await T.readAddress(a); const got = r && r.type !== 'P2TR' ? await T.isInList(await T.fingerprint(r.text)) : null; ok(String(Number(got)) === want, 'known ' + a.slice(0, 8) + '… want ' + want + ' got ' + got); console.log('known', a.slice(0, 10) + '…', r && r.type, 'in list:', got); }
  console.log(bad ? `FAILED ${bad} of ${n}` : `all ${n} checks passed`, '| list entries', cnt, '| piece bytes', meta.piece_bytes);
  process.exit(bad ? 1 : 0);
})();
