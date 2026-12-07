// The answers of the page itself: node page_answers.js INDEX.html LIST_DIR quick|whole INPUTS.jsonl > ANSWERS.jsonl
// Runs the script exactly as it stands in INDEX.html, with a fake document and a fake network that serves LIST_DIR.
// quick: every check fetches its piece d/XXX.bin, as the page does by default.
// whole: first the page's own "Download the whole list" (with its SHA-256 check), then checks with no fetch at all.
// Each input line is a JSON string. Each output line is what the page showed last: {title, which, lines, cleared}.
const fs = require('fs'), path = require('path'), vm = require('vm');
const [page, dir, mode, inputsFile] = process.argv.slice(2);
const script = fs.readFileSync(page, 'utf8').match(/<script>([\s\S]*?)<\/script>/)[1];
const DATA = script.match(/const DATA = '([^']*)';/)[1];
const toBuf = b => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
let fetches = 0;
const ctx = { crypto: globalThis.crypto, TextEncoder, BigInt, Uint8Array, Array, Number, Math, console,
  fetch: async (url) => {
    fetches++;
    if (!url.startsWith(DATA)) throw new Error('the page asked for something outside the list: ' + url);
    const p = path.join(dir, url.slice(DATA.length));
    if (!fs.existsSync(p)) return { ok: false };
    const b = fs.readFileSync(p);
    let sent = false;
    return { ok: true, arrayBuffer: async () => toBuf(b), json: async () => JSON.parse(b.toString()),
      body: { getReader: () => ({ read: async () => sent ? { done: true } : (sent = true, { done: false, value: new Uint8Array(toBuf(b)) }) }) } };
  } };
vm.createContext(ctx);
vm.runInContext(script, ctx);                       // no document yet, so the page wiring at the end is skipped
const elements = {};
ctx.document = { getElementById: id => (elements[id] = elements[id] || { value: '', textContent: '', disabled: false }) };
let last = null;
// show() of the page skips empty lines (a line about other chains may be null), so the copy here skips them too.
ctx.show = (kind, title, lines, addressText) => { last = { kind, title, which: addressText || null, lines: Array.from(lines).filter(line => line) }; };
(async () => {
  await ctx.loadListInfo();
  if (mode === 'whole') {
    await ctx.downloadWholeList();
    const state = elements.fullstate.textContent;
    if (!state.startsWith('The whole list is loaded')) { console.error('whole list not loaded: ' + state); process.exit(2); }
    console.error(state);
  }
  const before = fetches;
  const field = ctx.document.getElementById('addr');
  const out = [];
  for (const line of fs.readFileSync(inputsFile, 'utf8').split('\n')) {
    if (!line) continue;
    const input = JSON.parse(line);
    field.value = input; last = null;
    await ctx.check();
    out.push(JSON.stringify(last && { title: last.title, which: last.which, lines: last.lines, cleared: field.value === '' }));
  }
  process.stdout.write(out.join('\n') + '\n');
  console.error(mode + ': ' + out.length + ' inputs, fetches during the checks: ' + (fetches - before));
})();
