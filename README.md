# Is the key of my Bitcoin address already public?

One page that answers one question about one address. It runs in the browser and asks for an address only. The page is static files on a public host: its author runs no server and sees no logs.

**Never type a seed phrase or a private key into any checker, this one included.**

## Privacy

The address you type never leaves your browser. It is not sent anywhere, not stored, and not put into the address of the page. What goes out is a request for a part of the list.

- **Quick check.** One request for one piece of the list out of 4,096, picked by the first three hex digits of a hash of the address. All pieces have the same size, also after the host compresses them.
- **Whole list, then offline.** One request for the whole list. After that the page asks the network for nothing.

Who sees what:

- **The author of the page:** nothing. There is no server of mine behind it, no logs, no counters and no cookies.
- **The host, GitHub Pages:** the IP address, the time and which files were asked for. In a quick check that is the number of the piece. Several addresses of one wallet checked from one place can single the wallet out, so for more than one address use the whole list.
- **Somebody who watches the network:** that you opened the site and how much data came back. The pieces are all one size, so the size does not tell which piece it was.
- **Your own browser:** extensions can read any page you open. A private window usually runs without them.

How to see for yourself that your address goes nowhere:

1. Open the page in a private window.
2. Press "Download the whole list" and wait until it says the list is loaded.
3. Turn the network off.
4. Type the address and read the answer.
5. Close all private windows. Only then turn the network back on.

The page is one file, `index.html`, with one script and no outside code. Its first lines carry a Content-Security-Policy that makes the browser refuse outside code and background requests to other sites. It lets the page fetch only from the folder of the list. That policy does not stop navigation, so the steps above are the test, not the policy. The SHA-256 of each published `index.html` is in the table at the end.

## What the page says

- **Key is on chain** (addresses 1… and short bc1q…). Coins were spent from the address before, or the same key was shown elsewhere on the Bitcoin chain, or the same key spent on Bitcoin Cash after that chain split off in 2017.
- **Script is on chain** (addresses 3… and long bc1q…). Coins were spent from the address before, so its script and the keys in it are on chain.
- **Key is public** (addresses bc1p…). A Taproot address carries its key in the address itself.
- **Not in the list.** At the block of the list nobody had spent from the address, or it held no coins at that block. The list only covers addresses that held coins, so the page cannot tell these two apart. For 1… and short bc1q… it also means the key was not found elsewhere on the Bitcoin chain or on Bitcoin Cash. Keys inside the script of a 3… or long bc1q… address are not checked.

## What the page cannot see

- Anything after the block of the list, and spends that are not in a block yet.
- Whether the address has coins on it now. The list holds no balances.
- Keys that got out off chain: an extended public key (xpub) given to a wallet's server, a wallet connected to a web app, a signed message, an announced Lightning channel.
- The same key used on another chain. Bitcoin Cash is read up to May 2024. Its later blocks, other chains that split from Bitcoin, and networks that take their accounts from Bitcoin keys are not read.
- Coins in pay to public key outputs, most of them from 2009 and 2010. They have no address, and their key is in the output itself.

## The list

The list lives in its own repository, [is-my-key-public-data](https://github.com/shridlock/is-my-key-public-data), so that the page and the list can be updated apart. This repository holds the page and nothing changes it but a commit by hand.

- `all.bin` is the whole list: 6 bytes per address, sorted, no repeats. The 6 bytes are the first 6 bytes of SHA-256 of the address text (bech32 in lower case).
- `d/000.bin` to `d/fff.bin` are the same list cut by its first 12 bits. Every piece has the same size, also after the host compresses it. A piece is a body and then 32 bytes of SHA-256 of the body. The body is 4 bytes of count, 4 bytes of the block of the list, the fingerprints and zeros. In the file the body is mixed (XOR) with a fixed public stream of bytes, SHA-256 of `mask NAME I` for I = 0, 1, 2 and so on. That hides nothing. It only keeps the host from compressing the file, so that the size of a reply does not tell which piece it was.
- `meta.json` gives the block, its time, the count, the SHA-256 of `all.bin` and the piece size.

The list holds no balances and no names. Everything in it can be recomputed from the public chain. How it is made, and how it was checked, is in [METHOD.md](METHOD.md).

## Files

- `src/index.src.html` is the page as written.
- `src/build_site.py` cuts the list into pieces, and puts the hashes of the script and the style into the page.
- `src/test_page.js` runs the script of the built page outside a browser: `node src/test_page.js PAGE_DIR`.

## Licence

MIT. No warranty. The page states facts from the public chain. It is not advice.

## Published versions

| Date | Block of the list | Addresses | SHA-256 of `all.bin` | SHA-256 of `index.html` |
|---|---:|---:|---|---|
| 2026-12-06 | 978,760 | 9,062,346 | `94407cf1622fbbc76f2bec193358d5330f328f26eae889a1dae65cc88bb4b480` | `8d04ef4250d8a2f6432a8fbe8dcf89f3ef52efe5449456d5ac6f683ea0e89262` |
| 2026-12-06, second build | 978,760 | 9,062,346 | `94407cf1622fbbc76f2bec193358d5330f328f26eae889a1dae65cc88bb4b480` | `8cc2ae74c99d8cac609e7e44bbcf07eba02bfc56dd1df79ecbff129ae87db81b` |
| 2026-12-06, list with 4 more addresses | 978,760 | 9,062,350 | `b41555e65388924ec690ca9f7a9d2dfdfb06e83ace5caae0ced20c1a9385b1f3` | `8cc2ae74c99d8cac609e7e44bbcf07eba02bfc56dd1df79ecbff129ae87db81b` |
| 2026-12-07, other chains named by the list | 979,107 | 9,064,840 | `fa21190942ed0f88997dd49ddaa1f8db4b6c261ad92ddf774655e7e693b6b8c2` | `87cdbbd3481f36928f4bd438494e7c1e45491cfab1f4c4bc515b7d49929da4d5` |
