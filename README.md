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

- **Key is on chain** (addresses 1… and short bc1q…). Coins were spent from the address before, or the same key was shown elsewhere on the Bitcoin chain, or the same key spent on another chain read for the list.
- **Script is on chain** (addresses 3… and long bc1q…). Coins were spent from the address before, or its script or the key it wraps was shown elsewhere on the Bitcoin chain.
- **Key is public** (addresses bc1p…). A Taproot address carries its key in the address itself.
- **Not in the list.** At the block of the list nobody had spent from the address, or it held no coins at that block. The list only covers addresses that held coins, so the page cannot tell these two apart. For 1… and short bc1q… it also means the key was not found elsewhere on the Bitcoin chain or on the other chains read for the list. Keys inside the script of a 3… or long bc1q… address are not checked, apart from one case: a 3… address that wraps a single key shown elsewhere on the Bitcoin chain. Even that case is not always found.

## What the page cannot see

- Anything after the block of the list, and spends that are not in a block yet.
- Whether the address has coins on it now. The list holds no balances.
- Keys that got out off chain: an extended public key (xpub) given to a wallet's server, a wallet connected to a web app, a signed message, an announced Lightning channel.
- The same key used on a chain that was not read. The answers for 1… and short bc1q… addresses name the chains read for the list and how far each was read. Their later blocks, other chains that split from Bitcoin, and networks that take their accounts from Bitcoin keys are not read. For the list at block 979,107 the chains read are Bitcoin Cash, Litecoin, Dogecoin, Dash and Zcash. [METHOD.md](METHOD.md) has the dates.
- Coins in pay to public key outputs, most of them from 2009 and 2010. They have no address, and their key is in the output itself.

## The list

The list lives in its own repository, [is-my-key-public-data](https://github.com/shridlock/is-my-key-public-data), so that the page and the list can be updated apart. This repository holds the page and its tools, and nothing changes it but a commit by hand.

- `all.bin` is the whole list: 6 bytes per address, sorted, no repeats. The 6 bytes are the first 6 bytes of SHA-256 of the address text (bech32 in lower case).
- `d/000.bin` to `d/fff.bin` are the same list cut by its first 12 bits. Every piece has the same size, also after the host compresses it. A piece is a body and then 32 bytes of SHA-256 of the body. The body is 4 bytes of count, 4 bytes of the block of the list, the fingerprints and zeros. In the file the body is mixed (XOR) with a fixed public stream of bytes, SHA-256 of `mask NAME I` for I = 0, 1, 2 and so on. That hides nothing. It only keeps the host from compressing the file, so that the size of a reply does not tell which piece it was.
- `meta.json` gives the block, its time, the count, the SHA-256 of `all.bin`, the piece size and, in `chains`, the other chains read for the list and how far each was read.

From 13 December 2026 a job on my own Bitcoin node builds a new list every Sunday. The lists before that came from the same job, started by hand. A job in the repository of the list checks it and publishes it. The list holds no balances and no names. Everything in it comes from public chains. How it is made, and how it was checked, is in [METHOD.md](METHOD.md).

## Check offline with Python

The page can check offline after it loads the whole list, as long as the tab stays open. If you would rather not trust my page, or a browser, with your addresses, `offline_check.py` in the folder `offline_check/` does the same check on your own computer. It is one file of about 290 lines for Python 3.7 or later, with nothing but its standard library. Read it before you run it. That takes a few minutes.

1. Go into the folder `offline_check/` and get the list once. This is the only step that uses the network.

   ```
   python3 offline_check.py --download
   ```

   It fetches `meta.json` and `all.bin` from the site of the list and does not follow redirects. It checks the size of `all.bin`, its SHA-256 against `meta.json` and the order of a sample of its entries. Then it prints the SHA-256. Compare it with the table in the README of [the list](https://github.com/shridlock/is-my-key-public-data/tree/gh-pages). If a check fails, nothing is written. The two files go into the current folder, or into `--list DIR`.

2. Turn the network off.

3. Check one address or many. Run it in the folder where you ran `--download`, or give that folder with `--list DIR`.

   ```
   python3 offline_check.py ADDRESS
   python3 offline_check.py --file addresses.txt
   python3 offline_check.py < addresses.txt
   ```

   A file takes one address per line and nothing else on the line. A file or standard input keeps the addresses out of the history of your shell. Arguments are also visible to other users of the same computer while it runs.

Every run reads the two files again, checks `all.bin` against `meta.json` the same way, and prints the block and the SHA-256 of the list to standard error. This catches a damaged file. It does not catch someone who replaced both files, so the SHA-256 to trust is the one in the table.

For an address of a kind it knows, the script gives the four answers of the page: **Key is on chain**, **Script is on chain**, **Key is public** and **Not in the list**, with the same notes. A newer kind, such as bc1z…, gets **Unknown address type**. Anything else gets **Not a Bitcoin address** or **Do not type this**. Like the page, it refuses what looks like a secret: seed words, a private key, an extended key (xpub or xprv) or a long run of hex. It does not print such input back.

When `meta.json` names the other chains read for the list, the script adds the line of the page, "Other chains read for this list: …", to **Key is on chain** and, for 1… and short bc1q… addresses, to **Not in the list**. It shows that line only when the whole field has the expected shape: 1 to 12 lines, each chain once, each line a known name and how far that chain was read. Otherwise it leaves the line out, as the page does. A list without that field works as before.

The words are those of the page, with these differences:

- Where the page says "this page" or "the page", the script says "this script" or "the script".
- The page says "This page takes one address and nothing else." The script says "This script takes addresses and nothing else."
- The page adds "The field has been cleared." The script has no field, so it leaves that out.
- When a secret came as an argument, the script adds that it may be in the history of your shell.
- The page looks at one input. The script can get many, so three or more inputs that each look like a seed word (3 to 8 Latin letters) get one warning together. This catches a seed phrase typed one word per argument or per line. Every other input gets its own answer.

### How to see that it sends nothing

- The only network code is in the function `download`. A check does not load any network module.
- On Linux, `strace -f -e trace=%network python3 offline_check.py ADDRESS` shows no network calls.
- On Linux a check can also run where there is no network at all: `unshare -rn python3 offline_check.py ADDRESS`. Ubuntu 24.04 and later do not let an ordinary user do that. There `sudo unshare -n sudo -u "$USER" python3 offline_check.py ADDRESS` does the same.

### Tests

In the folder `offline_check/`, `bash tests/run_all.sh INDEX.html WORK_DIR` downloads the list and computes its SHA-256 again, apart from the script. Then it runs every other test in a sandbox with no network. Where `unshare -rn` is not allowed, it asks `sudo` for that sandbox. `INDEX.html` is the built page from the branch `gh-pages`. The tests run the script of that page under Node.js and compare its answers with those of `offline_check.py`, the title and every line, on the same list. The inputs are addresses made by separate encoders and some well-known ones, broken checksums, upper case, white space, testnet, Taproot, seed words, private keys and random text. Other tests give the script damaged and forged lists, cut downloads and a redirect.

## Files

- `src/index.src.html` is the page as written.
- `src/build_site.py` cuts the list into pieces, and puts the hashes of the script and the style into the page.
- `src/test_page.js` runs the script of the built page outside a browser: `node src/test_page.js PAGE_DIR`.
- `list/` builds the list from its input sets and a Bitcoin node: `keylist_build.py`, `keytool.c`, `dumpscan.c`, `addrtab.c`, `common.h`, `rebuild_check.py` and its own `README.md`. `list/sets/` holds the scripts that merged the input sets and read Bitcoin Cash from my node, and says in words what was taken from the public datasets.
- `offline_check/offline_check.py` checks addresses offline against the downloaded list. `offline_check/tests/` holds its tests.

The input sets of the list and the state after the build for block 979,107, 20.3 GB, are files of the release [sets-979107](https://github.com/shridlock/is-my-key-public/releases/tag/sets-979107). `list/README.md` says how to build that list again from them and your own Bitcoin node.

## Licence

MIT, the text is in [LICENSE](LICENSE). No warranty. The page and the list of fingerprints state facts taken from public chains. They are not advice.

## Published versions

Until 7 December 2026 every list had a row here. From then on a row is added here when the page changes, and every new list gets a row in the README of [the list](https://github.com/shridlock/is-my-key-public-data/tree/gh-pages).

| Date | Block of the list | Addresses | SHA-256 of `all.bin` | SHA-256 of `index.html` |
|---|---:|---:|---|---|
| 2026-12-06 | 978,760 | 9,062,346 | `94407cf1622fbbc76f2bec193358d5330f328f26eae889a1dae65cc88bb4b480` | `8d04ef4250d8a2f6432a8fbe8dcf89f3ef52efe5449456d5ac6f683ea0e89262` |
| 2026-12-06, second build | 978,760 | 9,062,346 | `94407cf1622fbbc76f2bec193358d5330f328f26eae889a1dae65cc88bb4b480` | `8cc2ae74c99d8cac609e7e44bbcf07eba02bfc56dd1df79ecbff129ae87db81b` |
| 2026-12-06, list with 4 more addresses | 978,760 | 9,062,350 | `b41555e65388924ec690ca9f7a9d2dfdfb06e83ace5caae0ced20c1a9385b1f3` | `8cc2ae74c99d8cac609e7e44bbcf07eba02bfc56dd1df79ecbff129ae87db81b` |
| 2026-12-06, first list from the new builder | 979,025 | 9,055,242 | `0d4d37128f048e75f15703178f4861a6b6e09ee2da147d9da7a2e02694c064fc` | `8cc2ae74c99d8cac609e7e44bbcf07eba02bfc56dd1df79ecbff129ae87db81b` |
| 2026-12-07, other chains named by the list | 979,107 | 9,064,840 | `fa21190942ed0f88997dd49ddaa1f8db4b6c261ad92ddf774655e7e693b6b8c2` | `87cdbbd3481f36928f4bd438494e7c1e45491cfab1f4c4bc515b7d49929da4d5` |
| 2026-12-13, new words under Script is on chain | 979,912 | 9,065,798 | `727d5ccc8f2541cc4d25102e0c2662ae8d2355046452fb4981d08f65a8e4ae0b` | `5387643af9fa8411dea7b62a98701d6c38dfe901a1a2ac8768bd3d9865dafd3d` |
| 2026-12-13, new words under Not in the list | 979,912 | 9,065,798 | `727d5ccc8f2541cc4d25102e0c2662ae8d2355046452fb4981d08f65a8e4ae0b` | `978f083146868ea9408a8897fc7fed5dfce640f4944dc8e0941783ecbce97e42` |
| 2026-12-23, plainer words under Not in the list | 980,869 | 9,064,094 | `4073c31143e31bb413643f554f94c130bd0edbeb33bca6baefb7b89934175f02` | `458d72bc3f3ae420e2fde0da4dd6df6007704d8ab83fac47b97a47647345f361` |
