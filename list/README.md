# How the list is built

This folder holds the code that builds the list of the page from a Bitcoin node and a few input sets. `keylist_build.py` and the three C programs are the files that built the list for block 979,951, apart from comments and one message that `dumpscan` prints. Two rules of step 5 below came later than the first lists. The list for block 979,107 was built before the other address forms of a key hash or a script. The `h160x` mode of `keytool` came with that rule. The lists up to block 979,179 were built before the set of the history pass. The check in `keytool` of step 4 came after the build for block 979,179 and changes nothing in its blocks. The lists up to block 979,912 were built before `keytool` wrote the 3… address that wraps a key and the 33-byte form of a 65-byte key, and before a key in an unspent output counted for that 3… address (steps 4 and 5).

**The input sets.** The input sets and the state after the build for block 979,107, 20.3 GB in all, are files of the release [sets-979107](https://github.com/shridlock/is-my-key-public/releases/tag/sets-979107). With them and a snapshot of your own Bitcoin node, `rebuild_check.py` builds the list for that block again, checks it against the files of the release and prints the SHA-256 of `all.bin`, to set against the published one. The last part of this file says how. A build does not start without `state/state.json` and the sets in `base/`.

**How the sets were made.** `sets/` holds the scripts that merged the six sets of `base/` and read Bitcoin Cash from my node, with their own `README.md`. It says in words what was exported from the public datasets. The scripts that took those exports, the files in between and the scripts of the first list, from which the files of `state/` started, are not in the repository.

## Files

- `keylist_build.py` does one whole build. Its first lines describe every step.
- `dumpscan.c` reads the snapshot of the node's coin set and computes the hash of the set again.
- `addrtab.c` turns the coins into one row per address.
- `keytool.c` reads blocks and writes down the keys and scripts that their inputs show, and the keys in the scripts of their outputs. It also makes the fingerprints of the address forms of a key hash.
- `common.h` is shared by the three C files.
- `rebuild_check.py` builds the list for the block of a release again and checks it against the files of the release.
- `sets/` holds the scripts that merged the input sets and read Bitcoin Cash from my node.

The step that cuts the list into pieces is `src/build_site.py` of this repository.

## One build

1. **gates.** The node must be at the tip, within two blocks of its headers, and the disk must have room.
2. **snapshot.** The node writes its set of unspent coins to a file: `dumptxoutset` with the type `latest`.
3. **scan.** `dumpscan` reads every coin in the file and computes the hash of the set from what it read. If that is not the hash the node gave, the build stops. `addrtab` then makes one row per address, for the four kinds P2PKH, P2SH, P2WPKH and P2WSH.
4. **blocks.** Every block from the last build to the block of the snapshot is read from the node. The last 6 blocks of the build before are read again, and 100 if the block it ended on is no longer in the chain. The build walks back from the snapshot block by the links in the headers, so the blocks are those of the snapshot's own chain. `keytool` writes down the keys and scripts in them. It takes the last push of a push-only scriptSig for the script of a P2SH address. If that push is a witness program, `00 14` with 20 bytes or `00 20` with 32, it counts only when the same input has a witness: the push alone shows neither a key nor a script. From the build for block 979,915 on `keytool` writes every public key it sees in a block as three addresses, and the list for block 979,951 is the first published list built this way. The list of the build for block 979,915 did not go out: a new list must be 36 blocks above the one before. The three addresses are these: its P2PKH and its P2WPKH address as before, and the P2SH address that wraps it (P2SH-P2WPKH, the script `00 14` and the hash of the key). A key published in 65 bytes is written in its 33-byte form too, with the same three addresses. The other way, from 33 bytes to 65, is not done. A file `state/reread_from_once` with a block height makes one build read the blocks from that height on. The build for block 979,915 read from block 973,000. The builds before it began at block 978,755, so what the blocks 973,000 to 978,754 show was new to `node_named.bin` and `node_shown.bin`. In this build 154 addresses with 26.99 BTC came into the list that held coins at block 979,912 and were not in its list. The three new blocks, the blocks read again and the new address forms together explain every one of them.
5. **list.** An address with coins goes into the list if its fingerprint is in `everspent_sorted.bin`, in the set of another chain, or in one of the first three files of `state/` below. From the build after block 979,107 on it also goes in if another address form of the same key hash or the same script is named by an input, in `everspent_sorted.bin` or in `node_named.bin`. For a P2PKH or P2WPKH address the other forms are the other of the two and the P2SH-P2WPKH address of the same key hash. For a P2WSH address they are the P2SH address of the same script, plain and as P2SH-P2WSH. A spend from one form shows the key or the script of the others. The two nested forms, P2SH-P2WPKH and P2SH-P2WSH, are taken from `everspent_sorted.bin` alone: in the blocks a nested spend shows the key or the script itself. The hash of a P2SH address does not give its other forms, so a P2SH address is not found this way. Run on the data of block 979,107 the rule adds 7,869 addresses with 3,817.53 BTC. The list for that block was built without it. From the build after block 979,179 on an address also goes in if its fingerprint is in `history_shown.bin`. That set comes from a full pass over the history of the chain, read from a public copy of it. Every transaction was rebuilt from the copy and checked against its id, apart from 35,027 coinbase transactions that could not be rebuilt: their outputs were not read, and in the copy none of them pays to a key. Every block was checked against the header of my node by its Merkle root, and the witness data against the commitment in its block. 36 blocks make that commitment with a value that the copy does not have. They were checked with that value apart. They add 53 addresses to the set, and every one of them was in the list already. The pass read the keys and scripts of every input and output up to block 979,085, apart from the outputs of those coinbase transactions. It holds the addresses with coins at block 979,179 whose key or script is shown there in any address form: the same key in another encoding, either point with the x of a shown key, a 3… address that wraps a shown key as P2SH-P2WPKH, a script shown by a spend of another form. Run on the data of block 979,179 it adds 13,205 addresses with 1,331.76 BTC. Without the file a build runs as before. If the file is not a whole number of 8-byte fingerprints, or they are not sorted or one repeats, the build stops.
6. **site.** `build_site.py` writes `all.bin`, the 4,096 pieces and `meta.json`.
7. **checks.** The new list is compared with the one before it. The address of the first block must be in the list. No address that still holds coins may leave the list. Every address that is new in the list and held coins at the last build must have its key or script in the blocks this build read, or its key in an unspent output. In the first build after I replace the sets of other chains, what the new sets add counts as explained. In the first build with the rule of the other address forms or with `history_shown.bin`, in the first build after one made without them, and in the first build after `history_shown.bin` is put in, taken out or changed in any way, what they add counts as explained too. If that is more than 20,000 addresses, the build stops. To see a change of `history_shown.bin`, a build keeps its name, size and SHA-256 in `state.json`. The count of the list, and of all addresses with coins, may move by 3% at most. The block must be above the block of the list before. If a check fails the build stops: the sets in `state/` are not changed and nothing goes out. A state that has made no build yet (`runs` is 0 in `state.json`) gets 5% in its first build and no check of the new addresses.
8. **push.** The built list goes to a private repository of mine as one commit. A checking script moves it from there to the public repository of the list. For now I start that move by hand.

A fingerprint in these files is the first 8 bytes of SHA-256 of the address text. The published list keeps the first 6 of them.

## The input sets

Each set is a file of fingerprints, 8 bytes each, sorted as little-endian 64-bit numbers. Sorted byte by byte they would not work. The sizes are those used for block 979,107, and for `history_shown.bin` those of its first build.

Fixed sets, in `base/`:

| File | Size | What it holds | Made from |
|---|---:|---|---|
| `everspent_sorted.bin` | 11.5 GB | every address that an input names on Bitcoin, up to block 978,976: 1,441,544,644 addresses | a public dataset of the Bitcoin chain |
| `bch_keys_v2.bin` | 1.1 GB | the P2PKH and P2WPKH address of every key that spent on Bitcoin Cash, from the split at block 478,559 to block 980,570 | my own Bitcoin Cash node, and a public dataset of that chain up to block 845,676 |
| `litecoin_keys.bin` | 3.8 GB | the same for Litecoin, up to 2026-06-21 | a public dataset |
| `dogecoin_keys.bin` | 1.3 GB | the same for Dogecoin, up to 2024-11-13 | a public dataset |
| `dash_keys.bin` | 1.8 GB | the same for Dash, up to 2023-05-29 | a public dataset |
| `zcash_keys.bin` | 0.1 GB | the same for Zcash, up to 2022-05-15 | a public dataset |
| `chains.json` | 371 bytes | the five files above, each with the line that names it in `meta.json` | the lines are typed by hand |
| `history_shown.bin` | 72 MB | the addresses with coins at block 979,179 whose key or script the history of the chain up to block 979,085 shows, in any address form: 8,968,216 addresses. A build runs without it as before | a full pass over the history of the chain, read from a public copy of it and checked as step 5 says. The programs of the pass are not in this repository |

A set of another chain is used only for P2PKH and P2WPKH addresses. A script shown on another chain is not taken.

Files that a build carries over to the next one, in `state/`. The sizes in the table are those after the build for block 979,107, the state of the release:

| File | Size | What it holds |
|---|---:|---|
| `prev_btc.bin` | 72 MB | every address that an earlier list held because of the Bitcoin chain |
| `node_named.bin` | 21 MB | addresses that inputs name in the blocks my node read: from block 978,755 on, and from the build for block 979,915 on also from block 973,000 |
| `node_shown.bin` | 89 MB | keys shown another way in those blocks, and keys that sit in unspent outputs. From the build for block 979,915 on also the 3… address that wraps each of these keys, and for a 65-byte key seen in a block the three addresses of its 33-byte form |
| `prev_addr_keys.bin` | 416 MB | every address that held coins at the last build |
| `prev_list_keys.bin` | 73 MB | the last list |
| `state.json` | | the block and the hash the last build ended on, and the counts of the last list |

The first three only grow, and they are the ones that put an address into the list. After the build for block 979,915 `node_named.bin` is 274 MB and `node_shown.bin` 394 MB. The last three are replaced by every build and are what the checks compare with.

## Building the tools

```
gcc -O2 -Wall -Wno-deprecated-declarations -static -o dumpscan dumpscan.c -lcrypto
gcc -O2 -Wall -Wno-deprecated-declarations -static -o addrtab  addrtab.c  -lcrypto
gcc -O2 -Wall -Wno-deprecated-declarations -static -o keytool  keytool.c  -lcrypto
```

They need the headers and the static library of OpenSSL 3 (`libssl-dev` on Ubuntu). I build them with gcc 13.3 on Ubuntu 24.04. gcc prints a few warnings, about indentation in `addrtab.c` and about static linking. They are expected. `keylist_build.py` needs Python 3 and numpy.

## Running a build

The script expects one folder, `/srv/keylist` unless `KEYLIST_ROOT` names another:

```
bin/     dumpscan, addrtab, keytool
src/     keylist_build.py, build_site.py, index.src.html
base/    the fixed sets
state/   the files a build carries over
work/    emptied before and after every build
out/     the built list in out/current/, and a report for every build that passed
```

```
python3 src/keylist_build.py --mode no-push
```

`--mode no-push` does everything but the push. It is not a trial: it replaces the files in `state/` and `out/current/`, and the next build is compared with it. `--mode push-only` pushes what the last build made. Without `--mode` the build ends with a push to the repository in `KEYLIST_REMOTE`, which is mine, with a key in `.ssh/` of the same folder.

What it needs:

- A Bitcoin Core node on the same machine, at the tip, with the RPC on 127.0.0.1. I run Bitcoin Core 31.1. The node may be pruned if it still has every block since the last build and the 100 before it, or every block from the height in `reread_from_once`. `KEYLIST_COOKIE` is the node's cookie file and `KEYLIST_RPC_PORT` its port.
- A folder that the node can write the snapshot into and the build can read and delete from: `KEYLIST_DUMP_DIR`.
- About 16 GB of free disk at the peak. The script stops below 270 GiB free, because `DISK_GUARD_GIB` is set to 250 for my machine. Change it for yours.
- Memory: I run it with a limit of 24 GB.

On my machine the last three builds took 317 to 335 seconds each. Writing the snapshot took about two minutes of that, and for about 52 seconds of it the node did not answer other calls.

Three files in `state/` change one build and are removed by it. `allow_change_once` with a number such as `0.10` lifts the 3% limit. `keep_addr_once` keeps the table of addresses, 5.8 GB, in `out/`. `reread_from_once` with a block height makes the build read the blocks from that height on (step 4).

## Building the list for block 979,107 again

`keylist_build.py` always takes the newest block, so it cannot build an older list. `rebuild_check.py` builds the list for the block of a release of sets.

1. Get the files of the release [sets-979107](https://github.com/shridlock/is-my-key-public/releases/tag/sets-979107), join the parts and check all 13 files:

   ```
   cat everspent_sorted.bin.part* > everspent_sorted.bin
   cat litecoin_keys.bin.part* > litecoin_keys.bin
   sha256sum -c SHA256SUMS
   ```

   The seven files of the first table above other than `history_shown.bin` go into `base/`, the six of the second into `state/`. The list for block 979,107 was built without `history_shown.bin`, and the release does not have it.

2. Build the tools as above. Put `dumpscan` and `addrtab` into `bin/`. A release built with the rule of the other address forms, which has `"rules"` of 2 or more and the same number in `"rules_run"` and `"runs"` in `state/state.json`, needs `keytool` there too. The release of block 979,107 does not. A release built with the set of the history pass has `"rules"` of 3 or more and the name, size and SHA-256 of `history_shown.bin` in `"history_sig"`. It needs that file in `base/`, and `rebuild_check.py` checks that it is the same file. Without these fields the script does not use the file, even when it is in `base/`. Put `keylist_build.py`, `rebuild_check.py` and, from `src/` of this repository, `build_site.py` and `index.src.html` into `src/`.

3. Take a snapshot of the coin set of your node at block 979,107 and turn it into the table of addresses. Run these in the folder that holds `base/`, `state/`, `bin/` and `src/`:

   ```
   mkdir -p work
   bitcoin-cli -rpcclienttimeout=0 -named dumptxoutset /path/utxo.dat rollback=979107
   bin/dumpscan /path/utxo.dat work/scan 979107
   bin/addrtab work/scan/hashrec.bin work/addrtmp work/addr main 453507 100000
   ```

   The first command rolls the node back to that block, writes the file and brings the node back to the tip. The node does no other work meanwhile, and the further the tip is from the block, the longer it takes. A pruned node must still have every block from 979,107 on. The `rollback` option is in recent versions of Bitcoin Core. Mine is 31.1. The command prints `txoutset_hash`. For block 979,107 my node gave `cd9ddce7679a2fbc60636292f837555c1d31d927f05bb303dd0b8435d886f94b`.

4. Run the check in the same folder, with the hash that your node printed:

   ```
   KEYLIST_ROOT=$PWD python3 src/rebuild_check.py --txoutset-hash HASH
   ```

It prints one line for each check and `THE SAME LIST` at the end if all of them passed: the snapshot is of that block and every coin of it was read, the set hash computed again from the file is the one the node gave, the addresses with coins are those of `state/prev_addr_keys.bin`, `history_shown.bin` has the size and SHA-256 that `state/state.json` gives if the release was built with it, the list is `state/prev_list_keys.bin`, and `all.bin` has the count and the SHA-256 of `state/state.json`. The script compares with the files of the release only. The published list is tied to it by that SHA-256: for block 979,107 it is `fa21190942ed0f88997dd49ddaa1f8db4b6c261ad92ddf774655e7e693b6b8c2`, the one in the table of the README of [the list](https://github.com/shridlock/is-my-key-public-data/tree/gh-pages) and in its `meta.json`.

I ran these four steps on 7 December 2026 in an empty folder, with the code of this repository at commit `61dc8a8`, the files of the release and my own node. The check printed `THE SAME LIST`. `all.bin`, `meta.json` and all 4,096 pieces were the same, byte for byte, as the published ones. The tip was 59 blocks above the block, and the `dumptxoutset` call took 146 seconds. After it my node's mempool held about a third fewer transactions than before.

What this check does not show. It takes the sets as they are: it does not show that the public dataset names every spend, or that the other chains and the history of the chain were read right. And `prev_btc.bin`, as it is after a build, already holds every address that the build listed for a reason on the Bitcoin chain, so it cannot disagree with the list. Without that file the other sets give 9,062,372 of the 9,064,840 addresses. The other 2,468 are in the list only because earlier lists held them. They come from the first list, made by hand, whose scripts are not here.

## Licence

MIT, as the rest of this repository. No warranty.
