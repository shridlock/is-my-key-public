# How the list is made

The list is rebuilt from my own Bitcoin node. This file says what goes into it, where each fact comes from, how it was checked and what it cannot know. The README of [the list](https://github.com/shridlock/is-my-key-public-data/tree/gh-pages) has a table with the block, the count and the SHA-256 of each list. The very first version, with 9,062,346 addresses, is only in the table of the README of the page.

## What is in it

An address is in the list if it held coins at the block of the list and one of two things is true.

**A. The Bitcoin chain shows its key or script.** Coins were spent from the address, or its key or script is shown on the chain in another way. For P2SH and P2WSH (3… and long bc1q…) only the script counts, not the keys inside it. The one exception is a 3… address that wraps a single key (P2SH-P2WPKH): it counts when 2, 3 or 6 below finds that key. The facts come from six places:

1. A public dataset of the Bitcoin chain: every address that an input names, up to block 978,976. That is 1,441,544,644 addresses.
2. The blocks from 973,000 on, read from my own node: keys and scripts in inputs, and keys in the scripts of outputs. The builds up to the list for block 979,912 read them from 978,755 on. From the list for block 979,951 on, a key seen in these blocks also counts for the 3… address that wraps it (P2SH-P2WPKH), and a key published in 65 bytes also for the three addresses of its 33-byte form.
3. Keys that sit in unspent outputs of the snapshot. From the list for block 979,951 on, also for the 3… address that wraps the key.
4. Everything that earlier lists held for this reason. Nothing is taken out of these sets, so an address that was in a list for this reason is in every later list in which it holds coins.
5. Another address form of the same key hash or the same script, when an input names that form in the dataset or in the blocks my node read. P2PKH, P2WPKH and P2SH-P2WPKH (1…, short bc1q… and 3…) of one key hash show the same key. A P2WSH address and the P2SH address of the same script, plain or as P2SH-P2WSH, show the same script. This rule is in the builds after block 979,107. The nested forms are taken from the dataset alone. Run on the data of that block it adds 7,869 addresses with 3,817.53 BTC: 7,725 key addresses and 144 P2WSH.
6. A full pass over the history of the chain, read from a public copy of it. Every transaction was rebuilt from the copy and checked against its id, apart from 35,027 coinbase transactions that could not be rebuilt: their outputs were not read, and in the copy none of them pays to a key. Every block was checked against the header of my node by its Merkle root, and the witness data against the commitment in its block. 36 blocks make that commitment with a value that the copy does not have. They were checked with that value apart. They add 53 addresses to the set, and every one of them was in the list already. The pass read the keys and scripts of every input and output up to block 979,085, apart from the outputs of those coinbase transactions. It takes an address with coins at block 979,179 if its key or script is shown there in any address form: in an input or an output of any kind, the same key in another encoding, either point with the x of a shown key, a 3… address that wraps a shown key as P2SH-P2WPKH, a script shown by a spend of another form. This set is in the builds after block 979,179. Run on the data of that block it adds 13,205 addresses with 1,331.76 BTC: 7,670 key addresses, 5,518 P2SH and 17 P2WSH.

**B. Another chain shows its key.** The address is P2PKH or P2WPKH (1… or short bc1q…), the Bitcoin chain does not show its key, and the same key was used in a spend on another chain that was read for the list. Only keys are taken. A script shown on another chain is not.

Taproot addresses are not in the list. The page answers for them by their type.

## How a list is built

From 13 December 2026 a job on my node builds a new list every Sunday at 03:06 UTC. The lists before that came from the same job, started by hand. A build takes a snapshot of the node's coin set with `dumptxoutset`. The hash of the set is computed again from the file and compared with the one the node gives. Every block since the last build is read from the node. A build can be told to read from an earlier block: the build for block 979,915, started by hand, read from block 973,000. Its list did not go out, because a new list must be 36 blocks above the one before. The list for block 979,951, also started by hand, is the first that has what that build read.

Each build is checked against the last build before anything leaves the node:

- The address of the first block must be in the list.
- No address that still holds coins drops out of the list.
- Every address that is new in the list and held coins at the last build too is explained by a block this build read. There are two exceptions. In the first build after I replace the sets of other chains, what the new sets add counts as explained. The list at block 979,107 is such a build. In the first build with a new rule of the Bitcoin chain, the other address forms (5 above) or the pass over the history (6 above), in the first build after one made without it, and in the first build after the set of the pass is put in, taken out or changed in any way, what the rule adds counts as explained. If that is more than 20,000 addresses, the build stops.
- The count of the list, and of all addresses with coins, moves by no more than 3%. I can lift this limit by hand for one build.

The node puts the list into a private store. A checking script moves it from there into the public repository. It builds every piece again from `all.bin` and compares it byte by byte. Until 21 December 2026 I started that move by hand. Now a job in the repository of the list does it.

The other chains are not read again by the weekly build. Their sets stay at the dates in the table below until I read them again.

## Other chains

The numbers are for block 979,074 (2026-12-06 22:49:20 UTC), a build I did not publish. A chain counts an address as new if the Bitcoin chain does not show its key and no chain above it in the table does.

| Chain | Read with | Up to | Key hashes | New addresses with coins | BTC |
|---|---|---|---:|---:|---:|
| Bitcoin Cash | my own node, Bitcoin Cash Node 29.2.0, every block from the split at 478,559 | block 980,570 (2026-12-06 21:27:37 UTC) | 71,643,917 | 108,251 | 129,582.52 |
| Litecoin | a public dataset | 2026-06-21 | 239,494,121 | 2,584 | 80.59 |
| Dogecoin | a public dataset | 2024-11-13 | 79,295,508 | 816 | 39.25 |
| Dash | a public dataset | 2023-05-29 | 109,607,001 | 73 | 9.47 |
| Zcash | a public dataset | 2022-05-15 | 5,910,127 | 56 | 0.90 |

Together that is 111,780 addresses and 129,712.72 BTC. At block 979,107, the block of the list published on 7 December 2026, the same count gives 111,779 addresses and 129,692.55 BTC.

Up to the list at block 979,025 Bitcoin Cash was read from a public dataset that ends at block 845,676 (2024-05-13). With that dataset alone the count at block 979,074 gives 103,660 addresses and 128,940.56 BTC. The later blocks, read by my node, added 4,591 addresses and 641.95 BTC. I ran a Bitcoin Cash node for this one read and removed it after.

## How it was checked

- **Bitcoin, my node against the dataset**, on the blocks both have, 978,761 to 978,976. The dataset names 229,165 addresses that held coins at block 978,760 and were not in the list then. My node saw every one of them spent from. In the same blocks my node saw only one such address spent from that the dataset does not name.
- **Fingerprints.** The new code that builds an address and its fingerprint from a hash gave the same fingerprint for all 51,965,403 addresses of the table that the first list was made from.
- **Bitcoin Cash, my node against the dataset**, on the blocks both have, 478,559 to 845,676. The dataset names 55,907,646 key addresses and my node names 55,685,060 of them. My node names no key address that the dataset does not have. Of the other 222,586, 222,585 are keys in spends of bare multisig in three blocks of 2 February 2018, and one is a key that spent pay to public key outputs in block 478,571 (2 August 2017). In both kinds the key is in the spent output, not in the input, and my node was not asked for the spent outputs of these four blocks. On this stretch it was asked for them in 15,215 of 367,118 blocks. These keys were kept from the dataset, and every one of them is also named by an input on the Bitcoin chain. The dataset names 10,000,006 script addresses and my node names all of them. It also names 563 script addresses of a newer kind, from block 818,658 on, that the dataset writes in another way.
- **Bitcoin Cash, my parser against the node.** My parser reads keys from the inputs. The node can also give the outputs that the inputs spend. After block 845,676 it did so for 131,710 blocks, and both name the same 22,741,246 key addresses, from 56,781,110 spends on each side. On a sample of 6,949 earlier blocks both name the same 1,457,567.
- **The four other chains.** Two separate programs counted them. One gave 3,602 addresses and 148.97 BTC beyond the old Bitcoin Cash dataset at block 979,074. The other gave 3,618 and 149.03 at block 978,760. Counted alone against the old Bitcoin Cash dataset, Dash and Zcash give the same addresses in both: 113 and 86. The table shows fewer for them because the chains above them already hold the rest.
- **Pay to public key coins** that are unspent on Bitcoin and were spent on Bitcoin Cash: 32 coins on 28 keys, 1,153.56 BTC. None of them is a block reward of 2009 or 2010.
- **The page.** `src/test_page.js` runs 583 checks against the built page and list. The tests of `offline_check.py` run 83,294 checks on my computer. Most of them compare an answer of the script with the answer of the page.

## Known limits

- Before January 2026 (block 933,344) spends on Bitcoin are known only from the public dataset. My node does not keep those blocks, so I cannot check the dataset there.
- Keys shown by inputs of another kind before block 973,000 are found as far as the dataset names them, from January 2026 also as far as my node found them for the first list, and for the addresses the pass over the history covers (6 above) as far as the pass found them.
- For P2SH and P2WSH only a shown script counts. Keys inside a script that was never shown cannot be known. The one exception is a 3… address that wraps a single key: the pass over the history (6 above) finds it by that key, for the addresses the pass covers, and from the list for block 979,951 on my node finds it by a key seen in the blocks from 973,000 on or sitting in an unspent output.
- The other address forms are found from one side only. A P2SH address (3…) does not show which key or script it wraps. So a 3… address that was never spent from is not found by this rule, even when a spend from another form has shown its key or script. Such an address can still be found by the key it wraps (2, 3 and 6 above), and for the addresses the pass covers by its script (6 above).
- The pass over the history (6 above) covers the addresses that held coins at block 979,179. An address that got its first coins later is found only by the other rules until the pass is run again. For a 3… address that wraps a single key that means: only when the key was seen in the blocks from 973,000 on or sits in an unspent output. The programs of the pass and the copy of the chain it read are not in the repository.
- In the blocks my node reads, a key published in 65 bytes counts for the addresses of its 33-byte form, but not the other way, and the other point with the same x does not count. The pass over the history (6 above) does both, for the addresses it covers. For a 65-byte key that sits in an unspent output only its own addresses count.
- For every key it shows, the pass counts both points with that x as shown: whoever has the private key of one has the private key of the other. 559 of the 13,205 addresses, with 1.17 BTC, are found only through the other point: 9 with 0.0045 BTC through an ordinary key, 550 with 1.17 BTC through an x-only key, the kind Taproot shows.
- Before segwit was active (block 481,824) an output with a witness program, bare or inside P2SH, could be spent without showing a key or a script. The dataset names the address of such an output like any other spent address. I have not counted these.
- The other chains are read up to the dates in the table. Bitcoin SV, eCash, Bitcoin Gold and the other forks are not read. Scripts shown on other chains are not taken. So B is a lower bound.
- On Bitcoin Cash 53 more addresses, with 1.08 BTC at block 979,074, have their key shown only inside a revealed script or in an output. Bitcoin Cash does not put them in the list. 5 of them are in it because their key spent on another chain.
- On Bitcoin Cash up to block 845,676 a key shown only by spending a pay to public key output or a bare multisig is known as far as the dataset names it. After that block my node gave the spent outputs for 131,710 of 134,894 blocks and skipped none for its size. The other 3,184 have no such record. I take them for blocks with no spends and have not checked that.
- The code that builds the list from its input sets and a Bitcoin node is in `list/`. The input sets and the state after the build for block 979,107, 20.3 GB, are files of the release [sets-979107](https://github.com/shridlock/is-my-key-public/releases/tag/sets-979107), and `list/README.md` says how to build that list again from them and your own Bitcoin node. `list/sets/` holds the scripts that merged the six input sets of `base/` and read Bitcoin Cash from my node, and says in words what was exported from the public datasets. The scripts that took those exports, the files in between and the scripts of the first list are not in the repository. What else can be checked: the 4,096 pieces add up to `all.bin`, the SHA-256 of `all.bin` is the one in the table in the README of the list, and any address you know against your own node.
- Everything off chain is out of reach: an extended public key given to a wallet's server, a signed message, an announced Lightning channel.

## The first list

The first list was made by hand for block 978,760 (2026-12-04 15:07:55 UTC) and held 9,062,350 addresses. Its numbers are kept here because the first posts about the page quote them.

51,965,403 addresses of the four hash kinds held coins at that block. 9,062,350 were in the list and 42,903,053 were not.

1. An input of its own kind spent from the address at or before that block: 8,920,673 addresses, holding 5,361,749 BTC.
2. Nobody spent from it, but its key or script is shown elsewhere on the Bitcoin chain: 37,856 addresses.
   - 36,797: the key sits in an unspent output that carries the key itself, or my node saw it in an input of another kind.
   - 942: P2PKH addresses whose key was named by an input of another kind in the public dataset, 818 by a pay to public key spend with the same key and 124 by a multisig script. The address of the first block is one of these.
   - 103: my node saw the key or the script in an input that spent another kind of output: 61 P2WSH, 38 P2SH, 3 P2PKH and one Taproot script path. The dataset names only the address that was spent, so it does not name these.
   - 10: P2WPKH addresses whose key spent as P2PKH in July 2017.
   - 4: keys of block rewards that were spent as pay to public key in blocks 978,690 and 978,701, shortly before the snapshot. They were missing from the first build and were added on 6 December 2026.
3. A P2PKH or P2WPKH address nobody spent from on Bitcoin, where the same key spent on Bitcoin Cash after the split at block 478,559: 103,821 addresses, holding 129,973 BTC. 103,433 of them are P2PKH. It is not one holder: 23 addresses from 1,000 BTC hold 41,803 BTC of it and 206 addresses from 100 BTC hold 84,714. Bitcoin Cash was read then from the public dataset, up to block 845,676 (2024-05-13).

Where its facts came from:

- **Coins at the block.** `dumptxoutset` of my own node, 161,973,261 coins. The set hash recomputed from the file equals the one the node gives: `b48dd414eb9f5cd9dd71ee368dd228404855308b22ceca50fcd70b26694ee6fb`.
- **Spends in blocks 933,344 to 978,760.** Every block read from my own node. The node is pruned and keeps blocks from January 2026.
- **Spends in blocks up to 972,967.** A public dataset of the chain. Only fingerprints of addresses were sent to it.
- **Spends on Bitcoin Cash.** A public dataset of that chain, from July 2017 to block 845,676. Each Bitcoin address was turned into the Bitcoin Cash form of the same key and only its fingerprint was sent.
- The dataset names every address that an input's script names. So a key that sat in somebody's bare multisig script, or was paid as a bare public key and spent, counts as shown. It is on chain.

How it was checked:

- Where my node and the dataset overlap they agreed on 99.987% of addresses (October 2026: 1,702,607 addresses seen by both, 161 by the node only, 61 by the dataset only).
- 6 December 2026: I took 257,468 addresses that were new since October and that my node had marked in 2026, and asked the dataset about them. It found 257,448. I looked up the other 20 on my node. None of them was spent from. Their key was shown by spending another kind of output (13 P2WSH, 6 P2SH, 1 P2PKH), which my scan marks and the dataset does not name. So the dataset missed no spend.
- Of 1,779,675 addresses that were new since October and had no spend in my node's blocks, the dataset found earlier spends for 16,182. They hold 4,029 BTC. The other 1,763,216 hold 766,439 BTC. By the year of the last spend the count falls smoothly with no gap: 7,876 in 2025, 3,583 in 2024, 1,369 in 2023, 786 in 2022, 689 in 2021, 233 in 2020 and 151 before 2020.
- 6 December 2026: I asked the dataset for the kind of every input that names an address of class 1 or 2. Of 8,921,718 addresses 8,920,673 have an input of their own kind, 942 are only named by inputs of another kind, and 103 are not named at all. I looked up all 103 on my node: each has its key or script in an input that spent another kind of output.
- The full set of addresses the dataset ever names in an input, 1,441,544,644 of them, holds every address the earlier passes found. Among addresses the list calls unspent it holds 229,321, and 229,317 of those first spent after the snapshot. The other 4 are the block reward keys of class 2.
- Bitcoin Cash: 359,918 P2PKH addresses that spent on Bitcoin on 15 July 2017, before the split, must all be in the Bitcoin Cash dataset, since the history is shared. All 359,918 were found. No P2PKH address that the list calls unspent had a spend there before the split.
- The page itself: 1,405 real addresses taken from the snapshot, about a hundred for each kind of address and each answer, were built from their hashes by separate code and run through the script of the page. All 1,405 gave the expected answer.

## The fingerprint

The first 6 bytes of SHA-256 of the address text. Bech32 addresses are lower case. Base58 addresses are taken as they are.

With about 9 million fingerprints of 6 bytes the chance that an address outside the list reads as listed is about 3 in 10^8.
