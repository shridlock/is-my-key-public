# How the list is made

This is the list for block 978,760 (2026-12-04 15:07:55 UTC). It holds 9,062,350 addresses.

## What is in it

An address is in the list if it held coins at that block and one of these is true.

1. An input of its own kind spent from it at or before that block: 8,920,673 addresses, holding 5,361,749 BTC. For P2SH and P2WSH this means the script is on chain.
2. Nobody spent from it, but its key or script is shown elsewhere on the Bitcoin chain: 37,856 addresses.
   - 36,797: the key sits in an unspent output that carries the key itself, or my node saw it in an input of another kind.
   - 942: P2PKH addresses whose key was named by an input of another kind in the public dataset, 818 by a pay to public key spend with the same key and 124 by a multisig script. The address of the first block is one of these.
   - 103: my node saw the key or the script in an input that spent another kind of output: 61 P2WSH, 38 P2SH, 3 P2PKH and one Taproot script path. The dataset names only the address that was spent, so it does not name these.
   - 10: P2WPKH addresses whose key spent as P2PKH in July 2017.
   - 4: keys of block rewards that were spent as pay to public key in blocks 978,690 and 978,701, shortly before the snapshot. They were missing from the first list and were added on 6 December 2026.
3. It is a P2PKH or P2WPKH address nobody spent from on Bitcoin, and the same key spent on Bitcoin Cash after that chain split off at block 478,559: 103,821 addresses. They hold 129,973 BTC. 103,433 of them are P2PKH. It is not one holder: 23 addresses from 1,000 BTC hold 41,803 BTC of it and 206 addresses from 100 BTC hold 84,714.

Taproot addresses are not in the list. The page answers for them by their type.

51,965,403 addresses of these four kinds held coins at that block. 9,062,350 are in the list and 42,903,053 are not.

## Where the facts come from

- **Coins at the block.** `dumptxoutset` of my own node, 161,973,261 coins. The set hash recomputed from the file equals the one the node gives: `b48dd414eb9f5cd9dd71ee368dd228404855308b22ceca50fcd70b26694ee6fb`.
- **Spends in blocks 933,344 to 978,760.** Every block read from my own node. The node is pruned and keeps blocks from January 2026.
- **Spends in blocks up to 972,967.** A public dataset of the chain. Only fingerprints of addresses were sent to it.
- **Spends on Bitcoin Cash.** A public dataset of that chain, from July 2017 to its last block there, 845,676 (2024-05-13). Each Bitcoin address was turned into the Bitcoin Cash form of the same key and only its fingerprint was sent.
- The dataset names every address that an input's script names. So a key that sat in somebody's bare multisig script, or was paid as a bare public key and spent, counts as shown. It is on chain.

## How it was checked

- Where my node and the dataset overlap they agreed on 99.987% of addresses (October 2026: 1,702,607 addresses seen by both, 161 by the node only, 61 by the dataset only).
- 6 December 2026: I took 257,468 addresses that were new since October and that my node had marked in 2026, and asked the dataset about them. It found 257,448. I looked up the other 20 on my node. None of them was spent from. Their key was shown by spending another kind of output (13 P2WSH, 6 P2SH, 1 P2PKH), which my scan marks and the dataset does not name. So the dataset missed no spend.
- Of 1,779,675 addresses that were new since October and had no spend in my node's blocks, the dataset found earlier spends for 16,182. They hold 4,029 BTC. The other 1,763,216 hold 766,439 BTC. By the year of the last spend the count falls smoothly with no gap: 7,876 in 2025, 3,583 in 2024, 1,369 in 2023, 786 in 2022, 689 in 2021, 233 in 2020 and 151 before 2020.

- 6 December 2026: I asked the dataset for the kind of every input that names an address of class 1 or 2. Of 8,921,718 addresses 8,920,673 have an input of their own kind, 942 are only named by inputs of another kind, and 103 are not named at all. I looked up all 103 on my node: each has its key or script in an input that spent another kind of output.
- The full set of addresses the dataset ever names in an input, 1,441,544,644 of them, holds every address the earlier passes found. Among addresses the list calls unspent it holds 229,321, and 229,317 of those first spent after the snapshot. The other 4 are the block reward keys of class 2.
- Bitcoin Cash: 359,918 P2PKH addresses that spent on Bitcoin on 15 July 2017, before the split, must all be in the Bitcoin Cash dataset, since the history is shared. All 359,918 were found. No P2PKH address that the list calls unspent had a spend there before the split.
- The page itself: 1,405 real addresses taken from the snapshot, about a hundred for each kind of address and each answer, were built from their hashes by separate code and run through the script of the page. All 1,405 gave the expected answer. `src/test_page.js` runs the rest of the checks against the built list.

## Known limits

- Before January 2026 the dataset is the only source. I cannot check it against my own blocks there.
- Class 2 is not complete. Keys shown in inputs of another kind before January 2026 are found only as far as the dataset names them.
- The scripts that build the list from the node's files are not in the repository yet.
- For P2SH and P2WSH only "spent from" is known. Keys inside a script that was never shown cannot be known.
- Bitcoin Cash is read up to May 2024, and only for P2PKH and P2WPKH keys. Its later blocks, other chains that split from Bitcoin, and everything off chain are not read. So class 3 is a lower bound.

## The fingerprint

The first 6 bytes of SHA-256 of the address text. Bech32 addresses are lower case. Base58 addresses are taken as they are.

With 9,062,350 fingerprints of 6 bytes the chance that an address outside the list reads as listed is about 3 in 10^8.
