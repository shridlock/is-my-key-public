# How the input sets were made

The six sets of `base/` were made in two steps. First the exports: each public dataset was asked for the addresses that inputs name, one year at a time, and my own node read Bitcoin Cash. Then the scripts of this folder merged the exports into the sets.

The scripts that took the exports from the public datasets are not here. The table says in words what they took, so that a set can be checked against any source of the same chain, your own node included.

The scripts here are the files that ran, with comments and messages put into English, with the names of folders and of a few files of my own replaced, and with one setting of my machine emptied. The reading of blocks and the merging are as they ran. `bch_run.py` and `bchtool.c` are the versions that finished the Bitcoin Cash pass. The pass was stopped and started again several times, and both files were changed in between. Each script was run by hand. They are not a pipeline: paths and inputs must be set by hand, and some of them read files that are not here.

| Set | What was exported | Scripts here, in the order they ran |
|---|---|---|
| `everspent_sorted.bin` | From a public dataset of Bitcoin: the fingerprint of every address that an input names, inputs of Taproot apart, up to block 978,976. A fingerprint is the first 8 bytes of SHA-256 of the address text. One file of fingerprints for each year. | `everspent_merge.py` sorts the years into one file without repeats. |
| `bch_keys_v2.bin` | From a public dataset of Bitcoin Cash, which ends at block 845,676: every address that an input names from the split at block 478,559 on, with the first and the last block of a spend and the number of spends. Each address text was turned into a kind, key or script, and its 20-byte hash. | `bch_merge.py` merges the years into `bch_spent_merged.bin`. `bch_run.py` runs a Bitcoin Cash node and reads every block from the split on with `bchtool.c`. `bch_aggregate.py` folds what the node showed, checks it against the dataset and adds the blocks above 845,676. `bch_page_numbers.py` turns the hashes of keys into fingerprints. |
| `litecoin_keys.bin`, `dogecoin_keys.bin`, `dash_keys.bin`, `zcash_keys.bin`, `chains.json` | From a public dataset of each chain, from its first block to the date in `chains.json`: the same as for Bitcoin Cash. The address texts were read by their base58 versions. Litecoin: 0x30 a key, 0x32 and 0x05 a script, and `ltc1q` with a 20-byte hash a key. Dogecoin: 0x1e a key, 0x16 a script. Dash: 0x4c a key, 0x10 a script. Zcash: 0x1cb8 a key, 0x1cbd a script. | `chains_merge.py`, run after the Bitcoin Cash set was made, keeps the hashes of keys, turns them into fingerprints and writes `chains.json`. |

`bchtool.c` needs `common.h` of the folder above: its first lines give the build command.

## What is not here

- The scripts that took the exports from the public datasets, and the yearly files they wrote.
- The records of the Bitcoin Cash node.
- The scripts and the files of the first list, which was made by hand for block 978,760. The files of `state/` started from that list. Some scripts here read its files for a control or a count: the table of addresses, `keys_open_all.bin`, `keys_open_known.bin`, the files under `q/`, the `found_*.parquet` files, and a module `analyze`. No set of `base/` is made from them, but `bch_merge.py` and the controls at the end of `everspent_merge.py` do not run without them.
- `base/bch_keys.bin`, the Bitcoin Cash set of the first lists, made from the public dataset alone. `bch_page_numbers.py` and `chains_merge.py` read it for their counts, together with the table of addresses that a build keeps on request.
- `watch.bin` and `watched_coins.tsv`, a list of old coins that are unspent on Bitcoin. `bchtool` and `bch_aggregate.py` use the pay to public key coins of it to count which of them were spent on Bitcoin Cash. It does not go into a set.
