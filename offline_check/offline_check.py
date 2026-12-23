#!/usr/bin/env python3
"""Is the key of my Bitcoin address already public? The check of the page, on your own computer, offline.

  python3 offline_check.py --download        fetch the list once (about 54 MB) and check it against meta.json
  python3 offline_check.py ADDRESS ...       check addresses with the network off
  python3 offline_check.py --file FILE       one address per line, - for standard input
  python3 offline_check.py < FILE            the same from standard input

The list is two files, meta.json and all.bin, in the current folder or in --list DIR.
Only --download uses the network. A check reads those two files and sends nothing anywhere.
Python 3.7 or later and its standard library only. Source, method and data: https://github.com/shridlock/is-my-key-public
MIT licence, no warranty. It states facts from the public chain. It is not advice."""
import argparse, hashlib, json, os, re, sys

URL = 'https://shridlock.github.io/is-my-key-public-data/'
ENTRY = 6                     # a fingerprint is the first 6 bytes of SHA-256 of the address text

# ---------- 1. Reading an address, by the same rules as the page ----------

BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

def sha256(data):
    return hashlib.sha256(data).digest()

def read_base58(text):
    """Addresses that start with 1 or 3."""
    if any(ch not in BASE58 for ch in text):
        return None
    n = 0
    for ch in text:
        n = n * 58 + BASE58.index(ch)
    zeros = len(text) - len(text.lstrip('1'))
    raw = bytes(zeros) + n.to_bytes((n.bit_length() + 7) // 8, 'big')
    if len(raw) != 25 or sha256(sha256(raw[:21]))[:4] != raw[21:]:
        return None
    return {0x00: 'P2PKH', 0x05: 'P2SH'}.get(raw[0])

def polymod(values):
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= GEN[i] if top >> i & 1 else 0
    return chk

def read_segwit(text):
    """Addresses that start with bc1. Mixed case is not allowed."""
    if text != text.lower() and text != text.upper():
        return None
    text = text.lower()
    if not text.startswith('bc1') or not 14 <= len(text) <= 90 or any(ch not in BECH32 for ch in text[3:]):
        return None
    data = [BECH32.index(ch) for ch in text[3:]]
    check = polymod([3, 3, 0, 2, 3] + data)          # 3, 3, 0, 2, 3 is the prefix "bc"
    version, program, acc, bits = data[0], [], 0, 0
    for v in data[1:-6]:                             # 5-bit groups to bytes
        acc, bits = acc << 5 | v, bits + 5
        if bits >= 8:
            bits -= 8
            program.append(acc >> bits & 255)
            acc &= (1 << bits) - 1
    if bits >= 5 or acc:                             # bad padding
        return None
    BECH32_OK, BECH32M_OK, size = 1, 0x2bc830a3, len(program)
    if version == 0 and check == BECH32_OK and size == 20: return 'P2WPKH'
    if version == 0 and check == BECH32_OK and size == 32: return 'P2WSH'
    if version == 1 and check == BECH32M_OK and size == 32: return 'P2TR'
    if 1 <= version <= 16 and check == BECH32M_OK and 2 <= size <= 40: return 'OTHER'
    return None

def read_address(text):
    """(kind, address text) for a Bitcoin mainnet address, or None. Bech32 text is taken in lower case."""
    if len(text) > 100 or not re.fullmatch(r'[\x21-\x7e]+', text):   # plain visible ASCII only
        return None
    if text[0] in '13':
        kind = read_base58(text)
    elif text[:3].lower() == 'bc1':
        kind, text = read_segwit(text), text.lower()
    else:
        return None
    return (kind, text) if kind else None

# ---------- 2. Things that must never be typed here ----------

# What trim() of the page removes from both ends of the input: the white space and line ends of JavaScript.
SPACE = '\t\n\v\f\r \xa0' + ''.join(chr(c) for c in [0x1680, *range(0x2000, 0x200b), 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff])
B58 = '1-9A-HJ-NP-Za-km-z'

def danger(text):
    """A warning if the text looks like a secret, else None. Asked only when the text is not an address."""
    text = text.encode('utf-16-le', 'surrogatepass')[:8000].decode('utf-16-le', 'surrogatepass')   # 4,000 UTF-16 units, as the page
    if re.search('[xyztuvXYZTUV](pub|prv)[%s]{50,}' % B58, text):
        return ('This holds an extended key (xpub or xprv). An xpub shows all your addresses and their keys, '
                'so it must not be pasted into web pages. Check addresses one by one.')
    if len([word for word in re.split('[%s,;._/|-]+' % SPACE, text) if word]) >= 3:
        return ('This looks like several words. If it is a seed phrase, do not type it here or on any other site. '
                'This script takes addresses and nothing else.')
    if (re.search('(^|[^{0}])([5KL][{0}]{{50,51}}|6P[{0}]{{56}})($|[^{0}])'.format(B58), text)
            or re.fullmatch('S[%s]{21,29}' % B58, text)):
        return 'This looks like a private key. Never type a private key into a web page.'
    if re.search('(^|[^0-9a-fA-F])(0x)?[0-9a-fA-F]{64,}($|[^0-9a-fA-F])', text):
        return ('This is a long run of hex characters: a private key, a seed or a transaction id, not an address. '
                'If it is a key or a seed, never type it into a web page.')
    return None

# ---------- 3. The answer, in the words of the page ----------

def in_list(whole, fp):
    """Binary search in the sorted 6-byte entries of all.bin."""
    lo, hi = 0, len(whole) // ENTRY - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        entry = whole[mid * ENTRY:(mid + 1) * ENTRY]
        if entry == fp:
            return True
        if entry < fp:
            lo = mid + 1
        else:
            hi = mid - 1
    return False

def answer(text, whole, info):
    """(title, address or None, lines) for one input. info is meta.json."""
    address = read_address(text)
    if not address:
        warning = danger(text)
        if warning:
            return 'Do not type this', None, [warning]
        return 'Not a Bitcoin address', None, ['This does not read as a Bitcoin mainnet address. '
                                               'Check for a typo: the checksum does not match or the form is unknown.']
    kind, text = address
    if kind == 'P2TR':
        return 'Key is public', text, ['This is a Taproot address (bc1p…). Its public key is part of the address itself, '
                                       'so the key is public for every coin sent to it. No list is needed for this answer.']
    if kind == 'OTHER':
        return 'Unknown address type', text, ['This is a newer address type that this script does not know.']
    found = in_list(whole, sha256(text.encode())[:ENTRY])
    script, block, chains = kind in ('P2SH', 'P2WSH'), describe(info), chains_line(info)
    if found and script:
        return 'Script is on chain', text, ['Coins were spent from this address before, or its script or the key it wraps was shown elsewhere on the Bitcoin chain.',
                                            'The list is as of %s.' % block]
    if found:
        return 'Key is on chain', text, ['Coins were spent from this address before, or the same key was shown elsewhere: '
                                         'on the Bitcoin chain, or on another chain read for this list. Its public key is public.',
                                         'The list is as of %s.' % block] + ([chains] if chains else [])
    return 'Not in the list', text, [
        'As of %s nobody had spent from this address, or it held no coins at that block. This script cannot tell these two apart.' % block,
        'Keys inside the script of this address are not checked, apart from one case: a 3… address that wraps a single key shown elsewhere on the Bitcoin chain. Even that case is not always found.' if script else
        'For an address that held coins it also means its key was not found elsewhere on the Bitcoin chain or on the other chains read for this list.',
        'The script cannot see keys that got out on a chain it did not read or off chain. For example, some wallet apps send your extended public key (xpub) to their server to show your balance. An xpub alone cannot spend coins, but it gives that server the public keys of all addresses in the account.'] + ([chains] if chains and not script else [])

# ---------- 4. The list: download once, then read it from disk ----------

def read_meta(raw):
    """meta.json, with the checks of the page and a few more: numbers of a sane size and a time that is a time."""
    try:
        info = json.loads(raw)
        if (type(info['block']) is int and 0 < info['block'] < 10**8 and type(info['count']) is int and 0 < info['count'] <= 10**8
                and re.fullmatch('[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', info['block_time'])
                and re.fullmatch('[0-9a-f]{64}', info['sha256']) and info['entry_bytes'] == ENTRY):
            return info
    except (ValueError, KeyError, TypeError):
        pass
    sys.exit('meta.json is not a description of the list.')

def fits(info, whole):
    """Does all.bin fit meta.json? Its size, its SHA-256, and a sample of about 8,000 entries in rising order."""
    count = info['count']
    if len(whole) != count * ENTRY or hashlib.sha256(whole).hexdigest() != info['sha256']:
        return False
    step = max(1, count // 4096)
    at = sorted(set(range(0, count, step)) | set(range(1, count, step)) | {count - 1})
    keys = [whole[i * ENTRY:(i + 1) * ENTRY] for i in at]
    return all(a < b for a, b in zip(keys, keys[1:]))

def describe(info):
    return 'block {:,} ({})'.format(info['block'], info['block_time'][:10])

CHAIN = re.compile('(Bitcoin Cash|Bitcoin SV|eCash|Bitcoin Gold|Bitcoin Diamond|Litecoin|Dogecoin|Dash|Zcash|Stacks) to '
                   r'(block [0-9]{1,3}(,[0-9]{3})* \([0-9]{4}-[0-9]{2}-[0-9]{2}\)|[0-9]{4}-[0-9]{2}-[0-9]{2})')

def chains_line(info):
    """The other chains read for the list, from meta.json. None if the field is missing or any part of it has another shape."""
    chains = info.get('chains')
    if not isinstance(chains, list) or not 1 <= len(chains) <= 12 or not all(isinstance(c, str) and CHAIN.fullmatch(c) for c in chains):
        return None
    names = [c[:c.index(' to ')] for c in chains]
    return 'Other chains read for this list: %s.' % ', '.join(chains) if len(set(names)) == len(names) else None

def download(folder):
    import http.client, urllib.request               # the only network code in this file
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):           # a redirect is refused: the list comes from this one site
            return None
    opener = urllib.request.build_opener(NoRedirect)
    def fetch(name, limit):
        try:
            with opener.open(URL + name, timeout=120) as reply:
                return reply.read(limit)
        except (OSError, http.client.HTTPException) as e:
            sys.exit('%s did not load: %s' % (name, e))
    raw = fetch('meta.json', 100000)
    info = read_meta(raw)
    print('Downloading the list for %s: %s addresses, %.0f MB.'
          % (describe(info), format(info['count'], ','), info['count'] * ENTRY / 1e6))
    whole = fetch('all.bin', info['count'] * ENTRY + 1)
    if not fits(info, whole):
        sys.exit('The list did not match meta.json and was thrown away. Try again.')
    try:
        os.makedirs(folder, exist_ok=True)
        for name, data in (('all.bin', whole), ('meta.json', raw)):     # write under another name, then rename
            with open(os.path.join(folder, name + '.part'), 'wb') as f:
                f.write(data)
            os.replace(os.path.join(folder, name + '.part'), os.path.join(folder, name))
    except OSError:
        sys.exit('The list could not be written into the folder of the list.')
    print('SHA-256 of all.bin: %s\nIt matches meta.json. Compare it with the table in the README of the list:\n'
          'https://github.com/shridlock/is-my-key-public-data/tree/gh-pages\n'
          'Now turn the network off. Check from this same folder, or give it with --list DIR: python3 offline_check.py ADDRESS' % info['sha256'])

def load(folder):
    try:
        with open(os.path.join(folder, 'meta.json'), 'rb') as f:
            info = read_meta(f.read())
        with open(os.path.join(folder, 'all.bin'), 'rb') as f:
            whole = f.read()
    except OSError:
        sys.exit('No list found: meta.json and all.bin go in the current folder, or in --list DIR. Get them once with --download.')
    if not fits(info, whole):
        sys.exit('all.bin does not match meta.json. Download the list again.')
    print('The list: %s, %s addresses, SHA-256 of all.bin %s' % (describe(info), format(info['count'], ','), info['sha256']),
          file=sys.stderr)
    return whole, info

# ---------- 5. Running it ----------

class Parser(argparse.ArgumentParser):
    def error(self, message):                        # argparse would repeat the arguments, and one may be a secret
        self.exit(2, 'The arguments could not be read. See: python3 offline_check.py --help\n')

def main():
    sys.stdout.reconfigure(errors='replace')         # a terminal that cannot show a character gets ? and no crash
    ap = Parser(description='Is the key of my Bitcoin address already public? An offline check.')
    ap.add_argument('address', nargs='*', help='addresses to check')
    ap.add_argument('--file', help='read addresses from FILE, one per line, - for standard input')
    ap.add_argument('--list', default='.', metavar='DIR', help='the folder of meta.json and all.bin (default: the current folder)')
    ap.add_argument('--download', action='store_true', help='fetch the list into DIR and check it. Uses the network.')
    a = ap.parse_intermixed_args()
    if a.download:
        if a.address or a.file:
            ap.exit(2, '--download takes no address. Download first, turn the network off, then check.\n')
        return download(a.list)
    if a.address and a.file:
        ap.exit(2, 'Give addresses or --file, not both.\n')
    whole, info = load(a.list)
    if a.address:
        inputs, where = a.address, 'argument'
    else:
        if a.file in (None, '-') and sys.stdin.isatty():
            print('Type or paste addresses, one per line. End with Ctrl-D (on Windows Ctrl-Z, then Enter).', file=sys.stderr)
        try:
            if a.file in (None, '-'):
                raw = sys.stdin.buffer.read()
            else:
                with open(a.file, 'rb') as f:
                    raw = f.read()
        except OSError:
            sys.exit('The addresses could not be read from the file or from standard input.')
        inputs, where = raw.decode('utf-8', 'replace').split('\n'), 'line'
    inputs = [(n, text.strip(SPACE)) for n, text in enumerate(inputs, 1) if text.strip(SPACE)]
    # A seed phrase typed one word per argument or per line is many inputs. Three or more inputs that look like
    # seed words (3 to 8 Latin letters) get one warning together. Every other input gets its own answer.
    words = [(n, text) for n, text in inputs if re.fullmatch('[A-Za-z]{3,8}', text)]
    skip = {n for n, _ in words} if len(words) >= 3 else set()
    answers = [(n,) + answer(text, whole, info) for n, text in inputs if n not in skip]
    if skip:
        numbers = '(%ss %s)' % (where, ', '.join(str(n) for n, _ in words))     # shown where an address would be
        answers.append((None, 'Do not type this', numbers, [danger(' '.join(text for _, text in words))]))
    for n, title, address, lines in answers:
        if where == 'argument' and title == 'Do not type this':
            lines = lines + ['It was typed on the command line, so it may be in the history of your shell.']
        print('\n  '.join([title, address or '(%s %d)' % (where, n)] + lines), end='\n\n')
    return 1 if skip or any(address is None for _, _, address, _ in answers) else 0

if __name__ == '__main__':
    sys.exit(main())
