"""Known answers for the browser page's key and address check: 1,000 fixed BIP 39 phrases and, for each, a digest of
the Testnet account-0 keys and addresses that zcash_keys 0.17.0 derives (through tools/derive). The browser page puts
the same phrases through the wallet and compares digests, so keys and addresses are checked against zcash_keys without
the page carrying a Zcash key library.

Phrase i has the BIP 39 entropy SHA-256("wallet-verify known keys " + i). The digest is the first 16 bytes of the
SHA-256 of tools/derive's output for that phrase's seed: the lines `ufvk`, `uivk`, `addr i UA` and
`recv i SAPLING TRANSPARENT HAS_ORCHARD` for the first two addresses with a Sapling receiver, and `t0 ADDR`, each
ending in a newline.
Usage: python3 web/known_keys.py DERIVE_BIN   (writes web/data/known-keys.json)"""
import hashlib
import json
import subprocess
import sys
import unicodedata
from pathlib import Path

WEB = Path(__file__).resolve().parent
COUNT = 1000
WORDS = (WEB / "vendor/bip39-english.txt").read_text().split()


def entropy(i: int) -> bytes:
    return hashlib.sha256(f"wallet-verify known keys {i}".encode()).digest()


def phrase(ent: bytes) -> str:
    bits = int.from_bytes(ent, "big") << 8 | hashlib.sha256(ent).digest()[0]
    return " ".join(WORDS[(bits >> (11 * (23 - k))) & 0x7FF] for k in range(24))


def digest(derive: str, i: int) -> str:
    seed = hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", phrase(entropy(i))).encode(), b"mnemonic", 2048)
    out = subprocess.run([derive], input=seed.hex(), capture_output=True, text=True, check=True).stdout
    return hashlib.sha256(out.encode()).hexdigest()[:32]


def main(derive: str) -> None:
    table = {
        "reference": "zcash_keys 0.17.0 (tools/derive: UnifiedSpendingKey::from_seed, TEST_NETWORK, account 0)",
        "entropy": "phrase i has BIP 39 entropy SHA-256('wallet-verify known keys ' + i)",
        "digest": "first 16 bytes of SHA-256 of tools/derive's output (see web/known_keys.py)",
        "count": COUNT,
        "digests": [digest(derive, i) for i in range(COUNT)],
    }
    out = WEB / "data/known-keys.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(table, indent=1) + "\n")
    print(out, hashlib.sha256(out.read_bytes()).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1])
