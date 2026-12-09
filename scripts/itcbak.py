#!/usr/bin/env python3
"""Open a sealed ITCenteral backup (.itcbak) on any computer, without ITCenteral.

    python itcbak.py backup.itcbak            # writes backup.zip / backup.tar.gz next to it, asks for the passphrase
    python itcbak.py backup.itcbak out.zip    # choose the output name

Needs Python 3 and the `cryptography` package (pip install cryptography). Works on Windows, Linux and macOS.
"""
import base64
import getpass
import sys
from pathlib import Path

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    sys.exit("Install the 'cryptography' package first:  pip install cryptography")

MAGIC, MAGIC2 = b"ITCBAK1", b"ITCBAK2"


def key(pw: str, salt: bytes) -> bytes:
    return base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(pw.encode()))


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    src = Path(sys.argv[1])
    name = src.name[:-len(".itcbak")] if src.name.endswith(".itcbak") else src.name
    dst = Path(sys.argv[2]) if len(sys.argv) > 2 else src.with_name(name if "." in name else name + ".bin")
    pw = getpass.getpass("Passphrase: ")
    with open(src, "rb") as i:
        head = i.read(7)
        try:
            if head == MAGIC2:
                f = Fernet(key(pw, i.read(16)))
                with open(dst, "wb") as o:
                    while (ln := i.read(4)):
                        o.write(f.decrypt(i.read(int.from_bytes(ln, "big"))))
            elif head == MAGIC:
                f = Fernet(key(pw, i.read(16)))
                dst.write_bytes(f.decrypt(i.read()))
            else:
                sys.exit("This is not a sealed ITCenteral backup.")
        except InvalidToken:
            dst.unlink(missing_ok=True)
            sys.exit("Wrong passphrase, or the file is damaged.")
    print("Wrote", dst)


if __name__ == "__main__":
    main()
