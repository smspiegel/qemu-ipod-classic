#!/usr/bin/env python3
"""Prepare a byte-verified stock Classic 2.0.4 OSOS body for QEMU."""

import argparse
import hashlib
from pathlib import Path


PUBLIC_DUMP_SHA256 = "f4368251a58b2fdc7b46acf3178dae1d24bc1e029736240741015851256c65c4"
# RepriseOS ghidra/profiles/classic7g-2.0.4.json pins the complete IMG1.
REFERENCE_SHA256 = "5841de6479f3a655102745fdb20e153ef99c4ef413314ccdb9a4721cace9a36e"
IMG1_HEADER_SIZE = 0x800
# The public dump has a bad final block. The Users interface terminator is
# the last 32-bit word of initialized firmware data, followed by zero padding.
REFERENCE_FINAL_BLOCK = bytes.fromhex("73 19 06 13") + bytes(12)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("img1", type=Path, help="decrypted Classic 2.0.4 IMG1")
    parser.add_argument("body", type=Path, help="new raw body for QEMU -kernel")
    args = parser.parse_args()

    try:
        image = args.img1.read_bytes()
        if hashlib.sha256(image).hexdigest() == PUBLIC_DUMP_SHA256:
            image = image[:-len(REFERENCE_FINAL_BLOCK)] + REFERENCE_FINAL_BLOCK
        if hashlib.sha256(image).hexdigest() != REFERENCE_SHA256:
            parser.exit(1, "Firmware does not match the pinned Classic 2.0.4 image.\n")

        with args.body.open("xb") as output:
            output.write(image[IMG1_HEADER_SIZE:])
    except OSError as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
