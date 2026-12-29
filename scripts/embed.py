#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Embed a binary file as a C byte array."""

import os
import sys


def main() -> None:
    if len(sys.argv) != 4:
        sys.stderr.write(f"usage: {sys.argv[0]} INPUT OUTPUT C_SYMBOL\n")
        sys.exit(2)
    src, dst, name = sys.argv[1], sys.argv[2], sys.argv[3]
    data = open(src, "rb").read()
    tmp = dst + ".tmp"
    with open(tmp, "w", encoding="ascii") as f:
        f.write(f"/* auto-generated from {src} - do not edit */\n")
        f.write("#include <stddef.h>\n")
        f.write(f"const unsigned char {name}[] = {{\n")
        for i, b in enumerate(data):
            if i % 12 == 0:
                f.write("\t")
            f.write(f"0x{b:02x},")
            if i % 12 == 11 or i == len(data) - 1:
                f.write("\n")
            else:
                f.write(" ")
        if not data:
            f.write("\t0\n")
        f.write("};\n")
        f.write(f"const unsigned int {name}_len = {len(data)};\n")
    os.replace(tmp, dst)


if __name__ == "__main__":
    main()
