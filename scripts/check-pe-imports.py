#!/usr/bin/env python3
"""Fail if a Windows program needs a DLL of the Visual C++ Redistributable.

Windows does not include those, so the program would not start on a clean one.
Usage: check-pe-imports.py <file.exe>...
"""
import struct
import sys

REDISTRIBUTABLE = ("vcruntime", "msvcp", "ucrtbased")


def imports(data):
    """The DLL names in a PE file's import and delay-load tables."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[:2] != b"MZ" or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    count, optional_size = struct.unpack_from("<H12xH", data, pe + 6)
    optional = pe + 24
    # Data directories: offset depends on PE32 or PE32+.
    directories = optional + (112 if struct.unpack_from("<H", data, optional)[0] == 0x20B else 96)
    sections = []
    for i in range(count):
        size, address, raw_size, raw = struct.unpack_from("<4I", data, optional + optional_size + 40 * i + 8)
        sections.append((address, max(size, raw_size), raw))

    def offset(rva):
        for address, size, raw in sections:
            if address <= rva < address + size:
                return rva - address + raw
        raise ValueError("address outside every section: %#x" % rva)

    names = []
    # (directory index, entry size, position of the name's address in an entry)
    for index, entry, name_at in ((1, 20, 12), (13, 32, 4)):
        rva = struct.unpack_from("<I", data, directories + 8 * index)[0]
        at = offset(rva) if rva else 0
        while at:
            name = struct.unpack_from("<I", data, at + name_at)[0]
            if not name:
                break
            start = offset(name)
            names.append(data[start:data.index(b"\0", start)].decode("ascii"))
            at += entry
    return names


def main():
    failed = False
    for path in sys.argv[1:]:
        with open(path, "rb") as f:
            names = imports(f.read())
        bad = [n for n in names if n.lower().startswith(REDISTRIBUTABLE)]
        if not names or bad:
            failed = True
            print("%s: %s" % (path, "needs " + ", ".join(bad) if bad else "no imports found"))
        else:
            print("%s: imports only system DLLs (%d)" % (path, len(names)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
