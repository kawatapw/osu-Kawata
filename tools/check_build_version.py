#!/usr/bin/env python3
"""Check the version stamped into a built osu!Kawata assembly.

DateVersioning.targets (in osu-stable) writes three assembly attributes that the game reads at runtime
(General_Version.cs) and the signed updater relies on:

    [assembly: AssemblyMetadata("CodeVersion", "YYYYMMDD")]
    [assembly: AssemblyMetadata("CodeRevision", "N")]
    [assembly: AssemblyMetadata("KawataReleaseBuild", "true")]

This finds them in the assembly's custom attribute blobs and checks them against the release version,
so a build made from a branch without the targets, or with the wrong version, never gets published.

    check_build_version.py <assembly> <YYYYMMDD.N>
"""

import re
import sys


def ser_string(data: bytes, pos: int):
    """Read an ECMA-335 SerString (compressed length, then UTF-8) at pos. Returns (text, next position)."""
    first = data[pos]
    if first == 0xFF:
        return None, pos + 1
    if first < 0x80:
        n, pos = first, pos + 1
    elif first < 0xC0:
        n, pos = ((first & 0x3F) << 8) | data[pos + 1], pos + 2
    else:
        n, pos = ((first & 0x1F) << 24) | (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3], pos + 4
    return data[pos:pos + n].decode("utf-8"), pos + n


def metadata_attributes(data: bytes) -> dict:
    """Every AssemblyMetadata(key, value)-shaped blob: prolog 01 00, two SerStrings, 00 00 (no named args)."""
    found = {}
    for key in ("CodeVersion", "CodeRevision", "KawataReleaseBuild"):
        raw = key.encode()
        needle = b"\x01\x00" + bytes([len(raw)]) + raw
        start = 0
        while (i := data.find(needle, start)) >= 0:
            start = i + 1
            try:
                value, end = ser_string(data, i + 2 + 1 + len(raw))
            except (IndexError, UnicodeDecodeError):
                continue
            if value is not None and data[end:end + 2] == b"\x00\x00":
                found.setdefault(key, []).append(value)
    return found


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[-1].strip(), file=sys.stderr)
        return 2
    path, version = argv[1:]
    m = re.fullmatch(r"([0-9]{8})\.([1-9][0-9]*)", version)
    if not m:
        print(f"::error::{version} is not YYYYMMDD.N")
        return 1
    with open(path, "rb") as f:
        attrs = metadata_attributes(f.read())
    expected = {"CodeVersion": m.group(1), "CodeRevision": m.group(2), "KawataReleaseBuild": "true"}
    ok = True
    for key, want in expected.items():
        got = attrs.get(key)
        if not got and key == "KawataReleaseBuild" and "CodeVersion" in attrs:
            # DateVersioning.targets from before 2026-12-27 (older refs) doesn't write it; those clients
            # don't read it either.
            print(f"::warning::{path} has no {key} attribute (built from an older DateVersioning.targets)")
        elif not got:
            print(f"::error::{path} has no {key} attribute: was this branch built without DateVersioning.targets?")
            ok = False
        elif set(got) != {want}:
            print(f"::error::{path}: {key} is {', '.join(sorted(set(got)))}, expected {want}")
            ok = False
    if ok:
        print(f"{path}: version {version}, release build")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
