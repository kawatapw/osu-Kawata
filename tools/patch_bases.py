#!/usr/bin/env python3
"""Fetch the earlier builds a release patches from (FORMAT.md section 4, files[].patches).

For each of the --depth newest published releases of --stream older than --version, downloads its manifest.json
into OUT/<tag>/, plus only the old files worth patching from: those whose path is also in the new build (--dir)
with different content, both no larger than --max-file. Files are named by their asset (their SHA-256), the layout
`kawata_release.py manifest --patch-base OUT/<tag>` reads.

Never fails a release: a base that can't be fetched is left out with a warning, and the build ships without its
patches. Needs the GitHub CLI (gh), signed in or with GH_TOKEN set.

  python tools/patch_bases.py --repo kawatapw/osu-Kawata --stream dev --version 20261230.4 --dir out --out bases
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def version_key(v):
    d, n = v.split(".")
    return int(d), int(n)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def gh(*args):
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def warn(message):
    # GitHub Actions shows ::warning:: lines on the run's summary page.
    print(f"::warning::{message}")


def base_tags(repo, stream, version, depth):
    """The newest `depth` published <stream>-YYYYMMDD.N releases older than `version`, newest first."""
    listed = json.loads(gh("release", "list", "-R", repo, "-L", "1000", "--json", "tagName,isDraft"))
    tag_re = re.compile(rf"^{re.escape(stream)}-(\d{{8}}\.\d+)$")
    found = []
    for r in listed:
        m = tag_re.match(r["tagName"])
        if m and not r["isDraft"] and version_key(m.group(1)) < version_key(version):
            found.append((version_key(m.group(1)), r["tagName"]))
    return [t for _, t in sorted(found, reverse=True)[:depth]]


def fetch(repo, tag, new_files, out, max_file):
    d = out / tag
    d.mkdir(parents=True, exist_ok=True)
    gh("release", "download", tag, "-R", repo, "-p", "manifest.json", "-D", str(d), "--clobber")
    bm = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    wanted = {}
    for f in bm.get("files", []):
        new = new_files.get(f.get("path"))
        asset, sha = str(f.get("asset", "")), str(f.get("sha256", ""))
        if (new is None or new[1] == sha or not HEX64_RE.match(sha) or not HEX64_RE.match(asset)
                or f.get("size", 0) > max_file or new[0] > max_file):
            continue
        wanted[asset] = (f["path"], f.get("size"), sha)
    if wanted:
        patterns = [x for a in sorted(wanted) for x in ("-p", a)]
        gh("release", "download", tag, "-R", repo, "-D", str(d), "--clobber", *patterns)
    kept = 0
    for asset, (path, size, sha) in wanted.items():
        a = d / asset
        if not a.is_file() or a.stat().st_size != size or sha256_file(a) != sha:
            warn(f"{tag}: the old {path} did not download intact; no patch from it")
            a.unlink(missing_ok=True)
        else:
            kept += 1
    print(f"{tag}: {kept} old file(s) to patch from ({sum(wanted[a][1] for a in wanted) / 1e6:.1f} MB)")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", required=True, help="owner/name of the releases repository")
    ap.add_argument("--stream", required=True)
    ap.add_argument("--version", required=True, help="the version being built, YYYYMMDD.N")
    ap.add_argument("--dir", required=True, help="the new build's output folder")
    ap.add_argument("--out", required=True, help="where each base goes, as OUT/<tag>/")
    ap.add_argument("--depth", type=int, default=3, help="how many earlier builds to patch from")
    ap.add_argument("--max-file", type=int, default=128 << 20, help="skip files larger than this (bytes)")
    args = ap.parse_args()
    if not re.fullmatch(r"\d{8}\.\d+", args.version):
        sys.exit("--version must look like YYYYMMDD.N")

    root = Path(args.dir)
    new_files = {p.relative_to(root).as_posix(): (p.stat().st_size, sha256_file(p))
                 for p in root.rglob("*") if p.is_file() and not p.is_symlink()}
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        tags = base_tags(args.repo, args.stream, args.version, args.depth)
    except (subprocess.CalledProcessError, ValueError, KeyError) as e:
        warn(f"could not list the earlier {args.stream} releases ({e}); this release has no patches")
        return
    if not tags:
        print(f"No earlier {args.stream} release: nothing to patch from")
    for tag in tags:
        try:
            fetch(args.repo, tag, new_files, out, args.max_file)
        except (subprocess.CalledProcessError, OSError, ValueError, KeyError) as e:
            detail = e.stderr.strip() if isinstance(e, subprocess.CalledProcessError) and e.stderr else e
            warn(f"could not fetch {tag} ({detail}); no patches from it")
            shutil.rmtree(out / tag, ignore_errors=True)


if __name__ == "__main__":
    main()
