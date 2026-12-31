#!/usr/bin/env python3
"""osu!Kawata release signing tool (format 1, see FORMAT.md).

Commands:
  genkey    Create an Ed25519 key pair (private key encrypted with a passphrase).
  pubkey    Show the public key and key id of a private key.
  keylist   Create or change keys.json (init / add / revoke). Signing is separate.
  manifest  Build manifest.json for a build folder, and stage its assets (and patches from earlier builds).
  sign      Sign keys.json (with a root key) or manifest.json (with a release key).
  verify    Check keys.json and a manifest exactly as the client will.
  changelog Build changelog.json and the release notes from changelog.d/ entries.

Private keys are never printed. Requires: pip install cryptography (PyYAML for changelog, bsdiff4 for patches)
"""
import argparse
import base64
import datetime as dt
import fnmatch
import getpass
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path, PurePosixPath

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError:
    sys.exit("This tool needs the 'cryptography' package: pip install cryptography")

FORMAT = 1
CONTEXT = {"keylist": b"kawata-keylist-v1\n", "manifest": b"kawata-manifest-v1\n"}
TYPES = {"keylist": "kawata-keylist", "manifest": "kawata-manifest"}
STREAMS = ("dev", "ce", "beta", "stable")
FRAMEWORKS = ("net48", "net8.0")
ARCHES = ("x86", "x64")
VERSION_RE = re.compile(r"^\d{8}\.\d+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PASSPHRASE_ENV = "KAWATA_KEY_PASSPHRASE"
CHANGELOG_TYPE = "kawata-changelog"

# Never published: user data and build leftovers that may sit in an output folder.
DEFAULT_EXCLUDES = [
    "*.cfg", "*.db", "*.osr", "*.log", "*.tmp", "*.user",
    "Songs/*", "Skins/*", "Replays/*", "Screenshots/*", "Logs/*", "Data/*", "Exports/*",
    "_staging/*", "_pending/*", "_cleanup/*", "_repair_backup/*",
    ".require_update", "help.txt", "manifest.json", "manifest.json.sig", "keys.json", "keys.json.sig",
]


class Fail(Exception):
    pass


# ---------- helpers ----------

def now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(text, length, what):
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        raise Fail(f"{what} is not valid base64")
    if len(raw) != length:
        raise Fail(f"{what} must be {length} bytes, got {len(raw)}")
    return raw


def raw_public(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(raw_pub):
    return hashlib.sha256(raw_pub).digest()[:8].hex()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def dump_json(obj, path):
    """Deterministic output: sorted keys, 2-space indent, LF, trailing newline."""
    data = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    Path(path).write_bytes(data)


def load_json_bytes(path):
    data = Path(path).read_bytes()
    try:
        return data, json.loads(data.decode("utf-8"))
    except Exception as e:
        raise Fail(f"{path}: not valid UTF-8 JSON ({e})")


def load_private(args):
    if args.key_env:
        pem = os.environ.get(args.key_env)
        if not pem:
            raise Fail(f"environment variable {args.key_env} is empty or not set")
        pem = pem.encode("utf-8")
        where = f"${args.key_env}"
    elif args.key:
        pem = Path(args.key).read_bytes()
        where = args.key
    else:
        raise Fail("give --key FILE or --key-env VAR")
    password = None
    if b"ENCRYPTED" in pem:
        pw = os.environ.get(PASSPHRASE_ENV)
        if pw is None:
            if not sys.stdin.isatty():
                raise Fail(f"{where} is encrypted: set {PASSPHRASE_ENV} or run interactively")
            pw = getpass.getpass(f"Passphrase for {where}: ")
        password = pw.encode("utf-8")
    try:
        key = serialization.load_pem_private_key(pem, password=password)
    except (ValueError, TypeError):
        raise Fail(f"could not load the private key from {where} (wrong passphrase?)")
    if not isinstance(key, Ed25519PrivateKey):
        raise Fail(f"{where} is not an Ed25519 key")
    return key


def parse_public(text):
    """A public key given as base64, or a file containing base64 or a PEM public key."""
    p = Path(text)
    if p.is_file():
        data = p.read_bytes()
        if b"BEGIN PUBLIC KEY" in data:
            pub = serialization.load_pem_public_key(data)
            if not isinstance(pub, Ed25519PublicKey):
                raise Fail(f"{text} is not an Ed25519 public key")
            return raw_public(pub)
        text = data.decode("ascii").strip()
    return unb64(text.strip(), 32, "public key")


def verify_sig(raw_pub, kind, data, sig_obj):
    if sig_obj.get("format") != FORMAT or sig_obj.get("alg") != "ed25519":
        raise Fail("signature file has an unknown format or algorithm")
    sig = unb64(sig_obj.get("signature", ""), 64, "signature")
    try:
        Ed25519PublicKey.from_public_bytes(raw_pub).verify(sig, CONTEXT[kind] + data)
    except InvalidSignature:
        raise Fail(f"{kind} signature does not verify")


def version_key(v):
    d, n = v.split(".")
    return int(d), int(n)


def safe_relpath(path):
    """Mirror of the client rule in FORMAT.md section 6.5."""
    if not path or "\\" in path or ":" in path or path.startswith("/"):
        return False
    parts = PurePosixPath(path).parts
    return all(p not in ("", ".", "..") for p in parts) and len(parts) > 0


# ---------- commands ----------

def cmd_genkey(args):
    out = Path(args.out)
    if out.exists():
        raise Fail(f"{out} already exists; refusing to overwrite a key")
    key = Ed25519PrivateKey.generate()
    if args.no_encrypt:
        enc = serialization.NoEncryption()
    else:
        pw = os.environ.get(PASSPHRASE_ENV)
        if pw is None:
            pw = getpass.getpass("New passphrase: ")
            if pw != getpass.getpass("Repeat passphrase: "):
                raise Fail("passphrases differ")
        if len(pw) < 12:
            raise Fail("use a passphrase of at least 12 characters")
        enc = serialization.BestAvailableEncryption(pw.encode("utf-8"))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    raw = raw_public(key.public_key())
    Path(str(out) + ".pub").write_text(b64(raw) + "\n")
    print(f"private key: {out} ({'unencrypted' if args.no_encrypt else 'encrypted'}, mode 600)")
    print(f"public key:  {out}.pub")
    print(f"key id:      {key_id(raw)}")
    print(f"public (b64): {b64(raw)}")


def cmd_pubkey(args):
    raw = raw_public(load_private(args).public_key())
    print(f"key id:       {key_id(raw)}")
    print(f"public (b64): {b64(raw)}")


def bump(kl):
    kl["serial"] = int(kl["serial"]) + 1
    kl["issued"] = now()


def cmd_keylist(args):
    path = Path(args.keylist)
    if args.action == "init":
        if path.exists():
            raise Fail(f"{path} already exists")
        root = parse_public(args.root_pub)
        kl = {"format": FORMAT, "type": TYPES["keylist"], "serial": 1, "issued": now(),
              "rootKeyId": key_id(root), "keys": [], "revoked": []}
        dump_json(kl, path)
        print(f"created {path} (serial 1, root {key_id(root)}). Add release keys, then sign it.")
        return
    _, kl = load_json_bytes(path)
    if kl.get("type") != TYPES["keylist"]:
        raise Fail(f"{path} is not a key list")
    if args.action == "add":
        raw = parse_public(args.pub)
        kid = key_id(raw)
        if any(k["id"] == kid for k in kl["keys"]) or any(r["id"] == kid for r in kl["revoked"]):
            raise Fail(f"key {kid} is already listed (or revoked; revoked keys can't come back)")
        if kid == kl.get("rootKeyId"):
            raise Fail("don't use the root key as a release key")
        streams = [s.strip().lower() for s in args.streams.split(",") if s.strip()]
        bad = [s for s in streams if s not in STREAMS]
        if bad or not streams:
            raise Fail(f"unknown streams {bad}; use some of {','.join(STREAMS)}")
        kl["keys"].append({"id": kid, "publicKey": b64(raw), "role": "release",
                           "streams": streams, "label": args.label or "", "added": now()})
        print(f"added release key {kid} for {','.join(streams)}")
    elif args.action == "revoke":
        keep = [k for k in kl["keys"] if k["id"] != args.id]
        if len(keep) == len(kl["keys"]):
            raise Fail(f"no active key with id {args.id}")
        kl["keys"] = keep
        kl["revoked"].append({"id": args.id, "revoked": now(), "reason": args.reason or ""})
        print(f"revoked {args.id}")
    bump(kl)
    dump_json(kl, path)
    print(f"{path} is now serial {kl['serial']}. Sign it again with the root key before publishing.")


def excluded(rel, patterns):
    return any(fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(rel.split("/")[-1], p) for p in patterns)


def load_patch_base(path, stream, version, framework, arch):
    """An earlier build to patch from: a folder with its manifest.json and the old files, named by asset."""
    d = Path(path)
    _, bm = load_json_bytes(d / "manifest.json")
    if bm.get("type") != TYPES["manifest"] or bm.get("format") != FORMAT:
        raise Fail(f"{d}/manifest.json is not a format {FORMAT} manifest")
    got = (bm.get("stream"), bm.get("framework"), bm.get("arch"))
    if got != (stream, framework, arch):
        print(f"patches: skipping {d}: it is {'/'.join(map(str, got))}, this build is {stream}/{framework}/{arch}")
        return None
    if not VERSION_RE.match(str(bm.get("version", ""))) or version_key(bm["version"]) >= version_key(version):
        print(f"patches: skipping {d}: version {bm.get('version')} is not older than {version}")
        return None
    return d, bm


def make_patches(files, root, bases, assets_out, max_ratio, max_file, max_assets):
    """Adds files[i]["patches"] from each base (nearest first); stages each patch in assets_out by its SHA-256.

    A patch is kept only when it is smaller than max_ratio of the full file, and only for files (old and new) up to
    max_file bytes. Every patch is applied once here and must give the new file exactly, or the build fails.
    """
    try:
        import bsdiff4
    except ImportError:
        raise Fail("patches need the 'bsdiff4' package: pip install bsdiff4")
    out = Path(assets_out)
    assets = {f["asset"] for f in files}
    made = skipped = 0
    patch_bytes = full_bytes = 0
    patched_files = set()
    for d, bm in sorted(bases, key=lambda b: version_key(b[1]["version"]), reverse=True):
        old_files = {f.get("path"): f for f in bm.get("files", [])}
        for f in files:
            old = old_files.get(f["path"])
            if not old or old.get("sha256") == f["sha256"] or not HEX64_RE.match(str(old.get("sha256", ""))):
                continue
            if any(p["from"] == old["sha256"] for p in f.get("patches", [])):
                continue  # an earlier base had the same old file
            if f["size"] > max_file or old.get("size", 0) > max_file:
                skipped += 1
                continue
            src = d / str(old.get("asset", old["sha256"]))
            if not src.is_file():
                continue  # the fetch step only brings the old files worth patching from
            old_bytes = src.read_bytes()
            if hashlib.sha256(old_bytes).hexdigest() != old["sha256"]:
                print(f"patches: {src} does not match {bm['tag']}'s hash for {f['path']}; not patching from it")
                continue
            new_bytes = (root / f["path"]).read_bytes()
            patch = bsdiff4.diff(old_bytes, new_bytes)
            if len(patch) >= max_ratio * f["size"]:
                skipped += 1
                continue
            if bsdiff4.patch(old_bytes, patch) != new_bytes:
                raise Fail(f"the patch for {f['path']} from {bm['tag']} does not rebuild the file")
            digest = hashlib.sha256(patch).hexdigest()
            if digest not in assets:
                if len(assets) >= max_assets:
                    print(f"patches: stopped at {max_assets} assets (--max-assets); the rest download whole")
                    return made
                assets.add(digest)
                dst = out / digest
                if not dst.exists():
                    dst.write_bytes(patch)
            f.setdefault("patches", []).append(
                {"from": old["sha256"], "fromVersion": bm["version"], "asset": digest, "size": len(patch), "sha256": digest})
            made += 1
            patch_bytes += len(patch)
            full_bytes += f["size"]
            patched_files.add(f["path"])
    print(f"patches: {made} for {len(patched_files)} files from {len(bases)} earlier build(s), "
          f"{patch_bytes / 1e3:.1f} kB in place of {full_bytes / 1e6:.1f} MB"
          + (f"; {skipped} left out (too large, or not under {max_ratio:g} of the file)" if skipped else ""))
    return made


def cmd_manifest(args):
    if args.stream not in STREAMS:
        raise Fail(f"--stream must be one of {', '.join(STREAMS)}")
    if args.framework not in FRAMEWORKS or args.arch not in ARCHES:
        raise Fail(f"--framework must be one of {FRAMEWORKS}, --arch one of {ARCHES}")
    if not VERSION_RE.match(args.version):
        raise Fail("--version must look like YYYYMMDD.N")
    root = Path(args.dir)
    if not root.is_dir():
        raise Fail(f"{root} is not a folder")
    patterns = DEFAULT_EXCLUDES + (args.exclude or [])
    files = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root).as_posix()
        if excluded(rel, patterns):
            continue
        if not safe_relpath(rel):
            raise Fail(f"unsafe file name in build output: {rel}")
        digest = sha256_file(p)
        files.append({"path": rel, "size": p.stat().st_size, "sha256": digest, "asset": digest})
    if not files:
        raise Fail("no files to publish")
    m = {"format": FORMAT, "type": TYPES["manifest"], "stream": args.stream, "version": args.version,
         "tag": args.tag or f"{args.stream}-{args.version}", "framework": args.framework, "arch": args.arch,
         "published": now(), "minKeylistSerial": args.min_keylist_serial, "files": files}
    if args.delete:
        for d in args.delete:
            if not safe_relpath(d):
                raise Fail(f"unsafe --delete path: {d}")
        m["delete"] = sorted(set(args.delete))
    if args.commit:
        if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
            raise Fail("--commit must be a full 40-character commit hash")
        m["commit"] = args.commit
    if args.changelog:
        c = Path(args.changelog)
        _, cl = load_json_bytes(c)
        if cl.get("type") != CHANGELOG_TYPE or cl.get("stream") != args.stream:
            raise Fail(f"{c} is not a changelog for stream {args.stream}")
        digest = sha256_file(c)
        m["changelog"] = {"asset": digest, "size": c.stat().st_size, "sha256": digest}
    if args.full_install:
        z = Path(args.full_install)
        m["fullInstall"] = {"asset": z.name, "size": z.stat().st_size, "sha256": sha256_file(z)}
    if args.patch_base:
        if not args.assets_out:
            raise Fail("--patch-base needs --assets-out, where the patches are staged")
        if not 0 < args.patch_max_ratio <= 1:
            raise Fail("--patch-max-ratio must be above 0 and at most 1")
        bases = [b for b in (load_patch_base(p, args.stream, args.version, args.framework, args.arch)
                             for p in args.patch_base) if b]
        Path(args.assets_out).mkdir(parents=True, exist_ok=True)
        make_patches(files, root, bases, args.assets_out, args.patch_max_ratio, args.patch_max_file, args.max_assets)
    if args.assets_out:
        out = Path(args.assets_out)
        out.mkdir(parents=True, exist_ok=True)
        for f in files:
            dst = out / f["asset"]
            if not dst.exists():
                shutil.copyfile(root / f["path"], dst)
        if args.full_install:
            shutil.copyfile(args.full_install, out / Path(args.full_install).name)
        if args.changelog:
            shutil.copyfile(args.changelog, out / m["changelog"]["asset"])
        print(f"staged {len({f['asset'] for f in files})} assets in {out}")
    dump_json(m, args.out)
    total = sum(f["size"] for f in files)
    print(f"wrote {args.out}: {m['tag']}, {len(files)} files, {total / 1e6:.1f} MB")


def cmd_sign(args):
    path = Path(args.file)
    data, obj = load_json_bytes(path)
    if obj.get("type") != TYPES[args.kind]:
        raise Fail(f"{path} is not a {args.kind} (type is {obj.get('type')!r})")
    key = load_private(args)
    raw = raw_public(key.public_key())
    kid = key_id(raw)
    if args.kind == "keylist" and kid != obj.get("rootKeyId"):
        raise Fail(f"this key list names root {obj.get('rootKeyId')}, but the key given is {kid}")
    sig = {"format": FORMAT, "alg": "ed25519", "keyId": kid, "signature": b64(key.sign(CONTEXT[args.kind] + data))}
    out = Path(str(path) + ".sig")
    dump_json(sig, out)
    print(f"signed {path} with {kid} -> {out}")


def check_keylist(root_pubs, kl_path, min_serial):
    data, kl = load_json_bytes(kl_path)
    _, sig = load_json_bytes(str(kl_path) + ".sig")
    roots = {key_id(r): r for r in root_pubs}
    if sig.get("keyId") not in roots:
        raise Fail(f"keys.json is signed by {sig.get('keyId')}, which is not a trusted root key")
    verify_sig(roots[sig["keyId"]], "keylist", data, sig)
    if kl.get("type") != TYPES["keylist"] or kl.get("format") != FORMAT:
        raise Fail("keys.json has the wrong type or format")
    if kl.get("serial", 0) < min_serial:
        raise Fail(f"keys.json serial {kl.get('serial')} is older than {min_serial} (rollback)")
    active = {k["id"] for k in kl["keys"]}
    if active & {r["id"] for r in kl["revoked"]}:
        raise Fail("keys.json lists a key as both active and revoked")
    return kl


def check_manifest(kl, m_path, expect, assets_dir):
    data, m = load_json_bytes(m_path)
    _, sig = load_json_bytes(str(m_path) + ".sig")
    keys = {k["id"]: k for k in kl["keys"]}
    k = keys.get(sig.get("keyId"))
    if k is None:
        revoked = {r["id"] for r in kl["revoked"]}
        raise Fail(f"manifest signed by {sig.get('keyId')}, which is "
                   f"{'REVOKED' if sig.get('keyId') in revoked else 'not in keys.json'}")
    if m.get("stream") not in k["streams"]:
        raise Fail(f"key {k['id']} may not publish stream {m.get('stream')}")
    verify_sig(unb64(k["publicKey"], 32, "release key"), "manifest", data, sig)
    if m.get("type") != TYPES["manifest"] or m.get("format") != FORMAT:
        raise Fail("manifest has the wrong type or format")
    if m.get("minKeylistSerial", 0) > kl["serial"]:
        raise Fail("manifest needs a newer keys.json")
    for field, want in expect.items():
        if want is not None and m.get(field) != want:
            raise Fail(f"manifest {field} is {m.get(field)!r}, this install is {want!r}")
    if not VERSION_RE.match(str(m.get("version", ""))):
        raise Fail("manifest version is malformed")
    for f in m["files"]:
        if not safe_relpath(f["path"]):
            raise Fail(f"unsafe path in manifest: {f['path']!r}")
        check_patch_entries(f)
    for d in m.get("delete", []):
        if not safe_relpath(d):
            raise Fail(f"unsafe delete path in manifest: {d!r}")
    if assets_dir:
        check_assets(m, assets_dir)
    return m


def check_patch_entries(f):
    """FORMAT.md section 4: the shape of files[].patches, as the client parses it."""
    patches = f.get("patches", [])
    if not isinstance(patches, list):
        raise Fail(f"{f['path']}: patches is not a list")
    seen = set()
    for p in patches:
        if not isinstance(p, dict):
            raise Fail(f"{f['path']}: a patch entry is not an object")
        for k in ("from", "sha256"):
            if not HEX64_RE.match(str(p.get(k, ""))):
                raise Fail(f"{f['path']}: patch {k} is not 64 lowercase hex characters")
        if not safe_relpath(str(p.get("asset", ""))) or "/" in str(p.get("asset", "")):
            raise Fail(f"{f['path']}: unsafe patch asset name {p.get('asset')!r}")
        if not isinstance(p.get("size"), int) or isinstance(p.get("size"), bool) or p["size"] <= 0:
            raise Fail(f"{f['path']}: patch size is missing or invalid")
        if p["from"] == f["sha256"] or p["from"] in seen:
            raise Fail(f"{f['path']}: patch from {p['from'][:12]} is listed twice or patches the file to itself")
        seen.add(p["from"])


def check_assets(m, assets_dir):
    """Every asset the manifest names, downloaded into assets_dir, matches its size and hash."""
    for f in m["files"]:
        a = Path(assets_dir) / f["asset"]
        if not a.is_file():
            raise Fail(f"missing asset {f['asset']} for {f['path']}")
        if a.stat().st_size != f["size"] or sha256_file(a) != f["sha256"]:
            raise Fail(f"asset for {f['path']} does not match its hash")
        for p in f.get("patches", []):
            pa = Path(assets_dir) / p["asset"]
            if not pa.is_file():
                raise Fail(f"missing patch {p['asset']} for {f['path']}")
            if pa.stat().st_size != p["size"] or sha256_file(pa) != p["sha256"]:
                raise Fail(f"patch {p['asset']} for {f['path']} does not match its hash")
    cl = m.get("changelog")
    if cl:
        a = Path(assets_dir) / cl["asset"]
        if not a.is_file() or a.stat().st_size != cl["size"] or sha256_file(a) != cl["sha256"]:
            raise Fail("the changelog asset is missing or does not match its hash")
        _, doc = load_json_bytes(a)
        if doc.get("type") != CHANGELOG_TYPE or doc.get("stream") != m["stream"]:
            raise Fail("the changelog asset is for another stream")
        for r in doc.get("releases", []):
            for e in r.get("entries", []):
                for img in e.get("images", []):
                    ia = Path(assets_dir) / img["asset"]
                    if ia.is_file() and (ia.stat().st_size != img["size"] or sha256_file(ia) != img["sha256"]):
                        raise Fail(f"changelog image {img['asset']} does not match its hash")


def cmd_verify(args):
    roots = [parse_public(r) for r in args.root_pub]
    kl = check_keylist(roots, Path(args.keylist), args.min_serial)
    print(f"OK  keys.json: serial {kl['serial']}, {len(kl['keys'])} active key(s), {len(kl['revoked'])} revoked")
    if args.manifest:
        expect = {"stream": args.stream, "framework": args.framework, "arch": args.arch}
        m = check_manifest(kl, Path(args.manifest), expect, args.assets)
        if args.installed_version and version_key(m["version"]) <= version_key(args.installed_version):
            raise Fail(f"manifest version {m['version']} is not newer than installed {args.installed_version}")
        patches = sum(len(f.get("patches", [])) for f in m["files"])
        print(f"OK  manifest: {m['tag']} ({m['framework']}/{m['arch']}), {len(m['files'])} files"
              + (f", {patches} patches" if patches else "")
              + (", changelog" if m.get("changelog") else "")
              + (", all assets match" if args.assets else ""))


# ---------- changelog ----------

ENTRY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
GITHUB_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
ENTRY_FIELDS = {"title", "type", "category", "tags", "major", "issues", "links", "author", "github", "hidden"}
IMAGE_TYPES = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
IMAGE_MAX = 10 * 1024 * 1024
IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")


def load_taxonomy(path):
    _, t = load_json_bytes(path)
    if t.get("type") != "kawata-changelog-taxonomy" or t.get("format") != FORMAT:
        raise Fail(f"{path} is not a format {FORMAT} changelog taxonomy")
    groups = {g["id"] for g in t["categoryGroups"]}
    tag_groups = {g["id"] for g in t["tagGroups"]}
    for c in t["categories"]:
        if c["group"] not in groups:
            raise Fail(f"taxonomy: category {c['id']} has unknown group {c['group']}")
    for g in t["tags"]:
        if g["group"] not in tag_groups:
            raise Fail(f"taxonomy: tag {g['id']} has unknown group {g['group']}")
    return t


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def check_entry(e, tax, where):
    """Shared rules for new entries and for history entries."""
    ids = {k: {x["id"] for x in tax[k]} for k in ("types", "categories", "tags")}
    title = e.get("title")
    if not isinstance(title, str) or not title.strip() or "\n" in title or len(title) > 200:
        raise Fail(f"{where}: title must be one line of 1-200 characters")
    if e.get("type") not in ids["types"]:
        raise Fail(f"{where}: unknown type {e.get('type')!r}")
    if e.get("category") not in ids["categories"]:
        raise Fail(f"{where}: unknown category {e.get('category')!r}")
    for g in e.get("tags", []):
        if g not in ids["tags"]:
            raise Fail(f"{where}: unknown tag {g!r}")
    if len(set(e.get("tags", []))) != len(e.get("tags", [])):
        raise Fail(f"{where}: a tag is listed twice")
    if not isinstance(e.get("major", False), bool):
        raise Fail(f"{where}: major must be true or false")
    for i in e.get("issues", []):
        if not isinstance(i, int) or isinstance(i, bool) or i < 1:
            raise Fail(f"{where}: issues must be issue numbers")
    for l in e.get("links", []):
        if not isinstance(l, dict) or set(l) != {"text", "url"} or not str(l["url"]).startswith("https://"):
            raise Fail(f"{where}: each link needs text and an https:// url")
    for a in e.get("authors", []):
        if not a.get("name") or (a.get("github") is not None and not GITHUB_LOGIN_RE.match(a["github"])):
            raise Fail(f"{where}: bad author {a!r}")


def parse_entry(path, tax, asset_base, assets_out):
    try:
        import yaml
    except ImportError:
        raise Fail("the changelog command needs PyYAML: pip install PyYAML")
    stem = path.stem
    if not ENTRY_ID_RE.match(stem):
        raise Fail(f"{path.name}: file names must be lowercase letters, digits and dashes")
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.match(r"^---\n(.*?)\n---\n?(.*)$", text, re.S)
    if not m:
        raise Fail(f"{path.name}: must start with a --- front matter block")
    try:
        fm = yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError as ex:
        raise Fail(f"{path.name}: front matter is not valid YAML ({ex})")
    if not isinstance(fm, dict):
        raise Fail(f"{path.name}: front matter must be key: value pairs")
    unknown = set(fm) - ENTRY_FIELDS
    if unknown:
        raise Fail(f"{path.name}: unknown field(s) {', '.join(sorted(unknown))}")
    if fm.get("hidden") is True:
        return None
    names, logins = as_list(fm.get("author")), as_list(fm.get("github"))
    if logins and len(logins) != len(names):
        raise Fail(f"{path.name}: github must list one login per author")
    authors = [{"name": str(n), **({"github": str(logins[i])} if logins and logins[i] else {})}
               for i, n in enumerate(names)]
    message = m.group(2).strip()
    images = []

    def put_image(match):
        alt, ref = match.group(1), match.group(2)
        if re.match(r"^[a-z]+://", ref):
            raise Fail(f"{path.name}: images must be files next to the entry, not links ({ref})")
        if not safe_relpath(ref):
            raise Fail(f"{path.name}: unsafe image path {ref!r}")
        img = path.parent / ref
        ext = img.suffix.lower()
        if ext not in IMAGE_TYPES or not img.is_file():
            raise Fail(f"{path.name}: image {ref} is missing or not png/jpg/gif/webp")
        if img.stat().st_size > IMAGE_MAX:
            raise Fail(f"{path.name}: image {ref} is over 10 MB")
        digest = sha256_file(img)
        asset = digest + ext
        Path(assets_out).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(img, Path(assets_out) / asset)
        if not any(i["asset"] == asset for i in images):
            images.append({"asset": asset, "size": img.stat().st_size, "sha256": digest})
        return f"![{alt}]({asset_base}{asset})"

    message = IMAGE_RE.sub(put_image, message)
    e = {"id": stem, "title": str(fm.get("title", "")).strip(), "type": fm.get("type"),
         "category": fm.get("category"), "tags": as_list(fm.get("tags")), "major": fm.get("major", False),
         "issues": as_list(fm.get("issues")), "links": as_list(fm.get("links")), "authors": authors,
         "message": message, "images": images}
    check_entry(e, tax, path.name)
    return e


def load_releases(path, stream, kind):
    _, doc = load_json_bytes(path)
    if doc.get("type") != kind or doc.get("stream") != stream:
        raise Fail(f"{path} is not a {kind} for stream {stream}")
    return doc["releases"]


def render_notes(release, tax, issue_base):
    tn = {t["id"]: t["name"] for t in tax["types"]}
    cats = {c["id"]: c for c in tax["categories"]}
    corder = {c["id"]: c["order"] for c in tax["categories"]}
    gname = {g["id"]: g["name"] for g in tax["categoryGroups"]}
    gorder = {g["id"]: g["order"] for g in tax["categoryGroups"]}
    torder = {t["id"]: t["order"] for t in tax["types"]}

    def block(e):
        title = f"**{tn[e['type']]}:** {e['title']}"
        if e["issues"]:
            title += " (" + ", ".join(f"[#{i}]({issue_base}{i})" for i in e["issues"]) + ")"
        meta = []
        if e["tags"]:
            meta.append(" ".join(f"`{t}`" for t in e["tags"]))
        if e["authors"]:
            meta.append("by " + ", ".join(f"[{a['name']}](https://github.com/{a['github']})" if a.get("github")
                                           else a["name"] for a in e["authors"]))
        out = ["- " + title] + (["  " + " · ".join(meta)] if meta else [])
        if e["message"]:
            out += [""] + ["  " + l if l else "" for l in e["message"].split("\n")]
        if e["links"]:
            out += [""] + ["  " + " · ".join(f"[{l['text']}]({l['url']})" for l in e["links"])]
        return out + [""]

    entries = sorted(release["entries"], key=lambda e: (gorder[cats[e["category"]]["group"]],
                                                        corder[e["category"]], torder[e["type"]]))
    if not entries:
        return "No player-facing changes in this release.\n"
    out = []
    major = [e for e in entries if e["major"]]
    if major:
        out += ["## Highlights", ""]
        for e in major:
            out += block(e)
    group = None
    for e in (e for e in entries if not e["major"]):
        g = cats[e["category"]]["group"]
        if g != group:
            group = g
            out += [f"## {gname[g]}", ""]
        out += block(e)
    return "\n".join(out).rstrip() + "\n"


def cmd_changelog(args):
    if not VERSION_RE.match(args.version):
        raise Fail("--version must look like YYYYMMDD.N")
    if not args.asset_base.endswith("/"):
        raise Fail("--asset-base must end in /")
    tax = load_taxonomy(args.taxonomy)
    tag = args.tag or f"{args.stream}-{args.version}"
    if args.previous:
        older = load_releases(args.previous, args.stream, CHANGELOG_TYPE)
        if args.history:
            print("note: --history is ignored after the stream's first release (it is already in --previous)")
    else:
        older = load_releases(args.history, args.stream, "kawata-changelog-history") if args.history else []
        for r in older:
            for e in r["entries"]:
                check_entry(e, tax, f"history {r['version']}")
    if any(version_key(r["version"]) >= version_key(args.version) for r in older):
        raise Fail(f"{args.version} is not newer than every earlier release")
    published = {e["id"] for r in older for e in r["entries"] if e.get("id")}
    entries, skipped, hidden = [], [], 0
    folder = Path(args.entries)
    for p in sorted(folder.glob("*.md")) if folder.is_dir() else []:
        if p.name.lower() == "readme.md":
            continue
        if p.stem in published:
            skipped.append(p.stem)
            continue
        e = parse_entry(p, tax, args.asset_base, args.assets_out)
        if e is None:
            hidden += 1
        else:
            entries.append(e)
    release = {"version": args.version, "tag": tag, "published": now(), "entries": entries}
    releases = [release] + sorted(older, key=lambda r: version_key(r["version"]), reverse=True)
    meta = {"format": FORMAT, "type": CHANGELOG_TYPE, "stream": args.stream, "issueBase": args.issue_base,
            "releaseBase": args.release_base,
            "taxonomy": {k: tax[k] for k in ("types", "categoryGroups", "categories", "tagGroups", "tags")}}
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    dump_json({**meta, "releases": releases[:args.keep]}, out / "changelog.json")
    dump_json({**meta, "releases": releases}, out / "changelog-all.json")
    (out / "changelog-notes.md").write_text(render_notes(release, tax, args.issue_base), encoding="utf-8", newline="\n")
    print(f"changelog: {len(entries)} new entr{'y' if len(entries) == 1 else 'ies'}"
          f" ({sum(e['major'] for e in entries)} major, {sum(len(e['images']) for e in entries)} images),"
          f" {hidden} hidden, {len(skipped)} already published; {len(releases)} releases in all")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def key_args(p):
        g = p.add_mutually_exclusive_group(required=True)
        g.add_argument("--key", help="private key PEM file")
        g.add_argument("--key-env", help="environment variable holding the private key PEM (CI)")

    p = sub.add_parser("genkey", help="create a key pair")
    p.add_argument("--out", required=True, help="private key file to create (public key goes to OUT.pub)")
    p.add_argument("--no-encrypt", action="store_true", help="store unencrypted (only for a CI secret)")
    p.set_defaults(fn=cmd_genkey)

    p = sub.add_parser("pubkey", help="show a private key's public key and id")
    key_args(p)
    p.set_defaults(fn=cmd_pubkey)

    p = sub.add_parser("keylist", help="create or edit keys.json")
    ks = p.add_subparsers(dest="action", required=True)
    q = ks.add_parser("init"); q.add_argument("--root-pub", required=True); q.add_argument("--keylist", default="keys.json")
    q = ks.add_parser("add"); q.add_argument("--pub", required=True); q.add_argument("--streams", default=",".join(STREAMS))
    q.add_argument("--label"); q.add_argument("--keylist", default="keys.json")
    q = ks.add_parser("revoke"); q.add_argument("--id", required=True); q.add_argument("--reason")
    q.add_argument("--keylist", default="keys.json")
    p.set_defaults(fn=cmd_keylist)

    p = sub.add_parser("manifest", help="build manifest.json for a build folder")
    p.add_argument("--dir", required=True, help="the build output folder")
    p.add_argument("--stream", required=True, choices=STREAMS)
    p.add_argument("--version", required=True, help="YYYYMMDD.N")
    p.add_argument("--framework", required=True, choices=FRAMEWORKS)
    p.add_argument("--arch", required=True, choices=ARCHES)
    p.add_argument("--tag", help="default: <stream>-<version>")
    p.add_argument("--min-keylist-serial", type=int, default=1)
    p.add_argument("--full-install", help="the full-install zip for this build")
    p.add_argument("--delete", action="append", help="a file the update removes (repeatable)")
    p.add_argument("--exclude", action="append", help="extra glob to leave out (repeatable)")
    p.add_argument("--assets-out", help="copy files here named by SHA-256, ready to upload")
    p.add_argument("--commit", help="the source commit the build came from (40 hex)")
    p.add_argument("--changelog", help="this release's changelog.json, listed by hash so the signature covers it")
    p.add_argument("--patch-base", action="append",
                   help="an earlier build of this stream to patch from: a folder with its manifest.json and old files "
                        "named by asset (repeatable; tools/patch_bases.py fetches them)")
    p.add_argument("--patch-max-ratio", type=float, default=0.5, help="keep a patch only below this share of the file")
    p.add_argument("--patch-max-file", type=int, default=128 << 20, help="don't patch files larger than this (bytes)")
    p.add_argument("--max-assets", type=int, default=900,
                   help="stop adding patches at this many file and patch assets (GitHub allows 1000 per release)")
    p.add_argument("--out", default="manifest.json")
    p.set_defaults(fn=cmd_manifest)

    p = sub.add_parser("changelog", help="build changelog.json and release notes")
    p.add_argument("--entries", required=True, help="the source checkout's changelog.d folder (may be missing)")
    p.add_argument("--taxonomy", required=True, help="changelog/taxonomy.json")
    p.add_argument("--stream", required=True, choices=STREAMS)
    p.add_argument("--version", required=True, help="YYYYMMDD.N")
    p.add_argument("--tag", help="default: <stream>-<version>")
    p.add_argument("--previous", help="changelog-all.json of the stream's last release (leave out for its first)")
    p.add_argument("--history", help="changelog/history/<stream>.json, merged in on the stream's first release")
    p.add_argument("--asset-base", required=True, help="URL the release's assets download from, ending in /")
    p.add_argument("--issue-base", default="https://github.com/kawatapw/osu-Kawata/issues/")
    p.add_argument("--release-base", default="https://github.com/kawatapw/osu-Kawata/releases/tag/")
    p.add_argument("--keep", type=int, default=50, help="releases kept in changelog.json")
    p.add_argument("--assets-out", required=True, help="where entry images are staged, named by SHA-256")
    p.add_argument("--out-dir", default=".", help="writes changelog.json, changelog-all.json and changelog-notes.md")
    p.set_defaults(fn=cmd_changelog)

    p = sub.add_parser("sign", help="sign keys.json or manifest.json")
    p.add_argument("kind", choices=("keylist", "manifest"))
    p.add_argument("file")
    key_args(p)
    p.set_defaults(fn=cmd_sign)

    p = sub.add_parser("verify", help="check files as the client will")
    p.add_argument("--root-pub", required=True, action="append", help="trusted root public key (repeatable)")
    p.add_argument("--keylist", default="keys.json")
    p.add_argument("--min-serial", type=int, default=0, help="highest key list serial already accepted")
    p.add_argument("--manifest")
    p.add_argument("--stream", choices=STREAMS); p.add_argument("--framework", choices=FRAMEWORKS)
    p.add_argument("--arch", choices=ARCHES)
    p.add_argument("--installed-version")
    p.add_argument("--assets", help="folder of downloaded assets to hash-check")
    p.set_defaults(fn=cmd_verify)

    args = ap.parse_args()
    try:
        args.fn(args)
    except Fail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
