#!/usr/bin/env python3
"""osu!Kawata release signing tool (format 1, see FORMAT.md).

Commands:
  genkey    Create an Ed25519 key pair (private key encrypted with a passphrase).
  pubkey    Show the public key and key id of a private key.
  keylist   Create or change keys.json (init / add / revoke). Signing is separate.
  manifest  Build manifest.json for a build folder, and stage its assets.
  sign      Sign keys.json (with a root key) or manifest.json (with a release key).
  verify    Check keys.json and a manifest exactly as the client will.

Private keys are never printed. Requires: pip install cryptography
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
PASSPHRASE_ENV = "KAWATA_KEY_PASSPHRASE"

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
    if args.full_install:
        z = Path(args.full_install)
        m["fullInstall"] = {"asset": z.name, "size": z.stat().st_size, "sha256": sha256_file(z)}
    if args.assets_out:
        out = Path(args.assets_out)
        out.mkdir(parents=True, exist_ok=True)
        for f in files:
            dst = out / f["asset"]
            if not dst.exists():
                shutil.copyfile(root / f["path"], dst)
        if args.full_install:
            shutil.copyfile(args.full_install, out / Path(args.full_install).name)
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
    for d in m.get("delete", []):
        if not safe_relpath(d):
            raise Fail(f"unsafe delete path in manifest: {d!r}")
    if assets_dir:
        for f in m["files"]:
            a = Path(assets_dir) / f["asset"]
            if not a.is_file():
                raise Fail(f"missing asset {f['asset']} for {f['path']}")
            if a.stat().st_size != f["size"] or sha256_file(a) != f["sha256"]:
                raise Fail(f"asset for {f['path']} does not match its hash")
    return m


def cmd_verify(args):
    roots = [parse_public(r) for r in args.root_pub]
    kl = check_keylist(roots, Path(args.keylist), args.min_serial)
    print(f"OK  keys.json: serial {kl['serial']}, {len(kl['keys'])} active key(s), {len(kl['revoked'])} revoked")
    if args.manifest:
        expect = {"stream": args.stream, "framework": args.framework, "arch": args.arch}
        m = check_manifest(kl, Path(args.manifest), expect, args.assets)
        if args.installed_version and version_key(m["version"]) <= version_key(args.installed_version):
            raise Fail(f"manifest version {m['version']} is not newer than installed {args.installed_version}")
        print(f"OK  manifest: {m['tag']} ({m['framework']}/{m['arch']}), {len(m['files'])} files"
              + (", all assets match" if args.assets else ""))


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
    p.add_argument("--out", default="manifest.json")
    p.set_defaults(fn=cmd_manifest)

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
