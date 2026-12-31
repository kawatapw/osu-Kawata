# osu!Kawata release signing: file formats (format 1)

This describes what the release tooling publishes and exactly what the client must check before it installs anything. The design decision behind it is "Update distribution and release signing" in the Kawata vault.

All files are UTF-8 JSON with LF line endings. **Signatures are always over the exact bytes of the file as published**, so nobody (client or tool) re-serialises JSON before checking a signature.

## 1. Keys

| Key | Where it lives | Signs | Public half |
|---|---|---|---|
| **Root key** | Offline on the maintainer's machine, encrypted, plus an encrypted backup elsewhere | `keys.json` only | Compiled into the client |
| **Release key** (one or more) | A GitHub Actions secret, or a maintainer's machine | `manifest.json` | Listed in `keys.json` |

- Algorithm: **Ed25519**. A public key is 32 raw bytes, written as standard base64.
- **Key id:** the first 8 bytes of SHA-256(raw public key), as 16 lowercase hex characters.
- Each person who may publish gets their **own** release key, so one person's key can be revoked without affecting anyone else.
- The client may compile in more than one root public key. That lets a new root key be introduced one release before the old one retires.

## 2. Signature files (`<file>.sig`)

```json
{
  "format": 1,
  "alg": "ed25519",
  "keyId": "3f9c0d2b7a51e8c4",
  "signature": "<base64, 64 bytes>"
}
```

The signed message is a **context string plus the file's bytes**:

| File | Context (ASCII, including the trailing `\n`) |
|---|---|
| `keys.json` | `kawata-keylist-v1\n` |
| `manifest.json` | `kawata-manifest-v1\n` |

`message = context || file_bytes`. The context stops a signature made for one kind of file from being accepted for the other.

## 3. Key list (`keys.json`), signed by a root key

```json
{
  "format": 1,
  "type": "kawata-keylist",
  "serial": 2,
  "issued": "2026-12-26T18:30:00Z",
  "rootKeyId": "3f9c0d2b7a51e8c4",
  "keys": [
    {
      "id": "a1b2c3d4e5f60718",
      "publicKey": "<base64, 32 bytes>",
      "role": "release",
      "streams": ["dev", "ce", "beta", "stable"],
      "label": "CI release key 2026",
      "added": "2026-12-26T18:30:00Z"
    }
  ],
  "revoked": [
    { "id": "0011223344556677", "revoked": "2026-12-26T18:30:00Z", "reason": "CI secret exposed" }
  ]
}
```

- `serial` goes up by one on every change. The client stores the highest serial it has accepted and **rejects any lower one**, so an old key list (one that still trusts a revoked key) can't be replayed.
- `streams` limits which streams a key may publish. Stream names are lowercase: `dev`, `ce`, `beta`, `stable`.
- A key id appears in at most one of `keys` and `revoked`.

## 4. Release manifest (`manifest.json`), signed by a release key

```json
{
  "format": 1,
  "type": "kawata-manifest",
  "stream": "dev",
  "version": "20261226.1",
  "tag": "dev-20261226.1",
  "framework": "net8.0",
  "arch": "x64",
  "published": "2026-12-26T18:30:00Z",
  "minKeylistSerial": 2,
  "files": [
    {
      "path": "osu!.Game.dll",
      "size": 12345678,
      "sha256": "<64 hex>",
      "asset": "<64 hex, same as sha256>",
      "patches": [
        { "from": "<sha256 of the old file>", "fromVersion": "20261225.3", "asset": "<sha256 of the patch>", "size": 4567, "sha256": "<sha256 of the patch>" }
      ]
    }
  ],
  "delete": ["obsolete.dll"],
  "fullInstall": { "asset": "osu-Kawata-dev-20261226.1.zip", "size": 98765432, "sha256": "<64 hex>" },
  "commit": "<40 hex>",
  "changelog": { "asset": "<sha256>", "size": 44012, "sha256": "<sha256>" }
}
```

- `version` is `YYYYMMDD.N` and compares numerically, date first, then `N`.
- `framework` is `net48` or `net8.0`. `arch` is `x86` or `x64`.
- `path` is relative to the install folder and uses `/` as its separator.
- `asset` is the name of the download for that file. Full files are stored **under their SHA-256**, so asset names never contain characters a host might rewrite (GitHub changes some characters in asset names), and identical files dedupe.
- `patches` is optional. A patch applies only to a local file **at the same `path`** whose SHA-256 equals `from`, and the patched result must equal the file's `size` and `sha256`. Section 4b has the details.
- `delete` is optional: files the update removes. Same path rules as `path`.
- `fullInstall` is the manual-install zip shipped with every release.
- `commit` is optional: the `osu-stable` commit the build came from.
- `changelog` is optional: this release's `changelog.json` (section 4a), stored under its SHA-256 like a file. It's never installed. Because the manifest lists it by hash, the manifest's signature covers it, and through it every changelog image.

## 4a. Changelog (`changelog.json`)

Built by `kawata_release.py changelog` from the source branch's `changelog.d/` entries, the stream's previous `changelog-all.json`, and (on a stream's first release) `changelog/history/<stream>.json`. Types, categories and tags come from `changelog/taxonomy.json`, which the file carries a copy of, so a client can draw ids it wasn't built with.

```json
{
  "format": 1,
  "type": "kawata-changelog",
  "stream": "dev",
  "issueBase": "https://github.com/kawatapw/osu-Kawata/issues/",
  "releaseBase": "https://github.com/kawatapw/osu-Kawata/releases/tag/",
  "taxonomy": { "types": [], "categoryGroups": [], "categories": [], "tagGroups": [], "tags": [] },
  "releases": [
    {
      "version": "20261227.1",
      "tag": "dev-20261227.1",
      "published": "2026-12-27T18:00:00Z",
      "entries": [
        {
          "id": "relax-maple-load-crash",
          "title": "Relax and Maple aim assist no longer crash the game when a map loads",
          "type": "fix",
          "category": "cheats",
          "tags": ["crash", "server-gated"],
          "major": true,
          "issues": [],
          "links": [],
          "authors": [{ "name": "TheFantasticLoki", "github": "TheFantasticLoki" }],
          "message": "Markdown. Image links point at <mirror>/<tag>/<sha256>.<ext>.",
          "images": [{ "asset": "<sha256>.png", "size": 48213, "sha256": "<sha256>" }]
        }
      ]
    }
  ]
}
```

- `releases` is newest first. `changelog.json` holds the last 50; `changelog-all.json` (on `<stream>-latest` only, not signed) holds all of them, for the website and the next release.
- `id` is the entry's file name without `.md`. An entry whose id is already in an earlier release isn't published again, so a stream's next release takes exactly the entries that are new on its branch, including ones that came with a port.
- Releases from before the signed updater have `"tag": null` and `"backfilled": true`, and their entries have no `id`. They have no downloads.
- An unknown `type`, `category` or tag id is drawn as `misc`. Clients show only their own stream's changelog.

## 4b. Patches

- **Format:** classic bsdiff 4: the `BSDIFF40` header (magic, then the control and diff block lengths and the new file's size as 8-byte sign-magnitude little-endian integers), then three bzip2 blocks. Python's `bsdiff4` writes it; the client's `BSPatcher` reads it.
- **Which:** the release tool makes patches for each changed file from the **3 newest earlier releases of the same stream** (`--patch-base`, fetched by `tools/patch_bases.py`), nearest first. Bases with the same old file share one patch. A patch is kept only when it is under half the file's size (`--patch-max-ratio`), only for files up to 128 MiB old and new (`--patch-max-file`; bsdiff needs about 17 times the file size in memory), and only after the tool has applied it and got the new file back exactly. Patches stop once file and patch assets reach 900 (`--max-assets`; GitHub allows 1000 assets per release).
- **Names:** stored under the patch's own SHA-256, like every other asset. `fromVersion` is the base's version, for logs only; clients don't trust or need it.
- **Signing:** the patch list is part of `manifest.json`, so its signature covers each `from`, `size` and `sha256`, and the result is the file entry's own signed `sha256`.
- **Clients without patch support** ignore the field (it is optional within format 1) and download the full file.

## 5. Where clients find things

A **mirror** is a base URL. Files are laid out as `<mirror>/<tag>/<asset>`.

| Mirror | Base URL |
|---|---|
| GitHub releases | `https://github.com/kawatapw/osu-Kawata/releases/download` |
| Kawata web (later) | to be decided when the server is back |

- **Every build** is a release tagged `<stream>-<version>`, holding the assets (including the changelog and its images), `manifest.json`, `manifest.json.sig`, `keys.json` and `keys.json.sig`.
- **The latest build of each stream** is a rolling release tagged `<stream>-latest`, whose `manifest.json`, `manifest.json.sig`, `keys.json`, `keys.json.sig`, `changelog.json` and `changelog-all.json` are replaced on every publish. A client asks `<mirror>/<stream>-latest/manifest.json`, then downloads assets from `<mirror>/<tag>/…`, where `tag` comes from that manifest.

## 6. What the client must check, in this order

Any failure means: **stop, delete the staging folder, change nothing in the install**, and try the next mirror.

**With more than one mirror**, a client checks steps 1-4 on every mirror (only the four small files), then:
- it takes the key list with the highest `serial` that verified, and checks **every** manifest again against that key list, so an older key list can't vouch for a key that a newer one revoked;
- it installs the **newest** `version` among the manifests that pass, downloading from the mirrors that serve it, in order;
- it remembers the newest version it has seen, and warns if every mirror is behind it.

A mirror can then hold an update back only if every mirror does, and it can never make a client install anything unsigned or older.

1. Download `keys.json` and `keys.json.sig`. The signature's `keyId` must be one of the compiled-in root keys, and the signature must verify with the context `kawata-keylist-v1\n`.
2. In `keys.json`: `type` is `kawata-keylist`, `format` is 1, and `serial` ≥ the highest serial accepted before. Then store `serial`.
3. Download `manifest.json` and `manifest.json.sig`. Its `keyId` must be in `keys` (and not in `revoked`), its `streams` must include the manifest's `stream`, and the signature must verify with the context `kawata-manifest-v1\n`.
4. In the manifest:
   - `type` and `format` are right, and `minKeylistSerial` ≤ the key list's `serial`;
   - `stream`, `framework` and `arch` **equal this install's**, so a net48 install never takes a .NET 8 build, or the reverse;
   - `version` > the installed version: install it. Equal: only replace files that don't match (a repair), never anything else. Lower: do nothing, so a newer build is never downgraded.
5. Every `path` and `delete` entry is safe:
   - not empty;
   - no `..` segment, no leading `/` or `\`, no drive letter or `:`;
   - no `\`;
   - after joining with the install folder it still resolves inside it.
6. Download each needed asset into staging. Its size and SHA-256 must match before it's used. A patch is used only when the local file at the same path hashes to its `from`. Check the patch's size and SHA-256, check that its header's new-file size equals the file's `size`, apply it into staging, then check the result against the file's `size` and `sha256`. **On any failure of a patch** (no matching `from`, a download error, a wrong hash, a corrupt patch, a wrong result), discard it and download the full file instead. A full file that fails its check fails the update as before.
7. Only when **every** file is staged and verified, move them into place (and process `delete`).
8. The changelog, if the manifest has one: download it like a file and check its size and SHA-256. It must be `kawata-changelog` for this stream. Show it only after this check; a changelog failure never blocks the update itself. Images are checked against `images` before they're shown.

## 7. Versioning of this format

A client that sees `format` > 1 in any of these files stops and tells the player to install the latest full build by hand. New optional fields may be added within format 1; clients ignore fields they don't know.
