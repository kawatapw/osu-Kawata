# Release signing

`kawata_release.py` creates keys, maintains the key list, builds release manifests, signs them, and verifies everything exactly as the client will. The formats and the client's checks are in [FORMAT.md](FORMAT.md).

Needs Python 3.9+ and `pip install cryptography` (and `bsdiff4` for patches). It runs the same on Linux, Windows and GitHub Actions runners.

In this repository, the published key list is `keys/keys.json` (with `keys/keys.json.sig`), and the root public key is `keys/root.pub`. Run the `keylist` and `sign keylist` commands with `--keylist ../keys/keys.json` and `../keys/keys.json`, or from inside `keys/`, then commit both files. Releases are normally published by the **Release** workflow (see the top-level README). The manual steps below are for when CI is unavailable.

**Never commit a private key** (`*.key`). Only `*.pub`, `keys.json` and the `.sig` files are public.

## One-time setup (maintainer, on your own machine)

```bash
# 1. Root key: stays offline. Choose a strong passphrase and store it in your password manager.
python3 kawata_release.py genkey --out kawata-root.key

# 2. Your release key (one per person who may publish; CI gets its own).
python3 kawata_release.py genkey --out loki-release.key

# 3. Key list, naming the root and the release key(s), then signed by the root key.
python3 kawata_release.py keylist init --root-pub kawata-root.key.pub
python3 kawata_release.py keylist add  --pub loki-release.key.pub --label "Loki"
python3 kawata_release.py sign keylist keys.json --key kawata-root.key
```

Then:
- **Back up `kawata-root.key`**, encrypted as it is, somewhere other than this machine (a USB stick kept apart, or an attachment in your password manager). Losing it means every client needs a manual reinstall to trust a new root. Leaking it is worse.
- Give the root **public** key (`kawata-root.key.pub`, one base64 line) to the client code: it gets compiled in (updater phase 1).
- Publish `keys.json` and `keys.json.sig` with every release.

### A CI release key (for GitHub Actions)
```bash
python3 kawata_release.py genkey --out ci-release.key          # encrypted
python3 kawata_release.py keylist add --pub ci-release.key.pub --label "GitHub Actions"
python3 kawata_release.py sign keylist keys.json --key kawata-root.key
```
In `kawatapw/osu-Kawata` (this repository), store the PEM text of `ci-release.key` as secret `KAWATA_RELEASE_KEY` and its passphrase as `KAWATA_KEY_PASSPHRASE`. Put both in a protected **environment** (for example `release`) that only you can approve, so a pull request can't use them. Then delete the local copy of `ci-release.key`.

### Adding another publisher later
They run `genkey` for their own release key and send you only the `.pub` file. You add it, optionally limited to some streams (`--streams dev,ce`), and re-sign the key list with the root key. To remove someone: `keylist revoke --id <their key id> --reason "…"`, re-sign, and publish. Their old signatures stop being accepted as soon as clients see the new key list.

## Publishing a build

```bash
# Build output in ./out; optional full-install zip alongside it.
python3 kawata_release.py manifest --dir out --stream dev --version 20261226.1 \
    --framework net8.0 --arch x64 --min-keylist-serial 2 \
    --full-install osu-Kawata-dev-20261226.1.zip --assets-out upload/
python3 kawata_release.py sign manifest manifest.json --key loki-release.key    # or --key-env KAWATA_RELEASE_KEY in CI

# Check it exactly as a client would, before uploading:
python3 kawata_release.py verify --root-pub kawata-root.key.pub --manifest manifest.json \
    --stream dev --framework net8.0 --arch x64 --assets upload/
```
Upload everything in `upload/`, plus `manifest.json`, `manifest.json.sig`, `keys.json` and `keys.json.sig`, to the release `dev-20261226.1`. Then replace those four files on the rolling release `dev-latest`.

**Patches** (FORMAT.md section 4b): fetch the stream's 3 previous builds, then pass each to `manifest`. Players who have one of them download a small bsdiff patch per changed file instead of the file; anyone else, or any patch that fails a check, gets the full file.

```bash
python3 patch_bases.py --repo kawatapw/osu-Kawata --stream dev --version 20261226.1 --dir out --out bases
python3 kawata_release.py manifest ... --assets-out upload/ \
    --patch-base bases/dev-20261225.3 --patch-base bases/dev-20261225.2 --patch-base bases/dev-20261225.1
```
Making patches for a 68 MB file takes about a minute and 1.2 GB of memory per base.

The manifest step leaves out user data and leftovers that may sit in a build folder: `*.cfg`, `*.db`, `*.osr`, logs, `Songs/`, `Skins/`, `Replays/` and the updater's own staging folders. Add more with `--exclude`.

## Changelogs

Each player-facing change adds a Markdown file to `changelog.d/` on its source branch; `changelog.d/README.md` there has the fields. At release:

```bash
python3 kawata_release.py changelog --entries ../osu-stable/changelog.d \
    --taxonomy ../changelog/taxonomy.json --stream dev --version 20261228.1 \
    --previous changelog-all.json \
    --asset-base https://github.com/kawatapw/osu-Kawata/releases/download/dev-20261228.1/ \
    --assets-out upload/
```
`--previous` is the `changelog-all.json` from `dev-latest`. On a stream's first release there isn't one: pass `--history ../changelog/history/dev.json` instead.

It writes `changelog.json`, `changelog-all.json` and `changelog-notes.md` (the GitHub release text), and stages images in `upload/`. Pass `--changelog changelog.json` to `manifest` so the signature covers it. Needs `pip install PyYAML` as well. The release workflow does all of this.

## If a release key leaks
1. `keylist revoke --id <id> --reason "…"`, then add a new release key.
2. Re-sign `keys.json` with the root key, and publish it with the next release (and on every `-latest` release).

Clients reject anything signed by the revoked key once they've seen the new key list, and they never go back to an older key list (they remember its `serial`).

## Checking a build's version

`check_build_version.py <assembly> <YYYYMMDD.N>` reads the version that `DateVersioning.targets` (in `osu-stable`) stamps into the game: `osu!.Game.dll` on Dev, `osu!.exe` on the .NET Framework streams. It fails unless the build is that version and marked as a release build. The release workflow runs it before anything is signed. A local build (no `-p:KawataVersion=…`) has revision 0 and isn't a release build, and the client's updater leaves those alone.
