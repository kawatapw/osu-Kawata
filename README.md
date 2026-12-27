# osu!Kawata releases

This repository publishes builds of the osu!Kawata client. It holds **no client source**: only the release workflow, the signing tool and the public key list. The source lives in a private repository.

## Installing
Open [Releases](https://github.com/kawatapw/osu-Kawata/releases), pick the newest release for your stream, and download `osu-Kawata-<stream>-<version>.zip`. Extract it over your osu!Kawata folder, or into a new one. The zip holds game files only: no settings, songs or skins.

The other files in each release are for the client's updater: a signed `manifest.json`, the key list that vouches for its signer, and every game file named by its SHA-256. There's no need to download them by hand.

## Reporting bugs
Use [Issues](https://github.com/kawatapw/osu-Kawata/issues). This is the public bug tracker for the client, and changelog entries link here.

## How releases are made
- **Workflow:** [`.github/workflows/release.yml`](.github/workflows/release.yml) builds a release from the private source, signs it and publishes it here. It only runs when a maintainer starts it, and only after approval of the protected `release` environment.
- **Tags:** each build is a release tagged `<stream>-<version>`, for example `dev-20261227.1`. The rolling release `<stream>-latest` always holds the newest manifest for that stream.
- **Signing:** every manifest is signed with Ed25519. The client checks the signature, the key list (signed by an offline root key) and every file's hash before it installs anything. That's why any mirror of these files can be used safely.
- **Formats and checks:** [`tools/FORMAT.md`](tools/FORMAT.md). **Tool and key management:** [`tools/README.md`](tools/README.md).

## Layout
| Path | What |
|---|---|
| `.github/workflows/release.yml` | The release workflow |
| `tools/kawata_release.py` | Key, key-list, manifest, signing and verification tool |
| `keys/keys.json`, `keys/keys.json.sig` | The current key list, signed by the root key |
| `keys/root.pub` | The root public key (the same one compiled into the client) |
