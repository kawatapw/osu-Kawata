# osu!Kawata releases

This repository publishes builds of the osu!Kawata client. It holds **no client source**: only the release workflow, the signing tool and the public key list. The source lives in a private repository.

## Download

Each button always downloads the newest build of that stream. Extract the zip over your osu!Kawata folder, or into a new one. It holds game files only: no settings, songs or skins. Once installed, the game updates itself.

| Stream | Newest | Download | |
|---|---|---|---|
| **Stable** | [![Stable version](https://img.shields.io/github/v/release/kawatapw/osu-Kawata?include_prereleases&filter=stable-2*&display_name=tag&sort=date&label=stable&style=flat-square)](https://github.com/kawatapw/osu-Kawata/releases/tag/stable-latest) | [![Download osu-Kawata-stable.zip](https://img.shields.io/badge/Download-osu--Kawata--stable.zip-2ea44f?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/kawatapw/osu-Kawata/releases/download/stable-latest/osu-Kawata-stable.zip) | Everyone. .NET Framework 4.8, 32-bit. |
| **Beta** | [![Beta version](https://img.shields.io/github/v/release/kawatapw/osu-Kawata?include_prereleases&filter=beta-2*&display_name=tag&sort=date&label=beta&style=flat-square)](https://github.com/kawatapw/osu-Kawata/releases/tag/beta-latest) | [![Download osu-Kawata-beta.zip](https://img.shields.io/badge/Download-osu--Kawata--beta.zip-2ea44f?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/kawatapw/osu-Kawata/releases/download/beta-latest/osu-Kawata-beta.zip) | Early fixes before Stable. .NET Framework 4.8, 32-bit. |
| **CE** | [![CE version](https://img.shields.io/github/v/release/kawatapw/osu-Kawata?include_prereleases&filter=ce-2*&display_name=tag&sort=date&label=ce&style=flat-square)](https://github.com/kawatapw/osu-Kawata/releases/tag/ce-latest) | [![Download osu-Kawata-ce.zip](https://img.shields.io/badge/Download-osu--Kawata--ce.zip-2ea44f?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/kawatapw/osu-Kawata/releases/download/ce-latest/osu-Kawata-ce.zip) | Cutting Edge: the newest features first. .NET Framework 4.8, 32-bit. |
| **Dev** | [![Dev version](https://img.shields.io/github/v/release/kawatapw/osu-Kawata?include_prereleases&filter=dev-2*&display_name=tag&sort=date&label=dev&style=flat-square)](https://github.com/kawatapw/osu-Kawata/releases/tag/dev-latest) | [![Download osu-Kawata-dev.zip](https://img.shields.io/badge/Download-osu--Kawata--dev.zip-2ea44f?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/kawatapw/osu-Kawata/releases/download/dev-latest/osu-Kawata-dev.zip) | Development builds. .NET 8, 64-bit. |

Every build of every stream, with its changelog, is on [Releases](https://github.com/kawatapw/osu-Kawata/releases) (several pages) and in the [tag list](https://github.com/kawatapw/osu-Kawata/tags). The `<stream>-latest` entries there are the updater's rolling releases: they hold the newest manifest and the same zip under a fixed name.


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
