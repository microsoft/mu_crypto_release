# OneCryptoPkg

OneCryptoPkg provides pre-built UEFI crypto drivers backed by OpenSSL (via
BaseCryptLib). Instead of each platform statically linking its own copy of
OpenSSL, OneCryptoPkg builds the crypto stack once and distributes it as
standalone EFI binaries. Platform firmware loads these binaries at boot and
accesses crypto services through a protocol interface (`gOneCryptoProtocolGuid`).

## Package Layout

| Directory            | Contents                                                  |
|----------------------|-----------------------------------------------------------|
| `OneCryptoBin/`      | Crypto binary drivers (DXE, StandaloneMm, SupvMm)         |
| `OneCryptoLoaders/`  | Loader drivers that discover, initialize, and publish Bins |
| `Library/`           | `*OnOneCrypto` shim libraries and `OneCryptoCrtLib`        |
| `Include/`           | Public protocol headers and GUIDs                          |
| `Plugin/`            | `OneCryptoBundler` — post-build packaging plugin           |
| `Docs/`              | Architecture and FAQ documentation                         |

## How It Works

OneCryptoPkg uses a **Bin + Loader** pattern. A Bin module statically links
BaseCryptLib, TlsLib, and OpenSSL. A Loader module discovers the Bin, injects
platform dependencies (memory allocation, debug output, RNG, timers) via
`OneCryptoCrtLib`, and installs the public `gOneCryptoProtocolGuid`.

Platform services are injected at runtime through `*OnOneCrypto` shim libraries
that delegate to `OneCryptoCrtLib`. This avoids hard-linking the crypto binary
to any specific platform's DebugLib, MemoryAllocationLib, etc.

See [Architecture.md](Architecture.md) for the full Bin + Loader flow, X64 vs
AARCH64 differences, and a dependency injection diagram.

## Platform Integration

To consume OneCryptoPkg in a platform:

1. **Include the Integration INFs** in your FDF to add the Bin and Loader
   drivers to the firmware volume. Pre-built INFs are in
   `OneCryptoBin/Integration/` and `OneCryptoLoaders/Integration/`.

2. **Map BaseCryptLib** to
   [`BaseCryptLibOnOneCrypto`](https://github.com/microsoft/mu_basecore/tree/release/202608/CryptoPkg/Library/BaseCryptLibOnOneCrypto)
   in your DSC for the DXE and MM phases. This redirects all BaseCryptLib
   calls through the OneCrypto protocol.

3. **Wire up the DSC/FDF** following the example in
   [mu_tiano_platforms](https://github.com/microsoft/mu_tiano_platforms) —
   see PR [#1278](https://github.com/microsoft/mu_tiano_platforms/pull/1278).

## SBOM build identity and release channels

Each OneCrypto Bin EFI contains an LZMA-compressed SPDX 2.3 JSON document in
its `.sbom` section. The same document is packaged under `BuildInfo`. For
compatibility, sidecar filenames retain the legacy `.spdx.xml` suffix even
though their contents are JSON. Loader drivers do not receive an SBOM.

GitHub release builds use the release's **pre-release** setting:

| Build | Channel | OneCrypto package summary |
|-------|---------|---------------------------|
| GitHub pre-release | `beta` | `BETA BUILD - NOT FOR PRODUCTION USE` |
| GitHub non-pre-release release | `stable` | No non-production warning |
| PR, push, manual workflow, or local build | `development` | `DEVELOPMENT BUILD - NOT FOR PRODUCTION USE` |

The package `comment` records `onecrypto:release-channel=<channel>`.
`DEBUG`/`RELEASE` are compiler configurations, not release channels. A stable
channel is not a certification of production suitability.

The OneCrypto package `supplier` and document creator identify the GitHub
repository owner running the workflow: Microsoft Corporation for the
`microsoft` organization, or the fork owner for a fork (for example,
`Person: Flickdm`). Microsoft remains the upstream OneCrypto `originator`;
OpenSSL attribution and license declarations are unchanged. For PR builds,
the supplier is the workflow repository owner, not the PR author.

Local builds use `supplier: NOASSERTION` and identify only the SBOM generator
as document creator. A local Git remote is source provenance, not proof of
who built the binary. GitHub HTTPS and SSH origins are normalized to an
HTTPS repository URL without credentials or query parameters; missing or
unsupported origins are recorded as `NOASSERTION` with a warning.

The package `sourceInfo` retains the source repository, actual checked-out
commit, whether tracked files or submodules have local changes, original
release tag, GitHub run URL when available, EFI filename, architecture,
target, and toolchain. Untracked files are not included in the dirty check.
These are informational claims, not signed build attestations.

Local builds default to development. To mark a local beta explicitly:

```shell
python OneCryptoPkg/DriverBuild.py --version 2.0.0 --release-channel beta --release-tag v2.0.0-OneCrypto-PQC-Beta5
```

`--release-channel` accepts `development`, `beta`, or `stable`. Neither
`--version` nor `--release-tag` alone promotes a local build to stable.

Run the focused metadata tests from the repository root:

```shell
python -m unittest discover -s OneCryptoPkg/Plugin/SbomInserter -p "test_*.py" -v
```

## Further Reading

- [Architecture.md](Architecture.md) — Bin + Loader pattern, X64 vs AARCH64,
  dependency injection
- [FAQs.md](FAQs.md) — Common questions about OneCryptoPkg
