# SBOM build identity and release channels

## Format and packaging

Each OneCrypto Bin EFI contains an LZMA-compressed SPDX 2.3 JSON document in
its `.sbom` section. The same document is packaged under `BuildInfo`. For
compatibility, sidecar filenames retain the legacy `.spdx.xml` suffix even
though their contents are JSON. Loader drivers do not receive an SBOM.

## Release channels

GitHub release builds use the release's **pre-release** setting:

| Build | Channel | OneCrypto package summary |
|-------|---------|---------------------------|
| GitHub pre-release | `beta` | `BETA BUILD - NOT FOR PRODUCTION USE` |
| GitHub non-pre-release release | `stable` | No non-production warning |
| PR, push, manual workflow, or local build | `development` | `DEVELOPMENT BUILD - NOT FOR PRODUCTION USE` |

The package `comment` records `onecrypto:release-channel=<channel>`.
`DEBUG`/`RELEASE` are compiler configurations, not release channels. A stable
channel is not a certification of production suitability.

## Publisher identity and source provenance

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

The OpenSSL package's own `sourceInfo` records its configured origin and
the repository declared in `.gitmodules`, plus its exact submodule commit
and checked-out branch. URLs use the same sanitization as local OneCrypto
origins. Missing or unsupported URLs are `NOASSERTION`, not inferred from
the parent repository owner. A detached checkout, including the normal pinned
submodule checkout in CI, records `Branch: NOASSERTION`; branches containing
that commit are not used to guess an originating branch.

`Repository` defaults to the configured OpenSSL origin, with
`Repository basis: configured origin`. This records configuration, not proof
that a commit originated in that repository. Fetching a fork commit through
an upstream PR ref does not necessarily change either origin or `.gitmodules`.
For that case, pass `--openssl-source-repository <GitHub URL>` to identify the
known fork explicitly. The SBOM records `Repository basis: explicit build
argument` and retains both configured and declared URLs for comparison.
Invalid explicit URLs fail the build rather than silently losing provenance.
The release workflow accepts the same override through the repository
Actions variable `OPENSSL_SOURCE_REPOSITORY`; leave it unset for normal builds.

For example, the experimental composite OpenSSL pin in the Flickdm
`test/openssl-composite-reduced` branch comes from
`EntrustCorporation/openssl` at `7b138818fb3e62e975e6866f34fdfa7ee9558503`,
although its `.gitmodules` URL still points to `openssl/openssl`. Build that
source with `--openssl-source-repository https://github.com/EntrustCorporation/openssl`.
A detached checkout still records `Branch: NOASSERTION`; the exact commit
identifies the fork snapshot. This does not change upstream OpenSSL authorship
or assert that the snapshot is an official OpenSSL release.

## Local builds and tests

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
