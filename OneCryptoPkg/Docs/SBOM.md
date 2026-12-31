# SBOM build identity and release channels

## Format and packaging

Each OneCrypto Bin EFI contains an LZMA-compressed CycloneDX 1.6 JSON document
in its `.sbom` section. The same uncompressed document is packaged under
`BuildInfo` with a `.cdx.json` suffix. Loader drivers do not receive an SBOM.

This change intentionally changes the embedded format identifier
from SPDX (`2`) to CycloneDX (`1`) and replaces the old `.spdx.xml` sidecar
filenames. Consumers must select the parser using the embedded format identifier
and update sidecar discovery. SPDX-only consumers are not compatible.

The EFI is the primary component in `metadata.component`. OpenSSL is listed
in `components`, with a dependency from OneCrypto to OpenSSL. This is not a
complete inventory of all linked code or OpenSSL's transitive dependencies;
missing dependency entries do not assert that a component is dependency-free.
The compiler is build information, not a runtime dependency.

## Release channels

GitHub release builds use the release's **pre-release** setting:

| Build | Channel | OneCrypto component description |
| ------- | --------- | --------------------------- |
| GitHub pre-release | `beta` | `BETA BUILD - NOT FOR PRODUCTION USE` |
| GitHub non-pre-release release | `stable` | No non-production warning |
| PR, push, manual workflow, or local build | `development` | `DEVELOPMENT BUILD - NOT FOR PRODUCTION USE` |

The component's `properties` records `onecrypto:release-channel=<channel>`
as a name/value pair.
`DEBUG`/`RELEASE` are compiler configurations, not release channels. A stable
channel is not a certification of production suitability.

## Publisher identity and source provenance

The OneCrypto component `supplier` and BOM creator identify the GitHub
repository owner running the workflow: Microsoft Corporation for the
`microsoft` organization, or the fork owner for a fork (for example,
`{"name": "Example"}`). The BOM creator is recorded in `metadata.manufacturer`
for an organization or `metadata.authors` for an individual. Microsoft remains
the upstream OneCrypto `manufacturer`; OpenSSL's manufacturer remains
The OpenSSL Project, and license declarations are unchanged. These manufacturer
fields preserve upstream attribution, not an assertion that upstream built
this binary. For PR builds,
the supplier is the workflow repository owner, not the PR author.

Local builds omit the unknown `supplier` and BOM creator identity and identify
the generators in `metadata.tools.components`. A local Git remote is source
provenance, not proof of
who built the binary. GitHub HTTPS and SSH origins are normalized to an
HTTPS repository URL without credentials or query parameters; missing or
unsupported origins are omitted from repository references with a warning.

Native `externalReferences` of type `vcs` link to the source repository at
the actual checked-out commit. A reference of type `build-system` links to
the GitHub run when available. Namespaced `properties` retain the commit SHA,
tracked-change status, release tag, EFI filename, architecture, target,
toolchain, and OpenSSL library variant. Untracked files are not included in
the dirty check. These are
informational claims, not signed build attestations.

The OpenSSL component records its configured origin and
the repository declared in `.gitmodules`, plus its exact submodule commit
and checked-out branch. URLs use the same sanitization as local OneCrypto
origins. Missing or unsupported URLs are omitted, not inferred from
the parent repository owner. A detached checkout, including the normal pinned
submodule checkout in CI, omits the unknown branch; branches containing
that commit are not used to guess an originating branch.

The OpenSSL VCS reference defaults to its configured origin, with
`onecrypto:source:repository-basis` set to `configured origin`.
This records configuration, not proof
that a commit originated in that repository. Fetching a fork commit through
an upstream PR ref does not necessarily change either origin or `.gitmodules`.
For that case, pass `--openssl-source-repository <GitHub URL>` to identify the
known fork explicitly. The SBOM sets `onecrypto:source:repository-basis` to
`explicit build argument` and retains both configured and declared URLs for comparison.
Invalid explicit URLs fail the build rather than silently losing provenance.
The release workflow accepts the same override through the repository
Actions variable `OPENSSL_SOURCE_REPOSITORY`; leave it unset for normal builds.

### Native fields and build properties

Use native CycloneDX fields where their meaning fits. The
[`properties` extension point](https://cyclonedx.org/docs/1.6/json/) is the
standard mechanism for additional name/value metadata. Names beginning
`onecrypto:` below are project conventions, not standardized CycloneDX names.
Values are strings, including `"true"` and `"false"`. Unknown optional values
are omitted; SPDX's special `NOASSERTION` value is not used as a CycloneDX
supplier, URL, or placeholder property.

| Component | Field or property | Meaning |
| ----------- | ------------------- | --------- |
| Both | `externalReferences[type=vcs].url` | Repository snapshot URL pinned to the checked-out commit |
| Both | `onecrypto:source:revision` | Full checked-out Git commit, also retained separately for machine access |
| Both | `onecrypto:source:tracked-changes` | Tracked files or submodules have local changes; excludes untracked files |
| OneCrypto | `onecrypto:release-channel` | `development`, `beta`, or `stable` |
| OneCrypto | `onecrypto:source:release-tag` | Original release tag, when supplied |
| OneCrypto | `externalReferences[type=build-system].url` | GitHub Actions run URL, when available |
| OneCrypto | `onecrypto:build:efi` | Binary described by this SBOM |
| OneCrypto | `onecrypto:build:architecture` | Target CPU architecture |
| OneCrypto | `onecrypto:build:target` | Compiler configuration: `DEBUG` or `RELEASE`, not release channel |
| OneCrypto | `onecrypto:build:toolchain` | Selected build toolchain, not a measured compiler version |
| OneCrypto | `onecrypto:build:variant` | `accelerated` (assembly-optimized OpenSSL) or `non-accelerated` (pure C, `NON_ACCEL=TRUE`) |
| OpenSSL | `onecrypto:source:repository-basis` | `configured origin` or `explicit build argument` |
| OpenSSL | `onecrypto:source:configured-origin` | OpenSSL checkout's Git origin |
| OpenSSL | `onecrypto:source:declared-repository` | OpenSSL URL declared in `.gitmodules` |
| OpenSSL | `onecrypto:source:branch` | Checked-out branch; omitted for detached HEAD |

`version` identifies the software version; the source revision identifies the
exact snapshot, including fork or development commits. The VCS URL identifies
only that committed baseline: local changes are not recoverable from it.
Tracked-change status is measured during SBOM generation, not an attestation
of a reproducible build.

[`pedigree.commits` and `pedigree.patches`](https://cyclonedx.org/use-cases/pedigree/)
describe changes relative to an ancestor or variant. A checked-out HEAD alone
does not establish that history, so it is not emitted as pedigree.
The deprecated `modified` field describes derivation from an original component,
not Git working-tree status. Neither field is used as a dirty flag.
Git commit IDs are not checksums of the compiled EFI and are not placed in
component `hashes`. Hashing an EFI containing its own SBOM would also require
an explicitly defined self-reference exclusion scheme; no such hash is claimed.

### Edge case: fetching fork code without updating origin

Normal builds detect the configured OpenSSL origin automatically; no source
override is needed when it points to the intended fork. When changing the
submodule URL in `.gitmodules`, also synchronize the checkout configuration
with `git submodule sync` and ensure the submodule's origin uses that URL.

However, these illustrative commands, run inside the OpenSSL submodule,
check out fork code without changing origin or `.gitmodules`:

```shell
git fetch https://github.com/Contoso/openssl.git some-branch
git checkout --detach FETCH_HEAD
```

Fetching an upstream pull-request ref can produce the same mismatch. Committing
the updated submodule pointer in the parent repository records only the commit
SHA, not the URL used to fetch it. A fresh CI checkout therefore cannot recover
the fork URL from that pointer.

`FETCH_HEAD` may temporarily identify the fetched URL, and reflogs may contain
related activity, but subsequent fetches normally overwrite `FETCH_HEAD`,
reflogs expire, and neither is transferred to a fresh clone. The SBOM does not
use these transient clues to infer a source repository.

If the configured origin must remain upstream, identify the known fork with
`--openssl-source-repository https://github.com/Contoso/openssl` (fictional
example), or set `OPENSSL_SOURCE_REPOSITORY` for GitHub Actions. Otherwise,
the SBOM records a snapshot URL under the configured upstream repository and
the actual checked-out commit; that URL might not resolve in that repository.
`onecrypto:source:repository-basis` distinguishes the automatic configuration
value from an explicit override; neither proves historical commit ownership.
A detached checkout still omits the unknown branch. This does not change upstream
OpenSSL authorship or assert that the snapshot is an official OpenSSL release.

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
