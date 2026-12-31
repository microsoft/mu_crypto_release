import os
import json
import logging
import re
import struct
import subprocess
import uswid
import lzma

from edk2toolext.environment.repo_resolver import repo_details
from edk2toolext.environment.plugintypes.uefi_helper_plugin import IUefiHelperPlugin
from git import Repo
from git.config import GitConfigParser
from pathlib import Path
from urllib.parse import urlsplit
from importlib.metadata import version


# EFI_ACPI_SBOM_TABLE_ENTRY constants
SBOM_REVISION           = 0x04
SBOM_FLAG_NONE          = 0x00
SBOM_FORMAT_COSWID      = 0x00
SBOM_FORMAT_CYCLONEDX   = 0x01
SBOM_FORMAT_SPDX        = 0x02
SBOM_FORMAT_VENDOR      = 0xFF
SBOM_COMPRESSION_NONE   = 0x00
SBOM_COMPRESSION_ZLIB   = 0x01
SBOM_COMPRESSION_LZMA   = 0x02
SBOM_COMPRESSION_VENDOR = 0xFF


class SbomInserter(IUefiHelperPlugin):
    
    def RegisterHelpers(self, obj):
        fp = os.path.abspath(__file__)
        obj.Register("create_sbom", self.create_sbom, fp)

    @staticmethod
    def normalize_repository(remote: str) -> str:
        """Normalize supported GitHub URLs without retaining credentials."""
        if remote.startswith("git@github.com:"):
            remote = "https://github.com/" + remote[len("git@github.com:"):]
        parsed = urlsplit(remote)
        path = parsed.path.removesuffix(".git").strip("/")
        if (parsed.scheme in ("https", "ssh") and parsed.hostname == "github.com"
                and re.fullmatch(r"[\w.-]+/[\w.-]+", path, flags=re.ASCII)):
            return f"https://github.com/{path}"
        logging.warning("SBOM source repository is unknown: unsupported GitHub URL")
        return "NOASSERTION"

    @staticmethod
    def get_git_repository(ws: Path, declared_submodule: str = "") -> str:
        """Read origin or a declared submodule URL without selecting a tracking remote."""
        with Repo(ws) as repo:
            if declared_submodule:
                remote = None
                with GitConfigParser(str(ws / ".gitmodules"), read_only=True) as config:
                    for section in config.sections():
                        if (config.has_option(section, "path")
                                and config.get_value(section, "path") == declared_submodule
                                and config.has_option(section, "url")):
                            remote = config.get_value(section, "url")
                            break
            else:
                remote = repo.remotes.origin.url if "origin" in repo.remotes else None
        if not remote:
            logging.warning("SBOM source repository is unknown: Git URL is not configured in %s", ws)
            return "NOASSERTION"
        return SbomInserter.normalize_repository(remote)

    @staticmethod
    def get_repo_details(ws: Path) -> dict:
        details = repo_details(ws)
        if not details["Valid"]:
            raise ValueError(f"Invalid SBOM source Git repository: {ws}")
        return details

    @staticmethod
    def get_build_metadata(ws: Path, release_channel: str, release_tag: str) -> dict[str, str]:
        """Resolve the publisher separately from the source repository."""
        if release_channel not in ("development", "beta", "stable"):
            raise ValueError(f"Unknown SBOM release channel: {release_channel}")

        supplier = "NOASSERTION"
        repository = "NOASSERTION"
        build_url = "NOASSERTION"
        if os.environ.get("GITHUB_ACTIONS") == "true":
            repository_name = os.environ["GITHUB_REPOSITORY"]
            if not re.fullmatch(r"[\w.-]+/[\w.-]+", repository_name, flags=re.ASCII):
                raise ValueError(f"Invalid GitHub repository: {repository_name}")
            owner = repository_name.split("/")[0]
            owner_type = os.environ["SBOM_OWNER_TYPE"]
            if owner_type not in ("User", "Organization"):
                raise ValueError(f"Unknown GitHub owner type: {owner_type}")
            if owner.casefold() == "microsoft" and owner_type == "Organization":
                supplier = "Organization: Microsoft Corporation"
            else:
                supplier = f"{'Person' if owner_type == 'User' else 'Organization'}: {owner}"
            server = os.environ["GITHUB_SERVER_URL"]
            repository = f"{server}/{repository_name}"
            build_url = f"{repository}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        else:
            repository = SbomInserter.get_git_repository(ws)

        return {
            "release_channel": release_channel,
            "release_tag": release_tag or "NOASSERTION",
            "supplier": supplier,
            "repository": repository,
            "revision": SbomInserter.get_commit_sha(ws),
            "tracked_changes": SbomInserter.get_tracked_changes(ws),
            "build_url": build_url,
        }

    @staticmethod
    def get_tracked_changes(ws: Path) -> str:
        # repo_details["Dirty"] includes untracked files; SBOM provenance intentionally does not.
        with Repo(ws) as repo:
            return str(repo.is_dirty(untracked_files=False)).lower()
    
    @staticmethod
    def get_build_variant(non_accel) -> str:
        """Map the NON_ACCEL define to the OpenSSL library variant selected by OneCryptoPkg.dsc."""
        # Matches EDK2 boolean expression forms for `$(NON_ACCEL) == TRUE`.
        if str(non_accel or "").strip().upper() in ("TRUE", "1"):
            return "non-accelerated"
        return "accelerated"

    @staticmethod    
    def create_sbom(ws: Path, efi_file: Path, sbom_data: dict):
        """Creates an SBOM for the given OneCryptoBin EFI File.
        
        CycloneDX JSON is compressed with LZMA and inserted into the EFI file in a
        `.sbom` section. The same JSON is emitted as a `.cdx.json` sidecar.
        
        Args:
            ws (Path): The workspace path.
            efi_file (Path): The path to the OneCryptoBin EFI file.
            sbom_data (dict): A dictionary containing the following keys:
                - "ARCHITECTURE": The architecture of the build (e.g., "X64", "AARCH64").
                - "TARGET": The build target (e.g., "DEBUG", "RELEASE").
                - "GUID": The GUID of the OneCrypto Binary EFI file.
                - "EFI_NAME": The name of the OneCrypto Binary EFI file.
                - "VERSION": The current One Crypto Version.
                - "TOOL_CHAIN_TAG": The toolchain tag used for the build (e.g., "CLANGPDB").
                - "NON_ACCEL": Optional NON_ACCEL build define passed to OneCryptoPkg.dsc.
                - "RELEASE_CHANNEL": development, beta, or stable (default: development).
                - "RELEASE_TAG": Optional original release tag.
                - "OPENSSL_SOURCE_REPOSITORY": Optional explicit OpenSSL source GitHub URL.
        """
        document = SbomInserter.build_document(ws, sbom_data)
        b = json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")
        compressed = lzma.compress(b)
        sbom_table_entry = SbomInserter.build_sbom_table_entry(
            payload=compressed,
            fmt=SBOM_FORMAT_CYCLONEDX,
            compression=SBOM_COMPRESSION_LZMA,
        )
        SbomInserter.write_sbom_section(efi_file, sbom_table_entry)
        Path(efi_file).with_suffix(".cdx.json").write_bytes(b)

    @staticmethod
    def build_document(ws: Path, sbom_data: dict) -> dict:
        """Build and enrich the CycloneDX document independently of EFI insertion."""
        source_repository = sbom_data.get("OPENSSL_SOURCE_REPOSITORY", "")
        if source_repository:
            source_repository = SbomInserter.normalize_repository(source_repository)
            if source_repository == "NOASSERTION":
                raise ValueError("OpenSSL source repository must be a supported GitHub URL")
        container = SbomInserter.build_sbom(ws, sbom_data)

        metadata = SbomInserter.get_build_metadata(
            ws, sbom_data.get("RELEASE_CHANNEL", "development"), sbom_data.get("RELEASE_TAG", "")
        )
        document = json.loads(uswid.uSwidFormatCycloneDX().save(container))
        document["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json"
        package = next(pkg for pkg in document["components"]
                       if pkg["bom-ref"] == sbom_data["GUID"].lower())
        openssl_component = next(component for component in container if component.product == "OpenSSL")
        openssl_package = next(pkg for pkg in document["components"]
                               if pkg["bom-ref"] == openssl_component.tag_id)

        # uswid 0.6.0 maps editions to invalid VCS hashes and authorship to supplier.
        for component in (package, openssl_package):
            component.pop("externalReferences", None)
            component.pop("properties", None)
            component.pop("publisher", None)
            component.pop("authors", None)
            manufacturer = component.pop("supplier")
            manufacturer["url"] = [f"https://{url}/" for url in manufacturer["url"]]
            component["manufacturer"] = manufacturer

        package["name"] = "OneCrypto"
        channel = metadata["release_channel"]
        if channel != "stable":
            package["description"] = f"{channel.upper()} BUILD - NOT FOR PRODUCTION USE"
        SbomInserter.set_source_provenance(
            package, metadata["repository"], metadata["revision"], metadata["tracked_changes"]
        )
        package["properties"].extend(
            {"name": name, "value": value} for name, value in {
                "onecrypto:release-channel": channel,
                "onecrypto:source:release-tag": metadata["release_tag"],
                "onecrypto:build:efi": sbom_data["EFI_NAME"],
                "onecrypto:build:architecture": sbom_data["ARCHITECTURE"],
                "onecrypto:build:target": sbom_data["TARGET"],
                "onecrypto:build:toolchain": sbom_data["TOOL_CHAIN_TAG"],
                "onecrypto:build:variant": SbomInserter.get_build_variant(sbom_data.get("NON_ACCEL")),
            }.items() if value != "NOASSERTION"
        )
        if metadata["build_url"] != "NOASSERTION":
            package.setdefault("externalReferences", []).append({
                "type": "build-system", "url": metadata["build_url"],
            })

        bom_metadata = document["metadata"]
        bom_metadata["component"] = package
        bom_metadata["tools"] = {"components": [
            {"type": "application", "name": "uSWID", "version": version("uswid")},
            {"type": "application", "name": "OneCrypto SbomInserter"},
        ]}
        bom_metadata["licenses"] = [{"license": {"id": "CC0-1.0"}}]
        if metadata["supplier"] != "NOASSERTION":
            kind, _, name = metadata["supplier"].partition(": ")
            supplier = {"name": name}
            package["supplier"] = supplier
            if kind == "Person":
                bom_metadata["authors"] = [supplier]
            else:
                bom_metadata["manufacturer"] = supplier

        submodule = ws / "OpensslPkg" / "Library" / "OpensslLib" / "openssl"
        origin = SbomInserter.get_git_repository(submodule)
        declared = SbomInserter.get_git_repository(
            ws, "OpensslPkg/Library/OpensslLib/openssl"
        )
        repository = origin
        basis = "configured origin"
        if source_repository:
            repository = source_repository
            basis = "explicit build argument"
        SbomInserter.set_source_provenance(
            openssl_package, repository, openssl_component.colloquial_version,
            SbomInserter.get_tracked_changes(submodule)
        )
        openssl_package["properties"].extend(
            {"name": name, "value": value} for name, value in {
                "onecrypto:source:repository-basis": basis,
                "onecrypto:source:configured-origin": origin,
                "onecrypto:source:declared-repository": declared,
                "onecrypto:source:branch": SbomInserter.get_openssl_branch(ws),
            }.items() if value != "NOASSERTION"
        )
        # Compiler tools are not runtime dependencies, and OpenSSL does not depend on OneCrypto.
        document["components"] = [openssl_package]
        document["dependencies"] = [{
            "ref": package["bom-ref"], "dependsOn": [openssl_package["bom-ref"]],
        }]
        return document

    @staticmethod
    def set_source_provenance(component: dict, repository: str, revision: str, tracked_changes: str):
        """Record the checked-out baseline without inventing pedigree or artifact hashes."""
        component["properties"] = [
            {"name": "onecrypto:source:revision", "value": revision},
            {"name": "onecrypto:source:tracked-changes", "value": tracked_changes},
        ]
        if repository != "NOASSERTION":
            component["externalReferences"] = [{
                "type": "vcs", "url": f"{repository}/tree/{revision}",
                "comment": "Checked-out source baseline; excludes uncommitted changes.",
            }]
    
    @staticmethod
    def build_sbom(ws: Path, sbom_data: dict) -> uswid.uSwidContainer:
        """Builds a SBOM container for OneCrypto and OpenSSL components.
        
        Args:
            ws (Path): The workspace path.
            sbom_data (dict): A dictionary containing the following keys:
                - "ARCHITECTURE": The architecture of the build (e.g., "X64", "AARCH64").
                - "TARGET": The build target (e.g., "DEBUG", "RELEASE").
                - "GUID": The GUID of the OneCrypto Binary EFI file.
                - "EFI_NAME": The name of the OneCrypto Binary EFI file.
                - "VERSION": The current One Crypto Version.
                - "TOOL_CHAIN_TAG": The toolchain tag used for the build (e.g., "CLANGPDB").
        """
        compiler_link = SbomInserter.build_compiler_link(sbom_data)
        
        openssl_component, openssl_link = SbomInserter.build_openssl_component(
            ws,
            sbom_data,
            compiler_link,
        )
        
        one_crypto_component, one_crypto_link = SbomInserter.build_one_crypto_component(
            ws,
            sbom_data,
            compiler_link,
        )
        
        openssl_component.add_link(one_crypto_link)
        one_crypto_component.add_link(openssl_link)
        
        container = uswid.uSwidContainer([one_crypto_component, openssl_component])
        container.depsolve()
        
        return container

    @staticmethod
    def build_openssl_component(ws: Path, lookup: dict, compiler: uswid.uSwidLink) -> tuple[uswid.uSwidComponent, uswid.uSwidLink]:
        """Builds a SBOM component for OpenSSL and a link attribute for self-referencing inside the SBOM.
        
        Args:
            lookup (dict): A dictionary containing the following keys:
                - "ARCHITECTURE": The architecture of the build (e.g., "X64", "AARCH64").
                - "TARGET": The build target (e.g., "DEBUG", "RELEASE").
            compiler (uswid.uSwidLink): A uSwidLink object representing the compiler used for the build.
        """
        # This UUID is only used to associate components together.
        TAG_ID = "e2aeed23-3824-45ad-9043-a5237e1131c2".lower()
        
        architecture = lookup["ARCHITECTURE"]
        target = lookup["TARGET"]
        
        openssl_version = SbomInserter.get_openssl_version(ws)
        colloquial_version = SbomInserter.get_openssl_sha(ws)

        openssl_entity = uswid.uSwidEntity(
            name = "The OpenSSL Project",
            regid = "openssl.org",
            roles = [
                uswid.uSwidEntityRole.DISTRIBUTOR, 
                uswid.uSwidEntityRole.MAINTAINER, 
                uswid.uSwidEntityRole.SOFTWARE_CREATOR
            ]
        )
        
        openssl_license = uswid.uSwidLink(
            rel=uswid.uSwidLinkRel.LICENSE,
            spdx_id="Apache-2.0",
        )
        
        openssl_library_link = uswid.uSwidLink(
            href=f"uswid:{TAG_ID}",
            rel=uswid.uSwidLinkRel.COMPONENT,
        )
        
        component = uswid.uSwidComponent(
            tag_id=TAG_ID,
            tag_version=1,
            software_name="OpenSSL",
            software_version=openssl_version
        )
        
        component.add_entity(openssl_entity)
        component.add_link(openssl_license)
        component.add_link(compiler)
        component.colloquial_version = colloquial_version
        component.product = "OpenSSL"
        component.type = uswid.uSwidComponentType.LIBRARY
        component.cpe = f"cpe:2.3:a:openssl:openssl:{openssl_version}:*:*:*:*:*:*:*"
        component.version_scheme = uswid.uSwidVersionScheme.SEMVER
        component.edition = f"{architecture}-{target}"
        
        return component, openssl_library_link

    @staticmethod
    def get_openssl_version(ws: Path) -> str:
        # Read the OpenSSL version from VERSION.dat in the OpenSSL submodule
        # and assemble a semver-style version string.
        version_dat = ws / "OpensslPkg" / "Library" / "OpensslLib" / "openssl" / "VERSION.dat"

        fields: dict[str, str] = {}
        for line in version_dat.read_text().splitlines():
            line = line.strip()
            if not line or "=" not in line:
                continue
            key, _, value = line.partition("=")
            fields[key.strip()] = value.strip().strip('"')

        version = f"{fields['MAJOR']}.{fields['MINOR']}.{fields['PATCH']}"
        if fields.get("PRE_RELEASE_TAG"):
            version += f"-{fields['PRE_RELEASE_TAG']}"
        if fields.get("BUILD_METADATA"):
            version += f"+{fields['BUILD_METADATA']}"
        return version

    @staticmethod
    def get_openssl_sha(ws: Path) -> str:
        """Reads the OpenSSL commit SHA from the git submodule."""
        submodule = ws / "OpensslPkg" / "Library" / "OpensslLib" / "openssl"
        return SbomInserter.get_commit_sha(submodule)

    @staticmethod
    def get_openssl_branch(ws: Path) -> str:
        """Report detached checkouts without guessing a branch from containing refs."""
        submodule = ws / "OpensslPkg" / "Library" / "OpensslLib" / "openssl"
        branch = SbomInserter.get_repo_details(submodule)["Branch"]
        return branch if branch and branch != "HEAD" else "NOASSERTION"

    @staticmethod
    def build_one_crypto_component(ws: Path, lookup: dict, compiler: uswid.uSwidLink) -> tuple[uswid.uSwidComponent, uswid.uSwidLink]:
        """Builds a SBOM component for OneCrypto and a link attribute for self-referencing inside the SBOM.
        
        Args:
            lookup (dict): A dictionary containing the following keys:
                - "ARCHITECTURE": The architecture of the build (e.g., "X64", "AARCH64").
                - "TARGET": The build target (e.g., "DEBUG", "RELEASE").
                - "GUID": The GUID of the OneCrypto Binary EFI file.
                - "EFI_NAME": The name of the OneCrypto Binary EFI file.
                - "VERSION": The current One Crypto Version.
            compiler (uswid.uSwidLink): A uSwidLink object representing the compiler used for the build.
        """
        architecture = lookup["ARCHITECTURE"]
        target = lookup["TARGET"]
        tag_id = lookup["GUID"].lower()
        software_name = lookup["EFI_NAME"]
        software_version = lookup["VERSION"]
        colloquial_version = SbomInserter.get_commit_sha(ws)
        
        phase = ""
        if "Standalone" in software_name:
            phase = "STANDALONE_MM"
        elif "Supv" in software_name:
            phase = "SUPV_MM"
        elif "Dxe" in software_name:
            phase = "DXE"
        else:
            raise ValueError(f"Unknown OneCrypto phase in software name: {software_name}")

        edition = f"{phase}-{architecture}-{target}"

        microsoft_entity = uswid.uSwidEntity(
            name = "Microsoft Corporation",
            regid = "microsoft.com",
            roles = [
                uswid.uSwidEntityRole.SOFTWARE_CREATOR
            ]
        )
        
        microsoft_license = uswid.uSwidLink(
            rel=uswid.uSwidLinkRel.LICENSE,
            spdx_id="BSD-2-Clause-Patent",
        )
        
        onecrypto_component_link = uswid.uSwidLink(
            href=f"uswid:{tag_id}",
            rel=uswid.uSwidLinkRel.COMPONENT,
        )
        
        component = uswid.uSwidComponent(
            tag_id,
            tag_version=1,
            software_name=software_name,
            software_version=software_version,
        )
        
        component.add_entity(microsoft_entity)
        component.add_link(microsoft_license)
        component.add_link(compiler)
        component.colloquial_version = colloquial_version
        component.product = "OneCrypto"
        component.version_scheme = uswid.uSwidVersionScheme.SEMVER
        component.edition = edition
        
        return component, onecrypto_component_link

    @staticmethod
    def build_compiler_link(sbom_data: dict) -> uswid.uSwidLink:
        """Builds a SBOM link for the compiler used in the build.
        
        Args:
            sbom_data (dict): A dictionary containing the following keys:
                - "TOOL_CHAIN_TAG": The toolchain tag used for the build (e.g., "CLANGPDB").
        """
        toolchain_tag = sbom_data["TOOL_CHAIN_TAG"]
        
        href = ""
        if "VS" in toolchain_tag:
            href = "https://visualstudio.microsoft.com/"
        elif "CLANG" in toolchain_tag:
            href = "https://clang.llvm.org/"
        elif "GCC" in toolchain_tag:
            href = "https://gcc.gnu.org/"
        else:
            raise ValueError(f"Unknown toolchain tag: {toolchain_tag}")
        
        
        return uswid.uSwidLink(
            href=f"{href}",
            rel=uswid.uSwidLinkRel.COMPILER,
        )

    @staticmethod
    def get_commit_sha(ws: Path) -> str:
        """Read the checked-out commit from a validated Git repository."""
        return SbomInserter.get_repo_details(ws)["Head"]["HexSha"]

    @staticmethod
    def build_sbom_table_entry(payload: bytes, fmt: int, compression: int, flags: int = 0x00) -> bytes:
        """Prepend the EFI_ACPI_SBOM_TABLE_ENTRY header to the payload bytes.

        Header layout (little-endian, packed):
            UINT8  Revision
            UINT16 HeaderLength
            UINT32 PayloadLength
            UINT8  Flags
            UINT8  Format
            UINT8  Compression
        """
        header_struct = struct.Struct("<BHIBBB")
        header = header_struct.pack(
            SBOM_REVISION,
            header_struct.size,
            len(payload),
            flags,
            fmt,
            compression,
        )
        return header + payload

    @staticmethod
    def write_sbom_section(efi_file: Path, sbom_bytes: bytes) -> None:
        """Insert (or replace) a `.sbom` PE section in `efi_file` using llvm-objcopy/objcopy.

        Mirrors uswid's _save_efi_objcopy approach: write the payload to a
        temporary file, then invoke objcopy to remove any existing `.sbom`
        section and add the new one with read-only data flags.
        """
        import shutil
        import tempfile

        efi_file = Path(efi_file)
        if not efi_file.is_file():
            raise FileNotFoundError(f"EFI file not found: {efi_file}")

        objcopy = shutil.which("llvm-objcopy") or shutil.which("objcopy")
        if not objcopy:
            raise RuntimeError("Neither llvm-objcopy nor objcopy was found on PATH")

        with tempfile.NamedTemporaryFile(suffix=".sbom", delete=False) as tmp:
            tmp.write(sbom_bytes)
            tmp_path = tmp.name

        try:
            subprocess.check_output([
                objcopy,
                "--remove-section=.sbom",
                "--add-section",
                f".sbom={tmp_path}",
                "--set-section-flags",
                ".sbom=contents,alloc,load,readonly,data",
                str(efi_file),
            ])
        finally:
            os.unlink(tmp_path)

        logging.info("Inserted .sbom section (%d bytes) into %s", len(sbom_bytes), efi_file)
