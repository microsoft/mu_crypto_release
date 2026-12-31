import json
import lzma
import os
from contextlib import nullcontext
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from git import Actor, GitCommandError, InvalidGitRepositoryError, Repo
from git.index.typ import BaseIndexEntry
from importlib.metadata import version
import sys

from SbomInserter import SbomInserter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "OneCryptoBundler"))
from OneCryptoBundler import get_file_layout


class SbomInserterTests(unittest.TestCase):
    def test_github_publisher_is_workflow_repository_owner(self):
        for owner, owner_type, supplier in (
            ("microsoft", "Organization", "Organization: Microsoft Corporation"),
            ("Flickdm", "User", "Person: Flickdm"),
            ("example", "Organization", "Organization: example"),
        ):
            with self.subTest(owner=owner), patch.dict(os.environ, {
                "GITHUB_ACTIONS": "true",
                "GITHUB_REPOSITORY": f"{owner}/mu_crypto_release",
                "GITHUB_SERVER_URL": "https://github.com",
                "GITHUB_RUN_ID": "123",
                "SBOM_OWNER_TYPE": owner_type,
            }, clear=True), patch.object(
                SbomInserter, "get_commit_sha", return_value="checked-out-merge-sha"
            ), patch("SbomInserter.Repo") as repo:
                repo.return_value.__enter__.return_value.is_dirty.return_value = False
                metadata = SbomInserter.get_build_metadata(Path("."), "beta", "v2.0.0-Beta5")
                self.assertEqual(metadata["supplier"], supplier)
                self.assertEqual(metadata["repository"], f"https://github.com/{owner}/mu_crypto_release")
                self.assertEqual(metadata["revision"], "checked-out-merge-sha")
                self.assertEqual(metadata["release_tag"], "v2.0.0-Beta5")
                self.assertEqual(metadata["build_url"],
                                 f"https://github.com/{owner}/mu_crypto_release/actions/runs/123")

    def test_local_origin_does_not_assert_publisher_or_leak_credentials(self):
        for remote, repository in (
            ("https://github.com/microsoft/mu_crypto_release.git",
             "https://github.com/microsoft/mu_crypto_release"),
            ("git@github.com:Flickdm/mu_crypto_release.git",
             "https://github.com/Flickdm/mu_crypto_release"),
            ("ssh://git@github.com/Flickdm/mu_crypto_release.git",
             "https://github.com/Flickdm/mu_crypto_release"),
            ("https://user:password@github.com/Flickdm/mu_crypto_release.git?token=secret",
             "https://github.com/Flickdm/mu_crypto_release"),
            (r"D:\private\mu_crypto_release", "NOASSERTION"),
        ):
            with self.subTest(remote=remote), tempfile.TemporaryDirectory() as tmp, patch.dict(
                os.environ, {"GITHUB_ACTIONS": "false"}
            ):
                with Repo.init(tmp) as repo:
                    source = Path(tmp) / "tracked.txt"
                    source.write_text("original")
                    repo.index.add(["tracked.txt"])
                    actor = Actor("Example", "example@example.com")
                    repo.index.commit("Fixture", author=actor, committer=actor)
                    repo.create_remote("origin", remote)
                    # The origin remains authoritative even if a different remote tracks the branch.
                    ref = repo.create_head("remote-fixture")
                    repo.create_remote("tracking", "https://github.com/other/project.git")
                    repo.git.update_ref("refs/remotes/tracking/remote-fixture", ref.commit.hexsha)
                    repo.head.reference.set_tracking_branch(repo.refs["tracking/remote-fixture"])
                    source.write_text("modified")
                with self.assertLogs(level="WARNING") if repository == "NOASSERTION" else nullcontext():
                    metadata = SbomInserter.get_build_metadata(Path(tmp), "development", "")
                self.assertEqual(metadata["supplier"], "NOASSERTION")
                self.assertEqual(metadata["repository"], repository)
                self.assertEqual(metadata["tracked_changes"], "true")
                self.assertEqual(metadata["build_url"], "NOASSERTION")
                self.assertNotIn("password", json.dumps(metadata))
                self.assertNotIn("secret", json.dumps(metadata))

    def test_missing_origin_is_explicit_but_git_errors_fail(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}):
            with Repo.init(tmp) as repo:
                actor = Actor("Example", "example@example.com")
                repo.index.commit("Fixture", author=actor, committer=actor)
                expected_sha = repo.head.commit.hexsha
            Path(tmp, "untracked.txt").write_text("ignored")
            with self.assertLogs(level="WARNING"):
                metadata = SbomInserter.get_build_metadata(Path(tmp), "development", "")
            self.assertEqual(metadata["repository"], "NOASSERTION")
            self.assertEqual(metadata["tracked_changes"], "false")
            self.assertEqual(metadata["revision"], expected_sha)
            with Repo(tmp) as repo:
                repo.create_remote("origin", "https://github.com/Contoso/project.git")
            self.assertEqual(SbomInserter.get_git_repository(Path(tmp)), "https://github.com/Contoso/project")
            invalid = Path(tmp) / "not-a-repository"
            invalid.mkdir()
            with self.assertRaises(InvalidGitRepositoryError):
                SbomInserter.get_git_repository(invalid)

        with patch("SbomInserter.repo_details", return_value={"Valid": False}), self.assertRaisesRegex(
            ValueError, "Invalid SBOM source Git repository"
        ):
            SbomInserter.get_commit_sha(Path("."))
        with patch("SbomInserter.repo_details", side_effect=GitCommandError("git", 128)), self.assertRaises(
            GitCommandError
        ):
            SbomInserter.get_commit_sha(Path("."))

    def test_tracked_submodule_changes_mark_parent_dirty(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}):
            root = Path(tmp)
            actor = Actor("Example", "example@example.com")
            with Repo.init(root) as parent:
                parent.create_remote("origin", "https://github.com/Contoso/project.git")
                with Repo.init(root / "dependency") as dependency:
                    tracked = root / "dependency" / "tracked.txt"
                    tracked.write_text("original")
                    dependency.index.add(["tracked.txt"])
                    dependency.index.commit("Dependency fixture", author=actor, committer=actor)
                    parent.index.add([BaseIndexEntry((0o160000, dependency.head.commit.binsha, 0, "dependency"))])
                (root / ".gitmodules").write_text(
                    '[submodule "dependency"]\n\tpath = dependency\n'
                    '\turl = https://github.com/Contoso/dependency.git\n'
                )
                parent.index.add([".gitmodules"])
                parent.index.commit("Parent fixture", author=actor, committer=actor)
            self.assertEqual(SbomInserter.get_build_metadata(root, "development", "")["tracked_changes"], "false")
            tracked.write_text("modified")
            self.assertEqual(SbomInserter.get_build_metadata(root, "development", "")["tracked_changes"], "true")

    def test_declared_submodule_url_is_separate_from_configured_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Repo.init(tmp) as repo:
                repo.create_remote("origin", "https://github.com/parent/project.git")
            Path(tmp, ".gitmodules").write_text(
                '[submodule "openssl"]\n'
                '\tpath = OpensslPkg/Library/OpensslLib/openssl\n'
                '\turl = git@github.com:Contoso/openssl.git\n'
            )
            with Repo(tmp) as repo:
                repo.index.add([".gitmodules"])
                actor = Actor("Example", "example@example.com")
                repo.index.commit("Fixture", author=actor, committer=actor)
            self.assertEqual(SbomInserter.get_git_repository(
                Path(tmp), "OpensslPkg/Library/OpensslLib/openssl"
            ), "https://github.com/Contoso/openssl")
            with self.assertLogs(level="WARNING"):
                self.assertEqual(SbomInserter.get_git_repository(Path(tmp), "missing"), "NOASSERTION")

    def test_serialized_warning_and_provenance_match_embedded_payload(self):
        upstream = "https://github.com/openssl/openssl"
        fork = "https://github.com/Contoso/openssl"
        for channel, supplier, warning, origin, override in (
            ("beta", "Person: Flickdm", "BETA BUILD - NOT FOR PRODUCTION USE", upstream, ""),
            ("beta", "Organization: Microsoft Corporation", "BETA BUILD - NOT FOR PRODUCTION USE", upstream, ""),
            ("development", "NOASSERTION", "DEVELOPMENT BUILD - NOT FOR PRODUCTION USE", upstream, ""),
            ("stable", "Organization: Microsoft Corporation", None, upstream, ""),
            ("beta", "Person: Flickdm", "BETA BUILD - NOT FOR PRODUCTION USE", fork, ""),
            ("beta", "Person: Flickdm", "BETA BUILD - NOT FOR PRODUCTION USE", upstream, fork),
            ("development", "NOASSERTION", "DEVELOPMENT BUILD - NOT FOR PRODUCTION USE", "NOASSERTION", ""),
        ):
            with self.subTest(channel=channel, origin=origin, override=override), tempfile.TemporaryDirectory() as tmp:
                efi = Path(tmp) / "OneCryptoBinStandaloneMm.efi"
                data = {
                    "ARCHITECTURE": "X64",
                    "TARGET": "RELEASE",
                    "GUID": "76ABA88D-9D16-49A2-AA3A-DB6112FAC5CC",
                    "EFI_NAME": efi.name,
                    "VERSION": "2.0.0",
                    "TOOL_CHAIN_TAG": "CLANGPDB",
                    "NON_ACCEL": "TRUE" if channel == "stable" else None,
                    "OPENSSL_SOURCE_REPOSITORY": override,
                    "RELEASE_CHANNEL": channel,
                    "RELEASE_TAG": "v2.0.0-OneCrypto-PQC-Beta5",
                }
                metadata = {
                        "release_channel": channel,
                        "release_tag": "v2.0.0-OneCrypto-PQC-Beta5" if supplier != "NOASSERTION" else "NOASSERTION",
                        "supplier": supplier,
                        "repository": "https://github.com/Flickdm/mu_crypto_release" if origin != "NOASSERTION" else "NOASSERTION",
                        "revision": "actual-git-sha",
                        "tracked_changes": "true" if override else "false",
                        "build_url": "https://github.com/Flickdm/mu_crypto_release/actions/runs/123" if supplier != "NOASSERTION" else "NOASSERTION",
                }
                with patch.object(SbomInserter, "get_commit_sha", return_value="actual-git-sha"), patch.object(
                    SbomInserter, "get_openssl_version", return_value="4.0.0"
                ), patch.object(SbomInserter, "get_openssl_sha", return_value="openssl-sha"), patch.object(
                    SbomInserter, "get_openssl_branch", return_value="openssl-3.5" if origin != "NOASSERTION" else "NOASSERTION"
                ), patch.object(
                    SbomInserter, "get_git_repository", side_effect=[origin, upstream]
                ), patch.object(
                    SbomInserter, "get_tracked_changes", return_value="true" if override else "false"
                ), patch.object(
                    SbomInserter, "get_build_metadata", return_value=metadata
                ) as collect_metadata, patch.object(
                    SbomInserter, "write_sbom_section"
                ) as insert:
                    SbomInserter.create_sbom(Path(tmp), efi, data)
                collect_metadata.assert_called_once_with(Path(tmp), channel, data["RELEASE_TAG"])
                section = insert.call_args.args[1]
                _, header_size, payload_size, _, fmt, compression = struct.unpack_from("<BHIBBB", section)
                self.assertEqual((fmt, compression), (1, 2))
                embedded = lzma.decompress(section[header_size:header_size + payload_size])
                self.assertEqual(embedded, efi.with_suffix(".cdx.json").read_bytes())
                self.assertFalse(efi.with_suffix(".spdx.xml").exists())
                document = json.loads(embedded)
                self.assertEqual(document["bomFormat"], "CycloneDX")
                self.assertEqual(document["specVersion"], "1.6")
                package = document["metadata"]["component"]
                openssl, = document["components"]
                properties = {item["name"]: item["value"] for item in package["properties"]}
                openssl_properties = {item["name"]: item["value"] for item in openssl["properties"]}
                self.assertEqual(package.get("description"), warning)
                self.assertEqual(properties["onecrypto:release-channel"], channel)
                self.assertEqual(package["manufacturer"]["name"], "Microsoft Corporation")
                self.assertEqual(package["licenses"][0]["license"]["id"], "BSD-2-Clause-Patent")
                self.assertEqual(openssl["manufacturer"]["name"], "The OpenSSL Project")
                self.assertEqual(openssl["licenses"][0]["license"]["id"], "Apache-2.0")
                self.assertNotIn("supplier", openssl)
                self.assertEqual(openssl_properties["onecrypto:source:revision"], "openssl-sha")
                self.assertEqual(openssl_properties["onecrypto:source:declared-repository"], upstream)
                self.assertEqual(openssl_properties["onecrypto:source:repository-basis"],
                                 "explicit build argument" if override else "configured origin")
                self.assertEqual(properties["onecrypto:source:revision"], "actual-git-sha")
                self.assertEqual(properties["onecrypto:build:target"], "RELEASE")
                self.assertEqual(properties["onecrypto:build:variant"],
                                 "non-accelerated" if channel == "stable" else "accelerated")
                for values in (properties, openssl_properties):
                    self.assertEqual(values["onecrypto:source:tracked-changes"], "true" if override else "false")
                if origin == "NOASSERTION":
                    self.assertNotIn("externalReferences", package)
                    self.assertNotIn("externalReferences", openssl)
                    self.assertNotIn("onecrypto:source:branch", openssl_properties)
                    self.assertNotIn("onecrypto:source:configured-origin", openssl_properties)
                else:
                    self.assertEqual(openssl["externalReferences"][0]["url"],
                                     f"{override or origin}/tree/openssl-sha")
                    self.assertEqual(package["externalReferences"][0]["url"],
                                     "https://github.com/Flickdm/mu_crypto_release/tree/actual-git-sha")
                    self.assertEqual(openssl_properties["onecrypto:source:configured-origin"], origin)
                    self.assertEqual(openssl_properties["onecrypto:source:branch"], "openssl-3.5")
                if supplier == "NOASSERTION":
                    self.assertNotIn("supplier", package)
                    self.assertNotIn("authors", document["metadata"])
                    self.assertNotIn("manufacturer", document["metadata"])
                    self.assertNotIn("onecrypto:source:release-tag", properties)
                    self.assertFalse(any(ref["type"] == "build-system"
                                         for ref in package.get("externalReferences", [])))
                else:
                    name = supplier.partition(": ")[2]
                    self.assertEqual(package["supplier"], {"name": name})
                    if supplier.startswith("Person: "):
                        self.assertEqual(document["metadata"]["authors"], [{"name": name}])
                    else:
                        self.assertEqual(document["metadata"]["manufacturer"], {"name": name})
                    self.assertEqual(properties["onecrypto:source:release-tag"], metadata["release_tag"])
                    self.assertEqual(package["externalReferences"][-1], {
                        "type": "build-system", "url": metadata["build_url"],
                    })
                self.assertEqual(document["dependencies"], [{
                    "ref": package["bom-ref"], "dependsOn": [openssl["bom-ref"]],
                }])
                self.assertEqual(document["metadata"]["tools"]["components"][0]["version"], version("uswid"))
                for component in (package, openssl):
                    self.assertNotIn("hashes", component)
                    self.assertNotIn("pedigree", component)
                    self.assertNotIn("modified", component)
                    for reference in component.get("externalReferences", []):
                        self.assertNotIn("hashes", reference)

    def test_build_variant_follows_dsc_non_accel_define(self):
        for value, variant in (
            (None, "accelerated"), ("", "accelerated"), ("FALSE", "accelerated"), ("0", "accelerated"),
            ("TRUE", "non-accelerated"), ("true", "non-accelerated"), (" 1 ", "non-accelerated"),
        ):
            with self.subTest(value=value):
                self.assertEqual(SbomInserter.get_build_variant(value), variant)

    def test_packaging_selects_cyclonedx_sidecars_for_each_binary(self):
        for arch in ("IA32", "X64", "AARCH64"):
            for target in ("DEBUG", "RELEASE"):
                with self.subTest(arch=arch, target=target):
                    layout = get_file_layout(".", arch, target, "CLANGPDB")
                    sidecars = [destination for _, destination in layout["BuildInfo"]
                                if destination.endswith(".cdx.json")]
                    binaries = [destination for _, destination in layout.get("OneCryptoBin", [])
                                if destination.endswith(".efi")]
                    self.assertEqual(sorted(sidecars),
                                     sorted(str(Path(name).with_suffix(".cdx.json")) for name in binaries))
                    self.assertFalse(any(destination.endswith(".spdx.xml")
                                         for _, destination in layout["BuildInfo"]))

    def test_x64_bundle_includes_native_dxe_pair_without_replacing_mm_loader(self):
        for target in ("DEBUG", "RELEASE"):
            with self.subTest(target=target):
                layout = get_file_layout(".", "X64", target, "CLANGPDB")
                extensions = (".inf", ".efi", ".depex", ".pdb") if target == "DEBUG" else (".inf", ".efi", ".depex")
                for folder, driver in (
                    ("OneCryptoBin", "OneCryptoBinDxe"),
                    ("OneCryptoLoaders", "OneCryptoLoaderDxeByProtocol"),
                    ("OneCryptoLoaders", "OneCryptoLoaderDxe"),
                ):
                    files = [Path(destination).suffix for source, destination in layout[folder]
                             if Path(destination).stem == driver and Path(source).name == destination]
                    self.assertCountEqual(files, extensions)

    def test_invalid_openssl_source_override_fails_before_insertion(self):
        with patch.object(SbomInserter, "write_sbom_section") as insert:
            with self.assertLogs(level="WARNING"), self.assertRaisesRegex(ValueError, "OpenSSL source repository"):
                SbomInserter.create_sbom(Path("."), Path("driver.efi"), {
                    "OPENSSL_SOURCE_REPOSITORY": r"D:\private\openssl",
                })
            insert.assert_not_called()

    def test_openssl_branch_handles_detached_checkout_and_git_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            submodule = Path(tmp) / "OpensslPkg" / "Library" / "OpensslLib" / "openssl"
            with Repo.init(submodule) as repo:
                actor = Actor("Example", "example@example.com")
                repo.index.commit("Fixture", author=actor, committer=actor)
                branch = repo.active_branch.name
                self.assertEqual(SbomInserter.get_openssl_branch(Path(tmp)), branch)
                repo.git.checkout("--detach")
                self.assertEqual(SbomInserter.get_openssl_branch(Path(tmp)), "NOASSERTION")
        with patch("SbomInserter.repo_details", return_value={"Valid": False}), self.assertRaises(ValueError):
            SbomInserter.get_openssl_branch(Path("."))

    def test_insertion_failure_propagates_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            efi = Path(tmp) / "driver.efi"
            efi.write_bytes(b"fixture")
            failure = subprocess.CalledProcessError(1, ["llvm-objcopy"])
            with patch("shutil.which", return_value="llvm-objcopy"), patch(
                "SbomInserter.subprocess.check_output", side_effect=failure
            ) as objcopy, self.assertRaises(subprocess.CalledProcessError) as raised:
                SbomInserter.write_sbom_section(efi, b"sbom")
            self.assertIs(raised.exception, failure)
            section_argument = objcopy.call_args.args[0][3]
            self.assertFalse(Path(section_argument.split("=", 1)[1]).exists())


if __name__ == "__main__":
    unittest.main()
