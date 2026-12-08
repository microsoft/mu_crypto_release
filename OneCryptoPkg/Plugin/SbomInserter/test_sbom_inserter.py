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

from SbomInserter import SbomInserter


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
            ), patch("SbomInserter.subprocess.check_output", return_value=""):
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
            result = subprocess.CompletedProcess([], 0, stdout=remote)
            with self.subTest(remote=remote), patch.dict(
                os.environ, {}, clear=True
            ), patch("SbomInserter.subprocess.run", return_value=result), patch(
                "SbomInserter.subprocess.check_output", return_value=" m OpensslPkg/Library/OpensslLib/openssl\n"
            ), patch.object(SbomInserter, "get_commit_sha", return_value="local-sha"):
                with self.assertLogs(level="WARNING") if repository == "NOASSERTION" else nullcontext():
                    metadata = SbomInserter.get_build_metadata(Path("."), "development", "")
                self.assertEqual(metadata["supplier"], "NOASSERTION")
                self.assertEqual(metadata["repository"], repository)
                self.assertEqual(metadata["tracked_changes"], "true")
                self.assertEqual(metadata["build_url"], "NOASSERTION")
                self.assertNotIn("password", json.dumps(metadata))
                self.assertNotIn("secret", json.dumps(metadata))

    def test_missing_origin_is_explicit_but_git_errors_fail(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(
            SbomInserter, "get_commit_sha", return_value="local-sha"
        ), patch("SbomInserter.subprocess.check_output", return_value=""), patch(
            "SbomInserter.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, stdout=""),
        ), self.assertLogs(level="WARNING"):
            metadata = SbomInserter.get_build_metadata(Path("."), "development", "")
            self.assertEqual(metadata["repository"], "NOASSERTION")

        with patch.dict(os.environ, {}, clear=True), patch(
            "SbomInserter.subprocess.run",
            return_value=subprocess.CompletedProcess(["git"], 128, stderr="not a repository"),
        ), self.assertRaises(subprocess.CalledProcessError):
            SbomInserter.get_build_metadata(Path("."), "development", "")

    def test_serialized_warning_and_provenance_match_embedded_payload(self):
        upstream = "https://github.com/openssl/openssl"
        fork = "https://github.com/EntrustCorporation/openssl"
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
                    "OPENSSL_SOURCE_REPOSITORY": override,
                    "BUILD_METADATA": {
                        "release_channel": channel,
                        "release_tag": "v2.0.0-OneCrypto-PQC-Beta5",
                        "supplier": supplier,
                        "repository": "https://github.com/Flickdm/mu_crypto_release",
                        "revision": "actual-git-sha",
                        "tracked_changes": "false",
                        "build_url": "https://github.com/Flickdm/mu_crypto_release/actions/runs/123",
                    },
                }
                with patch.object(SbomInserter, "get_commit_sha", return_value="actual-git-sha"), patch.object(
                    SbomInserter, "get_openssl_version", return_value="4.0.0"
                ), patch.object(SbomInserter, "get_openssl_sha", return_value="openssl-sha"), patch.object(
                    SbomInserter, "get_openssl_branch", return_value="openssl-3.5"
                ), patch.object(
                    SbomInserter, "get_git_repository", side_effect=[origin, upstream]
                ), patch.object(
                    SbomInserter, "write_sbom_section"
                ) as insert:
                    SbomInserter.create_sbom(Path(tmp), efi, data)
                section = insert.call_args.args[1]
                _, header_size, payload_size, _, fmt, compression = struct.unpack_from("<BHIBBB", section)
                self.assertEqual((fmt, compression), (2, 2))
                embedded = lzma.decompress(section[header_size:header_size + payload_size])
                self.assertEqual(embedded, efi.with_suffix(".spdx.xml").read_bytes())
                document = json.loads(embedded)
                package, openssl = document["packages"]
                self.assertEqual(package.get("summary"), warning)
                self.assertEqual(package["comment"], f"onecrypto:release-channel={channel}")
                self.assertEqual(package["supplier"], supplier)
                self.assertEqual(package["originator"], "Organization: Microsoft Corporation")
                self.assertEqual(package["licenseDeclared"], "BSD-2-Clause-Patent")
                self.assertEqual(openssl["originator"], "Organization: The OpenSSL Project")
                self.assertEqual(openssl["licenseDeclared"], "Apache-2.0")
                self.assertEqual(openssl["sourceInfo"], "\n".join([
                    f"Repository: {override or origin}",
                    f"Repository basis: {'explicit build argument' if override else 'configured origin'}",
                    f"Configured origin: {origin}",
                    f"Declared repository: {upstream}",
                    "Revision: openssl-sha",
                    "Branch: openssl-3.5",
                ]))
                self.assertNotIn("summary", openssl)
                self.assertIn("Revision: actual-git-sha", package["sourceInfo"])
                self.assertIn("Release tag: v2.0.0-OneCrypto-PQC-Beta5", package["sourceInfo"])
                self.assertIn("Target: RELEASE", package["sourceInfo"])
                creators = ["Tool: uSWID"] + ([] if supplier == "NOASSERTION" else [supplier])
                self.assertEqual(document["creationInfo"]["creators"], creators)

    def test_invalid_openssl_source_override_fails_before_insertion(self):
        with patch.object(SbomInserter, "write_sbom_section") as insert:
            with self.assertLogs(level="WARNING"), self.assertRaisesRegex(ValueError, "OpenSSL source repository"):
                SbomInserter.create_sbom(Path("."), Path("driver.efi"), {
                    "OPENSSL_SOURCE_REPOSITORY": r"D:\private\openssl",
                })
            insert.assert_not_called()

    def test_openssl_branch_handles_detached_checkout_and_git_errors(self):
        for returncode, output, expected in (
            (0, "openssl-3.5\n", "openssl-3.5"),
            (1, "", "NOASSERTION"),
        ):
            with self.subTest(returncode=returncode), patch(
                "SbomInserter.subprocess.run",
                return_value=subprocess.CompletedProcess(["git"], returncode, stdout=output),
            ):
                self.assertEqual(SbomInserter.get_openssl_branch(Path(".")), expected)
        with patch(
            "SbomInserter.subprocess.run",
            return_value=subprocess.CompletedProcess(["git"], 128, stderr="not a repository"),
        ), self.assertRaises(subprocess.CalledProcessError):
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
