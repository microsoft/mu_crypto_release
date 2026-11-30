import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import release_notes as notes


ROOT = Path(__file__).resolve().parents[2]


def load_plugin(name):
    path = ROOT / "OneCryptoPkg" / "Plugin" / name / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def metadata():
    return {
        "release_tag": "v1.2.3-beta.1",
        "components": {
            name: {"version": version, "commit": char * 40}
            for name, version, char in (
                ("OneCrypto", "1.2.3", "a"), ("OneCrypto protocol", "1.1", "b"),
                ("OpenSSL", "4.1.0", "c"), ("Mbed TLS", "3.6.5", "d"),
            )
        },
    }


class ReleaseNotesTests(unittest.TestCase):
    def test_metadata_requires_matching_variants_tag_and_source(self):
        manifest = metadata()
        self.assertEqual(
            notes.validate_metadata([manifest, copy.deepcopy(manifest)], manifest["release_tag"], "a" * 40),
            manifest["components"],
        )
        other = copy.deepcopy(manifest)
        other["components"]["OpenSSL"]["version"] = "4.0.0"
        for manifests, tag, commit in (
            ([manifest, other], manifest["release_tag"], "a" * 40),
            ([manifest, manifest], "v1.2.3", "a" * 40),
            ([manifest, manifest], manifest["release_tag"], "b" * 40),
        ):
            with self.subTest(tag=tag, commit=commit), self.assertRaises(ValueError):
                notes.validate_metadata(manifests, tag, commit)

    def test_summary_prioritizes_bounds_and_uses_release_note(self):
        prs = [
            {"number": n, "title": f"Change {n}", "labels": [], "body": "",
             "merged_at": "2026-11-30", "html_url": f"https://github.com/test/repo/pull/{n}"}
            for n in range(1, 9)
        ]
        prs[7].update(
            labels=[{"name": "impact:security"}],
            body="## Release note\nFix verification.\n\n## Tests\nNot part of summary.",
        )
        prs[0]["labels"] = [{"name": "type:file-sync"}]
        result = notes.summary(prs)
        self.assertEqual(len(result.splitlines()), 5)
        self.assertTrue(result.startswith("- Fix verification. ([#8]"))
        self.assertNotIn("Not part", result)
        self.assertNotIn("Change 1 ", result)
        prs[7]["body"] = "## Release note\n" + "x" * 500
        self.assertLessEqual(len(notes.summary(prs).splitlines()[0].split(" ([#")[0]), 242)

    def test_update_preserves_manual_text_and_is_idempotent(self):
        section = notes.render(metadata()["components"], "v1.2.3-beta.1", [])
        original = "Manual introduction\n\n## What's Changed\nDetails"
        updated = notes.update_body(original, section)
        self.assertTrue(updated.endswith(original))
        self.assertEqual(notes.update_body(updated, section), updated)
        self.assertEqual(len([line for line in section.splitlines() if line.startswith("| ")]), 5)
        for body in (notes.START, notes.END, notes.END + notes.START, notes.START * 2 + notes.END):
            with self.subTest(body=body), self.assertRaises(ValueError):
                notes.update_body(body, section)

    def test_preview_never_updates_release(self):
        manifest = metadata()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "metadata.json"
            path.write_text(json.dumps(manifest))
            output = Path(directory) / "notes.md"
            args = ["release_notes.py", "--metadata", str(path), str(path),
                    "--tag", manifest["release_tag"], "--commit", "a" * 40,
                    "--previous-tag", "v1.2.2", "--output", str(output)]
            with patch("sys.argv", args), patch.dict(os.environ, GITHUB_REPOSITORY="test/repo"):
                with patch.object(notes, "gh", return_value={"body": ""}) as api:
                    notes.main()
            api.assert_called_once_with(
                "repos/test/repo/releases/generate-notes",
                payload={"tag_name": manifest["release_tag"], "target_commitish": "a" * 40,
                         "previous_tag_name": "v1.2.2"},
            )
            self.assertIn("## TL;DR", output.read_text())

    def test_publish_updates_only_marked_section(self):
        manifest = metadata()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "metadata.json"
            path.write_text(json.dumps(manifest))
            args = ["release_notes.py", "--metadata", str(path), str(path),
                    "--tag", manifest["release_tag"], "--commit", "a" * 40,
                    "--output", str(Path(directory) / "notes.md"), "--publish"]
            original = "Manual notes\n\n## What's Changed\nDetails"
            with patch("sys.argv", args), patch.dict(os.environ, GITHUB_REPOSITORY="test/repo"):
                with patch.object(notes, "gh", side_effect=[
                    {"body": ""}, {"id": 123, "body": original}, {},
                ]) as api:
                    notes.main()
            self.assertEqual(api.call_args.args, ("repos/test/repo/releases/123", "--method", "PATCH"))
            self.assertTrue(api.call_args.kwargs["payload"]["body"].endswith(original))


class BuildMetadataTests(unittest.TestCase):
    def test_collects_versions_from_build_inputs_and_rejects_missing_define(self):
        plugin = load_plugin("SbomInserter")
        with tempfile.TemporaryDirectory() as directory:
            ws = Path(directory)
            files = {
                "OpensslPkg/Library/OpensslLib/openssl/VERSION.dat":
                    "MAJOR=4\nMINOR=1\nPATCH=0\nPRE_RELEASE_TAG=beta1\n",
                "MbedTlsPkg/Library/MbedTlsLib/mbedtls/include/mbedtls/build_info.h":
                    '#define MBEDTLS_VERSION_STRING "3.6.5"\n',
                "MU_BASECORE/CryptoPkg/Include/Protocol/OneCrypto.h":
                    "#define ONE_CRYPTO_VERSION_MAJOR 1ULL\n#define ONE_CRYPTO_VERSION_MINOR 1ULL\n",
            }
            for name, content in files.items():
                path = ws / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            with patch.object(plugin.subprocess, "check_output", return_value="a" * 40 + "\n"):
                with patch.dict(os.environ, ONECRYPTO_RELEASE_TAG="v1.2.3-beta.1"):
                    result = plugin.SbomInserter.get_build_metadata(ws, "1.2.3")
                self.assertEqual(result["components"]["OpenSSL"]["version"], "4.1.0-beta1")
                self.assertEqual(result["components"]["Mbed TLS"]["version"], "3.6.5")
                self.assertEqual(result["components"]["OneCrypto protocol"]["version"], "1.1")
                (ws / "MU_BASECORE/CryptoPkg/Include/Protocol/OneCrypto.h").write_text("")
                with self.assertRaises(ValueError):
                    plugin.SbomInserter.get_build_metadata(ws, "1.2.3")

    def test_archive_contains_metadata(self):
        plugin = load_plugin("OneCryptoBundler")
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "drivers.zip"
            with patch.object(plugin, "zip_bundle"), patch.object(plugin, "add_log_files"):
                with patch.object(plugin, "log_bundle_info"):
                    plugin.OneCryptoBundler.create_package(
                        directory, archive, ["X64"], "CLANGPDB", ["RELEASE"], metadata()
                    )
            with zipfile.ZipFile(archive) as bundle:
                self.assertEqual(json.loads(bundle.read("build-metadata.json")), metadata())


if __name__ == "__main__":
    unittest.main()
