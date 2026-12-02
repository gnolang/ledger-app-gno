"""Tests of `make_bundle.py`. Run with: python3 -m unittest discover -s tools/sideload -p "test_*.py" """

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    import elftools  # noqa: F401
except ModuleNotFoundError:
    # The tests replace the ELF reader, so stand-ins for pyelftools are enough to import the module.
    exceptions = types.ModuleType("elftools.common.exceptions")
    exceptions.ELFError = Exception  # type: ignore[attr-defined]
    elffile = types.ModuleType("elftools.elf.elffile")
    elffile.ELFFile = object  # type: ignore[attr-defined]
    sys.modules.update(
        {
            "elftools": types.ModuleType("elftools"),
            "elftools.common": types.ModuleType("elftools.common"),
            "elftools.common.exceptions": exceptions,
            "elftools.elf": types.ModuleType("elftools.elf"),
            "elftools.elf.elffile": elffile,
        }
    )

import make_bundle

ELF_NAME = "app-gno"
TARGET_IDS = {"nanos2": "0x33100004", "stax": "0x33200004", "flex": "0x33300004", "apex_p": "0x33400004"}
LOCAL = {"ref": "local", "commit": "", "official": False}
OFFICIAL = {"ref": "release 1.0.0", "commit": "abc", "official": True}


def fake_elf_metadata(elf_path: Path) -> dict[str, str]:
    return json.loads(elf_path.read_text())


def add_build(target_dir: Path, directory: str, target: str, target_id: str, script: str = "e001\n") -> Path:
    """Lay out one device's build outputs; the ELF stand-in holds its own metadata as JSON."""
    release = target_dir / directory / "release"
    release.mkdir(parents=True)
    metadata = {
        "target": target,
        "target_id": target_id,
        "app_name": "Gno.land",
        "app_version": "1.0.0",
        "api_level": "25",
        "sdk_version": "1.0.0",
    }
    (release / ELF_NAME).write_text(json.dumps(metadata))
    (release / f"{ELF_NAME}.apdu").write_text(script)
    (release / f"{ELF_NAME}.sha256").write_text(f"hash-of-{target}\n")
    return release


def snapshot(directory: Path) -> dict[str, bytes]:
    return {str(p.relative_to(directory)): p.read_bytes() for p in sorted(directory.rglob("*")) if p.is_file()}


class MakeBundleTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.target_dir = self.root / "target"
        self.out_dir = self.root / "out" / "bundle"
        patcher = mock.patch.object(make_bundle, "read_elf_metadata", fake_elf_metadata)
        patcher.start()
        self.addCleanup(patcher.stop)

    def add_all_devices(self) -> None:
        for target, target_id in TARGET_IDS.items():
            add_build(self.target_dir, target, target, target_id, script=f"e0{target_id[2:]}\n")

    def bundle(self, source: dict) -> dict:
        with contextlib.redirect_stdout(io.StringIO()):
            return make_bundle.make_bundle(self.target_dir, self.out_dir, dict(source))

    def assert_refused(self, source: dict, message: str) -> None:
        with self.assertRaises(SystemExit) as raised:
            self.bundle(source)
        self.assertIn(message, str(raised.exception))

    def test_official_bundle_of_the_four_devices(self) -> None:
        self.add_all_devices()
        add_build(self.target_dir, "nanox", "nanox", "0x33000004")
        manifest = self.bundle(OFFICIAL)
        self.assertEqual({app["device"]: app["target_id"] for app in manifest["apps"]}, TARGET_IDS)
        self.assertEqual(json.loads((self.out_dir / "manifest.json").read_text()), manifest)
        self.assertEqual(
            sorted(p.name for p in self.out_dir.iterdir()), sorted([*(f"{t}.apdu" for t in TARGET_IDS), "manifest.json"])
        )
        for app in manifest["apps"]:
            content = (self.out_dir / app["apdu_file"]).read_bytes()
            self.assertEqual(content, f"e0{app['target_id'][2:]}\n".encode())
            self.assertEqual(app["apdu_sha256"], hashlib.sha256(content).hexdigest())

    def test_official_bundle_refuses_a_substituted_target(self) -> None:
        self.add_all_devices()
        apex_p = self.target_dir / "apex_p" / "release" / ELF_NAME
        apex_p.write_text(apex_p.read_text().replace("apex_p", "europa").replace("0x33400004", "0x33500004"))
        self.assert_refused(OFFICIAL, "Unsupported target europa")
        self.assertFalse(self.out_dir.exists())

    def test_official_bundle_refuses_a_missing_device(self) -> None:
        for target in ("nanos2", "stax", "flex"):
            add_build(self.target_dir, target, target, TARGET_IDS[target])
        self.assert_refused(OFFICIAL, "missing: apex_p")
        self.assertFalse(self.out_dir.exists())

    def test_duplicate_target_id_is_refused(self) -> None:
        add_build(self.target_dir, "nanos2", "nanos2", "0x33100004")
        add_build(self.target_dir, "stax", "stax", "0x33100004")
        for source in (LOCAL, OFFICIAL):
            self.assert_refused(source, "Unsupported target stax (0x33100004)")
        self.assertFalse(self.out_dir.exists())

    def test_local_bundle_is_a_subset_of_supported_targets(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.assertEqual([app["device"] for app in self.bundle(LOCAL)["apps"]], ["stax"])

        add_build(self.target_dir, "europa", "europa", "0x33500004")
        self.assert_refused(LOCAL, "Unsupported target europa")

    def test_target_id_is_compared_as_a_number(self) -> None:
        add_build(self.target_dir, "stax", "stax", "33200004")
        self.assertEqual(len(self.bundle(LOCAL)["apps"]), 1)

        add_build(self.target_dir, "flex", "flex", "not-hex")
        self.assert_refused(LOCAL, "Invalid target ID")

    def test_two_builds_of_one_device_are_refused(self) -> None:
        add_build(self.target_dir, "a", "stax", "0x33200004")
        add_build(self.target_dir, "b", "stax", "0x33200004")
        self.assert_refused(LOCAL, "Two builds of stax")

    def test_failed_rebuild_leaves_the_bundle_untouched(self) -> None:
        nanos2 = add_build(self.target_dir, "nanosplus", "nanos2", "0x33100004", script="e001\n")
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)
        before = snapshot(self.out_dir)
        self.assertEqual(sorted(before), ["manifest.json", "nanos2.apdu", "stax.apdu"])

        # The first device's script changes and a later one is incomplete.
        (nanos2 / f"{ELF_NAME}.apdu").write_text("e002\n")
        (stax / f"{ELF_NAME}.sha256").unlink()
        self.assert_refused(LOCAL, "Missing")
        self.assertEqual(snapshot(self.out_dir), before)

        (stax / f"{ELF_NAME}.sha256").write_text("hash-of-stax\n")
        self.assert_refused(OFFICIAL, "missing: apex_p, flex")
        self.assertEqual(snapshot(self.out_dir), before)
        self.assertEqual([p.name for p in self.out_dir.parent.iterdir()], ["bundle"])

    def test_rebuild_replaces_the_whole_bundle(self) -> None:
        nanos2 = add_build(self.target_dir, "nanosplus", "nanos2", "0x33100004", script="e001\n")
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)

        (nanos2 / f"{ELF_NAME}.apdu").write_text("e002\n")
        (stax / ELF_NAME).unlink()
        manifest = self.bundle(LOCAL)
        self.assertEqual(sorted(snapshot(self.out_dir)), ["manifest.json", "nanos2.apdu"])
        self.assertEqual((self.out_dir / "nanos2.apdu").read_bytes(), b"e002\n")
        self.assertEqual(manifest["apps"][0]["apdu_sha256"], hashlib.sha256(b"e002\n").hexdigest())
        self.assertEqual([p.name for p in self.out_dir.parent.iterdir()], ["bundle"])

    def test_output_that_is_not_a_bundle_is_not_replaced(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.out_dir.mkdir(parents=True)
        (self.out_dir / "notes.txt").write_text("keep me")
        self.assert_refused(LOCAL, "Refusing to replace")
        self.assertEqual(snapshot(self.out_dir), {"notes.txt": b"keep me"})

        (self.out_dir / "notes.txt").unlink()
        self.bundle(LOCAL)
        self.assertTrue((self.out_dir / "manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
