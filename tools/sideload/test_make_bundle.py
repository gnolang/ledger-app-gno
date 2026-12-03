"""Tests of `make_bundle.py`. Run with: python3 -m unittest discover -s tools/sideload -p "test_*.py" """

import contextlib
import hashlib
import io
import json
import os
import struct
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

read_elf_metadata = make_bundle.read_elf_metadata

ELF_NAME = "app-gno"
TARGET_IDS = {"nanos2": "0x33100004", "stax": "0x33200004", "flex": "0x33300004", "apex_p": "0x33400004"}
LOCAL = {"ref": "local", "commit": "", "official": False}
OFFICIAL = {"ref": "release 1.0.0", "commit": "abc", "official": True}


def apdu(*data: int) -> str:
    return bytes([0xE0, 0, 0, 0, len(data), *data]).hex()


def install_script(marker: int = 1, app_name: str = "Gno.land") -> str:
    """A minimal install script: delete, create, one segment of three loads, the first holding `marker`, commit."""
    commands = [
        apdu(0x0C, len(app_name), *app_name.encode()),
        apdu(0x0B, *struct.pack(">BIIIII", 27, 0x100, 0x24, 0x40, 0, 1)),
        apdu(0x05, 0, 0, 0, 0),
        apdu(0x06, 0, 0, marker, 0x11),
        apdu(0x06, 0, 2, 0x22, 0x33),
        apdu(0x06, 0, 4, 0x44, 0x55),
        apdu(0x07),
        apdu(0x08, 0, 0, 0, 0, 0, 6, 0xAB, 0xCD),
        apdu(0x09),
    ]
    return "\n".join(commands) + "\n"


def app_hash(target: str) -> str:
    return hashlib.sha256(target.encode()).hexdigest()


def fake_elf_metadata(elf_path: Path) -> dict[str, str]:
    return json.loads(elf_path.read_text())


def add_build(target_dir: Path, directory: str, target: str, target_id: str, script: str | None = None) -> Path:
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
    (release / f"{ELF_NAME}.apdu").write_text(install_script() if script is None else script)
    (release / f"{ELF_NAME}.sha256").write_text(app_hash(target) + "\n")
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
            add_build(self.target_dir, target, target, target_id, script=install_script(int(target_id[4], 16)))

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
            self.assertEqual(content, install_script(int(app["target_id"][4], 16)).encode())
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
        nanos2 = add_build(self.target_dir, "nanosplus", "nanos2", "0x33100004")
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)
        before = snapshot(self.out_dir)
        self.assertEqual(sorted(before), ["manifest.json", "nanos2.apdu", "stax.apdu"])

        # The first device's script changes and a later one is incomplete.
        (nanos2 / f"{ELF_NAME}.apdu").write_text(install_script(2))
        (stax / f"{ELF_NAME}.sha256").unlink()
        self.assert_refused(LOCAL, "Missing")
        self.assertEqual(snapshot(self.out_dir), before)

        (stax / f"{ELF_NAME}.sha256").write_text(app_hash("stax") + "\n")
        self.assert_refused(OFFICIAL, "missing: apex_p, flex")
        self.assertEqual(snapshot(self.out_dir), before)
        self.assertEqual([p.name for p in self.out_dir.parent.iterdir()], ["bundle"])

    def test_rebuild_replaces_the_whole_bundle(self) -> None:
        nanos2 = add_build(self.target_dir, "nanosplus", "nanos2", "0x33100004")
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)

        (nanos2 / f"{ELF_NAME}.apdu").write_text(install_script(2))
        (stax / ELF_NAME).unlink()
        manifest = self.bundle(LOCAL)
        self.assertEqual(sorted(snapshot(self.out_dir)), ["manifest.json", "nanos2.apdu"])
        self.assertEqual((self.out_dir / "nanos2.apdu").read_bytes(), install_script(2).encode())
        self.assertEqual(manifest["apps"][0]["apdu_sha256"], hashlib.sha256(install_script(2).encode()).hexdigest())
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

    def test_directory_with_an_unrelated_manifest_is_not_replaced(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.out_dir.mkdir(parents=True)
        (self.out_dir / "background.js").write_text("keep me")
        for manifest in ('{"manifest_version": 3, "name": "extension"}', "not json", "[]", '{"schema": 1}'):
            (self.out_dir / "manifest.json").write_text(manifest)
            before = snapshot(self.out_dir)
            self.assert_refused(LOCAL, "Refusing to replace")
            self.assertEqual(snapshot(self.out_dir), before)

    def test_bundle_with_an_extra_or_missing_file_is_not_replaced(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)

        (self.out_dir / "notes.txt").write_text("keep me")
        before = snapshot(self.out_dir)
        self.assert_refused(LOCAL, "Refusing to replace")
        self.assertEqual(snapshot(self.out_dir), before)

        (self.out_dir / "notes.txt").unlink()
        (self.out_dir / "stax.apdu").rename(self.out_dir / "other.apdu")
        self.assert_refused(LOCAL, "Refusing to replace")

        (self.out_dir / "other.apdu").unlink()
        (self.out_dir / "stax.apdu").mkdir()
        self.assert_refused(LOCAL, "Refusing to replace")

    def test_symlinked_output_is_not_replaced(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)
        real_dir = self.out_dir.rename(self.out_dir.parent / "real")
        before = snapshot(real_dir)
        add_build(self.target_dir, "flex", "flex", "0x33300004")

        os.symlink(real_dir, self.out_dir, target_is_directory=True)
        self.assert_refused(LOCAL, "symbolic link")
        self.assertTrue(self.out_dir.is_symlink())
        self.assertEqual(snapshot(real_dir), before)

        self.out_dir.unlink()
        empty_dir = self.out_dir.parent / "empty"
        empty_dir.mkdir()
        os.symlink(empty_dir, self.out_dir, target_is_directory=True)
        self.assert_refused(LOCAL, "symbolic link")
        self.assertEqual(list(empty_dir.iterdir()), [])

    def rebuild_with_failing_renames(self, error: BaseException, failing_calls: set[int]) -> dict[str, bytes]:
        """Rebuild over an existing bundle; the renames are: bundle aside, new bundle in, bundle back."""
        nanos2 = add_build(self.target_dir, "nanosplus", "nanos2", "0x33100004")
        self.bundle(LOCAL)
        before = snapshot(self.out_dir)
        (nanos2 / f"{ELF_NAME}.apdu").write_text(install_script(2))

        real_rename = Path.rename
        calls = 0

        def rename(path: Path, target: Path) -> Path:
            nonlocal calls
            calls += 1
            if calls in failing_calls:
                raise error
            return real_rename(path, target)

        with (
            mock.patch.object(Path, "rename", rename),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
            self.assertRaises(type(error)),
        ):
            self.bundle(LOCAL)
        self.stderr = stderr.getvalue()
        return before

    def test_failed_swap_restores_the_previous_bundle(self) -> None:
        for error in (OSError("injected"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                self.setUp()
                before = self.rebuild_with_failing_renames(error, {2})
                self.assertEqual(snapshot(self.out_dir), before)
                self.assertEqual([p.name for p in self.out_dir.parent.iterdir()], ["bundle"])

    def test_failed_restoration_keeps_the_previous_bundle(self) -> None:
        for errors in ((KeyboardInterrupt(), {2, 3}), (OSError("injected"), {2, 3})):
            with self.subTest(error=type(errors[0]).__name__):
                self.setUp()
                before = self.rebuild_with_failing_renames(*errors)
                self.assertFalse(self.out_dir.exists())
                (work_dir,) = self.out_dir.parent.iterdir()
                self.assertEqual(snapshot(work_dir / "old"), before)
                self.assertIn(str(work_dir / "old"), self.stderr)

    def test_destination_changed_during_the_build_is_not_replaced(self) -> None:
        real_mkdtemp = tempfile.mkdtemp

        def mkdtemp_after_a_change(**kwargs: str) -> str:
            self.out_dir.mkdir(exist_ok=True)
            (self.out_dir / "notes.txt").write_text("keep me")
            return real_mkdtemp(**kwargs)

        for start in ("absent", "empty", "bundle"):
            with self.subTest(start=start):
                self.setUp()
                self.out_dir.parent.mkdir()
                add_build(self.target_dir, "stax", "stax", "0x33200004")
                if start == "empty":
                    self.out_dir.mkdir()
                if start == "bundle":
                    self.bundle(LOCAL)
                with mock.patch.object(make_bundle.tempfile, "mkdtemp", mkdtemp_after_a_change):
                    self.assert_refused(LOCAL, "its content changed")
                self.assertEqual((self.out_dir / "notes.txt").read_text(), "keep me")
                self.assertEqual((self.out_dir / "stax.apdu").exists(), start == "bundle")
                self.assertEqual([p.name for p in self.out_dir.parent.iterdir()], ["bundle"])

    def test_destination_turned_into_a_symlink_during_the_build_is_put_back(self) -> None:
        real_mkdtemp = tempfile.mkdtemp
        for link_target in ("elsewhere", None):
            with self.subTest(relative=link_target is not None):
                self.setUp()
                add_build(self.target_dir, "stax", "stax", "0x33200004")
                elsewhere = self.out_dir.parent / "elsewhere"
                elsewhere.mkdir(parents=True)
                link_target = link_target or str(elsewhere)

                def mkdtemp_after_a_change(link_target: str = link_target, **kwargs: str) -> str:
                    os.symlink(link_target, self.out_dir, target_is_directory=True)
                    return real_mkdtemp(**kwargs)

                with mock.patch.object(make_bundle.tempfile, "mkdtemp", mkdtemp_after_a_change):
                    self.assert_refused(LOCAL, "its content changed")
                self.assertTrue(self.out_dir.is_symlink())
                self.assertEqual(os.readlink(self.out_dir), link_target)
                self.assertEqual(list(elsewhere.iterdir()), [])
                self.assertEqual(sorted(p.name for p in self.out_dir.parent.iterdir()), ["bundle", "elsewhere"])

    def test_file_added_to_the_retired_bundle_is_kept(self) -> None:
        nanos2 = add_build(self.target_dir, "nanosplus", "nanos2", "0x33100004")
        self.bundle(LOCAL)
        (nanos2 / f"{ELF_NAME}.apdu").write_text(install_script(2))
        real_rename = Path.rename

        def rename(path: Path, target: Path) -> Path:
            if path.name == "new":
                (path.parent / "old" / "notes.txt").write_text("keep me")
            return real_rename(path, target)

        with mock.patch.object(Path, "rename", rename), contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.bundle(LOCAL)
        self.assertEqual((self.out_dir / "nanos2.apdu").read_text(), install_script(2))
        (work_dir,) = (p for p in self.out_dir.parent.iterdir() if p != self.out_dir)
        self.assertEqual(snapshot(work_dir), {"old/notes.txt": b"keep me"})
        self.assertIn(str(work_dir / "old"), stderr.getvalue())

    def test_listed_file_replaced_in_the_retired_bundle_is_kept(self) -> None:
        nanos2 = add_build(self.target_dir, "nanosplus", "nanos2", "0x33100004")
        self.bundle(LOCAL)
        (nanos2 / f"{ELF_NAME}.apdu").write_text(install_script(2))
        real_rename = Path.rename

        for replaced in ("nanos2.apdu", "manifest.json"):
            with self.subTest(replaced=replaced):

                def rename(path: Path, target: Path, replaced: str = replaced) -> Path:
                    if path.name == "new":
                        (path.parent / "old" / replaced).write_text("mine")
                    return real_rename(path, target)

                with mock.patch.object(Path, "rename", rename), contextlib.redirect_stderr(io.StringIO()) as stderr:
                    self.bundle(LOCAL)
                (work_dir,) = (p for p in self.out_dir.parent.iterdir() if p != self.out_dir)
                kept = snapshot(work_dir)
                self.assertEqual(sorted(kept), ["old/manifest.json", "old/nanos2.apdu"])
                self.assertEqual(kept[f"old/{replaced}"], b"mine")
                self.assertIn(str(work_dir / "old"), stderr.getvalue())
                for path in sorted(work_dir.rglob("*"), reverse=True):
                    path.rmdir() if path.is_dir() else path.unlink()
                work_dir.rmdir()

    def test_another_app_is_refused(self) -> None:
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004", script=install_script(app_name="Bitcoin")) / ELF_NAME
        stax.write_text(stax.read_text().replace("Gno.land", "Bitcoin"))
        self.assert_refused(LOCAL, "this tool packages the app named 'Gno.land'")
        self.assertFalse(self.out_dir.exists())

    def test_elf_section_that_is_not_text_is_refused(self) -> None:
        class Section:
            def data(self) -> bytes:
                return b"\xff"

        class FakeELFFile:
            def __init__(self, stream: object) -> None:
                pass

            def get_section_by_name(self, name: str) -> Section:
                return Section()

        elf_path = add_build(self.target_dir, "stax", "stax", "0x33200004") / ELF_NAME
        with (
            mock.patch.object(make_bundle, "read_elf_metadata", read_elf_metadata),
            mock.patch.object(make_bundle, "ELFFile", FakeELFFile),
        ):
            self.assert_refused(LOCAL, f"{elf_path}: section ledger.target is not valid UTF-8")

    def test_script_of_another_app_is_refused(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004", script=install_script(app_name="Bitcoin"))
        self.assert_refused(LOCAL, "does not delete the app named 'Gno.land'")
        self.assertFalse(self.out_dir.exists())

    def test_malformed_app_hash_is_refused(self) -> None:
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)
        before = snapshot(self.out_dir)
        for content in (
            "hash-of-stax\n",
            "",
            app_hash("stax").upper() + "\n",
            app_hash("stax")[:-1] + "\n",
            app_hash("stax") + "00\n",
        ):
            with self.subTest(content=content):
                (stax / f"{ELF_NAME}.sha256").write_text(content)
                self.assert_refused(LOCAL, "does not hold a SHA-256")
                self.assertEqual(snapshot(self.out_dir), before)

    def test_stale_nano_x_build_does_not_block_the_bundle(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        nanox = add_build(self.target_dir, "nanox", "nanox", "0x33000004") / ELF_NAME
        nanox.write_text(nanox.read_text().replace("1.0.0", "0.9.0"))
        manifest = self.bundle(LOCAL)
        self.assertEqual([app["device"] for app in manifest["apps"]], ["stax"])
        self.assertEqual(manifest["app_version"], "1.0.0")

        (self.target_dir / "stax" / "release" / ELF_NAME).unlink()
        self.assert_refused(LOCAL, "No sideloadable device")

    def test_incomplete_install_script_is_refused(self) -> None:
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)
        before = snapshot(self.out_dir)
        lines = install_script().splitlines()
        bad_scripts = {
            "does not end with the commit": "\n".join(lines[:-1]) + "\n",
            "not a complete install script": lines[0] + "\n",
            "declares 4 data bytes and holds 3": "\n".join([*lines[:3], "e000000004060000", *lines[4:]]) + "\n",
            "declares 1 data bytes and holds 2": "\n".join([*lines[:-1], "e0000000010900"]) + "\n",
            "not all lowercase hexadecimal": "\n".join([*lines[:-1], "zz"]) + "\n",
            "not all lowercase hexadecimal bytes": "\n".join([*lines[:3], "", *lines[3:]]) + "\n",
            "not all lowercase hexadecimal bytes ended": "\n".join([lines[0][:2] + " " + lines[0][2:], *lines[1:]]) + "\n",
            "are not all lowercase hexadecimal": "\n".join([lines[0].upper(), *lines[1:]]) + "\n",
            "lines are not all lowercase hexadecimal": "\r\n".join(lines) + "\r\n",
            "its lines are not all lowercase hexadecimal": "\n".join(lines),
            "its lines are not all": "\n".join([*lines[:-1], lines[-1] + "0"]) + "\n",
            "shorter than a header and an opcode": "\n".join([*lines[:-1], "e000000000", lines[-1]]) + "\n",
            "does not start by deleting": "\n".join(lines[1:]) + "\n",
            "does not load whole segments": "\n".join([*lines[:2], lines[-1]]) + "\n",
            "does not load whole segments between": "\n".join([*lines[:3], *lines[6:]]) + "\n",
            "does not load whole segments between the": "\n".join([*lines[:6], lines[-1]]) + "\n",
            "command 3 has operands of the wrong size": "\n".join([*lines[:2], apdu(0x05), *lines[3:]]) + "\n",
            "command 2 has operands of the wrong size": "\n".join([lines[0], apdu(0x0B, 0, 0), *lines[2:]]) + "\n",
            "command 7 has operands of the wrong size": "\n".join([*lines[:6], apdu(0x07, 0), *lines[7:]]) + "\n",
            "command 9 has operands of the wrong size": "\n".join([*lines[:8], apdu(0x09, 1, 0)]) + "\n",
            "command 4 does not have the loader's header": "\n".join([*lines[:3], "e1" + lines[3][2:], *lines[4:]]) + "\n",
            "command 1 does not have the loader's header": "\n".join(["e00100" + lines[0][6:], *lines[1:]]) + "\n",
            "command 5 does not load bytes right after": "\n".join([*lines[:4], *lines[5:]]) + "\n",
            "command 6 does not load bytes right after": "\n".join([*lines[:5], apdu(0x06, 0, 4), *lines[6:]]) + "\n",
            "command 8 does not check the 6 bytes": "\n".join([*lines[:7], apdu(0x08, 0, 0, 0, 0, 0, 5, 0xAB, 0xCD), lines[8]])
            + "\n",
            "command 8 does not check the 6 bytes loaded": "\n".join(
                [*lines[:7], apdu(0x08, 0, 2, 0, 0, 0, 6, 0xAB, 0xCD), lines[8]]
            )
            + "\n",
            "command 8 has operands of the wrong size": "\n".join([*lines[:7], apdu(0x08, 0, 0, 0, 6), lines[8]]) + "\n",
            "does not load whole segments between the creation": "\n".join([*lines, *lines[2:]]) + "\n",
            "does not start": "",
        }
        for message, script in bad_scripts.items():
            with self.subTest(message=message):
                (stax / f"{ELF_NAME}.apdu").write_text(script)
                self.assert_refused(LOCAL, message)
                self.assertEqual(snapshot(self.out_dir), before)


if __name__ == "__main__":
    unittest.main()
