"""Tests of `make_bundle.py`. Run with: python3 -m unittest discover -s tools/sideload -p "test_*.py" """

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import struct
import sys
import tempfile
import types
import unittest
import unittest.mock as mock
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

if importlib.util.find_spec("elftools") is None:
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
OFFICIAL = {"ref": "release 1.0.0", "commit": "0123456789abcdef" * 2 + "01234567", "official": True}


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

    def test_failed_build_writes_nothing(self) -> None:
        add_build(self.target_dir, "nanosplus", "nanos2", "0x33100004")
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        (stax / f"{ELF_NAME}.sha256").unlink()
        self.assert_refused(LOCAL, "Missing")
        self.assertFalse(self.out_dir.parent.exists())

    def test_absent_output_directory_is_created(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)
        self.assertEqual(sorted(snapshot(self.out_dir)), ["manifest.json", "stax.apdu"])
        self.assertEqual([p.name for p in self.out_dir.parent.iterdir()], ["bundle"])

    def test_empty_output_directory_is_kept_and_filled(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.out_dir.mkdir(parents=True, mode=0o700)
        before = self.out_dir.stat()
        self.bundle(LOCAL)
        self.assertEqual(sorted(snapshot(self.out_dir)), ["manifest.json", "stax.apdu"])
        after = self.out_dir.stat()
        self.assertEqual((after.st_ino, after.st_mode), (before.st_ino, before.st_mode))
        self.assertEqual([p.name for p in self.out_dir.parent.iterdir()], ["bundle"])

    def test_output_that_is_not_empty_is_refused_and_untouched(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004", script=install_script(2))
        self.out_dir.mkdir(parents=True)
        (self.out_dir / "notes.txt").write_text("keep me")
        self.assert_refused(LOCAL, "Remove the old bundle or choose another directory")
        self.assertEqual(snapshot(self.out_dir), {"notes.txt": b"keep me"})
        self.assertEqual([p.name for p in self.out_dir.parent.iterdir()], ["bundle"])

        (self.out_dir / "notes.txt").unlink()
        self.out_dir.rmdir()
        self.out_dir.write_text("a file")
        self.assert_refused(LOCAL, "Refusing to write into")
        self.assertEqual(self.out_dir.read_text(), "a file")

    def test_previous_bundle_is_refused_and_untouched(self) -> None:
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.bundle(LOCAL)
        before = snapshot(self.out_dir)
        (stax / f"{ELF_NAME}.apdu").write_text(install_script(2))
        self.assert_refused(LOCAL, "Remove the old bundle or choose another directory")
        self.assertEqual(snapshot(self.out_dir), before)
        self.assertEqual([p.name for p in self.out_dir.parent.iterdir()], ["bundle"])

    def test_symlinked_output_is_refused(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        empty_dir = self.out_dir.parent / "empty"
        empty_dir.mkdir(parents=True)
        for link_target in (str(empty_dir), "empty", "missing"):
            with self.subTest(link_target=link_target):
                os.symlink(link_target, self.out_dir, target_is_directory=True)
                self.assert_refused(LOCAL, "Refusing to write into")
                self.assertEqual(os.readlink(self.out_dir), link_target)
                self.assertEqual(list(empty_dir.iterdir()), [])
                self.assertEqual(sorted(p.name for p in self.out_dir.parent.iterdir()), ["bundle", "empty"])
                self.out_dir.unlink()

    def bundle_with_a_hook_at(self, name: str, hook: Callable[[Path], None]) -> dict:
        """Build two devices, calling `hook` with the path of the file `name` just before it is created."""
        add_build(self.target_dir, "nanosplus", "nanos2", "0x33100004")
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        real_open = os.open

        def os_open(path: Any, *args: Any, **kwargs: Any) -> int:
            if path == name and "dir_fd" in kwargs:
                hook(self.out_dir / name)
            return real_open(path, *args, **kwargs)

        with mock.patch.object(os, "open", os_open):
            return self.bundle(LOCAL)

    def test_failure_while_writing_leaves_what_was_written(self) -> None:
        def fail(path: Path) -> None:
            raise OSError("injected")

        for existing in (False, True):
            with self.subTest(existing=existing):
                self.setUp()
                if existing:
                    self.out_dir.mkdir(parents=True, mode=0o700)
                    before = self.out_dir.stat()
                with self.assertRaises(SystemExit) as raised:
                    self.bundle_with_a_hook_at("stax.apdu", fail)
                self.assertIn(f"Could not write {self.out_dir / 'stax.apdu'}: OSError", str(raised.exception))
                self.assertIn(f"Nothing was removed. Look at what {self.out_dir} holds", str(raised.exception))
                self.assertEqual(snapshot(self.out_dir), {"nanos2.apdu": install_script().encode()})
                if existing:
                    after = self.out_dir.stat()
                    self.assertEqual((after.st_ino, after.st_mode), (before.st_ino, before.st_mode))

    def test_name_taken_during_the_build_is_not_replaced(self) -> None:
        def take_with_a_file(path: Path) -> None:
            path.write_text("keep me")

        def take_with_a_symlink(path: Path) -> None:
            os.symlink(self.foreign, path)

        def take_with_a_complete_bundle(path: Path) -> None:
            path.write_text("keep me")
            (path.parent / "manifest.json").write_text("{}")

        for take in (take_with_a_file, take_with_a_symlink, take_with_a_complete_bundle):
            with self.subTest(take=take.__name__):
                self.setUp()
                self.foreign = self.root / "foreign.txt"
                self.foreign.write_text("keep me")
                with self.assertRaises(SystemExit) as raised:
                    self.bundle_with_a_hook_at("stax.apdu", take)
                message = str(raised.exception)
                self.assertIn(f"Could not write {self.out_dir / 'stax.apdu'}: it already exists and was left as it is", message)
                self.assertIn(f"Nothing was removed. Look at what {self.out_dir} holds", message)
                self.assertIn("build into a new, empty directory", message)
                self.assertNotIn("incomplete", message)
                self.assertNotIn("installer", message)
                names = sorted(p.name for p in self.out_dir.iterdir())
                completed = take is take_with_a_complete_bundle
                self.assertEqual(names, [*(["manifest.json"] if completed else []), "nanos2.apdu", "stax.apdu"])
                self.assertEqual((self.out_dir / "manifest.json").read_text() if completed else "{}", "{}")
                self.assertEqual((self.out_dir / "stax.apdu").read_text(), "keep me")
                self.assertEqual((self.out_dir / "stax.apdu").is_symlink(), take is take_with_a_symlink)
                self.assertEqual(self.foreign.read_text(), "keep me")

    def test_output_path_swapped_during_the_build_does_not_redirect_files(self) -> None:
        def swap(path: Path) -> None:
            self.out_dir.rename(self.out_dir.parent / "moved")
            (self.out_dir.parent / "elsewhere").mkdir()
            os.symlink(self.out_dir.parent / "elsewhere", self.out_dir, target_is_directory=True)

        def move_away(path: Path) -> None:
            self.out_dir.rename(self.out_dir.parent / "moved")

        for change in (swap, move_away):
            for existing in (False, True):
                with self.subTest(change=change.__name__, existing=existing):
                    self.setUp()
                    if existing:
                        self.out_dir.mkdir(parents=True)
                    with self.assertRaises(SystemExit) as raised:
                        self.bundle_with_a_hook_at("stax.apdu", change)
                    self.assertIn(f"its directory is no longer at {self.out_dir}", str(raised.exception))
                    moved = self.out_dir.parent / "moved"
                    self.assertEqual(sorted(snapshot(moved)), ["manifest.json", "nanos2.apdu", "stax.apdu"])
                    if change is swap:
                        self.assertEqual(list((self.out_dir.parent / "elsewhere").iterdir()), [])

    def test_output_path_is_used_as_given(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        real_parent = self.root / "other"
        (real_parent / "sub").mkdir(parents=True)
        self.out_dir.parent.mkdir()
        os.symlink(real_parent / "sub", self.out_dir.parent / "link", target_is_directory=True)
        given = self.out_dir.parent / "link" / ".." / "bundle"

        argv = ["make_bundle.py", str(self.target_dir), str(given)]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(make_bundle.main(), 0)
        self.assertIn(f"written to {given}", stdout.getvalue())
        self.assertEqual(sorted(snapshot(real_parent / "bundle")), ["manifest.json", "stax.apdu"])
        self.assertFalse(self.out_dir.exists())

    def test_system_without_directory_descriptors_is_refused(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        with mock.patch.object(make_bundle, "DIR_FD_SUPPORTED", False):
            self.assert_refused(LOCAL, "needs Linux or macOS")
        self.assertFalse(self.out_dir.exists())

    def test_written_files_have_mode_0600_less_the_umask(self) -> None:
        previous_umask = os.umask(0)
        self.addCleanup(os.umask, previous_umask)
        for umask, mode in ((0, 0o600), (0o077, 0o600), (0o277, 0o400)):
            with self.subTest(umask=oct(umask)):
                self.setUp()
                add_build(self.target_dir, "stax", "stax", "0x33200004")
                self.out_dir.mkdir(parents=True)
                os.umask(umask)
                self.bundle(LOCAL)
                modes = {path.name: path.stat().st_mode & 0o777 for path in self.out_dir.iterdir()}
                self.assertEqual(modes, {"manifest.json": mode, "stax.apdu": mode})

    def test_another_app_is_refused(self) -> None:
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004", script=install_script(app_name="Bitcoin")) / ELF_NAME
        stax.write_text(stax.read_text().replace("Gno.land", "Bitcoin"))
        self.assert_refused(LOCAL, "this tool packages the app named 'Gno.land'")
        self.assertFalse(self.out_dir.exists())

    def bundle_reading_sections(self, source: dict) -> dict:
        """Build with the real metadata reader over ELF stand-ins whose sections are the values of their JSON."""

        class Section:
            def __init__(self, content: bytes) -> None:
                self.content = content
                self.data_size = len(content)

            def data(self) -> bytes:
                if self.data_size > make_bundle.MAX_SECTION_SIZE:
                    raise AssertionError("an oversized section was read")
                return self.content

        class FakeELFFile:
            def __init__(self, stream: Any) -> None:
                self.sections = json.load(stream)

            def get_section_by_name(self, name: str) -> Section | None:
                value = self.sections.get(name.removeprefix("ledger."))
                if value is None:
                    return None
                return Section(b"\xff" if value == "not text" else value.encode() + b"\n")

        with (
            mock.patch.object(make_bundle, "read_elf_metadata", read_elf_metadata),
            mock.patch.object(make_bundle, "ELFFile", FakeELFFile),
        ):
            return self.bundle(source)

    def set_section(self, release: Path, name: str, value: str | None) -> None:
        """Set a section of an ELF stand-in, or take it away with None."""
        metadata = json.loads((release / ELF_NAME).read_text())
        (release / ELF_NAME).write_text(json.dumps({**metadata, name: value}))

    def test_elf_without_a_section_is_skipped_whatever_its_other_sections_hold(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        other = add_build(self.target_dir, "other", "flex", "0x33300004")
        self.set_section(other, "target_id", "1" * 300)
        self.set_section(other, "app_name", "not text")
        self.set_section(other, "sdk_version", None)
        self.assertEqual([app["device"] for app in self.bundle_reading_sections(LOCAL)["apps"]], ["stax"])

    def test_elf_section_that_is_not_text_or_too_large_is_refused(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.assertEqual(self.bundle_reading_sections(LOCAL)["apps"][0]["sdk_version"], "1.0.0")

        for name in ("target", "sdk_version"):
            with self.subTest(name=name), self.assertRaises(SystemExit) as raised:
                self.setUp()
                stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
                self.set_section(stax, name, "not text")
                self.bundle_reading_sections(LOCAL)
            self.assertEqual(str(raised.exception), f"{stax / ELF_NAME}: section ledger.{name} is not valid UTF-8")

        self.setUp()
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        self.set_section(stax, "sdk_version", "1" * 256)
        with self.assertRaises(SystemExit) as raised:
            self.bundle_reading_sections(LOCAL)
        self.assertIn("section ledger.sdk_version is larger than 256 bytes", str(raised.exception))
        self.assertFalse(self.out_dir.exists())

    def test_nano_x_build_with_a_bad_section_does_not_block_the_bundle(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        nanox = add_build(self.target_dir, "nanox", "nanox", "0x33000004")
        self.set_section(nanox, "sdk_version", "not text")
        self.set_section(nanox, "app_version", "9" * 300)
        self.assertEqual([app["device"] for app in self.bundle_reading_sections(LOCAL)["apps"]], ["stax"])

    def test_manifest_is_no_larger_than_the_installer_reads(self) -> None:
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        size = len(json.dumps(self.bundle(LOCAL), indent=2)) + 1
        self.assertEqual(len((self.out_dir / "manifest.json").read_bytes()), size)

        self.setUp()
        add_build(self.target_dir, "stax", "stax", "0x33200004")
        with mock.patch.object(make_bundle, "MAX_MANIFEST_SIZE", size - 1):
            self.assert_refused(LOCAL, f"The manifest would be larger than the {size - 1} bytes the installer reads")
        self.assertFalse(self.out_dir.exists())
        with mock.patch.object(make_bundle, "MAX_MANIFEST_SIZE", size):
            self.bundle(LOCAL)
        self.assertTrue((self.out_dir / "manifest.json").is_file())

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
            app_hash("stax"),
            app_hash("stax") + "\n\n",
            app_hash("stax") + "\r\n",
            " " + app_hash("stax") + "\n",
        ):
            with self.subTest(content=content):
                (stax / f"{ELF_NAME}.sha256").write_text(content)
                self.assert_refused(LOCAL, "does not hold a SHA-256")
                self.assertEqual(snapshot(self.out_dir), before)

    def test_sidecar_and_script_are_read_up_to_a_bound(self) -> None:
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        script_size = len(install_script())
        real_open = Path.open
        requested: dict[str, list[int]] = {}

        class RecordingStream:
            def __init__(self, path: Path) -> None:
                self.stream = real_open(path, "rb")
                self.sizes = requested.setdefault(path.suffix, [])

            def __enter__(self) -> "RecordingStream":
                return self

            def __exit__(self, *error: object) -> None:
                self.stream.close()

            def read(self, size: int = -1) -> bytes:
                self.sizes.append(size)
                return self.stream.read(size)

        def path_open(path: Path, *args: Any, **kwargs: Any) -> Any:
            if path.parent == stax and args == ("rb",):
                return RecordingStream(path)
            return real_open(path, *args, **kwargs)

        with mock.patch.object(Path, "open", path_open), mock.patch.object(make_bundle, "MAX_SCRIPT_SIZE", script_size):
            self.bundle(LOCAL)
        self.assertEqual(requested, {".apdu": [script_size + 1], ".sha256": [66]})

        with mock.patch.object(make_bundle, "MAX_SCRIPT_SIZE", script_size - 1):
            self.assert_refused(LOCAL, f"is not a complete install script: it is larger than {script_size - 1} bytes")

    def test_metadata_that_is_not_plain_text_is_refused(self) -> None:
        cases = {
            "app_version is not three numbers from 0 to 255 joined by dots, without leading zeros": [
                ("app_version", value) for value in ("1.0", "1.0.0.0", "1.0.256", "01.0.0", "1.0.0\n  Flex", "1.0.x", "")
            ],
            "api_level is not 1 to 4 decimal digits": [("api_level", value) for value in ("", "25\n", "2 5", "12345", "v25")],
            "sdk_version is not 1 to 64 printable ASCII characters": [
                ("sdk_version", value) for value in ("", "1.0\n2", "1.0\x1b[2K", "é", "1" * 65)
            ],
        }
        for message, changes in cases.items():
            for name, value in changes:
                with self.subTest(name=name, value=value):
                    self.setUp()
                    self.set_section(add_build(self.target_dir, "stax", "stax", "0x33200004"), name, value)
                    self.assert_refused(LOCAL, message)
                    self.assertFalse(self.out_dir.exists())

        source_cases = {
            "ref is not 1 to 255 printable ASCII characters": [{"ref": value} for value in ("", "main\nx", "café", "x" * 256)],
            "commit is not empty or 40 lowercase hexadecimal characters": [
                {"commit": value} for value in ("abc", "A" * 40, "0" * 41)
            ],
        }
        for message, sources in source_cases.items():
            for change in sources:
                with self.subTest(change=change):
                    self.setUp()
                    add_build(self.target_dir, "stax", "stax", "0x33200004")
                    self.assert_refused({**LOCAL, **change}, message)
                    self.assertFalse(self.out_dir.exists())

        self.setUp()
        stax = add_build(self.target_dir, "stax", "stax", "0x33200004")
        for name, value in (("app_version", "0.255.10"), ("api_level", "0"), ("sdk_version", "v27.3.1 (x)" + "1" * 53)):
            self.set_section(stax, name, value)
        manifest = self.bundle({"ref": "branch " + "x" * 248, "commit": "0" * 40, "official": False})
        self.assertEqual((manifest["app_version"], manifest["apps"][0]["api_level"]), ("0.255.10", "0"))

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
            "command 4 is too long for the secure channel": "\n".join([*lines[:3], "e0000000f0" + "06" * 240, *lines[4:]]) + "\n",
            "command 3 is too long for the secure channel": "\n".join([*lines[:2], "z" * 489, *lines[2:]]) + "\n",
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
