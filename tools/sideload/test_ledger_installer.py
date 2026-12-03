"""Tests of what `ledger_installer.py` checks before it sends an install script to a device."""

import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import types
import unittest
import unittest.mock as mock
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

if importlib.util.find_spec("ledgerblue") is None:
    # The tests replace the device, so stand-ins for ledgerblue are enough to import the module.
    stand_ins = {
        "ledgerblue.comm": ("get_possible_error_cause", "getDongle"),
        "ledgerblue.commException": ("CommException",),
        "ledgerblue.deployed": ("getDeployedSecretV2",),
        "ledgerblue.ecWrapper": ("PrivateKey",),
        "ledgerblue.hexLoader": ("HexLoader",),
    }
    sys.modules["ledgerblue"] = types.ModuleType("ledgerblue")
    for module_name, names in stand_ins.items():
        module = types.ModuleType(module_name)
        for name in names:
            setattr(module, name, type(name, (Exception,), {}))
        sys.modules[module_name] = module

import ledger_installer
from test_make_bundle import apdu, install_script

STAX_TARGET_ID = 0x33200004


class FakeDongle:
    def __init__(self) -> None:
        self.sent: list[bytes] = []

    def exchange(self, apdu: bytearray) -> bytes:
        self.sent.append(bytes(apdu))
        return STAX_TARGET_ID.to_bytes(4, "big") if bytes(apdu) == ledger_installer.GET_DEVICE_INFO_APDU else b""

    def close(self) -> None:
        pass


class FakeLoader:
    """Wraps as ledgerblue's `HexLoader.scpWrap` does for these devices, without the encryption."""

    def scpWrap(self, data: bytes) -> bytes:
        padded = data + b"\x80"
        padded += bytes(-len(padded) % 16)
        return padded + bytes(14)


def script_with_one_load(data_len: int) -> str:
    """An install script whose only load command holds `data_len` data bytes, opcode and offset included."""
    lines = install_script().splitlines()
    chunk_len = data_len - 3
    load = apdu(0x06, 0, 0, *([0x5A] * chunk_len))
    crc = apdu(0x08, 0, 0, *chunk_len.to_bytes(4, "big"), 0xAB, 0xCD)
    return "\n".join([*lines[:3], load, lines[6], crc, lines[8]]) + "\n"


class InstallTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.script_path = Path(tmp.name) / "stax.apdu"
        self.dongle = FakeDongle()
        self.secure_channel = mock.Mock(return_value=FakeLoader())
        for name, replacement in (("connect", lambda verbose: self.dongle), ("open_secure_channel", self.secure_channel)):
            patcher = mock.patch.object(ledger_installer, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def install(self, script: str, checksum: str | None = None) -> str:
        """Run one installation against a fresh device and secure channel."""
        self.dongle = FakeDongle()
        self.secure_channel.reset_mock()
        self.script_path.write_text(script)
        app = ledger_installer.AppEntry(
            device="stax",
            target_id=STAX_TARGET_ID,
            api_level="25",
            sdk_version="1.0.0",
            app_hash=hashlib.sha256(b"app").hexdigest(),
            apdu_path=self.script_path,
            apdu_sha256=checksum or hashlib.sha256(script.encode()).hexdigest(),
        )
        source = ledger_installer.Source(ref="local", commit="", official=False)
        bundle = ledger_installer.Bundle(app_name="Gno.land", app_version="1.0.0", source=source, apps=[app])
        args = argparse.Namespace(yes=True, verbose=False, uninstall=False)
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            ledger_installer.install(bundle, args)
        return stdout.getvalue()

    def assert_nothing_sent(self, script: str, message: str, checksum: str | None = None) -> None:
        with self.assertRaises(ledger_installer.InstallerError) as raised:
            self.install(script, checksum)
        self.assertIn(message, str(raised.exception))
        if "checksum" not in message:
            self.assertIn("The secure channel was not opened and no loader command was sent.", str(raised.exception))
        self.assertEqual(self.dongle.sent, [ledger_installer.GET_DEVICE_INFO_APDU])
        self.secure_channel.assert_not_called()

    def test_complete_script_is_sent_in_full(self) -> None:
        script = install_script()
        output = self.install(script)
        wrapped = [FakeLoader().scpWrap(bytes.fromhex(line)[5:]) for line in script.splitlines()]
        self.assertEqual(self.dongle.sent[1:], [bytes([0xE0, 0, 0, 0, len(data)]) + data for data in wrapped])
        self.assertIn("is installed on your device", output)

    def test_script_without_its_final_command_is_not_sent(self) -> None:
        lines = install_script().splitlines()
        self.assert_nothing_sent(lines[0] + "\n", "is malformed")
        self.assert_nothing_sent("\n".join(lines[:-1]) + "\n", "does not end with the commit command")

    def test_script_without_program_data_is_not_sent(self) -> None:
        lines = install_script().splitlines()
        self.assert_nothing_sent("\n".join([*lines[:2], lines[-1]]) + "\n", "does not load whole segments")

    def test_script_missing_an_interior_load_is_not_sent(self) -> None:
        lines = install_script().splitlines()
        self.assert_nothing_sent("\n".join([*lines[:4], *lines[5:]]) + "\n", "command 5 does not load bytes right after")

    def test_script_with_malformed_commands_is_not_sent(self) -> None:
        lines = install_script().splitlines()
        select_without_address = "\n".join([*lines[:2], "e00000000105", *lines[3:]]) + "\n"
        self.assert_nothing_sent(select_without_address, "command 3 has operands of the wrong size")
        short_create = "\n".join([lines[0], "e0000000030b0000", *lines[2:]]) + "\n"
        self.assert_nothing_sent(short_create, "command 2 has operands of the wrong size")
        wrong_header = "\n".join([*lines[:3], "e1" + lines[3][2:], *lines[4:]]) + "\n"
        self.assert_nothing_sent(wrong_header, "command 4 does not have the loader's header")

    def test_longest_command_the_secure_channel_takes(self) -> None:
        self.install(script_with_one_load(239))
        self.assertEqual(max(len(sent) for sent in self.dongle.sent), 5 + 254)

        self.assertGreater(len(FakeLoader().scpWrap(bytes(240))), 255)
        self.assert_nothing_sent(script_with_one_load(240), "command 4 is too long for the secure channel")

    def test_bundle_of_another_app_is_refused_before_any_exchange(self) -> None:
        bundle_dir = self.script_path.parent
        manifest = {
            "schema": 1,
            "app_name": "Bitcoin",
            "app_version": "1.0.0",
            "source": {"ref": "local", "commit": "", "official": False},
            "apps": [],
        }
        (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
        connect = mock.Mock()
        for uninstall in (False, True):
            with self.subTest(uninstall=uninstall), mock.patch.object(ledger_installer, "connect", connect):
                args = argparse.Namespace(bundle=bundle_dir, list=False, yes=True, verbose=False, uninstall=uninstall)
                with self.assertRaises(ledger_installer.InstallerError) as raised:
                    ledger_installer.run(args)
                self.assertIn("this installer only handles 'Gno.land'", str(raised.exception))
                connect.assert_not_called()

        manifest["app_name"] = "Gno.land"
        (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
        self.assertEqual(ledger_installer.load_bundle(bundle_dir).app_name, "Gno.land")

    def test_bundle_with_wrong_targets_is_refused_before_any_exchange(self) -> None:
        bundle_dir = self.script_path.parent

        def entry(device: str, target_id: str) -> dict[str, str]:
            return {
                "device": device,
                "target_id": target_id,
                "api_level": "25",
                "sdk_version": "1.0.0",
                "app_hash": hashlib.sha256(b"app").hexdigest(),
                "apdu_file": f"{device}.apdu",
                "apdu_sha256": hashlib.sha256(install_script().encode()).hexdigest(),
            }

        cases = {
            "Unsupported target flex (0x33200004)": [entry("flex", "0x33200004")],
            "Unsupported target europa": [entry("europa", "0x33500004")],
            "Invalid target ID": [entry("stax", "stax")],
            "two entries for one device": [entry("stax", "0x33200004"), entry("stax", "33200004")],
        }
        connect = mock.Mock()
        for message, entries in cases.items():
            manifest = {
                "schema": 1,
                "app_name": "Gno.land",
                "app_version": "1.0.0",
                "source": {"ref": "local", "commit": "", "official": False},
                "apps": entries,
            }
            (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
            for uninstall in (False, True):
                with self.subTest(message=message, uninstall=uninstall), mock.patch.object(ledger_installer, "connect", connect):
                    args = argparse.Namespace(bundle=bundle_dir, list=False, yes=True, verbose=False, uninstall=uninstall)
                    with self.assertRaises(ledger_installer.InstallerError) as raised:
                        ledger_installer.run(args)
                    self.assertIn(message, str(raised.exception))
                    connect.assert_not_called()

        manifest["apps"] = [entry("stax", "0x33200004"), entry("flex", "0x33300004")]
        (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
        self.assertEqual([app.target_id for app in ledger_installer.load_bundle(bundle_dir).apps], [0x33200004, 0x33300004])

    def test_bundle_with_a_malformed_identifier_is_refused_before_any_exchange(self) -> None:
        bundle_dir = self.script_path.parent
        good = hashlib.sha256(b"app").hexdigest()
        connect = mock.Mock()
        for app_hash in ("", good.upper(), good[:-1], good + "0", good + "\n", "hash-of-stax"):
            manifest: dict[str, Any] = {
                "schema": 1,
                "app_name": "Gno.land",
                "app_version": "1.0.0",
                "source": {"ref": "local", "commit": "", "official": False},
                "apps": [
                    {
                        "device": "stax",
                        "target_id": "0x33200004",
                        "api_level": "25",
                        "sdk_version": "1.0.0",
                        "app_hash": app_hash,
                        "apdu_file": "stax.apdu",
                        "apdu_sha256": hashlib.sha256(install_script().encode()).hexdigest(),
                    }
                ],
            }
            (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
            for uninstall in (False, True):
                with (
                    self.subTest(app_hash=app_hash, uninstall=uninstall),
                    mock.patch.object(ledger_installer, "connect", connect),
                ):
                    args = argparse.Namespace(bundle=bundle_dir, list=False, yes=True, verbose=False, uninstall=uninstall)
                    with self.assertRaises(ledger_installer.InstallerError) as raised:
                        ledger_installer.run(args)
                    self.assertIn("an app identifier is not 64 lowercase hexadecimal characters", str(raised.exception))
                    connect.assert_not_called()

        manifest["apps"][0]["app_hash"] = good
        (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
        self.assertEqual(ledger_installer.load_bundle(bundle_dir).apps[0].app_hash, good)

    def manifest(self, **entry_changes: object) -> dict[str, Any]:
        script = install_script()
        self.script_path.write_text(script)
        entry = {
            "device": "stax",
            "target_id": "0x33200004",
            "api_level": "25",
            "sdk_version": "1.0.0",
            "app_hash": hashlib.sha256(b"app").hexdigest(),
            "apdu_file": "stax.apdu",
            "apdu_sha256": hashlib.sha256(script.encode()).hexdigest(),
        }
        return {
            "schema": 1,
            "app_name": "Gno.land",
            "app_version": "1.0.0",
            "source": {"ref": "local", "commit": "", "official": False},
            "apps": [{**entry, **entry_changes}],
        }

    def run_main(self, manifest: object, *options: str) -> tuple[int, str]:
        """Run the installer's entry point on a bundle directory holding `manifest`; return its status and stderr."""
        bundle_dir = self.script_path.parent
        text = manifest if isinstance(manifest, str) else json.dumps(manifest)
        (bundle_dir / "manifest.json").write_text(text)
        argv = ["installer", "--bundle", str(bundle_dir), "--yes", *options]
        with (
            mock.patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            status = ledger_installer.main()
        return status, stderr.getvalue()

    def test_script_borrowed_from_another_device_is_refused_before_any_exchange(self) -> None:
        connect = mock.Mock()
        for apdu_file in ("flex.apdu", "sub/stax.apdu", "./stax.apdu", "../stax.apdu", ""):
            for options in ((), ("--uninstall",)):
                with self.subTest(apdu_file=apdu_file, options=options), mock.patch.object(ledger_installer, "connect", connect):
                    status, stderr = self.run_main(self.manifest(apdu_file=apdu_file), *options)
                    self.assertEqual(status, 1)
                    self.assertIn("the script of stax is not stax.apdu", stderr)
                    connect.assert_not_called()

    def test_unreadable_bundle_is_reported_as_an_error(self) -> None:
        manifest_path = self.script_path.parent / "manifest.json"
        complete = self.manifest()
        without_field = {key: value for key, value in complete.items() if key != "app_version"}
        without_source_field = {**complete, "source": {"ref": "local", "commit": ""}}
        without_entry_field = self.manifest()
        del without_entry_field["apps"][0]["sdk_version"]
        cases: dict[str, object] = {
            "Cannot read the bundle manifest": json.dumps(complete)[:40],
            "it is not an object": [],
            "it has no text field 'app_version'": without_field,
            "its source has no boolean field 'official'": without_source_field,
            "its source is not an object": {**complete, "source": "local"},
            "it has no list 'apps'": {**complete, "apps": {}},
            "a device entry is not an object": {**complete, "apps": ["stax"]},
            "a device entry has no text field 'sdk_version'": without_entry_field,
            "a device entry has no text field 'app_hash'": self.manifest(app_hash=None),
        }
        connect = mock.Mock()
        for message, manifest in cases.items():
            with self.subTest(message=message), mock.patch.object(ledger_installer, "connect", connect):
                status, stderr = self.run_main(manifest)
                self.assertEqual(status, 1)
                self.assertIn(message, stderr)
                self.assertIn(str(manifest_path), stderr)
                connect.assert_not_called()

    def test_missing_script_is_reported_as_an_error(self) -> None:
        manifest = self.manifest()
        self.script_path.unlink()
        (self.script_path.parent / "manifest.json").write_text(json.dumps(manifest))
        argv = ["installer", "--bundle", str(self.script_path.parent), "--yes"]
        with (
            mock.patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            self.assertEqual(ledger_installer.main(), 1)
        self.assertIn(f"Cannot read the app file {self.script_path}", stderr.getvalue())
        self.assertEqual(self.dongle.sent, [ledger_installer.GET_DEVICE_INFO_APDU])
        self.secure_channel.assert_not_called()

    def test_script_that_is_not_a_regular_file_is_not_read(self) -> None:
        manifest = self.manifest()
        flex_script = self.script_path.with_name("flex.apdu")
        self.script_path.rename(flex_script)

        os.symlink(flex_script, self.script_path)
        status, stderr = self.run_main(manifest)
        self.assertEqual(status, 1)
        self.assertIn(f"Cannot read the app file {self.script_path}", stderr)
        self.assertEqual(self.dongle.sent, [ledger_installer.GET_DEVICE_INFO_APDU])
        self.secure_channel.assert_not_called()

        with mock.patch.object(ledger_installer.os, "O_NOFOLLOW", 0):
            status, stderr = self.run_main(manifest)
        self.assertEqual(status, 1)
        self.assertIn("it is a symbolic link", stderr)
        self.secure_channel.assert_not_called()

        # Without O_NOFOLLOW, a name that leads to another file than the one opened is refused too.
        real_lstat = os.lstat
        other = self.script_path.with_name("other.apdu")
        other.write_text(install_script())

        def lstat(path: Any, **kwargs: Any) -> os.stat_result:
            return real_lstat(other if path == self.script_path else path, **kwargs)

        self.script_path.unlink()
        flex_script.rename(self.script_path)
        with mock.patch.object(ledger_installer.os, "O_NOFOLLOW", 0), mock.patch.object(ledger_installer.os, "lstat", lstat):
            status, stderr = self.run_main(manifest)
        self.assertEqual(status, 1)
        self.assertIn("or was replaced while it was opened", stderr)
        self.secure_channel.assert_not_called()
        self.assertEqual(self.run_main(manifest), (0, ""))
        self.secure_channel.reset_mock()

        self.script_path.unlink()
        self.script_path.mkdir()
        status, stderr = self.run_main(manifest)
        self.assertEqual(status, 1)
        self.assertIn(f"Cannot read the app file {self.script_path}", stderr)
        self.secure_channel.assert_not_called()

    def test_schema_must_be_the_integer_1(self) -> None:
        manifest_path = self.script_path.parent / "manifest.json"
        without_schema = {key: value for key, value in self.manifest().items() if key != "schema"}
        for schema in (None, True, 1.0, 2, "1"):
            with self.subTest(schema=schema):
                manifest = without_schema if schema is None else {**without_schema, "schema": schema}
                status, stderr = self.run_main(manifest, "--list")
                self.assertEqual(status, 1)
                self.assertIn(f"Unsupported bundle format in {manifest_path}: schema {schema!r}", stderr)
        self.assertEqual(self.run_main(self.manifest(), "--list"), (0, ""))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs os.mkfifo")
    def test_script_that_is_a_fifo_is_refused_without_waiting(self) -> None:
        manifest = self.manifest()
        self.script_path.unlink()
        os.mkfifo(self.script_path)
        result: list[tuple[int, str]] = []
        thread = threading.Thread(target=lambda: result.append(self.run_main(manifest)), daemon=True)
        thread.start()
        thread.join(timeout=5)
        if thread.is_alive():
            # Let the blocked open return, so the thread does not outlive the test.
            os.close(os.open(self.script_path, os.O_WRONLY))
            thread.join(timeout=5)
            self.fail("the installer waited on the FIFO")
        status, stderr = result[0]
        self.assertEqual(status, 1)
        self.assertIn(f"Cannot read the app file {self.script_path} (it is not a regular file)", stderr)
        self.assertEqual(self.dongle.sent, [ledger_installer.GET_DEVICE_INFO_APDU])
        self.secure_channel.assert_not_called()

    def test_script_and_manifest_over_their_size_bounds_are_refused(self) -> None:
        manifest = self.manifest()
        script_size = len(install_script())
        with mock.patch.object(ledger_installer, "MAX_SCRIPT_SIZE", script_size - 1):
            status, stderr = self.run_main(manifest)
        self.assertEqual(status, 1)
        self.assertIn(f"Cannot read the app file {self.script_path} (it is larger than {script_size - 1} bytes)", stderr)
        self.secure_channel.assert_not_called()

        manifest_size = len(json.dumps(manifest))
        connect = mock.Mock()
        with (
            mock.patch.object(ledger_installer, "MAX_MANIFEST_SIZE", manifest_size - 1),
            mock.patch.object(ledger_installer, "connect", connect),
        ):
            status, stderr = self.run_main(manifest)
        self.assertEqual(status, 1)
        self.assertIn(f"Cannot read the bundle manifest {self.script_path.parent / 'manifest.json'}", stderr)
        self.assertIn(f"it is larger than {manifest_size - 1} bytes", stderr)
        connect.assert_not_called()

        with (
            mock.patch.object(ledger_installer, "MAX_SCRIPT_SIZE", script_size),
            mock.patch.object(ledger_installer, "MAX_MANIFEST_SIZE", manifest_size),
        ):
            self.assertEqual(self.run_main(manifest), (0, ""))

    def test_deeply_nested_manifest_is_reported_as_an_error(self) -> None:
        connect = mock.Mock()
        with mock.patch.object(ledger_installer, "connect", connect):
            nested = "[" * 400_000 + "]" * 400_000
            with self.assertRaises(RecursionError):
                json.loads(nested)
            status, stderr = self.run_main(nested)
        self.assertEqual(status, 1)
        self.assertIn(f"Cannot read the bundle manifest {self.script_path.parent / 'manifest.json'}", stderr)
        connect.assert_not_called()

    def run_cli(self, manifest: dict[str, Any], *options: str, answer: str = "n") -> tuple[int, str, list[str]]:
        """Run the entry point without `--yes`; return its status, its standard output and the prompts it showed."""
        bundle_dir = self.script_path.parent
        (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
        prompts: list[str] = []

        def answer_prompt(prompt: str = "") -> str:
            prompts.append(prompt)
            return answer

        with (
            mock.patch.object(sys, "argv", ["installer", "--bundle", str(bundle_dir), *options]),
            mock.patch("builtins.input", answer_prompt),
            contextlib.redirect_stdout(io.StringIO()) as stdout,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            status = ledger_installer.main()
        return status, stdout.getvalue(), prompts

    def test_list_and_prompt_show_the_manifest_texts_as_they_are(self) -> None:
        manifest = self.manifest(api_level="27", sdk_version="v27.3.1")
        manifest["source"] = {"ref": "branch main", "commit": "0123456789abcdef" * 2 + "01234567", "official": False}
        app_hash = manifest["apps"][0]["app_hash"]

        status, stdout, prompts = self.run_cli(manifest, "--list")
        self.assertEqual((status, prompts), (0, []))
        self.assertEqual(
            stdout,
            "Gno.land 1.0.0 (development build, built from branch main @ 0123456789abcdef0123456789abcdef01234567)\n"
            f"  Stax         api_level=27 sdk=v27.3.1 hash={app_hash}\n",
        )

        status, stdout, prompts = self.run_cli(manifest)
        self.assertEqual((status, prompts), (1, ["Do you want to install Gno.land 1.0.0? [y/N] "]))
        self.assertIn("\n=== Gno.land 1.0.0 installer ===\n", stdout)
        self.assertIn("\nBuilt from: branch main @ 0123456789abcdef0123456789abcdef01234567\n", stdout)

        manifest["source"]["commit"] = ""
        status, stdout, prompts = self.run_cli(manifest, "--list")
        self.assertEqual(stdout.splitlines()[0], "Gno.land 1.0.0 (development build, built from branch main @ unknown commit)")
        self.assertEqual(self.run_cli(manifest, "--uninstall")[2], ["Do you want to remove Gno.land 1.0.0? [y/N] "])
        self.assertEqual(self.dongle.sent, [])

    def test_manifest_text_that_could_alter_the_display_is_refused(self) -> None:
        fake_row = "\n  Flex         api_level=27 sdk=v27.3.1 hash=" + "0" * 64
        hostile: dict[str, list[tuple[str, Any]]] = {
            "app_version is not three numbers": [
                ("top", {"app_version": "1.0.0" + fake_row}),
                ("top", {"app_version": "1.0.0\r"}),
            ],
            "ref is not 1 to 255 printable ASCII": [
                ("source", {"ref": "main" + fake_row}),
                ("source", {"ref": "main\x1b[1A\x1b[2K"}),
            ],
            "commit is not empty or 40 lowercase": [("source", {"commit": "abc\n"}), ("source", {"commit": "ABC"})],
            "api_level is not 1 to 4 decimal digits": [
                ("entry", {"api_level": "27" + fake_row}),
                ("entry", {"api_level": "27 "}),
            ],
            "sdk_version is not 1 to 64 printable ASCII": [
                ("entry", {"sdk_version": "v1\x08\x08"}),
                ("entry", {"sdk_version": "v1\u202e"}),
            ],
            "Invalid target ID": [("entry", {"target_id": "0x33200004\n"}), ("entry", {"target_id": " 0x33200004"})],
            "device is not 1 to 32 lowercase letters": [("entry", {"device": "stax\x1b[2K"}), ("entry", {"device": "stax\n"})],
        }
        connect = mock.Mock()
        for message, cases in hostile.items():
            for where, change in cases:
                manifest = self.manifest(**(change if where == "entry" else {}))
                if where == "top":
                    manifest.update(change)
                if where == "source":
                    manifest["source"].update(change)
                for options in (("--list",), (), ("--uninstall",)):
                    with self.subTest(change=change, options=options), mock.patch.object(ledger_installer, "connect", connect):
                        status, stdout, prompts = self.run_cli(manifest, *options)
                        self.assertEqual((status, stdout, prompts), (1, "", []))
                        connect.assert_not_called()
                status, stderr = self.run_main(manifest, "--list")
                self.assertIn(message, stderr)
                self.assertEqual(len(stderr.strip().splitlines()), 1)
                self.assertTrue(stderr.isprintable() or stderr.replace("\n", "").isprintable())

    def test_missing_or_unreachable_manifest_is_reported_as_an_error(self) -> None:
        bundle_dir = self.script_path.parent
        manifest_path = bundle_dir / "manifest.json"
        connect = mock.Mock()
        argv = ["installer", "--bundle", str(bundle_dir), "--yes"]

        def run() -> tuple[int, str]:
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(ledger_installer, "connect", connect),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                return ledger_installer.main(), stderr.getvalue()

        self.assertEqual(run(), (1, f"\nError: No app bundle found: {manifest_path} does not exist.\n"))

        manifest_path.write_text(json.dumps(self.manifest()))
        bundle_dir.chmod(0)
        self.addCleanup(bundle_dir.chmod, 0o700)
        if os.access(manifest_path, os.R_OK):
            self.skipTest("this user can read a file in a directory without permissions")
        status, stderr = run()
        self.assertEqual(status, 1)
        self.assertIn(f"Cannot read the bundle manifest {manifest_path}", stderr)
        self.assertIn("Permission", stderr)
        connect.assert_not_called()

    def test_complete_bundle_installs_through_the_entry_point(self) -> None:
        status, stderr = self.run_main(self.manifest())
        self.assertEqual((status, stderr), (0, ""))
        self.assertEqual(len(self.dongle.sent), 1 + len(install_script().splitlines()))

    def test_script_of_another_app_is_not_sent(self) -> None:
        self.assert_nothing_sent(install_script(app_name="Bitcoin"), "does not delete the app named 'Gno.land'")

    def test_script_with_a_wrong_length_byte_is_not_sent(self) -> None:
        lines = install_script().splitlines()
        lines[3] = "e000000004060000"
        self.assert_nothing_sent("\n".join(lines) + "\n", "declares 4 data bytes and holds 3")

    def test_script_that_is_not_hexadecimal_is_not_sent(self) -> None:
        self.assert_nothing_sent(install_script() + "zz\n", "not all lowercase hexadecimal")

    def test_script_with_a_wrong_checksum_is_not_sent(self) -> None:
        checksum = hashlib.sha256(install_script(2).encode()).hexdigest()
        self.assert_nothing_sent(install_script(), "checksum mismatch", checksum)


if __name__ == "__main__":
    unittest.main()
