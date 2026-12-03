"""Tests of what `ledger_installer.py` checks before it sends an install script to a device."""

import argparse
import contextlib
import hashlib
import io
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    import ledgerblue  # noqa: F401
except ModuleNotFoundError:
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
from test_make_bundle import install_script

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
    def scpWrap(self, data: bytes) -> bytes:
        return data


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
        self.assertEqual(self.dongle.sent[1:], [bytes.fromhex(line) for line in script.splitlines()])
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
