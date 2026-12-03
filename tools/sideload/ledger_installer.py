#!/usr/bin/env python3
"""Install (sideload) this Ledger app on a physical device over USB.

Meant to be frozen into a single executable with the bundle produced by `make_bundle.py` embedded, so
that an end user only has to plug the device and run it. The APDU scripts are replayed through the
same secure channel as `python -m ledgerblue.runScript --scp`, which is what `cargo ledger build --load`
uses.
"""

import argparse
import contextlib
import hashlib
import io
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

from apdu_script import (
    APDU_HEADER_LEN,
    APP_HASH,
    APP_NAME,
    MAX_MANIFEST_SIZE,
    MAX_SCRIPT_SIZE,
    ScriptError,
    check_field,
    check_target,
    parse_install_script,
    read_at_most,
)
from ledgerblue.comm import get_possible_error_cause, getDongle
from ledgerblue.commException import CommException
from ledgerblue.deployed import getDeployedSecretV2
from ledgerblue.ecWrapper import PrivateKey
from ledgerblue.hexLoader import HexLoader

MANIFEST_NAME = "manifest.json"
MANIFEST_SCHEMA = 1
ENTRY_FIELDS = ("device", "target_id", "api_level", "sdk_version", "app_hash", "apdu_file", "apdu_sha256")

# Dashboard "get device info" command: the response starts with the 4-byte target ID.
GET_DEVICE_INFO_APDU = bytes([0xE0, 0x01, 0x00, 0x00, 0x00])
TARGET_ID_LEN = 4
SECURE_CHANNEL_CLA = 0xE0

# Display names only; the bundle manifest is the authority on which targets can be installed.
DEVICE_NAMES = {
    0x33000004: "Nano X",
    0x33100004: "Nano S Plus",
    0x33200004: "Stax",
    0x33300004: "Flex",
    0x33400004: "Apex P",
}
NANO_X_TARGET_ID = 0x33000004

SW_DENIED = 0x6985
SW_LOCKED = 0x5515
SW_NOT_ON_DASHBOARD = (0x6D00, 0x6E00)
SW_OS_INCOMPATIBLE = 0x511F
SW_NO_SIDELOAD = 0x5120
SW_NOT_ENOUGH_SPACE = (0x6A84, 0x6A85)

LINUX_UDEV_HINT = (
    "On Linux, the device is only visible once Ledger's udev rules are installed:\n"
    "    wget -q -O - https://raw.githubusercontent.com/LedgerHQ/udev-rules/master/add_udev_rules.sh | sudo bash\n"
    "then unplug and replug the device."
)


class InstallerError(Exception):
    """An error with a message meant for the end user."""


@dataclass(frozen=True)
class AppEntry:
    device: str
    target_id: int
    api_level: str
    sdk_version: str
    app_hash: str
    apdu_path: Path
    apdu_sha256: str


@dataclass(frozen=True)
class Source:
    ref: str
    commit: str
    official: bool

    def describe(self) -> str:
        return f"{self.ref} @ {self.commit or 'unknown commit'}"


@dataclass(frozen=True)
class Bundle:
    app_name: str
    app_version: str
    source: Source
    apps: list[AppEntry]

    def for_target(self, target_id: int) -> AppEntry | None:
        return next((app for app in self.apps if app.target_id == target_id), None)


def default_bundle_dir() -> Path:
    # PyInstaller unpacks embedded data files under sys._MEIPASS.
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "bundle"


def load_bundle(bundle_dir: Path) -> Bundle:
    """Read and check the manifest of a bundle. Every refusal is an `InstallerError` that names the manifest."""
    manifest_path = bundle_dir / MANIFEST_NAME

    def require(condition: object, problem: str) -> None:
        if not condition:
            raise InstallerError(f"Invalid bundle manifest {manifest_path}: {problem}.")

    def require_strings(holder: object, what: str, fields: tuple[str, ...]) -> None:
        if not isinstance(holder, dict):
            raise InstallerError(f"Invalid bundle manifest {manifest_path}: {what} is not an object.")
        for field in fields:
            require(isinstance(holder.get(field), str), f"{what} has no text field {field!r}")

    try:
        manifest = json.loads(read_regular_file(manifest_path, MAX_MANIFEST_SIZE))
    except FileNotFoundError:
        raise InstallerError(f"No app bundle found: {manifest_path} does not exist.") from None
    # Deeply nested JSON exhausts the decoder's recursion.
    except (OSError, ValueError, RecursionError) as e:
        raise InstallerError(f"Cannot read the bundle manifest {manifest_path} ({e}).") from e
    require(isinstance(manifest, dict), "it is not an object")
    schema = manifest.get("schema")
    # `True` and `1.0` equal 1 without being the integer the bundler writes.
    if type(schema) is not int or schema != MANIFEST_SCHEMA:
        raise InstallerError(
            f"Unsupported bundle format in {manifest_path}: schema {schema!r}, where this installer reads {MANIFEST_SCHEMA}."
        )
    require_strings(manifest, "it", ("app_name", "app_version"))
    if manifest["app_name"] != APP_NAME:
        raise InstallerError(f"This bundle is for {manifest['app_name']!r}: this installer only handles {APP_NAME!r}.")
    source = manifest.get("source")
    require_strings(source, "its source", ("ref", "commit"))
    require(isinstance(source.get("official"), bool), "its source has no boolean field 'official'")
    entries = manifest.get("apps")
    require(isinstance(entries, list), "it has no list 'apps'")
    try:
        check_field("app_version", manifest["app_version"])
        check_field("ref", source["ref"])
        check_field("commit", source["commit"])
    except ValueError as e:
        raise InstallerError(f"Invalid bundle manifest {manifest_path}: {e}.") from e

    apps: list[AppEntry] = []
    for entry in entries:
        require_strings(entry, "a device entry", ENTRY_FIELDS)
        try:
            check_field("api_level", entry["api_level"])
            check_field("sdk_version", entry["sdk_version"])
            target_id = check_target(entry["device"], entry["target_id"])
        except ValueError as e:
            raise InstallerError(f"Invalid bundle manifest {manifest_path}: {e}.") from e
        require(all(app.target_id != target_id for app in apps), "it holds two entries for one device")
        require(APP_HASH.fullmatch(entry["app_hash"]), "an app identifier is not 64 lowercase hexadecimal characters")
        # The bundler names each script after its device, so an entry cannot borrow another device's script.
        require(entry["apdu_file"] == f"{entry['device']}.apdu", f"the script of {entry['device']} is not {entry['device']}.apdu")
        apps.append(
            AppEntry(
                device=entry["device"],
                target_id=target_id,
                api_level=entry["api_level"],
                sdk_version=entry["sdk_version"],
                app_hash=entry["app_hash"],
                apdu_path=bundle_dir / f"{entry['device']}.apdu",
                apdu_sha256=entry["apdu_sha256"],
            )
        )
    bundle_source = Source(ref=source["ref"], commit=source["commit"], official=source["official"])
    return Bundle(app_name=manifest["app_name"], app_version=manifest["app_version"], source=bundle_source, apps=apps)


def read_regular_file(path: Path, limit: int) -> bytes:
    """Read `path` if it is a regular file itself, not a symlink to one, of at most `limit` bytes."""
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    # Without O_NONBLOCK, opening a FIFO waits for a writer and never reaches the check below.
    fd = os.open(path, os.O_RDONLY | no_follow | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as f:
        opened = os.fstat(f.fileno())
        if not stat.S_ISREG(opened.st_mode):
            raise OSError("it is not a regular file")
        # Windows has no O_NOFOLLOW: there, a link is told by the name not being the file that was opened.
        named = os.lstat(path)
        if stat.S_ISLNK(named.st_mode) or not os.path.samestat(named, opened):
            raise OSError("it is a symbolic link, or was replaced while it was opened")
        return read_at_most(f, limit)


def read_verified_apdus(app: AppEntry, app_name: str) -> list[bytes]:
    """Read the install script, refusing it unless it matches the manifest checksum and fully installs `app_name`."""
    try:
        content = read_regular_file(app.apdu_path, MAX_SCRIPT_SIZE)
    except OSError as e:
        raise InstallerError(f"Cannot read the app file {app.apdu_path} ({e}). Download the installer again.") from e
    if hashlib.sha256(content).hexdigest() != app.apdu_sha256:
        raise InstallerError(f"The app file {app.apdu_path.name} is corrupted (checksum mismatch). Download the installer again.")
    try:
        return parse_install_script(content, app_name)
    except ScriptError as e:
        raise InstallerError(
            f"The app file {app.apdu_path.name} is malformed ({e}). "
            "The secure channel was not opened and no loader command was sent."
        ) from e


def device_name(target_id: int) -> str:
    return DEVICE_NAMES.get(target_id, f"unknown device (target ID {target_id:#010x})")


def explain_status(sw: int) -> str:
    if sw == SW_DENIED:
        return "The operation was rejected on the device."
    if sw == SW_LOCKED:
        return "The device is locked. Unlock it with your PIN and try again."
    if sw in SW_NOT_ON_DASHBOARD:
        return "An app is open on the device. Quit it to go back to the dashboard and try again."
    if sw == SW_OS_INCOMPATIBLE:
        return (
            "This build of the app does not match your device's OS version. Update your device with Ledger Live, "
            "then use the latest installer."
        )
    if sw == SW_NO_SIDELOAD:
        return "This device model does not allow installing apps outside Ledger Live."
    if sw in SW_NOT_ENOUGH_SPACE:
        return "Not enough space on the device. Uninstall some apps with Ledger Live and try again."
    return f"The device returned error {sw:#06x} ({get_possible_error_cause(sw)})."


def connect(verbose: bool):
    try:
        return getDongle(verbose)
    except CommException as e:
        hint = (
            "No Ledger device found. Check that it is plugged in over USB and unlocked, "
            "and that Ledger Live (or any other wallet app) is closed."
        )
        if sys.platform.startswith("linux"):
            hint += "\n" + LINUX_UDEV_HINT
        raise InstallerError(hint) from e


def get_target_id(dongle) -> int:
    response = dongle.exchange(bytearray(GET_DEVICE_INFO_APDU))
    if len(response) < TARGET_ID_LEN:
        raise InstallerError("Unexpected answer from the device. Make sure it is on the dashboard.")
    return int.from_bytes(response[:TARGET_ID_LEN], "big")


def open_secure_channel(dongle, target_id: int, verbose: bool) -> HexLoader:
    """Open the secure channel; the device asks the user to allow the (unofficial) manager."""
    root_private_key = PrivateKey()
    # ledgerblue prints key material details that are noise for end users.
    output = contextlib.nullcontext() if verbose else contextlib.redirect_stdout(io.StringIO())
    with output:
        secret = getDeployedSecretV2(dongle, bytearray.fromhex(root_private_key.serialize()), target_id)
    return HexLoader(dongle, SECURE_CHANNEL_CLA, True, secret)


def run_script(dongle, loader: HexLoader, apdus: list[bytes]) -> None:
    for index, apdu in enumerate(apdus, start=1):
        payload = loader.scpWrap(apdu[APDU_HEADER_LEN:])
        dongle.exchange(bytearray(apdu[:4]) + bytearray([len(payload)]) + bytearray(payload))
        print(f"\r  Transferring... {index * 100 // len(apdus):3d}%", end="", flush=True)
    print()


def confirm(question: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")


def print_warning(bundle: Bundle) -> None:
    print(
        f"\n=== {bundle.app_name} {bundle.app_version} installer ===\n\n"
        "This tool installs an app that is NOT distributed by Ledger Live. Your device will warn you that the\n"
        "manager is not genuine: this is expected. Only continue if you trust where you got this installer from.\n"
        "Your recovery phrase is never needed for this: never type it anywhere.\n"
    )
    print(f"Built from: {bundle.source.describe()}")
    if not bundle.source.official:
        print(
            "\n!!! DEVELOPMENT BUILD: this is not a released version. It may contain unfinished, untested or\n"
            "!!! unreviewed code. Install it on a test device only, never on a device holding real funds.\n"
        )


def install(bundle: Bundle, args: argparse.Namespace) -> None:
    print("\nPlug in your Ledger device, unlock it and stay on the dashboard (no app open).")
    print("Close Ledger Live and any other wallet software.")
    if not args.yes:
        input("Press Enter when ready...")

    dongle = connect(args.verbose)
    try:
        target_id = get_target_id(dongle)
        print(f"Detected device: {device_name(target_id)}")
        if target_id == NANO_X_TARGET_ID:
            raise InstallerError("Nano X does not allow installing apps outside Ledger Live.")
        app = bundle.for_target(target_id)
        if app is None:
            supported = ", ".join(device_name(a.target_id) for a in bundle.apps)
            raise InstallerError(f"This installer has no build for this device. Supported devices: {supported}.")

        if args.uninstall:
            print("\nOn your device, allow the manager, then confirm the removal.")
            loader = open_secure_channel(dongle, target_id, args.verbose)
            loader.deleteApp(bundle.app_name.encode())
            print(f"\nDone: {bundle.app_name} was removed from your device.")
            return

        apdus = read_verified_apdus(app, bundle.app_name)
        print(f"\nApp identifier (shown on the device during installation):\n  {app.app_hash}")
        print("\nOn your device, allow the manager, then confirm the installation if asked.")
        loader = open_secure_channel(dongle, target_id, args.verbose)
        run_script(dongle, loader, apdus)
        print(f"\nDone: {bundle.app_name} {bundle.app_version} is installed on your device.")
    except CommException as e:
        raise InstallerError(explain_status(e.sw)) from e
    finally:
        dongle.close()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", type=Path, default=default_bundle_dir(), help="Bundle directory from make_bundle.py")
    parser.add_argument("--uninstall", action="store_true", help="Remove the app from the device instead of installing it")
    parser.add_argument("--list", action="store_true", help="Show the bundle content and exit")
    parser.add_argument("-y", "--yes", action="store_true", help="Do not ask for confirmation on the computer")
    parser.add_argument("-v", "--verbose", action="store_true", help="Log APDU exchanges")
    return parser.parse_args()


def is_double_clicked() -> bool:
    # A frozen executable launched from a file explorer gets no arguments; keep its console open at the end.
    return getattr(sys, "frozen", False) and len(sys.argv) == 1


def run(args: argparse.Namespace) -> int:
    bundle = load_bundle(args.bundle)
    if args.list:
        kind = "release" if bundle.source.official else "development build"
        print(f"{bundle.app_name} {bundle.app_version} ({kind}, built from {bundle.source.describe()})")
        for app in bundle.apps:
            print(f"  {device_name(app.target_id):<12} api_level={app.api_level} sdk={app.sdk_version} hash={app.app_hash}")
        return 0

    print_warning(bundle)
    action = "remove" if args.uninstall else "install"
    if not confirm(f"Do you want to {action} {bundle.app_name} {bundle.app_version}?", args.yes):
        print("Cancelled.")
        return 1
    install(bundle, args)
    return 0


def main() -> int:
    args = parse_args()
    try:
        status = run(args)
    except InstallerError as e:
        print(f"\nError: {e}", file=sys.stderr)
        status = 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        status = 1
    if is_double_clicked():
        with contextlib.suppress(EOFError):
            input("\nPress Enter to close this window.")
    return status


if __name__ == "__main__":
    sys.exit(main())
