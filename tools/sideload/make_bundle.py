#!/usr/bin/env python3
"""Package `cargo ledger build` outputs into a sideload bundle consumed by `ledger_installer.py`.

The input is a cargo target directory (local `target/` or the CI `app_binaries` artifact) laid out as
`<device>/release/<elf>` next to the `<elf>.apdu` install script and `<elf>.sha256` application hash
that cargo-ledger generates. The bundle holds one `<device>.apdu` per device plus a `manifest.json`
describing each of them, so the installer never has to parse an ELF or rebuild load parameters.
"""

import argparse
import contextlib
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

try:
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile
except ModuleNotFoundError as e:
    raise SystemExit("Missing dependency 'pyelftools'. Install it with: python3 -m pip install pyelftools") from e

from apdu_script import ScriptError, parse_install_script

MANIFEST_NAME = "manifest.json"
# The installer deletes the app of this name from the device, to install and to uninstall.
APP_NAME = "Gno.land"
MANIFEST_SCHEMA = 1
MANIFEST_KEYS = {"schema", "app_name", "app_version", "source", "apps"}
ENTRY_KEYS = {"device", "target_id", "api_level", "sdk_version", "app_hash", "apdu_file", "apdu_sha256"}
# The app hash `cargo ledger build` writes, which the device shows during the installation.
APP_HASH = re.compile(r"[0-9a-f]{64}")
METADATA_SECTIONS = ("target", "target_id", "app_name", "app_version", "api_level", "sdk_version")
# The Nano X OS rejects apps loaded outside Ledger Live.
SIDELOAD_UNSUPPORTED_TARGETS = {"nanox"}
# `ledger.target` and `ledger.target_id` of the devices an app can be sideloaded on. The installer
# picks a script by target ID alone, so a bundle holds each ID at most once, under its own name.
SIDELOAD_TARGETS = {
    "nanos2": 0x33100004,  # Nano S Plus
    "stax": 0x33200004,
    "flex": 0x33300004,
    "apex_p": 0x33400004,
}


def read_elf_metadata(elf_path: Path) -> dict[str, str] | None:
    """Return the `ledger.*` metadata sections of a Ledger app ELF, or None if the file is not one."""
    with elf_path.open("rb") as f:
        try:
            elf = ELFFile(f)
        except ELFError:
            return None
        metadata = {}
        for name in METADATA_SECTIONS:
            section = elf.get_section_by_name(f"ledger.{name}")
            if section is None:
                return None
            try:
                metadata[name] = section.data().decode("utf-8").strip()
            except UnicodeDecodeError:
                raise SystemExit(f"{elf_path}: section ledger.{name} is not valid UTF-8") from None
        return metadata


def find_apps(target_dir: Path) -> list[tuple[Path, dict[str, str]]]:
    apps = []
    for elf_path in sorted(target_dir.glob("*/release/*")):
        if not elf_path.is_file() or elf_path.suffix:
            continue
        metadata = read_elf_metadata(elf_path)
        if metadata is not None:
            apps.append((elf_path, metadata))
    return apps


def check_target(device: str, target_id: str) -> None:
    """Refuse a target that is not one of `SIDELOAD_TARGETS`, name and ID together."""
    try:
        numeric_id = int(target_id, 16)
    except ValueError:
        raise SystemExit(f"Invalid target ID {target_id!r} for {device}") from None
    if SIDELOAD_TARGETS.get(device) != numeric_id:
        supported = ", ".join(f"{name} ({value:#010x})" for name, value in SIDELOAD_TARGETS.items())
        raise SystemExit(f"Unsupported target {device} ({target_id}). Supported targets: {supported}")


def bundle_files(directory: Path) -> dict[str, str] | None:
    """Return the SHA-256 expected of each file of the bundle in `directory`, or None if it holds anything else.

    An empty directory has no file. A script is expected to have the checksum the manifest records.
    """
    content = list(directory.iterdir())
    if not content:
        return {}
    manifest_path = directory / MANIFEST_NAME
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return None
    try:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
    except ValueError:
        return None
    if not isinstance(manifest, dict) or manifest.keys() != MANIFEST_KEYS or manifest["schema"] != MANIFEST_SCHEMA:
        return None
    entries = manifest["apps"]
    if not isinstance(entries, list) or not all(isinstance(entry, dict) and entry.keys() == ENTRY_KEYS for entry in entries):
        return None
    if not all(isinstance(entry["apdu_file"], str) and isinstance(entry["apdu_sha256"], str) for entry in entries):
        return None
    expected = {entry["apdu_file"]: entry["apdu_sha256"] for entry in entries}
    expected[MANIFEST_NAME] = hashlib.sha256(manifest_bytes).hexdigest()
    if {path.name for path in content} != expected.keys() or any(path.is_symlink() or not path.is_file() for path in content):
        return None
    return expected


def remove_files(directory: Path, digests: dict[str, str]) -> None:
    """Remove `directory` if it holds exactly files with these SHA-256, and otherwise nothing of it."""
    try:
        paths = [directory / name for name in digests]
        if not all(not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest() == digests[p.name] for p in paths):
            raise OSError
        for path in paths:
            path.unlink()
        directory.rmdir()
    except OSError:
        print(f"Left {directory} in place: it holds files this tool did not write", file=sys.stderr)


def replace_bundle(out_dir: Path, files: dict[str, bytes]) -> None:
    """Write `files` as the whole content of `out_dir`, leaving an existing bundle untouched on failure."""
    # Not `resolve()`, which would follow a symlink given as the output.
    out_dir = Path(os.path.abspath(out_dir))
    if out_dir.is_symlink():
        raise SystemExit(f"Refusing to replace {out_dir}: it is a symbolic link")
    if out_dir.exists() and (not out_dir.is_dir() or bundle_files(out_dir) is None):
        raise SystemExit(
            f"Refusing to replace {out_dir}: it is neither an empty directory nor a bundle holding only its own files"
        )

    out_dir.parent.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix=f".{out_dir.name}.", dir=out_dir.parent))
    staged = work_dir / "new"
    previous = work_dir / "old"
    previous_files: dict[str, str] | None = None
    moved_aside = False
    installed = False
    try:
        staged.mkdir()
        for name, content in files.items():
            (staged / name).write_bytes(content)

        if os.path.lexists(out_dir):
            moved_aside = True
            out_dir.rename(previous)
            # The entry may have changed since it was checked. A symlink is not followed: it may no longer resolve from here.
            if not previous.is_symlink() and previous.is_dir():
                previous_files = bundle_files(previous)
            if previous_files is None:
                raise SystemExit(f"Refusing to replace {out_dir}: its content changed while the bundle was built")
        staged.rename(out_dir)
        installed = True
    finally:
        if moved_aside and not installed and os.path.lexists(previous):
            # A failed restoration leaves the work directory in place: it holds the only copy.
            try:
                previous.rename(out_dir)
            except BaseException:
                print(f"The previous bundle was not restored. It is in {previous}: move it back to {out_dir}", file=sys.stderr)
                raise
        # Only files known to be this tool's are removed: anything else found there stays.
        if installed and previous_files is not None:
            remove_files(previous, previous_files)
        if staged.is_dir():
            remove_files(staged, {name: hashlib.sha256(content).hexdigest() for name, content in files.items()})
        with contextlib.suppress(OSError):
            work_dir.rmdir()


def make_bundle(target_dir: Path, out_dir: Path, source: dict[str, str | bool]) -> dict:
    found = find_apps(target_dir)
    if not found:
        raise SystemExit(f"No Ledger app ELF found under {target_dir}/<device>/release/")
    apps = []
    for elf_path, metadata in found:
        if metadata["target"] in SIDELOAD_UNSUPPORTED_TARGETS:
            print(f"  - {metadata['target']:<10} skipped: sideloading is not supported on this device")
        else:
            apps.append((elf_path, metadata))
    if not apps:
        raise SystemExit("No sideloadable device in the build outputs")

    names = {(m["app_name"], m["app_version"]) for _, m in apps}
    if len(names) != 1:
        raise SystemExit(f"Refusing to mix different apps or versions in one bundle: {sorted(names)}")
    app_name, app_version = names.pop()
    if app_name != APP_NAME:
        raise SystemExit(f"Refusing to bundle {app_name!r}: this tool packages the app named {APP_NAME!r}")

    entries: list[dict[str, str]] = []
    files: dict[str, bytes] = {}
    for elf_path, metadata in apps:
        device = metadata["target"]
        check_target(device, metadata["target_id"])
        apdu_src = elf_path.with_suffix(".apdu")
        hash_src = elf_path.with_suffix(".sha256")
        for required in (apdu_src, hash_src):
            if not required.is_file():
                raise SystemExit(f"Missing {required} (generated by `cargo ledger build`)")

        apdu_name = f"{device}.apdu"
        if apdu_name in files:
            raise SystemExit(f"Two builds of {device} under {target_dir}: keep one")
        files[apdu_name] = apdu_src.read_bytes()
        try:
            parse_install_script(files[apdu_name], app_name)
        except ScriptError as e:
            raise SystemExit(f"{apdu_src} is not a complete install script: {e}") from None
        app_hash = hash_src.read_text().strip()
        if not APP_HASH.fullmatch(app_hash):
            raise SystemExit(f"{hash_src} does not hold a SHA-256 in lowercase hexadecimal")
        entries.append(
            {
                "device": device,
                "target_id": metadata["target_id"],
                "api_level": metadata["api_level"],
                "sdk_version": metadata["sdk_version"],
                "app_hash": app_hash,
                "apdu_file": apdu_name,
                "apdu_sha256": hashlib.sha256(files[apdu_name]).hexdigest(),
            }
        )
        print(f"  + {device:<10} target_id={metadata['target_id']} api_level={metadata['api_level']}")

    if source.get("official"):
        missing = sorted(SIDELOAD_TARGETS.keys() - {entry["device"] for entry in entries})
        if missing:
            raise SystemExit(f"An official bundle needs every sideloadable device, missing: {', '.join(missing)}")
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "app_name": app_name,
        "app_version": app_version,
        "source": source,
        "apps": entries,
    }
    files[MANIFEST_NAME] = (json.dumps(manifest, indent=2) + "\n").encode()
    replace_bundle(out_dir, files)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target_dir", type=Path, help="Cargo target directory containing <device>/release/<elf>")
    parser.add_argument("out_dir", type=Path, help="Output bundle directory")
    parser.add_argument("--source-ref", default="local", help="Branch, pull request or tag the app was built from")
    parser.add_argument("--commit", default="", help="Commit SHA the app was built from")
    parser.add_argument("--official", action="store_true", help="The bundle is a tagged release, not a development build")
    args = parser.parse_args()

    source: dict[str, str | bool] = {"ref": args.source_ref, "commit": args.commit, "official": args.official}
    manifest = make_bundle(args.target_dir, args.out_dir, source)
    print(f"Bundle for '{manifest['app_name']}' {manifest['app_version']} written to {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
