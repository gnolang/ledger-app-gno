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

from apdu_script import APP_NAME, ScriptError, parse_install_script

MANIFEST_NAME = "manifest.json"
STAGED_NAME = "bundle"
MANIFEST_SCHEMA = 1
# The app hash `cargo ledger build` writes, which the device shows during the installation.
APP_HASH = re.compile(rb"[0-9a-f]{64}\n")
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


def discard_staged(work_dir: Path, written: list[Path]) -> None:
    """Remove the files this run wrote in its own work directory, then the directory if nothing else is in it."""
    for path in written:
        with contextlib.suppress(OSError):
            path.unlink()
    try:
        (work_dir / STAGED_NAME).rmdir()
        work_dir.rmdir()
    except OSError:
        print(f"Left {work_dir} in place: it is not empty", file=sys.stderr)


def write_bundle(out_dir: Path, files: dict[str, bytes]) -> None:
    """Write `files` into `out_dir`, which must be absent or an empty directory. Nothing that exists is replaced."""
    # Not `resolve()`, which would follow a symlink given as the output.
    out_dir = Path(os.path.abspath(out_dir))
    if out_dir.is_symlink() or (os.path.lexists(out_dir) and (not out_dir.is_dir() or any(out_dir.iterdir()))):
        raise SystemExit(
            f"Refusing to write into {out_dir}: it is not an empty directory. Remove the old bundle or choose another directory"
        )

    out_dir.parent.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix=f".{out_dir.name}.", dir=out_dir.parent))
    staged = work_dir / STAGED_NAME
    written: list[Path] = []
    try:
        staged.mkdir()
        for name, content in files.items():
            written.append(staged / name)
            written[-1].write_bytes(content)
    except BaseException:
        discard_staged(work_dir, written)
        raise
    try:
        # `rmdir` removes only an empty directory, and the rename fails on anything that took its place.
        if os.path.lexists(out_dir):
            out_dir.rmdir()
        staged.rename(out_dir)
    except OSError as e:
        raise SystemExit(f"Could not move the bundle to {out_dir} ({e}). It is complete in {staged}") from None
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
        app_hash = hash_src.read_bytes()
        if not APP_HASH.fullmatch(app_hash):
            raise SystemExit(f"{hash_src} does not hold a SHA-256 in lowercase hexadecimal and a line feed")
        entries.append(
            {
                "device": device,
                "target_id": metadata["target_id"],
                "api_level": metadata["api_level"],
                "sdk_version": metadata["sdk_version"],
                "app_hash": app_hash.decode().strip(),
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
    write_bundle(out_dir, files)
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
