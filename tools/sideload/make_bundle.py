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
import sys
from pathlib import Path

try:
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile
except ModuleNotFoundError as e:
    raise SystemExit("Missing dependency 'pyelftools'. Install it with: python3 -m pip install pyelftools") from e

from apdu_script import (
    APP_HASH,
    APP_NAME,
    MAX_MANIFEST_SIZE,
    MAX_SCRIPT_SIZE,
    SIDELOAD_TARGETS,
    ScriptError,
    check_field,
    check_target,
    parse_install_script,
    read_at_most,
)

MANIFEST_NAME = "manifest.json"
MANIFEST_SCHEMA = 1
APP_HASH_FILE_SIZE = 65
# The `ledger.*` sections read hold a name, a version or an identifier.
MAX_SECTION_SIZE = 256
# Whether files can be created relative to an open directory, which only POSIX systems offer.
DIR_FD_SUPPORTED = hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd and os.listdir in os.supports_fd
METADATA_SECTIONS = ("target", "target_id", "app_name", "app_version", "api_level", "sdk_version")
# The Nano X OS rejects apps loaded outside Ledger Live.
SIDELOAD_UNSUPPORTED_TARGETS = {"nanox"}


def read_elf_metadata(elf_path: Path) -> dict[str, str] | None:
    """Return the `ledger.*` metadata sections of a Ledger app ELF, or None if the file is not one.

    Of an ELF for a device that cannot be sideloaded, only the target is read and returned.
    """
    with elf_path.open("rb") as f:
        try:
            elf = ELFFile(f)
        except ELFError:
            return None
        sections = {name: elf.get_section_by_name(f"ledger.{name}") for name in METADATA_SECTIONS}
        if None in sections.values():
            return None
        metadata = {}
        for name, section in sections.items():
            if section.data_size > MAX_SECTION_SIZE:
                raise SystemExit(f"{elf_path}: section ledger.{name} is larger than {MAX_SECTION_SIZE} bytes")
            try:
                metadata[name] = section.data().decode("utf-8").strip()
            except UnicodeDecodeError:
                raise SystemExit(f"{elf_path}: section ledger.{name} is not valid UTF-8") from None
            if metadata.get("target") in SIDELOAD_UNSUPPORTED_TARGETS:
                break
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


def write_bundle(out_dir: Path, files: dict[str, bytes]) -> None:
    """Create `files` in `out_dir`, which must be absent or an empty directory.

    The directory is opened once and every file is created exclusively through that descriptor, so no
    existing file is opened or replaced and no file lands in another directory. Nothing is ever removed:
    a failure leaves what was written.
    """
    if not DIR_FD_SUPPORTED:
        raise SystemExit("make_bundle.py needs Linux or macOS: this system cannot create files relative to an open directory")
    refusal = f"Refusing to write into {out_dir}: it is not an empty directory. Remove the old bundle or choose another directory"
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileExistsError):
        out_dir.mkdir()
    try:
        # The path is used as given: normalising `link/../bundle` would name another directory.
        dir_fd = os.open(out_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise SystemExit(refusal) from None
    try:
        if os.listdir(dir_fd):
            raise SystemExit(refusal)
        name = ""
        try:
            for name, content in files.items():
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dir_fd)
                with os.fdopen(fd, "wb") as f:
                    f.write(content)
        except BaseException as e:
            cause = "it already exists and was left as it is" if isinstance(e, FileExistsError) else repr(e)
            raise SystemExit(
                f"Could not write {out_dir / name}: {cause}. Nothing was removed. "
                f"Look at what {out_dir} holds, and build into a new, empty directory"
            ) from None
        try:
            moved = not os.path.samestat(os.stat(out_dir, follow_symlinks=False), os.fstat(dir_fd))
        except OSError:
            moved = True
        if moved:
            raise SystemExit(f"The bundle was written, but its directory is no longer at {out_dir}: it was moved meanwhile")
    finally:
        os.close(dir_fd)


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
        try:
            check_target(device, metadata["target_id"])
            check_field("api_level", metadata["api_level"])
            check_field("sdk_version", metadata["sdk_version"])
        except ValueError as e:
            raise SystemExit(f"{elf_path}: {e}") from None
        apdu_src = elf_path.with_suffix(".apdu")
        hash_src = elf_path.with_suffix(".sha256")
        for required in (apdu_src, hash_src):
            if not required.is_file():
                raise SystemExit(f"Missing {required} (generated by `cargo ledger build`)")

        apdu_name = f"{device}.apdu"
        if apdu_name in files:
            raise SystemExit(f"Two builds of {device} under {target_dir}: keep one")
        try:
            with apdu_src.open("rb") as f:
                files[apdu_name] = read_at_most(f, MAX_SCRIPT_SIZE)
            parse_install_script(files[apdu_name], app_name)
        except (OSError, ScriptError) as e:
            raise SystemExit(f"{apdu_src} is not a complete install script: {e}") from None
        with hash_src.open("rb") as f:
            # One byte more than the hash and its line feed, to tell a longer file.
            app_hash = f.read(APP_HASH_FILE_SIZE + 1).decode("ascii", "replace")
        if not (app_hash.endswith("\n") and APP_HASH.fullmatch(app_hash[:-1])):
            raise SystemExit(f"{hash_src} does not hold a SHA-256 in lowercase hexadecimal and a line feed")
        entries.append(
            {
                "device": device,
                "target_id": metadata["target_id"],
                "api_level": metadata["api_level"],
                "sdk_version": metadata["sdk_version"],
                "app_hash": app_hash[:-1],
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
    try:
        check_field("app_version", app_version)
        check_field("ref", source.get("ref"))
        check_field("commit", source.get("commit"))
    except ValueError as e:
        raise SystemExit(f"Refusing to write a manifest: {e}") from None
    files[MANIFEST_NAME] = (json.dumps(manifest, indent=2) + "\n").encode()
    if len(files[MANIFEST_NAME]) > MAX_MANIFEST_SIZE:
        raise SystemExit(f"The manifest would be larger than the {MAX_MANIFEST_SIZE} bytes the installer reads")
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
