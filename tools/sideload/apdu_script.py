"""Structure checks of the `.apdu` install script that `cargo ledger build` writes.

The script is one APDU per line, in lowercase hexadecimal, each line ended by a line feed. Each
carries one loader command, whose first data byte is its opcode: the script deletes the installed app
by name, creates the new one, loads its segments and ends with the commit, which is what makes the app
usable. Each segment is a select, the load commands that carry the program, a flush and a CRC check. A
load holds a 2-byte offset and a chunk; the CRC check holds a 2-byte offset, the 4-byte length of the
segment and a 2-byte CRC. Standard library only, so the bundler, the installer and their tests share
it.
"""

import re
from typing import BinaryIO

# The app this tool installs. The installer deletes the app of this name from the device.
APP_NAME = "Gno.land"

# `ledger.target` and `ledger.target_id` of the devices an app can be sideloaded on. The installer
# picks a script by target ID alone, so a bundle holds each ID at most once, under its own name.
SIDELOAD_TARGETS = {
    "nanos2": 0x33100004,  # Nano S Plus
    "stax": 0x33200004,
    "flex": 0x33300004,
    "apex_p": 0x33400004,
}

# The app hash `cargo ledger build` writes: the identifier the device shows during the installation.
APP_HASH = re.compile(r"[0-9a-f]{64}")

APDU_HEADER_LEN = 5
# The secure channel pads a command's data to the next multiple of 16 bytes, with at least one byte of
# padding, and appends a 14-byte MAC. The result has to fit the APDU's one length byte.
MAX_DATA_LEN = 239
# The longest line of a script: a header and that much data, two characters per byte.
MAX_LINE_LEN = 2 * (APDU_HEADER_LEN + MAX_DATA_LEN)
# No script comes near this size: the built ones are about 200 KiB.
MAX_SCRIPT_SIZE = 4 * 1024 * 1024
# The installer reads no manifest larger than this, so the bundler writes none.
MAX_MANIFEST_SIZE = 1024 * 1024
LENGTH_OFFSET = 4
# CLA, INS, P1 and P2 of every loader command.
LOADER_HEADER = bytes([0xE0, 0x00, 0x00, 0x00])

# Loader opcodes, as ledgerblue's `HexLoader` sends them.
OP_SELECT_SEGMENT = 0x05
OP_LOAD = 0x06
OP_FLUSH = 0x07
OP_CRC = 0x08
OP_COMMIT = 0x09
OP_CREATE_APP = 0x0B
OP_DELETE_APP = 0x0C
# Select, load, flush and CRC opcodes of each segment, between the creation and the commit.
OFFSET_LEN = 2
SEGMENT_LENGTH_LEN = 4
CRC_OPERANDS_LEN = OFFSET_LEN + SEGMENT_LENGTH_LEN + 2
# Operand sizes of the commands whose size is fixed. The creation holds a 1-byte API level and five
# 4-byte fields: code, data and install parameter lengths, flags and boot offset. The commit is unsigned.
OPERANDS_LEN = {OP_SELECT_SEGMENT: 4, OP_FLUSH: 0, OP_CRC: CRC_OPERANDS_LEN, OP_COMMIT: 0, OP_CREATE_APP: 21}
HEX_LINE = re.compile(rb"([0-9a-f]{2})+")
SEGMENTS = re.compile(rb"(\x05\x06+\x07\x08)+")


# What the manifest's other texts must look like. Both tools print them, so none may hold a control
# character or a line break.
FIELD_FORMS = {
    "app_version": (
        re.compile(r"(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){2}"),
        "three numbers from 0 to 255 joined by dots, without leading zeros",
    ),
    "api_level": (re.compile(r"[0-9]{1,4}"), "1 to 4 decimal digits"),
    "sdk_version": (re.compile(r"[\x20-\x7e]{1,64}"), "1 to 64 printable ASCII characters"),
    "ref": (re.compile(r"[\x20-\x7e]{1,255}"), "1 to 255 printable ASCII characters"),
    "commit": (re.compile(r"([0-9a-f]{40})?"), "empty or 40 lowercase hexadecimal characters"),
    "device": (re.compile(r"[a-z0-9_]{1,32}"), "1 to 32 lowercase letters, digits or underscores"),
    "target_id": (re.compile(r"(0x)?[0-9a-f]{8}"), "8 lowercase hexadecimal digits, with or without 0x"),
}


def check_field(name: str, value: object) -> None:
    """Refuse a manifest text that does not have the form `FIELD_FORMS` gives its field."""
    pattern, form = FIELD_FORMS[name]
    well_formed = isinstance(value, str) and pattern.fullmatch(value) is not None
    if well_formed and name == "app_version":
        well_formed = all(int(number) <= 255 for number in str(value).split("."))
    if not well_formed:
        raise ValueError(f"{name} is not {form}")


def check_target(device: str, target_id: str) -> int:
    """Return the numeric target ID, refusing a target that is not one of `SIDELOAD_TARGETS`, name and ID together."""
    check_field("device", device)
    try:
        check_field("target_id", target_id)
    except ValueError:
        raise ValueError(f"Invalid target ID {target_id!r} for {device}") from None
    numeric_id = int(target_id, 16)
    if SIDELOAD_TARGETS.get(device) != numeric_id:
        supported = ", ".join(f"{name} ({value:#010x})" for name, value in SIDELOAD_TARGETS.items())
        raise ValueError(f"Unsupported target {device} ({target_id}). Supported targets: {supported}")
    return numeric_id


def read_at_most(stream: BinaryIO, limit: int) -> bytes:
    """Read a whole stream, refusing one longer than `limit` bytes without reading the rest."""
    content = stream.read(limit + 1)
    if len(content) > limit:
        raise OSError(f"it is larger than {limit} bytes")
    return content


class ScriptError(ValueError):
    """The content is not a complete install script."""


def parse_install_script(content: bytes, app_name: str) -> list[bytes]:
    """Return the APDUs of the install script of `app_name`, refusing a malformed or incomplete one or another app's."""
    lines = content.split(b"\n")
    for number, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_LEN:
            raise ScriptError(f"command {number} is too long for the secure channel")
    if lines.pop() != b"" or not all(HEX_LINE.fullmatch(line) for line in lines):
        raise ScriptError("its lines are not all lowercase hexadecimal bytes ended by a line feed")
    apdus = [bytes.fromhex(line.decode()) for line in lines]

    for number, apdu in enumerate(apdus, start=1):
        if len(apdu) <= APDU_HEADER_LEN:
            raise ScriptError(f"command {number} is shorter than a header and an opcode")
        if apdu[LENGTH_OFFSET] != len(apdu) - APDU_HEADER_LEN:
            raise ScriptError(
                f"command {number} declares {apdu[LENGTH_OFFSET]} data bytes and holds {len(apdu) - APDU_HEADER_LEN}"
            )
        if apdu[:LENGTH_OFFSET] != LOADER_HEADER:
            raise ScriptError(f"command {number} does not have the loader's header")
        if OPERANDS_LEN.get(apdu[APDU_HEADER_LEN], len(apdu) - APDU_HEADER_LEN - 1) != len(apdu) - APDU_HEADER_LEN - 1:
            raise ScriptError(f"command {number} has operands of the wrong size")

    opcodes = [apdu[APDU_HEADER_LEN] for apdu in apdus]
    if opcodes[:2] != [OP_DELETE_APP, OP_CREATE_APP]:
        raise ScriptError("it does not start by deleting the installed app and creating the new one")
    if opcodes[-1] != OP_COMMIT:
        raise ScriptError("it does not end with the commit command")
    if not SEGMENTS.fullmatch(bytes(opcodes[2:-1])):
        raise ScriptError("it does not load whole segments between the creation and the commit")
    loaded = 0
    for number, apdu in enumerate(apdus, start=1):
        opcode, operands = apdu[APDU_HEADER_LEN], apdu[APDU_HEADER_LEN + 1 :]
        if opcode == OP_SELECT_SEGMENT:
            loaded = 0
        elif opcode == OP_LOAD:
            if len(operands) <= OFFSET_LEN or int.from_bytes(operands[:OFFSET_LEN], "big") != loaded:
                raise ScriptError(f"command {number} does not load bytes right after those already loaded")
            loaded += len(operands) - OFFSET_LEN
        elif opcode == OP_CRC:
            length = operands[OFFSET_LEN : OFFSET_LEN + SEGMENT_LENGTH_LEN]
            if any(operands[:OFFSET_LEN]) or int.from_bytes(length, "big") != loaded:
                raise ScriptError(f"command {number} does not check the {loaded} bytes loaded in its segment")
    name = app_name.encode()
    if apdus[0][APDU_HEADER_LEN:] != bytes([OP_DELETE_APP, len(name)]) + name:
        raise ScriptError(f"it does not delete the app named {app_name!r}")
    return apdus
