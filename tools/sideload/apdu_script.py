"""Structure checks of the `.apdu` install script that `cargo ledger build` writes.

The script is one hex-encoded APDU per line. Each carries one loader command, whose first data byte
is its opcode: the script deletes the installed app by name, creates the new one, loads its segments
and ends with the commit, which is what makes the app usable. Each segment is a select, the load
commands that carry the program, a flush and a CRC check. A load holds a 2-byte offset and a chunk;
the CRC check holds a 2-byte offset, the 4-byte length of the segment and a 2-byte CRC. Standard library only, so the bundler, the
installer and their tests share it.
"""

import re

APDU_HEADER_LEN = 5
LENGTH_OFFSET = 4

# Loader opcodes, as ledgerblue's `HexLoader` sends them.
OP_SELECT_SEGMENT = 0x05
OP_LOAD = 0x06
OP_CRC = 0x08
OP_COMMIT = 0x09
OP_CREATE_APP = 0x0B
OP_DELETE_APP = 0x0C
# Select, load, flush and CRC opcodes of each segment, between the creation and the commit.
OFFSET_LEN = 2
SEGMENT_LENGTH_LEN = 4
CRC_OPERANDS_LEN = OFFSET_LEN + SEGMENT_LENGTH_LEN + 2
SEGMENTS = re.compile(rb"(\x05\x06+\x07\x08)+")


class ScriptError(ValueError):
    """The content is not a complete install script."""


def parse_install_script(content: bytes, app_name: str) -> list[bytes]:
    """Return the APDUs of the install script of `app_name`, refusing a malformed or incomplete one or another app's."""
    try:
        lines = content.decode("ascii").splitlines()
        apdus = [bytes.fromhex(line) for line in lines if line.strip()]
    except ValueError:
        raise ScriptError("a line is not hexadecimal") from None

    for number, apdu in enumerate(apdus, start=1):
        if len(apdu) <= APDU_HEADER_LEN:
            raise ScriptError(f"command {number} is shorter than a header and an opcode")
        if apdu[LENGTH_OFFSET] != len(apdu) - APDU_HEADER_LEN:
            raise ScriptError(
                f"command {number} declares {apdu[LENGTH_OFFSET]} data bytes and holds {len(apdu) - APDU_HEADER_LEN}"
            )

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
            if len(operands) != CRC_OPERANDS_LEN or any(operands[:OFFSET_LEN]) or int.from_bytes(length, "big") != loaded:
                raise ScriptError(f"command {number} does not check the {loaded} bytes loaded in its segment")
    name = app_name.encode()
    if apdus[0][APDU_HEADER_LEN:] != bytes([OP_DELETE_APP, len(name)]) + name:
        raise ScriptError(f"it does not delete the app named {app_name!r}")
    return apdus
