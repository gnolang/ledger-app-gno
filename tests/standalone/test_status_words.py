"""The status words are defined three times: `AppSW` in src/main.rs, the table
of docs/APDU.md and `Errors` in the test client. They must agree."""

import re
from pathlib import Path

import pytest
from application_client.gno_command_sender import Errors, split_message

ROOT = Path(__file__).parent.parent.parent
# Words of the SDK's `StatusWords` that `AppSW` takes its values from. The
# device tests check the value on the wire.
SDK_WORDS = {"BadLen": 0x6E03}


def squash(name: str) -> str:
    """A name without its case or underscores: `WrongP1P2` and `WRONG_P1P2`
    are the same word."""
    return name.replace("_", "").upper()


def app_words() -> dict[str, int]:
    """The variants of `AppSW`."""
    source = (ROOT / "src" / "main.rs").read_text(encoding="utf-8")
    body = source[source.index("pub enum AppSW {") : source.index("impl From<AppSW> for Reply")]
    words = {name: int(value, 16) for name, value in re.findall(r"^\s+(\w+) = (0x[0-9A-Fa-f]{4}),", body, re.M)}
    borrowed = re.findall(r"^\s+(\w+) = StatusWords::(\w+) as u16,", body, re.M)
    words.update({name: SDK_WORDS[sdk_name] for name, sdk_name in borrowed})
    # Every variant is one or the other.
    assert len(words) == len(re.findall(r"^\s+\w+ = ", body, re.M))
    return {squash(name): value for name, value in words.items()}


def documented_words() -> dict[str, int]:
    text = (ROOT / "docs" / "APDU.md").read_text(encoding="utf-8")
    table = text[text.index("## Status words") :]
    return {squash(name): int(value, 16) for value, name in re.findall(r"^\| `(0x[0-9A-F]{4})` \| (\w+) \|", table, re.M)}


def client_words() -> dict[str, int]:
    return {squash(error.name.removeprefix("SW_")): error.value for error in Errors}


def test_split_message():
    """Chunks reassemble to the payload; only an empty payload gives an empty
    chunk, and a chunk size that is not positive is an error."""
    payload = bytes(range(256)) * 3
    for size in (1, 255, len(payload), len(payload) + 1):
        chunks = split_message(payload, size)
        assert b"".join(chunks) == payload
        assert all(0 < len(chunk) <= size for chunk in chunks)
    assert split_message(b"", 255) == [b""]
    for size in (0, -1):
        with pytest.raises(ValueError):
            split_message(payload, size)


def test_status_words_agree():
    app, documented, client = app_words(), documented_words(), client_words()
    # The app names its busy answer; the document and the client name the
    # SDK's identical one, sent when a command arrives before the last reply.
    app[squash("COMMAND_NOT_ACCEPTED")] = app.pop("BUSY")
    assert len(app) == 17
    assert documented == app
    assert client == app
