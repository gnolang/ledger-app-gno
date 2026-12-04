# Application Client for Functional Tests

This minimalist Python client is used in the functional tests of the Gno.land Ledger application.  
It serves as a communication layer between the test framework (`pytest`) and the device-under-test (Ledger app), sending commands and parsing responses.

## Purpose

This module is not intended to be a full SDK. Instead, it offers just enough abstraction to:

- Send APDUs to the application
- Decode structured responses
- Facilitate clear and maintainable test code

It is intentionally lightweight, focusing on what is strictly necessary to write functional tests.

## Structure

The `application_client` package contains:

- `gno_command_sender.py` — APDU encoding and transmission (`split_message` cuts a payload into chunks of a positive size, and gives one empty chunk for an empty payload), and every status word of the app's table in `docs/APDU.md`. The SDK also sends some of them on its own (`0x9000` for a BOLOS command, and the errors `0x6901` and `0x6E03`), and a host's next step depends on which layer answered (`docs/APDU.md`, "When a session closes"). Statuses only the SDK or the operating system send, such as `0x5515` on a locked device, are not in it
- `gno_response_unpacker.py` — Functions to decode responses from the app
- `navigation.py` — Device navigation shared by tests, such as toggling settings
- `utils.py` — Loading of the test vectors (`tests/vectors/sign_docs.json`, written by `tools/vectors`), and tm2 signature verification
- `py.typed` — Marker file for type checkers (e.g. `mypy`)

## How to Use

Look at the existing tests for example on how to use this client
