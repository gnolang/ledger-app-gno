# Ledger Gno.land App Development Guide

This is a Rust application for Ledger hardware wallets (Nano X, S+, Stax, Flex, Apex P) using the `ledger_device_sdk`. It signs gno.land (Tendermint2) transactions and off-chain proofs of address control.

Generic Ledger rules are in `.github/instructions/` (a symlink into the `ledger-app-ai-instructions` submodule). Gno-specific rules for keys, sign bytes, signatures and clear signing are in `docs/GNO.instructions.md`; the wire protocol is in `docs/APDU.md`. Both take precedence over anything below.

## Architecture

- `src/main.rs` — the command loop, `Instruction` parsing (CLA, INS, P1 and P2 are validated in `Instruction::try_from`; a command's data is validated where it is read) and the `AppSW` status words. `GET_APP_NAME` is answered inline.
- `src/handlers/` — a handler each for `GET_VERSION`, `GET_PUBLIC_KEY` and `SIGN_TX`, returning `Result<CommandResponse, AppSW>`.
- `src/tx/` — the streaming sign-doc parser. It has **no SDK dependency** (hashing is injected through the `Hashes` trait) so `host-tests/` compiles the same files for the host. Keep it that way.
  - `json.rs` lexes the strict JSON subset amino emits; `schema.rs` lists every accepted key in sorted order; `mod.rs` validates values, builds the review and computes package fingerprints; `rules.rs` holds the stateless checks gno makes before executing a message; `source.rs` pulls imports and literal addresses out of package source; `encoding.rs` holds bech32, base64, decimals, amounts and dates. `signdata.rs` holds the text, origin and purpose rules of a sign-data document (off-chain proof), which goes through `SIGN_TX` and is reviewed as a message.
- `src/crypto.rs` — key derivation, `g1` addresses and signing; `src/sig.rs` — DER to 64-byte low-S signatures.
- `src/bip32.rs` — accepts only `m/44'/118'/a'/0/i`.
- `src/app_ui/`, `src/settings.rs` — NBGL screens and the NVM "Packages" switch. The home screen and "Show address" call NBGL's C use cases directly; see `CLAUDE.md` for why.

`SIGN_TX` opens a session with a path chunk, then hashes and parses each payload chunk as it arrives; the payload is never buffered. Any error the app returns drops the session, except the busy answer during "Show address", which processes nothing. Commands the SDK answers itself do not reach the app (`docs/APDU.md`, "When a session closes").

## Build & Test Workflow

Run each line from the repository's root. The first and third need Ledger's `ledger-app-dev-tools` Docker image (see the README).

```bash
cargo ledger build nanosplus                              # nanox | nanosplus | stax | flex | apex_p
(cd host-tests && cargo +stable test)                     # parser, on the host (stable: see README)
pytest tests/standalone/ --tb=short -v --device nanosp    # nanosp | nanox | stax | flex | apex_p
./fuzz/run.sh fuzz_parser 300                             # fuzzing for 300 s (60 by default), built outside the device cargo config
(cd tools/fingerprint && go test ./...)                   # the host fingerprint command
```

`tools/vectors/` writes `tests/vectors/sign_docs.json`: transactions rendered and signed by the pinned gno, and sign-data documents it renders itself, since the pinned gno cannot. Both test suites replay it, and the Ragger tests require the device's signature over a vector to equal gno's byte for byte. To add a message type, follow the list in `CLAUDE.md`: schema, review and rules in `src/tx/`, a vector, host and device tests with their reference screens, and `docs/GNO.instructions.md`.

## Critical Constraints

- `#![no_std]`: use `alloc::{vec::Vec, string::String, format}`, never `std::`.
- Treat every APDU byte as untrusted. Fail closed: reject, never truncate a value or assume one. `docs/GNO.instructions.md` defines the only exceptions: a package's lists are cut at a stated length with the rest announced, and three absent `omitempty` fields are shown as what their absence means (`max_send` of a run, `spend_limit` of a session, and `spend_period` when there is a limit). Other absent fields (`args`, a package's `type`, `spend_period` without a limit) show nothing.
- Signing always goes through a review screen. `GET_PUBLIC_KEY` shows the address only when the host asks for confirmation (`P1 = 0x01`); with `P1 = 0x00` it returns the key silently, so a client that promises the user verified an address must use the confirmed mode.
- The only blind-signing path is package messages behind the "Packages" setting.
- Python tests build payloads from named values or the shared vectors, not raw hex literals. The exception is a deliberately malformed frame.
