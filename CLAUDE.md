# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Ledger AI instructions submodule

Generic, cross-repo Ledger embedded-app rules live in the `ledger-app-ai-instructions` submodule
(top-level directory), imported via the `@ledger-app-ai-instructions/CLAUDE.md` line below. It carries
`EMBEDDED.instructions.md`, `RUST.instructions.md`, `C.instructions.md`, `TEST.instructions.md`, and
`REVIEW.instructions.md`. `.github/instructions` is a symlink into `ledger-app-ai-instructions/instructions`
so GitHub Copilot picks up the same files. Run `git submodule update --init` after cloning, or both the
import and the symlink will dangle. Keep this `CLAUDE.md` limited to app-specific guidance; contribute
cross-repo rules to the submodule instead.

@ledger-app-ai-instructions/CLAUDE.md

## Gno-specific instructions

Chain facts, sign-doc format, signature encoding and the clear-signing policy for gno.land live in
`docs/GNO.instructions.md`; the wire protocol is in `docs/APDU.md`.

@docs/GNO.instructions.md

## What this repo is

Ledger hardware-wallet application for gno.land, named "Gno.land" on the device, written in Rust, targeting Nano X, Nano S+, Stax, Flex, and Apex P. It is a `#![no_std]` / `#![no_main]` embedded binary built against `ledger_device_sdk`, forked from [`LedgerHQ/app-boilerplate-rust`](https://github.com/LedgerHQ/app-boilerplate-rust) at `0f857a7`. Nano S is **not** supported.

## Architecture

### Layout

- `src/main.rs` — the command loop, `Instruction` parsing and `AppSW` status words. **CLA, INS, P1 and P2 are validated in `Instruction::try_from`**; a command's data is validated where it is read: `Bip32Path::try_from` in `src/bip32.rs` for a path, the handlers for an unexpected or oversized data field, and `src/tx` for a payload. `GET_APP_NAME` is answered inline in `handle_apdu`.
- `src/handlers/` — a handler each for `GET_VERSION`, `GET_PUBLIC_KEY` and `SIGN_TX`, returning `Result<CommandResponse, AppSW>`.
- `src/tx/` — the sign-doc parser. **No SDK dependency**: hashing comes in through the `Hashes` trait, so `host-tests` compiles the same files for the host. Keep it that way.
  - `json.rs` — streaming lexer for the strict JSON subset amino emits (no whitespace, numbers or literals).
  - `schema.rs` — every accepted key, in amino's sorted order, whether it is required, and what kind of value it holds. A field's review label and rank are in the schema for the generic kinds (addresses, coins); the others are where `mod.rs` pushes them, which `grep 'self.push'` finds: `end_leaf` and the helpers it calls (`end_allow_path`, `end_package_path`, `end_file_name`), `end_type_tag` and `end_sign_data_type` for a message's type and warning, and `end_message` and `end_package` for what closing adds. The order of a message's own fields is set by their ranks when the message closes, in `end_message`; the `Message N` labels and the place of the transaction's own fields (or a proof's) are set when the payload ends, in `finish_transaction` and `finish_sign_data`.
  - `mod.rs` — `Parser`: walks the schema, validates values, collects review fields, computes package fingerprints.
  - `encoding.rs` — bech32, base64, canonical decimals, GNOT amounts, UTC dates, escaping for display.
  - `rules.rs` — the stateless checks gno makes before executing a message: names and paths of packages and files, realm and deployment paths, session allow-paths, and gno's limits.
  - `signdata.rs` — the text, origin and purpose rules of a sign-data document (off-chain proof), as gno's `std.SignDataPayload` enforces them.
  - `source.rs` — single-pass Go tokenizer that pulls import paths and literal `g1` addresses out of package source for the review.
- `src/crypto.rs` — key derivation, `g1` addresses and signing. `src/sig.rs` converts the SDK's DER signatures to tm2's 64-byte low-S form; it has no SDK dependency either, and `host-tests` tests it.
- `src/bip32.rs` — accepts only `m/44'/118'/a'/0/i`, in a fixed array; `address` builds the path "Show address" shows from a typed account and index.
- `src/app_ui/` — NBGL screens; `src/settings.rs` — the NVM-backed "Packages" switch.

### Signing flow

`SIGN_TX` signs a transaction's sign doc or a sign-data document (an off-chain proof of address control); the parser tells them apart by the message (`"@type"` or `"type":"sign/MsgSignData"`) and sets `Review::off_chain`, which makes the review and its status page a message's. It opens a session with the path chunk. Each following chunk goes to a running SHA-256 and to `Parser::feed`, so the payload is never buffered. The last chunk triggers `Parser::finish`, the package-setting gate, the review and the signature. Any error the handler returns drops the session (`TxContext.session` is taken, not borrowed), so a half-fed parser can never be resumed. Commands the SDK answers itself never reach the handler and leave the session as it is, except the BOLOS quit command and a certificate command the SDK panics on, which exit the app (`docs/APDU.md`, "When a session closes").

To support a new message type:

1. Add its schema to `src/tx/schema.rs`, its review fields and any gate (`Review::blind`, `Review::runs_code`) to `src/tx/mod.rs`, and gno's stateless checks of it to `src/tx/rules.rs`.
2. Add a case to `tools/vectors/main.go` and regenerate `tests/vectors/sign_docs.json`. A vector carries at most one package, in its first message, which is what the fingerprint tests read. If the case carries a package, add its fingerprint to `tests/vectors/fingerprints.json` by hand, under the case's name: no tool writes that file. `jq -r '.vectors[] | select(.name == "<case>") | .sign_bytes' tests/vectors/sign_docs.json | (cd tools/fingerprint && go run .)` prints it, and `host-tests` and `(cd tools/fingerprint && go test ./...)` both check the file against every vector that carries a package. A new message type that carries a package must also be added to the types `tools/fingerprint/main.go` reads and to `carriesPackage` in its test, or the tool prints nothing for it.
3. Add expectations to `host-tests/tests/` and to `tests/standalone/test_sign_cmd.py`, and create its reference screens on every device, in the container of `tests/standalone/usage.md`, after building for that device. `--golden_run -k 'test_sign_clear and send_memo'` is the wrong tool for one flow, since `-k` matches loosely (`call` also selects `call_send_no_args`). Give the new test's node ID as `pytest tests/standalone --device stax --collect-only -q` prints it, for example `pytest --device stax --golden_run 'tests/standalone/test_sign_cmd.py::test_sign_clear[stax-send_memo]'`, and repeat for `nanox`, `nanosp`, `flex` and `apex_p`.
4. Describe it in `docs/GNO.instructions.md`, with its screens, and update what else names the message types or counts the vectors: `docs/APDU.md` (the transaction rules, and for a type that carries a package the gate, the fingerprint command and the `PACKAGE_TX_DISABLED` row), `README.md`, `tests/README.md` and "Test vectors" in `docs/GNO.instructions.md`.

### UI (NBGL)

- Home + settings: `show_home()` in `src/app_ui/menu.rs`, re-shown after each flow. It calls `nbgl_useCaseHomeAndSettings` directly with descriptors in static variables, because the SDK's `NbglHomeAndSettings` passes the action button's descriptor from its stack and Nano NBGL keeps that pointer.
- "Show address" (`src/app_ui/show_address.rs`) starts from the home screen's button, inside `Comm::next_command`, so it chains NBGL's asynchronous use cases (keypad, address review, status) instead of the SDK's blocking screens, which need the `Comm`.
- While "Show address" is on screen (`show_address::active`), the command loop answers every command it is given `AppSW::Busy`. BOLOS commands are answered by the SDK and never reach the loop.
- After a command that showed a review (`GET_PUBLIC_KEY` with confirmation, or the last `SIGN_TX` chunk), `show_status_and_home_if_needed` in `src/main.rs` shows the NBGL success or failure page and returns home. A payload refused for the Packages setting shows its own message and returns home. Other commands show nothing.
- Icons are derived from the gnolang GitHub avatar, one per device size, in the same formats as the boilerplate's (1-bit for Nano and Apex P, 16-level grey on white for Stax and Flex).
- `build.rs` pre-processes `icons/gno_14x14.gif` + `icons/mask_14x14.gif` into `glyphs/home_nano_nbgl.png` at compile time.

## App-specific embedded notes (when editing Rust code)

The generic embedded/Rust rules are imported above; the points below are this app's concrete conventions:

- `#![no_std]` — `extern crate alloc` is declared in `main.rs` (and in `host-tests/src/lib.rs`); use `alloc::{vec::Vec, string::String, format}`. Never reference `std::`.
- Treat APDU bytes as untrusted input — validate lengths and structure before parsing.
- Secrets derived from the seed must never be stored, exported, or shown to the user. `ECPrivateKey` zeroes itself on drop; keep keys scoped to the call that needs them.
- Use `ledger_device_sdk::log::debug!` when adding code around APDU entry points, crypto calls, and parsing; today the one such log reports why a sign doc was refused. The logs appear in a build with the `debug` feature (`cargo ledger build nanosplus -- --features debug`); Speculos's GDB server is the other way to look inside a run.
- The only blind-signing path is package messages behind the "Packages" setting. Do not add others.
- `GET_PUBLIC_KEY` with `P1 = 0x00` returns the key without a screen, as wallets need to list accounts. Signing always goes through a review.

## Tests

- `host-tests/` — `cargo +stable test` on the host (it has its own `.cargo/config.toml` that undoes the device target; stable because the pinned nightly would apply the root config's `build-std`). Fast; run it first for any `src/tx` change.
- `tools/vectors/` — Go program writing `tests/vectors/sign_docs.json`: transactions rendered and signed by the pinned gno, sign-data documents rendered by the tool itself (the pinned gno cannot) and signed by gno, and keys gno derives. Regenerate with `(cd tools/vectors && go run . > sign_docs.json.new && mv sign_docs.json.new ../../tests/vectors/sign_docs.json)`, which leaves the file as it was if the program fails.
- `tools/fingerprint/` — Go command printing a package fingerprint on the host, tested against `tests/vectors/fingerprints.json` like the parser.
- `fuzz/` — cargo-fuzz targets for the parser, DER conversion and source scanner, run by ClusterFuzzLite (`.clusterfuzzlite/`). Run locally with `./fuzz/run.sh <target> [seconds]`, 60 seconds by default (needs Python 3 as well as the Rust tools, and a toolchain named `nightly` or `FUZZ_TOOLCHAIN`), which builds from a copy outside the repo because the root cargo config is for the device.
- `tests/application_client/` — Python `GnoCommandSender`, response unpacker, vector loading, and `navigation.py` for toggling settings.
- `tests/standalone/` — Ragger suite. A signature over a vector is checked against the public key and against gno's own signature for the same payload; one over a payload a test builds is checked against the public key.
- Tests construct APDU payloads from named values or the vectors, not raw hex literals. The exception is a deliberately malformed frame, as in `test_error_cmd.py`.
