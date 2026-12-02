# Gno.land application APDU protocol

All commands use `CLA = 0xE0`. Responses end with a two-byte status word; data
precedes it where listed. Integers are big-endian. Commands are short APDUs:
the data field is at most 255 bytes.

## Commands

| INS | Command | P1 | P2 | Data |
| --- | --- | --- | --- | --- |
| `0x03` | GET_VERSION | `0x00` | `0x00` | none (any data returns `WRONG_APDU_LENGTH`) |
| `0x04` | GET_APP_NAME | `0x00` | `0x00` | none (any data returns `WRONG_APDU_LENGTH`) |
| `0x05` | GET_PUBLIC_KEY | `0x00` silent, `0x01` confirm on screen | `0x00` | path |
| `0x06` | SIGN_TX | `0x00` first chunk, `0x01` next chunk | `0x80` more, `0x00` last | see below |

Any other P1 or P2 returns `WRONG_P1P2`, any other INS `INS_NOT_SUPPORTED`, and
any other CLA `CLA_NOT_SUPPORTED`.

### Derivation path

```text
count (1) = 5 | purpose (4) | coin type (4) | account (4) | change (4) | index (4)
```

The path is exactly 21 bytes. Any other length, or a count other than 5,
returns `WRONG_APDU_LENGTH`. Only `m/44'/118'/account'/0/index` is accepted:
hardened account, change `0`, unhardened index, so the account and the index
each go from 0 to 2,147,483,647. A well-formed path outside that shape returns
`INVALID_PATH`.

### GET_VERSION

Response: `major (1) | minor (1) | patch (1)`, the app's version. Each number is
one byte, so a version has three numbers from 0 to 255 and no suffix; the app
does not build with any other.

### GET_APP_NAME

Response: the ASCII string `Gno.land`.

### GET_PUBLIC_KEY

Response:

```text
pubkey length (1) = 33 | compressed secp256k1 public key (33)
address length (1) = 40 | bech32 address, ASCII, e.g. g1... (40)
```

With `P1 = 0x00` the key and the address are returned at once, with nothing
shown: the host has no proof the user saw them. With `P1 = 0x01` the address is
shown first and `DENY` is returned if the user rejects it; only this mode lets
a host say the user verified an address.

### SIGN_TX

The host sends the signature payload after a path chunk. The payload is one of:

- a transaction's sign bytes, as gno's `std.GetSignaturePayload` returns them;
- a sign-data document, the off-chain proof that the signer controls an
  address (see "Sign-data documents").

The device tells them apart by the payload itself, so both use the same chunks:

1. `P1 = 0x00, P2 = 0x80`: the derivation path. Opens a session and discards
   any earlier one. `P2 = 0x00` is refused with `WRONG_P1P2`, since a payload
   must follow. Returns no data.
2. `P1 = 0x01, P2 = 0x80`: a payload chunk of 0 to 255 bytes. Repeat as needed.
   Returns no data.
3. `P1 = 0x01, P2 = 0x00`: the last payload chunk, of 0 to 255 bytes. The
   device shows the review and, if the user approves, returns the signature.

The payload has no length limit: the device hashes and parses it as it
streams. A chunk may be empty, but an empty payload is not a document and is
refused with `TX_PARSING_FAIL` at the last chunk. A chunk of more than 255
bytes, which only an extended-length APDU can carry, returns
`WRONG_APDU_LENGTH`.

Response: `signature (64)`, which is `R (32) | S (32)` with S in the lower half
of the group order, over `SHA-256(payload)`. This is the form tm2 verifies.

#### When a session closes

A session survives only its own chunks. What a host does after an answer other
than `OK` depends on who answered:

- **The app refused the command.** Any error status from a chunk, any command
  with a wrong CLA, INS, P1 or P2, and any other instruction close the session.
  The host starts again at step 1.
- **The app never saw the command.** `COMMAND_NOT_ACCEPTED` (`0x6901`) means
  nothing was processed and nothing changed: the host resends the same command
  after a short delay (see "Busy"). A frame the SDK refuses on its own, such as
  one shorter than four bytes or whose length byte disagrees with its data, is
  answered `WRONG_APDU_LENGTH` without reaching the app, and BOLOS commands
  (CLA `0xB0`) are answered by the SDK too. Neither closes the session.
- **The host does not know whether a chunk arrived.** It starts again at
  step 1. Resending the chunk could feed the same bytes twice.

If the device cannot deliver a reply at all, the app exits.

#### What is refused, and with which status

The payload must be byte for byte what gno renders, and must pass the checks
gno makes before it executes a message. `docs/GNO.instructions.md` lists them.
The payload is checked as it arrives, so the first violation in byte order
decides the status. For one string value the length is checked before its
content:

- A string value longer than 512 decoded bytes returns `TX_TOO_LARGE`,
  whatever the field. A file name is limited to 256 bytes instead, and a file
  body has no limit.
- A signer field that is not the address at the path returns
  `TX_WRONG_SIGNER`.
- Any other violation of the format or of gno's rules returns
  `TX_PARSING_FAIL`. That includes JSON nested more than 8 levels deep and a
  key longer than 32 bytes.
- A review over 3072 bytes, 57 fields or 8 messages returns `TX_TOO_LARGE`, as
  do an import path over 128 bytes in executed source and a package with more
  than 16 file names holding an uppercase letter.

So an overlong value is `TX_TOO_LARGE` even where a shorter invalid one would
be `TX_PARSING_FAIL`: a 257-byte origin is `TX_PARSING_FAIL`, a 513-byte one
`TX_TOO_LARGE`.

#### Transactions

The review starts with the sign doc's sequence, then the signing account's `g1`
address, since the host chooses the derivation path. The messages follow, then
the memo if there is one, the fee, the gas limit and the chain ID. A payload
that can run code is refused with `PACKAGE_TX_DISABLED` unless the Packages
setting is on. Package messages are then reviewed through the blind-signing
flow, which warns before the review.

#### Sign-data documents

A sign-data document is a sign doc whose single message is written
`{"type":"sign/MsgSignData","value":{...}}`, where a transaction's messages are
written `{"@type":...}`:

```json
{"account_number":"0","chain_id":"<chain id>","fee":{"amount":[],"gas":"0"},"memo":"","msgs":[{"type":"sign/MsgSignData","value":{"data":"<text>","origin":"<origin>","purpose":"<purpose>","signer":"<address>"}}],"sequence":"0"}
```

The format is that of [gnolang/gno#6322](https://github.com/gnolang/gno/pull/6322),
whose `std.SignDataPayload` builds these bytes and whose `gnokey sign-data`
signs them. gno v1.8.0 has neither.

Only `chain_id` and the four fields of `value` vary. The chain ID is not empty.
The device refuses any other account number, sequence, gas, fee or memo, a
second message of either kind, and a `data`, `origin` or `purpose` outside the
rules of `docs/GNO.instructions.md`, all with `TX_PARSING_FAIL`. `signer` must
be the address at the path (`TX_WRONG_SIGNER`), and `data` is at most 512 bytes
(`TX_TOO_LARGE`).

The review is of a message, not of a transaction. It shows, in order: the type
("Off-chain proof"), the origin, the purpose, the chain ID, the signing address
and the whole text. The Packages setting does not apply. The response is the
same 64-byte signature. The host puts it, base64-encoded, in the proof:

```json
{"signed": {...the document...}, "signature": {"pubKey": {"typeUrl": "/tm.PubKeySecp256k1", "value": "<base64 of the compressed key>"}, "signature": "<base64 of the 64 bytes>"}}
```

## Package fingerprint

`m_addpkg` and `m_run` carry source files that cannot be reviewed on the device.
The review instead shows a fingerprint of the files, which the user compares
with one computed on a machine they trust:

```text
fingerprint = SHA-256( for each file, in payload order:
                         u32be(len(name)) | name | SHA-256(body) )
```

`name` and `body` are the decoded JSON strings as UTF-8 bytes, not the escaped
form in the payload. Files must be sorted by name, strictly ascending bytewise,
which the chain also requires. Unsorted payloads are rejected.

Two things to note:

- The body is hashed separately because amino sorts `body` before `name`, so
  the device sees each body before it knows the file's name.
- This is not gno's `PackageContentHash`, which also rewrites `gnomod.toml`
  before hashing. The fingerprint covers the files exactly as sent.

`tools/fingerprint` computes it on the host, from the transaction gnokey wrote
or from the sign bytes:

```shell
(cd tools/fingerprint && go run . /path/to/tx.json)
```

It prints, for each message that carries a package, the message's number, its
type and path, the file count and size, and the fingerprint. The device's
implementation is `Parser::end_file_name` in `src/tx/mod.rs`. Both are checked
against `tests/vectors/fingerprints.json`.

Next to the fingerprint, the review lists the first 16 file names, and the
first 16 import paths and 8 literal `g1` addresses found in the executed
source, saying so when there are more. These help spot a crude substitution
without a trusted machine, but they can be evaded and do not replace comparing
the fingerprint. `docs/GNO.instructions.md` defines them.

## Status words

| SW | Name | Meaning |
| --- | --- | --- |
| `0x9000` | OK | Success |
| `0x6901` | COMMAND_NOT_ACCEPTED | The device is busy: the command was not processed and can be resent. See "Busy" |
| `0x6985` | DENY | The user rejected the request |
| `0x6A86` | WRONG_P1P2 | Invalid P1/P2 for the instruction |
| `0x6D00` | INS_NOT_SUPPORTED | Unknown instruction |
| `0x6E00` | CLA_NOT_SUPPORTED | Wrong CLA |
| `0x6E03` | WRONG_APDU_LENGTH | Malformed frame, wrong data length for the command, or a chunk over 255 bytes |
| `0x6F00` | COMM_ERROR | The response does not fit the device's buffer |
| `0xB002` | ADDR_DISPLAY_FAIL | The address could not be displayed |
| `0xB005` | TX_PARSING_FAIL | The payload is not an accepted gno sign doc or sign-data document |
| `0xB008` | TX_SIGN_FAIL | Signing failed |
| `0xB009` | KEY_DERIVE_FAIL | Key derivation failed |
| `0xB00B` | INVALID_PATH | The path is outside `m/44'/118'/a'/0/i` |
| `0xB00C` | TX_NO_SESSION | A payload chunk arrived without an open session |
| `0xB00D` | TX_WRONG_SIGNER | A message, or a sign-data document, is signed by an address other than the device's |
| `0xB00E` | TX_TOO_LARGE | A value or the review exceeds device limits |
| `0xB00F` | PACKAGE_TX_DISABLED | The Packages setting is off and the payload can run code: `m_addpkg`, `m_run`, or a session allowed `vm/run` or `*` |

`AppSW` in `src/main.rs` and `Errors` in
`tests/application_client/gno_command_sender.py` hold the same list.
`tests/standalone/test_status_words.py` compares the three.

### Busy

`COMMAND_NOT_ACCEPTED` is answered in two situations. In both the command was
not processed, the app's state is unchanged, and the host resends after a short
delay.

- **A status page is closing a review.** After a GET_PUBLIC_KEY with
  `P1 = 0x01` or a SIGN_TX whose review was shown, approved or rejected, the
  response is sent before the device shows its status page. While that page is
  up, the SDK answers the app's commands itself.
- **The user is in "Show address".** From the first keypad to the return to the
  home screen, the app answers every command busy, so that no host request can
  put its own screen in place of the address the user asked for.

A status page also closes a review that the user approved but that failed to
sign (`TX_SIGN_FAIL`).
