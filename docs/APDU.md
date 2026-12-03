# Gno.land application APDU protocol

All of the app's commands use `CLA = 0xE0`. Responses end with a two-byte status word; data
precedes it where listed. Integers are big-endian. A host sends short APDUs,
whose data field is at most 255 bytes, without an `Le` byte: after the four
header bytes comes nothing, or a length and exactly that many bytes of data. A
byte after a complete data field makes the frame's length disagree with its
data, and the frame is refused with `WRONG_APDU_LENGTH`. A fifth byte after a
bare header is read as the length: `00` is an empty data field, so the command
runs as if the byte were not there, and any other value is such a
disagreement. The SDK also decodes a well-formed
extended-length APDU, which gains nothing: no command takes more than 255
bytes of data.

## Commands

| INS | Command | P1 | P2 | Data |
| --- | --- | --- | --- | --- |
| `0x03` | GET_VERSION | `0x00` | `0x00` | none (any data returns `WRONG_APDU_LENGTH`) |
| `0x04` | GET_APP_NAME | `0x00` | `0x00` | none (any data returns `WRONG_APDU_LENGTH`) |
| `0x05` | GET_PUBLIC_KEY | `0x00` silent, `0x01` confirm on screen | `0x00` | path |
| `0x06` | SIGN_TX | `0x00` first chunk, `0x01` next chunk | `0x80` more, `0x00` last | see below |

Any other P1 or P2 returns `WRONG_P1P2`, any other INS `INS_NOT_SUPPORTED`, and
any other CLA `CLA_NOT_SUPPORTED`. These are the app's answers. It looks at
the CLA first, then the INS, then that instruction's P1 and P2, so `E0 FF`
with any parameters is `INS_NOT_SUPPORTED`. A BOLOS command (CLA `0xB0`) is answered by the SDK and
never gets `CLA_NOT_SUPPORTED`. While the device
is locked, or another command waits for its reply, the SDK answers first; during
"Show address" the app answers `0x6901` before it looks at the instruction (see
"Busy").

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

Either mode derives the key first: a derivation the system refuses, or a
hash that fails, ends the app, and the host receives `0xE000` or no answer
(see "When a session closes"). `KEY_DERIVE_FAIL` is the public key's
computation failing.

With `P1 = 0x00` the key and the address are returned at once, with nothing
shown: the host has no proof the user saw them. With `P1 = 0x01` the address is
shown first, under the title "Verify Gno.land address" and alone (the
device's own "Show address" uses the same title and adds the path), and
`DENY` is returned if the user rejects it; only this mode lets
a host say the user verified an address.

### SIGN_TX

The host sends the signature payload after a path chunk. The payload is one of:

- a transaction's sign bytes, as gno's `std.GetSignaturePayload` returns them;
- a sign-data document, the off-chain proof that the signer controls an
  address (see "Sign-data documents").

The device tells them apart by the payload itself, so both use the same chunks:

1. `P1 = 0x00, P2 = 0x80`: the derivation path. Opens a session and discards
   any earlier one. The key is derived here, to know the signer's address,
   and again after the user approves, to sign: either derivation can meet the
   system refusal that "When a session closes" describes. `P2 = 0x00` is refused with `WRONG_P1P2`, since a payload
   must follow. Returns no data.
2. `P1 = 0x01, P2 = 0x80`: a payload chunk of 0 to 255 bytes. Repeat as needed.
   Returns no data. An empty chunk is the four header bytes alone or followed
   by a length of `00`; the SDK also takes the extended form, a length of
   `00 00 00`.
3. `P1 = 0x01, P2 = 0x00`: the last payload chunk, of 0 to 255 bytes. The
   device shows the review and, if the user approves, returns the signature.

The payload's length is not limited by the device's memory: the device hashes
and parses it as it streams. A chunk may be empty, but an empty payload is not a document and is
refused with `TX_PARSING_FAIL` at the last chunk. In an open session, a chunk of more than 255
bytes, which only an extended-length APDU can carry, returns
`WRONG_APDU_LENGTH` and closes the session when it reaches the app, which a
chunk of up to 265 bytes does. A longer one does not fit the SDK's receive
buffer and is refused there: the host treats it as a chunk whose arrival it
cannot know, and recovers as "When a session closes" describes.

What the device keeps is bounded, and so is the payload: the file names and
bodies of all the packages of a transaction are at most 8,257,536 bytes
together, counted decoded, and every other value is short. The number is
8 MiB less 128 KiB, the largest encoded transaction a gno chain's mempool can
be set to admit. An encoded transaction holds these bytes as they are, so this is a lower
bound on its size, not its size: a mempool compares the whole encoded transaction with its limit, so
packages close enough under the device's bound are still refused once the
rest of the transaction is counted, and the sign bytes can
be several times longer where JSON escapes them. The byte of a name or a body
that passes the limit returns `TX_TOO_LARGE`.

Response: `signature (64)`, which is `R (32) | S (32)` with S in the lower half
of the group order, over `SHA-256(payload)`. This is the form tm2 verifies. The
nonce is the deterministic one of RFC 6979 with SHA-256, for a transaction and
a proof alike, so the same payload under the same key always gives the same
bytes (a path names another key once the device's seed or passphrase
changes).

For a transaction the host puts these bytes in the transaction's signature
together with the compressed public key of the signing path, which
`GET_PUBLIC_KEY` returns: a transaction broadcast to a running chain is
refused when its signature comes without its key, even for an account whose
key is already on chain. The signature is the account's own and not a
session's: its `SessionAddr` is left out of the encoding, since gno refuses a
transaction that writes the zero address there.

#### When a session closes

A session is closed by its last chunk, by any command the app refuses with a
status other than `0x6901`, and by any other app instruction. A chunk
answered `0x6901`, by the SDK or by the app during "Show address", was not
processed: the host resends it. What the SDK answers on its own leaves the
session open, except the BOLOS quit command, which exits the app, and a
certificate command on which the SDK panics (see below): after either, the
host reopens the app and starts again at step 1. It belongs to the device, not to a connection: the
SDK does not tell the app which transport a command came on, so two hosts
connected at once, over USB and Bluetooth, share one session and must not
both sign. The signature goes to the transport of the last chunk, after the
review.
What a host does after an answer other than `OK` depends on who answered:

- **The app refused the command.** Any error status the app gives a chunk
  other than `COMMAND_NOT_ACCEPTED`, any command with a wrong CLA, INS, P1 or
  P2, and any other instruction close the session. The host starts again at
  step 1. The next two cases are answers the app did not give; where a status
  can come from either, the host tells them apart by what it sent:
  `WRONG_APDU_LENGTH` for a well-formed chunk of 256 to 265 bytes is the
  app's (a longer one is a chunk whose arrival the host cannot know, below), and for a frame whose length byte disagrees with its data, the
  SDK's.
- **Nothing was processed.** `COMMAND_NOT_ACCEPTED` (`0x6901`) means nothing
  changed, whether the SDK answered or, during "Show address", the app: the
  host resends the same command after a short delay (see "Busy"), and a
  session goes on where it was. A frame the SDK refuses on its own, such as
  one shorter than four bytes or whose length byte disagrees with its data, is
  answered `WRONG_APDU_LENGTH` without reaching the app, or `0x6901` while
  another command waits for its reply (a malformed `B0 01` that has its four
  header bytes still gets `WRONG_APDU_LENGTH` then; one cut short of them gets
  `0x6901`). A locked device answers every command `0x5515`,
  BOLOS commands included. None of these closes the session: once the device
  is unlocked, or the frame corrected, the host sends the same chunk and goes
  on. "Quit app" on the device, between two chunks, ends the app and the
  session like the BOLOS quit command below.
- **A BOLOS command (CLA `0xB0`).** The SDK answers these before the app sees
  them. Asking for the app's name and version (`B0 01`) leaves a session as it
  is, as do the certificate command (`B0 06`), which the SDK hands to the
  operating system when it carries data, with P1 as the key usage expected,
  answering `0x9000` or, for a certificate the system refuses, `0x680B`, and
  answers `WRONG_APDU_LENGTH` when it carries none (should the system fail in
  a way the SDK does not know, the SDK panics and the app exits, as below), and a BOLOS instruction the SDK does not know, answered
  `0x6E01`.
  The quit command (`B0 A7`), sent between two chunks, is answered `0x9000`
  with no data, then exits the app, and the session with it: after the app
  is opened again the host starts at step 1. The SDK looks at neither the
  parameters nor the data of `B0 A7` and `B0 01`, once the frame is well
  formed.
- **The host does not know whether a chunk arrived.** It starts again at
  step 1. Resending the chunk could feed the same bytes twice. The app may
  also have stopped, since the SDK panics when the system fails to hand it a
  command: the host first checks that Gno.land is the running app (`B0 01`),
  has it opened again if it is not, and then sends the path. The reply to
  `B0 01` is not the reply of `GET_APP_NAME`: it is the byte `01`, the name's
  length and the name, the version's length and the version, then `01` and a
  byte of flags. The host requires the status `0x9000`, then compares the name
  it decodes with `Gno.land`: a reply cut short by an error can hold the name
  too. If it was the last chunk whose fate is unknown, the review may be on
  screen: the app is running, the new path is answered `0x6901`, and
  approving that review signs the first payload. A host that means to start
  again has the user reject the review, takes the reply to the last chunk if
  it comes, and waits for the home screen before it sends the path.

The app exits if it cannot deliver its reply to a command it accepted, or its
busy answer during "Show address". The answers the SDK gives on its own (busy
during a review or a status page, a refused frame, a BOLOS reply) are sent
without that check, so a host that receives no answer cannot conclude the app
has stopped: it starts again at step 1.

The app also exits if the device's own hashing fails, which the app cannot go
on from. The SDK's panic handler then tries to answer `0xE000` before exiting:
a host that receives it for one of the app's commands reopens the app and
starts again at step 1. (The BOLOS request `B0 01` can answer `0xE000` too,
when the system reports a name or a version of more than 32 bytes; the app
then goes on.) Deriving
a key has two steps. The system derives the private key through a call the SDK
gives no error return for: should the system refuse it, the app cannot answer
and stops like this. Computing the public key from it can fail with an error,
which returns `KEY_DERIVE_FAIL` and leaves the app open.

#### What is refused, and with which status

The payload must be byte for byte what gno renders, and must pass the checks
gno makes on a message without chain state and without parsing a package's
source or its module file, which
`docs/GNO.instructions.md` lists, with the one it applies in part. A
well-formed payload chunk (`P1 = 0x01`, `P2 = 0x00` or `0x80`) that reaches
the app without an open session returns `TX_NO_SESSION` before anything about
its data is looked at, its length included. Another P2 returns `WRONG_P1P2` first.

Each check runs as soon as what it needs has arrived: a value's when the
quote that closes it arrives, a rule about two fields when the later one
closes, an object's when its `}` arrives. The list below names the points a
host is most likely to meet and is not a complete table of them. A host
relies on the status it receives, never on the chunk in which it comes: any
of the statuses below closes the session, whichever chunk brought it. The
busy answer `0x6901` is not one of them and closes nothing ("When a session
closes").

The payload is checked as it arrives, and each check runs when what it needs
is complete. That is sometimes later than the bytes at fault, so the status is
that of the first check to fail, not of the first invalid byte:

- JSON syntax and string escaping are checked byte by byte, a key's bytes
  included: a key holds printable ASCII other than `"`, `\`, `<`, `>` and `&`, at
  most 32 bytes of it, and any other byte, or a 33rd, is refused at once.
  That a key is known and in order is checked when it closes. A required key
  that is missing is refused with `TX_PARSING_FAIL`: when a later key of its
  object closes, for any required key that one skips, and at the object's
  `}`, for any still outstanding. A message without its signer field is
  refused so, where one whose signer field is not the device's address
  returns `TX_WRONG_SIGNER` when that string closes.
- A string value's length is checked as its bytes arrive: the chunk that
  holds the 513th decoded byte of a memo, or the 257th of a file name, is
  refused, wherever the value ends. Its content is checked when it closes.
- The fee and the gas limit are checked where they are read, before the memo
  and the messages: a zero or malformed amount and an invalid denomination
  when their strings close, a second fee coin at its opening `{`, and a gas
  limit over `2^60 - 1` at its closing quote.
- What depends on the kind of document waits for the first message's type: a
  transaction's chain ID of at most 50 bytes, its fee and its gas limit, which
  is not zero, and those fixed
  fields of a sign-data document that precede its message (account number,
  fee, gas and memo). Its sequence follows the message and is checked when it
  closes. A transaction with a 51-byte chain ID and a 600-byte memo therefore
  returns `TX_TOO_LARGE`, for the memo.
- A file is checked when its name closes, after its body: the name, its order,
  the length of its imports and, for a `gnomod.toml`, its size. A deployment's
  `gno.mod` is refused there too, and so is a test file (`*_test.gno`,
  `*_filetest.gno`) in a script. What the file adds to the review is counted
  there, in bytes and in fields: its entry in the list of files and the
  imports and addresses first found in it. A field that follows finds those
  already counted.
- A list that must hold something is refused with `TX_PARSING_FAIL` at its
  `]` when it holds nothing: the messages, a package's files, a session's
  allow-paths, and the arguments of a call, which are left out when there are
  none.
- A message is completed at its `}`, which can exceed a review limit there:
  a script without `max_send` gains its "Max send" field, and a session
  without a spend limit its "Spend limit" field, or with a limit and no
  period, a warning and its "Spend period" field.
- A deployment's path is checked against its package's name when the path
  closes, and the `send` of a deployment to a pure package when `send`
  closes, after the package.
- A package is checked when it closes: for a file to execute; in a
  deployment, for its `gnomod.toml`; and in a script without one, for the
  size of its `gno.mod`. What closing adds to the review is counted then: the
  number of files, the source size, the fingerprint, "Imports" as "None" or "Addresses in code" as "None found"
  for an empty list, and the notices of lists cut short ("and N more", the two warnings).
  A package can therefore pass every file and exceed a review limit at its
  `}`.
- A ninth message is refused with `TX_TOO_LARGE` when its `@type` closes on
  a transaction type, not at its `{` (an unknown type, or a proof's `type`,
  is `TX_PARSING_FAIL` first), and a ninth entry of a
  session's allow-paths with `TX_PARSING_FAIL` when its string closes.
- The document must be complete when the last chunk has been read. That
  chunk may be empty, after a chunk that ended the document. Nothing follows
  the document's last `}`: any byte after it, a space included, is refused
  with `TX_PARSING_FAIL` in the chunk that brings it.
- The review is completed when the last chunk has been read. The bytes of a
  transaction's memo, fee, gas, chain ID and sequence, and of a proof's chain
  ID, were counted when the quote that closes each arrived (for the fee, the
  quote that closes its denomination): a value that
  takes the review over its byte limit is refused in the chunk that holds
  that quote, not the one that holds its last character. The gas is counted
  for either kind of document when it closes, and a proof gets its 12 bytes
  back when its message type closes, since a proof's gas is not shown: a
  document that is over the limit before that point is refused as too large,
  whatever else is wrong with it. What is counted only at the end: those
  fields against the limit of 58, with the signer's; the signer's bytes; and
  with several messages the longer "Message N" labels. A document whose
  last chunk of data says that more follows can therefore be acknowledged to
  its last `}`, and the empty chunk that ends it return `TX_TOO_LARGE`.

The statuses:

- A string value longer than 512 decoded bytes returns `TX_TOO_LARGE`,
  whatever the field. A file name is limited to 256 bytes instead. A file
  body has no limit of its own, except the module file's, of 4096 bytes, past
  which the status is `TX_PARSING_FAIL`: `gnomod.toml`, or `gno.mod` in a
  script that has no `gnomod.toml`. Next to a `gnomod.toml`, a script's
  `gno.mod` is not read by gno and may be of any size.
- A signer field that is not the address at the path returns
  `TX_WRONG_SIGNER`.
- Any other violation of the format or of gno's rules returns
  `TX_PARSING_FAIL`. That includes JSON nested more than 8 levels deep and a
  key longer than 32 bytes.
- A review over 3072 bytes, 58 fields or 8 messages returns `TX_TOO_LARGE`, as
  do an import path over 128 bytes in executed source, a package with more
  than 16 file names holding an uppercase letter, and packages whose file
  names and bodies pass 8,257,536 decoded bytes in one transaction.

So an overlong value is `TX_TOO_LARGE` even where a shorter invalid one would
be `TX_PARSING_FAIL`: an origin of 257 to 512 bytes is `TX_PARSING_FAIL`, when
it closes, and one of 513 bytes `TX_TOO_LARGE`, at its 513th byte.

#### Transactions

The review opens on "Review transaction to sign on Gno.land" and ends on
"Sign transaction on Gno.land?". Its first two fields are the sign doc's sequence and the signing
account's `g1` address, since the host chooses the derivation path. The
messages follow, then the memo if there is one, the fee, the gas limit and the
chain ID. A transaction pays a fee: one with `"amount":[]` is refused. gno
writes a zero fee that way, without its denomination, and the fee a node then
decodes fails `Tx.ValidateBasic`.

A transaction that holds an `m_addpkg` or `m_run` message, or an
`m_create_session` message that allows `vm/run` or `*`, is refused with
`PACKAGE_TX_DISABLED` unless the Packages setting is on. The device first
shows "Enable Packages in Settings", and answers when that page is over,
then returns home; until then the command is pending (see "Busy"). The setting is read
when the last chunk arrives: a valid earlier chunk is acknowledged whatever
the setting is, and a setting turned off meanwhile refuses the signature and
closes the session. Other messages that
make the chain run code, `m_call` and `m_enable_pkg`, do not need the setting.
With the setting on, a transaction that holds an `m_addpkg` or `m_run` message
is reviewed through the blind-signing flow, which warns before the review; the
flow covers the whole transaction, whatever other messages it holds.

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
As for every payload, the first check to fail gives the status: a value's
513th byte, a memo's included, and a review over 3072 bytes return
`TX_TOO_LARGE` where parsing gets that far. The
device refuses any other account number, sequence, gas, fee or memo, a
second message of either kind, and a `data`, `origin` or `purpose` outside the
rules of `docs/GNO.instructions.md`, all with `TX_PARSING_FAIL`. `signer` must
be the address at the path (`TX_WRONG_SIGNER`). `data` is at most 512 bytes.
The 513th byte of any of the three returns `TX_TOO_LARGE`; an `origin` over
256 bytes or a `purpose` over 64, up to 512, returns `TX_PARSING_FAIL`.

The review is of a message, not of a transaction. It shows, in order: the type
("Off-chain proof"), the origin, the purpose, the chain ID, the signing address
and the text, never truncated: a Nano pages through it, and a touch device
shows the start of a long one with a "More" button that opens the rest. The
Packages setting does not apply. The response is the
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
- This is not gno's `PackageContentHash`, the `pkg_hash` an approval names.
  gno rewrites `gnomod.toml` first (the module set to the deployment path,
  the `[addpkg]` section emptied, the file written in gno's own form), sorts
  the files by name, and hashes for
  each `<len(name)>:<name><len(body)>:<body>`, with the lengths in decimal.
  The fingerprint covers the files exactly as sent.

`tools/fingerprint` computes it on the host, from the transaction gnokey wrote
(messages under `msg`) or from the sign bytes (messages under `msgs`). It needs
Go 1.26 and nothing else. It takes the file as its one argument, or the JSON on
standard input. A relative path is relative to `tools/fingerprint`, where the
command runs, so give an absolute one:

```shell
(cd tools/fingerprint && go run . /path/to/tx.json)
```

For each `m_addpkg` and `m_run` message it prints the message's number, its
type and path, the file count and size, and the fingerprint:

```text
message 1  /vm.m_addpkg  gno.land/r/demo/hello
  files:       2 (122 bytes)
  fingerprint: 0b0bcff272f19fc80f31dfe927793d6b1eac236d656172984d9664b1495cc156
```

It exits with status 1 and a message, having printed no fingerprint, when the
input is over 64 MiB, is not JSON, has both or neither of `msg` and `msgs`,
holds a message whose `@type` is not a non-empty string, holds an `m_addpkg` or `m_run` whose
package is missing, malformed or without files, or holds no such message at
all. It also fails if it cannot write its output. A package must have exactly
the keys `files`, `name`, `path` and optionally `type`, which is then an object, and a file `body` and
`name`. The tool reads the message list, each message's type and the packages:
in those objects a repeated key is refused, and in the strings it reads there
(types, package names and paths, file names and bodies) an unpaired surrogate
escape, which a JSON reader would otherwise replace. The whole input must be
valid UTF-8 and JSON that Go's decoder takes, nested no deeper than its limit
of 10,000. Beyond that, the rest of the document (fee, memo, other fields of
a message) is not examined. A
path that is empty, or holds a double quote, a backslash or anything but
printable ASCII, is printed as a quoted string.

A matching fingerprint establishes the files' names, order and contents, and
nothing else. The signer, the package's path (a deployment's as submitted; a script's
reads "(assigned by chain)" whichever way it was written), the coins sent,
the fee and every other message are for the user to check on the device. The tool does
not apply the device's other checks either, so it prints a fingerprint for a
payload the device would refuse.

The device's implementation is `Parser::end_file_name` in `src/tx/mod.rs`.
Both are checked against `tests/vectors/fingerprints.json`.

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
| `0xB002` | ADDR_DISPLAY_FAIL | The address to show is not valid text. The app derives the address itself, so no host input leads here, and a failure of the screen is not reported this way |
| `0xB005` | TX_PARSING_FAIL | The payload is not an accepted gno sign doc or sign-data document |
| `0xB008` | TX_SIGN_FAIL | Signing failed |
| `0xB009` | KEY_DERIVE_FAIL | The public key could not be computed from the derived key |
| `0xB00B` | INVALID_PATH | The path is outside `m/44'/118'/a'/0/i` |
| `0xB00C` | TX_NO_SESSION | A payload chunk arrived without an open session |
| `0xB00D` | TX_WRONG_SIGNER | The signer field of a message, or of a sign-data document, is not, byte for byte, the address at the path as gno writes it |
| `0xB00E` | TX_TOO_LARGE | A value or the review exceeds device limits |
| `0xB00F` | PACKAGE_TX_DISABLED | The Packages setting is off and the payload holds an `m_addpkg` or `m_run` message, or an `m_create_session` message that allows `vm/run` or `*` |

`AppSW` in `src/main.rs` and `Errors` in
`tests/application_client/gno_command_sender.py` hold the same list.
`tests/standalone/test_status_words.py` compares the three.

These are the app's status words. The SDK and the operating system have
others that a host can meet before a command reaches the app, such as `0x5515`
while the device is locked.

### Busy

`COMMAND_NOT_ACCEPTED` means the command was not processed and the app's state
is unchanged. The host resends after a short delay. It is answered in three
situations:

- **Another command is waiting for the user.** While the address of a
  GET_PUBLIC_KEY with `P1 = 0x01` or the review of a SIGN_TX is on screen, or
  the page that says the Packages setting is off, the first command has no
  reply yet and the SDK answers any other one itself.
- **A status page is closing a review.** After a GET_PUBLIC_KEY with
  `P1 = 0x01` or a SIGN_TX whose review was shown, approved or rejected, the
  response is sent before the device shows its status page. While that page is
  up, the SDK answers the app's commands itself.
- **The user is in "Show address".** From the first keypad to the return to the
  home screen, the app answers every command it is given busy, so that no host
  request can put its own screen in place of the address the user asked for.

BOLOS commands (CLA `0xB0`) are the exception. The SDK answers the request for
the app's name and version (`B0 01`) whenever the device is unlocked. It answers the others, quit
included, whenever no command is waiting for its reply, which includes
"Show address": a host can close the app while the user is in that flow.

A status page also closes a review that the user approved but that failed to
sign (`TX_SIGN_FAIL`): the system's signing call failed, or gave a signature
that is not a well-formed DER one with R and S in range. The page is then the
one a refusal shows ("Transaction rejected" or "Message rejected"), although
the user approved: the host tells the two apart by the status, `0xB008` and
not `DENY`.
