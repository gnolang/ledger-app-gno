# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), with
three numbers from 0 to 255 and no suffix, since `GET_VERSION` reports one byte for each.

## [0.1.0]

### Added

- Key derivation on `m/44'/118'/account'/0/index` and `g1` address display.
- "Show address" on the home screen: type an account and an address index on the device, each up
  to 9,999,999, and see the address at `m/44'/118'/account'/0/index`, with no host involved. The
  app answers the commands it is given busy (`0x6901`) while it is on screen.
- Streaming parser for gno.land amino sign docs, signing with SHA-256 / secp256k1 and returning
  64-byte low-S signatures.
- Clear signing for `/bank.MsgSend`, `/vm.m_call`, `/vm.m_enable_pkg`, `/vm.m_reject_pkg`,
  `/auth.m_create_session`, `/auth.m_revoke_session` and `/auth.m_revoke_all_sessions`. In a
  transaction that also holds a package message they are reviewed through its blind-signing
  flow.
- `/vm.m_addpkg` and `/vm.m_run` behind the "Packages" setting (off by default), signed through
  the blind-signing flow with a package fingerprint and up to 16 file names, 16 imports and 8
  literal addresses found in the executed source, saying when there are more. A deployment
  warns that the chain may charge a submission fee the message does not state, and a run shows
  its `send` as "Send to self" and its path as assigned by the chain.
- `tools/fingerprint`, a host command that prints the same fingerprint from a transaction file.
- `/vm.m_run`'s `max_send` (gno v1.8.0), the cap on the coins a script may send out of the account,
  is accepted and shown; a run without one shows that it cannot send the account's coins, which is what a
  live chain enforces.
- The first two fields of every transaction review are the sequence and the signing account's
  address.
- Sessions allowed `vm/run` or `*` are warned about and need the "Packages" setting. A session's
  call entry is shown with the realms below it, which gno also lets it call.
- Off-chain proofs of address control: the sign-data document of gnolang/gno#6322
  (`sign/MsgSignData`, the format of that change's `gnokey sign-data` and `verify-data`) is signed
  through `SIGN_TX` and reviewed as a message, showing the type, the origin, the purpose, the
  chain ID, the signing address and the text, paged through on a Nano and opened in full with
  "More" on a touch device.

### Security

- Only payloads gno itself renders are signed: canonical Go JSON string escaping and valid UTF-8,
  valid tm2 coins with denominations of at most 274 bytes, and, in a transaction, a fee of exactly one positive coin.
- Messages that gno's stateless checks refuse are refused before any review, short of what
  takes a parser of Go source or of a module file: gas over `2^60 - 1`,
  no fee, a chain ID over 50 bytes, a send to the zero address, a call to a path that is not a
  realm or to a name that is not an identifier, an approval without a package, a session without
  1 to 8 valid allow-paths, with a period over 30 days or with the account's own key, and a
  package whose name, path or file names gno refuses, that has no file to execute, that is
  deployed without a `gnomod.toml` of at most 4096 bytes, or that sends coins to a pure package. One check is applied in part: a function name's non-ASCII
  characters are not classified. Like gno, the device does not check that a session key is a
  point of the curve.
- A space the screen would not let the user count, at either end of a value or after another
  space, is shown as `\x20`, so no two byte strings shown through the device's escaping
  display alike.
- `max_deposit` must be empty (chain default) or a single `ugnot` coin. This is the device's rule,
  narrower than gno's, so that the cap shown is the one the chain applies.
- Review text whose length the payload sets is charged against its budget before its displayed
  form is rendered or kept, so hostile payloads are refused instead of exhausting the heap.
  Before the charge a value sits only in bounded scratch space.
- A transaction's gas limit is not zero. A called function is exported, as far as its ASCII characters tell. The path of a
  deployment, and the one an `m_call`, `m_enable_pkg` or `m_reject_pkg` names, is at most 256
  bytes and under a domain a chain can have; an approval or a rejection names a path a
  deployment can have. The file names and bodies of a transaction's packages are at most
  8,257,536 decoded bytes, the largest encoded transaction a gno chain's mempool can be set to admit;
  those bytes are a lower bound on the size of the transaction that carries them.
- A signing session closes on any command the app refuses and on any other app instruction. The
  one exception is the busy answer during "Show address", which processes nothing and leaves a
  session as it is. What the SDK answers on its own, a BOLOS request for the app's name included,
  leaves it open too (`docs/APDU.md`, "When a session closes"). A chunk is at most 255 bytes.
- A sign-data document is signed only in gno's exact form: fixed zero account number, sequence and
  gas, no fee, an empty memo, an origin in the spelling gno accepts, a name for purpose, and text
  without control characters other than the line feed, and without U+2028 or U+2029. It is never accepted alongside a
  transaction message.
- The app exits if it cannot deliver its reply to a command, rather than go on in a state the
  host cannot know.
- Signatures from the SDK are parsed as strict DER before conversion.
