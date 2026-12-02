# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), with
three numbers from 0 to 255 and no suffix, since `GET_VERSION` reports one byte for each.

## [0.1.0]

### Added

- Key derivation on `m/44'/118'/account'/0/index` and `g1` address display.
- "Show address" on the home screen: type an account and an address index on the device, each up
  to 9,999,999, and see the address at `m/44'/118'/account'/0/index`, with no host involved. Host
  commands are answered busy (`0x6901`) while it is on screen.
- Streaming parser for gno.land amino sign docs, signing with SHA-256 / secp256k1 and returning
  64-byte low-S signatures.
- Clear signing for `/bank.MsgSend`, `/vm.m_call`, `/vm.m_enable_pkg`, `/vm.m_reject_pkg`,
  `/auth.m_create_session`, `/auth.m_revoke_session` and `/auth.m_revoke_all_sessions`.
- `/vm.m_addpkg` and `/vm.m_run` behind the "Packages" setting (off by default), signed through
  the blind-signing flow with a package fingerprint and up to 16 file names, 16 imports and 8
  literal addresses found in the executed source, saying when there are more.
- `tools/fingerprint`, a host command that prints the same fingerprint from a transaction file.
- `/vm.m_run`'s `max_send` (gno v1.8.0), the cap on the coins a script may send out of the account,
  is accepted and shown; a run without one shows that it cannot send coins.
- Every transaction review starts with the sequence, then the signing account's address.
- Sessions allowed `vm/run` or `*` are warned about and need the "Packages" setting. A session's
  call entry is shown with the realms below it, which gno also lets it call.
- Off-chain proofs of address control: the sign-data document of gnolang/gno#6322
  (`sign/MsgSignData`, the format of that change's `gnokey sign-data` and `verify-data`) is signed
  through `SIGN_TX` and reviewed as a message, showing the type, the origin, the purpose, the
  chain ID, the signing address and the whole text.

### Security

- Only payloads gno itself renders are signed: canonical Go JSON string escaping and valid UTF-8,
  valid tm2 coins with denominations of at most 274 bytes, and a fee of at most one positive coin.
- Messages that gno's stateless checks refuse are refused before any review: gas over `2^60 - 1`,
  a chain ID over 50 bytes, a send to the zero address, a call to a path that is not a realm or
  to a name that is not an identifier, an approval without a package, a session without 1 to 8
  valid allow-paths or with a period over 30 days, and a package whose name, path or file names
  gno refuses.
- `max_deposit` must be empty (chain default) or a single `ugnot` coin. This is the device's rule,
  narrower than gno's, so that the cap shown is the one the chain applies.
- Review text is charged against its budget before it is rendered or stored, so hostile payloads
  are refused instead of exhausting the heap.
- A signing session closes on any command the app refuses and on any other instruction. A chunk
  is at most 255 bytes.
- A sign-data document is signed only in gno's exact form: fixed zero account number, sequence and
  gas, no fee, an empty memo, an origin in gno's one spelling, a name for purpose, and text
  without control characters other than the line feed. It is never accepted alongside a
  transaction message.
- The app exits if a reply cannot be delivered, rather than go on in a state the host cannot know.
- Signatures from the SDK are parsed as strict DER before conversion.
