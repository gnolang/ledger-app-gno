# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0]

### Added

- Key derivation on `m/44'/118'/account'/0/index` and `g1` address display.
- "Show address" on the home screen: type an account and an address index on the device and see
  the address at `m/44'/118'/account'/0/index`, with no host involved.
- Streaming parser for gno.land amino sign docs, signing with SHA-256 / secp256k1 and returning
  64-byte low-S signatures.
- Clear signing for `/bank.MsgSend`, `/vm.m_call`, `/vm.m_enable_pkg`, `/vm.m_reject_pkg`,
  `/auth.m_create_session`, `/auth.m_revoke_session` and `/auth.m_revoke_all_sessions`.
- `/vm.m_addpkg` and `/vm.m_run` behind the "Packages" setting (off by default), signed through
  the blind-signing flow with a package fingerprint, the file list, and the imports and literal
  addresses found in the executed source.
- `/vm.m_run`'s `max_send` (gno v1.8.0), the cap on the coins a script may send out of the account,
  is accepted and shown; a run without one shows that it cannot send coins.
- Every review starts with the transaction's sequence, then the signing account's address.
- Sessions allowed `vm/run` or `*` are warned about and need the "Packages" setting.
- Off-chain proofs of address control: gno's sign-data document (`sign/MsgSignData`, the format
  of `gnokey sign-data` and `verify-data`) is signed through `SIGN_TX` and reviewed as a message,
  showing the origin, the purpose, the chain ID, the signing address and the whole text.

### Security

- Only payloads gno itself renders are signed: canonical Go JSON string escaping and valid UTF-8,
  valid tm2 coins, and a fee of at most one positive coin.
- `max_deposit` must be empty (chain default) or a single `ugnot` coin, matching what gno enforces.
- Review text is charged against its budget before it is stored, so hostile payloads are refused
  instead of exhausting the heap.
- A signing session closes on any malformed or unrelated command.
- A sign-data document is signed only in gno's exact form: fixed zero account number, sequence, gas
  and fee, a canonical origin, a name for purpose, and text without control characters. It is
  never accepted alongside a transaction message.
- Signatures from the SDK are parsed as strict DER before conversion.
